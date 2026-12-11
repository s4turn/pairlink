use crate::{
    crypto::{code, decode, derive, mac, random, verify, Id, Key},
    model::*,
    now, parse_id, Result,
};
use pairlink_introduction::{split, Collector, Packet, Progress, Roster};
use serde::Serialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const PAIR_TTL: u64 = 300;
const INTRO_VERSION: u8 = 2;
const INTRO_TTL: u64 = 7 * 86_400;
const CLOCK_SKEW: u64 = 60;
pub(crate) const MAIL_TTL: u64 = 14 * 86_400;

fn live(expires: u64, ttl: u64) -> bool {
    let time = now();
    expires >= time && expires <= time.saturating_add(ttl).saturating_add(CLOCK_SKEW)
}

pub(crate) fn valid_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 96 || name.chars().any(char::is_control) {
        return Err("enter a name between 1 and 96 bytes without control characters".into());
    }
    Ok(name.to_owned())
}

pub(crate) fn valid_text(text: &str) -> Result<()> {
    if text.trim().is_empty() || text.len() > 8192 {
        return Err("enter a message of up to 8192 bytes".into());
    }
    Ok(())
}

fn intro_deadline(draft: &IncomingIntro) -> u64 {
    if draft.candidate.is_some() {
        // A timely Ready authorizes a Commit that can still be in a mailbox.
        draft.invitation.expires.saturating_add(MAIL_TTL)
    } else {
        draft.invitation.expires
    }
}

fn forward_id(roster: &Roster) -> Result<String> {
    let tuple = (roster.sender, roster.recipient, roster.session);
    let hash = crate::crypto::hash(&serde_json::to_vec(&tuple)?);
    Ok(hex::encode(&hash[..16]))
}

fn pair_root(offer: &Offer, reply: &Reply) -> Result<Key> {
    let mut inputs = Zeroizing::new([0; 64]);
    inputs[..32].copy_from_slice(&offer.seed);
    inputs[32..].copy_from_slice(&reply.seed);
    derive(
        &*inputs,
        "physical pairing",
        &(
            offer.session,
            &offer.from,
            &reply.from,
            offer.expires,
            offer.mail,
        ),
    )
}

fn confirmation(
    root: &Key,
    role: &str,
    session: Id,
    from: Id,
    to: Id,
) -> Result<(Zeroizing<Key>, Vec<u8>)> {
    let context = (session, from, to);
    let key = Zeroizing::new(derive(root, role, &context)?);
    Ok((key, serde_json::to_vec(&context)?))
}

impl State {
    fn migrate_introductions(&mut self) {
        if self.identity_version >= INTRO_VERSION {
            return;
        }
        // Existing direct and one-scan pairings did not depend on an imported
        // invitation. Old introductions cannot certify the name-to-device binding.
        let legacy: std::collections::BTreeSet<_> = self
            .contacts
            .values()
            .filter(|c| c.provenance == Provenance::LegacyIntroduced)
            .map(|c| c.profile.id)
            .collect();
        for id in &legacy {
            self.grants.remove(&hex::encode(id));
        }
        for message in &mut self.messages {
            if message.outgoing
                && legacy.contains(&message.peer)
                && matches!(message.status.as_str(), "queued" | "carrier_accepted")
            {
                message.status = "expired".into();
            }
        }
        self.outbox.retain(|_, pending| {
            let envelope = &pending.envelope;
            if legacy.contains(&envelope.to) {
                return false;
            }
            let Some(contact) = self.contacts.get(&hex::encode(envelope.to)) else {
                return true;
            };
            !matches!(
                envelope.decrypt(&contact.root),
                Ok(Payload::Introduce { .. } | Payload::Forward { .. } | Payload::IntroAck { .. })
            )
        });
        self.inbox
            .retain(|_, (_, envelope)| !legacy.contains(&envelope.from));
        self.delivery_receipts
            .retain(|_, (_, envelope)| !legacy.contains(&envelope.to));
        self.forwards.clear();
        self.identity_version = INTRO_VERSION;
    }

    pub fn expire(&mut self) {
        let time = now();
        self.migrate_introductions();
        self.offers.retain(|_, item| item.expires >= time);
        self.pending_pairs.retain(|_, item| item.expires >= time);
        self.confirmations.retain(|_, item| item.expires >= time);
        self.incoming.retain(|_, item| {
            item.invitation.version == INTRO_VERSION && intro_deadline(item) >= time
        });
        self.outgoing
            .retain(|_, item| item.version == INTRO_VERSION && item.expires >= time);
        self.forwards.retain(|_, item| item.expires >= time);
        self.expire_delivery(time);
        self.verification.expire(time);
        self.prune_unverified_introductions();
        self.seen
            .retain(|_, time_seen| time_seen.saturating_add(MAIL_TTL * 2) >= time);
    }

    fn prune_unverified_introductions(&mut self) {
        let guards: std::collections::BTreeSet<_> = self
            .incoming
            .values()
            .filter_map(|i| i.verification)
            .chain(self.outgoing.values().filter_map(|i| i.verification))
            .chain(self.outbox.values().filter_map(|q| q.verification))
            .collect();
        let invalid: std::collections::BTreeSet<_> = guards
            .into_iter()
            .filter(|id| self.verified_endpoint(*id, None, None).is_err())
            .collect();
        if !invalid.is_empty() {
            let keep = |id: Option<Id>| id.is_none_or(|id| !invalid.contains(&id));
            self.incoming.retain(|_, i| keep(i.verification));
            self.outgoing.retain(|_, i| keep(i.verification));
            self.outbox.retain(|_, q| keep(q.verification));
        }
    }

    fn recheck_introduction(&self, lookup: Option<Id>, peer: Id) -> Result<()> {
        if let Some(id) = lookup {
            if self.verified_endpoint(id, None, None)? != peer {
                return Err("verification identifies a different device".into());
            }
        }
        Ok(())
    }

    pub fn peer(&self, peer: &Id) -> Result<&Contact> {
        let contact = self
            .contacts
            .get(&hex::encode(peer))
            .ok_or("pair with this device first")?;
        if contact.provenance == Provenance::LegacyIntroduced {
            return Err("Forget this legacy introduced contact and verify the recipient in a fresh introduction.".into());
        }
        Ok(contact)
    }

    pub(crate) fn direct_peer(&self, peer: &Id) -> Result<&Contact> {
        let contact = self.peer(peer)?;
        if contact.provenance != Provenance::Physical {
            return Err("introducers must be paired in person".into());
        }
        Ok(contact)
    }

    fn check_direct_available(&self, peer: Id) -> Result<()> {
        if self
            .incoming
            .values()
            .any(|item| item.invitation.roster.sender == peer)
            || self
                .outgoing
                .values()
                .any(|item| item.contact.profile.id == peer)
        {
            return Err(
                "Finish the pending introduction or wait for its expiry before pairing in person."
                    .into(),
            );
        }
        Ok(())
    }

    fn check_intro_available(&self, peer: Id) -> Result<()> {
        if self
            .pending_pairs
            .values()
            .any(|item| item.contact.profile.id == peer)
        {
            return Err("finish the pending QR exchange before starting an introduction".into());
        }
        Ok(())
    }

    fn add_contact(&mut self, profile: Profile, root: Key, provenance: Provenance) -> Result<()> {
        let id = hex::encode(profile.id);
        if profile.id == self.profile.id || self.contacts.contains_key(&id) {
            return Err("this device is already paired".into());
        }
        self.pending_pairs
            .retain(|_, p| p.contact.profile.id != profile.id);
        // A competing one-scan response is no longer needed after a winner is selected.
        self.outbox
            .retain(|_, p| !(p.envelope.to == profile.id && p.envelope.bootstrap.is_some()));
        self.contacts.insert(
            id,
            Contact {
                profile,
                root,
                provenance,
            },
        );
        Ok(())
    }

    pub(crate) fn enqueue(&mut self, envelope: Envelope, message: Option<String>) -> &mut Queued {
        self.outbox
            .entry(envelope.fingerprint())
            .insert_entry(Queued {
                envelope,
                verification: None,
                message,
                at: now(),
                carriers: vec![],
                retries: Default::default(),
                receipt_only: false,
                dispatched: false,
                expires: None,
            })
            .into_mut()
    }

    pub(crate) fn queue_to(
        &mut self,
        to: Id,
        payload: &Payload,
        message: Option<String>,
    ) -> Result<&mut Queued> {
        let envelope =
            Envelope::encrypt(&self.peer(&to)?.root, self.profile.id, to, None, payload)?;
        let queued = self.enqueue(envelope, message);
        if let Payload::Introduce { expires, .. } | Payload::Forward { expires, .. } = payload {
            queued.expires = Some(*expires);
        }
        Ok(queued)
    }

    pub fn pair_start(&mut self, mail: bool) -> Result<Value> {
        let offer = Offer {
            session: random()?,
            from: self.profile.clone(),
            expires: now() + PAIR_TTL,
            seed: random()?,
            mail,
        };
        // A new invitation invalidates the previous unused offer from this device.
        self.offers.clear();
        let encoded = code("offer", &offer)?;
        self.offers.insert(hex::encode(offer.session), offer);
        Ok(json!({"code": encoded}))
    }

    pub fn pair_reply(&mut self, encoded: &str, by_mail: bool) -> Result<Value> {
        let offer = decode::<Offer>("offer", encoded)?;
        valid_name(&offer.from.name)?;
        let session = hex::encode(offer.session);
        self.check_direct_available(offer.from.id)?;
        if by_mail != offer.mail {
            return Err("this invitation uses a different pairing method".into());
        }
        let used = format!("used-offer:{session}");
        if self.seen.contains_key(&used)
            || !live(offer.expires, PAIR_TTL)
            || offer.from.id == self.profile.id
            || self
                .pending_pairs
                .values()
                .any(|p| p.contact.profile.id == offer.from.id)
            || self.pending_pairs.contains_key(&session)
            || self.contacts.contains_key(&hex::encode(offer.from.id))
        {
            return Err("this invitation is expired, in use, or already paired".into());
        }
        let mut reply = Reply {
            session: offer.session,
            from: self.profile.clone(),
            to: offer.from.id,
            seed: random()?,
            tag: [0; 32],
        };
        let root = Zeroizing::new(pair_root(&offer, &reply)?);
        let (key, data) = confirmation(
            &root,
            "confirm responder",
            offer.session,
            reply.from.id,
            reply.to,
        )?;
        reply.tag = mac(&key, &data);
        let mut result = json!({"peer_name": offer.from.name});
        if by_mail {
            let envelope = Envelope::encrypt(
                &offer.seed,
                self.profile.id,
                offer.from.id,
                Some(offer.session),
                &Payload::PairReply(reply),
            )?;
            self.enqueue(envelope, None).expires = Some(offer.expires);
        } else {
            result["code"] = json!(code("reply", &reply)?);
        }
        let contact = Contact {
            profile: offer.from.clone(),
            root: *root,
            provenance: if by_mail {
                Provenance::SingleScan
            } else {
                Provenance::Physical
            },
        };
        self.seen.insert(used, now());
        self.pending_pairs.insert(
            session,
            PendingPair {
                reply_code: result["code"].as_str().map(str::to_owned),
                expires: offer.expires,
                contact,
            },
        );
        Ok(result)
    }

    fn finish_reply(&mut self, reply: &Reply, by_mail: bool) -> Result<Option<Confirm>> {
        valid_name(&reply.from.name)?;
        self.check_direct_available(reply.from.id)?;
        let session = hex::encode(reply.session);
        let offer = self
            .offers
            .get(&session)
            .ok_or("pairing invitation expired or already used")?;
        if offer.mail != by_mail {
            return Err("this invitation uses a different pairing method".into());
        }
        if reply.to != self.profile.id
            || reply.from.id == self.profile.id
            || !live(offer.expires, PAIR_TTL)
        {
            return Err("reply is for a different or expired invitation".into());
        }
        let root = Zeroizing::new(pair_root(offer, reply)?);
        let (key, data) = confirmation(
            &root,
            "confirm responder",
            reply.session,
            reply.from.id,
            reply.to,
        )?;
        verify(&key, &data, &reply.tag)?;
        // A crossed scan produces two genuine roots. Prefer the stronger
        // pairing mode, then the smaller initiator ID when both modes match.
        let our_priority = (by_mail, self.profile.id);
        if self.pending_pairs.values().any(|p| {
            p.contact.profile.id == reply.from.id
                && (
                    p.contact.provenance == Provenance::SingleScan,
                    reply.from.id,
                ) < our_priority
        }) {
            self.offers.remove(&session);
            return Ok(None);
        }
        let (key, data) = confirmation(
            &root,
            "confirm initiator",
            reply.session,
            reply.to,
            reply.from.id,
        )?;
        let result = Confirm {
            session: reply.session,
            from: reply.to,
            to: reply.from.id,
            tag: mac(&key, &data),
        };
        let expires = offer.expires;
        self.add_contact(
            reply.from.clone(),
            *root,
            if by_mail {
                Provenance::SingleScan
            } else {
                Provenance::Physical
            },
        )?;
        if !by_mail {
            self.confirmations.insert(
                hex::encode(reply.from.id),
                SavedConfirmation {
                    expires,
                    code: code("confirm", &result)?,
                },
            );
        }
        self.offers.remove(&session);
        Ok(Some(result))
    }

    pub fn pair_finish(&mut self, encoded: &str) -> Result<Value> {
        let reply = decode::<Reply>("reply", encoded)?;
        match self.finish_reply(&reply, false)? {
            Some(result) => Ok(
                json!({"code":code("confirm", &result)?, "peer_name":reply.from.name, "stage":"confirmation"}),
            ),
            None => self.pair_resume(reply.from.id),
        }
    }

    pub fn pair_resumable(&self) -> Value {
        let mut entries = Vec::new();
        for (session, offer) in self
            .offers
            .iter()
            .filter(|(_, offer)| live(offer.expires, PAIR_TTL))
        {
            entries.push(json!({"session":session, "expires":offer.expires,
                "stage":if offer.mail { "mail_offer" } else { "offer" }}));
        }
        for (id, saved) in &self.confirmations {
            if let Some(contact) = self
                .contacts
                .get(id)
                .filter(|_| live(saved.expires, PAIR_TTL))
            {
                entries.push(json!({"peer":id, "peer_name": contact.profile.name,
                    "expires":saved.expires, "stage":"confirmation"}));
            }
        }
        for p in self
            .pending_pairs
            .values()
            .filter(|p| p.reply_code.is_some() && live(p.expires, PAIR_TTL))
        {
            entries.push(
                json!({"peer":hex::encode(p.contact.profile.id),"peer_name":p.contact.profile.name,
                "expires":p.expires,"stage":"reply"}),
            );
        }
        json!(entries)
    }

    pub fn resume_offer(&self, session: Id) -> Result<Value> {
        let id = hex::encode(session);
        let offer = self
            .offers
            .get(&id)
            .filter(|offer| live(offer.expires, PAIR_TTL))
            .ok_or("no unexpired pairing offer for this session")?;
        Ok(
            json!({"session":id,"code":code("offer",offer)?,"expires":offer.expires,
            "stage":if offer.mail {"mail_offer"} else {"offer"}}),
        )
    }

    pub fn pair_resume(&self, peer: Id) -> Result<Value> {
        if let Some(saved) = self
            .confirmations
            .get(&hex::encode(peer))
            .filter(|s| live(s.expires, PAIR_TTL))
        {
            return Ok(
                json!({"code":saved.code,"peer_name":self.peer(&peer)?.profile.name,"stage":"confirmation"}),
            );
        }
        for p in self
            .pending_pairs
            .values()
            .filter(|p| p.contact.profile.id == peer && live(p.expires, PAIR_TTL))
        {
            if let Some(code) = &p.reply_code {
                return Ok(json!({"code":code,"peer_name":p.contact.profile.name,"stage":"reply"}));
            }
        }
        Err("no unexpired pairing reply or confirmation for this contact".into())
    }

    fn confirm_pair(&mut self, confirm: &Confirm) -> Result<String> {
        let session = hex::encode(confirm.session);
        let pending = self
            .pending_pairs
            .get(&session)
            .ok_or("pairing expired or already completed")?;
        if confirm.from != pending.contact.profile.id
            || confirm.to != self.profile.id
            || !live(pending.expires, PAIR_TTL)
        {
            return Err("confirmation is for a different or expired pairing".into());
        }
        let (key, data) = confirmation(
            &pending.contact.root,
            "confirm initiator",
            confirm.session,
            confirm.from,
            confirm.to,
        )?;
        verify(&key, &data, &confirm.tag)?;
        let profile = pending.contact.profile.clone();
        let name = profile.name.clone();
        self.add_contact(profile, pending.contact.root, pending.contact.provenance)?;
        self.pending_pairs.remove(&session);
        // The authenticated confirmation also receipts the bootstrap reply, even
        // after the initiator has stopped polling the consumed offer's mailbox.
        self.outbox.retain(|_, q| {
            q.envelope.to != confirm.from || q.envelope.bootstrap != Some(confirm.session)
        });
        Ok(name)
    }

    pub fn pair_confirm(&mut self, encoded: &str) -> Result<Value> {
        Ok(json!({"peer_name": self.confirm_pair(&decode::<Confirm>("confirm", encoded)?)?}))
    }

    pub fn send(&mut self, peer: Id, text: &str) -> Result<Value> {
        valid_text(text)?;
        let msg = random::<16>()?;
        let id = hex::encode(msg);
        self.queue_to(
            peer,
            &Payload::Text {
                id: msg,
                text: text.to_owned(),
            },
            Some(id.clone()),
        )?;
        self.messages.push(Message {
            id: id.clone(),
            peer,
            text: text.to_owned(),
            outgoing: true,
            status: "queued".into(),
            at: now(),
        });
        Ok(json!({"id": id}))
    }

    pub fn intro_invite(
        &mut self,
        sender: Id,
        routes: [Id; 4],
        name: &str,
        verification: Option<Id>,
    ) -> Result<Value> {
        let name = valid_name(name)?;
        self.check_intro_available(sender)?;
        for route in &routes {
            self.direct_peer(route)?;
        }
        if self.contacts.contains_key(&hex::encode(sender)) {
            return Err("this device is already paired".into());
        }
        if self
            .outgoing
            .values()
            .any(|item| item.contact.profile.id == sender)
        {
            return Err("an outgoing introduction to this device is already underway".into());
        }
        if let Some(existing) = self
            .incoming
            .values()
            .find(|item| item.invitation.roster.sender == sender)
        {
            if existing.candidate.is_some() {
                return Err("a confirmed introduction is waiting for its peer commitment".into());
            }
            if existing.invitation.roster.routes == routes
                && existing.name == name
                && existing.verification == verification
            {
                return Ok(json!({"code":code("introduction-v2", &existing.invitation)?}));
            }
            return Err("another invitation for this device is already underway".into());
        }
        if self.incoming.len() >= 64 {
            return Err("too many unexpired introduction invitations".into());
        }
        let roster = Roster {
            session: random()?,
            sender,
            recipient: self.profile.id,
            routes,
        };
        Collector::new(roster)?;
        let invitation = Invitation {
            version: INTRO_VERSION,
            roster,
            expires: now() + INTRO_TTL,
        };
        let encoded = code("introduction-v2", &invitation)?;
        self.incoming.insert(
            hex::encode(roster.session),
            IncomingIntro {
                verification,
                invitation,
                name,
                packets: vec![],
                candidate: None,
            },
        );
        Ok(json!({"code": encoded}))
    }

    fn checked_invitation(
        &self,
        encoded: &str,
        recipient: Id,
        verification: Option<Id>,
    ) -> Result<Invitation> {
        self.check_intro_available(recipient)?;
        let invitation = decode::<Invitation>("introduction-v2", encoded)?;
        let roster = invitation.roster;
        if invitation.version != INTRO_VERSION
            || roster.recipient != recipient
            || roster.sender != self.profile.id
        {
            return Err("invitation does not match the independently verified endpoints".into());
        }
        if !live(invitation.expires, INTRO_TTL)
            || self.contacts.contains_key(&hex::encode(recipient))
        {
            return Err("invitation expired or this device is already paired".into());
        }
        Collector::new(roster)?;
        for route in &roster.routes {
            self.direct_peer(route)?;
        }
        // A crossed invitation may win arbitration. Both local paths must keep
        // the verification selected by the user even when the other proposal wins.
        if self.incoming.values().any(|item| {
            item.invitation.roster.sender == recipient && item.verification != verification
        }) {
            return Err(
                "an existing invitation for this device uses a different identity check".into(),
            );
        }
        Ok(invitation)
    }

    pub fn intro_preview(
        &self,
        encoded: &str,
        recipient: Id,
        verification: Option<Id>,
    ) -> Result<Value> {
        let roster = self
            .checked_invitation(encoded, recipient, verification)?
            .roster;
        let routes: Vec<_> = roster
            .routes
            .iter()
            .map(|id| {
                let contact = self.direct_peer(id)?;
                Ok(json!({"id":hex::encode(id), "name":contact.profile.name}))
            })
            .collect::<Result<_>>()?;
        Ok(json!({"recipient":hex::encode(recipient), "routes":routes}))
    }

    pub fn intro_start(
        &mut self,
        encoded: &str,
        name: &str,
        recipient: Id,
        mut approved: [Id; 4],
        verification: Option<Id>,
    ) -> Result<Value> {
        let invitation = self.checked_invitation(encoded, recipient, verification)?;
        let roster = invitation.roster;
        let name = valid_name(name)?;
        let session = hex::encode(roster.session);
        let mut invited = roster.routes;
        invited.sort_unstable();
        approved.sort_unstable();
        if approved != invited {
            return Err("invitation routes do not match the four approved introducers".into());
        }
        if self.outgoing.contains_key(&session)
            || self
                .outgoing
                .values()
                .any(|item| item.contact.profile.id == recipient)
        {
            return Err("an outgoing introduction to this device is already underway".into());
        }
        // A ready sent to this peer is a binding commitment; do not generate a competing key.
        if self
            .incoming
            .values()
            .any(|item| item.invitation.roster.sender == recipient && item.candidate.is_some())
        {
            return Ok(json!({"queued_packets":0, "waiting_for_peer":true}));
        }
        let root = Zeroizing::new(random::<32>()?);
        for packet in split(roster, &root)? {
            let route = roster.routes[usize::from(packet.index)];
            self.queue_to(
                route,
                &Payload::Introduce {
                    packet,
                    expires: invitation.expires,
                },
                None,
            )?
            .verification = verification;
        }
        let contact = Contact {
            profile: Profile {
                id: roster.recipient,
                name,
            },
            root: *root,
            provenance: Provenance::Introduced,
        };
        self.outgoing.insert(
            session,
            OutgoingIntro {
                verification,
                routes: roster.routes,
                version: INTRO_VERSION,
                contact,
                expires: invitation.expires,
            },
        );
        Ok(json!({"queued_packets":4, "waiting_for_peer":false}))
    }

    pub fn intro_forward(&mut self, session: Id) -> Result<Value> {
        let session = hex::encode(session);
        let forward = self
            .forwards
            .get(&session)
            .ok_or("no unexpired introduction to forward")?;
        let to = forward.packet.roster.recipient;
        self.direct_peer(&to)?;
        let payload = Payload::Forward {
            packet: forward.packet.clone(),
            expires: forward.expires,
        };
        self.queue_to(to, &payload, None)?;
        self.forwards.remove(&session);
        Ok(json!({}))
    }

    fn receive_forward(&mut self, from: Id, packet: Packet, expires: u64) -> Result<()> {
        let session = hex::encode(packet.roster.session);
        self.direct_peer(&from)?;
        if let Some(draft) = self.incoming.get(&session) {
            self.recheck_introduction(draft.verification, packet.roster.sender)?;
        }
        // An authentic forwarded share can only originate after the local invitation exists.
        // An absent invitation is therefore terminal, including after expiry, completion or cancellation.
        let Some(draft) = self.incoming.get_mut(&session) else {
            return Ok(());
        };
        if draft.invitation.roster != packet.roster
            || draft.invitation.expires != expires
            || packet.roster.routes.get(usize::from(packet.index)) != Some(&from)
        {
            return Err("packet has the wrong roster or route".into());
        }
        if draft.candidate.is_some()
            || draft
                .packets
                .iter()
                .any(|existing| existing.index == packet.index)
        {
            return Ok(());
        }
        let mut collector = Collector::new(draft.invitation.roster)?;
        for prior in &draft.packets {
            collector.push(prior.roster.routes[usize::from(prior.index)], prior.clone())?;
        }
        if let Progress::Complete(root) = collector.push(from, packet.clone())? {
            let root = Zeroizing::new(root);
            let peer = packet.roster.sender;
            // Only compare actual proposals. A locally displayed invitation alone cannot
            // suppress the other direction. If both have proposed, both endpoints
            // choose the proposal whose sender has the smaller stable device ID.
            if self
                .outgoing
                .values()
                .any(|item| item.contact.profile.id == peer)
            {
                if self.profile.id < peer {
                    self.incoming.remove(&session);
                    return Ok(());
                }
                self.outgoing
                    .retain(|_, item| item.contact.profile.id != peer);
            }
            draft.candidate = Some(*root);
            draft.packets.clear();
            let ready = Envelope::encrypt(
                &root,
                self.profile.id,
                peer,
                None,
                &Payload::IntroAck {
                    session: packet.roster.session,
                },
            )?;
            let verification = draft.verification;
            let queued = self.enqueue(ready, None);
            queued.expires = Some(expires);
            queued.verification = verification;
        } else {
            draft.packets.push(packet);
        }
        Ok(())
    }

    pub fn introductions(&self) -> Value {
        let mut list = vec![];
        let time = now();
        for (task, f) in self.forwards.iter().filter(|(_, f)| f.expires >= time) {
            let roster = &f.packet.roster;
            if let (Ok(sender), Ok(recipient)) =
                (self.peer(&roster.sender), self.peer(&roster.recipient))
            {
                list.push(json!({"session":task, "sender_name":sender.profile.name,
                    "recipient_name":recipient.profile.name, "sender_id":hex::encode(roster.sender), "recipient_id":hex::encode(roster.recipient), "expires":f.expires, "status":"forwardable"}));
            }
        }
        for (session, draft) in self
            .incoming
            .iter()
            .filter(|(_, draft)| intro_deadline(draft) >= time)
        {
            list.push(json!({"session":session, "sender_name":draft.name,
                "recipient_name":self.profile.name, "expires":intro_deadline(draft), "status":if draft.candidate.is_some() {"awaiting_confirmation"} else {"waiting"}, "received":draft.packets.len()}));
        }
        for (session, draft) in self
            .outgoing
            .iter()
            .filter(|(_, draft)| draft.expires >= time)
        {
            list.push(json!({"session":session, "sender_name":self.profile.name,
                "recipient_name":draft.contact.profile.name, "expires":draft.expires, "status":"awaiting_confirmation"}));
        }
        json!(list)
    }

    fn receive_text(&mut self, from: Id, id: Id, text: String) -> Result<()> {
        valid_text(&text)?;
        let id_string = hex::encode(id);
        if !self
            .messages
            .iter()
            .any(|m| !m.outgoing && m.peer == from && m.id == id_string)
        {
            self.messages.push(Message {
                id: id_string,
                peer: from,
                text,
                outgoing: false,
                status: "received".into(),
                at: now(),
            });
        }
        Ok(())
    }

    pub fn receive(&mut self, envelope: &Envelope) -> Result<()> {
        if envelope.to != self.profile.id || envelope.from == self.profile.id {
            return Err("not addressed to this device".into());
        }
        let fingerprint = envelope.fingerprint();
        if self.seen.contains_key(&fingerprint) {
            return self.reack_seen(&fingerprint, envelope);
        }
        let mut receipt = Some(Payload::Receipt {
            packet: fingerprint.clone(),
        });
        let from = envelope.from;
        if let Some(session) = envelope.bootstrap {
            let offer = self
                .offers
                .get(&hex::encode(session))
                .ok_or("invitation unavailable")?;
            if !offer.mail {
                return Err("this invitation requires a second private scan".into());
            }
            let seed = &offer.seed;
            let Payload::PairReply(reply) = envelope.decrypt(seed)? else {
                return Err("expected an invitation reply".into());
            };
            if reply.from.id != from || reply.session != session {
                return Err("invitation reply has the wrong sender or session".into());
            }
            let expires = offer.expires;
            if let Some(confirm) = self.finish_reply(&reply, true)? {
                self.queue_to(from, &Payload::PairConfirm(confirm), None)?
                    .expires = Some(expires);
            }
            receipt = None;
        } else if let Ok(contact) = self.peer(&from) {
            match envelope.decrypt(&contact.root)? {
                Payload::Text { id, text } => {
                    self.receive_text(from, id, text)?;
                    receipt = Some(Payload::Ack { id });
                }
                Payload::Receipt { packet } => {
                    self.acknowledge_packet(from, &packet);
                    receipt = None;
                }
                Payload::Ack { id } => {
                    receipt = None;
                    let id = hex::encode(id);
                    self.outbox
                        .retain(|_, q| q.envelope.to != from || q.message.as_ref() != Some(&id));
                    if let Some(m) = self.messages.iter_mut().find(|m| {
                        m.peer == from
                            && m.outgoing
                            && m.id == id
                            && !matches!(m.status.as_str(), "cancelled" | "delivery_unconfirmed")
                    }) {
                        m.status = "acknowledged".into();
                    }
                }
                Payload::VerificationQuery(question) => self.receive_question(from, question)?,
                Payload::VerificationAnswer(answer) => self.receive_answer(from, answer)?,
                Payload::Introduce { packet, expires } => {
                    let roster = packet.roster;
                    self.direct_peer(&from)?;
                    self.direct_peer(&roster.recipient)?;
                    if roster.sender != from
                        || !live(expires, INTRO_TTL)
                        || roster.routes.get(usize::from(packet.index)) != Some(&self.profile.id)
                    {
                        return Err("introduction uses the wrong route".into());
                    }
                    Collector::new(roster)?;
                    self.forwards
                        .entry(forward_id(&roster)?)
                        .or_insert(Forward { packet, expires });
                }
                Payload::Forward { packet, expires } => {
                    self.receive_forward(from, packet, expires)?
                }
                _ => return Err("unexpected message for a paired contact".into()),
            }
        } else {
            self.receive_pending(from, envelope)?;
        }
        if let Some(payload) = receipt {
            self.cache_receipt(&fingerprint, from, &payload)?;
        }
        self.seen.insert(fingerprint, now());
        Ok(())
    }

    fn receive_pending(&mut self, from: Id, envelope: &Envelope) -> Result<()> {
        for pair in self
            .pending_pairs
            .values()
            .filter(|pair| pair.contact.profile.id == from)
        {
            if let Ok(Payload::PairConfirm(confirm)) = envelope.decrypt(&pair.contact.root) {
                self.confirm_pair(&confirm)?;
                return Ok(());
            }
        }
        for (session, pair) in &self.outgoing {
            if pair.contact.profile.id == from {
                if let Ok(Payload::IntroAck { session: claimed }) =
                    envelope.decrypt(&pair.contact.root)
                {
                    if *session == hex::encode(claimed) {
                        self.recheck_introduction(pair.verification, from)?;
                        let session = session.clone();
                        let expires = pair.expires;
                        self.add_contact(
                            pair.contact.profile.clone(),
                            pair.contact.root,
                            Provenance::Introduced,
                        )?;
                        self.outgoing.remove(&session);
                        self.incoming
                            .retain(|_, item| item.invitation.roster.sender != from);
                        self.queue_to(from, &Payload::IntroCommit { session: claimed }, None)?
                            .expires = Some(expires.saturating_add(MAIL_TTL));
                        return Ok(());
                    }
                }
            }
        }
        for (session, draft) in &self.incoming {
            if draft.invitation.roster.sender != from {
                continue;
            }
            let Some(root) = draft.candidate else {
                continue;
            };
            if let Ok(Payload::IntroCommit { session: claimed }) = envelope.decrypt(&root) {
                if *session == hex::encode(claimed) {
                    self.recheck_introduction(draft.verification, from)?;
                    let session = session.clone();
                    let profile = Profile {
                        id: from,
                        name: draft.name.clone(),
                    };
                    self.add_contact(profile, root, Provenance::Introduced)?;
                    self.incoming.remove(&session);
                    return Ok(());
                }
            }
        }
        Err("sender unavailable or packet failed authentication".into())
    }

    pub fn revoke(&mut self, peer: Id) -> Result<Value> {
        let id = hex::encode(peer);
        self.cancel_deliveries(peer);
        self.verification.revoke(peer);
        self.contacts.remove(&id);
        self.confirmations.remove(&id);
        self.grants.remove(&id);
        self.delivery_receipts
            .retain(|_, (_, response)| response.to != peer);
        self.pending_pairs
            .retain(|_, item| item.contact.profile.id != peer);
        self.outgoing
            .retain(|_, item| item.contact.profile.id != peer && !item.routes.contains(&peer));
        self.incoming.retain(|_, item| {
            // After Ready, confirmation only depends on the endpoint and this candidate.
            // Withdrawing an introducer cannot retract the Ready already sent to the peer.
            item.invitation.roster.sender != peer
                && (item.candidate.is_some() || !item.invitation.roster.routes.contains(&peer))
        });
        self.forwards.retain(|_, item| {
            let roster = &item.packet.roster;
            roster.sender != peer && roster.recipient != peer && !roster.routes.contains(&peer)
        });
        Ok(json!({}))
    }
}

#[derive(Serialize)]
pub(crate) struct ContactView<'a> {
    pub id: String,
    pub name: &'a str,
    pub provenance: &'static str,
}

pub(crate) fn routes(ids: &[String]) -> Result<[Id; 4]> {
    let routes = ids
        .iter()
        .map(|id| parse_id(id))
        .collect::<Result<Vec<Id>>>()?;
    routes
        .try_into()
        .map_err(|_| "select four different physical introducers".into())
}
