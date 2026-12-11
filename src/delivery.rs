//! Durable transmission and authenticated, idempotent receipts.
use crate::{
    carriers,
    crypto::Id,
    model::{Envelope, Payload, Queued, State},
    now,
    protocol::MAIL_TTL,
    relay::Carrier,
    Result, Vault, MAX_INBOX,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const BATCH: usize = 32;

impl State {
    pub(crate) fn upgrade_delivery(&mut self) -> Result<()> {
        if self.delivery_version >= 2 {
            return Ok(());
        }
        // Legacy one-scan replies did not retain the private routing seed.
        self.outbox.retain(|_, pending| {
            if let Some(session) = pending.envelope.bootstrap {
                if pending.envelope.mail_route.is_none() {
                    self.pending_pairs.remove(&hex::encode(session));
                    return false;
                }
            }
            true
        });
        let time = now();
        let queued_ids: BTreeSet<_> = self
            .outbox
            .values()
            .filter_map(|q| q.message.as_ref())
            .collect();
        for m in &mut self.messages {
            if m.outgoing
                && matches!(m.status.as_str(), "queued" | "carrier_accepted")
                && !queued_ids.contains(&m.id)
            {
                // An old vault has no key epoch for history. Never re-encrypt lost
                // ciphertext under a potentially different relationship key.
                m.status = if m.at.saturating_add(MAIL_TTL) < time {
                    "expired"
                } else {
                    "delivery_unknown"
                }
                .into();
            }
        }
        for pending in self.outbox.values_mut() {
            if let Some(contact) = self.contacts.get(&pending.envelope.recipient()) {
                pending.receipt_only = matches!(
                    pending.envelope.decrypt(&contact.root),
                    Ok(Payload::Ack { .. })
                );
            }
        }
        self.legacy_seen.extend(
            self.seen
                .keys()
                .filter(|k| k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()))
                .cloned(),
        );
        self.delivery_version = 2;
        Ok(())
    }

    pub(crate) fn expire_delivery(&mut self, time: u64) {
        self.outbox.retain(|_, q| q.deadline() >= time);
        self.legacy_seen.retain(|k| {
            self.seen
                .get(k)
                .is_some_and(|at| at.saturating_add(2 * MAIL_TTL) >= time)
        });
        self.delivery_receipts
            .retain(|_, (at, _)| at.saturating_add(2 * MAIL_TTL) >= time);
        for message in &mut self.messages {
            if message.outgoing
                && message.at.saturating_add(MAIL_TTL) < time
                && matches!(message.status.as_str(), "queued" | "carrier_accepted")
            {
                message.status = "expired".to_string();
            }
        }
    }

    pub(crate) fn cancel_deliveries(&mut self, peer: Id) {
        // Record the last known state before dropping the only local retry copy.
        let mut fallout = BTreeMap::new();
        self.outbox.retain(|_, q| {
            if q.envelope.to == peer {
                if let Some(id) = &q.message {
                    let dispatched =
                        q.dispatched || !q.retries.is_empty() || !q.carriers.is_empty();
                    fallout.insert(id.clone(), dispatched);
                }
                return false;
            }
            if q.message.is_some() || q.receipt_only || q.envelope.bootstrap.is_some() {
                return true;
            }
            // Introduction shares go to intermediaries. Revoking any participant
            // cancels queued shares for that roster, including other destinations.
            let Some(contact) = self.contacts.get(&q.envelope.recipient()) else {
                return true;
            };
            match q.envelope.decrypt(&contact.root) {
                Ok(Payload::Introduce { packet, .. } | Payload::Forward { packet, .. }) => {
                    let roster = packet.roster;
                    roster.sender != peer
                        && roster.recipient != peer
                        && !roster.routes.contains(&peer)
                }
                Ok(Payload::VerificationAnswer(answer)) => answer.endpoint != peer,
                Ok(Payload::VerificationQuery(question)) => {
                    !self.verification.includes_peer(question.id, peer)
                }
                _ => true,
            }
        });
        for message in self
            .messages
            .iter_mut()
            .filter(|m| m.outgoing && m.peer == peer)
        {
            match message.status.as_str() {
                "queued" if fallout.get(&message.id) == Some(&false) => {
                    message.status = "cancelled".into()
                }
                "queued" | "carrier_accepted" | "delivery_unknown" => {
                    message.status = "delivery_unconfirmed".into()
                }
                _ => {}
            }
        }
    }

    pub(crate) fn acknowledge_packet(&mut self, from: Id, packet: &str) {
        if self
            .outbox
            .get(packet)
            .is_some_and(|q| q.envelope.to == from && q.message.is_none())
        {
            self.outbox.remove(packet);
        }
    }

    pub(crate) fn cache_receipt(
        &mut self,
        fingerprint: &str,
        peer: Id,
        receipt: &Payload,
    ) -> Result<()> {
        let root = &self.peer(&peer)?.root;
        let response = Envelope::encrypt(root, self.profile.id, peer, None, receipt)?;
        self.delivery_receipts
            .insert(fingerprint.to_owned(), (now(), response));
        self.repeat_receipt(fingerprint);
        Ok(())
    }

    pub(crate) fn needs_delivery(&self, fingerprint: &str) -> bool {
        !self.seen.contains_key(fingerprint)
            || self.delivery_receipts.contains_key(fingerprint)
            || self.legacy_seen.contains(fingerprint)
    }

    pub(crate) fn reack_seen(&mut self, fingerprint: &str, envelope: &Envelope) -> Result<()> {
        if !self.legacy_seen.remove(fingerprint) || self.delivery_receipts.contains_key(fingerprint)
        {
            self.repeat_receipt(fingerprint);
            return Ok(());
        }
        // The previous vault format remembers that it applied the packet once.
        // Recover its receipt under the original, still-authenticating relationship.
        if envelope.bootstrap.is_none() {
            if let Ok(contact) = self.peer(&envelope.from) {
                let receipt = match envelope.decrypt(&contact.root) {
                    Ok(Payload::Text { id, .. }) => Some(Payload::Ack { id }),
                    Ok(Payload::Ack { .. } | Payload::Receipt { .. }) | Err(_) => None,
                    Ok(_) => Some(Payload::Receipt {
                        packet: fingerprint.to_owned(),
                    }),
                };
                if let Some(receipt) = receipt {
                    self.cache_receipt(fingerprint, envelope.from, &receipt)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn repeat_receipt(&mut self, fingerprint: &str) {
        if let Some((_, envelope)) = self.delivery_receipts.get(fingerprint) {
            let envelope = envelope.clone();
            self.enqueue(envelope, None).receipt_only = true;
        }
    }

    fn pending_sender(&self, from: Id) -> bool {
        !self.contacts.contains_key(&hex::encode(from))
            && (self
                .pending_pairs
                .values()
                .any(|p| p.contact.profile.id == from)
                || self.outgoing.values().any(|p| p.contact.profile.id == from)
                || self
                    .incoming
                    .values()
                    .any(|p| p.invitation.roster.sender == from))
    }
}

impl Vault {
    pub(crate) fn queue_and_flush(
        &self,
        origin: &str,
        action: impl FnOnce(&mut State) -> Result<Value>,
    ) -> Result<Value> {
        let carriers = carriers(origin)?;
        let (mut result, created) = self.write(|s| {
            let before: BTreeSet<_> = s.outbox.keys().cloned().collect();
            let result = action(s)?;
            let created: BTreeSet<_> = s
                .outbox
                .keys()
                .filter(|k| !before.contains(*k))
                .cloned()
                .collect();
            Ok((result, created))
        })?;
        let (sent, pending) = self.flush_selection(&carriers, Some(&created))?;
        result["carrier_accepted"] = json!(sent);
        result["queued"] = json!(pending);
        Ok(result)
    }

    pub(crate) fn flush(&self, carriers: &[Carrier]) -> Result<(usize, usize)> {
        self.flush_selection(carriers, None)
    }

    fn flush_selection(
        &self,
        carriers: &[Carrier],
        selected: Option<&BTreeSet<String>>,
    ) -> Result<(usize, usize)> {
        // Prune expired work in the same transaction that selects the send batch.
        let batch = self.write(|s| {
            let mut outbox = s.routed_outbox()?;
            if let Some(wanted) = selected {
                outbox.retain(|id, _| wanted.contains(id));
            }
            Ok(outbox)
        })?;
        // Each origin gets a bounded independent worker. A slow or offline relay
        // cannot consume the working relay's deadline or block every other attempt.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        let updates =
            std::thread::scope(|scope| -> Result<BTreeMap<String, Vec<(String, bool)>>> {
                let mut workers = Vec::new();
                for carrier in carriers {
                    let batch = &batch;
                    workers.push(scope.spawn(move || -> Result<_> {
                        let current = now();
                        let mut due: Vec<_> = batch
                            .iter()
                            .filter_map(|(id, q)| {
                                let next = next_attempt(q, &carrier.url)?;
                                (next <= current).then_some((next, q.at, id, q))
                            })
                            .collect();
                        due.sort_unstable_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
                        let mut attempted = Vec::new();
                        for (_, _, id, q) in due.into_iter().take(BATCH) {
                            if std::time::Instant::now() >= deadline {
                                break;
                            }
                            if q.deadline() >= now() && self.claim_dispatch(id, q)? {
                                attempted.push((id.clone(), carrier.post(&q.envelope).is_ok()));
                            }
                        }
                        Ok((&carrier.url, attempted))
                    }));
                }
                let mut updates = BTreeMap::new();
                for worker in workers {
                    let (url, attempted) = worker
                        .join()
                        .map_err(|_| "mail delivery worker stopped")??;
                    for (id, accepted) in attempted {
                        updates
                            .entry(id)
                            .or_insert_with(Vec::new)
                            .push((url.clone(), accepted));
                    }
                }
                Ok(updates)
            })?;
        self.write(|s| {
            let mut accepted_count = 0;
            for (id, attempts) in updates {
                let Some(q) = s.outbox.get_mut(&id) else {
                    continue;
                };
                let mut accepted_once = false;
                for (url, accepted) in attempts {
                    let retry = q.retries.entry(url.clone()).or_default();
                    retry.attempts = retry.attempts.saturating_add(1);
                    let delay = (5u64 << retry.attempts.min(7)).min(600);
                    retry.next = now().saturating_add(delay);
                    if accepted {
                        accepted_once = true;
                        if !q.carriers.contains(&url) {
                            q.carriers.push(url);
                        }
                    }
                }
                if accepted_once {
                    accepted_count += 1;
                    if let Some(message_id) = &q.message {
                        if let Some(m) = s.messages.iter_mut().find(|m| {
                            m.outgoing
                                && &m.id == message_id
                                && m.peer == q.envelope.to
                                && m.status == "queued"
                        }) {
                            m.status = "carrier_accepted".into();
                        }
                    }
                }
                if q.receipt_only && carriers.iter().all(|c| q.carriers.contains(&c.url)) {
                    s.outbox.remove(&id);
                }
            }
            let awaiting_acceptance = s
                .outbox
                .iter()
                .filter(|(k, q)| {
                    selected.is_none_or(|set| set.contains(*k)) && q.carriers.is_empty()
                })
                .count();
            Ok((accepted_count, awaiting_acceptance))
        })
    }

    fn claim_dispatch(&self, fingerprint: &str, snapshot: &Queued) -> Result<bool> {
        // Admission is serialized with revoke across all processes. A request already
        // handed to the network can still arrive after local retries are cancelled.
        if snapshot.message.is_none() || snapshot.dispatched {
            return self.read(|s| {
                Ok(s.outbox.get(fingerprint).is_some_and(|q| {
                    q.verification
                        .is_none_or(|id| s.verified_endpoint(id, None, None).is_ok())
                }))
            });
        }
        self.write(|s| {
            if let Some(q) = s.outbox.get_mut(fingerprint) {
                q.dispatched = true;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    pub(crate) fn drain(&self) -> Result<usize> {
        let mut count = 0;
        let mut remaining = BATCH;
        while remaining > 0 {
            let batch = self.write(|s| {
                let current = now();
                s.inbox
                    .retain(|_, (at, _)| at.saturating_add(MAIL_TTL) >= current);
                if s.inbox.len() > MAX_INBOX {
                    let mut age: Vec<_> = s
                        .inbox
                        .iter()
                        .map(|(key, (at, _))| (*at, key.clone()))
                        .collect();
                    age.sort_unstable();
                    for (_, key) in age.into_iter().take(s.inbox.len() - MAX_INBOX) {
                        s.inbox.remove(&key);
                    }
                }
                s.waiting_inbox.retain(|key| s.inbox.contains_key(key));
                let eligible = s.inbox.iter().filter(|(id, (_, e))| {
                    !s.waiting_inbox.contains(*id) || !s.pending_sender(e.from)
                });
                Ok(eligible
                    .take(remaining)
                    .map(|(id, _)| id.clone())
                    .collect::<Vec<_>>())
            })?;
            if batch.is_empty() {
                break;
            }
            remaining -= batch.len();
            // Healthy batches decode and rewrite the vault once. A failed batch rolls
            // back, then isolates its invalid or out-of-order entries individually.
            let mut rejected = false;
            let combined = self.write(|s| {
                let mut applied = 0;
                for key in &batch {
                    if let Some((_, envelope)) = s.inbox.remove(key) {
                        if let Err(error) = s.receive(&envelope) {
                            rejected = !error.is::<getrandom::Error>();
                            return Err(error);
                        }
                        s.waiting_inbox.remove(key);
                        applied += 1;
                    }
                }
                Ok(applied)
            });
            match combined {
                Ok(applied) => {
                    count += applied;
                    continue;
                }
                Err(error) if !rejected => return Err(error),
                Err(_) => {}
            }
            let mut failures = Vec::new();
            for key in batch {
                let mut packet_error = false;
                let mut wait = false;
                let result = self.write(|s| {
                    let Some((_, envelope)) = s.inbox.remove(&key) else {
                        return Ok(false);
                    };
                    wait = envelope.bootstrap.is_none() && s.pending_sender(envelope.from);
                    if let Err(error) = s.receive(&envelope) {
                        // Failure rolls back every change from processing this packet.
                        // OS entropy failures are local failures and leave the inbox intact.
                        packet_error = !error.is::<getrandom::Error>();
                        return Err(error);
                    }
                    s.waiting_inbox.remove(&key);
                    Ok(true)
                });
                match result {
                    Ok(applied) => count += usize::from(applied),
                    Err(_) if packet_error => failures.push((key, wait)),
                    Err(error) => return Err(error),
                }
            }
            if !failures.is_empty() {
                self.write(|s| {
                    for (key, wait) in failures {
                        if wait {
                            s.waiting_inbox.insert(key);
                        } else {
                            s.inbox.remove(&key);
                            s.waiting_inbox.remove(&key);
                        }
                    }
                    Ok(())
                })?;
            }
        }
        Ok(count)
    }
}

impl Queued {
    fn deadline(&self) -> u64 {
        let mail_expiry = self.at.saturating_add(MAIL_TTL);
        self.expires.map_or(mail_expiry, |t| t.min(mail_expiry))
    }
}

fn next_attempt(q: &Queued, url: &str) -> Option<u64> {
    if q.receipt_only && q.carriers.iter().any(|posted| posted == url) {
        return None;
    }
    Some(q.retries.get(url).map_or(0, |r| r.next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Relay;
    use rusqlite::Connection;
    use serde_json::json;

    fn vault(dir: &std::path::Path, name: &str, byte: u8) -> Vault {
        Vault::open(dir.join(name), &hex::encode([byte; 32])).unwrap()
    }

    fn pair(a: &Vault, b: &Vault) -> Id {
        let offer = a.request(&json!({"op":"pair_start"})).unwrap();
        let reply = b
            .request(&json!({"op":"pair_reply","code":offer["code"]}))
            .unwrap();
        let confirmation = a
            .request(&json!({"op":"pair_finish","code":reply["code"]}))
            .unwrap();
        b.request(&json!({"op":"pair_confirm","code":confirmation["code"]}))
            .unwrap();
        b.read(|s| Ok(s.profile.id)).unwrap()
    }

    fn advance_retry(vault: &Vault) {
        // Simulate waiting through the bounded retransmission interval without sleeping.
        vault
            .write(|s| {
                for q in s.outbox.values_mut() {
                    for r in q.retries.values_mut() {
                        r.next = 0;
                    }
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn accepted_text_and_receipt_survive_spool_loss_and_restart() {
        let temp = tempfile::tempdir().unwrap();
        let disk = temp.path().join("spool.sqlite");
        let relay = Relay::bind("127.0.0.1:0".parse().unwrap(), Some(disk.clone())).unwrap();
        let origin = format!("http://{}", relay.address());
        std::thread::spawn(move || relay.serve().unwrap());
        let sender = vault(temp.path(), "sender", 1);
        let recipient = vault(temp.path(), "recipient", 2);
        let peer = pair(&sender, &recipient);
        let send = sender.request(&json!({"op":"send", "peer":hex::encode(peer), "text":"test message", "relay": origin})).unwrap();
        assert_eq!(send["carrier_accepted"], 1);
        assert_eq!(send["queued"], 0);
        assert_eq!(sender.read(|s| Ok(s.outbox.len())).unwrap(), 1);
        drop(sender);
        let spool = Connection::open(&disk).unwrap();
        spool.execute("DELETE FROM spool", []).unwrap();
        let sender = vault(temp.path(), "sender", 1);
        advance_retry(&sender);
        let refresh = json!({"op":"sync","relay":origin});
        sender.request(&refresh).unwrap();
        recipient.request(&refresh).unwrap();
        assert_eq!(recipient.read(|s| Ok(s.messages.len())).unwrap(), 1);
        // Lose the reply too, including across a recipient restart.
        drop(recipient);
        spool.execute("DELETE FROM spool", []).unwrap();
        let recipient = vault(temp.path(), "recipient", 2);
        advance_retry(&sender);
        sender.request(&refresh).unwrap();
        recipient.request(&refresh).unwrap();
        sender.request(&refresh).unwrap();
        assert_eq!(recipient.read(|s| Ok(s.messages.len())).unwrap(), 1);
        assert_eq!(
            sender
                .read(|s| Ok((s.messages[0].status.clone(), s.outbox.len())))
                .unwrap(),
            ("acknowledged".into(), 0)
        );
        // Terminal receipts never generate another receipt.
        assert_eq!(recipient.read(|s| Ok(s.outbox.len())).unwrap(), 0);
    }

    #[test]
    fn expiry_and_legacy_migration_preserve_message_identity() {
        let temp = tempfile::tempdir().unwrap();
        let sender = vault(temp.path(), "sender", 1);
        let recipient = vault(temp.path(), "recipient", 2);
        let peer = pair(&sender, &recipient);
        let msg = sender
            .write(|s| {
                let msg = s.send(peer, "recover from legacy status")?;
                s.outbox.clear();
                s.messages[0].status = "carrier_accepted".into();
                s.delivery_version = 0;
                Ok(msg)
            })
            .unwrap();
        drop(sender);
        let sender = vault(temp.path(), "sender", 1);
        assert_eq!(sender.read(|s| Ok(s.outbox.len())).unwrap(), 0);
        let history = sender
            .request(&json!({"op":"messages","peer":hex::encode(peer)}))
            .unwrap();
        assert_eq!(history[0]["id"], msg["id"]);
        assert_eq!(history[0]["status"], "delivery_unknown");
        sender
            .write(|s| {
                s.send(peer, "will expire")?;
                let row = s.outbox.values_mut().next().unwrap();
                row.at = now() - MAIL_TTL - 1;
                s.messages[1].at = row.at;
                Ok(())
            })
            .unwrap();
        let history = sender
            .request(&json!({"op":"messages","peer":hex::encode(peer)}))
            .unwrap();
        assert_eq!(history[1]["status"], "expired");
        assert_eq!(sender.read(|s| Ok(s.outbox.len())).unwrap(), 0);
    }

    #[test]
    fn legacy_seen_text_reconstructs_the_receipt_without_redelivery() {
        let temp = tempfile::tempdir().unwrap();
        let sender = vault(temp.path(), "sender", 1);
        let recipient = vault(temp.path(), "recipient", 2);
        let peer = pair(&sender, &recipient);
        let packet = sender
            .write(|s| {
                s.send(peer, "received before upgrade")?;
                Ok(s.outbox.values().next().unwrap().envelope.clone())
            })
            .unwrap();
        recipient
            .write(|s| {
                s.receive(&packet)?;
                // Earlier releases kept the fingerprint but discarded the accepted receipt.
                s.delivery_receipts.clear();
                s.outbox.clear();
                s.delivery_version = 0;
                Ok(())
            })
            .unwrap();
        drop(recipient);
        let recipient = vault(temp.path(), "recipient", 2);
        recipient
            .write(|s| {
                assert!(s.needs_delivery(&packet.fingerprint()));
                s.receive(&packet)?;
                assert_eq!(s.messages.len(), 1);
                assert_eq!(s.outbox.len(), 1);
                let q = s.outbox.values().next().unwrap();
                assert!(q.receipt_only);
                assert!(matches!(
                    q.envelope.decrypt(&s.peer(&q.envelope.to)?.root)?,
                    Payload::Ack { .. }
                ));
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn mailbox_pairing_recovers_lost_confirm_and_its_receipt() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("spool");
        let relay = Relay::bind("127.0.0.1:0".parse().unwrap(), Some(db.clone())).unwrap();
        let origin = format!("http://{}", relay.address());
        std::thread::spawn(move || relay.serve().unwrap());
        let a = vault(temp.path(), "host", 1);
        let b = vault(temp.path(), "scanner", 2);
        let offer = a.request(&json!({"op":"pair_start","mail":true})).unwrap();
        b.request(&json!({"op":"pair_reply_mail","relay":origin,"code":offer["code"]}))
            .unwrap();
        let refresh = json!({"op":"sync","relay":origin});
        a.request(&refresh).unwrap();
        let spool = Connection::open(&db).unwrap();
        spool.execute("DELETE FROM spool", []).unwrap();
        advance_retry(&a);
        a.request(&refresh).unwrap();
        b.request(&refresh).unwrap();
        assert_eq!(
            b.read(|s| Ok((s.contacts.len(), s.outbox.len()))).unwrap(),
            (1, 0)
        );
        // A has not read the terminal receipt. Repeated confirmation must re-ack
        // even though the scanner already consumed its pending pairing state.
        spool.execute("DELETE FROM spool", []).unwrap();
        advance_retry(&a);
        a.request(&refresh).unwrap();
        b.request(&refresh).unwrap();
        a.request(&refresh).unwrap();
        assert_eq!(
            a.read(|s| Ok((s.contacts.len(), s.outbox.len()))).unwrap(),
            (1, 0)
        );
        assert_eq!(
            b.read(|s| Ok((s.contacts.len(), s.outbox.len()))).unwrap(),
            (1, 0)
        );
    }

    #[test]
    fn revoke_stops_retries_and_preserves_honest_status_across_repair() {
        let temp = tempfile::tempdir().unwrap();
        let a = vault(temp.path(), "a", 1);
        let b = vault(temp.path(), "b", 2);
        let peer = pair(&a, &b);
        let sender = a.read(|s| Ok(s.profile.id)).unwrap();
        let snapshots = a
            .write(|s| {
                let mut snapshots = Vec::new();
                for text in ["local", "in flight", "accepted"] {
                    let result = s.send(peer, text)?;
                    let row = s
                        .outbox
                        .iter()
                        .find(|(_, q)| q.message.as_deref() == result["id"].as_str())
                        .unwrap();
                    snapshots.push((row.0.clone(), row.1.clone()));
                }
                Ok(snapshots)
            })
            .unwrap();
        assert!(a.claim_dispatch(&snapshots[1].0, &snapshots[1].1).unwrap());
        a.write(|s| {
            s.messages[2].status = "carrier_accepted".into();
            s.outbox
                .get_mut(&snapshots[2].0)
                .unwrap()
                .carriers
                .push("http://test".into());
            s.revoke(peer)
        })
        .unwrap();
        for (key, q) in &snapshots {
            assert!(!a.claim_dispatch(key, q).unwrap());
        }
        b.write(|s| s.revoke(sender)).unwrap();
        pair(&a, &b);
        drop(a);
        let a = vault(temp.path(), "a", 1);
        a.read(|s| {
            assert!(s.outbox.is_empty());
            let history: Vec<_> = s.messages.iter().map(|m| m.status.as_str()).collect();
            assert_eq!(
                history,
                ["cancelled", "delivery_unconfirmed", "delivery_unconfirmed"]
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn revoke_introduction_endpoint_cancels_shares_queued_for_intermediaries() {
        let temp = tempfile::tempdir().unwrap();
        let a = vault(temp.path(), "a", 1);
        let b = vault(temp.path(), "b", 2);
        let aid = a.read(|s| Ok(s.profile.id)).unwrap();
        let bid = b.read(|s| Ok(s.profile.id)).unwrap();
        let helpers = [3, 4, 5, 6].map(|i| vault(temp.path(), &format!("route-{i}"), i));
        let ids = helpers.each_ref().map(|r| {
            pair(&a, r);
            pair(&b, r)
        });
        let invitation = b.write(|s| s.intro_invite(aid, ids, "a", None)).unwrap();
        a.write(|s| {
            s.intro_start(invitation["code"].as_str().unwrap(), "b", bid, ids, None)?;
            assert_eq!(s.outbox.len(), 4);
            s.revoke(bid)?;
            assert!(s.outbox.is_empty());
            assert!(s.outgoing.is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn stale_control_is_removed_from_inbox() {
        let temp = tempfile::tempdir().unwrap();
        let sender = vault(temp.path(), "sender", 1);
        let recipient = vault(temp.path(), "recipient", 2);
        let peer = pair(&sender, &recipient);
        let envelope = sender
            .read(|s| {
                Envelope::encrypt(
                    &s.peer(&peer)?.root,
                    s.profile.id,
                    peer,
                    None,
                    &Payload::IntroCommit { session: [1; 16] },
                )
            })
            .unwrap();
        recipient
            .write(|s| {
                s.inbox.insert(envelope.fingerprint(), (now(), envelope));
                Ok(())
            })
            .unwrap();
        assert_eq!(recipient.drain().unwrap(), 0);
        assert_eq!(recipient.read(|s| Ok(s.inbox.len())).unwrap(), 0);
    }
}
