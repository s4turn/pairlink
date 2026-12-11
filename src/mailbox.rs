use crate::{
    carriers,
    crypto::{derive, hash, open, seal, Id, Key},
    model::{Envelope, Queued, State},
    now,
    protocol::MAIL_TTL,
    relay::Carrier,
    Result, Vault,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use zeroize::ZeroizeOnDrop;

const MAX_POLLS: usize = 96;
const SYNC_BUDGET: Duration = Duration::from_secs(12);

/// A vault-only capability derived from an existing edge or private bootstrap seed.
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub(crate) struct MailRoute(Key);

impl MailRoute {
    pub fn derive(root: &Key, to: Id, bootstrap: Option<Id>) -> Result<Self> {
        Ok(Self(derive(
            root,
            "v2 directional mailbox",
            &(to, bootstrap),
        )?))
    }

    pub fn slot(&self, epoch: u64) -> Result<Slot> {
        let read = derive(&self.0, "v2 mailbox read", &epoch)?;
        Ok(Slot {
            address: hex::encode(hash(&read)),
            read,
            seal: derive(&self.0, "v2 mailbox wrapping key", &epoch)?,
        })
    }
}

#[derive(ZeroizeOnDrop)]
pub(crate) struct Slot {
    pub address: String,
    pub read: Key,
    seal: Key,
}

impl Slot {
    pub fn pack(&self, envelope: &Envelope) -> Result<Vec<u8>> {
        // Explicit wire layout excludes the vault-only routing capability.
        let mut inner = Vec::with_capacity(49 + envelope.data.len());
        inner.extend_from_slice(&envelope.from);
        inner.extend_from_slice(&envelope.to);
        inner.push(u8::from(envelope.bootstrap.is_some()));
        if let Some(session) = envelope.bootstrap {
            inner.extend_from_slice(&session);
        }
        inner.extend_from_slice(&envelope.data);
        seal(&self.seal, self.address.as_bytes(), &inner)
    }

    pub fn unpack(&self, body: &[u8]) -> Result<Envelope> {
        let inner = open(&self.seal, self.address.as_bytes(), body)?;
        if inner.len() < 33 {
            return Err("incomplete mailbox envelope".into());
        }
        let from = inner[..16].try_into()?;
        let to = inner[16..32].try_into()?;
        let (bootstrap, offset) = match inner[32] {
            0 => (None, 33),
            1 if inner.len() >= 49 => (Some(inner[33..49].try_into()?), 49),
            _ => return Err("invalid mailbox envelope".into()),
        };
        let data = inner[offset..].to_vec();
        if data.len() < 40 {
            return Err("incomplete ciphertext".into());
        }
        Ok(Envelope {
            from,
            to,
            bootstrap,
            data,
            mail_route: None,
            prepared: None,
        })
    }
}

/// Keep the original randomized wire bytes durable across retries and restarts.
/// Base64 keeps the cached ciphertext compact in the JSON-serialized vault.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PreparedMail {
    epoch: u64,
    pub address: String,
    pub body: String,
}

impl Envelope {
    pub(crate) fn prepare_mail(&mut self, epoch: u64) -> Result<()> {
        if self
            .prepared
            .as_ref()
            .is_some_and(|mail| mail.epoch == epoch)
        {
            return Ok(());
        }
        if let Some(route) = &self.mail_route {
            let slot = route.slot(epoch)?;
            self.prepared = Some(PreparedMail {
                epoch,
                address: slot.address.clone(),
                body: URL_SAFE_NO_PAD.encode(slot.pack(self)?),
            });
        }
        Ok(())
    }
}

impl State {
    pub(crate) fn routed_outbox(&mut self) -> Result<BTreeMap<String, Queued>> {
        let epoch = now() / MAIL_TTL;
        let mut refreshed_receipts = BTreeMap::new();
        for (id, entry) in &mut self.outbox {
            let e = &mut entry.envelope;
            if e.prepared.as_ref().is_some_and(|mail| mail.epoch == epoch) {
                continue;
            }
            if e.mail_route.is_none() && e.bootstrap.is_none() {
                if let Some(peer) = self.contacts.get(&hex::encode(e.to)) {
                    if peer.provenance != crate::model::Provenance::LegacyIntroduced {
                        e.mail_route = Some(MailRoute::derive(&peer.root, e.to, None)?);
                    }
                }
            }
            e.prepare_mail(epoch)?;
            if entry.receipt_only {
                refreshed_receipts.insert(id.clone(), e.prepared.clone());
            }
        }
        if !refreshed_receipts.is_empty() {
            for (_, receipt) in self.delivery_receipts.values_mut() {
                if let Some(prepared) = refreshed_receipts.get(&receipt.fingerprint()) {
                    receipt.prepared = prepared.clone();
                }
            }
        }
        Ok(self.outbox.clone())
    }

    fn inbound_slots(&self, time: u64) -> Result<BTreeMap<String, Slot>> {
        let epoch = time / MAIL_TTL;
        let mut epochs = vec![epoch];
        if epoch > 0 {
            epochs.push(epoch - 1);
        }
        // Honor modest endpoint clock skew at a bucket boundary.
        if MAIL_TTL - time % MAIL_TTL <= 60 {
            epochs.push(epoch + 1);
        }
        let mut slots = BTreeMap::new();
        let mut add = |root: &Key, session| -> Result<()> {
            let route = MailRoute::derive(root, self.profile.id, session)?;
            for epoch in &epochs {
                let slot = route.slot(*epoch)?;
                slots.insert(slot.address.clone(), slot);
            }
            Ok(())
        };
        for peer in self
            .contacts
            .values()
            .filter(|p| p.provenance != crate::model::Provenance::LegacyIntroduced)
        {
            add(&peer.root, None)?;
        }
        for root in self
            .pending_pairs
            .values()
            .map(|p| &p.contact.root)
            .chain(self.outgoing.values().map(|p| &p.contact.root))
        {
            add(root, None)?;
        }
        for pending in self.incoming.values() {
            if let Some(root) = &pending.candidate {
                add(root, None)?;
            }
        }
        for offer in self.offers.values().filter(|o| o.mail && o.expires >= time) {
            add(&offer.seed, Some(offer.session))?;
        }
        Ok(slots)
    }
}

impl Vault {
    pub(crate) fn sync(&self, origin: &str) -> Result<Value> {
        let carriers = carriers(origin)?;
        let (_, mut queued) = self.flush(&carriers)?;
        let mut received = self.drain()?;
        let (to, slots) = self.read(|s| Ok((s.profile.id, s.inbound_slots(now())?)))?;
        let mut errors = 0;
        for carrier in &carriers {
            let reachable = self.poll_carrier(carrier, to, &slots)?;
            if !reachable {
                errors += 1;
            }
            received += self.drain()?;
        }
        if received > 0 {
            queued = self.flush(&carriers)?.1;
        }
        if received == 0 && errors == carriers.len() {
            return Err(
                "could not reach any configured v2 mailbox; queued packets are kept".into(),
            );
        }
        Ok(json!({"received":received, "queued":queued, "unavailable_carriers":errors}))
    }

    fn poll_carrier(
        &self,
        carrier: &Carrier,
        to: Id,
        slots: &BTreeMap<String, Slot>,
    ) -> Result<bool> {
        if slots.is_empty() {
            return Ok(carrier.ping().is_ok());
        }
        let prefix = format!("{}|", carrier.url);
        let (offset, cursors) = self.read(|s| {
            Ok((
                s.poll_offsets
                    .get(&carrier.url)
                    .cloned()
                    .unwrap_or_default(),
                s.cursors.clone(),
            ))
        })?;
        let past_offset = slots.range((
            std::ops::Bound::Excluded(offset.clone()),
            std::ops::Bound::Unbounded,
        ));
        let through_offset = slots.range(..=offset);
        let deadline = Instant::now() + SYNC_BUDGET;
        let mut pages = vec![];
        let mut last_visited = None;
        let mut reachable = false;
        let mut entries = 0;
        for (address, slot) in past_offset.chain(through_offset).take(MAX_POLLS) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || entries >= crate::MAX_INBOX / 2 {
                break;
            }
            let key = format!("{prefix}{address}");
            let cursor = cursors.get(&key).cloned().unwrap_or_default();
            last_visited = Some(address.clone());
            let page = match carrier.fetch(slot, cursor.1, &cursor.0, remaining) {
                Ok(page) => page,
                Err(_) => continue,
            };
            reachable = true;
            if let Some(last) = page.last {
                entries += page.entries.len();
                pages.push((key, cursor, page, last));
            }
        }
        if let Some(address) = last_visited {
            self.write(|s| {
                s.poll_offsets.insert(carrier.url.clone(), address);
                // Drop the obsolete v1 cursor and any expired slots present in the
                // original snapshot. A concurrent sync may have added a new route.
                s.cursors.remove(&carrier.url);
                s.cursors.retain(|k, _| {
                    !cursors.contains_key(k)
                        || k.strip_prefix(&prefix)
                            .is_none_or(|a| slots.contains_key(a))
                });
                for (key, prior, page, last) in pages {
                    if s.cursors.get(&key).cloned().unwrap_or_default() != prior {
                        continue;
                    }
                    for envelope in page.entries {
                        if envelope.to != to {
                            continue;
                        }
                        let fingerprint = envelope.fingerprint();
                        if s.needs_delivery(&fingerprint) {
                            s.inbox
                                .entry(fingerprint)
                                .or_insert_with(|| (now(), envelope));
                        }
                    }
                    s.cursors.insert(key, (page.generation, last));
                }
                Ok(())
            })?;
        }
        Ok(reachable)
    }
}
