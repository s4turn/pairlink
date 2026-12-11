use crate::{
    crypto::{derive, hash, open, random, seal, Id, Key},
    Result,
};
use pairlink_introduction::{Packet, Roster};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Profile {
    pub id: Id,
    pub name: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Contact {
    pub profile: Profile,
    pub root: Key,
    pub provenance: Provenance,
}

impl Drop for Contact {
    fn drop(&mut self) {
        self.root.zeroize();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Provenance {
    Physical,
    SingleScan,
    Introduced,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Offer {
    pub session: Id,
    pub from: Profile,
    pub expires: u64,
    pub seed: Key,
    pub mail: bool,
}

impl Drop for Offer {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Reply {
    pub session: Id,
    pub from: Profile,
    pub to: Id,
    pub seed: Key,
    pub tag: Key,
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Confirm {
    pub session: Id,
    pub from: Id,
    pub to: Id,
    pub tag: Key,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PendingPair {
    pub expires: u64,
    pub contact: Contact,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Invitation {
    pub roster: Roster,
    pub expires: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct IncomingIntro {
    pub invitation: Invitation,
    pub name: String,
    pub packets: Vec<Packet>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Forward {
    pub packet: Packet,
    pub expires: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Message {
    pub id: String,
    pub peer: Id,
    pub text: String,
    pub outgoing: bool,
    pub status: String,
    pub at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub(crate) from: Id,
    pub(crate) to: Id,
    pub(crate) bootstrap: Option<Id>,
    pub(crate) data: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Queued {
    pub envelope: Envelope,
    pub message: Option<String>,
    pub at: u64,
    pub carriers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Payload {
    Text { id: Id, text: String },
    Ack { id: Id },
    PairReply(Reply),
    PairConfirm(Confirm),
    Introduce { packet: Packet, expires: u64 },
    Forward { packet: Packet, expires: u64 },
    IntroAck { session: Id },
}

impl Envelope {
    pub fn recipient(&self) -> String {
        hex::encode(self.to)
    }

    pub fn fingerprint(&self) -> String {
        // IDs are fixed-width and ciphertext includes its nonce.
        let mut bytes = Vec::with_capacity(49 + self.data.len());
        bytes.extend_from_slice(&self.from);
        bytes.extend_from_slice(&self.to);
        bytes.push(u8::from(self.bootstrap.is_some()));
        if let Some(session) = self.bootstrap {
            bytes.extend_from_slice(&session);
        }
        bytes.extend_from_slice(&self.data);
        hex::encode(hash(&bytes))
    }

    pub(crate) fn encrypt(
        root: &Key,
        from: Id,
        to: Id,
        bootstrap: Option<Id>,
        payload: &Payload,
    ) -> Result<Self> {
        let header = (from, to, bootstrap);
        let key = derive(root, "mail envelope", &header)?;
        let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(payload)?);
        let data = seal(&key, &serde_json::to_vec(&header)?, &plaintext)?;
        Ok(Self {
            from,
            to,
            bootstrap,
            data,
        })
    }

    pub(crate) fn decrypt(&self, root: &Key) -> Result<Payload> {
        let header = (self.from, self.to, self.bootstrap);
        let key = derive(root, "mail envelope", &header)?;
        let bytes = open(&key, &serde_json::to_vec(&header)?, &self.data)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub profile: Profile,
    pub contacts: BTreeMap<String, Contact>,
    pub offers: BTreeMap<String, Offer>,
    pub pending_pairs: BTreeMap<String, PendingPair>,
    pub incoming: BTreeMap<String, IncomingIntro>,
    pub outgoing: BTreeMap<String, PendingPair>,
    pub forwards: BTreeMap<String, Forward>,
    pub grants: BTreeMap<String, Vec<String>>,
    pub messages: Vec<Message>,
    pub outbox: BTreeMap<String, Queued>,
    pub seen: BTreeMap<String, u64>,
    pub cursors: BTreeMap<String, (String, i64)>,
    pub inbox: BTreeMap<String, (u64, Envelope)>,
}

impl State {
    pub fn new() -> Result<Self> {
        Ok(Self {
            profile: Profile {
                id: random()?,
                name: "This device".into(),
            },
            contacts: BTreeMap::new(),
            offers: BTreeMap::new(),
            pending_pairs: BTreeMap::new(),
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            forwards: BTreeMap::new(),
            grants: BTreeMap::new(),
            messages: vec![],
            outbox: BTreeMap::new(),
            seen: BTreeMap::new(),
            cursors: BTreeMap::new(),
            inbox: BTreeMap::new(),
        })
    }
}
