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
    #[serde(rename = "introduced")]
    LegacyIntroduced,
    #[serde(rename = "introduced_v2")]
    Introduced,
}

impl Provenance {
    pub fn display(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::SingleScan => "single_scan",
            Self::LegacyIntroduced => "legacy_introduced",
            Self::Introduced => "introduced",
        }
    }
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
    #[serde(default)]
    pub reply_code: Option<String>,
    pub expires: u64,
    pub contact: Contact,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct OutgoingIntro {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Id>,
    #[serde(default)]
    pub routes: [Id; 4],
    pub expires: u64,
    pub contact: Contact,
    #[serde(default)]
    pub version: u8,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct SavedConfirmation {
    pub expires: u64,
    pub code: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Invitation {
    #[serde(default)]
    pub version: u8,
    pub roster: Roster,
    pub expires: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct IncomingIntro {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Id>,
    pub invitation: Invitation,
    pub name: String,
    pub packets: Vec<Packet>,
    #[serde(default)]
    pub candidate: Option<Key>,
}

impl Drop for IncomingIntro {
    fn drop(&mut self) {
        self.candidate.zeroize();
    }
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
    // Stored only in the encrypted local vault. The carrier writes a separate sealed format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mail_route: Option<crate::mailbox::MailRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) prepared: Option<crate::mailbox::PreparedMail>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Queued {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Id>,
    pub envelope: Envelope,
    pub message: Option<String>,
    pub at: u64,
    pub carriers: Vec<String>,
    #[serde(default)]
    pub retries: BTreeMap<String, Retry>,
    #[serde(default)]
    pub receipt_only: bool,
    #[serde(default)]
    pub dispatched: bool,
    #[serde(default)]
    pub expires: Option<u64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Retry {
    pub attempts: u8,
    pub next: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Payload {
    Text { id: Id, text: String },
    Ack { id: Id },
    Receipt { packet: String },
    PairReply(Reply),
    PairConfirm(Confirm),
    Introduce { packet: Packet, expires: u64 },
    Forward { packet: Packet, expires: u64 },
    IntroAck { session: Id },
    IntroCommit { session: Id },
    VerificationQuery(crate::verification::Question),
    VerificationAnswer(crate::verification::Answer),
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
        let mut envelope = Self {
            from,
            to,
            bootstrap,
            data,
            mail_route: Some(crate::mailbox::MailRoute::derive(root, to, bootstrap)?),
            prepared: None,
        };
        envelope.prepare_mail(crate::now() / crate::protocol::MAIL_TTL)?;
        Ok(envelope)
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
    #[serde(default)]
    pub identity_version: u8,
    pub contacts: BTreeMap<String, Contact>,
    pub offers: BTreeMap<String, Offer>,
    pub pending_pairs: BTreeMap<String, PendingPair>,
    #[serde(default)]
    pub confirmations: BTreeMap<String, SavedConfirmation>,
    pub incoming: BTreeMap<String, IncomingIntro>,
    pub outgoing: BTreeMap<String, OutgoingIntro>,
    pub forwards: BTreeMap<String, Forward>,
    #[serde(default)]
    pub verification: crate::verification::Verification,
    pub grants: BTreeMap<String, Vec<String>>,
    pub messages: Vec<Message>,
    pub outbox: BTreeMap<String, Queued>,
    #[serde(default)]
    pub delivery_version: u8,
    #[serde(default)]
    pub delivery_receipts: BTreeMap<String, (u64, Envelope)>,
    #[serde(default)]
    pub legacy_seen: std::collections::BTreeSet<String>,
    pub seen: BTreeMap<String, u64>,
    #[serde(default)]
    pub poll_offsets: BTreeMap<String, String>,
    pub cursors: BTreeMap<String, (String, i64)>,
    #[serde(default)]
    pub waiting_inbox: std::collections::BTreeSet<String>,
    pub inbox: BTreeMap<String, (u64, Envelope)>,
}

impl State {
    pub fn new() -> Result<Self> {
        Ok(Self {
            profile: Profile {
                id: random()?,
                name: "This device".into(),
            },
            identity_version: 2,
            contacts: BTreeMap::new(),
            offers: BTreeMap::new(),
            pending_pairs: BTreeMap::new(),
            confirmations: BTreeMap::new(),
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            forwards: BTreeMap::new(),
            grants: BTreeMap::new(),
            verification: Default::default(),
            messages: vec![],
            outbox: BTreeMap::new(),
            delivery_version: 2,
            delivery_receipts: BTreeMap::new(),
            legacy_seen: Default::default(),
            seen: BTreeMap::new(),
            cursors: BTreeMap::new(),
            poll_offsets: BTreeMap::new(),
            waiting_inbox: Default::default(),
            inbox: BTreeMap::new(),
        })
    }
}
