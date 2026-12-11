//! Fresh, recipient-specific identity statements carried in authenticated pairwise mail.
use crate::{
    crypto::{random, Id},
    model::{Payload, State},
    now, valid_service, Result,
};
use icu_properties::{
    props::{DefaultIgnorableCodePoint, GeneralCategory},
    CodePointMapData, CodePointSetData,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const LIFETIME: u64 = 86_400;
const CLOCK_SKEW: u64 = 60;
const MAX_OUTGOING: usize = 64;
const MAX_INCOMING: usize = 128;
const MAX_PER_REQUESTER: usize = 16;

pub fn validate_verification_scope(organization: &str, service: &str) -> Result<()> {
    let ignorable = CodePointSetData::new::<DefaultIgnorableCodePoint>();
    let category = CodePointMapData::<GeneralCategory>::new();
    if organization.is_empty()
        || organization.len() > 96
        || organization.trim() != organization
        || organization.chars().any(|c| {
            c.is_control()
                || (c.is_whitespace() && c != ' ')
                || ignorable.contains(c)
                || matches!(
                    category.get(c),
                    GeneralCategory::Format
                        | GeneralCategory::PrivateUse
                        | GeneralCategory::Unassigned
                )
        })
    {
        return Err(
            "enter an organization of 1 to 96 UTF-8 bytes without hidden characters".into(),
        );
    }
    valid_service(service)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Question {
    pub(crate) id: Id,
    pub(crate) organization: String,
    pub(crate) service: String,
    pub(crate) expires: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Answer {
    question: Question,
    pub(crate) endpoint: Id,
    valid_until: u64,
}

#[derive(Copy, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Policy {
    Crowd,
    Authority,
}

impl Policy {
    fn required(self) -> usize {
        match self {
            Self::Crowd => 2,
            Self::Authority => 1,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Endorsement {
    endpoint: Id,
    valid_until: u64,
}

#[derive(Serialize, Deserialize)]
struct Lookup {
    question: Question,
    policy: Policy,
    // Each entry is selected locally before any responses arrive.
    sources: BTreeMap<String, Option<Endorsement>>,
    conflict: bool,
}

impl Lookup {
    fn result(&self, time: u64) -> (&'static str, Option<Id>) {
        if self.question.expires <= time {
            return ("expired", None);
        }
        if self.conflict {
            return ("conflict", None);
        }
        let live: Vec<_> = self
            .sources
            .values()
            .flatten()
            .filter(|v| v.valid_until > time)
            .collect();
        if live.len() >= self.policy.required() {
            return ("confirmed", Some(live[0].endpoint));
        }
        let unanswered = self.sources.values().filter(|v| v.is_none()).count();
        if live.len() + unanswered < self.policy.required() {
            return ("expired", None);
        }
        ("pending", None)
    }

    fn includes_peer(&self, peer: Id) -> bool {
        self.sources.contains_key(&hex::encode(peer))
            || self.sources.values().flatten().any(|v| v.endpoint == peer)
    }
}

#[derive(Serialize, Deserialize)]
struct Incoming {
    question: Question,
    requester: Id,
    answered: Option<Id>,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Verification {
    outgoing: BTreeMap<String, Lookup>,
    incoming: BTreeMap<String, Incoming>,
}

impl Verification {
    pub(crate) fn expire(&mut self, time: u64) {
        self.incoming.retain(|_, item| item.question.expires > time);
        self.outgoing
            .retain(|_, item| item.question.expires.saturating_add(LIFETIME) > time);
    }

    pub(crate) fn includes_peer(&self, session: Id, peer: Id) -> bool {
        self.outgoing
            .get(&hex::encode(session))
            .is_some_and(|lookup| lookup.includes_peer(peer))
    }

    pub(crate) fn revoke(&mut self, peer: Id) {
        self.incoming.retain(|_, item| item.requester != peer);
        self.outgoing.retain(|_, item| !item.includes_peer(peer));
    }
}

fn incoming_key(requester: Id, session: Id) -> String {
    format!("{}:{}", hex::encode(requester), hex::encode(session))
}

impl State {
    pub(crate) fn requires_verification_reader(&self) -> bool {
        !self.verification.incoming.is_empty()
            || !self.verification.outgoing.is_empty()
            || self
                .incoming
                .values()
                .any(|draft| draft.verification.is_some())
            || self
                .outgoing
                .values()
                .any(|draft| draft.verification.is_some())
            || self
                .outbox
                .values()
                .any(|packet| packet.verification.is_some())
    }

    pub(crate) fn start_verification(
        &mut self,
        organization: &str,
        service: &str,
        policy: &str,
        witnesses: &[Id],
    ) -> Result<Value> {
        let organization = organization.trim();
        validate_verification_scope(organization, service)?;
        let policy = match policy {
            "crowd" if (2..=6).contains(&witnesses.len()) => Policy::Crowd,
            "authority" if witnesses.len() == 1 => Policy::Authority,
            _ => {
                return Err(
                    "select 2 to 6 independent witnesses or one designated authority".into(),
                )
            }
        };
        let mut sources = BTreeMap::new();
        for witness in witnesses {
            self.direct_peer(witness)?;
            if sources.insert(hex::encode(witness), None).is_some() {
                return Err("select each verification source only once".into());
            }
        }
        let time = now();
        if self.verification.outgoing.len() >= MAX_OUTGOING {
            // Expired history may be discarded under space pressure.
            self.verification
                .outgoing
                .retain(|_, entry| entry.question.expires > time);
            if self.verification.outgoing.len() >= MAX_OUTGOING {
                return Err("too many live verification requests".into());
            }
        }
        let question = Question {
            id: random()?,
            organization: organization.into(),
            service: service.into(),
            expires: time + LIFETIME,
        };
        let id = hex::encode(question.id);
        if self.verification.outgoing.contains_key(&id) {
            return Err("verification ID collision; try again".into());
        }
        for witness in witnesses {
            self.queue_to(
                *witness,
                &Payload::VerificationQuery(question.clone()),
                None,
            )?
            .expires = Some(question.expires);
        }
        self.verification.outgoing.insert(
            id.clone(),
            Lookup {
                question,
                policy,
                sources,
                conflict: false,
            },
        );
        Ok(json!({"id": id}))
    }

    pub(crate) fn receive_question(&mut self, requester: Id, question: Question) -> Result<()> {
        self.direct_peer(&requester)?;
        validate_verification_scope(&question.organization, &question.service)?;
        let time = now();
        if question.expires <= time || question.expires > time + LIFETIME + CLOCK_SKEW {
            return Err("verification request is outside its lifetime".into());
        }
        let key = incoming_key(requester, question.id);
        let incoming = &mut self.verification.incoming;
        if let Some(previous) = incoming.get(&key) {
            if previous.question != question {
                return Err("verification ID was already used for a different question".into());
            }
            return Ok(());
        }
        if incoming.len() >= MAX_INCOMING
            || incoming
                .values()
                .filter(|item| item.requester == requester)
                .count()
                >= MAX_PER_REQUESTER
        {
            return Err("verification inbox is full".into());
        }
        incoming.insert(
            key,
            Incoming {
                question,
                requester,
                answered: None,
            },
        );
        Ok(())
    }

    pub(crate) fn answer_question(
        &mut self,
        requester: Id,
        reviewed: &Question,
        endpoint: Id,
        valid_until: Option<u64>,
    ) -> Result<Value> {
        self.direct_peer(&requester)?;
        if endpoint == self.profile.id {
            return Err("a source cannot vouch for its own device".into());
        }
        let key = incoming_key(requester, reviewed.id);
        let item = self
            .verification
            .incoming
            .get(&key)
            .ok_or("no such verification question from this requester")?;
        if &item.question != reviewed {
            return Err(
                "the question changed since review; refresh and check the request again".into(),
            );
        }
        let valid_until = valid_until
            .unwrap_or(item.question.expires)
            .min(item.question.expires);
        if valid_until <= now() {
            return Err("verification question or endorsement has expired".into());
        }
        if let Some(previous) = item.answered {
            if previous != endpoint {
                return Err("this question already has an answer; request a fresh lookup".into());
            }
            return Ok(json!({}));
        }
        let answer = Answer {
            question: item.question.clone(),
            endpoint,
            valid_until,
        };
        self.queue_to(requester, &Payload::VerificationAnswer(answer), None)?
            .expires = Some(valid_until);
        self.verification
            .incoming
            .get_mut(&key)
            .expect("checked above")
            .answered = Some(endpoint);
        Ok(json!({}))
    }

    pub(crate) fn receive_answer(&mut self, from: Id, answer: Answer) -> Result<()> {
        self.direct_peer(&from)?;
        let lookup = self
            .verification
            .outgoing
            .get_mut(&hex::encode(answer.question.id))
            .ok_or("no active verification request")?;
        if answer.question != lookup.question
            || answer.valid_until <= now()
            || answer.valid_until > lookup.question.expires
            || answer.endpoint == from
        {
            return Err(
                "verification answer is stale, self-issued, or for another question".into(),
            );
        }
        let source = hex::encode(from);
        if !lookup.sources.contains_key(&source) {
            return Err("answer came from an unselected source".into());
        }
        // Disagreement is permanent for this challenge, even if an older vote later expires.
        lookup.conflict |= lookup
            .sources
            .values()
            .flatten()
            .any(|v| v.endpoint != answer.endpoint);
        let vote = lookup.sources.get_mut(&source).expect("checked above");
        if let Some(previous) = vote {
            // Replays cannot extend a source's original validity.
            previous.valid_until = previous.valid_until.min(answer.valid_until);
        } else {
            *vote = Some(Endorsement {
                endpoint: answer.endpoint,
                valid_until: answer.valid_until,
            });
        }
        Ok(())
    }

    pub(crate) fn verified_endpoint(
        &self,
        id: Id,
        service: Option<&str>,
        organization: Option<&str>,
    ) -> Result<Id> {
        let lookup = self
            .verification
            .outgoing
            .get(&hex::encode(id))
            .ok_or("verification request unavailable")?;
        if service.is_some_and(|s| s != lookup.question.service)
            || organization.is_some_and(|s| s != lookup.question.organization)
        {
            return Err("verification is for a different service or organization".into());
        }
        lookup.result(now()).1.ok_or_else(|| {
            "verification needs current matching endorsements without a conflict".into()
        })
    }

    pub(crate) fn verification_list(&self) -> Value {
        let time = now();
        let outgoing: Vec<_> = self.verification.outgoing.iter().map(|(id, item)| {
            let (status, endpoint) = item.result(time);
            let witnesses: Vec<_> = item.sources.iter().map(|(id, vote)| {
                let name = self.contacts.get(id).map(|c| &c.profile.name);
                json!({"id":id,"name":name,"endpoint":vote.filter(|v| v.valid_until > time).map(|v| hex::encode(v.endpoint)),
                    "valid_until":vote.map(|v| v.valid_until)})
            }).collect();
            json!({"id":id,"organization":item.question.organization,"service":item.question.service,"policy":item.policy,
                "expires":item.question.expires,"status":status,"endpoint":endpoint.map(hex::encode),"witnesses":witnesses})
        }).collect();
        let incoming: Vec<_> = self.verification.incoming.values()
            .filter(|item| item.answered.is_none() && item.question.expires > time).map(|item| {
                let requester = hex::encode(item.requester);
                let name = self.contacts.get(&requester).map(|c| &c.profile.name);
                json!({"id":hex::encode(item.question.id),"requester":requester,"name":name,"organization":item.question.organization,
                    "service":item.question.service,"expires":item.question.expires})
            }).collect();
        json!({"outgoing":outgoing,"incoming":incoming})
    }
}

#[cfg(test)]
mod tests;
