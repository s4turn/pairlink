use super::*;
use crate::model::{Contact, Envelope, Provenance};
use crate::parse_id;

fn pair(a: &mut State, b: &mut State) {
    let root = random().unwrap();
    let (left, right) = (a.profile.clone(), b.profile.clone());
    for (state, contact) in [(a, right), (b, left)] {
        state.contacts.insert(
            hex::encode(contact.id),
            Contact {
                profile: contact,
                root,
                provenance: Provenance::Physical,
            },
        );
    }
}

fn take_question(requester: &State, witness: &mut State, id: Id) -> Question {
    let packet = requester
        .outbox
        .values()
        .map(|q| &q.envelope)
        .find(|m| {
            m.to == witness.profile.id
                && matches!(m.decrypt(&witness.peer(&requester.profile.id).unwrap().root),
            Ok(Payload::VerificationQuery(q)) if q.id == id)
        })
        .unwrap();
    witness.receive(packet).unwrap();
    witness.verification.incoming[&incoming_key(requester.profile.id, id)]
        .question
        .clone()
}

fn reply(
    requester: &mut State,
    witness: &State,
    question: &Question,
    endpoint: Id,
    valid_until: u64,
) -> Result<()> {
    let envelope = Envelope::encrypt(
        &witness.peer(&requester.profile.id)?.root,
        witness.profile.id,
        requester.profile.id,
        None,
        &Payload::VerificationAnswer(Answer {
            question: question.clone(),
            endpoint,
            valid_until,
        }),
    )?;
    requester.receive(&envelope)
}

fn start(requester: &mut State, witnesses: &[Id], policy: &str) -> Id {
    let row = requester
        .start_verification("Banque", "transfers", policy, witnesses)
        .unwrap();
    parse_id(row["id"].as_str().unwrap()).unwrap()
}

#[test]
fn crowd_needs_independent_direct_sources_and_preserves_disagreement() {
    let mut client = State::new().unwrap();
    let mut witnesses: Vec<_> = (0..4).map(|_| State::new().unwrap()).collect();
    for witness in &mut witnesses {
        pair(&mut client, witness);
    }
    let ids: Vec<_> = witnesses.iter().map(|w| w.profile.id).collect();
    assert!(client
        .start_verification("Banque", "transfers", "crowd", &[ids[0], ids[0]])
        .is_err());
    assert!(client
        .start_verification("Banque", "transfers", "crowd", &ids[..1])
        .is_err());
    let session = start(&mut client, &ids[..3], "crowd");
    let question = take_question(&client, &mut witnesses[0], session);
    let endpoint = [9; 16];
    reply(
        &mut client,
        &witnesses[0],
        &question,
        endpoint,
        question.expires,
    )
    .unwrap();
    reply(
        &mut client,
        &witnesses[0],
        &question,
        endpoint,
        question.expires,
    )
    .unwrap();
    assert!(client.verified_endpoint(session, None, None).is_err());
    assert!(reply(
        &mut client,
        &witnesses[3],
        &question,
        endpoint,
        question.expires
    )
    .is_err());
    assert!(reply(
        &mut client,
        &witnesses[1],
        &question,
        ids[1],
        question.expires
    )
    .is_err());
    let mut wrong = question.clone();
    wrong.service = "mortgages".into();
    assert!(reply(&mut client, &witnesses[1], &wrong, endpoint, wrong.expires).is_err());
    reply(
        &mut client,
        &witnesses[1],
        &question,
        endpoint,
        question.expires,
    )
    .unwrap();
    assert_eq!(
        client
            .verified_endpoint(session, Some("transfers"), Some("Banque"))
            .unwrap(),
        endpoint
    );
    assert!(client
        .verified_endpoint(session, Some("mortgages"), None)
        .is_err());
    assert!(client
        .verified_endpoint(session, None, Some("Banque UK"))
        .is_err());
    // A disagreement delivered after initial confirmation invalidates this lookup.
    reply(
        &mut client,
        &witnesses[2],
        &question,
        [8; 16],
        question.expires,
    )
    .unwrap();
    reply(
        &mut client,
        &witnesses[2],
        &question,
        endpoint,
        question.expires,
    )
    .unwrap();
    let restored: State = serde_json::from_slice(&serde_json::to_vec(&client).unwrap()).unwrap();
    assert!(restored.verified_endpoint(session, None, None).is_err());
    assert_eq!(
        restored.verification_list()["outgoing"][0]["status"],
        "conflict"
    );
}

#[test]
fn authority_answers_are_request_scoped_expire_and_cannot_extend_on_replay() {
    let mut client = State::new().unwrap();
    let mut authority = State::new().unwrap();
    pair(&mut client, &mut authority);
    let source = authority.profile.id;
    let session = start(&mut client, &[source], "authority");
    let q = take_question(&client, &mut authority, session);
    let endpoint = [42; 16];
    let requester = client.profile.id;
    assert!(authority
        .answer_question(requester, &q, source, None)
        .is_err());
    assert!(authority
        .answer_question([9; 16], &q, endpoint, None)
        .is_err());
    assert!(authority
        .answer_question(requester, &q, endpoint, Some(now()))
        .is_err());
    let cutoff = now() + 900;
    let mut earlier = q.clone();
    earlier.expires -= 1;
    assert!(authority
        .answer_question(requester, &earlier, endpoint, None)
        .is_err());
    let mut other = q.clone();
    other.service.push('X');
    assert!(authority
        .answer_question(requester, &other, endpoint, None)
        .is_err());
    authority
        .answer_question(requester, &q, endpoint, Some(cutoff))
        .unwrap();
    assert_eq!(authority.verification_list()["incoming"], json!([]));
    let packet = authority
        .outbox
        .values()
        .map(|q| &q.envelope)
        .find(|e| {
            matches!(
                e.decrypt(&authority.peer(&requester).unwrap().root),
                Ok(Payload::VerificationAnswer(_))
            )
        })
        .unwrap();
    client.receive(packet).unwrap();
    client.receive(packet).unwrap();
    reply(&mut client, &authority, &q, endpoint, q.expires).unwrap();
    let result = &client.verification.outgoing[&hex::encode(session)];
    assert_eq!(result.result(cutoff - 1), ("confirmed", Some(endpoint)));
    assert_eq!(result.result(cutoff), ("expired", None));
    assert!(reply(&mut client, &authority, &q, endpoint, now()).is_err());
    // Disagreement from the same issuer is also recorded when only one issuer is selected.
    reply(&mut client, &authority, &q, [43; 16], q.expires).unwrap();
    assert_eq!(
        client.verification_list()["outgoing"][0]["status"],
        "conflict"
    );
    assert!(authority
        .answer_question(requester, &q, [43; 16], None)
        .is_err());
    let second = start(&mut client, &[source], "authority");
    assert_ne!(second, session);
    assert!(client.verified_endpoint(second, None, None).is_err());
}

#[test]
fn old_vaults_start_empty_and_revocation_invalidates_unused_queries_and_votes() {
    let mut client = State::new().unwrap();
    let mut witness = State::new().unwrap();
    let mut other = State::new().unwrap();
    pair(&mut client, &mut witness);
    pair(&mut client, &mut other);
    let source = witness.profile.id;
    let other_id = other.profile.id;
    let check = start(&mut client, &[source, other_id], "crowd");
    take_question(&client, &mut other, check);
    let query = take_question(&client, &mut witness, check);
    reply(&mut client, &witness, &query, [2; 16], query.expires).unwrap();
    client.revoke(source).unwrap();
    assert!(client.verification.outgoing.is_empty());
    assert!(!client.outbox.values().any(|q| matches!(
        q.envelope.decrypt(&client.peer(&other_id).unwrap().root),
        Ok(Payload::VerificationQuery(_))
    )));
    pair(&mut client, &mut witness);
    assert!(reply(&mut client, &witness, &query, [2; 16], query.expires).is_err());
    let mut serialized = serde_json::to_value(&client).unwrap();
    serialized.as_object_mut().unwrap().remove("verification");
    let mut old: State = serde_json::from_value(serialized).unwrap();
    assert_eq!(
        old.verification_list(),
        json!({"outgoing":[],"incoming":[]})
    );
    old.contacts
        .get_mut(&hex::encode(source))
        .unwrap()
        .provenance = Provenance::SingleScan;
    assert!(old
        .start_verification("Banque", "service", "authority", &[source])
        .is_err());
}

#[test]
fn scopes_allow_international_names_and_reject_invisible_formatting() {
    for org in ["Bank für Handel", "株式会社銀行", "بنك المدينة"] {
        validate_verification_scope(org, "online.banking").unwrap();
    }
    for org in [
        " Bank",
        "Bank\nCorp",
        "Bank\u{202e}Corp",
        "Bank\u{2067}Corp",
        "Bank\u{200b}Corp",
        "Bank\u{fe0f}Corp",
    ] {
        assert!(validate_verification_scope(org, "online.banking").is_err());
    }
    assert!(validate_verification_scope("Bank", "online/banking").is_err());
}
