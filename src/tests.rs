use super::*;
use crate::model::Payload;
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};

struct TestEnvironment {
    dir: tempfile::TempDir,
    relay: String,
}

impl TestEnvironment {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let origin = format!("http://{}", relay.address());
        std::thread::spawn(move || relay.serve().unwrap());
        Self { dir, relay: origin }
    }

    fn vault(&self, name: &str, key: u8) -> Vault {
        let vault = Vault::open(
            self.dir.path().join(format!("{name}.sqlite")),
            &hex::encode([key; 32]),
        )
        .unwrap();
        ask(&vault, json!({"op":"profile_set","name":name}));
        vault
    }

    fn sync(&self, v: &Vault) -> Value {
        ask(v, json!({"op":"sync","relay":self.relay}))
    }
}

fn ask(v: &Vault, request: Value) -> Value {
    v.request(&request)
        .unwrap_or_else(|e| panic!("{}: {e}", request["op"]))
}

fn id(v: &Vault) -> String {
    ask(v, json!({"op":"profile"}))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn pair(initiator: &Vault, responder: &Vault) {
    let offer = ask(initiator, json!({"op":"pair_start"}));
    let response = ask(responder, json!({"op":"pair_reply","code":offer["code"]}));
    let confirmation = ask(
        initiator,
        json!({"op":"pair_finish","code":response["code"]}),
    );
    ask(
        responder,
        json!({"op":"pair_confirm","code":confirmation["code"]}),
    );
    assert!(responder
        .request(&json!({"op":"pair_confirm","code":confirmation["code"]}))
        .is_err());
}

#[test]
fn pair_send_restart_receive_and_acknowledge_once() {
    let env = TestEnvironment::new();
    let a = env.vault("First", 1);
    let b = env.vault("Second", 2);
    pair(&a, &b);
    let b_id = id(&b);
    drop(b);
    let sent = ask(
        &a,
        json!({"op":"send","peer":b_id,"text":"private offline message","relay":env.relay}),
    );
    assert!(sent["id"].is_string());
    let b_path = env.dir.path().join("Second.sqlite");
    assert!(Vault::open(&b_path, &hex::encode([6u8; 32])).is_err());
    let b = Vault::open(&b_path, &hex::encode([2u8; 32])).unwrap();
    env.sync(&b);
    env.sync(&b);
    env.sync(&a);
    let inbox = ask(&b, json!({"op":"messages","peer":id(&a)}));
    assert_eq!(inbox.as_array().unwrap().len(), 1);
    assert_eq!(inbox[0]["text"], "private offline message");
    let history = ask(&a, json!({"op":"messages","peer":b_id}));
    assert_eq!(history[0]["status"], "acknowledged");
    let disk = std::fs::read(b_path).unwrap();
    assert!(!disk.windows(23).any(|w| w == b"private offline message"));
}

#[test]
fn optional_private_scan_has_its_own_mode_and_origin() {
    let env = TestEnvironment::new();
    let a = env.vault("Computer", 1);
    let b = env.vault("Phone", 2);
    let two_way = ask(&a, json!({"op":"pair_start"}));
    assert!(b
        .request(&json!({"op":"pair_reply_mail","code":two_way["code"],"relay":env.relay}))
        .is_err());
    let one_scan = ask(&a, json!({"op":"pair_start","mail":true}));
    assert!(b
        .request(&json!({"op":"pair_reply","code":one_scan["code"]}))
        .is_err());
    ask(
        &b,
        json!({"op":"pair_reply_mail","code":one_scan["code"],"relay":env.relay}),
    );
    env.sync(&a);
    env.sync(&b);
    assert_eq!(
        ask(&a, json!({"op":"contacts"}))[0]["provenance"],
        "single_scan"
    );
    assert_eq!(
        ask(&b, json!({"op":"contacts"}))[0]["provenance"],
        "single_scan"
    );
}

#[test]
fn introduction_converges_with_a_forged_packet_and_an_offline_introducer() {
    let env = TestEnvironment::new();
    let a = env.vault("Sender", 1);
    let b = env.vault("Recipient", 2);
    let t = [
        env.vault("Introducer A", 3),
        env.vault("Introducer B", 4),
        env.vault("Introducer C", 5),
        env.vault("Introducer D", 6),
    ];
    for bridge in &t {
        pair(&a, bridge);
        pair(&b, bridge);
    }
    let routes = t.iter().map(id).collect::<Vec<_>>();
    let invite = ask(
        &b,
        json!({"op":"intro_invite","sender":id(&a),"routes":routes,"name":"Sender"}),
    );
    ask(
        &a,
        json!({"op":"intro_start","code":invite["code"],"name":"Recipient","recipient":id(&b),"routes":routes,"relay":env.relay}),
    );
    env.sync(&t[0]);
    t[0].write(|s| {
        let (_, job) = s.forwards.iter().next().unwrap();
        let expires = job.expires;
        let mut packet_json = serde_json::to_value(&job.packet)?;
        let shares = packet_json["share"].as_array_mut().unwrap();
        shares[0] = json!(shares[0].as_u64().unwrap() ^ 1);
        let packet = serde_json::from_value(packet_json)?;
        let to = parse_id(&id(&b))?;
        let envelope = model::Envelope::encrypt(
            &s.peer(&to)?.root,
            s.profile.id,
            to,
            None,
            &Payload::Forward { packet, expires },
        )?;
        Carrier::new(&env.relay)?.post(&envelope)
    })
    .unwrap();
    env.sync(&b);
    assert!(b.read(|s| s.peer(&parse_id(&id(&a))?).map(|_| ())).is_err());
    for bridge in &t[1..=2] {
        env.sync(bridge);
        let inbox = ask(bridge, json!({"op":"introductions"}));
        ask(
            bridge,
            json!({"op":"intro_forward","session":inbox[0]["session"],"relay":env.relay}),
        );
        env.sync(&b);
    }
    // Threshold reconstruction before the sender's final commitment is provisional.
    assert_eq!(
        ask(&b, json!({"op":"contacts"})).as_array().unwrap().len(),
        4
    );
    // The sender acted within the invitation window. Its final commitment
    // can be picked up after the invitation deadline during mailbox retention.
    b.write(|s| {
        let incoming = s.incoming.values_mut().next().unwrap();
        assert!(incoming.candidate.is_some());
        incoming.invitation.expires = now() - 1;
        Ok(())
    })
    .unwrap();
    env.sync(&a);
    env.sync(&b);
    assert_eq!(
        ask(&a, json!({"op":"contacts"})).as_array().unwrap().len(),
        5
    );
    let a_key = a.read(|s| Ok(s.peer(&parse_id(&id(&b))?)?.root)).unwrap();
    let b_key = b.read(|s| Ok(s.peer(&parse_id(&id(&a))?)?.root)).unwrap();
    assert!(a_key == b_key);
    // This fourth honest route comes back only after both endpoints have committed.
    env.sync(&t[3]);
    let late = ask(&t[3], json!({"op":"introductions"}));
    ask(
        &t[3],
        json!({"op":"intro_forward","session":late[0]["session"],"relay":env.relay}),
    );
    env.sync(&b);
    let late_route = parse_id(&id(&t[3])).unwrap();
    assert!(b
        .read(|s| Ok(s.inbox.values().all(|(_, e)| e.from != late_route)))
        .unwrap());
    ask(
        &a,
        json!({"op":"send","peer":id(&b),"text":"introduced contact","relay":env.relay}),
    );
    env.sync(&b);
    assert_eq!(
        ask(&b, json!({"op":"messages","peer":id(&a)}))[0]["text"],
        "introduced contact"
    );
}

#[test]
fn paired_service_uses_authorized_credential_and_observes_revocation() {
    let env = TestEnvironment::new();
    let client = env.vault("Client", 1);
    let server = env.vault("Server", 2);
    pair(&client, &server);
    let authority = env.vault("Local registry", 3);
    pair(&client, &authority);
    let lookup = ask(
        &client,
        json!({"op":"verify_start", "organization":"Test Bank (US)",
        "service":"internal", "policy":"authority", "witnesses":[id(&authority)], "relay":env.relay}),
    );
    env.sync(&authority);
    let question = &ask(&authority, json!({"op":"verify_list"}))["incoming"][0];
    ask(
        &authority,
        json!({"op":"verify_answer","requester":id(&client),"id":lookup["id"],
        "organization": question["organization"], "service":question["service"], "expires":question["expires"],
        "endpoint":id(&server),"relay":env.relay}),
    );
    env.sync(&client);
    ask(
        &server,
        json!({"op":"service_grant","peer":id(&client),"service":"internal"}),
    );
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = backend.local_addr().unwrap();
    std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = backend.accept().unwrap();
            let mut request = vec![];
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /health HTTP/1.1"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });
    let host = |credentials: Vec<Credential>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let thread = std::thread::spawn(move || {
            let gateway = pairlink_transport::Gateway::new();
            for credential in credentials {
                gateway.enroll(credential).unwrap();
            }
            let (stream, _): (TcpStream, _) = listener.accept().unwrap();
            gateway.forward(stream, backend_addr)
        });
        (addr, thread)
    };
    let (address, worker) = host(server.service_credentials("internal").unwrap());
    let response = ask(
        &client,
        json!({"op":"service_get","peer":id(&server),"service":"internal","address":address,"path":"/health",
            "organization":"Test Bank (US)","verification":lookup["id"]}),
    );
    assert_eq!(response["status"], 200);
    assert_eq!(response["body"], "ok");
    worker.join().unwrap().unwrap();

    for (peer, organization, service) in [
        (id(&server), "Test Bank (CA)", "internal"),
        (id(&server), "Test Bank (US)", "other-service"),
        (id(&authority), "Test Bank (US)", "internal"),
    ] {
        let req = json!({"op":"service_get","peer":peer,"service":service,"organization":organization,
            "verification":lookup["id"], "address":"127.0.0.1:0","path":"/"});
        assert!(client
            .request(&req)
            .unwrap_err()
            .to_string()
            .contains("verification"));
    }

    let (remote, bridged_connection) = host(server.service_credentials("internal").unwrap());
    let bridge_client = Vault::open(
        env.dir.path().join("Client.sqlite"),
        &hex::encode([1u8; 32]),
    )
    .unwrap();
    let token = hex::encode([7u8; 32]);
    let bridge = Bridge::bind(
        bridge_client,
        "127.0.0.1:0".parse().unwrap(),
        token.as_bytes(),
    )
    .unwrap();
    let url = format!("http://{}/health", bridge.address());
    let server_id = id(&server);
    std::thread::spawn(move || bridge.serve(&server_id, "internal", &remote).unwrap());
    let agent = ureq::AgentBuilder::new().try_proxy_from_env(false).build();
    assert!(matches!(
        agent.get(&url).call(),
        Err(ureq::Error::Status(401, _))
    ));
    let response = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(response.into_string().unwrap(), "ok");
    bridged_connection.join().unwrap().unwrap();

    ask(
        &server,
        json!({"op":"service_revoke","peer":id(&client),"service":"internal"}),
    );
    let (address, worker) = host(server.service_credentials("internal").unwrap());
    assert!(client.request(&json!({"op":"service_get","peer":id(&server),"service":"internal","address":address,"path":"/health"})).is_err());
    assert!(worker.join().unwrap().is_err());
}

#[test]
fn an_older_vault_writer_cannot_discard_in_progress_identity_checks() {
    let env = TestEnvironment::new();
    let client = env.vault("Client", 1);
    let authority = env.vault("Authority", 2);
    pair(&client, &authority);
    let legacy_reader = || -> Result<State> {
        let blob: Vec<u8> = client.connection()?.query_row(
            "SELECT data FROM vault WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        Ok(serde_json::from_slice(&open(
            &client.key,
            VAULT_LABEL,
            &blob,
        )?)?)
    };
    assert!(legacy_reader().is_ok());
    let lookup = ask(
        &client,
        json!({"op":"verify_start","organization":"Test Bank (US)","service":"retail",
        "policy":"authority","witnesses":[id(&authority)],"relay":env.relay}),
    );
    assert!(legacy_reader().is_err());
    let reopened = Vault::open(&client.file, &hex::encode([1; 32])).unwrap();
    assert_eq!(
        ask(&reopened, json!({"op":"verify_list"}))["outgoing"][0]["id"],
        lookup["id"]
    );
}

#[test]
fn late_witness_disagreement_cancels_a_guarded_introduction() {
    let env = TestEnvironment::new();
    let client = env.vault("Client", 1);
    let bank = env.vault("Bank", 2);
    let routes = [
        env.vault("One", 3),
        env.vault("Two", 4),
        env.vault("Three", 5),
        env.vault("Four", 6),
    ];
    for route in &routes {
        pair(&client, route);
        pair(&bank, route);
    }
    let ids: Vec<_> = routes.iter().map(id).collect();
    let lookup = ask(
        &client,
        json!({"op":"verify_start","organization":"Test Bank (US)",
        "service":"retail","policy":"crowd","witnesses":ids[..3],"relay":env.relay}),
    );
    let client_id = id(&client);
    let bank_id = id(&bank);
    let answer = |witness: &Vault, endpoint: &str| {
        env.sync(witness);
        let question = &ask(witness, json!({"op":"verify_list"}))["incoming"][0];
        ask(
            witness,
            json!({"op":"verify_answer","id":lookup["id"],"requester":client_id,
            "organization":question["organization"], "service":question["service"], "expires":question["expires"],
            "endpoint":endpoint,"relay":env.relay}),
        );
        env.sync(&client);
    };
    answer(&routes[0], &bank_id);
    let invitation = ask(
        &bank,
        json!({"op":"intro_invite","sender":client_id,"name":"Client","routes":ids}),
    );
    let mut request = json!({"op":"intro_preview","code":invitation["code"],"verification":lookup["id"],
        "organization":"Test Bank (US)","service":"retail","recipient":bank_id});
    assert!(client.request(&request).is_err());
    answer(&routes[1], &bank_id);
    ask(
        &client,
        json!({"op":"intro_invite","sender":bank_id, "name":"Bank","routes":ids,
        "organization":"Test Bank (US)","service":"retail","verification":lookup["id"]}),
    );
    let manual_preview =
        json!({"op":"intro_preview","code":invitation["code"],"recipient":bank_id});
    assert!(client
        .request(&manual_preview)
        .unwrap_err()
        .to_string()
        .contains("different identity check"));
    assert_eq!(ask(&client, request.clone())["recipient"], bank_id);
    request["op"] = json!("intro_start");
    request["name"] = json!("Bank");
    request["routes"] = json!(ids);
    request["relay"] = json!(env.relay);
    ask(&client, request.clone());
    answer(&routes[2], &hex::encode([12; 16]));
    assert_eq!(
        ask(&client, json!({"op":"verify_list"}))["outgoing"][0]["status"],
        "conflict"
    );
    assert!(client.request(&request).is_err());

    // The mailbox may already hold all four shares. Completing the bank's half
    // must not install a contact on the client after it observed the disagreement.
    for route in &routes[..2] {
        env.sync(route);
        let forwards = ask(route, json!({"op":"introductions"}));
        ask(
            route,
            json!({"op":"intro_forward","session":forwards[0]["session"],"relay":env.relay}),
        );
    }
    env.sync(&bank);
    env.sync(&client);
    assert!(!ask(&client, json!({"op":"contacts"}))
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == bank_id));
    client
        .read(|s| {
            assert!(s.outgoing.is_empty());
            assert!(s.outbox.values().all(|q| q.verification.is_none()));
            Ok(())
        })
        .unwrap();
}

#[test]
fn physical_confirmation_can_be_resumed_after_restart() {
    let env = TestEnvironment::new();
    let a = env.vault("A", 1);
    let b = env.vault("B", 2);
    let peer = id(&b);
    let offer = ask(&a, json!({"op":"pair_start"}));
    let reply = ask(&b, json!({"op":"pair_reply", "code":offer["code"]}));
    let final_qr = ask(&a, json!({"op":"pair_finish","code":reply["code"]}));
    drop(a);
    let a = env.vault("A", 1);
    let resumable = ask(&a, json!({"op":"pair_resumable"}));
    assert_eq!(resumable[0]["peer"], peer);
    let resumed = ask(&a, json!({"op":"pair_resume","peer":peer}));
    assert_eq!(final_qr["code"], resumed["code"]);
    ask(&b, json!({"op":"pair_confirm","code":resumed["code"]}));
    ask(&a, json!({"op":"revoke","peer":peer}));
    assert!(ask(&a, json!({"op":"pair_resumable"}))
        .as_array()
        .unwrap()
        .is_empty());
    assert!(a.request(&json!({"op":"pair_resume","peer":peer})).is_err());
}

#[test]
fn crossed_introductions_bind_approved_contacts_and_choose_one_key_after_restart() {
    for preferred_sender_first in [false, true] {
        let env = TestEnvironment::new();
        let a = env.vault("Alice", 1);
        let b = env.vault("Bob", 2);
        let helpers =
            std::array::from_fn::<_, 4, _>(|i| env.vault(&format!("Friend {i}"), 10 + i as u8));
        for helper in &helpers {
            pair(&a, helper);
            pair(&b, helper);
        }
        let helper_ids = helpers.each_ref().map(id);
        let a_id = id(&a);
        let b_id = id(&b);
        let a_invite_request =
            json!({"op":"intro_invite","sender":b_id,"routes":helper_ids,"name":"Bob"});
        let a_invite = ask(&a, a_invite_request.clone());
        // Reopening the same invitation cannot start a competing same-direction session.
        assert_eq!(ask(&a, a_invite_request)["code"], a_invite["code"]);
        let b_invite = ask(
            &b,
            json!({"op":"intro_invite","sender":a_id,"routes":helper_ids,"name":"Alice"}),
        );
        let start_a = json!({"op":"intro_start","code":b_invite["code"],"recipient":b_id,"routes":helper_ids,"name":"Bob","relay":env.relay});
        let preview = ask(
            &a,
            json!({"op":"intro_preview","code":b_invite["code"],"recipient":b_id}),
        );
        assert_eq!(preview["routes"][0]["id"], helper_ids[0]);
        let mut wrong = start_a.clone();
        wrong["recipient"] = json!(helper_ids[0]);
        assert!(a.request(&wrong).is_err());
        let mut wrong = start_a.clone();
        wrong["routes"][0] = json!(helper_ids[1]);
        assert!(a.request(&wrong).is_err());
        assert!(ask(&a, json!({"op":"introductions"}))
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["status"] == "waiting"));
        ask(&a, start_a.clone());
        assert!(a.request(&start_a).is_err());
        ask(
            &b,
            json!({"op":"intro_start","code":a_invite["code"],"recipient":a_id,"routes":helper_ids,"name":"Alice","relay":env.relay}),
        );
        for helper in &helpers {
            env.sync(helper);
            for task in ask(helper, json!({"op":"introductions"}))
                .as_array()
                .unwrap()
            {
                ask(
                    helper,
                    json!({"op":"intro_forward","session":task["session"],"relay":env.relay}),
                );
            }
        }
        let a_first = (a_id < b_id) == preferred_sender_first;
        env.sync(if a_first { &a } else { &b });
        drop(a);
        drop(b);
        let a = env.vault("Alice", 1);
        let b = env.vault("Bob", 2);
        for _ in 0..3 {
            env.sync(if a_first { &b } else { &a });
            env.sync(if a_first { &a } else { &b });
        }
        let a_root = a.read(|s| Ok(s.peer(&parse_id(&b_id)?)?.root)).unwrap();
        let b_root = b.read(|s| Ok(s.peer(&parse_id(&a_id)?)?.root)).unwrap();
        assert!(a_root == b_root);
        for vault in [&a, &b] {
            assert!(ask(vault, json!({"op":"introductions"}))
                .as_array()
                .unwrap()
                .is_empty());
        }
        ask(
            &a,
            json!({"op":"send","peer":b_id,"text":"after simultaneous introductions","relay":env.relay}),
        );
        env.sync(&b);
        env.sync(&a);
        assert_eq!(
            ask(&a, json!({"op":"messages","peer":b_id}))[0]["status"],
            "acknowledged"
        );
    }
}

#[test]
fn legacy_introduction_requires_a_fresh_pairing_and_preserves_history() {
    let env = TestEnvironment::new();
    let a = env.vault("Previous", 1);
    let b = env.vault("Peer", 2);
    pair(&a, &b);
    let b_id = id(&b);
    ask(
        &a,
        json!({"op":"service_grant","peer":b_id,"service":"records"}),
    );
    ask(
        &a,
        json!({"op":"send","peer":b_id,"text":"earlier history","relay":env.relay}),
    );
    a.write(|s| {
        s.contacts.get_mut(&b_id).unwrap().provenance =
            serde_json::from_value(json!("introduced"))?;
        s.identity_version = 0;
        Ok(())
    })
    .unwrap();
    drop(a);
    let a = env.vault("Previous", 1);
    assert_eq!(
        ask(&a, json!({"op":"contacts"}))[0]["provenance"],
        "legacy_introduced"
    );
    assert!(a
        .request(&json!({"op":"send","peer":b_id,"text":"new","relay":env.relay}))
        .is_err());
    assert!(a.service_credentials("records").unwrap().is_empty());
    assert!(a
        .request(&json!({"op":"service_grant","peer":b_id,"service":"records"}))
        .is_err());
    assert!(a
        .client_credential(parse_id(&b_id).unwrap(), "records", None)
        .is_err());
    ask(
        &b,
        json!({"op":"send","peer":id(&a),"text":"after migration","relay":env.relay}),
    );
    env.sync(&a);
    assert_eq!(
        ask(&a, json!({"op":"messages","peer":b_id}))
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        ask(&a, json!({"op":"messages","peer":b_id}))[0]["status"],
        "expired"
    );
    assert!(a
        .read(|s| Ok(s.outbox.values().all(|p| p.envelope.recipient() != b_id)))
        .unwrap());
}

#[test]
fn crossed_private_scans_converge_and_recover_the_winning_reply() {
    for preferred_first in [false, true] {
        let env = TestEnvironment::new();
        let a = env.vault("First direct", 1);
        let b = env.vault("Second direct", 2);
        let (low, high) = if id(&a) < id(&b) { (&a, &b) } else { (&b, &a) };
        let low_offer = ask(low, json!({"op":"pair_start"}));
        let high_offer = ask(high, json!({"op":"pair_start"}));
        let low_reply = ask(low, json!({"op":"pair_reply","code":high_offer["code"]}));
        let high_reply = ask(high, json!({"op":"pair_reply","code":low_offer["code"]}));
        let finish_low = || ask(low, json!({"op":"pair_finish","code":high_reply["code"]}));
        let finish_high = || ask(high, json!({"op":"pair_finish","code":low_reply["code"]}));
        let (final_code, redisplay) = if preferred_first {
            (finish_low(), finish_high())
        } else {
            let redisplay = finish_high();
            (finish_low(), redisplay)
        };
        assert_eq!(final_code["stage"], "confirmation");
        assert_eq!(redisplay["stage"], "reply");
        assert_eq!(redisplay["code"], high_reply["code"]);
        assert_eq!(
            ask(high, json!({"op":"pair_resume","peer":id(low)}))["stage"],
            "reply"
        );
        ask(high, json!({"op":"pair_confirm","code":final_code["code"]}));
        let low_root = low
            .read(|s| Ok(s.peer(&parse_id(&id(high))?)?.root))
            .unwrap();
        let high_root = high
            .read(|s| Ok(s.peer(&parse_id(&id(low))?)?.root))
            .unwrap();
        assert!(low_root == high_root);
    }
}

#[test]
fn restart_restores_each_kind_of_offer_until_replaced_or_expired() {
    let env = TestEnvironment::new();
    let mut a = env.vault("Offer device", 1);
    let mut previous = None;
    for (mail, stage) in [(false, "offer"), (true, "mail_offer")] {
        let offer = ask(&a, json!({"op":"pair_start","mail":mail}));
        drop(a);
        a = env.vault("Offer device", 1);
        if let Some(old) = previous.take() {
            assert!(a
                .request(&json!({"op":"pair_resume","session":old}))
                .is_err());
        }
        let rows = ask(&a, json!({"op":"pair_resumable"}));
        let row = &rows[0];
        assert_eq!(row["stage"], stage);
        assert!(row["expires"].as_u64().unwrap() >= now());
        let session = row["session"].clone();
        let restored = ask(&a, json!({"op":"pair_resume","session":session}));
        assert!(restored["code"] == offer["code"]);
        assert_eq!(restored["stage"], stage);
        previous = Some(session);
    }
    a.write(|s| {
        s.offers.values_mut().next().unwrap().expires = now() - 1;
        Ok(())
    })
    .unwrap();
    assert!(ask(&a, json!({"op":"pair_resumable"}))
        .as_array()
        .unwrap()
        .is_empty());
    assert!(a
        .request(&json!({"op":"pair_resume","session":previous.unwrap()}))
        .is_err());
}

#[test]
fn prepared_introduction_survives_helper_revocation_but_honors_endpoint_revocation() {
    for revoke_endpoint in [false, true] {
        let env = TestEnvironment::new();
        let a = env.vault("Sender", 1);
        let b = env.vault("Recipient", 2);
        let helpers =
            std::array::from_fn::<_, 4, _>(|i| env.vault(&format!("Helper {i}"), 4 + i as u8));
        for h in &helpers {
            pair(&a, h);
            pair(&b, h);
        }
        let routes = helpers.each_ref().map(id);
        let a_id = id(&a);
        let b_id = id(&b);
        let invite = ask(
            &b,
            json!({"op":"intro_invite","sender":a_id,"routes":routes,"name":"Sender"}),
        );
        ask(
            &a,
            json!({"op":"intro_start","code":invite["code"],"recipient":b_id,"routes":routes,"relay":env.relay,"name":"Recipient"}),
        );
        for h in helpers.iter().take(2) {
            env.sync(h);
            let task = ask(h, json!({"op":"introductions"}));
            ask(
                h,
                json!({"op":"intro_forward","session":task[0]["session"],"relay":env.relay}),
            );
        }
        env.sync(&b);
        let ready = ask(&b, json!({"op":"introductions"}));
        assert_eq!(ready[0]["status"], "awaiting_confirmation");
        assert!(ready[0]["expires"].as_u64().unwrap() > now());
        let forget = if revoke_endpoint { &a_id } else { &routes[0] };
        ask(&b, json!({"op":"revoke","peer":forget}));
        drop(b);
        let b = env.vault("Recipient", 2);
        if revoke_endpoint {
            assert!(ask(&b, json!({"op":"introductions"}))
                .as_array()
                .unwrap()
                .is_empty());
            assert!(b
                .read(|s| Ok(s.outbox.values().all(|q| q.envelope.recipient() != a_id)))
                .unwrap());
        }
        env.sync(&a);
        env.sync(&b);
        let contacts = ask(&b, json!({"op":"contacts"}));
        let active = contacts.as_array().unwrap().iter().any(|c| c["id"] == a_id);
        assert_eq!(active, !revoke_endpoint);
        if revoke_endpoint {
            // A Ready already accepted by a relay cannot be recalled. Both devices
            // forget the old relationship before pairing again under a fresh root.
            ask(&a, json!({"op":"revoke","peer":b_id}));
            pair(&a, &b);
        }
        ask(
            &a,
            json!({"op":"send","peer":b_id,"text":"after revocation","relay":env.relay}),
        );
        env.sync(&b);
        env.sync(&a);
        assert_eq!(
            ask(&a, json!({"op":"messages","peer":b_id}))[0]["status"],
            "acknowledged"
        );
    }
}
