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
        json!({"op":"intro_start","code":invite["code"],"name":"Recipient","relay":env.relay}),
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
    env.sync(&a);
    assert_eq!(
        ask(&a, json!({"op":"contacts"})).as_array().unwrap().len(),
        5
    );
    let a_key = a.read(|s| Ok(s.peer(&parse_id(&id(&b))?)?.root)).unwrap();
    let b_key = b.read(|s| Ok(s.peer(&parse_id(&id(&a))?)?.root)).unwrap();
    assert_eq!(a_key, b_key);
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
        json!({"op":"service_get","peer":id(&server),"service":"internal","address":address,"path":"/health"}),
    );
    assert_eq!(response["status"], 200);
    assert_eq!(response["body"], "ok");
    worker.join().unwrap().unwrap();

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
