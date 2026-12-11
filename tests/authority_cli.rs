use pairlink::{Relay, Vault};
use serde_json::{json, Value};
use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn authority_command_answers_paired_client_and_reloads_operator_directory() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("authority.sqlite");
    let key_file = dir.path().join("key");
    let directory = dir.path().join("directory.json");
    let key = hex::encode([1u8; 32]);
    fs::write(&key_file, &key).unwrap();
    let authority = Vault::open(&store, &key).unwrap();
    let client = Vault::open(dir.path().join("client.sqlite"), &hex::encode([2u8; 32])).unwrap();

    let request = |v: &Vault, req: Value| v.request(&req).unwrap();
    let offer = request(&client, json!({"op":"pair_start"}));
    let reply = request(&authority, json!({"op":"pair_reply","code":offer["code"]}));
    let confirm = request(&client, json!({"op":"pair_finish","code":reply["code"]}));
    request(
        &authority,
        json!({"op":"pair_confirm","code":confirm["code"]}),
    );

    let relay = Relay::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let origin = format!("http://{}", relay.address());
    std::thread::spawn(move || relay.serve().unwrap());
    let authority_id = request(&authority, json!({"op":"profile"}))["id"].clone();
    let query = |organization| {
        request(
            &client,
            json!({
                "op":"verify_start", "policy":"authority","witnesses":[authority_id],
                "organization":organization,"service":"banking","relay":origin,
            }),
        )["id"]
            .clone()
    };
    let run_once = || {
        Command::new(env!("CARGO_BIN_EXE_pairlink"))
            .arg("authority")
            .arg(&store)
            .arg(&key_file)
            .arg(&directory)
            .arg(&origin)
            .arg("--once")
            .output()
            .unwrap()
    };
    let run_ok = |expected| {
        let output = run_once();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["answered"], json!(expected));
    };
    let result = |id: &Value| {
        request(&client, json!({"op":"sync","relay":origin}));
        request(&client, json!({"op":"verify_list"}))["outgoing"]
            .as_array()
            .unwrap()
            .iter()
            .find(|q| &q["id"] == id)
            .unwrap()
            .clone()
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let registry = |endpoint, valid_until| {
        json!({"bindings":[{
            "organization":"Example Bank (US)", "service":"banking","endpoint":endpoint,
            "valid_until":valid_until,
        }]})
        .to_string()
    };
    let old_id = "00000000000000000000000000000001";
    let new_id = "00000000000000000000000000000002";
    let first = query("Example Bank (US)");
    let unknown = query("Example Bank (CA)");
    fs::write(&directory, registry(old_id, now - 1)).unwrap();
    run_ok(0);
    assert_eq!(result(&first)["status"], "pending");

    fs::write(&directory, registry(old_id, now + 600)).unwrap();
    run_ok(1);
    assert_eq!(result(&first)["endpoint"], old_id);
    assert_eq!(result(&unknown)["status"], "pending");
    run_ok(0);

    let second = query("Example Bank (US)");
    fs::write(&directory, "malformed").unwrap();
    assert!(!run_once().status.success());
    assert_eq!(result(&second)["status"], "pending");
    fs::write(&directory, registry(new_id, now + 600)).unwrap();
    run_ok(1);
    assert_eq!(result(&second)["endpoint"], new_id);
}
