use pairlink::{validate_verification_scope, Result, Vault};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_DIRECTORY_BYTES: u64 = 1_048_576;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileContents {
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    organization: String,
    service: String,
    endpoint: String,
    valid_until: u64,
}

struct Directory {
    organizations: BTreeMap<String, BTreeMap<String, Binding>>,
}

impl Directory {
    fn load(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err("the authority directory must be a regular JSON file".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_DIRECTORY_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_DIRECTORY_BYTES {
            return Err("authority directory exceeds 1 MiB".into());
        }
        let FileContents { bindings } = serde_json::from_slice(&bytes)?;
        let mut organizations = BTreeMap::<String, BTreeMap<String, Binding>>::new();
        for mut binding in bindings {
            validate_verification_scope(&binding.organization, &binding.service)?;
            let mut id = [0_u8; 16];
            hex::decode_to_slice(&binding.endpoint, &mut id)
                .map_err(|_| "each directory endpoint must be a 32-character hex device ID")?;
            binding.endpoint = hex::encode(id);
            if binding.valid_until == 0 {
                return Err("each binding needs a positive expiration time in Unix seconds".into());
            }
            let services = organizations
                .entry(binding.organization.clone())
                .or_default();
            if services.insert(binding.service.clone(), binding).is_some() {
                return Err("authority directory repeats an organization and service".into());
            }
        }
        Ok(Self { organizations })
    }

    fn lookup(&self, organization: &str, service: &str, now: u64) -> Option<&Binding> {
        self.organizations
            .get(organization)?
            .get(service)
            .filter(|b| now < b.valid_until)
    }
}

fn answer_requests(vault: &Vault, path: &Path, relay: &str) -> Result<usize> {
    vault.request(&json!({"op":"sync", "relay":relay}))?;
    let requests = vault.request(&json!({"op":"verify_list"}))?;
    let requests = requests["incoming"]
        .as_array()
        .ok_or("invalid verification request list")?;
    let directory = Directory::load(path)?;
    let mut answered = 0;
    let mut failed = 0;
    for request in requests {
        let string = |field: &str| {
            request[field]
                .as_str()
                .ok_or("invalid incoming verification request")
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let organization = string("organization")?;
        let service = string("service")?;
        if let Some(binding) = directory.lookup(organization, service, now) {
            let response = vault.request(&json!({
                "op":"verify_answer", "id":string("id")?, "requester":string("requester")?,
                "organization":organization, "service":service, "expires":request["expires"],
                "endpoint":binding.endpoint, "valid_until":binding.valid_until, "relay":relay,
            }));
            match response {
                Ok(_) => answered += 1,
                Err(_) => failed += 1,
            }
        }
    }
    if failed > 0 {
        return Err(format!("answered {answered} requests; {failed} could not be answered").into());
    }
    Ok(answered)
}

pub(super) fn serve(vault: Vault, path: &Path, relay: &str, once: bool) -> Result<()> {
    // Validate before the first mailbox operation. Reload an entire snapshot for each batch.
    Directory::load(path)?;
    loop {
        match answer_requests(&vault, path, relay) {
            Ok(answered) if once => {
                println!("{}", json!({"answered":answered}));
                return Ok(());
            }
            Ok(_) => {}
            Err(error) if once => return Err(error),
            Err(error) => eprintln!("authority refresh failed: {error}"),
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_matches_an_exact_unexpired_binding_and_rejects_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bindings.json");
        let binding = json!({
            "organization":"Example Bank (US)", "service":"banking",
            "endpoint":"abcdefABCDEFabcdefABCDEFabcdefAB", "valid_until":200,
        });
        std::fs::write(&path, json!({"bindings":[binding]}).to_string()).unwrap();
        let entries = Directory::load(&path).unwrap();
        assert_eq!(
            entries
                .lookup("Example Bank (US)", "banking", 199)
                .unwrap()
                .endpoint,
            "abcdefabcdefabcdefabcdefabcdefab"
        );
        assert!(entries
            .lookup("Example Bank (US)", "banking", 200)
            .is_none());
        assert!(entries
            .lookup("Example Bank (US)", "Banking", 100)
            .is_none());
        assert!(entries
            .lookup("Example Bank (FR)", "banking", 100)
            .is_none());

        for invalid in [
            json!({"bindings":[binding,binding]}),
            json!({"bindings":[{"organization":"Example","service":"banking","endpoint":"00"}]}),
            json!({"bindings":[binding], "extra":true}),
        ] {
            std::fs::write(&path, invalid.to_string()).unwrap();
            assert!(Directory::load(&path).is_err());
        }
        let example =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/authority-directory.json");
        let entries = Directory::load(&example).unwrap();
        assert!(entries
            .lookup("Example Bank (US)", "online-banking", 946684800)
            .is_none());
    }
}
