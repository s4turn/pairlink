mod bridge;
mod crypto;
mod delivery;
mod host;
mod mailbox;
mod model;
mod protocol;
mod relay;
mod verification;
pub use verification::validate_verification_scope;

pub use bridge::Bridge;
pub use host::run_gateway;
pub use relay::{announce, Relay};

use crate::{
    crypto::{derive, open, seal, Id, Key},
    model::State,
    protocol::{routes, valid_name, ContactView},
    relay::Carrier,
};
use pairlink_transport::Credential;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const VAULT_LABEL: &[u8] = b"pairlink encrypted vault v1";
// Version 0.2 reads the authenticated plaintext directly as a JSON State.
// Mark protected state inside the ciphertext so an old writer cannot drop its guards.
const VERIFIED_VAULT_HEADER: &[u8] = b"Pairlink verification vault v1\n";
const MAX_INBOX: usize = 192;

pub struct Vault {
    file: PathBuf,
    key: Zeroizing<Key>,
    host: Mutex<Option<host::ServiceHost>>,
}

impl Vault {
    pub fn open(file: impl AsRef<Path>, key_hex: &str) -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        hex::decode_to_slice(key_hex, &mut *key)
            .map_err(|_| "vault key must contain 64 hex characters")?;
        let file = file.as_ref().to_path_buf();
        if let Some(parent) = file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let vault = Self {
            file,
            key,
            host: Mutex::new(None),
        };
        let connection = vault.connection()?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault(
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), data BLOB NOT NULL
             );",
        )?;
        vault.write(|_| Ok(()))?;
        Ok(vault)
    }

    fn connection(&self) -> Result<Connection> {
        let connection = Connection::open(&self.file)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Ok(connection)
    }

    fn state(&self, connection: &Connection) -> Result<State> {
        let data: Option<Vec<u8>> = connection
            .query_row("SELECT data FROM vault WHERE singleton=1", [], |row| {
                row.get(0)
            })
            .optional()?;
        match data {
            Some(data) => {
                let plaintext = open(&self.key, VAULT_LABEL, &data)
                    .map_err(|_| "vault could not be unlocked with this device key")?;
                Ok(serde_json::from_slice(
                    plaintext
                        .strip_prefix(VERIFIED_VAULT_HEADER)
                        .unwrap_or(&plaintext),
                )?)
            }
            None => State::new(),
        }
    }

    fn read<T>(&self, work: impl FnOnce(&State) -> Result<T>) -> Result<T> {
        work(&self.state(&self.connection()?)?)
    }

    fn write<T>(&self, work: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let mut connection = self.connection()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = self.state(&tx)?;
        state.upgrade_delivery()?;
        state.expire();
        let result = work(&mut state)?;
        let mut bytes = Zeroizing::new(Vec::new());
        if state.requires_verification_reader() {
            bytes.extend_from_slice(VERIFIED_VAULT_HEADER);
        }
        serde_json::to_writer(&mut *bytes, &state)?;
        let data = seal(&self.key, VAULT_LABEL, &bytes)?;
        tx.execute("INSERT INTO vault VALUES (1,?1) ON CONFLICT(singleton) DO UPDATE SET data=excluded.data", [data])?;
        tx.commit()?;
        Ok(result)
    }

    pub fn request(&self, request: &Value) -> Result<Value> {
        let text = |field| field_text(request, field);
        let id = |field| parse_id(text(field)?);
        let verification = || -> Result<Option<(Id, &str)>> {
            request
                .get("verification")
                .map(|_| Ok((id("verification")?, text("organization")?)))
                .transpose()
        };
        let introduction_peer = |state: &State, field| -> Result<(Id, Option<Id>)> {
            let peer = id(field)?;
            let proof = verification()?;
            if let Some((lookup, organization)) = proof {
                check_verification(state, lookup, peer, text("service")?, organization)?;
            }
            Ok((peer, proof.map(|(lookup, _)| lookup)))
        };
        let operation = text("op")?;
        match operation {
            "profile" => {
                self.read(|s| Ok(json!({"id":hex::encode(s.profile.id),"name":s.profile.name})))
            }
            "profile_set" => self.write(|s| {
                s.profile.name = valid_name(text("name")?)?;
                Ok(json!({"id":hex::encode(s.profile.id),"name":s.profile.name}))
            }),
            "contacts" => self.read(|s| {
                Ok(json!(s
                    .contacts
                    .iter()
                    .map(|(id, p)| ContactView {
                        id: id.to_owned(),
                        name: &p.profile.name,
                        provenance: p.provenance.display()
                    })
                    .collect::<Vec<_>>()))
            }),
            "verify_list" => self.read(|s| Ok(s.verification_list())),
            "verify_start" => self.queue_and_flush(text("relay")?, |s| {
                let witnesses = request["witnesses"]
                    .as_array()
                    .ok_or("expected a list of witness IDs")?;
                let witnesses = witnesses
                    .iter()
                    .map(|v| parse_id(v.as_str().ok_or("invalid witness ID")?))
                    .collect::<Result<Vec<_>>>()?;
                s.start_verification(
                    text("organization")?,
                    text("service")?,
                    text("policy")?,
                    &witnesses,
                )
            }),
            "verify_answer" => self.queue_and_flush(text("relay")?, |s| {
                let valid_until = request
                    .get("valid_until")
                    .map(|v| v.as_u64().ok_or("invalid answer expiry"))
                    .transpose()?;
                let reviewed = verification::Question {
                    id: id("id")?,
                    organization: text("organization")?.to_owned(),
                    service: text("service")?.to_owned(),
                    expires: request["expires"]
                        .as_u64()
                        .ok_or("missing question expiry")?,
                };
                s.answer_question(id("requester")?, &reviewed, id("endpoint")?, valid_until)
            }),
            "revoke" => self.write(|s| s.revoke(id("peer")?)),
            "pair_start" => {
                self.write(|s| s.pair_start(request["mail"].as_bool().unwrap_or(false)))
            }
            "pair_reply" => self.write(|s| s.pair_reply(text("code")?, false)),
            "pair_finish" => self.write(|s| s.pair_finish(text("code")?)),
            "pair_resumable" => self.read(|s| Ok(s.pair_resumable())),
            "pair_resume" => self.read(|s| match (request.get("session"), request.get("peer")) {
                (Some(_), None) => s.resume_offer(id("session")?),
                (None, Some(_)) => s.pair_resume(id("peer")?),
                _ => Err(
                    "provide a session for an offer or a peer for a reply or confirmation".into(),
                ),
            }),
            "pair_confirm" => self.write(|s| s.pair_confirm(text("code")?)),
            "pair_reply_mail" => {
                self.queue_and_flush(text("relay")?, |s| s.pair_reply(text("code")?, true))
            }
            "send" => self.queue_and_flush(text("relay")?, |s| s.send(id("peer")?, text("text")?)),
            "messages" => self.write(|s| {
                let peer = id("peer")?;
                Ok(json!(s
                    .messages
                    .iter()
                    .filter(|m| m.peer == peer)
                    .collect::<Vec<_>>()))
            }),
            "sync" => self.sync(text("relay")?),
            "intro_invite" => {
                let route_ids = serde_json::from_value::<Vec<String>>(request["routes"].clone())?;
                self.write(|s| {
                    let (sender, lookup) = introduction_peer(s, "sender")?;
                    s.intro_invite(sender, routes(&route_ids)?, text("name")?, lookup)
                })
            }
            "intro_preview" => self.read(|s| {
                let (recipient, lookup) = introduction_peer(s, "recipient")?;
                s.intro_preview(text("code")?, recipient, lookup)
            }),
            "intro_start" => self.queue_and_flush(text("relay")?, |s| {
                let route_ids = serde_json::from_value::<Vec<String>>(request["routes"].clone())?;
                let (recipient, lookup) = introduction_peer(s, "recipient")?;
                s.intro_start(
                    text("code")?,
                    text("name")?,
                    recipient,
                    routes(&route_ids)?,
                    lookup,
                )
            }),
            "intro_forward" => {
                self.queue_and_flush(text("relay")?, |s| s.intro_forward(id("session")?))
            }
            "introductions" => self.read(|s| Ok(s.introductions())),
            "service_get" => {
                let credential =
                    self.client_credential(id("peer")?, text("service")?, verification()?)?;
                let r = pairlink_transport::get(text("address")?, &credential, text("path")?)?;
                Ok(json!({"status":r.status,"body":String::from_utf8_lossy(&r.body)}))
            }
            "gateway_status" => {
                let host = self.host.lock().map_err(|_| "could not access gateway")?;
                Ok(host
                    .as_ref()
                    .map_or_else(|| json!({"running":false}), host::ServiceHost::status))
            }
            "gateway_start" => {
                let mut host = self.host.lock().map_err(|_| "could not access gateway")?;
                if host
                    .as_ref()
                    .is_some_and(|current| current.status()["running"] == true)
                {
                    return Err("stop the running gateway before changing its settings".into());
                }
                let vault = Self {
                    file: self.file.clone(),
                    key: self.key.clone(),
                    host: Mutex::new(None),
                };
                let started = host::ServiceHost::start(
                    vault,
                    text("service")?,
                    text("listen")?.parse()?,
                    text("backend")?.parse()?,
                )?;
                let status = started.status();
                *host = Some(started);
                Ok(status)
            }
            "gateway_stop" => {
                let mut host = self.host.lock().map_err(|_| "could not access gateway")?;
                host.take();
                Ok(json!({"running":false}))
            }
            "service_grant" => {
                let service = text("service")?;
                valid_service(service)?;
                self.write(|s| {
                    let peer = id("peer")?;
                    s.peer(&peer)?;
                    let grants = s.grants.entry(hex::encode(peer)).or_default();
                    if !grants.iter().any(|grant| service == grant) {
                        grants.push(service.to_owned());
                    }
                    Ok(json!({}))
                })
            }
            "service_revoke" => {
                let service = text("service")?;
                valid_service(service)?;
                self.write(|s| {
                    let peer = hex::encode(id("peer")?);
                    if let Some(grants) = s.grants.get_mut(&peer) {
                        grants.retain(|grant| grant != service);
                    }
                    Ok(json!({}))
                })
            }
            _ => Err("unknown request".into()),
        }
    }

    pub fn fetch_service(
        &self,
        peer: &str,
        service: &str,
        address: &str,
        path: &str,
    ) -> Result<pairlink_transport::HttpResponse> {
        let credential = self.client_credential(parse_id(peer)?, service, None)?;
        Ok(pairlink_transport::get(address, &credential, path)?)
    }

    pub fn open_secure_stream(
        &self,
        peer: &str,
        service: &str,
        address: &str,
    ) -> Result<pairlink_transport::TlsStream> {
        let credential = self.client_credential(parse_id(peer)?, service, None)?;
        Ok(pairlink_transport::connect(address, &credential)?)
    }

    fn client_credential(
        &self,
        server: Id,
        service: &str,
        verification: Option<(Id, &str)>,
    ) -> Result<Credential> {
        valid_service(service)?;
        self.read(|s| {
            if let Some((id, organization)) = verification {
                check_verification(s, id, server, service, organization)?;
            }
            service_credential(&s.peer(&server)?.root, s.profile.id, server, service)
        })
    }

    pub fn service_credentials(&self, service: &str) -> Result<Vec<Credential>> {
        valid_service(service)?;
        self.read(|s| {
            s.contacts
                .iter()
                .filter(|(id, peer)| {
                    peer.provenance != model::Provenance::LegacyIntroduced
                        && s.grants
                            .get(*id)
                            .is_some_and(|list| list.iter().any(|grant| service == grant))
                })
                .map(|(_, peer)| {
                    service_credential(&peer.root, peer.profile.id, s.profile.id, service)
                })
                .collect()
        })
    }
}

fn check_verification(
    state: &State,
    id: Id,
    peer: Id,
    service: &str,
    organization: &str,
) -> Result<()> {
    if state.verified_endpoint(id, Some(service), Some(organization))? != peer {
        return Err("verification identifies a different device".into());
    }
    Ok(())
}

fn valid_service(service: &str) -> Result<()> {
    if service.is_empty()
        || service.len() > 64
        || !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(
            "use a service name of 1 to 64 letters, digits, dots, dashes, or underscores".into(),
        );
    }
    Ok(())
}

fn service_credential(root: &Key, client: Id, server: Id, service: &str) -> Result<Credential> {
    let key = Zeroizing::new(derive(
        root,
        "tls13 external psk",
        &(client, server, service),
    )?);
    let full_id = Zeroizing::new(derive(
        root,
        "tls13 psk identity",
        &(client, server, service),
    )?);
    let mut id = [0; 16];
    id.copy_from_slice(&full_id[..16]);
    Ok(Credential::new(id, *key))
}

fn carriers(origin: &str) -> Result<Vec<Carrier>> {
    let parts: Vec<_> = origin.split(',').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err("enter one to three comma-separated mailbox origins".into());
    }
    parts.into_iter().map(Carrier::new).collect()
}

pub(crate) fn parse_id(text: &str) -> Result<Id> {
    let mut id = [0; 16];
    hex::decode_to_slice(text.trim(), &mut id)
        .map_err(|_| "expected a 32-character device or session ID")?;
    Ok(id)
}

fn field_text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {field}").into())
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

mod ffi {
    use super::Vault;
    use std::{
        ffi::{c_char, c_void, CStr, CString},
        panic::{catch_unwind, AssertUnwindSafe},
        ptr,
    };

    /// # Safety
    /// Both arguments must point to live NUL-terminated strings for the duration of the call.
    #[no_mangle]
    pub unsafe extern "C" fn pairlink_open(path: *const c_char, key: *const c_char) -> *mut c_void {
        if path.is_null() || key.is_null() {
            return ptr::null_mut();
        }
        catch_unwind(|| {
            let path = CStr::from_ptr(path).to_str().ok()?;
            let key = CStr::from_ptr(key).to_str().ok()?;
            Some(Box::into_raw(Box::new(Vault::open(path, key).ok()?)).cast())
        })
        .ok()
        .flatten()
        .unwrap_or(ptr::null_mut())
    }

    /// # Safety
    /// The handle must come from `pairlink_open` and still be live for this call.
    /// The request must point to a valid NUL-terminated string. Free the response with `pairlink_free`.
    #[no_mangle]
    pub unsafe extern "C" fn pairlink_call(
        handle: *mut c_void,
        request: *const c_char,
    ) -> *mut c_char {
        let result = catch_unwind(AssertUnwindSafe(|| -> super::Result<_> {
            if handle.is_null() || request.is_null() {
                return Err("native vault unavailable".into());
            }
            let bytes = CStr::from_ptr(request).to_bytes();
            if bytes.len() > 32_768 {
                return Err("request too large".into());
            }
            let request = serde_json::from_slice(bytes)?;
            (&*handle.cast::<Vault>()).request(&request)
        }));
        let value = match result {
            Ok(Ok(value)) => serde_json::json!({"ok":true,"result":value}),
            Ok(Err(error)) => serde_json::json!({"ok":false,"error":error.to_string()}),
            Err(_) => serde_json::json!({"ok":false,"error":"native operation failed"}),
        };
        CString::new(value.to_string())
            .expect("JSON escapes NUL")
            .into_raw()
    }

    /// # Safety
    /// Only pass a live handle created by `pairlink_open`. No calls may be in flight.
    #[no_mangle]
    pub unsafe extern "C" fn pairlink_close(handle: *mut c_void) {
        if !handle.is_null() {
            drop(Box::from_raw(handle.cast::<Vault>()));
        }
    }

    /// # Safety
    /// Only pass a live response returned by `pairlink_call`.
    #[no_mangle]
    pub unsafe extern "C" fn pairlink_free(value: *mut c_char) {
        if !value.is_null() {
            drop(CString::from_raw(value));
        }
    }
}

#[cfg(test)]
mod tests;
