mod bridge;
mod crypto;
mod host;
mod model;
mod protocol;
mod relay;

pub use bridge::Bridge;
pub use host::run_gateway;
pub use relay::{announce, Relay};

use crate::{
    crypto::{derive, open, seal, Id, Key},
    model::State,
    protocol::{routes, valid_name, ContactView, MAIL_TTL},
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
                Ok(serde_json::from_slice(&plaintext)?)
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
        state.expire();
        let result = work(&mut state)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&state)?);
        let data = seal(&self.key, VAULT_LABEL, &bytes)?;
        tx.execute("INSERT INTO vault VALUES (1,?1) ON CONFLICT(singleton) DO UPDATE SET data=excluded.data", [data])?;
        tx.commit()?;
        Ok(result)
    }

    pub fn request(&self, request: &Value) -> Result<Value> {
        let text = |field| field_text(request, field);
        let id = |field| parse_id(text(field)?);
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
                        provenance: p.provenance
                    })
                    .collect::<Vec<_>>()))
            }),
            "revoke" => self.write(|s| s.revoke(id("peer")?)),
            "pair_start" => {
                self.write(|s| s.pair_start(request["mail"].as_bool().unwrap_or(false)))
            }
            "pair_reply" => self.write(|s| s.pair_reply(text("code")?, false)),
            "pair_finish" => self.write(|s| s.pair_finish(text("code")?)),
            "pair_confirm" => self.write(|s| s.pair_confirm(text("code")?)),
            "pair_reply_mail" => {
                self.queue_and_flush(text("relay")?, |s| s.pair_reply(text("code")?, true))
            }
            "send" => self.queue_and_flush(text("relay")?, |s| s.send(id("peer")?, text("text")?)),
            "messages" => self.read(|s| {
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
                self.write(|s| s.intro_invite(id("sender")?, routes(&route_ids)?, text("name")?))
            }
            "intro_start" => self.queue_and_flush(text("relay")?, |s| {
                s.intro_start(text("code")?, text("name")?)
            }),
            "intro_forward" => {
                self.queue_and_flush(text("relay")?, |s| s.intro_forward(id("session")?))
            }
            "introductions" => self.read(|s| Ok(s.introductions())),
            "service_get" => {
                let r = self.fetch_service(
                    text("peer")?,
                    text("service")?,
                    text("address")?,
                    text("path")?,
                )?;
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

    fn queue_and_flush(
        &self,
        origin: &str,
        action: impl FnOnce(&mut State) -> Result<Value>,
    ) -> Result<Value> {
        let carriers = carriers(origin)?;
        let mut result = self.write(action)?;
        let (sent, pending) = self.flush(&carriers)?;
        result["carrier_accepted"] = json!(sent);
        result["queued"] = json!(pending);
        Ok(result)
    }

    fn flush(&self, carriers: &[Carrier]) -> Result<(usize, usize)> {
        let outbox = self.read(|s| Ok(s.outbox.clone()))?;
        let mut accepted = vec![];
        let count = outbox.len();
        for (fingerprint, pending) in outbox {
            let mut posted = pending.carriers;
            let mut changed = false;
            for carrier in carriers {
                if !posted.contains(&carrier.url) && carrier.post(&pending.envelope).is_ok() {
                    posted.push(carrier.url.clone());
                    changed = true;
                }
            }
            let complete = carriers.iter().all(|carrier| posted.contains(&carrier.url));
            if changed || complete {
                accepted.push((fingerprint, pending.message, posted, complete));
            }
        }
        let complete_count = accepted.iter().filter(|(_, _, _, done)| *done).count();
        if !accepted.is_empty() {
            self.write(|s| {
                for (fingerprint, message, posted, complete) in &accepted {
                    if *complete {
                        s.outbox.remove(fingerprint);
                    } else if let Some(pending) = s.outbox.get_mut(fingerprint) {
                        for url in posted {
                            if !pending.carriers.contains(url) {
                                pending.carriers.push(url.clone());
                            }
                        }
                    }
                    if let Some(m) = s
                        .messages
                        .iter_mut()
                        .find(|m| Some(&m.id) == message.as_ref() && m.outgoing)
                    {
                        if m.status == "queued" {
                            m.status = "carrier_accepted".into();
                        }
                    }
                }
                Ok(())
            })?;
        }
        Ok((accepted.len(), count - complete_count))
    }

    fn sync(&self, origin: &str) -> Result<Value> {
        let carriers = carriers(origin)?;
        let to = self.read(|s| Ok(s.profile.id))?;
        let (_, mut queued) = self.flush(&carriers)?;
        let mut errors = 0;
        let mut received = 0;
        for carrier in &carriers {
            for _ in 0..8 {
                let (generation, after) =
                    self.read(|s| Ok(s.cursors.get(&carrier.url).cloned().unwrap_or_default()))?;
                let page = match carrier.fetch(to, after, &generation) {
                    Ok(page) => page,
                    Err(_) => {
                        errors += 1;
                        break;
                    }
                };
                if page.entries.is_empty() {
                    break;
                }
                let last = page.entries.last().expect("nonempty page").0;
                self.write(|s| {
                    if s.cursors.get(&carrier.url).cloned().unwrap_or_default()
                        != (generation.clone(), after)
                    {
                        return Ok(());
                    }
                    for (_, envelope) in &page.entries {
                        if envelope.to != to {
                            continue;
                        }
                        let key = envelope.fingerprint();
                        if !s.seen.contains_key(&key) {
                            s.inbox
                                .entry(key)
                                .or_insert_with(|| (now(), envelope.clone()));
                        }
                    }
                    s.cursors
                        .insert(carrier.url.clone(), (page.generation.clone(), last));
                    Ok(())
                })?;
                received += self.drain()?;
            }
        }
        received += self.drain()?;
        if received > 0 {
            queued = self.flush(&carriers)?.1;
        }
        if received == 0 && errors == carriers.len() {
            return Err("could not reach any configured mailbox; queued packets are kept".into());
        }
        Ok(json!({"received":received,"queued":queued,"unavailable_carriers":errors}))
    }

    fn drain(&self) -> Result<usize> {
        let mut applied = 0;
        for _ in 0..3 {
            let inbox = self.read(|s| Ok(s.inbox.clone()))?;
            let before = applied;
            for (fingerprint, (_, envelope)) in inbox {
                let result = self.write(|s| {
                    if s.inbox.contains_key(&fingerprint) {
                        s.receive(&envelope)?;
                        s.inbox.remove(&fingerprint);
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                });
                if matches!(result, Ok(true)) {
                    applied += 1;
                }
            }
            if before == applied {
                break;
            }
        }
        self.write(|s| {
            s.inbox
                .retain(|_, (at, _)| at.saturating_add(MAIL_TTL) >= now());
            if s.inbox.len() > MAX_INBOX {
                let mut sorted = s
                    .inbox
                    .iter()
                    .map(|(key, (at, _))| (*at, key.clone()))
                    .collect::<Vec<_>>();
                sorted.sort_unstable();
                for (_, key) in sorted.iter().take(sorted.len() - MAX_INBOX) {
                    s.inbox.remove(key);
                }
            }
            Ok(())
        })?;
        Ok(applied)
    }

    pub fn fetch_service(
        &self,
        peer: &str,
        service: &str,
        address: &str,
        path: &str,
    ) -> Result<pairlink_transport::HttpResponse> {
        let credential = self.client_credential(parse_id(peer)?, service)?;
        Ok(pairlink_transport::get(address, &credential, path)?)
    }

    pub fn open_secure_stream(
        &self,
        peer: &str,
        service: &str,
        address: &str,
    ) -> Result<pairlink_transport::TlsStream> {
        let credential = self.client_credential(parse_id(peer)?, service)?;
        Ok(pairlink_transport::connect(address, &credential)?)
    }

    fn client_credential(&self, server: Id, service: &str) -> Result<Credential> {
        valid_service(service)?;
        self.read(|s| service_credential(&s.peer(&server)?.root, s.profile.id, server, service))
    }

    pub fn service_credentials(&self, service: &str) -> Result<Vec<Credential>> {
        valid_service(service)?;
        self.read(|s| {
            s.contacts
                .iter()
                .filter(|(id, _)| {
                    s.grants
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
