use crate::{
    crypto::{hash, random},
    mailbox::Slot,
    model::Envelope,
    now,
    protocol::MAIL_TTL,
    Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use url::Url;

const PAGE_LIMIT: usize = 16;
const MAX_PACKET: usize = 64 * 1024;
const MAX_RESPONSE: usize = PAGE_LIMIT * (MAX_PACKET * 4 / 3 + 100) + 128;
const MAX_MAILBOX: i64 = 2048;
const MAX_RELAY: i64 = 32_768;
const IO_LIMIT: Duration = Duration::from_secs(4);
const MAX_WORKERS: usize = 24;
const MAX_HEADER: usize = 8 * 1024;
const ENDPOINT: &str = "/v2/mailbox/";

#[derive(Serialize, Deserialize)]
struct WirePage {
    generation: String,
    entries: Vec<(i64, String)>,
}

pub(crate) struct Page {
    pub generation: String,
    pub last: Option<i64>,
    pub entries: Vec<Envelope>,
}

pub(crate) struct Carrier {
    pub url: String,
    agent: ureq::Agent,
}

impl Carrier {
    pub fn new(value: &str) -> Result<Self> {
        let url = Url::parse(value.trim())?;
        if url.scheme() != "http"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err("enter an HTTP mailbox origin such as http://192.168.1.10:5090".into());
        }
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .redirects(0)
            .timeout(IO_LIMIT)
            .build();
        Ok(Self {
            url: url.origin().ascii_serialization(),
            agent,
        })
    }

    pub fn ping(&self) -> Result<()> {
        if self
            .agent
            .get(&format!("{}/v2/status", self.url))
            .call()?
            .status()
            != 200
        {
            return Err("unexpected mailbox version".into());
        }
        Ok(())
    }

    pub fn post(&self, envelope: &Envelope) -> Result<()> {
        let prepared = envelope
            .prepared
            .as_ref()
            .ok_or("this legacy bootstrap requires a new private offer")?;
        let body = URL_SAFE_NO_PAD.decode(&prepared.body)?;
        if body.len() > MAX_PACKET {
            return Err("message exceeds the mailbox packet size".into());
        }
        let response = self
            .agent
            .post(&format!("{}{ENDPOINT}{}", self.url, prepared.address))
            .set("Content-Type", "application/octet-stream")
            .send_bytes(&body)?;
        if response.status() != 201 {
            return Err("mailbox did not accept the packet".into());
        }
        Ok(())
    }

    pub fn fetch(
        &self,
        slot: &Slot,
        after: i64,
        generation: &str,
        remaining: Duration,
    ) -> Result<Page> {
        let url = format!(
            "{}{ENDPOINT}{}?after={after}&generation={generation}",
            self.url, slot.address
        );
        let reply = self
            .agent
            .get(&url)
            .set(
                "Authorization",
                &format!("Bearer {}", hex::encode(slot.read)),
            )
            .timeout(IO_LIMIT.min(remaining))
            .call()?;
        if reply.status() != 200 {
            return Err("mailbox returned an unexpected status".into());
        }
        let mut bytes = Vec::new();
        reply
            .into_reader()
            .take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RESPONSE {
            return Err("oversized mailbox page".into());
        }
        let page: WirePage = serde_json::from_slice(&bytes)?;
        if page.entries.len() > PAGE_LIMIT
            || crate::parse_id(&page.generation).is_err()
            || page
                .entries
                .windows(2)
                .any(|entries| entries[0].0 >= entries[1].0)
            || page.entries.first().is_some_and(|(seq, _)| {
                *seq <= if page.generation == generation {
                    after
                } else {
                    0
                }
            })
        {
            return Err("mailbox returned an invalid page".into());
        }
        let last = page.entries.last().map(|(seq, _)| *seq);
        // Discard unopenable objects while still advancing past their sequences.
        let entries = page
            .entries
            .into_iter()
            .filter_map(|(_, data)| {
                let cipher = URL_SAFE_NO_PAD.decode(data).ok()?;
                if cipher.len() > MAX_PACKET {
                    return None;
                }
                slot.unpack(&cipher).ok()
            })
            .collect();
        Ok(Page {
            generation: page.generation,
            last,
            entries,
        })
    }
}

pub struct Relay {
    listener: TcpListener,
    address: SocketAddr,
    spool: Arc<Spool>,
}

struct Spool {
    db: Mutex<Connection>,
    generation: String,
}

impl Relay {
    pub fn bind(address: SocketAddr, db_path: Option<PathBuf>) -> Result<Self> {
        let db = match db_path {
            Some(path) => Connection::open(path)?,
            None => Connection::open_in_memory()?,
        };
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS spool(
                 seq INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL,
                 fingerprint TEXT NOT NULL, expires INTEGER NOT NULL, data BLOB NOT NULL,
                 UNIQUE(recipient, fingerprint)
             );
             CREATE INDEX IF NOT EXISTS spool_recipient ON spool(recipient, seq);
             CREATE INDEX IF NOT EXISTS spool_expiry ON spool(expires);
             CREATE TABLE IF NOT EXISTS generation(singleton INTEGER PRIMARY KEY CHECK (singleton=1), id TEXT NOT NULL);"
        )?;
        db.execute("DELETE FROM spool WHERE expires < ?1", [now() as i64])?;
        db.execute(
            "INSERT OR IGNORE INTO generation VALUES (1, ?1)",
            [hex::encode(random::<16>()?)],
        )?;
        let generation =
            db.query_row("SELECT id FROM generation WHERE singleton=1", [], |row| {
                row.get(0)
            })?;
        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        Ok(Self {
            listener,
            address,
            spool: Arc::new(Spool {
                db: Mutex::new(db),
                generation,
            }),
        })
    }

    pub fn address(&self) -> tiny_http::ListenAddr {
        self.address.into()
    }

    pub fn serve(self) -> Result<()> {
        let workers = Arc::new(AtomicUsize::new(0));
        for client in self.listener.incoming() {
            let stream = match client {
                Ok(socket) => socket,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if workers.fetch_add(1, Ordering::Relaxed) >= MAX_WORKERS {
                workers.fetch_sub(1, Ordering::Relaxed);
                continue;
            }
            let guard = Worker(Arc::clone(&workers));
            let spool = Arc::clone(&self.spool);
            let deadline = Instant::now() + IO_LIMIT;
            let _ = std::thread::Builder::new().spawn(move || {
                let _guard = guard;
                let _ = serve_one(stream, deadline, &spool);
            });
        }
        Ok(())
    }
}

struct Worker(Arc<AtomicUsize>);
impl Drop for Worker {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct TimedSocket {
    socket: TcpStream,
    deadline: Instant,
}

impl TimedSocket {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}

impl Read for TimedSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(bytes)
    }
}
impl Write for TimedSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn serve_one(stream: TcpStream, deadline: Instant, spool: &Spool) -> Result<()> {
    let mut input = BufReader::new(TimedSocket {
        socket: stream,
        deadline,
    });
    let (status, body) = read_request(&mut input, spool).unwrap_or((400, Vec::new()));
    let output = input.get_mut();
    let reason = match status {
        200 => "OK",
        201 => "Created",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    write!(output, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len())?;
    output.write_all(&body)?;
    Ok(())
}

fn read_request(input: &mut impl BufRead, spool: &Spool) -> Result<(u16, Vec<u8>)> {
    let mut head = vec![];
    let mut bounded = input.take(MAX_HEADER as u64);
    loop {
        let start = head.len();
        if bounded.read_until(b'\n', &mut head)? == 0 {
            return Ok((400, vec![]));
        }
        if &head[start..] == b"\r\n" {
            break;
        }
    }
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut fields);
    if !req.parse(&head)?.is_complete() {
        return Ok((400, vec![]));
    }
    let target = req.path.ok_or("missing path")?;
    if target == "/v2/status" && req.method == Some("GET") {
        return Ok((200, vec![]));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let Some(address) = path.strip_prefix(ENDPOINT) else {
        return Ok((404, vec![]));
    };
    if address.len() != 64
        || !address
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Ok((404, vec![]));
    }
    if header(req.headers, "Transfer-Encoding")?.is_some() {
        return Ok((400, vec![]));
    }
    let length = header(req.headers, "Content-Length")?
        .map(str::parse::<usize>)
        .transpose()?;
    match req.method {
        Some("POST") => {
            let Some(n) = length.filter(|n| (40..=MAX_PACKET).contains(n)) else {
                return Ok((413, vec![]));
            };
            let mut bytes = vec![0; n];
            input.read_exact(&mut bytes)?;
            Ok(spool.store(address, bytes).unwrap_or((503, vec![])))
        }
        Some("GET") => {
            if length.unwrap_or(0) != 0 {
                return Ok((400, vec![]));
            }
            let token: Option<[u8; 32]> = header(req.headers, "Authorization")?
                .and_then(|text| text.strip_prefix("Bearer "))
                .filter(|text| text.len() == 64)
                .and_then(|text| hex::decode(text).ok()?.try_into().ok());
            if !token.is_some_and(|t| hex::encode(hash(&t)) == address) {
                return Ok((403, vec![]));
            }
            Ok(spool.fetch(address, query).unwrap_or((503, vec![])))
        }
        _ => Ok((405, vec![])),
    }
}

fn header<'a>(headers: &[httparse::Header<'a>], name: &str) -> Result<Option<&'a str>> {
    let mut values = headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case(name));
    let first = values.next();
    if values.next().is_some() {
        return Err("duplicate HTTP header".into());
    }
    Ok(first.map(|v| std::str::from_utf8(v.value)).transpose()?)
}

impl Spool {
    fn store(&self, address: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
        let time = now();
        let mut db = self.db.lock().map_err(|_| "mailbox unavailable")?;
        let tx = db.transaction()?;
        tx.execute("DELETE FROM spool WHERE expires < ?1", [time as i64])?;
        let fingerprint = hex::encode(hash(&body));
        // Move a retransmission beyond any prior read cursor while using a
        // single row per immutable body. Only identical bytes can replace it.
        let replaced = tx.execute(
            "DELETE FROM spool WHERE recipient=?1 AND fingerprint=?2",
            params![address, fingerprint],
        )?;
        if replaced == 0 {
            let total: i64 = tx.query_row("SELECT count(*) FROM spool", [], |r| r.get(0))?;
            let mailbox: i64 = tx.query_row(
                "SELECT count(*) FROM spool WHERE recipient=?1",
                [address],
                |r| r.get(0),
            )?;
            if total >= MAX_RELAY || mailbox >= MAX_MAILBOX {
                return Ok((429, vec![]));
            }
        }
        tx.execute(
            "INSERT INTO spool(recipient,fingerprint,expires,data) VALUES (?1,?2,?3,?4)",
            params![address, fingerprint, (time + MAIL_TTL) as i64, body],
        )?;
        tx.commit()?;
        Ok((201, vec![]))
    }

    fn fetch(&self, address: &str, query: &str) -> Result<(u16, Vec<u8>)> {
        let mut after = 0;
        let mut matches = false;
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "after" => after = value.parse::<i64>()?.max(0),
                "generation" => matches = value == self.generation.as_str(),
                _ => (),
            }
        }
        if !matches {
            after = 0;
        }
        let mut entries = Vec::new();
        {
            let db = self.db.lock().map_err(|_| "mailbox unavailable")?;
            let mut stmt = db.prepare("SELECT seq,data FROM spool WHERE recipient=?1 AND seq>?2 AND expires>=?3 ORDER BY seq LIMIT ?4")?;
            let mut rows = stmt.query(params![address, after, now() as i64, PAGE_LIMIT as i64])?;
            while let Some(row) = rows.next()? {
                entries.push((
                    row.get(0)?,
                    URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>(1)?),
                ));
            }
        }
        Ok((
            200,
            serde_json::to_vec(&WirePage {
                generation: self.generation.clone(),
                entries,
            })?,
        ))
    }
}

pub fn announce(mut writer: impl Write, relay: &Relay) -> std::io::Result<()> {
    writeln!(writer, "Mailbox listening on http://{}", relay.address())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::Id, mailbox::MailRoute, model::Payload};

    #[test]
    fn private_mailboxes_rotate_hide_headers_and_preserve_retries() {
        let relay = Relay::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let origin = format!("http://{}", relay.address());
        std::thread::spawn(move || relay.serve().unwrap());
        let carrier = Carrier::new(&origin).unwrap();
        let root = random().unwrap();
        let from: Id = random().unwrap();
        let to: Id = random().unwrap();
        let envelope = Envelope::encrypt(
            &root,
            from,
            to,
            None,
            &Payload::Text {
                id: random().unwrap(),
                text: "private mailbox test".into(),
            },
        )
        .unwrap();
        let route = MailRoute::derive(&root, to, None).unwrap();
        let epoch = now() / MAIL_TTL;
        let slot = route.slot(epoch).unwrap();
        let previous = route.slot(epoch - 1).unwrap();
        let reverse = MailRoute::derive(&root, from, None)
            .unwrap()
            .slot(epoch)
            .unwrap();
        assert!(slot.address != previous.address && slot.address != reverse.address);
        assert!(slot.read != previous.read && slot.read != reverse.read);
        carrier.post(&envelope).unwrap();
        let first = carrier.fetch(&slot, 0, "", IO_LIMIT).unwrap();
        carrier.post(&envelope).unwrap();
        let retry = carrier
            .fetch(&slot, first.last.unwrap(), &first.generation, IO_LIMIT)
            .unwrap();
        assert_eq!(retry.entries.len(), 1);
        assert!(retry.last > first.last);

        let path = format!("{origin}{ENDPOINT}{}", slot.address);
        assert!(matches!(
            carrier.agent.get(&path).call(),
            Err(ureq::Error::Status(403, _))
        ));
        assert!(matches!(
            carrier
                .agent
                .get(&path)
                .set(
                    "Authorization",
                    &format!("Bearer {}", hex::encode(previous.read))
                )
                .call(),
            Err(ureq::Error::Status(403, _))
        ));
        assert!(matches!(
            carrier
                .agent
                .get(&format!("{origin}/v1/mailbox/{}", hex::encode(to)))
                .call(),
            Err(ureq::Error::Status(404, _))
        ));
        let response = carrier
            .agent
            .get(&path)
            .set(
                "Authorization",
                &format!("Bearer {}", hex::encode(slot.read)),
            )
            .call()
            .unwrap();
        let wire: WirePage = serde_json::from_reader(response.into_reader()).unwrap();
        assert_eq!(wire.entries.len(), 1);
        let cipher = URL_SAFE_NO_PAD.decode(&wire.entries[0].1).unwrap();
        assert!(!cipher.windows(from.len()).any(|b| b == from));
        assert!(!cipher.windows(to.len()).any(|b| b == to));
        assert!(reverse.unpack(&cipher).is_err());
        let page = carrier.fetch(&slot, 0, "", IO_LIMIT).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert!(page
            .entries
            .iter()
            .all(|e| e.fingerprint() == envelope.fingerprint() && e.mail_route.is_none()));
        assert!(carrier
            .fetch(&slot, page.last.unwrap(), &page.generation, IO_LIMIT)
            .unwrap()
            .entries
            .is_empty());
    }

    #[test]
    fn v1_spool_rows_age_out_without_becoming_public_v2_mailboxes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite");
        let bind = || Relay::bind("127.0.0.1:0".parse().unwrap(), Some(path.clone())).unwrap();
        let relay = bind();
        let old_id = hex::encode(random::<16>().unwrap());
        let db = relay.spool.db.lock().unwrap();
        for (when, marker) in [(0, "expired"), (now() + MAIL_TTL, "unexpired")] {
            db.execute(
                "INSERT INTO spool(recipient, fingerprint, expires, data) VALUES (?1,?2,?3,?4)",
                params![old_id, marker, when as i64, Vec::<u8>::new()],
            )
            .unwrap();
        }
        drop(db);
        drop(relay);
        let relay = bind();
        let db = relay.spool.db.lock().unwrap();
        let markers: Vec<String> = db
            .prepare("SELECT fingerprint FROM spool")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(markers, ["unexpired"]);
        drop(db);
        for version in [1, 2] {
            let request =
                format!("GET /v{version}/mailbox/{old_id} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert_eq!(
                read_request(&mut std::io::Cursor::new(request), &relay.spool)
                    .unwrap()
                    .0,
                404
            );
        }
    }

    #[test]
    fn socket_deadline_covers_the_first_read_and_subsequent_io() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let mut bounded = TimedSocket {
            socket,
            deadline: Instant::now() + Duration::from_millis(50),
        };
        assert!(bounded.read(&mut [0]).is_err());
        // Even a later write gets only the original remaining transaction time.
        bounded.deadline = Instant::now();
        assert_eq!(
            bounded.write(b"hi").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn an_idle_client_does_not_delay_another_mailbox_request() {
        let relay = Relay::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let address = relay.address;
        std::thread::spawn(move || relay.serve().unwrap());
        let idle = TcpStream::connect(address).unwrap();
        Carrier::new(&format!("http://{address}"))
            .unwrap()
            .ping()
            .unwrap();
        drop(idle);
    }
}
