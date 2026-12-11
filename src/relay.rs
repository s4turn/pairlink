use crate::{crypto::Id, model::Envelope, now, protocol::MAIL_TTL, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use url::Url;

const PAGE_LIMIT: i64 = 16;
const MAX_PACKET: usize = 49_152;
const MAX_MAILBOX: i64 = 2048;
const MAX_RELAY: i64 = 32_768;

#[derive(Serialize, Deserialize)]
pub(crate) struct Page {
    pub generation: String,
    pub entries: Vec<(i64, Envelope)>,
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
            .timeout(Duration::from_secs(4))
            .build();
        Ok(Self {
            url: url.origin().ascii_serialization(),
            agent,
        })
    }

    pub fn post(&self, envelope: &Envelope) -> Result<()> {
        post(&self.agent, &self.url, envelope)
    }

    pub fn fetch(&self, to: Id, after: i64, generation: &str) -> Result<Page> {
        let r = self
            .agent
            .get(&format!(
                "{}/v1/mailbox/{}?after={after}&generation={generation}",
                self.url,
                hex::encode(to),
            ))
            .call()?;
        if r.status() != 200 {
            return Err("mailbox returned an unexpected status".into());
        }
        let mut bytes = Vec::new();
        r.into_reader()
            .take((MAX_PACKET as i64 * PAGE_LIMIT + 2048) as u64 + 1)
            .read_to_end(&mut bytes)?;
        let page: Page = serde_json::from_slice(&bytes)?;
        if page.entries.len() > PAGE_LIMIT as usize
            || crate::parse_id(&page.generation).is_err()
            || page.entries.windows(2).any(|w| w[0].0 >= w[1].0)
            || page.entries.first().is_some_and(|entry| {
                entry.0
                    <= if page.generation == generation {
                        after
                    } else {
                        0
                    }
            })
        {
            return Err("mailbox returned an invalid page".into());
        }
        Ok(page)
    }
}

fn post(agent: &ureq::Agent, url: &str, envelope: &Envelope) -> Result<()> {
    let bytes = serde_json::to_vec(envelope)?;
    if bytes.len() > MAX_PACKET {
        return Err("message exceeds the mailbox packet size".into());
    }
    let r = agent
        .post(&format!("{url}/v1/mailbox/{}", envelope.recipient()))
        .set("Content-Type", "application/json")
        .send_bytes(&bytes)?;
    if r.status() != 201 {
        return Err("mailbox did not accept the packet".into());
    }
    Ok(())
}

pub struct Relay {
    server: Server,
    db: Connection,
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
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 recipient TEXT NOT NULL,
                 fingerprint TEXT NOT NULL,
                 expires INTEGER NOT NULL,
                 data BLOB NOT NULL,
                 UNIQUE(recipient, fingerprint)
             );
             CREATE INDEX IF NOT EXISTS spool_recipient ON spool(recipient, seq);
             CREATE INDEX IF NOT EXISTS spool_expiry ON spool(expires);
             CREATE TABLE IF NOT EXISTS generation(singleton INTEGER PRIMARY KEY CHECK (singleton = 1), id TEXT NOT NULL);",
        )?;
        db.execute(
            "INSERT OR IGNORE INTO generation VALUES (1, ?1)",
            [hex::encode(crate::crypto::random::<16>()?)],
        )?;
        let generation =
            db.query_row("SELECT id FROM generation WHERE singleton=1", [], |row| {
                row.get(0)
            })?;
        Ok(Self {
            server: Server::http(address)?,
            db,
            generation,
        })
    }

    pub fn address(&self) -> tiny_http::ListenAddr {
        self.server.server_addr()
    }

    pub fn serve(mut self) -> Result<()> {
        while let Ok(request) = self.server.recv() {
            self.handle(request)?;
        }
        Ok(())
    }

    fn handle(&mut self, mut request: Request) -> Result<()> {
        let result = match self.process(&mut request) {
            Ok(result) => result,
            Err(_) => (503, b"mailbox temporarily unavailable".to_vec()),
        };
        // A disconnected uploader does not take down other mailboxes.
        let response = Response::from_data(result.1)
            .with_status_code(StatusCode(result.0))
            .with_header(
                Header::from_bytes("Content-Type", "application/json").expect("static header"),
            )
            .with_header(Header::from_bytes("Cache-Control", "no-store").expect("static header"));
        let _ = request.respond(response);
        Ok(())
    }

    fn process(&mut self, request: &mut Request) -> Result<(u16, Vec<u8>)> {
        let (path, query) = request.url().split_once('?').unwrap_or((request.url(), ""));
        let Some(recipient) = path.strip_prefix("/v1/mailbox/") else {
            return Ok((404, vec![]));
        };
        let Ok(id) = crate::parse_id(recipient) else {
            return Ok((400, vec![]));
        };
        let recipient = hex::encode(id);
        if &Method::Post == request.method() {
            if !request.body_length().is_some_and(|len| len <= MAX_PACKET) {
                return Ok((413, vec![]));
            }
            let mut bytes = Vec::new();
            request
                .as_reader()
                .take(MAX_PACKET as u64 + 1)
                .read_to_end(&mut bytes)?;
            let Ok(envelope) = serde_json::from_slice::<Envelope>(&bytes) else {
                return Ok((400, vec![]));
            };
            if envelope.to != id || envelope.data.len() < 40 {
                return Ok((400, vec![]));
            }
            let fingerprint = envelope.fingerprint();
            let time = now();
            let tx = self.db.transaction()?;
            tx.execute("DELETE FROM spool WHERE expires < ?1", [time as i64])?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM spool WHERE recipient=?1 AND fingerprint=?2)",
                params![recipient, fingerprint],
                |row| row.get(0),
            )?;
            if !exists {
                let count: i64 =
                    tx.query_row("SELECT count(*) FROM spool", [], |row| row.get(0))?;
                let per: i64 = tx.query_row(
                    "SELECT count(*) FROM spool WHERE recipient=?1",
                    [&recipient],
                    |row| row.get(0),
                )?;
                if count >= MAX_RELAY || per >= MAX_MAILBOX {
                    tx.commit()?;
                    return Ok((429, vec![]));
                }
                tx.execute(
                    "INSERT INTO spool(recipient,fingerprint,expires,data) VALUES (?1,?2,?3,?4)",
                    params![recipient, fingerprint, (time + MAIL_TTL) as i64, bytes],
                )?;
            }
            tx.commit()?;
            Ok((201, vec![]))
        } else if &Method::Get == request.method() {
            let mut after = 0;
            let mut generation_matches = false;
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                if key == "after" {
                    after = value.parse::<i64>().unwrap_or(0);
                } else if key == "generation" {
                    generation_matches = value == self.generation.as_str();
                }
            }
            if !generation_matches {
                after = 0;
            }
            let mut stmt = self.db.prepare(
                "SELECT seq,data FROM spool WHERE recipient=?1 AND seq>?2 AND expires>=?3 ORDER BY seq LIMIT ?4",
            )?;
            let mut rows = stmt.query(params![recipient, after, now() as i64, PAGE_LIMIT])?;
            let mut entries = vec![];
            while let Some(row) = rows.next()? {
                entries.push((
                    row.get(0)?,
                    serde_json::from_slice(&row.get::<_, Vec<u8>>(1)?)?,
                ));
            }
            Ok((
                200,
                serde_json::to_vec(&Page {
                    generation: self.generation.clone(),
                    entries,
                })?,
            ))
        } else {
            Ok((405, vec![]))
        }
    }
}

pub fn announce(mut writer: impl Write, relay: &Relay) -> std::io::Result<()> {
    writeln!(writer, "Mailbox listening on http://{}", relay.address())
}
