use crate::{crypto::verify, Result, Vault};
use std::net::SocketAddr;
use tiny_http::{Header, Method, Response, Server, StatusCode};

const BRIDGE_DOMAIN: &[u8] = b"pairlink loopback HTTP credential";

pub struct Bridge {
    listener: Server,
    vault: Vault,
    bearer_digest: [u8; 32],
}

impl Bridge {
    pub fn bind(vault: Vault, listen: SocketAddr, bearer: &[u8]) -> Result<Self> {
        if !listen.ip().is_loopback() {
            return Err("the desktop HTTP bridge must listen on loopback".into());
        }
        if bearer.len() != 64 || !bearer.iter().all(u8::is_ascii_hexdigit) {
            return Err("the bridge token must be a private 64-character hex string".into());
        }
        let bearer_digest = crate::crypto::mac(&crate::crypto::hash(BRIDGE_DOMAIN), bearer);
        Ok(Self {
            listener: Server::http(listen)?,
            vault,
            bearer_digest,
        })
    }

    pub fn address(&self) -> tiny_http::ListenAddr {
        self.listener.server_addr()
    }

    pub fn serve(self, peer: &str, service: &str, remote: &str) -> Result<()> {
        // Validate the selected relationship before opening it to desktop clients.
        self.vault
            .client_credential(crate::parse_id(peer)?, service, None)?;
        while let Ok(request) = self.listener.recv() {
            let mut auth = request
                .headers()
                .iter()
                .filter(|h| h.field.equiv("Authorization"));
            let authorized = auth
                .next()
                .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
                .filter(|token| token.len() == 64 && auth.next().is_none())
                .is_some_and(|token| {
                    verify(
                        &crate::crypto::hash(BRIDGE_DOMAIN),
                        token.as_bytes(),
                        &self.bearer_digest,
                    )
                    .is_ok()
                });
            let (status, body) = if !authorized {
                (401, b"bridge credential required".to_vec())
            } else if request.method() != &Method::Get {
                (405, b"use GET".to_vec())
            } else {
                match self
                    .vault
                    .fetch_service(peer, service, remote, request.url())
                {
                    Ok(response) => (response.status, response.body),
                    Err(_) => (502, b"paired service unavailable".to_vec()),
                }
            };
            // A browser should not execute markup received from an arbitrary service.
            let response = Response::from_data(body)
                .with_status_code(StatusCode(status))
                .with_header(
                    Header::from_bytes("Content-Type", "application/octet-stream")
                        .expect("static header"),
                )
                .with_header(
                    Header::from_bytes("X-Content-Type-Options", "nosniff").expect("static header"),
                )
                .with_header(
                    Header::from_bytes("Cache-Control", "no-store").expect("static header"),
                );
            let _ = request.respond(response);
        }
        Ok(())
    }
}
