//! Symmetric TLS 1.3 streams and a read-only HTTP service gateway.

mod http;
mod tls;

pub use http::{HttpResponse, get};
pub use tls::{Accepted, Credential, Gateway, TlsStream, connect};
