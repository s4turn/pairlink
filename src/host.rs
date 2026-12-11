use crate::{Result, Vault};
use pairlink_transport::Gateway;
use serde_json::{json, Value};
use std::{
    net::{SocketAddr, TcpListener},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

pub struct ServiceHost {
    listener: SocketAddr,
    backend: SocketAddr,
    service: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl ServiceHost {
    pub fn start(
        vault: Vault,
        service: &str,
        listen: SocketAddr,
        backend: SocketAddr,
    ) -> Result<Self> {
        validate(&vault, service, backend)?;
        let listener = TcpListener::bind(listen)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = thread::Builder::new()
            .name("pairlink-gateway".into())
            .spawn({
                let stop = Arc::clone(&stop);
                let service = service.to_owned();
                move || {
                    let _ = serve(listener, vault, service, backend, Some(stop));
                }
            })?;
        Ok(Self {
            listener: address,
            backend,
            service: service.to_owned(),
            stop,
            thread: Some(thread),
        })
    }

    pub fn status(&self) -> Value {
        json!({"running":self.thread.as_ref().is_some_and(|thread| !thread.is_finished()),
            "listen":self.listener.to_string(), "backend":self.backend.to_string(), "service":self.service})
    }
}

impl Drop for ServiceHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn validate(vault: &Vault, service: &str, backend: SocketAddr) -> Result<()> {
    if !backend.ip().is_loopback() {
        return Err("the HTTP backend must be bound to a loopback address".into());
    }
    vault.service_credentials(service)?;
    Ok(())
}

pub fn run_gateway(
    vault: Vault,
    service: &str,
    listen: SocketAddr,
    backend: SocketAddr,
) -> Result<()> {
    validate(&vault, service, backend)?;
    let listener = TcpListener::bind(listen)?;
    println!(
        "TLS-PSK gateway for {service} listening on {}",
        listener.local_addr()?
    );
    serve(listener, vault, service.to_owned(), backend, None)
}

fn serve(
    listener: TcpListener,
    vault: Vault,
    service: String,
    backend: SocketAddr,
    stop: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let vault = Arc::new(vault);
    let service = Arc::new(service);
    let active = Arc::new(AtomicUsize::new(0));
    while stop
        .as_ref()
        .is_none_or(|flag| !flag.load(Ordering::Acquire))
    {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if active.fetch_add(1, Ordering::Relaxed) >= 32 {
            active.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let vault = Arc::clone(&vault);
        let service = Arc::clone(&service);
        let permit = Permit(Arc::clone(&active));
        // Moving the permit into the closure also releases it if spawning fails.
        let _ = thread::Builder::new().spawn(move || {
            let _permit = permit;
            let _ = forward(&vault, &service, stream, backend);
        });
    }
    Ok(())
}

struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn forward(
    vault: &Vault,
    service: &str,
    stream: std::net::TcpStream,
    backend: SocketAddr,
) -> Result<()> {
    let gateway = Gateway::new();
    for credential in vault.service_credentials(service)? {
        gateway.enroll(credential)?;
    }
    gateway.forward(stream, backend)?;
    Ok(())
}
