use mbedtls_rs_sys::*;
use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::{c_int, c_void},
    io::{self, Read, Write},
    mem::MaybeUninit,
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    ptr,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKET_POLL: Duration = Duration::from_millis(2);
const CIPHERS: [c_int; 2] = [MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256 as c_int, 0];
const TLS13: mbedtls_ssl_protocol_version = mbedtls_ssl_protocol_version_MBEDTLS_SSL_VERSION_TLS1_3;

// The embedded Mbed TLS build has no PSA threading hooks. Each C call is
// serialized, and socket callbacks remain nonblocking while the lock is held.
static NATIVE_TLS: Mutex<()> = Mutex::new(());

pub struct Credential {
    identity: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl Credential {
    pub fn new(identity: [u8; 16], key: [u8; 32]) -> Self {
        Self {
            identity,
            key: Zeroizing::new(key),
        }
    }

    pub fn identity(&self) -> &[u8; 16] {
        &self.identity
    }
}

type Keyring = Arc<RwLock<HashMap<[u8; 16], Zeroizing<[u8; 32]>>>>;

#[derive(Default, Clone)]
pub struct Gateway {
    keys: Keyring,
}

pub struct Accepted {
    pub identity: [u8; 16],
    pub stream: TlsStream,
}

impl Gateway {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enroll(&self, credential: Credential) -> io::Result<()> {
        let mut keys = self
            .keys
            .write()
            .map_err(|_| io::Error::other("TLS credential store poisoned"))?;
        match keys.entry(credential.identity) {
            Entry::Vacant(entry) => {
                entry.insert(credential.key);
                Ok(())
            }
            Entry::Occupied(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "PSK identity already enrolled",
            )),
        }
    }

    pub fn revoke(&self, identity: &[u8; 16]) -> io::Result<bool> {
        let mut keys = self
            .keys
            .write()
            .map_err(|_| io::Error::other("TLS credential store poisoned"))?;
        Ok(keys.remove(identity).is_some())
    }

    pub fn accept(&self, stream: TcpStream) -> io::Result<Accepted> {
        let stream = TlsStream::start(stream, None, Some(self.keys.clone()))?;
        let identity = stream.context.identity.ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "missing PSK identity")
        })?;
        Ok(Accepted { identity, stream })
    }
}

pub fn connect(address: &str, credential: &Credential) -> io::Result<TlsStream> {
    TlsStream::start(dial(address)?, Some(credential), None)
}

pub(crate) fn dial(address: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::InvalidInput, "no socket address");
    let deadline = Instant::now() + IO_TIMEOUT;
    for candidate in address.to_socket_addrs()? {
        let at_most = deadline.saturating_duration_since(Instant::now());
        if at_most.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match TcpStream::connect_timeout(&candidate, at_most) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

struct ConnectionContext {
    socket: TcpStream,
    keys: Option<Keyring>,
    identity: Option<[u8; 16]>,
    error: Option<io::Error>,
}

pub struct TlsStream {
    // A Box keeps each argument retained by Mbed TLS stable across Rust moves.
    ssl: Box<mbedtls_ssl_context>,
    config: Box<mbedtls_ssl_config>,
    context: Box<ConnectionContext>,
    eof: bool,
    failed: bool,
    deadline: Option<Instant>,
}

impl TlsStream {
    fn start(
        socket: TcpStream,
        psk: Option<&Credential>,
        keys: Option<Keyring>,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let mut stream = Self {
            ssl: Box::new(mbedtls_ssl_context::default()),
            config: Box::new(mbedtls_ssl_config::default()),
            context: Box::new(ConnectionContext {
                socket,
                keys,
                identity: None,
                error: None,
            }),
            eof: false,
            failed: false,
            deadline: None,
        };
        {
            let _native = NATIVE_TLS
                .lock()
                .map_err(|_| io::Error::other("TLS native lock poisoned"))?;
            let endpoint = if psk.is_some() {
                MBEDTLS_SSL_IS_CLIENT
            } else {
                MBEDTLS_SSL_IS_SERVER
            };
            // SAFETY: initialized contexts have exclusive, stable storage until
            // Drop, and all native operations hold NATIVE_TLS.
            unsafe {
                mbedtls_ssl_init(&mut *stream.ssl);
                mbedtls_ssl_config_init(&mut *stream.config);
                check(psa_crypto_init(), "PSA initialization")?;
                check(
                    mbedtls_ssl_config_defaults(
                        &mut *stream.config,
                        endpoint as c_int,
                        MBEDTLS_SSL_TRANSPORT_STREAM as c_int,
                        MBEDTLS_SSL_PRESET_DEFAULT as c_int,
                    ),
                    "TLS configuration",
                )?;
                stream.config.private_min_tls_version = TLS13;
                stream.config.private_max_tls_version = TLS13;
                mbedtls_ssl_conf_tls13_key_exchange_modes(
                    &mut *stream.config,
                    MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK as c_int,
                );
                mbedtls_ssl_conf_ciphersuites(&mut *stream.config, CIPHERS.as_ptr());
                mbedtls_ssl_conf_rng(&mut *stream.config, Some(fill_random), ptr::null_mut());
                let ctx = ptr::from_mut(&mut *stream.context).cast();
                if let Some(credential) = psk {
                    mbedtls_ssl_conf_session_tickets(
                        &mut *stream.config,
                        MBEDTLS_SSL_SESSION_TICKETS_DISABLED as c_int,
                    );
                    check(
                        mbedtls_ssl_conf_psk(
                            &mut *stream.config,
                            credential.key.as_ptr(),
                            credential.key.len(),
                            credential.identity.as_ptr(),
                            credential.identity.len(),
                        ),
                        "PSK configuration",
                    )?;
                } else {
                    mbedtls_ssl_conf_new_session_tickets(&mut *stream.config, 0);
                    mbedtls_ssl_conf_psk_cb(&mut *stream.config, Some(resolve_key), ctx);
                }
                check(
                    mbedtls_ssl_setup(&mut *stream.ssl, &*stream.config),
                    "TLS setup",
                )?;
                mbedtls_ssl_set_bio(&mut *stream.ssl, ctx, Some(send), Some(receive), None);
            }
        }
        let code = stream.run(|ssl| unsafe { mbedtls_ssl_handshake(ssl) })?;
        check(code, "TLS handshake")?;
        Ok(stream)
    }

    fn run(&mut self, operation: impl Fn(*mut mbedtls_ssl_context) -> c_int) -> io::Result<c_int> {
        if self.failed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let deadline = Instant::now() + IO_TIMEOUT;
        let deadline = self
            .deadline
            .map_or(deadline, |cutoff| cutoff.min(deadline));
        self.context.error = None;
        loop {
            if Instant::now() >= deadline {
                self.failed = true;
                return Err(io::ErrorKind::TimedOut.into());
            }
            let code = {
                let _native = NATIVE_TLS
                    .lock()
                    .map_err(|_| io::Error::other("TLS native lock poisoned"))?;
                operation(&mut *self.ssl)
            };
            if let Some(error) = self.context.error.take() {
                self.failed = true;
                return Err(error);
            }
            if code != MBEDTLS_ERR_SSL_WANT_READ && code != MBEDTLS_ERR_SSL_WANT_WRITE {
                self.failed = code < 0 && code != MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
                return Ok(code);
            }
            std::thread::sleep(SOCKET_POLL);
        }
    }

    pub(crate) fn bound_http_transaction(&mut self) {
        self.deadline = Some(Instant::now() + IO_TIMEOUT);
    }

    pub fn close(&mut self) -> io::Result<()> {
        let code = self.run(|ssl| unsafe { mbedtls_ssl_close_notify(ssl) })?;
        check(code, "TLS close")
    }
}

impl Read for TlsStream {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        if destination.is_empty() || self.eof {
            return Ok(0);
        }
        let output = destination.as_mut_ptr();
        let code = self.run(|ssl| unsafe { mbedtls_ssl_read(ssl, output, destination.len()) })?;
        if code == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY {
            self.eof = true;
            return Ok(0);
        }
        if code == 0 {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS peer disconnected without close-notify",
            ));
        }
        check(code, "TLS read")?;
        Ok(code as usize)
    }
}

impl Write for TlsStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let code =
            self.run(|ssl| unsafe { mbedtls_ssl_write(ssl, input.as_ptr(), input.len()) })?;
        check(code, "TLS write")?;
        Ok(code as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        let _native = NATIVE_TLS.lock().unwrap_or_else(|error| error.into_inner());
        // SAFETY: free the SSL context before its borrowed configuration and
        // socket callbacks. The boxes then release their own allocations.
        unsafe {
            mbedtls_ssl_free(&mut *self.ssl);
            mbedtls_ssl_config_free(&mut *self.config);
        }
    }
}

fn check(code: c_int, stage: &str) -> io::Result<()> {
    if code >= 0 {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{stage} failed (-0x{:04x})",
        -code
    )))
}

unsafe extern "C" fn send(ctx: *mut c_void, input: *const u8, len: usize) -> c_int {
    // SAFETY: Mbed TLS passes back our live context and a readable byte buffer.
    if len == 0 {
        return 0;
    }
    let context = unsafe { &mut *ctx.cast::<ConnectionContext>() };
    let input = unsafe { std::slice::from_raw_parts(input, len) };
    match (&context.socket).write(input) {
        Ok(count) => count as c_int,
        Err(error) if retry(&error) => MBEDTLS_ERR_SSL_WANT_WRITE,
        Err(error) => {
            context.error = Some(error);
            MBEDTLS_ERR_SSL_INTERNAL_ERROR
        }
    }
}

unsafe extern "C" fn receive(ctx: *mut c_void, output: *mut u8, len: usize) -> c_int {
    // SAFETY: Mbed TLS passes back our live context and a writable byte buffer.
    if len == 0 {
        return 0;
    }
    let context = unsafe { &mut *ctx.cast::<ConnectionContext>() };
    let output = unsafe {
        ptr::write_bytes(output, 0, len);
        std::slice::from_raw_parts_mut(output, len)
    };
    match (&context.socket).read(output) {
        Ok(count) => count as c_int,
        Err(error) if retry(&error) => MBEDTLS_ERR_SSL_WANT_READ,
        Err(error) => {
            context.error = Some(error);
            MBEDTLS_ERR_SSL_INTERNAL_ERROR
        }
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

unsafe extern "C" fn resolve_key(
    ctx: *mut c_void,
    ssl: *mut mbedtls_ssl_context,
    identity: *const u8,
    len: usize,
) -> c_int {
    if len != 16 || identity.is_null() {
        return -1;
    }
    // SAFETY: Mbed TLS supplies the live callback context and a buffer of len bytes.
    let context = unsafe { &mut *ctx.cast::<ConnectionContext>() };
    let identity = unsafe { *identity.cast::<[u8; 16]>() };
    let Some(keys) = context.keys.as_ref().and_then(|keys| keys.read().ok()) else {
        return -1;
    };
    let Some(key) = keys.get(&identity) else {
        return -1;
    };
    let code = unsafe { mbedtls_ssl_set_hs_psk(ssl, key.as_ptr(), key.len()) };
    if code == 0 {
        context.identity = Some(identity);
    }
    code
}

unsafe extern "C" fn fill_random(_ctx: *mut c_void, output: *mut u8, len: usize) -> c_int {
    if len == 0 {
        return 0;
    }
    // SAFETY: Called by Mbed TLS with a writable buffer of len bytes.
    let bytes = unsafe { std::slice::from_raw_parts_mut(output.cast::<MaybeUninit<u8>>(), len) };
    match getrandom::fill_uninit(bytes) {
        Ok(_) => 0,
        Err(_) => MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED,
    }
}

// The vendored Mbed TLS configuration uses the PSA external RNG hook.
#[unsafe(no_mangle)]
unsafe extern "C" fn mbedtls_psa_external_get_random(
    ctx: *mut c_void,
    output: *mut u8,
    len: usize,
    produced: *mut usize,
) -> c_int {
    if unsafe { fill_random(ctx, output, len) } != 0 {
        return -148; // PSA_ERROR_INSUFFICIENT_ENTROPY
    }
    // SAFETY: PSA passes a valid out parameter for the number of bytes supplied.
    unsafe { *produced = len };
    0
}

pub(crate) fn permitted_backend(backend: SocketAddr) -> io::Result<()> {
    if backend.ip().is_loopback() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP backend must have a loopback address",
        ))
    }
}
