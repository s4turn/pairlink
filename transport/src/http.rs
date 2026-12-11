use crate::tls::{Credential, Gateway, IO_TIMEOUT, connect, dial, permitted_backend};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_PATH: usize = 2048;

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: Option<String>,
}

pub fn get(address: &str, credential: &Credential, path: &str) -> io::Result<HttpResponse> {
    validate_path(path)?;
    validate_header_value(address)?;
    let mut conn = connect(address, credential)?;
    conn.bound_http_transaction();
    send_request(&mut conn, address, path)?;
    read_response(&mut BufReader::new(conn))
}

impl Gateway {
    /// Forward one authenticated GET to a configured local service.
    ///
    /// All enrolled keys may access this backend. Services that need different
    /// permissions per caller should use `accept` and authorize the returned identity.
    pub fn forward(&self, socket: TcpStream, backend: SocketAddr) -> io::Result<()> {
        permitted_backend(backend)?;
        let mut conn = self.accept(socket)?.stream;
        conn.bound_http_transaction();
        let mut input = BufReader::new(&mut conn);
        let path = match read_request(&mut input) {
            Ok(path) => path,
            Err(_) => {
                send_response(&mut conn, 400, None, b"Expected a single HTTP GET")?;
                return conn.close();
            }
        };

        let result = get_backend(backend, &path);
        match result {
            Ok(response) => send_response(
                &mut conn,
                response.status,
                response.content_type.as_deref(),
                &response.body,
            )?,
            Err(_) => send_response(&mut conn, 502, None, b"Upstream service unavailable")?,
        }
        conn.close()
    }
}

fn get_backend(backend: SocketAddr, path: &str) -> io::Result<HttpResponse> {
    let mut socket = dial(backend)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    send_request(&mut socket, &backend.to_string(), path)?;
    read_response(&mut BufReader::new(socket))
}

fn read_request(input: &mut impl BufRead) -> io::Result<String> {
    let head = read_head(input)?;
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut request = httparse::Request::new(&mut headers);
    request
        .parse(&head)
        .map_err(|_| invalid("invalid HTTP request"))?;
    if request.method != Some("GET")
        || header(request.headers, "Transfer-Encoding")?.is_some()
        || content_length(request.headers)?.unwrap_or(0) != 0
    {
        return Err(invalid("only a single GET without a body is supported"));
    }
    let path = request.path.ok_or_else(|| invalid("missing path"))?;
    validate_path(path)?;
    Ok(path.to_owned())
}

fn read_response(input: &mut impl BufRead) -> io::Result<HttpResponse> {
    let head = read_head(input)?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    response
        .parse(&head)
        .map_err(|_| invalid("invalid HTTP response"))?;
    let status = response
        .code
        .ok_or_else(|| invalid("missing HTTP status"))?;
    if !(200..600).contains(&status) {
        return Err(invalid("unsupported HTTP status"));
    }
    let content_type = header(response.headers, "Content-Type")?.map(|value| value.to_owned());
    let length = content_length(response.headers)?;
    let encoding = header(response.headers, "Transfer-Encoding")?;
    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if let Some(encoding) = encoding {
        if length.is_some() || !encoding.eq_ignore_ascii_case("chunked") {
            return Err(invalid("invalid HTTP transfer framing"));
        }
        read_chunks(input)?
    } else if let Some(length) = length {
        let mut body = vec![0; length];
        input.read_exact(&mut body)?;
        body
    } else {
        let mut body = Vec::new();
        input.take(MAX_BODY as u64 + 1).read_to_end(&mut body)?;
        if body.len() > MAX_BODY {
            return Err(invalid("HTTP body too large"));
        }
        body
    };
    Ok(HttpResponse {
        status,
        body,
        content_type,
    })
}

fn read_head(input: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut bounded = input.take(MAX_HEAD as u64);
    loop {
        let previous = head.len();
        if bounded.read_until(b'\n', &mut head)? == 0 {
            return Err(invalid("incomplete or oversized HTTP headers"));
        }
        if &head[previous..] == b"\r\n" {
            return Ok(head);
        }
        if !head.ends_with(b"\r\n") {
            return Err(invalid("invalid HTTP header line"));
        }
    }
}

fn read_chunks(input: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        input.take(256).read_until(b'\n', &mut line)?;
        let value = line
            .strip_suffix(b"\r\n")
            .and_then(|line| line.split(|byte| *byte == b';').next())
            .and_then(|value| std::str::from_utf8(value).ok())
            .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| invalid("invalid HTTP chunk size"))?;
        let count =
            usize::from_str_radix(value, 16).map_err(|_| invalid("invalid HTTP chunk size"))?;
        if count == 0 {
            read_head(input)?;
            return Ok(body);
        }
        let offset = body.len();
        let next = offset
            .checked_add(count)
            .filter(|next| *next <= MAX_BODY)
            .ok_or_else(|| invalid("HTTP body too large"))?;
        body.resize(next, 0);
        input.read_exact(&mut body[offset..])?;
        let mut end = [0; 2];
        input.read_exact(&mut end)?;
        if end != *b"\r\n" {
            return Err(invalid("invalid HTTP chunk terminator"));
        }
    }
}

fn content_length(headers: &[httparse::Header<'_>]) -> io::Result<Option<usize>> {
    header(headers, "Content-Length")?
        .map(|len| {
            if len.is_empty() || !len.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid("invalid Content-Length"));
            }
            len.parse::<usize>()
                .ok()
                .filter(|len| *len <= MAX_BODY)
                .ok_or_else(|| invalid("invalid or oversized Content-Length"))
        })
        .transpose()
}

fn header<'a>(headers: &'a [httparse::Header<'a>], name: &str) -> io::Result<Option<&'a str>> {
    let mut matched = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(name));
    let Some(first) = matched.next() else {
        return Ok(None);
    };
    if matched.next().is_some() {
        return Err(invalid("duplicate HTTP header"));
    }
    let value = std::str::from_utf8(first.value).map_err(|_| invalid("invalid HTTP header"))?;
    validate_header_value(value)?;
    Ok(Some(value))
}

fn validate_path(path: &str) -> io::Result<()> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > MAX_PATH
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'#' | b'\\'))
    {
        return Err(invalid("use an HTTP path beginning with /"));
    }
    Ok(())
}

fn validate_header_value(value: &str) -> io::Result<()> {
    if value.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
        Ok(())
    } else {
        Err(invalid("invalid HTTP header value"))
    }
}

fn send_request(output: &mut impl Write, host: &str, path: &str) -> io::Result<()> {
    write!(
        output,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
}

fn send_response(
    output: &mut impl Write,
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
) -> io::Result<()> {
    let content_type = content_type.unwrap_or("application/octet-stream");
    write!(
        output,
        "HTTP/1.1 {status} \r\nConnection: close\r\nContent-Type: {content_type}\r\n"
    )?;
    if status != 204 && status != 304 {
        write!(output, "Content-Length: {}\r\n", body.len())?;
    }
    output.write_all(b"\r\n")?;
    output.write_all(body)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
