use pairlink_transport::{Credential, Gateway, connect, get};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    thread,
};

fn credential(identity: u8, key: u8) -> Credential {
    Credential::new([identity; 16], [key; 32])
}

#[test]
fn fetches_from_configured_backend() {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_address = backend.local_addr().unwrap();
    let service = thread::spawn(move || {
        let (mut connection, _) = backend.accept().unwrap();
        let mut request = BufReader::new(&connection);
        let mut line = String::new();
        request.read_line(&mut line).unwrap();
        assert_eq!(line, "GET /health?detail=1 HTTP/1.1\r\n");
        while line != "\r\n" {
            line.clear();
            assert!(request.read_line(&mut line).unwrap() > 0);
        }
        connection
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                  Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            )
            .unwrap();
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let gateway = Gateway::new();
    gateway.enroll(credential(1, 41)).unwrap();
    let merchant = thread::spawn(move || {
        gateway
            .forward(listener.accept().unwrap().0, backend_address)
            .unwrap();
    });

    let response = get(&address, &credential(1, 41), "/health?detail=1").unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    assert_eq!(response.content_type.as_deref(), Some("text/plain"));
    merchant.join().unwrap();
    service.join().unwrap();
}

#[test]
fn denies_invalid_and_revoked_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let gateway = Gateway::new();
    gateway.enroll(credential(1, 41)).unwrap();
    gateway.enroll(credential(2, 42)).unwrap();
    assert!(gateway.enroll(credential(2, 49)).is_err());
    assert!(gateway.revoke(&[2; 16]).unwrap());
    let merchant = thread::spawn(move || {
        for _ in 0..2 {
            assert!(gateway.accept(listener.accept().unwrap().0).is_err());
        }
        let accepted = gateway.accept(listener.accept().unwrap().0).unwrap();
        assert_eq!(accepted.identity, [1; 16]);
        let mut stream = accepted.stream;
        let mut input = [0; 4];
        stream.read_exact(&mut input).unwrap();
        assert_eq!(&input, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.close().unwrap();
    });

    assert!(connect(&address, &credential(1, 49)).is_err());
    assert!(connect(&address, &credential(2, 42)).is_err());
    let mut stream = connect(&address, &credential(1, 41)).unwrap();
    stream.write_all(b"ping").unwrap();
    let mut output = Vec::new();
    stream.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"pong");
    merchant.join().unwrap();
}

#[test]
fn first_flights_only_offer_symmetric_key_establishment() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gateway_address = listener.local_addr().unwrap();
    let gateway = Gateway::new();
    gateway.enroll(credential(3, 43)).unwrap();
    let merchant = thread::spawn(move || {
        let mut stream = gateway.accept(listener.accept().unwrap().0).unwrap().stream;
        stream.write_all(b"ready").unwrap();
        stream.close().unwrap();
    });

    // Observe each first TLS record, then carry the encrypted connection as-is.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = proxy_listener.local_addr().unwrap().to_string();
    let proxy = thread::spawn(move || {
        let (client, _) = proxy_listener.accept().unwrap();
        let mut client_read = client.try_clone().unwrap();
        let mut client_write = client;
        let server = TcpStream::connect(gateway_address).unwrap();
        let mut server_read = server.try_clone().unwrap();
        let mut server_write = server;
        let sent = thread::spawn(move || {
            let hello = record(&mut client_read);
            server_write.write_all(&hello).unwrap();
            let _ = io::copy(&mut client_read, &mut server_write);
            server_write.shutdown(Shutdown::Write).unwrap();
            hello
        });
        let hello = record(&mut server_read);
        client_write.write_all(&hello).unwrap();
        let _ = io::copy(&mut server_read, &mut client_write);
        client_write.shutdown(Shutdown::Write).unwrap();
        (sent.join().unwrap(), hello)
    });

    let mut stream = connect(&address, &credential(3, 43)).unwrap();
    let mut output = Vec::new();
    stream.read_to_end(&mut output).unwrap();
    drop(stream);
    assert_eq!(output, b"ready");
    let (client_hello, server_hello) = proxy.join().unwrap();
    assert_hello(&client_hello, true);
    assert_hello(&server_hello, false);
    merchant.join().unwrap();
}

fn record(reader: &mut impl Read) -> Vec<u8> {
    let mut header = [0; 5];
    reader.read_exact(&mut header).unwrap();
    let extra = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut record = header.to_vec();
    record.resize(5 + extra, 0);
    reader.read_exact(&mut record[5..]).unwrap();
    record
}

fn assert_hello(record: &[u8], client: bool) {
    assert_eq!(record[0], 22); // Handshake
    assert_eq!(record[5], if client { 1 } else { 2 }); // ClientHello / ServerHello
    let hello = &record[9..];
    let mut cursor = 35 + hello[34] as usize;
    if client {
        cursor += 2 + u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
        cursor += 1 + hello[cursor] as usize;
    } else {
        cursor += 3;
    }
    let length = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
    cursor += 2;
    let end = cursor + length;
    let mut psk = false;
    let mut psk_ke = false;
    while cursor < end {
        let extension = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]);
        let size = u16::from_be_bytes([hello[cursor + 2], hello[cursor + 3]]) as usize;
        cursor += 4;
        match extension {
            10 | 42 | 51 => panic!("disallowed groups, early data or key share: {extension}"),
            41 => psk = true,
            45 => {
                assert_eq!(&hello[cursor..cursor + size], &[1, 0]);
                psk_ke = true;
            }
            _ => {}
        }
        cursor += size;
    }
    assert_eq!(cursor, end);
    assert!(psk);
    assert_eq!(psk_ke, client);
}

#[test]
fn openssl_can_use_the_gateway_in_psk_only_mode() {
    use std::{env, process::Command};

    // Opt-in interoperability check against a second TLS implementation.
    let Some(openssl) = env::var_os("PAIRLINK_TEST_OPENSSL") else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let identity = b"pairlink-test-id";
    let fixture = [7u8; 32];
    let gateway = Gateway::new();
    gateway.enroll(Credential::new(*identity, fixture)).unwrap();
    let merchant = thread::spawn(move || {
        // The OpenSSL default offers only psk_dhe_ke. Require psk_ke.
        assert!(gateway.accept(listener.accept().unwrap().0).is_err());
        let accepted = gateway.accept(listener.accept().unwrap().0).unwrap();
        assert_eq!(accepted.identity, *identity);
        let mut stream = accepted.stream;
        stream.write_all(b"independent TLS implementation").unwrap();
        stream.close().unwrap();
    });

    let run = |allow_psk_only: bool| {
        let mut cmd = Command::new(&openssl);
        cmd.args([
            "s_client",
            "-connect",
            &address,
            "-tls1_3",
            "-ciphersuites",
            "TLS_CHACHA20_POLY1305_SHA256",
            "-psk_identity",
            std::str::from_utf8(identity).unwrap(),
            "-psk",
            &"07".repeat(32), // Published, disposable fixture for this loopback test.
            "-quiet",
        ]);
        if allow_psk_only {
            cmd.arg("-allow_no_dhe_kex");
        }
        cmd.output().unwrap()
    };

    assert!(!run(false).status.success());
    let result = run(true);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"independent TLS implementation");
    merchant.join().unwrap();
}
