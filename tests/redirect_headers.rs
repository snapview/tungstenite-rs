#![cfg(feature = "handshake")]
#![allow(clippy::result_large_err)]

use http::Uri;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc::channel,
    thread::{sleep, spawn},
    time::Duration,
};
use tungstenite::{
    accept_hdr, connect,
    handshake::server::{Request, Response},
    ClientRequestBuilder,
};

fn read_request(sock: &mut impl Read) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = sock.read(&mut tmp).unwrap();
        buf.extend_from_slice(&tmp[..n]);
        if n == 0 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn header<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

/// Every redirect hop is a separate opening handshake against a possibly different
/// origin, so credentials supplied for the first hop must not follow it, and `Host`
/// and `Sec-WebSocket-Key` have to describe the hop that is actually being made.
#[test]
fn redirect_hop_headers() {
    let _ = env_logger::try_init();

    spawn(|| {
        sleep(Duration::from_secs(10));
        eprintln!("Unit test executed too long, perhaps stuck on WOULDBLOCK...");
        std::process::exit(1);
    });

    let redirector = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirector_port = redirector.local_addr().unwrap().port();
    let target_port = target.local_addr().unwrap().port();

    let (first_tx, first_rx) = channel();
    let (second_tx, second_rx) = channel();

    // First hop: answer the handshake with a redirect to a different port (origin).
    let redirect_thread = spawn(move || {
        let (mut sock, _) = redirector.accept().unwrap();
        let raw = read_request(&mut sock);
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: ws://127.0.0.1:{target_port}/\r\nContent-Length: 0\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).unwrap();
        sock.flush().unwrap();
        first_tx.send(raw).unwrap();
    });

    // Second hop: record what the redirect target was actually sent.
    let target_thread = spawn(move || {
        let (stream, _) = target.accept().unwrap();
        let callback = |req: &Request, response: Response| {
            let headers = req.headers();
            let value = |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_owned());
            let seen = (value("authorization"), value("host"), value("sec-websocket-key"));
            second_tx.send(seen).unwrap();
            Ok(response)
        };
        let mut ws = accept_hdr(stream, callback).unwrap();
        let _ = ws.read();
    });

    let uri: Uri = format!("ws://127.0.0.1:{redirector_port}/").parse().unwrap();
    let builder =
        ClientRequestBuilder::new(uri).with_header("Authorization", "Bearer super-secret-token");

    let (client, _) = connect(builder).unwrap();
    drop(client);

    let first = first_rx.recv().unwrap();
    let (auth, host, key) = second_rx.recv().unwrap();
    redirect_thread.join().unwrap();
    target_thread.join().unwrap();

    let expected_host = format!("127.0.0.1:{target_port}");
    let first_key = header(&first, "Sec-WebSocket-Key").expect("no nonce on the first hop");

    assert_eq!(auth, None, "`Authorization` leaked to the redirect target");
    assert_eq!(host.as_deref(), Some(expected_host.as_str()), "`Host` still names the first hop");
    assert_ne!(key.as_deref(), Some(first_key), "the nonce of the first hop was reused");
}
