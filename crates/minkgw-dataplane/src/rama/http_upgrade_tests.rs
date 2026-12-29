//! A client cannot switch its connection to HTTP in another form. The backend
//! would get the requests in the tunnel without routing, `ExternalAuth` and
//! header changes. Other upgrades, such as WebSocket, still work.

use std::net::SocketAddr;
use std::sync::Arc;

use rama::ServiceInput;
use rama::http::server::HttpServer;
use rama::rt::Executor;
use tokio::io::{AsyncWriteExt, DuplexStream};

use super::client::Upstream;
use super::ext_authz_tests::{base_route, proxy_with_client};
use super::request_effects_tests::{listener, snapshot};
use super::upgrade_tests::arrived;

const HOST: &str = "app.example.com";

/// A client that has asked for an upgrade with the `Upgrade` lines `offer`, the
/// backend's end of its connection, and the request head that arrived there.
async fn ask_for(offer: &[&str]) -> (DuplexStream, DuplexStream, String) {
    let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let (near, mut backend) = tokio::io::duplex(1 << 16);
    let upstream = Upstream::new(Executor::default());
    upstream.add_idle(addr, near).await;
    let route = base_route("default", "web", addr.port());
    let snap = snapshot(
        vec![listener(HOST, vec![route])],
        &[("default", "web", addr)],
    );
    let server =
        HttpServer::auto(Executor::default()).service(Arc::new(proxy_with_client(snap, upstream)));
    let (mut client, accepted) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let _ = rama::Service::serve(&server, ServiceInput::new(accepted)).await;
    });

    let offer: String = offer.iter().map(|o| format!("upgrade: {o}\r\n")).collect();
    let request = format!(
        "GET /public HTTP/1.1\r\nhost: {HOST}\r\nconnection: Upgrade\r\n{offer}\
         http2-settings: AAMAAABkAAQAAP__\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let (head, _) = arrived(&mut backend).await;
    assert!(head.starts_with("GET /public HTTP/1.1\r\n"), "{head}");
    (client, backend, head)
}

/// The headers of `head` that take part in an upgrade, sorted. Names are in
/// lower case, values as received.
fn upgrade_lines(head: &str) -> Vec<String> {
    let names = ["connection", "upgrade", "http2-settings"];
    let mut lines: Vec<_> = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .filter(|(name, _)| names.contains(&name.as_str()))
        .map(|(name, value)| format!("{name}:{value}"))
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn upgrade_lines_are_found_in_any_case() {
    let head = "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: SPDY/3.1\r\nHTTP2-Settings: AAMA\r\n\r\n";
    let expected = ["http2-settings: AAMA", "upgrade: SPDY/3.1"];
    assert_eq!(upgrade_lines(head), expected);
}

#[tokio::test(start_paused = true)]
async fn an_upgrade_to_another_form_of_http_is_not_offered_to_the_backend() {
    for offer in [
        &["h2c"][..],
        &["H2C"],
        &["h2c-14"],
        &["h2"],
        &["HTTP/2.0"],
        &["TLS/1.2, HTTP/1.1"],
        &["h2c", "h2c, "],
    ] {
        let (mut client, mut backend, head) = ask_for(offer).await;
        assert_eq!(upgrade_lines(&head), [""; 0], "{offer:?}: {head}");

        // The client goes on with HTTP/1.1, and each request is routed.
        for next in ["/next", "/last"] {
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
            backend.write_all(answer).await.unwrap();
            let (answer, closed) = arrived(&mut client).await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(!closed, "{offer:?}");
            let request = format!("GET {next} HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let (head, _) = arrived(&mut backend).await;
            let line = format!("GET {next} HTTP/1.1\r\n");
            assert!(head.starts_with(&line), "{offer:?}: {head}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_upgrade_to_another_protocol_is_offered_to_the_backend() {
    for (offer, forwarded) in [
        (&["websocket"][..], "websocket"),
        (&["websocket, h2c"], "websocket"),
        (&["h2c", "websocket"], "websocket"),
        (&["TLS/1.2, SPDY/3.1 , websocket"], "SPDY/3.1, websocket"),
    ] {
        let (mut client, mut backend, head) = ask_for(offer).await;
        let expected = ["connection: upgrade", &format!("upgrade: {forwarded}")];
        assert_eq!(upgrade_lines(&head), expected, "{offer:?}: {head}");

        let answer = b"HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
        backend.write_all(answer).await.unwrap();
        let (answer, _) = arrived(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
        client.write_all(b"ping").await.unwrap();
        assert_eq!(arrived(&mut backend).await, ("ping".into(), false));
    }
}
