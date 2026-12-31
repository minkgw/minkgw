//! WebSockets through the HTTP server and the proxy, on the paused clock: the
//! idle timeout, and the response headers of the `101`.
//!
//! Both peers use in-memory connections. The driver never lets the runtime go
//! idle, so time moves only when a test advances it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rama::ServiceInput;
use rama::graceful::Shutdown;
use rama::http::server::HttpServer;
use rama::rt::Executor;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use minkgw_dataplane_core::router::{CorsConfig, PathRoute};

use super::client::Upstream;
use super::ext_authz_tests::{base_route, proxy_with_client};
use super::request_effects_tests::{listener, snapshot};

const HOST: &str = "app.example.com";
const IDLE: Duration = Duration::from_secs(3600);
const MS: Duration = Duration::from_millis(1);

/// Let every task run until it waits. Yielding keeps the runtime busy.
async fn settle() {
    let now = Instant::now();
    for _ in 0..256 {
        tokio::task::yield_now().await;
    }
    assert_eq!(Instant::now(), now, "the clock moved by itself");
}

async fn advance(by: Duration) {
    tokio::time::advance(by).await;
    settle().await;
}

/// Everything that has arrived on `io`, without waiting for more, and whether
/// the proxy has closed it.
pub(super) async fn arrived(io: &mut DuplexStream) -> (String, bool) {
    settle().await;
    let mut raw = Vec::new();
    loop {
        tokio::select! {
            biased;
            n = io.read_buf(&mut raw) => if n.unwrap() == 0 {
                return (String::from_utf8(raw).unwrap(), true);
            },
            () = std::future::ready(()) => {
                return (String::from_utf8(raw).unwrap(), false);
            }
        }
    }
}

/// An open WebSocket through a proxy that has been told to drain.
struct WebSocket {
    client: DuplexStream,
    backend: DuplexStream,
    drained: JoinHandle<()>,
}

async fn web_socket(idle: Option<Duration>) -> WebSocket {
    let answer = "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
    web_socket_with(idle, |_| {}, "", answer).await.0
}

/// A WebSocket over a route that `configure` changes, opened by a request with
/// the header lines `asked` and the backend's `answer`, and the head of the
/// response that the client got.
async fn web_socket_with(
    idle: Option<Duration>,
    configure: impl FnOnce(&mut PathRoute),
    asked: &str,
    answer: &str,
) -> (WebSocket, String) {
    let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let (near, mut backend) = tokio::io::duplex(1 << 16);
    let upstream = Upstream::new(Executor::default());
    upstream.add_idle(addr, near).await;
    let mut route = base_route("default", "web", addr.port());
    configure(&mut route);
    let snap = snapshot(
        vec![listener(HOST, vec![route])],
        &[("default", "web", addr)],
    );

    let (sigterm, signal) = oneshot::channel::<()>();
    let shutdown = Shutdown::new(async move {
        let _ = signal.await;
    });
    let exec = Executor::graceful(shutdown.guard());
    let proxy = proxy_with_client(snap, upstream).with_upgrades(exec.clone(), idle);
    let server = HttpServer::auto(exec.clone()).service(Arc::new(proxy));
    let (mut client, accepted) = tokio::io::duplex(1 << 16);
    exec.spawn_task(async move {
        let _ = rama::Service::serve(&server, ServiceInput::new(accepted)).await;
    });
    drop(exec);

    let request = format!(
        "GET /chat HTTP/1.1\r\nhost: {HOST}\r\nconnection: upgrade\r\nupgrade: websocket\r\n{asked}\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let (head, _) = arrived(&mut backend).await;
    assert!(head.starts_with("GET /chat HTTP/1.1\r\n"), "{head}");
    backend.write_all(answer.as_bytes()).await.unwrap();
    let (head, _) = arrived(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");

    sigterm.send(()).unwrap();
    let drained = tokio::spawn(async move {
        shutdown.shutdown().await;
    });
    settle().await;
    let ws = WebSocket {
        client,
        backend,
        drained,
    };
    (ws, head)
}

/// The header lines of a response, sorted and in lower case, without `date`.
fn header_lines(head: &str) -> Vec<String> {
    let mut lines: Vec<_> = head
        .lines()
        .skip(1)
        .filter(|line| !line.is_empty() && !line.starts_with("date:"))
        .map(str::to_ascii_lowercase)
        .collect();
    lines.sort_unstable();
    lines
}

#[tokio::test(start_paused = true)]
async fn an_idle_web_socket_is_closed_and_releases_the_drain() {
    let mut ws = web_socket(Some(IDLE)).await;
    advance(IDLE - MS).await;
    ws.backend.write_all(b"news").await.unwrap();
    assert_eq!(arrived(&mut ws.client).await, ("news".into(), false));

    advance(IDLE - MS).await;
    assert!(!arrived(&mut ws.client).await.1 && !arrived(&mut ws.backend).await.1);
    assert!(!ws.drained.is_finished());

    advance(MS).await;
    assert_eq!(arrived(&mut ws.client).await, (String::new(), true));
    assert_eq!(arrived(&mut ws.backend).await, (String::new(), true));
    assert!(ws.drained.is_finished());
}

#[tokio::test(start_paused = true)]
async fn without_a_timeout_an_idle_web_socket_stays_open() {
    let mut ws = web_socket(None).await;
    advance(IDLE * 24 * 30).await;
    ws.client.write_all(b"ping").await.unwrap();
    assert_eq!(arrived(&mut ws.backend).await, ("ping".into(), false));
    assert!(!ws.drained.is_finished());
}

/// The route's response header modifiers and CORS apply to an accepted upgrade
/// as to any other response. Up to `0.8.2` the client got the backend's headers
/// unchanged, so a `Set-Cookie` that the route removes reached a browser. The
/// handshake stays as the backend answered it, and the tunnel works.
#[tokio::test(start_paused = true)]
async fn a_route_changes_the_response_headers_of_an_accepted_upgrade() {
    let (mut ws, head) = web_socket_with(
        None,
        |route| {
            route.response_headers_remove = Arc::new(vec!["set-cookie".parse().unwrap()]);
            route.response_headers_set = Arc::new(vec![(
                "x-served-by".parse().unwrap(),
                "gateway".parse().unwrap(),
            )]);
            route.cors = Some(Arc::new(CorsConfig {
                allow_origins: vec!["https://app.example.com".into()],
                allow_methods: Vec::new(),
                allow_headers: Vec::new(),
                expose_headers: Vec::new(),
                allow_credentials: false,
                max_age: 0,
                max_age_str: Arc::from("0"),
                allow_methods_joined: Arc::from(""),
                allow_headers_joined: Arc::from(""),
                expose_headers_joined: Arc::from(""),
            }));
        },
        "origin: https://app.example.com\r\n",
        "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
         sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
         set-cookie: a=1\r\nset-cookie: b=2\r\nx-served-by: backend\r\n\r\n",
    )
    .await;

    assert_eq!(
        header_lines(&head),
        [
            "access-control-allow-origin: https://app.example.com",
            "connection: upgrade",
            "sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=",
            "upgrade: websocket",
            "vary: origin",
            "x-served-by: gateway",
        ],
        "{head}"
    );

    ws.client.write_all(b"ping").await.unwrap();
    assert_eq!(arrived(&mut ws.backend).await, ("ping".into(), false));
    ws.backend.write_all(b"pong").await.unwrap();
    assert_eq!(arrived(&mut ws.client).await, ("pong".into(), false));
}

/// `Sec-WebSocket-*` in a `101` answers the client's handshake, and a change
/// breaks the connection (RFC 6455 §4.1). A route cannot change it, and its
/// other changes still apply.
#[tokio::test(start_paused = true)]
async fn a_route_cannot_change_the_handshake_of_an_accepted_upgrade() {
    let header = |name: &str, value: &str| (name.parse().unwrap(), value.parse().unwrap());
    let (mut ws, head) = web_socket_with(
        None,
        |route| {
            route.response_headers_remove = Arc::new(vec![
                "sec-websocket-accept".parse().unwrap(),
                "x-internal".parse().unwrap(),
            ]);
            route.response_headers_set = Arc::new(vec![header("sec-websocket-extensions", "x")]);
            route.response_headers_add = Arc::new(vec![header("sec-websocket-protocol", "other")]);
        },
        "sec-websocket-protocol: chat\r\n",
        "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
         sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
         sec-websocket-extensions: permessage-deflate\r\n\
         sec-websocket-protocol: chat\r\nx-internal: 1\r\n\r\n",
    )
    .await;

    assert_eq!(
        header_lines(&head),
        [
            "connection: upgrade",
            "sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=",
            "sec-websocket-extensions: permessage-deflate",
            "sec-websocket-protocol: chat",
            "upgrade: websocket",
        ],
        "{head}"
    );
    ws.client.write_all(b"ping").await.unwrap();
    assert_eq!(arrived(&mut ws.backend).await, ("ping".into(), false));
}

/// A backend cannot have the gateway's headers removed from an accepted upgrade
/// by naming them in `Connection`: a proxy in front of the gateway drops what
/// that names (RFC 9110 §7.6.1). Only the backend's own headers of those names
/// go, with its other hop-by-hop headers, and the WebSocket works.
#[tokio::test(start_paused = true)]
async fn a_backend_cannot_name_away_the_gateways_headers_on_an_accepted_upgrade() {
    let (mut ws, head) = web_socket_with(
        None,
        |route| {
            route.response_headers_set = Arc::new(vec![(
                "x-served-by".parse().unwrap(),
                "gateway".parse().unwrap(),
            )]);
        },
        "sec-websocket-protocol: chat\r\n",
        "HTTP/1.1 101 X\r\nconnection: Upgrade, X-Served-By, x-hop\r\n\
         connection: keep-alive\r\nupgrade: websocket\r\n\
         sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
         sec-websocket-extensions: permessage-deflate\r\n\
         sec-websocket-protocol: chat\r\n\
         keep-alive: timeout=5\r\nproxy-connection: keep-alive\r\n\
         x-hop: 1\r\nx-kept: 1\r\nx-served-by: backend\r\n\r\n",
    )
    .await;

    assert_eq!(
        header_lines(&head),
        [
            "connection: upgrade",
            "sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=",
            "sec-websocket-extensions: permessage-deflate",
            "sec-websocket-protocol: chat",
            "upgrade: websocket",
            "x-kept: 1",
            "x-served-by: gateway",
        ],
        "{head}"
    );

    ws.client.write_all(b"ping").await.unwrap();
    assert_eq!(arrived(&mut ws.backend).await, ("ping".into(), false));
    ws.backend.write_all(b"pong").await.unwrap();
    assert_eq!(arrived(&mut ws.client).await, ("pong".into(), false));
}

/// A cookie that a route adds joins the backend's cookies.
#[tokio::test(start_paused = true)]
async fn a_route_adds_a_cookie_to_those_of_an_accepted_upgrade() {
    let (_ws, head) = web_socket_with(
        None,
        |route| {
            let cookie = ("set-cookie".parse().unwrap(), "c=3".parse().unwrap());
            route.response_headers_add = Arc::new(vec![cookie]);
        },
        "",
        "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
         set-cookie: a=1; HttpOnly\r\nset-cookie: b=2; Secure\r\n\r\n",
    )
    .await;

    assert_eq!(
        header_lines(&head),
        [
            "connection: upgrade",
            "set-cookie: a=1; httponly",
            "set-cookie: b=2; secure",
            "set-cookie: c=3",
            "upgrade: websocket",
        ],
        "{head}"
    );
}
