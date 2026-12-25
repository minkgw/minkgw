//! The idle timeout of a WebSocket through the HTTP server and the proxy, on
//! the paused clock.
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
async fn arrived(io: &mut DuplexStream) -> (String, bool) {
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
    let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let (near, mut backend) = tokio::io::duplex(1 << 16);
    let upstream = Upstream::new(Executor::default());
    upstream.add_idle(addr, near).await;
    let route = base_route("default", "web", addr.port());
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
        "GET /chat HTTP/1.1\r\nhost: {HOST}\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let (head, _) = arrived(&mut backend).await;
    assert!(head.starts_with("GET /chat HTTP/1.1\r\n"), "{head}");
    let answer = "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
    backend.write_all(answer.as_bytes()).await.unwrap();
    let (head, _) = arrived(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");

    sigterm.send(()).unwrap();
    let drained = tokio::spawn(async move {
        shutdown.shutdown().await;
    });
    settle().await;
    WebSocket {
        client,
        backend,
        drained,
    }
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
