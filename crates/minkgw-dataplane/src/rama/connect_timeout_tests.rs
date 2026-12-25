//! The limit on the TCP connect and TLS handshake with an HTTP backend
//! (`dataplane.backendConnectTimeoutSeconds`), on the paused clock.
//!
//! The backends are loopback sockets that never complete one of the two steps,
//! so nothing but a timer can end the wait.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use minkgw_dataplane_core::connect::ConnectLimit;
use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::router::PathRoute;
use minkgw_dataplane_core::types::BackendProtocol;
use rama::http::{Body, Request};
use rama::rt::Executor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::client::Upstream;
use super::ext_authz_tests::{base_route, proxy_with_client};
use super::proxy::ext_authz_test_metrics;
use super::request_effects_tests::{listener, snapshot};

const HOST: &str = "app.example.com";
const LIMIT: u64 = 10;

/// A backend that gets a connection stuck.
struct Stuck {
    addr: SocketAddr,
    tls: bool,
    _held: (std::net::TcpListener, Vec<std::net::TcpStream>),
}

impl Stuck {
    /// The kernel accepts the connection, and nobody answers the ClientHello.
    fn in_tls() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        Self {
            addr: listener.local_addr().unwrap(),
            tls: true,
            _held: (listener, Vec::new()),
        }
    }

    /// The accept queue is full, so the kernel drops every further SYN.
    fn in_tcp() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let listener = socket.listen(0).unwrap().into_std().unwrap();
        let addr = listener.local_addr().unwrap();
        let wait = Duration::from_millis(200);
        let connect = || std::net::TcpStream::connect_timeout(&addr, wait).ok();
        let held: Vec<_> = std::iter::from_fn(connect).take(64).collect();
        assert!(held.len() < 64, "the accept queue does not fill up");
        Self {
            addr,
            tls: false,
            _held: (listener, held),
        }
    }

    fn route(&self, service: &str) -> PathRoute {
        let mut route = base_route("default", service, self.addr.port());
        route.upstream_tls = self.tls;
        route
    }
}

/// Answers every request `delay` after it has arrived.
async fn healthy(delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.read(&mut [0; 4096]).await;
                tokio::time::sleep(delay).await;
                let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                let _ = stream.write_all(reply).await;
            });
        }
    });
    addr
}

fn get() -> Request {
    let request = Request::builder().uri("/").header("host", HOST);
    request.body(Body::empty()).unwrap()
}

/// Send `request` over `route`, whose Service has `endpoints`. The first of them
/// gets the first attempt. Returns the status, how many seconds it took, and the Service's pool.
async fn send(
    limit: u64,
    route: PathRoute,
    endpoints: &[SocketAddr],
    request: Request,
) -> (u16, u64, Arc<Pool>) {
    let pool = Arc::new(Pool::new(endpoints.iter().copied()));
    // The pool rotates through its endpoints in the order of their addresses.
    for _ in endpoints.iter().filter(|addr| **addr < endpoints[0]) {
        pool.select();
    }
    let key = (
        Arc::clone(&route.service_namespace),
        Arc::clone(&route.service_name),
        route.port,
    );
    let mut snap = snapshot(vec![listener(HOST, vec![route])], &[]);
    snap.namespaced_lbs.insert(key, Arc::clone(&pool));
    let client =
        Upstream::new(Executor::default()).with_connect_limit(ConnectLimit::from_secs(limit));
    let proxy = proxy_with_client(snap, client);
    let start = Instant::now();
    let status = proxy.handle(request).await.status().as_u16();
    (status, start.elapsed().as_secs(), pool)
}

fn connect_errors(service: &str) -> u64 {
    let total = &ext_authz_test_metrics().upstream_connect_errors_total;
    total.with_label_values(&[service]).get()
}

/// An endpoint of the documentation range that no attempt reaches: it only
/// makes the other one ejectable.
const SPARE: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1);

#[tokio::test(start_paused = true)]
async fn a_stuck_dial_is_a_connect_failure_for_every_protocol() {
    for stuck in [Stuck::in_tcp(), Stuck::in_tls()] {
        for (protocol, upgrade) in [
            (BackendProtocol::Http, false),
            (BackendProtocol::Http, true),
            (BackendProtocol::H2c, false),
            (BackendProtocol::Grpc, false),
        ] {
            let case = format!("tls {}, {protocol:?}, upgrade {upgrade}", stuck.tls);
            let mut route = stuck.route("stuck-dial");
            route.protocol = protocol;
            let mut request = get();
            if upgrade {
                let headers = request.headers_mut();
                headers.insert("connection", "upgrade".parse().unwrap());
                headers.insert("upgrade", "websocket".parse().unwrap());
            }
            let before = connect_errors("stuck-dial");
            let (status, seconds, pool) = send(LIMIT, route, &[stuck.addr, SPARE], request).await;
            assert_eq!((status, seconds), (502, LIMIT), "{case}");
            assert_eq!(connect_errors("stuck-dial"), before + 1, "{case}");
            assert!(!pool.ready(&stuck.addr), "ejected: {case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stuck_dial_is_retried_on_another_endpoint() {
    let stuck = Stuck::in_tcp();
    let good = healthy(Duration::ZERO).await;
    let mut route = stuck.route("stuck-retry");
    route.max_retries = 1;
    let (status, seconds, pool) = send(LIMIT, route, &[stuck.addr, good], get()).await;
    assert_eq!((status, seconds), (200, LIMIT));
    assert!(!pool.ready(&stuck.addr) && pool.ready(&good));
}

#[tokio::test(start_paused = true)]
async fn the_timeouts_of_the_route_win_unless_they_are_longer() {
    for stuck in [Stuck::in_tcp(), Stuck::in_tls()] {
        for (request, backend_request, retries, expected) in [
            (Some(3), None, 0, (504, 3)),
            (None, Some(3), 0, (504, 3)),
            // Both end at once.
            (Some(LIMIT), None, 0, (504, LIMIT)),
            (None, Some(LIMIT), 0, (504, LIMIT)),
            (Some(LIMIT + 1), Some(LIMIT + 1), 0, (502, LIMIT)),
            // The second attempt gets what is left of the request.
            (Some(LIMIT + 5), None, 1, (504, LIMIT + 5)),
        ] {
            let mut route = stuck.route("stuck-route-timeout");
            route.request_timeout = request.map(Duration::from_secs);
            route.backend_request_timeout = backend_request.map(Duration::from_secs);
            route.max_retries = retries;
            let (status, seconds, _) = send(LIMIT, route, &[stuck.addr], get()).await;
            let case = format!("tls {}, {request:?}, {backend_request:?}", stuck.tls);
            assert_eq!((status, seconds), expected, "{case}");
        }
    }
}

/// How long a route timeout lets a dial take says nothing about the endpoint.
#[tokio::test(start_paused = true)]
async fn a_route_timeout_during_the_dial_does_not_eject() {
    let stuck = Stuck::in_tcp();
    let mut route = stuck.route("stuck-no-ejection");
    route.request_timeout = Some(Duration::from_secs(3));
    let (status, _, pool) = send(LIMIT, route, &[stuck.addr, SPARE], get()).await;
    assert_eq!(status, 504);
    assert!(pool.ready(&stuck.addr));
}

#[tokio::test(start_paused = true)]
async fn zero_leaves_only_the_timeouts_of_the_route() {
    for stuck in [Stuck::in_tcp(), Stuck::in_tls()] {
        let mut route = stuck.route("stuck-unlimited");
        route.request_timeout = Some(Duration::from_secs(3_600));
        let (status, seconds, _) = send(0, route, &[stuck.addr], get()).await;
        assert_eq!((status, seconds), (504, 3_600));
    }
}

#[tokio::test(start_paused = true)]
async fn the_limit_ends_with_the_dial() {
    let slow = healthy(Duration::from_secs(60)).await;
    let route = base_route("default", "slow-answer", slow.port());
    let (status, seconds, _) = send(LIMIT, route, &[slow], get()).await;
    assert_eq!((status, seconds), (200, 60));
}
