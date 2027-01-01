//! How much memory the dataplane takes. A connection and a request each have one
//! future for as long as they live, and it is as large as the largest step that
//! it awaits in place, even if that step is never reached. Steps that are both
//! large and rare belong in a `Box`.

use std::sync::Arc;

use rama::Service;
use rama::http::{Body, Request};
use rama::rt::Executor;
use tokio::net::{TcpListener, TcpStream};

use super::ext_authz_tests::proxy_with_snapshot;
use super::frontend_tls_tests::{accepted_on_443, server_cert, tls_table_443};
use super::gateway_http;
use super::request_effects_tests::snapshot;
use super::tls::PortTlsAcceptor;

const KIB: usize = 1024;

/// Opening a backend connection and asking an `ExternalAuth` server are the
/// large steps of a request. Most requests do neither.
#[tokio::test]
async fn a_request_does_not_reserve_memory_for_its_rare_steps() {
    let proxy = proxy_with_snapshot(snapshot(Vec::new(), &[]));
    let size = size_of_val(&proxy.handle(Request::new(Body::empty())));
    assert!(size <= 8 * KIB, "the future of a request has {size} bytes");
}

/// The handshake is over when the first request arrives, and a connection can
/// stay open for hours after that.
#[tokio::test]
async fn a_connection_does_not_keep_the_memory_of_its_handshake() {
    let cert = server_cert("app.example.com");
    let proxy = Arc::new(proxy_with_snapshot(snapshot(Vec::new(), &[])));
    let https = PortTlsAcceptor::new(
        tls_table_443((&cert.cert, &cert.key), None),
        gateway_http(Executor::default(), proxy),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let _client = client.expect("connect");
    let stream = accepted_on_443(accepted.expect("accept").0);
    let size = size_of_val(&https.serve(stream));
    assert!(
        size <= 6 * KIB,
        "the future of a connection has {size} bytes"
    );
}

/// With transparent huge pages, mimalloc 3.7 returns free memory to the system
/// only in whole 2 MiB blocks, and a pod stays near its peak after a load. The
/// `no_thp` feature of the `mimalloc` crate turns them off for the process.
#[cfg(target_os = "linux")]
#[test]
fn the_allocator_returns_memory_in_single_pages() {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let thp = status.lines().find_map(|l| l.strip_prefix("THP_enabled:"));
    assert_eq!(thp.map(str::trim), Some("0"));
}
