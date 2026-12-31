//! What a backend gets of a client's request: one length for the body, the path
//! of the route and the addresses of all proxies.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::router::{MirrorTarget, PathRoute, UrlRewriteConfig};
use rama::bytes::Bytes;
use rama::extensions::ExtensionsRef;
use rama::http::{Body, Request, StatusCode, Version};
use rama::net::address::SocketAddress;
use rama::net::stream::SocketInfo;
use tokio::sync::mpsc::UnboundedReceiver;

use super::ext_authz_tests::{
    AuthHandler, auth_route_snapshot, grpc_filter, ok_response, proxy_with_snapshot,
    spawn_auth_grpc, spawn_raw_backend,
};
use super::proxy::ProxyService;
use super::request_effects_tests::{Answer, Peer};

const UNUSED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);

/// A proxy with one route, and what its HTTP/1 backend receives.
async fn proxy(edit: impl FnOnce(&mut PathRoute)) -> (ProxyService, UnboundedReceiver<Vec<u8>>) {
    let (backend, received) = spawn_raw_backend().await;
    let mut snapshot = auth_route_snapshot(80, false, UNUSED, backend);
    let bucket = &mut snapshot.listeners_by_port.get_mut(&80).unwrap()[0];
    let route = &mut bucket.exact.get_mut("app.example.com").unwrap().rules[0];
    route.external_auth_filters = Arc::default();
    edit(route);
    (proxy_with_snapshot(snapshot), received)
}

fn request(target: &str, headers: &[(&str, &str)], body: Body) -> Request {
    let request = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri(target)
        .header("host", "app.example.com");
    headers
        .iter()
        .fold(request, |request, (name, value)| {
            request.header(*name, *value)
        })
        .body(body)
        .unwrap()
}

/// The request line and the lines of the header `name` in the next request.
async fn next(received: &mut UnboundedReceiver<Vec<u8>>, name: &str) -> (String, Vec<String>) {
    let raw = tokio::time::timeout(Duration::from_secs(5), received.recv()).await;
    let raw = String::from_utf8(raw.unwrap().unwrap()).unwrap();
    let mut lines = raw.lines().map(str::to_ascii_lowercase);
    let first = lines.next().unwrap();
    let prefix = format!("{name}: ");
    let values = lines.filter_map(|l| l.strip_prefix(&prefix).map(str::to_string));
    (first, values.collect())
}

/// The HTTP/2 server accepts such requests. A backend that reads another line
/// than we do would take a part of the body for the next request.
#[tokio::test]
async fn a_request_with_several_content_lengths_is_refused() {
    let (proxy, mut received) = proxy(|_| {}).await;
    let status = async |lengths: &[&str]| {
        let headers: Vec<_> = lengths.iter().map(|l| ("content-length", *l)).collect();
        let request = request("/", &headers, Body::from("hello"));
        proxy.handle(request).await.status()
    };
    for lengths in [&["5", "60"][..], &["5", "05"], &["5, 5"], &["+5"], &[""]] {
        let status = status(lengths).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{lengths:?}");
    }
    assert!(received.try_recv().is_err());

    for lengths in [&["5"][..], &["5", "5", "5"]] {
        assert_eq!(status(lengths).await, StatusCode::OK, "{lengths:?}");
        assert_eq!(next(&mut received, "content-length").await.1, ["5"]);
    }
}

/// A request that gets too long by its rewrite does not go to the backend with
/// the path that the client sent, and not to a mirror either.
#[tokio::test]
async fn a_rewrite_that_makes_a_request_too_long_is_not_skipped() {
    let allow: AuthHandler =
        Arc::new(|_| Box::pin(async { Ok(tonic::Response::new(ok_response(Default::default()))) }));
    let (auth, asked) = spawn_auth_grpc(allow).await;
    // The proxy can mirror a request at once if it has no body, or if the
    // authorization server has got it.
    for (body, filters) in [
        ("", vec![]),
        ("hello", vec![grpc_filter("auth", "authz", 9001, 1024)]),
    ] {
        let answer = Answer::Whole("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
        let backend = Peer::spawn(vec![answer.clone()]).await;
        let mirror = Peer::spawn(vec![answer]).await;
        let mut snapshot = auth_route_snapshot(80, false, auth, backend.addr);
        let mirror_port = mirror.addr.port();
        snapshot.namespaced_lbs.insert(
            (Arc::from("default"), Arc::from("mirror"), mirror_port),
            Arc::new(Pool::new([mirror.addr])),
        );
        let bucket = &mut snapshot.listeners_by_port.get_mut(&80).unwrap()[0];
        let route = &mut bucket.exact.get_mut("app.example.com").unwrap().rules[0];
        route.external_auth_filters = Arc::new(filters);
        route.url_rewrite = Some(UrlRewriteConfig {
            hostname: None,
            path: Some("/public".to_string()),
            path_type: "ReplaceFullPath".to_string(),
        });
        route.mirror_backends = vec![MirrorTarget {
            service_namespace: Arc::from("default"),
            service_name: Arc::from("mirror"),
            port: mirror_port,
            numerator: 100,
            denominator: 100,
        }];
        let proxy = proxy_with_snapshot(snapshot);
        // Each `^` takes three bytes in the rewritten URI.
        for (carets, status) in [(22_000, StatusCode::URI_TOO_LONG), (10, StatusCode::OK)] {
            let target = format!("/admin?{}", "^".repeat(carets));
            let response = proxy.handle(request(&target, &[], Body::from(body))).await;
            assert_eq!(response.status(), status, "{carets}");
        }
        for (peer, path) in [(&backend, "/public?"), (&mirror, "/admin?")] {
            let requests = peer.requests(1).await;
            let target = requests[0].target();
            assert!(target.starts_with(&format!("POST {path}")), "{target}");
            assert!(target.len() < 100, "{} bytes", target.len());
        }
    }
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_client_address_is_added_to_all_lines_of_x_forwarded_for() {
    let (proxy, mut received) = proxy(|_| {}).await;
    for (sent, expected) in [
        (&[][..], "10.0.0.1"),
        (&["1.2.3.4"], "1.2.3.4, 10.0.0.1"),
        (
            &["1.2.3.4, 5.6.7.8", "203.0.113.9"],
            "1.2.3.4, 5.6.7.8, 203.0.113.9, 10.0.0.1",
        ),
    ] {
        let headers: Vec<_> = sent.iter().map(|v| ("x-forwarded-for", *v)).collect();
        let request = request("/", &headers, Body::empty());
        request.extensions().insert(SocketInfo::new(
            Some(SocketAddress::local_ipv4(80)),
            SocketAddress::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 54321),
        ));
        assert_eq!(proxy.handle(request).await.status(), StatusCode::OK);
        assert_eq!(next(&mut received, "x-forwarded-for").await.1, [expected]);
    }
}

/// An authorization server that gets the body is asked only when the body is
/// complete. A client that stops sending does not hold the request forever.
#[tokio::test(start_paused = true)]
async fn a_stalled_body_for_an_authorization_server_times_out() {
    let mut snapshot = auth_route_snapshot(80, true, UNUSED, UNUSED);
    let bucket = &mut snapshot.listeners_by_port.get_mut(&80).unwrap()[0];
    bucket.external_auth_filters = Arc::new(vec![grpc_filter("auth", "authz", 9001, 1024)]);
    let proxy = proxy_with_snapshot(snapshot);

    let stalled = tokio_stream::pending::<Result<Bytes, std::io::Error>>();
    let request = request("/", &[("content-length", "5")], Body::from_stream(stalled));
    let response = tokio::time::timeout(Duration::from_secs(120), proxy.handle(request)).await;
    let status = response.expect("the request is still held").status();
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
}
