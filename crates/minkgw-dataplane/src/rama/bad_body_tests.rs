//! A request body that the client breaks or cuts off is the client's error, not
//! the backend's.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use minkgw_dataplane_core::types::BackendProtocol;
use rama::Service;
use rama::http::server::HttpServer;
use rama::http::{Body, Request, Response};
use rama::rt::Executor;
use rama::service::service_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::client::Upstream;
use super::ext_authz_tests::{base_route, proxy_with_client};
use super::request_effects_tests::{listener, snapshot};

const HOST: &str = "app.example.com";

async fn serve<S>(service: S) -> SocketAddr
where
    S: Service<Request, Output = Response, Error = std::convert::Infallible> + Clone,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = HttpServer::auto(Executor::default()).service(service);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let server = server.clone();
            tokio::spawn(async move {
                let _ = server.serve(rama::tcp::TcpStream::new(stream)).await;
            });
        }
    });
    addr
}

/// A Gateway in front of a backend that answers once it has the whole body.
async fn gateway(protocol: BackendProtocol, max_retries: u32) -> SocketAddr {
    let backend = serve(service_fn(|req: Request| async move {
        use rama::http::body::util::BodyExt;
        let _ = req.into_body().collect().await;
        Ok::<_, std::convert::Infallible>(Response::new(Body::from("ok")))
    }))
    .await;
    let mut route = base_route("default", "primary", backend.port());
    route.protocol = protocol;
    route.max_retries = max_retries;
    let snapshot = snapshot(
        vec![listener(HOST, vec![route])],
        &[("default", "primary", backend)],
    );
    let proxy = proxy_with_client(snapshot, Upstream::new(Executor::default()));
    serve(Arc::new(proxy)).await
}

/// Send `framing` and `body` and return the whole answer. A body that is cut
/// off is followed by the end of the stream.
async fn send(gateway: SocketAddr, framing: &str, body: &str, cut_off: bool) -> String {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    let request =
        format!("POST / HTTP/1.1\r\nhost: {HOST}\r\n{framing}\r\nconnection: close\r\n\r\n{body}");
    stream.write_all(request.as_bytes()).await.unwrap();
    if cut_off {
        stream.shutdown().await.unwrap();
    }
    let mut answer = String::new();
    timeout(Duration::from_secs(10), stream.read_to_string(&mut answer))
        .await
        .expect("the connection is closed in time")
        .unwrap();
    answer
}

#[tokio::test]
async fn a_malformed_or_cut_off_body_is_a_bad_request() {
    let chunked = "transfer-encoding: chunked";
    for (protocol, retries) in [
        (BackendProtocol::Http, 0),
        (BackendProtocol::Http, 2),
        (BackendProtocol::H2c, 0),
    ] {
        let gateway = gateway(protocol, retries).await;
        for (framing, body, cut_off) in [
            (chunked, "5\r\nhello\r\nzz\r\n", false),
            (chunked, "5\r\nhello\r\n", true),
            (chunked, "5\r\nhel", true),
            ("content-length: 10", "hello", true),
        ] {
            let answer = send(gateway, framing, body, cut_off).await;
            let case = format!("{protocol:?}, {retries} retries, {framing}, {body:?}: {answer}");
            assert!(answer.starts_with("HTTP/1.1 400 "), "{case}");
            assert!(answer.contains("connection: close\r\n"), "{case}");
        }
        // The backend is still in rotation, and complete bodies pass.
        for (framing, body) in [
            (chunked, "5\r\nhello\r\n0\r\n\r\n"),
            ("content-length: 5", "hello"),
        ] {
            let answer = send(gateway, framing, body, false).await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{framing}: {answer}");
        }
    }
}

/// A streamed body has no length to refuse it by, so the limit ends it on the way.
#[tokio::test]
async fn a_streamed_body_over_the_limit_is_too_large_for_every_backend_protocol() {
    let body = "0".repeat(11 * 1024 * 1024);
    let body = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
    for protocol in [BackendProtocol::Http, BackendProtocol::H2c] {
        let gateway = gateway(protocol, 0).await;
        let mut stream = TcpStream::connect(gateway).await.unwrap();
        let head = format!("POST / HTTP/1.1\r\nhost: {HOST}\r\ntransfer-encoding: chunked\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        let (mut read, mut write) = stream.split();
        let mut start = [0; 13];
        // The gateway stops reading, so the body may never be written.
        tokio::select! {
            answer = read.read_exact(&mut start) => { answer.unwrap(); }
            () = async {
                let _ = write.write_all(body.as_bytes()).await;
                std::future::pending().await
            } => {}
            () = tokio::time::sleep(Duration::from_secs(10)) => panic!("{protocol:?}: no answer"),
        }
        assert_eq!(&start, b"HTTP/1.1 413 ", "{protocol:?}");
    }
}
