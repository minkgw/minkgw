//! `timeouts.request` and `timeouts.backendRequest` on the paused clock
//! (MIP-0004 §4.4).
//!
//! The backend is scripted over an in-memory connection. The driver never lets
//! the runtime go idle, so time moves only when a test advances it.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use rama::bytes::Bytes;
use rama::http::body::util::BodyExt;
use rama::http::body::{Frame, SizeHint};
use rama::http::{Body, Request, StreamingBody};
use rama::rt::Executor;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;

use super::client::Upstream;
use super::ext_authz_tests::{base_route, proxy_with_client};
use super::request_effects_tests::{listener, snapshot};

const HOST: &str = "app.example.com";
const NEVER: u64 = u64::MAX / 2;

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// One response: its status and, in milliseconds, how long after the request
/// its head is sent, and how long after that its body.
type Answer = (u16, u64, u64);

struct Case {
    request: Option<u64>,
    backend_request: Option<u64>,
    /// The backend's answers in turn. A 503 is retried.
    answers: &'static [Answer],
    /// The client's status, whether the body is whole, and when both are known.
    expected: (u16, bool, u64),
}

/// Answer the requests on `io` in turn.
async fn backend(mut io: DuplexStream, answers: &'static [Answer], seen: Arc<AtomicUsize>) {
    for (status, head, body) in answers {
        let mut raw = Vec::new();
        while !raw.ends_with(b"\r\n\r\n") {
            match io.read_u8().await {
                Ok(byte) => raw.push(byte),
                Err(_) => return,
            }
        }
        seen.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(ms(*head)).await;
        let length = if *status == 200 { 2 } else { 0 };
        let head = format!("HTTP/1.1 {status} X\r\ncontent-length: {length}\r\n\r\n");
        let _ = io.write_all(head.as_bytes()).await;
        if length > 0 {
            tokio::time::sleep(ms(*body)).await;
            let _ = io.write_all(b"ok").await;
        }
    }
    std::future::pending().await
}

/// Let every task run until it waits. Yielding keeps the runtime busy.
async fn settle(expected: Instant) {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert_eq!(Instant::now(), expected, "the clock moved by itself");
}

/// Send `body` through the proxy and compare the outcome with the case.
/// Returns how many attempts the backend saw.
async fn run(case: &Case, body: Body) -> usize {
    run_with_backoff(case, body, 0).await
}

async fn run_with_backoff(case: &Case, body: Body, backoff: u64) -> usize {
    let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let (near, far) = tokio::io::duplex(1 << 16);
    tokio::spawn(backend(far, case.answers, Arc::clone(&seen)));
    let client = Upstream::new(Executor::default());
    client.add_idle(addr, near).await;

    let mut route = base_route("default", "primary", addr.port());
    route.request_timeout = case.request.map(ms);
    route.backend_request_timeout = case.backend_request.map(ms);
    route.max_retries = 5;
    route.retry_codes = Arc::new(vec![503]);
    route.retry_backoff = ms(backoff);
    let snap = snapshot(
        vec![listener(HOST, vec![route])],
        &[("default", "primary", addr)],
    );
    let proxy = proxy_with_client(snap, client);
    let request = Request::builder()
        .uri("/")
        .header("host", HOST)
        .body(body)
        .unwrap();

    let mut now = Instant::now();
    let exchange = tokio::spawn(async move {
        let response = proxy.handle(request).await;
        let status = response.status().as_u16();
        (status, response.into_body().collect().await.is_ok())
    });
    settle(now).await;
    let (status, whole, at) = case.expected;
    // One millisecond at a time, so that no timer fires late.
    for elapsed in 0..at {
        assert!(!exchange.is_finished(), "over after {elapsed} ms");
        tokio::time::advance(ms(1)).await;
        now += ms(1);
        settle(now).await;
    }
    assert!(exchange.is_finished(), "not over after {at} ms");
    assert_eq!(exchange.await.unwrap(), (status, whole));
    seen.load(Ordering::SeqCst)
}

#[tokio::test(start_paused = true)]
async fn each_attempt_has_its_timeout_and_all_share_the_request_deadline() {
    for case in [
        // The last millisecond of backendRequest, and the first one after it.
        Case {
            request: None,
            backend_request: Some(100),
            answers: &[(200, 99, 0)],
            expected: (200, true, 99),
        },
        Case {
            request: None,
            backend_request: Some(100),
            answers: &[(200, 101, 0)],
            expected: (504, true, 100),
        },
        // Every retry gets a new backendRequest timeout, but the last one only
        // what is left of the request.
        Case {
            request: Some(250),
            backend_request: Some(100),
            answers: &[(503, 90, 0), (503, 90, 0), (200, 69, 0)],
            expected: (200, true, 249),
        },
        Case {
            request: Some(250),
            backend_request: Some(100),
            answers: &[(503, 90, 0), (503, 90, 0), (200, 71, 0)],
            expected: (504, true, 250),
        },
        Case {
            request: Some(250),
            backend_request: None,
            answers: &[(503, 249, 0), (200, NEVER, 0)],
            expected: (504, true, 250),
        },
        // Both limits cover the response body.
        Case {
            request: Some(250),
            backend_request: Some(100),
            answers: &[(200, 10, NEVER)],
            expected: (200, false, 100),
        },
        Case {
            request: Some(150),
            backend_request: Some(100),
            answers: &[(503, 90, 0), (200, 10, 49)],
            expected: (200, true, 149),
        },
        Case {
            request: Some(150),
            backend_request: Some(100),
            answers: &[(503, 90, 0), (200, 10, 51)],
            expected: (200, false, 150),
        },
        Case {
            request: None,
            backend_request: None,
            answers: &[(503, 700, 0), (200, 700, 100)],
            expected: (200, true, 1_500),
        },
    ] {
        let attempts = run(&case, Body::empty()).await;
        assert_eq!(attempts, case.answers.len());
    }
}

/// Announces four bytes that never come.
struct StalledBody;

impl StreamingBody for StalledBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Pending
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(4)
    }
}

#[tokio::test(start_paused = true)]
async fn the_request_deadline_covers_buffering_for_a_retry() {
    let case = Case {
        request: Some(250),
        backend_request: Some(100),
        answers: &[],
        expected: (504, true, 250),
    };
    assert_eq!(run(&case, Body::new(StalledBody)).await, 0);
}

/// `retry.backoff` is between two attempts, not before the first one, and does
/// not count for the timeout of an attempt. The request deadline ends it.
#[tokio::test(start_paused = true)]
async fn a_retry_waits_for_its_backoff_within_the_request_deadline() {
    for (request, answers, expected, attempts) in [
        (None, &[(200, 10, 0)][..], (200, true, 10), 1),
        (
            None,
            &[(503, 10, 0), (503, 10, 0), (200, 90, 0)],
            (200, true, 210),
            3,
        ),
        (
            Some(211),
            &[(503, 10, 0), (503, 10, 0), (200, 90, 0)],
            (200, true, 210),
            3,
        ),
        (
            Some(100),
            &[(503, 10, 0), (503, 10, 0), (200, 90, 0)],
            (504, true, 100),
            2,
        ),
    ] {
        let case = Case {
            request,
            backend_request: Some(100),
            answers,
            expected,
        };
        assert_eq!(run_with_backoff(&case, Body::empty(), 50).await, attempts);
    }
}
