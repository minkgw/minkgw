//! The deep tier's protocol replays (MIP-0004 §5.2 and §7): longer sequences and
//! more streams than the tests of the parent module, against scripted peers and
//! the HTTP connections of Rama. They run nightly in `dp-deep.yml`.

use std::fmt::Debug;
use std::time::Instant;

use rama::http::body::util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

/// Every sequence of `len` of the `choices`.
fn sequences<T: Copy>(choices: &[T], len: usize) -> Vec<Vec<T>> {
    let mut all = vec![vec![]];
    for _ in 0..len {
        all = all
            .iter()
            .flat_map(|prefix| choices.iter().map(move |&c| [&prefix[..], &[c]].concat()))
            .collect();
    }
    all
}

/// Run each replay on a task of its own, and name the one that fails or stalls.
async fn replay_all<T: Debug, F>(scenario: &str, bounds: &str, all: Vec<T>, run: impl Fn(&T) -> F)
where
    F: Future<Output = usize> + Send + 'static,
{
    let started = Instant::now();
    let mut edges = 0;
    for (n, replay) in all.iter().enumerate() {
        let steps = tokio::spawn(soon("a replay", run(replay))).await;
        edges += steps.unwrap_or_else(|_| {
            let verdict = format!("replays={n} verdict=FAIL");
            println!("dp_model scenario=\"{scenario}\" {bounds} {verdict}");
            panic!("COUNTEREXAMPLE {scenario}: {replay:?}")
        });
    }
    println!(
        "dp_model scenario=\"{scenario}\" {bounds} replays={} exchanges={edges} runtime={:.2?} \
         verdict=PASS",
        all.len(),
        started.elapsed(),
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Upload {
    None,
    Length,
    Chunked,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reply {
    Length,
    Chunked,
    Trailer,
}

/// How one HTTP/1 exchange goes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Exchanged {
    Complete(Upload, Reply),
    /// The send is dropped once the peer has the request.
    CancelledBeforeHead,
    /// The body is dropped after its first part.
    CancelledDuringBody,
    /// The peer closes after the first part of the body.
    BodyFails,
    /// The whole response comes before the end of the upload.
    EarlyResponse,
    /// The response has `connection: close`, and the peer leaves the closing to
    /// the client.
    LastResponse,
    /// The peer closes the connection once it is idle.
    ClosedWhenIdle,
}

const UPLOADS: [&str; 3] = ["up 0", "up 1", "up 2"];

impl Exchanged {
    fn all() -> Vec<Self> {
        let mut all = vec![
            Self::CancelledBeforeHead,
            Self::CancelledDuringBody,
            Self::BodyFails,
            Self::EarlyResponse,
            Self::LastResponse,
            Self::ClosedWhenIdle,
        ];
        for upload in [Upload::None, Upload::Length, Upload::Chunked] {
            let replies = [Reply::Length, Reply::Chunked, Reply::Trailer];
            all.extend(replies.map(|reply| Self::Complete(upload, reply)));
        }
        all
    }

    /// The body of request `nth`, and what ends the request on the wire.
    fn upload(self, nth: usize) -> (Body, String) {
        let data = UPLOADS[nth];
        let framing = match self {
            Self::Complete(upload, _) => upload,
            Self::EarlyResponse => return (paused_upload(), "4\r\npart\r\n".into()),
            _ => Upload::None,
        };
        match framing {
            Upload::None => (Body::empty(), "\r\n\r\n".into()),
            Upload::Length => (Body::from(data), format!("\r\n\r\n{data}")),
            Upload::Chunked => {
                let steps = [Step::Data(data), Step::End];
                let body = Body::new(Scripted::new(steps, SizeHint::new()));
                (body, format!("\r\n\r\n4\r\n{data}\r\n0\r\n\r\n"))
            }
        }
    }

    /// Response `nth`, up to where the peer stops.
    fn response(self, nth: usize) -> String {
        let reply = match self {
            Self::Complete(_, reply) => reply,
            _ => Reply::Length,
        };
        let close = if self == Self::LastResponse {
            "connection: close\r\n"
        } else {
            ""
        };
        match reply {
            // The other half never comes.
            Reply::Length if matches!(self, Self::CancelledDuringBody | Self::BodyFails) => {
                format!("HTTP/1.1 200 OK\r\ncontent-length: 14\r\n\r\nreply {nth}")
            }
            Reply::Length => {
                format!("HTTP/1.1 200 OK\r\n{close}content-length: 7\r\n\r\nreply {nth}")
            }
            Reply::Chunked => format!(
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7\r\nreply {nth}\r\n0\r\n\r\n"
            ),
            Reply::Trailer => format!(
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-end\r\n\r\n\
                 7\r\nreply {nth}\r\n0\r\nx-end: {nth}\r\n\r\n"
            ),
        }
    }
}

/// One request after the other to one target, each polled right after the end of
/// the one before. A request may use the connection of an earlier one only if
/// that exchange is complete and the peer has not closed.
async fn replay_h1(exchanges: Vec<Exchanged>) -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream = Upstream::new(Executor::default());
    let pool = upstream.pool_probe();
    // The peer of the connection that the next request has to use, and of those
    // that no request may use.
    let mut idle: Option<TcpStream> = None;
    let mut retired: Vec<(Exchanged, TcpStream)> = Vec::new();
    let mut dials = 0;
    for (nth, &exchange) in exchanges.iter().enumerate() {
        let (body, end) = exchange.upload(nth);
        let mut request = get(addr).map(|_| body);
        *request.uri_mut() = format!("http://{addr}/{nth}").parse().unwrap();
        // Rama sends a GET without a body of unknown length.
        *request.method_mut() = rama::http::Method::POST;
        let reused = idle.take();
        dials += u64::from(reused.is_none());
        let mut peer = None;
        let answer = async {
            let mut stream = match reused {
                Some(stream) => stream,
                None => listener.accept().await.unwrap().0,
            };
            let head = read_until(&mut stream, &end).await;
            assert!(head.starts_with(&format!("POST /{nth} HTTP/1.1\r\n")));
            if exchange != Exchanged::CancelledBeforeHead {
                let response = exchange.response(nth);
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            peer = Some(stream);
        };
        let mut send = Box::pin(upstream.send(request, plain(addr)));
        if exchange == Exchanged::CancelledBeforeHead {
            tokio::select! {
                biased;
                _ = &mut send => panic!("no answer was sent"),
                () = answer => {}
            }
            drop(send);
        } else {
            let (sent, ()) = soon("an exchange", async { tokio::join!(&mut send, answer) }).await;
            let mut body = sent.unwrap().into_body();
            let part = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(part, format!("reply {nth}"));
            match exchange {
                Exchanged::CancelledDuringBody => {}
                Exchanged::BodyFails => {
                    peer = None;
                    assert!(soon("the error", body.frame()).await.unwrap().is_err());
                }
                _ => {
                    let rest = soon("the end", body.collect()).await.unwrap();
                    let trailer = rest.trailers().map(|t| t["x-end"].to_str().unwrap());
                    let expected = matches!(exchange, Exchanged::Complete(_, Reply::Trailer));
                    assert_eq!(trailer, expected.then_some(&*nth.to_string()));
                    assert!(rest.to_bytes().is_empty());
                }
            }
        }
        assert_eq!(pool.events("dial"), dials, "dials after request {nth}");
        match exchange {
            Exchanged::Complete(..) => {
                assert_eq!(pool.idle(), 1);
                idle = peer;
            }
            // The pool may keep the connection until the next request finds it closed.
            Exchanged::LastResponse => retired.extend(peer.map(|peer| (exchange, peer))),
            Exchanged::ClosedWhenIdle => {
                assert_eq!(pool.idle(), 1);
                drop(peer);
            }
            _ => {
                assert_eq!(pool.idle(), 0, "request {nth} is incomplete");
                retired.extend(peer.map(|peer| (exchange, peer)));
            }
        }
        // The connection's task has to see the end of a complete exchange, or
        // that the peer has closed. The follow-up of any other comes at once.
        if pool.idle() > 0 || exchange == Exchanged::LastResponse {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    for (exchange, mut peer) in retired {
        if exchange == Exchanged::EarlyResponse {
            // The upload is still open.
            let more = peer.try_read(&mut [0; 16]).map_err(|e| e.kind());
            assert_eq!(more, Err(std::io::ErrorKind::WouldBlock));
        } else {
            let mut rest = Vec::new();
            let _ = soon("the close", peer.read_to_end(&mut rest)).await;
            assert!(rest.is_empty(), "a retired connection got {rest:?}");
        }
    }
    exchanges.len()
}

#[tokio::test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
async fn deep_http1_exchanges_never_mix() {
    let all = sequences(&Exchanged::all(), UPLOADS.len());
    let bounds = "kinds=15 length=3 targets=1";
    replay_all("HTTP/1 sequences", bounds, all, |s| replay_h1(s.clone())).await;
}

#[tokio::test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
async fn deep_http2_streams_end_alone() {
    const ORDERS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let kinds = [&Ends::EARLY[..], &[Ends::Complete]].concat();
    let all = sequences(&kinds, 3);
    let all = all
        .iter()
        .flat_map(|ends| ORDERS.map(|o| (ends.clone(), o)));
    let bounds = "kinds=6 streams=3 orders=6 connections=1";
    replay_all("HTTP/2 streams", bounds, all.collect(), |(ends, order)| {
        let replay = replay_h2(ends.clone(), order.to_vec());
        async {
            replay.await;
            ORDERS[0].len()
        }
    })
    .await;
}
