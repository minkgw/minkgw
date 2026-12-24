//! When a backend's HTTP/1 connection serves the next request (MIP-0004 §5.2):
//! through the real HTTP server, the proxy and loopback sockets.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rama::bytes::Bytes;
use rama::error::BoxError;
use rama::http::body::{Frame, SizeHint};
use rama::http::{Body, StreamingBody};
use rama::rt::Executor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::client::Upstream;
use super::ext_authz_tests::{base_route, proxy_with_client};
use super::request_effects_tests::{
    Answer, Message, Peer, listener, read_message, serve_with, snapshot,
};

const PATIENCE: Duration = Duration::from_secs(10);
const HOST: &str = "app.example.com";

/// How the HTTP connection that read a body let go of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Dropped right after the last data or the trailers.
    AfterLastFrame,
    /// Polled until it returned `None`.
    AfterNone,
    /// Dropped before its end.
    Early,
}

/// Reports how `inner` was read.
struct Probe {
    inner: Body,
    end: End,
    log: Arc<Mutex<Vec<End>>>,
}

impl Probe {
    fn wrap(inner: Body, log: &Arc<Mutex<Vec<End>>>) -> Body {
        if inner.is_end_stream() {
            return inner;
        }
        Body::new(Self {
            inner,
            end: End::Early,
            log: Arc::clone(log),
        })
    }
}

impl StreamingBody for Probe {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx).map_err(Into::into);
        match &polled {
            Poll::Ready(None) => self.end = End::AfterNone,
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() || self.inner.is_end_stream() => {
                self.end = End::AfterLastFrame;
            }
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.log.lock().unwrap().push(self.end);
    }
}

fn upstream_proxy(backend: SocketAddr, client: Upstream) -> Arc<super::proxy::ProxyService> {
    let route = base_route("default", "primary", backend.port());
    Arc::new(proxy_with_client(
        snapshot(
            vec![listener(HOST, vec![route])],
            &[("default", "primary", backend)],
        ),
        client,
    ))
}

async fn response(client: &mut TcpStream) -> Message {
    timeout(PATIENCE, read_message(client, &mut Vec::new()))
        .await
        .expect("a response in time")
        .expect("a complete response")
}

/// Two messages of one kind with different payloads, as segments on the wire.
struct Kind {
    name: &'static str,
    messages: [Vec<String>; 2],
    bodies: [&'static str; 2],
    /// The trailer of each message, if the kind has one.
    trailer: Option<(&'static str, [&'static str; 2])>,
    /// How the reader of the body lets go of it.
    end: Option<End>,
}

/// `start` with a five-byte body per message, framed in the ways of §5.2.
fn framed(start: &str, bodies: [&'static str; 2], trailer: Option<&'static str>) -> Kind {
    let head = |fields: &str| format!("{start}{fields}\r\n");
    let messages = bodies.map(|body| match trailer {
        None => vec![head("content-length: 5\r\n"), body.to_string()],
        Some("") => vec![
            head("transfer-encoding: chunked\r\n"),
            format!("5\r\n{body}\r\n"),
            "0\r\n\r\n".to_string(),
        ],
        Some(name) => vec![
            head(&format!(
                "transfer-encoding: chunked\r\ntrailer: {name}\r\n"
            )),
            format!("5\r\n{body}\r\n"),
            format!("0\r\n{name}: end of {body}\r\n\r\n"),
        ],
    });
    let (name, end) = match trailer {
        None => ("with a length", End::AfterLastFrame),
        Some("") => ("chunked", End::AfterNone),
        Some(_) => ("chunked with a trailer", End::AfterLastFrame),
    };
    Kind {
        name,
        messages,
        bodies,
        trailer: trailer.filter(|name| !name.is_empty()).map(|name| {
            let values = bodies.map(|body| &*format!("end of {body}").leak());
            (name, values)
        }),
        end: Some(end),
    }
}

impl Kind {
    fn assert_carried(&self, nth: usize, message: &Message, case: &str) {
        assert_eq!(message.body, self.bodies[nth].as_bytes(), "{case}");
        let trailers = self.trailer.iter();
        let trailers: Vec<_> = trailers
            .map(|(name, values)| (name.to_string(), values[nth].to_string()))
            .collect();
        assert_eq!(message.trailers, trailers, "{case}");
    }
}

/// §5.2 "Reuse controls": all nine pairs of request and response framing.
#[tokio::test]
async fn sequential_requests_reuse_one_connection_for_every_framing() {
    let fields = format!("host: {HOST}\r\nconnection: TE\r\nte: trailers\r\n");
    let post = format!("POST / HTTP/1.1\r\n{fields}");
    let get = Kind {
        name: "GET",
        messages: [(); 2].map(|()| vec![format!("GET / HTTP/1.1\r\n{fields}\r\n")]),
        bodies: [""; 2],
        trailer: None,
        end: None,
    };
    let requests = [
        get,
        framed(&post, ["hello", "again"], None),
        framed(&post, ["hello", "again"], Some("x-upload")),
    ];
    let ok = "HTTP/1.1 200 OK\r\n";
    let responses =
        [None, Some(""), Some("x-test")].map(|trailer| framed(ok, ["first", "other"], trailer));

    for request in &requests {
        for answer in &responses {
            let case = format!("request {}, response {}", request.name, answer.name);
            let answers = answer.messages.clone().map(|m| &*m.concat().leak());
            let backend = Peer::spawn(answers.map(Answer::Whole).to_vec()).await;
            let upstream = Upstream::new(Executor::default());
            let pool = upstream.pool_probe();
            let proxy = upstream_proxy(backend.addr, upstream);
            let (uploads, downloads) = (Arc::default(), Arc::default());
            let logs = (Arc::clone(&uploads), Arc::clone(&downloads));
            let gateway = serve_with(move |request| {
                let (proxy, (uploads, downloads)) = (Arc::clone(&proxy), logs.clone());
                async move {
                    let request = request.map(|body| Probe::wrap(body, &uploads));
                    let response = proxy.handle(request).await;
                    response.map(|body| Probe::wrap(body, &downloads))
                }
            })
            .await;

            let mut client = TcpStream::connect(gateway).await.unwrap();
            client.set_nodelay(true).unwrap();
            for (nth, parts) in request.messages.iter().enumerate() {
                for part in parts {
                    client.write_all(part.as_bytes()).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let response = response(&mut client).await;
                assert_eq!(response.start_line, "HTTP/1.1 200 OK", "{case}");
                answer.assert_carried(nth, &response, &case);
                assert_eq!(pool.idle(), 1, "idle after exchange {nth}, {case}");
            }
            assert_eq!(pool.events("dial"), 1, "{case}");
            assert_eq!(pool.events("reuse"), 1, "{case}");
            for (nth, seen) in backend.requests(2).await.iter().enumerate() {
                request.assert_carried(nth, seen, &case);
            }
            let ends = |kind: &Kind| kind.end.map_or(vec![], |end| vec![end; 2]);
            assert_eq!(*uploads.lock().unwrap(), ends(request), "uploads, {case}");
            assert_eq!(*downloads.lock().unwrap(), ends(answer), "{case}");
        }
    }
}

/// Answers a POST as soon as five bytes of its body have arrived and a GET at
/// once. Reports what each connection had received when it ended.
struct EarlyBackend {
    addr: SocketAddr,
    dials: Arc<AtomicUsize>,
    ended: mpsc::UnboundedReceiver<String>,
}

impl EarlyBackend {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (report, ended) = mpsc::unbounded_channel();
        let dials = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&dials);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let report = report.clone();
                tokio::spawn(async move {
                    let (mut raw, mut answered) = (String::new(), false);
                    let mut buf = [0; 4096];
                    while let Ok(n @ 1..) = stream.read(&mut buf).await {
                        raw.push_str(std::str::from_utf8(&buf[..n]).unwrap());
                        let answer = match raw.split_once("\r\n\r\n") {
                            Some((head, "")) if head.starts_with("GET") => "reply B",
                            Some((_, "hello")) => "reply A",
                            _ => continue,
                        };
                        if !std::mem::replace(&mut answered, true) {
                            let answer =
                                format!("HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\n{answer}");
                            stream.write_all(answer.as_bytes()).await.unwrap();
                        }
                    }
                    let _ = report.send(raw);
                });
            }
        });
        Self { addr, dials, ended }
    }

    async fn next_ended(&mut self) -> String {
        timeout(PATIENCE, self.ended.recv())
            .await
            .expect("the connection ends")
            .unwrap()
    }
}

/// §5.2 "Early response with two clients": a connection whose upload is still
/// pending must not carry another client's request, then or later.
#[tokio::test]
async fn an_unfinished_upload_does_not_hold_up_another_client() {
    for finishes in [true, false] {
        let mut backend = EarlyBackend::spawn().await;
        let upstream = Upstream::new(Executor::default());
        let pool = upstream.pool_probe();
        let proxy = upstream_proxy(backend.addr, upstream);
        let gateway = serve_with(move |request| {
            let proxy = Arc::clone(&proxy);
            async move { proxy.handle(request).await }
        })
        .await;

        let mut a = TcpStream::connect(gateway).await.unwrap();
        let upload = format!("POST /a HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: 10\r\n\r\nhello");
        a.write_all(upload.as_bytes()).await.unwrap();
        assert_eq!(response(&mut a).await.body, b"reply A");
        assert_eq!(pool.idle(), 0, "the upload is pending");
        assert_eq!(pool.events("return_skipped_incomplete"), 1);

        let mut b = TcpStream::connect(gateway).await.unwrap();
        let request = format!("GET /b HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
        b.write_all(request.as_bytes()).await.unwrap();
        let reply = response(&mut b).await;
        assert_eq!(reply.start_line, "HTTP/1.1 200 OK");
        assert_eq!(reply.body, b"reply B");
        assert_eq!(backend.dials.load(Ordering::SeqCst), 2, "a fresh dial");
        assert!(backend.ended.try_recv().is_err(), "both were open at once");
        assert_eq!(pool.idle(), 1, "only B's connection");

        let rest = if finishes { "world" } else { "" };
        a.write_all(rest.as_bytes()).await.unwrap();
        // A has its response, so the backend's connection ends with the upload.
        let kept = finishes.then_some(a);
        let received = backend.next_ended().await;
        assert!(received.starts_with("POST /a "), "{received}");
        assert!(received.ends_with(&format!("\r\n\r\nhello{rest}")));
        assert_eq!(pool.idle(), 1, "the finished upload changes nothing");
        assert_eq!(pool.events("returned"), 1);
        drop(kept);
    }
}
