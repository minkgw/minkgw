//! From a plan to observable effects (MIP-0004 §4.3): what the authorization
//! server, the mirror and the primary backend receive on the wire, and what
//! the client gets back.
//!
//! The peers are raw sockets that parse the framing themselves, so a missing
//! payload, a missing terminating chunk or an early close fails the test even
//! if the dataplane believes it has sent the request.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::timeout;

use minkgw_dataplane_core::choice::{Choices, Positions};
use minkgw_dataplane_core::plan::{
    HeaderSink, ListenerResolution, Plan, RequestFacts, plan_request_with_listener,
    resolve_listener,
};
use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::router::{
    CorsConfig, HeaderMatchEntry, HeaderMatchType, HostRoutes, ListenerBucket, MirrorTarget,
    PathRoute, ProxySnapshot, RedirectConfig, RequestHeaders, WeightedBackendEntry,
};
use minkgw_types::proto::envoy::service::auth::v3::OkHttpResponse;
use rama::http::server::HttpServer;
use rama::http::{Request, Response};
use rama::rt::Executor;
use rama::service::service_fn;

use super::ext_authz_tests::{
    base_route, denied_response, envoy_hv, grpc_filter, ok_response, proxy_with_snapshot,
    spawn_auth_grpc,
};
use super::proxy::{Headers, HeadersMut, WALL_NOW, effect_log, ext_authz_test_metrics};

const PATIENCE: Duration = Duration::from_secs(10);
const HOST: &str = "app.example.com";

/// One HTTP/1.1 message as its framing delimits it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Message {
    pub(super) start_line: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
    pub(super) trailers: Vec<(String, String)>,
}

impl Message {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        let mut values = self.headers.iter().filter(|(n, _)| n == name);
        let value = values.next().map(|(_, v)| v.as_str());
        assert!(values.next().is_none(), "duplicate {name}: {self:?}");
        value
    }

    /// The method and target of a request.
    pub(super) fn target(&self) -> &str {
        self.start_line.strip_suffix(" HTTP/1.1").unwrap()
    }
}

fn fields(block: &str) -> Vec<(String, String)> {
    block
        .split("\r\n")
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').expect("a field line has a colon");
            (name.to_ascii_lowercase(), value.trim().to_string())
        })
        .collect()
}

/// The first message in `raw` and its length, or None while it is incomplete.
fn decode(raw: &[u8]) -> Option<(Message, usize)> {
    let find = |from: usize, needle: &[u8]| {
        raw.get(from..)?
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| from + i)
    };
    let head_end = find(0, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..head_end]).unwrap();
    let (start_line, block) = head.split_once("\r\n").unwrap_or((head, ""));
    let mut message = Message {
        start_line: start_line.to_string(),
        headers: fields(block),
        ..Message::default()
    };
    let mut at = head_end + 4;
    let length = message.header("content-length").map(|v| v.parse().unwrap());
    let Some(coding) = message.header("transfer-encoding") else {
        let end = at + length.unwrap_or(0);
        message.body = raw.get(at..end)?.to_vec();
        return Some((message, end));
    };
    assert_eq!(
        (coding, length),
        ("chunked", None::<usize>),
        "ambiguous framing"
    );
    loop {
        let line_end = find(at, b"\r\n")?;
        let size = std::str::from_utf8(&raw[at..line_end]).unwrap();
        let size = usize::from_str_radix(size, 16).unwrap();
        at = line_end + 2;
        if size == 0 {
            // The trailer section ends with an empty line.
            let end = if raw.get(at..at + 2)? == b"\r\n" {
                at
            } else {
                find(at, b"\r\n\r\n")? + 2
            };
            message.trailers = fields(std::str::from_utf8(&raw[at..end]).unwrap());
            return Some((message, end + 2));
        }
        message.body.extend_from_slice(raw.get(at..at + size)?);
        assert_eq!(raw.get(at + size..at + size + 2)?, b"\r\n");
        at += size + 2;
    }
}

/// Read one message. An early close reports what had arrived.
pub(super) async fn read_message(
    stream: &mut TcpStream,
    raw: &mut Vec<u8>,
) -> Result<Message, String> {
    loop {
        if let Some((message, len)) = decode(raw) {
            raw.drain(..len);
            return Ok(message);
        }
        let mut buf = [0; 16 * 1024];
        match stream.read(&mut buf).await {
            Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
            end => {
                return Err(format!(
                    "{end:?} after {:?}",
                    String::from_utf8_lossy(&raw[..raw.len().min(300)])
                ));
            }
        }
    }
}

/// What a peer does with its n-th request.
#[derive(Clone)]
pub(super) enum Answer {
    Whole(&'static str),
    /// Send this much of a response and keep the connection open.
    Hold(String),
    /// Close the connection without an answer.
    Close,
}

const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nprimary";
const UNAVAILABLE: &str = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\nbusy";

pub(super) struct Peer {
    pub(super) addr: SocketAddr,
    /// Every request, or how its connection ended early.
    seen: Arc<Mutex<Vec<Result<Message, String>>>>,
}

impl Peer {
    /// Answers its n-th request with the n-th answer, then repeats the last.
    pub(super) async fn spawn(answers: Vec<Answer>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<_>>> = Arc::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (log, answers) = (Arc::clone(&log), answers.clone());
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    loop {
                        let request = read_message(&mut stream, &mut raw).await;
                        if request.is_err() && raw.is_empty() {
                            return;
                        }
                        let ended = request.is_err();
                        let nth = {
                            let mut log = log.lock().unwrap();
                            log.push(request);
                            log.len() - 1
                        };
                        if ended {
                            return;
                        }
                        match answers.get(nth).or(answers.last()).unwrap() {
                            Answer::Whole(answer) => {
                                let _ = stream.write_all(answer.as_bytes()).await;
                            }
                            Answer::Hold(part) => {
                                let _ = stream.write_all(part.as_bytes()).await;
                                let _ = stream.read(&mut [0]).await;
                                return;
                            }
                            Answer::Close => return,
                        }
                    }
                });
            }
        });
        Self { addr, seen }
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The only request, complete.
    async fn only_request(&self) -> Message {
        self.requests(1).await.remove(0)
    }

    /// Exactly `n` requests, all complete.
    pub(super) async fn requests(&self, n: usize) -> Vec<Message> {
        timeout(PATIENCE, async {
            while self.count() < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} of {n} requests arrived", self.count()));
        // Another request would be on its way by now.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let seen = self.seen.lock().unwrap();
        assert_eq!(seen.len(), n, "{seen:?}");
        seen.iter()
            .map(|r| r.clone().expect("a complete request"))
            .collect()
    }
}

fn primary_route(primary: SocketAddr) -> PathRoute {
    base_route("default", "primary", primary.port())
}

/// Mirror every request of `route` to the Service `mirror`.
fn mirrored(mut route: PathRoute, mirror: SocketAddr) -> PathRoute {
    route.mirror_backends = vec![MirrorTarget {
        service_namespace: Arc::from("default"),
        service_name: Arc::from("mirror"),
        port: mirror.port(),
        numerator: 100,
        denominator: 100,
    }];
    route
}

fn authorized(mut route: PathRoute, forward_body_max_size: u32) -> PathRoute {
    let filter = grpc_filter("auth", "authz", 9001, forward_body_max_size);
    route.external_auth_filters = Arc::new(vec![filter]);
    route
}

pub(super) fn listener(hostname: &str, rules: Vec<PathRoute>) -> ListenerBucket {
    let routes = HostRoutes {
        exact_map: std::iter::empty().collect(),
        rules,
        catch_all: None,
    };
    let mut bucket = ListenerBucket {
        listener_hostname: Arc::from(hostname),
        exact: std::iter::empty().collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(Vec::new()),
    };
    match hostname.strip_prefix("*.") {
        Some(_) => bucket.catch_all = Some(routes),
        None => bucket.exact = [(hostname.to_string(), routes)].into_iter().collect(),
    }
    bucket
}

pub(super) fn snapshot(
    listeners: Vec<ListenerBucket>,
    services: &[(&str, &str, SocketAddr)],
) -> ProxySnapshot {
    let mut snap = ProxySnapshot {
        any_port_listeners: listeners,
        ..ProxySnapshot::default()
    };
    for &(namespace, name, addr) in services {
        let port = if name == "authz" { 9001 } else { addr.port() };
        snap.namespaced_lbs.insert(
            (Arc::from(namespace), Arc::from(name), port),
            Arc::new(Pool::new([addr])),
        );
    }
    snap
}

/// Serve `snap` on a loopback socket through the real HTTP server.
async fn serve(snap: ProxySnapshot) -> SocketAddr {
    let proxy = Arc::new(proxy_with_snapshot(snap));
    serve_with(move |request| {
        let proxy = Arc::clone(&proxy);
        async move { proxy.handle(request).await }
    })
    .await
}

/// Serve `handler` on a loopback socket through the real HTTP server.
pub(super) async fn serve_with<F, R>(handler: F) -> SocketAddr
where
    F: Fn(Request) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Response> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let server =
            HttpServer::auto(Executor::default()).service(service_fn(move |request: Request| {
                let response = handler(request);
                async move { Ok::<_, std::convert::Infallible>(response.await) }
            }));
        while let Ok((stream, _)) = listener.accept().await {
            let server = server.clone();
            tokio::spawn(async move {
                let stream = rama::tcp::TcpStream::new(stream);
                let _ = rama::Service::serve(&server, stream).await;
            });
        }
    });
    addr
}

/// Send the parts of one request in separate segments and read the response.
async fn exchange(gateway: SocketAddr, parts: &[&[u8]]) -> Message {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream.set_nodelay(true).unwrap();
    for part in parts {
        stream.write_all(part).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    timeout(PATIENCE, read_message(&mut stream, &mut Vec::new()))
        .await
        .expect("a response in time")
        .expect("a complete response")
}

/// An authorization server that allows or denies, and counts its calls.
async fn auth_server(allow: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    spawn_auth_grpc(Arc::new(move |_| {
        Box::pin(async move {
            Ok(tonic::Response::new(if allow {
                ok_response(OkHttpResponse {
                    headers: vec![envoy_hv("x-auth-user", "alice", None)],
                    ..Default::default()
                })
            } else {
                denied_response(7, 403, Vec::new(), "denied")
            }))
        })
    }))
    .await
}

struct Upload {
    name: &'static str,
    /// The request as segments on the wire.
    parts: Vec<Vec<u8>>,
    body: &'static [u8],
    trailers: Vec<(String, String)>,
}

fn uploads() -> Vec<Upload> {
    let head = |fields: &str| {
        format!("POST /submit?q=1 HTTP/1.1\r\nhost: {HOST}\r\nx-case: 1\r\n{fields}\r\n")
            .into_bytes()
    };
    vec![
        Upload {
            name: "five bytes with a length",
            parts: vec![head("content-length: 5\r\n"), b"hello".to_vec()],
            body: b"hello",
            trailers: vec![],
        },
        Upload {
            name: "chunked",
            parts: vec![
                head("transfer-encoding: chunked\r\n"),
                b"5\r\nhello\r\n".to_vec(),
                b"7\r\n, world\r\n".to_vec(),
                b"0\r\n\r\n".to_vec(),
            ],
            body: b"hello, world",
            trailers: vec![],
        },
        Upload {
            name: "chunked with a trailer",
            parts: vec![
                head("transfer-encoding: chunked\r\ntrailer: x-digest\r\n"),
                b"5\r\nhello\r\n".to_vec(),
                b"0\r\nx-digest: abc\r\n\r\n".to_vec(),
            ],
            body: b"hello",
            trailers: vec![("x-digest".into(), "abc".into())],
        },
        Upload {
            name: "empty with a length",
            parts: vec![head("content-length: 0\r\n")],
            body: b"",
            trailers: vec![],
        },
    ]
}

/// The same payload at both peers, whether the mirror is selected at once or
/// after route auth, and whether the body streams or was buffered for the
/// authorization server or for retries.
#[tokio::test]
async fn a_mirror_receives_the_payload_of_the_primary() {
    for upload in uploads() {
        for (auth, retries) in [
            (None, 0),
            (None, 1),
            (Some(0), 0),
            (Some(0), 1),
            (Some(64), 0),
        ] {
            let case = format!("{}, auth {auth:?}, {retries} retries", upload.name);
            let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
            let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
            let (auth_addr, auth_calls) = auth_server(true).await;
            let mut route = mirrored(primary_route(primary.addr), mirror.addr);
            route.max_retries = retries;
            if let Some(body_limit) = auth {
                route = authorized(route, body_limit);
            }
            let gateway = serve(snapshot(
                vec![listener(HOST, vec![route])],
                &[
                    ("default", "primary", primary.addr),
                    ("default", "mirror", mirror.addr),
                    ("auth", "authz", auth_addr),
                ],
            ))
            .await;

            let parts: Vec<&[u8]> = upload.parts.iter().map(Vec::as_slice).collect();
            let response = exchange(gateway, &parts).await;
            assert_eq!(response.body, b"primary", "{case}");
            assert_eq!(
                auth_calls.load(Ordering::SeqCst),
                usize::from(auth.is_some()),
                "{case}"
            );
            for (peer, name) in [(&primary, "primary"), (&mirror, "mirror")] {
                let case = format!("{case}, at the {name}");
                let request = peer.only_request().await;
                assert_eq!(request.target(), "POST /submit?q=1", "{case}");
                assert_eq!(request.header("host"), Some(HOST), "{case}");
                assert_eq!(request.header("x-case"), Some("1"), "{case}");
                assert_eq!(request.header("x-forwarded-proto"), Some("http"), "{case}");
                assert_eq!(request.header("x-forwarded-host"), Some(HOST), "{case}");
                assert_eq!(
                    request.header("x-auth-user"),
                    auth.map(|_| "alice"),
                    "{case}"
                );
                assert_eq!(request.body, upload.body, "{case}");
                assert_eq!(request.trailers, upload.trailers, "{case}");
            }
        }
    }
}

/// Without an allow nothing leaves the dataplane: a denial suppresses the
/// mirror and the primary, and a redirect is not answered.
#[tokio::test]
async fn a_denial_suppresses_the_mirror_the_primary_and_a_redirect() {
    for redirect in [false, true] {
        for body_limit in [0, 64] {
            for upload in uploads() {
                let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
                let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
                let (auth_addr, auth_calls) = auth_server(false).await;
                let route = mirrored(primary_route(primary.addr), mirror.addr);
                let mut route = authorized(route, body_limit);
                route.redirect = redirect.then(|| RedirectConfig {
                    scheme: None,
                    hostname: Some("elsewhere.example.com".into()),
                    port: None,
                    path: None,
                    path_type: String::new(),
                    status_code: 302,
                });
                let gateway = serve(snapshot(
                    vec![listener(HOST, vec![route])],
                    &[
                        ("default", "primary", primary.addr),
                        ("default", "mirror", mirror.addr),
                        ("auth", "authz", auth_addr),
                    ],
                ))
                .await;
                // At once, because the 403 need not wait for the body.
                let response = exchange(gateway, &[&upload.parts.concat()]).await;
                assert!(response.start_line.contains(" 403 "), "{response:?}");
                assert_eq!(response.header("location"), None);
                assert_eq!(auth_calls.load(Ordering::SeqCst), 1);
                primary.requests(0).await;
                mirror.requests(0).await;
            }
        }
    }
}

/// While the authorization server has not answered, neither peer has been
/// contacted. An allow then releases exactly one request to each.
#[tokio::test]
async fn nothing_is_sent_before_an_allow() {
    let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let (asked, answer) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
    let (asked_bg, answer_bg) = (Arc::clone(&asked), Arc::clone(&answer));
    let (auth_addr, _) = spawn_auth_grpc(Arc::new(move |_| {
        let (asked, answer) = (Arc::clone(&asked_bg), Arc::clone(&answer_bg));
        Box::pin(async move {
            asked.store(true, Ordering::SeqCst);
            answer.notified().await;
            Ok(tonic::Response::new(ok_response(OkHttpResponse::default())))
        })
    }))
    .await;
    let route = authorized(mirrored(primary_route(primary.addr), mirror.addr), 0);
    let gateway = serve(snapshot(
        vec![listener(HOST, vec![route])],
        &[
            ("default", "primary", primary.addr),
            ("default", "mirror", mirror.addr),
            ("auth", "authz", auth_addr),
        ],
    ))
    .await;
    let request = format!("POST /x HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: 5\r\n\r\nhello");
    let client = tokio::spawn(async move { exchange(gateway, &[request.as_bytes()]).await });
    timeout(PATIENCE, async {
        while !asked.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the authorization server is asked");
    primary.requests(0).await;
    mirror.requests(0).await;
    answer.notify_one();
    assert_eq!(client.await.unwrap().body, b"primary");
    assert_eq!(primary.only_request().await.body, b"hello");
    assert_eq!(mirror.only_request().await.body, b"hello");
}

/// A CORS preflight is answered before route auth and reaches nobody. The
/// actual request is authorized and mirrored.
#[tokio::test]
async fn a_cors_preflight_reaches_neither_auth_nor_a_peer() {
    let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let (auth_addr, auth_calls) = auth_server(true).await;
    let mut route = authorized(mirrored(primary_route(primary.addr), mirror.addr), 0);
    route.cors = Some(Arc::new(CorsConfig {
        allow_origins: vec!["https://ui.example.com".into()],
        allow_methods: vec!["POST".into()],
        allow_headers: Vec::new(),
        expose_headers: Vec::new(),
        allow_credentials: false,
        max_age: 5,
        max_age_str: Arc::from("5"),
        allow_methods_joined: Arc::from("POST"),
        allow_headers_joined: Arc::from(""),
        expose_headers_joined: Arc::from(""),
    }));
    let gateway = serve(snapshot(
        vec![listener(HOST, vec![route])],
        &[
            ("default", "primary", primary.addr),
            ("default", "mirror", mirror.addr),
            ("auth", "authz", auth_addr),
        ],
    ))
    .await;
    let origin = format!("host: {HOST}\r\norigin: https://ui.example.com\r\n");
    let preflight =
        format!("OPTIONS / HTTP/1.1\r\n{origin}access-control-request-method: POST\r\n\r\n");
    let response = exchange(gateway, &[preflight.as_bytes()]).await;
    assert_eq!(
        response.header("access-control-allow-origin"),
        Some("https://ui.example.com")
    );
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    primary.requests(0).await;
    mirror.requests(0).await;

    let actual = format!("POST / HTTP/1.1\r\n{origin}content-length: 2\r\n\r\nhi");
    let response = exchange(gateway, &[actual.as_bytes()]).await;
    assert_eq!(response.body, b"primary");
    assert_eq!(auth_calls.load(Ordering::SeqCst), 1);
    assert_eq!(primary.only_request().await.body, b"hi");
    assert_eq!(mirror.only_request().await.body, b"hi");
}

/// The body is fed to the mirror once, however often the primary is tried,
/// and every attempt replays the same bytes and trailers.
#[tokio::test]
async fn retries_replay_the_payload_and_mirror_it_once() {
    for upload in uploads() {
        for auth in [false, true] {
            // Each limit on attempts, with the last answer repeated.
            for (retries, answers, status, attempts) in [
                (2, vec![UNAVAILABLE, OK], "200", 2),
                (2, vec![UNAVAILABLE], "503", 3),
                (0, vec![UNAVAILABLE], "503", 1),
            ] {
                // Chunked bodies are buffered for a retry only if the
                // authorization server needed them; otherwise they stream.
                let replayable = auth || upload.name.contains("length");
                let (status, attempts) = if replayable {
                    (status, attempts)
                } else {
                    ("503", 1)
                };
                let case = format!("{}, auth {auth}, {retries} retries", upload.name);
                let primary =
                    Peer::spawn(answers.iter().copied().map(Answer::Whole).collect()).await;
                let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
                let (auth_addr, _) = auth_server(true).await;
                let mut route = mirrored(primary_route(primary.addr), mirror.addr);
                route.max_retries = retries;
                route.retry_codes = Arc::new(vec![503]);
                if auth {
                    route = authorized(route, 64);
                }
                let gateway = serve(snapshot(
                    vec![listener(HOST, vec![route])],
                    &[
                        ("default", "primary", primary.addr),
                        ("default", "mirror", mirror.addr),
                        ("auth", "authz", auth_addr),
                    ],
                ))
                .await;
                let parts: Vec<&[u8]> = upload.parts.iter().map(Vec::as_slice).collect();
                let response = exchange(gateway, &parts).await;
                assert!(response.start_line.contains(status), "{case}: {response:?}");
                let mut requests = primary.requests(attempts).await;
                requests.push(mirror.only_request().await);
                for request in requests {
                    assert_eq!(request.target(), "POST /submit?q=1", "{case}");
                    assert_eq!(request.body, upload.body, "{case}");
                    assert_eq!(request.trailers, upload.trailers, "{case}");
                }
            }
        }
    }
}

/// The check tells the authorization server when it was made.
#[tokio::test]
async fn an_auth_check_carries_the_wall_clock_time() {
    let seen: Arc<Mutex<Vec<_>>> = Arc::default();
    let log = Arc::clone(&seen);
    let (auth, _) = spawn_auth_grpc(Arc::new(move |request| {
        let attributes = request.into_inner().attributes.unwrap();
        let time = attributes.request.unwrap().time.unwrap();
        log.lock().unwrap().push((time.seconds, time.nanos));
        Box::pin(async { Ok(tonic::Response::new(ok_response(OkHttpResponse::default()))) })
    }))
    .await;
    let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let gateway = serve(snapshot(
        vec![listener(
            HOST,
            vec![authorized(primary_route(primary.addr), 0)],
        )],
        &[
            ("default", "primary", primary.addr),
            ("auth", "authz", auth),
        ],
    ))
    .await;
    let epoch = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let get = format!("GET / HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
    for elapsed in [Duration::ZERO, Duration::from_millis(5_250)] {
        WALL_NOW.set(Some(epoch + elapsed));
        let response = exchange(gateway, &[get.as_bytes()]).await;
        assert!(response.start_line.contains("200"), "{response:?}");
    }
    WALL_NOW.set(None);
    let expected = [(1_700_000_000, 0), (1_700_000_005, 250_000_000)];
    assert_eq!(*seen.lock().unwrap(), expected);
}

/// A client may send more trailers than it announced. When the body is
/// buffered, every attempt and the mirror get all of them.
#[tokio::test]
async fn unannounced_trailers_survive_a_retry_and_reach_the_mirror() {
    let primary = Peer::spawn(vec![Answer::Whole(UNAVAILABLE), Answer::Whole(OK)]).await;
    let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let (auth_addr, _) = auth_server(true).await;
    let mut route = authorized(mirrored(primary_route(primary.addr), mirror.addr), 64);
    route.max_retries = 1;
    route.retry_codes = Arc::new(vec![503]);
    let gateway = serve(snapshot(
        vec![listener(HOST, vec![route])],
        &[
            ("default", "primary", primary.addr),
            ("default", "mirror", mirror.addr),
            ("auth", "authz", auth_addr),
        ],
    ))
    .await;
    let request = format!(
        "POST / HTTP/1.1\r\nhost: {HOST}\r\ntransfer-encoding: chunked\r\ntrailer: x-a\r\n\r\n\
         5\r\nhello\r\n0\r\nx-a: 1\r\nx-b: 2\r\n\r\n"
    );
    let response = exchange(gateway, &[request.as_bytes()]).await;
    assert_eq!(response.body, b"primary");
    let mut requests = primary.requests(2).await;
    requests.push(mirror.only_request().await);
    for mut request in requests {
        request.trailers.sort();
        let expected = [("x-a", "1"), ("x-b", "2")].map(|(n, v)| (n.into(), v.into()));
        assert_eq!(request.trailers, expected);
        assert_eq!(request.body, b"hello");
    }
}

/// An authorization server replaces the host that the backend is told, and the
/// route the scheme. The retry repeats both, and nothing of what the client
/// claims is left.
#[tokio::test]
async fn a_retry_repeats_the_origin_that_auth_and_the_route_set() {
    for at_listener in [true, false] {
        let answers = vec![Answer::Whole(UNAVAILABLE), Answer::Whole(OK)];
        let primary = Peer::spawn(answers).await;
        let (auth_addr, auth_calls) = spawn_auth_grpc(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(ok_response(OkHttpResponse {
                    headers: vec![envoy_hv("x-forwarded-host", "public.example", None)],
                    ..Default::default()
                })))
            })
        }))
        .await;
        let mut route = primary_route(primary.addr);
        route.max_retries = 1;
        route.retry_codes = Arc::new(vec![503]);
        route.request_headers_set = Arc::new(vec![(
            http::HeaderName::from_static("x-forwarded-proto"),
            http::HeaderValue::from_static("wss"),
        )]);
        let filters = Arc::new(vec![grpc_filter("auth", "authz", 9001, 0)]);
        if !at_listener {
            route.external_auth_filters = Arc::clone(&filters);
        }
        let mut bucket = listener(HOST, vec![route]);
        if at_listener {
            bucket.external_auth_filters = filters;
        }
        let gateway = serve(snapshot(
            vec![bucket],
            &[
                ("default", "primary", primary.addr),
                ("auth", "authz", auth_addr),
            ],
        ))
        .await;

        let request = format!(
            "GET / HTTP/1.1\r\nhost: {HOST}\r\nx-forwarded-proto: https\r\n\
             x-forwarded-host: bank.example\r\n\r\n"
        );
        let response = exchange(gateway, &[request.as_bytes()]).await;
        assert_eq!(response.body, b"primary", "{at_listener}");
        assert_eq!(auth_calls.load(Ordering::SeqCst), 1, "{at_listener}");
        for attempt in primary.requests(2).await {
            let told = |name| attempt.header(name);
            assert_eq!(told("x-forwarded-host"), Some("public.example"));
            assert_eq!(told("x-forwarded-proto"), Some("wss"));
            assert_eq!(told("host"), Some(HOST));
        }
    }
}

/// §4.3 "Retry while a response body is in flight": the only endpoint answers
/// 503 and holds the rest of its body, so the retry needs a new connection.
#[tokio::test]
async fn a_retry_does_not_wait_for_the_discarded_response_body() {
    for (method, body) in [("GET", ""), ("POST", "small payload")] {
        let held = format!(
            "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 65536\r\n\r\n{}",
            "x".repeat(1024)
        );
        let backend = Peer::spawn(vec![
            Answer::Hold(held),
            Answer::Whole("HTTP/1.1 200 OK\r\ncontent-length: 17\r\n\r\nthe second answer"),
        ])
        .await;
        let mut route = primary_route(backend.addr);
        route.max_retries = 1;
        route.retry_codes = Arc::new(vec![503]);
        route.request_timeout = Some(PATIENCE);
        let gateway = serve(snapshot(
            vec![listener(HOST, vec![route])],
            &[("default", "primary", backend.addr)],
        ))
        .await;
        let request = format!(
            "{method} /item?id=7 HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = exchange(gateway, &[request.as_bytes()]).await;
        assert_eq!(response.start_line, "HTTP/1.1 200 OK", "{method}");
        assert_eq!(response.body, b"the second answer", "{method}");
        for request in backend.requests(2).await {
            assert_eq!(request.target(), format!("{method} /item?id=7"));
            assert_eq!(request.body, body.as_bytes(), "{method}");
        }
    }
}

/// A reset is retried only for an idempotent method, a refused connection for
/// any, and never more often than the route allows.
#[tokio::test]
async fn a_reset_is_retried_only_for_idempotent_methods() {
    for (method, status, attempts) in [("PUT", "200", 2), ("POST", "502", 1)] {
        let backend = Peer::spawn(vec![Answer::Close, Answer::Whole(OK)]).await;
        let mut route = primary_route(backend.addr);
        route.max_retries = 1;
        let gateway = serve(snapshot(
            vec![listener(HOST, vec![route])],
            &[("default", "primary", backend.addr)],
        ))
        .await;
        let request =
            format!("{method} / HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: 5\r\n\r\nhello");
        let response = exchange(gateway, &[request.as_bytes()]).await;
        assert!(response.start_line.contains(status), "{response:?}");
        for request in backend.requests(attempts).await {
            assert_eq!(request.body, b"hello");
        }
    }
}

/// The calls the dataplane makes, in order, and which of them the primary
/// received as complete requests.
#[tokio::test]
async fn effects_happen_in_order_and_failed_sends_are_no_requests() {
    let all = uploads();
    let [sized, chunked, trailers] = [&all[0], &all[1], &all[2]];
    let refused = refusing_address();
    let ask = "auth POST /submit?q=1";
    for (upload, allow, body_limit, refuse, effects, received) in [
        (
            sized,
            None,
            0,
            false,
            vec!["mirror \"hello\"", "send POST \"hello\""],
            1,
        ),
        (
            chunked,
            None,
            0,
            false,
            vec!["mirror stream", "send POST stream"],
            1,
        ),
        (
            sized,
            Some(true),
            0,
            false,
            vec![ask, "mirror \"hello\"", "send POST \"hello\""],
            1,
        ),
        (sized, Some(false), 0, false, vec![ask], 0),
        (
            trailers,
            Some(true),
            64,
            true,
            vec![
                ask,
                "mirror \"hello\" x-digest=\"abc\"",
                "send POST \"hello\" x-digest=\"abc\"",
                "send POST \"hello\" x-digest=\"abc\"",
            ],
            1,
        ),
    ] {
        let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
        let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
        let (auth_addr, _) = auth_server(allow == Some(true)).await;
        let mut route = mirrored(primary_route(primary.addr), mirror.addr);
        route.max_retries = 1;
        if allow.is_some() {
            route = authorized(route, body_limit);
        }
        let mut snap = snapshot(
            vec![listener(HOST, vec![route])],
            &[
                ("default", "primary", primary.addr),
                ("default", "mirror", mirror.addr),
                ("auth", "authz", auth_addr),
            ],
        );
        if refuse {
            // The first attempt meets an endpoint nobody listens on.
            snap.namespaced_lbs.insert(
                (
                    Arc::from("default"),
                    Arc::from("primary"),
                    primary.addr.port(),
                ),
                Arc::new(Pool::new([refused, primary.addr])),
            );
        }
        let gateway = serve(snap).await;
        effect_log::take();
        exchange(gateway, &[&upload.parts.concat()]).await;
        primary.requests(received).await;
        mirror.requests(received).await;
        assert_eq!(
            effect_log::take(),
            effects,
            "{}, allow {allow:?}",
            upload.name
        );
    }
}

/// Choices written down in advance, recorded in the effect log when they are
/// drawn. An unexpected draw panics.
struct Script {
    positions: Vec<u64>,
    rolls: Vec<f64>,
}

impl Positions for Script {
    fn position(&mut self) -> u64 {
        assert!(!self.positions.is_empty(), "an unexpected position");
        let position = self.positions.remove(0);
        effect_log::record(|| format!("position {position}"));
        position
    }
}

impl Choices for Script {
    fn roll(&mut self) -> f64 {
        assert!(!self.rolls.is_empty(), "an unexpected roll");
        let roll = self.rolls.remove(0);
        effect_log::record(|| format!("roll {roll}"));
        roll
    }
}

/// Split the traffic of `route` between the Services `split-0`, `split-1` and
/// so on, which listen on the ports of `peers`.
fn split(mut route: PathRoute, weights: &[u32], peers: &[Peer]) -> PathRoute {
    let weighted = weights.iter().zip(peers).enumerate();
    route.weighted_backends = weighted
        .map(|(n, (&weight, peer))| WeightedBackendEntry {
            service_namespace: Arc::from("default"),
            service_name: Arc::from(format!("split-{n}")),
            port: peer.addr.port(),
            weight,
            request_headers_add: Arc::default(),
            request_headers_set: Arc::default(),
            request_headers_remove: Arc::default(),
            response_headers_add: Arc::default(),
            response_headers_set: Arc::default(),
            response_headers_remove: Arc::default(),
            unresolved_filter: false,
            url_rewrite: None,
        })
        .collect();
    route.total_weight = weights.iter().sum();
    route
}

/// One request to a route with two weighted backends, a usable default backend
/// and a sampled mirror.
struct Selection {
    weights: [u32; 2],
    /// The mirrored percentage.
    mirrored: u32,
    /// The answer of the route's authorization server, if it has one.
    allow: Option<bool>,
    positions: &'static [u64],
    rolls: &'static [f64],
}

/// What a request led to: its status, the requests at the two weighted
/// backends, the default backend and the mirror, and every draw and call.
type Outcome = (u16, [usize; 4], Vec<String>);

/// Run `case` against fresh peers. It must use up its script.
async fn select(case: &Selection) -> Outcome {
    let mut peers = Vec::new();
    for _ in 0..4 {
        peers.push(Peer::spawn(vec![Answer::Whole(OK)]).await);
    }
    let (auth_addr, _) = auth_server(case.allow == Some(true)).await;
    let mut route = mirrored(primary_route(peers[2].addr), peers[3].addr);
    route.mirror_backends[0].numerator = case.mirrored;
    let mut route = split(route, &case.weights, &peers);
    if case.allow.is_some() {
        route = authorized(route, 0);
    }
    let proxy = proxy_with_snapshot(snapshot(
        vec![listener(HOST, vec![route])],
        &[
            ("default", "split-0", peers[0].addr),
            ("default", "split-1", peers[1].addr),
            ("default", "primary", peers[2].addr),
            ("default", "mirror", peers[3].addr),
            ("auth", "authz", auth_addr),
        ],
    ));
    let mut script = Script {
        positions: case.positions.to_vec(),
        rolls: case.rolls.to_vec(),
    };
    let request = Request::builder()
        .uri(format!("http://{HOST}/"))
        .header("host", HOST)
        .body(rama::http::Body::empty())
        .unwrap();
    effect_log::take();
    let response = proxy.handle_with_choices(request, &mut script).await;
    let effects = effect_log::take();
    assert!(script.positions.is_empty() && script.rolls.is_empty());
    // Requests the dataplane has sent arrive within this time.
    let sent = effects.iter().filter(|e| {
        let sends = ["send", "mirror"];
        sends.iter().any(|call| e.starts_with(call))
    });
    let sent = sent.count();
    timeout(PATIENCE, async {
        while peers.iter().map(Peer::count).sum::<usize>() < sent {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("every request arrives");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let received = [0, 1, 2, 3].map(|n| peers[n].count());
    (response.status().as_u16(), received, effects)
}

/// §4.4 "Selection inputs": the script alone decides which backend and which
/// mirrors get a request, when each choice is drawn, and what follows. The
/// second run on the same worker must not depend on the first.
#[tokio::test]
async fn scripted_choices_replay_the_same_effects() {
    const ASK: &str = "auth GET /";
    const MIRROR: &str = "mirror \"\"";
    const SEND: &str = "send GET stream";
    let even = Selection {
        weights: [1, 1],
        mirrored: 50,
        allow: None,
        positions: &[1],
        rolls: &[0.25],
    };
    let zero = Selection {
        weights: [0, 0],
        positions: &[],
        rolls: &[],
        ..even
    };
    for (case, status, received, effects) in [
        (
            Selection { ..even },
            200,
            [0, 1, 0, 1],
            vec!["position 1", "roll 0.25", MIRROR, SEND],
        ),
        (
            Selection {
                positions: &[2],
                rolls: &[0.5],
                ..even
            },
            200,
            [1, 0, 0, 0],
            vec!["position 2", "roll 0.5", SEND],
        ),
        (
            Selection {
                allow: Some(true),
                ..even
            },
            200,
            [0, 1, 0, 1],
            vec!["position 1", ASK, "roll 0.25", MIRROR, SEND],
        ),
        (
            Selection {
                allow: Some(true),
                rolls: &[0.5],
                ..even
            },
            200,
            [0, 1, 0, 0],
            vec!["position 1", ASK, "roll 0.5", SEND],
        ),
        (
            // A denial takes no roll and sends nothing.
            Selection {
                allow: Some(false),
                rolls: &[],
                ..even
            },
            403,
            [0; 4],
            vec!["position 1", ASK],
        ),
        (
            // A mirror of every request needs no roll.
            Selection {
                mirrored: 100,
                rolls: &[],
                ..even
            },
            200,
            [0, 1, 0, 1],
            vec!["position 1", MIRROR, SEND],
        ),
        (
            Selection {
                weights: [0, 1],
                positions: &[0],
                ..even
            },
            200,
            [0, 1, 0, 1],
            vec!["position 0", "roll 0.25", MIRROR, SEND],
        ),
        // Without a backend of positive weight, nobody gets the request.
        (Selection { ..zero }, 500, [0; 4], vec![]),
        (
            Selection {
                allow: Some(true),
                ..zero
            },
            500,
            [0; 4],
            vec![ASK],
        ),
        (
            Selection {
                allow: Some(false),
                ..zero
            },
            403,
            [0; 4],
            vec![ASK],
        ),
    ] {
        let expected = (status, received, effects.iter().map(ToString::to_string));
        let expected: Outcome = (expected.0, expected.1, expected.2.collect());
        assert_eq!(select(&case).await, expected);
        assert_eq!(select(&case).await, expected, "the second run");
    }
}

/// In production the worker's own rotation picks the backends, and a request
/// that no backend may get takes no turn.
#[tokio::test]
async fn a_worker_rotates_over_weighted_backends_and_skips_zero_weights() {
    let mut peers = Vec::new();
    for _ in 0..3 {
        peers.push(Peer::spawn(vec![Answer::Whole(OK)]).await);
    }
    let even = split(primary_route(peers[2].addr), &[1, 1], &peers);
    let mut zero = split(primary_route(peers[2].addr), &[0], &peers);
    zero.path = Arc::from("/zero");
    let gateway = serve(snapshot(
        vec![listener(HOST, vec![zero, even])],
        &[
            ("default", "split-0", peers[0].addr),
            ("default", "split-1", peers[1].addr),
            ("default", "primary", peers[2].addr),
        ],
    ))
    .await;
    for (path, status) in [("/", "200"), ("/zero", "500")].repeat(4) {
        let request = format!("GET {path} HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
        let response = exchange(gateway, &[request.as_bytes()]).await;
        assert!(response.start_line.contains(status), "{path}: {response:?}");
    }
    assert_eq!([0, 1, 2].map(|n| peers[n].count()), [2, 2, 0]);
}

/// Nobody listens here. A pool tries it first, because it sorts by address.
fn refusing_address() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

fn mirror_failures(reason: &str) -> u64 {
    ext_authz_test_metrics()
        .mirror_failures_total
        .with_label_values(&["mirror", reason])
        .get()
}

/// Wait until one more mirror has failed for `reason`.
async fn mirror_fails(reason: &str, before: u64) {
    timeout(PATIENCE, async {
        while mirror_failures(reason) == before {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no mirror failed with {reason}"));
    assert_eq!(mirror_failures(reason), before + 1);
}

/// A gateway that mirrors to `mirror`, and its primary.
async fn mirroring_gateway(mirror: SocketAddr) -> (SocketAddr, Peer) {
    let primary = Peer::spawn(vec![Answer::Whole(OK)]).await;
    let route = mirrored(primary_route(primary.addr), mirror);
    let gateway = serve(snapshot(
        vec![listener(HOST, vec![route])],
        &[
            ("default", "primary", primary.addr),
            ("default", "mirror", mirror),
        ],
    ))
    .await;
    (gateway, primary)
}

fn sized_post(body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST / HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// The primary gets all of a body that the mirror never reads. The mirror is
/// cancelled once its queue is full and does not end up with a request.
#[tokio::test]
async fn a_stalled_mirror_does_not_stall_the_primary() {
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (gateway, primary) = mirroring_gateway(stalled.local_addr().unwrap()).await;
    let accept = tokio::spawn(async move { stalled.accept().await.unwrap().0 });
    let before = mirror_failures("overflow");
    // More than the queue and both socket buffers hold, less than the limit
    // on request bodies.
    let body = vec![b'm'; 9 * 1024 * 1024];
    let response = exchange(gateway, &[&sized_post(&body)]).await;
    assert_eq!(response.body, b"primary");
    assert!(primary.only_request().await.body == body);
    mirror_fails("overflow", before).await;
    let mut stream = accept.await.unwrap();
    let cut = timeout(PATIENCE, read_message(&mut stream, &mut Vec::new())).await;
    cut.expect("the mirror is closed")
        .expect_err("a truncated request");
}

/// A mirror that answers before it reads still receives the whole body.
#[tokio::test]
async fn an_early_mirror_response_does_not_truncate_the_body() {
    let early = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (gateway, _primary) = mirroring_gateway(early.local_addr().unwrap()).await;
    let mirror = tokio::spawn(async move {
        let mut stream = early.accept().await.unwrap().0;
        stream.write_all(OK.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        read_message(&mut stream, &mut Vec::new()).await
    });
    let body = vec![b'e'; 900 * 1024];
    let response = exchange(gateway, &[&sized_post(&body)]).await;
    assert_eq!(response.body, b"primary");
    let request = timeout(PATIENCE, mirror).await.unwrap().unwrap().unwrap();
    assert!(request.body == body);
}

/// A client that gives up leaves the mirror with a visibly truncated body.
#[tokio::test]
async fn an_abandoned_upload_is_not_complete_at_the_mirror() {
    for (framing, part) in [
        ("content-length: 10", "hello"),
        ("transfer-encoding: chunked", "5\r\nhello\r\n"),
    ] {
        let mirror = Peer::spawn(vec![Answer::Whole(OK)]).await;
        let (gateway, _primary) = mirroring_gateway(mirror.addr).await;
        let before = mirror_failures("aborted");
        let mut client = TcpStream::connect(gateway).await.unwrap();
        let start = format!("POST / HTTP/1.1\r\nhost: {HOST}\r\n{framing}\r\n\r\n{part}");
        client.write_all(start.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(client);
        mirror_fails("aborted", before).await;
        timeout(PATIENCE, async {
            while mirror.count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the mirror sees the end");
        let seen = mirror.seen.lock().unwrap()[0].clone();
        assert!(seen.expect_err("a truncated request").contains("hello"));
    }
}

/// A target that has answered and closed takes no more of the body, so the
/// mirror must not stay for a client that is still uploading.
#[tokio::test]
async fn a_mirror_ends_when_its_target_closes() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (gateway, primary) = mirroring_gateway(target.local_addr().unwrap()).await;
    let before = mirror_failures("closed");
    let mut client = TcpStream::connect(gateway).await.unwrap();
    let head = format!("POST / HTTP/1.1\r\nhost: {HOST}\r\ntransfer-encoding: chunked\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let mut stream = target.accept().await.unwrap().0;
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        assert_ne!(stream.read_buf(&mut raw).await.unwrap(), 0);
    }
    stream.write_all(OK.as_bytes()).await.unwrap();
    drop(stream);
    // Well before the limit on idle clients.
    timeout(Duration::from_secs(2), mirror_fails("closed", before))
        .await
        .expect("the mirror ends with its target");

    client.write_all(b"5\r\nhello\r\n0\r\n\r\n").await.unwrap();
    let response = read_message(&mut client, &mut Vec::new()).await.unwrap();
    assert_eq!(response.body, b"primary");
    assert_eq!(primary.only_request().await.body, b"hello");
}

#[tokio::test]
async fn an_unreachable_mirror_is_counted_and_the_primary_is_served() {
    let (gateway, primary) = mirroring_gateway(refusing_address()).await;
    let before = mirror_failures("connect");
    let response = exchange(gateway, &[&sized_post(b"hello")]).await;
    assert_eq!(response.body, b"primary");
    assert_eq!(primary.only_request().await.body, b"hello");
    mirror_fails("connect", before).await;
}

/// What the planner decides for the headers in `H`: the reply's status or the
/// Service it forwards to.
async fn decide<H: RequestHeaders>(snap: &ProxySnapshot, fixture: &Fixture, headers: &H) -> String {
    let bucket = match resolve_listener(snap, 443, true, fixture.sni, fixture.host) {
        ListenerResolution::Misdirected => return "421 before routing".into(),
        ListenerResolution::Matched(bucket) => Some(bucket),
        ListenerResolution::Unmatched => None,
    };
    let facts = RequestFacts {
        host: fixture.host,
        path: fixture.path,
        path_and_query: fixture.path,
        query: None,
        method: "GET",
        headers,
        local_port: 443,
        socket_is_tls: true,
        sni: fixture.sni,
        peer_ip: None,
    };
    match plan_request_with_listener(snap, bucket, facts, &ext_authz_test_metrics()).await {
        Plan::Forward(plan) => format!("forward to {}", plan.service_name),
        Plan::Respond(reply) => reply.status.to_string(),
        Plan::PostAuthRespond { reply, .. } => format!("{} after auth", reply.status),
    }
}

struct Fixture {
    host: &'static str,
    sni: Option<&'static str>,
    path: &'static str,
    /// Applied through each stack's `HeaderSink`, as a pre-routing auth
    /// server's answer would be.
    mutation: Option<(&'static str, &'static str)>,
    expected: &'static str,
}

/// The most specific listener owns the request, whatever its routes say, and
/// routes see mutated headers. The core's header map and Rama's must agree.
#[tokio::test]
async fn both_header_maps_lead_to_the_same_plan() {
    let route = |service: &str, path: &str| {
        let mut route = base_route("default", service, 80);
        route.path = Arc::from(path);
        route
    };
    let mut beta = route("beta", "/");
    beta.header_matches = vec![HeaderMatchEntry {
        name: http::HeaderName::from_static("x-tenant"),
        value: "beta".into(),
        match_type: HeaderMatchType::Exact,
    }];
    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(
        443,
        vec![
            listener("app.example.com", vec![beta, route("exact", "/app")]),
            listener("*.example.com", vec![route("wildcard", "/")]),
        ],
    );
    let fixture = |host, path, expected| Fixture {
        host,
        sni: Some(host),
        path,
        mutation: None,
        expected,
    };
    for fixture in [
        fixture("app.example.com", "/app", "forward to exact"),
        // A route miss stays within the claiming listener.
        fixture("app.example.com", "/other", "404"),
        fixture("other.example.com", "/other", "forward to wildcard"),
        Fixture {
            mutation: Some(("x-tenant", "beta")),
            ..fixture("app.example.com", "/app", "forward to beta")
        },
        // The mutated header does not move the request to another listener.
        Fixture {
            mutation: Some(("host", "other.example.com")),
            ..fixture("app.example.com", "/other", "404")
        },
        Fixture {
            sni: Some("other.example.com"),
            ..fixture("app.example.com", "/app", "421 before routing")
        },
    ] {
        let mut core = http::HeaderMap::new();
        let mut rama = rama::http::HeaderMap::new();
        for (name, value) in [("host", fixture.host), ("x-tenant", "alpha")]
            .into_iter()
            .chain(fixture.mutation)
        {
            let name = http::HeaderName::from_static(name);
            let value = http::HeaderValue::from_static(value);
            HeaderSink::insert(&mut core, name.clone(), value.clone());
            HeadersMut(&mut rama).insert(name, value);
        }
        let outcomes = [
            decide(&snap, &fixture, &core).await,
            decide(&snap, &fixture, &Headers(&rama)).await,
        ];
        assert_eq!(outcomes, [fixture.expected; 2], "{}", fixture.path);
    }
}
