//! The drain of the real dataplane process (MIP-0004 §5.3): `SIGTERM` with TCP,
//! WebSocket and UDP sessions open, each alone and all together with a shorter
//! HTTP request, up to the exit status.

#![cfg(unix)]

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
    ConfigDistribution, ConfigDistributionServer,
};
use minkgw_types::{
    AppliedAck, AppliedReport, BackendEndpoint, BackendGroup, CompiledConfig, ConfigRequest,
    L4ProxyRoute, Listener, PathRule, RouteConfig, WeightedBackend,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, Command};
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_stream::{Stream, StreamExt};

/// How long anything may take that has to happen.
const PATIENCE: Duration = Duration::from_secs(20);
/// How long the process is watched when it must not exit.
const WATCH: Duration = Duration::from_millis(200);
/// `MINKGW_DRAIN_SECONDS` where every session ends in time, and where one does not.
const LONG_DRAIN: Duration = Duration::from_secs(60);
const SHORT_DRAIN: Duration = Duration::from_secs(2);
/// No idle timeout for WebSockets.
const NEVER_IDLE: Duration = Duration::ZERO;
/// How late the process may exit after the limit on a slow machine.
const SLACK: Duration = Duration::from_secs(8);
/// How long before the limit the last reply to an active session may be.
const MAX_SILENCE: Duration = Duration::from_secs(1);
/// `MINKGW_MAX_REQUEST_BODY_BYTES`.
const MAX_BODY: usize = 1024;
/// `UDP_IDLE_TIMEOUT_SECS`: longer than any pause between two datagrams here.
const UDP_IDLE: Duration = Duration::from_secs(3);
const HEALTH: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8081);
const HOST: &str = "app.example.com";

/// Every dataplane binds the same health and metrics ports.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A port that is free on both transports, below the ephemeral range, so that no
/// client socket takes it before the dataplane does.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let block = u16::try_from(std::process::id() % 120).unwrap() * 100;
    loop {
        let port = 20_000 + block + NEXT.fetch_add(1, Ordering::Relaxed);
        let addr = ("0.0.0.0", port);
        if std::net::TcpListener::bind(addr).is_ok() && std::net::UdpSocket::bind(addr).is_ok() {
            return port;
        }
    }
}

/// Retry `done` until it is true.
async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
    timeout(PATIENCE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not in time: {what}"));
}

/// Read up to the end of an HTTP head.
async fn read_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8(head).unwrap())
}

/// Send a GET without a body and read the response until the connection closes.
async fn get(addr: SocketAddr, path: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

/// Whether `/readyz` answers with `status`.
async fn readyz(status: &str) -> bool {
    let response = get(HEALTH, "/readyz").await.unwrap_or_default();
    response.starts_with(&format!("HTTP/1.1 {status} "))
}

/// Streams one config, if it has any, and then nothing more.
struct Controller {
    config: Option<CompiledConfig>,
    asked: Arc<Notify>,
}

#[tonic::async_trait]
impl ConfigDistribution for Controller {
    type StreamConfigStream =
        Pin<Box<dyn Stream<Item = Result<CompiledConfig, tonic::Status>> + Send>>;

    async fn stream_config(
        &self,
        _: tonic::Request<ConfigRequest>,
    ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
        self.asked.notify_one();
        let config = self.config.clone().map(Ok);
        let configs = tokio_stream::iter(config).chain(tokio_stream::pending());
        Ok(tonic::Response::new(Box::pin(configs)))
    }

    async fn report_applied(
        &self,
        _: tonic::Request<AppliedReport>,
    ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
        Ok(tonic::Response::new(AppliedAck {}))
    }
}

/// Echoes TCP and UDP. Over HTTP, it echoes after an upgrade and otherwise holds
/// the response back.
#[derive(Default)]
struct Backend {
    request: Notify,
    response: Notify,
    datagrams: Mutex<Vec<String>>,
}

impl Backend {
    async fn serve_tcp(listener: TcpListener) {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(echo(stream));
        }
    }

    async fn serve_http(self: Arc<Self>, listener: TcpListener) {
        while let Ok((mut stream, _)) = listener.accept().await {
            let backend = Arc::clone(&self);
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut stream).await else {
                    return;
                };
                if head.starts_with("GET /chat ") {
                    let head = b"HTTP/1.1 101 Switching Protocols\r\n\
                        connection: upgrade\r\nupgrade: websocket\r\n\r\n";
                    stream.write_all(head).await.unwrap();
                    return echo(stream).await;
                }
                backend.request.notify_one();
                backend.response.notified().await;
                let response = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone";
                let _ = stream.write_all(response).await;
            });
        }
    }

    async fn serve_udp(self: Arc<Self>, socket: UdpSocket) {
        let mut buf = [0; 64];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let datagram = String::from_utf8_lossy(&buf[..n]).into_owned();
            self.datagrams.lock().unwrap().push(datagram);
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    }
}

async fn echo(mut stream: TcpStream) {
    let (mut read, mut write) = stream.split();
    let _ = tokio::io::copy(&mut read, &mut write).await;
}

fn config([http, tcp, udp]: [u16; 3], backends: [SocketAddr; 3]) -> CompiledConfig {
    let services = ["web", "tcp", "udp"];
    let listener = |name: &str, port: u16, protocol: &str| Listener {
        name: name.into(),
        port: port.into(),
        protocol: protocol.into(),
        gateway_namespace: "ns".into(),
        gateway_name: "gw".into(),
        ..Default::default()
    };
    let l4_route = |service: &str, port: u16| L4ProxyRoute {
        backend_service: service.into(),
        backend_port: 80,
        listener_name: service.into(),
        listener_port: port.into(),
        backends: vec![WeightedBackend {
            service_namespace: "ns".into(),
            service_name: service.into(),
            port: 80,
            weight: 1,
            ..Default::default()
        }],
        gateway_namespace: "ns".into(),
        gateway_name: "gw".into(),
    };
    CompiledConfig {
        schema_version: minkgw_types::SCHEMA_VERSION.into(),
        version: 1,
        fingerprint: 1,
        listeners: vec![
            listener("web", http, "HTTP"),
            listener("tcp", tcp, "TCP"),
            listener("udp", udp, "UDP"),
        ],
        routes: vec![RouteConfig {
            host: HOST.into(),
            listener_name: "web".into(),
            listener_port: http.into(),
            gateway_namespace: "ns".into(),
            gateway_name: "gw".into(),
            service_namespace: "ns".into(),
            service_name: "web".into(),
            port: 80,
            protocol: "HTTP".into(),
            paths: vec![PathRule {
                path: "/".into(),
                match_type: "Prefix".into(),
            }],
            ..Default::default()
        }],
        tcp_proxy_routes: vec![l4_route("tcp", tcp)],
        udp_proxy_routes: vec![l4_route("udp", udp)],
        backends: services
            .into_iter()
            .zip(backends)
            .map(|(service, addr)| BackendGroup {
                service_namespace: "ns".into(),
                service_name: service.into(),
                port: 80,
                endpoints: vec![BackendEndpoint {
                    address: addr.ip().to_string(),
                    port: addr.port().into(),
                }],
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

/// Start the process with a controller that has `config`. The second value tells
/// when the process has asked for it.
async fn spawn(
    config: Option<CompiledConfig>,
    drain: Duration,
    web_socket_idle: Duration,
) -> (Child, Arc<Notify>) {
    let controller = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let controller_addr = controller.local_addr().unwrap();
    let asked = Arc::new(Notify::new());
    let service = ConfigDistributionServer::new(Controller {
        config,
        asked: Arc::clone(&asked),
    });
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(controller)),
    );

    let mut process = Command::new(env!("CARGO_BIN_EXE_minkgw-dataplane"))
        .env("CONTROLLER_ADDR", controller_addr.to_string())
        .env("GRPC_TLS_INSECURE", "true")
        .env_remove("GRPC_TLS_CA")
        // The controller of this test accepts any token.
        .env(
            "GRPC_TOKEN_PATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/drain-token"),
        )
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env("GATEWAY_NAMESPACE", "ns")
        .env("GATEWAY_NAME", "gw")
        .env("MINKGW_DRAIN_SECONDS", drain.as_secs().to_string())
        .env(
            "MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS",
            web_socket_idle.as_secs().to_string(),
        )
        .env("MINKGW_MAX_REQUEST_BODY_BYTES", MAX_BODY.to_string())
        .env("UDP_IDLE_TIMEOUT_SECS", UDP_IDLE.as_secs().to_string())
        .env("RUST_LOG", "info")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    // Through the test's own output, which is shown only on failure.
    let mut log = BufReader::new(process.stderr.take().unwrap()).lines();
    tokio::spawn(async move {
        while let Ok(Some(line)) = log.next_line().await {
            eprintln!("dataplane: {line}");
        }
    });
    (process, asked)
}

async fn sigterm(process: &Child) {
    let kill = format!("kill -TERM {}", process.id().expect("still running"));
    let status = Command::new("sh").args(["-c", &kill]).status().await;
    assert!(status.unwrap().success());
}

async fn exit_status(process: &mut Child) -> ExitStatus {
    let status = timeout(PATIENCE, process.wait()).await;
    status.expect("the process exits in time").unwrap()
}

struct Dataplane {
    process: Child,
    http: SocketAddr,
    tcp: SocketAddr,
    udp: SocketAddr,
    backend: Arc<Backend>,
}

impl Dataplane {
    /// Start the process and wait until it is ready and has bound its ports.
    async fn start(drain: Duration, web_socket_idle: Duration) -> Self {
        let local = (Ipv4Addr::LOCALHOST, 0);
        let web = TcpListener::bind(local).await.unwrap();
        let tcp = TcpListener::bind(local).await.unwrap();
        let udp = UdpSocket::bind(local).await.unwrap();
        let backends = [web.local_addr(), tcp.local_addr(), udp.local_addr()].map(Result::unwrap);
        let backend = Arc::new(Backend::default());
        tokio::spawn(Arc::clone(&backend).serve_http(web));
        tokio::spawn(Backend::serve_tcp(tcp));
        tokio::spawn(Arc::clone(&backend).serve_udp(udp));

        let ports = [(); 3].map(|()| free_port());
        let (mut process, _) = spawn(Some(config(ports, backends)), drain, web_socket_idle).await;
        let [http, tcp, udp] = ports.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        eventually("the dataplane is ready", async || {
            let exited = process.try_wait().unwrap();
            assert!(exited.is_none(), "exited during startup: {exited:?}");
            readyz("200").await
        })
        .await;
        // UDP ports are bound first, so all are once both of these are.
        for addr in [http, tcp] {
            eventually("the ports are bound", async || {
                TcpStream::connect(addr).await.is_ok()
            })
            .await;
        }
        Self {
            process,
            http,
            tcp,
            udp,
            backend,
        }
    }

    async fn open(&self, protocol: Protocol) -> Session {
        match protocol {
            Protocol::Tcp => Session::Stream(TcpStream::connect(self.tcp).await.unwrap()),
            Protocol::WebSocket => {
                let mut stream = TcpStream::connect(self.http).await.unwrap();
                let request = format!(
                    "GET /chat HTTP/1.1\r\nhost: {HOST}\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                let head = timeout(PATIENCE, read_head(&mut stream)).await;
                let head = head.expect("an answer in time").unwrap();
                assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
                Session::Stream(stream)
            }
            Protocol::Udp => {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                socket.connect(self.udp).await.unwrap();
                Session::Datagrams(socket)
            }
        }
    }

    /// Wait until the drain has started: not ready, and no new connections.
    async fn refuses_new_connections(&self) {
        eventually("not ready", async || readyz("503").await).await;
        for addr in [self.http, self.tcp] {
            eventually("new connections are refused", async || {
                TcpStream::connect(addr).await.is_err()
            })
            .await;
        }
    }

    /// Check that a UDP client without a session is ignored. `known` is a session
    /// that has been served since the TCP listeners closed, so the UDP loop knows
    /// about the drain. It takes the datagrams in order.
    async fn ignores_new_udp_clients(&self, known: &mut Session) {
        let new = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        new.connect(self.udp).await.unwrap();
        new.send(b"new client").await.unwrap();
        known.echo("after the new client").await;
        let datagrams = self.backend.datagrams.lock().unwrap();
        assert!(!datagrams.iter().any(|d| d == "new client"));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Tcp,
    WebSocket,
    Udp,
}

enum Session {
    Stream(TcpStream),
    Datagrams(UdpSocket),
}

impl Session {
    /// Send `message` and read it back.
    async fn exchange(&mut self, message: &str) -> io::Result<()> {
        let mut reply = vec![0; message.len()];
        match self {
            Self::Stream(stream) => {
                stream.write_all(message.as_bytes()).await?;
                stream.read_exact(&mut reply).await?;
            }
            Self::Datagrams(socket) => {
                socket.send(message.as_bytes()).await?;
                socket.recv(&mut reply).await?;
            }
        }
        assert_eq!(String::from_utf8_lossy(&reply), message);
        Ok(())
    }

    async fn echo(&mut self, message: &str) {
        let done = timeout(PATIENCE, self.exchange(message)).await;
        done.expect("a reply in time").expect("the session is open");
    }

    /// Wait until the other side is gone. A reply to an exchange that was cut
    /// short may still be in the socket, so data is not an error.
    async fn closed(&mut self) {
        let mut buf = [0; 64];
        match self {
            Self::Stream(stream) => while matches!(stream.read(&mut buf).await, Ok(1..)) {},
            Self::Datagrams(socket) => {
                while socket.send(b"gone").await.is_ok() && socket.recv(&mut buf).await.is_ok() {}
            }
        }
    }

    /// Close a stream from the client's side. A UDP session has no end to send.
    async fn close(self) {
        if let Self::Stream(mut stream) = self {
            stream.shutdown().await.unwrap();
            let rest = timeout(PATIENCE, stream.read(&mut [0; 1])).await;
            assert_eq!(rest.expect("the end in time").unwrap(), 0);
        }
    }
}

/// How the drain goes for the sessions of a test.
enum End {
    /// The streams are closed, UDP runs out, and the process exits with 0.
    Normal,
    /// This session goes on until the limit, and the process exits with 1.
    TimedOut(Protocol),
}

async fn drain(protocols: &[Protocol], end: End) {
    let _serial = ONE_AT_A_TIME.lock().await;
    let limit = match end {
        End::Normal => LONG_DRAIN,
        End::TimedOut(_) => SHORT_DRAIN,
    };
    let mut dataplane = Dataplane::start(limit, NEVER_IDLE).await;
    let mut sessions = Vec::new();
    for &protocol in protocols {
        let mut session = dataplane.open(protocol).await;
        session.echo("before").await;
        sessions.push((protocol, session));
    }
    // All sessions together get a request that ends before them.
    let request = (protocols.len() > 1).then(|| {
        let http = dataplane.http;
        tokio::spawn(async move { get(http, "/short").await })
    });
    if request.is_some() {
        let arrived = timeout(PATIENCE, dataplane.backend.request.notified()).await;
        arrived.expect("the request arrives");
    }

    let signalled = Instant::now();
    sigterm(&dataplane.process).await;
    dataplane.refuses_new_connections().await;
    for (protocol, session) in &mut sessions {
        session.echo("during").await;
        if *protocol == Protocol::Udp {
            dataplane.ignores_new_udp_clients(session).await;
        }
    }
    if !protocols.contains(&Protocol::Udp) {
        eventually("the UDP port is closed", async || {
            UdpSocket::bind(("0.0.0.0", dataplane.udp.port()))
                .await
                .is_ok()
        })
        .await;
    }
    if let Some(request) = request {
        assert!(!request.is_finished(), "the request ended early");
        dataplane.backend.response.notify_one();
        let response = timeout(PATIENCE, request).await;
        let response = response.expect("a response in time").unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with("\r\n\r\ndone"), "{response}");
    }
    let early = timeout(WATCH, dataplane.process.wait()).await;
    assert!(early.is_err(), "exited with sessions open: {early:?}");

    let last_exchange = Instant::now();
    for (_, session) in &mut sessions {
        session.echo("again").await;
    }

    match end {
        End::Normal => {
            for (_, session) in sessions {
                session.close().await;
            }
            assert_eq!(exit_status(&mut dataplane.process).await.code(), Some(0));
            if protocols.contains(&Protocol::Udp) {
                // The dataplane counts whole milliseconds.
                let idle = last_exchange.elapsed() + Duration::from_millis(1);
                assert!(idle >= UDP_IDLE, "the UDP session was cut after {idle:?}");
            }
            assert!(signalled.elapsed() < LONG_DRAIN);
        }
        End::TimedOut(active) => {
            let at = protocols.iter().position(|p| *p == active).unwrap();
            let (_, mut active) = sessions.swap_remove(at);
            for (_, session) in sessions {
                session.close().await;
            }
            // The last reply may never come, so watch the process as well.
            let mut last_echo = None;
            let traffic = async {
                while active.exchange("active").await.is_ok() {
                    last_echo = Some(Instant::now());
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let cut = async {
                tokio::select! {
                    () = traffic => {}
                    _ = dataplane.process.wait() => {}
                }
                let open = signalled.elapsed();
                assert!(open >= limit, "the session was cut after {open:?}");
                exit_status(&mut dataplane.process).await
            };
            let latest = signalled + limit + SLACK;
            let status = tokio::time::timeout_at(latest.into(), cut).await;
            let status = status.expect("the process exits at the limit");
            assert_eq!(status.code(), Some(1));
            let last_echo = last_echo.expect("the active session had a reply");
            let silent = (signalled + limit).saturating_duration_since(last_echo);
            assert!(silent < MAX_SILENCE, "no reply in the last {silent:?}");
            // Its socket is gone.
            let closed = timeout(PATIENCE, active.closed()).await;
            closed.expect("the session is closed in time");
        }
    }
}

use Protocol::{Tcp, Udp, WebSocket};

#[tokio::test]
async fn a_tcp_session_ends_and_the_process_exits_with_0() {
    drain(&[Tcp], End::Normal).await;
}

#[tokio::test]
async fn a_web_socket_ends_and_the_process_exits_with_0() {
    drain(&[WebSocket], End::Normal).await;
}

#[tokio::test]
async fn a_udp_session_expires_and_the_process_exits_with_0() {
    drain(&[Udp], End::Normal).await;
}

#[tokio::test]
async fn all_sessions_outlive_a_request_and_the_process_exits_with_0() {
    drain(&[Tcp, WebSocket, Udp], End::Normal).await;
}

#[tokio::test]
async fn an_active_tcp_session_is_cut_at_the_limit_with_status_1() {
    drain(&[Tcp], End::TimedOut(Tcp)).await;
}

#[tokio::test]
async fn an_active_web_socket_is_cut_at_the_limit_with_status_1() {
    drain(&[WebSocket], End::TimedOut(WebSocket)).await;
}

#[tokio::test]
async fn an_active_udp_session_is_cut_at_the_limit_with_status_1() {
    drain(&[Udp], End::TimedOut(Udp)).await;
}

#[tokio::test]
async fn one_active_session_of_all_is_cut_at_the_limit_with_status_1() {
    drain(&[Tcp, WebSocket, Udp], End::TimedOut(WebSocket)).await;
}

/// The process applies `MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS`. The exact deadline
/// is tested on the paused clock.
#[tokio::test]
async fn an_idle_web_socket_is_closed_after_the_configured_timeout() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let mut dataplane = Dataplane::start(LONG_DRAIN, Duration::from_secs(1)).await;
    let mut session = dataplane.open(WebSocket).await;
    let closed = timeout(PATIENCE, session.closed()).await;
    closed.expect("the idle session is closed in time");
    assert!(dataplane.process.try_wait().unwrap().is_none());
}

/// The process applies `MINKGW_MAX_REQUEST_BODY_BYTES`.
#[tokio::test]
async fn a_request_body_over_the_configured_limit_is_refused() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let dataplane = Dataplane::start(LONG_DRAIN, NEVER_IDLE).await;
    for (length, status) in [(MAX_BODY, "200"), (MAX_BODY + 1, "413")] {
        let mut stream = TcpStream::connect(dataplane.http).await.unwrap();
        let body = "x".repeat(length);
        let request =
            format!("POST / HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: {length}\r\n\r\n{body}");
        stream.write_all(request.as_bytes()).await.unwrap();
        dataplane.backend.response.notify_one();
        let head = timeout(PATIENCE, read_head(&mut stream)).await;
        let head = head.expect("an answer in time").unwrap();
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
    }
}

/// Nothing is served yet, so there is nothing to drain.
#[tokio::test]
async fn a_process_without_a_config_exits_with_0() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let (mut process, asked) = spawn(None, LONG_DRAIN, NEVER_IDLE).await;
    let asked = timeout(PATIENCE, asked.notified()).await;
    asked.expect("the process asks for a config");
    sigterm(&process).await;
    let status = exit_status(&mut process).await;
    assert_eq!(status.code(), Some(0), "{status}");
}
