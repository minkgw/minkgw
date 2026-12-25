//! TCP, UDP and WebSocket sessions hold the shutdown guard (MIP-0004 §5.3):
//! `serve_gateway` with the listener manager on a thread of its own.

use std::net::{Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use minkgw_dataplane_core::bootstrap::Bootstrap;
use minkgw_dataplane_core::config_receiver::ProxyState;
use minkgw_dataplane_core::drain::Drain;
use minkgw_dataplane_core::l4_proxy::{Handoffs, L4Backend, L4Config, L4RouteTarget, run_l4_proxy};
use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::readiness::Readiness;
use minkgw_dataplane_core::tls::PortServerConfigs;
use rama::graceful::Shutdown;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::ext_authz_tests::{base_route, spawn_upgrade_backend};
use super::proxy::ext_authz_test_metrics;
use super::request_effects_tests::{listener, snapshot};
use super::serve_gateway;

const PATIENCE: Duration = Duration::from_secs(10);
/// How long a drain is watched that must not end.
const WATCH: Duration = Duration::from_millis(200);
const HOST: &str = "app.example.com";

struct Gateway {
    readiness: Arc<Readiness>,
    http: SocketAddr,
    tcp: SocketAddr,
    udp: SocketAddr,
    udp_backend: JoinHandle<()>,
    sigterm: oneshot::Sender<()>,
    shutdown: Shutdown,
    listener_manager: std::thread::JoinHandle<()>,
}

/// A port that is free on both transports. Each is handed out once, and from
/// below the ephemeral range, so no other test and no client socket takes it.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Test processes that run at the same time start at different ports.
    let block = u16::try_from(std::process::id() % 120).unwrap() * 100;
    loop {
        let port = 20_000 + block + NEXT.fetch_add(1, Ordering::Relaxed);
        let addr = ("0.0.0.0", port);
        if std::net::TcpListener::bind(addr).is_ok() && std::net::UdpSocket::bind(addr).is_ok() {
            return port;
        }
    }
}

impl Gateway {
    async fn start() -> Self {
        let (web, _) = spawn_upgrade_backend().await;
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let services = [
            ("tcp", echo.local_addr().unwrap()),
            ("udp", udp_echo.local_addr().unwrap()),
        ];
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let udp_backend = tokio::spawn(async move {
            let mut buf = [0; 64];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let ports @ [http, tcp, udp] = [(); 3].map(|()| free_port());
        let target = |service: &str| {
            let backend = L4Backend {
                namespace: String::new(),
                service: service.into(),
                port: 1,
                weight: 1,
            };
            Arc::new(L4RouteTarget::new(Default::default(), vec![backend]))
        };
        let mut l4 = L4Config::default();
        l4.http_ports.insert(http);
        l4.tcp_proxy.insert(tcp, target("tcp"));
        l4.udp_proxy.insert(udp, target("udp"));
        let route = base_route("default", "web", web.port());
        let snap = snapshot(
            vec![listener(HOST, vec![route])],
            &[("default", "web", web)],
        );
        let lbs = services
            .into_iter()
            .map(|(name, addr)| ((Arc::from(name), 1), Arc::new(Pool::new([addr]))))
            .collect();
        let state = Arc::new(ProxyState {
            snapshot: Default::default(),
            lbs: Default::default(),
            l4_config: Default::default(),
            frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()),
        });

        state.snapshot.store(Arc::new(snap));
        state.lbs.store(Arc::new(lbs));
        state.l4_config.store(Arc::new(l4));

        let readiness = Arc::new(Readiness::default());
        readiness.mark_configured();
        let (http_tx, http_handoff) = mpsc::channel(16);
        let (https_tx, https_handoff) = mpsc::channel(16);
        let boot = Bootstrap {
            snapshot: state.snapshot.clone(),
            lbs: state.lbs.clone(),
            l4_config: state.l4_config.clone(),
            readiness: Arc::clone(&readiness),
            metrics: ext_authz_test_metrics(),
            outliers: Arc::new(Outliers::new(OutlierConfig::default())),
            tls: state.frontend_tls.clone(),
            state,
            http_handoff,
            https_handoff,
            drain: Drain::default(),
        };
        let handoffs = Handoffs {
            http: http_tx,
            https: https_tx,
        };
        let manager = run_l4_proxy(
            boot.l4_config.clone(),
            boot.lbs.clone(),
            handoffs,
            boot.drain.clone(),
        );
        let listener_manager = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(manager);
        });
        let (sigterm, signal) = oneshot::channel::<()>();
        let shutdown = Shutdown::new(async move {
            let _ = signal.await;
        });
        serve_gateway(boot, shutdown.guard(), None);

        let [http, tcp, udp] = ports.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        // UDP ports are bound first, so all are once both of these are.
        for addr in [http, tcp] {
            timeout(PATIENCE, async {
                while TcpStream::connect(addr).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the ports are bound in time");
        }
        Self {
            readiness,
            http,
            tcp,
            udp,
            udp_backend,
            sigterm,
            shutdown,
            listener_manager,
        }
    }

    async fn web_socket(&self) -> TcpStream {
        let mut client = TcpStream::connect(self.http).await.unwrap();
        let request = format!(
            "GET /chat HTTP/1.1\r\nhost: {HOST}\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let byte = timeout(PATIENCE, client.read_u8()).await;
            head.push(byte.expect("an answer in time").unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101 "));
        client
    }
}

enum Session {
    Tcp(TcpStream),
    WebSocket(TcpStream),
    Udp(UdpSocket),
}

impl Session {
    async fn echo(&mut self, message: &str) {
        let expected = match self {
            Self::WebSocket(_) => format!("tunnel:{message}"),
            _ => message.to_string(),
        };
        let mut reply = vec![0; expected.len()];
        timeout(PATIENCE, async {
            match self {
                Self::Tcp(stream) | Self::WebSocket(stream) => {
                    stream.write_all(message.as_bytes()).await.unwrap();
                    stream.read_exact(&mut reply).await.unwrap();
                }
                Self::Udp(socket) => {
                    socket.send(message.as_bytes()).await.unwrap();
                    socket.recv(&mut reply).await.unwrap();
                }
            }
        })
        .await
        .expect("a reply in time");
        assert_eq!(String::from_utf8(reply).unwrap(), expected);
    }

    /// End the session: UDP by a datagram to a backend that is gone.
    async fn end(self, udp_backend: JoinHandle<()>) {
        if let Self::Udp(socket) = self {
            udp_backend.abort();
            let _ = udp_backend.await;
            socket.send(b"x").await.unwrap();
        }
    }
}

/// Open a session, drain, and check that the drain ends with the session.
async fn holds_the_drain(gateway: Gateway, mut session: Session) {
    session.echo("before").await;
    assert!(gateway.readiness.is_ready());
    gateway.sigterm.send(()).unwrap();
    let mut drained = pin!(gateway.shutdown.shutdown());
    let refused = async {
        for addr in [gateway.http, gateway.tcp] {
            while TcpStream::connect(addr).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    tokio::select! {
        _ = &mut drained => panic!("the drain ended before the session"),
        refused = timeout(PATIENCE, refused) => refused.expect("new connections are refused"),
    }
    assert!(!gateway.readiness.is_ready());

    session.echo("during").await;
    let ended = timeout(WATCH, &mut drained).await;
    assert!(ended.is_err(), "the drain ended before the session");
    session.echo("again").await;

    session.end(gateway.udp_backend).await;
    timeout(PATIENCE, drained)
        .await
        .expect("the drain ends with the session");
    let joined = tokio::task::spawn_blocking(|| gateway.listener_manager.join());
    timeout(PATIENCE, joined)
        .await
        .expect("the listener manager returns")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_tcp_session_holds_the_drain() {
    let gateway = Gateway::start().await;
    let session = TcpStream::connect(gateway.tcp).await.unwrap();
    holds_the_drain(gateway, Session::Tcp(session)).await;
}

#[tokio::test]
async fn a_web_socket_holds_the_drain() {
    let gateway = Gateway::start().await;
    let session = gateway.web_socket().await;
    holds_the_drain(gateway, Session::WebSocket(session)).await;
}

#[tokio::test]
async fn a_udp_session_holds_the_drain() {
    let gateway = Gateway::start().await;
    let session = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    session.connect(gateway.udp).await.unwrap();
    holds_the_drain(gateway, Session::Udp(session)).await;
}

#[tokio::test]
async fn a_session_that_stays_open_runs_into_the_limit() {
    let gateway = Gateway::start().await;
    let mut session = Session::WebSocket(gateway.web_socket().await);
    session.echo("before").await;
    gateway.sigterm.send(()).unwrap();
    let drained = gateway.shutdown.shutdown_with_limit(WATCH).await;
    assert!(drained.is_err(), "{drained:?}");
    session.echo("still open").await;
}
