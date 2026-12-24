//! The listener manager while the process drains (MIP-0004 §5.3): production
//! sockets, with the clock paused where a test has to skip a wait.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::drain::Drain;
use crate::l4_proxy::{Handoffs, L4Backend, L4Config, L4ConfigSlot, L4RouteTarget, run_l4_proxy};
use crate::pool::Pool;

const PATIENCE: Duration = Duration::from_secs(10);
/// Well above the interval of the listener manager and of the UDP reaper.
const SEVERAL_TICKS: Duration = Duration::from_secs(5);
/// Above the idle timeout of UDP sessions.
const UDP_IDLE: Duration = Duration::from_secs(62);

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

fn at(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn target(service: &str) -> Arc<L4RouteTarget> {
    let backend = L4Backend {
        namespace: String::new(),
        service: service.into(),
        port: 1,
        weight: 1,
    };
    Arc::new(L4RouteTarget::new(Default::default(), vec![backend]))
}

/// The listener manager with a TCPRoute and a UDPRoute to echo backends, and a
/// UDPRoute whose backend has no endpoints.
struct Manager {
    drain: Drain,
    slot: L4ConfigSlot,
    tcp: u16,
    udp: u16,
    rejecting_udp: u16,
    task: JoinHandle<()>,
    _handoffs: [mpsc::Receiver<std::net::TcpStream>; 2],
}

impl Manager {
    async fn start() -> Self {
        let tcp_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = |addr| Arc::new(Pool::new([addr]));
        let lbs = hashbrown::HashMap::from([
            (
                (Arc::from("tcp"), 1),
                pool(tcp_backend.local_addr().unwrap()),
            ),
            (
                (Arc::from("udp"), 1),
                pool(udp_backend.local_addr().unwrap()),
            ),
        ]);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp_backend.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = [0; 64];
            while let Ok((n, peer)) = udp_backend.recv_from(&mut buf).await {
                let _ = udp_backend.send_to(&buf[..n], peer).await;
            }
        });

        let (tcp, udp, rejecting_udp) = (free_port(), free_port(), free_port());
        let mut cfg = L4Config::default();
        cfg.tcp_proxy.insert(tcp, target("tcp"));
        cfg.udp_proxy.insert(udp, target("udp"));
        cfg.udp_proxy.insert(rejecting_udp, target("missing"));
        let slot: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(cfg));
        let (http, http_rx) = mpsc::channel(1);
        let (https, https_rx) = mpsc::channel(1);
        let drain = Drain::default();
        let task = tokio::spawn(run_l4_proxy(
            Arc::clone(&slot),
            Arc::new(ArcSwap::from_pointee(lbs)),
            Handoffs { http, https },
            drain.clone(),
        ));
        let manager = Self {
            drain,
            slot,
            tcp,
            udp,
            rejecting_udp,
            task,
            _handoffs: [http_rx, https_rx],
        };
        // UDP ports are bound first, so all are once TCP is.
        timeout(PATIENCE, async {
            while TcpStream::connect(at(tcp)).await.is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the ports are bound in time");
        manager
    }

    /// Wait until the manager and the last session have ended.
    async fn ends(self) {
        timeout(PATIENCE, self.drain.finished())
            .await
            .expect("the drain finishes");
        timeout(PATIENCE, self.task)
            .await
            .expect("the manager returns")
            .unwrap();
    }
}

async fn tcp_echo(stream: &mut TcpStream, message: &[u8]) {
    stream.write_all(message).await.unwrap();
    let mut reply = vec![0; message.len()];
    let read = stream.read_exact(&mut reply);
    timeout(PATIENCE, read).await.expect("a reply").unwrap();
    assert_eq!(reply, message);
}

async fn udp_client(port: u16) -> UdpSocket {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(at(port)).await.unwrap();
    client
}

async fn udp_echo(client: &UdpSocket, message: &[u8]) {
    client.send(message).await.unwrap();
    let mut reply = [0; 64];
    let n = timeout(PATIENCE, client.recv(&mut reply))
        .await
        .unwrap_or_else(|_| panic!("no reply to {}", String::from_utf8_lossy(message)))
        .unwrap();
    assert_eq!(&reply[..n], message);
}

async fn refuses_tcp(port: u16) {
    timeout(PATIENCE, async {
        loop {
            match TcpStream::connect(at(port)).await {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => return,
                _ => tokio::task::yield_now().await,
            }
        }
    })
    .await
    .expect("new connections are refused");
}

/// Let `duration` pass at once. No I/O may be awaited meanwhile: with the clock
/// paused, an idle runtime skips to the next timeout.
async fn skip(duration: Duration) {
    tokio::time::pause();
    let end = tokio::time::Instant::now() + duration;
    while tokio::time::Instant::now() < end {
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::resume();
}

#[tokio::test]
async fn a_tcp_session_goes_on_and_holds_the_drain() {
    let manager = Manager::start().await;
    let mut session = TcpStream::connect(at(manager.tcp)).await.unwrap();
    tcp_echo(&mut session, b"before").await;

    manager.drain.start();
    refuses_tcp(manager.tcp).await;
    skip(SEVERAL_TICKS).await;
    tcp_echo(&mut session, b"during").await;
    assert!(!manager.task.is_finished());

    drop(session);
    manager.ends().await;
}

#[tokio::test]
async fn nothing_is_bound_after_the_drain_has_started() {
    let manager = Manager::start().await;
    let mut session = TcpStream::connect(at(manager.tcp)).await.unwrap();
    tcp_echo(&mut session, b"before").await;
    manager.drain.start();

    let (tcp, udp) = (free_port(), free_port());
    let mut cfg = L4Config::default();
    cfg.tcp_ports.extend([tcp, manager.tcp]);
    cfg.udp_ports.insert(udp);
    manager.slot.store(Arc::new(cfg));
    skip(SEVERAL_TICKS).await;

    for port in [tcp, manager.tcp] {
        refuses_tcp(port).await;
    }
    std::net::UdpSocket::bind(("0.0.0.0", udp)).expect("the UDP port is not bound");
    drop(session);
    manager.ends().await;
}

#[tokio::test]
async fn a_udp_session_goes_on_until_it_is_idle() {
    let manager = Manager::start().await;
    let port = manager.udp;
    let known = udp_client(port).await;
    udp_echo(&known, b"before").await;

    manager.drain.start();
    refuses_tcp(manager.tcp).await;
    let new = udp_client(port).await;
    new.send(b"new").await.unwrap();
    // The loop reads in order, so it has dropped the datagram of the new client
    // by the second of these replies.
    udp_echo(&known, b"during").await;
    udp_echo(&known, b"again").await;
    let answered = new.try_recv(&mut [0; 64]).map_err(|e| e.kind());
    assert_eq!(answered, Err(ErrorKind::WouldBlock), "a new client");
    assert!(!manager.task.is_finished());

    skip(UDP_IDLE).await;
    manager.ends().await;
    std::net::UdpSocket::bind(("0.0.0.0", port)).expect("the UDP port is released");
}

#[tokio::test]
async fn without_sessions_the_drain_ends_at_once() {
    let manager = Manager::start().await;
    // A client whose backend has no endpoints has a session, but no traffic.
    let rejected = udp_client(manager.rejecting_udp).await;
    rejected.send(b"x").await.unwrap();
    // Both loops have run once this echo returns.
    let known = udp_client(manager.udp).await;
    udp_echo(&known, b"x").await;
    skip(UDP_IDLE - SEVERAL_TICKS).await;
    rejected.send(b"y").await.unwrap();
    skip(SEVERAL_TICKS).await;

    let started = tokio::time::Instant::now();
    manager.drain.start();
    manager.ends().await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_drain_that_starts_first_binds_nothing() {
    let (http, _http_rx) = mpsc::channel(1);
    let (https, _https_rx) = mpsc::channel(1);
    let port = free_port();
    let mut cfg = L4Config::default();
    cfg.tcp_ports.insert(port);
    let drain = Drain::default();
    drain.start();
    let slot = Arc::new(ArcSwap::from_pointee(cfg));
    let run = run_l4_proxy(slot, Default::default(), Handoffs { http, https }, drain);
    timeout(PATIENCE, run).await.expect("it returns");
    refuses_tcp(port).await;
}
