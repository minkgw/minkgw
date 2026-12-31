//! Which backend gets a TCP connection or a UDP session (MIP-0004 §4.5), from
//! a published config to the peer that receives the bytes.

use super::*;
use crate::config_receiver::{ProxyState, apply_config};
use crate::drain::Drain;
use crate::tls::PortServerConfigs;
use crate::udp_proxy::{Sessions, udp_listener_loop};
use minkgw_types::{
    BackendEndpoint, BackendGroup, CompiledConfig, L4ProxyRoute, PathRule, RouteConfig,
    TlsPassthroughRoute, WeightedBackend,
};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::error::TryRecvError;

/// The port of the listener in the configs. The test sockets have other ones.
const PORT: u16 = 5000;
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L4 {
    Tcp,
    Udp,
}

pub(crate) fn backend_ref(namespace: &str, service: &str, weight: u32) -> WeightedBackend {
    WeightedBackend {
        service_namespace: namespace.into(),
        service_name: service.into(),
        port: 5432,
        weight,
        ..Default::default()
    }
}

pub(crate) fn group(namespace: &str, service: &str, peer: SocketAddr) -> BackendGroup {
    BackendGroup {
        service_namespace: namespace.into(),
        service_name: service.into(),
        port: 5432,
        endpoints: vec![BackendEndpoint {
            address: peer.ip().to_string(),
            port: peer.port().into(),
        }],
        ..Default::default()
    }
}

/// A route of the listener `l4` of the Gateway `infra/gw`.
pub(crate) fn l4_route(backends: Vec<WeightedBackend>) -> L4ProxyRoute {
    L4ProxyRoute {
        listener_name: "l4".into(),
        listener_port: PORT.into(),
        backends,
        gateway_namespace: "infra".into(),
        gateway_name: "gw".into(),
        ..Default::default()
    }
}

/// The routes of `l4`, with a TCP and a UDP listener on the port.
pub(crate) fn config(
    tcp: Option<L4ProxyRoute>,
    udp: Option<L4ProxyRoute>,
    backends: Vec<BackendGroup>,
) -> CompiledConfig {
    CompiledConfig {
        schema_version: minkgw_types::SCHEMA_VERSION.into(),
        tcp_proxy_routes: tcp.into_iter().collect(),
        udp_proxy_routes: udp.into_iter().collect(),
        backends,
        ..Default::default()
    }
}

/// Add an HTTP route that has nothing to do with the L4 ones.
pub(crate) fn with_http_route(mut config: CompiledConfig, host: &str) -> CompiledConfig {
    config.routes.push(RouteConfig {
        host: host.into(),
        paths: vec![PathRule {
            path: "/".into(),
            match_type: "Prefix".into(),
        }],
        service_name: "web".into(),
        port: 8080,
        ..Default::default()
    });
    config
}

fn on(l4: L4, backends: Vec<WeightedBackend>, groups: Vec<BackendGroup>) -> CompiledConfig {
    let route = Some(l4_route(backends));
    match l4 {
        L4::Tcp => config(route, None, groups),
        L4::Udp => config(None, route, groups),
    }
}

pub(crate) fn state() -> ProxyState {
    static TLS: std::sync::OnceLock<Arc<PortServerConfigs>> = std::sync::OnceLock::new();
    let tls = TLS.get_or_init(|| Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()));
    ProxyState {
        snapshot: Arc::default(),
        lbs: Arc::default(),
        l4_config: Arc::default(),
        frontend_tls: Arc::clone(tls),
    }
}

/// A backend that answers with its name and records what it has received.
struct Peer {
    addr: SocketAddr,
    contacts: Arc<AtomicUsize>,
}

impl Peer {
    async fn start(l4: L4, name: &'static str) -> Self {
        let contacts = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&contacts);
        let addr = match l4 {
            L4::Tcp => {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        count.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(name.as_bytes()).await;
                    }
                });
                addr
            }
            L4::Udp => {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = socket.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buf = [0; 64];
                    while let Ok((_, from)) = socket.recv_from(&mut buf).await {
                        count.fetch_add(1, Ordering::SeqCst);
                        let _ = socket.send_to(name.as_bytes(), from).await;
                    }
                });
                addr
            }
        };
        Self { addr, contacts }
    }

    fn contacts(&self) -> usize {
        self.contacts.load(Ordering::SeqCst)
    }
}

/// A listener of the dataplane, served by its production loop.
struct Front {
    l4: L4,
    addr: SocketAddr,
    state: ProxyState,
    clients: Mutex<Vec<UdpSocket>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Front {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Front {
    async fn start(l4: L4, config: CompiledConfig) -> Self {
        let state = state();
        apply_config(config, &state).unwrap();
        let (slot, lbs) = (Arc::clone(&state.l4_config), Arc::clone(&state.lbs));
        let (addr, task) = match l4 {
            L4::Tcp => {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let handoffs = Handoffs {
                    http: tokio::sync::mpsc::channel(1).0,
                    https: tokio::sync::mpsc::channel(1).0,
                };
                let (places, drain) = (Places::new(10), Drain::default());
                let serve = accept_loop(listener, PORT, places, slot, lbs, handoffs, drain, None);
                (addr, tokio::spawn(serve))
            }
            L4::Udp => {
                let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let addr = socket.local_addr().unwrap();
                (
                    addr,
                    tokio::spawn(udp_listener_loop(socket, PORT, slot, lbs, Drain::default())),
                )
            }
        };
        Self {
            l4,
            addr,
            state,
            clients: Mutex::default(),
            task,
        }
    }

    fn publish(&self, config: CompiledConfig) {
        apply_config(config, &self.state).unwrap();
    }

    /// The backend that a new connection or session reaches.
    async fn open(&self) -> String {
        match self.l4 {
            L4::Tcp => self.connect().await.expect("a backend answers"),
            L4::Udp => {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let name = self.exchange(&client).await;
                self.clients.lock().unwrap().push(client);
                name
            }
        }
    }

    /// The name that a TCP client reads, or None if the connection is closed.
    async fn connect(&self) -> Option<String> {
        let mut client = TcpStream::connect(self.addr).await.unwrap();
        let mut name = String::new();
        let read = client.read_to_string(&mut name);
        // A refused connection may also end with a reset.
        let _ = tokio::time::timeout(LIMIT, read).await.expect("an end");
        (!name.is_empty()).then_some(name)
    }

    async fn exchange(&self, client: &UdpSocket) -> String {
        client.send_to(b"x", self.addr).await.unwrap();
        let mut buf = [0; 64];
        let received = tokio::time::timeout(LIMIT, client.recv_from(&mut buf)).await;
        let (n, _) = received.expect("a reply").unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    /// Open a connection or session that must not reach any backend.
    async fn open_refused(&self) {
        match self.l4 {
            L4::Tcp => assert_eq!(self.connect().await, None),
            L4::Udp => {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client.send_to(b"x", self.addr).await.unwrap();
                // The loop takes datagrams in order: once an older session has
                // its reply, this one was handled.
                let live = self.clients.lock().unwrap().pop();
                let live = live.expect("an open session");
                self.exchange(&live).await;
                self.clients.lock().unwrap().push(live);
                let mut buf = [0; 64];
                let error = client.try_recv(&mut buf).unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);

                // Silence does not show that nothing was sent. The forwarder
                // itself must refuse the datagram.
                let mut sessions = Sessions::new(LIMIT, 1);
                let listener = Arc::new(client);
                let peer = listener.local_addr().unwrap();
                let (cfg, lbs) = (self.state.l4_config.load_full(), &self.state.lbs);
                let sent = sessions.forward(&listener, PORT, peer, b"x", &cfg, lbs);
                assert!(sent.await.is_err(), "the datagram was sent");
            }
        }
    }
}

#[tokio::test]
async fn services_with_one_name_stay_apart_in_every_group_order() {
    for l4 in [L4::Tcp, L4::Udp] {
        let (a, b) = (Peer::start(l4, "a").await, Peer::start(l4, "b").await);
        let ordered = [group("a", "db", a.addr), group("b", "db", b.addr)];
        let reversed = [ordered[1].clone(), ordered[0].clone()];
        let to = |namespace, groups: &[BackendGroup]| {
            on(l4, vec![backend_ref(namespace, "db", 1)], groups.to_vec())
        };
        let front = Front::start(l4, to("a", &ordered)).await;
        for groups in [&ordered, &reversed] {
            for namespace in ["a", "b"] {
                front.publish(to(namespace, groups));
                assert_eq!(front.open().await, namespace, "{l4:?}");
            }
        }

        // Without its group a route has no backend, whatever else is healthy.
        for (namespace, other) in [("a", &ordered[1]), ("b", &ordered[0])] {
            front.publish(to(namespace, std::slice::from_ref(other)));
            let live = usize::from(l4 == L4::Udp);
            let before = a.contacts() + b.contacts();
            front.open_refused().await;
            assert_eq!(a.contacts() + b.contacts(), before + live, "{l4:?}");
        }
    }
}

#[tokio::test]
async fn unrelated_updates_do_not_move_the_rotation() {
    for l4 in [L4::Tcp, L4::Udp] {
        let (a, b) = (Peer::start(l4, "a").await, Peer::start(l4, "b").await);
        let split = |weights: [u32; 2]| {
            on(
                l4,
                vec![
                    backend_ref("ns", "a", weights[0]),
                    backend_ref("ns", "b", weights[1]),
                ],
                vec![group("ns", "a", a.addr), group("ns", "b", b.addr)],
            )
        };
        for updates in [false, true] {
            let front = Front::start(l4, split([1, 1])).await;
            let mut opened = Vec::new();
            for n in 0..4 {
                if updates && n > 0 {
                    front.publish(with_http_route(split([1, 1]), &format!("v{n}.example")));
                }
                opened.push(front.open().await);
                if l4 == L4::Udp {
                    // Another datagram of a live session takes no position.
                    let client = front.clients.lock().unwrap().pop().unwrap();
                    assert_eq!(front.exchange(&client).await, opened[n]);
                    front.clients.lock().unwrap().push(client);
                }
            }
            assert_eq!(opened, ["a", "b", "a", "b"], "{l4:?}, updates: {updates}");

            // Other weights start at position zero, even from an odd one.
            assert_eq!(front.open().await, "a");
            front.publish(split([2, 1]));
            let mut opened = Vec::new();
            for _ in 0..4 {
                opened.push(front.open().await);
            }
            assert_eq!(opened, ["a", "a", "b", "a"], "{l4:?}");

            front.publish(split([0, 0]));
            let live = usize::from(l4 == L4::Udp);
            let before = a.contacts() + b.contacts();
            front.open_refused().await;
            assert_eq!(a.contacts() + b.contacts(), before + live, "{l4:?}");
        }
    }
}

#[tokio::test]
async fn a_kept_rotation_uses_the_endpoints_of_the_current_config() {
    for l4 in [L4::Tcp, L4::Udp] {
        let [a, b, moved] = [
            Peer::start(l4, "a").await,
            Peer::start(l4, "b").await,
            Peer::start(l4, "moved").await,
        ];
        let split = |second: &Peer| {
            on(
                l4,
                vec![backend_ref("ns", "a", 1), backend_ref("ns", "b", 1)],
                vec![group("ns", "a", a.addr), group("ns", "b", second.addr)],
            )
        };
        let front = Front::start(l4, split(&b)).await;
        assert_eq!(front.open().await, "a");
        front.publish(split(&moved));
        assert_eq!(front.open().await, "moved", "{l4:?}");
        assert_eq!(b.contacts(), 0);
    }
}

#[test]
fn a_target_is_kept_only_for_the_same_listener_and_backends() {
    let backends = || vec![backend_ref("ns", "a", 1), backend_ref("ns", "b", 1)];
    let base = l4_route(backends());
    let mut changed = vec![("listener", base.clone()); 3];
    changed[0].1.listener_name = "other".into();
    changed[1].1.gateway_name = "other".into();
    changed[2].1.gateway_namespace = "other".into();
    let mut change = |what, change: &dyn Fn(&mut Vec<WeightedBackend>)| {
        let mut list = backends();
        change(&mut list);
        changed.push((what, l4_route(list)));
    };
    change("order", &|b| b.reverse());
    change("namespace", &|b| b[0].service_namespace = "other".into());
    change("service", &|b| b[0].service_name = "other".into());
    change("backend port", &|b| b[0].port = 1);
    change("weight", &|b| b[0].weight = 2);
    change("length", &|b| b.truncate(1));

    for l4 in [L4::Tcp, L4::Udp] {
        let publish = |state: &ProxyState, route: L4ProxyRoute| {
            let port = route.listener_port as u16;
            let config = match l4 {
                L4::Tcp => config(Some(route), None, vec![]),
                L4::Udp => config(None, Some(route), vec![]),
            };
            apply_config(config, state).unwrap();
            let l4_config = state.l4_config.load();
            let targets = match l4 {
                L4::Tcp => &l4_config.tcp_proxy,
                L4::Udp => &l4_config.udp_proxy,
            };
            Arc::clone(&targets[&port])
        };
        let state = state();
        let first = publish(&state, base.clone());
        assert!(Arc::ptr_eq(&first, &publish(&state, base.clone())));
        for (what, route) in &changed {
            let before = publish(&state, base.clone());
            before.select();
            let after = publish(&state, route.clone());
            assert!(!Arc::ptr_eq(&before, &after), "{l4:?}: {what}");
            assert_eq!(after.select(), after.backends.first(), "{l4:?}: {what}");
        }
        let moved = L4ProxyRoute {
            listener_port: 5001,
            ..base.clone()
        };
        let before = publish(&state, base.clone());
        assert!(!Arc::ptr_eq(&before, &publish(&state, moved)));
    }
}

#[test]
fn tcp_and_udp_do_not_share_a_rotation() {
    let route = || {
        Some(l4_route(vec![
            backend_ref("ns", "a", 1),
            backend_ref("ns", "b", 1),
        ]))
    };
    let state = state();
    for _ in 0..2 {
        apply_config(config(route(), route(), vec![]), &state).unwrap();
        let cfg = state.l4_config.load();
        let (tcp, udp) = (&cfg.tcp_proxy[&PORT], &cfg.udp_proxy[&PORT]);
        assert_eq!(tcp.select(), udp.select());
    }
}

/// At the limit of open files a waiting connection makes every accept fail. The
/// loop pauses, and accepts it once there is a free descriptor.
#[test]
fn accept_pauses_at_the_limit_of_open_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    const RERUN: &str = "MINKGW_TEST_OPEN_FILES";
    const TEST: &str = "l4_proxy::selection_tests::accept_pauses_at_the_limit_of_open_files";
    // The limit is per process, so the test takes one of its own.
    if std::env::var_os(RERUN).is_none() {
        let rerun = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(RERUN, "1")
            .output()
            .unwrap();
        let output = String::from_utf8_lossy(&rerun.stdout);
        assert!(rerun.status.success(), "{output}");
        assert!(output.contains("1 passed"), "{output}");
        return;
    }

    static WARNINGS: AtomicUsize = AtomicUsize::new(0);
    struct CountWarnings;
    impl log::Log for CountWarnings {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, _: &log::Record) {
            WARNINGS.fetch_add(1, Ordering::SeqCst);
        }
        fn flush(&self) {}
    }
    log::set_logger(&CountWarnings).unwrap();
    log::set_max_level(log::LevelFilter::Warn);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut cfg = L4Config::default();
        cfg.http_ports.insert(80);
        let (http, mut accepted) = tokio::sync::mpsc::channel(1);
        let handoffs = Handoffs {
            http,
            https: tokio::sync::mpsc::channel(1).0,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let limit = getrlimit(Resource::Nofile);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(1),
                ..limit
            },
        )
        .unwrap();
        tokio::spawn(accept_loop(
            listener,
            80,
            Places::new(1),
            Arc::new(ArcSwap::from_pointee(cfg)),
            Arc::new(ArcSwap::from_pointee(HashMap::new())),
            handoffs,
            Drain::default(),
            None,
        ));
        tokio::time::sleep(ACCEPT_RETRY_DELAY * 3).await;
        let warnings = WARNINGS.load(Ordering::SeqCst);
        assert!((1..=4).contains(&warnings), "{warnings} accept errors");
        assert_eq!(accepted.try_recv().unwrap_err(), TryRecvError::Empty);

        setrlimit(Resource::Nofile, limit).unwrap();
        tokio::time::timeout(LIMIT, accepted.recv())
            .await
            .expect("accepted once the limit allows it")
            .expect("the loop still runs");
    });
}

fn tls_route(hostnames: &[&str], backends: Vec<WeightedBackend>) -> TlsPassthroughRoute {
    TlsPassthroughRoute {
        sni_hostnames: hostnames.iter().map(|h| h.to_string()).collect(),
        backend_namespace: "ns".into(),
        backend_port: 5432,
        listener_name: "tls".into(),
        listener_port: PORT.into(),
        tls_mode: "Passthrough".into(),
        backends,
        ..Default::default()
    }
}

/// Send a ClientHello for `host` and wait until the connection ends.
async fn connect_tls(front: &Front, host: &str) {
    let mut client = TcpStream::connect(front.addr).await.unwrap();
    let hello = super::tests::build_client_hello(host);
    client.write_all(&hello).await.unwrap();
    // The backend does not read the hello, so this can end with a reset.
    let mut name = Vec::new();
    let read = tokio::time::timeout(LIMIT, client.read_to_end(&mut name));
    let _ = read.await.expect("an end");
}

/// Both hostnames of the route share one rotation, which goes on when the config
/// changes elsewhere.
#[tokio::test]
async fn a_tls_route_splits_its_connections_by_weight() {
    let mut peers = Vec::new();
    for name in ["blue", "green", "drained"] {
        peers.push((name, Peer::start(L4::Tcp, name).await));
    }
    let contacts = || -> Vec<usize> { peers.iter().map(|(_, p)| p.contacts()).collect() };
    let groups = || peers.iter().map(|(n, p)| group("ns", n, p.addr)).collect();
    let config = |backends: Vec<WeightedBackend>, only: &str| CompiledConfig {
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            backend_service: only.into(),
            ..tls_route(&["a.test", "b.test"], backends)
        }],
        ..config(None, None, groups())
    };
    let split = || {
        vec![
            backend_ref("ns", "drained", 0),
            backend_ref("ns", "blue", 3),
            // A backend that the route may not use.
            WeightedBackend {
                weight: 1,
                ..Default::default()
            },
            backend_ref("ns", "green", 2),
        ]
    };
    let front = Front::start(L4::Tcp, config(split(), "blue")).await;
    for host in ["a.test", "b.test", "b.test"] {
        connect_tls(&front, host).await;
    }
    front.publish(with_http_route(config(split(), "blue"), "web.test"));
    for host in ["b.test", "a.test", "b.test"] {
        connect_tls(&front, host).await;
    }
    assert_eq!(contacts(), [3, 2, 0], "of 6 connections, 1 is refused");

    front.publish(config(vec![backend_ref("ns", "drained", 0)], ""));
    connect_tls(&front, "a.test").await;
    assert_eq!(contacts(), [3, 2, 0], "no backend has a weight");

    // From a controller that sends only one backend.
    front.publish(config(vec![], "green"));
    connect_tls(&front, "a.test").await;
    assert_eq!(contacts(), [3, 3, 0]);
}

/// A route keeps its rotation although another one has the first of its hostnames,
/// and routes with the same backends have a rotation each.
#[tokio::test]
async fn overlapping_tls_routes_keep_a_rotation_each() {
    let mut peers = Vec::new();
    for name in ["blue", "green", "red"] {
        peers.push((name, Peer::start(L4::Tcp, name).await));
    }
    let contacts = || -> Vec<usize> { peers.iter().map(|(_, p)| p.contacts()).collect() };
    let config = |routes: Vec<TlsPassthroughRoute>| CompiledConfig {
        tls_passthrough_routes: routes,
        ..config(
            None,
            None,
            peers.iter().map(|(n, p)| group("ns", n, p.addr)).collect(),
        )
    };
    let split = || vec![backend_ref("ns", "blue", 1), backend_ref("ns", "green", 1)];
    let both = || tls_route(&["a.test", "b.test"], split());
    // Each update is for another part of the config.
    let update = |front: &Front, routes| front.publish(with_http_route(config(routes), "web.test"));

    let red = || tls_route(&["a.test"], vec![backend_ref("ns", "red", 1)]);
    let front = Front::start(L4::Tcp, config(vec![red(), both()])).await;
    for _ in 0..4 {
        connect_tls(&front, "b.test").await;
        update(&front, vec![red(), both()]);
    }
    assert_eq!(contacts(), [2, 2, 0]);

    let same = || tls_route(&["a.test"], split());
    let front = Front::start(L4::Tcp, config(vec![same(), both()])).await;
    for expected in [[4, 2, 0], [4, 4, 0]] {
        for host in ["a.test", "b.test"] {
            connect_tls(&front, host).await;
            update(&front, vec![same(), both()]);
        }
        assert_eq!(contacts(), expected);
    }

    // The route for one of the hostnames is added later.
    let front = Front::start(L4::Tcp, config(vec![both()])).await;
    connect_tls(&front, "a.test").await;
    assert_eq!(contacts(), [5, 4, 0]);
    for (host, expected) in [
        ("a.test", [5, 5, 0]),
        ("b.test", [6, 5, 0]),
        ("a.test", [7, 5, 0]),
    ] {
        update(&front, vec![same(), both()]);
        connect_tls(&front, host).await;
        assert_eq!(contacts(), expected, "{host}");
    }
}

/// Held connections of a TCPRoute's port must not cost the other ports theirs.
#[tokio::test]
async fn a_full_port_leaves_places_for_the_connections_of_another() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refs = vec![backend_ref("a", "db", 1)];
    let groups = vec![group("a", "db", backend.local_addr().unwrap())];
    let state = state();
    apply_config(on(L4::Tcp, refs, groups), &state).unwrap();
    let mut http_only = L4Config::default();
    http_only.http_ports.insert(80);

    let (http, mut accepted) = tokio::sync::mpsc::channel(1);
    let handoffs = Handoffs {
        http,
        https: tokio::sync::mpsc::channel(1).0,
    };
    let places = Places::new(10);
    let start = async |port, slot| {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (places, lbs) = (Arc::clone(&places), Arc::clone(&state.lbs));
        let (handoffs, drain) = (handoffs.clone(), Drain::default());
        let serve = accept_loop(listener, port, places, slot, lbs, handoffs, drain, None);
        (addr, tokio::spawn(serve))
    };
    let (tcp, accepting) = start(PORT, Arc::clone(&state.l4_config)).await;
    let (http, _) = start(80, Arc::new(ArcSwap::from_pointee(http_only))).await;

    let mut held = Vec::new();
    for _ in 0..9 {
        let client = TcpStream::connect(tcp).await.unwrap();
        let served = tokio::time::timeout(LIMIT, backend.accept()).await;
        held.push((client, served.expect("a place").unwrap()));
    }
    let is_refused = async |port_addr| {
        let mut client = TcpStream::connect(port_addr).await.unwrap();
        let read = tokio::time::timeout(LIMIT, client.read(&mut [0])).await;
        assert!(matches!(read.expect("closed"), Ok(0) | Err(_)));
    };
    is_refused(tcp).await;

    // The listener is removed and comes back. Its connections have stayed.
    accepting.abort();
    let (tcp, _) = start(PORT, Arc::clone(&state.l4_config)).await;
    is_refused(tcp).await;

    for _ in 0..3 {
        let _client = TcpStream::connect(http).await.unwrap();
        let served = tokio::time::timeout(LIMIT, accepted.recv()).await;
        served.expect("a place for the other port").unwrap();
    }

    // A connection that ends gives its place back to its port.
    held.pop();
    let served = async {
        loop {
            let _client = TcpStream::connect(tcp).await.unwrap();
            let served = tokio::time::timeout(Duration::from_millis(50), backend.accept());
            if served.await.is_ok() {
                return;
            }
        }
    };
    tokio::time::timeout(LIMIT, served).await.expect("a place");
}

/// A ClientHello of 16 KiB is announced, and 2,700 records of one byte arrive.
/// One parse of them takes a part of a millisecond.
#[tokio::test]
async fn a_stalled_client_hello_is_not_parsed_again_and_again() {
    let mut body = vec![0u8; 2_700];
    body[..6].copy_from_slice(&[1, 0, 0x3f, 0xf0, 3, 3]);
    let hello: Vec<u8> = body.iter().flat_map(|b| [0x16, 3, 1, 0, 1, *b]).collect();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    client.write_all(&hello).await.unwrap();

    CLIENT_HELLO_PARSES.set(0);
    let peeked = peek_client_hello_within(&stream, Duration::from_millis(500)).await;
    assert_eq!(peeked.unwrap(), ClientHelloPeek::Incomplete);
    let parses = CLIENT_HELLO_PARSES.get();
    assert!((1..=5).contains(&parses), "{parses} parses");
}
