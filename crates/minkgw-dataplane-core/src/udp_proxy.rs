//! UDP proxy (UDPRoute).
//!
//! UDP listeners are served here, outside the HTTP network stack. The listener
//! manager binds one `UdpSocket` per UDP listener port in the config (and
//! releases it when the listener goes away) and runs [`udp_listener_loop`] on
//! it. Every client, identified by its source address, gets a session: a
//! connected upstream socket to the backend chosen by weighted round robin
//! when the client's first datagram arrives, plus a task that copies the
//! backend's replies back to the client through the listener socket, so the
//! client sees answers from the address it sent to. A session ends after
//! `UDP_IDLE_TIMEOUT_SECS` (default 60) without traffic in either direction,
//! or when the upstream socket errors (ICMP port unreachable). When the drain
//! starts, clients without a working session are ignored, and the listener socket closes
//! once the last session has ended. A client whose
//! chosen backend is invalid or has no endpoints gets a session that drops its
//! datagrams, so that share of the traffic does not move to other backends.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use hashbrown::HashMap;
use log::{debug, info, warn};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::drain::Drain;
use crate::l4_proxy::{L4Backend, L4Config, L4ConfigSlot, L4RouteTarget, resolve_upstream};
use crate::router::ServiceLbMap;
use crate::share;

/// Default idle timeout for a UDP session. Far shorter than the TCP default:
/// there is no close to observe, so idle is the only way a session ends.
/// Override with `UDP_IDLE_TIMEOUT_SECS`.
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Upper bound on live sessions per listener port, which the clients' networks
/// share. The datagrams of new clients beyond it are dropped until sessions
/// expire.
pub const MAX_UDP_SESSIONS: usize = 65_536;

/// Largest UDP payload.
const DATAGRAM_MAX: usize = 65_535;

/// How often idle sessions are reaped.
const REAP_INTERVAL: Duration = Duration::from_secs(1);

/// Idle timeout for UDP sessions, read once from `UDP_IDLE_TIMEOUT_SECS`.
fn udp_idle_timeout() -> Duration {
    static IDLE: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *IDLE.get_or_init(|| {
        std::env::var("UDP_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|secs| *secs > 0)
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT)
    })
}

/// State shared between a session's owner (the listener loop) and its reply
/// pump.
struct Activity {
    /// Milliseconds since the session table's `start` of the last datagram in
    /// either direction.
    last_ms: AtomicU64,
    /// Set by the reply pump when the upstream socket fails; the session is
    /// replaced on the client's next datagram and reaped otherwise.
    dead: AtomicBool,
}

struct Session {
    activity: Arc<Activity>,
    route: SessionRoute,
    /// Counts against the share of the client's network.
    _of_network: Arc<()>,
}

enum SessionRoute {
    Forward {
        upstream: Arc<UdpSocket>,
        reply_pump: tokio::task::JoinHandle<()>,
    },
    /// Drops the client's datagrams while the backend at `slot` of `target` has
    /// no address. A new target moves the client as [`counterpart`] says.
    Reject {
        target: Arc<L4RouteTarget>,
        slot: usize,
    },
}

/// Where a client that was rejected at `slot` of `old` belongs in `new`.
///
/// It stays with its backend, wherever that is in the new list. If the backend
/// is gone, the client goes to a new one of the same weight, which took over
/// that share: a repaired ref or a replacement. Every backend has at most one
/// counterpart, so no share is lost or counted twice, and equal entries, such as
/// invalid refs, are interchangeable. Without a counterpart, or on another
/// listener, the client has to choose again.
fn counterpart(old: &Arc<L4RouteTarget>, slot: usize, new: &Arc<L4RouteTarget>) -> Option<usize> {
    if Arc::ptr_eq(old, new) {
        return Some(slot);
    }
    if old.listener != new.listener {
        return None;
    }
    let mut free: Vec<bool> = vec![true; new.backends.len()];
    let mut found: Vec<Option<usize>> = vec![None; old.backends.len()];
    let passes: [fn(&L4Backend, &L4Backend) -> bool; 2] =
        [|a, b| a == b, |a, b| a.weight == b.weight];
    for matches in passes {
        for (backend, found) in old.backends.iter().zip(&mut found) {
            if found.is_none() {
                *found = (0..free.len()).find(|&i| free[i] && matches(backend, &new.backends[i]));
                if let Some(i) = *found {
                    free[i] = false;
                }
            }
        }
    }
    found[slot]
}

/// Whether a send failed because of the backend, not because of the datagram.
fn unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

/// Whose sessions are counted together: an IPv4 address, or the /64 of an IPv6
/// address, which is the least that one host can have.
fn network(peer: SocketAddr) -> IpAddr {
    match peer.ip().to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let SessionRoute::Forward { reply_pump, .. } = &self.route {
            reply_pump.abort();
        }
    }
}

/// The sessions of one UDP listener port.
pub struct Sessions {
    start: Instant,
    idle: Duration,
    max: usize,
    table: HashMap<SocketAddr, Session>,
    /// By [`network`], with a clone in each of its sessions.
    networks: HashMap<IpAddr, Arc<()>>,
    /// A client was refused since the last [`Self::reap`].
    refused: bool,
    /// Only clients that have a session are served.
    draining: bool,
    /// Returned once instead of sending through a session that exists.
    #[cfg(test)]
    send_error: Option<io::Error>,
}

impl Sessions {
    pub fn new(idle: Duration, max: usize) -> Self {
        Self {
            start: Instant::now(),
            idle,
            max,
            table: HashMap::new(),
            networks: HashMap::new(),
            refused: false,
            draining: false,
            #[cfg(test)]
            send_error: None,
        }
    }

    /// Open no session from now on, not even to replace a dead one. A rejected client has no traffic to
    /// finish, so it is forgotten.
    pub fn start_draining(&mut self) {
        self.draining = true;
        self.table
            .retain(|_, s| matches!(s.route, SessionRoute::Forward { .. }));
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Forward one client datagram to its session's backend, opening the
    /// session (weighted backend choice, connected upstream socket, reply pump)
    /// for a peer that has none. A new session takes its backend and endpoint
    /// from the route for `port` in `cfg`. The first datagram dropped for want
    /// of a backend address is an error; later ones of that session are silent.
    /// So are those after the first one that is dropped for want of a place,
    /// until the next [`Self::reap`].
    pub async fn forward(
        &mut self,
        listener: &Arc<UdpSocket>,
        port: u16,
        peer: SocketAddr,
        payload: &[u8],
        cfg: &L4Config,
        lbs: &ServiceLbMap,
    ) -> Result<(), String> {
        let now = self.now_ms();
        let mut session = self.table.get_mut(&peer);
        if let Some(session) = &session {
            session.activity.last_ms.store(now, Ordering::Relaxed);
            if let SessionRoute::Forward { upstream, .. } = &session.route
                && !session.activity.dead.load(Ordering::Relaxed)
            {
                let sent = upstream.send(payload);
                #[cfg(test)]
                let sent = async {
                    match self.send_error.take() {
                        Some(e) => Err(e),
                        None => sent.await,
                    }
                };
                match sent.await {
                    Ok(_) => return Ok(()),
                    // Usually about an earlier datagram, and reported only once:
                    // the reply pump will not see it. This datagram was not
                    // sent, so it goes to a new session.
                    Err(e) if unreachable(&e) => {
                        debug!("UDP proxy: backend for {peer} unreachable: {e}");
                    }
                    Err(e) => return Err(format!("send to backend for {peer} failed: {e}")),
                }
            }
        }

        // A new client, or one whose backend is gone.
        if self.draining {
            self.table.remove(&peer);
            debug!("UDP proxy: draining; dropping datagram from {peer} on port {port}");
            return Ok(());
        }

        let target = cfg
            .udp_proxy
            .get(&port)
            .ok_or_else(|| format!("UDP listener on port {port} has no UDPRoute"))?;
        // The backend of a rejected client and the address it has by now.
        let mut recovered = None;
        if let Some(session) = &mut session
            && let SessionRoute::Reject { target: old, slot } = &session.route
            && let Some(slot) = counterpart(old, *slot, target)
        {
            let backend = &target.backends[slot];
            let Some(addr) = resolve_upstream(cfg, lbs, backend) else {
                let target = Arc::clone(target);
                session.route = SessionRoute::Reject { target, slot };
                return Ok(());
            };
            recovered = Some((backend, addr));
        }
        self.table.remove(&peer);

        let network = network(peer);
        let of_network = self.networks.get(&network).cloned().unwrap_or_default();
        // Without the clones in the map and here.
        let held = Arc::strong_count(&of_network).saturating_sub(2);
        if !share::may_take(held, self.max.saturating_sub(self.table.len())) {
            if std::mem::replace(&mut self.refused, true) {
                return Ok(());
            }
            return Err(format!(
                "UDP session limit reached on port {port}: {} of {} sessions, {held} of them of \
                 the network of {peer}; dropping datagrams of new clients",
                self.table.len(),
                self.max
            ));
        }
        self.networks.insert(network, Arc::clone(&of_network));
        let activity = Arc::new(Activity {
            last_ms: AtomicU64::new(now),
            dead: AtomicBool::new(false),
        });
        let (backend, addr) = match recovered {
            Some(recovered) => recovered,
            None => {
                let backend = target.select().ok_or_else(|| {
                    format!("UDP route on port {port} has no backend with weight > 0")
                })?;
                let Some(addr) = resolve_upstream(cfg, lbs, backend) else {
                    let mut slots = target.backends.iter();
                    if let Some(slot) = slots.position(|b| std::ptr::eq(b, backend)) {
                        let target = Arc::clone(target);
                        let route = SessionRoute::Reject { target, slot };
                        let session = Session {
                            activity,
                            route,
                            _of_network: of_network,
                        };
                        self.table.insert(peer, session);
                    }
                    return Err(format!(
                        "no endpoints for UDP backend {}/{}:{}; dropping datagrams from {peer}",
                        backend.namespace, backend.service, backend.port
                    ));
                };
                (backend, addr)
            }
        };
        let addr: SocketAddr = addr
            .parse()
            .map_err(|e| format!("bad backend address {addr} for {}: {e}", backend.service))?;
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let upstream = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| format!("bind upstream UDP socket: {e}"))?;
        upstream
            .connect(addr)
            .await
            .map_err(|e| format!("connect upstream UDP socket to {addr}: {e}"))?;
        upstream
            .send(payload)
            .await
            .map_err(|e| format!("send to backend {addr} for {peer} failed: {e}"))?;
        let upstream = Arc::new(upstream);
        let reply_pump = tokio::spawn(reply_pump(
            Arc::clone(&upstream),
            Arc::clone(listener),
            peer,
            Arc::clone(&activity),
            self.start,
        ));
        info!(
            "UDP proxy: session {peer} on port {port} -> {addr} ({}/{})",
            backend.namespace, backend.service
        );
        self.table.insert(
            peer,
            Session {
                activity,
                route: SessionRoute::Forward {
                    upstream,
                    reply_pump,
                },
                _of_network: of_network,
            },
        );
        Ok(())
    }

    /// Drop sessions that are dead or idle for longer than the timeout.
    /// Returns how many were removed.
    pub fn reap(&mut self) -> usize {
        let now = self.now_ms();
        let idle_ms = u64::try_from(self.idle.as_millis()).unwrap_or(u64::MAX);
        let before = self.table.len();
        self.table.retain(|_, s| {
            !s.activity.dead.load(Ordering::Relaxed)
                && now.saturating_sub(s.activity.last_ms.load(Ordering::Relaxed)) < idle_ms
        });
        self.networks.retain(|_, n| Arc::strong_count(n) > 1);
        self.refused = false;
        before - self.table.len()
    }
}

/// Copy backend replies to the client until the upstream socket fails.
async fn reply_pump(
    upstream: Arc<UdpSocket>,
    listener: Arc<UdpSocket>,
    peer: SocketAddr,
    activity: Arc<Activity>,
    start: Instant,
) {
    let mut buf = vec![0u8; DATAGRAM_MAX];
    loop {
        match upstream.recv(&mut buf).await {
            Ok(n) => {
                activity.last_ms.store(
                    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
                if let Err(e) = listener.send_to(&buf[..n], peer).await {
                    debug!("UDP proxy: reply to {peer} failed: {e}");
                    break;
                }
            }
            Err(e) => {
                debug!("UDP proxy: backend for {peer} unreachable: {e}");
                break;
            }
        }
    }
    activity.dead.store(true, Ordering::Relaxed);
}

/// Serve one UDP listener port until it is aborted or drained: forward every datagram through
/// its client's session to the backends of the UDPRoute programmed for `port`,
/// reaping idle sessions once a second. Datagrams arriving before a route is
/// programmed are dropped. After the start of the drain the loop goes on for the
/// clients that have a session, and ends with the last one.
pub async fn udp_listener_loop(
    socket: Arc<UdpSocket>,
    port: u16,
    l4_config: L4ConfigSlot,
    lbs: ServiceLbMap,
    drain: Drain,
) {
    let _hold = drain.hold();
    let mut draining = std::pin::pin!(drain.started());
    let mut sessions = Sessions::new(udp_idle_timeout(), MAX_UDP_SESSIONS);
    let mut buf = vec![0u8; DATAGRAM_MAX];
    let mut reap = tokio::time::interval(REAP_INTERVAL);
    while !(sessions.draining && sessions.is_empty()) {
        tokio::select! {
            // A datagram that is ready too must find the drain started.
            biased;
            () = &mut draining, if !sessions.draining => sessions.start_draining(),
            _ = reap.tick() => {
                let reaped = sessions.reap();
                if reaped > 0 {
                    debug!("UDP proxy: port {port}: reaped {reaped} idle sessions, {} live", sessions.len());
                }
            }
            received = socket.recv_from(&mut buf) => match received {
                Ok((n, peer)) => {
                    // The drain may have started since it was polled above.
                    if !sessions.draining && drain.is_started() {
                        sessions.start_draining();
                    }
                    let cfg = l4_config.load_full();
                    if !cfg.udp_proxy.contains_key(&port) {
                        debug!("UDP proxy: UDP listener on port {port} has no UDPRoute yet; dropping datagram from {peer}");
                        continue;
                    }
                    if let Err(e) = sessions.forward(&socket, port, peer, &buf[..n], &cfg, &lbs).await {
                        warn!("UDP proxy: port {port}: {e}");
                    }
                }
                Err(e) => {
                    warn!("UDP proxy: recv error on port {port}: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::Pool;
    use arc_swap::ArcSwap;

    /// A UDP echo server that prefixes replies with its name so tests can tell
    /// backends apart.
    async fn echo_backend(name: &'static str) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let mut reply = name.as_bytes().to_vec();
                reply.push(b':');
                reply.extend_from_slice(&buf[..n]);
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        addr
    }

    fn lbs_for(services: &[(&str, u16, SocketAddr)]) -> ServiceLbMap {
        let mut map = HashMap::new();
        for (svc, port, addr) in services {
            map.insert((Arc::from(*svc), *port), Arc::new(Pool::new([*addr])));
        }
        Arc::new(ArcSwap::from_pointee(map))
    }

    /// A config with one UDPRoute, on `port`.
    fn routed(port: u16, backends: &[(&str, u16, u32)]) -> L4Config {
        let backends = backends.iter().map(|(s, p, w)| L4Backend {
            namespace: String::new(),
            service: (*s).to_string(),
            port: *p,
            weight: *w,
        });
        let target = L4RouteTarget::new(Default::default(), backends.collect());
        let mut cfg = L4Config::default();
        cfg.udp_proxy.insert(port, Arc::new(target));
        cfg
    }

    async fn ask(listener: SocketAddr, msg: &[u8]) -> Vec<u8> {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(msg, listener).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("reply within 2s")
            .unwrap();
        assert_eq!(
            from, listener,
            "the reply must come from the listener address, not the backend"
        );
        buf[..n].to_vec()
    }

    #[tokio::test]
    async fn datagrams_are_proxied_and_replies_return_through_the_listener() {
        let backend = echo_backend("dns").await;
        let lbs = lbs_for(&[("coredns", 53, backend)]);
        let cfg = routed(5300, &[("coredns", 53, 1)]);
        let slot: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(cfg));

        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listener = socket.local_addr().unwrap();
        let loop_task = tokio::spawn(udp_listener_loop(socket, 5300, slot, lbs, Drain::default()));

        assert_eq!(ask(listener, b"foo.bar.com").await, b"dns:foo.bar.com");
        // A second datagram from a new client works too (new session).
        assert_eq!(ask(listener, b"again").await, b"dns:again");
        loop_task.abort();
    }

    #[tokio::test]
    async fn a_client_keeps_its_backend_and_new_clients_follow_the_weights() {
        // udproute-weighted-routing: 2 / 1 / 0 across new clients; weight 0
        // never receives traffic.
        let v1 = echo_backend("v1").await;
        let v2 = echo_backend("v2").await;
        let v3 = echo_backend("v3").await;
        let lbs = lbs_for(&[("v1", 8080, v1), ("v2", 8080, v2), ("v3", 8080, v3)]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut sessions = Sessions::new(Duration::from_secs(60), MAX_UDP_SESSIONS);
        let cfg = routed(9999, &[("v1", 8080, 2), ("v2", 8080, 1), ("v3", 8080, 0)]);

        let mut clients = Vec::new();
        let mut counts = std::collections::HashMap::new();
        for i in 0..30u8 {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = client.local_addr().unwrap();
            sessions
                .forward(&socket, 9999, peer, &[i], &cfg, &lbs)
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let name = String::from_utf8_lossy(&buf[..n])
                .split(':')
                .next()
                .unwrap()
                .to_string();
            *counts.entry(name).or_insert(0u32) += 1;
            clients.push((client, peer));
        }
        assert_eq!(counts.get("v1"), Some(&20));
        assert_eq!(counts.get("v2"), Some(&10));
        assert_eq!(counts.get("v3"), None, "weight 0 must never be selected");
        assert_eq!(sessions.len(), 30);

        // An existing client's second datagram reuses its session: same backend,
        // no new session.
        let (client, peer) = &clients[0];
        sessions
            .forward(&socket, 9999, *peer, b"x", &cfg, &lbs)
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"v1:x");
        assert_eq!(sessions.len(), 30);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_sessions_are_reaped_and_the_limit_is_enforced() {
        // A silent backend, so that only the test counts as activity.
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lbs = lbs_for(&[("b", 1, backend.local_addr().unwrap())]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cfg = routed(1, &[("b", 1, 1)]);
        let mut sessions = Sessions::new(Duration::from_millis(50), 1);

        let first: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        sessions
            .forward(&socket, 1, first, b"a", &cfg, &lbs)
            .await
            .unwrap();
        let err = sessions
            .forward(&socket, 1, second, b"b", &cfg, &lbs)
            .await
            .unwrap_err();
        assert!(err.contains("session limit"), "{err}");
        assert_eq!(sessions.reap(), 0, "fresh session is not idle");

        // The next datagram restarts the timeout.
        tokio::time::advance(Duration::from_millis(49)).await;
        assert_eq!(sessions.reap(), 0);
        sessions
            .forward(&socket, 1, first, b"a", &cfg, &lbs)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(49)).await;
        assert_eq!(sessions.reap(), 0);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(sessions.reap(), 1);
        assert_eq!(sessions.len(), 0);
        sessions
            .forward(&socket, 1, second, b"b", &cfg, &lbs)
            .await
            .unwrap();
        assert_eq!(sessions.len(), 1);
    }

    /// One client with many source ports must not take all sessions.
    #[tokio::test(start_paused = true)]
    async fn a_network_leaves_sessions_for_the_others() {
        // As an IPv6 socket reports them.
        let v4 = |last: u8, port: u16| {
            let ip = std::net::Ipv4Addr::new(192, 0, 2, last).to_ipv6_mapped();
            SocketAddr::from((ip, port))
        };
        let v6 = |subnet: u16, host: u16| {
            SocketAddr::from(([0x2001, 0xdb8, 0, subnet, 0, 0, 0, host], 5000))
        };
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lbs = lbs_for(&[("b", 1, backend.local_addr().unwrap())]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cfg = routed(1, &[("b", 1, 1)]);
        // Returns the number of sessions.
        let open = async |sessions: &mut Sessions, peer| {
            let sent = sessions.forward(&socket, 1, peer, b"a", &cfg, &lbs).await;
            sent.map(|()| sessions.len())
        };
        let by_port = |port| v4(1, port);
        let by_host = |host| v6(1, host);
        let flood: [&dyn Fn(u16) -> SocketAddr; 2] = [&by_port, &by_host];
        for client in flood {
            let mut sessions = Sessions::new(Duration::from_millis(50), 20);
            for n in 1..=18 {
                assert_eq!(open(&mut sessions, client(n)).await, Ok(usize::from(n)));
            }
            let refused = open(&mut sessions, client(19)).await.unwrap_err();
            assert!(refused.contains("18 of 20 sessions"), "{refused}");
            // Only one of them is logged until the next `reap`.
            assert_eq!(open(&mut sessions, client(19)).await, Ok(18));
            assert_eq!(sessions.reap(), 0);
            assert!(open(&mut sessions, client(19)).await.is_err());

            // The clients that have a session keep it, and others get one.
            assert_eq!(open(&mut sessions, client(1)).await, Ok(18));
            assert_eq!(open(&mut sessions, v4(2, 1)).await, Ok(19));
            assert_eq!(open(&mut sessions, v6(2, 1)).await, Ok(20));

            // Sessions that ended do not count.
            tokio::time::advance(Duration::from_millis(50)).await;
            assert_eq!(sessions.reap(), 20);
            assert!(sessions.networks.is_empty());
            assert_eq!(open(&mut sessions, client(19)).await, Ok(1));
        }
    }

    /// Receive within a real time limit.
    async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buf = [0u8; 64];
        let received = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf));
        let (n, from) = received.await.expect("a datagram within 2s").unwrap();
        (buf[..n].to_vec(), from)
    }

    #[tokio::test]
    async fn a_reply_counts_as_activity() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lbs = lbs_for(&[("b", 1, backend.local_addr().unwrap())]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let mut sessions = Sessions::new(Duration::from_secs(60), 1);
        sessions
            .forward(&socket, 1, peer, b"a", &routed(1, &[("b", 1, 1)]), &lbs)
            .await
            .unwrap();
        let (_, session) = receive(&backend).await;
        // A mark that only the reply can replace.
        let last_ms = &sessions.table[&peer].activity.last_ms;
        last_ms.store(u64::MAX, Ordering::Relaxed);
        backend.send_to(b"b", session).await.unwrap();
        // The session records the reply before it forwards it.
        assert_eq!(receive(&client).await.0, b"b");
        assert!(last_ms.load(Ordering::Relaxed) <= sessions.now_ms());
    }

    #[tokio::test(start_paused = true)]
    async fn recorded_activity_restarts_the_idle_timeout() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lbs = lbs_for(&[("b", 1, backend.local_addr().unwrap())]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer: SocketAddr = "127.0.0.1:40004".parse().unwrap();
        let mut sessions = Sessions::new(Duration::from_millis(50), 1);
        sessions
            .forward(&socket, 1, peer, b"a", &routed(1, &[("b", 1, 1)]), &lbs)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(49)).await;
        let last_ms = &sessions.table[&peer].activity.last_ms;
        last_ms.store(sessions.now_ms(), Ordering::Relaxed);
        tokio::time::advance(Duration::from_millis(49)).await;
        assert_eq!(sessions.reap(), 0);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(sessions.reap(), 1);
    }

    fn peers(n: u16) -> Vec<SocketAddr> {
        (0..n)
            .map(|i| SocketAddr::from(([127, 0, 0, 1], 41_000 + i)))
            .collect()
    }

    /// How many datagrams arrive until the backend is quiet.
    async fn delivered(backend: &UdpSocket) -> usize {
        let mut buf = [0u8; 8];
        let mut n = 0;
        while tokio::time::timeout(Duration::from_millis(200), backend.recv(&mut buf))
            .await
            .is_ok()
        {
            n += 1;
        }
        n
    }

    /// UDPRoute `backendRefs`: "if an invalid backend is requested to have 80%
    /// of the packets, then 80% of packets must be dropped instead".
    #[tokio::test]
    async fn clients_of_an_invalid_backend_stay_rejected_until_it_is_fixed() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = backend.local_addr().unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        // Of these, the network of the clients can have 50.
        let mut sessions = Sessions::new(Duration::from_millis(500), 55);
        let peers = peers(50);

        // One placeholder for a rejected ref and one Service without endpoints.
        let split = routed(1, &[("", 0, 3), ("late", 1, 1), ("ok", 1, 1)]);
        let lbs = lbs_for(&[("ok", 1, addr)]);
        for _ in 0..5 {
            for peer in &peers {
                let _ = sessions
                    .forward(&socket, 1, *peer, b"x", &split, &lbs)
                    .await;
            }
        }
        assert_eq!(delivered(&backend).await, 50, "20% of 250 datagrams");
        assert_eq!(sessions.len(), 50, "rejected clients count as sessions");
        let extra = SocketAddr::from(([127, 0, 0, 1], 42_000));
        let err = sessions
            .forward(&socket, 1, extra, b"x", &split, &lbs)
            .await
            .unwrap_err();
        assert!(err.contains("session limit"), "{err}");

        // The Service gets an endpoint: its clients are served at once.
        let lbs = lbs_for(&[("ok", 1, addr), ("late", 1, addr)]);
        for peer in &peers {
            let _ = sessions
                .forward(&socket, 1, *peer, b"x", &split, &lbs)
                .await;
        }
        assert_eq!(delivered(&backend).await, 20);

        // The invalid ref is gone from the route: every client is served.
        let fixed = routed(1, &[("ok", 1, 1), ("late", 1, 1)]);
        for peer in &peers {
            sessions
                .forward(&socket, 1, *peer, b"x", &fixed, &lbs)
                .await
                .unwrap();
        }
        assert_eq!(delivered(&backend).await, 50);

        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(sessions.reap(), 50);
    }

    /// §5.2: one session slot, a reload and a backend that dies.
    #[tokio::test]
    async fn a_live_client_keeps_its_backend_and_a_dead_one_frees_its_slot() {
        let [old, new] = [(); 2].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let [old, new] = [old, new].map(|s| {
            s.set_nonblocking(true).unwrap();
            UdpSocket::from_std(s).unwrap()
        });
        let [to_old, to_new] = [&old, &new].map(|s| s.local_addr().unwrap());
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let clients = [(); 2].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let [first, second] = clients.each_ref().map(|c| c.local_addr().unwrap());
        let mut sessions = Sessions::new(Duration::from_secs(60), 1);

        let (cfg, lbs) = (routed(1, &[("old", 1, 1)]), lbs_for(&[("old", 1, to_old)]));
        let sent = sessions.forward(&socket, 1, first, b"1", &cfg, &lbs).await;
        sent.unwrap();
        assert_eq!(receive(&old).await.0, b"1");

        // The reload replaces the backend and removes the old Service.
        let (cfg, lbs) = (routed(1, &[("new", 1, 1)]), lbs_for(&[("new", 1, to_new)]));
        let sent = sessions.forward(&socket, 1, first, b"2", &cfg, &lbs).await;
        sent.unwrap();
        assert_eq!(receive(&old).await.0, b"2", "the live client stays");
        let sent = sessions.forward(&socket, 1, second, b"3", &cfg, &lbs).await;
        assert!(sent.unwrap_err().contains("session limit"));
        assert_eq!(sessions.reap(), 0);

        // The old backend dies, which its next datagram finds out.
        drop(old);
        let sent = sessions.forward(&socket, 1, first, b"4", &cfg, &lbs).await;
        sent.unwrap();
        let reaped = async {
            while sessions.reap() == 0 {
                tokio::task::yield_now().await;
            }
        };
        let reaped = tokio::time::timeout(Duration::from_secs(2), reaped).await;
        reaped.expect("the dead session is reaped");
        assert!(sessions.is_empty());
        let sent = sessions.forward(&socket, 1, second, b"5", &cfg, &lbs).await;
        sent.unwrap();
        assert_eq!(receive(&new).await.0, b"5", "the slot and the new config");
    }

    /// The kernel reports an unreachable backend once, to whichever call comes
    /// first. If that is the send of the client's next datagram, the reply pump
    /// never learns of it. The error is injected, because its arrival cannot be
    /// timed.
    #[tokio::test]
    async fn a_send_that_finds_the_backend_dead_replaces_the_session() {
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [to_old, to_new] = [&old, &new].map(|s| s.local_addr().unwrap());
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer: SocketAddr = "127.0.0.1:40005".parse().unwrap();
        let mut sessions = Sessions::new(Duration::from_secs(60), 1);
        let cfg = routed(1, &[("b", 1, 1)]);
        let lbs = lbs_for(&[("b", 1, to_old)]);
        let sent = sessions.forward(&socket, 1, peer, b"1", &cfg, &lbs).await;
        sent.unwrap();
        assert_eq!(receive(&old).await.0, b"1");

        sessions.send_error = Some(io::ErrorKind::ConnectionRefused.into());
        let lbs = lbs_for(&[("b", 1, to_new)]);
        let sent = sessions.forward(&socket, 1, peer, b"2", &cfg, &lbs).await;
        sent.expect("sent to the backend's new endpoint");
        assert!(sessions.send_error.is_none(), "the session was used");
        assert_eq!(receive(&new).await.0, b"2");
        assert_eq!(
            delivered(&old).await,
            0,
            "the old backend got only the first"
        );
        assert_eq!(sessions.len(), 1);
    }

    /// A backend whose sends the test sees without waiting: on loopback, a
    /// datagram has arrived once its send returns.
    fn silent_backend() -> (std::net::UdpSocket, SocketAddr) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        (socket, addr)
    }

    fn assert_received_nothing(backend: &std::net::UdpSocket) {
        let received = backend.recv(&mut [0; 16]).map_err(|e| e.kind());
        assert_eq!(received, Err(io::ErrorKind::WouldBlock));
    }

    /// When both are ready, the start of the drain comes before the datagram.
    #[tokio::test]
    async fn a_client_that_arrives_with_the_drain_gets_no_session() {
        let (backend, addr) = silent_backend();
        let lbs = lbs_for(&[("b", 1, addr)]);
        let slot: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(routed(1, &[("b", 1, 1)])));
        // `select!` picks at random without `biased`, so once proves little.
        for _ in 0..32 {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let listener = socket.local_addr().unwrap();
            client.send_to(b"x", listener).await.unwrap();
            socket.readable().await.unwrap();
            let drain = Drain::default();
            drain.start();
            let serve = udp_listener_loop(socket, 1, slot.clone(), lbs.clone(), drain);
            let ended = tokio::time::timeout(Duration::from_secs(5), serve).await;
            ended.expect("no session holds the drain");
            assert_received_nothing(&backend);
        }
    }

    /// A drain waits for sessions that work. A client whose backend is gone
    /// does not get another one, however the proxy learns of it.
    #[tokio::test]
    async fn a_dead_session_is_not_replaced_during_the_drain() {
        for pump_sees_it in [true, false] {
            // Both stay bound until the session exists, so no port is reused.
            let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (backend, addr) = silent_backend();
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let peer: SocketAddr = "127.0.0.1:40007".parse().unwrap();
            let mut sessions = Sessions::new(Duration::from_secs(60), 20);
            let cfg = routed(1, &[("b", 1, 1)]);
            let lbs = lbs_for(&[("b", 1, old.local_addr().unwrap())]);
            let sent = sessions.forward(&socket, 1, peer, b"1", &cfg, &lbs).await;
            sent.unwrap();
            assert_eq!(receive(&old).await.0, b"1");

            let session = &sessions.table[&peer];
            let SessionRoute::Forward {
                upstream,
                reply_pump,
            } = &session.route
            else {
                panic!("the client has a backend");
            };
            if !pump_sees_it {
                // Leaves the error for the client's next datagram.
                reply_pump.abort();
            }
            drop(old);
            upstream.send(b"probe").await.unwrap();
            let refused = async {
                if pump_sees_it {
                    while !session.activity.dead.load(Ordering::Relaxed) {
                        tokio::task::yield_now().await;
                    }
                } else {
                    // Waits for the error without taking it.
                    upstream.ready(tokio::io::Interest::ERROR).await.unwrap();
                }
            };
            let refused = tokio::time::timeout(Duration::from_secs(2), refused).await;
            refused.expect("the probe is refused");
            sessions.start_draining();
            assert_eq!(sessions.len(), 1, "it has not been reaped");

            let lbs = lbs_for(&[("b", 1, addr)]);
            let sent = sessions.forward(&socket, 1, peer, b"2", &cfg, &lbs).await;
            sent.unwrap();
            assert!(sessions.is_empty(), "the pump sees it: {pump_sees_it}");
            assert_received_nothing(&backend);
        }
    }

    /// An error that concerns one datagram does not end the session.
    #[tokio::test]
    async fn a_datagram_that_is_too_large_keeps_the_session() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lbs = lbs_for(&[("b", 1, backend.local_addr().unwrap())]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer: SocketAddr = "127.0.0.1:40006".parse().unwrap();
        let mut sessions = Sessions::new(Duration::from_secs(60), 1);
        let cfg = routed(1, &[("b", 1, 1)]);
        let sent = sessions.forward(&socket, 1, peer, b"1", &cfg, &lbs).await;
        sent.unwrap();
        let (_, from) = receive(&backend).await;
        let huge = vec![0; DATAGRAM_MAX];
        let sent = sessions.forward(&socket, 1, peer, &huge, &cfg, &lbs).await;
        assert!(sent.unwrap_err().contains("send to backend"));
        assert_eq!(sessions.reap(), 0);
        let sent = sessions.forward(&socket, 1, peer, b"2", &cfg, &lbs).await;
        sent.unwrap();
        assert_eq!(receive(&backend).await, (b"2".to_vec(), from));
    }

    #[tokio::test]
    async fn repairing_one_of_two_invalid_backends_frees_its_share_of_the_clients() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lbs = lbs_for(&[("a", 1, backend.local_addr().unwrap())]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut sessions = Sessions::new(Duration::from_secs(60), 20);
        // Both refs lack a grant, then only the first one gets it.
        let invalid = routed(1, &[("", 0, 1), ("", 0, 1)]);
        let repaired = routed(1, &[("a", 1, 1), ("", 0, 1)]);
        for (cfg, per_round) in [(invalid, 0), (repaired, 5)] {
            for _ in 0..3 {
                for peer in peers(10) {
                    let _ = sessions.forward(&socket, 1, peer, b"x", &cfg, &lbs).await;
                }
                assert_eq!(delivered(&backend).await, per_round);
            }
        }
    }

    /// The rejected clients keep their place in the split. If they chose again,
    /// all twenty would land in the interval of the healthy backend.
    #[tokio::test]
    async fn repairing_a_backend_keeps_the_shares_of_the_others() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [to_a, to_c] = [&a, &c].map(|s| s.local_addr().unwrap());
        let lbs = lbs_for(&[("a", 1, to_a), ("c", 1, to_c)]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut sessions = Sessions::new(Duration::from_secs(60), 200);
        let invalid = routed(1, &[("c", 1, 80), ("", 0, 10), ("", 0, 10)]);
        let repaired = routed(1, &[("c", 1, 80), ("a", 1, 10), ("", 0, 10)]);
        for (cfg, to_a) in [(&invalid, 0), (&repaired, 10), (&repaired, 10)] {
            for peer in peers(100) {
                let _ = sessions.forward(&socket, 1, peer, b"x", cfg, &lbs).await;
            }
            assert_eq!((delivered(&c).await, delivered(&a).await), (80, to_a));
        }
    }

    #[tokio::test]
    async fn rejected_clients_follow_their_backend_when_the_list_is_reordered() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [to_a, to_b] = [&a, &b].map(|s| s.local_addr().unwrap());
        let only_a = lbs_for(&[("a", 1, to_a)]);
        let both = lbs_for(&[("a", 1, to_a), ("b", 1, to_b)]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut sessions = Sessions::new(Duration::from_secs(60), 200);
        let before = routed(1, &[("a", 1, 1), ("b", 1, 1)]);
        let swapped = routed(1, &[("b", 1, 1), ("a", 1, 1)]);
        let rounds = [
            (&before, &only_a, 0),
            (&swapped, &only_a, 0),
            (&swapped, &both, 50),
        ];
        for (cfg, lbs, to_b) in rounds {
            for peer in peers(100) {
                let _ = sessions.forward(&socket, 1, peer, b"x", cfg, lbs).await;
            }
            assert_eq!((delivered(&a).await, delivered(&b).await), (50, to_b));
        }
    }

    #[test]
    fn a_rejected_client_belongs_to_its_backend_or_the_one_that_took_its_share() {
        type List = &'static [(&'static str, u16, u32)];
        let cases: [(&str, List, List, &[Option<usize>]); 9] = [
            (
                "reorder with equal placeholders",
                &[("", 0, 1), ("a", 1, 1), ("", 0, 1)],
                &[("a", 1, 1), ("", 0, 1), ("", 0, 1)],
                &[Some(1), Some(0), Some(2)],
            ),
            (
                "repair",
                &[("a", 1, 1), ("", 0, 1)],
                &[("a", 1, 1), ("b", 1, 1)],
                &[Some(0), Some(1)],
            ),
            (
                "reorder and repair",
                &[("a", 1, 8), ("", 0, 1), ("", 0, 1)],
                &[("", 0, 1), ("b", 1, 1), ("a", 1, 8)],
                &[Some(2), Some(0), Some(1)],
            ),
            (
                "repair of refs that differ in weight",
                &[("", 0, 1), ("", 0, 2)],
                &[("b", 1, 2), ("a", 1, 1)],
                &[Some(1), Some(0)],
            ),
            (
                "revoked grant",
                &[("a", 1, 1), ("b", 1, 1)],
                &[("", 0, 1), ("b", 1, 1)],
                &[Some(0), Some(1)],
            ),
            (
                "replacement",
                &[("a", 1, 1), ("b", 1, 1)],
                &[("c", 1, 1), ("a", 1, 1)],
                &[Some(1), Some(0)],
            ),
            (
                "removal",
                &[("a", 1, 1), ("b", 1, 1), ("c", 1, 1)],
                &[("a", 1, 1), ("c", 1, 1)],
                &[Some(0), None, Some(1)],
            ),
            (
                "addition",
                &[("a", 1, 1), ("b", 1, 1)],
                &[("c", 1, 1), ("b", 1, 1), ("a", 1, 1)],
                &[Some(2), Some(1)],
            ),
            (
                "another weight",
                &[("a", 1, 1), ("b", 1, 1)],
                &[("a", 1, 1), ("b", 1, 2)],
                &[Some(0), None],
            ),
        ];
        let target = |list: List| Arc::clone(&routed(1, list).udp_proxy[&1]);
        for (what, old, new, expected) in cases {
            let (old, new) = (target(old), target(new));
            let slots = 0..old.backends.len();
            let moved: Vec<_> = slots.map(|slot| counterpart(&old, slot, &new)).collect();
            assert_eq!(moved, expected, "{what}");
        }

        let old = target(&[("a", 1, 1)]);
        let mut new = L4RouteTarget::new(old.listener.clone(), old.backends.clone());
        new.listener.name = "other".into();
        assert_eq!(counterpart(&old, 0, &Arc::new(new)), None);
    }

    #[tokio::test]
    async fn recovering_clients_spread_over_the_new_endpoints() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut sessions = Sessions::new(Duration::from_secs(60), 4);
        let cfg = routed(1, &[("late", 1, 1)]);
        let endpoints = [&first, &second].map(|s| s.local_addr().unwrap());
        let ready = lbs_for(&[]);
        for peer in peers(4) {
            let sent = sessions.forward(&socket, 1, peer, b"x", &cfg, &ready).await;
            assert!(sent.unwrap_err().contains("no endpoints"));
        }
        let pool = Arc::new(Pool::new(endpoints));
        ready.store(Arc::new(HashMap::from([((Arc::from("late"), 1), pool)])));
        for peer in peers(4) {
            let sent = sessions.forward(&socket, 1, peer, b"x", &cfg, &ready).await;
            sent.unwrap();
        }
        assert_eq!((delivered(&first).await, delivered(&second).await), (2, 2));
    }

    #[tokio::test]
    async fn rejected_clients_expire_when_idle() {
        let lbs = lbs_for(&[]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer: SocketAddr = "127.0.0.1:40004".parse().unwrap();
        let mut sessions = Sessions::new(Duration::from_millis(50), 1);
        let _ = sessions
            .forward(&socket, 1, peer, b"x", &routed(1, &[("", 0, 1)]), &lbs)
            .await;
        assert_eq!((sessions.len(), sessions.reap()), (1, 0));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(sessions.reap(), 1);
    }

    #[tokio::test]
    async fn no_backend_with_weight_and_no_endpoints_are_errors() {
        let lbs = lbs_for(&[]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer: SocketAddr = "127.0.0.1:40003".parse().unwrap();
        let mut sessions = Sessions::new(Duration::from_secs(1), 10);

        let err = sessions
            .forward(
                &socket,
                5300,
                peer,
                b"x",
                &routed(5300, &[("z", 1, 0)]),
                &lbs,
            )
            .await
            .unwrap_err();
        assert!(err.contains("weight > 0"), "{err}");
        assert_eq!(sessions.len(), 0);
        let err = sessions
            .forward(
                &socket,
                5300,
                peer,
                b"x",
                &routed(5300, &[("z", 1, 1)]),
                &lbs,
            )
            .await
            .unwrap_err();
        assert!(err.contains("no endpoints"), "{err}");
        assert_eq!(sessions.len(), 1, "the client stays rejected");
    }
}
