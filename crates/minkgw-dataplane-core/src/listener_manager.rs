//! One pass of the dataplane's listener manager.
//!
//! [`crate::l4_proxy::run_l4_proxy`] calls [`ListenerManager::tick`] once a
//! second. Binding a port and observing or aborting its task go through
//! [`ListenerBinder`] and [`ListenerTask`], so tests drive the production
//! reconcile code with scripted sockets.

use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::sync::Arc;

use hashbrown::HashMap;
use log::{info, warn};
use tokio::task::JoinHandle;

#[cfg(all(test, not(coverage)))]
use crate::dp_model::{AppliedConfig, ManagerState, Mutation};
use crate::drain::Drain;
use crate::l4_proxy::{
    Handoffs, L4Config, L4ConfigSlot, accept_loop, desired_l4_ports, desired_udp_ports,
};
use crate::listen;
use crate::router::ServiceLbMap;
use crate::share::Places;
use crate::udp_proxy::udp_listener_loop;

/// Transport of a listener port. The same port number may be bound on both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    /// How log messages name a port of this transport.
    fn port_label(self) -> &'static str {
        match self {
            Self::Tcp => "port",
            Self::Udp => "UDP port",
        }
    }
}

/// The task serving one bound listener port.
pub(crate) trait ListenerTask {
    fn is_finished(&self) -> bool;
    fn abort(&self);
}

impl ListenerTask for JoinHandle<()> {
    fn is_finished(&self) -> bool {
        JoinHandle::is_finished(self)
    }

    fn abort(&self) {
        JoinHandle::abort(self);
    }
}

/// Binds a listener port and starts the task that serves it.
pub(crate) trait ListenerBinder {
    type Task: ListenerTask;

    fn bind(
        &mut self,
        transport: Transport,
        port: u16,
    ) -> impl Future<Output = std::io::Result<Self::Task>> + Send;
}

/// Production binder: OS sockets served by Tokio tasks.
pub(crate) struct SocketBinder {
    pub(crate) places: Arc<Places>,
    pub(crate) l4_config: L4ConfigSlot,
    pub(crate) lbs: ServiceLbMap,
    pub(crate) handoffs: Handoffs,
    pub(crate) drain: Drain,
    pub(crate) recorder: Option<Arc<crate::tls_compliance::TlsComplianceRecorder>>,
}

impl ListenerBinder for SocketBinder {
    type Task = JoinHandle<()>;

    async fn bind(&mut self, transport: Transport, port: u16) -> std::io::Result<Self::Task> {
        Ok(match transport {
            Transport::Tcp => tokio::spawn(accept_loop(
                listen::tcp(port)?,
                port,
                Arc::clone(&self.places),
                self.l4_config.clone(),
                self.lbs.clone(),
                self.handoffs.clone(),
                self.drain.clone(),
                self.recorder.clone(),
            )),
            Transport::Udp => tokio::spawn(udp_listener_loop(
                Arc::new(listen::udp(port)?),
                port,
                self.l4_config.clone(),
                self.lbs.clone(),
                self.drain.clone(),
            )),
        })
    }
}

/// The tracked listener tasks of one transport.
struct BoundPorts<T> {
    transport: Transport,
    tasks: HashMap<u16, T>,
    /// Ports whose bind failure is already logged, so retries stay quiet.
    warned: HashSet<u16>,
}

impl<T: ListenerTask> BoundPorts<T> {
    fn new(transport: Transport) -> Self {
        Self {
            transport,
            tasks: HashMap::new(),
            warned: HashSet::new(),
        }
    }

    fn any_dead(&self) -> bool {
        self.tasks.values().any(T::is_finished)
    }

    /// Release ports that are no longer wanted, then bind anything new or
    /// whose task died. Returns whether any bind failed.
    async fn reconcile<B>(&mut self, desired: &BTreeSet<u16>, binder: &mut B) -> bool
    where
        B: ListenerBinder<Task = T>,
    {
        let label = self.transport.port_label();
        self.tasks.retain(|port, task| {
            let wanted = desired.contains(port);
            #[cfg(all(test, not(coverage)))]
            let wanted = wanted && !Mutation::AbortWanted.is_active();
            if !wanted {
                task.abort();
                info!("L4 proxy: released {label} {port}");
            }
            wanted
        });
        #[cfg(all(test, not(coverage)))]
        let with_removed;
        #[cfg(all(test, not(coverage)))]
        let desired = if Mutation::RetryRemovedPorts.is_active() {
            with_removed = desired.iter().chain(&self.warned).copied().collect();
            &with_removed
        } else {
            desired
        };
        // A port that leaves the desired set is warned about afresh if it returns.
        self.warned.retain(|port| desired.contains(port));

        let mut failed = false;
        for &port in desired {
            let alive = self.tasks.get(&port).is_some_and(|t| !t.is_finished());
            #[cfg(all(test, not(coverage)))]
            let alive = alive && !Mutation::RebindLive.is_active();
            if alive {
                continue;
            }
            match binder.bind(self.transport, port).await {
                Ok(task) => {
                    info!("L4 proxy: listening on {label} {port}");
                    self.warned.remove(&port);
                    self.tasks.insert(port, task);
                }
                Err(e) => {
                    failed = true;
                    if self.warned.insert(port) {
                        warn!("L4 proxy: failed to bind {label} {port} ({e}); will retry");
                    }
                }
            }
        }
        failed
    }
}

/// Listener state carried from one pass to the next.
pub(crate) struct ListenerManager<T> {
    tcp: BoundPorts<T>,
    udp: BoundPorts<T>,
    last_cfg: Option<Arc<L4Config>>,
    /// Whether any bind failed in the last completed pass.
    retry: bool,
}

impl<T: ListenerTask> ListenerManager<T> {
    pub(crate) fn new() -> Self {
        Self {
            tcp: BoundPorts::new(Transport::Tcp),
            udp: BoundPorts::new(Transport::Udp),
            last_cfg: None,
            retry: false,
        }
    }

    /// Reconcile the bound ports with the latest config. Does nothing unless
    /// the config changed, a listener task finished or the last pass failed to
    /// bind a port.
    pub(crate) async fn tick<B>(&mut self, l4_config: &L4ConfigSlot, binder: &mut B)
    where
        B: ListenerBinder<Task = T>,
    {
        let cfg = l4_config.load_full();
        let cfg_changed = self
            .last_cfg
            .as_ref()
            .is_none_or(|prev| !Arc::ptr_eq(prev, &cfg));
        let retry = self.retry;
        #[cfg(all(test, not(coverage)))]
        let retry = retry && !Mutation::IgnoreRetry.is_active();
        #[cfg(all(test, not(coverage)))]
        if retry && !cfg_changed && Mutation::DeferRetry.is_active() {
            // Forgetting the config makes the next tick run the pass.
            self.retry = false;
            self.last_cfg = None;
            return;
        }
        if !(cfg_changed || retry || self.tcp.any_dead() || self.udp.any_dead()) {
            return;
        }

        let mut failed = self.udp.reconcile(&desired_udp_ports(&cfg), binder).await;
        #[cfg(all(test, not(coverage)))]
        if Mutation::ForgetUdpFailure.is_active() {
            failed = false;
        }
        failed |= self.tcp.reconcile(&desired_l4_ports(&cfg), binder).await;
        self.last_cfg = Some(cfg);
        self.retry = failed;
    }

    /// Everything a later tick can depend on, for the model's state key.
    #[cfg(all(test, not(coverage)))]
    pub(crate) fn model_state(&self, l4_config: &L4ConfigSlot) -> ManagerState {
        let transports = [&self.tcp, &self.udp];
        ManagerState {
            applied: match &self.last_cfg {
                None => AppliedConfig::Never,
                Some(cfg) if Arc::ptr_eq(cfg, &l4_config.load()) => AppliedConfig::Current,
                Some(_) => AppliedConfig::Stale,
            },
            retry: self.retry,
            handles: transports
                .iter()
                .flat_map(|t| {
                    t.tasks
                        .iter()
                        .map(|(port, task)| ((t.transport, *port), task.is_finished()))
                })
                .collect(),
            warned: transports
                .iter()
                .flat_map(|t| t.warned.iter().map(|port| (t.transport, *port)))
                .collect(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::io::{Error, ErrorKind};
    use std::sync::atomic::{AtomicBool, Ordering};

    use arc_swap::ArcSwap;

    use super::Transport::{Tcp, Udp};
    use super::*;
    use crate::l4_proxy::{L4RouteTarget, TlsMode, TlsPassthroughListener};

    pub(crate) type Socket = (Transport, u16);

    /// A scripted listener task. Its socket is live until it dies or is aborted.
    pub(crate) struct ScriptedTask(Arc<AtomicBool>);

    impl ListenerTask for ScriptedTask {
        fn is_finished(&self) -> bool {
            !self.0.load(Ordering::SeqCst)
        }

        fn abort(&self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    /// Scripted sockets, tracked independently of the manager's handles. A
    /// second bind of a live socket fails, as it would in the OS.
    #[derive(Default)]
    pub(crate) struct ScriptedBinder {
        sockets: BTreeMap<Socket, Arc<AtomicBool>>,
        /// Remaining injected bind failures per socket.
        failures: BTreeMap<Socket, usize>,
        /// Every bind attempted, in order.
        attempts: Vec<Socket>,
    }

    impl ListenerBinder for ScriptedBinder {
        type Task = ScriptedTask;

        async fn bind(&mut self, transport: Transport, port: u16) -> std::io::Result<ScriptedTask> {
            let socket = (transport, port);
            self.attempts.push(socket);
            if let Some(left) = self.failures.get_mut(&socket).filter(|left| **left > 0) {
                *left -= 1;
                return Err(Error::from(ErrorKind::AddrInUse));
            }
            if self.live().contains(&socket) {
                return Err(Error::from(ErrorKind::AddrInUse));
            }
            let live = Arc::new(AtomicBool::new(true));
            self.sockets.insert(socket, live.clone());
            Ok(ScriptedTask(live))
        }
    }

    impl ScriptedBinder {
        pub(crate) fn live(&self) -> Vec<Socket> {
            self.sockets
                .iter()
                .filter(|(_, live)| live.load(Ordering::SeqCst))
                .map(|(socket, _)| *socket)
                .collect()
        }
    }

    struct Scenario {
        slot: L4ConfigSlot,
        manager: ListenerManager<ScriptedTask>,
        binder: ScriptedBinder,
    }

    impl Scenario {
        fn new(wanted: &[Socket]) -> Self {
            Self {
                slot: Arc::new(ArcSwap::from_pointee(config(wanted))),
                manager: ListenerManager::new(),
                binder: ScriptedBinder::default(),
            }
        }

        fn publish(&self, wanted: &[Socket]) {
            self.slot.store(Arc::new(config(wanted)));
        }

        fn fail(&mut self, socket: Socket, times: usize) {
            self.binder.failures.insert(socket, times);
        }

        fn kill(&self, socket: Socket) {
            self.binder.sockets[&socket].store(false, Ordering::SeqCst);
        }

        /// Run one tick, then compare its bind attempts and the live sockets
        /// (sorted, TCP first) with the scenario's own expectations.
        #[track_caller]
        fn tick(&mut self, attempts: &[Socket], live: &[Socket]) {
            self.binder.attempts.clear();
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(self.manager.tick(&self.slot, &mut self.binder));
            assert_eq!(self.binder.attempts, attempts, "bind attempts");
            assert_eq!(self.binder.live(), live, "live sockets");
        }
    }

    pub(crate) fn config<'a>(wanted: impl IntoIterator<Item = &'a Socket>) -> L4Config {
        let mut cfg = L4Config::default();
        for (transport, port) in wanted {
            match transport {
                Tcp => cfg.tcp_ports.insert(*port),
                Udp => cfg.udp_ports.insert(*port),
            };
        }
        cfg
    }

    #[test]
    fn failed_first_bind_is_retried_without_a_new_config() {
        for socket in [(Tcp, 8000), (Udp, 8000)] {
            let mut s = Scenario::new(&[socket]);
            s.fail(socket, 2);
            s.tick(&[socket], &[]);
            s.tick(&[socket], &[]);
            s.tick(&[socket], &[socket]);
            s.tick(&[], &[socket]);
        }
    }

    #[test]
    fn failed_rebind_of_a_dead_listener_is_retried_without_a_new_config() {
        for socket in [(Tcp, 8000), (Udp, 8000)] {
            let mut s = Scenario::new(&[socket]);
            s.tick(&[socket], &[socket]);
            s.kill(socket);
            s.fail(socket, 1);
            s.tick(&[socket], &[]);
            s.tick(&[socket], &[socket]);
            s.tick(&[], &[socket]);
        }
    }

    #[test]
    fn equal_tcp_and_udp_port_numbers_retry_independently() {
        let both = [(Tcp, 5300), (Udp, 5300)];
        for (failing, healthy) in [(both[0], both[1]), (both[1], both[0])] {
            let mut s = Scenario::new(&both);
            s.fail(failing, 1);
            s.tick(&[(Udp, 5300), (Tcp, 5300)], &[healthy]);
            s.tick(&[failing], &both);
            // Removing one transport leaves the other one bound.
            s.publish(&[healthy]);
            s.tick(&[], &[healthy]);
        }
    }

    #[test]
    fn later_success_does_not_clear_an_earlier_failure() {
        // Bind order is UDP then TCP, each by ascending port.
        let all = [(Tcp, 8000), (Tcp, 8001), (Udp, 8000), (Udp, 8001)];
        let order = [(Udp, 8000), (Udp, 8001), (Tcp, 8000), (Tcp, 8001)];
        for failing in all {
            let mut s = Scenario::new(&all);
            s.fail(failing, 1);
            let healthy: Vec<Socket> = all.into_iter().filter(|x| *x != failing).collect();
            s.tick(&order, &healthy);
            s.tick(&[failing], &all);
            s.tick(&[], &all);
        }
    }

    #[test]
    fn port_removed_while_its_retry_is_outstanding_is_never_bound() {
        for transport in [Tcp, Udp] {
            let (removed, kept, added) = ((transport, 8000), (transport, 8001), (transport, 8002));
            let mut s = Scenario::new(&[removed, kept]);
            s.fail(removed, 1);
            s.tick(&[removed, kept], &[kept]);
            s.publish(&[kept, added]);
            s.fail(added, 1);
            // The retry for `added` must not resurrect `removed`.
            s.tick(&[added], &[kept]);
            s.tick(&[added], &[kept, added]);
            s.tick(&[], &[kept, added]);
        }
    }

    #[test]
    fn removing_the_only_failed_port_ends_the_retry() {
        for socket in [(Tcp, 8000), (Udp, 8000)] {
            let mut s = Scenario::new(&[socket]);
            s.fail(socket, 1);
            s.tick(&[socket], &[]);
            assert!(s.manager.retry);
            s.publish(&[]);
            s.tick(&[], &[]);
            assert!(!s.manager.retry, "nothing is left to retry");
        }
    }

    #[test]
    fn healthy_pass_records_the_config_so_later_ticks_skip() {
        let mut s = Scenario::new(&[(Tcp, 8000)]);
        s.tick(&[(Tcp, 8000)], &[(Tcp, 8000)]);
        let last = s.manager.last_cfg.as_ref().expect("a completed pass");
        assert!(Arc::ptr_eq(last, &s.slot.load_full()));
        assert!(!s.manager.retry);
    }

    #[test]
    fn bind_warning_is_remembered_only_while_the_port_is_wanted() {
        for socket in [(Tcp, 8000), (Udp, 8000)] {
            let warned = |s: &Scenario| match socket.0 {
                Tcp => s.manager.tcp.warned.contains(&socket.1),
                Udp => s.manager.udp.warned.contains(&socket.1),
            };
            let mut s = Scenario::new(&[socket]);
            s.fail(socket, 2);
            s.tick(&[socket], &[]);
            assert!(warned(&s));
            s.tick(&[socket], &[]);
            assert!(warned(&s), "a retry stays quiet");
            s.publish(&[]);
            s.tick(&[], &[]);
            assert!(!warned(&s), "a removed port is forgotten");
            s.publish(&[socket]);
            s.fail(socket, 1);
            s.tick(&[socket], &[]);
            assert!(warned(&s));
            s.tick(&[socket], &[socket]);
            assert!(!warned(&s), "a successful bind resets the warning");
        }
    }

    #[test]
    fn reserved_ports_are_never_bound_beside_a_healthy_sibling() {
        for transport in [Tcp, Udp] {
            let sibling = (transport, 8000);
            let mut s = Scenario::new(&[(transport, 8081), sibling, (transport, 9090)]);
            s.fail(sibling, 1);
            s.tick(&[sibling], &[]);
            s.tick(&[sibling], &[sibling]);
            s.tick(&[], &[sibling]);
        }
    }

    #[test]
    fn port_zero_is_never_bound_even_on_retry() {
        let mut cfg = config(&[(Tcp, 0), (Tcp, 8000), (Udp, 0), (Udp, 8000)]);
        cfg.http_ports.insert(0);
        cfg.https_ports.insert(0);
        cfg.tls_ports.insert(0);
        cfg.tcp_proxy
            .insert(0, Arc::new(L4RouteTarget::new(Default::default(), vec![])));
        cfg.udp_proxy
            .insert(0, Arc::new(L4RouteTarget::new(Default::default(), vec![])));
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: String::new(),
            routes: HashMap::new(),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });
        let mut s = Scenario::new(&[]);
        s.slot.store(Arc::new(cfg));
        s.fail((Tcp, 8000), 1);
        s.fail((Udp, 8000), 1);
        s.tick(&[(Udp, 8000), (Tcp, 8000)], &[]);
        s.tick(&[(Udp, 8000), (Tcp, 8000)], &[(Tcp, 8000), (Udp, 8000)]);
    }

    /// Production sockets for a config wanting only `wanted`.
    fn real_binder(wanted: Socket) -> (SocketBinder, HttpStreams) {
        let (http, http_rx) = tokio::sync::mpsc::channel(1);
        let (https, _) = tokio::sync::mpsc::channel(1);
        let mut cfg = L4Config::default();
        match wanted.0 {
            Tcp => cfg.http_ports.insert(wanted.1),
            Udp => cfg.udp_ports.insert(wanted.1),
        };
        let binder = SocketBinder {
            places: Places::new(1),
            l4_config: Arc::new(ArcSwap::from_pointee(cfg)),
            lbs: ServiceLbMap::default(),
            handoffs: Handoffs { http, https },
            drain: Drain::default(),
            recorder: None,
        };
        (binder, http_rx)
    }

    type HttpStreams = tokio::sync::mpsc::Receiver<std::net::TcpStream>;

    #[tokio::test]
    async fn tcp_port_held_by_another_socket_is_bound_once_released() {
        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap();
        let (mut binder, mut http) = real_binder((Tcp, addr.port()));
        let slot = binder.l4_config.clone();
        let mut manager = ListenerManager::new();

        manager.tick(&slot, &mut binder).await;
        assert!(manager.tcp.tasks.is_empty(), "the port is still held");

        drop(holder);
        manager.tick(&slot, &mut binder).await;
        let client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("the released port must be bound without a new config");
        let served = http
            .recv()
            .await
            .expect("connection reaches the HTTP stack");
        let peer = crate::listen::canonical(served.peer_addr().unwrap());
        assert_eq!(peer, client.local_addr().unwrap());
    }

    #[tokio::test]
    async fn udp_port_held_by_another_socket_is_bound_once_released() {
        let holder = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap();
        let (mut binder, _http) = real_binder((Udp, addr.port()));
        let slot = binder.l4_config.clone();
        let mut manager = ListenerManager::new();

        manager.tick(&slot, &mut binder).await;
        assert!(manager.udp.tasks.is_empty(), "the port is still held");

        drop(holder);
        manager.tick(&slot, &mut binder).await;
        let probe = std::net::UdpSocket::bind(addr);
        assert_eq!(
            probe.err().map(|e| e.kind()),
            Some(ErrorKind::AddrInUse),
            "the released port must be bound without a new config"
        );
    }
}
