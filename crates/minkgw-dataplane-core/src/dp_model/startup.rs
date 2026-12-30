//! The startup world: the production receiver loop and startup gate, with the
//! listener manager behind them.
//!
//! A scripted controller answers the receiver's RPCs. Tokio's paused clock and
//! a scripted wall clock supply the time, which moves only in
//! [`Step::Advance`]. A step runs the receiver, the gate or the manager, never
//! two of them, so every order of the three threads is explored.
//!
//! [`Spec`] restates the table of MIP-0004 §4.1. After each step the harness
//! compares it with everything the dataplane shows: RPCs, installed state,
//! readiness and timestamps.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use minkgw_types::{
    AppliedReport, BackendEndpoint, BackendGroup, ClientValidation, CompiledConfig, ConfigRequest,
    DIGEST_DEFAULT, DIGEST_NONE, ExternalAuthConfig, GatewayTlsCryptoPolicy, Listener, PathRule,
    RouteConfig, SCHEMA_VERSION, TLS1_2, TlsCryptoRuleSet,
};
use rustls::sign::CertifiedKey;
use tonic::Status;

use super::explore::{Inconclusive, World};
use super::world::{Effects, Listeners, ListenersKey, ReleaseDelay, Sockets, tick_choices};
use super::{BACKOFF, IDENTITY, WALL_NOW};
use crate::bootstrap::StartupGate;
use crate::config_receiver::{
    ConfigStream, ConfigTransport, NodeIdentity, ProxyState, receive_configs,
};
use crate::l4_proxy::L4Config;
use crate::listener_manager::Transport::{Tcp, Udp};
use crate::metrics::ProxyMetrics;
use crate::plan::{ListenerResolution, Plan, RequestFacts, plan_request, resolve_listener};
use crate::readiness::Readiness;
use crate::router::ProxySnapshot;
use crate::tls::{PortServerConfigs, generate_self_signed_cert, load_certified_key_from_pem};

/// Unix seconds at logical time zero.
const EPOCH: u64 = 1_700_000_000;

/// The wall clock `ms` after the start of the model.
fn wall_time(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(EPOCH) + Duration::from_millis(ms)
}
/// The limits the MIP states, repeated here rather than read from production.
const FIRST_CONFIG_LIMIT: u64 = 60_000;
const REPORT_LIMIT: u64 = 5_000;

thread_local! {
    /// The metrics of the world that this thread replays. They hold the policy
    /// epoch, and a new epoch rebuilds the TLS configs. A search replays a world
    /// on each core, so with shared metrics one would see the policies of others.
    static METRICS: Rc<ProxyMetrics> = Rc::new(ProxyMetrics::isolated().0);
}

/// The synthetic configs a controller may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Config {
    /// Supported: HTTP on TCP 8000.
    Http,
    /// Supported: HTTPS on TCP 8443, whose client validation policy has lost
    /// its last CA. Older version than the others.
    Https,
    /// External auth this build does not support, on TCP 8001.
    UnsupportedAuth,
    /// A valid enforce policy this build applies, on TCP 8002.
    Enforce,
    /// A valid enforce + audit policy whose audit rules this build cannot
    /// inspect yet, on UDP 8003.
    Audit,
    /// From a controller without fingerprints, on TCP 8004.
    Legacy,
    /// "No config yet": version zero, on TCP 8005.
    Sentinel,
    /// Another schema major, on TCP 8006.
    OtherMajor,
    /// An invalid TLS crypto policy this build refuses, on TCP 8007.
    InvalidPolicy,
}

impl Config {
    fn version(self) -> u64 {
        match self {
            Self::Sentinel => 0,
            Self::Https => 1,
            Self::Http | Self::UnsupportedAuth => 2,
            Self::Legacy => 3,
            Self::Enforce | Self::Audit | Self::OtherMajor | Self::InvalidPolicy => 4,
        }
    }

    fn fingerprint(self) -> u64 {
        match self {
            Self::Legacy => 0,
            _ => 0xf0 + self as u64,
        }
    }

    pub(super) fn sockets(self) -> Sockets {
        [match self {
            Self::Http => (Tcp, 8000),
            Self::Https => (Tcp, 8443),
            Self::UnsupportedAuth => (Tcp, 8001),
            Self::Enforce => (Tcp, 8002),
            Self::Audit => (Udp, 8003),
            Self::Legacy => (Tcp, 8004),
            Self::Sentinel => (Tcp, 8005),
            Self::OtherMajor => (Tcp, 8006),
            Self::InvalidPolicy => (Tcp, 8007),
        }]
        .into()
    }

    fn https_ports(self) -> BTreeSet<u16> {
        match self {
            Self::Https => [8443].into(),
            _ => BTreeSet::new(),
        }
    }

    /// The host of the config's only route, by which a snapshot is recognized.
    fn host(self) -> String {
        format!("{self:?}.test").to_lowercase()
    }

    fn enforce_digest(self) -> &'static str {
        match self {
            Self::Enforce | Self::Audit => "deadbeef12345678",
            _ => DIGEST_DEFAULT,
        }
    }

    fn audit_digest(self) -> &'static str {
        match self {
            Self::Audit => "0123456789abcdef",
            _ => DIGEST_NONE,
        }
    }

    fn message(self) -> CompiledConfig {
        let port = self
            .sockets()
            .first()
            .map(|&(_, port)| u32::from(port))
            .expect("every config has a socket");
        let name = || format!("{self:?}").to_lowercase();
        let rules = || TlsCryptoRuleSet {
            min_tls_version: TLS1_2.into(),
            blocked_key_algorithms: vec!["P-256".into()],
            ..Default::default()
        };
        let gateway_tls_crypto_policies = match self {
            Self::Enforce => vec![GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(rules()),
                enforce_policy_digest: "deadbeef12345678".into(),
                audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
                ..Default::default()
            }],
            Self::Audit => vec![GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(rules()),
                audit: Some(TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_3.into(),
                    ..Default::default()
                }),
                enforce_policy_digest: "deadbeef12345678".into(),
                audit_policy_digest: "0123456789abcdef".into(),
            }],
            Self::InvalidPolicy => vec![GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(TlsCryptoRuleSet {
                    min_tls_version: "TLS0_9".into(),
                    ..Default::default()
                }),
                enforce_policy_digest: "bad0000000000000".into(),
                audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
                ..Default::default()
            }],
            _ => Vec::new(),
        };
        CompiledConfig {
            version: self.version(),
            fingerprint: self.fingerprint(),
            schema_version: match self {
                Self::OtherMajor => "4.0.0".into(),
                _ => SCHEMA_VERSION.into(),
            },
            listeners: vec![Listener {
                name: name(),
                port,
                protocol: match self {
                    Self::Https => "HTTPS",
                    Self::Audit => "UDP",
                    _ => "HTTP",
                }
                .into(),
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                client_validation: (self == Self::Https).then(|| ClientValidation {
                    ca_cert_pems: Vec::new(),
                    mode: "AllowValidOnly".into(),
                }),
                external_auth_filters: match self {
                    Self::UnsupportedAuth => vec![ExternalAuthConfig {
                        protocol: "HTTP".into(),
                        service_namespace: "apps".into(),
                        service_name: "auth".into(),
                        port: 9000,
                        ..Default::default()
                    }],
                    _ => Vec::new(),
                },
                ..Default::default()
            }],
            routes: vec![RouteConfig {
                host: self.host(),
                listener_name: name(),
                listener_port: port,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                service_namespace: "apps".into(),
                service_name: name(),
                port: 8080,
                protocol: "HTTP".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "apps".into(),
                service_name: name(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            gateway_tls_crypto_policies,
            ..Default::default()
        }
    }
}

/// How many of each environment event may still happen. Accepting a connection
/// and answering a report are always possible.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct StartupBudget {
    pub(super) deliver: u8,
    /// Deliveries whose frontend TLS cannot be installed.
    pub(super) fail_install: u8,
    /// Refused connections and ended streams.
    pub(super) disconnect: u8,
    /// Reports answered with an error.
    pub(super) fail_report: u8,
    pub(super) fail_bind: u8,
    pub(super) drain: u8,
    pub(super) die: u8,
}

#[derive(Clone, Debug)]
pub(super) struct Startup {
    pub(super) name: &'static str,
    pub(super) configs: Vec<Config>,
    /// Events before the initial state. They spend no budget.
    pub(super) setup: Vec<StartupStep>,
    pub(super) budget: StartupBudget,
    /// Startup polls to run, in milliseconds since the start. The last one is
    /// past the deadline. The polls in between would find nothing to do.
    pub(super) polls: Vec<u64>,
    pub(super) grace_secs: u64,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum End {
    Clean,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Incoming {
    Config { config: Config, install_fails: bool },
    End(End),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum StartupStep {
    /// The controller accepts the pending connection.
    Accept,
    Refuse,
    /// Something arrives on the stream. A receiver that is waiting for it
    /// handles it in the same step.
    Arrive(Incoming),
    /// The controller answers the pending report.
    Answer {
        ok: bool,
    },
    /// The receiver thread ends.
    ReceiverDies,
    /// SIGTERM.
    Drain,
    /// The receiver reads what arrived while it was reporting.
    Receive,
    /// The receiver's timer fires, at its deadline.
    Timer,
    /// The clock moves to the next instant at which something is due.
    Advance,
    /// The startup gate polls.
    Poll,
    /// One listener manager tick, in which these binds fail.
    Tick {
        failing: Sockets,
    },
}

impl StartupStep {
    pub(super) fn deliver(config: Config) -> Self {
        Self::Arrive(Incoming::Config {
            config,
            install_fails: false,
        })
    }

    pub(super) const fn tick() -> Self {
        Self::Tick {
            failing: Sockets::new(),
        }
    }
}

impl fmt::Display for StartupStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tick { failing } if failing.is_empty() => write!(f, "tick"),
            other => write!(f, "{other:?}"),
        }
    }
}

/// What the receiver and the gate did in one step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ReceiverEvent {
    /// Connected, claiming to run this fingerprint.
    Requested(u64),
    Reported(u64),
    Installed(Config),
    /// The gate let the listener manager start.
    Started,
    /// The gate gave up and the process exits.
    Exited,
}

/// The outcome of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Served {
    NoListener,
    /// The listener rejects every request, because it cannot authorize any.
    FailClosed,
    NoBackend,
    /// Forwarded to this Service.
    By(String),
}

/// Where the receiver is suspended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Waits {
    /// Between two connections.
    #[default]
    Backoff,
    Accept,
    Message,
    Answer,
}

/// The scripted controller, shared by the harness and the transport.
#[derive(Default)]
struct Controller {
    waits: Waits,
    accept: Option<bool>,
    /// Handed to the receiver when it next reads the stream.
    incoming: Option<Incoming>,
    answer: Option<bool>,
    requests: Vec<ConfigRequest>,
    reports: Vec<Seen>,
}

/// A report, and what was in force when the controller got it.
struct Seen {
    report: AppliedReport,
    https_ports: BTreeSet<u16>,
    configured: bool,
}

#[derive(Clone)]
struct Link {
    controller: Rc<RefCell<Controller>>,
    state: Arc<ProxyState>,
    readiness: Arc<Readiness>,
}

impl Link {
    /// Suspend at `waits` until the controller supplies a value.
    async fn wait<T>(&self, waits: Waits, take: impl Fn(&mut Controller) -> Option<T>) -> T {
        /// Leaves the suspension point, also when a timeout drops the call.
        struct Leave<'a>(&'a RefCell<Controller>);
        impl Drop for Leave<'_> {
            fn drop(&mut self) {
                self.0.borrow_mut().waits = Waits::Backoff;
            }
        }
        let _leave = Leave(&self.controller);
        // The harness polls after every change, so no waker is needed.
        poll_fn(|_| {
            let mut controller = self.controller.borrow_mut();
            // While a report is retried, the receiver polls both the stream
            // and then the report.
            controller.waits = waits;
            match take(&mut controller) {
                Some(value) => Poll::Ready(value),
                None => Poll::Pending,
            }
        })
        .await
    }
}

impl ConfigTransport for Link {
    type Stream = Link;

    async fn open_stream(&mut self, request: ConfigRequest) -> Result<Link, Status> {
        self.controller.borrow_mut().requests.push(request);
        if self.wait(Waits::Accept, |c| c.accept.take()).await {
            Ok(self.clone())
        } else {
            Err(Status::unavailable("scripted refusal"))
        }
    }

    async fn send_report(&mut self, report: AppliedReport) -> Result<(), Status> {
        let seen = Seen {
            report,
            https_ports: https_ports(&self.state),
            configured: self.readiness.config_received.load(Ordering::Acquire),
        };
        self.controller.borrow_mut().reports.push(seen);
        if self.wait(Waits::Answer, |c| c.answer.take()).await {
            Ok(())
        } else {
            Err(Status::internal("scripted failure"))
        }
    }
}

impl ConfigStream for Link {
    async fn next_config(&mut self) -> Result<Option<CompiledConfig>, Status> {
        match self.wait(Waits::Message, |c| c.incoming.take()).await {
            Incoming::Config {
                config,
                install_fails,
            } => {
                let fail = &self.state.frontend_tls.fail_install;
                fail.store(install_fails, Ordering::SeqCst);
                Ok(Some(config.message()))
            }
            Incoming::End(End::Clean) => Ok(None),
            Incoming::End(End::Error) => Err(Status::unavailable("scripted disconnect")),
        }
    }
}

/// The fixture's HTTPS ports that have a TLS configuration.
fn https_ports(state: &ProxyState) -> BTreeSet<u16> {
    let ports = [8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8443].into_iter();
    ports
        .filter(|&port| state.frontend_tls.config_for_port(port).is_some())
        .collect()
}

/// `fingerprint, version, enforce digest, audit digest`, as the controller
/// learns them.
type Claim = (u64, u64, String, String);

fn claim(config: Config) -> Claim {
    (
        config.fingerprint(),
        config.version(),
        config.enforce_digest().into(),
        config.audit_digest().into(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Receiver {
    Connecting,
    Listening,
    /// Holds back the config until its first report is over.
    Reporting {
        deadline: u64,
    },
    /// Listens and reports again at `at`.
    Owing {
        at: u64,
        backoff: u64,
    },
    /// Listens while the report is sent again.
    Retrying {
        deadline: u64,
        backoff: u64,
    },
    BackingOff {
        until: u64,
    },
    Dead,
}

impl Receiver {
    fn deadline(self) -> Option<u64> {
        match self {
            Self::Reporting { deadline } | Self::Retrying { deadline, .. } => Some(deadline),
            Self::Owing { at, .. } => Some(at),
            Self::BackingOff { until } => Some(until),
            Self::Connecting | Self::Listening | Self::Dead => None,
        }
    }

    /// The same with its deadline relative to `now`.
    fn relative_to(self, now: u64) -> Self {
        let left = |at: u64| at.saturating_sub(now);
        match self {
            Self::Reporting { deadline } => Self::Reporting {
                deadline: left(deadline),
            },
            Self::Owing { at, backoff } => Self::Owing {
                at: left(at),
                backoff,
            },
            Self::Retrying { deadline, backoff } => Self::Retrying {
                deadline: left(deadline),
                backoff,
            },
            Self::BackingOff { until } => Self::BackingOff { until: left(until) },
            Self::Connecting | Self::Listening | Self::Dead => self,
        }
    }

    /// Whether it reads the stream.
    fn listens(self) -> bool {
        self == Self::Listening || self.retries()
    }

    /// Whether a report is still owed.
    fn retries(self) -> bool {
        matches!(self, Self::Owing { .. } | Self::Retrying { .. })
    }

    /// Whether a report awaits its answer.
    fn reports(self) -> bool {
        matches!(self, Self::Reporting { .. } | Self::Retrying { .. })
    }
}

/// What the MIP requires, computed from the events alone.
#[derive(Clone, Debug)]
struct Spec {
    receiver: Receiver,
    /// Failed connections since the last clean end, which set the backoff.
    failures: u32,
    installed: Option<Config>,
    installs: u32,
    /// Fingerprint and version that make the next config a heartbeat.
    live: (u64, u64),
    claimed: Claim,
    configured: bool,
    draining: bool,
    disconnected_at: Option<u64>,
    /// Unix seconds.
    last_config_time: u64,
}

impl Spec {
    fn new() -> Self {
        Self {
            receiver: Receiver::Connecting,
            failures: 0,
            installed: None,
            installs: 0,
            live: (0, 0),
            claimed: Claim::default(),
            configured: false,
            draining: false,
            disconnected_at: Some(0),
            last_config_time: 0,
        }
    }

    /// The claim on connect may have found no room, so it is reported as well.
    fn connect(&mut self, now: u64) {
        self.disconnected_at = None;
        self.receiver = if self.claimed.0 == 0 {
            Receiver::Listening
        } else {
            Receiver::Owing {
                at: now + 1_000,
                backoff: 1_000,
            }
        };
    }

    fn fail_connection(&mut self, now: u64) {
        self.disconnected_at.get_or_insert(now);
        let backoff = (1_000 << self.failures.min(3)).min(5_000);
        self.failures += 1;
        self.receiver = Receiver::BackingOff {
            until: now + backoff,
        };
    }

    fn receive(&mut self, incoming: Incoming, now: u64) {
        let (config, install_fails) = match incoming {
            Incoming::End(End::Clean) => {
                self.disconnected_at.get_or_insert(now);
                self.failures = 0;
                self.receiver = Receiver::Connecting;
                return;
            }
            Incoming::End(End::Error) => return self.fail_connection(now),
            Incoming::Config {
                config,
                install_fails,
            } => (config, install_fails),
        };
        if matches!(config, Config::Sentinel | Config::OtherMajor) {
            return;
        }
        let unix = EPOCH + now / 1_000;
        let (fingerprint, version) = (config.fingerprint(), config.version());
        let heartbeat = if fingerprint == 0 {
            if version < self.live.1 {
                return;
            }
            version == self.live.1
        } else {
            fingerprint == self.live.0
        };
        if heartbeat {
            self.last_config_time = unix;
            return;
        }
        let tls_changes = config.https_ports() != self.https_ports();
        if config == Config::InvalidPolicy || (install_fails && tls_changes) {
            self.live = (0, 0);
            self.withdraw();
            if self.configured && config == Config::InvalidPolicy {
                self.last_config_time = unix;
            }
            return;
        }
        self.installed = Some(config);
        self.installs += 1;
        self.live = (fingerprint, version);
        if config == Config::UnsupportedAuth {
            self.withdraw();
            self.last_config_time = unix;
            return;
        }
        self.claimed = claim(config);
        if fingerprint == 0 {
            self.configure(now);
            self.receiver = Receiver::Listening;
        } else {
            self.receiver = Receiver::Reporting {
                deadline: now + REPORT_LIMIT,
            };
        }
    }

    /// Nothing may be claimed any more, so no report is owed either.
    fn withdraw(&mut self) {
        self.claimed = Claim::default();
        self.receiver = Receiver::Listening;
    }

    /// A report is over. The first one of a config counts as its installation,
    /// whatever the outcome. A failed one is sent again until it succeeds.
    fn finish_report(&mut self, ok: bool, now: u64) {
        let backoff = match self.receiver {
            Receiver::Retrying { backoff, .. } => (2 * backoff).min(5_000),
            _ => {
                self.configure(now);
                1_000
            }
        };
        self.receiver = if ok {
            Receiver::Listening
        } else {
            Receiver::Owing {
                at: now + backoff,
                backoff,
            }
        };
    }

    fn fire_timer(&mut self, now: u64) {
        match self.receiver {
            Receiver::Reporting { .. } | Receiver::Retrying { .. } => {
                self.finish_report(false, now);
            }
            Receiver::Owing { backoff, .. } => {
                self.receiver = Receiver::Retrying {
                    deadline: now + REPORT_LIMIT,
                    backoff,
                };
            }
            _ => self.receiver = Receiver::Connecting,
        }
    }

    fn configure(&mut self, now: u64) {
        self.configured = true;
        self.last_config_time = EPOCH + now / 1_000;
    }

    fn https_ports(&self) -> BTreeSet<u16> {
        self.installed.map(Config::https_ports).unwrap_or_default()
    }

    fn ready(&self, now: u64, grace: u64) -> bool {
        let stale = |since| grace > 0 && now - since >= grace;
        self.configured && !self.draining && !self.disconnected_at.is_some_and(stale)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Phase {
    Waiting,
    Running,
    Exited,
}

/// Everything that can influence what happens next. Times are absolute only
/// while the startup gate waits. Later only what remains of a deadline counts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct StartupKey {
    pub(super) phase: Phase,
    now: Option<u64>,
    poll_due: bool,
    tick_due: bool,
    receiver: Receiver,
    /// Failures as specified. They determine the expected backoff.
    failures: u32,
    /// The receiver's own delay after the next failed connection.
    backoff_ms: u64,
    /// The receiver's own record: claimed and live identity.
    identity: (Claim, u64, u64),
    /// The same as specified. They differ only after a fault that no RPC or
    /// install has shown yet.
    expected_identity: (Claim, u64, u64),
    pub(super) installed: Option<Config>,
    https_ports: BTreeSet<u16>,
    pub(super) configured: bool,
    draining: bool,
    connected: bool,
    /// Milliseconds since the disconnect, up to the grace period.
    disconnected_for: Option<u64>,
    pub(super) ready: bool,
    queued: Option<Incoming>,
    pub(super) listeners: ListenersKey,
    budget: StartupBudget,
    /// A forbidden step ended this path.
    violated: bool,
}

impl fmt::Display for StartupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?}, receiver {:?}, installed {:?}, ready {}, {}",
            self.phase, self.receiver, self.installed, self.ready, self.listeners
        )
    }
}

pub(super) struct StartupHarness {
    // Before the runtime whose timers it holds.
    receiver: Option<Pin<Box<dyn Future<Output = ()>>>>,
    runtime: tokio::runtime::Runtime,
    controller: Rc<RefCell<Controller>>,
    state: Arc<ProxyState>,
    readiness: Arc<Readiness>,
    gate: StartupGate,
    gate_start: Instant,
    phase: Phase,
    poll_due: bool,
    /// A retried report moved the clock since the last tick.
    tick_due: bool,
    now: u64,
    queued: Option<Incoming>,
    listeners: Listeners,
    spec: Spec,
    budget: StartupBudget,
    polls: Vec<u64>,
    /// In milliseconds, zero for no limit.
    grace: u64,
    violated: bool,
}

impl Drop for StartupHarness {
    fn drop(&mut self) {
        self.kill_receiver();
        WALL_NOW.set(None);
    }
}

fn proxy_state() -> ProxyState {
    static BOOTSTRAP: OnceLock<CertifiedKey> = OnceLock::new();
    let pair = BOOTSTRAP.get_or_init(|| {
        let (cert, key) = generate_self_signed_cert().expect("generating a certificate succeeds");
        load_certified_key_from_pem(&cert, &key).expect("the generated pair is valid")
    });
    ProxyState {
        snapshot: Arc::new(ArcSwap::from_pointee(ProxySnapshot::default())),
        lbs: Arc::default(),
        l4_config: Arc::new(ArcSwap::from_pointee(L4Config::default())),
        frontend_tls: Arc::new(PortServerConfigs::new(pair.clone())),
    }
}

impl World for Startup {
    type Harness = StartupHarness;
    type Key = StartupKey;
    type Step = StartupStep;
    type Effects = Effects;

    fn inherit_fault() -> impl Fn() + Sync {
        super::Mutation::inherit()
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn bounds(&self) -> String {
        format!(
            "configs={:?} {:?} polls={:?} grace={}s",
            self.configs, self.budget, self.polls, self.grace_secs
        )
    }

    fn start(&self) -> Result<StartupHarness, Inconclusive> {
        let mut harness = StartupHarness::new(self)?;
        for step in &self.setup {
            let effects = harness.apply(step)?;
            if let Some(violation) = effects.violation {
                return Err(Inconclusive(format!("setup failed at {step}: {violation}")));
            }
        }
        harness.budget = self.budget;
        Ok(harness)
    }

    fn key(harness: &StartupHarness) -> StartupKey {
        harness.key()
    }

    fn apply(harness: &mut StartupHarness, step: &StartupStep) -> Result<Effects, Inconclusive> {
        harness.apply(step)
    }

    fn enabled(
        &self,
        prefix: &[StartupStep],
        key: &StartupKey,
    ) -> Result<Vec<StartupStep>, Inconclusive> {
        if key.violated || key.phase == Phase::Exited {
            return Ok(Vec::new());
        }
        let budget = key.budget;
        let mut steps = Vec::new();
        match key.receiver {
            Receiver::Connecting => {
                steps.push(StartupStep::Accept);
                if budget.disconnect > 0 {
                    steps.push(StartupStep::Refuse);
                }
            }
            Receiver::Reporting { .. } | Receiver::Retrying { .. } => {
                steps.push(StartupStep::Answer { ok: true });
                if budget.fail_report > 0 {
                    steps.push(StartupStep::Answer { ok: false });
                }
            }
            _ => {}
        }
        let streaming = key.receiver.listens() || key.receiver.reports();
        if streaming && key.queued.is_none() {
            if budget.deliver > 0 {
                for &config in &self.configs {
                    steps.push(StartupStep::deliver(config));
                    if budget.fail_install > 0 && config == Config::Https {
                        steps.push(StartupStep::Arrive(Incoming::Config {
                            config,
                            install_fails: true,
                        }));
                    }
                }
            }
            if budget.disconnect > 0 {
                steps.extend(
                    [End::Clean, End::Error].map(|end| StartupStep::Arrive(Incoming::End(end))),
                );
            }
        }
        if budget.die > 0 && key.receiver != Receiver::Dead {
            steps.push(StartupStep::ReceiverDies);
        }
        if budget.drain > 0 {
            steps.push(StartupStep::Drain);
        }

        if key.receiver.listens() && key.queued.is_some() {
            steps.push(StartupStep::Receive);
        }
        // Deadlines in the key are relative, so a due one is zero.
        let timer_due = key.receiver.deadline() == Some(0);
        if timer_due {
            steps.push(StartupStep::Timer);
        }
        match key.phase {
            // The gate polls every 100 ms, so it sees the first config, or a
            // dead receiver, before the clock moves on.
            Phase::Waiting if key.poll_due || key.configured || key.receiver == Receiver::Dead => {
                steps.push(StartupStep::Poll);
            }
            Phase::Waiting if !timer_due && key.now < self.polls.last().copied() => {
                steps.push(StartupStep::Advance);
            }
            Phase::Waiting | Phase::Exited => {}
            Phase::Running => {
                let grace = self.grace_secs * 1_000;
                // Reports are retried for ever, but not without the listener
                // manager, which ticks every second.
                let in_grace = key.disconnected_for.is_some_and(|ms| ms < grace);
                if !timer_due && !key.tick_due && (key.receiver.deadline().is_some() || in_grace) {
                    steps.push(StartupStep::Advance);
                }
                steps.extend(
                    tick_choices(self, prefix, key, StartupStep::tick(), budget.fail_bind)?
                        .into_iter()
                        .map(|failing| StartupStep::Tick { failing }),
                );
            }
        }
        Ok(steps)
    }

    fn is_system(step: &StartupStep) -> bool {
        match step {
            StartupStep::Tick { failing } => failing.is_empty(),
            StartupStep::Receive
            | StartupStep::Timer
            | StartupStep::Advance
            | StartupStep::Poll => true,
            _ => false,
        }
    }

    fn is_timer(step: &StartupStep) -> bool {
        Self::is_system(step) && *step != StartupStep::Receive
    }

    /// The process gave up, or serves exactly the installed config's ports.
    fn is_good(key: &StartupKey) -> bool {
        match key.phase {
            Phase::Waiting => false,
            Phase::Running => key.listeners.is_good(),
            Phase::Exited => true,
        }
    }
}

impl StartupHarness {
    fn new(scenario: &Startup) -> Result<Self, Inconclusive> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(format!("no runtime: {e}")))?;
        let state = Arc::new(proxy_state());
        let readiness = {
            // Readiness reads the paused clock.
            let _guard = runtime.enter();
            Arc::new(Readiness::new(scenario.grace_secs))
        };
        IDENTITY.take();
        let link = Link {
            controller: Rc::default(),
            state: state.clone(),
            readiness: readiness.clone(),
        };
        let controller = link.controller.clone();
        let (receiver_state, receiver_readiness) = (state.clone(), readiness.clone());
        let metrics = METRICS.with(Rc::clone);
        let receiver = Box::pin(async move {
            let node = NodeIdentity {
                node_id: "dp".into(),
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
            };
            receive_configs(
                async || Ok(link.clone()),
                "controller",
                &node,
                &receiver_state,
                &receiver_readiness,
                &metrics,
            )
            .await;
        });
        let gate_start = Instant::now();
        let mut harness = Self {
            receiver: Some(receiver),
            runtime,
            controller,
            state,
            readiness,
            gate: StartupGate::new(gate_start),
            gate_start,
            phase: Phase::Waiting,
            poll_due: false,
            tick_due: false,
            now: 0,
            queued: None,
            listeners: Listeners::new(ReleaseDelay::default()),
            spec: Spec::new(),
            budget: scenario.budget,
            polls: scenario.polls.clone(),
            grace: scenario.grace_secs * 1_000,
            violated: false,
        };
        harness.run_receiver()?;
        let mut effects = Effects::default();
        harness.check(&mut effects, None, true);
        match effects.violation {
            Some(violation) => Err(Inconclusive(format!("bad initial state: {violation}"))),
            None => Ok(harness),
        }
    }

    fn key(&self) -> StartupKey {
        let _guard = self.runtime.enter();
        let identity = IDENTITY.with_borrow(|i| {
            let claim = (
                i.fingerprint,
                i.version,
                i.enforce_digest.clone(),
                i.audit_digest.clone(),
            );
            (claim, i.live_fingerprint, i.live_version)
        });
        StartupKey {
            phase: self.phase,
            now: (self.phase == Phase::Waiting).then_some(self.now),
            poll_due: self.poll_due,
            tick_due: self.tick_due,
            receiver: self.spec.receiver.relative_to(self.now),
            // More failures no longer change the backoff.
            failures: self.spec.failures.min(3),
            backoff_ms: BACKOFF.get(),
            identity,
            expected_identity: (
                self.spec.claimed.clone(),
                self.spec.live.0,
                self.spec.live.1,
            ),
            installed: self.installed(),
            https_ports: https_ports(&self.state),
            configured: self.readiness.config_received.load(Ordering::Acquire),
            draining: self.readiness.draining.load(Ordering::Acquire),
            connected: self.readiness.grpc_connected.load(Ordering::Acquire),
            disconnected_for: self
                .spec
                .disconnected_at
                .filter(|_| self.grace > 0)
                .map(|since| (self.now - since).min(self.grace)),
            ready: self.readiness.is_ready(),
            queued: self.queued,
            listeners: self.listeners.key(&self.state.l4_config),
            budget: self.budget,
            violated: self.violated,
        }
    }

    /// The config whose route the installed snapshot holds.
    fn installed(&self) -> Option<Config> {
        let snapshot = self.state.snapshot.load();
        [
            Config::Http,
            Config::Https,
            Config::UnsupportedAuth,
            Config::Enforce,
            Config::Audit,
            Config::Legacy,
            Config::Sentinel,
            Config::OtherMajor,
            Config::InvalidPolicy,
        ]
        .into_iter()
        .find(|config| {
            let mut buckets = snapshot.listeners_by_port.values().flatten();
            buckets.any(|bucket| bucket.exact.contains_key(&config.host()))
        })
    }

    /// What a request for the only route of `config` meets on its port.
    pub(super) fn request(&self, config: Config) -> Served {
        let snapshot = self.state.snapshot.load();
        let (_, port) = *config.sockets().first().expect("every config has a socket");
        let host = config.host();
        let ListenerResolution::Matched(listener) =
            resolve_listener(&snapshot, port, false, None, &host)
        else {
            return Served::NoListener;
        };
        let auth = &listener.external_auth_filters;
        if auth.iter().any(|filter| filter.fail_closed_invalid) {
            return Served::FailClosed;
        }
        let facts = RequestFacts {
            host: &host,
            path: "/",
            path_and_query: "/",
            query: None,
            method: "GET",
            headers: &http::HeaderMap::new(),
            local_port: port,
            socket_is_tls: false,
            sni: None,
            peer_ip: None,
        };
        let metrics = crate::metrics::shared_metrics();
        match self
            .runtime
            .block_on(plan_request(&snapshot, facts, metrics))
        {
            Plan::Forward(forward) => Served::By(forward.service_name.to_string()),
            Plan::Respond(_) | Plan::PostAuthRespond { .. } => Served::NoBackend,
        }
    }

    /// Poll the receiver until it suspends.
    fn run_receiver(&mut self) -> Result<(), Inconclusive> {
        WALL_NOW.set(Some(wall_time(self.now)));
        let Some(receiver) = &mut self.receiver else {
            return Ok(());
        };
        let poll = self
            .runtime
            .block_on(poll_fn(|cx| Poll::Ready(receiver.as_mut().poll(cx))));
        match poll {
            Poll::Pending => Ok(()),
            Poll::Ready(()) => Err(Inconclusive("the receiver loop returned".into())),
        }
    }

    fn kill_receiver(&mut self) {
        // Dropping the stream marks the disconnect on the paused clock.
        let _guard = self.runtime.enter();
        self.receiver = None;
    }

    /// Move the clock without running anything.
    fn move_clock(&mut self, to: u64) {
        let by = Duration::from_millis(to - self.now);
        self.runtime.block_on(tokio::time::advance(by));
        self.now = to;
        WALL_NOW.set(Some(wall_time(to)));
    }

    /// Go to the next deadline. One millisecond earlier, nothing may happen.
    fn advance(&mut self, effects: &mut Effects) -> Result<(), Inconclusive> {
        let grace_end = self.spec.disconnected_at.map(|since| since + self.grace);
        let mut instants: Vec<u64> = [self.spec.receiver.deadline(), grace_end]
            .into_iter()
            .flatten()
            .collect();
        if self.phase == Phase::Waiting {
            instants.extend(&self.polls);
        }
        let next = instants
            .into_iter()
            .filter(|&at| at > self.now)
            .min()
            .ok_or_else(|| Inconclusive("no deadline to advance to".into()))?;
        if next - 1 > self.now {
            self.move_clock(next - 1);
            self.run_receiver()?;
            self.check(effects, None, false);
        }
        self.move_clock(next);
        self.poll_due = self.phase == Phase::Waiting && self.polls.contains(&next);
        Ok(())
    }

    fn receive(&mut self, incoming: Incoming) -> Result<(), Inconclusive> {
        self.controller.borrow_mut().incoming = Some(incoming);
        self.run_receiver()?;
        self.spec.receive(incoming, self.now);
        // The same poll goes on to a retry that is due, or due to be given up.
        let receiver = self.spec.receiver;
        if receiver.listens() && receiver.deadline() == Some(self.now) {
            self.spec.fire_timer(self.now);
        }
        Ok(())
    }

    fn poll_gate(&mut self, effects: &mut Effects) {
        let now = self.gate_start + Duration::from_millis(self.now);
        let dead = self.receiver.is_none();
        self.poll_due = false;
        self.phase = match self.gate.poll(now, &self.readiness, dead) {
            Ok(false) => Phase::Waiting,
            Ok(true) => Phase::Running,
            Err(_) => Phase::Exited,
        };
        let expected = if self.spec.configured {
            Phase::Running
        } else if self.now > FIRST_CONFIG_LIMIT || dead {
            Phase::Exited
        } else {
            Phase::Waiting
        };
        match self.phase {
            Phase::Waiting => {}
            Phase::Running => effects.receiver.push(ReceiverEvent::Started),
            Phase::Exited => effects.receiver.push(ReceiverEvent::Exited),
        }
        // A gate that waits too long shows up as a lack of progress.
        if self.phase != expected && self.phase != Phase::Waiting {
            effects.violate(format!(
                "startup gate: expected {expected:?}, observed {:?}",
                self.phase
            ));
        }
    }

    pub(super) fn apply(&mut self, step: &StartupStep) -> Result<Effects, Inconclusive> {
        self.listeners.take_effects();
        let mut effects = Effects::default();
        let spend = |budget: &mut u8| *budget = budget.saturating_sub(1);
        let snapshot = self.state.snapshot.load_full();
        let before = self.spec.clone();
        let tls = self.state.frontend_tls.config_for_port(8443);
        match step {
            StartupStep::Accept | StartupStep::Refuse => {
                let accept = *step == StartupStep::Accept;
                self.controller.borrow_mut().accept = Some(accept);
                self.run_receiver()?;
                if accept {
                    self.spec.connect(self.now);
                } else {
                    spend(&mut self.budget.disconnect);
                    self.spec.fail_connection(self.now);
                }
            }
            StartupStep::Arrive(incoming) => {
                match incoming {
                    Incoming::Config { install_fails, .. } => {
                        spend(&mut self.budget.deliver);
                        if *install_fails {
                            spend(&mut self.budget.fail_install);
                        }
                    }
                    Incoming::End(_) => spend(&mut self.budget.disconnect),
                }
                if self.spec.receiver.listens() {
                    self.receive(*incoming)?;
                } else {
                    self.queued = Some(*incoming);
                }
            }
            StartupStep::Receive => {
                let queued = self.queued.take();
                self.receive(queued.ok_or_else(|| Inconclusive("nothing queued".into()))?)?;
            }
            StartupStep::Answer { ok } => {
                if !ok {
                    spend(&mut self.budget.fail_report);
                }
                self.controller.borrow_mut().answer = Some(*ok);
                self.run_receiver()?;
                self.spec.finish_report(*ok, self.now);
            }
            StartupStep::Timer => {
                self.run_receiver()?;
                self.spec.fire_timer(self.now);
            }
            StartupStep::ReceiverDies => {
                spend(&mut self.budget.die);
                self.kill_receiver();
                self.queued = None;
                self.spec.disconnected_at.get_or_insert(self.now);
                self.spec.receiver = Receiver::Dead;
            }
            StartupStep::Drain => {
                spend(&mut self.budget.drain);
                self.readiness.start_draining();
                self.spec.draining = true;
            }
            StartupStep::Advance => {
                self.advance(&mut effects)?;
                self.tick_due = self.phase == Phase::Running && self.spec.receiver.retries();
            }
            StartupStep::Poll => self.poll_gate(&mut effects),
            StartupStep::Tick { failing } => {
                let spent = u8::try_from(failing.len()).unwrap_or(u8::MAX);
                self.budget.fail_bind = self.budget.fail_bind.saturating_sub(spent);
                self.tick_due = false;
                self.listeners.tick(&self.state.l4_config, failing)?;
                effects = self.listeners.take_effects();
            }
        }

        // An install replaces the snapshot, and only an install does. Its TLS
        // handles survive exactly when their inputs did.
        let replaced = !Arc::ptr_eq(&snapshot, &self.state.snapshot.load_full());
        let installs = self.spec.installs > before.installs;
        if replaced != installs {
            effects.violate(format!("install: expected {installs}, observed {replaced}"));
        }
        let installed = replaced.then_some(self.spec.installed).flatten();
        effects
            .receiver
            .extend(installed.map(ReceiverEvent::Installed));
        if before.https_ports() == self.spec.https_ports() {
            let now = self.state.frontend_tls.config_for_port(8443);
            let kept = match (&tls, &now) {
                (Some(before), Some(now)) => Arc::ptr_eq(before, now),
                (before, now) => before.is_none() && now.is_none(),
            };
            if !kept {
                effects.violate("TLS configuration rebuilt from unchanged inputs".into());
            }
        }

        let reports = self.spec.receiver.reports() && self.spec.receiver != before.receiver;
        let connects =
            self.spec.receiver == Receiver::Connecting && before.receiver != Receiver::Connecting;
        self.check(&mut effects, reports.then_some(before.configured), connects);
        // The scenario's own expectation, not the installed L4 config.
        let wanted = self.spec.installed.map(Config::sockets);
        self.listeners.want(wanted.unwrap_or_default());
        self.violated |= effects.violation.is_some();
        Ok(effects)
    }

    /// Compare everything the dataplane shows with the specification.
    /// `reports` is set when a report is due, to whether the dataplane was
    /// configured before it.
    fn check(&self, effects: &mut Effects, reports: Option<bool>, connects: bool) {
        let _guard = self.runtime.enter();
        let spec = &self.spec;
        let (waits, requests, seen) = {
            let mut controller = self.controller.borrow_mut();
            let requests = std::mem::take(&mut controller.requests);
            (
                controller.waits,
                requests,
                std::mem::take(&mut controller.reports),
            )
        };
        // Formats only what differs. This runs after every step of every replay.
        fn expect<T: PartialEq + fmt::Debug>(
            effects: &mut Effects,
            what: &str,
            expected: T,
            observed: T,
        ) {
            if expected != observed {
                effects.violate(format!(
                    "{what}: expected {expected:?}, observed {observed:?}"
                ));
            }
        }

        let claims: Vec<Claim> = requests
            .iter()
            .map(|r| {
                (
                    r.last_applied_fingerprint,
                    r.last_applied_version,
                    r.last_applied_enforce_digest.clone(),
                    r.last_applied_audit_digest.clone(),
                )
            })
            .collect();
        let expected: Vec<Claim> = connects
            .then_some(spec.claimed.clone())
            .into_iter()
            .collect();
        expect(effects, "claims on connect", expected, claims);

        // At the report, the TLS policy is in force and a cold gate is shut.
        let reported: Vec<_> = seen
            .iter()
            .map(|s| {
                let r = &s.report;
                let digests = (&r.applied_enforce_digest, &r.applied_audit_digest);
                let claim = (
                    r.fingerprint,
                    r.version,
                    digests.0.clone(),
                    digests.1.clone(),
                );
                (claim, s.https_ports.clone(), s.configured)
            })
            .collect();
        let expected: Vec<_> = reports
            .map(|configured| (spec.claimed.clone(), spec.https_ports(), configured))
            .into_iter()
            .collect();
        expect(effects, "reports", expected, reported);

        let expected = match spec.receiver {
            Receiver::Connecting => Waits::Accept,
            Receiver::Listening | Receiver::Owing { .. } => Waits::Message,
            Receiver::Reporting { .. } | Receiver::Retrying { .. } => Waits::Answer,
            Receiver::BackingOff { .. } | Receiver::Dead => Waits::Backoff,
        };
        expect(effects, "receiver", expected, waits);
        expect(
            effects,
            "installed config",
            spec.installed,
            self.installed(),
        );
        expect(
            effects,
            "HTTPS ports",
            spec.https_ports(),
            https_ports(&self.state),
        );
        let readiness = &self.readiness;
        expect(
            effects,
            "configured",
            spec.configured,
            readiness.config_received.load(Ordering::Acquire),
        );
        expect(
            effects,
            "ready",
            spec.ready(self.now, self.grace),
            readiness.is_ready(),
        );
        expect(
            effects,
            "last config time",
            spec.last_config_time,
            readiness.last_config_time.load(Ordering::Acquire),
        );
        let since = spec.disconnected_at.map_or(0, |at| EPOCH + at / 1_000);
        expect(
            effects,
            "disconnected since",
            since,
            readiness.disconnected_since.load(Ordering::Acquire),
        );
        let millis = spec.disconnected_at.map_or(0, |at| self.now - at);
        expect(
            effects,
            "disconnected milliseconds",
            millis,
            (readiness.disconnected_duration_secs() * 1_000.0).round() as u64,
        );
        // No RPC shows the live identity, only what later configs do.
        let live = IDENTITY.with_borrow(|i| (i.live_fingerprint, i.live_version));
        expect(effects, "live identity", spec.live, live);

        effects.receiver.extend(
            requests
                .iter()
                .map(|r| ReceiverEvent::Requested(r.last_applied_fingerprint)),
        );
        effects.receiver.extend(
            seen.iter()
                .map(|s| ReceiverEvent::Reported(s.report.fingerprint)),
        );
    }
}
