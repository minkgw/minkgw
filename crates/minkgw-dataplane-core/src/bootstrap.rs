//! Everything a data plane does before its network stack starts serving:
//! shared state, the first config from the controller stream, the listener
//! manager and the frontend TLS table.
//!
//! A stack adapter calls [`bootstrap`] once and receives the handles it needs
//! to serve traffic; nothing in here depends on which stack that is.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use log::{error, info};

use crate::config_receiver::{ProxyState, config_stream_loop};
#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::drain::Drain;
use crate::l4_proxy::{self, Handoffs, L4Config, L4ConfigSlot};
use crate::metrics::ProxyMetrics;
use crate::outlier::{OutlierConfig, Outliers};
use crate::readiness::Readiness;
use crate::router;
use crate::router::{ProxySnapshot, ServiceLbMap, SnapshotSlot};
use crate::stop::StopSignal;
use crate::tls::PortServerConfigs;

/// Bound on accepted connections not yet picked up by the network stack (one
/// queue each for HTTP and HTTPS). Beyond this the listener manager
/// back-pressures instead of buffering sockets.
pub const HANDOFF_QUEUE: usize = 4096;

/// How long to wait for the controller's first config before giving up.
const FIRST_CONFIG_TIMEOUT: Duration = Duration::from_secs(60);

/// Keeps the listener manager from starting before the first config.
pub struct StartupGate {
    deadline: Instant,
}

impl StartupGate {
    pub fn new(now: Instant) -> Self {
        Self {
            deadline: now + FIRST_CONFIG_TIMEOUT,
        }
    }

    /// Whether the listener manager may start. An error means that no first
    /// config will come and the process must exit.
    pub fn poll(
        &self,
        now: Instant,
        readiness: &Readiness,
        receiver_finished: bool,
    ) -> Result<bool, String> {
        let expired = now > self.deadline;
        #[cfg(all(test, not(coverage)))]
        let expired = expired && !Mutation::GateNeverExpires.is_active();
        let configured = readiness.config_received.load(Ordering::Acquire);
        #[cfg(all(test, not(coverage)))]
        let configured = configured && !(expired && Mutation::GateChecksDeadlineFirst.is_active());
        if configured {
            return Ok(true);
        }
        if expired {
            return Err(format!(
                "timed out waiting for first config after {}s",
                FIRST_CONFIG_TIMEOUT.as_secs()
            ));
        }
        if receiver_finished {
            return Err("gRPC config receiver thread died before first config".to_string());
        }
        Ok(false)
    }
}

/// What the startup does after a look at the gate.
#[derive(Debug, PartialEq, Eq)]
enum Startup {
    Wait,
    Serve,
    Stop,
}

/// Decide on the gate's answer and `stop`. A request to stop comes before a config that
/// is ready and before an error of the gate.
fn next_step(polled: Result<bool, String>, stop: &StopSignal) -> Result<Startup, String> {
    if stop.is_requested() {
        return Ok(Startup::Stop);
    }
    Ok(if polled? {
        Startup::Serve
    } else {
        Startup::Wait
    })
}

/// Handles a network stack needs to serve one Gateway.
pub struct Bootstrap {
    pub state: Arc<ProxyState>,
    pub snapshot: SnapshotSlot,
    pub lbs: ServiceLbMap,
    pub l4_config: L4ConfigSlot,
    pub readiness: Arc<Readiness>,
    pub metrics: Arc<ProxyMetrics>,
    pub outliers: Arc<Outliers>,
    /// One `ServerConfig` per active HTTPS port, replaced by `apply_config`.
    pub tls: Arc<PortServerConfigs>,
    /// Plain HTTP connections accepted by the listener manager, on the
    /// original socket (real peer address and listener port).
    pub http_handoff: tokio::sync::mpsc::Receiver<std::net::TcpStream>,
    /// HTTPS connections the SNI mux decided to terminate here.
    pub https_handoff: tokio::sync::mpsc::Receiver<std::net::TcpStream>,
    /// Ends the listeners, and tells when the TCP, TLSRoute and UDP sessions are
    /// over. The stack starts it at shutdown.
    pub drain: Drain,
}

/// Raise the soft limit of open files to the hard limit. Many container runtimes
/// start a process with a soft limit of 1024, and a proxied connection takes two.
fn raise_open_files_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    let raised = Rlimit {
        current: limit.maximum,
        ..limit
    };
    let show = |limit: Option<u64>| limit.map_or("unlimited".to_string(), |n| n.to_string());
    match setrlimit(Resource::Nofile, raised) {
        Ok(()) => info!("limit of open files: {}", show(limit.maximum)),
        Err(e) => log::warn!(
            "cannot raise the limit of open files from {} to {}: {e}",
            show(limit.current),
            show(limit.maximum)
        ),
    }
}

/// Read the environment, load the first config and start the background
/// tasks. Returns `None` if the process was asked to stop before the first config:
/// nothing is served yet, so there is nothing to drain. Errors are fatal for the
/// process: the caller logs and exits.
pub fn bootstrap(stop: &StopSignal) -> Result<Option<Bootstrap>, String> {
    router::set_access_log(router::access_log_from_env_value(
        std::env::var("MINKGW_ACCESS_LOG").ok().as_deref(),
    ));

    raise_open_files_limit();
    crate::otel::init_from_env()?;

    let controller_addr =
        std::env::var("CONTROLLER_ADDR").unwrap_or_else(|_| "minkgw-controller:50051".to_string());

    // Single atomic snapshot for all per-request config maps; a separate LB
    // map for the L4 proxy (not on the HTTP hot path).
    let snapshot: SnapshotSlot = Arc::new(ArcSwap::from_pointee(ProxySnapshot::default()));
    let lbs: ServiceLbMap = Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let l4_config: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(L4Config::default()));
    let readiness = Arc::new(Readiness::from_env());
    let metrics = Arc::new(ProxyMetrics::new());
    // Created before the receiver starts: the first config installs its
    // frontend TLS here before it is reported.
    let tls = Arc::new(
        PortServerConfigs::with_bootstrap_cert()?
            .with_compliance_recorder(Arc::clone(&metrics.tls_compliance)),
    );

    let state = Arc::new(ProxyState {
        snapshot: snapshot.clone(),
        lbs: lbs.clone(),
        l4_config: l4_config.clone(),
        frontend_tls: tls.clone(),
    });

    let config_handle = {
        let state = state.clone();
        let readiness = readiness.clone();
        let metrics = metrics.clone();
        let addr = controller_addr.clone();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("config receiver runtime")
                .block_on(config_stream_loop(addr, state, readiness, metrics));
        })
    };

    info!(
        "waiting for first config from controller at {}",
        controller_addr
    );
    let gate = StartupGate::new(Instant::now());
    loop {
        let polled = gate.poll(Instant::now(), &readiness, config_handle.is_finished());
        match next_step(polled, stop)? {
            Startup::Wait => std::thread::sleep(Duration::from_millis(100)),
            Startup::Serve => break,
            Startup::Stop => {
                info!("asked to stop before serving");
                return Ok(None);
            }
        }
    }
    info!("first config received");

    // Listener manager: binds every Gateway listener port from the config
    // (HTTP, HTTPS, TLS, TCP, UDP), follows config changes, and hands HTTP and
    // HTTPS connections to the network stack over in-process channels on the
    // original socket, so the stack sees the real client address and port.
    let (http_tx, http_handoff) = tokio::sync::mpsc::channel::<std::net::TcpStream>(HANDOFF_QUEUE);
    let (https_tx, https_handoff) =
        tokio::sync::mpsc::channel::<std::net::TcpStream>(HANDOFF_QUEUE);
    let drain = Drain::default();
    {
        let drain = drain.clone();
        let l4_cfg = l4_config.clone();
        let l4_lbs = lbs.clone();
        let handoffs = Handoffs {
            http: http_tx,
            https: https_tx,
        };
        let recorder = Some(Arc::clone(&metrics.tls_compliance));
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("listener manager runtime")
                .block_on(l4_proxy::run_l4_proxy_with_recorder(
                    l4_cfg, l4_lbs, handoffs, drain, recorder,
                ));
        });
    }

    let outliers = Arc::new(Outliers::new(OutlierConfig::default()));

    Ok(Some(Bootstrap {
        state,
        snapshot,
        lbs,
        l4_config,
        readiness,
        metrics,
        outliers,
        tls,
        http_handoff,
        https_handoff,
        drain,
    }))
}

/// Log a fatal bootstrap error the way the process always has.
pub fn fatal(e: &str) -> ! {
    error!("{e}");
    std::process::exit(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_stop_comes_before_a_ready_config_and_an_expired_deadline() {
        let start = Instant::now();
        let gate = StartupGate::new(start);
        let stop = StopSignal::pending();
        let readiness = Readiness::default();
        let late = start + FIRST_CONFIG_TIMEOUT + Duration::from_millis(1);
        let step = |now, readiness: &Readiness| next_step(gate.poll(now, readiness, false), &stop);
        assert_eq!(step(start, &readiness), Ok(Startup::Stop), "waiting");
        assert_eq!(step(late, &readiness), Ok(Startup::Stop), "expired");
        readiness.mark_configured();
        assert_eq!(step(start, &readiness), Ok(Startup::Stop), "configured");
    }

    #[test]
    fn startup_gate_checks_the_config_then_the_deadline_then_the_receiver() {
        let start = Instant::now();
        let gate = StartupGate::new(start);
        let at = |ms| start + Duration::from_millis(ms);
        let readiness = Readiness::default();
        assert_eq!(gate.poll(at(0), &readiness, false), Ok(false));
        assert_eq!(gate.poll(at(60_000), &readiness, false), Ok(false));
        let error = |ms, finished| gate.poll(at(ms), &readiness, finished).unwrap_err();
        assert!(error(60_000, true).contains("receiver thread died"));
        assert!(error(60_001, true).contains("after 60s"));
        readiness.mark_configured();
        assert_eq!(gate.poll(at(60_001), &readiness, true), Ok(true));
    }
}
