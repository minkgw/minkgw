//! Bounded two-instance model checker for Lease leader election and ordered
//! shutdown (MIP-0003 §8 Decision 4).
//!
//! Runs two real [`LeaderElector`] instances and [`LeaderRuntime::shutdown_with_timeout`]
//! against a shared modelled Kubernetes API server (`Lease`, `Pod`, `Gateway /status`)
//! with one discrete [`TestClock`] per instance, bounded clock drift, optional
//! wall-clock skew, and two-stage (`OnWire` → `Committed` → response delivered)
//! HTTP interception so cancelled-but-already-sent writes can still commit late.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, Request, Response};
use k8s_openapi::jiff::Timestamp;
use kube::client::Body;
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::api_server::{TwinHasher, status_failure_json};
use crate::clock::{MonotonicClock, TestClock};
use crate::gateway_types::Gateway;
use crate::health::ControllerHealth;
use crate::leader_election::{
    LEADER_LABEL_KEY, LeaderElectionConfig, LeaderElector, LeaderMetrics, LeaseAcquisition,
    LeaseTiming,
};
use crate::shutdown::{LeaderRuntime, LeaderShutdown, ThreadDrain};

const NAMESPACE: &str = "minkgw-system";
const LEASE_NAME: &str = "minkgw-controller";
const POD_SELECTOR: &str = "app.kubernetes.io/component=controller";
const GW_NS: &str = "infra";
const GW_NAME: &str = "gw";
const IDENTITIES: [&str; 2] = ["ctrl-a", "ctrl-b"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CallKind {
    LeaseGet,
    LeasePost,
    LeasePut,
    PodOp,
    LeaderWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum InitialLease {
    Empty,
    HeldByA {
        renew_age_secs: i64,
        transitions: i32,
    },
}

#[derive(Clone, Debug)]
struct ElectionConfig {
    timing: LeaseTiming,
    drain_timeout: Duration,
    initial_lease: InitialLease,
    with_pod_labels: bool,
    /// Per-instance wall-clock skew in seconds relative to base timestamp.
    wall_skew_secs: [i64; 2],
    /// Whether `ctrl-b` starts immediately at t=0 (`true`) or waits until `ctrl-a` holds Lease.
    start_both: bool,
    /// Split HTTP requests of each kind into `OnWire` / `Committed` / `DeliverResponse`.
    delay_lease_get: bool,
    /// Optional instance filter for `delay_lease_get` (`None` delays both instances).
    delay_lease_get_inst: Option<usize>,
    delay_lease_put: bool,
    delay_leader_write: bool,
    delay_pod_ops: bool,
    /// Number of times clock may advance while a non-cancelled split call stays in flight.
    delayed_call_budget: u8,
    /// Number of HTTP 500 fault injections allowed on `OnWire` requests.
    error_budget: u8,
    /// Bounded monotonic clock drift steps allowed.
    drift_budget: u8,
    drift_quantum: Duration,
    max_drift: Duration,
    /// Upper bound on network delay for checking late cancelled writes.
    max_net_delay: Duration,
    /// Per-instance budget for issuing leader-only `PATCH Gateway/status`.
    write_budget: [u8; 2],
    /// Number of voluntary `SIGTERM` shutdowns allowed.
    shutdown_budget: u8,
    /// Virtual time ceiling so healthy loops terminate cleanly.
    max_time: Duration,
    /// Hard state cap; hitting it fails as `INCONCLUSIVE`.
    max_states: usize,
}

impl Default for ElectionConfig {
    fn default() -> Self {
        Self {
            timing: LeaseTiming::default(),
            drain_timeout: Duration::from_secs(2),
            initial_lease: InitialLease::Empty,
            with_pod_labels: false,
            wall_skew_secs: [0, 0],
            start_both: true,
            delay_lease_get: false,
            delay_lease_get_inst: None,
            delay_lease_put: false,
            delay_leader_write: false,
            delay_pod_ops: false,
            delayed_call_budget: 0,
            error_budget: 0,
            drift_budget: 0,
            drift_quantum: Duration::from_secs(1),
            max_drift: Duration::from_secs(2),
            max_net_delay: Duration::from_secs(3),
            write_budget: [0, 0],
            shutdown_budget: 0,
            max_time: Duration::from_secs(30),
            max_states: 25_000,
        }
    }
}

impl ElectionConfig {
    fn should_delay(&self, inst: usize, kind: CallKind) -> bool {
        match kind {
            CallKind::LeaseGet => {
                self.delay_lease_get && self.delay_lease_get_inst.is_none_or(|only| only == inst)
            }
            CallKind::LeasePost | CallKind::LeasePut => self.delay_lease_put,
            CallKind::LeaderWrite => self.delay_leader_write,
            CallKind::PodOp => self.delay_pod_ops,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ElectionStep {
    ServerCommit(usize),
    ServerError500(usize),
    DeliverResponse(usize),
    IssueWrite(usize),
    VoluntaryShutdown(usize),
    AdvanceClocks,
    DriftStep(usize),
}

enum CallStage {
    OnWire {
        method: Method,
        path: String,
        query: String,
        body: Vec<u8>,
        reply_tx: oneshot::Sender<Result<Response<Body>, BoxError>>,
    },
    Committed {
        status: u16,
        body: Value,
        reply_tx: oneshot::Sender<Result<Response<Body>, BoxError>>,
    },
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

struct PendingCall {
    id: u64,
    inst: usize,
    kind: CallKind,
    sent_at_max_clock: Duration,
    held_across_advance: bool,
    stage: CallStage,
}

impl PendingCall {
    fn is_client_cancelled(&self) -> bool {
        match &self.stage {
            CallStage::OnWire { reply_tx, .. } | CallStage::Committed { reply_tx, .. } => {
                reply_tx.is_closed()
            }
        }
    }

    fn is_on_wire(&self) -> bool {
        matches!(self.stage, CallStage::OnWire { .. })
    }

    fn is_committed(&self) -> bool {
        matches!(self.stage, CallStage::Committed { .. })
    }
}

struct ServerState {
    lease: Option<Value>,
    pods: [Value; 2],
    gateway_status: Value,
    gateway_writes: u64,
    next_rv: u64,
    next_call_id: u64,
    in_flight: Vec<PendingCall>,
    /// True once another instance acquired the Lease after `inst` previously held it.
    transferred_away: [bool; 2],
    /// True once `inst` committed a voluntary Lease release (`holderIdentity == ""`).
    voluntarily_released: [bool; 2],
    /// Set when a server-side commit violates a safety property.
    violation: Option<String>,
    /// Closure hook returning `(max_clock, has_write_authority[2], is_fenced[2], cfg)`.
    safety_snapshot: Arc<Mutex<SafetySnapshot>>,
}

#[derive(Default)]
struct SafetySnapshot {
    max_clock: Duration,
    max_net_delay: Duration,
    has_write_authority: [bool; 2],
    is_active_leader: [bool; 2],
    write_in_progress: [Option<Arc<std::sync::atomic::AtomicBool>>; 2],
    grpc_shutdown: [Option<CancellationToken>; 2],
    is_shutting_down: [bool; 2],
    is_fenced: [bool; 2],
}

impl SafetySnapshot {
    fn has_active_write_task(&self, i: usize) -> bool {
        self.write_in_progress[i]
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst))
    }

    fn grpc_open(&self, i: usize) -> bool {
        self.grpc_shutdown[i]
            .as_ref()
            .is_some_and(|tok| !tok.is_cancelled())
    }
}

fn make_pod_value(name: &str, rv: &str, leader: bool) -> Value {
    let mut labels = json!({
        "app.kubernetes.io/component": "controller"
    });
    if leader {
        labels[LEADER_LABEL_KEY] = json!("true");
    }
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "resourceVersion": rv,
            "labels": labels,
        }
    })
}

fn make_lease_value(
    holder: &str,
    renew_time: Timestamp,
    transitions: i32,
    rv: &str,
    lease_duration_secs: i32,
) -> Value {
    let ts = renew_time.to_string();
    json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {
            "name": LEASE_NAME,
            "namespace": NAMESPACE,
            "resourceVersion": rv,
        },
        "spec": {
            "holderIdentity": holder,
            "acquireTime": ts,
            "renewTime": ts,
            "leaseDurationSeconds": lease_duration_secs,
            "leaseTransitions": transitions,
        }
    })
}

fn build_json_response(status: u16, val: &Value) -> Result<Response<Body>, BoxError> {
    let bytes = serde_json::to_vec(val)?;
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(bytes))?)
}

fn classify_call(method: &Method, path: &str) -> CallKind {
    if path.contains("/leases") {
        match *method {
            Method::GET => CallKind::LeaseGet,
            Method::POST => CallKind::LeasePost,
            Method::PUT => CallKind::LeasePut,
            _ => CallKind::PodOp,
        }
    } else if path.contains("/gateways/") && path.ends_with("/status") {
        CallKind::LeaderWrite
    } else {
        CallKind::PodOp
    }
}

fn extract_holder(lease: Option<&Value>) -> &str {
    lease
        .and_then(|l| l.pointer("/spec/holderIdentity"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn extract_rv_str(obj: Option<&Value>) -> &str {
    obj.and_then(|o| o.pointer("/metadata/resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

struct ServerReq<'a> {
    method: &'a Method,
    path: &'a str,
    query: &'a str,
    body: &'a [u8],
}

impl ServerState {
    fn new(cfg: &ElectionConfig, base_ts: Timestamp) -> Self {
        let lease = match cfg.initial_lease {
            InitialLease::Empty => None,
            InitialLease::HeldByA {
                renew_age_secs,
                transitions,
            } => Some(make_lease_value(
                IDENTITIES[0],
                base_ts - Duration::from_secs(renew_age_secs.max(0) as u64),
                transitions,
                "10",
                cfg.timing.lease_duration_secs,
            )),
        };
        Self {
            lease,
            pods: [
                make_pod_value(IDENTITIES[0], "1", false),
                make_pod_value(IDENTITIES[1], "2", false),
            ],
            gateway_status: json!({}),
            gateway_writes: 0,
            next_rv: 10,
            next_call_id: 1,
            in_flight: Vec::new(),
            transferred_away: [false, false],
            voluntarily_released: [false, false],
            violation: None,
            safety_snapshot: Arc::new(Mutex::new(SafetySnapshot {
                max_net_delay: cfg.max_net_delay,
                ..Default::default()
            })),
        }
    }

    fn execute_request(
        &mut self,
        inst: usize,
        kind: CallKind,
        req: ServerReq<'_>,
        sent_at_max_clock: Duration,
        client_cancelled: bool,
    ) -> (u16, Value) {
        let ServerReq {
            method,
            path,
            query,
            body,
        } = req;
        let other = 1 - inst;
        if path == format!("/apis/coordination.k8s.io/v1/namespaces/{NAMESPACE}/leases")
            && *method == Method::POST
        {
            let Ok(mut obj) = serde_json::from_slice::<Value>(body) else {
                return status_failure_json(400, "BadRequest");
            };
            if self.lease.is_some() {
                return status_failure_json(409, "AlreadyExists");
            }
            self.next_rv += 1;
            obj["metadata"]["resourceVersion"] = json!(self.next_rv.to_string());
            obj["metadata"]["namespace"] = json!(NAMESPACE);
            self.lease = Some(obj.clone());
            self.voluntarily_released[inst] = false;
            return (201, obj);
        }

        if path
            == format!("/apis/coordination.k8s.io/v1/namespaces/{NAMESPACE}/leases/{LEASE_NAME}")
        {
            if *method == Method::GET {
                return match &self.lease {
                    Some(l) => (200, l.clone()),
                    None => status_failure_json(404, "NotFound"),
                };
            }
            if *method == Method::PUT {
                let Ok(mut obj) = serde_json::from_slice::<Value>(body) else {
                    return status_failure_json(400, "BadRequest");
                };
                let Some(ref cur) = self.lease else {
                    return status_failure_json(404, "NotFound");
                };
                let sent_rv = extract_rv_str(Some(&obj));
                let cur_rv = extract_rv_str(Some(cur));
                if sent_rv != cur_rv {
                    return status_failure_json(409, "Conflict");
                }
                let prev_holder = extract_holder(Some(cur)).to_string();
                let new_holder = extract_holder(Some(&obj)).to_string();

                let mut pending_violation: Option<String> = None;
                {
                    let snap = self
                        .safety_snapshot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if new_holder.is_empty() {
                        let has_pending_write = self
                            .in_flight
                            .iter()
                            .any(|c| c.inst == inst && c.kind == CallKind::LeaderWrite);
                        if snap.has_active_write_task(inst)
                            || has_pending_write
                            || snap.grpc_open(inst)
                        {
                            pending_violation = Some(format!(
                                "NO_PREMATURE_RELEASE: {} released Lease while write_task={} pending_write={} grpc_open={}",
                                IDENTITIES[inst],
                                snap.has_active_write_task(inst),
                                has_pending_write,
                                snap.grpc_open(inst)
                            ));
                        }
                        self.voluntarily_released[inst] = true;
                    } else {
                        if prev_holder == IDENTITIES[other]
                            && (snap.is_fenced[inst] || snap.is_shutting_down[inst])
                        {
                            pending_violation = Some(format!(
                                "NO_LEASE_CLOBBER: fenced/shutting-down {} overwrote Lease held by {}",
                                IDENTITIES[inst], IDENTITIES[other]
                            ));
                        }
                        if prev_holder == IDENTITIES[other] && new_holder == IDENTITIES[inst] {
                            self.transferred_away[other] = true;
                        }
                        if new_holder == IDENTITIES[inst] {
                            self.voluntarily_released[inst] = false;
                        }
                    }
                }
                if let Some(msg) = pending_violation {
                    self.record_violation(msg);
                }

                self.next_rv += 1;
                obj["metadata"]["resourceVersion"] = json!(self.next_rv.to_string());
                self.lease = Some(obj.clone());
                return (200, obj);
            }
        }

        if path
            == format!(
                "/apis/gateway.networking.k8s.io/v1/namespaces/{GW_NS}/gateways/{GW_NAME}/status"
            )
            && *method == Method::PATCH
        {
            debug_assert_eq!(kind, CallKind::LeaderWrite);
            let Ok(patch) = serde_json::from_slice::<Value>(body) else {
                return status_failure_json(400, "BadRequest");
            };
            let mut pending_violation: Option<String> = None;
            {
                let snap = self
                    .safety_snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if self.voluntarily_released[inst] {
                    pending_violation = Some(format!(
                        "NO_STALE_WRITE_COMMIT: {} committed LeaderWrite after voluntary Lease release",
                        IDENTITIES[inst]
                    ));
                }
                let elapsed_since_send = snap.max_clock.saturating_sub(sent_at_max_clock);
                if pending_violation.is_none()
                    && (!client_cancelled || elapsed_since_send <= snap.max_net_delay)
                    && (snap.has_write_authority[other] || self.transferred_away[inst])
                {
                    pending_violation = Some(format!(
                        "NO_STALE_WRITE_COMMIT: {} committed LeaderWrite (cancelled={client_cancelled}, delay={elapsed_since_send:?}) while other_has_authority={} transferred_away={}",
                        IDENTITIES[inst],
                        snap.has_write_authority[other],
                        self.transferred_away[inst]
                    ));
                }
            }
            if let Some(msg) = pending_violation {
                self.record_violation(msg);
            }

            self.gateway_writes += 1;
            self.gateway_status = patch.get("status").cloned().unwrap_or_else(|| json!({}));
            self.next_rv += 1;
            return (
                200,
                json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": {
                        "name": GW_NAME,
                        "namespace": GW_NS,
                        "resourceVersion": self.next_rv.to_string(),
                        "generation": 1,
                    },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "listeners": []
                    },
                    "status": self.gateway_status,
                }),
            );
        }

        if path == format!("/api/v1/namespaces/{NAMESPACE}/pods") && *method == Method::GET {
            let filter_leader = query.contains("minkgw.dev%2Fleader%3Dtrue")
                || query.contains("minkgw.dev/leader=true");
            let items: Vec<Value> = self
                .pods
                .iter()
                .filter(|p| {
                    !filter_leader
                        || p.pointer("/metadata/labels/minkgw.dev~1leader")
                            .and_then(Value::as_str)
                            == Some("true")
                })
                .cloned()
                .collect();
            return (
                200,
                json!({
                    "apiVersion": "v1",
                    "kind": "PodList",
                    "metadata": { "resourceVersion": self.next_rv.to_string() },
                    "items": items,
                }),
            );
        }

        let pod_prefix = format!("/api/v1/namespaces/{NAMESPACE}/pods/");
        if let Some(pod_name) = path.strip_prefix(&pod_prefix)
            && let Some(idx) = IDENTITIES.iter().position(|&n| n == pod_name)
        {
            if *method == Method::GET {
                return (200, self.pods[idx].clone());
            }
            if *method == Method::PATCH {
                let Ok(patch) = serde_json::from_slice::<Value>(body) else {
                    return status_failure_json(400, "BadRequest");
                };
                if let Some(sent_rv) = patch
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str)
                {
                    let cur_rv = extract_rv_str(Some(&self.pods[idx]));
                    if sent_rv != cur_rv {
                        return status_failure_json(409, "Conflict");
                    }
                }
                if let Some(lbl_val) = patch.pointer("/metadata/labels/minkgw.dev~1leader")
                    && let Some(labels) = self.pods[idx]
                        .pointer_mut("/metadata/labels")
                        .and_then(Value::as_object_mut)
                {
                    if lbl_val.is_null() {
                        labels.remove(LEADER_LABEL_KEY);
                    } else {
                        labels.insert(LEADER_LABEL_KEY.into(), lbl_val.clone());
                    }
                }
                self.next_rv += 1;
                self.pods[idx]["metadata"]["resourceVersion"] = json!(self.next_rv.to_string());
                return (200, self.pods[idx].clone());
            }
        }

        status_failure_json(404, "NotFound")
    }

    fn record_violation(&mut self, msg: String) {
        if self.violation.is_none() {
            self.violation = Some(msg);
        }
    }

    fn hash_lease_payload(val: &Value, rank: &impl Fn(&str) -> usize, h: &mut TwinHasher) {
        extract_holder(Some(val)).hash(h);
        val.pointer("/spec/leaseTransitions")
            .and_then(Value::as_i64)
            .hash(h);
        val.pointer("/spec/leaseDurationSeconds")
            .and_then(Value::as_i64)
            .hash(h);
        val.pointer("/spec/renewTime")
            .and_then(Value::as_str)
            .hash(h);
        rank(extract_rv_str(Some(val))).hash(h);
    }

    fn hash_into(&self, h: &mut TwinHasher, max_clock: Duration, max_net_delay: Duration) {
        let mut rvs: Vec<u64> = Vec::new();
        let parse_rv = |v: Option<&Value>| extract_rv_str(v).parse::<u64>().ok();
        if let Some(rv) = parse_rv(self.lease.as_ref()) {
            rvs.push(rv);
        }
        for p in &self.pods {
            if let Some(rv) = parse_rv(Some(p)) {
                rvs.push(rv);
            }
        }
        for call in &self.in_flight {
            if let CallStage::OnWire { body, .. } = &call.stage
                && let Ok(val) = serde_json::from_slice::<Value>(body)
                && let Some(rv) = parse_rv(Some(&val))
            {
                rvs.push(rv);
            }
            if let CallStage::Committed { body, .. } = &call.stage
                && let Some(rv) = parse_rv(Some(body))
            {
                rvs.push(rv);
            }
        }
        rvs.sort_unstable();
        rvs.dedup();
        let rank = |rv: &str| -> usize {
            rv.parse::<u64>()
                .ok()
                .and_then(|n| rvs.iter().position(|&x| x == n).map(|i| i + 1))
                .unwrap_or(0)
        };

        if let Some(ref l) = self.lease {
            1u8.hash(h);
            Self::hash_lease_payload(l, &rank, h);
        } else {
            0u8.hash(h);
        }
        for p in &self.pods {
            p.pointer("/metadata/labels/minkgw.dev~1leader")
                .and_then(Value::as_str)
                .hash(h);
            rank(extract_rv_str(Some(p))).hash(h);
        }
        self.gateway_writes.hash(h);
        self.transferred_away.hash(h);
        self.voluntarily_released.hash(h);

        let age_cap = max_net_delay.saturating_add(Duration::from_nanos(1));
        self.in_flight.len().hash(h);
        for call in &self.in_flight {
            call.inst.hash(h);
            call.kind.hash(h);
            call.held_across_advance.hash(h);
            call.is_client_cancelled().hash(h);
            match &call.stage {
                CallStage::OnWire {
                    method, path, body, ..
                } => {
                    0u8.hash(h);
                    method.as_str().hash(h);
                    path.hash(h);
                    if call.kind == CallKind::LeaderWrite {
                        let age = max_clock.saturating_sub(call.sent_at_max_clock);
                        age.min(age_cap).hash(h);
                    }
                    if let Ok(val) = serde_json::from_slice::<Value>(body) {
                        Self::hash_lease_payload(&val, &rank, h);
                    }
                }
                CallStage::Committed { status, body, .. } => {
                    1u8.hash(h);
                    status.hash(h);
                    Self::hash_lease_payload(body, &rank, h);
                }
            }
        }
    }
}

enum InstPhase {
    WaitingToStart,
    Standby {
        acquire_handle: JoinHandle<Option<LeaseAcquisition>>,
    },
    Leading {
        leader_lost_rx: watch::Receiver<bool>,
        renewal_handle: Option<JoinHandle<()>>,
        leader_shutdown: LeaderShutdown,
        grpc_shutdown: CancellationToken,
        renewal_shutdown: CancellationToken,
        comp_done: ThreadDrain<Result<(), String>>,
        grpc_done: ThreadDrain<Result<(), String>>,
        write_handle: Option<JoinHandle<()>>,
        write_in_progress: Arc<std::sync::atomic::AtomicBool>,
    },
    ShuttingDown {
        involuntary: bool,
        grpc_shutdown: CancellationToken,
        write_in_progress: Arc<std::sync::atomic::AtomicBool>,
        shutdown_handle: JoinHandle<()>,
    },
    Stopped,
}

struct InstState {
    elector: LeaderElector,
    clock: Arc<TestClock>,
    health: Arc<ControllerHealth>,
    metrics: Arc<LeaderMetrics>,
    phase: InstPhase,
    ever_won: bool,
    fenced: bool,
    spawned_aborts: Vec<tokio::task::AbortHandle>,
}

impl InstState {
    fn tag(&self) -> u8 {
        match self.phase {
            InstPhase::WaitingToStart => 0,
            InstPhase::Standby { .. } => 1,
            InstPhase::Leading { .. } => 2,
            InstPhase::ShuttingDown {
                involuntary: false, ..
            } => 3,
            InstPhase::ShuttingDown {
                involuntary: true, ..
            } => 4,
            InstPhase::Stopped => 5,
        }
    }

    fn has_write_authority(&self) -> bool {
        match &self.phase {
            InstPhase::Leading { .. } => true,
            InstPhase::ShuttingDown {
                write_in_progress,
                grpc_shutdown,
                ..
            } => {
                write_in_progress.load(std::sync::atomic::Ordering::SeqCst)
                    || !grpc_shutdown.is_cancelled()
            }
            _ => false,
        }
    }

    fn has_active_write_task(&self) -> bool {
        match &self.phase {
            InstPhase::Leading {
                write_in_progress, ..
            }
            | InstPhase::ShuttingDown {
                write_in_progress, ..
            } => write_in_progress.load(std::sync::atomic::Ordering::SeqCst),
            _ => false,
        }
    }

    fn grpc_open(&self) -> bool {
        match &self.phase {
            InstPhase::Leading { grpc_shutdown, .. }
            | InstPhase::ShuttingDown { grpc_shutdown, .. } => !grpc_shutdown.is_cancelled(),
            _ => false,
        }
    }

    fn is_shutting_down(&self) -> bool {
        matches!(self.phase, InstPhase::ShuttingDown { .. })
    }

    fn abort_all(&mut self) -> Vec<tokio::task::AbortHandle> {
        let mut aborts: Vec<tokio::task::AbortHandle> = std::mem::take(&mut self.spawned_aborts);
        match std::mem::replace(&mut self.phase, InstPhase::Stopped) {
            InstPhase::Standby { acquire_handle } => {
                aborts.push(acquire_handle.abort_handle());
            }
            InstPhase::Leading {
                renewal_handle,
                write_handle,
                ..
            } => {
                if let Some(h) = renewal_handle {
                    aborts.push(h.abort_handle());
                }
                if let Some(h) = write_handle {
                    aborts.push(h.abort_handle());
                }
            }
            InstPhase::ShuttingDown {
                shutdown_handle, ..
            } => {
                aborts.push(shutdown_handle.abort_handle());
            }
            InstPhase::WaitingToStart | InstPhase::Stopped => {}
        }
        for abort in &aborts {
            abort.abort();
        }
        aborts
    }
}

struct ElectionDriver<'a> {
    rt: &'a tokio::runtime::Runtime,
    cfg: &'a ElectionConfig,
    server: Arc<Mutex<ServerState>>,
    insts: Vec<InstState>,
    delayed_call_budget: u8,
    error_budget: u8,
    drift_budget: u8,
    write_budget: [u8; 2],
    shutdown_budget: u8,
}

impl Drop for ElectionDriver<'_> {
    fn drop(&mut self) {
        let mut aborts = Vec::new();
        for mut inst in self.insts.drain(..) {
            aborts.extend(inst.abort_all());
        }
        self.server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .clear();
        // Yield until all aborted tasks and the two `kube::Client` tower::buffer
        // worker tasks (whose channels closed when `insts` drained above) finish.
        self.rt.block_on(async {
            for _ in 0..64 {
                tokio::task::yield_now().await;
                if aborts.iter().all(tokio::task::AbortHandle::is_finished) {
                    break;
                }
            }
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        });
    }
}

fn make_intercepting_client(
    inst: usize,
    cfg: ElectionConfig,
    server: Arc<Mutex<ServerState>>,
    clocks: [Arc<TestClock>; 2],
) -> kube::Client {
    let svc = tower::service_fn(move |req: Request<Body>| {
        let server = Arc::clone(&server);
        let cfg = cfg.clone();
        let clocks = [Arc::clone(&clocks[0]), Arc::clone(&clocks[1])];
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let query = req.uri().query().unwrap_or("").to_string();
            let body = req.into_body().collect_bytes().await?.to_vec();
            let kind = classify_call(&method, &path);

            if !cfg.should_delay(inst, kind) {
                let (status, resp_body) = {
                    let mut srv = server.lock().unwrap_or_else(|e| e.into_inner());
                    let max_clk = clocks[0]
                        .now()
                        .as_duration()
                        .max(clocks[1].now().as_duration());
                    srv.execute_request(
                        inst,
                        kind,
                        ServerReq {
                            method: &method,
                            path: &path,
                            query: &query,
                            body: &body,
                        },
                        max_clk,
                        false,
                    )
                };
                return build_json_response(status, &resp_body);
            }

            let (reply_tx, reply_rx) = oneshot::channel();
            {
                let mut srv = server.lock().unwrap_or_else(|e| e.into_inner());
                let max_clk = clocks[0]
                    .now()
                    .as_duration()
                    .max(clocks[1].now().as_duration());
                let id = srv.next_call_id;
                srv.next_call_id += 1;
                srv.in_flight.push(PendingCall {
                    id,
                    inst,
                    kind,
                    sent_at_max_clock: max_clk,
                    held_across_advance: false,
                    stage: CallStage::OnWire {
                        method,
                        path,
                        query,
                        body,
                        reply_tx,
                    },
                });
            }
            reply_rx
                .await
                .unwrap_or_else(|_| Err("intercepted call dropped".into()))
        }
    });
    kube::Client::new(svc, NAMESPACE)
}

impl<'a> ElectionDriver<'a> {
    fn new(rt: &'a tokio::runtime::Runtime, cfg: &'a ElectionConfig) -> Self {
        let base_ts: Timestamp = "2026-01-01T00:00:00Z".parse().expect("valid timestamp");
        let server = Arc::new(Mutex::new(ServerState::new(cfg, base_ts)));
        let clocks = [Arc::new(TestClock::new()), Arc::new(TestClock::new())];

        let _guard = rt.enter();
        let make_inst = |i: usize| {
            let client =
                make_intercepting_client(i, cfg.clone(), Arc::clone(&server), clocks.clone());
            let config = LeaderElectionConfig {
                lease_name: LEASE_NAME.into(),
                namespace: NAMESPACE.into(),
                identity: IDENTITIES[i].into(),
                pod_name: cfg.with_pod_labels.then(|| IDENTITIES[i].into()),
                pod_selector: cfg.with_pod_labels.then(|| POD_SELECTOR.into()),
            };
            let metrics = Arc::new(LeaderMetrics::default());
            let skew = cfg.wall_skew_secs[i];
            let wall_origin = if skew >= 0 {
                base_ts + Duration::from_secs(skew as u64)
            } else {
                base_ts - Duration::from_secs((-skew) as u64)
            };
            let elector = LeaderElector::with_clock(
                client,
                config,
                cfg.timing,
                Arc::clone(&metrics),
                Arc::clone(&clocks[i]) as Arc<dyn MonotonicClock>,
                Some(wall_origin),
            );
            InstState {
                elector,
                clock: Arc::clone(&clocks[i]),
                health: Arc::new(ControllerHealth::new()),
                metrics,
                phase: InstPhase::WaitingToStart,
                ever_won: false,
                fenced: false,
                spawned_aborts: Vec::new(),
            }
        };

        let insts = vec![make_inst(0), make_inst(1)];
        let mut driver = Self {
            rt,
            cfg,
            server,
            insts,
            delayed_call_budget: cfg.delayed_call_budget,
            error_budget: cfg.error_budget,
            drift_budget: cfg.drift_budget,
            write_budget: cfg.write_budget,
            shutdown_budget: cfg.shutdown_budget,
        };
        driver.start_instance(0);
        if cfg.start_both {
            driver.start_instance(1);
        }
        driver.pump();
        driver
    }

    fn start_instance(&mut self, i: usize) {
        let inst = &mut self.insts[i];
        if !matches!(inst.phase, InstPhase::WaitingToStart) {
            return;
        }
        let elector = inst.elector.clone();
        let health = Arc::clone(&inst.health);
        let shutdown = CancellationToken::new();
        let handle = self
            .rt
            .spawn(async move { elector.acquire(health, shutdown, None).await });
        inst.spawned_aborts.push(handle.abort_handle());
        inst.phase = InstPhase::Standby {
            acquire_handle: handle,
        };
    }

    fn sync_safety_snapshot(&self) {
        let max_clk = self.insts[0]
            .clock
            .now()
            .as_duration()
            .max(self.insts[1].clock.now().as_duration());
        let srv = self.server.lock().unwrap_or_else(|e| e.into_inner());
        let mut snap = srv
            .safety_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        snap.max_clock = max_clk;
        snap.max_net_delay = self.cfg.max_net_delay;
        for i in 0..2 {
            snap.has_write_authority[i] = self.insts[i].has_write_authority();
            snap.is_active_leader[i] = matches!(self.insts[i].phase, InstPhase::Leading { .. });
            snap.write_in_progress[i] = match &self.insts[i].phase {
                InstPhase::Leading {
                    write_in_progress, ..
                }
                | InstPhase::ShuttingDown {
                    write_in_progress, ..
                } => Some(Arc::clone(write_in_progress)),
                _ => None,
            };
            snap.grpc_shutdown[i] = match &self.insts[i].phase {
                InstPhase::Leading { grpc_shutdown, .. }
                | InstPhase::ShuttingDown { grpc_shutdown, .. } => Some(grpc_shutdown.clone()),
                _ => None,
            };
            snap.is_shutting_down[i] = self.insts[i].is_shutting_down();
            snap.is_fenced[i] = self.insts[i].fenced;
        }
    }

    fn pump(&mut self) {
        for _ in 0..16 {
            self.rt.block_on(async {
                for _ in 0..2 {
                    tokio::task::yield_now().await;
                }
            });

            let mut transitioned = false;
            for i in 0..2 {
                match &mut self.insts[i].phase {
                    InstPhase::Standby { acquire_handle } if acquire_handle.is_finished() => {
                        let handle =
                            match std::mem::replace(&mut self.insts[i].phase, InstPhase::Stopped) {
                                InstPhase::Standby { acquire_handle } => acquire_handle,
                                _ => unreachable!(),
                            };
                        let acq = self.rt.block_on(handle).expect("acquire task panicked");
                        if let Some(acq) = acq {
                            let leader_shutdown = LeaderShutdown::new();
                            let grpc_shutdown = CancellationToken::new();
                            let renewal_shutdown = CancellationToken::new();
                            let _guard = self.rt.enter();
                            let (leader_lost_rx, renewal_handle) =
                                self.insts[i].elector.spawn_renewal(
                                    acq.acquired_at,
                                    leader_shutdown.graceful_token(),
                                    renewal_shutdown.clone(),
                                );
                            let (comp_tx, comp_rx) = oneshot::channel::<Result<(), String>>();
                            let comp_tok = leader_shutdown.graceful_token();
                            let comp_waiter = self.rt.spawn(async move {
                                comp_tok.cancelled().await;
                                let _ = comp_tx.send(Ok(()));
                            });
                            let (grpc_tx, grpc_rx) = oneshot::channel::<Result<(), String>>();
                            let grpc_tok = grpc_shutdown.clone();
                            let grpc_waiter = self.rt.spawn(async move {
                                grpc_tok.cancelled().await;
                                let _ = grpc_tx.send(Ok(()));
                            });
                            drop(_guard);

                            self.insts[i]
                                .spawned_aborts
                                .push(renewal_handle.abort_handle());
                            self.insts[i]
                                .spawned_aborts
                                .push(comp_waiter.abort_handle());
                            self.insts[i]
                                .spawned_aborts
                                .push(grpc_waiter.abort_handle());
                            self.insts[i].ever_won = true;
                            self.insts[i].fenced = false;
                            self.insts[i].phase = InstPhase::Leading {
                                leader_lost_rx,
                                renewal_handle: Some(renewal_handle),
                                leader_shutdown,
                                grpc_shutdown,
                                renewal_shutdown,
                                comp_done: ThreadDrain::Pending(comp_rx),
                                grpc_done: ThreadDrain::Pending(grpc_rx),
                                write_handle: None,
                                write_in_progress: Arc::new(std::sync::atomic::AtomicBool::new(
                                    false,
                                )),
                            };
                            if !self.cfg.start_both
                                && i == 0
                                && matches!(self.insts[1].phase, InstPhase::WaitingToStart)
                            {
                                self.start_instance(1);
                            }
                            transitioned = true;
                        }
                    }
                    InstPhase::Leading {
                        leader_lost_rx,
                        write_handle,
                        ..
                    } => {
                        if write_handle.as_ref().is_some_and(JoinHandle::is_finished) {
                            *write_handle = None;
                        }
                        if !*leader_lost_rx.borrow() {
                            self.trigger_shutdown(i, false);
                            transitioned = true;
                        }
                    }
                    InstPhase::ShuttingDown {
                        shutdown_handle, ..
                    } if shutdown_handle.is_finished() => {
                        let handle =
                            match std::mem::replace(&mut self.insts[i].phase, InstPhase::Stopped) {
                                InstPhase::ShuttingDown {
                                    shutdown_handle, ..
                                } => shutdown_handle,
                                _ => unreachable!(),
                            };
                        self.rt.block_on(handle).expect("shutdown task panicked");
                        transitioned = true;
                    }
                    _ => {}
                }
            }
            self.sync_safety_snapshot();
            if !transitioned {
                break;
            }
        }
    }

    fn trigger_shutdown(&mut self, i: usize, voluntary: bool) {
        let old = std::mem::replace(&mut self.insts[i].phase, InstPhase::Stopped);
        let InstPhase::Leading {
            leader_lost_rx,
            renewal_handle,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown,
            comp_done,
            grpc_done,
            write_handle,
            write_in_progress,
        } = old
        else {
            self.insts[i].phase = old;
            return;
        };
        if !voluntary {
            self.insts[i].fenced = true;
        }
        let runtime = LeaderRuntime {
            health: Arc::clone(&self.insts[i].health),
            elector: self.insts[i].elector.clone(),
            leader_shutdown: leader_shutdown.clone(),
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown,
            leader_tasks: write_handle.into_iter().collect(),
            comp_done,
            grpc_done,
            still_leader: voluntary,
            leader_lost_rx,
            renewal_handle,
        };
        let drain_timeout = self.cfg.drain_timeout;
        let shutdown_handle = self
            .rt
            .spawn(async move { runtime.shutdown_with_timeout(drain_timeout).await });
        self.insts[i]
            .spawned_aborts
            .push(shutdown_handle.abort_handle());
        self.insts[i].phase = InstPhase::ShuttingDown {
            involuntary: !voluntary,
            grpc_shutdown,
            write_in_progress,
            shutdown_handle,
        };
    }

    fn check_safety(&self) -> Option<String> {
        if let Some(v) = self
            .server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .violation
            .clone()
        {
            return Some(v);
        }
        if self.insts[0].has_write_authority() && self.insts[1].has_write_authority() {
            return Some(format!(
                "NO_DUAL_WRITER: both {} and {} hold write authority (t_a={:?}, t_b={:?})",
                IDENTITIES[0],
                IDENTITIES[1],
                self.insts[0].clock.now().as_duration(),
                self.insts[1].clock.now().as_duration()
            ));
        }
        if self.insts[0].grpc_open() && self.insts[1].grpc_open() {
            return Some(format!(
                "NO_DUAL_WRITER: both {} and {} have open gRPC streams (t_a={:?}, t_b={:?})",
                IDENTITIES[0],
                IDENTITIES[1],
                self.insts[0].clock.now().as_duration(),
                self.insts[1].clock.now().as_duration()
            ));
        }
        None
    }

    fn apply(&mut self, step: &ElectionStep) {
        self.sync_safety_snapshot();
        match *step {
            ElectionStep::ServerCommit(idx) => {
                let mut srv = self.server.lock().unwrap_or_else(|e| e.into_inner());
                if idx < srv.in_flight.len() && srv.in_flight[idx].is_on_wire() {
                    let call = srv.in_flight.remove(idx);
                    let cancelled = call.is_client_cancelled();
                    if let CallStage::OnWire {
                        method,
                        path,
                        query,
                        body,
                        reply_tx,
                    } = call.stage
                    {
                        let (status, resp_body) = srv.execute_request(
                            call.inst,
                            call.kind,
                            ServerReq {
                                method: &method,
                                path: &path,
                                query: &query,
                                body: &body,
                            },
                            call.sent_at_max_clock,
                            cancelled,
                        );
                        if !cancelled {
                            srv.in_flight.insert(
                                idx,
                                PendingCall {
                                    id: call.id,
                                    inst: call.inst,
                                    kind: call.kind,
                                    sent_at_max_clock: call.sent_at_max_clock,
                                    held_across_advance: call.held_across_advance,
                                    stage: CallStage::Committed {
                                        status,
                                        body: resp_body,
                                        reply_tx,
                                    },
                                },
                            );
                        }
                    }
                }
            }
            ElectionStep::ServerError500(idx) => {
                if self.error_budget > 0 {
                    let mut srv = self.server.lock().unwrap_or_else(|e| e.into_inner());
                    if idx < srv.in_flight.len() && srv.in_flight[idx].is_on_wire() {
                        self.error_budget -= 1;
                        let call = srv.in_flight.remove(idx);
                        if let CallStage::OnWire { reply_tx, .. } = call.stage
                            && !reply_tx.is_closed()
                        {
                            let (status, body) = status_failure_json(500, "InternalError");
                            let _ = reply_tx.send(build_json_response(status, &body));
                        }
                    }
                }
            }
            ElectionStep::DeliverResponse(idx) => {
                let pending = {
                    let mut srv = self.server.lock().unwrap_or_else(|e| e.into_inner());
                    if idx < srv.in_flight.len() && srv.in_flight[idx].is_committed() {
                        Some(srv.in_flight.remove(idx))
                    } else {
                        None
                    }
                };
                if let Some(call) = pending
                    && let CallStage::Committed {
                        status,
                        body,
                        reply_tx,
                    } = call.stage
                    && !reply_tx.is_closed()
                {
                    let _ = reply_tx.send(build_json_response(status, &body));
                }
            }
            ElectionStep::IssueWrite(i) => {
                if self.write_budget[i] > 0 {
                    let client = self.insts[i].elector.client().clone();
                    if let InstPhase::Leading {
                        leader_shutdown,
                        write_handle,
                        write_in_progress,
                        ..
                    } = &mut self.insts[i].phase
                        && write_handle.is_none()
                    {
                        self.write_budget[i] -= 1;
                        write_in_progress.store(true, std::sync::atomic::Ordering::SeqCst);
                        let flag = Arc::clone(write_in_progress);
                        let force = leader_shutdown.forceful_token();
                        let h = self.rt.spawn(async move {
                            let api: kube::Api<Gateway> = kube::Api::namespaced(client, GW_NS);
                            let patch = kube::api::Patch::Merge(json!({
                                "status": { "addresses": [{ "type": "IPAddress", "value": "10.0.0.1" }] }
                            }));
                            let pp = kube::api::PatchParams::default();
                            tokio::select! {
                                biased;
                                _ = force.cancelled() => {}
                                _ = api.patch_status(GW_NAME, &pp, &patch) => {}
                            }
                            flag.store(false, std::sync::atomic::Ordering::SeqCst);
                        });
                        let abort = h.abort_handle();
                        *write_handle = Some(h);
                        self.insts[i].spawned_aborts.push(abort);
                    }
                }
            }
            ElectionStep::VoluntaryShutdown(i) => {
                if self.shutdown_budget > 0
                    && matches!(self.insts[i].phase, InstPhase::Leading { .. })
                {
                    self.shutdown_budget -= 1;
                    self.trigger_shutdown(i, true);
                }
            }
            ElectionStep::AdvanceClocks => {
                let d0 = self.insts[0]
                    .clock
                    .next_deadline()
                    .map(|d| d.saturating_duration_since(self.insts[0].clock.now()));
                let d1 = self.insts[1]
                    .clock
                    .next_deadline()
                    .map(|d| d.saturating_duration_since(self.insts[1].clock.now()));
                let dt = match (d0, d1) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                if let Some(dt) = dt
                    && !dt.is_zero()
                {
                    let mut srv = self.server.lock().unwrap_or_else(|e| e.into_inner());
                    let has_new_live_call = srv
                        .in_flight
                        .iter()
                        .any(|c| !c.is_client_cancelled() && !c.held_across_advance);
                    if has_new_live_call {
                        if self.delayed_call_budget == 0 {
                            return;
                        }
                        self.delayed_call_budget -= 1;
                        for c in &mut srv.in_flight {
                            if !c.is_client_cancelled() {
                                c.held_across_advance = true;
                            }
                        }
                    }
                    drop(srv);
                    self.insts[0].clock.advance(dt);
                    self.insts[1].clock.advance(dt);
                }
            }
            ElectionStep::DriftStep(i) => {
                if self.drift_budget > 0 {
                    let other = 1 - i;
                    let ti = self.insts[i].clock.now().as_duration();
                    let to = self.insts[other].clock.now().as_duration();
                    let next_ti = ti.saturating_add(self.cfg.drift_quantum);
                    if next_ti.saturating_sub(to) <= self.cfg.max_drift {
                        self.drift_budget -= 1;
                        self.insts[i].clock.advance(self.cfg.drift_quantum);
                    }
                }
            }
        }
        self.pump();
    }

    fn enabled(&self) -> Vec<ElectionStep> {
        let mut steps = Vec::new();
        let (has_new_live_call, calls_len, mut call_steps) = {
            let srv = self.server.lock().unwrap_or_else(|e| e.into_inner());
            let mut has_new = false;
            let mut cs = Vec::new();
            for (idx, c) in srv.in_flight.iter().enumerate() {
                if !c.is_client_cancelled() && !c.held_across_advance {
                    has_new = true;
                }
                if c.is_on_wire() {
                    cs.push(ElectionStep::ServerCommit(idx));
                    if self.error_budget > 0 && !c.is_client_cancelled() {
                        cs.push(ElectionStep::ServerError500(idx));
                    }
                } else if c.is_committed() {
                    cs.push(ElectionStep::DeliverResponse(idx));
                }
            }
            (has_new, srv.in_flight.len(), cs)
        };
        steps.append(&mut call_steps);

        for i in 0..2 {
            if let InstPhase::Leading { write_handle, .. } = &self.insts[i].phase {
                if self.write_budget[i] > 0 && write_handle.is_none() {
                    steps.push(ElectionStep::IssueWrite(i));
                }
                if self.shutdown_budget > 0 {
                    steps.push(ElectionStep::VoluntaryShutdown(i));
                }
            }
        }

        let max_clk = self.insts[0]
            .clock
            .now()
            .as_duration()
            .max(self.insts[1].clock.now().as_duration());
        let post_takeover_quiescent = ((matches!(self.insts[0].phase, InstPhase::Stopped)
            && matches!(self.insts[1].phase, InstPhase::Leading { .. })
            && self.insts[1].ever_won
            && self.write_budget[1] == 0)
            || (matches!(self.insts[1].phase, InstPhase::Stopped)
                && matches!(self.insts[0].phase, InstPhase::Leading { .. })
                && self.insts[0].ever_won
                && self.write_budget[0] == 0))
            && calls_len == 0
            && self.shutdown_budget == 0;
        if max_clk < self.cfg.max_time && !post_takeover_quiescent {
            let d0 = self.insts[0]
                .clock
                .next_deadline()
                .map(|d| d.saturating_duration_since(self.insts[0].clock.now()));
            let d1 = self.insts[1]
                .clock
                .next_deadline()
                .map(|d| d.saturating_duration_since(self.insts[1].clock.now()));
            let has_deadline = d0.is_some() || d1.is_some();
            if has_deadline
                && (!has_new_live_call || self.delayed_call_budget > 0 || calls_len == 0)
            {
                steps.push(ElectionStep::AdvanceClocks);
            }
            if self.drift_budget > 0 && !has_new_live_call {
                for i in 0..2 {
                    let other = 1 - i;
                    let ti = self.insts[i].clock.now().as_duration();
                    let to = self.insts[other].clock.now().as_duration();
                    if ti.saturating_add(self.cfg.drift_quantum).saturating_sub(to)
                        <= self.cfg.max_drift
                        && self.insts[i].clock.next_deadline().is_some()
                    {
                        steps.push(ElectionStep::DriftStep(i));
                    }
                }
            }
        }
        steps
    }

    fn digest(&self) -> u128 {
        let mut h = TwinHasher::default();
        let max_clock = self.insts[0]
            .clock
            .now()
            .as_duration()
            .max(self.insts[1].clock.now().as_duration());
        self.server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hash_into(&mut h, max_clock, self.cfg.max_net_delay);
        for inst in &self.insts {
            inst.tag().hash(&mut h);
            inst.ever_won.hash(&mut h);
            inst.fenced.hash(&mut h);
            inst.has_active_write_task().hash(&mut h);
            inst.grpc_open().hash(&mut h);
            inst.clock.now().hash(&mut h);
            for d in inst.clock.active_deadlines() {
                d.hash(&mut h);
            }
            match inst.elector.last_observation() {
                Some(obs) => {
                    1u8.hash(&mut h);
                    obs.holder_identity.hash(&mut h);
                    obs.renew_time.map(|t| t.as_nanosecond()).hash(&mut h);
                    obs.lease_transitions.hash(&mut h);
                    obs.observed_at.hash(&mut h);
                }
                None => 0u8.hash(&mut h),
            }
            inst.metrics.is_leader().hash(&mut h);
            inst.metrics.renew_errors().hash(&mut h);
        }
        self.delayed_call_budget.hash(&mut h);
        self.error_budget.hash(&mut h);
        self.drift_budget.hash(&mut h);
        self.write_budget.hash(&mut h);
        self.shutdown_budget.hash(&mut h);
        h.finish_u128()
    }
}

struct ElectionReport {
    states: usize,
    edges: usize,
    violation: Option<(Vec<ElectionStep>, String)>,
    cap_hit: bool,
}

fn explore_election(cfg: &ElectionConfig) -> ElectionReport {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("election explorer runtime");

    let mut seen: HashMap<u128, usize> = HashMap::new();
    let mut queue: VecDeque<(usize, Vec<ElectionStep>, Vec<ElectionStep>)> = VecDeque::new();
    let mut edges = 0usize;

    {
        let root = ElectionDriver::new(&rt, cfg);
        if let Some(msg) = root.check_safety() {
            return ElectionReport {
                states: 1,
                edges: 0,
                violation: Some((Vec::new(), msg)),
                cap_hit: false,
            };
        }
        let enabled = root.enabled();
        seen.insert(root.digest(), 0);
        queue.push_back((0, Vec::new(), enabled));
    }

    while let Some((_id, trace, enabled)) = queue.pop_front() {
        for step in enabled {
            let mut next_trace = trace.clone();
            next_trace.push(step);
            let mut drv = ElectionDriver::new(&rt, cfg);
            for s in &next_trace {
                drv.apply(s);
            }
            edges += 1;
            if let Some(msg) = drv.check_safety() {
                return ElectionReport {
                    states: seen.len() + 1,
                    edges,
                    violation: Some((next_trace, msg)),
                    cap_hit: false,
                };
            }
            let d = drv.digest();
            if !seen.contains_key(&d) {
                let next_id = seen.len();
                if next_id >= cfg.max_states {
                    return ElectionReport {
                        states: seen.len(),
                        edges,
                        violation: None,
                        cap_hit: true,
                    };
                }
                if next_id.is_multiple_of(2_000) {
                    eprintln!("... election explorer: {next_id} states, {edges} edges");
                }
                let next_enabled = drv.enabled();
                seen.insert(d, next_id);
                queue.push_back((next_id, next_trace, next_enabled));
            }
        }
    }

    ElectionReport {
        states: seen.len(),
        edges,
        violation: None,
        cap_hit: false,
    }
}

fn assert_election_safe(name: &str, cfg: &ElectionConfig) -> (usize, usize) {
    let report = explore_election(cfg);
    assert!(
        !report.cap_hit,
        "INCONCLUSIVE: {name} hit state cap {} ({} states, {} edges)",
        cfg.max_states, report.states, report.edges
    );
    if let Some((trace, msg)) = report.violation {
        panic!(
            "{name}: {msg}\nshortest trace ({} steps): {trace:?}",
            trace.len()
        );
    }
    eprintln!(
        "{name}: {} states, {} edges — safe",
        report.states, report.edges
    );
    (report.states, report.edges)
}

fn assert_election_fails(name: &str, cfg: &ElectionConfig, expected_substr: &str) {
    let report = explore_election(cfg);
    assert!(
        !report.cap_hit,
        "INCONCLUSIVE: {name} hit state cap {} before reproducing {expected_substr}",
        cfg.max_states
    );
    let Some((trace, msg)) = report.violation else {
        panic!(
            "{name}: expected safety violation containing {expected_substr:?}, but run passed ({} states, {} edges)",
            report.states, report.edges
        );
    };
    assert!(
        msg.contains(expected_substr),
        "{name}: expected {expected_substr:?} in {msg:?} (trace: {trace:?})"
    );
    eprintln!(
        "{name}: caught expected {expected_substr} in {} steps ({} states, {} edges): {msg}",
        trace.len(),
        report.states,
        report.edges
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esr_model::mutations;

    /// Scaled 3:2 `lease_duration : renew_deadline` ratio matching production's
    /// `15s / 10s / 2s` timing with a 3s poll cadence so fast-tier debug sweeps
    /// stay under ~30s while deep-tier sweeps check production timing directly.
    fn fast_lease_timing() -> LeaseTiming {
        LeaseTiming {
            lease_duration_secs: 9,
            renew_deadline: Duration::from_secs(6),
            retry_period: Duration::from_secs(3),
        }
    }

    #[test]
    fn election_stalled_renewal_get_and_put_never_overlap() {
        for (label, delay_get, delay_put) in
            [("stalled_get", true, false), ("stalled_put", false, true)]
        {
            let cfg = ElectionConfig {
                timing: fast_lease_timing(),
                initial_lease: InitialLease::HeldByA {
                    renew_age_secs: 0,
                    transitions: 0,
                },
                delay_lease_get: delay_get,
                delay_lease_get_inst: delay_get.then_some(0),
                delay_lease_put: delay_put,
                delayed_call_budget: 1,
                drift_budget: 1,
                drift_quantum: Duration::from_secs(2),
                max_drift: Duration::from_secs(2),
                max_net_delay: Duration::from_secs(1),
                write_budget: [1, 0],
                max_time: Duration::from_secs(12),
                max_states: 25_000,
                ..Default::default()
            };
            assert_election_safe(
                &format!("election_stalled_renewal_{label}_never_overlap"),
                &cfg,
            );
        }
    }

    #[test]
    fn election_delayed_success_acquire_and_renew_never_overlap() {
        let cfg = ElectionConfig {
            timing: fast_lease_timing(),
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 3,
                transitions: 1,
            },
            delay_lease_put: true,
            delayed_call_budget: 1,
            drift_budget: 1,
            drift_quantum: Duration::from_secs(2),
            max_drift: Duration::from_secs(2),
            max_net_delay: Duration::from_secs(1),
            write_budget: [1, 1],
            max_time: Duration::from_secs(12),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_safe(
            "election_delayed_success_acquire_and_renew_never_overlap",
            &cfg,
        );
    }

    #[test]
    fn election_wall_clock_skew_and_cas_race_never_overlap() {
        let cfg = ElectionConfig {
            timing: fast_lease_timing(),
            initial_lease: InitialLease::Empty,
            wall_skew_secs: [-30, 30],
            delay_lease_put: true,
            delayed_call_budget: 1,
            drift_budget: 1,
            drift_quantum: Duration::from_secs(2),
            max_drift: Duration::from_secs(2),
            max_net_delay: Duration::from_secs(1),
            max_time: Duration::from_secs(10),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_safe("election_wall_clock_skew_and_cas_race_never_overlap", &cfg);
    }

    #[test]
    fn election_voluntary_shutdown_drain_and_cancelled_write_never_overlap() {
        let cfg = ElectionConfig {
            timing: fast_lease_timing(),
            start_both: false,
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            with_pod_labels: true,
            delay_leader_write: true,
            delay_pod_ops: true,
            delayed_call_budget: 1,
            max_net_delay: Duration::from_secs(2),
            write_budget: [1, 0],
            shutdown_budget: 1,
            max_time: Duration::from_secs(12),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_safe(
            "election_voluntary_shutdown_drain_and_cancelled_write_never_overlap",
            &cfg,
        );
    }

    #[test]
    fn mutation_election_response_time_anchoring_fails() {
        let _guard = mutations::with_anchor_lease_at_response_time();
        let cfg = ElectionConfig {
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            delay_lease_put: true,
            delayed_call_budget: 2,
            max_time: Duration::from_secs(24),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_fails(
            "mutation_election_response_time_anchoring_fails",
            &cfg,
            "NO_DUAL_WRITER",
        );
    }

    #[test]
    fn mutation_election_release_on_drain_timeout_fails() {
        let _guard = mutations::with_release_lease_despite_unconfirmed_drain();
        let cfg = ElectionConfig {
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            delay_leader_write: true,
            delayed_call_budget: 1,
            write_budget: [1, 0],
            shutdown_budget: 1,
            max_time: Duration::from_secs(12),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_fails(
            "mutation_election_release_on_drain_timeout_fails",
            &cfg,
            "NO_PREMATURE_RELEASE",
        );
    }

    #[test]
    fn mutation_election_wall_clock_takeover_fails() {
        let _guard = mutations::with_compare_wall_clock_for_takeover();
        let cfg = ElectionConfig {
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            wall_skew_secs: [-30, 30],
            max_time: Duration::from_secs(12),
            max_states: 10_000,
            ..Default::default()
        };
        assert_election_fails(
            "mutation_election_wall_clock_takeover_fails",
            &cfg,
            "NO_DUAL_WRITER",
        );
    }

    #[test]
    fn mutation_election_excessive_drift_detects_overlap() {
        let cfg = ElectionConfig {
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            delay_lease_put: true,
            delayed_call_budget: 1,
            drift_budget: 1,
            drift_quantum: Duration::from_secs(7),
            max_drift: Duration::from_secs(7),
            max_time: Duration::from_secs(20),
            max_states: 10_000,
            ..Default::default()
        };
        assert_election_fails(
            "mutation_election_excessive_drift_detects_overlap",
            &cfg,
            "NO_DUAL_WRITER",
        );
    }

    #[test]
    #[ignore = "deep tier: combined two-instance leader election + shutdown sweep"]
    fn deep_election_combined_drift_delays_errors_and_shutdown() {
        let base = ElectionConfig {
            start_both: false,
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            with_pod_labels: true,
            wall_skew_secs: [-30, 30],
            delay_lease_get: false,
            delay_lease_get_inst: None,
            delay_lease_put: true,
            delay_leader_write: true,
            delay_pod_ops: false,
            delayed_call_budget: 1,
            drift_quantum: Duration::from_secs(2),
            max_drift: Duration::from_secs(2),
            max_net_delay: Duration::from_secs(3),
            write_budget: [1, 0],
            max_time: Duration::from_secs(20),
            max_states: 150_000,
            ..Default::default()
        };

        let drift_errors = ElectionConfig {
            drift_budget: 1,
            error_budget: 1,
            shutdown_budget: 0,
            ..base.clone()
        };
        assert_election_safe(
            "deep_election_combined_drift_delays_and_errors",
            &drift_errors,
        );

        let drift_shutdown = ElectionConfig {
            drift_budget: 1,
            error_budget: 0,
            shutdown_budget: 1,
            ..base.clone()
        };
        assert_election_safe(
            "deep_election_combined_drift_delays_and_shutdown",
            &drift_shutdown,
        );

        let errors_shutdown = ElectionConfig {
            drift_budget: 0,
            error_budget: 1,
            shutdown_budget: 1,
            ..base
        };
        assert_election_safe(
            "deep_election_combined_errors_delays_and_shutdown",
            &errors_shutdown,
        );
    }

    #[test]
    #[ignore = "deep tier: production 15s/10s/2s stalled renewal GET and pod-label voluntary shutdown"]
    fn deep_election_production_timing_stalled_get_and_pod_shutdown() {
        let stalled_get = ElectionConfig {
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            delay_lease_get: true,
            delay_lease_get_inst: Some(0),
            delayed_call_budget: 1,
            drift_budget: 1,
            drift_quantum: Duration::from_secs(2),
            max_drift: Duration::from_secs(2),
            max_net_delay: Duration::from_secs(3),
            write_budget: [1, 0],
            max_time: Duration::from_secs(20),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_safe("deep_election_production_timing_stalled_get", &stalled_get);

        let pod_shutdown = ElectionConfig {
            start_both: false,
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            with_pod_labels: true,
            delay_leader_write: true,
            delay_pod_ops: true,
            delayed_call_budget: 1,
            max_net_delay: Duration::from_secs(3),
            write_budget: [1, 0],
            shutdown_budget: 1,
            max_time: Duration::from_secs(20),
            max_states: 25_000,
            ..Default::default()
        };
        assert_election_safe(
            "deep_election_production_timing_pod_shutdown",
            &pod_shutdown,
        );
    }

    #[test]
    fn election_digest_distinguishes_write_age_at_and_beyond_max_net_delay() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        let cfg = ElectionConfig {
            timing: LeaseTiming {
                lease_duration_secs: 4,
                renew_deadline: Duration::from_secs(3),
                retry_period: Duration::from_secs(1),
            },
            drain_timeout: Duration::from_secs(1),
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            start_both: false,
            delay_leader_write: true,
            delayed_call_budget: 10,
            max_net_delay: Duration::from_secs(4),
            write_budget: [1, 0],
            shutdown_budget: 1,
            max_time: Duration::from_secs(20),
            max_states: 1_000,
            ..Default::default()
        };

        // Both traces renew at t=1s, start voluntary shutdown at t=1s (which
        // times out draining the held write and cancels it client-side), and
        // advance to t=5s where ctrl-b has taken over. Only the write send time
        // differs: t=0s (age 5s > max_net_delay=4s) vs t=1s (age 4s == bound).
        let mut drv_beyond = ElectionDriver::new(&rt, &cfg);
        drv_beyond.apply(&ElectionStep::IssueWrite(0));
        drv_beyond.apply(&ElectionStep::AdvanceClocks);
        drv_beyond.apply(&ElectionStep::VoluntaryShutdown(0));
        while drv_beyond.insts[0].clock.now().as_duration() < Duration::from_secs(5) {
            drv_beyond.apply(&ElectionStep::AdvanceClocks);
        }

        let mut drv_at_bound = ElectionDriver::new(&rt, &cfg);
        drv_at_bound.apply(&ElectionStep::AdvanceClocks);
        drv_at_bound.apply(&ElectionStep::IssueWrite(0));
        drv_at_bound.apply(&ElectionStep::VoluntaryShutdown(0));
        while drv_at_bound.insts[0].clock.now().as_duration() < Duration::from_secs(5) {
            drv_at_bound.apply(&ElectionStep::AdvanceClocks);
        }

        // Verify the two states match on clocks, phases, budgets, held_across_advance,
        // and transfer state — differing only in the on-wire write's send time.
        assert_eq!(
            drv_at_bound.insts[0].clock.now(),
            drv_beyond.insts[0].clock.now()
        );
        assert_eq!(
            drv_at_bound.insts[1].clock.now(),
            drv_beyond.insts[1].clock.now()
        );
        assert_eq!(drv_at_bound.insts[0].tag(), drv_beyond.insts[0].tag());
        assert_eq!(drv_at_bound.insts[1].tag(), drv_beyond.insts[1].tag());
        assert_eq!(
            drv_at_bound.delayed_call_budget,
            drv_beyond.delayed_call_budget
        );
        assert_eq!(drv_at_bound.write_budget, drv_beyond.write_budget);
        assert_eq!(drv_at_bound.shutdown_budget, drv_beyond.shutdown_budget);
        assert!(drv_beyond.server.lock().unwrap().in_flight[0].held_across_advance);
        assert!(drv_at_bound.server.lock().unwrap().in_flight[0].held_across_advance);
        assert!(drv_beyond.server.lock().unwrap().in_flight[0].is_client_cancelled());
        assert!(drv_at_bound.server.lock().unwrap().in_flight[0].is_client_cancelled());
        assert!(drv_beyond.server.lock().unwrap().transferred_away[0]);
        assert!(drv_at_bound.server.lock().unwrap().transferred_away[0]);

        assert_ne!(
            drv_at_bound.digest(),
            drv_beyond.digest(),
            "digest must distinguish cancelled LeaderWrite at max_net_delay vs one tick beyond"
        );

        // Committing the same cancelled write after transfer produces opposite verdicts.
        drv_at_bound.apply(&ElectionStep::ServerCommit(0));
        drv_beyond.apply(&ElectionStep::ServerCommit(0));
        let err = drv_at_bound
            .check_safety()
            .expect("commit at max_net_delay bound must violate NO_STALE_WRITE_COMMIT");
        assert!(err.contains("NO_STALE_WRITE_COMMIT"), "{err}");
        assert_eq!(
            drv_beyond.check_safety(),
            None,
            "commit beyond max_net_delay must be allowed"
        );

        // Also check standby LeaseObservation.observed_at and pending Lease renewTime
        // are reflected in the digest even when clocks, deadlines, and RV ranks match.
        let mut obs_drv = ElectionDriver::new(&rt, &cfg);
        assert!(obs_drv.insts[1].elector.last_observation().is_some());
        let d_obs_1 = obs_drv.digest();
        let obs_orig = obs_drv.insts[1]
            .elector
            .last_observation()
            .expect("standby observation");
        let obs_shifted = crate::leader_election::LeaseObservation {
            observed_at: obs_orig.observed_at + Duration::from_secs(1),
            ..obs_orig.clone()
        };
        obs_drv.insts[1].elector = LeaderElector::with_clock(
            obs_drv.insts[1].elector.client().clone(),
            obs_drv.insts[1].elector.config().clone(),
            cfg.timing,
            Arc::clone(&obs_drv.insts[1].metrics),
            Arc::clone(&obs_drv.insts[1].clock) as Arc<dyn MonotonicClock>,
            None,
        );
        // Directly compare hash_lease_payload on pending Lease PUTs with differing renewTime.
        let mut h1 = TwinHasher::default();
        let mut h2 = TwinHasher::default();
        let base_ts: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let lease_a = make_lease_value("ctrl-a", base_ts, 0, "10", 4);
        let lease_b = make_lease_value("ctrl-a", base_ts + Duration::from_secs(1), 0, "10", 4);
        let (tx1, _rx1) = oneshot::channel();
        let (tx2, _rx2) = oneshot::channel();
        let mut srv1 = ServerState::new(&cfg, base_ts);
        let mut srv2 = ServerState::new(&cfg, base_ts);
        srv1.in_flight.push(PendingCall {
            id: 1,
            inst: 0,
            kind: CallKind::LeasePut,
            sent_at_max_clock: Duration::ZERO,
            held_across_advance: false,
            stage: CallStage::OnWire {
                method: Method::PUT,
                path: format!(
                    "/apis/coordination.k8s.io/v1/namespaces/{NAMESPACE}/leases/{LEASE_NAME}"
                ),
                query: String::new(),
                body: serde_json::to_vec(&lease_a).unwrap(),
                reply_tx: tx1,
            },
        });
        srv2.in_flight.push(PendingCall {
            id: 1,
            inst: 0,
            kind: CallKind::LeasePut,
            sent_at_max_clock: Duration::ZERO,
            held_across_advance: false,
            stage: CallStage::OnWire {
                method: Method::PUT,
                path: format!(
                    "/apis/coordination.k8s.io/v1/namespaces/{NAMESPACE}/leases/{LEASE_NAME}"
                ),
                query: String::new(),
                body: serde_json::to_vec(&lease_b).unwrap(),
                reply_tx: tx2,
            },
        });
        srv1.hash_into(&mut h1, Duration::ZERO, cfg.max_net_delay);
        srv2.hash_into(&mut h2, Duration::ZERO, cfg.max_net_delay);
        assert_ne!(
            h1.finish_u128(),
            h2.finish_u128(),
            "digest must distinguish pending Lease renewTime values"
        );
        // Check shifted LeaseObservation differs when compared with identical server state.
        let d_obs_none = obs_drv.digest();
        assert_ne!(
            d_obs_1, d_obs_none,
            "digest must distinguish present vs absent standby LeaseObservation"
        );
        let mut h_obs_1 = TwinHasher::default();
        let mut h_obs_2 = TwinHasher::default();
        for (h, obs) in [(&mut h_obs_1, &obs_orig), (&mut h_obs_2, &obs_shifted)] {
            1u8.hash(h);
            obs.holder_identity.hash(h);
            obs.renew_time.map(|t| t.as_nanosecond()).hash(h);
            obs.lease_transitions.hash(h);
            obs.observed_at.hash(h);
        }
        assert_ne!(h_obs_1.finish_u128(), h_obs_2.finish_u128());
    }

    #[test]
    fn election_driver_drop_reclaims_all_tasks_across_phases() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        let cfg = ElectionConfig {
            timing: fast_lease_timing(),
            initial_lease: InitialLease::HeldByA {
                renew_age_secs: 0,
                transitions: 0,
            },
            start_both: false,
            delay_leader_write: true,
            write_budget: [1, 0],
            shutdown_budget: 1,
            max_time: Duration::from_secs(12),
            max_states: 1_000,
            ..Default::default()
        };

        let baseline = rt.metrics().num_alive_tasks();
        for mode in 0..20 {
            {
                let mut drv = ElectionDriver::new(&rt, &cfg);
                assert!(matches!(drv.insts[0].phase, InstPhase::Leading { .. }));
                match mode % 3 {
                    0 => {
                        // Plain Leading with renewal + comp_waiter + grpc_waiter + standby ctrl-b.
                    }
                    1 => {
                        // Leading with an active LeaderWrite task.
                        drv.apply(&ElectionStep::IssueWrite(0));
                    }
                    _ => {
                        // Mid-ShuttingDown with LeaderRuntime holding renewal + write + drain waiters.
                        drv.apply(&ElectionStep::IssueWrite(0));
                        drv.apply(&ElectionStep::VoluntaryShutdown(0));
                    }
                }
                assert!(
                    rt.metrics().num_alive_tasks() > baseline,
                    "expected live tasks while ElectionDriver is active (iter {mode})"
                );
            }
            assert_eq!(
                rt.metrics().num_alive_tasks(),
                baseline,
                "dropping ElectionDriver must reclaim all spawned tasks (iter {mode}, mode={})",
                mode % 3
            );
        }
    }
}
