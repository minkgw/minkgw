use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, ListParams, Patch, PatchParams};
use tokio_util::sync::CancellationToken;

use crate::clock::{MonotonicClock, MonotonicInstant, TokioClock, timeout};
use crate::health::ControllerHealth;
use crate::status::{API_WRITE_TIMEOUT, api_code, api_write_timeout_error};
use crate::tls::{GrpcTlsPaths, preflight_grpc_tls};

mod installs;
mod lease_protocol;
pub use lease_protocol::{LeaseObservation, LeaseTiming};

async fn with_clock_write_timeout<T, F>(
    clock: &dyn MonotonicClock,
    what: &'static str,
    fut: F,
) -> Result<T, kube::Error>
where
    F: std::future::Future<Output = Result<T, kube::Error>>,
{
    match timeout(clock, API_WRITE_TIMEOUT, fut).await {
        Ok(res) => res,
        Err(_) => Err(api_write_timeout_error(what, API_WRITE_TIMEOUT)),
    }
}

const DEFAULT_LEASE_NAME: &str = "minkgw-controller";
pub const LEASE_DURATION_SECONDS: i32 = 15;
pub const RENEW_DEADLINE_SECS: u64 = 10;
pub const RETRY_PERIOD_SECS: u64 = 2;

pub const LEADER_LABEL_KEY: &str = "minkgw.dev/leader";
pub const FIELD_MANAGER: &str = "minkgw-leader-election";
pub const LABEL_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
pub const INVOLUNTARY_LABEL_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
pub const RELEASE_LEASE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
#[error("leader pod {namespace}/{pod} does not match selector '{selector}'")]
struct SelectorMismatchError {
    namespace: String,
    pod: String,
    selector: String,
}

/// Controller leader-election Prometheus metrics exposed on `:8082/metrics`.
#[derive(Default, Debug)]
pub struct LeaderMetrics {
    is_leader: AtomicBool,
    lease_transitions_total: AtomicU64,
    lease_renew_errors_total: AtomicU64,
    leader_label_sync_errors_total: AtomicU64,
    install_conflict: AtomicBool,
}

pub static LEADER_METRICS: LazyLock<Arc<LeaderMetrics>> =
    LazyLock::new(|| Arc::new(LeaderMetrics::default()));

impl LeaderMetrics {
    pub fn set_is_leader(&self, is_leader: bool) {
        let prev = self.is_leader.swap(is_leader, Ordering::AcqRel);
        if prev != is_leader {
            self.lease_transitions_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_renew_errors(&self) {
        self.lease_renew_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_label_sync_errors(&self) {
        self.leader_label_sync_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_install_conflict(&self, conflict: bool) {
        self.install_conflict.store(conflict, Ordering::Release);
    }

    pub fn install_conflict(&self) -> bool {
        self.install_conflict.load(Ordering::Acquire)
    }

    pub fn is_leader(&self) -> bool {
        self.is_leader.load(Ordering::Acquire)
    }

    pub fn lease_transitions(&self) -> u64 {
        self.lease_transitions_total.load(Ordering::Relaxed)
    }

    pub fn renew_errors(&self) -> u64 {
        self.lease_renew_errors_total.load(Ordering::Relaxed)
    }

    pub fn label_sync_errors(&self) -> u64 {
        self.leader_label_sync_errors_total.load(Ordering::Relaxed)
    }

    pub fn render(&self) -> String {
        let is_leader = u8::from(self.is_leader());
        let transitions = self.lease_transitions();
        let renew_errors = self.renew_errors();
        let label_errors = self.label_sync_errors();
        let install_conflict = u8::from(self.install_conflict());
        format!(
            "# TYPE minkgw_controller_is_leader gauge\n\
             minkgw_controller_is_leader {is_leader}\n\
             # TYPE minkgw_controller_lease_transitions_total counter\n\
             minkgw_controller_lease_transitions_total {transitions}\n\
             # TYPE minkgw_controller_lease_renew_errors_total counter\n\
             minkgw_controller_lease_renew_errors_total {renew_errors}\n\
             # TYPE minkgw_controller_leader_label_sync_errors_total counter\n\
             minkgw_controller_leader_label_sync_errors_total {label_errors}\n\
             # TYPE minkgw_controller_install_conflict gauge\n\
             minkgw_controller_install_conflict {install_conflict}\n"
        )
    }
}

/// Configuration for leader election.
#[derive(Clone)]
pub struct LeaderElectionConfig {
    pub lease_name: String,
    pub namespace: String,
    pub identity: String,
    pub pod_name: Option<String>,
    pub pod_selector: Option<String>,
}

fn resolve_identity(pod_name: Option<&str>, hostname: Option<&str>) -> String {
    let trimmed = |opt: Option<&str>| {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    trimmed(pod_name)
        .or_else(|| trimmed(hostname))
        .unwrap_or_else(|| {
            static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("minkgw-{}-{nanos}-{seq}", std::process::id())
        })
}

impl LeaderElectionConfig {
    /// Build config from environment variables with sensible defaults.
    ///
    /// - `LEASE_NAME` overrides the lease resource name (default: `minkgw-controller`)
    /// - `LEASE_NAMESPACE` overrides the namespace (default: read from service account token)
    /// - `POD_NAME` (falling back to `HOSTNAME`, then a unique per-process `minkgw-<pid>-...`
    ///   identifier) provides the Lease holder identity
    /// - `POD_NAME` provides the Kubernetes Pod name for leader pod label management
    /// - `CONTROLLER_POD_SELECTOR` provides the release-scoped label selector for sibling controller Pods
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let non_empty = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());

        let lease_name = non_empty("LEASE_NAME").unwrap_or_else(|| DEFAULT_LEASE_NAME.to_string());

        let namespace = non_empty("LEASE_NAMESPACE")
            .or_else(|| {
                std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "default".to_string());

        let pod_name = non_empty("POD_NAME");
        let pod_selector = non_empty("CONTROLLER_POD_SELECTOR");
        let identity = resolve_identity(pod_name.as_deref(), non_empty("HOSTNAME").as_deref());

        Ok(Self {
            lease_name,
            namespace,
            identity,
            pod_name,
            pod_selector,
        })
    }

    /// Pod name and release-scoped label selector required before reading or mutating
    /// controller Pod labels. Returns `None` if either is unset (e.g., local runs).
    pub fn leader_label_target(&self) -> Option<(&str, &str)> {
        let pod = self
            .pod_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let selector = self
            .pod_selector
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        Some((pod, selector))
    }
}

fn pod_matches_equality_selector(pod: &Pod, selector: &str) -> bool {
    let Some(labels) = pod.metadata.labels.as_ref() else {
        return false;
    };
    let mut terms = 0usize;
    for raw_term in selector.split(',') {
        let term = raw_term.trim();
        if term.is_empty() {
            continue;
        }
        let Some((k, v)) = term.split_once('=') else {
            return false;
        };
        let key = k.trim();
        let val = v
            .trim()
            .strip_prefix('=')
            .map_or_else(|| v.trim(), str::trim);
        if key.is_empty() || labels.get(key).map(String::as_str) != Some(val) {
            return false;
        }
        terms += 1;
    }
    terms > 0
}

async fn sync_leader_pod_label_inner(
    client: &kube::Client,
    config: &LeaderElectionConfig,
    clock: &dyn MonotonicClock,
) -> Result<(), kube::Error> {
    let Some((pod_name, pod_selector)) = config.leader_label_target() else {
        log::debug!(
            "leader election: POD_NAME or CONTROLLER_POD_SELECTOR unset, skipping leader pod label sync"
        );
        return Ok(());
    };

    let pods: Api<Pod> = Api::namespaced(client.clone(), &config.namespace);
    let mut self_pod =
        with_clock_write_timeout(clock, "get leader pod", pods.get(pod_name)).await?;
    if !pod_matches_equality_selector(&self_pod, pod_selector) {
        return Err(kube::Error::Service(Box::new(SelectorMismatchError {
            namespace: config.namespace.clone(),
            pod: pod_name.to_string(),
            selector: pod_selector.to_string(),
        })));
    }

    let pp = PatchParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };

    let selector = format!("{},{}=true", pod_selector, LEADER_LABEL_KEY);
    let labeled = with_clock_write_timeout(
        clock,
        "list stale leader pods",
        pods.list(&ListParams::default().labels(&selector)),
    )
    .await?;
    let mut first_stale_err: Option<kube::Error> = None;
    for pod in labeled.items {
        let Some(other_name) = pod.metadata.name.as_deref() else {
            continue;
        };
        if other_name == pod_name {
            continue;
        }
        let clear_patch = serde_json::json!({
            "metadata": {
                "labels": {
                    LEADER_LABEL_KEY: serde_json::Value::Null
                }
            }
        });
        match with_clock_write_timeout(
            clock,
            "clear stale leader pod label",
            pods.patch(other_name, &pp, &Patch::Strategic(&clear_patch)),
        )
        .await
        {
            Ok(_) => log::info!(
                "leader election: cleared stale {} label from pod {}/{}",
                LEADER_LABEL_KEY,
                config.namespace,
                other_name
            ),
            Err(e) if api_code(&e) == Some(404) => {}
            Err(e) => {
                log::warn!(
                    "leader election: failed to clear stale {} label from pod {}/{}: {}",
                    LEADER_LABEL_KEY,
                    config.namespace,
                    other_name,
                    e
                );
                if first_stale_err.is_none() {
                    first_stale_err = Some(e);
                }
            }
        }
    }

    if let Some(err) = first_stale_err {
        return Err(err);
    }

    for attempt in 0..2 {
        let mut metadata = serde_json::json!({
            "labels": {
                LEADER_LABEL_KEY: "true"
            }
        });
        if let Some(rv) = self_pod.metadata.resource_version.as_deref() {
            metadata["resourceVersion"] = serde_json::json!(rv);
        }
        let set_patch = serde_json::json!({ "metadata": metadata });
        match with_clock_write_timeout(
            clock,
            "set leader pod label",
            pods.patch(pod_name, &pp, &Patch::Strategic(&set_patch)),
        )
        .await
        {
            Ok(_) => {
                log::info!(
                    "leader election: set {}=true on pod {}/{}",
                    LEADER_LABEL_KEY,
                    config.namespace,
                    pod_name
                );
                return Ok(());
            }
            Err(e) if api_code(&e) == Some(409) && attempt == 0 => {
                log::debug!(
                    "leader election: conflict setting {} label on pod {}/{}; retrying once",
                    LEADER_LABEL_KEY,
                    config.namespace,
                    pod_name
                );
                self_pod =
                    with_clock_write_timeout(clock, "get leader pod", pods.get(pod_name)).await?;
                if !pod_matches_equality_selector(&self_pod, pod_selector) {
                    return Err(kube::Error::Service(Box::new(SelectorMismatchError {
                        namespace: config.namespace.clone(),
                        pod: pod_name.to_string(),
                        selector: pod_selector.to_string(),
                    })));
                }
            }
            Err(e) => return Err(e),
        }
    }

    unreachable!("self-pod label patch loop exits on attempt 0 or 1")
}

async fn ensure_self_label_clean(
    pods: &Api<Pod>,
    namespace: &str,
    pod_name: &str,
    pod_selector: &str,
    clock: &dyn MonotonicClock,
) -> Result<(), kube::Error> {
    let pp = PatchParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };

    for attempt in 0..2 {
        let self_pod = with_clock_write_timeout(
            clock,
            "get self pod for leader label preflight",
            pods.get(pod_name),
        )
        .await?;
        if !pod_matches_equality_selector(&self_pod, pod_selector) {
            return Err(kube::Error::Service(Box::new(SelectorMismatchError {
                namespace: namespace.to_string(),
                pod: pod_name.to_string(),
                selector: pod_selector.to_string(),
            })));
        }
        if !self_pod
            .metadata
            .labels
            .as_ref()
            .is_some_and(|labels| labels.contains_key(LEADER_LABEL_KEY))
        {
            return Ok(());
        }

        let mut metadata = serde_json::json!({
            "labels": {
                LEADER_LABEL_KEY: serde_json::Value::Null
            }
        });
        if let Some(rv) = self_pod.metadata.resource_version.as_deref() {
            metadata["resourceVersion"] = serde_json::json!(rv);
        }
        let clear_patch = serde_json::json!({ "metadata": metadata });
        match with_clock_write_timeout(
            clock,
            "clear stale self leader pod label",
            pods.patch(pod_name, &pp, &Patch::Strategic(&clear_patch)),
        )
        .await
        {
            Ok(_) => {
                log::info!(
                    "leader election: cleared stale {} label on own pod {}/{}",
                    LEADER_LABEL_KEY,
                    namespace,
                    pod_name
                );
                return Ok(());
            }
            Err(e) if api_code(&e) == Some(409) && attempt == 0 => {
                log::debug!(
                    "leader election: conflict clearing stale {} label on own pod {}/{}; retrying once",
                    LEADER_LABEL_KEY,
                    namespace,
                    pod_name
                );
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    unreachable!("self-label preflight loop exits on attempt 0 or 1")
}

/// Result of winning the controller Lease, carrying the monotonic timestamp of
/// the winning attempt start and the already-validated gRPC TLS config.
#[derive(Clone, Debug)]
pub struct LeaseAcquisition {
    pub acquired_at: MonotonicInstant,
    pub grpc_tls: Option<tonic::transport::ServerTlsConfig>,
}

/// Stateful Kubernetes Lease election client consolidating acquisition,
/// renewal/fencing, voluntary release, and leader pod label management.
#[derive(Clone)]
pub struct LeaderElector {
    pub(super) client: kube::Client,
    pub(super) config: LeaderElectionConfig,
    pub(super) timing: LeaseTiming,
    pub(super) metrics: Arc<LeaderMetrics>,
    pub(super) clock: Arc<dyn MonotonicClock>,
    pub(super) wall_origin: Option<Timestamp>,
    /// Set if this controller gives way to other installs with this name.
    controller_name: Option<Arc<str>>,
    /// Whether this leader steps down for another install.
    outranked: Arc<AtomicBool>,
    #[cfg(all(test, not(coverage)))]
    pub(super) last_observation: Arc<std::sync::Mutex<Option<LeaseObservation>>>,
}

impl LeaderElector {
    pub fn new(client: kube::Client, config: LeaderElectionConfig) -> Self {
        Self::with_options(
            client,
            config,
            LeaseTiming::default(),
            Arc::clone(&LEADER_METRICS),
        )
    }

    pub fn with_options(
        client: kube::Client,
        config: LeaderElectionConfig,
        timing: LeaseTiming,
        metrics: Arc<LeaderMetrics>,
    ) -> Self {
        Self::with_clock(
            client,
            config,
            timing,
            metrics,
            Arc::new(TokioClock::new()),
            None,
        )
    }

    pub fn with_clock(
        client: kube::Client,
        config: LeaderElectionConfig,
        timing: LeaseTiming,
        metrics: Arc<LeaderMetrics>,
        clock: Arc<dyn MonotonicClock>,
        wall_origin: Option<Timestamp>,
    ) -> Self {
        Self {
            client,
            config,
            timing,
            metrics,
            clock,
            wall_origin,
            controller_name: None,
            outranked: Arc::default(),
            #[cfg(all(test, not(coverage)))]
            last_observation: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[cfg(all(test, not(coverage)))]
    pub(crate) fn last_observation(&self) -> Option<LeaseObservation> {
        self.last_observation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[cfg(all(test, not(coverage)))]
    pub(crate) fn set_last_observation_for_test(&self, obs: Option<LeaseObservation>) {
        *self
            .last_observation
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = obs;
    }

    /// Give way to other installs in the cluster that serve `controller_name`.
    pub fn detect_other_installs(mut self, controller_name: &str) -> Self {
        self.controller_name = Some(controller_name.into());
        self
    }

    /// Completes once this leader has to step down for another install.
    pub async fn wait_until_outranked(&self) {
        let Some(controller_name) = self.controller_name.as_deref() else {
            return std::future::pending().await;
        };
        let namespace = installs::Installs::new(self, controller_name)
            .outranked()
            .await;
        self.outranked.store(true, Ordering::Relaxed);
        log::error!(
            "another minkgw install in namespace {namespace} also serves controllerName \
             {controller_name}; stepping down. {}",
            installs::ADVICE
        );
    }

    pub fn client(&self) -> &kube::Client {
        &self.client
    }

    pub fn config(&self) -> &LeaderElectionConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<LeaderMetrics> {
        &self.metrics
    }

    pub fn clock(&self) -> &Arc<dyn MonotonicClock> {
        &self.clock
    }

    pub(super) fn now_micro_time(&self) -> MicroTime {
        match self.wall_origin {
            Some(origin) => MicroTime(origin + self.clock.now().as_duration()),
            None => lease_protocol::now_micro_time(),
        }
    }

    /// Block interruptibly until this instance acquires the Lease or `shutdown` fires.
    ///
    /// Returns `Some(LeaseAcquisition)` on Lease acquisition (anchored to the start
    /// of the winning API attempt) or `None` when interrupted by shutdown.
    pub async fn acquire(
        &self,
        health: Arc<ControllerHealth>,
        shutdown: CancellationToken,
        tls_paths: Option<GrpcTlsPaths>,
    ) -> Option<LeaseAcquisition> {
        let leases: Api<Lease> = Api::namespaced(self.client.clone(), &self.config.namespace);
        let label_target = self.config.leader_label_target();
        let pods: Option<Api<Pod>> =
            label_target.map(|_| Api::namespaced(self.client.clone(), &self.config.namespace));
        let mut self_label_clean = label_target.is_none();
        let mut observation: Option<LeaseObservation> = None;
        let mut installs = self
            .controller_name
            .as_deref()
            .map(|name| installs::Installs::new(self, name));
        self.outranked.store(false, Ordering::Relaxed);
        let mut next_look = self.clock.now();
        #[cfg(all(test, not(coverage)))]
        {
            *self
                .last_observation
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }

        loop {
            if shutdown.is_cancelled() {
                return None;
            }

            if !self_label_clean
                && let (Some((pod_name, pod_selector)), Some(pods)) = (label_target, pods.as_ref())
            {
                let res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return None,
                    res = ensure_self_label_clean(
                        pods,
                        &self.config.namespace,
                        pod_name,
                        pod_selector,
                        self.clock.as_ref(),
                    ) => res,
                };
                match res {
                    Ok(()) => {
                        self_label_clean = true;
                    }
                    Err(e) => {
                        health.set_standby_ready(false);
                        self.metrics.inc_label_sync_errors();
                        log::warn!(
                            "leader election: failed to clear stale {} label on own pod {}/{}: {}; keeping standby unready and retrying",
                            LEADER_LABEL_KEY,
                            self.config.namespace,
                            pod_name,
                            e
                        );
                    }
                }
            }

            let validated_tls = match preflight_grpc_tls(tls_paths.as_ref()) {
                Ok(tls) => tls,
                Err(msg) => {
                    health.set_standby_ready(false);
                    log::warn!("leader election: gRPC TLS preflight failed: {msg}; waiting...");
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return None,
                        _ = self.clock.sleep(self.timing.retry_period) => continue,
                    }
                }
            };

            if let Some(installs) = installs.as_mut()
                && self.clock.now() >= next_look
            {
                let active = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return None,
                    active = installs.active() => active,
                };
                let active = match active {
                    Ok(active) => active,
                    Err(e) => {
                        health.set_standby_ready(false);
                        log::warn!(
                            "leader election: cannot look for other minkgw installs: {e}, retrying..."
                        );
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return None,
                            _ = self.clock.sleep(self.timing.retry_period) => continue,
                        }
                    }
                };
                self.metrics.set_install_conflict(active.is_some());
                if let Some(namespace) = active {
                    // Ready like any standby: this pod can take over.
                    health.set_standby_ready(self_label_clean);
                    log::error!(
                        "another minkgw install in namespace {namespace} already serves this \
                         controllerName; waiting until it is gone. {}",
                        installs::ADVICE
                    );
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return None,
                        _ = self.clock.sleep(installs::POLL_INTERVAL) => continue,
                    }
                }
                next_look = self.clock.now() + installs::POLL_INTERVAL;
            }

            match lease_protocol::try_acquire_attempt(self, &leases, &mut observation, &shutdown)
                .await
            {
                lease_protocol::AcquireOutcome::Cancelled => return None,
                lease_protocol::AcquireOutcome::Acquired(acquired_at) => {
                    health.mark_lease_acquired();
                    self.metrics.set_is_leader(true);
                    log::info!(
                        "leader election: acquired lease {}/{} (identity={})",
                        self.config.namespace,
                        self.config.lease_name,
                        self.config.identity
                    );
                    return Some(LeaseAcquisition {
                        acquired_at,
                        grpc_tls: validated_tls,
                    });
                }
                lease_protocol::AcquireOutcome::HeldByOther => {
                    health.set_standby_ready(self_label_clean);
                    log::info!(
                        "leader election: another instance holds lease {}/{}, waiting...",
                        self.config.namespace,
                        self.config.lease_name
                    );
                }
                lease_protocol::AcquireOutcome::Error(e) => {
                    health.set_standby_ready(false);
                    log::warn!("leader election: lease acquisition error: {e}, retrying...");
                }
                lease_protocol::AcquireOutcome::TimedOut => {
                    health.set_standby_ready(false);
                    log::warn!(
                        "leader election: lease acquisition attempt timed out after {:?}, retrying...",
                        self.timing.renew_deadline
                    );
                }
            }

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return None,
                _ = self.clock.sleep(self.timing.retry_period) => {}
            }
        }
    }

    /// Spawn the monotonic-deadline Lease renewal loop.
    ///
    /// Anchors `last_renewed_ok` to `attempt_started` so stalled or slow API responses
    /// cannot extend the renewal budget past `RENEW_DEADLINE_SECS` (`10s`). Flips
    /// the returned `watch::Receiver<bool>` to `false` immediately on Lease loss,
    /// CAS `409`, or deadline expiration.
    pub fn spawn_renewal(
        &self,
        acquired_at: MonotonicInstant,
        stop_renewing: CancellationToken,
        shutdown: CancellationToken,
    ) -> (
        tokio::sync::watch::Receiver<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        lease_protocol::spawn_renewal(self, acquired_at, stop_renewing, shutdown)
    }

    /// Release the Lease on graceful shutdown using CAS `replace()` so the successor
    /// can acquire it promptly without clobbering another leader's Lease.
    pub async fn release(&self) {
        lease_protocol::release(self).await;
    }

    /// Remove any stale `minkgw.dev/leader` labels on sibling controller Pods and
    /// set `minkgw.dev/leader: "true"` on the active leader Pod.
    pub async fn sync_label(&self) -> Result<(), kube::Error> {
        match sync_leader_pod_label_inner(&self.client, &self.config, self.clock.as_ref()).await {
            Ok(()) => Ok(()),
            Err(err) => {
                self.metrics.inc_label_sync_errors();
                Err(err)
            }
        }
    }

    /// Remove `minkgw.dev/leader` from the active Pod during shutdown or leadership loss
    /// using the default timeout (`LABEL_CLEANUP_TIMEOUT`).
    pub async fn clear_label(&self) {
        self.clear_label_with_timeout(LABEL_CLEANUP_TIMEOUT).await;
    }

    /// Remove `minkgw.dev/leader` from the active Pod with a caller-specified timeout.
    pub async fn clear_label_with_timeout(&self, timeout_duration: Duration) {
        let Some((pod_name, pod_selector)) = self.config.leader_label_target() else {
            return;
        };
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &self.config.namespace);
        let pp = PatchParams {
            field_manager: Some(FIELD_MANAGER.to_string()),
            ..Default::default()
        };

        let cleanup = async {
            for attempt in 0..2 {
                let self_pod = match pods.get(pod_name).await {
                    Ok(pod) => pod,
                    Err(e) if api_code(&e) == Some(404) => {
                        log::debug!(
                            "leader election: pod {}/{} already absent while clearing {} label",
                            self.config.namespace,
                            pod_name,
                            LEADER_LABEL_KEY
                        );
                        return;
                    }
                    Err(e) => {
                        self.metrics.inc_label_sync_errors();
                        log::warn!(
                            "leader election: failed to inspect pod {}/{} before clearing {} label: {}",
                            self.config.namespace,
                            pod_name,
                            LEADER_LABEL_KEY,
                            e
                        );
                        return;
                    }
                };

                if !pod_matches_equality_selector(&self_pod, pod_selector) {
                    log::warn!(
                        "leader election: pod {}/{} does not match selector '{}'; skipping {} cleanup",
                        self.config.namespace,
                        pod_name,
                        pod_selector,
                        LEADER_LABEL_KEY
                    );
                    return;
                }

                // Issue the RV-conditioned clear unconditionally (even if GET did
                // not yet show the label) so a cancelled in-flight sync PATCH that
                // commits after this GET triggers 409 Conflict and gets cleared.
                let mut metadata = serde_json::json!({
                    "labels": {
                        LEADER_LABEL_KEY: serde_json::Value::Null
                    }
                });
                if let Some(rv) = self_pod.metadata.resource_version.as_deref() {
                    metadata["resourceVersion"] = serde_json::json!(rv);
                }
                let clear_patch = serde_json::json!({ "metadata": metadata });

                match pods
                    .patch(pod_name, &pp, &Patch::Strategic(&clear_patch))
                    .await
                {
                    Ok(_) => {
                        log::info!(
                            "leader election: cleared {} label from pod {}/{}",
                            LEADER_LABEL_KEY,
                            self.config.namespace,
                            pod_name
                        );
                        return;
                    }
                    Err(e) if api_code(&e) == Some(404) => {
                        log::debug!(
                            "leader election: pod {}/{} already absent while clearing {} label",
                            self.config.namespace,
                            pod_name,
                            LEADER_LABEL_KEY
                        );
                        return;
                    }
                    Err(e) if api_code(&e) == Some(409) && attempt == 0 => {
                        log::debug!(
                            "leader election: conflict clearing {} label on pod {}/{}; retrying once",
                            LEADER_LABEL_KEY,
                            self.config.namespace,
                            pod_name
                        );
                        continue;
                    }
                    Err(e) => {
                        self.metrics.inc_label_sync_errors();
                        log::warn!(
                            "leader election: failed to clear {} label from pod {}/{}: {}",
                            LEADER_LABEL_KEY,
                            self.config.namespace,
                            pod_name,
                            e
                        );
                        return;
                    }
                }
            }
        };

        if timeout(self.clock.as_ref(), timeout_duration, cleanup)
            .await
            .is_err()
        {
            self.metrics.inc_label_sync_errors();
            log::warn!(
                "leader election: timed out clearing {} label from pod {}/{}",
                LEADER_LABEL_KEY,
                self.config.namespace,
                pod_name
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use kube::client::Body;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use crate::test_support::{
        MISMATCHED_KEY_PEM, MockLeaseState, http_get, json_response, local_listener, make_lease,
        mock_lease_client, pod_json, status_error, test_leader_config,
    };

    #[test]
    fn test_config_defaults() {
        let config = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.to_string(),
            namespace: "default".to_string(),
            identity: "unknown".to_string(),
            pod_name: None,
            pod_selector: None,
        };
        assert_eq!(config.lease_name, "minkgw-controller");
        assert_eq!(config.namespace, "default");
        assert_eq!(config.identity, "unknown");
        assert_eq!(config.leader_label_target(), None);
    }

    #[test]
    fn test_config_custom_values() {
        let config = LeaderElectionConfig {
            lease_name: "my-lease".to_string(),
            namespace: "kube-system".to_string(),
            identity: "controller-pod-abc123".to_string(),
            pod_name: Some("explicit-pod".to_string()),
            pod_selector: Some(
                "app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller".to_string(),
            ),
        };
        assert_eq!(config.lease_name, "my-lease");
        assert_eq!(config.namespace, "kube-system");
        assert_eq!(config.identity, "controller-pod-abc123");
        assert_eq!(
            config.leader_label_target(),
            Some((
                "explicit-pod",
                "app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller"
            ))
        );
    }

    #[test]
    fn test_leader_label_target_requires_both_pod_name_and_selector() {
        let make = |pod_name: Option<&str>, pod_selector: Option<&str>| LeaderElectionConfig {
            lease_name: "l".into(),
            namespace: "ns".into(),
            identity: "ctrl-0".into(),
            pod_name: pod_name.map(str::to_string),
            pod_selector: pod_selector.map(str::to_string),
        };

        assert_eq!(make(None, None).leader_label_target(), None);
        assert_eq!(make(Some("ctrl-0"), None).leader_label_target(), None);
        assert_eq!(
            make(None, Some("app.kubernetes.io/component=controller")).leader_label_target(),
            None
        );
        assert_eq!(
            make(Some("  "), Some("app.kubernetes.io/component=controller")).leader_label_target(),
            None
        );
        assert_eq!(make(Some("ctrl-0"), Some("  ")).leader_label_target(), None);
        assert_eq!(
            make(
                Some(" ctrl-0 "),
                Some(" app.kubernetes.io/component=controller ")
            )
            .leader_label_target(),
            Some(("ctrl-0", "app.kubernetes.io/component=controller"))
        );
    }

    #[test]
    fn test_pod_matches_equality_selector() {
        use std::collections::BTreeMap;

        let mut labels = BTreeMap::new();
        labels.insert("app.kubernetes.io/name".to_string(), "minkgw".to_string());
        labels.insert(
            "app.kubernetes.io/component".to_string(),
            "controller".to_string(),
        );
        labels.insert(
            "app.kubernetes.io/instance".to_string(),
            "release-a".to_string(),
        );

        let pod_with_labels = Pod {
            metadata: ObjectMeta {
                labels: Some(labels),
                ..Default::default()
            },
            ..Default::default()
        };
        let pod_without_labels = Pod::default();

        assert!(pod_matches_equality_selector(
            &pod_with_labels,
            "app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller"
        ));
        assert!(pod_matches_equality_selector(
            &pod_with_labels,
            "app.kubernetes.io/instance==release-a, app.kubernetes.io/component=controller"
        ));
        assert!(!pod_matches_equality_selector(
            &pod_with_labels,
            "app.kubernetes.io/instance=release-b,app.kubernetes.io/component=controller"
        ));
        assert!(!pod_matches_equality_selector(
            &pod_with_labels,
            "app.kubernetes.io/instance!=release-b"
        ));
        assert!(!pod_matches_equality_selector(&pod_with_labels, " , "));
        assert!(!pod_matches_equality_selector(
            &pod_without_labels,
            "app.kubernetes.io/component=controller"
        ));
    }

    #[test]
    fn test_lease_constants() {
        assert_eq!(LEASE_DURATION_SECONDS, 15);
        assert_eq!(RENEW_DEADLINE_SECS, 10);
        assert_eq!(RETRY_PERIOD_SECS, 2);
        assert_eq!(DEFAULT_LEASE_NAME, "minkgw-controller");
    }

    #[test]
    fn test_leader_metrics_transitions_are_idempotent_and_rendered() {
        let metrics = LeaderMetrics::default();
        assert!(!metrics.is_leader());
        assert_eq!(metrics.lease_transitions(), 0);

        metrics.set_is_leader(false);
        assert_eq!(metrics.lease_transitions(), 0);

        metrics.set_is_leader(true);
        assert!(metrics.is_leader());
        assert_eq!(metrics.lease_transitions(), 1);

        metrics.set_is_leader(true);
        assert_eq!(metrics.lease_transitions(), 1);

        metrics.inc_renew_errors();
        metrics.inc_label_sync_errors();
        metrics.set_is_leader(false);
        assert!(!metrics.is_leader());
        assert_eq!(metrics.lease_transitions(), 2);

        let text = metrics.render();
        assert!(text.contains("minkgw_controller_is_leader 0\n"));
        assert!(text.contains("minkgw_controller_lease_transitions_total 2\n"));
        assert!(text.contains("minkgw_controller_lease_renew_errors_total 1\n"));
        assert!(text.contains("minkgw_controller_install_conflict 0\n"));
        assert!(text.contains("minkgw_controller_leader_label_sync_errors_total 1\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn lease_observation_handles_release_expiry_and_resets_on_change() {
        let mut obs = None;
        let clock = TokioClock::new();
        let t0 = clock.now();
        let ts1 = Timestamp::now();
        let ts2 = ts1 + Duration::from_secs(2);

        // Released (empty holder) -> immediately available.
        assert!(LeaseObservation::can_take_over(
            &mut obs,
            "",
            Some(ts1),
            1,
            15,
            t0
        ));

        // Non-empty holder with missing renewTime still requires a full local lease_duration.
        assert!(!LeaseObservation::can_take_over(
            &mut obs, "leader-a", None, 1, 15, t0
        ));
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(!LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            None,
            1,
            15,
            clock.now()
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            None,
            1,
            15,
            clock.now()
        ));

        // First observation of active holder with renewTime -> resets observed_at, returns false.
        let t1 = clock.now();
        assert!(!LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            Some(ts1),
            1,
            15,
            t1
        ));

        // Still before 15s -> false.
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(!LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            Some(ts1),
            1,
            15,
            clock.now()
        ));

        // Observed renewTime advanced -> resets observed_at!
        let t_renew = clock.now();
        assert!(!LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            Some(ts2),
            1,
            15,
            t_renew
        ));

        // 14s after ts2 -> still not expired.
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(!LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            Some(ts2),
            1,
            15,
            clock.now()
        ));

        // Full 15s since ts2 observed -> free for takeover.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            Some(ts2),
            1,
            15,
            clock.now()
        ));
    }

    #[tokio::test]
    async fn test_d_interruptible_acquire_tls_preflight_and_409_cas_conflicts() {
        // 1. Interruptible standby acquire exits cleanly on CancellationToken
        let ts = Timestamp::now();
        let state = MockLeaseState::new(Some(make_lease("leader-a", ts, 0, "10")));
        let client = mock_lease_client(Arc::clone(&state));
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();
        let elector = LeaderElector::with_options(
            client,
            test_leader_config("standby-1", false),
            LeaseTiming::default(),
            Arc::new(LeaderMetrics::default()),
        );

        let shutdown_trigger = shutdown.clone();
        let h_clone = Arc::clone(&health);
        let jh = tokio::spawn(async move { elector.acquire(h_clone, shutdown, None).await });

        // Standby flips standby_ready=true quickly on first poll
        for _ in 0..20 {
            if health.is_ready() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(health.is_ready(), "standby pod must report /readyz=200");

        let start = tokio::time::Instant::now();
        shutdown_trigger.cancel();
        let res = tokio::time::timeout(Duration::from_millis(200), jh)
            .await
            .expect("interruptible acquire must stop promptly on shutdown")
            .unwrap();
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_millis(200));

        // 2. Unreadable TLS preflight blocks acquisition and keeps standby unready
        let bad_tls = Some(GrpcTlsPaths {
            cert: "/nonexistent/minkgw/tls.crt".into(),
            key: "/nonexistent/minkgw/tls.key".into(),
            ca: None,
        });
        let tls_state = MockLeaseState::new(None);
        let tls_client = mock_lease_client(Arc::clone(&tls_state));
        let tls_health = Arc::new(ControllerHealth::new());
        let tls_shutdown = CancellationToken::new();
        let tls_shutdown_trig = tls_shutdown.clone();
        let tls_elector = LeaderElector::with_options(
            tls_client,
            test_leader_config("leader-bad-tls", false),
            LeaseTiming {
                lease_duration_secs: 15,
                renew_deadline: Duration::from_secs(2),
                retry_period: Duration::from_millis(20),
            },
            Arc::new(LeaderMetrics::default()),
        );
        let h2 = Arc::clone(&tls_health);
        let tls_handle =
            tokio::spawn(async move { tls_elector.acquire(h2, tls_shutdown, bad_tls).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!tls_health.is_ready());
        assert!(tls_state.lock().unwrap().live.is_none());
        tls_shutdown_trig.cancel();
        assert!(tls_handle.await.unwrap().is_none());

        // 3. 409 conflicts on create, takeover replace, and active renew replace all yield Ok(false)
        // 3a: create race (server already has lease even if client got 404 or direct POST 409)
        let create_conflict_state = MockLeaseState::new(Some(make_lease("other", ts, 0, "1")));
        let leases_create: Api<Lease> =
            Api::namespaced(mock_lease_client(create_conflict_state), "minkgw-system");
        let mut obs = None;
        let test_clock = TokioClock::new();
        assert!(
            !lease_protocol::try_acquire(
                &leases_create,
                DEFAULT_LEASE_NAME,
                "self",
                &mut obs,
                LeaseTiming::default(),
                &test_clock,
                None,
            )
            .await
            .unwrap()
        );

        // 3b: takeover replace hits 409 -> returns Ok(false)
        let takeover_state = MockLeaseState::new(Some(make_lease("", ts, 1, "5")));
        takeover_state.lock().unwrap().conflict_next_put = true;
        let leases_takeover: Api<Lease> = Api::namespaced(
            mock_lease_client(Arc::clone(&takeover_state)),
            "minkgw-system",
        );
        assert!(
            !lease_protocol::try_acquire(
                &leases_takeover,
                DEFAULT_LEASE_NAME,
                "self",
                &mut obs,
                LeaseTiming::default(),
                &test_clock,
                None,
            )
            .await
            .unwrap()
        );
        assert_eq!(takeover_state.lock().unwrap().conflict_count, 1);

        // 3c: active renew replace hits 409 -> returns Ok(false) (triggers immediate fence)
        let renew_state = MockLeaseState::new(Some(make_lease("self", ts, 1, "5")));
        renew_state.lock().unwrap().conflict_next_put = true;
        let leases_renew: Api<Lease> =
            Api::namespaced(mock_lease_client(Arc::clone(&renew_state)), "minkgw-system");
        assert!(
            !lease_protocol::try_renew(
                &leases_renew,
                DEFAULT_LEASE_NAME,
                "self",
                LeaseTiming::default(),
                lease_protocol::now_micro_time(),
            )
            .await
            .unwrap()
        );
        assert_eq!(renew_state.lock().unwrap().conflict_count, 1);

        // 3d: voluntary release uses CAS replace (PUT) and clears holderIdentity="" + duration=1
        LeaderElector::new(
            mock_lease_client(Arc::clone(&renew_state)),
            test_leader_config("self", false),
        )
        .release()
        .await;
        let final_lease = renew_state.lock().unwrap().live.clone().unwrap();
        assert_eq!(final_lease["spec"]["holderIdentity"], "");
        assert_eq!(final_lease["spec"]["leaseDurationSeconds"], 1);
        assert_eq!(final_lease["metadata"]["resourceVersion"], "11");
    }

    #[tokio::test]
    async fn sync_leader_pod_label_clears_stale_pods_and_labels_self() {
        use kube::client::Body;

        #[derive(Debug)]
        struct RecordedPatch {
            path: String,
            query: String,
            content_type: String,
            body: serde_json::Value,
        }

        let patches: Arc<Mutex<Vec<RecordedPatch>>> = Arc::new(Mutex::new(Vec::new()));
        let list_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let patches_srv = Arc::clone(&patches);
        let queries_srv = Arc::clone(&list_queries);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let patches_srv = Arc::clone(&patches_srv);
            let queries_srv = Arc::clone(&queries_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let query = req.uri().query().unwrap_or("").to_string();

                if method == http::Method::GET
                    && path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
                {
                    let self_pod = pod_json(
                        "ctrl-self",
                        Some("42"),
                        Some(serde_json::json!({
                            "app.kubernetes.io/name": "minkgw",
                            "app.kubernetes.io/component": "controller"
                        })),
                    );
                    return json_response(200, &self_pod);
                }

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    queries_srv.lock().unwrap().push(query);
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "1" },
                        "items": [
                            pod_json(
                                "ctrl-stale",
                                None,
                                Some(serde_json::json!({
                                    "app.kubernetes.io/name": "minkgw",
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                })),
                            ),
                            pod_json(
                                "ctrl-self",
                                None,
                                Some(serde_json::json!({
                                    "app.kubernetes.io/name": "minkgw",
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                })),
                            ),
                        ]
                    });
                    return json_response(200, &list);
                }

                if method == http::Method::PATCH {
                    let content_type = req
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let bytes = req.into_body().collect_bytes().await.unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let pod_name = path.rsplit('/').next().unwrap_or("").to_string();
                    patches_srv.lock().unwrap().push(RecordedPatch {
                        path,
                        query,
                        content_type,
                        body,
                    });
                    return json_response(200, &pod_json(&pod_name, None, None));
                }

                panic!("unexpected API request: {method} {path}?{query}");
            }
        });

        let mut cfg = test_leader_config("ctrl-self", true);
        cfg.pod_selector =
            Some("app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller".into());

        LeaderElector::new(kube::Client::new(svc, "minkgw-system"), cfg)
            .sync_label()
            .await
            .unwrap();

        let qs = list_queries.lock().unwrap();
        assert_eq!(qs.len(), 1);
        assert!(qs[0].contains("minkgw.dev%2Fleader%3Dtrue"));

        let recorded = patches.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "must clear stale pod once and label self"
        );
        assert_eq!(
            recorded[0].path,
            "/api/v1/namespaces/minkgw-system/pods/ctrl-stale"
        );
        assert!(
            recorded[0]
                .query
                .contains("fieldManager=minkgw-leader-election")
        );
        assert_eq!(
            recorded[0].content_type,
            "application/strategic-merge-patch+json"
        );
        assert_eq!(
            recorded[0]
                .body
                .pointer("/metadata/labels/minkgw.dev~1leader"),
            Some(&serde_json::Value::Null)
        );

        assert_eq!(
            recorded[1].path,
            "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
        );
        assert!(
            recorded[1]
                .query
                .contains("fieldManager=minkgw-leader-election")
        );
        assert_eq!(
            recorded[1].content_type,
            "application/strategic-merge-patch+json"
        );
        assert_eq!(
            recorded[1].body.pointer("/metadata/resourceVersion"),
            Some(&serde_json::json!("42"))
        );
        assert_eq!(
            recorded[1]
                .body
                .pointer("/metadata/labels/minkgw.dev~1leader"),
            Some(&serde_json::json!("true"))
        );
    }

    #[tokio::test]
    async fn sync_leader_pod_label_aborts_before_labeling_self_on_sibling_patch_error() {
        use kube::client::Body;

        let patch_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let patch_paths_srv = Arc::clone(&patch_paths);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let patch_paths_srv = Arc::clone(&patch_paths_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if method == http::Method::GET
                    && path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
                {
                    let self_pod = pod_json(
                        "ctrl-self",
                        None,
                        Some(serde_json::json!({
                            "app.kubernetes.io/component": "controller"
                        })),
                    );
                    return json_response(200, &self_pod);
                }

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "1" },
                        "items": [pod_json(
                            "ctrl-stale",
                            None,
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })),
                        )]
                    });
                    return json_response(200, &list);
                }

                if method == http::Method::PATCH {
                    patch_paths_srv.lock().unwrap().push(path);
                    return json_response(
                        500,
                        &status_error(500, "InternalError", "simulated sibling patch failure"),
                    );
                }

                panic!("unexpected API request: {method} {path}");
            }
        });

        let metrics = Arc::new(LeaderMetrics::default());
        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            Arc::clone(&metrics),
        );

        let err = elector
            .sync_label()
            .await
            .expect_err("sibling patch failure must fail sync");
        assert!(
            matches!(err, kube::Error::Api(ref ae) if ae.code == 500),
            "expected API 500 error, got {err:?}"
        );
        assert_eq!(metrics.label_sync_errors(), 1);
        let paths = patch_paths.lock().unwrap();
        assert_eq!(
            paths.as_slice(),
            ["/api/v1/namespaces/minkgw-system/pods/ctrl-stale"],
            "must NOT patch self after sibling cleanup error"
        );
    }

    #[tokio::test]
    async fn local_run_without_pod_name_or_selector_makes_zero_pod_api_calls() {
        use kube::client::Body;

        let calls = Arc::new(AtomicU64::new(0));
        let calls_srv = Arc::clone(&calls);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let calls_srv = Arc::clone(&calls_srv);
            async move {
                calls_srv.fetch_add(1, Ordering::SeqCst);
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                Err::<http::Response<Body>, Box<dyn std::error::Error + Send + Sync>>(
                    format!("unexpected API call in local run: {method} {path}").into(),
                )
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        for (pod_name, pod_selector) in [
            (None, None),
            (Some("ctrl-0".to_string()), None),
            (
                None,
                Some("app.kubernetes.io/component=controller".to_string()),
            ),
            (
                Some("  ".to_string()),
                Some("app.kubernetes.io/component=controller".to_string()),
            ),
        ] {
            let cfg = LeaderElectionConfig {
                lease_name: DEFAULT_LEASE_NAME.into(),
                namespace: "minkgw-system".into(),
                identity: "dev-host".into(),
                pod_name,
                pod_selector,
            };
            let elector = LeaderElector::new(client.clone(), cfg);
            elector.sync_label().await.unwrap();
            elector.clear_label().await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn sync_leader_pod_label_aborts_before_touching_siblings_when_self_pod_missing_or_mismatched()
     {
        use kube::client::Body;

        #[derive(Clone, Copy)]
        enum Mode {
            MissingSelf,
            MismatchedSelf,
        }

        for mode in [Mode::MissingSelf, Mode::MismatchedSelf] {
            let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let reqs_srv = Arc::clone(&requests);

            let svc = tower::service_fn(move |req: http::Request<Body>| {
                let reqs_srv = Arc::clone(&reqs_srv);
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    reqs_srv.lock().unwrap().push(format!("{method} {path}"));

                    if method == http::Method::GET
                        && path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
                    {
                        match mode {
                            Mode::MissingSelf => {
                                return json_response(
                                    404,
                                    &status_error(404, "NotFound", "pod not found"),
                                );
                            }
                            Mode::MismatchedSelf => {
                                let pod = pod_json(
                                    "ctrl-self",
                                    Some("99"),
                                    Some(serde_json::json!({
                                        "app.kubernetes.io/component": "controller",
                                        "app.kubernetes.io/instance": "other-release",
                                        "minkgw.dev/leader": "true"
                                    })),
                                );
                                return json_response(200, &pod);
                            }
                        }
                    }

                    panic!("must not list or patch siblings or mismatched self: {method} {path}");
                }
            });

            let mut cfg = test_leader_config("ctrl-self", true);
            cfg.pod_selector = Some(
                "app.kubernetes.io/instance=minkgw,app.kubernetes.io/component=controller".into(),
            );
            let elector = LeaderElector::new(kube::Client::new(svc, "minkgw-system"), cfg);

            let err = elector
                .sync_label()
                .await
                .expect_err("missing or mismatched self pod must fail before touching siblings");
            match mode {
                Mode::MissingSelf => {
                    assert!(matches!(err, kube::Error::Api(ae) if ae.code == 404));
                }
                Mode::MismatchedSelf => {
                    assert!(matches!(err, kube::Error::Service(_)));
                }
            }

            elector.clear_label().await;

            assert_eq!(
                requests.lock().unwrap().as_slice(),
                [
                    "GET /api/v1/namespaces/minkgw-system/pods/ctrl-self",
                    "GET /api/v1/namespaces/minkgw-system/pods/ctrl-self",
                ]
            );
        }
    }

    #[tokio::test]
    async fn clear_leader_pod_label_removes_label_and_ignores_404() {
        use kube::client::Body;

        let patch_calls = Arc::new(AtomicU64::new(0));
        let get_calls = Arc::new(AtomicU64::new(0));
        let patch_calls_srv = Arc::clone(&patch_calls);
        let get_calls_srv = Arc::clone(&get_calls);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let patch_calls_srv = Arc::clone(&patch_calls_srv);
            let get_calls_srv = Arc::clone(&get_calls_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let query = req.uri().query().unwrap_or("").to_string();
                assert_eq!(path, "/api/v1/namespaces/minkgw-system/pods/ctrl-0");

                if method == http::Method::GET {
                    let g = get_calls_srv.fetch_add(1, Ordering::SeqCst);
                    if g < 2 {
                        let pod = pod_json(
                            "ctrl-0",
                            Some("7"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })),
                        );
                        return json_response(200, &pod);
                    }
                    return json_response(404, &status_error(404, "NotFound", "pod gone"));
                }

                let n = patch_calls_srv.fetch_add(1, Ordering::SeqCst);
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert!(query.contains("fieldManager=minkgw-leader-election"));
                assert_eq!(
                    body.pointer("/metadata/resourceVersion"),
                    Some(&serde_json::json!("7"))
                );
                assert_eq!(
                    body.pointer("/metadata/labels/minkgw.dev~1leader"),
                    Some(&serde_json::Value::Null)
                );

                if n == 0 {
                    json_response(200, &pod_json("ctrl-0", None, None))
                } else {
                    json_response(404, &status_error(404, "NotFound", "pod gone"))
                }
            }
        });

        let elector = LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-0", true),
        );

        elector.clear_label().await;
        elector.clear_label().await;
        elector.clear_label().await;
        assert_eq!(get_calls.load(Ordering::SeqCst), 3);
        assert_eq!(patch_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn try_renew_put_404_fences_immediately_without_wait() {
        let state = MockLeaseState::new(None);
        state.lock().unwrap().put_status_override = Some(404);
        let client = mock_lease_client(Arc::clone(&state));
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();
        let metrics = Arc::new(LeaderMetrics::default());
        let elector = LeaderElector::with_options(
            client,
            test_leader_config("leader-a", false),
            LeaseTiming::default(),
            Arc::clone(&metrics),
        );

        let acq = elector
            .acquire(health, shutdown.clone(), None)
            .await
            .expect("should acquire initially");
        assert!(metrics.is_leader());

        let (mut leader_lost_rx, renewal_handle) =
            elector.spawn_renewal(acq.acquired_at, CancellationToken::new(), shutdown);

        tokio::time::advance(Duration::from_millis(1_900)).await;
        tokio::task::yield_now().await;
        assert!(*leader_lost_rx.borrow());
        assert_eq!(state.lock().unwrap().put_count, 0);

        tokio::time::advance(Duration::from_millis(200)).await;
        leader_lost_rx.changed().await.unwrap();
        assert!(!*leader_lost_rx.borrow());
        assert_eq!(state.lock().unwrap().put_count, 1);
        assert!(!metrics.is_leader());
        assert_eq!(metrics.lease_transitions(), 2);
        assert_eq!(metrics.renew_errors(), 0);

        renewal_handle.await.unwrap();
    }

    async fn wait_http_status(addr: std::net::SocketAddr, path: &str, expected_code: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let (status, _) = http_get(addr, path).await;
            if status.contains(expected_code) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {path} to return {expected_code}, last status: {status}"
                );
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    #[tokio::test]
    async fn standby_health_probes_reflect_lease_observation_errors_and_timeouts() {
        // 0 = held lease 200, 1 = API 500 error, 2 = stalled GET timeout
        let state =
            MockLeaseState::new(Some(make_lease("other-leader", Timestamp::now(), 1, "10")));
        let mode = Arc::clone(&state.lock().unwrap().get_mode);
        let elector = LeaderElector::with_options(
            mock_lease_client(state),
            test_leader_config("standby-pod", false),
            LeaseTiming {
                renew_deadline: Duration::from_millis(120),
                retry_period: Duration::from_millis(30),
                ..LeaseTiming::default()
            },
            Arc::new(LeaderMetrics::default()),
        );
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();

        let (health_addr, health_handle) =
            crate::health::spawn_health_server(local_listener().await, Arc::clone(&health))
                .await
                .unwrap();

        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_handle =
            tokio::spawn(async move { elector.acquire(acq_health, acq_shutdown, None).await });

        // 1. Held lease -> /readyz 200 and /healthz 200.
        wait_http_status(health_addr, "/readyz", "200").await;
        assert!(http_get(health_addr, "/healthz").await.0.contains("200"));

        // 2. API 500 -> /readyz 503 while /healthz stays 200.
        mode.store(1, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "503").await;
        assert!(http_get(health_addr, "/healthz").await.0.contains("200"));

        // 3. Recovery -> /readyz 200.
        mode.store(0, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "200").await;
        assert!(http_get(health_addr, "/healthz").await.0.contains("200"));

        // 4. Stalled GET timeout -> /readyz 503 while /healthz stays 200.
        mode.store(2, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "503").await;
        assert!(http_get(health_addr, "/healthz").await.0.contains("200"));

        // 5. Recovery -> /readyz 200.
        mode.store(0, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "200").await;
        assert!(http_get(health_addr, "/healthz").await.0.contains("200"));

        shutdown.cancel();
        let res = acq_handle.await.unwrap();
        assert!(res.is_none());
        health_handle.abort();
        let _ = health_handle.await;
    }

    #[test]
    fn resolve_identity_prefers_pod_name_and_generates_unique_fallback() {
        assert_eq!(
            resolve_identity(Some("ctrl-pod"), Some("node-host")),
            "ctrl-pod"
        );
        assert_eq!(resolve_identity(Some("  "), Some("ctrl-host")), "ctrl-host");
        assert_eq!(resolve_identity(None, Some("ctrl-host")), "ctrl-host");

        let fallback_a = resolve_identity(None, Some(" "));
        let fallback_b = resolve_identity(None, None);
        assert!(fallback_a.starts_with("minkgw-"));
        assert!(fallback_b.starts_with("minkgw-"));
        assert_ne!(fallback_a, fallback_b);
    }

    #[tokio::test]
    async fn acquire_lease_rejects_mismatched_tls_cert_and_key() {
        let dir =
            std::env::temp_dir().join(format!("minkgw-leader-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("tls.crt");
        let key_path = dir.join("tls.key");
        std::fs::write(
            &cert_path,
            crate::reconcilers::gateway::tests::TEST_CERT_PEM,
        )
        .unwrap();
        std::fs::write(&key_path, MISMATCHED_KEY_PEM).unwrap();

        let state = MockLeaseState::new(None);
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();
        let shutdown_trig = shutdown.clone();
        let elector = LeaderElector::with_options(
            mock_lease_client(Arc::clone(&state)),
            test_leader_config("bad-tls-pair", false),
            LeaseTiming {
                lease_duration_secs: 15,
                renew_deadline: Duration::from_secs(2),
                retry_period: Duration::from_millis(20),
            },
            Arc::new(LeaderMetrics::default()),
        );
        let h_clone = Arc::clone(&health);
        let tls_paths = Some(GrpcTlsPaths {
            cert: cert_path.to_string_lossy().into_owned(),
            key: key_path.to_string_lossy().into_owned(),
            ca: None,
        });

        let handle =
            tokio::spawn(async move { elector.acquire(h_clone, shutdown, tls_paths).await });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !health.is_ready(),
            "mismatched TLS key must keep standby unready"
        );
        assert!(
            state.lock().unwrap().live.is_none(),
            "mismatched TLS key must block Lease acquisition"
        );
        shutdown_trig.cancel();
        assert!(handle.await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sync_leader_pod_label_retries_once_on_self_pod_409_conflict() {
        use kube::client::Body;

        let self_gets = Arc::new(AtomicU64::new(0));
        let self_patches = Arc::new(AtomicU64::new(0));
        let gets_srv = Arc::clone(&self_gets);
        let patches_srv = Arc::clone(&self_patches);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let gets_srv = Arc::clone(&gets_srv);
            let patches_srv = Arc::clone(&patches_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "items": []
                    });
                    return json_response(200, &list);
                }

                if method == http::Method::GET
                    && path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
                {
                    let g = gets_srv.fetch_add(1, Ordering::SeqCst);
                    let rv = if g == 0 { "5" } else { "6" };
                    let pod = pod_json(
                        "ctrl-self",
                        Some(rv),
                        Some(serde_json::json!({
                            "app.kubernetes.io/component": "controller"
                        })),
                    );
                    return json_response(200, &pod);
                }

                if method == http::Method::PATCH
                    && path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
                {
                    let p = patches_srv.fetch_add(1, Ordering::SeqCst);
                    let bytes = req.into_body().collect_bytes().await.unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(
                        body.pointer("/metadata/labels/minkgw.dev~1leader"),
                        Some(&serde_json::json!("true"))
                    );
                    if p == 0 {
                        assert_eq!(
                            body.pointer("/metadata/resourceVersion"),
                            Some(&serde_json::json!("5"))
                        );
                        return json_response(409, &status_error(409, "Conflict", "stale rv"));
                    }
                    assert_eq!(
                        body.pointer("/metadata/resourceVersion"),
                        Some(&serde_json::json!("6"))
                    );
                    return json_response(200, &pod_json("ctrl-self", Some("7"), None));
                }

                panic!("unexpected Pod request: {method} {path}");
            }
        });

        LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
        )
        .sync_label()
        .await
        .unwrap();
        assert_eq!(self_gets.load(Ordering::SeqCst), 2);
        assert_eq!(self_patches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn clear_leader_pod_label_retries_409_when_late_sync_sets_label_after_get() {
        use kube::client::Body;

        let get_calls = Arc::new(AtomicU64::new(0));
        let patch_calls = Arc::new(AtomicU64::new(0));
        let gets_srv = Arc::clone(&get_calls);
        let patches_srv = Arc::clone(&patch_calls);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let gets_srv = Arc::clone(&gets_srv);
            let patches_srv = Arc::clone(&patches_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                assert_eq!(path, "/api/v1/namespaces/minkgw-system/pods/ctrl-0");

                if method == http::Method::GET {
                    let g = gets_srv.fetch_add(1, Ordering::SeqCst);
                    let pod = if g == 0 {
                        pod_json(
                            "ctrl-0",
                            Some("7"),
                            Some(
                                serde_json::json!({ "app.kubernetes.io/component": "controller" }),
                            ),
                        )
                    } else {
                        pod_json(
                            "ctrl-0",
                            Some("8"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })),
                        )
                    };
                    return json_response(200, &pod);
                }

                let p = patches_srv.fetch_add(1, Ordering::SeqCst);
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    body.pointer("/metadata/labels/minkgw.dev~1leader"),
                    Some(&serde_json::Value::Null)
                );
                if p == 0 {
                    assert_eq!(
                        body.pointer("/metadata/resourceVersion"),
                        Some(&serde_json::json!("7"))
                    );
                    json_response(409, &status_error(409, "Conflict", "stale rv"))
                } else {
                    assert_eq!(
                        body.pointer("/metadata/resourceVersion"),
                        Some(&serde_json::json!("8"))
                    );
                    json_response(200, &pod_json("ctrl-0", None, None))
                }
            }
        });

        LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-0", true),
        )
        .clear_label()
        .await;
        assert_eq!(get_calls.load(Ordering::SeqCst), 2);
        assert_eq!(patch_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn acquire_standby_clears_stale_self_label_before_readyz_200() {
        let health = Arc::new(ControllerHealth::new());
        let pod_gets = Arc::new(AtomicUsize::new(0));
        let pod_patches = Arc::new(AtomicUsize::new(0));
        let cleared = Arc::new(AtomicBool::new(false));

        let srv_health = Arc::clone(&health);
        let srv_gets = Arc::clone(&pod_gets);
        let srv_patches = Arc::clone(&pod_patches);
        let srv_cleared = Arc::clone(&cleared);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let srv_health = Arc::clone(&srv_health);
            let srv_gets = Arc::clone(&srv_gets);
            let srv_patches = Arc::clone(&srv_patches);
            let srv_cleared = Arc::clone(&srv_cleared);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        srv_gets.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            !srv_health.is_ready(),
                            "standby must stay 503 during initial self-label GET"
                        );
                        let labels = if srv_cleared.load(Ordering::SeqCst) {
                            serde_json::json!({ "app.kubernetes.io/component": "controller" })
                        } else {
                            serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })
                        };
                        return json_response(
                            200,
                            &pod_json("ctrl-self", Some("10"), Some(labels)),
                        );
                    }
                    if method == http::Method::PATCH {
                        srv_patches.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            !srv_health.is_ready(),
                            "standby must stay 503 until stale self-label PATCH completes"
                        );
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(
                            body.pointer("/metadata/labels/minkgw.dev~1leader"),
                            Some(&serde_json::Value::Null)
                        );
                        assert_eq!(
                            body.pointer("/metadata/resourceVersion"),
                            Some(&serde_json::json!("10"))
                        );
                        srv_cleared.store(true, Ordering::SeqCst);
                        return json_response(
                            200,
                            &pod_json(
                                "ctrl-self",
                                Some("11"),
                                Some(serde_json::json!({
                                    "app.kubernetes.io/component": "controller"
                                })),
                            ),
                        );
                    }
                }
                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    return json_response(
                        200,
                        &make_lease("other-leader", Timestamp::now(), 1, "5"),
                    );
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming {
                renew_deadline: Duration::from_secs(2),
                retry_period: Duration::from_millis(20),
                ..LeaseTiming::default()
            },
            Arc::new(LeaderMetrics::default()),
        );
        let shutdown = CancellationToken::new();
        let (health_addr, health_handle) =
            crate::health::spawn_health_server(local_listener().await, Arc::clone(&health))
                .await
                .unwrap();

        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_handle =
            tokio::spawn(async move { elector.acquire(acq_health, acq_shutdown, None).await });

        wait_http_status(health_addr, "/readyz", "200").await;
        assert_eq!(pod_gets.load(Ordering::SeqCst), 1);
        assert_eq!(pod_patches.load(Ordering::SeqCst), 1);

        shutdown.cancel();
        assert!(acq_handle.await.unwrap().is_none());
        health_handle.abort();
        let _ = health_handle.await;
    }

    #[tokio::test]
    async fn acquire_failed_self_label_clear_keeps_unready_still_polls_lease_and_retries() {
        let pod_patches = Arc::new(AtomicUsize::new(0));
        let lease_gets = Arc::new(AtomicUsize::new(0));
        let fail_patch = Arc::new(AtomicBool::new(true));
        let patch_failed_and_lease_polled = Arc::new(tokio::sync::Notify::new());

        let srv_patches = Arc::clone(&pod_patches);
        let srv_lease_gets = Arc::clone(&lease_gets);
        let srv_fail_patch = Arc::clone(&fail_patch);
        let srv_notify = Arc::clone(&patch_failed_and_lease_polled);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let srv_patches = Arc::clone(&srv_patches);
            let srv_lease_gets = Arc::clone(&srv_lease_gets);
            let srv_fail_patch = Arc::clone(&srv_fail_patch);
            let srv_notify = Arc::clone(&srv_notify);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        return json_response(
                            200,
                            &pod_json(
                                "ctrl-self",
                                Some("10"),
                                Some(serde_json::json!({
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "stale"
                                })),
                            ),
                        );
                    }
                    if method == http::Method::PATCH {
                        srv_patches.fetch_add(1, Ordering::SeqCst);
                        if srv_fail_patch.load(Ordering::SeqCst) {
                            return json_response(
                                500,
                                &status_error(500, "InternalError", "injected patch failure"),
                            );
                        }
                        return json_response(
                            200,
                            &pod_json(
                                "ctrl-self",
                                Some("11"),
                                Some(serde_json::json!({
                                    "app.kubernetes.io/component": "controller"
                                })),
                            ),
                        );
                    }
                }
                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    srv_lease_gets.fetch_add(1, Ordering::SeqCst);
                    if srv_patches.load(Ordering::SeqCst) >= 1 {
                        srv_notify.notify_waiters();
                    }
                    return json_response(
                        200,
                        &make_lease("other-leader", Timestamp::now(), 1, "5"),
                    );
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let metrics = Arc::new(LeaderMetrics::default());
        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming {
                renew_deadline: Duration::from_secs(2),
                retry_period: Duration::from_millis(20),
                ..LeaseTiming::default()
            },
            Arc::clone(&metrics),
        );
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();

        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_handle =
            tokio::spawn(async move { elector.acquire(acq_health, acq_shutdown, None).await });

        patch_failed_and_lease_polled.notified().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            !health.is_ready(),
            "failed self-label clear must keep standby /readyz=503"
        );
        assert!(
            lease_gets.load(Ordering::SeqCst) >= 1,
            "failed self-label clear must still poll try_acquire()"
        );
        assert!(
            !metrics
                .render()
                .contains("minkgw_controller_leader_label_sync_errors_total 0\n"),
            "label sync error metric must increment:\n{}",
            metrics.render()
        );

        fail_patch.store(false, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !health.is_ready() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for retry to clear self label"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(pod_patches.load(Ordering::SeqCst) >= 2);

        shutdown.cancel();
        assert!(acq_handle.await.unwrap().is_none());

        // Pod API errors must not block acquiring an open Lease.
        let lease_posts = Arc::new(AtomicUsize::new(0));
        let posts_srv = Arc::clone(&lease_posts);
        let free_svc = tower::service_fn(move |req: http::Request<Body>| {
            let posts_srv = Arc::clone(&posts_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    return json_response(500, &status_error(500, "InternalError", "pod api down"));
                }
                if path == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases"
                    && method == http::Method::POST
                {
                    posts_srv.fetch_add(1, Ordering::SeqCst);
                    return json_response(201, &make_lease("ctrl-self", Timestamp::now(), 0, "1"));
                }
                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    return json_response(404, &status_error(404, "NotFound", "lease missing"));
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let health2 = Arc::new(ControllerHealth::new());
        let shutdown2 = CancellationToken::new();
        let metrics2 = Arc::new(LeaderMetrics::default());
        let elector2 = LeaderElector::with_options(
            kube::Client::new(free_svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming {
                renew_deadline: Duration::from_secs(2),
                retry_period: Duration::from_millis(20),
                ..LeaseTiming::default()
            },
            metrics2,
        );
        let acq = tokio::time::timeout(
            Duration::from_secs(2),
            elector2.acquire(Arc::clone(&health2), shutdown2, None),
        )
        .await
        .expect("pod API error must not block Lease acquisition");
        assert!(acq.is_some());
        assert!(
            !health2.is_ready(),
            "newly acquired leader waits for promotion"
        );
        assert_eq!(lease_posts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_clean_pod_does_single_get_zero_patch_and_no_subsequent_pod_calls() {
        let pod_gets = Arc::new(AtomicUsize::new(0));
        let pod_patches = Arc::new(AtomicUsize::new(0));
        let lease_gets = Arc::new(AtomicUsize::new(0));

        let srv_gets = Arc::clone(&pod_gets);
        let srv_patches = Arc::clone(&pod_patches);
        let srv_lease_gets = Arc::clone(&lease_gets);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let srv_gets = Arc::clone(&srv_gets);
            let srv_patches = Arc::clone(&srv_patches);
            let srv_lease_gets = Arc::clone(&srv_lease_gets);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        srv_gets.fetch_add(1, Ordering::SeqCst);
                        return json_response(
                            200,
                            &pod_json(
                                "ctrl-self",
                                Some("10"),
                                Some(serde_json::json!({
                                    "app.kubernetes.io/component": "controller"
                                })),
                            ),
                        );
                    }
                    if method == http::Method::PATCH {
                        srv_patches.fetch_add(1, Ordering::SeqCst);
                        panic!("clean pod must never issue self-label PATCH");
                    }
                }
                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    srv_lease_gets.fetch_add(1, Ordering::SeqCst);
                    return json_response(
                        200,
                        &make_lease("other-leader", Timestamp::now(), 1, "5"),
                    );
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            Arc::new(LeaderMetrics::default()),
        );
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();

        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_handle =
            tokio::spawn(async move { elector.acquire(acq_health, acq_shutdown, None).await });

        for _ in 0..4 {
            crate::test_support::yield_many().await;
            tokio::time::advance(Duration::from_secs(2)).await;
        }
        crate::test_support::yield_many().await;

        assert!(health.is_ready());
        shutdown.cancel();
        assert!(acq_handle.await.unwrap().is_none());
        assert_eq!(pod_gets.load(Ordering::SeqCst), 1);
        assert_eq!(pod_patches.load(Ordering::SeqCst), 0);
        assert!(lease_gets.load(Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn acquire_same_pod_restart_clears_stale_label_before_reacquiring_lease_and_promotion_restores_it()
     {
        let health = Arc::new(ControllerHealth::new());
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let leader_label = Arc::new(Mutex::new(Some("true".to_string())));

        let srv_health = Arc::clone(&health);
        let srv_events = Arc::clone(&events);
        let srv_label = Arc::clone(&leader_label);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let srv_health = Arc::clone(&srv_health);
            let srv_events = Arc::clone(&srv_events);
            let srv_label = Arc::clone(&srv_label);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        srv_events.lock().unwrap().push("pod_get".into());
                        let mut labels = serde_json::Map::new();
                        labels.insert(
                            "app.kubernetes.io/component".into(),
                            serde_json::json!("controller"),
                        );
                        if let Some(v) = srv_label.lock().unwrap().as_ref() {
                            labels.insert(LEADER_LABEL_KEY.into(), serde_json::json!(v));
                        }
                        return json_response(
                            200,
                            &pod_json(
                                "ctrl-self",
                                Some("10"),
                                Some(serde_json::Value::Object(labels)),
                            ),
                        );
                    }
                    if method == http::Method::PATCH {
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        match body.pointer("/metadata/labels/minkgw.dev~1leader") {
                            Some(serde_json::Value::Null) => {
                                assert!(!srv_health.is_ready());
                                *srv_label.lock().unwrap() = None;
                                srv_events.lock().unwrap().push("pod_patch_clear".into());
                            }
                            Some(serde_json::Value::String(s)) if s == "true" => {
                                *srv_label.lock().unwrap() = Some("true".into());
                                srv_events.lock().unwrap().push("pod_patch_set".into());
                            }
                            other => panic!("unexpected patch value: {other:?}"),
                        }
                        return json_response(200, &pod_json("ctrl-self", Some("11"), None));
                    }
                }
                if path == "/api/v1/namespaces/minkgw-system/pods" && method == http::Method::GET {
                    srv_events.lock().unwrap().push("pod_list".into());
                    return json_response(
                        200,
                        &serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "PodList",
                            "metadata": { "resourceVersion": "1" },
                            "items": []
                        }),
                    );
                }
                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    if method == http::Method::GET {
                        srv_events.lock().unwrap().push("lease_get".into());
                        return json_response(
                            200,
                            &make_lease("ctrl-self", Timestamp::now(), 0, "5"),
                        );
                    }
                    if method == http::Method::PUT {
                        assert!(!srv_health.is_ready());
                        srv_events.lock().unwrap().push("lease_put".into());
                        return json_response(
                            200,
                            &make_lease("ctrl-self", Timestamp::now(), 0, "6"),
                        );
                    }
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            Arc::new(LeaderMetrics::default()),
        );
        let shutdown = CancellationToken::new();

        elector
            .acquire(Arc::clone(&health), shutdown, None)
            .await
            .expect("restarted holder must re-acquire its own Lease");
        assert!(
            !health.is_ready(),
            "/readyz must remain 503 after re-acquiring until promotion"
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["pod_get", "pod_patch_clear", "lease_get", "lease_put"]
        );

        elector.sync_label().await.unwrap();
        health.set_active_leader(true);
        assert!(health.is_ready());
        assert_eq!(leader_label.lock().unwrap().as_deref(), Some("true"));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "pod_get",
                "pod_patch_clear",
                "lease_get",
                "lease_put",
                "pod_get",
                "pod_list",
                "pod_patch_set",
            ]
        );
    }

    #[tokio::test]
    async fn acquire_self_label_409_reget_clean_skips_second_patch() {
        let pod_gets = Arc::new(AtomicUsize::new(0));
        let pod_patches = Arc::new(AtomicUsize::new(0));

        let srv_gets = Arc::clone(&pod_gets);
        let srv_patches = Arc::clone(&pod_patches);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let srv_gets = Arc::clone(&srv_gets);
            let srv_patches = Arc::clone(&srv_patches);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        let g = srv_gets.fetch_add(1, Ordering::SeqCst);
                        let pod = if g == 0 {
                            pod_json(
                                "ctrl-self",
                                Some("10"),
                                Some(serde_json::json!({
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                })),
                            )
                        } else {
                            // Sibling already cleared our stale label before re-GET.
                            pod_json(
                                "ctrl-self",
                                Some("11"),
                                Some(serde_json::json!({
                                    "app.kubernetes.io/component": "controller"
                                })),
                            )
                        };
                        return json_response(200, &pod);
                    }
                    if method == http::Method::PATCH {
                        let p = srv_patches.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(p, 0, "re-GET showing clean label must skip second PATCH");
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(
                            body.pointer("/metadata/resourceVersion"),
                            Some(&serde_json::json!("10"))
                        );
                        return json_response(409, &status_error(409, "Conflict", "stale rv"));
                    }
                }
                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    return json_response(
                        200,
                        &make_lease("other-leader", Timestamp::now(), 1, "5"),
                    );
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let metrics = Arc::new(LeaderMetrics::default());
        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming {
                renew_deadline: Duration::from_secs(2),
                retry_period: Duration::from_millis(20),
                ..LeaseTiming::default()
            },
            Arc::clone(&metrics),
        );
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();

        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_handle =
            tokio::spawn(async move { elector.acquire(acq_health, acq_shutdown, None).await });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !health.is_ready() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for standby readiness after 409 re-GET"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        shutdown.cancel();
        assert!(acq_handle.await.unwrap().is_none());
        assert_eq!(pod_gets.load(Ordering::SeqCst), 2);
        assert_eq!(pod_patches.load(Ordering::SeqCst), 1);
        assert!(
            metrics
                .render()
                .contains("minkgw_controller_leader_label_sync_errors_total 0\n")
        );
    }

    #[tokio::test]
    async fn acquire_shutdown_interrupts_stalled_self_label_get_promptly() {
        let get_started = Arc::new(tokio::sync::Notify::new());
        let lease_gets = Arc::new(AtomicUsize::new(0));

        let srv_started = Arc::clone(&get_started);
        let srv_lease_gets = Arc::clone(&lease_gets);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let srv_started = Arc::clone(&srv_started);
            let srv_lease_gets = Arc::clone(&srv_lease_gets);
            async move {
                let path = req.uri().path().to_string();
                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    srv_started.notify_one();
                    std::future::pending::<()>().await;
                }
                srv_lease_gets.fetch_add(1, Ordering::SeqCst);
                json_response(404, &status_error(404, "NotFound", "unexpected"))
            }
        });

        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            Arc::new(LeaderMetrics::default()),
        );
        let health = Arc::new(ControllerHealth::new());
        let shutdown = CancellationToken::new();

        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_handle =
            tokio::spawn(async move { elector.acquire(acq_health, acq_shutdown, None).await });

        get_started.notified().await;
        shutdown.cancel();

        let res = tokio::time::timeout(Duration::from_millis(200), acq_handle)
            .await
            .expect("SIGTERM must interrupt stalled self-label GET immediately")
            .unwrap();
        assert!(res.is_none());
        assert_eq!(lease_gets.load(Ordering::SeqCst), 0);
        assert!(!health.is_ready());
    }

    #[tokio::test]
    async fn with_clock_uses_injected_monotonic_clock_and_wall_origin() {
        let clock = Arc::new(crate::clock::TestClock::new());
        let wall_origin: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let state = MockLeaseState::new(None);
        let elector = LeaderElector::with_clock(
            mock_lease_client(Arc::clone(&state)),
            test_leader_config("clock-leader", false),
            LeaseTiming::default(),
            Arc::new(LeaderMetrics::default()),
            Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            Some(wall_origin),
        );
        clock.advance(Duration::from_secs(5));
        assert_eq!(elector.clock().now().as_duration(), Duration::from_secs(5));

        let acq = elector
            .acquire(
                Arc::new(ControllerHealth::new()),
                CancellationToken::new(),
                None,
            )
            .await
            .expect("should acquire lease with injected clock");
        assert_eq!(acq.acquired_at.as_duration(), Duration::from_secs(5));

        let live = state.lock().unwrap().live.clone().unwrap();
        assert_eq!(live["spec"]["renewTime"], "2026-01-01T00:00:05.000000Z");
    }
}
