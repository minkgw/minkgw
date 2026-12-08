use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};

use crate::health::{
    ControllerHealth, GrpcTlsPaths, ShutdownToken, ValidatedGrpcTls, preflight_grpc_tls,
};
use crate::status::with_write_timeout;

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

/// Timing parameters for Lease acquisition, renewal deadline fencing, and retries.
#[derive(Debug, Clone, Copy)]
pub struct LeaseTiming {
    pub lease_duration_secs: i32,
    pub renew_deadline: Duration,
    pub retry_period: Duration,
}

impl Default for LeaseTiming {
    fn default() -> Self {
        Self {
            lease_duration_secs: LEASE_DURATION_SECONDS,
            renew_deadline: Duration::from_secs(RENEW_DEADLINE_SECS),
            retry_period: Duration::from_secs(RETRY_PERIOD_SECS),
        }
    }
}

/// Controller leader-election Prometheus metrics exposed on `:8082/metrics`.
#[derive(Default, Debug)]
pub struct LeaderMetrics {
    is_leader: AtomicBool,
    lease_transitions_total: AtomicU64,
    lease_renew_errors_total: AtomicU64,
    leader_label_sync_errors_total: AtomicU64,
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
        format!(
            "# TYPE minkgw_controller_is_leader gauge\n\
             minkgw_controller_is_leader {is_leader}\n\
             # TYPE minkgw_controller_lease_transitions_total counter\n\
             minkgw_controller_lease_transitions_total {transitions}\n\
             # TYPE minkgw_controller_lease_renew_errors_total counter\n\
             minkgw_controller_lease_renew_errors_total {renew_errors}\n\
             # TYPE minkgw_controller_leader_label_sync_errors_total counter\n\
             minkgw_controller_leader_label_sync_errors_total {label_errors}\n"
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

fn now_micro_time() -> MicroTime {
    MicroTime(Timestamp::now())
}

/// Local monotonic observation of another holder's Lease record (`client-go` style).
/// Never compares remote `renewTime` against local wall-clock `Timestamp::now()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseObservation {
    pub holder_identity: String,
    pub renew_time: Option<Timestamp>,
    pub lease_transitions: i32,
    pub observed_at: tokio::time::Instant,
}

impl LeaseObservation {
    pub fn can_take_over(
        observation: &mut Option<Self>,
        holder: &str,
        renew_time: Option<Timestamp>,
        transitions: i32,
        lease_duration_secs: i32,
        now: tokio::time::Instant,
    ) -> bool {
        if holder.is_empty() {
            *observation = None;
            return true;
        }

        if let Some(prev) = observation.as_ref()
            && prev.holder_identity == holder
            && prev.renew_time == renew_time
            && prev.lease_transitions == transitions
        {
            let duration = Duration::from_secs(lease_duration_secs.max(0) as u64);
            return now.saturating_duration_since(prev.observed_at) >= duration;
        }

        *observation = Some(Self {
            holder_identity: holder.to_string(),
            renew_time,
            lease_transitions: transitions,
            observed_at: now,
        });
        false
    }
}

/// Attempt to acquire (or reclaim) the Lease using optimistic `resourceVersion` CAS.
async fn try_acquire(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
    observation: &mut Option<LeaseObservation>,
    timing: LeaseTiming,
) -> Result<bool, kube::Error> {
    let pp = PostParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };

    match leases.get(lease_name).await {
        Ok(existing) => {
            let spec = existing.spec.as_ref();
            let holder = spec
                .and_then(|s| s.holder_identity.as_deref())
                .unwrap_or("");
            let renew_time = spec.and_then(|s| s.renew_time.as_ref()).map(|t| t.0);
            let transitions = spec.and_then(|s| s.lease_transitions).unwrap_or(0);
            let duration_secs = spec
                .and_then(|s| s.lease_duration_seconds)
                .unwrap_or(timing.lease_duration_secs);

            if holder == identity {
                let mut updated = existing;
                updated.metadata.name = Some(lease_name.to_string());
                let updated_spec = updated.spec.get_or_insert_with(LeaseSpec::default);
                let now = now_micro_time();
                updated_spec.holder_identity = Some(identity.to_string());
                if updated_spec.acquire_time.is_none() {
                    updated_spec.acquire_time = Some(now.clone());
                }
                updated_spec.renew_time = Some(now);
                updated_spec.lease_duration_seconds = Some(timing.lease_duration_secs);
                updated_spec.lease_transitions.get_or_insert(0);

                return match leases.replace(lease_name, &pp, &updated).await {
                    Ok(_) => Ok(true),
                    Err(kube::Error::Api(ae)) if ae.code == 404 || ae.code == 409 => Ok(false),
                    Err(e) => Err(e),
                };
            }

            if !LeaseObservation::can_take_over(
                observation,
                holder,
                renew_time,
                transitions,
                duration_secs,
                tokio::time::Instant::now(),
            ) {
                return Ok(false);
            }

            let mut updated = existing;
            updated.metadata.name = Some(lease_name.to_string());
            let updated_spec = updated.spec.get_or_insert_with(LeaseSpec::default);
            let now = now_micro_time();
            updated_spec.holder_identity = Some(identity.to_string());
            updated_spec.acquire_time = Some(now.clone());
            updated_spec.renew_time = Some(now);
            updated_spec.lease_duration_seconds = Some(timing.lease_duration_secs);
            updated_spec.lease_transitions = Some(transitions + 1);

            match leases.replace(lease_name, &pp, &updated).await {
                Ok(_) => {
                    *observation = None;
                    Ok(true)
                }
                Err(kube::Error::Api(ae)) if ae.code == 404 || ae.code == 409 => Ok(false),
                Err(e) => Err(e),
            }
        }
        Err(kube::Error::Api(ae)) if ae.code == 404 => {
            let now = now_micro_time();
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(lease_name.to_string()),
                    ..Default::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(identity.to_string()),
                    acquire_time: Some(now.clone()),
                    renew_time: Some(now),
                    lease_duration_seconds: Some(timing.lease_duration_secs),
                    lease_transitions: Some(0),
                    ..Default::default()
                }),
            };
            match leases.create(&pp, &lease).await {
                Ok(_) => {
                    *observation = None;
                    Ok(true)
                }
                Err(kube::Error::Api(ae)) if ae.code == 409 => Ok(false),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// Renew an actively held Lease using optimistic `resourceVersion` CAS.
/// Returns `Ok(false)` immediately if the Lease vanished, another holder owns it,
/// or `replace()` hits `409 Conflict`. Caller must bound the entire call with
/// `tokio::time::timeout_at(deadline, ...)`.
async fn try_renew(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
    timing: LeaseTiming,
) -> Result<bool, kube::Error> {
    let pp = PostParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };

    let existing = match leases.get(lease_name).await {
        Ok(existing) => existing,
        Err(kube::Error::Api(ae)) if ae.code == 404 => return Ok(false),
        Err(e) => return Err(e),
    };

    let holder = existing
        .spec
        .as_ref()
        .and_then(|s| s.holder_identity.as_deref())
        .unwrap_or("");
    if holder != identity {
        return Ok(false);
    }

    let mut updated = existing;
    updated.metadata.name = Some(lease_name.to_string());
    let spec = updated.spec.get_or_insert_with(LeaseSpec::default);
    spec.renew_time = Some(now_micro_time());
    spec.lease_duration_seconds = Some(timing.lease_duration_secs);

    match leases.replace(lease_name, &pp, &updated).await {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(ae)) if ae.code == 404 || ae.code == 409 => Ok(false),
        Err(e) => Err(e),
    }
}

/// Read-only ownership check used during voluntary shutdown so the outgoing
/// leader never extends the Lease via `PUT` while draining, yet fences
/// immediately if the Lease is deleted or acquired by another holder.
async fn check_lease_ownership(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
) -> Result<bool, kube::Error> {
    match leases.get(lease_name).await {
        Ok(existing) => {
            let holder = existing
                .spec
                .as_ref()
                .and_then(|s| s.holder_identity.as_deref())
                .unwrap_or("");
            Ok(holder == identity)
        }
        Err(kube::Error::Api(ae)) if ae.code == 404 => Ok(false),
        Err(e) => Err(e),
    }
}

/// Release the Lease on graceful shutdown using CAS `replace()` so the successor
/// can acquire it promptly without clobbering another leader's Lease.
pub async fn release_lease(client: kube::Client, config: &LeaderElectionConfig) {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);
    let release_fut = async {
        let existing = match leases.get(&config.lease_name).await {
            Ok(existing) => existing,
            Err(kube::Error::Api(ae)) if ae.code == 404 => return,
            Err(e) => {
                log::warn!("leader election: could not read lease before release: {e}");
                return;
            }
        };
        let held_by_us = existing
            .spec
            .as_ref()
            .and_then(|s| s.holder_identity.as_deref())
            .is_some_and(|h| h == config.identity);
        if !held_by_us {
            return;
        }

        let mut released = existing;
        released.metadata.name = Some(config.lease_name.clone());
        let spec = released.spec.get_or_insert_with(LeaseSpec::default);
        spec.holder_identity = Some(String::new());
        spec.renew_time = Some(now_micro_time());
        spec.lease_duration_seconds = Some(1);

        let pp = PostParams {
            field_manager: Some(FIELD_MANAGER.to_string()),
            ..Default::default()
        };
        match leases.replace(&config.lease_name, &pp, &released).await {
            Ok(_) => log::info!(
                "leader election: released lease {}/{}",
                config.namespace,
                config.lease_name
            ),
            Err(kube::Error::Api(ae)) if ae.code == 404 || ae.code == 409 => {
                log::debug!(
                    "leader election: lease {}/{} changed before release completed ({})",
                    config.namespace,
                    config.lease_name,
                    ae.code
                );
            }
            Err(e) => log::warn!("leader election: failed to release lease: {e}"),
        }
    };

    if tokio::time::timeout(RELEASE_LEASE_TIMEOUT, release_fut)
        .await
        .is_err()
    {
        log::warn!(
            "leader election: timed out releasing lease {}/{}",
            config.namespace,
            config.lease_name
        );
    }
}

/// Remove any stale `minkgw.dev/leader` labels on sibling controller Pods and
/// set `minkgw.dev/leader: "true"` on the active leader Pod.
pub async fn sync_leader_pod_label(
    client: &kube::Client,
    config: &LeaderElectionConfig,
) -> Result<(), kube::Error> {
    match sync_leader_pod_label_inner(client, config).await {
        Ok(()) => Ok(()),
        Err(err) => {
            LEADER_METRICS.inc_label_sync_errors();
            Err(err)
        }
    }
}

async fn sync_leader_pod_label_inner(
    client: &kube::Client,
    config: &LeaderElectionConfig,
) -> Result<(), kube::Error> {
    let Some((pod_name, pod_selector)) = config.leader_label_target() else {
        log::debug!(
            "leader election: POD_NAME or CONTROLLER_POD_SELECTOR unset, skipping leader pod label sync"
        );
        return Ok(());
    };

    let pods: Api<Pod> = Api::namespaced(client.clone(), &config.namespace);
    let mut self_pod = with_write_timeout("get leader pod", pods.get(pod_name)).await?;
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
    let labeled = with_write_timeout(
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
        match with_write_timeout(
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
            Err(kube::Error::Api(ae)) if ae.code == 404 => {}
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
        match with_write_timeout(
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
            Err(kube::Error::Api(ae)) if ae.code == 409 && attempt == 0 => {
                log::debug!(
                    "leader election: conflict setting {} label on pod {}/{}; retrying once",
                    LEADER_LABEL_KEY,
                    config.namespace,
                    pod_name
                );
                self_pod = with_write_timeout("get leader pod", pods.get(pod_name)).await?;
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

/// Remove `minkgw.dev/leader` from the active Pod during shutdown or leadership loss
/// using the default timeout (`LABEL_CLEANUP_TIMEOUT`).
pub async fn clear_leader_pod_label(client: &kube::Client, config: &LeaderElectionConfig) {
    clear_leader_pod_label_with_timeout(client, config, LABEL_CLEANUP_TIMEOUT).await;
}

/// Remove `minkgw.dev/leader` from the active Pod with a caller-specified timeout.
pub async fn clear_leader_pod_label_with_timeout(
    client: &kube::Client,
    config: &LeaderElectionConfig,
    timeout: Duration,
) {
    let Some((pod_name, pod_selector)) = config.leader_label_target() else {
        return;
    };
    let pods: Api<Pod> = Api::namespaced(client.clone(), &config.namespace);
    let pp = PatchParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };

    let cleanup = async {
        for attempt in 0..2 {
            let self_pod = match pods.get(pod_name).await {
                Ok(pod) => pod,
                Err(kube::Error::Api(ae)) if ae.code == 404 => {
                    log::debug!(
                        "leader election: pod {}/{} already absent while clearing {} label",
                        config.namespace,
                        pod_name,
                        LEADER_LABEL_KEY
                    );
                    return;
                }
                Err(e) => {
                    LEADER_METRICS.inc_label_sync_errors();
                    log::warn!(
                        "leader election: failed to inspect pod {}/{} before clearing {} label: {}",
                        config.namespace,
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
                    config.namespace,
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
                        config.namespace,
                        pod_name
                    );
                    return;
                }
                Err(kube::Error::Api(ae)) if ae.code == 404 => {
                    log::debug!(
                        "leader election: pod {}/{} already absent while clearing {} label",
                        config.namespace,
                        pod_name,
                        LEADER_LABEL_KEY
                    );
                    return;
                }
                Err(kube::Error::Api(ae)) if ae.code == 409 && attempt == 0 => {
                    log::debug!(
                        "leader election: conflict clearing {} label on pod {}/{}; retrying once",
                        LEADER_LABEL_KEY,
                        config.namespace,
                        pod_name
                    );
                    continue;
                }
                Err(e) => {
                    LEADER_METRICS.inc_label_sync_errors();
                    log::warn!(
                        "leader election: failed to clear {} label from pod {}/{}: {}",
                        LEADER_LABEL_KEY,
                        config.namespace,
                        pod_name,
                        e
                    );
                    return;
                }
            }
        }
    };

    if tokio::time::timeout(timeout, cleanup).await.is_err() {
        LEADER_METRICS.inc_label_sync_errors();
        log::warn!(
            "leader election: timed out clearing {} label from pod {}/{}",
            LEADER_LABEL_KEY,
            config.namespace,
            pod_name
        );
    }
}

/// Result of winning the controller Lease, carrying the monotonic timestamp of
/// the winning attempt start and the already-validated gRPC TLS config.
#[derive(Clone, Debug)]
pub struct LeaseAcquisition {
    pub acquired_at: tokio::time::Instant,
    pub grpc_tls: Option<ValidatedGrpcTls>,
}

/// Block interruptibly until this instance acquires the Lease or `shutdown` fires.
///
/// Returns `Some(LeaseAcquisition)` on Lease acquisition (anchored to the start
/// of the winning API attempt) or `None` when interrupted by shutdown.
pub async fn acquire_lease(
    client: kube::Client,
    config: &LeaderElectionConfig,
    health: Arc<ControllerHealth>,
    shutdown: ShutdownToken,
    tls_paths: Option<GrpcTlsPaths>,
) -> Option<LeaseAcquisition> {
    acquire_lease_with_options(
        client,
        config,
        health,
        shutdown,
        tls_paths,
        LeaseTiming::default(),
        &LEADER_METRICS,
    )
    .await
}

pub async fn acquire_lease_with_options(
    client: kube::Client,
    config: &LeaderElectionConfig,
    health: Arc<ControllerHealth>,
    shutdown: ShutdownToken,
    tls_paths: Option<GrpcTlsPaths>,
    timing: LeaseTiming,
    metrics: &LeaderMetrics,
) -> Option<LeaseAcquisition> {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);
    let mut observation: Option<LeaseObservation> = None;

    loop {
        if shutdown.is_cancelled() {
            return None;
        }

        let validated_tls = match preflight_grpc_tls(tls_paths.as_ref()) {
            Ok(tls) => tls,
            Err(msg) => {
                health.set_standby_ready(false);
                log::warn!("leader election: gRPC TLS preflight failed: {msg}; waiting...");
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return None,
                    _ = tokio::time::sleep(timing.retry_period) => continue,
                }
            }
        };

        let attempt_started = tokio::time::Instant::now();
        let res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return None,
            res = tokio::time::timeout(
                timing.renew_deadline,
                try_acquire(
                    &leases,
                    &config.lease_name,
                    &config.identity,
                    &mut observation,
                    timing,
                ),
            ) => res,
        };

        match res {
            Ok(Ok(true)) => {
                health.set_standby_ready(true);
                health.mark_lease_acquired();
                metrics.set_is_leader(true);
                log::info!(
                    "leader election: acquired lease {}/{} (identity={})",
                    config.namespace,
                    config.lease_name,
                    config.identity
                );
                return Some(LeaseAcquisition {
                    acquired_at: attempt_started,
                    grpc_tls: validated_tls,
                });
            }
            Ok(Ok(false)) => {
                health.set_standby_ready(true);
                log::info!(
                    "leader election: another instance holds lease {}/{}, waiting...",
                    config.namespace,
                    config.lease_name
                );
            }
            Ok(Err(e)) => {
                health.set_standby_ready(false);
                log::warn!("leader election: lease acquisition error: {e}, retrying...");
            }
            Err(_elapsed) => {
                health.set_standby_ready(false);
                log::warn!(
                    "leader election: lease acquisition attempt timed out after {:?}, retrying...",
                    timing.renew_deadline
                );
            }
        }

        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return None,
            _ = tokio::time::sleep(timing.retry_period) => {}
        }
    }
}

/// Spawn the monotonic-deadline Lease renewal loop.
///
/// Anchors `last_renewed_ok` to `attempt_started` so stalled or slow API responses
/// cannot extend the renewal budget past `RENEW_DEADLINE_SECS` (`10s`). Flips
/// the returned `watch::Receiver<bool>` to `false` immediately on Lease loss,
/// CAS `409`, or deadline expiration.
pub fn spawn_renewal_task(
    client: kube::Client,
    config: &LeaderElectionConfig,
    acquired_at: tokio::time::Instant,
    stop_renewing: ShutdownToken,
    shutdown: ShutdownToken,
) -> (
    tokio::sync::watch::Receiver<bool>,
    tokio::task::JoinHandle<()>,
) {
    spawn_renewal_task_with_options(
        client,
        config,
        acquired_at,
        stop_renewing,
        shutdown,
        LeaseTiming::default(),
        Arc::clone(&LEADER_METRICS),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_renewal_task_with_options(
    client: kube::Client,
    config: &LeaderElectionConfig,
    acquired_at: tokio::time::Instant,
    stop_renewing: ShutdownToken,
    shutdown: ShutdownToken,
    timing: LeaseTiming,
    metrics: Arc<LeaderMetrics>,
) -> (
    tokio::sync::watch::Receiver<bool>,
    tokio::task::JoinHandle<()>,
) {
    let (leader_tx, leader_rx) = tokio::sync::watch::channel(true);
    let namespace = config.namespace.clone();
    let lease_name = config.lease_name.clone();
    let identity = config.identity.clone();

    let handle = tokio::spawn(async move {
        let leases: Api<Lease> = Api::namespaced(client, &namespace);
        let mut last_renewed_ok = acquired_at;
        let mut last_ok_probe = acquired_at;
        let mut last_was_error = false;

        loop {
            if shutdown.is_cancelled() {
                return;
            }
            let deadline = last_renewed_ok + timing.renew_deadline;
            let now = tokio::time::Instant::now();
            if now >= deadline {
                log::error!(
                    "leader election: renewal deadline ({:?}) exceeded for {}/{}, fencing",
                    timing.renew_deadline,
                    namespace,
                    lease_name
                );
                metrics.set_is_leader(false);
                let _ = leader_tx.send(false);
                return;
            }

            let next_attempt = if last_was_error {
                (now + timing.retry_period).min(deadline)
            } else {
                (last_ok_probe + timing.retry_period).min(deadline)
            };

            if next_attempt > now {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep_until(next_attempt) => {}
                }
            }
            if shutdown.is_cancelled() {
                return;
            }

            let attempt_started = tokio::time::Instant::now();
            if attempt_started >= deadline {
                log::error!(
                    "leader election: renewal deadline ({:?}) reached before attempt for {}/{}, fencing",
                    timing.renew_deadline,
                    namespace,
                    lease_name
                );
                metrics.set_is_leader(false);
                let _ = leader_tx.send(false);
                return;
            }

            let read_only = stop_renewing.is_cancelled();
            let res = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                res = tokio::time::timeout_at(
                    deadline,
                    async {
                        if read_only {
                            check_lease_ownership(&leases, &lease_name, &identity).await
                        } else {
                            try_renew(&leases, &lease_name, &identity, timing).await
                        }
                    },
                ) => res,
            };

            match res {
                Ok(Ok(true)) => {
                    last_ok_probe = attempt_started;
                    if !read_only {
                        last_renewed_ok = attempt_started;
                    }
                    last_was_error = false;
                    log::debug!(
                        "leader election: {} lease {}/{}",
                        if read_only {
                            "verified ownership of"
                        } else {
                            "renewed"
                        },
                        namespace,
                        lease_name
                    );
                }
                Ok(Ok(false)) => {
                    log::error!(
                        "leader election: lost lease {}/{} (held by another instance or CAS conflict), fencing",
                        namespace,
                        lease_name
                    );
                    metrics.set_is_leader(false);
                    let _ = leader_tx.send(false);
                    return;
                }
                Ok(Err(e)) => {
                    last_was_error = true;
                    metrics.inc_renew_errors();
                    log::warn!(
                        "leader election: transient {} error for {}/{}: {}; retrying before deadline",
                        if read_only {
                            "ownership probe"
                        } else {
                            "renewal"
                        },
                        namespace,
                        lease_name,
                        e
                    );
                }
                Err(_elapsed) => {
                    metrics.inc_renew_errors();
                    log::error!(
                        "leader election: {} attempt timed out at {:?} deadline for {}/{}, fencing",
                        if read_only {
                            "ownership probe"
                        } else {
                            "renewal"
                        },
                        timing.renew_deadline,
                        namespace,
                        lease_name
                    );
                    metrics.set_is_leader(false);
                    let _ = leader_tx.send(false);
                    return;
                }
            }
        }
    });

    (leader_rx, handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn test_cfg(identity: &str) -> LeaderElectionConfig {
        LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.to_string(),
            namespace: "minkgw-system".to_string(),
            identity: identity.to_string(),
            pod_name: None,
            pod_selector: None,
        }
    }

    #[derive(Clone, Copy)]
    enum StallMode {
        None,
        StallAllGets,
        StallPutsAfter {
            commit_delay: Duration,
            response_delay: Duration,
            stall_after_commits: usize,
        },
        DelayFirstPutThenStallAll {
            commit_delay: Duration,
            response_delay: Duration,
        },
    }

    struct MockLeaseState {
        live: Option<serde_json::Value>,
        next_rv: u64,
        put_count: usize,
        commit_count: usize,
        conflict_count: usize,
        stall: StallMode,
        conflict_next_put: bool,
    }

    impl MockLeaseState {
        fn new(initial: Option<serde_json::Value>) -> Arc<Mutex<Self>> {
            Arc::new(Mutex::new(Self {
                live: initial,
                next_rv: 10,
                put_count: 0,
                commit_count: 0,
                conflict_count: 0,
                stall: StallMode::None,
                conflict_next_put: false,
            }))
        }
    }

    fn mock_lease_client(state: Arc<Mutex<MockLeaseState>>) -> kube::Client {
        use kube::client::Body;

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let state = Arc::clone(&state);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                let json_resp = |status: u16, val: &serde_json::Value| {
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(val).unwrap()))
                            .unwrap(),
                    )
                };

                if path == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases"
                    && method == http::Method::POST
                {
                    let bytes = req.into_body().collect_bytes().await.unwrap();
                    let mut obj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let mut guard = state.lock().unwrap();
                    if guard.live.is_some() {
                        guard.conflict_count += 1;
                        return json_resp(
                            409,
                            &serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "AlreadyExists",
                                "code": 409
                            }),
                        );
                    }
                    guard.next_rv += 1;
                    let rv = guard.next_rv.to_string();
                    obj["metadata"]["resourceVersion"] = serde_json::json!(rv);
                    obj["metadata"]["namespace"] = serde_json::json!("minkgw-system");
                    guard.live = Some(obj.clone());
                    return json_resp(201, &obj);
                }

                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    if method == http::Method::GET {
                        let stall = state.lock().unwrap().stall;
                        if matches!(stall, StallMode::StallAllGets) {
                            std::future::pending::<()>().await;
                        }
                        let guard = state.lock().unwrap();
                        if let Some(ref obj) = guard.live {
                            return json_resp(200, obj);
                        }
                        return json_resp(
                            404,
                            &serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }),
                        );
                    }

                    if method == http::Method::PUT {
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let mut obj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        let (stall, prior_commits) = {
                            let mut guard = state.lock().unwrap();
                            guard.put_count += 1;
                            (guard.stall, guard.commit_count)
                        };

                        let (commit_delay, response_delay) = match stall {
                            StallMode::StallPutsAfter {
                                commit_delay,
                                response_delay,
                                stall_after_commits,
                            } => {
                                if prior_commits >= stall_after_commits {
                                    std::future::pending::<()>().await;
                                    unreachable!()
                                }
                                (commit_delay, response_delay)
                            }
                            StallMode::DelayFirstPutThenStallAll {
                                commit_delay,
                                response_delay,
                            } => {
                                if prior_commits >= 1 {
                                    std::future::pending::<()>().await;
                                    unreachable!()
                                }
                                (commit_delay, response_delay)
                            }
                            _ => (Duration::ZERO, Duration::ZERO),
                        };

                        if !commit_delay.is_zero() {
                            tokio::time::sleep(commit_delay).await;
                        }

                        let resp_obj = {
                            let mut guard = state.lock().unwrap();
                            if guard.conflict_next_put {
                                guard.conflict_next_put = false;
                                guard.conflict_count += 1;
                                return json_resp(
                                    409,
                                    &serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Conflict",
                                        "code": 409
                                    }),
                                );
                            }
                            let sent_rv = obj
                                .pointer("/metadata/resourceVersion")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let current_rv = guard
                                .live
                                .as_ref()
                                .and_then(|l| l.pointer("/metadata/resourceVersion"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            if sent_rv != current_rv {
                                guard.conflict_count += 1;
                                return json_resp(
                                    409,
                                    &serde_json::json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "message": format!("stale rv {sent_rv} != {current_rv}"),
                                        "reason": "Conflict",
                                        "code": 409
                                    }),
                                );
                            }
                            guard.next_rv += 1;
                            let next_rv = guard.next_rv.to_string();
                            obj["metadata"]["resourceVersion"] = serde_json::json!(next_rv);
                            guard.commit_count += 1;
                            guard.live = Some(obj.clone());
                            obj
                        };

                        if response_delay > commit_delay {
                            tokio::time::sleep(response_delay - commit_delay).await;
                        }
                        return json_resp(200, &resp_obj);
                    }
                }

                panic!("unexpected Lease API request: {method} {path}");
            }
        });

        kube::Client::new(svc, "minkgw-system")
    }

    fn make_lease(
        holder: &str,
        renew_time: Timestamp,
        transitions: i32,
        rv: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {
                "name": "minkgw-controller",
                "namespace": "minkgw-system",
                "resourceVersion": rv
            },
            "spec": {
                "holderIdentity": holder,
                "acquireTime": renew_time.to_string(),
                "renewTime": renew_time.to_string(),
                "leaseDurationSeconds": LEASE_DURATION_SECONDS,
                "leaseTransitions": transitions
            }
        })
    }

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
        assert!(text.contains("minkgw_controller_leader_label_sync_errors_total 1\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn lease_observation_handles_release_expiry_and_resets_on_change() {
        let mut obs = None;
        let t0 = tokio::time::Instant::now();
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
            tokio::time::Instant::now()
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            None,
            1,
            15,
            tokio::time::Instant::now()
        ));

        // First observation of active holder with renewTime -> resets observed_at, returns false.
        let t1 = tokio::time::Instant::now();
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
            tokio::time::Instant::now()
        ));

        // Observed renewTime advanced -> resets observed_at!
        let t_renew = tokio::time::Instant::now();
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
            tokio::time::Instant::now()
        ));

        // Full 15s since ts2 observed -> free for takeover.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(LeaseObservation::can_take_over(
            &mut obs,
            "leader-a",
            Some(ts2),
            1,
            15,
            tokio::time::Instant::now()
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn test_a_stalled_renewal_get_and_put_fence_at_10s_deadline() {
        for mode in [
            StallMode::StallAllGets,
            StallMode::StallPutsAfter {
                commit_delay: Duration::ZERO,
                response_delay: Duration::ZERO,
                stall_after_commits: 0,
            },
        ] {
            let state =
                MockLeaseState::new(Some(make_lease("leader-a", Timestamp::now(), 0, "10")));
            state.lock().unwrap().stall = mode;
            let client = mock_lease_client(Arc::clone(&state));
            let metrics = Arc::new(LeaderMetrics::default());
            metrics.set_is_leader(true);
            let shutdown = ShutdownToken::new();
            let acquired_at = tokio::time::Instant::now();

            let (mut leader_lost_rx, renewal_handle) = spawn_renewal_task_with_options(
                client,
                &test_cfg("leader-a"),
                acquired_at,
                ShutdownToken::new(),
                shutdown.clone(),
                LeaseTiming::default(),
                Arc::clone(&metrics),
            );

            // At t = 9.9s (just before RENEW_DEADLINE_SECS = 10s), still leader.
            tokio::time::advance(Duration::from_millis(9_900)).await;
            tokio::task::yield_now().await;
            assert!(
                *leader_lost_rx.borrow(),
                "must remain leader up to 9.9s before 10s deadline"
            );

            // Advance past 10.0s deadline -> aborts mid-attempt and fences immediately.
            tokio::time::advance(Duration::from_millis(200)).await;
            leader_lost_rx.changed().await.unwrap();
            assert!(!*leader_lost_rx.borrow(), "must fence at 10s deadline");
            assert!(!metrics.is_leader());
            assert_eq!(metrics.renew_errors(), 1);
            renewal_handle.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_b_delayed_success_renewal_anchors_at_attempt_started_with_zero_overlap() {
        let initial_ts = Timestamp::now() - Duration::from_secs(5);
        let state = MockLeaseState::new(Some(make_lease("leader-a", initial_ts, 1, "10")));
        state.lock().unwrap().stall = StallMode::DelayFirstPutThenStallAll {
            commit_delay: Duration::from_secs(2),
            response_delay: Duration::from_secs(9),
        };
        let state_b = Arc::clone(&state);

        // Leader A starts initial renewal/acquire attempt at t = 0s: commits at t = 2s,
        // receives 200 OK at t = 9s, then all subsequent PUTs stall.
        let client_a = mock_lease_client(Arc::clone(&state));
        let client_b = mock_lease_client(state_b);

        let metrics_a = Arc::new(LeaderMetrics::default());
        let health_a = Arc::new(ControllerHealth::new());
        let shutdown_a = ShutdownToken::new();

        // Part 1: Delayed-success initial acquire_lease (t=0s start -> t=2s commit -> t=9s 200 OK -> t=10s fence).
        let health_b = Arc::new(ControllerHealth::new());
        let shutdown_b = ShutdownToken::new();
        let metrics_b = Arc::new(LeaderMetrics::default());

        let t0 = tokio::time::Instant::now();
        let cfg_a = test_cfg("leader-a");
        let acquired_a = acquire_lease_with_options(
            client_a.clone(),
            &cfg_a,
            Arc::clone(&health_a),
            shutdown_a.clone(),
            None,
            LeaseTiming::default(),
            &metrics_a,
        );

        let client_b_for_task = client_b.clone();
        let standby_task = tokio::spawn(async move {
            let cfg_b = test_cfg("standby-b");
            let acquired_b = acquire_lease_with_options(
                client_b_for_task,
                &cfg_b,
                health_b,
                shutdown_b,
                None,
                LeaseTiming::default(),
                &metrics_b,
            )
            .await
            .unwrap();
            (acquired_b, tokio::time::Instant::now())
        });

        let acquired_a_at = acquired_a.await.unwrap().acquired_at;
        assert_eq!(
            acquired_a_at, t0,
            "acquire_lease must anchor at attempt_started (t=0s)"
        );
        assert!(metrics_a.is_leader());
        assert_eq!(metrics_a.lease_transitions(), 1);
        assert_eq!(
            tokio::time::Instant::now().duration_since(t0),
            Duration::from_secs(9),
            "200 OK arrived at t=9s"
        );

        // Spawn Leader A's renewal task using anchored acquired_a_at = t0.
        // Next deadline is t0 + 10s = t10! Subsequent PUTs stall.
        let (mut leader_lost_rx, renewal_handle) = spawn_renewal_task_with_options(
            client_a,
            &test_cfg("leader-a"),
            acquired_a_at,
            ShutdownToken::new(),
            shutdown_a,
            LeaseTiming::default(),
            Arc::clone(&metrics_a),
        );

        // At t = 9.9s Leader A has not fenced yet.
        tokio::time::advance(Duration::from_millis(900)).await;
        tokio::task::yield_now().await;
        assert!(*leader_lost_rx.borrow());
        assert!(
            !standby_task.is_finished(),
            "standby must not take over at t=9.9s"
        );

        // At t = 10.1s Leader A must fence because attempt_started was t = 0s!
        tokio::time::advance(Duration::from_millis(200)).await;
        leader_lost_rx.changed().await.unwrap();
        assert!(!*leader_lost_rx.borrow());
        assert!(!metrics_a.is_leader());
        assert_eq!(metrics_a.lease_transitions(), 2);
        let leader_fenced_at = tokio::time::Instant::now();
        renewal_handle.await.unwrap();
        assert!(
            leader_fenced_at - t0 <= Duration::from_millis(10_200),
            "leader must fence <= 10.2s from attempt_started, fenced at {:?}",
            leader_fenced_at - t0
        );

        // Standby B must wait full 15s from when it observed the t=2s commit (so >= 17s total).
        tokio::time::advance(Duration::from_secs(6)).await; // now ~16.1s
        tokio::task::yield_now().await;
        assert!(
            !standby_task.is_finished(),
            "standby must still wait at t=16.1s (commit was at t=2s, +15s = t=17s)"
        );

        // Reset stall so Standby B's takeover PUT succeeds once its 15s local observation completes.
        state.lock().unwrap().stall = StallMode::None;
        // Advance past t=17s..t=20s polling boundary.
        for _ in 0..7 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            if standby_task.is_finished() {
                break;
            }
        }
        let (_acq_b, standby_won_at) = standby_task.await.unwrap();
        assert!(
            standby_won_at.duration_since(t0) >= Duration::from_secs(17),
            "standby B must not take over before t=17s (won at {:?})",
            standby_won_at.duration_since(t0)
        );
        assert!(
            leader_fenced_at < standby_won_at,
            "strictly zero dual-leader overlap required: fenced={:?} < won={:?}",
            leader_fenced_at - t0,
            standby_won_at - t0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_b_part2_delayed_success_inside_renewal_loop_also_anchors_at_attempt_started() {
        let initial_ts = Timestamp::now() - Duration::from_secs(20);
        let state = MockLeaseState::new(Some(make_lease("leader-a", initial_ts, 0, "10")));
        state.lock().unwrap().stall = StallMode::DelayFirstPutThenStallAll {
            commit_delay: Duration::from_secs(2),
            response_delay: Duration::from_secs(7),
        };
        let client_a = mock_lease_client(Arc::clone(&state));
        let metrics_a = Arc::new(LeaderMetrics::default());
        metrics_a.set_is_leader(true);
        let shutdown_a = ShutdownToken::new();

        // Start Leader A renewal loop with retry=2s and deadline=10s.
        let t0 = tokio::time::Instant::now();
        let (mut leader_lost_rx, renewal_handle) = spawn_renewal_task_with_options(
            client_a,
            &test_cfg("leader-a"),
            t0,
            ShutdownToken::new(),
            shutdown_a,
            LeaseTiming::default(),
            Arc::clone(&metrics_a),
        );

        // First renew starts at t = 2s, commits at t = 4s, returns 200 OK at t = 9s (< t0 + 10s deadline).
        // Advance in 1s steps so the t=2s wake, t=4s commit, and t=9s reply run at exact virtual instants.
        // `last_renewed_ok` anchors at attempt_started (t = 2s), setting next deadline = 12s
        // (NOT reply arrival 9s + 10s = 19s).
        for _ in 0..9 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        assert!(*leader_lost_rx.borrow(), "must remain leader at t=9.5s");

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(400)).await;
        tokio::task::yield_now().await;
        assert!(*leader_lost_rx.borrow(), "must remain leader at t=11.9s");

        // Advance past t = 12.0s -> must fence at t <= 12.2s!
        tokio::time::advance(Duration::from_millis(200)).await;
        leader_lost_rx.changed().await.unwrap();
        assert!(!*leader_lost_rx.borrow(), "must fence at t=12s, not t=19s");
        assert!(
            tokio::time::Instant::now().duration_since(t0) <= Duration::from_millis(12_200),
            "expected fence <= 12.2s, got {:?}",
            tokio::time::Instant::now().duration_since(t0)
        );
        renewal_handle.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn test_c_clock_skew_never_hijacks_active_lease_and_dual_standby_cas_race_has_one_winner()
    {
        // Active leader stamps renewTime 10s behind local wall clock (simulating +10s skew on standbys).
        let skewed_past = Timestamp::now() - Duration::from_secs(10);
        let state = MockLeaseState::new(Some(make_lease("leader-a", skewed_past, 0, "10")));
        let client_b = mock_lease_client(Arc::clone(&state));
        let client_c = mock_lease_client(Arc::clone(&state));

        let health_b = Arc::new(ControllerHealth::new());
        let health_c = Arc::new(ControllerHealth::new());
        let shutdown_b = ShutdownToken::new();
        let shutdown_c = ShutdownToken::new();
        let metrics_b = Arc::new(LeaderMetrics::default());
        let metrics_c = Arc::new(LeaderMetrics::default());

        // Advance leader renewTime every 4s while keeping its timestamp 30s behind local wall clock!
        let state_renew = Arc::clone(&state);
        let renewer = tokio::spawn(async move {
            for seq in 1..=3u64 {
                tokio::time::sleep(Duration::from_secs(4)).await;
                let mut guard = state_renew.lock().unwrap();
                guard.next_rv += 1;
                let rv = guard.next_rv.to_string();
                let fake_past =
                    Timestamp::now() - Duration::from_secs(30) + Duration::from_secs(seq);
                guard.live = Some(make_lease("leader-a", fake_past, 0, &rv));
            }
        });

        let h_b = Arc::clone(&health_b);
        let task_b = tokio::spawn(async move {
            let cfg_b = test_cfg("standby-b");
            acquire_lease_with_options(
                client_b,
                &cfg_b,
                h_b,
                shutdown_b,
                None,
                LeaseTiming::default(),
                &metrics_b,
            )
            .await
        });
        let h_c = Arc::clone(&health_c);
        let task_c = tokio::spawn(async move {
            let cfg_c = test_cfg("standby-c");
            acquire_lease_with_options(
                client_c,
                &cfg_c,
                h_c,
                shutdown_c,
                None,
                LeaseTiming::default(),
                &metrics_c,
            )
            .await
        });

        // Drive through 12s while leader-a renews every 4s with skewed timestamps.
        for _ in 0..12 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        renewer.await.unwrap();
        assert_eq!(
            state.lock().unwrap().put_count,
            0,
            "standbys with +10s/+30s wall clock skew must NEVER hijack an actively renewing Lease"
        );
        assert!(health_b.is_ready(), "standby B must report /readyz=200");
        assert!(health_c.is_ready(), "standby C must report /readyz=200");

        // Now leader-a stops renewing (final renew occurred at t = 12s).
        // Neither B nor C may win before t = 27s (12s + 15s local monotonic duration).
        for _ in 0..14 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        assert!(
            !task_b.is_finished() && !task_c.is_finished(),
            "neither standby may take over before full 15s monotonic inactivity"
        );

        // Advance until one wins and the other loses CAS or stays standby.
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            if task_b.is_finished() || task_c.is_finished() {
                break;
            }
        }

        let b_done = task_b.is_finished();
        let c_done = task_c.is_finished();
        assert_ne!(
            b_done, c_done,
            "exactly ONE standby must win takeover CAS race (b_done={b_done}, c_done={c_done})"
        );
        if b_done {
            task_b.await.unwrap().unwrap();
            task_c.abort();
        } else {
            task_c.await.unwrap().unwrap();
            task_b.abort();
        }
        let guard = state.lock().unwrap();
        let winner = guard
            .live
            .as_ref()
            .unwrap()
            .pointer("/spec/holderIdentity")
            .unwrap()
            .as_str()
            .unwrap();
        assert!(winner == "standby-b" || winner == "standby-c");
    }

    #[tokio::test]
    async fn test_d_interruptible_acquire_tls_preflight_and_409_cas_conflicts() {
        // 1. Interruptible standby acquire_lease exits cleanly on ShutdownToken
        let ts = Timestamp::now();
        let state = MockLeaseState::new(Some(make_lease("leader-a", ts, 0, "10")));
        let client = mock_lease_client(Arc::clone(&state));
        let health = Arc::new(ControllerHealth::new());
        let shutdown = ShutdownToken::new();
        let metrics = LeaderMetrics::default();

        let shutdown_trigger = shutdown.clone();
        let h_clone = Arc::clone(&health);
        let jh = tokio::spawn(async move {
            acquire_lease_with_options(
                client,
                &test_cfg("standby-1"),
                h_clone,
                shutdown,
                None,
                LeaseTiming::default(),
                &metrics,
            )
            .await
        });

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
            .expect("interruptible acquire_lease must stop promptly on shutdown")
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
        let tls_shutdown = ShutdownToken::new();
        let tls_shutdown_trig = tls_shutdown.clone();
        let tls_metrics = LeaderMetrics::default();
        let h2 = Arc::clone(&tls_health);
        let tls_handle = tokio::spawn(async move {
            acquire_lease_with_options(
                tls_client,
                &test_cfg("leader-bad-tls"),
                h2,
                tls_shutdown,
                bad_tls,
                LeaseTiming {
                    lease_duration_secs: 15,
                    renew_deadline: Duration::from_secs(2),
                    retry_period: Duration::from_millis(20),
                },
                &tls_metrics,
            )
            .await
        });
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
        assert!(
            !try_acquire(
                &leases_create,
                DEFAULT_LEASE_NAME,
                "self",
                &mut obs,
                LeaseTiming::default()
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
            !try_acquire(
                &leases_takeover,
                DEFAULT_LEASE_NAME,
                "self",
                &mut obs,
                LeaseTiming::default()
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
            !try_renew(
                &leases_renew,
                DEFAULT_LEASE_NAME,
                "self",
                LeaseTiming::default()
            )
            .await
            .unwrap()
        );
        assert_eq!(renew_state.lock().unwrap().conflict_count, 1);

        // 3d: voluntary release uses CAS replace (PUT) and clears holderIdentity="" + duration=1
        release_lease(
            mock_lease_client(Arc::clone(&renew_state)),
            &test_cfg("self"),
        )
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
                    let self_pod = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": "ctrl-self",
                            "namespace": "minkgw-system",
                            "resourceVersion": "42",
                            "labels": {
                                "app.kubernetes.io/name": "minkgw",
                                "app.kubernetes.io/component": "controller"
                            }
                        }
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&self_pod).unwrap()))
                            .unwrap(),
                    );
                }

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    queries_srv.lock().unwrap().push(query);
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "1" },
                        "items": [
                            {
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "metadata": {
                                    "name": "ctrl-stale",
                                    "namespace": "minkgw-system",
                                    "labels": {
                                        "app.kubernetes.io/name": "minkgw",
                                        "app.kubernetes.io/component": "controller",
                                        "minkgw.dev/leader": "true"
                                    }
                                }
                            },
                            {
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "metadata": {
                                    "name": "ctrl-self",
                                    "namespace": "minkgw-system",
                                    "labels": {
                                        "app.kubernetes.io/name": "minkgw",
                                        "app.kubernetes.io/component": "controller",
                                        "minkgw.dev/leader": "true"
                                    }
                                }
                            }
                        ]
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&list).unwrap()))
                        .unwrap());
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
                    let pod_resp = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": { "name": pod_name, "namespace": "minkgw-system" }
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&pod_resp).unwrap()))
                        .unwrap());
                }

                panic!("unexpected API request: {method} {path}?{query}");
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-self".into(),
            pod_name: Some("ctrl-self".into()),
            pod_selector: Some(
                "app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller".into(),
            ),
        };

        sync_leader_pod_label(&client, &cfg).await.unwrap();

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
                    let self_pod = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": "ctrl-self",
                            "namespace": "minkgw-system",
                            "labels": {
                                "app.kubernetes.io/component": "controller"
                            }
                        }
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&self_pod).unwrap()))
                            .unwrap(),
                    );
                }

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "1" },
                        "items": [
                            {
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "metadata": {
                                    "name": "ctrl-stale",
                                    "namespace": "minkgw-system",
                                    "labels": {
                                        "app.kubernetes.io/component": "controller",
                                        "minkgw.dev/leader": "true"
                                    }
                                }
                            }
                        ]
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&list).unwrap()))
                        .unwrap());
                }

                if method == http::Method::PATCH {
                    patch_paths_srv.lock().unwrap().push(path.clone());
                    let err_status = serde_json::json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "reason": "InternalError",
                        "message": "simulated sibling patch failure",
                        "code": 500
                    });
                    return Ok(http::Response::builder()
                        .status(500)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&err_status).unwrap()))
                        .unwrap());
                }

                panic!("unexpected API request: {method} {path}");
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-self".into(),
            pod_name: Some("ctrl-self".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        };

        let before_errs = LEADER_METRICS.label_sync_errors();
        let err = sync_leader_pod_label(&client, &cfg)
            .await
            .expect_err("sibling patch failure must fail sync");
        assert!(
            matches!(err, kube::Error::Api(ref ae) if ae.code == 500),
            "expected API 500 error, got {err:?}"
        );
        assert!(LEADER_METRICS.label_sync_errors() > before_errs);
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
            sync_leader_pod_label(&client, &cfg).await.unwrap();
            clear_leader_pod_label(&client, &cfg).await;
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
                                let status = serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                });
                                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                                    http::Response::builder()
                                        .status(404)
                                        .header("content-type", "application/json")
                                        .body(Body::from(serde_json::to_vec(&status).unwrap()))
                                        .unwrap(),
                                );
                            }
                            Mode::MismatchedSelf => {
                                let pod = serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "Pod",
                                    "metadata": {
                                        "name": "ctrl-self",
                                        "namespace": "minkgw-system",
                                        "resourceVersion": "99",
                                        "labels": {
                                            "app.kubernetes.io/component": "controller",
                                            "app.kubernetes.io/instance": "other-release",
                                            "minkgw.dev/leader": "true"
                                        }
                                    }
                                });
                                return Ok(http::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                                    .unwrap());
                            }
                        }
                    }

                    panic!("must not list or patch siblings or mismatched self: {method} {path}");
                }
            });

            let client = kube::Client::new(svc, "minkgw-system");
            let cfg = LeaderElectionConfig {
                lease_name: DEFAULT_LEASE_NAME.into(),
                namespace: "minkgw-system".into(),
                identity: "ctrl-self".into(),
                pod_name: Some("ctrl-self".into()),
                pod_selector: Some(
                    "app.kubernetes.io/instance=minkgw,app.kubernetes.io/component=controller"
                        .into(),
                ),
            };

            let err = sync_leader_pod_label(&client, &cfg)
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

            clear_leader_pod_label(&client, &cfg).await;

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
                        let pod = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "ctrl-0",
                                "namespace": "minkgw-system",
                                "resourceVersion": "7",
                                "labels": {
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                }
                            }
                        });
                        return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                                .unwrap(),
                        );
                    } else {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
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
                    Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "metadata": { "name": "ctrl-0", "namespace": "minkgw-system" }
                            }))
                            .unwrap(),
                        ))
                        .unwrap())
                } else {
                    Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }))
                            .unwrap(),
                        ))
                        .unwrap())
                }
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-0".into(),
            pod_name: Some("ctrl-0".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        };

        clear_leader_pod_label(&client, &cfg).await;
        clear_leader_pod_label(&client, &cfg).await;
        clear_leader_pod_label(&client, &cfg).await;
        assert_eq!(get_calls.load(Ordering::SeqCst), 3);
        assert_eq!(patch_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn try_renew_put_404_fences_immediately_without_wait() {
        use kube::client::Body;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let put_count = Arc::new(AtomicUsize::new(0));
        let created = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let put_count_srv = Arc::clone(&put_count);
        let created_srv = Arc::clone(&created);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let put_count = Arc::clone(&put_count_srv);
            let created = Arc::clone(&created_srv);
            async move {
                let method = req.method().clone();
                if method == http::Method::POST {
                    created.store(true, Ordering::SeqCst);
                    let lease = make_lease("leader-a", Timestamp::now(), 0, "10");
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap(),
                    );
                }

                if method == http::Method::GET {
                    if !created.load(Ordering::SeqCst) {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    let lease = make_lease("leader-a", Timestamp::now(), 0, "10");
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                        .unwrap());
                }

                if method == http::Method::PUT {
                    put_count.fetch_add(1, Ordering::SeqCst);
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }))
                            .unwrap(),
                        ))
                        .unwrap());
                }

                panic!("unexpected method {method}");
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = test_cfg("leader-a");
        let health = Arc::new(ControllerHealth::new());
        let shutdown = ShutdownToken::new();
        let metrics = Arc::new(LeaderMetrics::default());

        let acq = acquire_lease_with_options(
            client.clone(),
            &cfg,
            Arc::clone(&health),
            shutdown.clone(),
            None,
            LeaseTiming::default(),
            &metrics,
        )
        .await
        .expect("should acquire initially");
        assert!(metrics.is_leader());

        let (mut leader_lost_rx, renewal_handle) = spawn_renewal_task_with_options(
            client,
            &cfg,
            acq.acquired_at,
            ShutdownToken::new(),
            shutdown.clone(),
            LeaseTiming::default(),
            Arc::clone(&metrics),
        );

        tokio::time::advance(Duration::from_millis(1_900)).await;
        tokio::task::yield_now().await;
        assert!(*leader_lost_rx.borrow());
        assert_eq!(put_count.load(Ordering::SeqCst), 0);

        tokio::time::advance(Duration::from_millis(200)).await;
        leader_lost_rx.changed().await.unwrap();
        assert!(!*leader_lost_rx.borrow());
        assert_eq!(put_count.load(Ordering::SeqCst), 1);
        assert!(!metrics.is_leader());
        assert_eq!(metrics.lease_transitions(), 2);
        assert_eq!(metrics.renew_errors(), 0);

        renewal_handle.await.unwrap();
    }

    async fn read_http_status_line(addr: std::net::SocketAddr, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        buf.lines().next().unwrap_or("").to_string()
    }

    async fn wait_http_status(addr: std::net::SocketAddr, path: &str, expected_code: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let line = read_http_status_line(addr, path).await;
            if line.contains(expected_code) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {path} to return {expected_code}, last status: {line}"
                );
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    #[tokio::test]
    async fn standby_health_probes_reflect_lease_observation_errors_and_timeouts() {
        use kube::client::Body;
        use std::sync::atomic::{AtomicU8, Ordering};

        // 0 = held lease 200, 1 = API 500 error, 2 = stalled GET timeout
        let mode = Arc::new(AtomicU8::new(0));
        let mode_srv = Arc::clone(&mode);

        let svc = tower::service_fn(move |_req: http::Request<Body>| {
            let mode = Arc::clone(&mode_srv);
            async move {
                match mode.load(Ordering::SeqCst) {
                    0 => {
                        let lease = make_lease("other-leader", Timestamp::now(), 1, "10");
                        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                                .unwrap(),
                        )
                    }
                    1 => Ok(http::Response::builder()
                        .status(500)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "InternalError",
                                "code": 500
                            }))
                            .unwrap(),
                        ))
                        .unwrap()),
                    _ => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        let lease = make_lease("other-leader", Timestamp::now(), 1, "10");
                        Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap())
                    }
                }
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = test_cfg("standby-pod");
        let health = Arc::new(ControllerHealth::new());
        let shutdown = ShutdownToken::new();
        let metrics = Arc::new(LeaderMetrics::default());
        let timing = LeaseTiming {
            renew_deadline: Duration::from_millis(120),
            retry_period: Duration::from_millis(30),
            ..LeaseTiming::default()
        };

        let (health_addr, health_handle) =
            crate::health::spawn_health_server("127.0.0.1:0", Arc::clone(&health))
                .await
                .unwrap();

        let acq_client = client.clone();
        let acq_health = Arc::clone(&health);
        let acq_shutdown = shutdown.clone();
        let acq_metrics = Arc::clone(&metrics);
        let acq_handle = tokio::spawn(async move {
            acquire_lease_with_options(
                acq_client,
                &cfg,
                acq_health,
                acq_shutdown,
                None,
                timing,
                &acq_metrics,
            )
            .await
        });

        // 1. Held lease -> /readyz 200 and /healthz 200.
        wait_http_status(health_addr, "/readyz", "200").await;
        assert!(
            read_http_status_line(health_addr, "/healthz")
                .await
                .contains("200")
        );

        // 2. API 500 -> /readyz 503 while /healthz stays 200.
        mode.store(1, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "503").await;
        assert!(
            read_http_status_line(health_addr, "/healthz")
                .await
                .contains("200")
        );

        // 3. Recovery -> /readyz 200.
        mode.store(0, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "200").await;
        assert!(
            read_http_status_line(health_addr, "/healthz")
                .await
                .contains("200")
        );

        // 4. Stalled GET timeout -> /readyz 503 while /healthz stays 200.
        mode.store(2, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "503").await;
        assert!(
            read_http_status_line(health_addr, "/healthz")
                .await
                .contains("200")
        );

        // 5. Recovery -> /readyz 200.
        mode.store(0, Ordering::SeqCst);
        wait_http_status(health_addr, "/readyz", "200").await;
        assert!(
            read_http_status_line(health_addr, "/healthz")
                .await
                .contains("200")
        );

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
        std::fs::write(&key_path, crate::health::tests::MISMATCHED_KEY_PEM).unwrap();

        let state = MockLeaseState::new(None);
        let client = mock_lease_client(Arc::clone(&state));
        let health = Arc::new(ControllerHealth::new());
        let shutdown = ShutdownToken::new();
        let shutdown_trig = shutdown.clone();
        let metrics = LeaderMetrics::default();
        let h_clone = Arc::clone(&health);
        let tls_paths = Some(GrpcTlsPaths {
            cert: cert_path.to_string_lossy().into_owned(),
            key: key_path.to_string_lossy().into_owned(),
            ca: None,
        });

        let handle = tokio::spawn(async move {
            acquire_lease_with_options(
                client,
                &test_cfg("bad-tls-pair"),
                h_clone,
                shutdown,
                tls_paths,
                LeaseTiming {
                    lease_duration_secs: 15,
                    renew_deadline: Duration::from_secs(2),
                    retry_period: Duration::from_millis(20),
                },
                &metrics,
            )
            .await
        });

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
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&list).unwrap()))
                            .unwrap(),
                    );
                }

                if method == http::Method::GET
                    && path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self"
                {
                    let g = gets_srv.fetch_add(1, Ordering::SeqCst);
                    let rv = if g == 0 { "5" } else { "6" };
                    let pod = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": "ctrl-self",
                            "namespace": "minkgw-system",
                            "resourceVersion": rv,
                            "labels": {
                                "app.kubernetes.io/component": "controller"
                            }
                        }
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                        .unwrap());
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
                        return Ok(http::Response::builder()
                            .status(409)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "Conflict",
                                    "code": 409
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    assert_eq!(
                        body.pointer("/metadata/resourceVersion"),
                        Some(&serde_json::json!("6"))
                    );
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "metadata": {
                                    "name": "ctrl-self",
                                    "namespace": "minkgw-system",
                                    "resourceVersion": "7"
                                }
                            }))
                            .unwrap(),
                        ))
                        .unwrap());
                }

                panic!("unexpected Pod request: {method} {path}");
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-self".into(),
            pod_name: Some("ctrl-self".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        };

        sync_leader_pod_label(&client, &cfg).await.unwrap();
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
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "ctrl-0",
                                "namespace": "minkgw-system",
                                "resourceVersion": "7",
                                "labels": { "app.kubernetes.io/component": "controller" }
                            }
                        })
                    } else {
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "ctrl-0",
                                "namespace": "minkgw-system",
                                "resourceVersion": "8",
                                "labels": {
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                }
                            }
                        })
                    };
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                            .unwrap(),
                    );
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
                    Ok(http::Response::builder()
                        .status(409)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "Conflict",
                                "code": 409
                            }))
                            .unwrap(),
                        ))
                        .unwrap())
                } else {
                    assert_eq!(
                        body.pointer("/metadata/resourceVersion"),
                        Some(&serde_json::json!("8"))
                    );
                    Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "metadata": { "name": "ctrl-0", "namespace": "minkgw-system" }
                            }))
                            .unwrap(),
                        ))
                        .unwrap())
                }
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let cfg = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-0".into(),
            pod_name: Some("ctrl-0".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        };

        clear_leader_pod_label(&client, &cfg).await;
        assert_eq!(get_calls.load(Ordering::SeqCst), 2);
        assert_eq!(patch_calls.load(Ordering::SeqCst), 2);
    }
}
