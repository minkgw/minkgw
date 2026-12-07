use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};

use crate::status::with_write_timeout;

const DEFAULT_LEASE_NAME: &str = "minkgw-controller";
const LEASE_DURATION_SECONDS: i32 = 15;
const RENEWAL_INTERVAL_SECS: u64 = 5; // leaseDuration / 3
const MAX_RENEWAL_FAILURES: u32 = 3;

pub const LEADER_LABEL_KEY: &str = "minkgw.dev/leader";
pub const FIELD_MANAGER: &str = "minkgw-leader-election";
const LABEL_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
#[error("leader pod {namespace}/{pod} does not match selector '{selector}'")]
struct SelectorMismatchError {
    namespace: String,
    pod: String,
    selector: String,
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

impl LeaderElectionConfig {
    /// Build config from environment variables with sensible defaults.
    ///
    /// - `LEASE_NAME` overrides the lease resource name (default: `minkgw-controller`)
    /// - `LEASE_NAMESPACE` overrides the namespace (default: read from service account token)
    /// - `HOSTNAME` (falling back to `POD_NAME`) provides the holder identity (default: `unknown`)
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
        let identity = non_empty("HOSTNAME")
            .or_else(|| pod_name.clone())
            .unwrap_or_else(|| "unknown".to_string());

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
    MicroTime(k8s_openapi::jiff::Timestamp::now())
}

/// Attempt to acquire or renew the lease.
///
/// Returns:
/// - `Ok(true)` if we are the leader (acquired or renewed)
/// - `Ok(false)` if another instance holds a valid (non-expired) lease
/// - `Err(...)` on API errors
async fn try_acquire_or_renew(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    match with_write_timeout("lease get", leases.get(lease_name)).await {
        Ok(existing) => {
            let spec = existing.spec.as_ref();
            let holder = spec
                .and_then(|s| s.holder_identity.as_deref())
                .unwrap_or("");

            if holder == identity {
                // We already hold it -- renew.
                let patch = serde_json::json!({
                    "spec": {
                        "renewTime": now_micro_time(),
                        "leaseDurationSeconds": LEASE_DURATION_SECONDS,
                    }
                });
                with_write_timeout(
                    "lease renew",
                    leases.patch(
                        lease_name,
                        &PatchParams::apply("minkgw-leader-election").force(),
                        &Patch::Apply(lease_from_json(&patch, lease_name)),
                    ),
                )
                .await?;
                return Ok(true);
            }

            // Someone else holds it (or it was released). Check whether it is free.
            let renew_time = spec.and_then(|s| s.renew_time.as_ref()).map(|t| t.0);
            let duration = spec
                .and_then(|s| s.lease_duration_seconds)
                .unwrap_or(LEASE_DURATION_SECONDS);
            let now = k8s_openapi::jiff::Timestamp::now();
            if !lease_is_free(holder, renew_time, duration, now) {
                return Ok(false);
            }

            // Lease released, expired, or never renewed -- take it over.
            let transitions = spec.and_then(|s| s.lease_transitions).unwrap_or(0);
            let patch = serde_json::json!({
                "spec": {
                    "holderIdentity": identity,
                    "acquireTime": now_micro_time(),
                    "renewTime": now_micro_time(),
                    "leaseDurationSeconds": LEASE_DURATION_SECONDS,
                    "leaseTransitions": transitions + 1,
                }
            });
            with_write_timeout(
                "lease takeover",
                leases.patch(
                    lease_name,
                    &PatchParams::apply("minkgw-leader-election").force(),
                    &Patch::Apply(lease_from_json(&patch, lease_name)),
                ),
            )
            .await?;
            Ok(true)
        }
        Err(kube::Error::Api(ae)) if ae.code == 404 => {
            // Lease does not exist yet -- create it.
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(lease_name.to_string()),
                    ..Default::default()
                },
                spec: Some(k8s_openapi::api::coordination::v1::LeaseSpec {
                    holder_identity: Some(identity.to_string()),
                    acquire_time: Some(now_micro_time()),
                    renew_time: Some(now_micro_time()),
                    lease_duration_seconds: Some(LEASE_DURATION_SECONDS),
                    lease_transitions: Some(0),
                    ..Default::default()
                }),
            };
            with_write_timeout(
                "lease create",
                leases.create(&PostParams::default(), &lease),
            )
            .await?;
            Ok(true)
        }
        Err(e) => Err(Box::new(e)),
    }
}

/// Whether a lease held by someone else can be taken over: released (empty
/// holder), never renewed, or renewed longer ago than its duration.
fn lease_is_free(
    holder: &str,
    renew_time: Option<k8s_openapi::jiff::Timestamp>,
    duration_secs: i32,
    now: k8s_openapi::jiff::Timestamp,
) -> bool {
    if holder.is_empty() {
        return true;
    }
    match renew_time {
        None => true,
        Some(renewed_at) => {
            let expires_at =
                renewed_at + std::time::Duration::from_secs(duration_secs.max(0) as u64);
            now >= expires_at
        }
    }
}

/// Release the lease on graceful shutdown so the successor can acquire it
/// immediately instead of waiting up to `LEASE_DURATION_SECONDS` for expiry.
/// Mirrors client-go: clear the holder and shorten the duration to 1s. Only
/// touches the lease if we still hold it.
pub async fn release_lease(client: kube::Client, config: &LeaderElectionConfig) {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);
    let existing = match with_write_timeout("lease get", leases.get(&config.lease_name)).await {
        Ok(existing) => existing,
        Err(e) => {
            log::warn!("leader election: could not read lease before release: {e}");
            return;
        }
    };
    let spec = existing.spec.as_ref();
    let held_by_us = spec
        .and_then(|s| s.holder_identity.as_deref())
        .is_some_and(|h| h == config.identity);
    if !held_by_us {
        return;
    }
    // Server-side apply with our field manager owns the whole spec, so carry
    // the bookkeeping fields forward or the apply would drop them.
    let patch = serde_json::json!({
        "spec": {
            "holderIdentity": "",
            "acquireTime": spec.and_then(|s| s.acquire_time.clone()),
            "leaseTransitions": spec.and_then(|s| s.lease_transitions).unwrap_or(0),
            "renewTime": now_micro_time(),
            "leaseDurationSeconds": 1,
        }
    });
    match with_write_timeout(
        "lease release",
        leases.patch(
            &config.lease_name,
            &PatchParams::apply("minkgw-leader-election").force(),
            &Patch::Apply(lease_from_json(&patch, &config.lease_name)),
        ),
    )
    .await
    {
        Ok(_) => log::info!(
            "leader election: released lease {}/{}",
            config.namespace,
            config.lease_name
        ),
        Err(e) => log::warn!("leader election: failed to release lease: {e}"),
    }
}

/// Build a partial Lease object for server-side apply patches.
fn lease_from_json(value: &serde_json::Value, name: &str) -> Lease {
    let mut lease: Lease = serde_json::from_value(value.clone()).unwrap_or_default();
    lease.metadata.name = Some(name.to_string());
    // Server-side apply requires apiVersion and kind; kube-rs fills them from
    // the Resource trait, but we still need the metadata.
    lease
}

/// Remove any stale `minkgw.dev/leader` labels on sibling controller Pods and
/// set `minkgw.dev/leader: "true"` on the active leader Pod.
pub async fn sync_leader_pod_label(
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
    let self_pod = with_write_timeout("get leader pod", pods.get(pod_name)).await?;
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

    let mut metadata = serde_json::json!({
        "labels": {
            LEADER_LABEL_KEY: "true"
        }
    });
    if let Some(rv) = self_pod.metadata.resource_version.as_deref() {
        metadata["resourceVersion"] = serde_json::json!(rv);
    }
    let set_patch = serde_json::json!({ "metadata": metadata });
    with_write_timeout(
        "set leader pod label",
        pods.patch(pod_name, &pp, &Patch::Strategic(&set_patch)),
    )
    .await?;
    log::info!(
        "leader election: set {}=true on pod {}/{}",
        LEADER_LABEL_KEY,
        config.namespace,
        pod_name
    );

    Ok(())
}

/// Remove `minkgw.dev/leader` from the active Pod during shutdown or leadership loss.
pub async fn clear_leader_pod_label(client: &kube::Client, config: &LeaderElectionConfig) {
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

            let has_leader_label = self_pod
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(LEADER_LABEL_KEY));
            if !has_leader_label {
                return;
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

    if tokio::time::timeout(LABEL_CLEANUP_TIMEOUT, cleanup)
        .await
        .is_err()
    {
        log::warn!(
            "leader election: timed out clearing {} label from pod {}/{}",
            LEADER_LABEL_KEY,
            config.namespace,
            pod_name
        );
    }
}

/// Block until this instance becomes the leader by acquiring the Lease.
pub async fn acquire_lease(
    client: kube::Client,
    config: &LeaderElectionConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);

    loop {
        match try_acquire_or_renew(&leases, &config.lease_name, &config.identity).await {
            Ok(true) => {
                log::info!(
                    "leader election: acquired lease {}/{} (identity={})",
                    config.namespace,
                    config.lease_name,
                    config.identity
                );
                return Ok(());
            }
            Ok(false) => {
                log::info!(
                    "leader election: another instance holds lease {}/{}, waiting...",
                    config.namespace,
                    config.lease_name
                );
                tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_INTERVAL_SECS)).await;
            }
            Err(e) => {
                log::warn!(
                    "leader election: lease acquisition error: {}, retrying...",
                    e
                );
                tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_INTERVAL_SECS)).await;
            }
        }
    }
}

/// Spawn a background task that renews the lease periodically.
///
/// Returns a `tokio::sync::watch::Receiver<bool>` that flips to `false` when
/// leadership is lost (after `MAX_RENEWAL_FAILURES` consecutive failures).
/// The caller should select on this receiver and initiate shutdown.
pub fn spawn_renewal_task(
    client: kube::Client,
    config: &LeaderElectionConfig,
) -> tokio::sync::watch::Receiver<bool> {
    let (leader_tx, leader_rx) = tokio::sync::watch::channel(true);
    let namespace = config.namespace.clone();
    let lease_name = config.lease_name.clone();
    let identity = config.identity.clone();

    tokio::spawn(async move {
        let leases: Api<Lease> = Api::namespaced(client, &namespace);
        let mut consecutive_failures: u32 = 0;

        loop {
            tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_INTERVAL_SECS)).await;

            // Convert Result to a Send-safe enum before any .await points
            let outcome = match try_acquire_or_renew(&leases, &lease_name, &identity).await {
                Ok(true) => 0u8,  // renewed
                Ok(false) => 1u8, // someone else holds it
                Err(e) => {
                    // Handle error immediately (before await) so Box<dyn Error> doesn't cross await
                    consecutive_failures += 1;
                    log::warn!(
                        "leader election: renewal failed ({}/{}): {}",
                        consecutive_failures,
                        MAX_RENEWAL_FAILURES,
                        e
                    );
                    if consecutive_failures >= MAX_RENEWAL_FAILURES {
                        log::error!(
                            "leader election: {} consecutive renewal failures, shutting down",
                            MAX_RENEWAL_FAILURES
                        );
                        let _ = leader_tx.send(false);
                        return;
                    }
                    2u8 // error (already handled)
                }
            };
            match outcome {
                0 => {
                    consecutive_failures = 0;
                    log::debug!(
                        "leader election: renewed lease {}/{}",
                        namespace,
                        lease_name
                    );
                }
                1 => {
                    // Someone else holds the lease. During upgrades, the old pod
                    // may briefly re-acquire the lease before terminating. Instead of
                    // immediately shutting down, wait for the lease to expire and
                    // re-acquire it — there's only one desired replica.
                    consecutive_failures += 1;
                    log::warn!(
                        "leader election: lease {}/{} held by another instance ({}/{}), waiting for expiry...",
                        namespace,
                        lease_name,
                        consecutive_failures,
                        MAX_RENEWAL_FAILURES
                    );
                    if consecutive_failures >= MAX_RENEWAL_FAILURES {
                        log::error!(
                            "leader election: lost lease {}/{} after {} attempts, shutting down",
                            namespace,
                            lease_name,
                            MAX_RENEWAL_FAILURES
                        );
                        let _ = leader_tx.send(false);
                        return;
                    }
                    // Wait for lease duration to expire before retrying
                    tokio::time::sleep(std::time::Duration::from_secs(
                        LEASE_DURATION_SECONDS as u64,
                    ))
                    .await;
                }
                _ => { /* error already handled above */ }
            }
        }
    });

    leader_rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        // Don't mutate env in tests (unsafe in edition 2024 and racy).
        // Instead, test the direct construction path.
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
            metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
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
    fn test_now_micro_time_is_recent() {
        let mt = now_micro_time();
        let now = k8s_openapi::jiff::Timestamp::now();
        // Should be within 1 second. jiff Span needs get_seconds() for the total.
        let diff = now.since(mt.0).expect("timestamp subtraction");
        assert!(
            diff.get_seconds() < 1,
            "MicroTime should be very recent, got {} seconds",
            diff.get_seconds()
        );
    }

    #[test]
    fn test_lease_from_json_sets_name() {
        let value = serde_json::json!({
            "spec": {
                "holderIdentity": "test-pod",
                "leaseDurationSeconds": 15,
            }
        });
        let lease = lease_from_json(&value, "test-lease");
        assert_eq!(lease.metadata.name.as_deref(), Some("test-lease"));
        assert_eq!(
            lease.spec.as_ref().unwrap().holder_identity.as_deref(),
            Some("test-pod")
        );
        assert_eq!(
            lease.spec.as_ref().unwrap().lease_duration_seconds,
            Some(15)
        );
    }

    #[test]
    fn test_lease_is_free_when_released_or_expired() {
        let now = k8s_openapi::jiff::Timestamp::now();
        let fresh = Some(now - std::time::Duration::from_secs(2));
        let stale = Some(now - std::time::Duration::from_secs(LEASE_DURATION_SECONDS as u64 + 1));
        // Released by the previous holder (client-go style): free at once.
        assert!(lease_is_free("", fresh, LEASE_DURATION_SECONDS, now));
        // Held and recently renewed: not free.
        assert!(!lease_is_free(
            "other-pod",
            fresh,
            LEASE_DURATION_SECONDS,
            now
        ));
        // Held but renewal older than the duration: free.
        assert!(lease_is_free(
            "other-pod",
            stale,
            LEASE_DURATION_SECONDS,
            now
        ));
        // Never renewed: free.
        assert!(lease_is_free(
            "other-pod",
            None,
            LEASE_DURATION_SECONDS,
            now
        ));
        // A released lease with duration shortened to 1s expires immediately too.
        assert!(lease_is_free(
            "other-pod",
            Some(now - std::time::Duration::from_secs(1)),
            1,
            now
        ));
    }

    #[test]
    fn test_lease_constants() {
        assert_eq!(LEASE_DURATION_SECONDS, 15);
        assert_eq!(RENEWAL_INTERVAL_SECS, 5);
        assert_eq!(MAX_RENEWAL_FAILURES, 3);
        assert_eq!(DEFAULT_LEASE_NAME, "minkgw-controller");
    }

    #[tokio::test]
    async fn sync_leader_pod_label_clears_stale_pods_and_labels_self() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};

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
        use std::sync::{Arc, Mutex};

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

        let err = sync_leader_pod_label(&client, &cfg)
            .await
            .expect_err("sibling patch failure must fail sync");
        assert!(
            matches!(err, kube::Error::Api(ref ae) if ae.code == 500),
            "expected API 500 error, got {err:?}"
        );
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
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let calls = Arc::new(AtomicUsize::new(0));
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
        use std::sync::{Arc, Mutex};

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

            // Shutdown cleanup must apply the same identity/selector check and record zero PATCHes.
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
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let patch_calls = Arc::new(AtomicUsize::new(0));
        let get_calls = Arc::new(AtomicUsize::new(0));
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

        // Call 1: GET 200 + PATCH 200 OK
        clear_leader_pod_label(&client, &cfg).await;
        // Call 2: GET 200 + PATCH 404 NotFound handled cleanly
        clear_leader_pod_label(&client, &cfg).await;
        // Call 3: GET 404 NotFound exits before sending any PATCH
        clear_leader_pod_label(&client, &cfg).await;
        assert_eq!(get_calls.load(Ordering::SeqCst), 3);
        assert_eq!(patch_calls.load(Ordering::SeqCst), 2);
    }
}
