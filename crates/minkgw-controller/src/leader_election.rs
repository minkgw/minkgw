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
const DEFAULT_CONTROLLER_POD_SELECTOR: &str = "app.kubernetes.io/component=controller";
const LABEL_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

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
    /// - `CONTROLLER_POD_SELECTOR` provides the label selector for sibling controller Pods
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

    /// Pod name to label/unlabel with `minkgw.dev/leader`, or `None` when running without pod identity.
    pub fn effective_pod_name(&self) -> Option<&str> {
        if let Some(name) = self.pod_name.as_deref().filter(|s| !s.trim().is_empty()) {
            return Some(name);
        }
        let id = self.identity.trim();
        (!id.is_empty() && id != "unknown").then_some(id)
    }

    /// Label selector identifying all controller Pods in the release namespace.
    pub fn effective_pod_selector(&self) -> &str {
        self.pod_selector
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CONTROLLER_POD_SELECTOR)
    }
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
    let Some(pod_name) = config.effective_pod_name() else {
        log::debug!("leader election: no pod identity set, skipping leader pod label sync");
        return Ok(());
    };

    let pods: Api<Pod> = Api::namespaced(client.clone(), &config.namespace);
    let pp = PatchParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };

    let selector = format!(
        "{},{}=true",
        config.effective_pod_selector(),
        LEADER_LABEL_KEY
    );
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

    let set_patch = serde_json::json!({
        "metadata": {
            "labels": {
                LEADER_LABEL_KEY: "true"
            }
        }
    });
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

    if let Some(err) = first_stale_err {
        return Err(err);
    }
    Ok(())
}

/// Remove `minkgw.dev/leader` from the active Pod during shutdown or leadership loss.
pub async fn clear_leader_pod_label(client: &kube::Client, config: &LeaderElectionConfig) {
    let Some(pod_name) = config.effective_pod_name() else {
        return;
    };
    let pods: Api<Pod> = Api::namespaced(client.clone(), &config.namespace);
    let pp = PatchParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    };
    let clear_patch = serde_json::json!({
        "metadata": {
            "labels": {
                LEADER_LABEL_KEY: serde_json::Value::Null
            }
        }
    });
    match tokio::time::timeout(
        LABEL_CLEANUP_TIMEOUT,
        pods.patch(pod_name, &pp, &Patch::Strategic(&clear_patch)),
    )
    .await
    {
        Ok(Ok(_)) => log::info!(
            "leader election: cleared {} label from pod {}/{}",
            LEADER_LABEL_KEY,
            config.namespace,
            pod_name
        ),
        Ok(Err(kube::Error::Api(ae))) if ae.code == 404 => {
            log::debug!(
                "leader election: pod {}/{} already absent while clearing {} label",
                config.namespace,
                pod_name,
                LEADER_LABEL_KEY
            );
        }
        Ok(Err(e)) => log::warn!(
            "leader election: failed to clear {} label from pod {}/{}: {}",
            LEADER_LABEL_KEY,
            config.namespace,
            pod_name,
            e
        ),
        Err(_) => log::warn!(
            "leader election: timed out clearing {} label from pod {}/{}",
            LEADER_LABEL_KEY,
            config.namespace,
            pod_name
        ),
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
        assert_eq!(config.effective_pod_name(), None);
        assert_eq!(
            config.effective_pod_selector(),
            DEFAULT_CONTROLLER_POD_SELECTOR
        );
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
        assert_eq!(config.effective_pod_name(), Some("explicit-pod"));
        assert_eq!(
            config.effective_pod_selector(),
            "app.kubernetes.io/name=minkgw,app.kubernetes.io/component=controller"
        );
    }

    #[test]
    fn test_effective_pod_name_falls_back_to_identity_only_when_known() {
        let with_host = LeaderElectionConfig {
            lease_name: "l".into(),
            namespace: "ns".into(),
            identity: "ctrl-0".into(),
            pod_name: None,
            pod_selector: None,
        };
        assert_eq!(with_host.effective_pod_name(), Some("ctrl-0"));

        let unknown = LeaderElectionConfig {
            lease_name: "l".into(),
            namespace: "ns".into(),
            identity: "unknown".into(),
            pod_name: None,
            pod_selector: None,
        };
        assert_eq!(unknown.effective_pod_name(), None);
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
                                        "app.kubernetes.io/component": "controller",
                                        "minkgw.dev/leader": "true"
                                    }
                                }
                            }
                        ]
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&list).unwrap()))
                            .unwrap(),
                    );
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
            recorded[1]
                .body
                .pointer("/metadata/labels/minkgw.dev~1leader"),
            Some(&serde_json::json!("true"))
        );
    }

    #[tokio::test]
    async fn clear_leader_pod_label_removes_label_and_ignores_404() {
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
                let n = calls_srv.fetch_add(1, Ordering::SeqCst);
                let path = req.uri().path().to_string();
                let query = req.uri().query().unwrap_or("").to_string();
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(path, "/api/v1/namespaces/minkgw-system/pods/ctrl-0");
                assert!(query.contains("fieldManager=minkgw-leader-election"));
                assert_eq!(
                    body.pointer("/metadata/labels/minkgw.dev~1leader"),
                    Some(&serde_json::Value::Null)
                );

                if n == 0 {
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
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
                            .unwrap(),
                    )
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
            pod_selector: None,
        };

        // Call 1: 200 OK
        clear_leader_pod_label(&client, &cfg).await;
        // Call 2: 404 NotFound handled cleanly
        clear_leader_pod_label(&client, &cfg).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
