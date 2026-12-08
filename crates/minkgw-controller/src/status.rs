use crate::gateway_types::RouteParentStatus;
use crate::reconcilers::CONTROLLER_NAME;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use kube::Resource;
use kube::api::{Api, Patch, PatchParams};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Debug;
use std::future::Future;
use std::time::Duration;

/// Upper bound on any single write to the API server.
///
/// kube-client 4 no longer applies a read timeout by default, so a stalled
/// HTTP/2 stream would otherwise wedge the owning reconciler forever: seen live
/// on 2026-09-04 when a Gateway status patch never returned and the Gateway
/// stayed `Accepted=Unknown/Pending` for the rest of the conformance run.
pub const API_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Extract the HTTP status code from a Kubernetes API error response.
pub fn api_code(err: &kube::Error) -> Option<u16> {
    match err {
        kube::Error::Api(ae) => Some(ae.code),
        _ => None,
    }
}

/// Error surfaced when an API write exceeds its deadline.
#[derive(Debug, thiserror::Error)]
#[error("{what} timed out after {timeout:?}")]
pub struct ApiWriteTimeout {
    what: &'static str,
    timeout: Duration,
}

/// Run an API write with an explicit deadline, mapping expiry to
/// `kube::Error::Service` so callers keep their existing error handling.
pub async fn with_timeout<T, F>(
    what: &'static str,
    timeout: Duration,
    fut: F,
) -> Result<T, kube::Error>
where
    F: Future<Output = Result<T, kube::Error>>,
{
    match tokio::time::timeout(timeout, fut).await {
        Ok(result) => result,
        Err(_) => Err(kube::Error::Service(Box::new(ApiWriteTimeout {
            what,
            timeout,
        }))),
    }
}

/// `with_timeout` bound to [`API_WRITE_TIMEOUT`]. Wrap every status patch,
/// lease write and annotation touch with this.
pub async fn with_write_timeout<T, F>(what: &'static str, fut: F) -> Result<T, kube::Error>
where
    F: Future<Output = Result<T, kube::Error>>,
{
    with_timeout(what, API_WRITE_TIMEOUT, fut).await
}

/// Build a Kubernetes status condition with the correct fields.
pub fn build_condition(
    type_: &str,
    status: bool,
    reason: &str,
    message: &str,
    generation: i64,
) -> Condition {
    Condition {
        type_: type_.to_string(),
        status: if status { "True" } else { "False" }.to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
        observed_generation: Some(generation),
        last_transition_time: Time(k8s_openapi::jiff::Timestamp::now()),
    }
}

/// Compare two condition slices, ignoring lastTransitionTime.
/// Returns true if all semantic fields match (type, status, reason, message,
/// observedGeneration).
pub fn conditions_equal(a: &[Condition], b: &[Condition]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (ca, cb) in a.iter().zip(b.iter()) {
        if ca.type_ != cb.type_
            || ca.status != cb.status
            || ca.reason != cb.reason
            || ca.message != cb.message
            || ca.observed_generation != cb.observed_generation
        {
            return false;
        }
    }
    true
}

/// `status.parents` entries belong to whichever controller wrote them. Keep every
/// other controller's entries and append ours, so a route whose parentRefs span
/// two implementations does not have its status rewritten by each in turn (seen
/// live 2026-09-06: an HTTPRoute bound to an agentgateway Gateway was reconciled
/// ~190 times a second as the two controllers replaced each other's entry).
pub fn merge_route_parents(
    existing: &[RouteParentStatus],
    ours: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    existing
        .iter()
        .filter(|p| p.controller_name != CONTROLLER_NAME)
        .filter_map(|p| serde_json::to_value(p).ok())
        .chain(ours)
        .collect()
}

/// Filter a condition slice to the condition `type`s owned by this controller
/// and return them sorted deterministically by `type`.
///
/// Used before [`conditions_equal`] on resources that use Server-Side Apply on
/// `x-kubernetes-list-type: map` condition lists (`Gateway`, `ListenerSet`), so
/// foreign conditions or SSA reordering never trigger spurious status patches.
pub fn filter_and_sort_conditions(
    conditions: &[Condition],
    owned_types: &[&str],
) -> Vec<Condition> {
    let mut out: Vec<Condition> = conditions
        .iter()
        .filter(|c| owned_types.contains(&c.type_.as_str()))
        .cloned()
        .collect();
    out.sort_by(|a, b| a.type_.cmp(&b.type_));
    out
}

/// `(listener_name, desired_conditions, supported_kinds)` tuple built during status reconciliation.
pub type DesiredListenerStatus = (String, Vec<Condition>, Vec<(String, String)>);

/// Compare current vs. desired listener status entries for `Gateway` and
/// `ListenerSet` (both use `x-kubernetes-list-type: map` keyed by `name`).
///
/// - Every desired listener must exist by `name` with matching `attachedRoutes`
///   and matching minkgw-owned condition types (`owned_condition_types`).
/// - An obsolete listener present in `current_listeners` but absent from
///   `desired_listeners` requests a cleanup patch ONLY while it still carries
///   at least one minkgw-owned condition. Once our SSA apply drops minkgw's
///   fields, Kubernetes may retain the listener entry with only a foreign
///   manager's condition; ignoring that foreign-only remnant prevents an
///   infinite reconcile loop.
pub fn listeners_need_patch(
    current_listeners: &[crate::gateway_types::ListenerStatus],
    desired_listeners: &[DesiredListenerStatus],
    listener_statuses: &[serde_json::Value],
    owned_condition_types: &[&str],
) -> bool {
    for ((lname, desired_conds, _), desired_json) in
        desired_listeners.iter().zip(listener_statuses.iter())
    {
        let Some(cur) = current_listeners.iter().find(|l| l.name == *lname) else {
            return true;
        };
        let desired_count = desired_json
            .get("attachedRoutes")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if cur.attached_routes as i64 != desired_count {
            return true;
        }
        let cur_owned = filter_and_sort_conditions(&cur.conditions, owned_condition_types);
        let des_owned = filter_and_sort_conditions(desired_conds, owned_condition_types);
        if !conditions_equal(&cur_owned, &des_owned) {
            return true;
        }
    }

    for cur in current_listeners {
        let is_desired = desired_listeners
            .iter()
            .any(|(lname, _, _)| lname == &cur.name);
        if !is_desired
            && !filter_and_sort_conditions(&cur.conditions, owned_condition_types).is_empty()
        {
            return true;
        }
    }

    false
}

/// The conditions this controller previously wrote on a route: the
/// diff-before-write comparison must ignore other controllers' entries.
pub fn own_parent_conditions(existing: &[RouteParentStatus]) -> Vec<Condition> {
    existing
        .iter()
        .filter(|p| p.controller_name == CONTROLLER_NAME)
        .flat_map(|p| p.conditions.iter().cloned())
        .collect()
}

/// Maximum conflict-retry attempts when patching atomic status lists
/// (`status.parents`, `status.ancestors`) with optimistic `resourceVersion`
/// concurrency.
const MAX_ATOMIC_STATUS_CONFLICT_RETRIES: usize = 4;

/// Patch an atomic status list (`status.parents` on routes, `status.ancestors`
/// on policies) with optimistic `resourceVersion` concurrency so a concurrent
/// write by another controller is never clobbered by a stale force-apply.
///
/// `build` inspects the current object and returns `None` when minkgw's own
/// status is already up to date, or `Some(payload)` with the merged status
/// payload. When `current` has a non-empty `metadata.resourceVersion`, it is
/// injected into `payload.metadata.resourceVersion`. On HTTP 409 Conflict the
/// latest object is re-read via `api.get(name)`: if its `uid` or `generation`
/// changed (object replaced or spec edited between read and apply), the 409
/// error is returned so the caller's reconcile loop recomputes status from
/// scratch; otherwise `build` is re-invoked to preserve newer foreign status
/// entries before retrying.
pub async fn patch_atomic_status_with_rv<K, F>(
    api: &Api<K>,
    name: &str,
    initial: &K,
    mut build: F,
) -> Result<(), kube::Error>
where
    K: Resource + Serialize + DeserializeOwned + Clone + Debug,
    F: FnMut(&K) -> Option<serde_json::Value>,
{
    let expected_uid = initial.meta().uid.clone();
    let expected_generation = initial.meta().generation;
    let mut current = initial.clone();
    let pp = PatchParams::apply("minkgw").force();

    for attempt in 0..MAX_ATOMIC_STATUS_CONFLICT_RETRIES {
        let Some(mut payload) = build(&current) else {
            return Ok(());
        };
        if let Some(rv) = current
            .meta()
            .resource_version
            .as_deref()
            .filter(|rv| !rv.is_empty())
            && let Some(meta) = payload.get_mut("metadata").and_then(|m| m.as_object_mut())
        {
            meta.insert("resourceVersion".to_string(), serde_json::json!(rv));
        }

        match with_write_timeout(
            "status patch",
            api.patch_status(name, &pp, &Patch::Apply(payload)),
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err(err)
                if api_code(&err) == Some(409)
                    && attempt + 1 < MAX_ATOMIC_STATUS_CONFLICT_RETRIES =>
            {
                let fresh = with_write_timeout("status conflict re-read", api.get(name)).await?;
                if fresh.meta().uid != expected_uid
                    || fresh.meta().generation != expected_generation
                {
                    return Err(err);
                }
                current = fresh;
            }
            Err(e) => return Err(e),
        }
    }

    unreachable!("conflict retry loop always returns on success or error")
}

/// Apply a status subresource payload using Server-Side Apply with field manager "minkgw".
pub async fn apply_status<K>(
    api: &Api<K>,
    name: &str,
    desired_status: serde_json::Value,
) -> Result<(), kube::Error>
where
    K: Resource + Serialize + DeserializeOwned + Clone + Debug,
{
    let pp = PatchParams::apply("minkgw").force();
    with_write_timeout(
        "status patch",
        api.patch_status(name, &pp, &Patch::Apply(desired_status)),
    )
    .await?;
    Ok(())
}

/// Patch the status subresource only if the desired conditions differ from
/// current conditions (diff-before-write to prevent reconciler feedback loops).
/// Uses server-side apply with field manager "minkgw".
pub async fn patch_status_if_changed<K>(
    api: &Api<K>,
    name: &str,
    desired_status: serde_json::Value,
    current_conditions: &[Condition],
    desired_conditions: &[Condition],
) -> Result<(), kube::Error>
where
    K: Resource + Serialize + DeserializeOwned + Clone + Debug,
{
    if conditions_equal(current_conditions, desired_conditions) {
        return Ok(());
    }
    apply_status(api, name, desired_status).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_route_parents_keeps_other_controllers_entries_and_replaces_ours() {
        use crate::gateway_types::ParentReference;
        let theirs = RouteParentStatus {
            parent_ref: ParentReference {
                name: "agentgateway".into(),
                ..Default::default()
            },
            controller_name: "agentgateway.dev/agentgateway".into(),
            conditions: vec![build_condition("Accepted", true, "Accepted", "theirs", 1)],
        };
        let ours_old = RouteParentStatus {
            parent_ref: ParentReference {
                name: "minkgw".into(),
                ..Default::default()
            },
            controller_name: CONTROLLER_NAME.into(),
            conditions: vec![build_condition("Accepted", false, "Pending", "old", 1)],
        };
        let existing = vec![theirs.clone(), ours_old.clone()];
        let ours_new = serde_json::json!({"parentRef": {"name": "minkgw"}, "controllerName": CONTROLLER_NAME, "conditions": []});
        let merged = merge_route_parents(&existing, vec![ours_new.clone()]);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0]["controllerName"], "agentgateway.dev/agentgateway",
            "foreign entry kept first"
        );
        assert_eq!(merged[0]["conditions"][0]["message"], "theirs");
        assert_eq!(merged[1], ours_new, "our old entry replaced by the new one");

        // Diffing only looks at our own conditions, so a foreign entry never
        // makes the status look changed.
        let own = own_parent_conditions(&existing);
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].message, "old");
        assert!(own_parent_conditions(&[theirs]).is_empty());
    }

    #[test]
    fn test_build_condition_sets_all_fields() {
        let cond = build_condition("Accepted", true, "Accepted", "Gateway class accepted", 3);
        assert_eq!(cond.type_, "Accepted");
        assert_eq!(cond.status, "True");
        assert_eq!(cond.reason, "Accepted");
        assert_eq!(cond.message, "Gateway class accepted");
        assert_eq!(cond.observed_generation, Some(3));
    }

    #[test]
    fn test_build_condition_false_status() {
        let cond = build_condition("Programmed", false, "NotReady", "Waiting for data plane", 1);
        assert_eq!(cond.status, "False");
        assert_eq!(cond.reason, "NotReady");
    }

    #[test]
    fn test_conditions_equal_matching() {
        let a = vec![
            build_condition("Accepted", true, "Accepted", "ok", 1),
            build_condition("Programmed", false, "Pending", "waiting", 1),
        ];
        // Build b separately so lastTransitionTime may differ
        let b = vec![
            build_condition("Accepted", true, "Accepted", "ok", 1),
            build_condition("Programmed", false, "Pending", "waiting", 1),
        ];
        assert!(conditions_equal(&a, &b));
    }

    #[test]
    fn test_conditions_equal_different_status() {
        let a = vec![build_condition("Accepted", true, "Accepted", "ok", 1)];
        let b = vec![build_condition("Accepted", false, "Invalid", "bad", 1)];
        assert!(!conditions_equal(&a, &b));
    }

    #[test]
    fn test_conditions_equal_different_generation() {
        let a = vec![build_condition("Accepted", true, "Accepted", "ok", 1)];
        let b = vec![build_condition("Accepted", true, "Accepted", "ok", 2)];
        assert!(!conditions_equal(&a, &b));
    }

    #[test]
    fn test_conditions_equal_different_lengths() {
        let a = vec![build_condition("Accepted", true, "Accepted", "ok", 1)];
        let b = vec![
            build_condition("Accepted", true, "Accepted", "ok", 1),
            build_condition("Programmed", false, "Pending", "waiting", 1),
        ];
        assert!(!conditions_equal(&a, &b));
    }

    #[tokio::test]
    async fn with_timeout_errors_on_stalled_request() {
        let stalled = std::future::pending::<Result<(), kube::Error>>();
        let err = with_timeout("test write", Duration::from_millis(10), stalled)
            .await
            .expect_err("a request that never completes must time out");
        assert!(matches!(err, kube::Error::Service(_)), "got {err:?}");
        assert!(
            err.to_string().contains("test write timed out after 10ms"),
            "got {err}"
        );
    }

    #[tokio::test]
    async fn with_timeout_passes_through_completed_result() {
        let ok = with_timeout("ok", Duration::from_millis(10), async {
            Ok::<u8, kube::Error>(7)
        })
        .await;
        assert_eq!(ok.expect("completed future is returned as-is"), 7);
        let err = with_timeout("err", Duration::from_millis(10), async {
            Err::<u8, kube::Error>(kube::Error::LinesCodecMaxLineLengthExceeded)
        })
        .await;
        assert!(matches!(
            err,
            Err(kube::Error::LinesCodecMaxLineLengthExceeded)
        ));
    }

    #[test]
    fn test_conditions_equal_empty() {
        let a: Vec<Condition> = vec![];
        let b: Vec<Condition> = vec![];
        assert!(conditions_equal(&a, &b));
    }

    #[test]
    fn filter_and_sort_conditions_ignores_foreign_and_normalizes_order() {
        let foreign = build_condition(
            "conformance.gateway.networking.k8s.io/StaleCondition",
            true,
            "Stale",
            "written by foreign controller",
            1,
        );
        let prog = build_condition("Programmed", true, "Programmed", "ready", 2);
        let acc = build_condition("Accepted", true, "Accepted", "accepted", 2);

        let current = vec![prog.clone(), foreign, acc.clone()];
        let desired = vec![acc, prog];
        let owned = &["Accepted", "Programmed"];

        let cur_filtered = filter_and_sort_conditions(&current, owned);
        let des_filtered = filter_and_sort_conditions(&desired, owned);
        assert_eq!(cur_filtered.len(), 2);
        assert_eq!(cur_filtered[0].type_, "Accepted");
        assert_eq!(cur_filtered[1].type_, "Programmed");
        assert!(conditions_equal(&cur_filtered, &des_filtered));
    }

    #[test]
    fn listeners_need_patch_prunes_obsolete_listener_once_then_leaves_foreign_entry_alone() {
        use crate::gateway_types::ListenerStatus;

        let owned = &["Accepted", "Programmed", "Conflicted", "ResolvedRefs"];
        let acc = build_condition("Accepted", true, "Accepted", "ok", 2);
        let prog = build_condition("Programmed", true, "Programmed", "ok", 2);
        let conf = build_condition("Conflicted", false, "NoConflicts", "ok", 2);
        let refs = build_condition("ResolvedRefs", true, "ResolvedRefs", "ok", 2);
        let foreign = build_condition(
            "conformance.gateway.networking.k8s.io/Foreign",
            true,
            "Seeded",
            "foreign manager",
            1,
        );

        let desired_listeners = vec![(
            "http".to_string(),
            vec![acc.clone(), prog.clone(), conf.clone(), refs.clone()],
            vec![],
        )];
        let listener_statuses = vec![serde_json::json!({
            "name": "http",
            "attachedRoutes": 1,
        })];

        // Reconcile 1 after `removed` listener is deleted from spec: `removed`
        // still carries minkgw's owned conditions alongside a foreign condition ->
        // must request one cleanup patch to drop minkgw's owned fields.
        let before_cleanup = vec![
            ListenerStatus {
                name: "http".to_string(),
                attached_routes: 1,
                supported_kinds: vec![],
                conditions: vec![acc.clone(), prog.clone(), conf.clone(), refs.clone()],
            },
            ListenerStatus {
                name: "removed".to_string(),
                attached_routes: 0,
                supported_kinds: vec![],
                conditions: vec![acc.clone(), foreign.clone()],
            },
        ];
        assert!(
            listeners_need_patch(
                &before_cleanup,
                &desired_listeners,
                &listener_statuses,
                owned
            ),
            "obsolete listener still carrying minkgw-owned conditions must trigger cleanup patch"
        );

        // Reconcile 2 after API server drops minkgw's fields from `removed` and
        // retains the entry solely for the foreign manager's condition -> must
        // NOT trigger another patch.
        let after_cleanup = vec![
            ListenerStatus {
                name: "http".to_string(),
                attached_routes: 1,
                supported_kinds: vec![],
                conditions: vec![acc, prog, conf, refs],
            },
            ListenerStatus {
                name: "removed".to_string(),
                attached_routes: 0,
                supported_kinds: vec![],
                conditions: vec![foreign],
            },
        ];
        assert!(
            !listeners_need_patch(
                &after_cleanup,
                &desired_listeners,
                &listener_statuses,
                owned
            ),
            "obsolete listener retained only for a foreign condition must not loop"
        );
    }

    #[test]
    fn merge_route_parents_preserves_foreign_last_transition_time_and_fields_verbatim() {
        // Mirrors HTTPRoutePreserveForeignStatus: deserialize a foreign parent
        // entry from K8s JSON with a specific RFC3339 lastTransitionTime and
        // confirm merge_route_parents emits it identically without altering the
        // timestamp or parentRef fields.
        let foreign_json = serde_json::json!({
            "parentRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "foreign-ns",
                "name": "foreign-gw",
                "sectionName": "http",
                "port": 80
            },
            "controllerName": "conformance.gateway.networking.k8s.io/foreign-controller",
            "conditions": [{
                "type": "Accepted",
                "status": "True",
                "reason": "Accepted",
                "message": "foreign status",
                "observedGeneration": 1,
                "lastTransitionTime": "2025-01-02T03:04:05Z"
            }]
        });
        let foreign: RouteParentStatus = serde_json::from_value(foreign_json.clone()).unwrap();
        let ours_new = serde_json::json!({
            "parentRef": { "name": "our-gw" },
            "controllerName": CONTROLLER_NAME,
            "conditions": []
        });

        let merged = merge_route_parents(&[foreign], vec![ours_new]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0], foreign_json);
        assert_eq!(
            merged[0]["conditions"][0]["lastTransitionTime"],
            "2025-01-02T03:04:05Z"
        );
    }

    #[test]
    fn policy_ancestor_status_preserves_foreign_last_transition_time_verbatim() {
        use crate::gateway_types::PolicyAncestorStatus;

        // Mirrors BackendTLSPolicyPreserveForeignStatus: round-tripping a
        // foreign PolicyAncestorStatus through serde preserves exact RFC3339
        // lastTransitionTime and ancestorRef fields.
        let foreign_json = serde_json::json!({
            "ancestorRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": "foreign-ns",
                "name": "foreign-gw"
            },
            "controllerName": "conformance.gateway.networking.k8s.io/foreign-controller",
            "conditions": [{
                "type": "Accepted",
                "status": "True",
                "reason": "Accepted",
                "message": "foreign policy status",
                "observedGeneration": 1,
                "lastTransitionTime": "2024-06-15T12:34:56Z"
            }]
        });
        let parsed: PolicyAncestorStatus = serde_json::from_value(foreign_json.clone()).unwrap();
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized, foreign_json);
        assert_eq!(
            serialized["conditions"][0]["lastTransitionTime"],
            "2024-06-15T12:34:56Z"
        );
    }

    /// Simulates a Kubernetes API server enforcing optimistic concurrency on
    /// `PATCH .../status` (returning HTTP 409 Conflict whenever the request's
    /// `metadata.resourceVersion` lags the server's current object) and serving
    /// the latest object on `GET`.
    fn mock_rv_client(
        server_obj: std::sync::Arc<std::sync::Mutex<serde_json::Value>>,
        conflicts_seen: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> kube::Client {
        use kube::client::Body;
        use std::sync::atomic::Ordering;

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let server_obj = std::sync::Arc::clone(&server_obj);
            let conflicts_seen = std::sync::Arc::clone(&conflicts_seen);
            async move {
                let method = req.method().clone();
                if method == http::Method::GET {
                    let body = serde_json::to_vec(&*server_obj.lock().unwrap()).unwrap();
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .unwrap(),
                    );
                }

                let bytes = req.into_body().collect_bytes().await.unwrap();
                let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let sent_rv = patch
                    .pointer("/metadata/resourceVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");

                let mut guard = server_obj.lock().unwrap();
                let current_rv = guard
                    .pointer("/metadata/resourceVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();

                if sent_rv != current_rv {
                    conflicts_seen.fetch_add(1, Ordering::SeqCst);
                    let err_body = serde_json::to_vec(&serde_json::json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "message": format!("Operation cannot be fulfilled: stale resourceVersion {sent_rv} != {current_rv}"),
                        "reason": "Conflict",
                        "code": 409
                    }))
                    .unwrap();
                    return Ok(http::Response::builder()
                        .status(409)
                        .header("content-type", "application/json")
                        .body(Body::from(err_body))
                        .unwrap());
                }

                // Accept status update and bump resourceVersion.
                if let Some(status) = patch.get("status").cloned() {
                    guard["status"] = status;
                }
                guard["metadata"]["resourceVersion"] = serde_json::json!("12");
                let body = serde_json::to_vec(&*guard).unwrap();
                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap())
            }
        });
        kube::Client::new(svc, "default")
    }

    #[tokio::test]
    async fn patch_atomic_status_with_rv_preserves_concurrent_foreign_write_on_httproute_and_policy()
     {
        use crate::gateway_types::{
            BackendTLSPolicy, BackendTLSPolicyStatus, HTTPRoute, HTTPRouteStatus, ParentReference,
            PolicyAncestorStatus,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        // --- Case 1: HTTPRoute.status.parents two-writer concurrency ---
        let stale_route: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "ns", "resourceVersion": "10", "generation": 2 },
            "spec": {},
            "status": {
                "parents": [{
                    "parentRef": { "name": "foreign-gw", "namespace": "ns" },
                    "controllerName": "foreign.example/controller",
                    "conditions": [{
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "foreign-v1",
                        "observedGeneration": 1,
                        "lastTransitionTime": "2025-01-01T00:00:00Z"
                    }]
                }]
            }
        }))
        .unwrap();

        // Between our read (RV "10") and our apply, the foreign controller updates
        // its entry to "foreign-v2" and advances server RV to "11".
        let mut live_route_json = serde_json::to_value(&stale_route).unwrap();
        live_route_json["metadata"]["resourceVersion"] = serde_json::json!("11");
        live_route_json["status"]["parents"][0]["conditions"][0]["message"] =
            serde_json::json!("foreign-v2");

        let route_state = Arc::new(Mutex::new(live_route_json));
        let route_conflicts = Arc::new(AtomicUsize::new(0));
        let client = mock_rv_client(Arc::clone(&route_state), Arc::clone(&route_conflicts));
        let api: Api<HTTPRoute> = Api::namespaced(client, "ns");

        let our_cond = build_condition("Accepted", true, "Accepted", "minkgw-gen2", 2);
        let our_parent = serde_json::json!({
            "parentRef": { "name": "our-gw", "namespace": "ns" },
            "controllerName": CONTROLLER_NAME,
            "conditions": [{
                "type": "Accepted",
                "status": "True",
                "reason": "Accepted",
                "message": "minkgw-gen2",
                "observedGeneration": 2,
                "lastTransitionTime": "2025-01-02T00:00:00Z"
            }]
        });

        patch_atomic_status_with_rv(&api, "rt", &stale_route, |current| {
            let existing = current
                .status
                .as_ref()
                .map(|s| s.parents.as_slice())
                .unwrap_or_default();
            if conditions_equal(
                &own_parent_conditions(existing),
                std::slice::from_ref(&our_cond),
            ) {
                return None;
            }
            Some(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": { "name": "rt", "namespace": "ns" },
                "status": {
                    "parents": merge_route_parents(existing, vec![our_parent.clone()])
                }
            }))
        })
        .await
        .expect("conflict retry must succeed");

        assert_eq!(
            route_conflicts.load(Ordering::SeqCst),
            1,
            "stale RV 10 must trigger 409"
        );
        let final_route: HTTPRoute =
            serde_json::from_value(route_state.lock().unwrap().clone()).unwrap();
        let HTTPRouteStatus { parents } = final_route.status.unwrap();
        assert_eq!(parents.len(), 2);
        let foreign = parents
            .iter()
            .find(|p| p.controller_name == "foreign.example/controller")
            .expect("foreign parent preserved");
        assert_eq!(
            foreign.conditions[0].message, "foreign-v2",
            "concurrent foreign write must be preserved, not overwritten with stale foreign-v1"
        );
        let ours = parents
            .iter()
            .find(|p| p.controller_name == CONTROLLER_NAME)
            .expect("minkgw parent written");
        assert_eq!(ours.conditions[0].message, "minkgw-gen2");

        // --- Case 2: BackendTLSPolicy.status.ancestors two-writer concurrency ---
        let stale_policy: BackendTLSPolicy = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": { "name": "pol", "namespace": "ns", "resourceVersion": "20", "generation": 2 },
            "spec": {
                "targetRefs": [{ "group": "", "kind": "Service", "name": "svc" }],
                "validation": { "hostname": "svc.example.com" }
            },
            "status": {
                "ancestors": [{
                    "ancestorRef": { "name": "foreign-gw", "namespace": "ns" },
                    "controllerName": "foreign.example/controller",
                    "conditions": [{
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "policy-foreign-v1",
                        "observedGeneration": 1,
                        "lastTransitionTime": "2025-01-01T00:00:00Z"
                    }]
                }]
            }
        }))
        .unwrap();

        let mut live_policy_json = serde_json::to_value(&stale_policy).unwrap();
        live_policy_json["metadata"]["resourceVersion"] = serde_json::json!("21");
        live_policy_json["status"]["ancestors"][0]["conditions"][0]["message"] =
            serde_json::json!("policy-foreign-v2");

        let policy_state = Arc::new(Mutex::new(live_policy_json));
        let policy_conflicts = Arc::new(AtomicUsize::new(0));
        let client = mock_rv_client(Arc::clone(&policy_state), Arc::clone(&policy_conflicts));
        let api: Api<BackendTLSPolicy> = Api::namespaced(client, "ns");

        let our_ancestor = PolicyAncestorStatus {
            ancestor_ref: ParentReference {
                name: "our-gw".into(),
                namespace: Some("ns".into()),
                ..Default::default()
            },
            controller_name: CONTROLLER_NAME.into(),
            conditions: vec![build_condition(
                "Accepted",
                true,
                "Accepted",
                "policy-minkgw-gen2",
                2,
            )],
        };

        patch_atomic_status_with_rv(&api, "pol", &stale_policy, |current| {
            let existing = current
                .status
                .as_ref()
                .map(|s| s.ancestors.as_slice())
                .unwrap_or_default();
            let ancestors: Vec<serde_json::Value> = existing
                .iter()
                .filter(|a| a.controller_name != CONTROLLER_NAME)
                .filter_map(|a| serde_json::to_value(a).ok())
                .chain(std::iter::once(
                    serde_json::to_value(&our_ancestor).unwrap(),
                ))
                .collect();
            Some(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": { "name": "pol", "namespace": "ns" },
                "status": { "ancestors": ancestors }
            }))
        })
        .await
        .expect("policy conflict retry must succeed");

        assert_eq!(
            policy_conflicts.load(Ordering::SeqCst),
            1,
            "stale RV 20 must trigger 409"
        );
        let final_policy: BackendTLSPolicy =
            serde_json::from_value(policy_state.lock().unwrap().clone()).unwrap();
        let BackendTLSPolicyStatus { ancestors } = final_policy.status.unwrap();
        assert_eq!(ancestors.len(), 2);
        let foreign = ancestors
            .iter()
            .find(|a| a.controller_name == "foreign.example/controller")
            .expect("foreign ancestor preserved");
        assert_eq!(
            foreign.conditions[0].message, "policy-foreign-v2",
            "concurrent foreign ancestor write must be preserved across 409 retry"
        );
        let ours = ancestors
            .iter()
            .find(|a| a.controller_name == CONTROLLER_NAME)
            .expect("minkgw ancestor written");
        assert_eq!(ours.conditions[0].message, "policy-minkgw-gen2");
    }

    #[tokio::test]
    async fn patch_atomic_status_with_rv_aborts_retry_when_uid_or_generation_changes() {
        use crate::gateway_types::HTTPRoute;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let stale_route: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {
                "name": "rt",
                "namespace": "ns",
                "uid": "uid-old",
                "resourceVersion": "10",
                "generation": 2
            },
            "spec": {},
            "status": { "parents": [] }
        }))
        .unwrap();

        let our_stale_parent = serde_json::json!({
            "parentRef": { "name": "old-gw", "namespace": "ns" },
            "controllerName": CONTROLLER_NAME,
            "conditions": [{
                "type": "Accepted",
                "status": "True",
                "reason": "Accepted",
                "message": "minkgw-gen2",
                "observedGeneration": 2,
                "lastTransitionTime": "2025-01-02T00:00:00Z"
            }]
        });

        // Case A: route was deleted and recreated under the same name with a
        // fresh UID and generation 1 between read and apply.
        let recreated_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {
                "name": "rt",
                "namespace": "ns",
                "uid": "uid-replacement",
                "resourceVersion": "15",
                "generation": 1
            },
            "spec": {},
            "status": { "parents": [] }
        });
        let state = Arc::new(Mutex::new(recreated_json));
        let conflicts = Arc::new(AtomicUsize::new(0));
        let build_calls = Arc::new(AtomicUsize::new(0));
        let client = mock_rv_client(Arc::clone(&state), Arc::clone(&conflicts));
        let api: Api<HTTPRoute> = Api::namespaced(client, "ns");

        let build_calls_ref = Arc::clone(&build_calls);
        let err = patch_atomic_status_with_rv(&api, "rt", &stale_route, |current| {
            build_calls_ref.fetch_add(1, Ordering::SeqCst);
            let existing = current
                .status
                .as_ref()
                .map(|s| s.parents.as_slice())
                .unwrap_or_default();
            Some(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": { "name": "rt", "namespace": "ns" },
                "status": {
                    "parents": merge_route_parents(existing, vec![our_stale_parent.clone()])
                }
            }))
        })
        .await
        .expect_err("replacement object must return 409 so reconcile restarts");

        assert!(
            matches!(err, kube::Error::Api(ref ae) if ae.code == 409),
            "expected HTTP 409, got {err:?}"
        );
        assert_eq!(conflicts.load(Ordering::SeqCst), 1);
        assert_eq!(
            build_calls.load(Ordering::SeqCst),
            1,
            "must not rebuild or retry stale status onto replacement object"
        );
        let final_replacement: HTTPRoute =
            serde_json::from_value(state.lock().unwrap().clone()).unwrap();
        assert!(
            final_replacement.status.unwrap().parents.is_empty(),
            "replacement object must not receive old object's gen-2 parent status"
        );

        // Case B: same UID, but spec was edited (generation bumped 2 -> 3).
        let edited_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {
                "name": "rt",
                "namespace": "ns",
                "uid": "uid-old",
                "resourceVersion": "16",
                "generation": 3
            },
            "spec": {},
            "status": { "parents": [] }
        });
        let edited_state = Arc::new(Mutex::new(edited_json));
        let edited_conflicts = Arc::new(AtomicUsize::new(0));
        let edited_builds = Arc::new(AtomicUsize::new(0));
        let edited_client =
            mock_rv_client(Arc::clone(&edited_state), Arc::clone(&edited_conflicts));
        let edited_api: Api<HTTPRoute> = Api::namespaced(edited_client, "ns");

        let edited_builds_ref = Arc::clone(&edited_builds);
        let err = patch_atomic_status_with_rv(&edited_api, "rt", &stale_route, |current| {
            edited_builds_ref.fetch_add(1, Ordering::SeqCst);
            let existing = current
                .status
                .as_ref()
                .map(|s| s.parents.as_slice())
                .unwrap_or_default();
            Some(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": { "name": "rt", "namespace": "ns" },
                "status": {
                    "parents": merge_route_parents(existing, vec![our_stale_parent.clone()])
                }
            }))
        })
        .await
        .expect_err("spec generation bump must return 409 so reconcile restarts");

        assert!(matches!(err, kube::Error::Api(ref ae) if ae.code == 409));
        assert_eq!(edited_conflicts.load(Ordering::SeqCst), 1);
        assert_eq!(edited_builds.load(Ordering::SeqCst), 1);
        let final_edited: HTTPRoute =
            serde_json::from_value(edited_state.lock().unwrap().clone()).unwrap();
        assert!(final_edited.status.unwrap().parents.is_empty());
    }
}
