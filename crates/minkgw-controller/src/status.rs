use crate::gateway_types::RouteParentStatus;
use crate::reconcilers::controller_name;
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

/// Build an API write timeout error for callers enforcing `API_WRITE_TIMEOUT`
/// against an injectable monotonic clock.
pub(crate) fn api_write_timeout_error(what: &'static str, timeout: Duration) -> kube::Error {
    kube::Error::Service(Box::new(ApiWriteTimeout { what, timeout }))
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
        Err(_) => Err(api_write_timeout_error(what, timeout)),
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

#[cfg(test)]
thread_local! {
    static CONDITION_TIME_OVERRIDE: std::cell::Cell<Option<k8s_openapi::jiff::Timestamp>> =
        const { std::cell::Cell::new(None) };
}

pub(crate) fn now_timestamp() -> k8s_openapi::jiff::Timestamp {
    #[cfg(test)]
    if let Some(ts) = CONDITION_TIME_OVERRIDE.with(std::cell::Cell::get) {
        return ts;
    }
    k8s_openapi::jiff::Timestamp::now()
}

#[cfg(test)]
pub(crate) struct ConditionTimeGuard(Option<k8s_openapi::jiff::Timestamp>);

#[cfg(test)]
impl Drop for ConditionTimeGuard {
    fn drop(&mut self) {
        CONDITION_TIME_OVERRIDE.with(|cell| cell.set(self.0));
    }
}

#[cfg(test)]
pub(crate) fn pin_condition_time(ts: k8s_openapi::jiff::Timestamp) -> ConditionTimeGuard {
    let prev = CONDITION_TIME_OVERRIDE.with(|cell| cell.replace(Some(ts)));
    ConditionTimeGuard(prev)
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
        last_transition_time: Time(now_timestamp()),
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

/// Carry over `lastTransitionTime` from `existing` onto any condition in
/// `desired` whose `(type_, status)` pair is unchanged. Conditions whose
/// `status` transitioned or that are newly added keep their freshly stamped
/// timestamp.
pub fn preserve_last_transition_times(existing: &[Condition], desired: &mut [Condition]) {
    #[cfg(all(test, not(coverage)))]
    if crate::esr_model::mutations::skip_preserve_last_transition_times() {
        return;
    }
    for cond in desired {
        if let Some(prev) = existing
            .iter()
            .find(|c| c.type_ == cond.type_ && c.status == cond.status)
        {
            cond.last_transition_time = prev.last_transition_time.clone();
        }
    }
}

/// Serialize a slice of Kubernetes `Condition` values into status patch JSON.
pub fn conditions_to_json(conditions: &[Condition]) -> Vec<serde_json::Value> {
    conditions
        .iter()
        .map(|c| {
            serde_json::json!({
                "type": c.type_,
                "status": c.status,
                "reason": c.reason,
                "message": c.message,
                "observedGeneration": c.observed_generation,
                "lastTransitionTime": c.last_transition_time,
            })
        })
        .collect()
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
    #[cfg(all(test, not(coverage)))]
    if crate::esr_model::mutations::drop_foreign_status_entries() {
        return ours;
    }
    existing
        .iter()
        .filter(|p| p.controller_name != controller_name())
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
        .filter(|p| p.controller_name == controller_name())
        .flat_map(|p| p.conditions.iter().cloned())
        .collect()
}

/// Desired status entry for one known parent of a route.
#[derive(Debug, Clone)]
pub struct DesiredParentStatus {
    pub parent_ref: crate::gateway_types::ParentReference,
    pub conditions: Vec<Condition>,
}

impl DesiredParentStatus {
    /// Build a [`DesiredParentStatus`] from a resolved [`crate::store::ParentRefState`]
    /// and its computed conditions.
    pub fn from_parent_ref_state(
        pref: &crate::store::ParentRefState,
        conditions: Vec<Condition>,
    ) -> Self {
        let kind = match pref.parent_kind {
            crate::store::ParentKind::Gateway => "Gateway",
            crate::store::ParentKind::ListenerSet => "ListenerSet",
        };
        Self {
            parent_ref: crate::gateway_types::ParentReference {
                group: Some("gateway.networking.k8s.io".to_string()),
                kind: Some(kind.to_string()),
                namespace: Some(pref.gateway_namespace.clone()),
                name: pref.gateway_name.clone(),
                section_name: pref.section_name.clone(),
                port: pref.port,
            },
            conditions,
        }
    }

    /// Serialize to a Gateway API `RouteParentStatus` JSON object.
    pub fn to_json(&self) -> serde_json::Value {
        let mut parent_ref_json = serde_json::Map::new();
        parent_ref_json.insert(
            "group".to_string(),
            serde_json::json!(
                self.parent_ref
                    .group
                    .as_deref()
                    .filter(|g| !g.is_empty())
                    .unwrap_or("gateway.networking.k8s.io")
            ),
        );
        parent_ref_json.insert(
            "kind".to_string(),
            serde_json::json!(
                self.parent_ref
                    .kind
                    .as_deref()
                    .filter(|k| !k.is_empty())
                    .unwrap_or("Gateway")
            ),
        );
        parent_ref_json.insert("name".to_string(), serde_json::json!(self.parent_ref.name));
        if let Some(ref ns) = self.parent_ref.namespace {
            parent_ref_json.insert("namespace".to_string(), serde_json::json!(ns));
        }
        if let Some(ref sn) = self.parent_ref.section_name {
            parent_ref_json.insert("sectionName".to_string(), serde_json::json!(sn));
        }
        if let Some(port) = self.parent_ref.port {
            parent_ref_json.insert("port".to_string(), serde_json::json!(port));
        }
        let conditions_json = conditions_to_json(&self.conditions);
        serde_json::json!({
            "parentRef": parent_ref_json,
            "controllerName": controller_name(),
            "conditions": conditions_json,
        })
    }
}

/// Compare two `ParentReference` values with Gateway API defaults normalized
/// (`group` -> `"gateway.networking.k8s.io"`, `kind` -> `"Gateway"`,
/// `namespace` -> `default_namespace`, empty `sectionName` -> `None`).
pub fn parent_refs_equal(
    a: &crate::gateway_types::ParentReference,
    b: &crate::gateway_types::ParentReference,
    default_namespace: &str,
) -> bool {
    fn norm_opt<'a>(val: Option<&'a str>, default: &'a str) -> &'a str {
        match val {
            Some(s) if !s.is_empty() => s,
            _ => default,
        }
    }
    fn norm_sn(val: Option<&str>) -> Option<&str> {
        val.filter(|v| !v.is_empty())
    }

    norm_opt(a.group.as_deref(), "gateway.networking.k8s.io")
        == norm_opt(b.group.as_deref(), "gateway.networking.k8s.io")
        && norm_opt(a.kind.as_deref(), "Gateway") == norm_opt(b.kind.as_deref(), "Gateway")
        && norm_opt(a.namespace.as_deref(), default_namespace)
            == norm_opt(b.namespace.as_deref(), default_namespace)
        && a.name == b.name
        && norm_sn(a.section_name.as_deref()) == norm_sn(b.section_name.as_deref())
        && a.port == b.port
}

/// Compare this controller's existing `status.parents` entries against
/// `desired`, checking both normalized `parentRef` identity and conditions.
pub fn own_parent_statuses_equal(
    existing: &[RouteParentStatus],
    desired: &[DesiredParentStatus],
    route_namespace: &str,
) -> bool {
    let existing_own: Vec<&RouteParentStatus> = existing
        .iter()
        .filter(|p| p.controller_name == controller_name())
        .collect();
    if existing_own.len() != desired.len() {
        return false;
    }
    let mut matched = vec![false; existing_own.len()];
    for des in desired {
        let Some(idx) = existing_own.iter().enumerate().position(|(i, cur)| {
            !matched[i]
                && parent_refs_equal(&cur.parent_ref, &des.parent_ref, route_namespace)
                && conditions_equal(&cur.conditions, &des.conditions)
        }) else {
            return false;
        };
        matched[idx] = true;
    }
    true
}

fn preserve_route_parent_times(
    existing_own: &[&RouteParentStatus],
    desired: &[DesiredParentStatus],
    namespace: &str,
) -> Vec<serde_json::Value> {
    let mut matched = vec![false; existing_own.len()];
    desired
        .iter()
        .map(|des| {
            let mut adjusted = des.clone();
            if let Some(idx) = existing_own.iter().enumerate().position(|(i, cur)| {
                !matched[i] && parent_refs_equal(&cur.parent_ref, &des.parent_ref, namespace)
            }) {
                matched[idx] = true;
                preserve_last_transition_times(
                    &existing_own[idx].conditions,
                    &mut adjusted.conditions,
                );
            }
            adjusted.to_json()
        })
        .collect()
}

/// Patch a route's `status.parents` atomically with `resourceVersion`
/// concurrency, following MIP-0003 §8 decision 1:
/// - Never writes when the route has no known parents (`desired.is_empty()`)
///   and already carries no `CONTROLLER_NAME` entry.
/// - Never removes `CONTROLLER_NAME` entries while initial parent caches are
///   still syncing (`!parents_synced`).
/// - Compares both normalized `parentRef` and conditions before patching.
/// - Preserves `lastTransitionTime` for unchanged `(type_, status)` conditions
///   per normalized `parentRef`.
/// - Preserves foreign controller entries verbatim.
#[allow(clippy::too_many_arguments)]
pub async fn patch_route_parent_status<K, F>(
    api: &Api<K>,
    kind: &str,
    name: &str,
    namespace: &str,
    route: &K,
    desired: &[DesiredParentStatus],
    parents_synced: bool,
    mut existing_parents: F,
) -> Result<StatusWrite<K>, kube::Error>
where
    K: Resource + Serialize + DeserializeOwned + Clone + Debug,
    F: FnMut(&K) -> &[RouteParentStatus],
{
    patch_atomic_status_with_rv(api, name, route, |current| {
        let existing = existing_parents(current);
        let existing_own: Vec<&RouteParentStatus> = existing
            .iter()
            .filter(|p| p.controller_name == controller_name())
            .collect();

        if desired.is_empty() {
            #[cfg(all(test, not(coverage)))]
            if crate::esr_model::mutations::skip_route_status_cleanup() {
                return None;
            }
            if existing_own.is_empty() || !parents_synced {
                return None;
            }
            return Some(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": kind,
                "metadata": {
                    "name": name,
                    "namespace": namespace,
                },
                "status": {
                    "parents": merge_route_parents(existing, Vec::new())
                }
            }));
        }

        if parents_synced {
            if own_parent_statuses_equal(existing, desired, namespace) {
                return None;
            }
            let ours = preserve_route_parent_times(&existing_own, desired, namespace);
            return Some(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": kind,
                "metadata": {
                    "name": name,
                    "namespace": namespace,
                },
                "status": {
                    "parents": merge_route_parents(existing, ours)
                }
            }));
        }

        let retained_unmatched: Vec<serde_json::Value> = existing_own
            .iter()
            .filter(|cur| {
                !desired
                    .iter()
                    .any(|des| parent_refs_equal(&cur.parent_ref, &des.parent_ref, namespace))
            })
            .filter_map(|p| serde_json::to_value(p).ok())
            .collect();

        let matched_count = existing_own.len() - retained_unmatched.len();
        let all_desired_match = matched_count == desired.len()
            && desired.iter().all(|des| {
                existing_own.iter().any(|cur| {
                    parent_refs_equal(&cur.parent_ref, &des.parent_ref, namespace)
                        && conditions_equal(&cur.conditions, &des.conditions)
                })
            });
        if all_desired_match {
            return None;
        }

        let mut ours = retained_unmatched;
        ours.extend(preserve_route_parent_times(
            &existing_own,
            desired,
            namespace,
        ));
        Some(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {
                "name": name,
                "namespace": namespace,
            },
            "status": {
                "parents": merge_route_parents(existing, ours)
            }
        }))
    })
    .await
}

/// Maximum conflict-retry attempts when patching status subresources with
/// optimistic `resourceVersion` concurrency.
const MAX_ATOMIC_STATUS_CONFLICT_RETRIES: usize = 4;

/// Outcome of an optimistic status write helper, used to update
/// [`crate::store::ConfigStore::status_watch_gate`] (#65).
#[derive(Debug, Clone)]
pub enum StatusWrite<K> {
    /// Status was patched (or verified live after a 409 re-read) at this server snapshot.
    Written(K),
    /// Cached snapshot already matched desired status; no patch was sent.
    Unchanged,
}

impl<K: Resource<DynamicType = ()>> StatusWrite<K> {
    /// Update `store.status_watch_gate` for `cached` and return `true` if the
    /// watch stream already advanced past `cached`, requiring an immediate requeue (#65).
    pub fn record(self, store: &crate::store::ConfigStore, cached: &K) -> bool {
        match self {
            Self::Written(updated) => {
                store.note_status_written(&updated);
                false
            }
            Self::Unchanged => store.note_status_unchanged(cached),
        }
    }
}

/// Patch a status subresource (`status.parents` on routes, `status.ancestors`
/// on policies, and status on `Gateway`, `ListenerSet`, and `GatewayClass`)
/// with optimistic `resourceVersion` concurrency so a concurrent write by
/// another controller or a stale reflector snapshot never clobbers foreign
/// entries or resets `lastTransitionTime` on unchanged conditions.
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
) -> Result<StatusWrite<K>, kube::Error>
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
            return Ok(if attempt == 0 {
                StatusWrite::Unchanged
            } else {
                StatusWrite::Written(current)
            });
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
            Ok(updated) => return Ok(StatusWrite::Written(updated)),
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
) -> Result<K, kube::Error>
where
    K: Resource + Serialize + DeserializeOwned + Clone + Debug,
{
    let pp = PatchParams::apply("minkgw").force();
    with_write_timeout(
        "status patch",
        api.patch_status(name, &pp, &Patch::Apply(desired_status)),
    )
    .await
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
) -> Result<Option<K>, kube::Error>
where
    K: Resource + Serialize + DeserializeOwned + Clone + Debug,
{
    if conditions_equal(current_conditions, desired_conditions) {
        return Ok(None);
    }
    apply_status(api, name, desired_status).await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcilers::CONTROLLER_NAME;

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

    #[test]
    fn pin_condition_time_overrides_and_restores_nested_guards() {
        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        {
            let _g1 = pin_condition_time(t1);
            assert_eq!(now_timestamp(), t1);
            assert_eq!(
                build_condition("Accepted", true, "Accepted", "ok", 1)
                    .last_transition_time
                    .0,
                t1
            );
            {
                let _g2 = pin_condition_time(t2);
                assert_eq!(now_timestamp(), t2);
            }
            assert_eq!(now_timestamp(), t1);
        }
        assert_ne!(now_timestamp(), t1);
    }

    #[test]
    fn parent_refs_equal_normalizes_defaults() {
        use crate::gateway_types::ParentReference;
        let minimal = ParentReference {
            name: "gw".into(),
            ..Default::default()
        };
        let explicit = ParentReference {
            group: Some("gateway.networking.k8s.io".into()),
            kind: Some("Gateway".into()),
            namespace: Some("apps".into()),
            name: "gw".into(),
            section_name: Some(String::new()),
            port: None,
        };
        assert!(parent_refs_equal(&minimal, &explicit, "apps"));
        assert!(!parent_refs_equal(&minimal, &explicit, "other"));

        let with_section = ParentReference {
            section_name: Some("http".into()),
            ..explicit.clone()
        };
        assert!(!parent_refs_equal(&explicit, &with_section, "apps"));

        let with_port = ParentReference {
            port: Some(8080),
            ..explicit.clone()
        };
        assert!(!parent_refs_equal(&explicit, &with_port, "apps"));

        let listener_set = ParentReference {
            kind: Some("ListenerSet".into()),
            ..explicit
        };
        assert!(!parent_refs_equal(&minimal, &listener_set, "apps"));
    }

    #[test]
    fn own_parent_statuses_equal_compares_parent_ref_and_ignores_foreign() {
        use crate::gateway_types::ParentReference;
        let cond = build_condition("Accepted", true, "Accepted", "ok", 1);
        let foreign = RouteParentStatus {
            parent_ref: ParentReference {
                name: "foreign-gw".into(),
                namespace: Some("apps".into()),
                ..Default::default()
            },
            controller_name: "foreign.example/ctrl".into(),
            conditions: vec![cond.clone()],
        };
        let ours_a = RouteParentStatus {
            parent_ref: ParentReference {
                name: "gw-a".into(),
                namespace: Some("apps".into()),
                ..Default::default()
            },
            controller_name: CONTROLLER_NAME.into(),
            conditions: vec![cond.clone()],
        };
        let desired_a = DesiredParentStatus {
            parent_ref: ParentReference {
                group: Some("gateway.networking.k8s.io".into()),
                kind: Some("Gateway".into()),
                namespace: Some("apps".into()),
                name: "gw-a".into(),
                section_name: None,
                port: None,
            },
            conditions: vec![cond.clone()],
        };
        let desired_b = DesiredParentStatus {
            parent_ref: ParentReference {
                name: "gw-b".into(),
                ..desired_a.parent_ref.clone()
            },
            conditions: vec![cond],
        };

        assert!(own_parent_statuses_equal(
            &[foreign.clone(), ours_a.clone()],
            &[desired_a],
            "apps"
        ));
        assert!(!own_parent_statuses_equal(
            &[foreign, ours_a],
            &[desired_b],
            "apps"
        ));
    }

    #[tokio::test]
    async fn own_parent_statuses_equal_and_patch_ignore_reordering_after_sync() {
        use crate::gateway_types::{HTTPRoute, ParentReference};

        let _clock = pin_condition_time("2026-01-01T00:00:01Z".parse().unwrap());
        let cond_a = build_condition("Accepted", true, "Accepted", "gw-a ok", 1);
        let cond_b = build_condition("Accepted", true, "Accepted", "gw-b ok", 1);
        let mk_ref = |name: &str| ParentReference {
            group: Some("gateway.networking.k8s.io".into()),
            kind: Some("Gateway".into()),
            namespace: Some("apps".into()),
            name: name.into(),
            section_name: None,
            port: None,
        };

        // Pre-sync write retained gw-b first and placed updated gw-a second.
        let existing_reordered = vec![
            RouteParentStatus {
                parent_ref: mk_ref("gw-b"),
                controller_name: CONTROLLER_NAME.into(),
                conditions: vec![cond_b.clone()],
            },
            RouteParentStatus {
                parent_ref: mk_ref("gw-a"),
                controller_name: CONTROLLER_NAME.into(),
                conditions: vec![cond_a.clone()],
            },
        ];
        let desired_order = vec![
            DesiredParentStatus {
                parent_ref: mk_ref("gw-a"),
                conditions: vec![cond_a],
            },
            DesiredParentStatus {
                parent_ref: mk_ref("gw-b"),
                conditions: vec![cond_b],
            },
        ];
        assert!(own_parent_statuses_equal(
            &existing_reordered,
            &desired_order,
            "apps"
        ));

        let failing_api: Api<HTTPRoute> =
            Api::namespaced(crate::test_support::forbid_api_client(), "apps");
        let route: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": {},
            "status": { "parents": existing_reordered }
        }))
        .unwrap();
        patch_route_parent_status(
            &failing_api,
            "HTTPRoute",
            "rt",
            "apps",
            &route,
            &desired_order,
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn patch_route_parent_status_handles_cleanup_no_write_cold_cache_and_swap() {
        use crate::gateway_types::{HTTPRoute, HTTPRouteStatus};
        use crate::store::{NamespacedName, ParentKind, ParentRefState};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        let failing_api: Api<HTTPRoute> =
            Api::namespaced(crate::test_support::forbid_api_client(), "apps");

        // 1. No known parents and no own entry (with or without foreign entry) -> ZERO API calls.
        let route_no_status: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": {}
        }))
        .unwrap();
        patch_route_parent_status(
            &failing_api,
            "HTTPRoute",
            "rt",
            "apps",
            &route_no_status,
            &[],
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();

        let route_foreign_only: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": {},
            "status": {
                "parents": [{
                    "parentRef": { "name": "foreign-gw", "namespace": "apps" },
                    "controllerName": "foreign.example/ctrl",
                    "conditions": [{
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "foreign",
                        "observedGeneration": 1,
                        "lastTransitionTime": "2025-01-01T00:00:00Z"
                    }]
                }]
            }
        }))
        .unwrap();
        patch_route_parent_status(
            &failing_api,
            "HTTPRoute",
            "rt",
            "apps",
            &route_foreign_only,
            &[],
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();

        // 2. Cold cache (!parents_synced): must NOT remove our entry when desired is empty or partial.
        let route_with_two_own_and_foreign: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "resourceVersion": "5", "generation": 1 },
            "spec": {},
            "status": {
                "parents": [
                    {
                        "parentRef": { "name": "foreign-gw", "namespace": "apps" },
                        "controllerName": "foreign.example/ctrl",
                        "conditions": [{
                            "type": "Accepted",
                            "status": "True",
                            "reason": "Accepted",
                            "message": "foreign",
                            "observedGeneration": 1,
                            "lastTransitionTime": "2025-01-01T00:00:00Z"
                        }]
                    },
                    {
                        "parentRef": { "group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw-a", "namespace": "apps" },
                        "controllerName": CONTROLLER_NAME,
                        "conditions": [{
                            "type": "Accepted",
                            "status": "True",
                            "reason": "Accepted",
                            "message": "ok",
                            "observedGeneration": 1,
                            "lastTransitionTime": "2025-01-02T00:00:00Z"
                        }]
                    },
                    {
                        "parentRef": { "group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw-b", "namespace": "apps" },
                        "controllerName": CONTROLLER_NAME,
                        "conditions": [{
                            "type": "Accepted",
                            "status": "True",
                            "reason": "Accepted",
                            "message": "ok",
                            "observedGeneration": 1,
                            "lastTransitionTime": "2025-01-02T00:00:00Z"
                        }]
                    }
                ]
            }
        }))
        .unwrap();
        let pref_a = ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "apps".into(),
            gateway_name: "gw-a".into(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let desired_a = DesiredParentStatus::from_parent_ref_state(
            &pref_a,
            vec![build_condition("Accepted", true, "Accepted", "ok", 1)],
        );
        // Both empty desired and partial desired ([gw-a] while gw-b not synced yet) must skip API calls.
        patch_route_parent_status(
            &failing_api,
            "HTTPRoute",
            "rt",
            "apps",
            &route_with_two_own_and_foreign,
            &[],
            false,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
        patch_route_parent_status(
            &failing_api,
            "HTTPRoute",
            "rt",
            "apps",
            &route_with_two_own_and_foreign,
            std::slice::from_ref(&desired_a),
            false,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();

        // 3. Once synced, cleanup with desired=[] removes ONLY our entries and keeps foreign verbatim.
        let route_state = Arc::new(Mutex::new(
            serde_json::to_value(&route_with_two_own_and_foreign).unwrap(),
        ));
        let conflicts = Arc::new(AtomicUsize::new(0));
        let client = mock_rv_client(Arc::clone(&route_state), Arc::clone(&conflicts));
        let api: Api<HTTPRoute> = Api::namespaced(client, "apps");
        patch_route_parent_status(
            &api,
            "HTTPRoute",
            "rt",
            "apps",
            &route_with_two_own_and_foreign,
            &[],
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
        let after_cleanup: HTTPRoute =
            serde_json::from_value(route_state.lock().unwrap().clone()).unwrap();
        let HTTPRouteStatus { parents } = after_cleanup.status.unwrap();
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0].controller_name, "foreign.example/ctrl");
        assert_eq!(
            parents[0].conditions[0].last_transition_time.0.to_string(),
            "2025-01-01T00:00:00Z"
        );
        let _ = NamespacedName {
            namespace: "apps".into(),
            name: "rt".into(),
        };
    }

    #[tokio::test]
    async fn patch_route_parent_status_preserves_last_transition_time_across_updates_presync_and_conflict()
     {
        use crate::gateway_types::{HTTPRoute, HTTPRouteStatus, ParentReference};
        use crate::store::{ParentKind, ParentRefState};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        let _clock = pin_condition_time(t2);

        let pref_state = |name: &str| ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "apps".into(),
            gateway_name: name.into(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: false,
            reject_reason: None,
        };
        let cond_val = |ty: &str, status_ok: bool, msg: &str, generation: i64| {
            build_condition(
                ty,
                status_ok,
                if status_ok { ty } else { "Failed" },
                msg,
                generation,
            )
        };
        let find_ts = |parents: &[RouteParentStatus], gw: &str, ty: &str| -> String {
            parents
                .iter()
                .find(|p| p.controller_name == CONTROLLER_NAME && p.parent_ref.name == gw)
                .unwrap()
                .conditions
                .iter()
                .find(|c| c.type_ == ty)
                .unwrap()
                .last_transition_time
                .0
                .to_string()
        };

        // 1. Synced update: ResolvedRefs flips True -> False while Accepted=True stays unchanged
        //    (and observedGeneration bumps 1 -> 2), existing parentRef omits default group/kind/ns.
        let initial_route_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "uid": "u1", "resourceVersion": "1", "generation": 2 },
            "spec": {},
            "status": {
                "parents": [{
                    "parentRef": { "name": "gw-a" },
                    "controllerName": CONTROLLER_NAME,
                    "conditions": [
                        { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                        { "type": "ResolvedRefs", "status": "True", "reason": "ResolvedRefs", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                    ]
                }]
            }
        });
        let initial_route: HTTPRoute = serde_json::from_value(initial_route_json.clone()).unwrap();
        let state = Arc::new(Mutex::new(initial_route_json));
        let conflicts = Arc::new(AtomicUsize::new(0));
        let api: Api<HTTPRoute> = Api::namespaced(
            mock_rv_client(Arc::clone(&state), Arc::clone(&conflicts)),
            "apps",
        );
        let desired_a = DesiredParentStatus::from_parent_ref_state(
            &pref_state("gw-a"),
            vec![
                cond_val("Accepted", true, "ok", 2),
                cond_val("ResolvedRefs", false, "missing", 2),
            ],
        );
        patch_route_parent_status(
            &api,
            "HTTPRoute",
            "rt",
            "apps",
            &initial_route,
            std::slice::from_ref(&desired_a),
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
        let after_1: HTTPRoute = serde_json::from_value(state.lock().unwrap().clone()).unwrap();
        let HTTPRouteStatus { parents: p1 } = after_1.status.as_ref().unwrap();
        assert_eq!(find_ts(p1, "gw-a", "Accepted"), t1.to_string());
        assert_eq!(find_ts(p1, "gw-a", "ResolvedRefs"), t2.to_string());

        // 2. Synced update adding a second parent gw-b alongside existing gw-a.
        let desired_b = DesiredParentStatus {
            parent_ref: ParentReference {
                group: Some("gateway.networking.k8s.io".into()),
                kind: Some("Gateway".into()),
                namespace: Some("apps".into()),
                name: "gw-b".into(),
                section_name: None,
                port: None,
            },
            conditions: vec![
                cond_val("Accepted", true, "ok", 2),
                cond_val("ResolvedRefs", true, "ok", 2),
            ],
        };
        let state2 = Arc::new(Mutex::new(serde_json::to_value(&after_1).unwrap()));
        let api2: Api<HTTPRoute> = Api::namespaced(
            mock_rv_client(Arc::clone(&state2), Arc::clone(&conflicts)),
            "apps",
        );
        patch_route_parent_status(
            &api2,
            "HTTPRoute",
            "rt",
            "apps",
            &after_1,
            &[desired_a.clone(), desired_b],
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
        let after_2: HTTPRoute = serde_json::from_value(state2.lock().unwrap().clone()).unwrap();
        let p2 = after_2.status.unwrap().parents;
        assert_eq!(find_ts(&p2, "gw-a", "Accepted"), t1.to_string());
        assert_eq!(find_ts(&p2, "gw-a", "ResolvedRefs"), t2.to_string());
        assert_eq!(find_ts(&p2, "gw-b", "Accepted"), t2.to_string());
        assert_eq!(find_ts(&p2, "gw-b", "ResolvedRefs"), t2.to_string());

        // 3. Pre-sync merge (parents_synced = false): gw-a updates while gw-b is retained unmatched.
        let presync_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "uid": "u1", "resourceVersion": "3", "generation": 2 },
            "spec": {},
            "status": {
                "parents": [
                    {
                        "parentRef": { "name": "gw-a" },
                        "controllerName": CONTROLLER_NAME,
                        "conditions": [
                            { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                            { "type": "ResolvedRefs", "status": "True", "reason": "ResolvedRefs", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                        ]
                    },
                    {
                        "parentRef": { "name": "gw-b" },
                        "controllerName": CONTROLLER_NAME,
                        "conditions": [
                            { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                        ]
                    }
                ]
            }
        });
        let presync_route: HTTPRoute = serde_json::from_value(presync_json.clone()).unwrap();
        let state3 = Arc::new(Mutex::new(presync_json));
        let api3: Api<HTTPRoute> = Api::namespaced(
            mock_rv_client(Arc::clone(&state3), Arc::clone(&conflicts)),
            "apps",
        );
        patch_route_parent_status(
            &api3,
            "HTTPRoute",
            "rt",
            "apps",
            &presync_route,
            std::slice::from_ref(&desired_a),
            false,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
        let after_3: HTTPRoute = serde_json::from_value(state3.lock().unwrap().clone()).unwrap();
        let p3 = after_3.status.unwrap().parents;
        assert_eq!(find_ts(&p3, "gw-b", "Accepted"), t1.to_string());
        assert_eq!(find_ts(&p3, "gw-a", "Accepted"), t1.to_string());
        assert_eq!(find_ts(&p3, "gw-a", "ResolvedRefs"), t2.to_string());

        // 4. 409 Conflict retry: stale route has status: None (RV=1), server already has RV=2 @ T1.
        let stale_route: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "uid": "u1", "resourceVersion": "1", "generation": 1 },
            "spec": {}
        }))
        .unwrap();
        let server_rv2 = Arc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "uid": "u1", "resourceVersion": "2", "generation": 1 },
            "spec": {},
            "status": {
                "parents": [{
                    "parentRef": { "name": "gw-a" },
                    "controllerName": CONTROLLER_NAME,
                    "conditions": [
                        { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                        { "type": "ResolvedRefs", "status": "True", "reason": "ResolvedRefs", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                    ]
                }]
            }
        })));
        let conflicts4 = Arc::new(AtomicUsize::new(0));
        let api4: Api<HTTPRoute> = Api::namespaced(
            mock_rv_client(Arc::clone(&server_rv2), Arc::clone(&conflicts4)),
            "apps",
        );
        let desired_conflict = DesiredParentStatus::from_parent_ref_state(
            &pref_state("gw-a"),
            vec![
                cond_val("Accepted", true, "ok", 1),
                cond_val("ResolvedRefs", false, "missing", 1),
            ],
        );
        patch_route_parent_status(
            &api4,
            "HTTPRoute",
            "rt",
            "apps",
            &stale_route,
            &[desired_conflict],
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();
        assert_eq!(conflicts4.load(Ordering::SeqCst), 1);
        let after_4: HTTPRoute =
            serde_json::from_value(server_rv2.lock().unwrap().clone()).unwrap();
        let p4 = after_4.status.unwrap().parents;
        assert_eq!(find_ts(&p4, "gw-a", "Accepted"), t1.to_string());
        assert_eq!(find_ts(&p4, "gw-a", "ResolvedRefs"), t2.to_string());
    }

    #[test]
    fn preserve_last_transition_times_keeps_unchanged_and_updates_transitioned_or_new() {
        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();

        let existing = vec![
            Condition {
                type_: "Accepted".into(),
                status: "True".into(),
                reason: "OldReason".into(),
                message: "old msg".into(),
                observed_generation: Some(1),
                last_transition_time: Time(t1),
            },
            Condition {
                type_: "Programmed".into(),
                status: "False".into(),
                reason: "Pending".into(),
                message: "waiting".into(),
                observed_generation: Some(1),
                last_transition_time: Time(t1),
            },
            Condition {
                type_: "ResolvedRefs".into(),
                status: "Unknown".into(),
                reason: "Pending".into(),
                message: "checking".into(),
                observed_generation: Some(1),
                last_transition_time: Time(t1),
            },
        ];

        let _clock = pin_condition_time(t2);
        let mut desired = vec![
            // Same (type, status) with changed reason/message/observedGeneration -> keeps T1.
            build_condition("Accepted", true, "NewReason", "new msg", 2),
            // Flipped False -> True -> gets T2.
            build_condition("Programmed", true, "Programmed", "ready", 2),
            // Flipped Unknown -> True -> gets T2.
            build_condition("ResolvedRefs", true, "ResolvedRefs", "ok", 2),
            // Newly added condition -> gets T2.
            build_condition("PartiallyInvalid", true, "UnsupportedValue", "dropped", 2),
        ];
        preserve_last_transition_times(&existing, &mut desired);
        assert_eq!(desired[0].last_transition_time.0, t1);
        assert_eq!(desired[1].last_transition_time.0, t2);
        assert_eq!(desired[2].last_transition_time.0, t2);
        assert_eq!(desired[3].last_transition_time.0, t2);

        // Empty existing keeps T2 on all desired conditions.
        let mut from_empty = vec![build_condition("Accepted", true, "Accepted", "ok", 1)];
        preserve_last_transition_times(&[], &mut from_empty);
        assert_eq!(from_empty[0].last_transition_time.0, t2);
    }

    #[tokio::test]
    async fn patch_route_parent_status_presync_merge_preserves_fractional_clock_precision() {
        use crate::gateway_types::HTTPRoute;
        use crate::store::{ParentKind, ParentRefState};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        let t1_frac: k8s_openapi::jiff::Timestamp =
            "2026-01-01T00:00:01.123456789Z".parse().unwrap();
        let t2_frac: k8s_openapi::jiff::Timestamp =
            "2026-01-01T00:00:02.987654321Z".parse().unwrap();

        let pref_state = |name: &str| ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "apps".into(),
            gateway_name: name.into(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let raw_ts = |obj: &serde_json::Value, gw: &str, ty: &str| -> String {
            obj["status"]["parents"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["controllerName"] == CONTROLLER_NAME && p["parentRef"]["name"] == gw)
                .unwrap()["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["type"] == ty)
                .unwrap()["lastTransitionTime"]
                .as_str()
                .unwrap()
                .to_string()
        };

        let route_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt", "namespace": "apps", "uid": "u1", "resourceVersion": "1", "generation": 1 },
            "spec": {}
        });
        let route: HTTPRoute = serde_json::from_value(route_json.clone()).unwrap();
        let state = Arc::new(Mutex::new(route_json));
        let conflicts = Arc::new(AtomicUsize::new(0));
        let api: Api<HTTPRoute> = Api::namespaced(
            mock_rv_client(Arc::clone(&state), Arc::clone(&conflicts)),
            "apps",
        );

        let _clock1 = pin_condition_time(t1_frac);
        let desired_a = DesiredParentStatus::from_parent_ref_state(
            &pref_state("gw-a"),
            vec![
                build_condition("Accepted", true, "Accepted", "ok", 1),
                build_condition("ResolvedRefs", true, "ResolvedRefs", "ok", 1),
            ],
        );
        let desired_b = DesiredParentStatus::from_parent_ref_state(
            &pref_state("gw-b"),
            vec![build_condition("Accepted", true, "Accepted", "ok", 1)],
        );
        patch_route_parent_status(
            &api,
            "HTTPRoute",
            "rt",
            "apps",
            &route,
            &[desired_a, desired_b],
            true,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();

        let after_initial = state.lock().unwrap().clone();
        let gw_b_before = raw_ts(&after_initial, "gw-b", "Accepted");
        assert_eq!(gw_b_before, "2026-01-01T00:00:01Z");
        let after_initial_route: HTTPRoute = serde_json::from_value(after_initial).unwrap();

        let _clock2 = pin_condition_time(t2_frac);
        let desired_a_updated = DesiredParentStatus::from_parent_ref_state(
            &pref_state("gw-a"),
            vec![
                build_condition("Accepted", true, "Accepted", "ok", 1),
                build_condition("ResolvedRefs", false, "Failed", "missing", 1),
            ],
        );
        patch_route_parent_status(
            &api,
            "HTTPRoute",
            "rt",
            "apps",
            &after_initial_route,
            std::slice::from_ref(&desired_a_updated),
            false,
            |r| {
                r.status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        .unwrap();

        let after_presync = state.lock().unwrap().clone();
        assert_eq!(raw_ts(&after_presync, "gw-b", "Accepted"), gw_b_before);
        assert_eq!(
            raw_ts(&after_presync, "gw-a", "Accepted"),
            "2026-01-01T00:00:01Z"
        );
        assert_eq!(
            raw_ts(&after_presync, "gw-a", "ResolvedRefs"),
            "2026-01-01T00:00:02Z"
        );
    }
}
