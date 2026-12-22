//! Declarative ESR properties that complement the fresh-controller oracle
//! (MIP-0003 §2.3 & §7):
//! - Foreign status entries (`controllerName != CONTROLLER_NAME`) survive every
//!   controller status write on routes and `BackendTLSPolicy`.
//! - No `ConfigStore` entry refers to a parent that is absent from the store at
//!   a resting place.
//! - Compiling the resting `ConfigStore` yields the same `CompiledConfig`
//!   (including `config_fingerprint`) as compiling a fresh controller's store.
//! - Condition `lastTransitionTime` stays unchanged for unchanged `(scope,
//!   type, status)` conditions and advances appropriately on transitions and
//!   newly added conditions across every controller `/status` write.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::api_server::{Cluster, Kind, ObjKey};
use super::scheduler::{Sim, Step};
use crate::compiler::{compile_config_with_withheld, config_fingerprint};
use crate::reconcilers::CONTROLLER_NAME;
use crate::store::{ConfigStore, NamespacedName, ParentKind, ParentRefState};

fn status_list_field(resource: &str) -> Option<&'static str> {
    match resource {
        "httproutes" | "grpcroutes" | "tlsroutes" | "tcproutes" | "udproutes" => Some("parents"),
        "backendtlspolicies" => Some("ancestors"),
        _ => None,
    }
}

fn foreign_status_entries(obj: &Value, list_field: &str) -> Vec<Value> {
    obj["status"][list_field]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["controllerName"].as_str() != Some(CONTROLLER_NAME))
        .cloned()
        .collect()
}

/// Property 1: every `/status` write to a route or `BackendTLSPolicy` preserves
/// all foreign `controllerName` entries verbatim (including order/multiset).
pub(crate) fn check_foreign_status_preserved(
    before: &Cluster,
    after: &Cluster,
    writes: &[(ObjKey, Option<String>)],
) -> Result<(), String> {
    for (key, sub) in writes {
        if sub.as_deref() != Some("status") {
            continue;
        }
        let Some(list_field) = status_list_field(&key.0) else {
            continue;
        };
        let (Some(before_obj), Some(after_obj)) = (before.objects.get(key), after.objects.get(key))
        else {
            continue;
        };
        let before_foreign = foreign_status_entries(before_obj, list_field);
        let after_foreign = foreign_status_entries(after_obj, list_field);
        if before_foreign != after_foreign {
            return Err(format!(
                "FOREIGN STATUS: {}/{}/{} status.{list_field} changed foreign entries from {before_foreign:?} to {after_foreign:?}",
                key.0, key.1, key.2
            ));
        }
    }
    Ok(())
}

fn check_route_parents(
    kind: &str,
    key: &NamespacedName,
    parent_refs: &[ParentRefState],
    store: &ConfigStore,
) -> Result<(), String> {
    let mut any_known = false;
    for pref in parent_refs {
        let parent_key = NamespacedName {
            namespace: pref.gateway_namespace.clone(),
            name: pref.gateway_name.clone(),
        };
        let (known, accepted_parent) = match pref.parent_kind {
            ParentKind::Gateway => {
                let present = store.gateways.contains_key(&parent_key);
                (present, present)
            }
            ParentKind::ListenerSet => match store.listener_sets.get(&parent_key) {
                Some(ls) => (true, ls.accepted),
                None => (false, false),
            },
        };
        any_known |= known;
        if pref.accepted && !accepted_parent {
            return Err(format!(
                "DANGLING STORE PARENT: {kind} {}/{} has accepted parent {:?} {}/{} absent or unaccepted in store",
                key.namespace, key.name, pref.parent_kind, parent_key.namespace, parent_key.name
            ));
        }
    }
    if !any_known {
        return Err(format!(
            "DANGLING STORE PARENT: {kind} {}/{} remains in store with no known parent",
            key.namespace, key.name
        ));
    }
    Ok(())
}

/// Property 2: at a resting place, no stored route, `ListenerSet`, `Gateway`,
/// or Gateway-derived map entry references a parent that is absent from the store.
pub(crate) fn check_no_dangling_store_parents(store: &ConfigStore) -> Result<(), String> {
    for entry in store.http_routes.iter() {
        check_route_parents("HTTPRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.grpc_routes.iter() {
        check_route_parents("GRPCRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.tls_routes.iter() {
        check_route_parents("TLSRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.tcp_routes.iter() {
        check_route_parents("TCPRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.udp_routes.iter() {
        check_route_parents("UDPRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.listener_sets.iter() {
        let ls = entry.value();
        if ls.accepted && !store.gateways.contains_key(&ls.parent_gateway) {
            return Err(format!(
                "DANGLING STORE PARENT: accepted ListenerSet {}/{} references absent Gateway {}/{}",
                entry.key().namespace,
                entry.key().name,
                ls.parent_gateway.namespace,
                ls.parent_gateway.name
            ));
        }
    }
    for entry in store.gateways.iter() {
        let gw = entry.value();
        if !store
            .gateway_classes
            .contains_key(gw.gateway_class_name.as_str())
        {
            return Err(format!(
                "DANGLING STORE PARENT: Gateway {}/{} references absent GatewayClass '{}'",
                entry.key().namespace,
                entry.key().name,
                gw.gateway_class_name
            ));
        }
    }
    for entry in store.gateway_dataplane_service.iter() {
        if !store.gateways.contains_key(entry.key()) {
            return Err(format!(
                "DANGLING STORE PARENT: gateway_dataplane_service entry {}/{} has no Gateway in store",
                entry.key().namespace,
                entry.key().name
            ));
        }
    }
    for entry in store.gateway_tls.iter() {
        if !store.gateways.contains_key(entry.key()) {
            return Err(format!(
                "DANGLING STORE PARENT: gateway_tls entry {}/{} has no Gateway in store",
                entry.key().namespace,
                entry.key().name
            ));
        }
    }
    for entry in store.provisioned_gateways.iter() {
        if !store.gateways.contains_key(entry.key()) {
            return Err(format!(
                "DANGLING STORE PARENT: provisioned_gateways entry {}/{} has no Gateway in store",
                entry.key().namespace,
                entry.key().name
            ));
        }
    }
    Ok(())
}

fn canonicalize_compiled_config(config: &mut minkgw_types::CompiledConfig) {
    use prost::Message;

    config.backends.sort_by_key(|m| m.encode_to_vec());
    config.listeners.sort_by_key(|m| m.encode_to_vec());
    config.tcp_proxy_routes.sort_by_key(|m| m.encode_to_vec());
    config.udp_proxy_routes.sort_by_key(|m| m.encode_to_vec());
    config.tls_passthrough_listener_hostnames.sort();
    config
        .gateway_backend_tls
        .sort_by_key(|m| m.encode_to_vec());
    config
        .gateway_tls_crypto_policies
        .sort_by_key(|m| m.encode_to_vec());
}

/// Property 3: compiling the resting store produces the exact same
/// `CompiledConfig`, fingerprint, and withheld Gateway set as compiling a
/// fresh controller's store.
pub(crate) fn check_compiled_config_matches_fresh(
    resting_store: &ConfigStore,
    fresh_store: &ConfigStore,
) -> Result<(), String> {
    let (mut actual, actual_withheld_set) = compile_config_with_withheld(resting_store);
    actual.fingerprint = config_fingerprint(&actual);
    canonicalize_compiled_config(&mut actual);
    let mut actual_withheld: Vec<NamespacedName> = actual_withheld_set.into_iter().collect();
    actual_withheld.sort();

    let (mut expected, expected_withheld_set) = {
        let _fresh = super::mutations::with_compiling_fresh_oracle();
        compile_config_with_withheld(fresh_store)
    };
    expected.fingerprint = config_fingerprint(&expected);
    canonicalize_compiled_config(&mut expected);
    let mut expected_withheld: Vec<NamespacedName> = expected_withheld_set.into_iter().collect();
    expected_withheld.sort();

    if actual.fingerprint != expected.fingerprint
        || actual != expected
        || actual_withheld != expected_withheld
    {
        return Err(format!(
            "COMPILED CONFIG MISMATCH:\n--- resting store compiled (fp={:#x}, withheld={actual_withheld:?}):\n{actual:?}\n--- fresh store compiled (fp={:#x}, withheld={expected_withheld:?}):\n{expected:?}",
            actual.fingerprint, expected.fingerprint
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedRef {
    group: String,
    kind: String,
    namespace: String,
    name: String,
    section_name: Option<String>,
    port: Option<i64>,
}

fn normalize_ref(val: &Value, default_ns: &str) -> NormalizedRef {
    let norm_str = |key: &str, default: &str| {
        val.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    };
    let section_name = val
        .get("sectionName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    NormalizedRef {
        group: norm_str("group", "gateway.networking.k8s.io"),
        kind: norm_str("kind", "Gateway"),
        namespace: norm_str("namespace", default_ns),
        name: val
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        section_name,
        port: val.get("port").and_then(Value::as_i64),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ConditionScope {
    TopLevel,
    Listener(String),
    Parent {
        controller_name: String,
        parent_ref: NormalizedRef,
    },
    Ancestor {
        controller_name: String,
        ancestor_ref: NormalizedRef,
    },
}

type ConditionMap = BTreeMap<(ConditionScope, String), (Option<String>, Option<String>)>;

fn record_conditions(out: &mut ConditionMap, scope: ConditionScope, conds: Option<&Value>) {
    let Some(arr) = conds.and_then(Value::as_array) else {
        return;
    };
    for c in arr {
        let Some(ty) = c.get("type").and_then(Value::as_str) else {
            continue;
        };
        let status = c.get("status").and_then(Value::as_str).map(str::to_string);
        let ltt = c
            .get("lastTransitionTime")
            .and_then(Value::as_str)
            .map(str::to_string);
        out.insert((scope.clone(), ty.to_string()), (status, ltt));
    }
}

fn extract_conditions(obj: &Value, default_ns: &str) -> ConditionMap {
    let mut out = ConditionMap::new();
    let Some(status) = obj.get("status") else {
        return out;
    };
    record_conditions(&mut out, ConditionScope::TopLevel, status.get("conditions"));
    if let Some(listeners) = status.get("listeners").and_then(Value::as_array) {
        for l in listeners {
            let name = l
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            record_conditions(
                &mut out,
                ConditionScope::Listener(name),
                l.get("conditions"),
            );
        }
    }
    if let Some(parents) = status.get("parents").and_then(Value::as_array) {
        for p in parents {
            let controller_name = p
                .get("controllerName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let parent_ref = normalize_ref(&p["parentRef"], default_ns);
            record_conditions(
                &mut out,
                ConditionScope::Parent {
                    controller_name,
                    parent_ref,
                },
                p.get("conditions"),
            );
        }
    }
    if let Some(ancestors) = status.get("ancestors").and_then(Value::as_array) {
        for a in ancestors {
            let controller_name = a
                .get("controllerName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let ancestor_ref = normalize_ref(&a["ancestorRef"], default_ns);
            record_conditions(
                &mut out,
                ConditionScope::Ancestor {
                    controller_name,
                    ancestor_ref,
                },
                a.get("conditions"),
            );
        }
    }
    out
}

/// Verify Kubernetes `metav1.Condition.lastTransitionTime` semantics for one
/// object across a single server-mutating reconcile step:
/// - Unchanged `(scope, type, status)` must ALWAYS keep its exact prior timestamp.
/// - Transitioned `status`:
///   - When `exact_freshness` is `true` (`Step::Reconcile` or non-split steps),
///     must receive `step_ts_str` (distinct from prior).
///   - When `exact_freshness` is `false` (`Step::Continue` on `Gateway` or
///     `GatewayClass`, where conditions were built in an earlier step), must
///     parse to a timestamp strictly greater than prior and `<= step_ts`.
/// - Newly added conditions must receive `step_ts_str` when `exact_freshness`
///   is `true`, or parse to a timestamp `<= step_ts` when `false`.
pub(crate) fn check_object_condition_transition_times(
    key: &ObjKey,
    before_obj: &Value,
    after_obj: &Value,
    step_ts: k8s_openapi::jiff::Timestamp,
    step_ts_str: &str,
    exact_freshness: bool,
) -> Result<(), String> {
    if before_obj["metadata"]["uid"] != after_obj["metadata"]["uid"] {
        return Ok(());
    }
    let before_map = extract_conditions(before_obj, &key.1);
    let after_map = extract_conditions(after_obj, &key.1);
    for ((scope, cond_type), (after_status, after_ltt)) in &after_map {
        let Some(after_ltt_str) = after_ltt.as_deref().filter(|s| !s.is_empty()) else {
            return Err(format!(
                "{} {}/{}: {scope:?} condition {cond_type} missing lastTransitionTime",
                key.0, key.1, key.2
            ));
        };
        if let Some((before_status, before_ltt)) =
            before_map.get(&(scope.clone(), cond_type.clone()))
        {
            if before_status == after_status {
                if after_ltt != before_ltt {
                    return Err(format!(
                        "{} {}/{}: {scope:?} condition {cond_type} (status={after_status:?}) changed lastTransitionTime from {before_ltt:?} to {after_ltt:?}",
                        key.0, key.1, key.2
                    ));
                }
            } else if exact_freshness {
                if after_ltt_str != step_ts_str || after_ltt == before_ltt {
                    return Err(format!(
                        "{} {}/{}: {scope:?} condition {cond_type} transitioned {before_status:?} -> {after_status:?} with lastTransitionTime={after_ltt:?} (prior={before_ltt:?}, expected {step_ts_str})",
                        key.0, key.1, key.2
                    ));
                }
            } else {
                let parsed_after = after_ltt_str
                    .parse::<k8s_openapi::jiff::Timestamp>()
                    .map_err(|e| {
                        format!(
                            "{} {}/{}: {scope:?} condition {cond_type} has unparseable lastTransitionTime {after_ltt_str:?}: {e}",
                            key.0, key.1, key.2
                        )
                    })?;
                let parsed_before = before_ltt
                    .as_deref()
                    .and_then(|s| s.parse::<k8s_openapi::jiff::Timestamp>().ok());
                let valid =
                    parsed_after <= step_ts && parsed_before.is_none_or(|b| parsed_after > b);
                if !valid {
                    return Err(format!(
                        "{} {}/{}: {scope:?} condition {cond_type} transitioned {before_status:?} -> {after_status:?} with lastTransitionTime={after_ltt:?} (prior={before_ltt:?}, expected <= {step_ts_str} and > prior)",
                        key.0, key.1, key.2
                    ));
                }
            }
        } else if exact_freshness {
            if after_ltt_str != step_ts_str {
                return Err(format!(
                    "{} {}/{}: new {scope:?} condition {cond_type} has lastTransitionTime={after_ltt:?} (expected {step_ts_str})",
                    key.0, key.1, key.2
                ));
            }
        } else {
            let parsed_after = after_ltt_str
                .parse::<k8s_openapi::jiff::Timestamp>()
                .map_err(|e| {
                    format!(
                        "{} {}/{}: new {scope:?} condition {cond_type} has unparseable lastTransitionTime {after_ltt_str:?}: {e}",
                        key.0, key.1, key.2
                    )
                })?;
            if parsed_after > step_ts {
                return Err(format!(
                    "{} {}/{}: new {scope:?} condition {cond_type} has lastTransitionTime={after_ltt:?} (expected <= {step_ts_str})",
                    key.0, key.1, key.2
                ));
            }
        }
    }
    Ok(())
}

/// Property 4: verify `lastTransitionTime` preservation and freshness across
/// every `/status` write issued by `Step::Reconcile` or `Step::Continue`.
pub(crate) fn check_condition_transition_times(
    step: &Step,
    before: &Sim,
    after: &Sim,
    writes: &[(ObjKey, Option<String>)],
) -> Result<(), String> {
    let step_ts = super::scheduler::model_timestamp(before.cluster.rv);
    let step_ts_str = step_ts.to_string();
    let exact_freshness = !matches!(step, Step::Continue(Kind::Gateway | Kind::GatewayClass, ..));
    let mut seen: BTreeSet<&ObjKey> = BTreeSet::new();
    for (key, sub) in writes {
        if sub.as_deref() != Some("status") || !seen.insert(key) {
            continue;
        }
        let (Some(before_obj), Some(after_obj)) = (
            before.cluster.objects.get(key),
            after.cluster.objects.get(key),
        ) else {
            continue;
        };
        check_object_condition_transition_times(
            key,
            before_obj,
            after_obj,
            step_ts,
            &step_ts_str,
            exact_freshness,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn check_object_condition_transition_times_verifies_all_scopes_and_rules() {
        let t1_str = "2026-01-01T00:00:01Z";
        let t2_str = "2026-01-01T00:00:02Z";
        let t3_str = "2026-01-01T00:00:03Z";
        let t2: k8s_openapi::jiff::Timestamp = t2_str.parse().unwrap();
        let t3: k8s_openapi::jiff::Timestamp = t3_str.parse().unwrap();
        let gw_key: ObjKey = ("gateways".into(), "infra".into(), "gw".into());
        let rt_key: ObjKey = ("tcproutes".into(), "apps".into(), "r".into());
        let pol_key: ObjKey = ("backendtlspolicies".into(), "apps".into(), "p".into());

        // Top-level + listener: unchanged keeps t1, flipped gets t2, new gets t2 -> Ok.
        let gw_before = json!({
            "metadata": { "uid": "u1" },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str },
                    { "type": "Programmed", "status": "False", "lastTransitionTime": t1_str }
                ],
                "listeners": [{
                    "name": "http",
                    "conditions": [
                        { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }
                    ]
                }]
            }
        });
        let gw_after_ok = json!({
            "metadata": { "uid": "u1" },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str },
                    { "type": "Programmed", "status": "True", "lastTransitionTime": t2_str },
                    { "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t2_str }
                ],
                "listeners": [{
                    "name": "http",
                    "conditions": [
                        { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }
                    ]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_after_ok,
                t2,
                t2_str,
                true
            )
            .is_ok()
        );

        // Split-API Step::Continue (exact_freshness = false): transitioned/new at t2
        // written at step_ts = t3 is valid while unchanged Accepted must stay t1.
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_after_ok,
                t3,
                t3_str,
                false
            )
            .is_ok()
        );
        let mut gw_split_bad_reset = gw_after_ok.clone();
        gw_split_bad_reset["status"]["conditions"][0]["lastTransitionTime"] = json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_split_bad_reset,
                t3,
                t3_str,
                false
            )
            .unwrap_err()
            .contains("Accepted")
        );
        let mut gw_split_bad_stale = gw_after_ok.clone();
        gw_split_bad_stale["status"]["conditions"][1]["lastTransitionTime"] = json!(t1_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_split_bad_stale,
                t3,
                t3_str,
                false
            )
            .unwrap_err()
            .contains("Programmed")
        );
        let mut gw_split_bad_future = gw_after_ok.clone();
        gw_split_bad_future["status"]["conditions"][1]["lastTransitionTime"] =
            json!("2026-01-01T00:00:04Z");
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_split_bad_future,
                t3,
                t3_str,
                false
            )
            .unwrap_err()
            .contains("Programmed")
        );

        // Unchanged top-level condition resetting timestamp -> Err.
        let mut gw_bad_reset = gw_after_ok.clone();
        gw_bad_reset["status"]["conditions"][0]["lastTransitionTime"] = json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_reset,
                t2,
                t2_str,
                true
            )
            .unwrap_err()
            .contains("Accepted")
        );

        // Flipped condition keeping stale timestamp -> Err.
        let mut gw_bad_stale = gw_after_ok.clone();
        gw_bad_stale["status"]["conditions"][1]["lastTransitionTime"] = json!(t1_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_stale,
                t2,
                t2_str,
                true
            )
            .unwrap_err()
            .contains("Programmed")
        );

        // New condition stamped with stale timestamp -> Err.
        let mut gw_bad_new = gw_after_ok.clone();
        gw_bad_new["status"]["conditions"][2]["lastTransitionTime"] = json!(t1_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_new,
                t2,
                t2_str,
                true
            )
            .unwrap_err()
            .contains("ResolvedRefs")
        );

        // Unchanged listener condition resetting timestamp -> Err.
        let mut gw_bad_listener = gw_after_ok.clone();
        gw_bad_listener["status"]["listeners"][0]["conditions"][0]["lastTransitionTime"] =
            json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_listener,
                t2,
                t2_str,
                true
            )
            .unwrap_err()
            .contains("Listener")
        );

        // Different UID (recreated incarnation) -> skipped.
        let mut gw_recreated = gw_bad_reset.clone();
        gw_recreated["metadata"]["uid"] = json!("u2");
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_recreated,
                t2,
                t2_str,
                true
            )
            .is_ok()
        );

        // Route parent scope normalizes default group/kind/namespace.
        let rt_before = json!({
            "metadata": { "uid": "r1" },
            "status": {
                "parents": [{
                    "parentRef": { "name": "gw" },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }]
                }]
            }
        });
        let rt_after_ok = json!({
            "metadata": { "uid": "r1" },
            "status": {
                "parents": [{
                    "parentRef": {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "namespace": "apps",
                        "name": "gw"
                    },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &rt_key,
                &rt_before,
                &rt_after_ok,
                t2,
                t2_str,
                true
            )
            .is_ok()
        );
        let mut rt_after_bad = rt_after_ok.clone();
        rt_after_bad["status"]["parents"][0]["conditions"][0]["lastTransitionTime"] = json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &rt_key,
                &rt_before,
                &rt_after_bad,
                t2,
                t2_str,
                true
            )
            .unwrap_err()
            .contains("Parent")
        );

        // Policy ancestor scope checks normalized ancestorRef.
        let pol_before = json!({
            "metadata": { "uid": "p1" },
            "status": {
                "ancestors": [{
                    "ancestorRef": { "name": "gw" },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t1_str }]
                }]
            }
        });
        let pol_after_bad = json!({
            "metadata": { "uid": "p1" },
            "status": {
                "ancestors": [{
                    "ancestorRef": {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "namespace": "apps",
                        "name": "gw"
                    },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t2_str }]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &pol_key,
                &pol_before,
                &pol_after_bad,
                t2,
                t2_str,
                true
            )
            .unwrap_err()
            .contains("Ancestor")
        );
    }
}
