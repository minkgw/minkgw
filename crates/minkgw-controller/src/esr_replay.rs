//! Real-API-server trace replay harness (MIP-0003 Phase 5, §3.3, §6.1, §7).
//!
//! Replays selected model traces against both the in-memory `esr_model` cluster
//! and a live Kubernetes API server (k3d/k3s with Gateway API v1.7.1 CRDs), then
//! compares canonical observables (`ConfigStore` dump, reconciled Gateway API
//! `status`, and provisioned object `spec`s / LKG `Secret` `data`) as well as
//! `metadata.generation` transitions.
//!
//! Kept outside `esr_model::` so `.github/workflows/esr-deep.yml`'s
//! `esr_model:: --ignored` never invokes live-cluster tests without a cluster.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::esr_model::api_server::{
    Key, Kind, ObjKey, canonical_observable, canonical_observable_status, is_provisioned,
    is_reconciled_gateway_api_resource,
};
use crate::esr_model::kinds::{ModelKind, WatchCaches, new_model};
use crate::esr_model::scheduler::{Harness, Sim, Step};
use crate::esr_model::world::{self, Op, UserAction, World};
use crate::gateway_types::{BackendTLSPolicy, Gateway, GatewayClass};
use crate::reconcilers::ReconcileContext;
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::store::{ConfigStore, GatewayClassState};

#[cfg(test)]
const REPLAY_FINALIZER: &str = "minkgw.dev/replay-hold";

/// Logical trace step replayed identically on both the model and a real cluster.
#[derive(Clone, Debug)]
pub(crate) enum ReplayStep {
    User(UserAction),
    Finalize(ObjKey),
    SyncWatch(Kind),
    Reconcile(Kind, Key),
    DrainSystem,
}

#[derive(Clone)]
pub(crate) struct ReplayTrace {
    pub(crate) name: &'static str,
    pub(crate) world: fn() -> World,
    pub(crate) initial_objects: fn() -> BTreeMap<ObjKey, Value>,
    pub(crate) steps: Vec<ReplayStep>,
    /// True when the trace expects a live GatewayClass/minkgw seeded if not in `world.kinds`.
    pub(crate) needs_fixed_class: bool,
}

/// Canonicalized observable snapshot extracted from either the in-memory model
/// or a real Kubernetes API server replay run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayObservable {
    pub(crate) store_dump: String,
    pub(crate) statuses: BTreeMap<String, Value>,
    pub(crate) provisioned_specs: BTreeMap<String, Value>,
    pub(crate) generations: BTreeMap<String, i64>,
}

/// Checks whether an extra field emitted by Kubernetes v1.37.2 on a provisioned
/// object's `.spec` matches the exact observed server-side default value
/// recorded in `docs/mip-0003-verification.md` §3.3.
///
/// Status diffs never use an allowlist: real k3s + Gateway API v1.7.1 emitted
/// zero extra status fields across all replayed traces.
fn is_allowed_provisioned_spec_default(resource_kind: &str, rel_path: &str, val: &Value) -> bool {
    match resource_kind {
        "deployments" => match rel_path {
            "progressDeadlineSeconds" => val.as_u64() == Some(600),
            "revisionHistoryLimit" => val.as_u64() == Some(10),
            "template.spec.dnsPolicy" => val.as_str() == Some("ClusterFirst"),
            "template.spec.restartPolicy" => val.as_str() == Some("Always"),
            "template.spec.schedulerName" => val.as_str() == Some("default-scheduler"),
            "template.spec.containers[0].terminationMessagePath" => {
                val.as_str() == Some("/dev/termination-log")
            }
            "template.spec.containers[0].terminationMessagePolicy" => val.as_str() == Some("File"),
            "template.spec.containers[0].livenessProbe.failureThreshold" => val.as_u64() == Some(3),
            "template.spec.containers[0].livenessProbe.successThreshold" => val.as_u64() == Some(1),
            "template.spec.containers[0].livenessProbe.httpGet.scheme" => {
                val.as_str() == Some("HTTP")
            }
            "template.spec.containers[0].readinessProbe.failureThreshold" => {
                val.as_u64() == Some(3)
            }
            "template.spec.containers[0].readinessProbe.successThreshold" => {
                val.as_u64() == Some(1)
            }
            "template.spec.containers[0].readinessProbe.httpGet.scheme" => {
                val.as_str() == Some("HTTP")
            }
            _ => false,
        },
        "services" => match rel_path {
            "allocateLoadBalancerNodePorts" => val.as_bool() == Some(true),
            "externalTrafficPolicy" => val.as_str() == Some("Cluster"),
            "internalTrafficPolicy" => val.as_str() == Some("Cluster"),
            "ipFamilies" => val == &json!(["IPv4"]),
            "ipFamilyPolicy" => val.as_str() == Some("SingleStack"),
            "sessionAffinity" => val.as_str() == Some("None"),
            "clusterIP" => val
                .as_str()
                .is_some_and(|s| s.parse::<std::net::Ipv4Addr>().is_ok()),
            "clusterIPs" => val.as_array().is_some_and(|arr| {
                !arr.is_empty()
                    && arr.iter().all(|item| {
                        item.as_str()
                            .is_some_and(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
                    })
            }),
            path if path.starts_with("ports[") && path.ends_with("].nodePort") => {
                let idx = &path["ports[".len()..path.len() - "].nodePort".len()];
                !idx.is_empty()
                    && idx.bytes().all(|b| b.is_ascii_digit())
                    && val.as_u64().is_some_and(|p| (30_000..=32_767).contains(&p))
            }
            _ => false,
        },
        _ => false,
    }
}

fn normalize_uids(s: &str, replacements: &[(String, String)]) -> String {
    let mut out = s.to_string();
    for (raw, canonical) in replacements {
        if !raw.is_empty() {
            out = out.replace(raw, canonical);
        }
    }
    out
}

fn normalize_value_uids(v: &Value, replacements: &[(String, String)]) -> Value {
    match v {
        Value::String(s) => Value::String(normalize_uids(s, replacements)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|i| normalize_value_uids(i, replacements))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, val)| {
                    (
                        normalize_uids(k, replacements),
                        normalize_value_uids(val, replacements),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn uid_replacements(objects: &BTreeMap<ObjKey, Value>) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for (key, obj) in objects {
        if key.0 == "gateways"
            && let Some(uid) = obj["metadata"]["uid"].as_str()
        {
            let prefix8: String = uid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(8)
                .collect();
            let full_tok = format!("<gw-uid:{}/{}>", key.1, key.2);
            let pfx_tok = format!("<gw-uid8:{}/{}>", key.1, key.2);
            // Replace longest string first so full UID is never half-replaced by its prefix.
            pairs.push((uid.to_string(), full_tok));
            if prefix8.len() == 8 {
                pairs.push((prefix8, pfx_tok));
            }
        }
    }
    pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    pairs
}

fn is_rfc3339_timestamp(ts: &str) -> bool {
    !ts.is_empty()
        && ts.is_ascii()
        && ts.contains('T')
        && (ts.ends_with('Z')
            || ts.contains('+')
            || ts.rsplit('T').next().is_some_and(|t| t.contains('-')))
}

fn normalize_creation_timestamps(line: &str) -> String {
    let mut out = line.replace("creation_timestamp: None", "creation_timestamp: <ts>");
    const PREFIX: &str = "creation_timestamp: Some(Time(";
    const SUFFIX: &str = "))";
    let mut cursor = 0;
    while let Some(rel) = out[cursor..].find(PREFIX) {
        let start = cursor + rel;
        let inner_start = start + PREFIX.len();
        let Some(end_rel) = out[inner_start..].find(SUFFIX) else {
            break;
        };
        let inner_end = inner_start + end_rel;
        if is_rfc3339_timestamp(&out[inner_start..inner_end]) {
            let replacement = "creation_timestamp: <ts>";
            out.replace_range(start..inner_end + SUFFIX.len(), replacement);
            cursor = start + replacement.len();
        } else {
            cursor = inner_start;
        }
    }
    out
}

fn normalize_embedded_cm_rv(line: &str) -> String {
    const PREFIX: &str = r#"\"cm_rv\":\""#;
    const SUFFIX: &str = r#"\""#;
    let mut out = line.to_string();
    let mut cursor = 0;
    while let Some(rel) = out[cursor..].find(PREFIX) {
        let start = cursor + rel;
        let digits_start = start + PREFIX.len();
        let Some(end_rel) = out[digits_start..].find(SUFFIX) else {
            break;
        };
        let digits_end = digits_start + end_rel;
        let digits = &out[digits_start..digits_end];
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            let replacement = r#"\"cm_rv\":\"<rv>\""#;
            out.replace_range(start..digits_end + SUFFIX.len(), replacement);
            cursor = start + replacement.len();
        } else {
            cursor = digits_start;
        }
    }
    out
}

fn strip_k8s_namespace_metadata_label(line: &str) -> String {
    if !line.starts_with("namespace_labels:") {
        return line.to_string();
    }
    const KEY: &str = "\"kubernetes.io/metadata.name\": \"";
    let mut out = line.to_string();
    let mut cursor = 0;
    while let Some(rel) = out[cursor..].find(KEY) {
        let start = cursor + rel;
        let val_start = start + KEY.len();
        let Some(end_rel) = out[val_start..].find('"') else {
            break;
        };
        let val_end = val_start + end_rel;
        let entry_end = val_end + 1;
        if out[entry_end..].starts_with(", ") {
            out.replace_range(start..entry_end + 2, "");
            cursor = start;
        } else if start >= 2 && out[..start].ends_with(", ") {
            out.replace_range(start - 2..entry_end, "");
            cursor = start - 2;
        } else {
            out.replace_range(start..entry_end, "");
            cursor = start;
        }
    }
    out
}

fn normalize_store_dump(raw: &str, replacements: &[(String, String)]) -> String {
    let lkg_prefix = format!(
        "retaining LKG policy from {} (",
        crate::tls_policy::LKG_SECRET_NAME
    );
    let mut out =
        normalize_uids(raw, replacements).replace(&lkg_prefix, "retaining prior policy (");
    out = out
        .lines()
        .map(|line| {
            let line = normalize_creation_timestamps(line);
            let line = normalize_embedded_cm_rv(&line);
            strip_k8s_namespace_metadata_label(&line)
        })
        .collect::<Vec<_>>()
        .join("\n");
    if raw.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

pub(crate) fn extract_observable(
    store: &ConfigStore,
    objects: &BTreeMap<ObjKey, Value>,
    tracked_resources: &BTreeSet<String>,
) -> ReplayObservable {
    let reps = uid_replacements(objects);
    let store_dump = normalize_store_dump(&store.canonical_dump_for_model(), &reps);
    let mut statuses = BTreeMap::new();
    let mut provisioned_specs = BTreeMap::new();
    let mut generations = BTreeMap::new();

    for (key, obj) in objects {
        let norm_key = normalize_uids(&format!("{} {}/{}", key.0, key.1, key.2), &reps);
        if tracked_resources.contains(&key.0)
            && let Some(generation) = obj["metadata"]["generation"].as_i64()
        {
            generations.insert(norm_key.clone(), generation);
        }
        if is_reconciled_gateway_api_resource(&key.0) {
            let mut st = canonical_observable_status(&obj["status"]);
            if key.0 == "gatewayclasses" {
                let s = st.to_string();
                let lkg_prefix = format!(
                    "retaining LKG policy from {} (",
                    crate::tls_policy::LKG_SECRET_NAME
                );
                if s.contains(&lkg_prefix) {
                    st = serde_json::from_str(&s.replace(&lkg_prefix, "retaining prior policy ("))
                        .unwrap_or(st);
                }
            }
            statuses.insert(norm_key.clone(), normalize_value_uids(&st, &reps));
        }
        if is_provisioned(obj) {
            provisioned_specs.insert(
                norm_key,
                normalize_value_uids(&canonical_observable(&obj["spec"]), &reps),
            );
        }
    }

    ReplayObservable {
        store_dump,
        statuses,
        provisioned_specs,
        generations,
    }
}

fn diff_json_with_allowlist(
    display_path: &str,
    rel_path: &str,
    resource_kind: Option<&str>,
    model: &Value,
    real: &Value,
    diffs: &mut Vec<String>,
) {
    match (model, real) {
        (Value::Object(mm), Value::Object(rm)) => {
            for (k, mv) in mm {
                let child_display = if display_path.is_empty() {
                    k.clone()
                } else {
                    format!("{display_path}.{k}")
                };
                let child_rel = if rel_path.is_empty() {
                    k.clone()
                } else {
                    format!("{rel_path}.{k}")
                };
                match rm.get(k) {
                    Some(rv) => diff_json_with_allowlist(
                        &child_display,
                        &child_rel,
                        resource_kind,
                        mv,
                        rv,
                        diffs,
                    ),
                    None => {
                        if !mv.is_null() {
                            diffs.push(format!(
                                "missing on real server: {child_display} (model={mv})"
                            ));
                        }
                    }
                }
            }
            for (k, rv) in rm {
                if mm.contains_key(k) {
                    continue;
                }
                let child_display = if display_path.is_empty() {
                    k.clone()
                } else {
                    format!("{display_path}.{k}")
                };
                let child_rel = if rel_path.is_empty() {
                    k.clone()
                } else {
                    format!("{rel_path}.{k}")
                };
                if let Some(kind) = resource_kind
                    && is_allowed_provisioned_spec_default(kind, &child_rel, rv)
                {
                    continue;
                }
                diffs.push(format!(
                    "unexpected extra key on real server: {child_display}={rv}"
                ));
            }
        }
        (Value::Array(ma), Value::Array(ra)) => {
            if ma.len() != ra.len() {
                diffs.push(format!(
                    "array length mismatch at {display_path}: model={} real={} (model={model}, real={real})",
                    ma.len(),
                    ra.len()
                ));
                return;
            }
            for (i, (mv, rv)) in ma.iter().zip(ra.iter()).enumerate() {
                let child_display = format!("{display_path}[{i}]");
                let child_rel = format!("{rel_path}[{i}]");
                diff_json_with_allowlist(&child_display, &child_rel, resource_kind, mv, rv, diffs);
            }
        }
        _ => {
            if model != real {
                diffs.push(format!(
                    "value mismatch at {display_path}: model={model} real={real}"
                ));
            }
        }
    }
}

pub(crate) fn compare_observables(
    model: &ReplayObservable,
    real: &ReplayObservable,
) -> Result<(), Vec<String>> {
    let mut diffs = Vec::new();
    if model.store_dump != real.store_dump {
        diffs.push(format!(
            "store_dump mismatch:\n--- model ---\n{}\n--- real ---\n{}",
            model.store_dump, real.store_dump
        ));
    }

    let all_status_keys: BTreeSet<&String> =
        model.statuses.keys().chain(real.statuses.keys()).collect();
    for k in all_status_keys {
        match (model.statuses.get(k), real.statuses.get(k)) {
            (Some(m), Some(r)) => {
                diff_json_with_allowlist(&format!("status[{k}]"), "", None, m, r, &mut diffs);
            }
            (Some(m), None) => {
                diffs.push(format!("status missing on real server: {k} (model={m})"))
            }
            (None, Some(r)) => {
                diffs.push(format!("status unexpected on real server: {k} (real={r})"))
            }
            (None, None) => {}
        }
    }

    let all_spec_keys: BTreeSet<&String> = model
        .provisioned_specs
        .keys()
        .chain(real.provisioned_specs.keys())
        .collect();
    for k in all_spec_keys {
        let resource_kind = k.split_whitespace().next();
        match (
            model.provisioned_specs.get(k),
            real.provisioned_specs.get(k),
        ) {
            (Some(m), Some(r)) => {
                diff_json_with_allowlist(
                    &format!("spec[{k}]"),
                    "",
                    resource_kind,
                    m,
                    r,
                    &mut diffs,
                );
            }
            (Some(m), None) => diffs.push(format!(
                "provisioned spec missing on real server: {k} (model={m})"
            )),
            (None, Some(r)) => diffs.push(format!(
                "provisioned spec unexpected on real server: {k} (real={r})"
            )),
            (None, None) => {}
        }
    }

    let all_gen_keys: BTreeSet<&String> = model
        .generations
        .keys()
        .chain(real.generations.keys())
        .collect();
    for k in all_gen_keys {
        match (model.generations.get(k), real.generations.get(k)) {
            (Some(m), Some(r)) if m != r => {
                diffs.push(format!("generation mismatch for {k}: model={m} real={r}"))
            }
            (Some(m), None) => diffs.push(format!(
                "generation missing on real server for {k}: model={m}"
            )),
            (None, Some(r)) => diffs.push(format!(
                "generation unexpected on real server for {k}: real={r}"
            )),
            _ => {}
        }
    }

    if diffs.is_empty() { Ok(()) } else { Err(diffs) }
}

fn empty_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::new()
}

fn tcp_settled_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (world::gw_key(), world::gateway_object()),
        (world::route_key(), world::route_object()),
        (world::svc_key(), world::service_object()),
    ])
}

fn http_two_parent_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (
            world::gw_a_key(),
            world::http_gateway_object("gw-a", "*.example.com", false),
        ),
        (
            world::gw_b_key(),
            world::http_gateway_object("gw-b", "*.example.com", false),
        ),
        (
            world::http_route_key(),
            world::http_route_object(
                json!([
                    {"name": "gw-a", "namespace": "infra"},
                    {"name": "gw-b", "namespace": "infra"}
                ]),
                json!(["app.example.com"]),
                None,
            ),
        ),
        (world::svc_key(), world::service_object()),
    ])
}

fn listener_set_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (
            world::gw_key(),
            world::http_gateway_object("gw", "*.example.com", true),
        ),
        (world::ls_key(), world::listener_set_object()),
        (
            world::http_route_key(),
            world::http_route_object(
                json!([{"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "ls", "namespace": "infra"}]),
                json!(["ls.example.com"]),
                None,
            ),
        ),
        (world::svc_key(), world::service_object()),
    ])
}

fn reference_grant_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (
            world::gw_key(),
            world::http_gateway_object("gw", "*.example.com", false),
        ),
        (
            world::http_route_key(),
            world::http_route_object(
                json!([{"name": "gw", "namespace": "infra"}]),
                json!(["app.example.com"]),
                Some("backend-ns"),
            ),
        ),
        (world::backend_svc_key(), world::backend_service_object()),
        (world::ref_grant_key(), world::reference_grant_object()),
    ])
}

fn backend_tls_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (
            world::gw_key(),
            world::http_gateway_object("gw", "*.example.com", false),
        ),
        (
            world::http_route_key(),
            world::http_route_object(
                json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                json!(["app.example.com"]),
                None,
            ),
        ),
        (world::svc_key(), world::service_object()),
        (world::btls_key(), world::backend_tls_policy_object()),
        (world::ca_cm_key(), world::ca_config_map_object(true)),
    ])
}

fn namespace_selector_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (world::gw_key(), world::selector_gateway_object()),
        (
            world::http_route_key(),
            world::http_route_object(
                json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                json!(["app.example.com"]),
                None,
            ),
        ),
        (world::svc_key(), world::service_object()),
        (world::apps_ns_key(), world::namespace_object("alpha")),
    ])
}

fn policy_gc_objects() -> BTreeMap<ObjKey, Value> {
    let lkg_ns = crate::tls_policy::controller_namespace();
    BTreeMap::from([
        (world::gc_key(), world::policy_gateway_class_object(&lkg_ns)),
        (world::gw_key(), world::gateway_object()),
        (
            world::policy_cm_key(&lkg_ns),
            world::policy_config_map_object(&lkg_ns, true),
        ),
    ])
}

pub(crate) fn selected_traces() -> Vec<ReplayTrace> {
    let lkg_ns = crate::tls_policy::controller_namespace();
    vec![
        ReplayTrace {
            name: "tcp_empty_create_and_settle",
            world: World::tcp_without_endpoint_slice,
            initial_objects: empty_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::User(UserAction::create(world::gw_key())),
                ReplayStep::User(UserAction::create(world::svc_key())),
                ReplayStep::User(UserAction::create(world::route_key())),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "tcp_foreground_delete_gateway",
            world: World::tcp_without_endpoint_slice,
            initial_objects: tcp_settled_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete_foreground(world::gw_key())),
                ReplayStep::SyncWatch(Kind::Gateway),
                ReplayStep::Reconcile(Kind::Gateway, ("infra".into(), "gw".into())),
                ReplayStep::Finalize(world::gw_key()),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "tcp_route_spec_edit_detach_reattach",
            world: World::tcp_without_endpoint_slice,
            initial_objects: tcp_settled_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(world::route_key(), world::DETACH_ROUTE)),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(world::route_key(), world::ATTACH_ROUTE)),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "http_two_parent_route_failover",
            world: World::http_two_parents,
            initial_objects: http_two_parent_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete(world::gw_a_key())),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete(world::gw_b_key())),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "listener_set_and_reference_grant",
            world: World::listener_set,
            initial_objects: listener_set_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete_foreground(world::ls_key())),
                ReplayStep::SyncWatch(Kind::ListenerSet),
                ReplayStep::Reconcile(Kind::ListenerSet, ("infra".into(), "ls".into())),
                ReplayStep::Finalize(world::ls_key()),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "reference_grant_cross_namespace",
            world: World::reference_grant,
            initial_objects: reference_grant_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete(world::ref_grant_key())),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::create(world::ref_grant_key())),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "backend_tls_policy_and_configmap_edit",
            world: World::backend_tls_policy,
            initial_objects: backend_tls_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(
                    world::ca_cm_key(),
                    world::EDIT_CA_CM_EMPTY,
                )),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(
                    world::ca_cm_key(),
                    world::EDIT_CA_CM_VALID,
                )),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "namespace_label_selector_toggle",
            world: World::namespace_selector,
            initial_objects: namespace_selector_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(
                    world::apps_ns_key(),
                    world::EDIT_NS_LABEL_BETA,
                )),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(
                    world::apps_ns_key(),
                    world::EDIT_NS_LABEL_ALPHA,
                )),
                ReplayStep::DrainSystem,
            ],
        },
        ReplayTrace {
            name: "policy_gateway_class_and_lkg_secret",
            world: World::policy_gateway_class,
            initial_objects: policy_gc_objects,
            needs_fixed_class: false,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(
                    world::policy_cm_key(&lkg_ns),
                    world::EDIT_POLICY_CM_INVALID,
                )),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete(world::gc_key())),
                ReplayStep::DrainSystem,
            ],
        },
    ]
}

fn run_model_trace(trace: &ReplayTrace, h: &Harness) -> ReplayObservable {
    let world = Arc::new((trace.world)());
    let mut initial = BTreeMap::new();
    let mut tmp_cluster = crate::esr_model::api_server::Cluster::default();
    for (k, v) in (trace.initial_objects)() {
        tmp_cluster.create(k, v);
    }
    initial.extend(tmp_cluster.objects);
    let mut sim = Sim::starting_in(Arc::clone(&world), &initial, 0, true);
    sim.cluster.rv = tmp_cluster.rv;
    sim.cluster.incarnations = tmp_cluster.incarnations;

    for step in &trace.steps {
        match step {
            ReplayStep::User(action) => {
                sim.user_budget = sim.user_budget.saturating_add(1);
                sim.apply(&Step::User(action.clone()), h);
            }
            ReplayStep::Finalize(key) => {
                sim.apply(&Step::Finalize(key.clone()), h);
            }
            ReplayStep::SyncWatch(kind) => {
                while sim.enabled().contains(&Step::Watch(*kind)) {
                    sim.apply(&Step::Watch(*kind), h);
                }
            }
            ReplayStep::Reconcile(kind, key) => {
                let s = Step::Reconcile(*kind, key.clone());
                if sim.enabled().contains(&s) {
                    sim.apply(&s, h);
                }
            }
            ReplayStep::DrainSystem => {
                sim.run_to_rest(h);
            }
        }
    }
    let tracked: BTreeSet<String> = world
        .kinds
        .iter()
        .map(|k| k.resource().to_string())
        .collect();
    let objs: BTreeMap<ObjKey, Value> = sim
        .cluster
        .objects
        .iter()
        .map(|(k, v)| (k.clone(), (**v).clone()))
        .collect();
    extract_observable(&sim.store, &objs, &tracked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_replay_traces_match_model_self_consistency() {
        let h = Harness::new();
        for trace in selected_traces() {
            let obs1 = run_model_trace(&trace, &h);
            let obs2 = run_model_trace(&trace, &h);
            if let Err(diffs) = compare_observables(&obs1, &obs2) {
                panic!(
                    "trace {} was not deterministic against model:\n{}",
                    trace.name,
                    diffs.join("\n")
                );
            }
        }
    }

    #[test]
    fn observable_diff_detects_status_store_spec_and_extra_key_mismatches() {
        let base = ReplayObservable {
            store_dump: "gateways: {}\n".into(),
            statuses: BTreeMap::from([("gateways infra/gw".into(), json!({"addresses": []}))]),
            provisioned_specs: BTreeMap::from([(
                "services infra/svc".into(),
                json!({"type": "LoadBalancer"}),
            )]),
            generations: BTreeMap::from([("gateways infra/gw".into(), 1)]),
        };

        assert!(compare_observables(&base, &base).is_ok());

        let mut bad_store = base.clone();
        bad_store.store_dump = "gateways: {extra}\n".into();
        let errs = compare_observables(&base, &bad_store).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("store_dump")), "{errs:?}");

        let mut bad_status = base.clone();
        bad_status.statuses.insert(
            "gateways infra/gw".into(),
            json!({"addresses": [{"value": "1.2.3.4"}]}),
        );
        let errs = compare_observables(&base, &bad_status).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("status[gateways infra/gw]")),
            "{errs:?}"
        );

        let mut extra_status = base.clone();
        extra_status.statuses.insert(
            "gateways infra/gw".into(),
            json!({"addresses": [], "extraField": true}),
        );
        let errs = compare_observables(&base, &extra_status).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("unexpected extra key") && e.contains("extraField")),
            "{errs:?}"
        );

        let mut bad_spec = base.clone();
        bad_spec
            .provisioned_specs
            .insert("services infra/svc".into(), json!({"type": "ClusterIP"}));
        let errs = compare_observables(&base, &bad_spec).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("spec[services infra/svc].type")),
            "{errs:?}"
        );

        let mut bad_gen = base.clone();
        bad_gen.generations.insert("gateways infra/gw".into(), 2);
        let errs = compare_observables(&base, &bad_gen).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("generation mismatch")),
            "{errs:?}"
        );
    }

    #[test]
    fn k3s_default_allowlist_and_store_normalizers_stay_strict() {
        let model = ReplayObservable {
            store_dump: concat!(
                "http_routes: [(\"apps/hr\", { generation: 1, creation_timestamp: None })]\n",
                "secrets: [(minkgw/lkg, {\"minkgw\": \"{\\\"cm_rv\\\":\\\"1\\\",\\\"audit_digest\\\":\\\"abc\\\"}\"})]\n",
                "namespace_labels: [(\"apps\", {\"team\": \"alpha\"})]\n",
            )
            .into(),
            statuses: BTreeMap::new(),
            provisioned_specs: BTreeMap::from([
                (
                    "services infra/minkgw-gw".into(),
                    json!({"type": "LoadBalancer", "ports": [{"port": 80}]}),
                ),
                (
                    "deployments infra/minkgw-gw".into(),
                    json!({"template": {"spec": {"containers": [{"name": "dp", "livenessProbe": {"httpGet": {"port": 9090}}, "readinessProbe": {"httpGet": {"port": 9090}}}]}}}),
                ),
            ]),
            generations: BTreeMap::new(),
        };

        let mut real = model.clone();
        real.store_dump = concat!(
            "http_routes: [(\"apps/hr\", { generation: 1, creation_timestamp: Some(Time(2026-12-20T14:46:42Z)) })]\n",
            "secrets: [(minkgw/lkg, {\"minkgw\": \"{\\\"cm_rv\\\":\\\"775\\\",\\\"audit_digest\\\":\\\"abc\\\"}\"})]\n",
            "namespace_labels: [(\"apps\", {\"kubernetes.io/metadata.name\": \"apps\", \"team\": \"alpha\"})]\n",
        )
        .into();
        real.provisioned_specs.insert(
            "services infra/minkgw-gw".into(),
            json!({
                "type": "LoadBalancer",
                "allocateLoadBalancerNodePorts": true,
                "clusterIP": "10.43.139.11",
                "clusterIPs": ["10.43.139.11"],
                "externalTrafficPolicy": "Cluster",
                "internalTrafficPolicy": "Cluster",
                "ipFamilies": ["IPv4"],
                "ipFamilyPolicy": "SingleStack",
                "sessionAffinity": "None",
                "ports": [{"port": 80, "nodePort": 32391}],
            }),
        );
        real.provisioned_specs.insert(
            "deployments infra/minkgw-gw".into(),
            json!({
                "progressDeadlineSeconds": 600,
                "revisionHistoryLimit": 10,
                "template": {
                    "spec": {
                        "dnsPolicy": "ClusterFirst",
                        "restartPolicy": "Always",
                        "schedulerName": "default-scheduler",
                        "containers": [{
                            "name": "dp",
                            "terminationMessagePath": "/dev/termination-log",
                            "terminationMessagePolicy": "File",
                            "livenessProbe": {
                                "httpGet": {"port": 9090, "scheme": "HTTP"},
                                "failureThreshold": 3,
                                "successThreshold": 1,
                            },
                            "readinessProbe": {
                                "httpGet": {"port": 9090, "scheme": "HTTP"},
                                "failureThreshold": 3,
                                "successThreshold": 1,
                            },
                        }],
                    }
                }
            }),
        );

        let mut norm_model = model.clone();
        norm_model.store_dump = normalize_store_dump(&model.store_dump, &[]);
        let mut norm_real = real.clone();
        norm_real.store_dump = normalize_store_dump(&real.store_dump, &[]);
        assert!(compare_observables(&norm_model, &norm_real).is_ok());

        // Allowlisted key with a non-default value must fail.
        let mut wrong_default = norm_real.clone();
        wrong_default.provisioned_specs.insert(
            "services infra/minkgw-gw".into(),
            json!({"type": "LoadBalancer", "allocateLoadBalancerNodePorts": false, "ports": [{"port": 80}]}),
        );
        let errs = compare_observables(&norm_model, &wrong_default).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("allocateLoadBalancerNodePorts")),
            "{errs:?}"
        );

        // Unallowlisted extra key must fail.
        let mut unallowlisted = norm_real.clone();
        unallowlisted.provisioned_specs.insert(
            "services infra/minkgw-gw".into(),
            json!({"type": "LoadBalancer", "externalName": "evil.example.com", "ports": [{"port": 80}]}),
        );
        let errs = compare_observables(&norm_model, &unallowlisted).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("externalName")), "{errs:?}");

        // Real user label or LKG payload drift must still fail after normalization.
        let mut wrong_label = norm_real.clone();
        wrong_label.store_dump = normalize_store_dump(
            &real
                .store_dump
                .replace("\"team\": \"alpha\"", "\"team\": \"beta\""),
            &[],
        );
        assert!(compare_observables(&norm_model, &wrong_label).is_err());

        let mut wrong_digest = norm_real;
        wrong_digest.store_dump = normalize_store_dump(
            &real
                .store_dump
                .replace(r#"\"audit_digest\":\"abc\""#, r#"\"audit_digest\":\"xyz\""#),
            &[],
        );
        assert!(compare_observables(&norm_model, &wrong_digest).is_err());
    }
}

/// Live Kubernetes API server replay tests (k3d/k3s with Gateway API v1.7.1 CRDs).
/// Placed in `esr_replay::live::` (outside `esr_model::`) so nightly `esr-deep.yml`
/// never invokes them without a cluster.
#[cfg(test)]
pub(crate) mod live {
    use super::*;
    use kube::api::{
        Api, ApiResource, DeleteParams, DynamicObject, ListParams, Patch, PatchParams, PostParams,
    };
    use tokio::sync::broadcast;

    struct ResourceMeta {
        group: &'static str,
        version: &'static str,
        kind: &'static str,
        plural: &'static str,
        namespaced: bool,
    }

    fn resource_meta(plural: &str) -> ResourceMeta {
        match plural {
            "gatewayclasses" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "GatewayClass",
                plural: "gatewayclasses",
                namespaced: false,
            },
            "gateways" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "Gateway",
                plural: "gateways",
                namespaced: true,
            },
            "listenersets" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "ListenerSet",
                plural: "listenersets",
                namespaced: true,
            },
            "httproutes" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "HTTPRoute",
                plural: "httproutes",
                namespaced: true,
            },
            "grpcroutes" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "GRPCRoute",
                plural: "grpcroutes",
                namespaced: true,
            },
            "tlsroutes" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "TLSRoute",
                plural: "tlsroutes",
                namespaced: true,
            },
            "tcproutes" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "TCPRoute",
                plural: "tcproutes",
                namespaced: true,
            },
            "udproutes" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "UDPRoute",
                plural: "udproutes",
                namespaced: true,
            },
            "backendtlspolicies" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1",
                kind: "BackendTLSPolicy",
                plural: "backendtlspolicies",
                namespaced: true,
            },
            "referencegrants" => ResourceMeta {
                group: "gateway.networking.k8s.io",
                version: "v1beta1",
                kind: "ReferenceGrant",
                plural: "referencegrants",
                namespaced: true,
            },
            "services" => ResourceMeta {
                group: "",
                version: "v1",
                kind: "Service",
                plural: "services",
                namespaced: true,
            },
            "endpointslices" => ResourceMeta {
                group: "discovery.k8s.io",
                version: "v1",
                kind: "EndpointSlice",
                plural: "endpointslices",
                namespaced: true,
            },
            "secrets" => ResourceMeta {
                group: "",
                version: "v1",
                kind: "Secret",
                plural: "secrets",
                namespaced: true,
            },
            "configmaps" => ResourceMeta {
                group: "",
                version: "v1",
                kind: "ConfigMap",
                plural: "configmaps",
                namespaced: true,
            },
            "namespaces" => ResourceMeta {
                group: "",
                version: "v1",
                kind: "Namespace",
                plural: "namespaces",
                namespaced: false,
            },
            "deployments" => ResourceMeta {
                group: "apps",
                version: "v1",
                kind: "Deployment",
                plural: "deployments",
                namespaced: true,
            },
            "poddisruptionbudgets" => ResourceMeta {
                group: "policy",
                version: "v1",
                kind: "PodDisruptionBudget",
                plural: "poddisruptionbudgets",
                namespaced: true,
            },
            other => panic!("unsupported resource for replay: {other}"),
        }
    }

    fn api_for(client: &kube::Client, plural: &str, ns: &str) -> Api<DynamicObject> {
        let m = resource_meta(plural);
        let api_version = if m.group.is_empty() {
            m.version.to_string()
        } else {
            format!("{}/{}", m.group, m.version)
        };
        let ar = ApiResource {
            group: m.group.to_string(),
            version: m.version.to_string(),
            api_version,
            kind: m.kind.to_string(),
            plural: m.plural.to_string(),
        };
        if m.namespaced {
            Api::namespaced_with(client.clone(), ns, &ar)
        } else {
            Api::all_with(client.clone(), &ar)
        }
    }

    async fn live_client() -> kube::Client {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        kube::Client::try_default()
            .await
            .expect("KUBECONFIG must point at a live k3d/k3s cluster")
    }

    async fn ensure_namespace(client: &kube::Client, name: &str) {
        let api = api_for(client, "namespaces", "");
        if api.get_opt(name).await.expect("get ns").is_none() {
            let obj: DynamicObject = serde_json::from_value(json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": { "name": name }
            }))
            .expect("ns obj");
            let _ = api.create(&PostParams::default(), &obj).await;
        }
    }

    async fn delete_if_exists_and_wait(client: &kube::Client, key: &ObjKey) {
        let api = api_for(client, &key.0, &key.1);
        let Some(existing) = api.get_opt(&key.2).await.unwrap_or(None) else {
            return;
        };
        if existing
            .metadata
            .finalizers
            .as_ref()
            .is_some_and(|fs| fs.iter().any(|f| f == REPLAY_FINALIZER))
        {
            let _ = api
                .patch(
                    &key.2,
                    &PatchParams::default(),
                    &Patch::Merge(json!({"metadata": {"finalizers": null}})),
                )
                .await;
        }
        let _ = api.delete(&key.2, &DeleteParams::default()).await;
        for _ in 0..100 {
            if api.get_opt(&key.2).await.unwrap_or(None).is_none() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    async fn cleanup_namespace_objects(client: &kube::Client, ns: &str) {
        for plural in [
            "listenersets",
            "httproutes",
            "grpcroutes",
            "tlsroutes",
            "tcproutes",
            "udproutes",
            "backendtlspolicies",
            "referencegrants",
            "gateways",
            "deployments",
            "poddisruptionbudgets",
            "services",
            "configmaps",
            "secrets",
        ] {
            let api = api_for(client, plural, ns);
            let Ok(list) = api.list(&ListParams::default()).await else {
                continue;
            };
            for obj in list.items {
                if let Some(name) = obj.metadata.name {
                    if plural == "secrets" && name.starts_with("default-token") {
                        continue;
                    }
                    if plural == "configmaps" && name == "kube-root-ca.crt" {
                        continue;
                    }
                    delete_if_exists_and_wait(client, &(plural.into(), ns.into(), name)).await;
                }
            }
        }
    }

    async fn cleanup_cluster(client: &kube::Client) {
        let lkg_ns = crate::tls_policy::controller_namespace();
        for ns in ["infra", "apps", "backend-ns", lkg_ns.as_str()] {
            cleanup_namespace_objects(client, ns).await;
        }
        delete_if_exists_and_wait(client, &world::gc_key()).await;
        // Reset any test label on `apps` in place so we never stall waiting for
        // namespace termination between sequential replay tests.
        let ns_api = api_for(client, "namespaces", "");
        if let Ok(Some(existing)) = ns_api.get_opt("apps").await
            && existing
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key("team"))
        {
            let _ = ns_api
                .patch(
                    "apps",
                    &PatchParams::default(),
                    &Patch::Merge(json!({"metadata": {"labels": {"team": null}}})),
                )
                .await;
        }
    }

    async fn snapshot_objects(
        client: &kube::Client,
        world: &World,
        tracked_namespaces: &[String],
    ) -> BTreeMap<ObjKey, Value> {
        let mut out = BTreeMap::new();
        let mut resources: BTreeSet<String> = world
            .kinds
            .iter()
            .map(|k| k.resource().to_string())
            .collect();
        resources.insert("deployments".into());
        resources.insert("services".into());
        resources.insert("poddisruptionbudgets".into());
        resources.insert("secrets".into());
        resources.insert("configmaps".into());

        for plural in resources {
            let meta = resource_meta(&plural);
            if !meta.namespaced {
                let api = api_for(client, &plural, "");
                if let Ok(list) = api.list(&ListParams::default()).await {
                    for item in list.items {
                        if let Some(name) = item.metadata.name.clone() {
                            if plural == "namespaces" && name != "apps" {
                                continue;
                            }
                            let val = serde_json::to_value(item).expect("serialize obj");
                            out.insert((plural.clone(), String::new(), name), val);
                        }
                    }
                }
            } else {
                for ns in tracked_namespaces {
                    let api = api_for(client, &plural, ns);
                    if let Ok(list) = api.list(&ListParams::default()).await {
                        for item in list.items {
                            if let Some(name) = item.metadata.name.clone() {
                                if plural == "configmaps" && name == "kube-root-ca.crt" {
                                    continue;
                                }
                                if plural == "secrets" && name.starts_with("default-token") {
                                    continue;
                                }
                                let val = serde_json::to_value(item).expect("serialize obj");
                                out.insert((plural.clone(), ns.clone(), name), val);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    struct RealController {
        store: Arc<ConfigStore>,
        tap: broadcast::Receiver<(u64, crate::store::Event)>,
        kinds: BTreeMap<Kind, Box<dyn ModelKind>>,
        last_rvs: BTreeMap<ObjKey, String>,
        template: DataplaneTemplate,
    }

    impl RealController {
        fn new(world: &World) -> Self {
            let store = Arc::new(ConfigStore::new_for_model());
            if !world.kinds.contains(&Kind::GatewayClass) {
                store.gateway_classes.insert(
                    "minkgw".into(),
                    GatewayClassState {
                        accepted: true,
                        generation: 1,
                        deleted: false,
                        policy_state: Default::default(),
                    },
                );
            }
            store.enable_parent_sync_gate();
            if world.kinds.contains(&Kind::GatewayClass)
                && world
                    .kinds
                    .iter()
                    .any(|k| matches!(k, Kind::ConfigMap | Kind::Secret))
            {
                store.enable_policy_sync_gate();
            }
            let tap = store.events.subscribe();
            Self {
                store,
                tap,
                kinds: world.kinds.iter().map(|&k| (k, new_model(k))).collect(),
                last_rvs: BTreeMap::new(),
                template: DataplaneTemplate::from_env(),
            }
        }

        fn drain_tap(&mut self) {
            while let Ok((_, ev)) = self.tap.try_recv() {
                for m in self.kinds.values_mut().filter(|m| m.subscribed()) {
                    m.sched_mut().pending.push_back(ev.clone());
                }
            }
        }

        async fn sync_watch(&mut self, client: &kube::Client, kind: Kind, namespaces: &[String]) {
            let plural = kind.resource();
            let meta = resource_meta(plural);
            let mut live: BTreeMap<ObjKey, Value> = BTreeMap::new();
            if !meta.namespaced {
                let api = api_for(client, plural, "");
                if let Ok(list) = api.list(&ListParams::default()).await {
                    for item in list.items {
                        if let Some(name) = item.metadata.name.clone() {
                            if plural == "namespaces" && name != "apps" {
                                continue;
                            }
                            live.insert(
                                (plural.into(), String::new(), name),
                                serde_json::to_value(item).expect("serialize"),
                            );
                        }
                    }
                }
            } else {
                for ns in namespaces {
                    let api = api_for(client, plural, ns);
                    if let Ok(list) = api.list(&ListParams::default()).await {
                        for item in list.items {
                            if let Some(name) = item.metadata.name.clone() {
                                if plural == "configmaps" && name == "kube-root-ca.crt" {
                                    continue;
                                }
                                live.insert(
                                    (plural.into(), ns.clone(), name),
                                    serde_json::to_value(item).expect("serialize"),
                                );
                            }
                        }
                    }
                }
            }

            // Deliver deletes for previously seen keys that vanished.
            let gone_keys: Vec<ObjKey> = self
                .last_rvs
                .keys()
                .filter(|k| k.0 == plural && !live.contains_key(*k))
                .cloned()
                .collect();
            for gk in gone_keys {
                self.last_rvs.remove(&gk);
                let key = (gk.1.clone(), gk.2.clone());
                self.deliver_event(kind, key, None);
            }

            // Deliver applies for new or RV-changed keys.
            for (ok, val) in live {
                let rv = val["metadata"]["resourceVersion"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                if self.last_rvs.get(&ok).is_some_and(|prev| prev == &rv) {
                    continue;
                }
                self.last_rvs.insert(ok.clone(), rv);
                let key = (ok.1, ok.2);
                self.deliver_event(kind, key, Some(Arc::new(val)));
            }
            self.drain_tap();
        }

        fn deliver_event(&mut self, kind: Kind, key: Key, obj: Option<Arc<Value>>) {
            let gcs: Vec<Arc<GatewayClass>> = self
                .kinds
                .get(&Kind::GatewayClass)
                .map(|m| {
                    m.cached()
                        .iter()
                        .filter_map(|v| serde_json::from_value((**v).clone()).ok())
                        .map(Arc::new)
                        .collect()
                })
                .unwrap_or_default();
            let gws: Vec<Arc<Gateway>> = self
                .kinds
                .get(&Kind::Gateway)
                .map(|m| {
                    m.cached()
                        .iter()
                        .filter_map(|v| serde_json::from_value((**v).clone()).ok())
                        .map(Arc::new)
                        .collect()
                })
                .unwrap_or_default();
            let btlss: Vec<Arc<BackendTLSPolicy>> = self
                .kinds
                .get(&Kind::BackendTLSPolicy)
                .map(|m| {
                    m.cached()
                        .iter()
                        .filter_map(|v| serde_json::from_value((**v).clone()).ok())
                        .map(Arc::new)
                        .collect()
                })
                .unwrap_or_default();

            let (deps, owners) = {
                let m = self.kinds.get(&kind).expect("kind present");
                let caches = WatchCaches {
                    gateway_classes: &|| gcs.clone(),
                    gateways: &|| gws.clone(),
                    backend_tls_policies: &|| btlss.clone(),
                    template: &self.template,
                };
                let deps = m.cache_then(&key, obj.as_ref(), &self.store, &caches);
                let owners = m.owners(&key, obj.as_ref());
                (deps, owners)
            };
            self.kinds
                .get_mut(&kind)
                .expect("kind present")
                .deliver(key, obj, &self.store);
            for (dk, dkey) in deps.into_iter().chain(owners) {
                if let Some(m) = self.kinds.get_mut(&dk) {
                    m.sched_mut().queue.insert(dkey);
                }
            }
        }

        fn drain_bus(&mut self) -> bool {
            let mut progressed = false;
            let kinds: Vec<Kind> = self.kinds.keys().copied().collect();
            for k in kinds {
                while !self.kinds[&k].sched().pending.is_empty() {
                    self.kinds.get_mut(&k).expect("kind").bus(&self.store);
                    progressed = true;
                }
            }
            progressed
        }

        async fn reconcile_one(&mut self, client: &kube::Client, kind: Kind, key: &Key) {
            let ctx = Arc::new(ReconcileContext {
                store: Arc::clone(&self.store),
                client: client.clone(),
            });
            let (obj_opt, desc_gone) = {
                let m = self.kinds.get(&kind).expect("kind");
                (m.cached_value(key), m.cached_value(key).is_none())
            };
            if desc_gone {
                self.kinds.get(&kind).expect("kind").gone(&self.store, key);
                self.drain_tap();
                return;
            }
            let obj = obj_opt.expect("checked above");
            let res = self.kinds[&kind]
                .reconcile_obj_async(&obj, ctx, &self.template)
                .await;
            if let Err(err) = res
                && crate::registry::is_not_found(&err)
            {
                self.kinds.get(&kind).expect("kind").gone(&self.store, key);
            }
            self.drain_tap();
        }

        async fn drain_system(&mut self, client: &kube::Client, namespaces: &[String]) {
            let kinds: Vec<Kind> = self.kinds.keys().copied().collect();
            // Stage 0 -> 2 sync gates mirror Sim startup.
            for round in 0..40 {
                let mut did_work = false;
                for &k in &kinds {
                    let prev_rvs = self.last_rvs.clone();
                    self.sync_watch(client, k, namespaces).await;
                    if self.last_rvs != prev_rvs {
                        did_work = true;
                    }
                }
                if self.drain_bus() {
                    did_work = true;
                }
                for &k in &kinds {
                    while let Some(key) = self
                        .kinds
                        .get_mut(&k)
                        .and_then(|m| m.sched_mut().queue.pop_first())
                    {
                        self.reconcile_one(client, k, &key).await;
                        did_work = true;
                    }
                }
                if round == 0 && !self.store.policy_inputs_synced() {
                    self.store.mark_policy_inputs_synced();
                    if self.kinds.contains_key(&Kind::GatewayClass) {
                        let live_gc_names: std::collections::HashSet<String> = self
                            .kinds
                            .get(&Kind::GatewayClass)
                            .map(|m| {
                                m.cached()
                                    .iter()
                                    .filter_map(|v| {
                                        v["metadata"]["name"].as_str().map(str::to_string)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let lkg_ns = crate::tls_policy::controller_namespace();
                        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
                            &self.store,
                            &live_gc_names,
                            &lkg_ns,
                        );
                        self.drain_tap();
                    }
                    did_work = true;
                }
                if round == 1 && !self.store.parents_synced() {
                    self.store.mark_parents_synced();
                    for &k in &kinds {
                        if let Some(m) = self.kinds.get_mut(&k) {
                            let cached_keys: Vec<Key> = m
                                .cached()
                                .iter()
                                .filter_map(|v| {
                                    let ns = v["metadata"]["namespace"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string();
                                    let name = v["metadata"]["name"].as_str()?.to_string();
                                    Some((ns, name))
                                })
                                .collect();
                            m.sched_mut().queue.extend(cached_keys);
                        }
                    }
                    did_work = true;
                }
                if !did_work {
                    return;
                }
            }
            panic!("real controller replay did not settle within 40 rounds");
        }
    }

    async fn run_live_trace(trace: &ReplayTrace) {
        let client = live_client().await;
        let world = (trace.world)();
        let lkg_ns = crate::tls_policy::controller_namespace();
        let namespaces = vec![
            "infra".to_string(),
            "apps".to_string(),
            "backend-ns".to_string(),
            lkg_ns.clone(),
        ];

        let mut initial_objects: Vec<(ObjKey, Value)> =
            (trace.initial_objects)().into_iter().collect();
        // Create any seeded Namespace first (e.g. `apps` with labels) so we don't hit 409.
        initial_objects.sort_by_key(|(k, _)| if k.0 == "namespaces" { 0u8 } else { 1u8 });
        let seeded_namespaces: BTreeSet<String> = initial_objects
            .iter()
            .filter(|(k, _)| k.0 == "namespaces")
            .map(|(k, _)| k.2.clone())
            .collect();
        cleanup_cluster(&client).await;
        for ns in &namespaces {
            if !seeded_namespaces.contains(ns) {
                ensure_namespace(&client, ns).await;
            }
        }
        if trace.needs_fixed_class {
            let api = api_for(&client, "gatewayclasses", "");
            let gc: DynamicObject =
                serde_json::from_value(world::gateway_class_object()).expect("gc");
            let _ = api.create(&PostParams::default(), &gc).await;
        }

        // Seed initial objects onto the real API server (namespaces first).
        for (key, val) in initial_objects {
            let api = api_for(&client, &key.0, &key.1);
            if key.0 == "namespaces" && api.get_opt(&key.2).await.unwrap_or(None).is_some() {
                let labels = val["metadata"]["labels"].clone();
                api.patch(
                    &key.2,
                    &PatchParams::default(),
                    &Patch::Merge(json!({"metadata": {"labels": labels}})),
                )
                .await
                .unwrap_or_else(|e| panic!("seed patch {key:?}: {e}"));
                continue;
            }
            let obj: DynamicObject = serde_json::from_value(val).expect("seed obj");
            api.create(&PostParams::default(), &obj)
                .await
                .unwrap_or_else(|e| panic!("seed create {key:?}: {e}"));
        }

        let mut real = RealController::new(&world);

        for step in &trace.steps {
            match step {
                ReplayStep::User(action) => {
                    let key = &action.key;
                    let api = api_for(&client, &key.0, &key.1);
                    match &action.op {
                        Op::Create => {
                            let val = world.templates.get(key).expect("template").clone();
                            let obj: DynamicObject = serde_json::from_value(val).expect("obj");
                            api.create(&PostParams::default(), &obj)
                                .await
                                .unwrap_or_else(|e| panic!("create {key:?}: {e}"));
                        }
                        Op::Delete => {
                            delete_if_exists_and_wait(&client, key).await;
                        }
                        Op::DeleteForeground => {
                            api.patch(
                                &key.2,
                                &PatchParams::default(),
                                &Patch::Merge(json!({
                                    "metadata": { "finalizers": [REPLAY_FINALIZER] }
                                })),
                            )
                            .await
                            .unwrap_or_else(|e| panic!("add finalizer {key:?}: {e}"));
                            let _ = api
                                .delete(&key.2, &DeleteParams::default())
                                .await
                                .unwrap_or_else(|e| panic!("delete fg {key:?}: {e}"));
                        }
                        Op::Edit(label) => {
                            let patch = world
                                .edits
                                .get(&(key.clone(), Arc::clone(label)))
                                .expect("edit patch");
                            api.patch(&key.2, &PatchParams::default(), &Patch::Merge(patch))
                                .await
                                .unwrap_or_else(|e| panic!("edit {key:?} [{label}]: {e}"));
                        }
                    }
                }
                ReplayStep::Finalize(key) => {
                    delete_if_exists_and_wait(&client, key).await;
                    // Allow k3s GC controller a brief moment to reap owned objects.
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                ReplayStep::SyncWatch(kind) => {
                    real.sync_watch(&client, *kind, &namespaces).await;
                }
                ReplayStep::Reconcile(kind, key) => {
                    real.reconcile_one(&client, *kind, key).await;
                }
                ReplayStep::DrainSystem => {
                    real.drain_system(&client, &namespaces).await;
                }
            }
        }

        let tracked: BTreeSet<String> = world
            .kinds
            .iter()
            .map(|k| k.resource().to_string())
            .collect();
        let real_objs = snapshot_objects(&client, &world, &namespaces).await;
        let real_obs = extract_observable(&real.store, &real_objs, &tracked);

        let trace_cloned = trace.clone();
        let model_obs = tokio::task::spawn_blocking(move || {
            let h = Harness::new();
            run_model_trace(&trace_cloned, &h)
        })
        .await
        .expect("model trace thread panicked");

        cleanup_cluster(&client).await;

        if let Err(diffs) = compare_observables(&model_obs, &real_obs) {
            panic!(
                "REPLAY DIFF on trace `{}` ({} difference(s)):\n{}",
                trace.name,
                diffs.len(),
                diffs.join("\n")
            );
        }
        eprintln!(
            "replay `{}`: model and real k3s observables match!",
            trace.name
        );
    }

    fn find_trace(name: &str) -> ReplayTrace {
        selected_traces()
            .into_iter()
            .find(|t| t.name == name)
            .expect("trace exists")
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_tcp_empty_create_and_settle() {
        run_live_trace(&find_trace("tcp_empty_create_and_settle")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_tcp_foreground_delete_gateway() {
        run_live_trace(&find_trace("tcp_foreground_delete_gateway")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_tcp_route_spec_edit_detach_reattach() {
        run_live_trace(&find_trace("tcp_route_spec_edit_detach_reattach")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_http_two_parent_route_failover() {
        run_live_trace(&find_trace("http_two_parent_route_failover")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_listener_set_and_reference_grant() {
        run_live_trace(&find_trace("listener_set_and_reference_grant")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_reference_grant_cross_namespace() {
        run_live_trace(&find_trace("reference_grant_cross_namespace")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_backend_tls_policy_and_configmap_edit() {
        run_live_trace(&find_trace("backend_tls_policy_and_configmap_edit")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_namespace_label_selector_toggle() {
        run_live_trace(&find_trace("namespace_label_selector_toggle")).await;
    }

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_policy_gateway_class_and_lkg_secret() {
        run_live_trace(&find_trace("policy_gateway_class_and_lkg_secret")).await;
    }
}
