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
    pub(crate) lkg_secret: PersistedLkgSecret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PersistedLkgEntry {
    Valid(Box<crate::tls_policy::LkgPolicyRecord>),
    /// Error category only; never holds raw Secret bytes or JSON payload text.
    Invalid(&'static str),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PersistedLkgSecret {
    pub(crate) present: bool,
    pub(crate) entries: BTreeMap<String, PersistedLkgEntry>,
}

/// Observable captured after a settled `DrainSystem` checkpoint (or final step).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayCheckpoint {
    pub(crate) step_index: usize,
    pub(crate) observable: ReplayObservable,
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
            "template.spec.volumes[0].projected.defaultMode" => val.as_u64() == Some(0o644),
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

fn uid_replacements(
    objects: &BTreeMap<ObjKey, Value>,
    scope_reps: &[(String, String)],
) -> Vec<(String, String)> {
    let mut prefix_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut gws = Vec::new();
    for (key, obj) in objects {
        if key.0 == "gateways"
            && let Some(uid) = obj["metadata"]["uid"].as_str()
        {
            let prefix8: String = uid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(8)
                .collect::<String>()
                .to_ascii_lowercase();
            if prefix8.len() == 8 {
                *prefix_counts.entry(prefix8.clone()).or_insert(0) += 1;
            }
            gws.push((key, uid, prefix8));
        }
    }

    let mut pairs = Vec::new();
    for (key, uid, prefix8) in gws {
        let logical_ns = normalize_uids(&key.1, scope_reps);
        let full_tok = format!("<gw-uid:{logical_ns}/{}>", key.2);
        let pfx_tok = format!("<gw-uid8:{logical_ns}/{}>", key.2);
        // Replace longest string first so full UID / provisioned name is never
        // half-replaced by a shared 8-char prefix (e.g. model gw-a and gw-b both
        // start with incarnation `00000001`).
        pairs.push((uid.to_string(), full_tok));
        if prefix8.len() == 8 {
            let prov_name = crate::reconcilers::provisioner::object_name(&key.2, uid);
            if let Some(base) = prov_name.strip_suffix(&format!("-{prefix8}")) {
                pairs.push((prov_name.clone(), format!("{base}-{pfx_tok}")));
            }
            if prefix_counts.get(&prefix8) == Some(&1) {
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
    if out.starts_with("listener_sets:") {
        const INT_PREFIX: &str = "creation_timestamp: ";
        let mut c = 0;
        while let Some(rel) = out[c..].find(INT_PREFIX) {
            let start = c + rel;
            let digits_start = start + INT_PREFIX.len();
            let digits_len = out[digits_start..]
                .bytes()
                .take_while(u8::is_ascii_digit)
                .count();
            if digits_len > 0 {
                let replacement = "creation_timestamp: <ts>";
                out.replace_range(start..digits_start + digits_len, replacement);
                c = start + replacement.len();
            } else {
                c = digits_start;
            }
        }
    }
    out
}

fn normalize_digits_after(raw: &str, prefix: &str, suffix: &str, replacement: &str) -> String {
    let mut out = raw.to_string();
    let mut cursor = 0;
    while let Some(rel) = out[cursor..].find(prefix) {
        let start = cursor + rel;
        let digits_start = start + prefix.len();
        let digits_len = out[digits_start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let end = digits_start + digits_len;
        if digits_len > 0 && out[end..].starts_with(suffix) {
            let full_end = end + suffix.len();
            out.replace_range(start..full_end, replacement);
            cursor = start + replacement.len();
        } else {
            cursor = digits_start;
        }
    }
    out
}

fn normalize_policy_rv_messages(raw: &str) -> String {
    let out = normalize_digits_after(raw, "(rv=", ")", "(rv=<rv>)");
    normalize_digits_after(&out, "cm_rv=", ",", "cm_rv=<rv>,")
}

fn normalize_embedded_cm_rv(line: &str) -> String {
    normalize_digits_after(line, r#"\"cm_rv\":\""#, r#"\""#, r#"\"cm_rv\":\"<rv>\""#)
}

fn strip_namespace_label_entry(line: &str, key_prefix: &str) -> String {
    let mut out = line.to_string();
    let mut cursor = 0;
    while let Some(rel) = out[cursor..].find(key_prefix) {
        let start = cursor + rel;
        let val_start = start + key_prefix.len();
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

fn strip_replay_injected_namespace_labels(line: &str) -> String {
    if !line.starts_with("namespace_labels:") {
        return line.to_string();
    }
    let out = strip_namespace_label_entry(line, "\"kubernetes.io/metadata.name\": \"");
    strip_namespace_label_entry(&out, "\"minkgw.dev/esr-replay-run\": \"")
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
            let line = normalize_policy_rv_messages(&line);
            strip_replay_injected_namespace_labels(&line)
        })
        .collect::<Vec<_>>()
        .join("\n");
    if raw.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

fn extract_lkg_secret(
    objects: &BTreeMap<ObjKey, Value>,
    lkg_ns: &str,
    scope_reps: &[(String, String)],
) -> PersistedLkgSecret {
    let key = (
        "secrets".to_string(),
        lkg_ns.to_string(),
        crate::tls_policy::LKG_SECRET_NAME.to_string(),
    );
    let Some(obj) = objects.get(&key) else {
        return PersistedLkgSecret::default();
    };
    let Ok(secret) = serde_json::from_value::<k8s_openapi::api::core::v1::Secret>(obj.clone())
    else {
        return PersistedLkgSecret {
            present: true,
            entries: BTreeMap::from([(
                "<secret>".to_string(),
                PersistedLkgEntry::Invalid("secret decode failed"),
            )]),
        };
    };
    let mut entries = BTreeMap::new();
    for (raw_key, k8s_openapi::ByteString(bytes)) in secret.data.unwrap_or_default() {
        let logical_key = normalize_uids(&raw_key, scope_reps);
        let entry = match std::str::from_utf8(&bytes) {
            Err(_) => PersistedLkgEntry::Invalid("non-utf8 payload"),
            Ok(raw_str) => match crate::tls_policy::parse_lkg_record(raw_str, &raw_key) {
                Err(_) => PersistedLkgEntry::Invalid("invalid lkg record"),
                Ok(mut rec) => {
                    if !rec.cm_rv.is_empty() && rec.cm_rv.bytes().all(|b| b.is_ascii_digit()) {
                        rec.cm_rv = "<rv>".to_string();
                    }
                    rec.gateway_class = normalize_uids(&rec.gateway_class, scope_reps);
                    rec.cm_namespace = normalize_uids(&rec.cm_namespace, scope_reps);
                    PersistedLkgEntry::Valid(Box::new(rec))
                }
            },
        };
        entries.insert(logical_key, entry);
    }
    PersistedLkgSecret {
        present: true,
        entries,
    }
}

fn compare_lkg_secret(
    model: &PersistedLkgSecret,
    real: &PersistedLkgSecret,
    diffs: &mut Vec<String>,
) {
    if model.present != real.present {
        diffs.push(format!(
            "lkg_secret presence mismatch: model={} real={}",
            model.present, real.present
        ));
        return;
    }
    let all_keys: BTreeSet<&String> = model.entries.keys().chain(real.entries.keys()).collect();
    for k in all_keys {
        match (model.entries.get(k), real.entries.get(k)) {
            (Some(_), None) => {
                diffs.push(format!("lkg_secret[{k}] missing on real server"));
            }
            (None, Some(_)) => {
                diffs.push(format!("lkg_secret[{k}] unexpected on real server"));
            }
            (Some(PersistedLkgEntry::Invalid(m)), Some(PersistedLkgEntry::Invalid(r))) => {
                if m != r {
                    diffs.push(format!(
                        "lkg_secret[{k}] error category mismatch: model={m} real={r}"
                    ));
                }
            }
            (Some(PersistedLkgEntry::Valid(_)), Some(PersistedLkgEntry::Invalid(r))) => {
                diffs.push(format!(
                    "lkg_secret[{k}] invalid on real server ({r}); model entry is valid"
                ));
            }
            (Some(PersistedLkgEntry::Invalid(m)), Some(PersistedLkgEntry::Valid(_))) => {
                diffs.push(format!(
                    "lkg_secret[{k}] valid on real server; model entry is invalid ({m})"
                ));
            }
            (Some(PersistedLkgEntry::Valid(m)), Some(PersistedLkgEntry::Valid(r))) => {
                if m.version != r.version {
                    diffs.push(format!("lkg_secret[{k}].version mismatch"));
                }
                if m.gateway_class != r.gateway_class {
                    diffs.push(format!("lkg_secret[{k}].gateway_class mismatch"));
                }
                if m.cm_namespace != r.cm_namespace {
                    diffs.push(format!("lkg_secret[{k}].cm_namespace mismatch"));
                }
                if m.cm_name != r.cm_name {
                    diffs.push(format!("lkg_secret[{k}].cm_name mismatch"));
                }
                if m.cm_rv != r.cm_rv {
                    diffs.push(format!("lkg_secret[{k}].cm_rv mismatch"));
                }
                if m.policy.enforce_digest != r.policy.enforce_digest {
                    diffs.push(format!("lkg_secret[{k}].policy.enforce_digest mismatch"));
                }
                if m.policy.audit_digest != r.policy.audit_digest {
                    diffs.push(format!("lkg_secret[{k}].policy.audit_digest mismatch"));
                }
                if m.policy.enforce != r.policy.enforce {
                    diffs.push(format!("lkg_secret[{k}].policy.enforce mismatch"));
                }
                if m.policy.audit != r.policy.audit {
                    diffs.push(format!("lkg_secret[{k}].policy.audit mismatch"));
                }
            }
            (None, None) => {}
        }
    }
}

pub(crate) fn extract_observable_scoped(
    store: &ConfigStore,
    objects: &BTreeMap<ObjKey, Value>,
    tracked_resources: &BTreeSet<String>,
    lkg_ns: &str,
    scope_reps: &[(String, String)],
) -> ReplayObservable {
    let mut reps = scope_reps.to_vec();
    reps.extend(uid_replacements(objects, scope_reps));
    reps.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let lkg_secret = extract_lkg_secret(objects, lkg_ns, scope_reps);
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
                let normalized = normalize_policy_rv_messages(
                    &s.replace(&lkg_prefix, "retaining prior policy ("),
                );
                if normalized != s {
                    st = serde_json::from_str(&normalized).unwrap_or(st);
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
        lkg_secret,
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

fn parse_store_sections(dump: &str) -> (BTreeMap<&str, &str>, Vec<&str>) {
    let mut sections = BTreeMap::new();
    let mut unsectioned = Vec::new();
    for line in dump.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some((name, body)) = line.split_once(": ") {
            sections.insert(name, body);
        } else {
            unsectioned.push(line);
        }
    }
    (sections, unsectioned)
}

fn diff_store_dumps(model: &str, real: &str, diffs: &mut Vec<String>) {
    if model == real {
        return;
    }
    let before = diffs.len();
    let (m_secs, m_unsec) = parse_store_sections(model);
    let (r_secs, r_unsec) = parse_store_sections(real);
    let all_sections: BTreeSet<&str> = m_secs.keys().chain(r_secs.keys()).copied().collect();
    for section in all_sections {
        let is_secret = section == "secrets";
        match (m_secs.get(section), r_secs.get(section)) {
            (Some(m), Some(r)) if m != r => {
                if is_secret {
                    diffs.push(
                        "store_dump section `secrets` mismatch (cached Secret payload values redacted)"
                            .to_string(),
                    );
                } else {
                    diffs.push(format!(
                        "store_dump section `{section}` mismatch:\n  model: {m}\n  real:  {r}"
                    ));
                }
            }
            (Some(m), None) => {
                if is_secret {
                    diffs.push(
                        "store_dump section `secrets` missing on real server (cached Secret payload values redacted)"
                            .to_string(),
                    );
                } else {
                    diffs.push(format!(
                        "store_dump section `{section}` missing on real server (model={m})"
                    ));
                }
            }
            (None, Some(r)) => {
                if is_secret {
                    diffs.push(
                        "store_dump section `secrets` unexpected on real server (cached Secret payload values redacted)"
                            .to_string(),
                    );
                } else {
                    diffs.push(format!(
                        "store_dump section `{section}` unexpected on real server (real={r})"
                    ));
                }
            }
            _ => {}
        }
    }
    if m_unsec != r_unsec {
        diffs.push("store_dump unsectioned lines differ".to_string());
    }
    if diffs.len() == before {
        diffs.push("store_dump mismatch (whitespace or line-order difference)".to_string());
    }
}

pub(crate) fn compare_observables(
    model: &ReplayObservable,
    real: &ReplayObservable,
) -> Result<(), Vec<String>> {
    let mut diffs = Vec::new();
    diff_store_dumps(&model.store_dump, &real.store_dump, &mut diffs);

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

    compare_lkg_secret(&model.lkg_secret, &real.lkg_secret, &mut diffs);

    if diffs.is_empty() { Ok(()) } else { Err(diffs) }
}

pub(crate) fn compare_checkpoints(
    model: &[ReplayCheckpoint],
    real: &[ReplayCheckpoint],
) -> Result<(), Vec<String>> {
    let mut diffs = Vec::new();
    if model.len() != real.len() {
        diffs.push(format!(
            "checkpoint count mismatch: model={} real={}",
            model.len(),
            real.len()
        ));
    }
    for (idx, (m, r)) in model.iter().zip(real.iter()).enumerate() {
        if m.step_index != r.step_index {
            diffs.push(format!(
                "checkpoint #{idx}: step_index mismatch: model={} real={}",
                m.step_index, r.step_index
            ));
            continue;
        }
        if let Err(cp_diffs) = compare_observables(&m.observable, &r.observable) {
            for d in cp_diffs {
                diffs.push(format!("checkpoint #{idx} (step {}): {d}", m.step_index));
            }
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

fn backend_endpoint_slice_objects() -> BTreeMap<ObjKey, Value> {
    BTreeMap::from([
        (world::svc_key(), world::service_object()),
        (world::route_key(), world::route_object()),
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
        ReplayTrace {
            name: "backend_endpoint_slice_lifecycle",
            world: World::backend_endpoint_slice,
            initial_objects: backend_endpoint_slice_objects,
            needs_fixed_class: true,
            steps: vec![
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::create(world::backend_eps_key())),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::edit(
                    world::backend_eps_key(),
                    world::EDIT_EPS_ADDRESS,
                )),
                ReplayStep::DrainSystem,
                ReplayStep::User(UserAction::delete(world::backend_eps_key())),
                ReplayStep::DrainSystem,
            ],
        },
    ]
}

fn snapshot_model_checkpoint(
    sim: &Sim,
    tracked: &BTreeSet<String>,
    lkg_ns: &str,
    step_index: usize,
) -> ReplayCheckpoint {
    let objs: BTreeMap<ObjKey, Value> = sim
        .cluster
        .objects
        .iter()
        .map(|(k, v)| (k.clone(), (**v).clone()))
        .collect();
    ReplayCheckpoint {
        step_index,
        observable: extract_observable_scoped(&sim.store, &objs, tracked, lkg_ns, &[]),
    }
}

fn run_model_trace(trace: &ReplayTrace, h: &Harness) -> Vec<ReplayCheckpoint> {
    let world = Arc::new((trace.world)());
    let lkg_ns = crate::tls_policy::controller_namespace();
    let tracked: BTreeSet<String> = world
        .kinds
        .iter()
        .map(|k| k.resource().to_string())
        .collect();
    let mut initial = BTreeMap::new();
    let mut tmp_cluster = crate::esr_model::api_server::Cluster::default();
    for (k, v) in (trace.initial_objects)() {
        tmp_cluster.create(k, v);
    }
    initial.extend(tmp_cluster.objects);
    let mut sim = Sim::starting_in(Arc::clone(&world), &initial, 0, true);
    sim.cluster.rv = tmp_cluster.rv;
    sim.cluster.incarnations = tmp_cluster.incarnations;

    let mut checkpoints = Vec::new();
    let mut last_captured = false;
    for (step_index, step) in trace.steps.iter().enumerate() {
        last_captured = false;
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
                checkpoints.push(snapshot_model_checkpoint(
                    &sim, &tracked, &lkg_ns, step_index,
                ));
                last_captured = true;
            }
        }
    }
    if !last_captured {
        checkpoints.push(snapshot_model_checkpoint(
            &sim,
            &tracked,
            &lkg_ns,
            trace.steps.len().saturating_sub(1),
        ));
    }
    checkpoints
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn mock_http_response(status: u16, body: &Value) -> http::Response<kube::client::Body> {
        let bytes = serde_json::to_vec(body).expect("json");
        http::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(kube::client::Body::from(bytes))
            .expect("response")
    }

    fn k8s_not_found(kind: &str, name: &str) -> Value {
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": format!("{kind} \"{name}\" not found"),
            "reason": "NotFound",
            "code": 404
        })
    }

    fn k8s_server_error() -> Value {
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": "injected transient 500",
            "reason": "InternalError",
            "code": 500
        })
    }

    fn k8s_forbidden(path: &str) -> Value {
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": format!("forbidden delete on {path}"),
            "reason": "Forbidden",
            "code": 403
        })
    }

    #[test]
    fn offline_replay_traces_match_model_self_consistency() {
        let h = Harness::new();
        for trace in selected_traces() {
            let cps1 = run_model_trace(&trace, &h);
            let cps2 = run_model_trace(&trace, &h);
            if let Err(diffs) = compare_checkpoints(&cps1, &cps2) {
                panic!(
                    "trace {} was not deterministic against model:\n{}",
                    trace.name,
                    diffs.join("\n")
                );
            }
        }
    }

    #[test]
    fn selected_traces_cover_all_twelve_modelled_kinds_and_deliver_endpoint_slice() {
        let traces = selected_traces();
        let covered: BTreeSet<Kind> = traces.iter().flat_map(|t| (t.world)().kinds).collect();
        let expected: BTreeSet<Kind> = [
            Kind::GatewayClass,
            Kind::Gateway,
            Kind::ListenerSet,
            Kind::HttpRoute,
            Kind::TcpRoute,
            Kind::Service,
            Kind::EndpointSlice,
            Kind::ReferenceGrant,
            Kind::BackendTLSPolicy,
            Kind::ConfigMap,
            Kind::Secret,
            Kind::Namespace,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            covered, expected,
            "selected replay traces must cover all 12 modelled kinds"
        );

        let h = Harness::new();
        let eps_trace = traces
            .into_iter()
            .find(|t| t.name == "backend_endpoint_slice_lifecycle")
            .expect("EndpointSlice trace exists");
        let cps = run_model_trace(&eps_trace, &h);
        assert_eq!(cps.len(), 4, "expected 4 DrainSystem checkpoints");
        assert!(!cps[0].observable.store_dump.contains("10.244.0.10"));
        assert!(cps[1].observable.store_dump.contains("10.244.0.10"));
        assert_eq!(
            cps[1]
                .observable
                .generations
                .get("endpointslices apps/backend-eps"),
            Some(&1)
        );
        assert!(cps[2].observable.store_dump.contains("10.244.0.20"));
        assert!(!cps[2].observable.store_dump.contains("10.244.0.10"));
        assert_eq!(
            cps[2]
                .observable
                .generations
                .get("endpointslices apps/backend-eps"),
            Some(&2)
        );
        assert!(!cps[3].observable.store_dump.contains("10.244.0.20"));
        assert!(
            !cps[3]
                .observable
                .generations
                .contains_key("endpointslices apps/backend-eps")
        );
    }

    #[test]
    fn compare_checkpoints_detects_middle_snapshot_drift_when_final_matches() {
        let h = Harness::new();
        let trace = selected_traces()
            .into_iter()
            .find(|t| t.name == "tcp_route_spec_edit_detach_reattach")
            .expect("trace exists");
        let model = run_model_trace(&trace, &h);
        assert_eq!(model.len(), 3, "expected initial, detached, reattached");
        let mut real = model.clone();
        real[1]
            .observable
            .store_dump
            .push_str("# route never detached\n");
        assert_eq!(
            compare_observables(&model[2].observable, &real[2].observable),
            Ok(())
        );
        let errs = compare_checkpoints(&model, &real).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("checkpoint #1 (step 2)") && e.contains("store_dump")),
            "expected middle checkpoint failure referencing step 2, got: {errs:?}"
        );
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
            lkg_secret: PersistedLkgSecret::default(),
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
    fn observable_diff_detects_persisted_lkg_secret_mismatch_without_dumping_secret() {
        use crate::tls_policy::{
            CanonicalRuleSet, CanonicalTlsPolicy, LKG_SECRET_NAME, LkgPolicyRecord,
        };
        let make_lkg_obj = |ns: &str, cm_name: &str, cm_rv: &str, blocked: &[&str]| -> Value {
            let audit = CanonicalRuleSet {
                min_tls_version: minkgw_types::TLS1_2.to_string(),
                blocked_key_algorithms: blocked.iter().map(|s| (*s).to_string()).collect(),
                min_rsa_bits: 0,
                kx_groups: Vec::new(),
                signature_algorithms: Vec::new(),
                cipher_suites: Vec::new(),
                exempt_frontend: false,
                exempt_backend: false,
            };
            let policy = CanonicalTlsPolicy::from_rule_sets(None, Some(audit)).expect("policy");
            let rec = LkgPolicyRecord {
                version: LkgPolicyRecord::CURRENT_VERSION,
                gateway_class: "minkgw".into(),
                cm_namespace: ns.into(),
                cm_name: cm_name.into(),
                cm_rv: cm_rv.into(),
                policy,
            };
            let raw_json = serde_json::to_vec(&rec).expect("serialize lkg");
            let b64 = serde_json::to_value(k8s_openapi::ByteString(raw_json)).expect("b64");
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": LKG_SECRET_NAME, "namespace": ns},
                "data": {"minkgw": b64}
            })
        };

        let store = ConfigStore::new_for_model();
        let tracked = BTreeSet::new();
        let secret_key = ("secrets".into(), "minkgw".into(), LKG_SECRET_NAME.into());
        let objs_m = BTreeMap::from([(
            secret_key.clone(),
            make_lkg_obj("minkgw", "policy-a", "12", &["P-256"]),
        )]);
        let objs_same_diff_rv = BTreeMap::from([(
            secret_key.clone(),
            make_lkg_obj("minkgw", "policy-a", "999", &["P-256"]),
        )]);
        let objs_diff_cm = BTreeMap::from([(
            secret_key.clone(),
            make_lkg_obj("minkgw", "secret-sentinel-cm", "12", &["P-256"]),
        )]);
        let objs_diff_audit = BTreeMap::from([(
            secret_key,
            make_lkg_obj("minkgw", "policy-a", "12", &["RSA"]),
        )]);

        let obs_m = extract_observable_scoped(&store, &objs_m, &tracked, "minkgw", &[]);
        let obs_rv = extract_observable_scoped(&store, &objs_same_diff_rv, &tracked, "minkgw", &[]);
        let obs_cm = extract_observable_scoped(&store, &objs_diff_cm, &tracked, "minkgw", &[]);
        let obs_audit =
            extract_observable_scoped(&store, &objs_diff_audit, &tracked, "minkgw", &[]);
        let obs_missing =
            extract_observable_scoped(&store, &BTreeMap::new(), &tracked, "minkgw", &[]);

        // Identical store dumps; only numeric cm_rv differs -> passes.
        assert_eq!(obs_m.store_dump, obs_rv.store_dump);
        assert!(compare_observables(&obs_m, &obs_rv).is_ok());

        // Differing cm_name fails naming field, without dumping secret JSON/base64/value.
        assert_eq!(obs_m.store_dump, obs_cm.store_dump);
        let errs = compare_observables(&obs_m, &obs_cm).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("lkg_secret[minkgw].cm_name")),
            "{errs:?}"
        );
        assert!(
            errs.iter().all(|e| !e.contains("secret-sentinel-cm")),
            "must not leak secret payload values: {errs:?}"
        );

        // Differing audit rules fail naming policy.audit/audit_digest.
        let errs = compare_observables(&obs_m, &obs_audit).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("lkg_secret[minkgw].policy.audit")),
            "{errs:?}"
        );

        // Enforce policy rules: matching passes, differing enforce fails naming
        // policy.enforce and policy.enforce_digest without leaking secret JSON.
        let make_enforce_lkg = |blocked: &[&str]| -> Value {
            let enforce = CanonicalRuleSet {
                min_tls_version: minkgw_types::TLS1_3.to_string(),
                blocked_key_algorithms: blocked.iter().map(|s| (*s).to_string()).collect(),
                min_rsa_bits: 0,
                kx_groups: Vec::new(),
                signature_algorithms: Vec::new(),
                cipher_suites: Vec::new(),
                exempt_frontend: false,
                exempt_backend: false,
            };
            let policy = CanonicalTlsPolicy::from_rule_sets(Some(enforce), None).expect("policy");
            let rec = LkgPolicyRecord {
                version: LkgPolicyRecord::CURRENT_VERSION,
                gateway_class: "minkgw".into(),
                cm_namespace: "minkgw".into(),
                cm_name: "policy-a".into(),
                cm_rv: "12".into(),
                policy,
            };
            let raw_json = serde_json::to_vec(&rec).expect("serialize lkg");
            let b64 = serde_json::to_value(k8s_openapi::ByteString(raw_json)).expect("b64");
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": LKG_SECRET_NAME, "namespace": "minkgw"},
                "data": {"minkgw": b64}
            })
        };
        let enf_p256 = BTreeMap::from([(
            ("secrets".into(), "minkgw".into(), LKG_SECRET_NAME.into()),
            make_enforce_lkg(&["P-256"]),
        )]);
        let enf_rsa = BTreeMap::from([(
            ("secrets".into(), "minkgw".into(), LKG_SECRET_NAME.into()),
            make_enforce_lkg(&["RSA"]),
        )]);
        let obs_enf_p256 = extract_observable_scoped(&store, &enf_p256, &tracked, "minkgw", &[]);
        let obs_enf_rsa = extract_observable_scoped(&store, &enf_rsa, &tracked, "minkgw", &[]);
        assert!(compare_observables(&obs_enf_p256, &obs_enf_p256).is_ok());
        let enf_errs = compare_observables(&obs_enf_p256, &obs_enf_rsa).unwrap_err();
        assert!(
            enf_errs
                .iter()
                .any(|e| e.contains("lkg_secret[minkgw].policy.enforce_digest")),
            "{enf_errs:?}"
        );
        assert!(
            enf_errs
                .iter()
                .any(|e| e.contains("lkg_secret[minkgw].policy.enforce")),
            "{enf_errs:?}"
        );
        assert!(
            enf_errs.iter().all(|e| !e.contains("P-256")),
            "must not leak secret payload values: {enf_errs:?}"
        );

        // Missing persisted Secret fails on presence mismatch.
        let errs = compare_observables(&obs_m, &obs_missing).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("lkg_secret presence mismatch")),
            "{errs:?}"
        );
    }

    #[test]
    fn checkpoint_diagnostics_omit_cached_secret_sentinel_on_store_mismatch() {
        let model_sentinel = "CACHED-SECRET-SENTINEL-98765";
        let real_sentinel = "CACHED-SECRET-SENTINEL-REAL-54321";
        let sec_key = crate::store::NamespacedName {
            namespace: "infra".into(),
            name: "tls-cert".into(),
        };

        let store_m = ConfigStore::new_for_model();
        let store_r = ConfigStore::new_for_model();
        store_m.secrets.insert(
            sec_key.clone(),
            crate::store::SecretState::from_secret(
                std::collections::HashMap::from([("tls.key".into(), model_sentinel.to_string())]),
                None,
            ),
        );
        store_r.secrets.insert(
            sec_key.clone(),
            crate::store::SecretState::from_secret(
                std::collections::HashMap::from([("tls.key".into(), model_sentinel.to_string())]),
                None,
            ),
        );
        store_m.namespace_labels.insert(
            "apps".into(),
            BTreeMap::from([("team".into(), "alpha".into())]),
        );
        store_r.namespace_labels.insert(
            "apps".into(),
            BTreeMap::from([("team".into(), "beta".into())]),
        );

        let tracked = BTreeSet::new();
        let empty = BTreeMap::new();
        let cp_m = ReplayCheckpoint {
            step_index: 0,
            observable: extract_observable_scoped(&store_m, &empty, &tracked, "minkgw", &[]),
        };
        let cp_r = ReplayCheckpoint {
            step_index: 0,
            observable: extract_observable_scoped(&store_r, &empty, &tracked, "minkgw", &[]),
        };
        let errs = compare_checkpoints(&[cp_m], &[cp_r]).unwrap_err();
        assert!(
            errs.iter().any(|e| {
                e.contains("checkpoint #0 (step 0):")
                    && e.contains("store_dump section `namespace_labels` mismatch")
            }),
            "{errs:?}"
        );
        assert!(
            errs.iter().all(|e| !e.contains(model_sentinel)),
            "must not leak cached Secret sentinel on unrelated store diff: {errs:?}"
        );

        // Now align namespace_labels and mutate only the cached Secret payload.
        store_r.namespace_labels.insert(
            "apps".into(),
            BTreeMap::from([("team".into(), "alpha".into())]),
        );
        store_r.secrets.insert(
            sec_key,
            crate::store::SecretState::from_secret(
                std::collections::HashMap::from([("tls.key".into(), real_sentinel.to_string())]),
                None,
            ),
        );
        let cp_m2 = ReplayCheckpoint {
            step_index: 0,
            observable: extract_observable_scoped(&store_m, &empty, &tracked, "minkgw", &[]),
        };
        let cp_r2 = ReplayCheckpoint {
            step_index: 0,
            observable: extract_observable_scoped(&store_r, &empty, &tracked, "minkgw", &[]),
        };
        let errs = compare_checkpoints(&[cp_m2], &[cp_r2]).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("store_dump section `secrets` mismatch")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .all(|e| !e.contains(model_sentinel) && !e.contains(real_sentinel)),
            "must not leak cached Secret sentinels on secrets diff: {errs:?}"
        );
    }

    #[test]
    fn k3s_default_allowlist_and_store_normalizers_stay_strict() {
        let model = ReplayObservable {
            store_dump: concat!(
                "http_routes: [(\"apps/hr\", { generation: 1, creation_timestamp: None })]\n",
                "listener_sets: [(\"infra/ls\", { generation: 1, creation_timestamp: 0 })]\n",
                "gateway_classes: [(\"minkgw\", \"ConfigMap minkgw/tls-policy (rv=1) active; retaining prior policy (cm_rv=1, audit_digest=abc)\")]\n",
                "secrets: [(minkgw/lkg, {\"minkgw\": \"{\\\"cm_rv\\\":\\\"1\\\",\\\"audit_digest\\\":\\\"abc\\\"}\"})]\n",
                "namespace_labels: [(\"apps\", {\"team\": \"alpha\"})]\n",
            )
            .into(),
            statuses: BTreeMap::from([(
                "gatewayclasses /minkgw".into(),
                json!({"conditions": [{"message": "ConfigMap minkgw/tls-policy (rv=1) active; retaining prior policy (cm_rv=1, audit_digest=abc)"}]}),
            )]),
            provisioned_specs: BTreeMap::from([
                (
                    "services infra/minkgw-gw".into(),
                    json!({"type": "LoadBalancer", "ports": [{"port": 80}]}),
                ),
                (
                    "deployments infra/minkgw-gw".into(),
                    json!({"template": {"spec": {"containers": [{"name": "dp", "livenessProbe": {"httpGet": {"port": 9090}}, "readinessProbe": {"httpGet": {"port": 9090}}}], "volumes": [{"name": "controller-token", "projected": {"sources": []}}]}}}),
                ),
            ]),
            generations: BTreeMap::new(),
            lkg_secret: PersistedLkgSecret::default(),
        };

        let mut real = model.clone();
        real.store_dump = concat!(
            "http_routes: [(\"apps/hr\", { generation: 1, creation_timestamp: Some(Time(2026-12-20T14:46:42Z)) })]\n",
            "listener_sets: [(\"infra/ls\", { generation: 1, creation_timestamp: 1797783584 })]\n",
            "gateway_classes: [(\"minkgw\", \"ConfigMap minkgw/tls-policy (rv=1022) active; retaining LKG policy from minkgw-tls-policy-lkg (cm_rv=1022, audit_digest=abc)\")]\n",
            "secrets: [(minkgw/lkg, {\"minkgw\": \"{\\\"cm_rv\\\":\\\"775\\\",\\\"audit_digest\\\":\\\"abc\\\"}\"})]\n",
            "namespace_labels: [(\"apps\", {\"kubernetes.io/metadata.name\": \"apps\", \"minkgw.dev/esr-replay-run\": \"deadbeef\", \"team\": \"alpha\"})]\n",
        )
        .into();
        real.statuses.insert(
            "gatewayclasses /minkgw".into(),
            json!({"conditions": [{"message": "ConfigMap minkgw/tls-policy (rv=1022) active; retaining LKG policy from minkgw-tls-policy-lkg (cm_rv=1022, audit_digest=abc)"}]}),
        );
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
                        "volumes": [{
                            "name": "controller-token",
                            "projected": {"sources": [], "defaultMode": 420},
                        }],
                    }
                }
            }),
        );

        let mut norm_model = model.clone();
        norm_model.store_dump = normalize_store_dump(&model.store_dump, &[]);
        norm_model.statuses.insert(
            "gatewayclasses /minkgw".into(),
            serde_json::from_str(&normalize_policy_rv_messages(
                &model.statuses["gatewayclasses /minkgw"].to_string(),
            ))
            .unwrap(),
        );
        let mut norm_real = real.clone();
        norm_real.store_dump = normalize_store_dump(&real.store_dump, &[]);
        let lkg_prefix = format!(
            "retaining LKG policy from {} (",
            crate::tls_policy::LKG_SECRET_NAME
        );
        norm_real.statuses.insert(
            "gatewayclasses /minkgw".into(),
            serde_json::from_str(&normalize_policy_rv_messages(
                &real.statuses["gatewayclasses /minkgw"]
                    .to_string()
                    .replace(&lkg_prefix, "retaining prior policy ("),
            ))
            .unwrap(),
        );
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

        let mut wrong_mode = norm_real.clone();
        wrong_mode
            .provisioned_specs
            .get_mut("deployments infra/minkgw-gw")
            .unwrap()["template"]["spec"]["volumes"][0]["projected"]["defaultMode"] = json!(0o777);
        let errs = compare_observables(&norm_model, &wrong_mode).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("defaultMode")), "{errs:?}");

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

        let mut wrong_digest = norm_real.clone();
        wrong_digest.store_dump = normalize_store_dump(
            &real
                .store_dump
                .replace(r#"\"audit_digest\":\"abc\""#, r#"\"audit_digest\":\"xyz\""#),
            &[],
        );
        assert!(compare_observables(&norm_model, &wrong_digest).is_err());

        // Non-numeric policy rv drift or status message change must still fail.
        let mut wrong_rv_msg = norm_real;
        wrong_rv_msg.store_dump = normalize_store_dump(
            &real
                .store_dump
                .replace("(rv=1022)", "(rv=bad)")
                .replace("audit_digest=abc", "audit_digest=xyz"),
            &[],
        );
        assert!(compare_observables(&norm_model, &wrong_rv_msg).is_err());
    }

    #[tokio::test]
    async fn live_client_requires_explicit_replay_kubeconfig_env() {
        for raw in [None, Some(""), Some("   ")] {
            let err = live::load_replay_client_from_path(raw)
                .await
                .err()
                .expect("must refuse missing/blank replay kubeconfig");
            assert!(
                err.contains(live::REPLAY_KUBECONFIG_ENV),
                "unexpected error: {err}"
            );
        }
    }

    #[tokio::test]
    async fn unmarked_cluster_and_collisions_receive_zero_writes() {
        let scope = live::ReplayRunScope::with_run_id("minkgw", "testrun01");
        let run_apps = scope.live_ns("apps").to_string();
        let run_gc = scope.class_name.clone();

        for (case, marker_resp, existing_ns, existing_gc) in [
            ("missing_marker", None, None, None),
            ("marker_false", Some("false"), None, None),
            ("ns_collision", Some("true"), Some(run_apps.as_str()), None),
            ("gc_collision", Some("true"), None, Some(run_gc.as_str())),
        ] {
            let writes = Arc::new(AtomicUsize::new(0));
            let writes_c = Arc::clone(&writes);
            let existing_ns = existing_ns.map(str::to_string);
            let existing_gc = existing_gc.map(str::to_string);
            let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let writes_c = Arc::clone(&writes_c);
                let existing_ns = existing_ns.clone();
                let existing_gc = existing_gc.clone();
                async move {
                    if method != http::Method::GET {
                        writes_c.fetch_add(1, Ordering::SeqCst);
                    }
                    if path
                        == format!(
                            "/api/v1/namespaces/{}/configmaps/{}",
                            live::DISPOSABLE_MARKER_NAMESPACE,
                            live::DISPOSABLE_MARKER_CONFIGMAP
                        )
                    {
                        return Ok::<_, std::convert::Infallible>(match marker_resp {
                            Some(val) => mock_http_response(
                                200,
                                &json!({
                                    "apiVersion": "v1",
                                    "kind": "ConfigMap",
                                    "metadata": {
                                        "name": live::DISPOSABLE_MARKER_CONFIGMAP,
                                        "namespace": live::DISPOSABLE_MARKER_NAMESPACE,
                                    },
                                    "data": { live::DISPOSABLE_MARKER_KEY: val }
                                }),
                            ),
                            None => mock_http_response(
                                404,
                                &k8s_not_found("configmaps", live::DISPOSABLE_MARKER_CONFIGMAP),
                            ),
                        });
                    }
                    if let Some(ref ns) = existing_ns
                        && path == format!("/api/v1/namespaces/{ns}")
                    {
                        return Ok(mock_http_response(
                            200,
                            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}}),
                        ));
                    }
                    if let Some(ref gc) = existing_gc
                        && path == format!("/apis/gateway.networking.k8s.io/v1/gatewayclasses/{gc}")
                    {
                        return Ok(mock_http_response(
                            200,
                            &json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": {"name": gc}}),
                        ));
                    }
                    Ok(mock_http_response(404, &k8s_not_found("resource", &path)))
                }
            });
            let client = kube::Client::new(svc, "default");
            let err = match marker_resp {
                Some("true") => {
                    live::verify_disposable_cluster(&client)
                        .await
                        .expect("disposable cluster");
                    live::verify_no_collisions(&client, &scope)
                        .await
                        .expect_err(case)
                }
                _ => live::verify_disposable_cluster(&client)
                    .await
                    .expect_err(case),
            };
            assert!(!err.is_empty(), "{case}");
            assert_eq!(
                writes.load(Ordering::SeqCst),
                0,
                "case `{case}` must issue zero writes before refusing"
            );
        }
    }

    fn is_k8s_collection_path(path: &str) -> bool {
        let Some(trimmed) = path.strip_prefix('/') else {
            return false;
        };
        let segments: Vec<&str> = trimmed.split('/').collect();
        let tail = match segments.as_slice() {
            ["api", version, tail @ ..] if !version.is_empty() => tail,
            ["apis", group, version, tail @ ..] if !group.is_empty() && !version.is_empty() => tail,
            _ => return false,
        };
        const NAMESPACED_COLLECTIONS: &[&str] = &[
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
            "endpointslices",
            "services",
            "configmaps",
            "secrets",
        ];
        const CLUSTER_COLLECTIONS: &[&str] = &["gatewayclasses", "namespaces"];
        match tail {
            ["namespaces", ns, resource] if !ns.is_empty() => {
                NAMESPACED_COLLECTIONS.contains(resource)
            }
            [resource] => {
                NAMESPACED_COLLECTIONS.contains(resource) || CLUSTER_COLLECTIONS.contains(resource)
            }
            _ => false,
        }
    }

    fn mock_k8s_get_status_and_body(store: &BTreeMap<String, Value>, path: &str) -> (u16, Value) {
        if let Some(obj) = store.get(path) {
            return (200, obj.clone());
        }
        if is_k8s_collection_path(path) {
            let prefix = format!("{path}/");
            let items: Vec<Value> = store
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix) && !k[prefix.len()..].contains('/'))
                .map(|(_, v)| v.clone())
                .collect();
            return (
                200,
                json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}),
            );
        }
        (404, k8s_not_found("resource", path))
    }

    fn mock_k8s_get_response(
        store: &BTreeMap<String, Value>,
        path: &str,
    ) -> http::Response<kube::client::Body> {
        let (status, body) = mock_k8s_get_status_and_body(store, path);
        mock_http_response(status, &body)
    }

    #[test]
    fn mock_k8s_get_distinguishes_collection_paths_from_items_named_like_collections() {
        let store = BTreeMap::new();
        for path in [
            "/apis/gateway.networking.k8s.io/v1/namespaces/test/gateways",
            "/api/v1/namespaces/test/secrets",
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
            "/api/v1/namespaces",
        ] {
            let (status, body) = mock_k8s_get_status_and_body(&store, path);
            assert_eq!(status, 200, "collection path {path}");
            assert_eq!(body["kind"], "List", "collection path {path}");
            assert_eq!(body["items"], json!([]), "collection path {path}");
            assert_eq!(
                mock_k8s_get_response(&store, path).status(),
                http::StatusCode::OK,
                "collection path {path}"
            );
        }
        for path in [
            "/apis/gateway.networking.k8s.io/v1/namespaces/test/gateways/services",
            "/api/v1/namespaces/test/secrets/services",
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/services",
            "/api/v1/namespaces/services",
            "/api/v1/namespaces/test/namespaces",
            "/unknown/gateways",
        ] {
            let (status, body) = mock_k8s_get_status_and_body(&store, path);
            assert_eq!(status, 404, "non-collection path {path}");
            assert_eq!(body["reason"], "NotFound", "non-collection path {path}");
            assert_eq!(
                mock_k8s_get_response(&store, path).status(),
                http::StatusCode::NOT_FOUND,
                "non-collection path {path}"
            );
        }
    }

    #[tokio::test]
    async fn cleanup_run_preserves_unrelated_objects_and_deletes_only_owned_fixtures() {
        let scope = live::ReplayRunScope::with_run_id("minkgw", "cleanrun1");
        let run_infra = scope.live_ns("infra").to_string();
        let run_lkg = scope.live_lkg_ns().to_string();
        let run_apps = scope.live_ns("apps").to_string();
        let run_backend = scope.live_ns("backend-ns").to_string();
        let run_gc = scope.class_name.clone();
        let gw_uid = "11111111-2222-3333-4444-555555555555".to_string();
        let lkg_path = format!(
            "/api/v1/namespaces/{run_lkg}/secrets/{}",
            crate::tls_policy::LKG_SECRET_NAME
        );

        // Store mock cluster objects keyed by HTTP item path.
        let objects: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::from([
            // Unrelated shared-cluster objects that must NEVER be touched.
            (
                "/api/v1/namespaces/apps/secrets/prod-db".into(),
                json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "prod-db", "namespace": "apps"}}),
            ),
            (
                "/apis/gateway.networking.k8s.io/v1/gatewayclasses/minkgw".into(),
                json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": {"name": "minkgw"}}),
            ),
            // Run-owned namespaces.
            (
                format!("/api/v1/namespaces/{run_infra}"),
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": run_infra, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanrun1"}}}),
            ),
            (
                format!("/api/v1/namespaces/{run_apps}"),
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": run_apps, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanrun1"}}}),
            ),
            (
                format!("/api/v1/namespaces/{run_backend}"),
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": run_backend, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanrun1"}}}),
            ),
            (
                format!("/api/v1/namespaces/{run_lkg}"),
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": run_lkg, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanrun1"}}}),
            ),
            // Owned Gateway, Gateway-owned Deployment, and run-owned GatewayClass.
            (
                format!("/apis/gateway.networking.k8s.io/v1/namespaces/{run_infra}/gateways/gw"),
                json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": run_infra, "uid": gw_uid, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanrun1"}}}),
            ),
            (
                format!("/apis/apps/v1/namespaces/{run_infra}/deployments/minkgw-gw-11111111"),
                json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "minkgw-gw-11111111", "namespace": run_infra, "ownerReferences": [{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "name": "gw", "uid": gw_uid}]}}),
            ),
            // Unlabelled LKG Secret carrying a sibling class key -> must survive cleanup_run.
            (
                lkg_path.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": crate::tls_policy::LKG_SECRET_NAME, "namespace": run_lkg},
                    "data": {"other-class": "c2libGluZy1wb2xpY3k="}
                }),
            ),
            (
                format!("/apis/gateway.networking.k8s.io/v1/gatewayclasses/{run_gc}"),
                json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": {"name": run_gc, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanrun1"}}}),
            ),
            // Unrelated object inside a run-owned namespace -> both object and namespace must survive.
            (
                format!("/api/v1/namespaces/{run_apps}/secrets/unrelated-secret"),
                json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "unrelated-secret", "namespace": run_apps}}),
            ),
            // Unrelated PVC as the ONLY object inside run_backend (unlisted kind) -> must never be cascade-deleted.
            (
                format!("/api/v1/namespaces/{run_backend}/persistentvolumeclaims/unrelated-pvc"),
                json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "unrelated-pvc", "namespace": run_backend}}),
            ),
            // Unrelated Secret named default-token-example inside run_infra -> must never be skipped into a namespace DELETE.
            (
                format!("/api/v1/namespaces/{run_infra}/secrets/default-token-example"),
                json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "default-token-example", "namespace": run_infra}}),
            ),
        ])));

        let objects_c = Arc::clone(&objects);
        let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let deleted_paths_c = Arc::clone(&deleted_paths);
        let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let objects_c = Arc::clone(&objects_c);
            let deleted_paths_c = Arc::clone(&deleted_paths_c);
            async move {
                let mut store = objects_c.lock().unwrap();
                match method {
                    http::Method::GET => {
                        Ok::<_, std::convert::Infallible>(mock_k8s_get_response(&store, &path))
                    }
                    http::Method::DELETE => {
                        deleted_paths_c.lock().unwrap().push(path.clone());
                        store.remove(&path);
                        Ok(mock_http_response(200, &json!({"status": "Success"})))
                    }
                    _ => panic!("unexpected HTTP method {method} on {path}"),
                }
            }
        });
        let client = kube::Client::new(svc, "default");
        let owned_uids = BTreeSet::from([gw_uid]);
        live::cleanup_run(&client, &scope, &owned_uids)
            .await
            .expect("cleanup succeeds");

        let deleted = deleted_paths.lock().unwrap();
        assert!(
            !deleted.iter().any(|p| {
                p.starts_with("/api/v1/namespaces/")
                    && !p["/api/v1/namespaces/".len()..].contains('/')
            }),
            "cleanup_run must never DELETE namespaces (got {deleted:?})"
        );

        let remaining = objects.lock().unwrap();
        // Owned fixtures are removed.
        assert!(!remaining.contains_key(&format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{run_infra}/gateways/gw"
        )));
        assert!(!remaining.contains_key(&format!(
            "/apis/apps/v1/namespaces/{run_infra}/deployments/minkgw-gw-11111111"
        )));
        assert!(!remaining.contains_key(&format!(
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{run_gc}"
        )));

        // Unrelated objects, unlabelled LKG Secret with sibling key, and all run namespaces survive.
        let lkg_obj = remaining
            .get(&lkg_path)
            .expect("unlabelled LKG Secret must survive cleanup_run");
        assert_eq!(
            lkg_obj.pointer("/data/other-class").and_then(Value::as_str),
            Some("c2libGluZy1wb2xpY3k=")
        );
        assert!(remaining.contains_key("/api/v1/namespaces/apps/secrets/prod-db"));
        assert!(remaining.contains_key("/apis/gateway.networking.k8s.io/v1/gatewayclasses/minkgw"));
        assert!(remaining.contains_key(&format!(
            "/api/v1/namespaces/{run_apps}/secrets/unrelated-secret"
        )));
        assert!(remaining.contains_key(&format!(
            "/api/v1/namespaces/{run_backend}/persistentvolumeclaims/unrelated-pvc"
        )));
        assert!(remaining.contains_key(&format!(
            "/api/v1/namespaces/{run_infra}/secrets/default-token-example"
        )));
        assert!(remaining.contains_key(&format!("/api/v1/namespaces/{run_infra}")));
        assert!(remaining.contains_key(&format!("/api/v1/namespaces/{run_apps}")));
        assert!(remaining.contains_key(&format!("/api/v1/namespaces/{run_backend}")));
        assert!(remaining.contains_key(&format!("/api/v1/namespaces/{run_lkg}")));
    }

    #[tokio::test]
    async fn cleanup_run_and_delete_propagate_forbidden_confirm_and_timeout_errors() {
        let scope = live::ReplayRunScope::with_run_id("minkgw", "cleanerr1");
        let run_infra = scope.live_ns("infra").to_string();
        let run_gc = scope.class_name.clone();
        let gw_path =
            format!("/apis/gateway.networking.k8s.io/v1/namespaces/{run_infra}/gateways/gw");
        let gc_path = format!("/apis/gateway.networking.k8s.io/v1/gatewayclasses/{run_gc}");

        // Case 1: 403 on GatewayClass DELETE still deletes Gateway and returns only the 403 error.
        let objects_1: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::from(
            [
                (
                    format!("/api/v1/namespaces/{run_infra}"),
                    json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": run_infra, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanerr1"}}}),
                ),
                (
                    gw_path.clone(),
                    json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": run_infra, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanerr1"}}}),
                ),
                (
                    gc_path.clone(),
                    json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": {"name": run_gc, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanerr1"}}}),
                ),
            ],
        )));
        let obj1_c = Arc::clone(&objects_1);
        let gc_path_c = gc_path.clone();
        let svc1 = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let obj1_c = Arc::clone(&obj1_c);
            let gc_path_c = gc_path_c.clone();
            async move {
                let mut store = obj1_c.lock().unwrap();
                match method {
                    http::Method::GET => {
                        Ok::<_, std::convert::Infallible>(mock_k8s_get_response(&store, &path))
                    }
                    http::Method::DELETE => {
                        if path == gc_path_c {
                            return Ok(mock_http_response(403, &k8s_forbidden(&path)));
                        }
                        store.remove(&path);
                        Ok(mock_http_response(200, &json!({"status": "Success"})))
                    }
                    _ => panic!("unexpected HTTP method {method} on {path}"),
                }
            }
        });
        let client1 = kube::Client::new(svc1, "default");
        let err1 = live::cleanup_run(&client1, &scope, &BTreeSet::new())
            .await
            .expect_err("403 on GatewayClass DELETE must fail cleanup");
        assert!(
            err1.contains("DELETE")
                && err1.contains(&run_gc)
                && (err1.contains("403") || err1.contains("Forbidden"))
                && !err1.contains("timed out")
                && !err1.contains("; "),
            "expected only the 403 GatewayClass DELETE error, got: {err1}"
        );
        {
            let rem1 = objects_1.lock().unwrap();
            assert!(!rem1.contains_key(&gw_path));
            assert!(rem1.contains_key(&gc_path));
        }

        // Case 2: 500 during confirmation GET after DELETE must fail cleanup.
        let objects_2: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::from(
            [
                (
                    format!("/api/v1/namespaces/{run_infra}"),
                    json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": run_infra, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanerr1"}}}),
                ),
                (
                    gw_path.clone(),
                    json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": run_infra, "labels": {live::REPLAY_OWNER_LABEL_KEY: "cleanerr1"}}}),
                ),
            ],
        )));
        let obj2_c = Arc::clone(&objects_2);
        let gw_path_c = gw_path.clone();
        let gw_deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gw_deleted_c = Arc::clone(&gw_deleted);
        let svc2 = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let obj2_c = Arc::clone(&obj2_c);
            let gw_path_c = gw_path_c.clone();
            let gw_deleted_c = Arc::clone(&gw_deleted_c);
            async move {
                let mut store = obj2_c.lock().unwrap();
                match method {
                    http::Method::GET => {
                        if path == gw_path_c && gw_deleted_c.load(Ordering::SeqCst) {
                            return Ok::<_, std::convert::Infallible>(mock_http_response(
                                500,
                                &k8s_server_error(),
                            ));
                        }
                        Ok(mock_k8s_get_response(&store, &path))
                    }
                    http::Method::DELETE => {
                        if path == gw_path_c {
                            gw_deleted_c.store(true, Ordering::SeqCst);
                        }
                        store.remove(&path);
                        Ok(mock_http_response(200, &json!({"status": "Success"})))
                    }
                    _ => panic!("unexpected HTTP method {method} on {path}"),
                }
            }
        });
        let client2 = kube::Client::new(svc2, "default");
        let err2 = live::cleanup_run(&client2, &scope, &BTreeSet::new())
            .await
            .expect_err("500 on confirmation GET must fail cleanup");
        assert!(
            err2.contains("confirm GET")
                && (err2.contains("500") || err2.contains("InternalError"))
                && !err2.contains("timed out")
                && !err2.contains("; "),
            "expected only the 500 confirm GET error, got: {err2}"
        );

        // Case 3: exhausting deletion wait poll budget must return timeout error.
        let svc3 = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let method = req.method().clone();
            let run_infra = run_infra.clone();
            async move {
                match method {
                    http::Method::GET => Ok::<_, std::convert::Infallible>(mock_http_response(
                        200,
                        &json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": {"name": "stuck", "namespace": run_infra}}),
                    )),
                    http::Method::DELETE => {
                        Ok(mock_http_response(200, &json!({"status": "Success"})))
                    }
                    _ => panic!("unexpected HTTP method {method}"),
                }
            }
        });
        let client3 = kube::Client::new(svc3, "default");
        let err3 = live::delete_if_exists_and_wait_with_budget(
            &client3,
            &(
                "gateways".into(),
                scope.live_ns("infra").to_string(),
                "stuck".into(),
            ),
            2,
            std::time::Duration::from_millis(1),
        )
        .await
        .expect_err("stuck deletion must time out");
        assert!(
            err3.contains("timed out"),
            "unexpected timeout error: {err3}"
        );
    }

    #[tokio::test]
    async fn sync_watch_and_snapshot_propagate_list_errors_without_synthetic_deletes() {
        let scope = live::ReplayRunScope::with_run_id("minkgw", "listerr01");
        let run_apps = scope.live_ns("apps").to_string();
        let svc_list_calls = Arc::new(AtomicUsize::new(0));
        let ns_list_calls = Arc::new(AtomicUsize::new(0));
        let svc_calls_c = Arc::clone(&svc_list_calls);
        let ns_calls_c = Arc::clone(&ns_list_calls);
        let run_apps_c = run_apps.clone();

        let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let path = req.uri().path().to_string();
            let svc_calls_c = Arc::clone(&svc_calls_c);
            let ns_calls_c = Arc::clone(&ns_calls_c);
            let run_apps_c = run_apps_c.clone();
            async move {
                if path == format!("/api/v1/namespaces/{run_apps_c}/services") {
                    let n = svc_calls_c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return Ok::<_, std::convert::Infallible>(mock_http_response(
                            200,
                            &json!({
                                "apiVersion": "v1",
                                "kind": "ServiceList",
                                "metadata": {"resourceVersion": "10"},
                                "items": [{
                                    "apiVersion": "v1",
                                    "kind": "Service",
                                    "metadata": {"name": "backend", "namespace": run_apps_c, "resourceVersion": "10"},
                                    "spec": {"ports": [{"port": 80, "protocol": "TCP"}]}
                                }]
                            }),
                        ));
                    }
                    return Ok(mock_http_response(500, &k8s_server_error()));
                }
                if path == "/api/v1/namespaces" {
                    let n = ns_calls_c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return Ok(mock_http_response(
                            200,
                            &json!({
                                "apiVersion": "v1",
                                "kind": "NamespaceList",
                                "metadata": {"resourceVersion": "11"},
                                "items": [{
                                    "apiVersion": "v1",
                                    "kind": "Namespace",
                                    "metadata": {"name": run_apps_c, "resourceVersion": "11", "labels": {"team": "alpha"}}
                                }]
                            }),
                        ));
                    }
                    return Ok(mock_http_response(500, &k8s_server_error()));
                }
                Ok(mock_http_response(
                    200,
                    &json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": []}),
                ))
            }
        });
        let client = kube::Client::new(svc, "default");
        let world = World::namespace_selector();
        let mut ctrl = live::RealController::new(&world, scope.clone());
        let namespaces = vec![run_apps.clone()];

        // First LIST succeeds and populates caches.
        ctrl.sync_watch(&client, Kind::Service, &namespaces)
            .await
            .expect("initial Service LIST");
        ctrl.sync_watch(&client, Kind::Namespace, &namespaces)
            .await
            .expect("initial Namespace LIST");
        let svc_key = (
            "services".to_string(),
            run_apps.clone(),
            "backend".to_string(),
        );
        let ns_key = ("namespaces".to_string(), String::new(), run_apps.clone());
        assert!(ctrl.has_cached_rv(&svc_key));
        assert!(ctrl.has_cached_rv(&ns_key));

        // Second LIST returns 500 -> must error with kind/namespace and keep cache intact.
        let svc_err = ctrl
            .sync_watch(&client, Kind::Service, &namespaces)
            .await
            .expect_err("500 Service LIST must fail");
        assert!(
            svc_err.contains("services") && svc_err.contains(&run_apps),
            "{svc_err}"
        );
        assert!(ctrl.has_cached_rv(&svc_key));

        let ns_err = ctrl
            .sync_watch(&client, Kind::Namespace, &namespaces)
            .await
            .expect_err("500 Namespace LIST must fail");
        assert!(ns_err.contains("namespaces"), "{ns_err}");
        assert!(ctrl.has_cached_rv(&ns_key));

        // snapshot_objects must also propagate the 500 LIST error.
        let snap_err = live::snapshot_objects(&client, &world, &scope, &namespaces)
            .await
            .expect_err("500 LIST in snapshot_objects must fail");
        assert!(
            snap_err.contains("services") || snap_err.contains("namespaces"),
            "{snap_err}"
        );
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

    pub(crate) const REPLAY_KUBECONFIG_ENV: &str = "MINKGW_ESR_REPLAY_KUBECONFIG";
    pub(crate) const DISPOSABLE_MARKER_NAMESPACE: &str = "kube-system";
    pub(crate) const DISPOSABLE_MARKER_CONFIGMAP: &str = "minkgw-esr-replay-disposable";
    pub(crate) const DISPOSABLE_MARKER_KEY: &str = "disposable";
    const DISPOSABLE_MARKER_VALUE: &str = "true";
    pub(crate) const REPLAY_OWNER_LABEL_KEY: &str = "minkgw.dev/esr-replay-run";

    static RUN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[derive(Clone, Debug)]
    pub(crate) struct ReplayRunScope {
        pub(crate) run_id: String,
        logical_lkg_ns: String,
        ns_map: BTreeMap<String, String>,
        pub(crate) class_name: String,
    }

    impl ReplayRunScope {
        pub(crate) fn new(logical_lkg_ns: &str) -> Self {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() & 0xffff_ffff)
                .unwrap_or(0);
            let seq = RUN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let run_id = format!("{secs:08x}-{:x}-{seq}", std::process::id());
            Self::with_run_id(logical_lkg_ns, &run_id)
        }

        pub(crate) fn with_run_id(logical_lkg_ns: &str, run_id: &str) -> Self {
            let mut ns_map = BTreeMap::new();
            for logical in ["infra", "apps", "backend-ns", logical_lkg_ns] {
                ns_map
                    .entry(logical.to_string())
                    .or_insert_with(|| format!("esr-{run_id}-{logical}"));
            }
            Self {
                run_id: run_id.to_string(),
                logical_lkg_ns: logical_lkg_ns.to_string(),
                ns_map,
                class_name: format!("esr-{run_id}-gc"),
            }
        }

        pub(crate) fn live_ns<'a>(&'a self, logical: &'a str) -> &'a str {
            self.ns_map
                .get(logical)
                .map(String::as_str)
                .unwrap_or(logical)
        }

        pub(crate) fn live_lkg_ns(&self) -> &str {
            self.live_ns(&self.logical_lkg_ns)
        }

        pub(crate) fn live_namespaces(&self) -> Vec<String> {
            self.ns_map.values().cloned().collect()
        }

        pub(crate) fn canonical_replacements(&self) -> Vec<(String, String)> {
            let mut pairs: Vec<(String, String)> = self
                .ns_map
                .iter()
                .map(|(logical, live)| (live.clone(), logical.clone()))
                .collect();
            pairs.push((self.class_name.clone(), "minkgw".to_string()));
            pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
            pairs
        }

        fn rewrite_ns_field(&self, v: &mut Value) {
            if let Some(s) = v.as_str()
                && let Some(live) = self.ns_map.get(s)
            {
                *v = Value::String(live.clone());
            }
        }

        fn rewrite_ref_namespaces(&self, obj: &mut Value) {
            if let Some(cls) = obj.pointer_mut("/spec/gatewayClassName")
                && cls.as_str() == Some("minkgw")
            {
                *cls = Value::String(self.class_name.clone());
            }
            if let Some(ns) = obj.pointer_mut("/spec/parametersRef/namespace") {
                self.rewrite_ns_field(ns);
            }
            if let Some(ns) = obj.pointer_mut("/spec/parentRef/namespace") {
                self.rewrite_ns_field(ns);
            }
            if let Some(refs) = obj
                .pointer_mut("/spec/parentRefs")
                .and_then(Value::as_array_mut)
            {
                for r in refs {
                    if let Some(ns) = r.get_mut("namespace") {
                        self.rewrite_ns_field(ns);
                    }
                }
            }
            if let Some(rules) = obj.pointer_mut("/spec/rules").and_then(Value::as_array_mut) {
                for rule in rules {
                    if let Some(brefs) = rule.get_mut("backendRefs").and_then(Value::as_array_mut) {
                        for b in brefs {
                            if let Some(ns) = b.get_mut("namespace") {
                                self.rewrite_ns_field(ns);
                            }
                        }
                    }
                }
            }
            if let Some(froms) = obj.pointer_mut("/spec/from").and_then(Value::as_array_mut) {
                for f in froms {
                    if let Some(ns) = f.get_mut("namespace") {
                        self.rewrite_ns_field(ns);
                    }
                }
            }
            if let Some(listeners) = obj
                .pointer_mut("/spec/listeners")
                .and_then(Value::as_array_mut)
            {
                for l in listeners {
                    if let Some(certs) = l
                        .pointer_mut("/tls/certificateRefs")
                        .and_then(Value::as_array_mut)
                    {
                        for c in certs {
                            if let Some(ns) = c.get_mut("namespace") {
                                self.rewrite_ns_field(ns);
                            }
                        }
                    }
                }
            }
            if let Some(cas) = obj
                .pointer_mut("/spec/validation/caCertificateRefs")
                .and_then(Value::as_array_mut)
            {
                for c in cas {
                    if let Some(ns) = c.get_mut("namespace") {
                        self.rewrite_ns_field(ns);
                    }
                }
            }
            if let Some(eps) = obj.pointer_mut("/endpoints").and_then(Value::as_array_mut) {
                for ep in eps {
                    if let Some(ns) = ep.pointer_mut("/targetRef/namespace") {
                        self.rewrite_ns_field(ns);
                    }
                }
            }
        }

        fn rewrite_key(&self, key: &ObjKey) -> ObjKey {
            match key.0.as_str() {
                "namespaces" => (
                    key.0.clone(),
                    String::new(),
                    self.live_ns(&key.2).to_string(),
                ),
                "gatewayclasses" if key.2 == "minkgw" => {
                    (key.0.clone(), String::new(), self.class_name.clone())
                }
                _ => (
                    key.0.clone(),
                    self.live_ns(&key.1).to_string(),
                    key.2.clone(),
                ),
            }
        }

        fn rewrite_object(&self, resource: &str, mut obj: Value) -> Value {
            if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                match resource {
                    "namespaces" => {
                        if let Some(name) = meta.get_mut("name") {
                            self.rewrite_ns_field(name);
                        }
                    }
                    "gatewayclasses" => {
                        if meta.get("name").and_then(Value::as_str) == Some("minkgw") {
                            meta.insert("name".into(), Value::String(self.class_name.clone()));
                        }
                    }
                    _ => {
                        if let Some(ns) = meta.get_mut("namespace") {
                            self.rewrite_ns_field(ns);
                        }
                    }
                }
                let labels = meta
                    .entry("labels")
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(label_map) = labels.as_object_mut() {
                    label_map.insert(
                        REPLAY_OWNER_LABEL_KEY.to_string(),
                        Value::String(self.run_id.clone()),
                    );
                }
            }
            self.rewrite_ref_namespaces(&mut obj);
            obj
        }

        fn rewrite_patch(&self, mut patch: Value) -> Value {
            self.rewrite_ref_namespaces(&mut patch);
            patch
        }
    }

    pub(crate) async fn load_replay_client_from_path(
        raw_path: Option<&str>,
    ) -> Result<kube::Client, String> {
        let path = raw_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "{REPLAY_KUBECONFIG_ENV} must point explicitly to a disposable replay cluster kubeconfig (refusing implicit default context)"
                )
            })?;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let kc = kube::config::Kubeconfig::read_from(path)
            .map_err(|e| format!("failed to read {REPLAY_KUBECONFIG_ENV}={path}: {e}"))?;
        let cfg =
            kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
                .await
                .map_err(|e| format!("invalid kubeconfig at {path}: {e}"))?;
        kube::Client::try_from(cfg)
            .map_err(|e| format!("failed to construct replay kube client from {path}: {e}"))
    }

    async fn live_client() -> kube::Client {
        let env_val = std::env::var(REPLAY_KUBECONFIG_ENV).ok();
        load_replay_client_from_path(env_val.as_deref())
            .await
            .unwrap_or_else(|e| panic!("{e}"))
    }

    pub(crate) async fn verify_disposable_cluster(client: &kube::Client) -> Result<(), String> {
        let cms = api_for(client, "configmaps", DISPOSABLE_MARKER_NAMESPACE);
        let cm = cms
            .get_opt(DISPOSABLE_MARKER_CONFIGMAP)
            .await
            .map_err(|e| format!("failed to check disposable-cluster marker ConfigMap: {e}"))?
            .ok_or_else(|| {
                format!(
                    "refusing live replay: missing ConfigMap {DISPOSABLE_MARKER_NAMESPACE}/{DISPOSABLE_MARKER_CONFIGMAP} with {DISPOSABLE_MARKER_KEY}={DISPOSABLE_MARKER_VALUE}"
                )
            })?;
        let val = cm
            .data
            .get("data")
            .and_then(|d| d.get(DISPOSABLE_MARKER_KEY))
            .and_then(Value::as_str);
        if val != Some(DISPOSABLE_MARKER_VALUE) {
            return Err(format!(
                "refusing live replay: {DISPOSABLE_MARKER_NAMESPACE}/{DISPOSABLE_MARKER_CONFIGMAP} {DISPOSABLE_MARKER_KEY} must equal {DISPOSABLE_MARKER_VALUE:?}"
            ));
        }
        Ok(())
    }

    pub(crate) async fn verify_no_collisions(
        client: &kube::Client,
        scope: &ReplayRunScope,
    ) -> Result<(), String> {
        let ns_api = api_for(client, "namespaces", "");
        for live_ns in scope.live_namespaces() {
            if ns_api
                .get_opt(&live_ns)
                .await
                .map_err(|e| format!("failed checking namespace collision for {live_ns}: {e}"))?
                .is_some()
            {
                return Err(format!(
                    "refusing live replay: run-owned namespace {live_ns} already exists"
                ));
            }
        }
        let gc_api = api_for(client, "gatewayclasses", "");
        if gc_api
            .get_opt(&scope.class_name)
            .await
            .map_err(|e| {
                format!(
                    "failed checking GatewayClass collision for {}: {e}",
                    scope.class_name
                )
            })?
            .is_some()
        {
            return Err(format!(
                "refusing live replay: run-owned GatewayClass {} already exists",
                scope.class_name
            ));
        }
        Ok(())
    }

    fn has_owner_label(obj: &DynamicObject, run_id: &str) -> bool {
        obj.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(REPLAY_OWNER_LABEL_KEY))
            .map(String::as_str)
            == Some(run_id)
    }

    fn is_owned_by_gateway_uids(obj: &DynamicObject, owned_uids: &BTreeSet<String>) -> bool {
        obj.metadata.owner_references.as_ref().is_some_and(|refs| {
            refs.iter()
                .any(|r| r.kind == "Gateway" && owned_uids.contains(&r.uid))
        })
    }

    async fn ensure_namespace(
        client: &kube::Client,
        scope: &ReplayRunScope,
        live_name: &str,
    ) -> Result<(), String> {
        let api = api_for(client, "namespaces", "");
        let obj: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": live_name,
                "labels": { REPLAY_OWNER_LABEL_KEY: scope.run_id }
            }
        }))
        .expect("ns obj");
        api.create(&PostParams::default(), &obj)
            .await
            .map_err(|e| format!("create run namespace {live_name}: {e}"))?;
        Ok(())
    }

    pub(crate) async fn delete_if_exists_and_wait_with_budget(
        client: &kube::Client,
        key: &ObjKey,
        max_polls: usize,
        poll_interval: std::time::Duration,
    ) -> Result<(), String> {
        let api = api_for(client, &key.0, &key.1);
        let existing = match api.get_opt(&key.2).await {
            Ok(Some(obj)) => obj,
            Ok(None) => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "GET {}/{} {} before delete failed: {e}",
                    key.0, key.1, key.2
                ));
            }
        };
        if existing
            .metadata
            .finalizers
            .as_ref()
            .is_some_and(|fs| fs.iter().any(|f| f == REPLAY_FINALIZER))
        {
            match api
                .patch(
                    &key.2,
                    &PatchParams::default(),
                    &Patch::Merge(json!({"metadata": {"finalizers": null}})),
                )
                .await
            {
                Ok(_) => {}
                Err(e) if crate::status::api_code(&e) == Some(404) => return Ok(()),
                Err(e) => {
                    return Err(format!(
                        "PATCH finalizers on {}/{} {} failed: {e}",
                        key.0, key.1, key.2
                    ));
                }
            }
        }
        match api.delete(&key.2, &DeleteParams::default()).await {
            Ok(_) => {}
            Err(e) if crate::status::api_code(&e) == Some(404) => return Ok(()),
            Err(e) => {
                return Err(format!("DELETE {}/{} {} failed: {e}", key.0, key.1, key.2));
            }
        }
        for _ in 0..max_polls {
            match api.get_opt(&key.2).await {
                Ok(None) => return Ok(()),
                Ok(Some(_)) => {}
                Err(e) => {
                    return Err(format!(
                        "confirm GET {}/{} {} after delete failed: {e}",
                        key.0, key.1, key.2
                    ));
                }
            }
            tokio::time::sleep(poll_interval).await;
        }
        Err(format!(
            "timed out waiting for deletion of {}/{} {}",
            key.0, key.1, key.2
        ))
    }

    async fn delete_if_exists_and_wait(client: &kube::Client, key: &ObjKey) -> Result<(), String> {
        delete_if_exists_and_wait_with_budget(
            client,
            key,
            200,
            std::time::Duration::from_millis(50),
        )
        .await
    }

    pub(crate) async fn cleanup_run(
        client: &kube::Client,
        scope: &ReplayRunScope,
        owned_gateway_uids: &BTreeSet<String>,
    ) -> Result<(), String> {
        let ns_api = api_for(client, "namespaces", "");
        let mut errors = Vec::new();

        for live_ns in scope.live_namespaces() {
            let existing_ns = match ns_api.get_opt(&live_ns).await {
                Ok(Some(ns)) => ns,
                Ok(None) => continue,
                Err(e) => {
                    errors.push(format!("GET namespace {live_ns} during cleanup: {e}"));
                    continue;
                }
            };
            if !has_owner_label(&existing_ns, &scope.run_id) {
                continue;
            }

            // Delete only verified run-owned fixtures (owner label or owned
            // Gateway ownerReferences); leave namespaces and unlabelled objects
            // (including PVCs, Jobs, and unlabelled LKG Secrets) to disposal of
            // the disposable cluster.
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
                "endpointslices",
                "services",
                "configmaps",
                "secrets",
            ] {
                let api = api_for(client, plural, &live_ns);
                let list = match api.list(&ListParams::default()).await {
                    Ok(list) => list,
                    Err(e) => {
                        errors.push(format!("LIST {plural} in {live_ns} during cleanup: {e}"));
                        continue;
                    }
                };
                for obj in list.items {
                    let Some(name) = obj.metadata.name.clone() else {
                        continue;
                    };
                    if (has_owner_label(&obj, &scope.run_id)
                        || is_owned_by_gateway_uids(&obj, owned_gateway_uids))
                        && let Err(err) = delete_if_exists_and_wait(
                            client,
                            &(plural.into(), live_ns.clone(), name),
                        )
                        .await
                    {
                        errors.push(err);
                    }
                }
            }
        }

        let gc_api = api_for(client, "gatewayclasses", "");
        match gc_api.get_opt(&scope.class_name).await {
            Ok(Some(gc)) if has_owner_label(&gc, &scope.run_id) => {
                if let Err(err) = delete_if_exists_and_wait(
                    client,
                    &(
                        "gatewayclasses".into(),
                        String::new(),
                        scope.class_name.clone(),
                    ),
                )
                .await
                {
                    errors.push(err);
                }
            }
            Ok(_) => {}
            Err(e) => errors.push(format!(
                "GET gatewayclass {} during cleanup: {e}",
                scope.class_name
            )),
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub(crate) async fn snapshot_objects(
        client: &kube::Client,
        world: &World,
        scope: &ReplayRunScope,
        tracked_namespaces: &[String],
    ) -> Result<BTreeMap<ObjKey, Value>, String> {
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

        let apps_live = scope.live_ns("apps");
        for plural in resources {
            let meta = resource_meta(&plural);
            if !meta.namespaced {
                let api = api_for(client, &plural, "");
                let list = api
                    .list(&ListParams::default())
                    .await
                    .map_err(|e| format!("snapshot LIST {plural} (cluster-scoped) failed: {e}"))?;
                for item in list.items {
                    if let Some(name) = item.metadata.name.clone() {
                        if plural == "namespaces" && name != apps_live {
                            continue;
                        }
                        if plural == "gatewayclasses" && name != scope.class_name {
                            continue;
                        }
                        let val = serde_json::to_value(item).expect("serialize obj");
                        out.insert((plural.clone(), String::new(), name), val);
                    }
                }
            } else {
                for ns in tracked_namespaces {
                    let api = api_for(client, &plural, ns);
                    let list = api.list(&ListParams::default()).await.map_err(|e| {
                        format!("snapshot LIST {plural} in namespace {ns} failed: {e}")
                    })?;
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
        Ok(out)
    }

    pub(crate) struct RealController {
        store: Arc<ConfigStore>,
        tap: broadcast::Receiver<(u64, crate::store::Event)>,
        kinds: BTreeMap<Kind, Box<dyn ModelKind>>,
        last_rvs: BTreeMap<ObjKey, String>,
        template: DataplaneTemplate,
        scope: ReplayRunScope,
    }

    impl RealController {
        pub(crate) fn new(world: &World, scope: ReplayRunScope) -> Self {
            let store = Arc::new(ConfigStore::new_for_model());
            if !world.kinds.contains(&Kind::GatewayClass) {
                store.gateway_classes.insert(
                    scope.class_name.clone(),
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
            let mut template = DataplaneTemplate::from_env();
            template.controller_namespace = scope.live_lkg_ns().to_string();
            Self {
                store,
                tap,
                kinds: world.kinds.iter().map(|&k| (k, new_model(k))).collect(),
                last_rvs: BTreeMap::new(),
                template,
                scope,
            }
        }

        pub(crate) fn has_cached_rv(&self, key: &ObjKey) -> bool {
            self.last_rvs.contains_key(key)
        }

        fn drain_tap(&mut self) {
            while let Ok((_, ev)) = self.tap.try_recv() {
                for m in self.kinds.values_mut().filter(|m| m.subscribed()) {
                    m.sched_mut().pending.push_back(ev.clone());
                }
            }
        }

        pub(crate) async fn sync_watch(
            &mut self,
            client: &kube::Client,
            kind: Kind,
            namespaces: &[String],
        ) -> Result<(), String> {
            let plural = kind.resource();
            let meta = resource_meta(plural);
            let mut live: BTreeMap<ObjKey, Value> = BTreeMap::new();
            let apps_live = self.scope.live_ns("apps");
            if !meta.namespaced {
                let api = api_for(client, plural, "");
                let list = api
                    .list(&ListParams::default())
                    .await
                    .map_err(|e| format!("LIST {plural} (cluster-scoped) failed: {e}"))?;
                for item in list.items {
                    if let Some(name) = item.metadata.name.clone() {
                        if plural == "namespaces" && name != apps_live {
                            continue;
                        }
                        if plural == "gatewayclasses" && name != self.scope.class_name {
                            continue;
                        }
                        live.insert(
                            (plural.into(), String::new(), name),
                            serde_json::to_value(item).expect("serialize"),
                        );
                    }
                }
            } else {
                for ns in namespaces {
                    let api = api_for(client, plural, ns);
                    let list = api
                        .list(&ListParams::default())
                        .await
                        .map_err(|e| format!("LIST {plural} in namespace {ns} failed: {e}"))?;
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
            Ok(())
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
            let lkg_ns = self.scope.live_lkg_ns().to_string();
            for k in kinds {
                while !self.kinds[&k].sched().pending.is_empty() {
                    self.kinds
                        .get_mut(&k)
                        .expect("kind")
                        .bus_with_lkg_ns(&self.store, &lkg_ns);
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
            let lkg_ns = self.scope.live_lkg_ns();
            if desc_gone {
                self.kinds
                    .get(&kind)
                    .expect("kind")
                    .gone_with_lkg_ns(&self.store, key, lkg_ns);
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
                self.kinds
                    .get(&kind)
                    .expect("kind")
                    .gone_with_lkg_ns(&self.store, key, lkg_ns);
            }
            self.drain_tap();
        }

        async fn drain_system(
            &mut self,
            client: &kube::Client,
            namespaces: &[String],
        ) -> Result<(), String> {
            let kinds: Vec<Kind> = self.kinds.keys().copied().collect();
            // Stage 0 -> 2 sync gates mirror Sim startup.
            for round in 0..40 {
                let mut did_work = false;
                for &k in &kinds {
                    let prev_rvs = self.last_rvs.clone();
                    self.sync_watch(client, k, namespaces).await?;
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
                        let lkg_ns = self.scope.live_lkg_ns();
                        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
                            &self.store,
                            &live_gc_names,
                            lkg_ns,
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
                    return Ok(());
                }
            }
            Err("real controller replay did not settle within 40 rounds".to_string())
        }
    }

    async fn run_live_trace_inner(
        client: &kube::Client,
        trace: &ReplayTrace,
        scope: &ReplayRunScope,
        owned_gateway_uids: &mut BTreeSet<String>,
    ) -> Result<Vec<ReplayCheckpoint>, String> {
        let world = (trace.world)();
        let namespaces = scope.live_namespaces();
        let tracked: BTreeSet<String> = world
            .kinds
            .iter()
            .map(|k| k.resource().to_string())
            .collect();
        let scope_reps = scope.canonical_replacements();

        let mut initial_objects: Vec<(ObjKey, Value)> =
            (trace.initial_objects)().into_iter().collect();
        // Create any seeded Namespace first (e.g. `apps` with labels) so we don't hit 409.
        initial_objects.sort_by_key(|(k, _)| if k.0 == "namespaces" { 0u8 } else { 1u8 });
        let seeded_namespaces: BTreeSet<String> = initial_objects
            .iter()
            .filter(|(k, _)| k.0 == "namespaces")
            .map(|(k, _)| scope.live_ns(&k.2).to_string())
            .collect();
        for ns in &namespaces {
            if !seeded_namespaces.contains(ns) {
                ensure_namespace(client, scope, ns).await?;
            }
        }
        if trace.needs_fixed_class {
            let api = api_for(client, "gatewayclasses", "");
            let gc_val = scope.rewrite_object("gatewayclasses", world::gateway_class_object());
            let gc: DynamicObject = serde_json::from_value(gc_val).expect("gc");
            api.create(&PostParams::default(), &gc)
                .await
                .map_err(|e| format!("create run GatewayClass {}: {e}", scope.class_name))?;
        }

        // Seed initial objects onto the real API server (namespaces first).
        for (key, val) in initial_objects {
            let live_key = scope.rewrite_key(&key);
            let live_val = scope.rewrite_object(&key.0, val);
            let api = api_for(client, &live_key.0, &live_key.1);
            let obj: DynamicObject = serde_json::from_value(live_val).expect("seed obj");
            let created = api
                .create(&PostParams::default(), &obj)
                .await
                .map_err(|e| format!("seed create {live_key:?}: {e}"))?;
            if live_key.0 == "gateways"
                && let Some(uid) = created.metadata.uid
            {
                owned_gateway_uids.insert(uid);
            }
        }

        let mut real = RealController::new(&world, scope.clone());
        let mut checkpoints = Vec::new();
        let mut last_captured = false;

        for (step_index, step) in trace.steps.iter().enumerate() {
            last_captured = false;
            match step {
                ReplayStep::User(action) => {
                    let live_key = scope.rewrite_key(&action.key);
                    let api = api_for(client, &live_key.0, &live_key.1);
                    match &action.op {
                        Op::Create => {
                            let val = world.templates.get(&action.key).expect("template").clone();
                            let live_val = scope.rewrite_object(&action.key.0, val);
                            let obj: DynamicObject = serde_json::from_value(live_val).expect("obj");
                            let created = api
                                .create(&PostParams::default(), &obj)
                                .await
                                .map_err(|e| format!("create {live_key:?}: {e}"))?;
                            if live_key.0 == "gateways"
                                && let Some(uid) = created.metadata.uid
                            {
                                owned_gateway_uids.insert(uid);
                            }
                        }
                        Op::Delete => {
                            delete_if_exists_and_wait(client, &live_key).await?;
                        }
                        Op::DeleteForeground => {
                            api.patch(
                                &live_key.2,
                                &PatchParams::default(),
                                &Patch::Merge(json!({
                                    "metadata": { "finalizers": [REPLAY_FINALIZER] }
                                })),
                            )
                            .await
                            .map_err(|e| format!("add finalizer {live_key:?}: {e}"))?;
                            let _ = api
                                .delete(&live_key.2, &DeleteParams::default())
                                .await
                                .map_err(|e| format!("delete fg {live_key:?}: {e}"))?;
                        }
                        Op::Edit(label) => {
                            let patch = world
                                .edits
                                .get(&(action.key.clone(), Arc::clone(label)))
                                .expect("edit patch")
                                .clone();
                            let live_patch = scope.rewrite_patch(patch);
                            api.patch(
                                &live_key.2,
                                &PatchParams::default(),
                                &Patch::Merge(live_patch),
                            )
                            .await
                            .map_err(|e| format!("edit {live_key:?} [{label}]: {e}"))?;
                        }
                    }
                }
                ReplayStep::Finalize(key) => {
                    let live_key = scope.rewrite_key(key);
                    delete_if_exists_and_wait(client, &live_key).await?;
                    // Allow k3s GC controller a brief moment to reap owned objects.
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                ReplayStep::SyncWatch(kind) => {
                    real.sync_watch(client, *kind, &namespaces).await?;
                }
                ReplayStep::Reconcile(kind, key) => {
                    let live_key = if key.0.is_empty() {
                        if *kind == Kind::GatewayClass && key.1 == "minkgw" {
                            (String::new(), scope.class_name.clone())
                        } else if *kind == Kind::Namespace {
                            (String::new(), scope.live_ns(&key.1).to_string())
                        } else {
                            key.clone()
                        }
                    } else {
                        (scope.live_ns(&key.0).to_string(), key.1.clone())
                    };
                    real.reconcile_one(client, *kind, &live_key).await;
                }
                ReplayStep::DrainSystem => {
                    real.drain_system(client, &namespaces).await?;
                    let real_objs = snapshot_objects(client, &world, scope, &namespaces).await?;
                    checkpoints.push(ReplayCheckpoint {
                        step_index,
                        observable: extract_observable_scoped(
                            &real.store,
                            &real_objs,
                            &tracked,
                            scope.live_lkg_ns(),
                            &scope_reps,
                        ),
                    });
                    last_captured = true;
                }
            }
        }

        if !last_captured {
            let real_objs = snapshot_objects(client, &world, scope, &namespaces).await?;
            checkpoints.push(ReplayCheckpoint {
                step_index: trace.steps.len().saturating_sub(1),
                observable: extract_observable_scoped(
                    &real.store,
                    &real_objs,
                    &tracked,
                    scope.live_lkg_ns(),
                    &scope_reps,
                ),
            });
        }

        Ok(checkpoints)
    }

    async fn run_live_trace(trace: &ReplayTrace) {
        let client = live_client().await;
        verify_disposable_cluster(&client)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let lkg_ns = crate::tls_policy::controller_namespace();
        let scope = ReplayRunScope::new(&lkg_ns);
        verify_no_collisions(&client, &scope)
            .await
            .unwrap_or_else(|e| panic!("{e}"));

        let mut owned_gateway_uids = BTreeSet::new();
        let real_res = run_live_trace_inner(&client, trace, &scope, &mut owned_gateway_uids).await;
        let cleanup_res = cleanup_run(&client, &scope, &owned_gateway_uids).await;

        let real_cps = real_res.unwrap_or_else(|e| {
            panic!(
                "REPLAY ERROR on trace `{}`: {e} (cleanup={cleanup_res:?})",
                trace.name
            )
        });
        cleanup_res
            .unwrap_or_else(|e| panic!("REPLAY CLEANUP ERROR on trace `{}`: {e}", trace.name));

        let trace_cloned = trace.clone();
        let model_cps = tokio::task::spawn_blocking(move || {
            let h = Harness::new();
            run_model_trace(&trace_cloned, &h)
        })
        .await
        .expect("model trace thread panicked");

        if let Err(diffs) = compare_checkpoints(&model_cps, &real_cps) {
            panic!(
                "REPLAY DIFF on trace `{}` ({} difference(s)):\n{}",
                trace.name,
                diffs.len(),
                diffs.join("\n")
            );
        }
        eprintln!(
            "replay `{}`: model and real k3s observables match across {} checkpoint(s)!",
            trace.name,
            real_cps.len()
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

    #[tokio::test]
    #[ignore = "replay tier: requires live Kubernetes API server (k3d/k3s) with Gateway API v1.7.1 CRDs"]
    async fn replay_backend_endpoint_slice_lifecycle() {
        run_live_trace(&find_trace("backend_endpoint_slice_lifecycle")).await;
    }
}
