use crate::gateway_types::{GatewayClass, GatewayClassStatus, SupportedFeature};
use crate::reconcilers::{ReconcileContext, ReconcileError, controller_name};
use crate::status;
use crate::store::{
    ConfigStore, Event, GatewayClassPolicyState, GatewayClassState, NamespacedName,
    PendingLkgCleanup, SecretState,
};
use crate::tls_policy::{
    self, CONTROLLER_SUPPORTS_ENFORCE, LKG_SECRET_NAME, LkgPolicyRecord, TLS_POLICY_DATA_KEY,
    TLS_POLICY_METRICS, ValidatedTlsPolicy,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use minkgw_types::{DIGEST_DEFAULT, DIGEST_NONE};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// All Gateway API features supported by this implementation.
/// Used in GatewayClass status.supportedFeatures so the conformance test
/// suite knows which tests to run.
///
/// MUST remain sorted in ascending alphabetical order per Gateway API v1 spec.
const SUPPORTED_FEATURES: &[&str] = &[
    "GRPCRoute",
    "GRPCRouteRequestHeaderModifier",
    "GatewayRouteHostnameIntersectionPrecedence",
    "HTTPRoute",
    "HTTPRouteBackendRequestHeaderModifier",
    "HTTPRouteBackendTimeout",
    "HTTPRouteBackendURLRewrite",
    "HTTPRouteDestinationPortMatching",
    "HTTPRouteHostRewrite",
    "HTTPRouteMethodMatching",
    "HTTPRoutePathPrefix",
    "HTTPRoutePathRedirect",
    "HTTPRoutePortRedirect",
    "HTTPRouteQueryParamMatching",
    "HTTPRouteRequestHeaderModifier",
    "HTTPRouteRequestMirror",
    "HTTPRouteRequestTimeout",
    "HTTPRouteResponseHeaderModifier",
    "HTTPRouteRetryConnectionError",
    "HTTPRouteSchemeRedirect",
    "TCPRoute",
    "TLSRoute",
];

const OWNED_CONDITION_TYPES: &[&str] =
    &["Accepted", "SupportedVersion", "minkgw.dev/ParametersValid"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LkgAction {
    None,
    PersistActive(Vec<u8>),
    DeleteIfPresent,
}

#[derive(Debug, Clone)]
pub struct GatewayClassEvaluation {
    pub state: GatewayClassState,
    pub conditions: Vec<Condition>,
    pub lkg_action: LkgAction,
    pub metric_invalid: bool,
    pub error_reason: Option<&'static str>,
    pub hold_status_patch: bool,
}

fn supported_features_equal(current: &[SupportedFeature], desired: &[&str]) -> bool {
    current.len() == desired.len()
        && current
            .iter()
            .zip(desired.iter())
            .all(|(cur, des)| cur.name == *des)
}

fn gateway_class_status_needs_patch(
    current: Option<&GatewayClassStatus>,
    desired_conditions: &[Condition],
    desired_features: &[&str],
) -> bool {
    let Some(cur) = current else {
        return true;
    };
    let cur_owned = status::filter_and_sort_conditions(&cur.conditions, OWNED_CONDITION_TYPES);
    let des_owned = status::filter_and_sort_conditions(desired_conditions, OWNED_CONDITION_TYPES);
    !status::conditions_equal(&cur_owned, &des_owned)
        || !supported_features_equal(&cur.supported_features, desired_features)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LkgLookup {
    Missing,
    Present(String),
    CorruptBinary,
}

pub(crate) fn lkg_lookup(store: &ConfigStore, lkg_ns: &str, class_name: &str) -> LkgLookup {
    let lkg_key = NamespacedName {
        namespace: lkg_ns.to_string(),
        name: LKG_SECRET_NAME.to_string(),
    };
    let entry_key = tls_policy::lkg_entry_key(class_name);
    if store
        .secret_invalid_utf8_keys
        .get(&lkg_key)
        .is_some_and(|keys| keys.contains(&entry_key))
    {
        return LkgLookup::CorruptBinary;
    }
    match store
        .secrets
        .get(&lkg_key)
        .and_then(|sec| sec.data.get(&entry_key).cloned())
    {
        Some(raw) => LkgLookup::Present(raw),
        None => LkgLookup::Missing,
    }
}

pub(crate) fn mirror_lkg_cache_insert(
    store: &ConfigStore,
    lkg_ns: &str,
    class_name: &str,
    json_bytes: &[u8],
) {
    let Ok(val) = String::from_utf8(json_bytes.to_vec()) else {
        return;
    };
    let lkg_key = NamespacedName {
        namespace: lkg_ns.to_string(),
        name: LKG_SECRET_NAME.to_string(),
    };
    let entry_key = tls_policy::lkg_entry_key(class_name);
    if let Some(mut invalid) = store.secret_invalid_utf8_keys.get_mut(&lkg_key) {
        invalid.remove(&entry_key);
    }
    store
        .secret_invalid_utf8_keys
        .remove_if(&lkg_key, |_, keys| keys.is_empty());
    store
        .secrets
        .entry(lkg_key)
        .and_modify(|s| {
            s.data.insert(entry_key.clone(), val.clone());
        })
        .or_insert_with(|| SecretState::from_secret(HashMap::from([(entry_key, val)]), None));
}

pub(crate) fn mirror_lkg_cache_remove(store: &ConfigStore, lkg_ns: &str, class_name: &str) {
    let lkg_key = NamespacedName {
        namespace: lkg_ns.to_string(),
        name: LKG_SECRET_NAME.to_string(),
    };
    let entry_key = tls_policy::lkg_entry_key(class_name);
    if let Some(mut sec) = store.secrets.get_mut(&lkg_key) {
        sec.data.remove(&entry_key);
    }
    if let Some(mut invalid) = store.secret_invalid_utf8_keys.get_mut(&lkg_key) {
        invalid.remove(&entry_key);
    }
    store
        .secret_invalid_utf8_keys
        .remove_if(&lkg_key, |_, keys| keys.is_empty());
}

/// Evaluate a GatewayClass against `store` and return its new store state,
/// Gateway API status conditions, LKG persistence action, and metric flags.
pub fn evaluate_gateway_class_with_support(
    gc: &GatewayClass,
    store: &ConfigStore,
    lkg_ns: &str,
    supports_enforce: bool,
) -> Option<GatewayClassEvaluation> {
    if gc.spec.controller_name != controller_name() {
        return None;
    }

    let name = gc.metadata.name.as_deref().unwrap_or_default();
    let generation = gc.metadata.generation.unwrap_or(0);
    let existing_lkg = lkg_lookup(store, lkg_ns, name);

    let Some(pr) = gc.spec.parameters_ref.as_ref() else {
        return Some(GatewayClassEvaluation {
            state: GatewayClassState {
                accepted: true,
                generation,
                deleted: false,
                policy_state: GatewayClassPolicyState::Default,
            },
            conditions: vec![
                status::build_condition(
                    "Accepted",
                    true,
                    "Accepted",
                    "GatewayClass accepted by minkgw",
                    generation,
                ),
                status::build_condition(
                    "SupportedVersion",
                    true,
                    "SupportedVersion",
                    "Gateway API v1 supported",
                    generation,
                ),
            ],
            lkg_action: if !matches!(existing_lkg, LkgLookup::Missing) {
                LkgAction::DeleteIfPresent
            } else {
                LkgAction::None
            },
            metric_invalid: false,
            error_reason: None,
            hold_status_patch: false,
        });
    };

    if !store.policy_inputs_synced() {
        return Some(GatewayClassEvaluation {
            state: GatewayClassState {
                accepted: false,
                generation,
                deleted: false,
                policy_state: GatewayClassPolicyState::Unresolved {
                    reason: "WaitingForPolicySync".to_string(),
                    message: "Waiting for ConfigMap and Secret caches to sync".to_string(),
                    pre_sync: true,
                },
            },
            conditions: Vec::new(),
            lkg_action: LkgAction::None,
            metric_invalid: false,
            error_reason: None,
            hold_status_patch: true,
        });
    }

    // Validate parametersRef and parse ConfigMap policy.
    let err: (&'static str, String) = 'parse: {
        if !pr.group.is_empty() || pr.kind != "ConfigMap" {
            break 'parse (
                "invalid_kind",
                format!(
                    "parametersRef {}/{} is unsupported; only core ConfigMap is supported",
                    pr.group, pr.kind
                ),
            );
        }
        let Some(cm_ns) = pr
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            break 'parse (
                "invalid_kind",
                "parametersRef.namespace is required for cluster-scoped GatewayClass".to_string(),
            );
        };
        if pr.name.trim().is_empty() {
            break 'parse (
                "invalid_kind",
                "parametersRef.name must not be empty".to_string(),
            );
        }
        let cm_key = NamespacedName {
            namespace: cm_ns.to_string(),
            name: pr.name.clone(),
        };
        let Some(cm) = store.config_maps.get(&cm_key) else {
            break 'parse (
                "not_found",
                format!("referenced ConfigMap {cm_ns}/{} not found", pr.name),
            );
        };
        let Some(raw_yaml) = cm.data.get(TLS_POLICY_DATA_KEY) else {
            break 'parse (
                "parse_error",
                format!(
                    "referenced ConfigMap {cm_ns}/{} missing key '{TLS_POLICY_DATA_KEY}'",
                    pr.name
                ),
            );
        };
        let cm_rv = store
            .config_map_rvs
            .get(&cm_key)
            .map(|r| r.clone())
            .unwrap_or_default();

        match tls_policy::validate_tls_policy_yaml_with_support(raw_yaml, supports_enforce) {
            Ok(ValidatedTlsPolicy::Default) => {
                return Some(GatewayClassEvaluation {
                    state: GatewayClassState {
                        accepted: true,
                        generation,
                        deleted: false,
                        policy_state: GatewayClassPolicyState::Default,
                    },
                    conditions: vec![
                        status::build_condition(
                            "Accepted",
                            true,
                            "Accepted",
                            "GatewayClass accepted by minkgw",
                            generation,
                        ),
                        status::build_condition(
                            "SupportedVersion",
                            true,
                            "SupportedVersion",
                            "Gateway API v1 supported",
                            generation,
                        ),
                        status::build_condition(
                            "minkgw.dev/ParametersValid",
                            true,
                            "Valid",
                            &format!(
                                "ConfigMap {cm_ns}/{} (rv={}) specifies empty/default TLS policy",
                                pr.name, cm_rv
                            ),
                            generation,
                        ),
                    ],
                    lkg_action: if !matches!(existing_lkg, LkgLookup::Missing) {
                        LkgAction::DeleteIfPresent
                    } else {
                        LkgAction::None
                    },
                    metric_invalid: false,
                    error_reason: None,
                    hold_status_patch: false,
                });
            }
            Ok(ValidatedTlsPolicy::Active(policy)) => {
                let record = LkgPolicyRecord {
                    version: LkgPolicyRecord::CURRENT_VERSION,
                    gateway_class: name.to_string(),
                    cm_namespace: cm_ns.to_string(),
                    cm_name: pr.name.clone(),
                    cm_rv: cm_rv.clone(),
                    policy: (*policy).clone(),
                };
                let already_saved = matches!(
                    &existing_lkg,
                    LkgLookup::Present(raw)
                        if tls_policy::parse_lkg_record(raw, name)
                            .is_ok_and(|existing| existing == record)
                );
                let lkg_action = if already_saved {
                    LkgAction::None
                } else {
                    match serde_json::to_vec(&record) {
                        Ok(bytes) => LkgAction::PersistActive(bytes),
                        Err(e) => {
                            break 'parse (
                                "parse_error",
                                format!("failed to encode TLS policy LKG record: {e}"),
                            );
                        }
                    }
                };
                let msg = format!(
                    "ConfigMap {cm_ns}/{} (rv={}) active; enforce_digest={}, audit_digest={}",
                    pr.name,
                    if cm_rv.is_empty() { "-" } else { &cm_rv },
                    policy.enforce_digest,
                    policy.audit_digest
                );
                return Some(GatewayClassEvaluation {
                    state: GatewayClassState {
                        accepted: true,
                        generation,
                        deleted: false,
                        policy_state: GatewayClassPolicyState::Active {
                            policy: *policy,
                            cm_namespace: cm_ns.to_string(),
                            cm_name: pr.name.clone(),
                            cm_rv,
                        },
                    },
                    conditions: vec![
                        status::build_condition(
                            "Accepted",
                            true,
                            "Accepted",
                            "GatewayClass accepted by minkgw",
                            generation,
                        ),
                        status::build_condition(
                            "SupportedVersion",
                            true,
                            "SupportedVersion",
                            "Gateway API v1 supported",
                            generation,
                        ),
                        status::build_condition(
                            "minkgw.dev/ParametersValid",
                            true,
                            "Valid",
                            &msg,
                            generation,
                        ),
                    ],
                    lkg_action,
                    metric_invalid: false,
                    error_reason: None,
                    hold_status_patch: false,
                });
            }
            Err(e) => break 'parse (e.metric_reason(), e.message().to_string()),
        }
    };

    let (err_reason, err_msg) = err;
    let in_memory_fallback =
        store
            .gateway_classes
            .get(name)
            .and_then(|cur| match &cur.policy_state {
                GatewayClassPolicyState::Default => Some((
                    None,
                    None,
                    DIGEST_DEFAULT.to_string(),
                    DIGEST_NONE.to_string(),
                )),
                GatewayClassPolicyState::Active { policy, cm_rv, .. } => Some((
                    Some(policy.clone()),
                    Some(cm_rv.clone()),
                    policy.enforce_digest.clone(),
                    policy.audit_digest.clone(),
                )),
                GatewayClassPolicyState::Retained {
                    policy,
                    cm_rv,
                    enforce_digest,
                    audit_digest,
                    ..
                } => Some((
                    policy.clone(),
                    cm_rv.clone(),
                    enforce_digest.clone(),
                    audit_digest.clone(),
                )),
                GatewayClassPolicyState::Unresolved { .. } => None,
            });

    let unresolved_eval = |full_msg: String| GatewayClassEvaluation {
        state: GatewayClassState {
            accepted: false,
            generation,
            deleted: false,
            policy_state: GatewayClassPolicyState::Unresolved {
                reason: "InvalidParameters".to_string(),
                message: full_msg.clone(),
                pre_sync: false,
            },
        },
        conditions: vec![
            status::build_condition(
                "Accepted",
                false,
                "InvalidParameters",
                &full_msg,
                generation,
            ),
            status::build_condition(
                "SupportedVersion",
                true,
                "SupportedVersion",
                "Gateway API v1 supported",
                generation,
            ),
            status::build_condition(
                "minkgw.dev/ParametersValid",
                false,
                "InvalidParameters",
                &full_msg,
                generation,
            ),
        ],
        lkg_action: LkgAction::None,
        metric_invalid: true,
        error_reason: Some(err_reason),
        hold_status_patch: false,
    };

    let (policy_state, retained_desc) = if let Some((policy, cm_rv, enforce_d, audit_d)) =
        in_memory_fallback
    {
        let rv_str = cm_rv.as_deref().filter(|s| !s.is_empty()).unwrap_or("-");
        let desc = format!(
            "retaining prior policy (cm_rv={rv_str}, enforce_digest={enforce_d}, audit_digest={audit_d})"
        );
        (
            GatewayClassPolicyState::Retained {
                policy,
                cm_rv,
                enforce_digest: enforce_d,
                audit_digest: audit_d,
                reason: "InvalidParameters".to_string(),
                message: format!("{err_msg}; {desc}"),
            },
            desc,
        )
    } else {
        match &existing_lkg {
            LkgLookup::Present(raw_lkg) => match tls_policy::parse_lkg_record(raw_lkg, name) {
                Ok(rec) => {
                    let rv_str = if rec.cm_rv.is_empty() {
                        "-"
                    } else {
                        rec.cm_rv.as_str()
                    };
                    let enforce_d = rec.policy.enforce_digest.clone();
                    let audit_d = rec.policy.audit_digest.clone();
                    let desc = format!(
                        "retaining LKG policy from {LKG_SECRET_NAME} (cm_rv={rv_str}, enforce_digest={enforce_d}, audit_digest={audit_d})"
                    );
                    (
                        GatewayClassPolicyState::Retained {
                            policy: Some(rec.policy),
                            cm_rv: Some(rec.cm_rv),
                            enforce_digest: enforce_d,
                            audit_digest: audit_d,
                            reason: "InvalidParameters".to_string(),
                            message: format!("{err_msg}; {desc}"),
                        },
                        desc,
                    )
                }
                Err(lkg_err) => {
                    return Some(unresolved_eval(format!(
                        "{err_msg}; fallback LKG record in {LKG_SECRET_NAME} is corrupt: {lkg_err}"
                    )));
                }
            },
            LkgLookup::CorruptBinary => {
                return Some(unresolved_eval(format!(
                    "{err_msg}; fallback LKG record in {LKG_SECRET_NAME} contains invalid UTF-8 binary data"
                )));
            }
            LkgLookup::Missing => {
                return Some(unresolved_eval(format!(
                    "{err_msg}; no LKG record in {LKG_SECRET_NAME} is available to recover prior policy state, withholding updates until ConfigMap is repaired"
                )));
            }
        }
    };

    let cond_msg = format!("{err_msg}; {retained_desc}");
    Some(GatewayClassEvaluation {
        state: GatewayClassState {
            accepted: false,
            generation,
            deleted: false,
            policy_state,
        },
        conditions: vec![
            status::build_condition(
                "Accepted",
                false,
                "InvalidParameters",
                &cond_msg,
                generation,
            ),
            status::build_condition(
                "SupportedVersion",
                true,
                "SupportedVersion",
                "Gateway API v1 supported",
                generation,
            ),
            status::build_condition(
                "minkgw.dev/ParametersValid",
                false,
                "InvalidParameters",
                &cond_msg,
                generation,
            ),
        ],
        lkg_action: LkgAction::None,
        metric_invalid: true,
        error_reason: Some(err_reason),
        hold_status_patch: false,
    })
}

/// Convenience helper for simple unit checks without ConfigMap/LKG inputs.
#[cfg(test)]
pub(crate) fn evaluate_gateway_class(
    name: &str,
    controller_name: &str,
    generation: i64,
) -> Option<(GatewayClassState, Vec<Condition>)> {
    let store = ConfigStore::new();
    let gc = GatewayClass {
        metadata: kube::api::ObjectMeta {
            name: Some(name.to_string()),
            generation: Some(generation),
            ..Default::default()
        },
        spec: crate::gateway_types::GatewayClassSpec {
            controller_name: controller_name.to_string(),
            parameters_ref: None,
            description: None,
        },
        status: None,
    };
    evaluate_gateway_class_with_support(&gc, &store, "minkgw", CONTROLLER_SUPPORTS_ENFORCE)
        .map(|eval| (eval.state, eval.conditions))
}

/// Drop a GatewayClass we no longer manage; its Gateways re-run and stop
/// reporting status.
pub fn forget(store: &ConfigStore, name: &str) -> bool {
    let removed = store.gateway_classes.remove(name).is_some();
    TLS_POLICY_METRICS.clear_invalid(name);
    if removed {
        store.mark_unresolved_gateways();
        store.notify_change();
        store.publish(Event::GatewayClass(name.to_string()));
    }
    removed
}

/// Release a GatewayClass claimed by another controller: remove the class,
/// evict its Gateways and attached ListenerSets from the store without writing
/// status to the foreign objects, and trigger recompilation.
pub fn release_foreign(store: &ConfigStore, name: &str) -> bool {
    let removed_class = store.gateway_classes.remove(name).is_some();
    TLS_POLICY_METRICS.clear_invalid(name);
    let released = store.release_gateways_for_class(name);
    store.mark_unresolved_gateways();
    if removed_class || !released.is_empty() {
        store.notify_change();
        store.publish(Event::GatewayClass(name.to_string()));
        true
    } else {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletedClassOutcome {
    Kept { changed: bool },
    Forgotten,
    Absent,
}

fn synthetic_deleted_retained_state(
    policy: crate::tls_policy::CanonicalTlsPolicy,
    cm_rv: Option<String>,
    generation: i64,
    message: String,
) -> GatewayClassState {
    GatewayClassState {
        accepted: false,
        generation,
        deleted: true,
        policy_state: GatewayClassPolicyState::Retained {
            enforce_digest: policy.enforce_digest.clone(),
            audit_digest: policy.audit_digest.clone(),
            policy: Some(policy),
            cm_rv,
            reason: "GatewayClassDeleted".to_string(),
            message,
        },
    }
}

fn synthetic_deleted_corrupt_json_state(
    name: &str,
    generation: i64,
    err: &str,
) -> GatewayClassState {
    GatewayClassState {
        accepted: false,
        generation,
        deleted: true,
        policy_state: GatewayClassPolicyState::Unresolved {
            reason: "InvalidLkgRecord".to_string(),
            message: format!(
                "GatewayClass '{name}' deleted and {LKG_SECRET_NAME} record is corrupt: {err}"
            ),
            pre_sync: false,
        },
    }
}

fn synthetic_deleted_binary_corrupt_state(name: &str, generation: i64) -> GatewayClassState {
    GatewayClassState {
        accepted: false,
        generation,
        deleted: true,
        policy_state: GatewayClassPolicyState::Unresolved {
            reason: "InvalidLkgRecord".to_string(),
            message: format!(
                "GatewayClass '{name}' deleted and {LKG_SECRET_NAME} record contains invalid UTF-8 binary data"
            ),
            pre_sync: false,
        },
    }
}

fn synthetic_deleted_missing_lkg_unresolved_state(
    name: &str,
    generation: i64,
) -> GatewayClassState {
    GatewayClassState {
        accepted: false,
        generation,
        deleted: true,
        policy_state: GatewayClassPolicyState::Unresolved {
            reason: "MissingLkgRecord".to_string(),
            message: format!(
                "GatewayClass '{name}' deleted and {LKG_SECRET_NAME} record is unavailable; withholding updates"
            ),
            pre_sync: false,
        },
    }
}

fn synthetic_deleted_state_from_raw(
    raw_lkg: &str,
    name: &str,
    generation: i64,
) -> GatewayClassState {
    match tls_policy::parse_lkg_record(raw_lkg, name) {
        Ok(rec) => synthetic_deleted_retained_state(
            rec.policy,
            Some(rec.cm_rv),
            generation,
            format!(
                "GatewayClass '{name}' deleted; retaining LKG policy from {LKG_SECRET_NAME} for existing Gateways"
            ),
        ),
        Err(e) => synthetic_deleted_corrupt_json_state(name, generation, &e),
    }
}

/// Shared deletion decision used by `on_deleted`, LKG Secret updates, and periodic
/// pruning. Retains an LKG or known in-memory policy (or `Unresolved` withholding
/// when prior policy is unknown/corrupt) while Gateways still reference the
/// deleted class; forgets when `authoritative_gateway_ref == Some(false)` or the
/// class is provably policy-free with no prior unresolved/LKG state.
pub fn reconcile_deleted_class(
    store: &ConfigStore,
    name: &str,
    lkg_ns: &str,
    authoritative_gateway_ref: Option<bool>,
) -> DeletedClassOutcome {
    if authoritative_gateway_ref == Some(false) {
        match lkg_lookup(store, lkg_ns, name) {
            LkgLookup::Present(raw) => {
                store.pending_lkg_cleanups.insert(
                    name.to_string(),
                    PendingLkgCleanup {
                        lkg_namespace: lkg_ns.to_string(),
                        expected_bytes: Some(raw.into_bytes()),
                        observed_secret_rv: None,
                    },
                );
            }
            LkgLookup::CorruptBinary => {
                store.pending_lkg_cleanups.insert(
                    name.to_string(),
                    PendingLkgCleanup {
                        lkg_namespace: lkg_ns.to_string(),
                        expected_bytes: None,
                        observed_secret_rv: None,
                    },
                );
            }
            LkgLookup::Missing => {}
        }
        return if forget(store, name) {
            DeletedClassOutcome::Forgotten
        } else {
            DeletedClassOutcome::Absent
        };
    }

    let prev = store.gateway_classes.get(name).map(|gc| gc.value().clone());
    let generation = prev.as_ref().map(|gc| gc.generation).unwrap_or(0);
    let in_memory_policy = prev.as_ref().and_then(|gc| match &gc.policy_state {
        GatewayClassPolicyState::Active { policy, cm_rv, .. } => {
            Some((policy.clone(), Some(cm_rv.clone())))
        }
        GatewayClassPolicyState::Retained {
            policy: Some(policy),
            cm_rv,
            ..
        } => Some((policy.clone(), cm_rv.clone())),
        _ => None,
    });
    let was_unresolved = prev
        .as_ref()
        .is_some_and(|gc| gc.policy_state.is_unresolved());

    let state = match lkg_lookup(store, lkg_ns, name) {
        LkgLookup::Present(raw_lkg) => match tls_policy::parse_lkg_record(&raw_lkg, name) {
            Ok(rec) => synthetic_deleted_retained_state(
                rec.policy,
                Some(rec.cm_rv),
                generation,
                format!(
                    "GatewayClass '{name}' deleted; retaining LKG policy from {LKG_SECRET_NAME} for existing Gateways"
                ),
            ),
            Err(e) => {
                if let Some((policy, cm_rv)) = in_memory_policy {
                    synthetic_deleted_retained_state(
                        policy,
                        cm_rv,
                        generation,
                        format!(
                            "GatewayClass '{name}' deleted; retaining in-memory policy ({LKG_SECRET_NAME} record is corrupt: {e})"
                        ),
                    )
                } else {
                    synthetic_deleted_corrupt_json_state(name, generation, &e)
                }
            }
        },
        LkgLookup::CorruptBinary => {
            if let Some((policy, cm_rv)) = in_memory_policy {
                synthetic_deleted_retained_state(
                    policy,
                    cm_rv,
                    generation,
                    format!(
                        "GatewayClass '{name}' deleted; retaining in-memory policy ({LKG_SECRET_NAME} record contains invalid UTF-8 binary data)"
                    ),
                )
            } else {
                synthetic_deleted_binary_corrupt_state(name, generation)
            }
        }
        LkgLookup::Missing => {
            if let Some((policy, cm_rv)) = in_memory_policy {
                synthetic_deleted_retained_state(
                    policy,
                    cm_rv,
                    generation,
                    format!(
                        "GatewayClass '{name}' deleted; retaining in-memory policy ({LKG_SECRET_NAME} entry missing)"
                    ),
                )
            } else if was_unresolved {
                synthetic_deleted_missing_lkg_unresolved_state(name, generation)
            } else {
                return if forget(store, name) {
                    DeletedClassOutcome::Forgotten
                } else {
                    DeletedClassOutcome::Absent
                };
            }
        }
    };

    let changed = store.insert_and_notify(&store.gateway_classes, name.to_string(), state);
    store.mark_unresolved_gateways();
    if changed {
        store.publish(Event::GatewayClass(name.to_string()));
    }
    DeletedClassOutcome::Kept { changed }
}

/// Handle `GatewayClass` deletion: when `<name>` has an LKG entry, a retained
/// in-memory policy, or unresolved recovery state, keep `GatewayClassState { deleted: true }`
/// so existing Gateways keep serving (or withhold updates safely); otherwise forget.
pub fn on_deleted(store: &ConfigStore, name: &str, lkg_ns: &str) -> bool {
    matches!(
        reconcile_deleted_class(store, name, lkg_ns, None),
        DeletedClassOutcome::Kept { changed: true } | DeletedClassOutcome::Forgotten
    )
}

/// Re-evaluate all already-deleted classes in `store` after an LKG Secret change or eviction.
pub fn refresh_deleted_classes_from_lkg(store: &ConfigStore, lkg_ns: &str) {
    let deleted_names: Vec<String> = store
        .gateway_classes
        .iter()
        .filter(|e| e.value().deleted)
        .map(|e| e.key().clone())
        .collect();
    for name in deleted_names {
        on_deleted(store, &name, lkg_ns);
    }
}

/// Stage 0.5 startup hook: synthesize `deleted: true` entries (`Retained` or `Unresolved`)
/// for any `<class>` present in `minkgw-tls-policy-lkg` whose `GatewayClass`
/// is absent from `live_gc_names`.
pub fn synthesize_deleted_class_lkg_states(
    store: &ConfigStore,
    live_gc_names: &HashSet<String>,
    lkg_ns: &str,
) {
    let lkg_key = NamespacedName {
        namespace: lkg_ns.to_string(),
        name: LKG_SECRET_NAME.to_string(),
    };
    let invalid_keys: Vec<String> = store
        .secret_invalid_utf8_keys
        .get(&lkg_key)
        .map(|keys| {
            keys.iter()
                .filter(|k| !k.is_empty() && !live_gc_names.contains(k.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let entries: Vec<(String, String)> = store
        .secrets
        .get(&lkg_key)
        .map(|secret| {
            secret
                .data
                .iter()
                .filter(|(k, _)| {
                    !k.is_empty()
                        && !live_gc_names.contains(k.as_str())
                        && !invalid_keys.contains(k)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();

    for class_name in invalid_keys {
        let state = synthetic_deleted_binary_corrupt_state(&class_name, 0);
        if store.insert_and_notify(&store.gateway_classes, class_name.clone(), state) {
            store.publish(Event::GatewayClass(class_name));
        }
    }
    for (class_name, raw_lkg) in entries {
        let state = synthetic_deleted_state_from_raw(&raw_lkg, &class_name, 0);
        if store.insert_and_notify(&store.gateway_classes, class_name.clone(), state) {
            store.publish(Event::GatewayClass(class_name));
        }
    }
    store.mark_unresolved_gateways();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LkgCleanupOutcome {
    Deleted,
    Aborted,
}

fn cleanup_request_is_current_and_store_eligible(
    store: &ConfigStore,
    class_name: &str,
    req: &PendingLkgCleanup,
) -> bool {
    store
        .pending_lkg_cleanups
        .get(class_name)
        .is_some_and(|cur| *cur == *req)
        && !store
            .gateway_classes
            .get(class_name)
            .is_some_and(|gc| !gc.deleted)
        && !store.has_gateways_for_class(class_name)
}

fn clear_pending_if_current(store: &ConfigStore, class_name: &str, req: &PendingLkgCleanup) {
    store
        .pending_lkg_cleanups
        .remove_if(class_name, |_, cur| cur == req);
}

/// Verify live `GatewayClass` ownership, `Gateway` absence, and record/Secret
/// `resourceVersion` before deleting only `class_name` from `minkgw-tls-policy-lkg`.
/// Delegates to [`cleanup_pending_lkg_entry_with_check`] with store/request checks only.
pub async fn cleanup_pending_lkg_entry(
    client: &kube::Client,
    store: &ConfigStore,
    class_name: &str,
    req: &PendingLkgCleanup,
) -> Result<LkgCleanupOutcome, kube::Error> {
    cleanup_pending_lkg_entry_with_check(client, store, class_name, req, || true).await
}

/// Verify `still_eligible()`, store state, and request currency before API reads and
/// immediately before patching `minkgw-tls-policy-lkg`, while verifying live
/// `GatewayClass` ownership and record/Secret `resourceVersion`. Clears `req` only if
/// still current and leaves local Secret cache updates to the ordered Secret watch
/// stream so a late HTTP response cannot erase a newer watch delivery (including
/// byte-identical or non-UTF-8 replacements). Preserves `req` in
/// `store.pending_lkg_cleanups` on transient API errors or `409 Conflict` so cleanup
/// remains retryable.
pub async fn cleanup_pending_lkg_entry_with_check<F>(
    client: &kube::Client,
    store: &ConfigStore,
    class_name: &str,
    req: &PendingLkgCleanup,
    still_eligible: F,
) -> Result<LkgCleanupOutcome, kube::Error>
where
    F: Fn() -> bool,
{
    let is_eligible = || {
        cleanup_request_is_current_and_store_eligible(store, class_name, req) && still_eligible()
    };

    if !is_eligible() {
        clear_pending_if_current(store, class_name, req);
        return Ok(LkgCleanupOutcome::Aborted);
    }

    let entry_key = tls_policy::lkg_entry_key(class_name);
    let secret_api: Api<k8s_openapi::api::core::v1::Secret> =
        Api::namespaced(client.clone(), &req.lkg_namespace);
    let live_secret = match status::with_write_timeout(
        "TLS policy LKG Secret get for cleanup",
        secret_api.get_opt(LKG_SECRET_NAME),
    )
    .await
    {
        Ok(sec) => sec,
        Err(e) => {
            TLS_POLICY_METRICS.inc_error(class_name, "lkg_write_failed");
            return Err(e);
        }
    };

    let live_rv = match live_secret {
        None => {
            if !is_eligible() {
                clear_pending_if_current(store, class_name, req);
                return Ok(LkgCleanupOutcome::Aborted);
            }
            clear_pending_if_current(store, class_name, req);
            return Ok(LkgCleanupOutcome::Deleted);
        }
        Some(ref secret) => {
            let rv = secret.metadata.resource_version.clone();
            let current_bytes = secret
                .data
                .as_ref()
                .and_then(|d| d.get(&entry_key))
                .map(|b| b.0.as_slice());
            let Some(bytes) = current_bytes else {
                if !is_eligible() {
                    clear_pending_if_current(store, class_name, req);
                    return Ok(LkgCleanupOutcome::Aborted);
                }
                clear_pending_if_current(store, class_name, req);
                return Ok(LkgCleanupOutcome::Deleted);
            };
            if let Some(ref exp) = req.expected_bytes {
                if bytes != exp.as_slice() {
                    clear_pending_if_current(store, class_name, req);
                    return Ok(LkgCleanupOutcome::Aborted);
                }
            } else {
                if std::str::from_utf8(bytes)
                    .ok()
                    .and_then(|s| tls_policy::parse_lkg_record(s, class_name).ok())
                    .is_some()
                {
                    clear_pending_if_current(store, class_name, req);
                    return Ok(LkgCleanupOutcome::Aborted);
                }
                if req.observed_secret_rv.is_some()
                    && rv.as_deref() != req.observed_secret_rv.as_deref()
                {
                    return Ok(LkgCleanupOutcome::Aborted);
                }
            }
            rv
        }
    };

    let gc_api: Api<GatewayClass> = Api::all(client.clone());
    let live_gc = match status::with_write_timeout(
        "GatewayClass get for LKG cleanup",
        gc_api.get_opt(class_name),
    )
    .await
    {
        Ok(gc) => gc,
        Err(e) => {
            TLS_POLICY_METRICS.inc_error(class_name, "lkg_write_failed");
            return Err(e);
        }
    };
    if let Some(ref gc) = live_gc
        && gc.spec.controller_name == controller_name()
    {
        clear_pending_if_current(store, class_name, req);
        return Ok(LkgCleanupOutcome::Aborted);
    }

    if !is_eligible() {
        clear_pending_if_current(store, class_name, req);
        return Ok(LkgCleanupOutcome::Aborted);
    }

    if let Err(e) = tls_policy::delete_lkg_entry_at_rv(
        client,
        &req.lkg_namespace,
        class_name,
        live_rv.as_deref(),
    )
    .await
    {
        TLS_POLICY_METRICS.inc_error(class_name, "lkg_write_failed");
        return Err(e);
    }

    clear_pending_if_current(store, class_name, req);
    Ok(LkgCleanupOutcome::Deleted)
}

/// Drain all queued `pending_lkg_cleanups`, retaining failed items for retry.
pub async fn drain_pending_lkg_cleanups(client: &kube::Client, store: &ConfigStore) -> usize {
    let entries: Vec<(String, PendingLkgCleanup)> = store
        .pending_lkg_cleanups
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let mut deleted = 0;
    for (class_name, req) in entries {
        match cleanup_pending_lkg_entry(client, store, &class_name, &req).await {
            Ok(LkgCleanupOutcome::Deleted) => deleted += 1,
            Ok(LkgCleanupOutcome::Aborted) => {}
            Err(e) => {
                log::warn!(
                    "GatewayClass '{class_name}': failed durable LKG cleanup (will retry): {e}"
                );
            }
        }
    }
    deleted
}

/// Apply post-LKG-persistence store side effects for a matching `GatewayClass`
/// evaluation (mirroring the LKG Secret entry, updating metrics, inserting into
/// `gateway_classes`, publishing `Event::GatewayClass`, and marking unresolved
/// Gateways) once to the live store before patching `/status`.
pub(crate) fn apply_gateway_class_eval_to_store(
    store: &ConfigStore,
    name: &str,
    lkg_ns: &str,
    eval: GatewayClassEvaluation,
) -> Vec<Condition> {
    match &eval.lkg_action {
        LkgAction::None => {}
        LkgAction::PersistActive(bytes) => mirror_lkg_cache_insert(store, lkg_ns, name, bytes),
        LkgAction::DeleteIfPresent => mirror_lkg_cache_remove(store, lkg_ns, name),
    }

    if let Some(reason) = eval.error_reason {
        TLS_POLICY_METRICS.inc_error(name, reason);
    }
    TLS_POLICY_METRICS.set_invalid(name, eval.metric_invalid);

    if store.insert_and_notify(&store.gateway_classes, name.to_string(), eval.state) {
        store.publish(Event::GatewayClass(name.to_string()));
    }
    store.mark_unresolved_gateways();
    eval.conditions
}

/// Build the desired `GatewayClass /status` apply payload, preserving
/// `lastTransitionTime` for unchanged conditions, or `None` when no patch is
/// needed.
pub(crate) fn plan_gateway_class_status_patch(
    gc: &GatewayClass,
    desired_conditions: &[Condition],
) -> Option<serde_json::Value> {
    let name = gc.metadata.name.as_deref()?;
    if !gateway_class_status_needs_patch(gc.status.as_ref(), desired_conditions, SUPPORTED_FEATURES)
    {
        return None;
    }

    let mut preserved = desired_conditions.to_vec();
    if let Some(current_status) = gc.status.as_ref() {
        status::preserve_last_transition_times(&current_status.conditions, &mut preserved);
    }

    Some(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "GatewayClass",
        "metadata": {
            "name": name,
        },
        "status": {
            "conditions": status::conditions_to_json(&preserved),
            "supportedFeatures": SUPPORTED_FEATURES.iter().map(|f| json!({"name": f})).collect::<Vec<_>>(),
        }
    }))
}

/// Apply a `GatewayClass /status` patch with optimistic `resourceVersion`
/// concurrency and record the written RV in `store.status_watch_gate`.
pub(crate) async fn apply_gateway_class_status_patch(
    gc: &GatewayClass,
    desired_conditions: &[Condition],
    client: &kube::Client,
    store: &ConfigStore,
) -> Result<Action, ReconcileError> {
    let name = gc
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let api: Api<GatewayClass> = Api::all(client.clone());
    let status_write = status::patch_atomic_status_with_rv(&api, name, gc, |current| {
        plan_gateway_class_status_patch(current, desired_conditions)
    })
    .await?;
    if status_write.record(store, gc) {
        Ok(Action::requeue(std::time::Duration::ZERO))
    } else {
        Ok(Action::await_change())
    }
}

pub async fn reconcile_gateway_class_with_support(
    gc: Arc<GatewayClass>,
    ctx: Arc<ReconcileContext>,
    lkg_ns: &str,
    supports_enforce: bool,
) -> Result<Action, ReconcileError> {
    let name = gc
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;

    // Handle deletion using LKG Secret rules before clearing state.
    if gc.metadata.deletion_timestamp.is_some() {
        on_deleted(&ctx.store, name, lkg_ns);
        return Ok(Action::await_change());
    }

    let Some(eval) = evaluate_gateway_class_with_support(&gc, &ctx.store, lkg_ns, supports_enforce)
    else {
        // Not our GatewayClass (or reclaimed by another controller): drop any LKG entry and release owned Gateways.
        if !matches!(lkg_lookup(&ctx.store, lkg_ns, name), LkgLookup::Missing) {
            if let Err(e) = tls_policy::delete_lkg_entry(&ctx.client, lkg_ns, name).await {
                TLS_POLICY_METRICS.inc_error(name, "lkg_write_failed");
                return Err(ReconcileError::Kube(e));
            }
            mirror_lkg_cache_remove(&ctx.store, lkg_ns, name);
        }
        ctx.store.pending_lkg_cleanups.remove(name);
        release_foreign(&ctx.store, name);
        return Ok(Action::await_change());
    };
    ctx.store.pending_lkg_cleanups.remove(name);

    if eval.hold_status_patch {
        if ctx
            .store
            .insert_and_notify(&ctx.store.gateway_classes, name.to_string(), eval.state)
        {
            ctx.store.publish(Event::GatewayClass(name.to_string()));
        }
        ctx.store.mark_unresolved_gateways();
        return Ok(Action::requeue(Duration::from_millis(200)));
    }

    // Persist/delete LKG entry BEFORE mutating store or calling notify_change().
    match &eval.lkg_action {
        LkgAction::None => {}
        LkgAction::PersistActive(bytes) => {
            if let Err(e) =
                tls_policy::persist_lkg_active(&ctx.client, lkg_ns, name, bytes.clone()).await
            {
                TLS_POLICY_METRICS.inc_error(name, "lkg_write_failed");
                return Err(ReconcileError::Kube(e));
            }
        }
        LkgAction::DeleteIfPresent => {
            if let Err(e) = tls_policy::delete_lkg_entry(&ctx.client, lkg_ns, name).await {
                TLS_POLICY_METRICS.inc_error(name, "lkg_write_failed");
                return Err(ReconcileError::Kube(e));
            }
        }
    }

    let desired_conditions = apply_gateway_class_eval_to_store(&ctx.store, name, lkg_ns, eval);
    apply_gateway_class_status_patch(gc.as_ref(), &desired_conditions, &ctx.client, &ctx.store)
        .await
}

pub async fn reconcile_gateway_class(
    gc: Arc<GatewayClass>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let lkg_ns = tls_policy::controller_namespace();
    reconcile_gateway_class_with_support(gc, ctx, &lkg_ns, CONTROLLER_SUPPORTS_ENFORCE).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcilers::CONTROLLER_NAME;
    use crate::store::ConfigStore;
    use std::sync::Arc;

    #[test]
    fn test_matching_controller_returns_accepted_state() {
        let result = evaluate_gateway_class("my-class", CONTROLLER_NAME, 1);
        assert!(result.is_some());
        let (state, conditions) = result.unwrap();
        assert!(state.accepted);
        assert_eq!(state.generation, 1);
        assert_eq!(conditions.len(), 2);
    }

    #[test]
    fn test_non_matching_controller_returns_none() {
        let result = evaluate_gateway_class("other-class", "other.io/controller", 1);
        assert!(result.is_none());
    }

    #[test]
    fn test_matching_controller_inserts_into_store() {
        let store = Arc::new(ConfigStore::new());
        let result = evaluate_gateway_class("my-class", CONTROLLER_NAME, 5);
        let (state, _) = result.unwrap();

        store.gateway_classes.insert("my-class".to_string(), state);
        let entry = store.gateway_classes.get("my-class").unwrap();
        assert!(entry.accepted);
        assert_eq!(entry.generation, 5);
    }

    #[test]
    fn test_non_matching_controller_removes_from_store() {
        let store = Arc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "changing".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );
        assert!(store.gateway_classes.get("changing").is_some());

        let result = evaluate_gateway_class("changing", "other.io/ctrl", 2);
        assert!(result.is_none());

        // Reconciler should remove on None
        store.gateway_classes.remove("changing");
        assert!(store.gateway_classes.get("changing").is_none());
    }

    #[test]
    fn test_generation_propagated_to_store_state() {
        let result = evaluate_gateway_class("gen-class", CONTROLLER_NAME, 42);
        let (state, _) = result.unwrap();
        assert_eq!(state.generation, 42);
    }

    #[test]
    fn test_accepted_condition_fields() {
        let result = evaluate_gateway_class("c", CONTROLLER_NAME, 3);
        let (_, conditions) = result.unwrap();

        let accepted = conditions.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted.status, "True");
        assert_eq!(accepted.reason, "Accepted");
        assert_eq!(accepted.message, "GatewayClass accepted by minkgw");
        assert_eq!(accepted.observed_generation, Some(3));
    }

    #[test]
    fn test_supported_version_condition_fields() {
        let result = evaluate_gateway_class("c", CONTROLLER_NAME, 5);
        let (_, conditions) = result.unwrap();

        let sv = conditions
            .iter()
            .find(|c| c.type_ == "SupportedVersion")
            .unwrap();
        assert_eq!(sv.status, "True");
        assert_eq!(sv.reason, "SupportedVersion");
        assert_eq!(sv.message, "Gateway API v1 supported");
        assert_eq!(sv.observed_generation, Some(5));
    }

    #[test]
    fn test_uses_controller_name_constant_not_hardcoded() {
        // Verify that evaluate_gateway_class uses the CONTROLLER_NAME constant
        // by checking against the known value
        assert_eq!(CONTROLLER_NAME, "github.com/minkgw/minkgw");

        let result = evaluate_gateway_class("c", "github.com/minkgw/minkgw", 1);
        assert!(result.is_some());
    }

    #[test]
    fn test_supported_features_includes_grpc_request_header_modifier_and_sorted() {
        assert!(SUPPORTED_FEATURES.contains(&"GRPCRoute"));
        assert!(SUPPORTED_FEATURES.contains(&"GRPCRouteRequestHeaderModifier"));
        assert!(
            SUPPORTED_FEATURES.windows(2).all(|w| w[0] < w[1]),
            "SUPPORTED_FEATURES must be sorted in ascending alphabetical order: {SUPPORTED_FEATURES:?}"
        );
    }

    #[test]
    fn test_gateway_class_status_deserializes_supported_features() {
        let gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "minkgw", "generation": 1 },
            "spec": { "controllerName": CONTROLLER_NAME },
            "status": {
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "reason": "Accepted",
                    "message": "GatewayClass accepted by minkgw",
                    "observedGeneration": 1,
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }],
                "supportedFeatures": [
                    { "name": "GRPCRoute" },
                    { "name": "GRPCRouteRequestHeaderModifier" }
                ]
            }
        }))
        .expect("GatewayClass with supportedFeatures must deserialize");

        let status = gc.status.expect("status present");
        assert_eq!(status.supported_features.len(), 2);
        assert_eq!(status.supported_features[0].name, "GRPCRoute");
        assert_eq!(
            status.supported_features[1].name,
            "GRPCRouteRequestHeaderModifier"
        );
    }

    #[test]
    fn test_gateway_class_status_needs_patch_detects_unsorted_features() {
        let (_, conditions) = evaluate_gateway_class("minkgw", CONTROLLER_NAME, 1).unwrap();
        let mut reversed: Vec<SupportedFeature> = SUPPORTED_FEATURES
            .iter()
            .rev()
            .map(|name| SupportedFeature {
                name: (*name).to_string(),
            })
            .collect();
        let unsorted_status = GatewayClassStatus {
            conditions: conditions.clone(),
            supported_features: reversed.clone(),
        };
        assert!(
            gateway_class_status_needs_patch(
                Some(&unsorted_status),
                &conditions,
                SUPPORTED_FEATURES
            ),
            "unsorted supportedFeatures must request a patch"
        );

        reversed.sort_by(|a, b| a.name.cmp(&b.name));
        let sorted_status = GatewayClassStatus {
            conditions: conditions.clone(),
            supported_features: reversed,
        };
        assert!(
            !gateway_class_status_needs_patch(
                Some(&sorted_status),
                &conditions,
                SUPPORTED_FEATURES
            ),
            "matching conditions and sorted supportedFeatures must not request a patch"
        );
    }

    #[tokio::test]
    async fn test_reconcile_gateway_class_patches_once_on_stale_supported_features_then_noops() {
        use kube::client::Body;
        use std::sync::{
            Arc as StdArc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let stale_features: Vec<_> = SUPPORTED_FEATURES
            .iter()
            .filter(|f| **f != "GRPCRouteRequestHeaderModifier")
            .rev()
            .map(|f| json!({ "name": f }))
            .collect();

        let server_gc = StdArc::new(Mutex::new(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {
                "name": "minkgw",
                "generation": 2
            },
            "spec": {
                "controllerName": CONTROLLER_NAME
            },
            "status": {
                "conditions": [
                    {
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "GatewayClass accepted by minkgw",
                        "observedGeneration": 2,
                        "lastTransitionTime": "2026-01-01T00:00:00Z"
                    },
                    {
                        "type": "SupportedVersion",
                        "status": "True",
                        "reason": "SupportedVersion",
                        "message": "Gateway API v1 supported",
                        "observedGeneration": 2,
                        "lastTransitionTime": "2026-01-01T00:00:00Z"
                    }
                ],
                "supportedFeatures": stale_features
            }
        })));
        let patch_count = StdArc::new(AtomicUsize::new(0));

        let server_gc_svc = StdArc::clone(&server_gc);
        let patch_count_svc = StdArc::clone(&patch_count);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let server_gc = StdArc::clone(&server_gc_svc);
            let patch_count = StdArc::clone(&patch_count_svc);
            async move {
                assert_eq!(req.method(), http::Method::PATCH);
                patch_count.fetch_add(1, Ordering::SeqCst);
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let mut guard = server_gc.lock().unwrap();
                guard["status"] = patch["status"].clone();
                let resp_body = serde_json::to_vec(&*guard).unwrap();
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(resp_body))
                        .unwrap(),
                )
            }
        });

        let client = kube::Client::new(svc, "default");
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::new(ConfigStore::new()),
            client,
        });

        let first_gc: GatewayClass =
            serde_json::from_value(server_gc.lock().unwrap().clone()).unwrap();
        reconcile_gateway_class(StdArc::new(first_gc), StdArc::clone(&ctx))
            .await
            .expect("first reconcile must succeed");
        assert_eq!(
            patch_count.load(Ordering::SeqCst),
            1,
            "stale supportedFeatures must trigger one status patch even when conditions match"
        );

        let updated_gc: GatewayClass =
            serde_json::from_value(server_gc.lock().unwrap().clone()).unwrap();
        let features = updated_gc
            .status
            .as_ref()
            .unwrap()
            .supported_features
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(features, SUPPORTED_FEATURES);

        // Second reconcile against the updated GatewayClass must make zero writes.
        reconcile_gateway_class(StdArc::new(updated_gc), ctx)
            .await
            .expect("second reconcile must succeed");
        assert_eq!(
            patch_count.load(Ordering::SeqCst),
            1,
            "second reconcile with up-to-date sorted supportedFeatures must make no write"
        );
    }

    #[tokio::test]
    async fn mip0002_lkg_persistence_delete_and_policy_free_isolation() {
        use k8s_openapi::ByteString;
        use kube::client::Body;
        use std::sync::{
            Arc as StdArc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        let lkg_ns = "minkgw-test-lkg-1";
        let store = StdArc::new(ConfigStore::new());
        let secret_data: StdArc<Mutex<Option<serde_json::Map<String, serde_json::Value>>>> =
            StdArc::new(Mutex::new(None));
        let secret_rv = StdArc::new(AtomicUsize::new(0));
        let secret_writes = StdArc::new(AtomicUsize::new(0));
        let next_patch_error: StdArc<Mutex<Option<u16>>> = StdArc::new(Mutex::new(None));
        let bump_rv_before_patch = StdArc::new(AtomicBool::new(false));
        let last_patch_expected_rv: StdArc<Mutex<Option<String>>> = StdArc::new(Mutex::new(None));
        let gateway_classes_on_server: StdArc<Mutex<HashMap<String, serde_json::Value>>> =
            StdArc::new(Mutex::new(HashMap::new()));
        let active_was_delayed_until_after_secret = StdArc::new(Mutex::new(None::<bool>));

        let store_srv = StdArc::clone(&store);
        let sec_srv = StdArc::clone(&secret_data);
        let rv_srv = StdArc::clone(&secret_rv);
        let writes_srv = StdArc::clone(&secret_writes);
        let err_srv = StdArc::clone(&next_patch_error);
        let bump_srv = StdArc::clone(&bump_rv_before_patch);
        let last_rv_srv = StdArc::clone(&last_patch_expected_rv);
        let gcs_srv = StdArc::clone(&gateway_classes_on_server);
        let order_srv = StdArc::clone(&active_was_delayed_until_after_secret);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let store = StdArc::clone(&store_srv);
            let sec_data = StdArc::clone(&sec_srv);
            let secret_rv = StdArc::clone(&rv_srv);
            let writes = StdArc::clone(&writes_srv);
            let next_err = StdArc::clone(&err_srv);
            let bump_rv = StdArc::clone(&bump_srv);
            let last_rv = StdArc::clone(&last_rv_srv);
            let gcs = StdArc::clone(&gcs_srv);
            let order = StdArc::clone(&order_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let bytes = req.into_body().collect_bytes().await.unwrap();

                if path == format!("/api/v1/namespaces/{lkg_ns}/secrets/{LKG_SECRET_NAME}")
                    && method == http::Method::GET
                {
                    let sec_guard = sec_data.lock().unwrap();
                    let Some(map) = sec_guard.as_ref() else {
                        return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                            http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                                ))
                                .unwrap(),
                        );
                    };
                    let rv = secret_rv.load(Ordering::SeqCst).to_string();
                    let resp = json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": LKG_SECRET_NAME,
                            "namespace": lkg_ns,
                            "resourceVersion": rv
                        },
                        "data": serde_json::Value::Object(map.clone()),
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                        .unwrap());
                }

                if path == format!("/api/v1/namespaces/{lkg_ns}/secrets/{LKG_SECRET_NAME}")
                    && method == http::Method::PATCH
                {
                    writes.fetch_add(1, Ordering::SeqCst);
                    // LKG Secret write MUST occur before store.gateway_classes flips Active.
                    let already_active =
                        store
                            .gateway_classes
                            .get("mip2-lkg-active")
                            .is_some_and(|g| {
                                matches!(g.policy_state, GatewayClassPolicyState::Active { .. })
                            });
                    let mut guard = order.lock().unwrap();
                    if guard.is_none() {
                        *guard = Some(!already_active);
                    }
                    drop(guard);

                    if let Some(code) = next_err.lock().unwrap().take() {
                        return Ok(http::Response::builder()
                            .status(code)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "InternalError",
                                    "code": code
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }

                    let mut sec_guard = sec_data.lock().unwrap();
                    let Some(map) = sec_guard.as_mut() else {
                        return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                            http::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                                ))
                                .unwrap(),
                        );
                    };
                    if bump_rv.swap(false, Ordering::SeqCst) {
                        secret_rv.fetch_add(1, Ordering::SeqCst);
                    }
                    let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let patch_rv = patch
                        .pointer("/metadata/resourceVersion")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    *last_rv.lock().unwrap() = patch_rv.clone();
                    let cur_rv = secret_rv.load(Ordering::SeqCst).to_string();
                    if let Some(expected_rv) = patch_rv
                        && expected_rv != cur_rv
                    {
                        return Ok(http::Response::builder()
                            .status(409)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}"#.to_vec(),
                            ))
                            .unwrap());
                    }
                    if let Some(obj) = patch.get("data").and_then(|d| d.as_object()) {
                        for (k, v) in obj {
                            if v.is_null() {
                                map.remove(k);
                            } else {
                                map.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    let next_rv = (secret_rv.fetch_add(1, Ordering::SeqCst) + 1).to_string();
                    let resp = json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": LKG_SECRET_NAME,
                            "namespace": lkg_ns,
                            "resourceVersion": next_rv
                        },
                        "data": serde_json::Value::Object(map.clone()),
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                        .unwrap());
                }

                if path == format!("/api/v1/namespaces/{lkg_ns}/secrets")
                    && method == http::Method::POST
                {
                    writes.fetch_add(1, Ordering::SeqCst);
                    let created: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let map = created
                        .get("data")
                        .and_then(|d| d.as_object())
                        .cloned()
                        .unwrap_or_default();
                    *sec_data.lock().unwrap() = Some(map.clone());
                    let next_rv = (secret_rv.fetch_add(1, Ordering::SeqCst) + 1).to_string();
                    let resp = json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": LKG_SECRET_NAME,
                            "namespace": lkg_ns,
                            "resourceVersion": next_rv
                        },
                        "data": serde_json::Value::Object(map),
                    });
                    return Ok(http::Response::builder()
                        .status(201)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                        .unwrap());
                }

                if path.starts_with("/apis/gateway.networking.k8s.io/v1/gatewayclasses/")
                    && !path.ends_with("/status")
                    && method == http::Method::GET
                {
                    let gc_name = path.rsplit('/').next().unwrap_or("");
                    if let Some(gc_obj) = gcs.lock().unwrap().get(gc_name).cloned() {
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&gc_obj).unwrap()))
                            .unwrap());
                    }
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                        ))
                        .unwrap());
                }

                if path.ends_with("/status") && method == http::Method::PATCH {
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let gc_name = path.split('/').nth_back(1).unwrap_or("unknown");
                    let resp = json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "GatewayClass",
                        "metadata": { "name": gc_name, "generation": 1 },
                        "spec": { "controllerName": CONTROLLER_NAME },
                        "status": body["status"],
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                        .unwrap());
                }

                panic!("unexpected HTTP call: {method} {path}");
            }
        });

        let client = kube::Client::new(svc, "default");
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client,
        });

        // 1. Policy-free class must NEVER create/write minkgw-tls-policy-lkg.
        let free_gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-policy-free", "generation": 1 },
            "spec": { "controllerName": CONTROLLER_NAME }
        }))
        .unwrap();
        reconcile_gateway_class_with_support(
            StdArc::new(free_gc),
            StdArc::clone(&ctx),
            lkg_ns,
            false,
        )
        .await
        .unwrap();
        assert_eq!(secret_writes.load(Ordering::SeqCst), 0);

        // 2. Class with valid audit ConfigMap persists `<class>` BEFORE notifying store.
        let cm_key = NamespacedName {
            namespace: "minkgw".into(),
            name: "policy-cm".into(),
        };
        store.config_maps.insert(
            cm_key.clone(),
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "audit:\n  blockedKeyAlgorithms: [P-256]\n".to_string(),
            )])),
        );
        store.config_map_rvs.insert(cm_key.clone(), "42".into());

        let active_gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-lkg-active", "generation": 1 },
            "spec": {
                "controllerName": CONTROLLER_NAME,
                "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "policy-cm" }
            }
        }))
        .unwrap();
        reconcile_gateway_class_with_support(
            StdArc::new(active_gc),
            StdArc::clone(&ctx),
            lkg_ns,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            *active_was_delayed_until_after_secret.lock().unwrap(),
            Some(true),
            "LKG Secret write must happen before GatewayClassState::Active enters store"
        );
        let b64_val: ByteString = {
            let sec_guard = secret_data.lock().unwrap();
            let map = sec_guard.as_ref().expect("LKG Secret must be created");
            serde_json::from_value(map.get("mip2-lkg-active").unwrap().clone()).unwrap()
        };
        let parsed = tls_policy::parse_lkg_record(
            std::str::from_utf8(&b64_val.0).unwrap(),
            "mip2-lkg-active",
        )
        .unwrap();
        assert_eq!(parsed.cm_rv, "42");

        // 2b. Replacing the policy with a document that is not a mapping (`[]`)
        //     is invalid, not the default policy: the class keeps its saved
        //     policy as Retained and the LKG key stays.
        let lkg_before = secret_data
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get("mip2-lkg-active")
            .cloned();
        store.config_maps.insert(
            cm_key.clone(),
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "[]\n".to_string(),
            )])),
        );
        store.config_map_rvs.insert(cm_key.clone(), "43".into());
        let invalid_gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-lkg-active", "generation": 1 },
            "spec": {
                "controllerName": CONTROLLER_NAME,
                "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "policy-cm" }
            }
        }))
        .unwrap();
        reconcile_gateway_class_with_support(
            StdArc::new(invalid_gc),
            StdArc::clone(&ctx),
            lkg_ns,
            false,
        )
        .await
        .unwrap();
        {
            let state = store.gateway_classes.get("mip2-lkg-active").unwrap();
            assert!(!state.accepted, "`[]` must not be accepted as a policy");
            assert!(
                matches!(
                    &state.policy_state,
                    GatewayClassPolicyState::Retained {
                        policy: Some(_),
                        cm_rv: Some(rv),
                        ..
                    } if rv == "42"
                ),
                "{:?}",
                state.policy_state
            );
        }
        assert_eq!(
            secret_data
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .get("mip2-lkg-active")
                .cloned(),
            lkg_before,
            "an invalid policy must keep the class LKG key"
        );
        // Later steps reuse the ConfigMap: restore the valid policy.
        store.config_maps.insert(
            cm_key.clone(),
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "audit:\n  blockedKeyAlgorithms: [P-256]\n".to_string(),
            )])),
        );
        store.config_map_rvs.insert(cm_key.clone(), "42".into());

        // 3. Removing parametersRef deletes `<class>` while preserving Secret object.
        let reverted_gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-lkg-active", "generation": 2 },
            "spec": { "controllerName": CONTROLLER_NAME }
        }))
        .unwrap();
        reconcile_gateway_class_with_support(
            StdArc::new(reverted_gc),
            StdArc::clone(&ctx),
            lkg_ns,
            false,
        )
        .await
        .unwrap();
        assert!(
            !secret_data
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key("mip2-lkg-active"),
            "reverting to Default must delete the class LKG key"
        );

        // 4. Deleted-class recovery works with a max-length 253-char raw GatewayClass name key.
        let long_class = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long_class.len(), 253);
        let long_rec = crate::tls_policy::LkgPolicyRecord {
            version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
            gateway_class: long_class.clone(),
            cm_namespace: "minkgw".into(),
            cm_name: "policy-cm".into(),
            cm_rv: "99".into(),
            policy: match tls_policy::validate_tls_policy_yaml(
                "audit:\n  blockedKeyAlgorithms: [P-256]\n",
            )
            .unwrap()
            {
                ValidatedTlsPolicy::Active(p) => *p,
                ValidatedTlsPolicy::Default => panic!("expected Active"),
            },
        };
        let long_json = serde_json::to_string(&long_rec).unwrap();
        let long_sec: k8s_openapi::api::core::v1::Secret = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": LKG_SECRET_NAME, "namespace": lkg_ns },
            "stringData": { &long_class: long_json }
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&long_sec, &store).unwrap();
        synthesize_deleted_class_lkg_states(&store, &std::collections::HashSet::new(), lkg_ns);
        let long_state = store
            .gateway_classes
            .get(&long_class)
            .expect("253-char deleted GatewayClass must be synthesized from raw LKG key");
        assert!(long_state.deleted);
        assert!(matches!(
            &long_state.policy_state,
            GatewayClassPolicyState::Retained {
                policy: Some(_),
                cm_rv: Some(rv),
                ..
            } if rv == "99"
        ));
        drop(long_state);

        // 5. Deleted class durable LKG cleanup once the last Gateway leaves:
        //    - retries across transient 500 and 409 Conflict without dropping the queue entry
        //    - aborts when concurrently re-created (CONTROLLER_NAME) or concurrently rewritten
        //    - deletes only the unreferenced class key while keeping siblings intact
        //    - never resurrects on cold restart (Stage 0.5)
        let mk_active_gc = |class_name: &str| -> GatewayClass {
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": { "name": class_name, "generation": 1 },
                "spec": {
                    "controllerName": CONTROLLER_NAME,
                    "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "policy-cm" }
                }
            }))
            .unwrap()
        };
        for name in ["mip2-sibling", "mip2-churn"] {
            reconcile_gateway_class_with_support(
                StdArc::new(mk_active_gc(name)),
                StdArc::clone(&ctx),
                lkg_ns,
                false,
            )
            .await
            .unwrap();
        }
        assert!(on_deleted(&store, "mip2-churn", lkg_ns));
        assert_eq!(
            reconcile_deleted_class(&store, "mip2-churn", lkg_ns, Some(false)),
            DeletedClassOutcome::Forgotten
        );
        let queued_req = store
            .pending_lkg_cleanups
            .get("mip2-churn")
            .expect("unreferenced deleted class with LKG entry must be queued for durable cleanup")
            .clone();

        // 5a. Transient 500 keeps queue entry retryable and preserves Secret key.
        *next_patch_error.lock().unwrap() = Some(500);
        assert_eq!(drain_pending_lkg_cleanups(&ctx.client, &store).await, 0);
        assert!(store.pending_lkg_cleanups.contains_key("mip2-churn"));
        assert_eq!(
            TLS_POLICY_METRICS.error_count("mip2-churn", "lkg_write_failed"),
            1
        );
        assert!(
            secret_data
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key("mip2-churn")
        );

        // 5b. 409 Conflict on concurrent RV bump keeps queue entry retryable.
        bump_rv_before_patch.store(true, Ordering::SeqCst);
        assert_eq!(drain_pending_lkg_cleanups(&ctx.client, &store).await, 0);
        assert!(store.pending_lkg_cleanups.contains_key("mip2-churn"));
        assert_eq!(
            TLS_POLICY_METRICS.error_count("mip2-churn", "lkg_write_failed"),
            2
        );
        assert!(
            secret_data
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key("mip2-churn")
        );

        // 5c. Concurrent re-creation under our controller aborts cleanup and keeps server key.
        gateway_classes_on_server.lock().unwrap().insert(
            "mip2-churn".into(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": { "name": "mip2-churn", "generation": 2 },
                "spec": { "controllerName": CONTROLLER_NAME }
            }),
        );
        let writes_before_recreate = secret_writes.load(Ordering::SeqCst);
        assert_eq!(
            cleanup_pending_lkg_entry(&ctx.client, &store, "mip2-churn", &queued_req)
                .await
                .unwrap(),
            LkgCleanupOutcome::Aborted
        );
        assert_eq!(secret_writes.load(Ordering::SeqCst), writes_before_recreate);
        assert!(!store.pending_lkg_cleanups.contains_key("mip2-churn"));
        assert!(
            secret_data
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key("mip2-churn")
        );
        gateway_classes_on_server
            .lock()
            .unwrap()
            .remove("mip2-churn");

        // 5d. Concurrent record modification (newer cm_rv) aborts cleanup rather than deleting newer entry.
        store
            .pending_lkg_cleanups
            .insert("mip2-churn".into(), queued_req.clone());
        let newer_record_bytes = serde_json::to_vec(&crate::tls_policy::LkgPolicyRecord {
            version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
            gateway_class: "mip2-churn".into(),
            cm_namespace: "minkgw".into(),
            cm_name: "policy-cm".into(),
            cm_rv: "999".into(),
            policy: match tls_policy::validate_tls_policy_yaml(
                "audit:\n  blockedKeyAlgorithms: [P-256]\n",
            )
            .unwrap()
            {
                ValidatedTlsPolicy::Active(p) => *p,
                ValidatedTlsPolicy::Default => panic!("expected Active"),
            },
        })
        .unwrap();
        let saved_old_val = secret_data
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get("mip2-churn")
            .unwrap()
            .clone();
        secret_data.lock().unwrap().as_mut().unwrap().insert(
            "mip2-churn".into(),
            serde_json::to_value(ByteString(newer_record_bytes)).unwrap(),
        );
        let writes_before_mismatch = secret_writes.load(Ordering::SeqCst);
        assert_eq!(
            cleanup_pending_lkg_entry(&ctx.client, &store, "mip2-churn", &queued_req)
                .await
                .unwrap(),
            LkgCleanupOutcome::Aborted
        );
        assert_eq!(secret_writes.load(Ordering::SeqCst), writes_before_mismatch);
        assert!(!store.pending_lkg_cleanups.contains_key("mip2-churn"));
        assert!(
            secret_data
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key("mip2-churn")
        );

        // 5d-bis. A cancelled or superseded request aborts with zero PATCHes and leaves newer requests intact.
        secret_data
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .insert("mip2-churn".into(), saved_old_val);
        let newer_req = PendingLkgCleanup {
            observed_secret_rv: Some("newer-rv".into()),
            ..queued_req.clone()
        };
        store
            .pending_lkg_cleanups
            .insert("mip2-churn".into(), newer_req.clone());
        let writes_before_superseded = secret_writes.load(Ordering::SeqCst);
        assert_eq!(
            cleanup_pending_lkg_entry(&ctx.client, &store, "mip2-churn", &queued_req)
                .await
                .unwrap(),
            LkgCleanupOutcome::Aborted
        );
        assert_eq!(
            secret_writes.load(Ordering::SeqCst),
            writes_before_superseded
        );
        assert_eq!(
            store
                .pending_lkg_cleanups
                .get("mip2-churn")
                .as_deref()
                .cloned(),
            Some(newer_req)
        );

        // 5e. Clean CAS cleanup deletes ONLY `mip2-churn` and preserves `mip2-sibling`.
        store
            .pending_lkg_cleanups
            .insert("mip2-churn".into(), queued_req);
        let rv_before_delete = secret_rv.load(Ordering::SeqCst).to_string();
        assert_eq!(drain_pending_lkg_cleanups(&ctx.client, &store).await, 1);
        assert_eq!(
            *last_patch_expected_rv.lock().unwrap(),
            Some(rv_before_delete),
            "durable LKG cleanup must pass resourceVersion for CAS protection"
        );
        assert!(!store.pending_lkg_cleanups.contains_key("mip2-churn"));
        let server_map_after = secret_data.lock().unwrap().clone().unwrap();
        assert!(!server_map_after.contains_key("mip2-churn"));
        assert!(server_map_after.contains_key("mip2-sibling"));

        // 5f. Cold restart: load server's LKG Secret into a fresh store -> Stage 0.5 does NOT recreate mip2-churn.
        let fresh_store = ConfigStore::new();
        let server_secret: k8s_openapi::api::core::v1::Secret = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": LKG_SECRET_NAME, "namespace": lkg_ns },
            "data": serde_json::Value::Object(server_map_after),
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&server_secret, &fresh_store).unwrap();
        synthesize_deleted_class_lkg_states(
            &fresh_store,
            &std::collections::HashSet::new(),
            lkg_ns,
        );
        assert!(!fresh_store.gateway_classes.contains_key("mip2-churn"));
        assert!(fresh_store.gateway_classes.contains_key("mip2-sibling"));
    }

    #[tokio::test]
    async fn mip0002_lkg_write_failure_holds_transition_and_increments_metric() {
        use kube::client::Body;
        use std::sync::Arc as StdArc;

        let lkg_ns = "minkgw-test-lkg-fail";
        let store = StdArc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "mip2-lkg-fail".into(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: GatewayClassPolicyState::Default,
            },
        );
        let cm_key = NamespacedName {
            namespace: "minkgw".into(),
            name: "fail-cm".into(),
        };
        store.config_maps.insert(
            cm_key,
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "audit:\n  blockedKeyAlgorithms: [P-256]\n".to_string(),
            )])),
        );
        let _ = store.take_dirty();

        let svc = tower::service_fn(move |_req: http::Request<Body>| async move {
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                http::Response::builder()
                    .status(500)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"InternalError","code":500}"#.to_vec(),
                    ))
                    .unwrap(),
            )
        });
        let client = kube::Client::new(svc, "default");
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client,
        });

        let gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-lkg-fail", "generation": 2 },
            "spec": {
                "controllerName": CONTROLLER_NAME,
                "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "fail-cm" }
            }
        }))
        .unwrap();

        let err = reconcile_gateway_class_with_support(StdArc::new(gc), ctx, lkg_ns, false)
            .await
            .unwrap_err();
        assert!(matches!(err, ReconcileError::Kube(_)));
        assert!(
            !store.take_dirty(),
            "LKG write failure must NOT call notify_change()"
        );
        assert_eq!(
            store
                .gateway_classes
                .get("mip2-lkg-fail")
                .unwrap()
                .policy_state,
            GatewayClassPolicyState::Default,
            "previous GatewayClassState must stay intact when LKG persistence fails"
        );
        assert_eq!(
            TLS_POLICY_METRICS.error_count("mip2-lkg-fail", "lkg_write_failed"),
            1
        );
    }

    #[test]
    fn mip0002_phase1_enforce_guard_and_runtime_retention() {
        let store = ConfigStore::new();
        let cm_key = NamespacedName {
            namespace: "minkgw".into(),
            name: "guard-cm".into(),
        };
        store.config_maps.insert(
            cm_key.clone(),
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "enforce:\n  blockedKeyAlgorithms: [P-256]\n".to_string(),
            )])),
        );
        store.config_map_rvs.insert(cm_key.clone(), "7".into());

        let gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-enforce-guard", "generation": 1 },
            "spec": {
                "controllerName": CONTROLLER_NAME,
                "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "guard-cm" }
            }
        }))
        .unwrap();

        // Cold-start unknown prior state + missing LKG + unshipped/invalid ConfigMap -> Unresolved (fail closed).
        let eval_cold_missing =
            evaluate_gateway_class_with_support(&gc, &store, "minkgw-guard-ns", false).unwrap();
        assert!(!eval_cold_missing.state.accepted);
        assert!(matches!(
            eval_cold_missing.state.policy_state,
            GatewayClassPolicyState::Unresolved {
                pre_sync: false,
                ..
            }
        ));

        // Provable prior Default + Phase-1 live guard (`supports_enforce = false`) -> Retained(Default).
        store.gateway_classes.insert(
            "mip2-enforce-guard".into(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: GatewayClassPolicyState::Default,
            },
        );
        let eval_phase1 =
            evaluate_gateway_class_with_support(&gc, &store, "minkgw-guard-ns", false).unwrap();
        assert!(!eval_phase1.state.accepted);
        assert!(matches!(
            eval_phase1.state.policy_state,
            GatewayClassPolicyState::Retained { policy: None, .. }
        ));
        let pv = eval_phase1
            .conditions
            .iter()
            .find(|c| c.type_ == "minkgw.dev/ParametersValid")
            .unwrap();
        assert_eq!(pv.status, "False");
        assert_eq!(pv.reason, "InvalidParameters");

        // With `supports_enforce = true`: Active -> runtime invalid YAML -> Retained citing retained rv & digests.
        let eval_active =
            evaluate_gateway_class_with_support(&gc, &store, "minkgw-guard-ns", true).unwrap();
        assert!(eval_active.state.accepted);
        let expected_enforce_digest = eval_active
            .state
            .policy_state
            .effective_policy()
            .unwrap()
            .enforce_digest
            .clone();
        store
            .gateway_classes
            .insert("mip2-enforce-guard".into(), eval_active.state);

        store.config_maps.insert(
            cm_key.clone(),
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "enforce:\n  unknownField: true\n".to_string(),
            )])),
        );
        let eval_retained =
            evaluate_gateway_class_with_support(&gc, &store, "minkgw-guard-ns", true).unwrap();
        assert!(!eval_retained.state.accepted);
        assert!(!eval_retained.state.deleted);
        assert!(matches!(
            &eval_retained.state.policy_state,
            GatewayClassPolicyState::Retained {
                policy: Some(p),
                cm_rv: Some(rv),
                ..
            } if p.enforce_digest == expected_enforce_digest && rv == "7"
        ));
        let pv_ret = eval_retained
            .conditions
            .iter()
            .find(|c| c.type_ == "minkgw.dev/ParametersValid")
            .unwrap();
        assert!(pv_ret.message.contains("cm_rv=7"));
        assert!(pv_ret.message.contains(&expected_enforce_digest));
    }

    #[tokio::test]
    async fn mip0002_corrupt_lkg_fallback_valid_override_and_foreign_reclaim() {
        use kube::client::Body;
        use std::sync::{Arc as StdArc, Mutex};

        let lkg_ns = "minkgw-test-corrupt";
        let store = StdArc::new(ConfigStore::new());

        let cm_key = NamespacedName {
            namespace: "minkgw".into(),
            name: "corrupt-cm".into(),
        };
        store.config_maps.insert(
            cm_key.clone(),
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "audit:\n  badField: 123\n".to_string(),
            )])),
        );

        let gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-corrupt", "generation": 1 },
            "spec": {
                "controllerName": CONTROLLER_NAME,
                "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "corrupt-cm" }
            }
        }))
        .unwrap();

        // Corrupt non-UTF-8 binary LKG passed through real Secret reconciler -> Unresolved (never silent Default).
        let binary_lkg_secret: k8s_openapi::api::core::v1::Secret = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": LKG_SECRET_NAME, "namespace": lkg_ns }
        }))
        .map(|mut s: k8s_openapi::api::core::v1::Secret| {
            s.data = Some(std::collections::BTreeMap::from([(
                "mip2-corrupt".to_string(),
                k8s_openapi::ByteString(vec![0xff]),
            )]));
            s
        })
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&binary_lkg_secret, &store).unwrap();
        let eval_binary_corrupt =
            evaluate_gateway_class_with_support(&gc, &store, lkg_ns, false).unwrap();
        assert!(!eval_binary_corrupt.state.accepted);
        assert!(matches!(
            eval_binary_corrupt.state.policy_state,
            GatewayClassPolicyState::Unresolved {
                pre_sync: false,
                ..
            }
        ));

        // Corrupt UTF-8 JSON LKG -> Unresolved.
        let json_lkg_secret: k8s_openapi::api::core::v1::Secret = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": LKG_SECRET_NAME, "namespace": lkg_ns },
            "stringData": { "mip2-corrupt": "{not-valid-json" }
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&json_lkg_secret, &store).unwrap();
        let eval_unresolved =
            evaluate_gateway_class_with_support(&gc, &store, lkg_ns, false).unwrap();
        assert!(!eval_unresolved.state.accepted);
        assert!(matches!(
            eval_unresolved.state.policy_state,
            GatewayClassPolicyState::Unresolved {
                pre_sync: false,
                ..
            }
        ));

        // Valid ConfigMap overwrites corrupt LKG -> Active and requests PersistActive.
        store.config_maps.insert(
            cm_key,
            crate::store::SecretState::from_config_map(HashMap::from([(
                TLS_POLICY_DATA_KEY.to_string(),
                "audit:\n  blockedKeyAlgorithms: [P-256]\n".to_string(),
            )])),
        );
        let eval_fixed = evaluate_gateway_class_with_support(&gc, &store, lkg_ns, false).unwrap();
        assert!(eval_fixed.state.accepted);
        assert!(matches!(eval_fixed.lkg_action, LkgAction::PersistActive(_)));
        store
            .gateway_classes
            .insert("mip2-corrupt".into(), eval_fixed.state);

        // Foreign controller claiming the class deletes `<class>` and releases its Gateways without status writes.
        let gw_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-foreign".into(),
        };
        store.gateways.insert(
            gw_key.clone(),
            crate::store::GatewayState {
                name: "gw-foreign".into(),
                namespace: "apps".into(),
                gateway_class_name: "mip2-corrupt".into(),
                ..Default::default()
            },
        );
        store.set_gateway_tls(
            &gw_key,
            crate::store::GatewayTlsState {
                frontend_default: None,
                frontend_per_port: Default::default(),
                backend_client_cert_ref: Some(NamespacedName {
                    namespace: "apps".into(),
                    name: "cli".into(),
                }),
                backend_client_cert_blocked: false,
            },
        );

        let deleted_keys = StdArc::new(Mutex::new(Vec::<String>::new()));
        let requested_paths = StdArc::new(Mutex::new(Vec::<String>::new()));
        let dk_srv = StdArc::clone(&deleted_keys);
        let rp_srv = StdArc::clone(&requested_paths);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let dk = StdArc::clone(&dk_srv);
            let rp = StdArc::clone(&rp_srv);
            async move {
                rp.lock().unwrap().push(req.uri().path().to_string());
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                if let Some(obj) = patch.get("data").and_then(|d| d.as_object()) {
                    for (k, v) in obj {
                        if v.is_null() {
                            dk.lock().unwrap().push(k.clone());
                        }
                    }
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "apiVersion": "v1",
                                "kind": "Secret",
                                "metadata": { "name": LKG_SECRET_NAME, "namespace": lkg_ns },
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
            }
        });
        let client = kube::Client::new(svc, "default");
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client,
        });
        let foreign_gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "mip2-corrupt", "generation": 2 },
            "spec": { "controllerName": "example.com/other-controller" }
        }))
        .unwrap();
        reconcile_gateway_class_with_support(StdArc::new(foreign_gc), ctx, lkg_ns, false)
            .await
            .unwrap();
        assert!(!store.gateway_classes.contains_key("mip2-corrupt"));
        assert!(!store.gateways.contains_key(&gw_key));
        assert!(
            requested_paths
                .lock()
                .unwrap()
                .iter()
                .all(|p| !p.contains("gateways")),
            "foreign takeover must not write Gateway status"
        );
        assert_eq!(
            *deleted_keys.lock().unwrap(),
            vec!["mip2-corrupt".to_string()]
        );
    }

    #[test]
    fn plan_gateway_class_status_patch_preserves_unchanged_and_updates_transitioned_condition() {
        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        let _clock = status::pin_condition_time(t2);

        let gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "minkgw", "generation": 2 },
            "spec": { "controllerName": CONTROLLER_NAME },
            "status": {
                "conditions": [
                    {
                        "type": "Accepted", "status": "True", "reason": "Accepted",
                        "message": "ok", "observedGeneration": 1,
                        "lastTransitionTime": t1.to_string()
                    },
                    {
                        "type": "SupportedVersion", "status": "True", "reason": "SupportedVersion",
                        "message": "v1", "observedGeneration": 1,
                        "lastTransitionTime": t1.to_string()
                    }
                ],
                "supportedFeatures": SUPPORTED_FEATURES.iter().map(|f| json!({ "name": f })).collect::<Vec<_>>()
            }
        }))
        .unwrap();

        let desired = vec![
            status::build_condition("Accepted", false, "InvalidParameters", "bad config", 2),
            status::build_condition(
                "SupportedVersion",
                true,
                "SupportedVersion",
                "Gateway API v1 supported",
                2,
            ),
        ];
        let payload = plan_gateway_class_status_patch(&gc, &desired).unwrap();
        let conds = payload["status"]["conditions"].as_array().unwrap();
        let ts_of = |ty: &str| {
            conds.iter().find(|c| c["type"] == ty).unwrap()["lastTransitionTime"]
                .as_str()
                .unwrap()
        };
        assert_eq!(ts_of("Accepted"), t2.to_string());
        assert_eq!(ts_of("SupportedVersion"), t1.to_string());
    }

    #[tokio::test]
    async fn legacy_v080_audit_lkg_retains_instead_of_unresolved() {
        use crate::tls_policy::{CanonicalRuleSet, CanonicalTlsPolicy, LkgPolicyRecord};
        use k8s_openapi::ByteString;
        use kube::client::Body;
        use std::collections::BTreeMap;
        use std::sync::Arc as StdArc;

        let lkg_ns = "minkgw";
        let cases = [
            (
                "legacy-rsa-ecdsa",
                CanonicalRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec![],
                    min_rsa_bits: 0,
                    kx_groups: vec![],
                    signature_algorithms: vec!["ecdsa_secp384r1_sha384".into()],
                    cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into()],
                    exempt_frontend: false,
                    exempt_backend: false,
                },
            ),
            (
                "legacy-tls13-pkcs1",
                CanonicalRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec![],
                    min_rsa_bits: 0,
                    kx_groups: vec![],
                    signature_algorithms: vec!["rsa_pkcs1_sha256".into()],
                    cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".into()],
                    exempt_frontend: false,
                    exempt_backend: false,
                },
            ),
            (
                "legacy-hybrid-tls12",
                CanonicalRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec![],
                    min_rsa_bits: 0,
                    kx_groups: vec!["X25519MLKEM768".into()],
                    signature_algorithms: vec![],
                    cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into()],
                    exempt_frontend: false,
                    exempt_backend: false,
                },
            ),
        ];

        for (class_name, audit) in cases {
            let store = StdArc::new(ConfigStore::new());
            let policy = CanonicalTlsPolicy::from_rule_sets(None, Some(audit)).unwrap();
            let rec = LkgPolicyRecord {
                version: LkgPolicyRecord::CURRENT_VERSION,
                gateway_class: class_name.into(),
                cm_namespace: "minkgw".into(),
                cm_name: "missing-cm".into(),
                cm_rv: "11".into(),
                policy,
            };
            let rec_bytes = serde_json::to_vec(&rec).unwrap();
            let mut lkg_secret = k8s_openapi::api::core::v1::Secret::default();
            lkg_secret.metadata.namespace = Some(lkg_ns.to_string());
            lkg_secret.metadata.name = Some(LKG_SECRET_NAME.to_string());
            lkg_secret.metadata.resource_version = Some("1".to_string());
            lkg_secret.data = Some(BTreeMap::from([(
                class_name.to_string(),
                ByteString(rec_bytes),
            )]));
            crate::reconcilers::secret::reconcile_inner(&lkg_secret, &store).unwrap();

            let svc = tower::service_fn(move |req: http::Request<Body>| async move {
                let (parts, body) = req.into_parts();
                let path = parts.uri.path().to_string();
                let method = parts.method;
                let bytes = body.collect_bytes().await.unwrap();
                if method == http::Method::PATCH && path.ends_with("/status") {
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let gc_name = path.split('/').nth_back(1).unwrap_or("unknown");
                    let resp = json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "GatewayClass",
                        "metadata": { "name": gc_name, "generation": 1 },
                        "spec": { "controllerName": CONTROLLER_NAME },
                        "status": body["status"],
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                            .unwrap(),
                    );
                }
                panic!("unexpected HTTP call: {method} {path}");
            });
            let ctx = StdArc::new(ReconcileContext {
                store: StdArc::clone(&store),
                client: kube::Client::new(svc, "default"),
            });
            let gc: GatewayClass = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": { "name": class_name, "generation": 1 },
                "spec": {
                    "controllerName": CONTROLLER_NAME,
                    "parametersRef": { "group": "", "kind": "ConfigMap", "namespace": "minkgw", "name": "missing-cm" }
                }
            }))
            .unwrap();
            reconcile_gateway_class_with_support(StdArc::new(gc), ctx, lkg_ns, false)
                .await
                .unwrap();

            let state = store.gateway_classes.get(class_name).unwrap();
            assert!(
                matches!(
                    &state.policy_state,
                    GatewayClassPolicyState::Retained {
                        policy: Some(_),
                        cm_rv: Some(rv),
                        ..
                    } if rv == "11"
                ),
                "{class_name}: expected Retained from legacy v0.8.0 audit LKG, got {:?}",
                state.policy_state
            );
        }
    }
}
