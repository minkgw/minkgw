//! BackendTLSPolicy reconciler.
//!
//! Watches BackendTLSPolicy resources (gateway.networking.k8s.io/v1).
//! These target Services, configuring TLS for proxy-to-backend connections.
//! Validates CA certificate references (ConfigMap lookup), handles conflict
//! detection via GEP-713 rules, and sets Accepted + ResolvedRefs conditions.

use super::policy_common::{find_winner_key, resolve_conflicts};
use super::{CONTROLLER_NAME, ReconcileContext, ReconcileError};
use crate::gateway_types::{BackendTLSPolicy, PolicyAncestorStatus};
use crate::status;
use crate::store::{
    BackendTLSPolicyState, ConfigStore, NamespacedName, PolicyTargetKey, SubjectAltNameState,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use serde_json::json;
use std::sync::Arc;

/// Result of CA certificate validation.
enum CaCertResult {
    /// Valid PEM data resolved from ConfigMap.
    Valid(String),
    /// Reference is invalid (nonexistent, malformed, or wrong kind).
    Invalid(String, String), // (reason, message)
}

/// Resolve a CA certificate reference to PEM data.
/// Only ConfigMap kind with group "" is supported per the Gateway API spec.
fn resolve_ca_cert(
    ca_ref: &crate::gateway_types::LocalObjectReference,
    namespace: &str,
    store: &ConfigStore,
) -> CaCertResult {
    // Only ConfigMap (core group) is supported
    if !ca_ref.group.is_empty() || (ca_ref.kind != "ConfigMap" && !ca_ref.kind.is_empty()) {
        return CaCertResult::Invalid(
            "InvalidKind".to_string(),
            format!(
                "CACertificateRef kind {} group {} is not supported; only ConfigMap is allowed",
                ca_ref.kind, ca_ref.group
            ),
        );
    }

    let cm_key = NamespacedName {
        namespace: namespace.to_string(),
        name: ca_ref.name.clone(),
    };

    match store.config_maps.get(&cm_key) {
        Some(secret_state) => {
            // Look for ca.crt key in the data
            if let Some(ca_pem) = secret_state.data.get("ca.crt") {
                if ca_pem.is_empty() {
                    CaCertResult::Invalid(
                        "InvalidCACertificateRef".to_string(),
                        format!(
                            "ConfigMap {}/{} has empty ca.crt data",
                            namespace, ca_ref.name
                        ),
                    )
                } else {
                    CaCertResult::Valid(ca_pem.clone())
                }
            } else {
                CaCertResult::Invalid(
                    "InvalidCACertificateRef".to_string(),
                    format!(
                        "ConfigMap {}/{} does not contain ca.crt key",
                        namespace, ca_ref.name
                    ),
                )
            }
        }
        None => CaCertResult::Invalid(
            "InvalidCACertificateRef".to_string(),
            format!("ConfigMap {}/{} not found", namespace, ca_ref.name),
        ),
    }
}

pub fn reconcile_inner(
    policy: &BackendTLSPolicy,
    store: &ConfigStore,
) -> Result<Vec<Condition>, ReconcileError> {
    let name = policy
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = policy
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let generation = policy.metadata.generation.unwrap_or(0);
    let creation_ts = policy.metadata.creation_timestamp.clone();

    let validation = &policy.spec.validation;

    // Resolve CA certificate(s). We need at least one valid CA cert.
    let mut ca_cert_pem = String::new();
    let mut resolved_refs_ok = true;
    let mut resolved_refs_reason = "ResolvedRefs".to_string();
    let mut resolved_refs_message = "All references resolved".to_string();

    if validation.ca_certificate_refs.is_empty() {
        resolved_refs_ok = false;
        resolved_refs_reason = "InvalidCACertificateRef".to_string();
        resolved_refs_message = "No caCertificateRefs specified".to_string();
    } else {
        // Try each CA cert ref; we need at least one valid one
        let mut found_valid = false;
        for ca_ref in &validation.ca_certificate_refs {
            match resolve_ca_cert(ca_ref, namespace, store) {
                CaCertResult::Valid(pem) => {
                    if !found_valid {
                        ca_cert_pem = pem;
                        found_valid = true;
                    } else {
                        // Append additional CA certs
                        ca_cert_pem.push('\n');
                        ca_cert_pem.push_str(&pem);
                    }
                }
                CaCertResult::Invalid(reason, message) => {
                    if !found_valid {
                        resolved_refs_ok = false;
                        resolved_refs_reason = reason;
                        resolved_refs_message = message;
                    }
                }
            }
        }
        if found_valid {
            resolved_refs_ok = true;
            resolved_refs_reason = "ResolvedRefs".to_string();
            resolved_refs_message = "All references resolved".to_string();
        }
    }

    // Build SAN list
    let subject_alt_names: Vec<SubjectAltNameState> = validation
        .subject_alt_names
        .iter()
        .map(|san| SubjectAltNameState {
            san_type: san.san_type.clone(),
            value: san
                .hostname
                .clone()
                .or_else(|| san.uri.clone())
                .unwrap_or_default(),
        })
        .collect();

    // Process each targetRef (BackendTLSPolicy supports multiple targetRefs)
    for target_ref in &policy.spec.target_refs {
        let target = PolicyTargetKey {
            group: target_ref.group.clone(),
            kind: target_ref.kind.clone(),
            namespace: namespace.to_string(),
            name: target_ref.name.clone(),
            section_name: target_ref.section_name.clone(),
        };

        let my_key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };

        let state = BackendTLSPolicyState {
            target: target.clone(),
            ca_cert_pem: ca_cert_pem.clone(),
            hostname: validation.hostname.clone(),
            subject_alt_names: subject_alt_names.clone(),
            generation,
            creation_timestamp: creation_ts.clone(),
            accepted: resolved_refs_ok, // Only accept if refs resolved
        };

        store.backend_tls_policies.insert(my_key.clone(), state);

        if resolved_refs_ok {
            resolve_conflicts(&my_key, &target, &store.backend_tls_policies);
        }
    }

    // Check final accepted state
    let my_key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    let accepted = store
        .backend_tls_policies
        .get(&my_key)
        .map(|s| s.accepted)
        .unwrap_or(false);

    store.notify_change();

    // Build conditions
    let mut conditions = Vec::new();

    // Accepted condition
    if !resolved_refs_ok {
        // CA cert resolution failed → not accepted with NoValidCACertificate reason
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "NoValidCACertificate",
            &resolved_refs_message,
            generation,
        ));
    } else if accepted {
        conditions.push(status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "Policy accepted",
            generation,
        ));
    } else {
        let target = &policy.spec.target_refs[0];
        let target_key = PolicyTargetKey {
            group: target.group.clone(),
            kind: target.kind.clone(),
            namespace: namespace.to_string(),
            name: target.name.clone(),
            section_name: target.section_name.clone(),
        };
        let winner_msg = find_winner_key(&target_key, &my_key, &store.backend_tls_policies)
            .map(|k| format!("Older BackendTLSPolicy {} takes precedence", k))
            .unwrap_or_else(|| "Conflicted with another policy".to_string());
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "Conflicted",
            &winner_msg,
            generation,
        ));
    }

    // ResolvedRefs condition
    conditions.push(status::build_condition(
        "ResolvedRefs",
        resolved_refs_ok,
        &resolved_refs_reason,
        &resolved_refs_message,
        generation,
    ));

    Ok(conditions)
}

fn service_matches_target(
    svc_ns: &str,
    svc_name: &str,
    port: u16,
    target_services: &[(String, String, Option<String>)],
    store: &ConfigStore,
) -> bool {
    target_services.iter().any(|(ns, name, section_name)| {
        if svc_ns != *ns || svc_name != *name {
            return false;
        }
        match section_name {
            None => true,
            Some(sec) => {
                let key = crate::store::ServiceKey {
                    namespace: svc_ns.to_string(),
                    name: svc_name.to_string(),
                    port,
                };
                store
                    .service_port_names
                    .get(&key)
                    .is_some_and(|p| p.value() == sec)
            }
        }
    })
}

fn push_route_accepted_ancestors<R: crate::store::RouteState>(
    route: &R,
    store: &ConfigStore,
    ancestors: &mut Vec<(String, String)>,
) {
    for parent in route.parent_refs() {
        if !parent.accepted {
            continue;
        }
        let gw = match parent.parent_kind {
            crate::store::ParentKind::Gateway => (
                parent.gateway_namespace.clone(),
                parent.gateway_name.clone(),
            ),
            crate::store::ParentKind::ListenerSet => {
                let ls_key = NamespacedName {
                    namespace: parent.gateway_namespace.clone(),
                    name: parent.gateway_name.clone(),
                };
                match store.listener_sets.get(&ls_key) {
                    Some(ls) if ls.accepted => (
                        ls.parent_gateway.namespace.clone(),
                        ls.parent_gateway.name.clone(),
                    ),
                    _ => continue,
                }
            }
        };
        if !ancestors.contains(&gw) {
            ancestors.push(gw);
        }
    }
}

/// Collect accepted ancestor Gateways for a single route referencing any of
/// `target_services` (matching `sectionName` against `store.service_port_names`
/// when specified on the policy targetRef). Resolves `ListenerSet` parents
/// through `store.listener_sets` to their owning `Gateway`.
fn collect_route_ancestors<R: crate::store::RouteState>(
    route: &R,
    target_services: &[(String, String, Option<String>)],
    store: &ConfigStore,
    ancestors: &mut Vec<(String, String)>,
) {
    let references_target = route
        .backend_refs()
        .into_iter()
        .any(|br| service_matches_target(&br.namespace, &br.name, br.port, target_services, store));
    if !references_target {
        return;
    }

    push_route_accepted_ancestors(route, store, ancestors);
}

/// Find all Gateways that are ancestors of this BackendTLSPolicy in
/// deterministic sorted order, without capping at [`MAX_POLICY_ANCESTORS`].
fn collect_ancestor_gateways(
    policy: &BackendTLSPolicy,
    store: &ConfigStore,
) -> Vec<(String, String)> {
    let namespace = policy.metadata.namespace.as_deref().unwrap_or_default();
    let target_services: Vec<(String, String, Option<String>)> = policy
        .spec
        .target_refs
        .iter()
        .map(|t| {
            (
                namespace.to_string(),
                t.name.clone(),
                t.section_name.clone(),
            )
        })
        .collect();

    let mut ancestors: Vec<(String, String)> = Vec::new();
    for entry in store.http_routes.iter() {
        let route = entry.value();
        collect_route_ancestors(route, &target_services, store, &mut ancestors);
        let uses_auth_target =
            route
                .external_auth_service_ports()
                .into_iter()
                .any(|(ns, name, port)| {
                    service_matches_target(ns, name, port, &target_services, store)
                });
        if uses_auth_target {
            push_route_accepted_ancestors(route, store, &mut ancestors);
        }
    }
    for entry in store.grpc_routes.iter() {
        collect_route_ancestors(entry.value(), &target_services, store, &mut ancestors);
    }
    for entry in store.tls_routes.iter() {
        collect_route_ancestors(entry.value(), &target_services, store, &mut ancestors);
    }

    for gw_entry in store.gateways.iter() {
        let gw_key = gw_entry.key();
        let gw_state = gw_entry.value();
        let uses_auth_target = gw_state.listeners.iter().any(|l| {
            l.accepted
                && l.external_auth_filters.iter().any(|f| {
                    !f.fail_closed_invalid
                        && f.port > 0
                        && service_matches_target(
                            &f.service_namespace,
                            &f.service_name,
                            f.port,
                            &target_services,
                            store,
                        )
                })
        });
        if uses_auth_target {
            let gw = (gw_key.namespace.clone(), gw_key.name.clone());
            if !ancestors.contains(&gw) {
                ancestors.push(gw);
            }
        }
    }

    for ls_entry in store.listener_sets.iter() {
        let ls_state = ls_entry.value();
        if !ls_state.accepted {
            continue;
        }
        let uses_auth_target = ls_state.listeners.iter().any(|l| {
            l.accepted
                && l.external_auth_filters.iter().any(|f| {
                    !f.fail_closed_invalid
                        && f.port > 0
                        && service_matches_target(
                            &f.service_namespace,
                            &f.service_name,
                            f.port,
                            &target_services,
                            store,
                        )
                })
        });
        if uses_auth_target {
            let gw = (
                ls_state.parent_gateway.namespace.clone(),
                ls_state.parent_gateway.name.clone(),
            );
            if !ancestors.contains(&gw) {
                ancestors.push(gw);
            }
        }
    }

    // Never fabricate ancestors from unrelated Gateways in the policy's
    // namespace when no reconciled route or listener matches the target
    // Service/sectionName: route, Gateway/ListenerSet, and Service watches
    // (`triggers::backend_tls_policies_for`) re-run this reconciler as soon
    // as matching routes, listeners, or Service port names appear/disappear.
    ancestors.sort();
    ancestors.dedup();
    ancestors
}

/// Find which Gateways are ancestors of this BackendTLSPolicy, capped at
/// [`MAX_POLICY_ANCESTORS`].
pub fn find_ancestor_gateways(
    policy: &BackendTLSPolicy,
    store: &ConfigStore,
) -> Vec<(String, String)> {
    let mut ancestors = collect_ancestor_gateways(policy, store);
    ancestors.truncate(MAX_POLICY_ANCESTORS);
    ancestors
}

/// Gateway API `PolicyStatus.ancestors` `MaxItems`.
pub const MAX_POLICY_ANCESTORS: usize = 16;

/// Single source of truth for how `status.ancestors` is partitioned under the
/// 16-item API limit, used identically by payload serialization, diffing, and
/// overflow signaling.
struct AncestorStatusPlan<'a> {
    foreign: Vec<&'a PolicyAncestorStatus>,
    publishable: Vec<(String, String)>,
    unrepresentable: Vec<(String, String)>,
}

fn plan_ancestor_status<'a>(
    existing_ancestors: &'a [PolicyAncestorStatus],
    desired_ancestors: &[(String, String)],
) -> AncestorStatusPlan<'a> {
    let foreign: Vec<&PolicyAncestorStatus> = existing_ancestors
        .iter()
        .filter(|a| a.controller_name != CONTROLLER_NAME)
        .take(MAX_POLICY_ANCESTORS)
        .collect();
    let available = MAX_POLICY_ANCESTORS.saturating_sub(foreign.len());
    let split = desired_ancestors.len().min(available);
    AncestorStatusPlan {
        foreign,
        publishable: desired_ancestors[..split].to_vec(),
        unrepresentable: desired_ancestors[split..].to_vec(),
    }
}

fn build_status_payload(
    name: &str,
    namespace: &str,
    plan: &AncestorStatusPlan<'_>,
    desired_conditions: &[Condition],
) -> serde_json::Value {
    let conditions_json: Vec<_> = desired_conditions
        .iter()
        .map(|c| {
            json!({
                "type": c.type_,
                "status": c.status,
                "reason": c.reason,
                "message": c.message,
                "observedGeneration": c.observed_generation,
                "lastTransitionTime": c.last_transition_time.0.to_string(),
            })
        })
        .collect();

    let ours = plan.publishable.iter().map(|(gw_ns, gw_name)| {
        json!({
            "ancestorRef": {
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "name": gw_name,
                "namespace": gw_ns,
            },
            "controllerName": CONTROLLER_NAME,
            "conditions": conditions_json,
        })
    });

    let ancestors_json: Vec<_> = plan
        .foreign
        .iter()
        .filter_map(|a| serde_json::to_value(a).ok())
        .chain(ours)
        .collect();

    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "BackendTLSPolicy",
        "metadata": { "name": name, "namespace": namespace },
        "status": { "ancestors": ancestors_json }
    })
}

fn own_ancestor_conditions(
    existing_ancestors: &[PolicyAncestorStatus],
    policy_namespace: &str,
    publishable_ancestors: &[(String, String)],
    desired_conditions: &[Condition],
) -> Vec<Condition> {
    let existing_ours: Vec<&PolicyAncestorStatus> = existing_ancestors
        .iter()
        .filter(|a| a.controller_name == CONTROLLER_NAME)
        .collect();

    if publishable_ancestors.is_empty() && existing_ours.is_empty() {
        return desired_conditions.to_vec();
    }

    let existing_refs: Vec<(&str, &str)> = existing_ours
        .iter()
        .map(|a| {
            (
                a.ancestor_ref
                    .namespace
                    .as_deref()
                    .unwrap_or(policy_namespace),
                a.ancestor_ref.name.as_str(),
            )
        })
        .collect();
    let desired_refs: Vec<(&str, &str)> = publishable_ancestors
        .iter()
        .map(|(ns, name)| (ns.as_str(), name.as_str()))
        .collect();

    if existing_refs != desired_refs {
        return Vec::new();
    }

    if existing_ours
        .iter()
        .all(|a| status::conditions_equal(&a.conditions, desired_conditions))
    {
        return existing_ours
            .first()
            .map(|a| a.conditions.clone())
            .unwrap_or_default();
    }

    Vec::new()
}

/// Build a Kubernetes core `v1/Event` signaling on an ancestor Gateway that a
/// BackendTLSPolicy could not be represented in `status.ancestors` because the
/// 16-item API limit was reached.
fn build_unrepresentable_ancestor_event(
    policy_namespace: &str,
    policy_name: &str,
    gw_namespace: &str,
    gw_name: &str,
) -> (String, serde_json::Value) {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    (policy_namespace, policy_name, gw_namespace, gw_name).hash(&mut hasher);
    let event_name = format!("minkgw-btls-limit-{:016x}", hasher.finish());
    let payload = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": event_name,
            "namespace": gw_namespace,
        },
        "involvedObject": {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "namespace": gw_namespace,
            "name": gw_name,
        },
        "type": "Warning",
        "reason": "PolicyAncestorLimitExceeded",
        "message": format!(
            "BackendTLSPolicy {policy_namespace}/{policy_name} cannot add Gateway {gw_namespace}/{gw_name} to status.ancestors (limit {MAX_POLICY_ANCESTORS} reached); policy is unimplementable for this ancestor"
        ),
        "reportingComponent": CONTROLLER_NAME,
        "source": {
            "component": CONTROLLER_NAME,
        },
    });
    (event_name, payload)
}

fn overflow_events_for_plan(
    policy_namespace: &str,
    policy_name: &str,
    plan: &AncestorStatusPlan<'_>,
) -> Vec<(String, String, String, serde_json::Value)> {
    plan.unrepresentable
        .iter()
        .map(|(gw_ns, gw_name)| {
            let (event_name, payload) =
                build_unrepresentable_ancestor_event(policy_namespace, policy_name, gw_ns, gw_name);
            (gw_ns.clone(), gw_name.clone(), event_name, payload)
        })
        .collect()
}

pub async fn reconcile_backend_tls_policy(
    policy: Arc<BackendTLSPolicy>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let desired_conditions = super::policy_common::reconcile_publishing(
        &ctx.store,
        &ctx.store.backend_tls_policies,
        "BackendTLSPolicy",
        &policy.metadata,
        || reconcile_inner(&policy, &ctx.store),
    )?;

    let name = policy.metadata.name.as_deref().unwrap_or_default();
    let namespace = policy.metadata.namespace.as_deref().unwrap_or_default();

    // BackendTLSPolicy uses per-ancestor status format (max 16 items).
    // Patch with optimistic resourceVersion concurrency so concurrent foreign
    // status writes are re-read and merged rather than overwritten; record the
    // final overflow events from whichever snapshot wins.
    let all_ancestors = collect_ancestor_gateways(&policy, &ctx.store);
    let mut overflow_events = Vec::new();

    let api: Api<BackendTLSPolicy> = Api::namespaced(ctx.client.clone(), namespace);
    if let Err(e) = status::patch_atomic_status_with_rv(&api, name, policy.as_ref(), |current| {
        let existing_ancestors: &[PolicyAncestorStatus] = current
            .status
            .as_ref()
            .map(|s| s.ancestors.as_slice())
            .unwrap_or(&[]);
        let plan = plan_ancestor_status(existing_ancestors, &all_ancestors);
        overflow_events = overflow_events_for_plan(namespace, name, &plan);
        let current_conditions = own_ancestor_conditions(
            existing_ancestors,
            namespace,
            &plan.publishable,
            &desired_conditions,
        );
        if status::conditions_equal(&current_conditions, &desired_conditions) {
            return None;
        }
        Some(build_status_payload(
            name,
            namespace,
            &plan,
            &desired_conditions,
        ))
    })
    .await
    {
        // Surface the failure so error_policy_backend_tls requeues in 30 s
        // rather than leaving the policy without status for 300 s.
        log::warn!(
            "failed to write BackendTLSPolicy status for {}/{}: {}; retrying shortly",
            namespace,
            name,
            e
        );
        return Err(e.into());
    }

    // Reconcile overflow events independently of whether policy status patched:
    // adding a 17th ancestor that sorts last leaves the 16 published entries
    // unchanged, and prior event write failures also need to be retried.
    if !overflow_events.is_empty() {
        use k8s_openapi::api::core::v1::Event;
        use kube::api::{Patch, PatchParams};

        let pp = PatchParams::apply(super::FIELD_MANAGER).force();
        for (gw_ns, gw_name, event_name, event_payload) in &overflow_events {
            log::warn!(
                "BackendTLSPolicy {}/{}: status.ancestors is full ({} items); ancestor Gateway {}/{} cannot be represented",
                namespace,
                name,
                MAX_POLICY_ANCESTORS,
                gw_ns,
                gw_name
            );
            let event_api: Api<Event> = Api::namespaced(ctx.client.clone(), gw_ns);
            if let Err(e) = event_api
                .patch(event_name, &pp, &Patch::Apply(event_payload))
                .await
            {
                log::debug!(
                    "failed to emit PolicyAncestorLimitExceeded event for Gateway {}/{}: {}",
                    gw_ns,
                    gw_name,
                    e
                );
            }
        }
    }

    // Siblings on the same target and data plane acks re-run this policy
    // through the store's events.
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{
        BackendTLSPolicySpec, BackendTLSPolicySubjectAltName, BackendTLSPolicyTargetRef,
        BackendTLSPolicyValidation, LocalObjectReference,
    };
    use crate::store::{ConfigStore, SecretState};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
    use std::collections::HashMap;

    fn make_ca_configmap(store: &ConfigStore, ns: &str, name: &str, ca_pem: &str) {
        let mut data = HashMap::new();
        data.insert("ca.crt".to_string(), ca_pem.to_string());
        store.config_maps.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: name.to_string(),
            },
            SecretState { data },
        );
    }

    fn make_policy(
        name: &str,
        ns: &str,
        target_name: &str,
        section_name: Option<&str>,
        ca_configmap: &str,
        hostname: &str,
    ) -> BackendTLSPolicy {
        BackendTLSPolicy {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: BackendTLSPolicySpec {
                target_refs: vec![BackendTLSPolicyTargetRef {
                    group: String::new(),
                    kind: "Service".to_string(),
                    name: target_name.to_string(),
                    section_name: section_name.map(|s| s.to_string()),
                }],
                validation: BackendTLSPolicyValidation {
                    ca_certificate_refs: vec![LocalObjectReference {
                        group: String::new(),
                        kind: "ConfigMap".to_string(),
                        name: ca_configmap.to_string(),
                    }],
                    hostname: hostname.to_string(),
                    subject_alt_names: vec![],
                },
            },
            status: None,
        }
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy.go
    //   "HTTP request sent to Service with valid BackendTLSPolicy should succeed"
    //   → Accepted=True, ResolvedRefs=True
    // -----------------------------------------------------------------------
    #[test]
    fn test_valid_policy_accepted_and_resolved() {
        let store = ConfigStore::new();
        make_ca_configmap(
            &store,
            "default",
            "tls-ca",
            "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----",
        );

        let policy = make_policy(
            "normative-test",
            "default",
            "my-svc",
            Some("btls"),
            "tls-ca",
            "abc.example.com",
        );
        let conditions = reconcile_inner(&policy, &store).unwrap();

        assert_eq!(conditions.len(), 2);
        assert_eq!(conditions[0].type_, "Accepted");
        assert_eq!(conditions[0].status, "True");
        assert_eq!(conditions[0].reason, "Accepted");
        assert_eq!(conditions[1].type_, "ResolvedRefs");
        assert_eq!(conditions[1].status, "True");
        assert_eq!(conditions[1].reason, "ResolvedRefs");
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-invalid-ca-certificate-ref.go
    //   "BackendTLSPolicy with nonexistent ConfigMap"
    //   → Accepted=False(NoValidCACertificate), ResolvedRefs=False(InvalidCACertificateRef)
    // -----------------------------------------------------------------------
    #[test]
    fn test_nonexistent_ca_cert_ref_rejected() {
        let store = ConfigStore::new();
        // Do NOT add the configmap — it's nonexistent

        let policy = make_policy(
            "nonexistent-ca",
            "default",
            "my-svc",
            None,
            "nonexistent-ca-certificate",
            "abc.example.com",
        );
        let conditions = reconcile_inner(&policy, &store).unwrap();

        assert_eq!(conditions[0].type_, "Accepted");
        assert_eq!(conditions[0].status, "False");
        assert_eq!(conditions[0].reason, "NoValidCACertificate");

        assert_eq!(conditions[1].type_, "ResolvedRefs");
        assert_eq!(conditions[1].status, "False");
        assert_eq!(conditions[1].reason, "InvalidCACertificateRef");
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-invalid-ca-certificate-ref.go
    //   "BackendTLSPolicy with malformed ConfigMap (empty data)"
    //   → Accepted=False(NoValidCACertificate), ResolvedRefs=False(InvalidCACertificateRef)
    // -----------------------------------------------------------------------
    #[test]
    fn test_malformed_ca_cert_ref_rejected() {
        let store = ConfigStore::new();
        // Add configmap with empty data (no ca.crt key)
        store.config_maps.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "malformed-ca".to_string(),
            },
            SecretState {
                data: HashMap::new(),
            },
        );

        let policy = make_policy(
            "malformed-ca-ref",
            "default",
            "my-svc",
            None,
            "malformed-ca",
            "abc.example.com",
        );
        let conditions = reconcile_inner(&policy, &store).unwrap();

        assert_eq!(conditions[0].type_, "Accepted");
        assert_eq!(conditions[0].status, "False");
        assert_eq!(conditions[0].reason, "NoValidCACertificate");

        assert_eq!(conditions[1].type_, "ResolvedRefs");
        assert_eq!(conditions[1].status, "False");
        assert_eq!(conditions[1].reason, "InvalidCACertificateRef");
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-invalid-kind.go
    //   "BackendTLSPolicy with invalid CACertificateRef kind"
    //   → Accepted=False(NoValidCACertificate), ResolvedRefs=False(InvalidKind)
    // -----------------------------------------------------------------------
    #[test]
    fn test_invalid_kind_ca_cert_ref_rejected() {
        let store = ConfigStore::new();

        let mut policy = make_policy(
            "invalid-kind",
            "default",
            "my-svc",
            None,
            "whatever",
            "abc.example.com",
        );
        // Override the CA cert ref to have an invalid kind
        policy.spec.validation.ca_certificate_refs = vec![LocalObjectReference {
            group: "invalid.io".to_string(),
            kind: "InvalidKind".to_string(),
            name: "invalid-kind".to_string(),
        }];

        let conditions = reconcile_inner(&policy, &store).unwrap();

        assert_eq!(conditions[0].type_, "Accepted");
        assert_eq!(conditions[0].status, "False");
        assert_eq!(conditions[0].reason, "NoValidCACertificate");

        assert_eq!(conditions[1].type_, "ResolvedRefs");
        assert_eq!(conditions[1].status, "False");
        assert_eq!(conditions[1].reason, "InvalidKind");
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-conflict-resolution.go
    //   "Conflicting BackendTLSPolicies targeting same Service without section name"
    //   → Older=Accepted, Newer=Conflicted
    // -----------------------------------------------------------------------
    #[test]
    fn test_conflict_oldest_wins() {
        let store = ConfigStore::new();
        make_ca_configmap(&store, "default", "tls-ca", "CA-PEM");

        let mut older = make_policy(
            "policy-old",
            "default",
            "my-svc",
            None,
            "tls-ca",
            "old.example.com",
        );
        older.metadata.creation_timestamp = Some(Time(
            k8s_openapi::jiff::Timestamp::from_second(1000).unwrap(),
        ));

        let mut newer = make_policy(
            "policy-new",
            "default",
            "my-svc",
            None,
            "tls-ca",
            "new.example.com",
        );
        newer.metadata.creation_timestamp = Some(Time(
            k8s_openapi::jiff::Timestamp::from_second(2000).unwrap(),
        ));

        let conds_old = reconcile_inner(&older, &store).unwrap();
        assert_eq!(conds_old[0].status, "True", "older should be accepted");

        let conds_new = reconcile_inner(&newer, &store).unwrap();
        assert_eq!(conds_new[0].type_, "Accepted");
        assert_eq!(conds_new[0].status, "False");
        assert_eq!(conds_new[0].reason, "Conflicted");

        // Verify store state
        let old_key = NamespacedName {
            namespace: "default".to_string(),
            name: "policy-old".to_string(),
        };
        let new_key = NamespacedName {
            namespace: "default".to_string(),
            name: "policy-new".to_string(),
        };
        assert!(store.backend_tls_policies.get(&old_key).unwrap().accepted);
        assert!(!store.backend_tls_policies.get(&new_key).unwrap().accepted);
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-conflict-resolution.go
    //   "BackendTLSPolicies targeting same Service with and without section name"
    //   → Both accepted (different scope, no conflict)
    // -----------------------------------------------------------------------
    #[test]
    fn test_section_vs_no_section_no_conflict() {
        let store = ConfigStore::new();
        make_ca_configmap(&store, "default", "tls-ca", "CA-PEM");

        let with_section = make_policy(
            "with-section",
            "default",
            "my-svc",
            Some("https-1"),
            "tls-ca",
            "other.example.com",
        );
        let without_section = make_policy(
            "without-section",
            "default",
            "my-svc",
            None,
            "tls-ca",
            "abc.example.com",
        );

        let conds1 = reconcile_inner(&with_section, &store).unwrap();
        let conds2 = reconcile_inner(&without_section, &store).unwrap();

        assert_eq!(conds1[0].status, "True", "with-section should be accepted");
        assert_eq!(
            conds2[0].status, "True",
            "without-section should be accepted (different scope)"
        );
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-san.go
    //   "valid BackendTLSPolicy containing dns SAN"
    //   → Accepted, SAN stored in state
    // -----------------------------------------------------------------------
    #[test]
    fn test_san_dns_stored_in_state() {
        let store = ConfigStore::new();
        make_ca_configmap(&store, "default", "tls-ca", "CA-PEM");

        let mut policy = make_policy(
            "san-dns",
            "default",
            "my-svc",
            Some("btls"),
            "tls-ca",
            "abc.example.com",
        );
        policy.spec.validation.subject_alt_names = vec![BackendTLSPolicySubjectAltName {
            san_type: "Hostname".to_string(),
            hostname: Some("abc.example.com".to_string()),
            uri: None,
        }];

        let conditions = reconcile_inner(&policy, &store).unwrap();
        assert_eq!(conditions[0].status, "True");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "san-dns".to_string(),
        };
        let state = store.backend_tls_policies.get(&key).unwrap();
        assert_eq!(state.subject_alt_names.len(), 1);
        assert_eq!(state.subject_alt_names[0].san_type, "Hostname");
        assert_eq!(state.subject_alt_names[0].value, "abc.example.com");
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-san.go
    //   "valid BackendTLSPolicy containing uri SAN"
    // -----------------------------------------------------------------------
    #[test]
    fn test_san_uri_stored_in_state() {
        let store = ConfigStore::new();
        make_ca_configmap(&store, "default", "tls-ca", "CA-PEM");

        let mut policy = make_policy(
            "san-uri",
            "default",
            "my-svc",
            Some("btls"),
            "tls-ca",
            "abc.example.com",
        );
        policy.spec.validation.subject_alt_names = vec![BackendTLSPolicySubjectAltName {
            san_type: "URI".to_string(),
            hostname: None,
            uri: Some("spiffe://abc.example.com/test-identity".to_string()),
        }];

        let conditions = reconcile_inner(&policy, &store).unwrap();
        assert_eq!(conditions[0].status, "True");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "san-uri".to_string(),
        };
        let state = store.backend_tls_policies.get(&key).unwrap();
        assert_eq!(state.subject_alt_names[0].san_type, "URI");
        assert_eq!(
            state.subject_alt_names[0].value,
            "spiffe://abc.example.com/test-identity"
        );
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-san.go
    //   "valid BackendTLSPolicy containing multi SAN"
    // -----------------------------------------------------------------------
    #[test]
    fn test_multiple_sans_stored() {
        let store = ConfigStore::new();
        make_ca_configmap(&store, "default", "tls-ca", "CA-PEM");

        let mut policy = make_policy(
            "multi-san",
            "default",
            "my-svc",
            Some("btls"),
            "tls-ca",
            "abc.example.com",
        );
        policy.spec.validation.subject_alt_names = vec![
            BackendTLSPolicySubjectAltName {
                san_type: "URI".to_string(),
                hostname: None,
                uri: Some("spiffe://abc.example.com/test-identity".to_string()),
            },
            BackendTLSPolicySubjectAltName {
                san_type: "Hostname".to_string(),
                hostname: Some("abc.example.com".to_string()),
                uri: None,
            },
        ];

        let conditions = reconcile_inner(&policy, &store).unwrap();
        assert_eq!(conditions[0].status, "True");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-san".to_string(),
        };
        let state = store.backend_tls_policies.get(&key).unwrap();
        assert_eq!(state.subject_alt_names.len(), 2);
    }

    // -----------------------------------------------------------------------
    // Test: different services = no conflict
    // -----------------------------------------------------------------------
    #[test]
    fn test_different_targets_no_conflict() {
        let store = ConfigStore::new();
        make_ca_configmap(&store, "default", "tls-ca", "CA-PEM");

        let p1 = make_policy("pol-a", "default", "svc-a", None, "tls-ca", "a.example.com");
        let p2 = make_policy("pol-b", "default", "svc-b", None, "tls-ca", "b.example.com");

        let c1 = reconcile_inner(&p1, &store).unwrap();
        let c2 = reconcile_inner(&p2, &store).unwrap();

        assert_eq!(c1[0].status, "True");
        assert_eq!(c2[0].status, "True");
    }

    // -----------------------------------------------------------------------
    // Mirrors: backendtlspolicy-conflict-resolution.go
    //   BackendTLSPolicyMustHaveCondition checks condition against a specific
    //   Gateway (gwNN). The ancestor ref must point to the Gateway that has
    //   routes referencing the target Service, not a random gateway.
    // -----------------------------------------------------------------------
    #[test]
    fn test_find_ancestor_gateway_from_route() {
        use crate::store::*;

        let store = ConfigStore::new();

        // Two gateways
        store.gateways.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "gw-a".to_string(),
            },
            GatewayState {
                name: "gw-a".to_string(),
                namespace: "ns".to_string(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        store.gateways.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "gw-b".to_string(),
            },
            GatewayState {
                name: "gw-b".to_string(),
                namespace: "ns".to_string(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        // HTTPRoute attached to gw-a, referencing "target-svc"
        store.http_routes.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "route-1".to_string(),
            },
            HTTPRouteState {
                namespace: "ns".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "ns".to_string(),
                    gateway_name: "gw-a".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns".to_string(),
                        name: "target-svc".to_string(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let policy = make_policy("test-pol", "ns", "target-svc", None, "ca", "example.com");
        let ancestors = find_ancestor_gateways(&policy, &store);

        assert_eq!(
            ancestors.len(),
            1,
            "should find exactly one ancestor gateway"
        );
        assert_eq!(
            ancestors[0],
            ("ns".to_string(), "gw-a".to_string()),
            "ancestor should be gw-a (the gateway with the route referencing target-svc)"
        );
    }

    #[test]
    fn test_find_ancestor_gateway_no_routes_returns_empty() {
        use crate::store::*;

        let store = ConfigStore::new();

        // Unrelated Gateways in the same or other namespaces must never be
        // reported as ancestors when no route references the target Service.
        store.gateways.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "gw-x".to_string(),
            },
            GatewayState {
                name: "gw-x".to_string(),
                namespace: "ns".to_string(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        store.gateways.insert(
            NamespacedName {
                namespace: "elsewhere".to_string(),
                name: "gw-far".to_string(),
            },
            GatewayState {
                name: "gw-far".to_string(),
                namespace: "elsewhere".to_string(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let policy = make_policy("test-pol", "ns", "orphan-svc", None, "ca", "example.com");
        let ancestors = find_ancestor_gateways(&policy, &store);

        assert!(
            ancestors.is_empty(),
            "policy with no referencing routes must report no ancestors, got {ancestors:?}"
        );
    }

    /// With >16 ancestor Gateways referencing the target Service, status.ancestors
    /// must be deterministically sorted and capped at the 16-item API maximum
    /// (`status.ancestors: must have at most 16 items`).
    #[test]
    fn test_find_ancestor_gateways_capped_at_api_maximum() {
        use crate::store::*;

        let store = ConfigStore::new();
        let mut parent_refs = Vec::new();
        for i in 0..27 {
            let name = format!("gw-{i:02}");
            store.gateways.insert(
                NamespacedName {
                    namespace: "ns".to_string(),
                    name: name.clone(),
                },
                GatewayState {
                    name: name.clone(),
                    namespace: "ns".to_string(),
                    listeners: vec![],
                    generation: 1,
                    allowed_listener_namespaces_from: None,
                    allowed_listener_match_labels: Vec::new(),
                },
            );
            parent_refs.push(ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: "ns".to_string(),
                gateway_name: name,
                section_name: None,
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            });
        }
        store.http_routes.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "wide-route".to_string(),
            },
            HTTPRouteState {
                namespace: "ns".to_string(),
                hostnames: vec![],
                parent_refs,
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns".to_string(),
                        name: "target-svc".to_string(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let policy = make_policy("test-pol", "ns", "target-svc", None, "ca", "example.com");
        let ancestors = find_ancestor_gateways(&policy, &store);
        assert_eq!(ancestors.len(), MAX_POLICY_ANCESTORS);
        let names: Vec<&str> = ancestors.iter().map(|(_, n)| n.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "deterministic order so truncation is stable");
        assert_eq!(names[0], "gw-00");
        assert_eq!(names[MAX_POLICY_ANCESTORS - 1], "gw-15");

        // Replacing wide-route with a single-Gateway route yields only gw-26.
        store.http_routes.remove(&NamespacedName {
            namespace: "ns".to_string(),
            name: "wide-route".to_string(),
        });
        store.http_routes.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "route".to_string(),
            },
            HTTPRouteState {
                namespace: "ns".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "ns".to_string(),
                    gateway_name: "gw-26".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "ns".to_string(),
                        name: "target-svc".to_string(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
        assert_eq!(
            find_ancestor_gateways(&policy, &store),
            vec![("ns".to_string(), "gw-26".to_string())]
        );
    }

    #[test]
    fn test_status_payload_uses_controller_name_and_preserves_foreign_ancestors() {
        use crate::gateway_types::ParentReference;

        let desired_conditions = vec![status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "Policy accepted",
            2,
        )];
        let foreign = PolicyAncestorStatus {
            ancestor_ref: ParentReference {
                group: Some("gateway.networking.k8s.io".to_string()),
                kind: Some("Gateway".to_string()),
                name: "other-gw".to_string(),
                namespace: Some("ns".to_string()),
                ..Default::default()
            },
            controller_name: "example.com/other-controller".to_string(),
            conditions: vec![status::build_condition(
                "Accepted", true, "Accepted", "theirs", 1,
            )],
        };
        let stale_ours = PolicyAncestorStatus {
            ancestor_ref: ParentReference {
                group: Some("gateway.networking.k8s.io".to_string()),
                kind: Some("Gateway".to_string()),
                name: "old-gw".to_string(),
                namespace: Some("ns".to_string()),
                ..Default::default()
            },
            controller_name: CONTROLLER_NAME.to_string(),
            conditions: vec![status::build_condition(
                "Accepted", false, "Pending", "old", 1,
            )],
        };

        let existing = vec![foreign, stale_ours];
        let plan = plan_ancestor_status(&existing, &[("ns".to_string(), "my-gw".to_string())]);
        let payload = build_status_payload("tls-pol", "ns", &plan, &desired_conditions);

        let ancestors = payload["status"]["ancestors"].as_array().unwrap();
        assert_eq!(ancestors.len(), 2);
        assert_eq!(
            ancestors[0]["controllerName"],
            "example.com/other-controller"
        );
        assert_eq!(ancestors[0]["ancestorRef"]["name"], "other-gw");
        assert_eq!(ancestors[1]["controllerName"], CONTROLLER_NAME);
        assert_eq!(ancestors[1]["ancestorRef"]["name"], "my-gw");
        assert_eq!(ancestors[1]["ancestorRef"]["namespace"], "ns");
        assert_eq!(ancestors[1]["conditions"][0]["type"], "Accepted");
        assert_eq!(ancestors[1]["conditions"][0]["status"], "True");
    }

    #[test]
    fn test_capped_ancestors_with_foreign_entry_is_idempotent_on_second_reconcile() {
        use crate::gateway_types::ParentReference;

        let desired_conditions = vec![status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "Policy accepted",
            1,
        )];
        let foreign = PolicyAncestorStatus {
            ancestor_ref: ParentReference {
                group: Some("gateway.networking.k8s.io".to_string()),
                kind: Some("Gateway".to_string()),
                name: "foreign-gw".to_string(),
                namespace: Some("ns".to_string()),
                ..Default::default()
            },
            controller_name: "example.com/other-controller".to_string(),
            conditions: vec![status::build_condition(
                "Accepted", true, "Accepted", "theirs", 1,
            )],
        };
        let desired_16: Vec<(String, String)> = (0..16)
            .map(|i| ("ns".to_string(), format!("gw-{i:02}")))
            .collect();

        // First reconcile: 1 foreign + 16 desired local => 15 publishable + 1 unrepresentable.
        let existing_foreign = [foreign];
        let plan1 = plan_ancestor_status(&existing_foreign, &desired_16);
        assert_eq!(plan1.foreign.len(), 1);
        assert_eq!(plan1.publishable.len(), 15);
        assert_eq!(
            plan1.unrepresentable,
            vec![("ns".to_string(), "gw-15".to_string())]
        );

        let payload = build_status_payload("tls-pol", "ns", &plan1, &desired_conditions);
        let serialized_ancestors: Vec<PolicyAncestorStatus> =
            serde_json::from_value(payload["status"]["ancestors"].clone()).unwrap();
        assert_eq!(serialized_ancestors.len(), MAX_POLICY_ANCESTORS);

        // Second reconcile with the capped status persisted: comparator uses the
        // exact same publishable set (15 local entries), so no patch is issued.
        let plan2 = plan_ancestor_status(&serialized_ancestors, &desired_16);
        assert_eq!(plan2.publishable, plan1.publishable);
        assert_eq!(plan2.unrepresentable, plan1.unrepresentable);
        let current = own_ancestor_conditions(
            &serialized_ancestors,
            "ns",
            &plan2.publishable,
            &desired_conditions,
        );
        assert!(
            status::conditions_equal(&current, &desired_conditions),
            "second reconcile of capped status must not trigger another patch"
        );

        // Overflow signaling event targets the unrepresentable ancestor Gateway.
        let (event_name, event) =
            build_unrepresentable_ancestor_event("ns", "tls-pol", "ns", "gw-15");
        assert!(event_name.starts_with("minkgw-btls-limit-"));
        assert_eq!(event["kind"], "Event");
        assert_eq!(event["type"], "Warning");
        assert_eq!(event["reason"], "PolicyAncestorLimitExceeded");
        assert_eq!(event["involvedObject"]["kind"], "Gateway");
        assert_eq!(event["involvedObject"]["name"], "gw-15");
        assert_eq!(event["involvedObject"]["namespace"], "ns");
        assert_eq!(event["reportingComponent"], CONTROLLER_NAME);
    }

    #[test]
    fn test_own_ancestor_conditions_matches_controller_name_and_ancestors() {
        use crate::gateway_types::ParentReference;

        let desired = vec![status::build_condition(
            "Accepted", true, "Accepted", "ok", 1,
        )];
        let desired_ancestors = vec![("ns".to_string(), "gw-1".to_string())];

        let foreign_only = vec![PolicyAncestorStatus {
            ancestor_ref: ParentReference {
                name: "gw-1".to_string(),
                namespace: Some("ns".to_string()),
                ..Default::default()
            },
            controller_name: "minkgw.dev/controller".to_string(),
            conditions: desired.clone(),
        }];
        let current = own_ancestor_conditions(&foreign_only, "ns", &desired_ancestors, &desired);
        assert!(
            !status::conditions_equal(&current, &desired),
            "entries under a different controllerName must not suppress patching"
        );

        let matching = vec![
            foreign_only[0].clone(),
            PolicyAncestorStatus {
                ancestor_ref: ParentReference {
                    name: "gw-1".to_string(),
                    namespace: Some("ns".to_string()),
                    ..Default::default()
                },
                controller_name: CONTROLLER_NAME.to_string(),
                conditions: desired.clone(),
            },
        ];
        let current = own_ancestor_conditions(&matching, "ns", &desired_ancestors, &desired);
        assert!(
            status::conditions_equal(&current, &desired),
            "identical ancestor set and conditions should skip patching"
        );

        let expanded = vec![
            ("ns".to_string(), "gw-1".to_string()),
            ("ns".to_string(), "gw-2".to_string()),
        ];
        let current = own_ancestor_conditions(&matching, "ns", &expanded, &desired);
        assert!(
            !status::conditions_equal(&current, &desired),
            "new ancestor gateway must trigger a status patch even when conditions are unchanged"
        );
    }

    #[test]
    fn test_overflow_event_reconciled_when_17th_ancestor_added_to_unchanged_16_status() {
        let desired_conditions = vec![status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "Policy accepted",
            1,
        )];

        // Persist initial status with 16 local Gateways (gw-00..gw-15).
        let desired_16: Vec<(String, String)> = (0..16)
            .map(|i| ("ns".to_string(), format!("gw-{i:02}")))
            .collect();
        let initial_plan = plan_ancestor_status(&[], &desired_16);
        assert_eq!(initial_plan.publishable.len(), MAX_POLICY_ANCESTORS);
        assert!(initial_plan.unrepresentable.is_empty());
        assert!(overflow_events_for_plan("ns", "tls-pol", &initial_plan).is_empty());

        let initial_payload =
            build_status_payload("tls-pol", "ns", &initial_plan, &desired_conditions);
        let published_16: Vec<PolicyAncestorStatus> =
            serde_json::from_value(initial_payload["status"]["ancestors"].clone()).unwrap();

        // Add a 17th local Gateway (gw-16) that sorts last.
        let mut desired_17 = desired_16;
        desired_17.push(("ns".to_string(), "gw-16".to_string()));
        let next_plan = plan_ancestor_status(&published_16, &desired_17);
        assert_eq!(next_plan.publishable.len(), MAX_POLICY_ANCESTORS);
        assert_eq!(
            next_plan.unrepresentable,
            vec![("ns".to_string(), "gw-16".to_string())]
        );

        // Published ancestor status is unchanged (no policy status patch needed)...
        let current = own_ancestor_conditions(
            &published_16,
            "ns",
            &next_plan.publishable,
            &desired_conditions,
        );
        assert!(
            status::conditions_equal(&current, &desired_conditions),
            "16 published entries and conditions did not change"
        );

        // ...yet the overflow event for gw-16 is still produced independently.
        let events = overflow_events_for_plan("ns", "tls-pol", &next_plan);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "ns");
        assert_eq!(events[0].1, "gw-16");
        assert_eq!(events[0].3["reason"], "PolicyAncestorLimitExceeded");
        assert_eq!(events[0].3["involvedObject"]["name"], "gw-16");
    }

    #[test]
    fn test_find_ancestor_gateway_from_grpc_route() {
        use crate::store::*;

        let store = ConfigStore::new();
        // Policy lives in "backend-ns", GRPCRoute attaches to a Gateway in "gw-ns".
        // Without scanning grpc_routes, fallback only checks Gateways in "backend-ns"
        // (and when an HTTPRoute also targets the Service, fallback doesn't even run).
        store.grpc_routes.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "grpc-route".to_string(),
            },
            GRPCRouteState {
                namespace: "backend-ns".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "gw-ns".to_string(),
                        gateway_name: "gw-grpc".to_string(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "gw-ns".to_string(),
                        gateway_name: "gw-rejected".to_string(),
                        section_name: None,
                        port: None,
                        accepted: false,
                        resolved_refs: true,
                        reject_reason: Some("NotAllowedByListeners".to_string()),
                    },
                ],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "grpc-svc".to_string(),
                        port: 8443,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let policy = make_policy(
            "grpc-btls",
            "backend-ns",
            "grpc-svc",
            None,
            "ca",
            "grpc.example.com",
        );
        assert_eq!(
            find_ancestor_gateways(&policy, &store),
            vec![("gw-ns".to_string(), "gw-grpc".to_string())],
            "GRPCRoute's accepted Gateway must be discovered (and unaccepted ignored)"
        );

        // Adding an HTTPRoute targeting the same Service on another Gateway must
        // keep BOTH Gateways in deterministic sorted order.
        store.http_routes.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "http-route".to_string(),
            },
            HTTPRouteState {
                namespace: "backend-ns".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "gw-ns".to_string(),
                    gateway_name: "gw-http".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "grpc-svc".to_string(),
                        port: 8443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        assert_eq!(
            find_ancestor_gateways(&policy, &store),
            vec![
                ("gw-ns".to_string(), "gw-grpc".to_string()),
                ("gw-ns".to_string(), "gw-http".to_string()),
            ]
        );
    }

    #[test]
    fn test_find_ancestor_gateway_from_tls_route() {
        use crate::store::*;

        let store = ConfigStore::new();
        store.tls_routes.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "tls-route".to_string(),
            },
            TLSRouteState {
                namespace: "backend-ns".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "gw-ns".to_string(),
                        gateway_name: "gw-tls".to_string(),
                        section_name: Some("tls-term".to_string()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "gw-ns".to_string(),
                        gateway_name: "gw-unaccepted".to_string(),
                        section_name: None,
                        port: None,
                        accepted: false,
                        resolved_refs: true,
                        reject_reason: Some("NoMatchingParent".to_string()),
                    },
                ],
                backend_refs: vec![BackendRefState {
                    namespace: "backend-ns".to_string(),
                    name: "tls-svc".to_string(),
                    port: 8443,
                    weight: 1,
                    filters: vec![],
                }],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        let policy = make_policy(
            "tls-btls",
            "backend-ns",
            "tls-svc",
            None,
            "ca",
            "tls.example.com",
        );
        assert_eq!(
            find_ancestor_gateways(&policy, &store),
            vec![("gw-ns".to_string(), "gw-tls".to_string())],
            "TLSRoute's accepted Gateway must be discovered (and unaccepted ignored)"
        );
    }

    #[test]
    fn test_find_ancestor_gateway_resolves_listener_set_parent() {
        use crate::store::*;

        let store = ConfigStore::new();
        store.listener_sets.insert(
            NamespacedName {
                namespace: "ls-ns".to_string(),
                name: "ls-accepted".to_string(),
            },
            ListenerSetState {
                name: "ls-accepted".to_string(),
                namespace: "ls-ns".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "gw-ns".to_string(),
                    name: "parent-gw".to_string(),
                },
                listeners: vec![],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        store.listener_sets.insert(
            NamespacedName {
                namespace: "ls-ns".to_string(),
                name: "ls-rejected".to_string(),
            },
            ListenerSetState {
                name: "ls-rejected".to_string(),
                namespace: "ls-ns".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "gw-ns".to_string(),
                    name: "rejected-parent-gw".to_string(),
                },
                listeners: vec![],
                accepted: false,
                generation: 1,
                not_accepted_reason: Some("NotAllowed".to_string()),
                creation_timestamp: 0,
            },
        );

        store.http_routes.insert(
            NamespacedName {
                namespace: "app".to_string(),
                name: "via-ls".to_string(),
            },
            HTTPRouteState {
                namespace: "app".to_string(),
                hostnames: vec![],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::ListenerSet,
                        gateway_namespace: "ls-ns".to_string(),
                        gateway_name: "ls-accepted".to_string(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::ListenerSet,
                        gateway_namespace: "ls-ns".to_string(),
                        gateway_name: "ls-rejected".to_string(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                ],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "app".to_string(),
                        name: "svc".to_string(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let policy = make_policy("pol", "app", "svc", None, "ca", "svc.example.com");
        assert_eq!(
            find_ancestor_gateways(&policy, &store),
            vec![("gw-ns".to_string(), "parent-gw".to_string())],
            "accepted ListenerSet parent must resolve to its parent Gateway"
        );
    }

    #[test]
    fn test_grpc_and_tls_route_reconcilers_trigger_backend_tls_policy_updates() {
        use crate::gateway_types::{
            GRPCBackendRef, GRPCRoute, GRPCRouteRule, GRPCRouteSpec, ParentReference,
            TLSBackendRef, TLSRoute, TLSRouteRule, TLSRouteSpec,
        };
        use crate::store::*;

        let store = ConfigStore::new();
        let allow_same = AllowedRoutesState {
            namespaces_from: "Same".to_string(),
            namespace_selector: None,
        };
        store.gateways.insert(
            NamespacedName {
                namespace: "ns".to_string(),
                name: "gw".to_string(),
            },
            GatewayState {
                name: "gw".to_string(),
                namespace: "ns".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "https".to_string(),
                        port: 443,
                        protocol: "HTTPS".to_string(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: allow_same.clone(),
                        tls_cert_refs: vec![],
                        tls_mode: Some("Terminate".to_string()),
                        external_auth_filters: vec![],
                    },
                    ListenerState {
                        name: "tls".to_string(),
                        port: 8443,
                        protocol: "TLS".to_string(),
                        hostname: Some("tls.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: allow_same,
                        tls_cert_refs: vec![],
                        tls_mode: Some("Terminate".to_string()),
                        external_auth_filters: vec![],
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );

        let grpc_policy = Arc::new(make_policy(
            "grpc-pol",
            "ns",
            "grpc-backend",
            None,
            "ca",
            "grpc.example.com",
        ));
        let tls_policy = Arc::new(make_policy(
            "tls-pol",
            "ns",
            "tls-backend",
            None,
            "ca",
            "tls.example.com",
        ));
        let policies = vec![grpc_policy, tls_policy];

        let mut rx = store.events.subscribe();

        let grpc_route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-rt".to_string()),
                namespace: Some("ns".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".to_string(),
                    section_name: Some("https".to_string()),
                    ..Default::default()
                }],
                hostnames: vec!["grpc.example.com".to_string()],
                rules: vec![GRPCRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![GRPCBackendRef {
                        name: "grpc-backend".to_string(),
                        port: Some(8443),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };
        crate::reconcilers::grpc_route::reconcile_grpc_route_inner(&grpc_route, &store).unwrap();
        let (_, ev) = rx
            .try_recv()
            .expect("GRPCRoute reconcile must publish Event::Route");
        let triggered = crate::triggers::backend_tls_policies_for(&ev, &policies);
        assert_eq!(triggered.len(), 1);
        assert_eq!(triggered[0].name, "grpc-pol");

        let tls_route = TLSRoute {
            metadata: ObjectMeta {
                name: Some("tls-rt".to_string()),
                namespace: Some("ns".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: TLSRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".to_string(),
                    section_name: Some("tls".to_string()),
                    ..Default::default()
                }],
                hostnames: vec!["tls.example.com".to_string()],
                rules: vec![TLSRouteRule {
                    backend_refs: vec![TLSBackendRef {
                        name: "tls-backend".to_string(),
                        port: Some(8443),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };
        crate::reconcilers::tls_route::reconcile_tls_route_inner(&tls_route, &store).unwrap();
        let (_, ev) = rx
            .try_recv()
            .expect("TLSRoute reconcile must publish Event::Route");
        let triggered = crate::triggers::backend_tls_policies_for(&ev, &policies);
        assert_eq!(triggered.len(), 1);
        assert_eq!(triggered[0].name, "tls-pol");

        // Service port-name changes must also wake BackendTLSPolicy so sectionName
        // ancestor filtering stays current when Service reconciles after policy/route.
        let svc_ev = Event::Service(NamespacedName {
            namespace: "ns".to_string(),
            name: "grpc-backend".to_string(),
        });
        let triggered = crate::triggers::backend_tls_policies_for(&svc_ev, &policies);
        assert_eq!(triggered.len(), 1);
        assert_eq!(triggered[0].name, "grpc-pol");
    }

    #[test]
    fn test_find_ancestor_gateway_respects_section_name_port_scope() {
        use crate::gateway_types::ParentReference;
        use crate::store::*;

        let store = ConfigStore::new();
        // Unrelated Gateway in the policy's own namespace — must NEVER be
        // fabricated as an ancestor when no route targets the policy's port.
        store.gateways.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "gw-local".to_string(),
            },
            GatewayState {
                name: "gw-local".to_string(),
                namespace: "backend-ns".to_string(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
        // Multi-port Service: grpc on 8443, admin on 9443.
        store.service_port_names.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "dual-svc".to_string(),
                port: 8443,
            },
            "grpc".to_string(),
        );
        store.service_port_names.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "dual-svc".to_string(),
                port: 9443,
            },
            "admin".to_string(),
        );

        // GRPCRoute on gw-grpc targets port 8443 ("grpc").
        store.grpc_routes.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "grpc-rt".to_string(),
            },
            GRPCRouteState {
                namespace: "backend-ns".to_string(),
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "gw-ns".to_string(),
                    gateway_name: "gw-grpc".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "dual-svc".to_string(),
                        port: 8443,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // HTTPRoute on gw-http targets port 9443 ("admin").
        store.http_routes.insert(
            NamespacedName {
                namespace: "backend-ns".to_string(),
                name: "http-rt".to_string(),
            },
            HTTPRouteState {
                namespace: "backend-ns".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "gw-ns".to_string(),
                    gateway_name: "gw-http".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "backend-ns".to_string(),
                        name: "dual-svc".to_string(),
                        port: 9443,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Policy scoped to sectionName: "grpc" must report ONLY gw-grpc.
        let scoped_policy = make_policy(
            "grpc-only-btls",
            "backend-ns",
            "dual-svc",
            Some("grpc"),
            "ca",
            "grpc.example.com",
        );
        assert_eq!(
            find_ancestor_gateways(&scoped_policy, &store),
            vec![("gw-ns".to_string(), "gw-grpc".to_string())],
            "sectionName-scoped policy must not include Gateways targeting a different Service port"
        );

        // Service-wide policy (no sectionName) must still report BOTH route Gateways (never gw-local).
        let service_wide_policy = make_policy(
            "svc-wide-btls",
            "backend-ns",
            "dual-svc",
            None,
            "ca",
            "grpc.example.com",
        );
        assert_eq!(
            find_ancestor_gateways(&service_wide_policy, &store),
            vec![
                ("gw-ns".to_string(), "gw-grpc".to_string()),
                ("gw-ns".to_string(), "gw-http".to_string()),
            ],
            "service-wide policy must match routes targeting any port on the Service"
        );

        // Remove the last route that used the "grpc" port (only the "admin"
        // HTTPRoute remains, plus the unrelated local Gateway in backend-ns).
        store.grpc_routes.remove(&NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "grpc-rt".to_string(),
        });
        assert!(
            find_ancestor_gateways(&scoped_policy, &store).is_empty(),
            "removing the last route on sectionName 'grpc' must yield empty ancestors, never local Gateway fallback"
        );
        assert_eq!(
            find_ancestor_gateways(&service_wide_policy, &store),
            vec![("gw-ns".to_string(), "gw-http".to_string())],
            "service-wide policy must still track the remaining admin-port Gateway"
        );

        // Removing minkgw's previously published gw-grpc ancestor triggers a status cleanup write.
        let desired_conds = vec![status::build_condition(
            "Accepted", true, "Accepted", "ok", 1,
        )];
        let prev_status = vec![PolicyAncestorStatus {
            ancestor_ref: ParentReference {
                group: Some("gateway.networking.k8s.io".to_string()),
                kind: Some("Gateway".to_string()),
                namespace: Some("gw-ns".to_string()),
                name: "gw-grpc".to_string(),
                section_name: None,
                port: None,
            },
            controller_name: CONTROLLER_NAME.to_string(),
            conditions: desired_conds.clone(),
        }];
        let current_after_removal =
            own_ancestor_conditions(&prev_status, "backend-ns", &[], &desired_conds);
        assert!(
            !status::conditions_equal(&current_after_removal, &desired_conds),
            "empty desired ancestors must request status cleanup when stale gw-grpc entry remains"
        );

        // Removing the remaining admin route leaves zero referencing routes;
        // both policies must report empty ancestors (never gw-local).
        store.http_routes.remove(&NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "http-rt".to_string(),
        });
        assert!(find_ancestor_gateways(&scoped_policy, &store).is_empty());
        assert!(find_ancestor_gateways(&service_wide_policy, &store).is_empty());
    }

    #[test]
    fn test_backend_tls_policy_discovers_ancestors_from_external_auth_filters() {
        use crate::store::*;

        let store = ConfigStore::new();
        let auth_ea = |port: u16| ExternalAuthFilterState {
            protocol: "GRPC".to_string(),
            service_namespace: "auth".to_string(),
            service_name: "auth-svc".to_string(),
            port,
            allowed_request_headers: vec![],
            allowed_response_headers: vec![],
            http_path_prefix: None,
            forward_body_max_size: None,
            fail_closed_invalid: false,
        };

        store.service_port_names.insert(
            ServiceKey {
                namespace: "auth".to_string(),
                name: "auth-svc".to_string(),
                port: 9001,
            },
            "grpc-auth".to_string(),
        );
        store.service_port_names.insert(
            ServiceKey {
                namespace: "auth".to_string(),
                name: "auth-svc".to_string(),
                port: 9002,
            },
            "other".to_string(),
        );

        // Accepted Gateway listener using ExternalAuth on port 9001.
        store.gateways.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "gw-listener".to_string(),
            },
            GatewayState {
                name: "gw-listener".to_string(),
                namespace: "apps".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "All".to_string(),
                        namespace_selector: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![auth_ea(9001)],
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: vec![],
            },
        );
        // Unaccepted Gateway listener -> ignored.
        store.gateways.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "gw-unaccepted".to_string(),
            },
            GatewayState {
                name: "gw-unaccepted".to_string(),
                namespace: "apps".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: false,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "All".to_string(),
                        namespace_selector: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![auth_ea(9001)],
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: vec![],
            },
        );
        // Accepted ListenerSet -> resolves to parent gw-ls.
        store.listener_sets.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "ls-ok".to_string(),
            },
            ListenerSetState {
                name: "ls-ok".to_string(),
                namespace: "apps".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "apps".to_string(),
                    name: "gw-ls".to_string(),
                },
                listeners: vec![ListenerState {
                    name: "ls-http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "All".to_string(),
                        namespace_selector: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![auth_ea(9001)],
                }],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        // Unaccepted ListenerSet -> excluded.
        store.listener_sets.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "ls-bad".to_string(),
            },
            ListenerSetState {
                name: "ls-bad".to_string(),
                namespace: "apps".to_string(),
                parent_gateway: NamespacedName {
                    namespace: "apps".to_string(),
                    name: "gw-ls-ignored".to_string(),
                },
                listeners: vec![ListenerState {
                    name: "ls-http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "All".to_string(),
                        namespace_selector: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![auth_ea(9001)],
                }],
                accepted: false,
                generation: 1,
                not_accepted_reason: Some("ListenersNotValid".to_string()),
                creation_timestamp: 0,
            },
        );
        // HTTPRoute with accepted gw-route and rejected gw-ignored.
        store.http_routes.insert(
            NamespacedName {
                namespace: "apps".to_string(),
                name: "hr-auth".to_string(),
            },
            HTTPRouteState {
                namespace: "apps".to_string(),
                hostnames: vec![],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "apps".to_string(),
                        gateway_name: "gw-route".to_string(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "apps".to_string(),
                        gateway_name: "gw-ignored".to_string(),
                        section_name: None,
                        port: None,
                        accepted: false,
                        resolved_refs: true,
                        reject_reason: Some("NotAllowedByListeners".to_string()),
                    },
                ],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![HTTPFilterState::ExternalAuth(auth_ea(9001))],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let expected = vec![
            ("apps".to_string(), "gw-listener".to_string()),
            ("apps".to_string(), "gw-ls".to_string()),
            ("apps".to_string(), "gw-route".to_string()),
        ];

        let wide = make_policy("wide", "auth", "auth-svc", None, "ca", "auth.internal");
        assert_eq!(find_ancestor_gateways(&wide, &store), expected);

        let scoped = make_policy(
            "scoped",
            "auth",
            "auth-svc",
            Some("grpc-auth"),
            "ca",
            "auth.internal",
        );
        assert_eq!(find_ancestor_gateways(&scoped, &store), expected);

        let wrong_port = make_policy(
            "wrong-port",
            "auth",
            "auth-svc",
            Some("other"),
            "ca",
            "auth.internal",
        );
        assert!(find_ancestor_gateways(&wrong_port, &store).is_empty());
    }
}
