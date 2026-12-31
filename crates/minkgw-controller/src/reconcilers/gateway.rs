use crate::gateway_types::Gateway;
use crate::reconcilers::listener_certs::resolve_listener_certificates;
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::status;
use crate::store::{
    AllowedRoutesState, ClientValidationOutcome, ClientValidationRefs, ConfigStore, Event,
    GatewayState, GatewayTlsState, ListenerState, NamespacedName, RouteKind,
};
use crate::tls_policy::{
    CanonicalTlsPolicy, PolicyWarningEvent, TLS_POLICY_METRICS, audit_ca_bundle_pem,
    emit_policy_warning_events, first_blocked_cert_in_pem,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, LabelSelector};
use kube::api::Api;
use kube::runtime::controller::Action;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// The dataplane template is read from the controller's environment once.
pub fn dataplane_template() -> &'static super::provisioner::DataplaneTemplate {
    static TEMPLATE: std::sync::OnceLock<super::provisioner::DataplaneTemplate> =
        std::sync::OnceLock::new();
    TEMPLATE.get_or_init(super::provisioner::DataplaneTemplate::from_env)
}

/// Detect listeners that are not distinct: those with the same port, protocol
/// and hostname. An exact hostname and a wildcard that covers it are distinct,
/// and the more specific one gets the request.
///
/// Input: Vec of (name, port, protocol, hostname)
/// Returns map of listener_name -> conflicted (true = has conflict)
pub fn detect_listener_conflicts(
    listeners: &[(String, u16, String, Option<String>)],
) -> HashMap<String, bool> {
    type Groups<'a> = HashMap<(u16, &'a str, &'a str), Vec<&'a str>>;
    let mut groups: Groups<'_> = HashMap::new();
    for (name, port, protocol, hostname) in listeners {
        groups
            .entry((*port, protocol, hostname.as_deref().unwrap_or_default()))
            .or_default()
            .push(name);
    }
    #[cfg(all(test, not(coverage)))]
    if crate::esr_model::mutations::overlapping_hostnames_conflict() {
        return overlapping_hostnames(listeners);
    }
    groups
        .into_values()
        .filter(|names| names.len() > 1)
        .flatten()
        .map(|name| (name.to_string(), true))
        .collect()
}

/// The listeners that conflicted up to 0.9.0: also those with an exact hostname
/// and a wildcard that covers it.
#[cfg(all(test, not(coverage)))]
fn overlapping_hostnames(
    listeners: &[(String, u16, String, Option<String>)],
) -> HashMap<String, bool> {
    let overlap = |a: &Option<String>, b: &Option<String>| match (a, b) {
        (Some(a), Some(b)) => super::hostname_matches(a, b),
        _ => true,
    };
    listeners
        .iter()
        .filter(|(name, port, protocol, hostname)| {
            listeners.iter().any(|(n, p, proto, h)| {
                n != name && (p, proto) == (port, protocol) && overlap(hostname, h)
            })
        })
        .map(|(name, ..)| (name.clone(), true))
        .collect()
}

/// Evaluate a Gateway resource against its GatewayClass and listener rules.
///
/// Returns (GatewayState, per-listener conditions) for the store and status writes.
/// The Gateway-level `Accepted` condition: (status, reason, message).
///
/// Gateway API semantics: an unknown `infrastructure.parametersRef` kind is
/// `InvalidParameters`; otherwise the Gateway is accepted iff at least one
/// listener is accepted, and the reason is `ListenersNotValid` whenever any
/// listener was rejected (even when the Gateway itself is still accepted).
fn gateway_accepted_condition(
    gc_accepted: bool,
    gc_reject_msg: &str,
    parameters_ref: Option<&crate::gateway_types::LocalParametersReference>,
    addresses: &[crate::gateway_types::GatewayAddress],
    listener_count: usize,
    accepted_listeners: usize,
) -> (bool, &'static str, String) {
    if !gc_accepted {
        return (false, "InvalidGatewayClass", gc_reject_msg.to_string());
    }
    if let Some(pr) = parameters_ref {
        // This controller defines no Gateway parameters object; any reference
        // is to something it cannot interpret.
        return (
            false,
            "InvalidParameters",
            format!(
                "infrastructure.parametersRef {}/{} '{}' is not a supported parameters kind",
                pr.group, pr.kind, pr.name
            ),
        );
    }
    // spec.addresses: accept supported address types (IPAddress, Hostname)
    // whether dynamic (empty value) or static (non-empty value). Usability of
    // static values is evaluated during Service provisioning and surfaced on
    // Programmed (Reason=AddressNotUsable).
    for addr in addresses {
        let ty = addr.type_.as_deref().unwrap_or("IPAddress");
        if !matches!(ty, "IPAddress" | "Hostname") {
            return (
                false,
                "UnsupportedAddress",
                format!(
                    "address type '{}' is not supported (IPAddress, Hostname)",
                    ty
                ),
            );
        }
    }
    if listener_count > 0 && accepted_listeners == 0 {
        return (
            false,
            "ListenersNotValid",
            "No listener is accepted".to_string(),
        );
    }
    if accepted_listeners < listener_count {
        return (
            true,
            "ListenersNotValid",
            format!(
                "{} of {} listeners accepted",
                accepted_listeners, listener_count
            ),
        );
    }
    (true, "Accepted", "Gateway accepted".to_string())
}

/// Evaluate the Gateway-level `Programmed` condition: `(status, reason, message)`.
///
/// Provisioning failures (such as `AddressNotUsable` or `NoResources`) take
/// precedence over dataplane ack state so the Gateway accurately reports
/// `Programmed=False`. A Gateway without an address is never programmed, also
/// if a dataplane has applied its config: whoever waits for the condition reads
/// `status.addresses` next.
fn gateway_programmed_condition(
    is_programmed: bool,
    has_address: bool,
    programmed_failure: Option<(&'static str, &str)>,
) -> (bool, &'static str, String) {
    if let Some((reason, msg)) = programmed_failure {
        (false, reason, msg.to_string())
    } else if !is_programmed {
        (
            false,
            "Pending",
            "Waiting for a data plane to apply the current configuration".to_string(),
        )
    } else if !has_address {
        (
            false,
            "AddressNotAssigned",
            "No address assigned: the Gateway's Service has no IP or no reachable data plane yet"
                .to_string(),
        )
    } else {
        (
            true,
            "Programmed",
            "Configuration applied by the data plane".to_string(),
        )
    }
}

/// True when a ReferenceGrant in `to_ns` allows `from_kind` objects in
/// `from_ns` to reference the core `to_kind` named `to_name` (or any name).
fn reference_grant_allows(
    store: &ConfigStore,
    from_kind: &str,
    from_ns: &str,
    to_kind: &str,
    to_ns: &str,
    to_name: &str,
) -> bool {
    store.reference_grants.iter().any(|entry| {
        let rg = entry.value();
        rg.namespace == to_ns
            && rg.from.iter().any(|f| {
                f.group == "gateway.networking.k8s.io"
                    && f.kind == from_kind
                    && f.namespace == from_ns
            })
            && rg.to.iter().any(|t| {
                t.group.is_empty()
                    && t.kind == to_kind
                    && t.name.as_deref().is_none_or(|n| n == to_name)
            })
    })
}

/// Resolve one `FrontendTLSValidation` block (Gateway `spec.tls.frontend.*.validation`).
///
/// Every `caCertificateRef` must be a core ConfigMap in the Gateway's namespace
/// (or granted by a ReferenceGrant) whose `ca.crt` key parses as PEM
/// certificates. A reference that fails makes the listener `ResolvedRefs=False`
/// with the reason the spec prescribes; when no reference is usable the
/// listener is also not accepted (`NoValidCACertificate`).
#[derive(Debug, Clone, Default)]
pub(crate) struct GatewayTlsPolicyAudit {
    pub noncompliant_listeners: HashSet<(String, String)>,
    pub noncompliant_frontend_cas: HashSet<(String, String)>,
    pub noncompliant_backend_client: HashSet<(String, String)>,
    pub warning_events: Vec<PolicyWarningEvent>,
}

/// Resolve one `FrontendTLSValidation` block against `store` without policy audit.
#[cfg(test)]
pub(crate) fn resolve_frontend_validation(
    validation: &crate::gateway_types::FrontendTLSValidation,
    gateway_namespace: &str,
    store: &ConfigStore,
) -> ClientValidationOutcome {
    let mut audit = GatewayTlsPolicyAudit::default();
    resolve_frontend_validation_with_policy(
        validation,
        "",
        gateway_namespace,
        "",
        None,
        store,
        &mut audit,
    )
}

/// Resolve one `FrontendTLSValidation` block against `store` and active TLS policy.
pub(crate) fn resolve_frontend_validation_with_policy(
    validation: &crate::gateway_types::FrontendTLSValidation,
    gateway_name: &str,
    gateway_namespace: &str,
    gateway_class_name: &str,
    policy: Option<&CanonicalTlsPolicy>,
    store: &ConfigStore,
    audit: &mut GatewayTlsPolicyAudit,
) -> ClientValidationOutcome {
    let mode = validation
        .mode
        .as_deref()
        .unwrap_or(crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY);
    if mode != crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY
        && mode != crate::store::CLIENT_VALIDATION_INSECURE_FALLBACK
    {
        return ClientValidationOutcome::Invalid {
            // Data planes enforce the strict mode for any mode they do not know.
            mode: crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY.to_string(),
            reason: "UnsupportedValue".to_string(),
            message: format!("frontend validation mode '{}' is not supported", mode),
        };
    }
    if validation.ca_certificate_refs.is_empty() {
        return ClientValidationOutcome::Invalid {
            mode: mode.to_string(),
            reason: "InvalidCACertificateRef".to_string(),
            message: "frontend validation has no caCertificateRefs".to_string(),
        };
    }

    let enforce_rs = policy.and_then(|p| p.effective_enforce_rule_set(true));
    let audit_rs = policy.and_then(|p| p.effective_audit_rule_set(true));

    type CaConfigMapOutcome<'a> =
        Result<(NamespacedName, Option<(String, String)>), (&'a str, String)>;

    let mut ca_config_maps = Vec::new();
    let mut first_error: Option<(String, String)> = None;
    for ca_ref in &validation.ca_certificate_refs {
        let kind = if ca_ref.kind.is_empty() {
            "ConfigMap"
        } else {
            ca_ref.kind.as_str()
        };
        let outcome: CaConfigMapOutcome<'_> = if !ca_ref.group.is_empty() || kind != "ConfigMap" {
            Err((
                "InvalidCACertificateKind",
                format!(
                    "caCertificateRef {} has unsupported kind {}/{}; only core ConfigMaps are supported",
                    ca_ref.name, ca_ref.group, kind
                ),
            ))
        } else {
            let ns = ca_ref.namespace.as_deref().unwrap_or(gateway_namespace);
            if ns != gateway_namespace
                && !reference_grant_allows(
                    store,
                    "Gateway",
                    gateway_namespace,
                    "ConfigMap",
                    ns,
                    &ca_ref.name,
                )
            {
                Err((
                    "RefNotPermitted",
                    format!(
                        "caCertificateRef {}/{} is in another namespace and no ReferenceGrant permits it",
                        ns, ca_ref.name
                    ),
                ))
            } else {
                let key = NamespacedName {
                    namespace: ns.to_string(),
                    name: ca_ref.name.clone(),
                };
                match store.config_maps.get(&key) {
                    None => Err((
                        "InvalidCACertificateRef",
                        format!("ConfigMap {}/{} not found", ns, ca_ref.name),
                    )),
                    Some(cm) => {
                        let pem = cm.data.get("ca.crt").map(String::as_str).unwrap_or("");
                        let has_cert = CertificateDer::pem_slice_iter(pem.as_bytes())
                            .next()
                            .is_some_and(|c| c.is_ok());
                        if !has_cert {
                            Err((
                                "InvalidCACertificateRef",
                                format!(
                                    "ConfigMap {}/{} has no PEM certificate under key ca.crt",
                                    ns, ca_ref.name
                                ),
                            ))
                        } else if let Some(rs) = enforce_rs
                            && let Ok(ca_audit) = audit_ca_bundle_pem(pem, rs)
                            && !ca_audit.blocked_algorithms.is_empty()
                        {
                            let blocked = ca_audit.blocked_algorithms.join(", ");
                            audit
                                .noncompliant_frontend_cas
                                .insert((ns.to_string(), ca_ref.name.clone()));
                            if !gateway_name.is_empty() {
                                audit.warning_events.push(PolicyWarningEvent {
                                        object_api_version: "gateway.networking.k8s.io/v1",
                                        object_kind: "Gateway",
                                        object_namespace: gateway_namespace.to_string(),
                                        object_name: gateway_name.to_string(),
                                        reason: "TlsPolicyNonCompliant",
                                        discriminator: format!("frontend-ca:{ns}:{}", ca_ref.name),
                                        message: format!(
                                            "Frontend caCertificateRef ConfigMap {}/{} contains CA certificate(s) blocked by GatewayClass '{}' enforce policy ({})",
                                            ns, ca_ref.name, gateway_class_name, blocked
                                        ),
                                    });
                            }
                            if ca_audit.compliant_certs == 0 {
                                Err((
                                    "InvalidCACertificateRef",
                                    format!(
                                        "ConfigMap {}/{} has no compliant CA certificates under active TLS policy '{}' enforce rule (blocked: {})",
                                        ns, ca_ref.name, gateway_class_name, blocked
                                    ),
                                ))
                            } else {
                                Ok((key, None))
                            }
                        } else if let Some(rs) = audit_rs.as_ref()
                            && let Ok(ca_audit) = audit_ca_bundle_pem(pem, rs)
                            && !ca_audit.blocked_algorithms.is_empty()
                        {
                            let blocked = ca_audit.blocked_algorithms.join(", ");
                            audit
                                .noncompliant_frontend_cas
                                .insert((ns.to_string(), ca_ref.name.clone()));
                            if !gateway_name.is_empty() {
                                audit.warning_events.push(PolicyWarningEvent {
                                        object_api_version: "gateway.networking.k8s.io/v1",
                                        object_kind: "Gateway",
                                        object_namespace: gateway_namespace.to_string(),
                                        object_name: gateway_name.to_string(),
                                        reason: "TlsPolicyAuditViolation",
                                        discriminator: format!("frontend-ca:{ns}:{}", ca_ref.name),
                                        message: format!(
                                            "Frontend caCertificateRef ConfigMap {}/{} contains CA certificate(s) flagged by GatewayClass '{}' audit policy ({})",
                                            ns, ca_ref.name, gateway_class_name, blocked
                                        ),
                                    });
                            }
                            Ok((key, None))
                        } else {
                            Ok((key, None))
                        }
                    }
                }
            }
        };
        match outcome {
            Ok((key, warning_err)) => {
                ca_config_maps.push(key);
                if let Some((reason, message)) = warning_err
                    && first_error.is_none()
                {
                    first_error = Some((reason, message));
                }
            }
            Err((reason, message)) => {
                if first_error.is_none() {
                    first_error = Some((reason.to_string(), message));
                }
            }
        }
    }

    match (ca_config_maps.is_empty(), first_error) {
        (true, Some((reason, message))) => ClientValidationOutcome::Invalid {
            mode: mode.to_string(),
            reason,
            message,
        },
        (_, ref_error) => ClientValidationOutcome::Valid(ClientValidationRefs {
            ca_config_maps,
            mode: mode.to_string(),
            ref_error,
        }),
    }
}

/// Outcome of resolving `spec.tls.backend.clientCertificateRef`: the Secret key
/// when usable, otherwise the Gateway `ResolvedRefs` reason and message.
pub(crate) fn resolve_backend_client_cert(
    cert_ref: &crate::gateway_types::SecretObjectReference,
    gateway_namespace: &str,
    store: &ConfigStore,
) -> Result<NamespacedName, (&'static str, String)> {
    let group = cert_ref.group.as_deref().unwrap_or("");
    let kind = cert_ref.kind.as_deref().unwrap_or("Secret");
    if !group.is_empty() || kind != "Secret" {
        return Err((
            "InvalidClientCertificateRef",
            format!(
                "clientCertificateRef {} has unsupported kind {}/{}; only core Secrets are supported",
                cert_ref.name, group, kind
            ),
        ));
    }
    let ns = cert_ref.namespace.as_deref().unwrap_or(gateway_namespace);
    if ns != gateway_namespace
        && !reference_grant_allows(
            store,
            "Gateway",
            gateway_namespace,
            "Secret",
            ns,
            &cert_ref.name,
        )
    {
        return Err((
            "RefNotPermitted",
            format!(
                "clientCertificateRef {}/{} is in another namespace and no ReferenceGrant permits it",
                ns, cert_ref.name
            ),
        ));
    }
    let key = NamespacedName {
        namespace: ns.to_string(),
        name: cert_ref.name.clone(),
    };
    let Some(secret) = store.secrets.get(&key) else {
        return Err((
            "InvalidClientCertificateRef",
            format!("Secret {}/{} not found", ns, cert_ref.name),
        ));
    };
    let cert_pem = secret.data.get("tls.crt").map(String::as_str).unwrap_or("");
    let key_pem = secret.data.get("tls.key").map(String::as_str).unwrap_or("");
    let cert_valid = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .is_some_and(|c| c.is_ok());
    let key_valid = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).is_ok();
    if !cert_valid || !key_valid {
        return Err((
            "InvalidClientCertificateRef",
            format!(
                "Secret {}/{} must contain PEM data under tls.crt and tls.key",
                ns, cert_ref.name
            ),
        ));
    }
    Ok(key)
}

/// Resolve `Gateway.spec.tls` into the store's [`GatewayTlsState`] plus the
/// Gateway-level `ResolvedRefs` condition (only reported when a backend client
/// certificate is configured): `(status, reason, message)`.
#[cfg(test)]
pub(crate) fn resolve_gateway_tls(
    tls: Option<&crate::gateway_types::GatewayTLS>,
    gateway_namespace: &str,
    store: &ConfigStore,
) -> (GatewayTlsState, Option<(bool, &'static str, String)>) {
    let mut audit = GatewayTlsPolicyAudit::default();
    resolve_gateway_tls_with_policy(tls, "", gateway_namespace, "", None, store, &mut audit)
}

/// Resolve `Gateway.spec.tls` into [`GatewayTlsState`] and Gateway-level `ResolvedRefs`,
/// auditing frontend CA ConfigMaps and backend client certificates against `policy`.
pub(crate) fn resolve_gateway_tls_with_policy(
    tls: Option<&crate::gateway_types::GatewayTLS>,
    gateway_name: &str,
    gateway_namespace: &str,
    gateway_class_name: &str,
    policy: Option<&CanonicalTlsPolicy>,
    store: &ConfigStore,
    audit: &mut GatewayTlsPolicyAudit,
) -> (GatewayTlsState, Option<(bool, &'static str, String)>) {
    let mut state = GatewayTlsState::default();
    let Some(tls) = tls else {
        return (state, None);
    };
    if let Some(frontend) = tls.frontend.as_ref() {
        state.frontend_default = frontend.default.validation.as_ref().map(|v| {
            resolve_frontend_validation_with_policy(
                v,
                gateway_name,
                gateway_namespace,
                gateway_class_name,
                policy,
                store,
                audit,
            )
        });
        for pp in &frontend.per_port {
            if let Some(v) = pp.tls.validation.as_ref() {
                state.frontend_per_port.insert(
                    pp.port,
                    resolve_frontend_validation_with_policy(
                        v,
                        gateway_name,
                        gateway_namespace,
                        gateway_class_name,
                        policy,
                        store,
                        audit,
                    ),
                );
            }
        }
    }
    let backend_condition = tls
        .backend
        .as_ref()
        .and_then(|b| b.client_certificate_ref.as_ref())
        .map(
            |cert_ref| match resolve_backend_client_cert(cert_ref, gateway_namespace, store) {
                Ok(key) => {
                    state.backend_client_cert_ref = Some(key.clone());
                    let cert_pem = store
                        .secrets
                        .get(&key)
                        .and_then(|s| s.data.get("tls.crt").cloned())
                        .unwrap_or_default();
                    if let Some(rs) = policy.and_then(|p| p.effective_enforce_rule_set(false))
                        && let Some(blocked) = first_blocked_cert_in_pem(&cert_pem, rs)
                    {
                        state.backend_client_cert_blocked = true;
                        audit
                            .noncompliant_backend_client
                            .insert((key.namespace.clone(), key.name.clone()));
                        if !gateway_name.is_empty() {
                            audit.warning_events.push(PolicyWarningEvent {
                                object_api_version: "gateway.networking.k8s.io/v1",
                                object_kind: "Gateway",
                                object_namespace: gateway_namespace.to_string(),
                                object_name: gateway_name.to_string(),
                                reason: "TlsPolicyNonCompliant",
                                discriminator: format!(
                                    "backend-client:{}:{}",
                                    key.namespace, key.name
                                ),
                                message: format!(
                                    "Backend client certificate Secret {}/{} uses key algorithm {} blocked by GatewayClass '{}' enforce policy",
                                    key.namespace, key.name, blocked, gateway_class_name
                                ),
                            });
                        }
                        (
                            false,
                            "InvalidCertificateRef",
                            format!(
                                "Backend client certificate Secret {}/{} uses key algorithm {} blocked by GatewayClass '{}' enforce policy",
                                key.namespace, key.name, blocked, gateway_class_name
                            ),
                        )
                    } else if let Some(rs) = policy.and_then(|p| p.effective_audit_rule_set(false))
                        && let Some(blocked) = first_blocked_cert_in_pem(&cert_pem, &rs)
                    {
                        audit
                            .noncompliant_backend_client
                            .insert((key.namespace.clone(), key.name.clone()));
                        if !gateway_name.is_empty() {
                            audit.warning_events.push(PolicyWarningEvent {
                                object_api_version: "gateway.networking.k8s.io/v1",
                                object_kind: "Gateway",
                                object_namespace: gateway_namespace.to_string(),
                                object_name: gateway_name.to_string(),
                                reason: "TlsPolicyAuditViolation",
                                discriminator: format!(
                                    "backend-client:{}:{}",
                                    key.namespace, key.name
                                ),
                                message: format!(
                                    "Backend client certificate Secret {}/{} uses key algorithm {} flagged by GatewayClass '{}' audit policy",
                                    key.namespace, key.name, blocked, gateway_class_name
                                ),
                            });
                        }
                        (
                            true,
                            "ResolvedRefs",
                            "Backend client certificate resolved".to_string(),
                        )
                    } else {
                        (
                            true,
                            "ResolvedRefs",
                            "Backend client certificate resolved".to_string(),
                        )
                    }
                }
                Err((reason, message)) => (false, reason, message),
            },
        );
    (state, backend_condition)
}

/// Returns None if the GatewayClass is not accepted (Gateway should be rejected).
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)] // mirrors the Gateway spec fields it evaluates
pub(crate) fn evaluate_gateway(
    name: &str,
    namespace: &str,
    generation: i64,
    gateway_class_name: &str,
    listeners: &[crate::gateway_types::Listener],
    gateway_tls: &GatewayTlsState,
    allowed_listener_namespaces_from: Option<String>,
    allowed_listener_selector: Option<LabelSelector>,
    store: &ConfigStore,
) -> (GatewayState, super::PerListenerConditions, bool) {
    let (gc_accepted, policy) = store
        .gateway_classes
        .get(gateway_class_name)
        .map(|gc| (gc.accepted, gc.policy_state.effective_policy().cloned()))
        .unwrap_or((false, None));
    let mut audit = GatewayTlsPolicyAudit::default();
    evaluate_gateway_with_policy(
        name,
        namespace,
        generation,
        gateway_class_name,
        gc_accepted,
        policy.as_ref(),
        listeners,
        gateway_tls,
        allowed_listener_namespaces_from,
        allowed_listener_selector,
        store,
        &mut audit,
    )
}

/// Evaluate a Gateway with explicit `gc_accepted` and optional active TLS policy.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_gateway_with_policy(
    name: &str,
    namespace: &str,
    generation: i64,
    gateway_class_name: &str,
    gc_accepted: bool,
    policy: Option<&CanonicalTlsPolicy>,
    listeners: &[crate::gateway_types::Listener],
    gateway_tls: &GatewayTlsState,
    allowed_listener_namespaces_from: Option<String>,
    allowed_listener_selector: Option<LabelSelector>,
    store: &ConfigStore,
    audit_report: &mut GatewayTlsPolicyAudit,
) -> (GatewayState, super::PerListenerConditions, bool) {
    let frontend_enforce = policy.and_then(|p| p.effective_enforce_rule_set(true));
    let frontend_audit = policy.and_then(|p| p.effective_audit_rule_set(true));

    // Extract listener info for conflict detection
    let listener_tuples: Vec<(String, u16, String, Option<String>)> = listeners
        .iter()
        .map(|l| {
            (
                l.name.clone(),
                l.port,
                l.protocol.clone(),
                l.hostname.clone(),
            )
        })
        .collect();

    let conflicts = detect_listener_conflicts(&listener_tuples);

    // Programmed means a data plane serving this Gateway is actually running
    // its current compiled config: data planes report every applied config (by
    // content fingerprint) over ReportApplied, and the store compares against
    // the latest compile of this Gateway's slice (or the global config for a
    // shared data plane).
    let is_programmed = store.is_programmed_for(&NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    });

    let mut listener_states = Vec::new();
    let mut per_listener_conditions = Vec::new();

    for l in listeners {
        let mut accepted = true;
        let mut resolved_refs = true;
        let mut resolved_refs_reason = "ResolvedRefs";
        let mut resolved_refs_message = "All references resolved";
        let mut resolved_refs_message_owned: Option<String> = None;
        let mut tls_cert_blocked = false;
        let conflicted = *conflicts.get(&l.name).unwrap_or(&false);
        let mut tls_cert_refs: Vec<(String, String)> = Vec::new();

        let mut conditions = Vec::new();
        let mut port_unavailable: Option<String> = None;

        if !gc_accepted {
            // GatewayClass not accepted -- reject all listeners
            accepted = false;
            conditions.push(status::build_condition(
                "Accepted",
                false,
                "InvalidGatewayClass",
                &format!(
                    "GatewayClass '{}' is not accepted by this controller",
                    gateway_class_name
                ),
                generation,
            ));
        } else {
            // Protocol check
            match l.protocol.as_str() {
                "HTTP" | "HTTPS" | "TLS" | "TCP" | "UDP" => {}
                _ => {
                    accepted = false;
                    conditions.push(status::build_condition(
                        "Accepted",
                        false,
                        "UnsupportedProtocol",
                        &format!("Protocol '{}' is not supported", l.protocol),
                        generation,
                    ));
                }
            }

            if accepted {
                port_unavailable = super::port_unavailable_message(l.port);
            }
            if let Some(message) = &port_unavailable {
                accepted = false;
                conditions.push(status::build_condition(
                    "Accepted",
                    false,
                    "PortUnavailable",
                    message,
                    generation,
                ));
            }

            if accepted {
                conditions.push(status::build_condition(
                    "Accepted",
                    true,
                    "Accepted",
                    "Listener accepted",
                    generation,
                ));
            }
        }

        // Determine supported route kinds for this listener based on protocol.
        // If the listener was rejected (e.g., unsupported TLS mode), report empty kinds.
        // An unavailable port says nothing about the protocol, whose kinds stay supported.
        let default_kinds: Vec<(&str, &str)> = if !accepted && port_unavailable.is_none() {
            vec![]
        } else {
            match l.protocol.as_str() {
                "HTTP" => vec![
                    ("gateway.networking.k8s.io", "HTTPRoute"),
                    ("gateway.networking.k8s.io", "GRPCRoute"),
                ],
                "HTTPS" => vec![
                    ("gateway.networking.k8s.io", "HTTPRoute"),
                    ("gateway.networking.k8s.io", "GRPCRoute"),
                ],
                "TLS" => vec![("gateway.networking.k8s.io", "TLSRoute")],
                "TCP" => vec![("gateway.networking.k8s.io", "TCPRoute")],
                "UDP" => vec![("gateway.networking.k8s.io", "UDPRoute")],
                _ => vec![],
            }
        };

        // If allowedRoutes.kinds is specified, filter to only supported kinds
        let supported_kinds: Vec<(String, String)> = if let Some(ref ar) = l.allowed_routes {
            if !ar.kinds.is_empty() {
                let mut valid = Vec::new();
                let mut has_invalid = false;
                for rgk in &ar.kinds {
                    let group = rgk.group.as_deref().unwrap_or("gateway.networking.k8s.io");
                    let kind = rgk.kind.as_str();
                    if default_kinds.iter().any(|(g, k)| *g == group && *k == kind) {
                        valid.push((group.to_string(), kind.to_string()));
                    } else {
                        has_invalid = true;
                    }
                }
                if has_invalid && valid.is_empty() {
                    // All specified kinds are invalid
                    resolved_refs = false;
                    resolved_refs_reason = "InvalidRouteKinds";
                    resolved_refs_message = "None of the specified route kinds are supported for this listener protocol";
                } else if has_invalid {
                    resolved_refs = false;
                    resolved_refs_reason = "InvalidRouteKinds";
                    resolved_refs_message =
                        "Some specified route kinds are not supported for this listener protocol";
                }
                valid
            } else {
                default_kinds
                    .iter()
                    .map(|(g, k)| (g.to_string(), k.to_string()))
                    .collect()
            }
        } else {
            default_kinds
                .iter()
                .map(|(g, k)| (g.to_string(), k.to_string()))
                .collect()
        };

        // Validate certificateRefs for HTTPS/TLS listeners
        if resolved_refs && matches!(l.protocol.as_str(), "HTTPS" | "TLS") {
            let certs = resolve_listener_certificates(l.tls.as_ref(), "Gateway", namespace, store);
            if let Some(error) = &certs.error {
                resolved_refs = false;
                resolved_refs_reason = error.reason();
                resolved_refs_message_owned = Some(error.message().to_string());
            }
            tls_cert_refs = certs.refs;

            let ref_count = l
                .tls
                .as_ref()
                .filter(|t| t.mode.as_deref().unwrap_or("Terminate") == "Terminate")
                .map_or(0, |t| t.certificate_refs.len());
            if policy.is_some() && ref_count > 1 && !name.is_empty() {
                audit_report.warning_events.push(PolicyWarningEvent {
                    object_api_version: "gateway.networking.k8s.io/v1",
                    object_kind: "Gateway",
                    object_namespace: namespace.to_string(),
                    object_name: name.to_string(),
                    reason: "UnusedCertificateRefs",
                    discriminator: format!("listener-extra-certs:{}", l.name),
                    message: format!(
                        "Listener '{}' specifies {ref_count} certificateRefs; minkgw serves and audits only certificateRefs[0] and ignores certificateRefs[1..]",
                        l.name,
                    ),
                });
            }

            // The policy judges the primary certificate on its own, whether or
            // not the pair is usable.
            let primary = policy
                .and(tls_cert_refs.first())
                .and_then(|(ns, secret_name)| {
                    let secret = store.secrets.get(&NamespacedName {
                        namespace: ns.clone(),
                        name: secret_name.clone(),
                    })?;
                    Some((ns, secret_name, secret.data.get("tls.crt")?.clone()))
                });
            if let Some((cert_ns, cert_name, cert_pem)) = primary {
                let violation = if let Some(rs) = frontend_enforce
                    && let Some(blocked) = first_blocked_cert_in_pem(&cert_pem, rs)
                {
                    let message = format!(
                        "Listener '{}' certificate Secret {cert_ns}/{cert_name} uses key algorithm {blocked} blocked by GatewayClass '{gateway_class_name}' enforce policy",
                        l.name
                    );
                    tls_cert_blocked = true;
                    if resolved_refs {
                        resolved_refs = false;
                        resolved_refs_reason = "InvalidCertificateRef";
                        resolved_refs_message_owned = Some(message.clone());
                    }
                    Some(("TlsPolicyNonCompliant", message))
                } else {
                    frontend_audit
                        .as_ref()
                        .and_then(|rs| first_blocked_cert_in_pem(&cert_pem, rs))
                        .map(|blocked| {
                            let message = format!(
                                "Listener '{}' certificate Secret {cert_ns}/{cert_name} uses key algorithm {blocked} flagged by GatewayClass '{gateway_class_name}' audit policy",
                                l.name
                            );
                            ("TlsPolicyAuditViolation", message)
                        })
                };
                if let Some((reason, message)) = violation {
                    audit_report
                        .noncompliant_listeners
                        .insert((cert_ns.clone(), cert_name.clone()));
                    if !name.is_empty() {
                        audit_report.warning_events.push(PolicyWarningEvent {
                            object_api_version: "gateway.networking.k8s.io/v1",
                            object_kind: "Gateway",
                            object_namespace: namespace.to_string(),
                            object_name: name.to_string(),
                            reason,
                            discriminator: format!(
                                "listener-cert:{}:{cert_ns}:{cert_name}",
                                l.name
                            ),
                            message,
                        });
                    }
                }
            }
        }

        // Frontend client certificate validation (spec.tls.frontend) applies to
        // HTTPS listeners: a per-port override or the default. An unusable CA
        // reference fails ResolvedRefs; no usable CA at all also rejects the
        // listener with NoValidCACertificate. This holds when ResolvedRefs has
        // already failed for another reason, which is the one reported.
        let mut client_validation_message = String::new();
        if l.protocol == "HTTPS" {
            let ref_error = match gateway_tls.frontend_validation_for_port(l.port) {
                Some(ClientValidationOutcome::Invalid {
                    reason, message, ..
                }) => {
                    if accepted
                        && let Some(c) = conditions.iter_mut().find(|c| c.type_ == "Accepted")
                    {
                        *c = status::build_condition(
                            "Accepted",
                            false,
                            "NoValidCACertificate",
                            "No valid CA certificate for frontend client certificate validation",
                            generation,
                        );
                    }
                    accepted = false;
                    Some((reason, message))
                }
                Some(ClientValidationOutcome::Valid(v)) => v
                    .ref_error
                    .as_ref()
                    .map(|(reason, message)| (reason, message)),
                None => None,
            };
            if resolved_refs && let Some((reason, message)) = ref_error {
                resolved_refs = false;
                resolved_refs_reason = reason.as_str();
                client_validation_message = message.clone();
            }
        }
        if !client_validation_message.is_empty() {
            resolved_refs_message = client_validation_message.as_str();
        }

        let (external_auth_filters, filter_accepted_err, filter_resolved_err) =
            crate::reconcilers::external_auth::validate_listener_filters(
                l, namespace, "Gateway", store,
            );
        if let Some((reason, msg)) = &filter_accepted_err
            && accepted
        {
            accepted = false;
            if let Some(cond) = conditions.iter_mut().find(|c| c.type_ == "Accepted") {
                cond.status = "False".to_string();
                cond.reason = (*reason).to_string();
                cond.message = msg.clone();
            }
        }
        if let Some((reason, msg)) = &filter_resolved_err
            && resolved_refs
        {
            resolved_refs = false;
            resolved_refs_reason = reason;
            resolved_refs_message = msg.as_str();
        }
        let is_programmed = is_programmed && accepted;

        // Programmed check: once the compiler has produced config, the listener is
        // considered programmed. The data plane DaemonSet binds all configured ports
        // at startup, so port availability is guaranteed by the Helm chart.
        let programmed = is_programmed && resolved_refs;
        if programmed {
            conditions.push(status::build_condition(
                "Programmed",
                true,
                "Programmed",
                "Configuration compiled and available to data plane",
                generation,
            ));
        } else if let Some(message) = &port_unavailable {
            conditions.push(status::build_condition(
                "Programmed",
                false,
                "Invalid",
                message,
                generation,
            ));
        } else {
            conditions.push(status::build_condition(
                "Programmed",
                false,
                "Pending",
                "Waiting for initial configuration compilation",
                generation,
            ));
        }

        // Conflict condition
        if conflicted {
            conditions.push(status::build_condition(
                "Conflicted",
                true,
                "HostnameConflict",
                "Listener hostname conflicts with another listener on the same port and protocol",
                generation,
            ));
        } else {
            conditions.push(status::build_condition(
                "Conflicted",
                false,
                "NoConflicts",
                "No conflicts detected",
                generation,
            ));
        }

        // ResolvedRefs condition
        let final_resolved_refs_message = resolved_refs_message_owned
            .as_deref()
            .unwrap_or(resolved_refs_message);
        conditions.push(status::build_condition(
            "ResolvedRefs",
            resolved_refs,
            resolved_refs_reason,
            final_resolved_refs_message,
            generation,
        ));

        let allowed_routes = AllowedRoutesState::from_spec(l.allowed_routes.as_ref());

        // Extract TLS mode for TLS protocol listeners
        let tls_mode = if l.protocol == "TLS" {
            Some(
                l.tls
                    .as_ref()
                    .and_then(|t| t.mode.as_deref())
                    .unwrap_or("Terminate") // Gateway API default is Terminate
                    .to_string(),
            )
        } else {
            None
        };

        listener_states.push(ListenerState {
            name: l.name.clone(),
            port: l.port,
            protocol: l.protocol.clone(),
            hostname: l.hostname.clone(),
            accepted,
            conflicted,
            resolved_refs,
            allowed_routes,
            tls_cert_refs,
            tls_mode,
            external_auth_filters,
            tls_cert_blocked,
        });

        per_listener_conditions.push((l.name.clone(), conditions, supported_kinds));
    }

    let gateway_state = GatewayState {
        name: name.to_string(),
        namespace: namespace.to_string(),
        gateway_class_name: gateway_class_name.to_string(),
        listeners: listener_states,
        generation,
        allowed_listener_namespaces_from,
        allowed_listener_selector,
        tls: gateway_tls.clone(),
    };

    (gateway_state, per_listener_conditions, gc_accepted)
}

/// Count the HTTPRoutes and GRPCRoutes attached to `listener` of the Gateway or
/// ListenerSet `parent`: those with an accepted parentRef to it that the
/// listener's `allowedRoutes` admit. Whether the listener is accepted does not
/// matter, as Gateway API requires.
pub(crate) fn count_attached_http_and_grpc_routes(
    store: &ConfigStore,
    parent_kind: crate::store::ParentKind,
    parent: &NamespacedName,
    listener: &crate::store::ListenerState,
) -> i64 {
    let is_attached = |kind: RouteKind,
                       parents: &[crate::store::ParentRefState],
                       route_ns: &str,
                       hostnames: &[String]| {
        listener.admits_kind(kind)
            && parents.iter().any(|pr| {
                // A Gateway and a ListenerSet can have the same name.
                pr.parent_kind == parent_kind
                    && pr.accepted
                    && pr.gateway_namespace == parent.namespace
                    && pr.gateway_name == parent.name
                    && pr
                        .section_name
                        .as_ref()
                        .is_none_or(|section| *section == listener.name)
                    && pr.port.is_none_or(|port| port == listener.port)
            })
            && super::http_route::hostnames_compatible(&listener.hostname, hostnames)
            && super::http_route::namespace_allowed(
                &listener.allowed_routes,
                route_ns,
                &parent.namespace,
                store.cached_namespace_labels(route_ns).as_ref(),
            )
    };
    let http = store
        .http_routes
        .iter()
        .filter(|r| is_attached(RouteKind::Http, &r.parent_refs, &r.namespace, &r.hostnames))
        .count();
    let grpc = store
        .grpc_routes
        .iter()
        .filter(|r| is_attached(RouteKind::Grpc, &r.parent_refs, &r.namespace, &r.hostnames))
        .count();
    (http + grpc) as i64
}

/// Count accepted `TLSRoute`s in `store` attached to `listener` of the Gateway
/// or ListenerSet `parent`, whether or not the listener is accepted, as Gateway
/// API requires.
pub(crate) fn count_attached_tls_routes(
    store: &ConfigStore,
    parent_kind: crate::store::ParentKind,
    parent: &NamespacedName,
    listener: &crate::store::ListenerState,
) -> i64 {
    use crate::reconcilers::tls_route::{TlsListenerMatch, evaluate_tls_listener};

    store
        .tls_routes
        .iter()
        .filter(|entry| {
            let route = entry.value();
            let route_ns_labels = store.cached_namespace_labels(&route.namespace);
            route.parent_refs.iter().any(|pr| {
                pr.parent_kind == parent_kind
                    && pr.gateway_namespace == parent.namespace
                    && pr.gateway_name == parent.name
                    && pr.accepted
                    && matches!(
                        evaluate_tls_listener(
                            listener,
                            pr.section_name.as_deref(),
                            pr.port,
                            &route.namespace,
                            &parent.namespace,
                            route_ns_labels.as_ref(),
                            &route.hostnames,
                        ),
                        TlsListenerMatch::Allowed | TlsListenerMatch::ListenerNotAccepted
                    )
            })
        })
        .count() as i64
}

/// How often a Gateway whose dataplane Service is not yet reachable re-probes
/// it. kube-proxy programming a new ClusterIP produces no Kubernetes event.
pub const ADDRESS_PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// Base backoff when requeuing a Gateway blocked on a retryable static address
/// conflict (e.g. an already-allocated ClusterIP or colliding Service name).
pub const STATIC_ADDRESS_CONFLICT_BASE_BACKOFF: Duration = Duration::from_secs(2);
/// Maximum backoff when requeuing a Gateway blocked on a retryable static address conflict.
pub const STATIC_ADDRESS_CONFLICT_MAX_BACKOFF: Duration = Duration::from_secs(30);

pub(crate) fn static_address_conflict_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(4);
    let secs = STATIC_ADDRESS_CONFLICT_BASE_BACKOFF
        .as_secs()
        .saturating_mul(1u64 << shift)
        .min(STATIC_ADDRESS_CONFLICT_MAX_BACKOFF.as_secs());
    Duration::from_secs(secs)
}

/// Outcome of the conditional `GET` of a Gateway's owned dataplane Deployment
/// when evaluating a Gateway under a retained or unresolved `GatewayClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeploymentLookup {
    NotNeeded,
    Present,
    Absent,
}

/// Returns `(deploy_name, gw_ref)` when [`reconcile_gateway_pre`] needs a live
/// `GET` of the owned dataplane Deployment to decide whether a Gateway under a
/// non-accepted retained/unresolved `GatewayClass` is an existing Gateway.
pub(crate) fn needs_owned_deployment_lookup(
    gw: &Gateway,
    store: &ConfigStore,
) -> Option<(String, super::provisioner::GatewayRef)> {
    if gw.metadata.deletion_timestamp.is_some() {
        return None;
    }
    let name = gw.metadata.name.as_deref()?;
    let namespace = gw.metadata.namespace.as_deref()?;
    let gc_state = store
        .gateway_classes
        .get(gw.spec.gateway_class_name.as_str())?;
    if matches!(
        gc_state.policy_state,
        crate::store::GatewayClassPolicyState::Unresolved { pre_sync: true, .. }
    ) || gc_state.accepted
        || !gc_state.policy_state.is_retained_or_unresolved()
    {
        return None;
    }
    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    let uid = gw.metadata.uid.as_deref().unwrap_or("");
    let cached = !uid.is_empty()
        && store
            .provisioned_gateways
            .get(&key)
            .is_some_and(|cached_uid| cached_uid.as_str() == uid);
    if cached {
        return None;
    }
    let gw_ref = super::provisioner::gateway_ref(gw, Vec::new())?;
    let deploy_name = super::provisioner::object_name(name, &gw_ref.uid);
    Some((deploy_name, gw_ref))
}

/// Synchronous state produced by [`reconcile_gateway_pre`] and consumed by
/// [`reconcile_gateway_post`].
#[derive(Clone)]
pub(crate) struct GatewayPrepared {
    pub(crate) key: NamespacedName,
    pub(crate) generation: i64,
    pub(crate) gc_accepted: bool,
    pub(crate) gw_accepted: bool,
    pub(crate) gw_reason: &'static str,
    pub(crate) gw_message: String,
    pub(crate) gateway_tls: GatewayTlsState,
    pub(crate) backend_resolved_refs: Option<(bool, &'static str, String)>,
    pub(crate) per_listener_conditions: Vec<status::DesiredListenerStatus>,
    pub(crate) audit: GatewayTlsPolicyAudit,
}

/// Outcome of the synchronous pre-provisioning phase of Gateway reconciliation.
pub(crate) enum GatewayPreReconcile {
    Skip(Action),
    NeedsDeploymentLookup {
        deploy_name: String,
        gw_ref: Box<super::provisioner::GatewayRef>,
    },
    Continue(Box<GatewayPrepared>),
}

/// Synchronous pre-provisioning phase of Gateway reconciliation (zero API calls):
/// deletion handling, class lookup, TLS resolution, listener evaluation, store
/// writes, event publication, and Gateway `Accepted` condition computation.
pub(crate) fn reconcile_gateway_pre(
    gw: &Gateway,
    store: &ConfigStore,
    deployment_lookup: DeploymentLookup,
) -> Result<GatewayPreReconcile, ReconcileError> {
    let name = gw
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = gw
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;

    // Skip reconciliation for objects being deleted
    if gw.metadata.deletion_timestamp.is_some() {
        log::info!(
            "Gateway {}/{} is being deleted, skipping reconciliation",
            namespace,
            name
        );
        let key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        #[cfg(all(test, not(coverage)))]
        if crate::esr_model::mutations::omit_gateway_deletion_event() {
            store.evict_gateway_omit_event(&key);
            store.mark_unresolved_gateways();
            return Ok(GatewayPreReconcile::Skip(Action::await_change()));
        }
        store.evict_gateway(&key);
        store.mark_unresolved_gateways();
        return Ok(GatewayPreReconcile::Skip(Action::await_change()));
    }

    // Skip Gateways that don't use a GatewayClass we manage: writing status to
    // another controller's Gateway would have the two fight over it. Should the
    // class appear later (or be ours but not cached yet at startup), its
    // `Event::GatewayClass` re-runs this Gateway.
    let gateway_class_name = &gw.spec.gateway_class_name;
    let Some(gc_state) = store
        .gateway_classes
        .get(gateway_class_name.as_str())
        .map(|e| e.value().clone())
    else {
        log::info!(
            "Gateway {}/{} references GatewayClass '{}', which is not ours (yet)",
            namespace,
            name,
            gateway_class_name
        );
        return Ok(GatewayPreReconcile::Skip(Action::await_change()));
    };

    if matches!(
        gc_state.policy_state,
        crate::store::GatewayClassPolicyState::Unresolved { pre_sync: true, .. }
    ) {
        log::debug!(
            "Gateway {}/{}: GatewayClass '{}' is awaiting policy input sync",
            namespace,
            name,
            gateway_class_name
        );
        return Ok(GatewayPreReconcile::Skip(Action::await_change()));
    }

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    let effective_gc_accepted = if gc_state.accepted {
        true
    } else if gc_state.policy_state.is_retained_or_unresolved() {
        let uid = gw.metadata.uid.as_deref().unwrap_or("");
        let mut is_existing = !uid.is_empty()
            && store
                .provisioned_gateways
                .get(&key)
                .is_some_and(|cached_uid| cached_uid.as_str() == uid);
        if !is_existing {
            match deployment_lookup {
                DeploymentLookup::Present if !uid.is_empty() => {
                    store
                        .provisioned_gateways
                        .insert(key.clone(), uid.to_string());
                    is_existing = true;
                }
                DeploymentLookup::NotNeeded => {
                    if let Some(gw_ref) = super::provisioner::gateway_ref(gw, Vec::new()) {
                        let deploy_name =
                            super::provisioner::object_name(&gw_ref.name, &gw_ref.uid);
                        return Ok(GatewayPreReconcile::NeedsDeploymentLookup {
                            deploy_name,
                            gw_ref: Box::new(gw_ref),
                        });
                    }
                }
                DeploymentLookup::Absent | DeploymentLookup::Present => {}
            }
        }
        if gc_state.deleted && !is_existing {
            log::info!(
                "Gateway {}/{}: GatewayClass '{}' is deleted and no dataplane Deployment exists; skipping without status write",
                namespace,
                name,
                gateway_class_name
            );
            store.evict_gateway(&key);
            store.mark_unresolved_gateways();
            return Ok(GatewayPreReconcile::Skip(Action::await_change()));
        }
        is_existing
    } else {
        false
    };

    log::info!(
        "reconciling Gateway {}/{} (class={}, gen={:?}, effective_gc_accepted={})",
        namespace,
        name,
        gateway_class_name,
        gw.metadata.generation,
        effective_gc_accepted
    );

    // Kubernetes sets metadata.generation ≥ 1 on creation, but the informer
    // cache may deliver 0 or None for CRDs. Clamp to minimum 1 to avoid writing
    // observedGeneration:0 which conformance tests flag as stale.
    let generation = gw.metadata.generation.unwrap_or(0).max(1);

    let allowed_listener_namespaces_from = gw
        .spec
        .allowed_listeners
        .as_ref()
        .and_then(|al| al.namespaces.as_ref())
        .and_then(|n| n.from.clone());

    let allowed_listener_selector = gw
        .spec
        .allowed_listeners
        .as_ref()
        .and_then(|al| al.namespaces.as_ref())
        .and_then(|n| n.selector.clone());

    let policy = gc_state.policy_state.effective_policy();
    let mut audit = GatewayTlsPolicyAudit::default();

    // spec.tls (mTLS): frontend validation per port and the backend client
    // certificate reference, resolved once; the listener evaluation consumes
    // the outcomes and the Gateway-level ResolvedRefs condition the result.
    let (gateway_tls, backend_resolved_refs) = resolve_gateway_tls_with_policy(
        gw.spec.tls.as_ref(),
        name,
        namespace,
        gateway_class_name,
        policy,
        store,
        &mut audit,
    );
    let (state, per_listener_conditions, gc_accepted) = evaluate_gateway_with_policy(
        name,
        namespace,
        generation,
        gateway_class_name,
        effective_gc_accepted,
        policy,
        &gw.spec.listeners,
        &gateway_tls,
        allowed_listener_namespaces_from,
        allowed_listener_selector,
        store,
        &mut audit,
    );

    let mut metric_counts: BTreeMap<(String, &'static str), u64> = BTreeMap::new();
    if !audit.noncompliant_listeners.is_empty() {
        metric_counts.insert(
            (gateway_class_name.clone(), "listener"),
            audit.noncompliant_listeners.len() as u64,
        );
    }
    if !audit.noncompliant_frontend_cas.is_empty() {
        metric_counts.insert(
            (gateway_class_name.clone(), "frontend_ca"),
            audit.noncompliant_frontend_cas.len() as u64,
        );
    }
    if !audit.noncompliant_backend_client.is_empty() {
        metric_counts.insert(
            (gateway_class_name.clone(), "backend_client"),
            audit.noncompliant_backend_client.len() as u64,
        );
    }
    TLS_POLICY_METRICS.set_owner_noncompliant("Gateway", namespace, name, metric_counts);

    // Store the Gateway; wake the compiler and the dependents (routes bound to
    // it, its ListenerSets) only when something actually changed.
    let new_auth = crate::store::auth_backend_names(&state.listeners);
    let old_auth = store
        .gateways
        .get(&key)
        .map(|e| crate::store::auth_backend_names(&e.value().listeners))
        .unwrap_or_default();
    store
        .pending_lkg_cleanups
        .remove(gateway_class_name.as_str());
    if gc_state.policy_state.is_unresolved() {
        store.withheld_gateways.insert(key.clone(), ());
    }
    let state_changed = store.insert_and_notify(&store.gateways, key.clone(), state);
    store.mark_unresolved_gateways();
    if state_changed && old_auth != new_auth {
        let mut changed = old_auth;
        for b in new_auth {
            if !changed.contains(&b) {
                changed.push(b);
            }
        }
        if !changed.is_empty() {
            store.publish(Event::AuthBackends(changed));
        }
    }
    if state_changed {
        store.publish(Event::Gateway(key.clone()));
    }

    let accepted_listeners = per_listener_conditions
        .iter()
        .filter(|(_, conds, _)| {
            conds
                .iter()
                .any(|c| c.type_ == "Accepted" && c.status == "True")
        })
        .count();
    let gc_reject_msg = format!("GatewayClass '{}' is not accepted", gateway_class_name);
    let (gw_accepted, gw_reason, gw_message) = gateway_accepted_condition(
        gc_accepted,
        &gc_reject_msg,
        gw.spec
            .infrastructure
            .as_ref()
            .and_then(|i| i.parameters_ref.as_ref()),
        &gw.spec.addresses,
        per_listener_conditions.len(),
        accepted_listeners,
    );

    Ok(GatewayPreReconcile::Continue(Box::new(GatewayPrepared {
        key,
        generation,
        gc_accepted,
        gw_accepted,
        gw_reason,
        gw_message,
        gateway_tls,
        backend_resolved_refs,
        per_listener_conditions,
        audit,
    })))
}

/// Non-fatal provisioning failures surfaced on `Gateway.status` (`Programmed=False`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProvisionFailure {
    AddressNotUsable {
        message: String,
        retryable: bool,
    },
    ServiceNotOwned {
        message: String,
    },
    ServiceTerminating {
        namespace: String,
        name: String,
    },
    ServiceReplacementDeferred {
        reason: &'static str,
        message: String,
        requeue_after: Duration,
        wake_on_service_event: bool,
    },
    ApiRejected {
        message: String,
    },
}

/// Result of the asynchronous provisioning middle passed into [`reconcile_gateway_post`].
#[derive(Debug, Clone)]
pub(crate) enum ProvisioningOutcome {
    NotAccepted,
    StaticAddressUnusable(String),
    MissingGatewayRef,
    Provisioned {
        service: Box<k8s_openapi::api::core::v1::Service>,
        /// Why its pods do not start, if Kubernetes says so.
        pod_problem: Option<String>,
        static_addrs: Vec<super::provisioner::RequestedStaticAddress>,
        uid: String,
    },
    Failed(ProvisionFailure),
}

/// Decision produced before the async TCP reachability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpProbeCheck {
    WaitingForEndpoints,
    NoProbeRequired,
    Probe(std::net::SocketAddr),
}

/// Outcome of the pre-post TCP reachability check passed into
/// [`reconcile_gateway_post`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    WaitingForEndpoints,
    NoProbeRequired,
    Probed(bool),
}

/// Returns whether a provisioned dataplane Service is waiting on ready
/// endpoints, needs no TCP probe, or must be probed at a ClusterIP target.
pub(crate) fn needs_tcp_probe(
    gw: &Gateway,
    store: &ConfigStore,
    svc: &k8s_openapi::api::core::v1::Service,
    static_addrs: &[super::provisioner::RequestedStaticAddress],
    template: &super::provisioner::DataplaneTemplate,
) -> TcpProbeCheck {
    let matched_static = if !static_addrs.is_empty() {
        match super::provisioner::match_static_addresses_on_service(
            svc,
            static_addrs,
            &template.service_type,
        ) {
            Ok(addrs) => Some(addrs),
            Err(_) => return TcpProbeCheck::NoProbeRequired,
        }
    } else {
        None
    };
    let already_published = if let Some(ref addrs) = matched_static {
        let want: Vec<(String, String)> = addrs
            .iter()
            .map(|a| {
                (
                    a.type_.clone().unwrap_or_else(|| "IPAddress".into()),
                    a.value.clone(),
                )
            })
            .collect();
        gw.status
            .as_ref()
            .is_some_and(|s| !super::provisioner::addresses_changed(&s.addresses, &want))
    } else {
        gw.status.as_ref().is_some_and(|s| !s.addresses.is_empty())
    };
    if !super::provisioner::service_has_ready_endpoints(store, svc) {
        return TcpProbeCheck::WaitingForEndpoints;
    }
    if already_published {
        return TcpProbeCheck::NoProbeRequired;
    }
    match super::provisioner::probe_target(svc) {
        Some(target) => TcpProbeCheck::Probe(target),
        None => TcpProbeCheck::NoProbeRequired,
    }
}

/// Synchronous status computation and requeue decision produced by
/// [`reconcile_gateway_post`].
#[derive(Clone)]
pub(crate) struct GatewayPostReconcile {
    pub(crate) desired_status: serde_json::Value,
    pub(crate) attached_routes_changed: bool,
    pub(crate) addresses_changed: bool,
    pub(crate) conditions_changed: bool,
    pub(crate) addresses: Vec<serde_json::Value>,
    pub(crate) desired_addresses: Vec<(String, String)>,
    pub(crate) gateway_conditions: Vec<Condition>,
    pub(crate) listener_attached_routes: Vec<i64>,
    pub(crate) attached_listener_sets: i32,
    pub(crate) action: Action,
}

/// Synchronous post-provisioning phase of Gateway reconciliation (zero API calls):
/// applies provisioning store side-effects, counts attached routes and
/// ListenerSets, computes addresses/conditions/`desired_status`, diffs owned
/// status, and determines the base requeue [`Action`].
pub(crate) fn reconcile_gateway_post(
    gw: &Gateway,
    store: &ConfigStore,
    prepared: &GatewayPrepared,
    template: &super::provisioner::DataplaneTemplate,
    outcome: ProvisioningOutcome,
    probe_outcome: ProbeOutcome,
) -> GatewayPostReconcile {
    let gateway_key = &prepared.key;
    let namespace = gateway_key.namespace.as_str();
    let name = gateway_key.name.as_str();
    let generation = prepared.generation;

    // Look up the gateway state we just inserted to get listener details
    let gateway_state_for_counting = store.gateways.get(gateway_key).map(|g| g.clone());

    let listener_attached_routes: Vec<i64> = prepared
        .per_listener_conditions
        .iter()
        .map(|(listener_name, _, _)| {
            // Find this listener's details (hostname, port, protocol, allowed_routes)
            let listener_info = gateway_state_for_counting
                .as_ref()
                .and_then(|gs| gs.listeners.iter().find(|l| l.name == *listener_name));
            // Gateway API counts them also if the listener is not accepted.
            let takes_kind = |kind: RouteKind| listener_info.is_some_and(|l| l.admits_kind(kind));

            // Count attached routes from the store — only routes that actually
            // match this specific listener (hostname intersection, protocol,
            // namespace, port, sectionName).
            let attached_http_and_grpc = listener_info
                .map(|li| {
                    count_attached_http_and_grpc_routes(
                        store,
                        crate::store::ParentKind::Gateway,
                        gateway_key,
                        li,
                    )
                })
                .unwrap_or(0);

            // Also count TLS routes attached to this listener
            let attached_tls = listener_info
                .map(|li| {
                    count_attached_tls_routes(
                        store,
                        crate::store::ParentKind::Gateway,
                        gateway_key,
                        li,
                    )
                })
                .unwrap_or(0);

            // Also count TCP and UDP routes attached to this listener. Every
            // accepted route counts, including ones the compiler later drops as
            // conflict losers (the spec counts attachment, not programming).
            let attached_l4 =
                |routes: &dashmap::DashMap<NamespacedName, crate::store::L4RouteState>,
                 kind: RouteKind| {
                    let takes_kind = takes_kind(kind);
                    routes
                        .iter()
                        .filter(|_| takes_kind)
                        .filter(|entry| {
                            let route = entry.value();
                            route.parent_refs.iter().any(|pr| {
                                if pr.gateway_namespace != gateway_key.namespace
                                    || pr.gateway_name != gateway_key.name
                                    || !pr.accepted
                                {
                                    return false;
                                }
                                let Some(li) = listener_info else {
                                    return false;
                                };
                                if pr
                                    .section_name
                                    .as_deref()
                                    .is_some_and(|sn| sn != listener_name)
                                {
                                    return false;
                                }
                                if pr.port.is_some_and(|p| p != li.port) {
                                    return false;
                                }
                                let route_ns_labels =
                                    store.cached_namespace_labels(&route.namespace);
                                crate::reconcilers::http_route::namespace_allowed(
                                    &li.allowed_routes,
                                    &route.namespace,
                                    &gateway_key.namespace,
                                    route_ns_labels.as_ref(),
                                )
                            })
                        })
                        .count() as i64
                };
            let attached_tcp = attached_l4(&store.tcp_routes, RouteKind::Tcp);
            let attached_udp = attached_l4(&store.udp_routes, RouteKind::Udp);

            attached_http_and_grpc + attached_tls + attached_tcp + attached_udp
        })
        .collect();

    let is_programmed = store.is_programmed_for(gateway_key);
    let mut addresses_withheld = false;
    let mut programmed_failure: Option<(&'static str, String)> = None;
    let mut address_conflict_retryable = false;
    let mut deferred_requeue: Option<Duration> = None;

    let addresses: Vec<serde_json::Value> = match outcome {
        ProvisioningOutcome::NotAccepted => {
            store.service_replacements.remove(gateway_key);
            store.gateway_dataplane_service.remove(gateway_key);
            let cur_uid = gw.metadata.uid.as_deref().unwrap_or("");
            store
                .provisioned_gateways
                .remove_if(gateway_key, |_, cached_uid| {
                    cur_uid.is_empty() || cached_uid != cur_uid
                });
            store.refresh_policy_pending_pods();
            TLS_POLICY_METRICS.remove_pending_pods(namespace, name);
            // A Gateway that is not accepted gets no dataplane and therefore no
            // address. One from before may still run and report its config.
            programmed_failure = Some(("Invalid", prepared.gw_message.clone()));
            Vec::new()
        }
        ProvisioningOutcome::StaticAddressUnusable(msg) => {
            store.service_replacements.remove(gateway_key);
            store.gateway_dataplane_service.remove(gateway_key);
            store.refresh_policy_pending_pods();
            TLS_POLICY_METRICS.remove_pending_pods(namespace, name);
            log::warn!(
                "Gateway {}/{}: static address request unusable: {}",
                namespace,
                name,
                msg
            );
            programmed_failure = Some(("AddressNotUsable", msg));
            Vec::new()
        }
        ProvisioningOutcome::MissingGatewayRef => Vec::new(),
        ProvisioningOutcome::Provisioned {
            service: svc,
            pod_problem,
            static_addrs,
            uid,
        } => {
            // Pods from before a rollout may still serve the Gateway.
            if let Some(problem) = pod_problem.filter(|_| !is_programmed) {
                log::warn!("Gateway {namespace}/{name}: {problem}");
                programmed_failure = Some(("NoResources", problem));
            }
            let svc_name = svc
                .metadata
                .name
                .clone()
                .unwrap_or_else(|| super::provisioner::service_object_name(name, &uid));
            store.provisioned_gateways.insert(gateway_key.clone(), uid);
            store
                .gateway_dataplane_service
                .insert(gateway_key.clone(), (namespace.to_string(), svc_name));
            store.refresh_policy_pending_pods();
            let matched_static = if !static_addrs.is_empty() {
                match super::provisioner::match_static_addresses_on_service(
                    &svc,
                    &static_addrs,
                    &template.service_type,
                ) {
                    Ok(addrs) => Some(addrs),
                    Err(msg) => {
                        log::info!(
                            "Gateway {}/{}: static address not assigned yet: {}",
                            namespace,
                            name,
                            msg
                        );
                        programmed_failure = Some(("AddressNotUsable", msg));
                        None
                    }
                }
            } else {
                None
            };

            if !static_addrs.is_empty() && matched_static.is_none() {
                Vec::new()
            } else {
                let already_published = if let Some(ref addrs) = matched_static {
                    let want: Vec<(String, String)> = addrs
                        .iter()
                        .map(|a| {
                            (
                                a.type_.clone().unwrap_or_else(|| "IPAddress".into()),
                                a.value.clone(),
                            )
                        })
                        .collect();
                    gw.status.as_ref().is_some_and(|s| {
                        !super::provisioner::addresses_changed(&s.addresses, &want)
                    })
                } else {
                    gw.status.as_ref().is_some_and(|s| !s.addresses.is_empty())
                };
                let reachable = match probe_outcome {
                    ProbeOutcome::WaitingForEndpoints => {
                        log::info!(
                            "Gateway {}/{}: dataplane Service has no ready endpoint yet; withholding status.addresses",
                            namespace,
                            name
                        );
                        false
                    }
                    ProbeOutcome::NoProbeRequired => {
                        if !super::provisioner::service_has_ready_endpoints(store, &svc) {
                            log::info!(
                                "Gateway {}/{}: dataplane Service has no ready endpoint yet; withholding status.addresses",
                                namespace,
                                name
                            );
                            false
                        } else {
                            true
                        }
                    }
                    ProbeOutcome::Probed(probe_reachable) => {
                        if !super::provisioner::service_has_ready_endpoints(store, &svc) {
                            log::info!(
                                "Gateway {}/{}: dataplane Service has no ready endpoint yet; withholding status.addresses",
                                namespace,
                                name
                            );
                            false
                        } else if already_published {
                            true
                        } else {
                            if !probe_reachable
                                && let Some(target) = super::provisioner::probe_target(&svc)
                            {
                                log::info!(
                                    "Gateway {}/{}: dataplane Service {} not reachable yet; withholding status.addresses",
                                    namespace,
                                    name,
                                    target
                                );
                            }
                            probe_reachable
                        }
                    }
                };
                if !reachable {
                    addresses_withheld = true;
                    Vec::new()
                } else if let Some(addrs) = matched_static {
                    addrs
                        .into_iter()
                        .map(|a| json!({"type": a.type_.unwrap_or_else(|| "IPAddress".into()), "value": a.value}))
                        .collect()
                } else {
                    if super::provisioner::load_balancer_pending(&svc) {
                        log::info!(
                            "Gateway {}/{}: LoadBalancer address pending; reporting ClusterIP meanwhile",
                            namespace,
                            name
                        );
                    }
                    super::provisioner::addresses_from_service(&svc)
                        .into_iter()
                        .map(|a| json!({"type": a.type_.unwrap_or_else(|| "IPAddress".into()), "value": a.value}))
                        .collect()
                }
            }
        }
        ProvisioningOutcome::Failed(failure) => {
            match failure {
                ProvisionFailure::AddressNotUsable { message, retryable } => {
                    log::warn!(
                        "Gateway {}/{}: static address rejected by API server: {}",
                        namespace,
                        name,
                        message
                    );
                    programmed_failure = Some(("AddressNotUsable", message));
                    address_conflict_retryable = retryable;
                }
                ProvisionFailure::ServiceNotOwned { message } => {
                    log::warn!(
                        "Gateway {}/{}: dataplane Service name collision: {}",
                        namespace,
                        name,
                        message
                    );
                    programmed_failure = Some(("NoResources", message));
                    address_conflict_retryable = true;
                }
                ProvisionFailure::ServiceTerminating {
                    namespace: svc_ns,
                    name: svc_name,
                } => {
                    log::info!(
                        "Gateway {}/{}: waiting for terminating Service {}/{} to finish deletion",
                        namespace,
                        name,
                        svc_ns,
                        svc_name
                    );
                    programmed_failure = Some((
                        "Pending",
                        format!(
                            "Waiting for terminating Service {svc_ns}/{svc_name} to finish deletion"
                        ),
                    ));
                    address_conflict_retryable = true;
                }
                ProvisionFailure::ServiceReplacementDeferred {
                    reason,
                    message,
                    requeue_after,
                    wake_on_service_event,
                } => {
                    log::warn!(
                        "Gateway {}/{}: dataplane Service replacement failed ({}); retrying in {:?}",
                        namespace,
                        name,
                        message,
                        requeue_after
                    );
                    programmed_failure = Some((reason, message));
                    address_conflict_retryable = wake_on_service_event;
                    deferred_requeue = Some(requeue_after);
                }
                ProvisionFailure::ApiRejected { message } => {
                    log::warn!(
                        "Gateway {}/{}: Service provisioning rejected by API server: {}",
                        namespace,
                        name,
                        message
                    );
                    programmed_failure = Some(("NoResources", message));
                    deferred_requeue = Some(Duration::from_secs(30));
                }
            }
            Vec::new()
        }
    };

    let conflict_requeue = if address_conflict_retryable {
        let mut entry = store
            .static_address_conflicts
            .entry(gateway_key.clone())
            .or_insert((generation, 0));
        if entry.0 != generation {
            *entry = (generation, 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
        Some(static_address_conflict_backoff(entry.1))
    } else {
        store.static_address_conflicts.remove(gateway_key);
        None
    };

    let (gw_programmed, gw_programmed_reason, gw_programmed_message) = gateway_programmed_condition(
        is_programmed,
        !addresses.is_empty(),
        programmed_failure
            .as_ref()
            .map(|(reason, msg)| (*reason, msg.as_str())),
    );
    let mut gateway_conditions = vec![
        status::build_condition(
            "Accepted",
            prepared.gw_accepted,
            prepared.gw_reason,
            &prepared.gw_message,
            generation,
        ),
        status::build_condition(
            "Programmed",
            gw_programmed,
            gw_programmed_reason,
            &gw_programmed_message,
            generation,
        ),
    ];
    // spec.tls.backend.clientCertificateRef → Gateway ResolvedRefs.
    if let Some((ok, reason, message)) = prepared.backend_resolved_refs.as_ref() {
        gateway_conditions.push(status::build_condition(
            "ResolvedRefs",
            *ok,
            reason,
            message,
            generation,
        ));
    }
    // Any AllowInsecureFallback frontend validation is surfaced on the Gateway;
    // the condition disappears (server-side apply) once every mode is strict.
    if prepared.gateway_tls.has_insecure_fallback() {
        gateway_conditions.push(status::build_condition(
            "InsecureFrontendValidationMode",
            true,
            "ConfigurationChanged",
            "Frontend client certificate validation allows insecure fallback: connections without a valid client certificate are accepted",
            generation,
        ));
    }

    // Count accepted ListenerSets whose parent Gateway is this one. The
    // count is reported as `attachedListenerSets` in status per Gateway API
    // ListenerSet spec (used by conformance GatewayMustHaveAttachedListeners).
    let attached_listener_sets: i32 = store
        .listener_sets
        .iter()
        .filter(|entry| {
            let st = entry.value();
            st.accepted
                && st.parent_gateway.namespace == namespace
                && st.parent_gateway.name == name
        })
        .count() as i32;

    let desired_addresses: Vec<(String, String)> = addresses
        .iter()
        .map(|a| {
            (
                a.get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("IPAddress")
                    .to_string(),
                a.get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect();

    let (desired_status, attached_routes_changed, addresses_changed, conditions_changed) =
        build_gateway_status_for(
            gw,
            name,
            namespace,
            &addresses,
            &desired_addresses,
            &gateway_conditions,
            &prepared.per_listener_conditions,
            &listener_attached_routes,
            attached_listener_sets,
        );
    log::info!(
        "Gateway {}/{}: gen={}, gc_accepted={}, listeners={}, attached_routes_changed={}, conditions_changed={}, addresses_changed={}, current_status={}",
        namespace,
        name,
        generation,
        prepared.gc_accepted,
        prepared.per_listener_conditions.len(),
        attached_routes_changed,
        conditions_changed,
        addresses_changed,
        if gw.status.is_some() {
            "present"
        } else {
            "none"
        }
    );

    // Everything this status derives from re-runs the Gateway through the
    // store's events (its class, routes and ListenerSets, data plane acks,
    // Secrets/ConfigMaps/ReferenceGrants its TLS refs name, Namespace labels);
    // see `triggers::gateways_for`. Two cases without an immediate Gateway event:
    // kube-proxy programming the ClusterIP (polls while withheld) and external
    // static IP contention (exponential backoff in addition to Service events).
    let action = if addresses_withheld {
        Action::requeue(ADDRESS_PROBE_INTERVAL)
    } else if let Some(delay) = deferred_requeue {
        Action::requeue(delay)
    } else if let Some(backoff) = conflict_requeue {
        Action::requeue(backoff)
    } else {
        Action::await_change()
    };

    GatewayPostReconcile {
        desired_status,
        attached_routes_changed,
        addresses_changed,
        conditions_changed,
        addresses,
        desired_addresses,
        gateway_conditions,
        listener_attached_routes,
        attached_listener_sets,
        action,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_gateway_status_for(
    current: &Gateway,
    name: &str,
    namespace: &str,
    addresses: &[serde_json::Value],
    desired_addresses: &[(String, String)],
    gateway_conditions: &[Condition],
    per_listener_conditions: &[status::DesiredListenerStatus],
    listener_attached_routes: &[i64],
    attached_listener_sets: i32,
) -> (serde_json::Value, bool, bool, bool) {
    let current_top = current
        .status
        .as_ref()
        .map(|s| s.conditions.as_slice())
        .unwrap_or(&[]);
    let current_listeners = current
        .status
        .as_ref()
        .map(|s| s.listeners.as_slice())
        .unwrap_or(&[]);

    let mut preserved_gateway_conditions = gateway_conditions.to_vec();
    status::preserve_last_transition_times(current_top, &mut preserved_gateway_conditions);

    let listener_statuses: Vec<serde_json::Value> = per_listener_conditions
        .iter()
        .enumerate()
        .map(|(idx, (listener_name, conditions, supported_kinds))| {
            let mut preserved = conditions.clone();
            if let Some(existing) = current_listeners.iter().find(|l| l.name == *listener_name) {
                status::preserve_last_transition_times(&existing.conditions, &mut preserved);
            }
            let attached_routes = listener_attached_routes.get(idx).copied().unwrap_or(0);
            let kinds_json: Vec<serde_json::Value> = supported_kinds
                .iter()
                .map(|(g, k)| json!({"group": g, "kind": k}))
                .collect();
            json!({
                "name": listener_name,
                "attachedRoutes": attached_routes,
                "supportedKinds": kinds_json,
                "conditions": status::conditions_to_json(&preserved),
            })
        })
        .collect();

    let desired_status = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {
            "name": name,
            "namespace": namespace,
        },
        "status": {
            "addresses": addresses,
            "conditions": status::conditions_to_json(&preserved_gateway_conditions),
            "listeners": listener_statuses,
            "attachedListenerSets": attached_listener_sets,
        }
    });

    // Compare Gateway-level owned conditions and per-listener status (matching
    // listeners by name and ignoring foreign-only obsolete listener remnants so
    // SSA foreign conditions never trigger status patch loops).
    let (all_current_conditions, all_desired_conditions) = owned_gateway_condition_diff_lists(
        current.status.as_ref(),
        gateway_conditions,
        per_listener_conditions,
    );

    let attached_routes_changed = current.status.as_ref().is_none_or(|s| {
        s.attached_listener_sets.unwrap_or(0) != attached_listener_sets
            || status::listeners_need_patch(
                &s.listeners,
                per_listener_conditions,
                &listener_statuses,
                OWNED_LISTENER_CONDITIONS,
            )
    });
    #[cfg(all(test, not(coverage)))]
    let attached_routes_changed = attached_routes_changed
        && !crate::esr_model::mutations::ignore_gateway_attached_routes_change();

    let conditions_changed =
        !status::conditions_equal(&all_current_conditions, &all_desired_conditions);
    let current_addresses: Vec<crate::gateway_types::GatewayAddress> = current
        .status
        .as_ref()
        .map(|s| s.addresses.clone())
        .unwrap_or_default();
    let addresses_changed =
        super::provisioner::addresses_changed(&current_addresses, desired_addresses);
    #[cfg(all(test, not(coverage)))]
    let addresses_changed =
        addresses_changed || crate::esr_model::mutations::force_gateway_status_rewrite();

    (
        desired_status,
        attached_routes_changed,
        addresses_changed,
        conditions_changed,
    )
}

fn build_gateway_status_patch_for(
    current: &Gateway,
    prepared: &GatewayPrepared,
    post: &GatewayPostReconcile,
) -> Option<serde_json::Value> {
    let (desired_status, attached_routes_changed, addresses_changed, conditions_changed) =
        build_gateway_status_for(
            current,
            prepared.key.name.as_str(),
            prepared.key.namespace.as_str(),
            &post.addresses,
            &post.desired_addresses,
            &post.gateway_conditions,
            &prepared.per_listener_conditions,
            &post.listener_attached_routes,
            post.attached_listener_sets,
        );
    (attached_routes_changed || addresses_changed || conditions_changed).then_some(desired_status)
}

pub async fn reconcile_gateway(
    gw: Arc<Gateway>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_gateway_with_template(gw, ctx, dataplane_template()).await
}

pub(crate) async fn fetch_owned_deployment_lookup(
    client: &kube::Client,
    namespace: &str,
    deploy_name: &str,
    gw_ref: &super::provisioner::GatewayRef,
) -> Result<DeploymentLookup, ReconcileError> {
    let deploy_api: Api<k8s_openapi::api::apps::v1::Deployment> =
        Api::namespaced(client.clone(), namespace);
    if let Some(deploy) = deploy_api.get_opt(deploy_name).await?
        && deploy.metadata.deletion_timestamp.is_none()
        && super::provisioner::is_controlled_by_gateway(&deploy.metadata, gw_ref)
    {
        Ok(DeploymentLookup::Present)
    } else {
        Ok(DeploymentLookup::Absent)
    }
}

pub(crate) enum GatewayProvisionPlan {
    Outcome(ProvisioningOutcome),
    Apply {
        gw_ref: Box<super::provisioner::GatewayRef>,
        static_addrs: Vec<super::provisioner::RequestedStaticAddress>,
    },
}

pub(crate) fn plan_gateway_provisioning(
    gw: &Gateway,
    store: &ConfigStore,
    prepared: &GatewayPrepared,
    template: &super::provisioner::DataplaneTemplate,
) -> GatewayProvisionPlan {
    if !prepared.gw_accepted {
        return GatewayProvisionPlan::Outcome(ProvisioningOutcome::NotAccepted);
    }
    let static_addrs =
        match super::provisioner::resolve_static_addresses(&gw.spec.addresses, template) {
            Ok(addrs) => addrs,
            Err(msg) => {
                return GatewayProvisionPlan::Outcome(ProvisioningOutcome::StaticAddressUnusable(
                    msg,
                ));
            }
        };
    let namespace = prepared.key.namespace.as_str();
    let name = prepared.key.name.as_str();
    use super::provisioner::{L4Protocol, ListenerPort};
    let mut ports: Vec<ListenerPort> = gw
        .spec
        .listeners
        .iter()
        .map(|l| ListenerPort {
            port: l.port,
            protocol: L4Protocol::of_listener(&l.protocol),
        })
        .collect();
    ports.extend(
        store
            .listener_sets
            .iter()
            .filter(|e| {
                let ls = e.value();
                ls.accepted
                    && ls.parent_gateway.namespace == namespace
                    && ls.parent_gateway.name == name
            })
            .flat_map(|e| {
                e.value()
                    .listeners
                    .iter()
                    .map(|l| ListenerPort {
                        port: l.port,
                        protocol: L4Protocol::of_listener(&l.protocol),
                    })
                    .collect::<Vec<_>>()
            }),
    );
    match super::provisioner::gateway_ref(gw, ports) {
        Some(mut gw_ref) => {
            gw_ref.static_addresses = static_addrs.clone();
            GatewayProvisionPlan::Apply {
                gw_ref: Box::new(gw_ref),
                static_addrs,
            }
        }
        None => GatewayProvisionPlan::Outcome(ProvisioningOutcome::MissingGatewayRef),
    }
}

pub(crate) fn map_provision_result(
    result: Result<super::provisioner::Provisioned, super::provisioner::ProvisionError>,
    static_addrs: Vec<super::provisioner::RequestedStaticAddress>,
    uid: String,
    namespace: &str,
    name: &str,
) -> Result<ProvisioningOutcome, ReconcileError> {
    match result {
        Ok(applied) => Ok(ProvisioningOutcome::Provisioned {
            service: Box::new(applied.service),
            pod_problem: applied.pod_problem,
            static_addrs,
            uid,
        }),
        Err(super::provisioner::ProvisionError::AddressNotUsable { message, retryable }) => Ok(
            ProvisioningOutcome::Failed(ProvisionFailure::AddressNotUsable { message, retryable }),
        ),
        Err(super::provisioner::ProvisionError::ServiceNotOwned { message }) => Ok(
            ProvisioningOutcome::Failed(ProvisionFailure::ServiceNotOwned { message }),
        ),
        Err(super::provisioner::ProvisionError::ServiceTerminating {
            namespace: svc_ns,
            name: svc_name,
        }) => Ok(ProvisioningOutcome::Failed(
            ProvisionFailure::ServiceTerminating {
                namespace: svc_ns,
                name: svc_name,
            },
        )),
        Err(super::provisioner::ProvisionError::ServiceReplacementDeferred {
            reason,
            message,
            requeue_after,
            wake_on_service_event,
        }) => Ok(ProvisioningOutcome::Failed(
            ProvisionFailure::ServiceReplacementDeferred {
                reason,
                message,
                requeue_after,
                wake_on_service_event,
            },
        )),
        Err(super::provisioner::ProvisionError::Kube(ref ke))
            if matches!(crate::status::api_code(ke), Some(403 | 422)) =>
        {
            Ok(ProvisioningOutcome::Failed(ProvisionFailure::ApiRejected {
                message: ke.to_string(),
            }))
        }
        Err(e) => {
            log::error!("Gateway {}/{}: provisioning failed: {}", namespace, name, e);
            Err(e.into())
        }
    }
}

pub(crate) async fn reconcile_gateway_with_template(
    gw: Arc<Gateway>,
    ctx: Arc<ReconcileContext>,
    template: &super::provisioner::DataplaneTemplate,
) -> Result<Action, ReconcileError> {
    let initial_lookup = match needs_owned_deployment_lookup(&gw, &ctx.store) {
        Some((deploy_name, gw_ref)) => {
            let namespace = gw.metadata.namespace.as_deref().unwrap_or_default();
            fetch_owned_deployment_lookup(&ctx.client, namespace, &deploy_name, &gw_ref).await?
        }
        None => DeploymentLookup::NotNeeded,
    };

    let prepared = match reconcile_gateway_pre(&gw, &ctx.store, initial_lookup)? {
        GatewayPreReconcile::Skip(action) => return Ok(action),
        GatewayPreReconcile::Continue(prepared) => prepared,
        GatewayPreReconcile::NeedsDeploymentLookup {
            deploy_name,
            gw_ref,
        } => {
            let namespace = gw.metadata.namespace.as_deref().unwrap_or_default();
            let resolved =
                fetch_owned_deployment_lookup(&ctx.client, namespace, &deploy_name, &gw_ref)
                    .await?;
            match reconcile_gateway_pre(&gw, &ctx.store, resolved)? {
                GatewayPreReconcile::Skip(action) => return Ok(action),
                GatewayPreReconcile::Continue(prepared) => prepared,
                GatewayPreReconcile::NeedsDeploymentLookup { .. } => {
                    return Ok(Action::requeue(Duration::from_secs(1)));
                }
            }
        }
    };

    let outcome = match plan_gateway_provisioning(&gw, &ctx.store, &prepared, template) {
        GatewayProvisionPlan::Outcome(outcome) => outcome,
        GatewayProvisionPlan::Apply {
            gw_ref,
            static_addrs,
        } => {
            let res = Box::pin(super::provisioner::apply_with_store(
                &ctx.client,
                &ctx.store,
                &gw_ref,
                template,
            ))
            .await;
            map_provision_result(
                res,
                static_addrs,
                gw_ref.uid,
                prepared.key.namespace.as_str(),
                prepared.key.name.as_str(),
            )?
        }
    };

    let probe_outcome = match &outcome {
        ProvisioningOutcome::Provisioned {
            service,
            static_addrs,
            ..
        } => match needs_tcp_probe(&gw, &ctx.store, service, static_addrs, template) {
            TcpProbeCheck::WaitingForEndpoints => ProbeOutcome::WaitingForEndpoints,
            TcpProbeCheck::NoProbeRequired => ProbeOutcome::NoProbeRequired,
            TcpProbeCheck::Probe(target) => ProbeOutcome::Probed(
                super::provisioner::tcp_reachable(target, Duration::from_millis(1500)).await,
            ),
        },
        _ => ProbeOutcome::NoProbeRequired,
    };

    let post = reconcile_gateway_post(&gw, &ctx.store, &prepared, template, outcome, probe_outcome);
    apply_gateway_status_tail(&gw, &ctx, &prepared, post).await
}

/// Async status-patch and warning-event tail of Gateway reconciliation,
/// separated so per-API-call model checking can pause before the status write.
pub(crate) async fn apply_gateway_status_tail(
    gw: &Gateway,
    ctx: &ReconcileContext,
    prepared: &GatewayPrepared,
    mut post: GatewayPostReconcile,
) -> Result<Action, ReconcileError> {
    let namespace = prepared.key.namespace.as_str();
    let name = prepared.key.name.as_str();
    let api: Api<Gateway> = Api::namespaced(ctx.client.clone(), namespace);
    let needs_patch =
        post.attached_routes_changed || post.addresses_changed || post.conditions_changed;
    let status_stale = if !needs_patch {
        log::debug!(
            "Gateway {}/{}: status unchanged, skipping patch",
            namespace,
            name
        );
        ctx.store.note_status_unchanged(gw)
    } else {
        #[cfg(all(test, not(coverage)))]
        let skip_rv = crate::esr_model::mutations::skip_gateway_status_rv();
        #[cfg(not(all(test, not(coverage))))]
        let skip_rv = false;
        if skip_rv {
            let updated = status::apply_status(&api, name, post.desired_status).await?;
            ctx.store.note_status_written(&updated);
            false
        } else {
            let mut initial_payload = Some(post.desired_status.take());
            match status::patch_atomic_status_with_rv(&api, name, gw, |current| {
                if let Some(payload) = initial_payload.take() {
                    Some(payload)
                } else {
                    build_gateway_status_patch_for(current, prepared, &post)
                }
            })
            .await
            {
                Ok(write) => write.record(&ctx.store, gw),
                Err(e) => {
                    log::error!("Gateway {}/{}: status patch FAILED: {}", namespace, name, e);
                    return Err(e.into());
                }
            }
        }
    };

    emit_policy_warning_events(&ctx.client, &prepared.audit.warning_events).await;

    if status_stale {
        Ok(Action::requeue(std::time::Duration::ZERO))
    } else {
        Ok(post.action)
    }
}

/// Condition types owned by minkgw on `Gateway.status.conditions`.
pub const OWNED_GATEWAY_CONDITIONS: &[&str] = &[
    "Accepted",
    "Programmed",
    "ResolvedRefs",
    "InsecureFrontendValidationMode",
];

/// Condition types owned by minkgw on `Gateway.status.listeners[].conditions`.
pub const OWNED_LISTENER_CONDITIONS: &[&str] =
    &["Accepted", "Programmed", "Conflicted", "ResolvedRefs"];

/// Extract normalized `(current, desired)` condition slices for Gateway status
/// diffing. Filters both Gateway-level and per-Listener conditions to types
/// owned by minkgw, matches listeners by name, and sorts each condition list by
/// `type` so foreign conditions or SSA list reordering never cause spurious
/// status patches.
fn owned_gateway_condition_diff_lists(
    current_status: Option<&crate::gateway_types::GatewayStatus>,
    desired_gateway_conditions: &[Condition],
    desired_listeners: &[status::DesiredListenerStatus],
) -> (Vec<Condition>, Vec<Condition>) {
    let mut desired =
        status::filter_and_sort_conditions(desired_gateway_conditions, OWNED_GATEWAY_CONDITIONS);
    let mut current = current_status
        .map(|s| status::filter_and_sort_conditions(&s.conditions, OWNED_GATEWAY_CONDITIONS))
        .unwrap_or_default();

    for (listener_name, desired_conds, _) in desired_listeners {
        desired.extend(status::filter_and_sort_conditions(
            desired_conds,
            OWNED_LISTENER_CONDITIONS,
        ));
        if let Some(cur_listener) =
            current_status.and_then(|s| s.listeners.iter().find(|l| l.name == *listener_name))
        {
            current.extend(status::filter_and_sort_conditions(
                &cur_listener.conditions,
                OWNED_LISTENER_CONDITIONS,
            ));
        }
    }

    (current, desired)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::ConfigStore;
    use crate::store::GatewayClassState;

    /// A delete under a finalizer (foreground cascading delete) shows up as an
    /// update carrying `deletionTimestamp`, and the Gateway leaves the store
    /// then. Its routes and ListenerSets must be told at that moment: when the
    /// object finally disappears the eviction hook finds nothing left to
    /// remove and publishes nothing.
    #[tokio::test]
    async fn reconcile_gateway_being_deleted_tells_its_dependents() {
        let store = Arc::new(ConfigStore::new());
        let key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        store.gateways.insert(
            key.clone(),
            GatewayState {
                name: "gw".into(),
                namespace: "infra".into(),
                generation: 1,
                ..Default::default()
            },
        );
        store
            .provisioned_gateways
            .insert(key.clone(), "uid-1".into());
        store
            .gateway_dataplane_service
            .insert(key.clone(), ("infra".into(), "minkgw-gw".into()));

        let mut events = store.events.subscribe();
        let gw: Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": "gw", "namespace": "infra", "generation": 1,
                "deletionTimestamp": "2026-01-01T00:00:00Z",
                "finalizers": ["foregroundDeletion"]
            },
            "spec": {"gatewayClassName": "minkgw", "listeners": []}
        }))
        .unwrap();
        // The deletion path makes no API call; any request is a test failure.
        let client = kube::Client::new(
            tower::service_fn(|req: http::Request<kube::client::Body>| async move {
                Err::<http::Response<kube::client::Body>, _>(std::io::Error::other(format!(
                    "unexpected API call: {} {}",
                    req.method(),
                    req.uri()
                )))
            }),
            "infra",
        );
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client,
        });

        let action = reconcile_gateway_with_template(
            Arc::new(gw),
            ctx,
            &super::super::provisioner::DataplaneTemplate::from_env(),
        )
        .await
        .unwrap();

        assert_eq!(action, Action::await_change());
        assert!(!store.gateways.contains_key(&key));
        assert!(!store.provisioned_gateways.contains_key(&key));
        assert!(!store.gateway_dataplane_service.contains_key(&key));
        let published: Vec<Event> = std::iter::from_fn(|| events.try_recv().ok())
            .map(|(_, e)| e)
            .collect();
        assert_eq!(published, vec![Event::Gateway(key.clone())]);

        // The object's eventual removal has nothing more to say.
        assert!(!store.evict_gateway(&key));
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn gateway_accepted_condition_matrix() {
        // gateway-invalid-listeners-unsupported-protocol: none accepted → False/ListenersNotValid
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &[], 1, 0);
        assert!(!ok);
        assert_eq!(reason, "ListenersNotValid");
        // one of two accepted → True but reason ListenersNotValid
        let (ok, reason, msg) = gateway_accepted_condition(true, "", None, &[], 2, 1);
        assert!(ok);
        assert_eq!(reason, "ListenersNotValid");
        assert!(msg.contains("1 of 2"));
        // all accepted → Accepted
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &[], 2, 2);
        assert!(ok);
        assert_eq!(reason, "Accepted");
        // gateway-invalid-parameters-ref: unknown parametersRef → False/InvalidParameters
        let pr = crate::gateway_types::LocalParametersReference {
            group: "invalid.io".into(),
            kind: "InvalidParameters".into(),
            name: "invalid".into(),
        };
        let (ok, reason, msg) = gateway_accepted_condition(true, "", Some(&pr), &[], 1, 1);
        assert!(!ok);
        assert_eq!(reason, "InvalidParameters");
        assert!(msg.contains("invalid.io/InvalidParameters"));
        // GatewayClass rejection wins over everything
        let (ok, reason, _) = gateway_accepted_condition(false, "no class", Some(&pr), &[], 1, 1);
        assert!(!ok);
        assert_eq!(reason, "InvalidGatewayClass");

        use crate::gateway_types::GatewayAddress;
        // gateway-optional-address-value: IPAddress with no value → assigned, Accepted
        let empty = [GatewayAddress {
            type_: Some("IPAddress".into()),
            value: String::new(),
        }];
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &empty, 1, 1);
        assert!(ok);
        assert_eq!(reason, "Accepted");
        // type omitted defaults to IPAddress
        let untyped = [GatewayAddress {
            type_: None,
            value: String::new(),
        }];
        assert!(gateway_accepted_condition(true, "", None, &untyped, 1, 1).0);
        // gateway-static-addresses: a made-up type → False/UnsupportedAddress
        let weird = [GatewayAddress {
            type_: Some("test/fake-invalid-type".into()),
            value: "x".into(),
        }];
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &weird, 1, 1);
        assert!(!ok);
        assert_eq!(reason, "UnsupportedAddress");
        // static IPAddress and Hostname values are accepted (usability is checked during provisioning)
        let fixed = [GatewayAddress {
            type_: Some("IPAddress".into()),
            value: "203.0.113.9".into(),
        }];
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &fixed, 1, 1);
        assert!(ok);
        assert_eq!(reason, "Accepted");
        let fixed_host = [GatewayAddress {
            type_: Some("Hostname".into()),
            value: "gw.example.com".into(),
        }];
        let (ok, reason, _) = gateway_accepted_condition(true, "", None, &fixed_host, 1, 1);
        assert!(ok);
        assert_eq!(reason, "Accepted");
    }

    #[test]
    fn gateway_programmed_condition_matrix() {
        let (ok, reason, _) = gateway_programmed_condition(true, true, None);
        assert!(ok);
        assert_eq!(reason, "Programmed");

        let (ok, reason, _) = gateway_programmed_condition(true, false, None);
        assert!(!ok);
        assert_eq!(reason, "AddressNotAssigned");

        for has_address in [true, false] {
            let (ok, reason, _) = gateway_programmed_condition(false, has_address, None);
            assert!(!ok);
            assert_eq!(reason, "Pending");
        }

        // AddressNotUsable takes precedence even when dataplane already acked.
        let (ok, reason, msg) = gateway_programmed_condition(
            true,
            false,
            Some(("AddressNotUsable", "198.51.100.1 not in ServiceCIDR")),
        );
        assert!(!ok);
        assert_eq!(reason, "AddressNotUsable");
        assert!(msg.contains("198.51.100.1"));

        // Service ownership collision in dynamic mode surfaces NoResources.
        let (ok, reason, msg) = gateway_programmed_condition(
            true,
            false,
            Some((
                "NoResources",
                "Service infra/minkgw-gw is not owned by Gateway infra/gw",
            )),
        );
        assert!(!ok);
        assert_eq!(reason, "NoResources");
        assert!(msg.contains("not owned"));
    }
    use std::sync::atomic::Ordering;

    /// Valid self-signed test certificate PEM for gateway reconciler tests.
    pub(crate) const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUO6iOI0P6T4JEa3FQbF3xvHBRaaswDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjAzMTgxNDUwMTlaFw0yNzAzMTgxNDUw
MTlaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC1ZLq3y+22Bhwkm9oK8LnsWVeGrKpoxILfB569DkJ7FITvTsRn18WZZh4P
Egl5crq/o87aYfM2Qx9Ow+iMt+HxOw9j/mpya7cLh2m8zXspv28xKYHbWEDYjjah
Jb1V4ucumfA6hEv+h99k+WzKnrgTg2m1rLv/gtOKu9VbR2Tjv5VA0yA8XLgdHpxr
tR26h14ezPa/9v4YczcD9sgtZCNFwZqYBY7prBR/GrtPBXxKpYq3Meo+vzxGqGlA
h6VxAIoY9BKZM1vdHCHjNnwU0kj3Lztquo88DTLHQyBmfGWrzQrs1vPzuAvD+Arf
XLCeld9H9UYUNYdWT3WfMyZJ07O1AgMBAAGjUzBRMB0GA1UdDgQWBBSPQb95r2Ly
25Qgqmb9qE3KZEODWjAfBgNVHSMEGDAWgBSPQb95r2Ly25Qgqmb9qE3KZEODWjAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB8l2bP9UMApJdLrF1B
HXfrM941pdxYjtmNI/oJrQzT00umgOckh+oJC7cncJPYg0jdPg56MLI9MrcBcBaq
AsCstyeQ1rL6EuE/hQGqCR/PQl25ZX/rIRFnTGA30/q0zFeGBGOddTlFvK+uD5O3
EYsgsl7mnTSGpqEW83+tgklXbtwxnf+jOMbahymNvdMV7t1CHgkbx4nRRkEEkzms
fEN9hrnfkBWqXxcQsGe4v+TkTBA7Z28/DU+Op8+HJXJMKgbgKIVHFJhs4gxX2KyG
b7EKBEd98V2A0gT9iRJtX3yROCne72040GT/L58tqmK9AoFEdO63cyNQW7Q+SPX3
HkQ2
-----END CERTIFICATE-----
";

    /// Valid test private key PEM for gateway reconciler tests.
    pub(crate) const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC1ZLq3y+22Bhwk
m9oK8LnsWVeGrKpoxILfB569DkJ7FITvTsRn18WZZh4PEgl5crq/o87aYfM2Qx9O
w+iMt+HxOw9j/mpya7cLh2m8zXspv28xKYHbWEDYjjahJb1V4ucumfA6hEv+h99k
+WzKnrgTg2m1rLv/gtOKu9VbR2Tjv5VA0yA8XLgdHpxrtR26h14ezPa/9v4YczcD
9sgtZCNFwZqYBY7prBR/GrtPBXxKpYq3Meo+vzxGqGlAh6VxAIoY9BKZM1vdHCHj
NnwU0kj3Lztquo88DTLHQyBmfGWrzQrs1vPzuAvD+ArfXLCeld9H9UYUNYdWT3Wf
MyZJ07O1AgMBAAECggEAAopkLaWRGfKPairCG1Me6PoVjDPLFiHW1q7aXdzH5zpR
5CWe6m0OyYqZynNWIbnJAotnQdSuSUjpY0Dw1BEu5TlruPH+1DlvohGdMWz0zGHk
S0BA8Ljm5idllQbz1jLAkCuHm2AHKwBKi4awQx6ctTn8a3/O2qNkipAU7ez+szUo
37rLbUKFMZzLAx6m032E/NvO35M8h7/mNxGuM5H1HlQVEoh2+2UxkWFyQA8cdZJW
iaK4HSjaXF07cL6L5QATmgjablwh1H+aX8/PCm9IQZdlb6LK/4JmGfx64GwVSPgV
rvbfiTO09lAsSuHR3Gd4OTvk3/f+oEGbY4aUe4M0BQKBgQDaP21QBmSMcaiYssp/
74a1GLlEFKnPslW9W9UaoqBF4TBlc6fJFd6yUOpuEc4iH2f+hNM06sAGV+ffTTiG
KfCGnxwGtkjMtHe/EaljBmDL1nZ0Bkxe9Lxeo/yg1PLs4owzqs+kxB154KvTkYRV
rm+7LNMQmV8J8rCdZzhzcx//6wKBgQDUxUyxy80lHeM3v3M9Ov8batCcGTtAevAT
cCDRBL/4mBTV5IbuTl2VFVZ2C4XbIdCFIVyfgbgzcCVgMuaWMBMQznnG46WEj/dH
UguUaYBHxHQwP2z45aSBEmemIktpIMyWg+uvnKJ1vUEYGmvPYKd5es/7DTfI80mn
C6TL9s/S3wKBgQCsL2hVv4VqjG1gc4Zx4w7bJ7Na9BZ5J5Cfgakih3V9TEm7cMDK
U/fLpS0fQ+rmXvLUCgT79c0j9AyazziuGL6L51HcNco/vo3O7+c8mhaaGwx/Q0zT
ibBn1mcEmJ1DqQTF6phBvPwoYMoPc/n9A09hU979dJNXrOIMfRg7dXOkmwKBgQDA
9PTqwPKYWJR5OCygOOKl0KbDCbbMcTFLz4JTTEV0gydSGt+rOnJwA1vXzfdklTPv
qCPBm/ia3Xdn2IF5bru7oCScFFNE9vLAQU2zGEJ301ezcbG3vzsCutg4uB0/h7lC
Pvz808YZlLp1y3A+L19yMchv2rreiJQg49ReDMTIbQKBgAVFIvfRHcJGFUBFgib5
stultj5NYwHr8G7RaufGxIjSFBBMCcM1q065B0rIJUAj6rva964eBw4TttbirWcw
pIUuKXreNfPmDYPLcXSYucPu5RcSjRaZkwzic97AN+hP2ouXLtwJAQWyT9qqOJVa
mlMFuOUI1YNH4Hyldg8G3cWE
-----END PRIVATE KEY-----
";

    // --- detect_listener_conflicts tests ---

    #[test]
    fn test_conflict_same_port_same_hostname() {
        let listeners = vec![
            (
                "l1".to_string(),
                80,
                "HTTP".to_string(),
                Some("example.com".to_string()),
            ),
            (
                "l2".to_string(),
                80,
                "HTTP".to_string(),
                Some("example.com".to_string()),
            ),
        ];
        let conflicts = detect_listener_conflicts(&listeners);
        assert!(*conflicts.get("l1").unwrap_or(&false));
        assert!(*conflicts.get("l2").unwrap_or(&false));
    }

    #[test]
    fn test_no_conflict_different_ports() {
        let listeners = vec![
            (
                "l1".to_string(),
                80,
                "HTTP".to_string(),
                Some("example.com".to_string()),
            ),
            (
                "l2".to_string(),
                443,
                "HTTPS".to_string(),
                Some("example.com".to_string()),
            ),
        ];
        let conflicts = detect_listener_conflicts(&listeners);
        assert!(conflicts.is_empty());
    }

    /// Gateway API: listeners with different hostnames on a port are distinct.
    #[test]
    fn test_no_conflict_between_hostnames_of_different_specificity() {
        let listener = |name: &str, hostname: Option<&str>| {
            (
                name.to_string(),
                80,
                "HTTP".to_string(),
                hostname.map(str::to_string),
            )
        };
        let distinct = [
            listener("any", None),
            listener("wildcard", Some("*.example.com")),
            listener("narrow-wildcard", Some("*.foo.example.com")),
            listener("exact", Some("a.foo.example.com")),
        ];
        assert!(detect_listener_conflicts(&distinct).is_empty());

        // No hostname and an empty one are the same.
        let conflicts = detect_listener_conflicts(&[
            listener("any", None),
            listener("empty", Some("")),
            listener("exact", Some("a.foo.example.com")),
        ]);
        assert_eq!(conflicts.len(), 2);
        assert!(conflicts["any"] && conflicts["empty"]);
    }

    #[test]
    fn test_no_conflict_different_protocols_same_port() {
        // Different protocols on same port should not conflict
        let listeners = vec![
            (
                "l1".to_string(),
                80,
                "HTTP".to_string(),
                Some("example.com".to_string()),
            ),
            (
                "l2".to_string(),
                80,
                "TCP".to_string(),
                Some("example.com".to_string()),
            ),
        ];
        let conflicts = detect_listener_conflicts(&listeners);
        assert!(conflicts.is_empty());
    }

    // --- evaluate_gateway tests ---

    fn make_store_with_class() -> Arc<ConfigStore> {
        let store = Arc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "my-class".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );
        store
    }

    fn make_listener_spec(
        name: &str,
        port: u16,
        protocol: &str,
        hostname: Option<&str>,
    ) -> crate::gateway_types::Listener {
        crate::gateway_types::Listener {
            name: name.to_string(),
            port,
            protocol: protocol.to_string(),
            hostname: hostname.map(|s| s.to_string()),
            tls: None,
            allowed_routes: None,
            filters: None,
        }
    }

    #[test]
    fn test_gateway_accepted_with_valid_class() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, gc_accepted) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(gc_accepted);
        assert_eq!(state.listeners.len(), 1);
        assert!(state.listeners[0].accepted);

        // Check per-listener conditions
        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "True");
    }

    #[test]
    fn test_gateway_rejected_with_invalid_class() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, gc_accepted) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "nonexistent-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(!gc_accepted);
        assert!(!state.listeners[0].accepted);

        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "False");
        assert_eq!(accepted_cond.reason, "InvalidGatewayClass");
    }

    #[test]
    fn test_listener_not_programmed_when_no_compiled_config() {
        let store = make_store_with_class();
        // compiled_version is 0 (default) -- not yet programmed
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(state.listeners[0].accepted);

        let (_, conds, _) = &conditions[0];
        let prog_cond = conds.iter().find(|c| c.type_ == "Programmed").unwrap();
        assert_eq!(prog_cond.status, "False");
        assert_eq!(prog_cond.reason, "Pending");
    }

    #[test]
    fn test_listener_not_programmed_until_a_data_plane_applies_it() {
        let store = make_store_with_class();
        // Compiled, but no data plane has reported applying this content yet.
        store.compiled_version.store(1, Ordering::Release);
        store.compiled_fingerprint.store(0xf00d, Ordering::Release);
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(state.listeners[0].accepted);
        let (_, conds, _) = &conditions[0];
        let prog_cond = conds.iter().find(|c| c.type_ == "Programmed").unwrap();
        assert_eq!(prog_cond.status, "False");
        assert_eq!(prog_cond.reason, "Pending");

        // A data plane running *other* content does not count.
        store.data_plane_applied.insert(
            "node-1".to_string(),
            crate::store::AppliedState {
                gateway: NamespacedName {
                    namespace: "default".to_string(),
                    name: "my-gw".to_string(),
                },
                fingerprint: 0xbad,

                enforce_digest: String::new(),
                audit_digest: String::new(),
            },
        );
        let (_, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        let (_, conds, _) = &conditions[0];
        assert_eq!(
            conds
                .iter()
                .find(|c| c.type_ == "Programmed")
                .unwrap()
                .status,
            "False"
        );
    }

    #[test]
    fn test_listener_port_bound_and_programmed() {
        let store = make_store_with_class();
        store.compiled_version.store(5, Ordering::Release);
        store.compiled_fingerprint.store(0xf00d, Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "my-gw".to_string(),
            },
            0xf00d,
        );
        store.data_plane_applied.insert(
            "node-1".to_string(),
            crate::store::AppliedState {
                gateway: NamespacedName {
                    namespace: "default".to_string(),
                    name: "my-gw".to_string(),
                },
                fingerprint: 0xf00d,

                enforce_digest: String::new(),
                audit_digest: String::new(),
            },
        );
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(state.listeners[0].accepted);

        let (_, conds, _) = &conditions[0];
        let prog_cond = conds.iter().find(|c| c.type_ == "Programmed").unwrap();
        assert_eq!(prog_cond.status, "True");
        assert_eq!(prog_cond.reason, "Programmed");
    }

    #[test]
    fn test_allowed_routes_defaults_to_same_namespace() {
        let store = make_store_with_class();

        // Listener with no allowedRoutes set
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, _, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert_eq!(state.listeners[0].allowed_routes.namespaces_from, "Same");
    }

    #[test]
    fn test_conflicting_listeners_detected() {
        let store = make_store_with_class();
        let listeners = vec![
            make_listener_spec("l1", 80, "HTTP", Some("example.com")),
            make_listener_spec("l2", 80, "HTTP", Some("example.com")),
        ];

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(state.listeners[0].conflicted);
        assert!(state.listeners[1].conflicted);

        // Check Conflicted condition
        let (_, conds_l1, _) = &conditions[0];
        let conflict_cond = conds_l1.iter().find(|c| c.type_ == "Conflicted").unwrap();
        assert_eq!(conflict_cond.status, "True");
        assert_eq!(conflict_cond.reason, "HostnameConflict");
    }

    /// A listener whose `ExternalAuth` filter is rejected keeps its hostname
    /// from a less specific listener of the port, which has no such filter.
    #[test]
    fn a_rejected_auth_listener_is_not_bypassed_through_a_wildcard_listener() {
        use crate::reconcilers::http_route::bind_to_parents;
        use minkgw_dataplane_core::config_receiver::build_listener_buckets_from_proto_with_listeners;
        use minkgw_dataplane_core::router::select_listener_bucket;

        for (protocol, filter_accepted) in [("GRPC", true), ("HTTP", false)] {
            for wildcard in [Some("*.example.com"), None] {
                let store = make_store_with_class();
                store.service_port_map.insert(
                    crate::store::ServiceKey {
                        namespace: "default".into(),
                        name: "auth".into(),
                        port: 9000,
                    },
                    9000,
                );
                let mut admin = make_listener_spec("admin", 80, "HTTP", Some("admin.example.com"));
                admin.filters = serde_json::from_value(serde_json::json!({
                    "requests": [{
                        "type": "ExternalAuth",
                        "externalAuth": {
                            "protocol": protocol,
                            "backendRef": {"name": "auth", "port": 9000}
                        }
                    }]
                }))
                .unwrap();
                let listeners = [admin, make_listener_spec("shared", 80, "HTTP", wildcard)];
                let (state, conditions, _) = evaluate_gateway(
                    "gw",
                    "default",
                    1,
                    "my-class",
                    &listeners,
                    &GatewayTlsState::default(),
                    None,
                    None,
                    &store,
                );
                assert_eq!(state.listeners[0].accepted, filter_accepted);
                assert!(state.listeners[1].accepted);
                for (name, conditions, _) in &conditions {
                    let conflicted = conditions.iter().find(|c| c.type_ == "Conflicted");
                    assert_eq!(conflicted.unwrap().status, "False", "{name}");
                }
                store.gateways.insert(
                    NamespacedName {
                        namespace: "default".into(),
                        name: "gw".into(),
                    },
                    state,
                );

                let route = |host: &str, backend: &str| crate::store::HTTPRouteState {
                    namespace: "default".into(),
                    hostnames: vec![host.into()],
                    parent_refs: bind_to_parents(
                        RouteKind::Http,
                        &[serde_json::from_value(serde_json::json!({"name": "gw"})).unwrap()],
                        "default",
                        None,
                        &[host.to_string()],
                        &store,
                    ),
                    rules: vec![crate::store::HTTPRouteRuleState {
                        matches: vec![crate::store::HTTPRouteMatchState {
                            path: Some(("/".into(), "Prefix".into())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![crate::store::BackendRefState {
                            namespace: "default".into(),
                            name: backend.into(),
                            port: 80,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: None,
                };
                for name in ["admin", "open"] {
                    store.http_routes.insert(
                        NamespacedName {
                            namespace: "default".into(),
                            name: name.into(),
                        },
                        route(&format!("{name}.example.com"), name),
                    );
                }

                let config = crate::compiler::compile_config(&store);
                let (by_port, _) = build_listener_buckets_from_proto_with_listeners(
                    &config.routes,
                    &config.listeners,
                );
                let served = |host: &str| {
                    let bucket = select_listener_bucket(host, &by_port[&80]).unwrap();
                    let route =
                        bucket.match_request(host, "/", "GET", &http::HeaderMap::new(), None);
                    (
                        bucket.external_auth_filters.len(),
                        route.map(|r| r.service_name.to_string()),
                    )
                };
                let case = format!("{protocol} next to {wildcard:?}");
                let (filters, backend) = served("admin.example.com");
                assert_eq!(filters, 1, "{case}: served without the auth filter");
                assert_eq!(backend.is_some(), filter_accepted, "{case}");
                // The other hostnames of the port are served as before.
                assert_eq!(
                    served("open.example.com"),
                    (0, Some("open".into())),
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn test_non_conflicting_listeners() {
        let store = make_store_with_class();
        let listeners = vec![
            make_listener_spec("l1", 80, "HTTP", Some("foo.example.com")),
            make_listener_spec("l2", 80, "HTTP", Some("bar.other.com")),
        ];

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(!state.listeners[0].conflicted);
        assert!(!state.listeners[1].conflicted);

        let (_, conds_l1, _) = &conditions[0];
        let conflict_cond = conds_l1.iter().find(|c| c.type_ == "Conflicted").unwrap();
        assert_eq!(conflict_cond.status, "False");
    }

    #[test]
    fn test_gateway_inserts_into_store() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("http", 80, "HTTP", None)];

        let (state, _, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(key.clone(), state);
        store.notify_change();

        assert!(store.gateways.contains_key(&key));
        let entry = store.gateways.get(&key).unwrap();
        assert_eq!(entry.listeners.len(), 1);
        assert_eq!(entry.generation, 1);
    }

    #[test]
    fn test_unsupported_protocol_rejected() {
        let store = make_store_with_class();
        let listeners = vec![make_listener_spec("weird", 80, "SCTP", None)];

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &listeners,
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(!state.listeners[0].accepted);
        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.reason, "UnsupportedProtocol");
    }

    #[test]
    fn test_tls_terminate_listener_accepted() {
        // TLS Terminate mode should be accepted (not rejected as UnsupportedValue).
        let store = make_store_with_class();
        let mut listener = make_listener_spec("tls-terminate", 8443, "TLS", Some("example.com"));
        listener.tls = Some(crate::gateway_types::GatewayTLSConfig {
            mode: Some("Terminate".to_string()),
            certificate_refs: vec![crate::gateway_types::SecretObjectReference {
                group: None,
                kind: None,
                name: "tls-secret".to_string(),
                namespace: None,
            }],
        });

        // Add the secret to the store so ResolvedRefs passes
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-secret".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &[listener],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(
            state.listeners[0].accepted,
            "TLS Terminate listener should be accepted"
        );
        assert_eq!(
            state.listeners[0].tls_mode,
            Some("Terminate".to_string()),
            "tls_mode should be set to Terminate"
        );
        assert_eq!(
            state.listeners[0].tls_cert_refs,
            vec![("default".to_string(), "tls-secret".to_string())],
            "cert refs should be populated"
        );

        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "True");
    }

    #[test]
    fn test_tls_passthrough_listener_accepted() {
        // TLS Passthrough mode should still be accepted.
        let store = make_store_with_class();
        let mut listener = make_listener_spec("tls-passthrough", 443, "TLS", Some("*.example.com"));
        listener.tls = Some(crate::gateway_types::GatewayTLSConfig {
            mode: Some("Passthrough".to_string()),
            certificate_refs: vec![],
        });

        let (state, conditions, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &[listener],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(
            state.listeners[0].accepted,
            "TLS Passthrough listener should be accepted"
        );
        assert_eq!(
            state.listeners[0].tls_mode,
            Some("Passthrough".to_string()),
            "tls_mode should be set to Passthrough"
        );

        let (_, conds, _) = &conditions[0];
        let accepted_cond = conds.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted_cond.status, "True");
    }

    #[test]
    fn test_tls_default_mode_is_terminate() {
        // When no TLS mode is specified, Gateway API default is Terminate.
        let store = make_store_with_class();
        let mut listener = make_listener_spec("tls-default", 8443, "TLS", Some("example.com"));
        listener.tls = Some(crate::gateway_types::GatewayTLSConfig {
            mode: None, // Default
            certificate_refs: vec![crate::gateway_types::SecretObjectReference {
                group: None,
                kind: None,
                name: "tls-secret".to_string(),
                namespace: None,
            }],
        });

        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-secret".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );

        let (state, _, _) = evaluate_gateway(
            "my-gw",
            "default",
            1,
            "my-class",
            &[listener],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );

        assert!(state.listeners[0].accepted);
        assert_eq!(
            state.listeners[0].tls_mode,
            Some("Terminate".to_string()),
            "Default TLS mode should be Terminate"
        );
    }

    // --- Issue 2: attachedRoutes count per-listener ---

    #[allow(unused_imports)]
    use crate::store::{HTTPRouteState, ParentKind, ParentRefState};

    fn count_attached_routes_for_listener(
        store: &ConfigStore,
        gateway_key: &NamespacedName,
        listener: &crate::store::ListenerState,
    ) -> i64 {
        count_attached_http_and_grpc_routes(
            store,
            crate::store::ParentKind::Gateway,
            gateway_key,
            listener,
        )
    }

    #[test]
    fn test_attached_routes_hostname_intersection() {
        // Mirrors the HostnameIntersection conformance test:
        // Gateway with 3 listeners, 5 routes. Expected counts: 2, 1, 1
        let store = Arc::new(ConfigStore::new());

        let gw_key = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        let listener1 = crate::store::ListenerState {
            name: "listener-1".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            hostname: Some("very.specific.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        };
        let listener2 = crate::store::ListenerState {
            name: "listener-2".to_string(),
            hostname: Some("*.wildcard.io".to_string()),
            ..listener1.clone()
        };
        let listener3 = crate::store::ListenerState {
            name: "listener-3".to_string(),
            hostname: Some("*.anotherwildcard.io".to_string()),
            ..listener1.clone()
        };
        store.gateways.insert(
            gw_key.clone(),
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener1.clone(), listener2.clone(), listener3.clone()],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        let parent = ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "infra".to_string(),
            gateway_name: "gw".to_string(),
            section_name: None, // no sectionName — must match per-listener
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        // Route 1: hostnames include "very.specific.com" -> matches listener-1
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "route-specific".to_string(),
            },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec![
                    "non.matching.com".to_string(),
                    "very.specific.com".to_string(),
                ],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: hostnames include "foo.wildcard.io" -> matches listener-2
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "route-wildcard".to_string(),
            },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["foo.wildcard.io".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 3: hostnames include "*.specific.com" -> matches listener-1 (wildcard match)
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "route-wildcard-specific".to_string(),
            },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["*.specific.com".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 4: hostnames include "*.anotherwildcard.io" -> matches listener-3
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "route-another".to_string(),
            },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["*.anotherwildcard.io".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 5: hostnames don't intersect with any listener -> NOT accepted
        let rejected_parent = ParentRefState {
            accepted: false,
            reject_reason: Some("NoMatchingListenerHostname".to_string()),
            ..parent.clone()
        };
        store.http_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "route-no-match".to_string(),
            },
            HTTPRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["specific.but.wrong.com".to_string()],
                parent_refs: vec![rejected_parent],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // listener-1 (very.specific.com): route-specific + route-wildcard-specific = 2
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener1),
            2,
            "listener-1 should have 2 attached routes"
        );
        // listener-2 (*.wildcard.io): route-wildcard = 1
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener2),
            1,
            "listener-2 should have 1 attached route"
        );
        // listener-3 (*.anotherwildcard.io): route-another = 1
        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener3),
            1,
            "listener-3 should have 1 attached route"
        );
    }

    #[test]
    fn test_attached_routes_rejected_route_not_counted() {
        // Conformance: InvalidCrossNamespaceParentRef
        // Route is rejected (accepted=false) -> should NOT be counted
        let store = Arc::new(ConfigStore::new());

        let gw_key = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        let listener = crate::store::ListenerState {
            name: "http".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            hostname: None,
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        };
        store.gateways.insert(
            gw_key.clone(),
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener.clone()],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Rejected route (cross-namespace, not allowed)
        store.http_routes.insert(
            NamespacedName {
                namespace: "other-ns".to_string(),
                name: "rejected-route".to_string(),
            },
            HTTPRouteState {
                namespace: "other-ns".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: false,
                    resolved_refs: true,
                    reject_reason: Some("NotAllowedByListeners".to_string()),
                }],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        assert_eq!(
            count_attached_routes_for_listener(&store, &gw_key, &listener),
            0,
            "rejected route should not be counted in attachedRoutes"
        );
    }

    #[test]
    fn test_tls_attached_routes_mixed_termination_per_listener() {
        // Conformance: TLSRouteMixedTerminationSameNamespace
        // Two TLS listeners on same port with different hostnames.
        // Two TLS routes, each binding to one listener by hostname.
        // Each listener should report AttachedRoutes=1, not 2.
        let store = Arc::new(ConfigStore::new());

        let gw_key = NamespacedName {
            namespace: "infra".to_string(),
            name: "mixed-gw".to_string(),
        };

        let listener_terminate = crate::store::ListenerState {
            name: "tls-terminate".to_string(),
            port: 8883,
            protocol: "TLS".to_string(),
            hostname: Some("tls.example.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Terminate".to_string()),
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        };

        let listener_passthrough = crate::store::ListenerState {
            name: "tls-passthrough".to_string(),
            port: 8883,
            protocol: "TLS".to_string(),
            hostname: Some("abc.example.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Passthrough".to_string()),
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        };

        store.gateways.insert(
            gw_key.clone(),
            GatewayState {
                name: "mixed-gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener_terminate.clone(), listener_passthrough.clone()],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Route for Terminate listener: hostname tls.example.com
        store.tls_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "terminate-route".to_string(),
            },
            crate::store::TLSRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["tls.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "mixed-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Route for Passthrough listener: hostname abc.example.com
        store.tls_routes.insert(
            NamespacedName {
                namespace: "infra".to_string(),
                name: "passthrough-route".to_string(),
            },
            crate::store::TLSRouteState {
                namespace: "infra".to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "mixed-gw".to_string(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Terminate listener should have 1 attached route (tls.example.com only)
        assert_eq!(
            count_attached_tls_routes(&store, ParentKind::Gateway, &gw_key, &listener_terminate),
            1,
            "Terminate listener (tls.example.com) should have 1 attached route"
        );

        // Passthrough listener should have 1 attached route (abc.example.com only)
        assert_eq!(
            count_attached_tls_routes(&store, ParentKind::Gateway, &gw_key, &listener_passthrough),
            1,
            "Passthrough listener (abc.example.com) should have 1 attached route"
        );
    }

    #[test]
    fn test_count_attached_tls_routes_enforces_section_name_port_and_namespace_selector() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
            LabelSelector, LabelSelectorRequirement,
        };
        use std::collections::BTreeMap;

        let store = Arc::new(ConfigStore::new());
        let gw_key = NamespacedName {
            namespace: "gw-ns".to_string(),
            name: "selector-gw".to_string(),
        };

        let mut listener = crate::store::ListenerState {
            name: "tls-blue".to_string(),
            port: 8443,
            protocol: "TLS".to_string(),
            hostname: Some("*.example.com".to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "Selector".to_string(),
                namespace_selector: Some(LabelSelector {
                    match_labels: None,
                    match_expressions: Some(vec![LabelSelectorRequirement {
                        key: "team".to_string(),
                        operator: "In".to_string(),
                        values: Some(vec!["blue".to_string()]),
                    }]),
                }),
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: Some("Passthrough".to_string()),
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        };

        store.namespace_labels.insert(
            "ns-blue".to_string(),
            BTreeMap::from([("team".to_string(), "blue".to_string())]),
        );
        store.namespace_labels.insert(
            "ns-red".to_string(),
            BTreeMap::from([("team".to_string(), "red".to_string())]),
        );

        // Matching sectionName + matching port (8443) + matching namespace -> COUNTED
        store.tls_routes.insert(
            NamespacedName {
                namespace: "ns-blue".to_string(),
                name: "ok-route".to_string(),
            },
            crate::store::TLSRouteState {
                namespace: "ns-blue".to_string(),
                hostnames: vec!["ok.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "gw-ns".to_string(),
                    gateway_name: "selector-gw".to_string(),
                    section_name: Some("tls-blue".to_string()),
                    port: Some(8443),
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Matching sectionName, mismatched port (9443) -> NOT counted
        store.tls_routes.insert(
            NamespacedName {
                namespace: "ns-blue".to_string(),
                name: "wrong-port-route".to_string(),
            },
            crate::store::TLSRouteState {
                namespace: "ns-blue".to_string(),
                hostnames: vec!["bad-port.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "gw-ns".to_string(),
                    gateway_name: "selector-gw".to_string(),
                    section_name: Some("tls-blue".to_string()),
                    port: Some(9443),
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        // Matching sectionName + port, disallowed namespace -> NOT counted
        store.tls_routes.insert(
            NamespacedName {
                namespace: "ns-red".to_string(),
                name: "disallowed-ns-route".to_string(),
            },
            crate::store::TLSRouteState {
                namespace: "ns-red".to_string(),
                hostnames: vec!["red.example.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "gw-ns".to_string(),
                    gateway_name: "selector-gw".to_string(),
                    section_name: Some("tls-blue".to_string()),
                    port: Some(8443),
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: "ResolvedRefs".to_string(),
            },
        );

        assert_eq!(
            count_attached_tls_routes(&store, ParentKind::Gateway, &gw_key, &listener),
            1,
            "only route matching sectionName, port, and Selector must count"
        );

        // A ListenerSet with the Gateway's namespace and name is another parent.
        let count_of_set =
            || count_attached_tls_routes(&store, ParentKind::ListenerSet, &gw_key, &listener);
        assert_eq!(count_of_set(), 0);
        let route_key = NamespacedName {
            namespace: "ns-blue".to_string(),
            name: "ok-route".to_string(),
        };
        let mut on_set = store.tls_routes.get(&route_key).unwrap().clone();
        on_set.parent_refs[0].parent_kind = ParentKind::ListenerSet;
        let set_route_key = NamespacedName {
            name: "set-route".to_string(),
            ..route_key
        };
        store.tls_routes.insert(set_route_key, on_set);
        assert_eq!(count_of_set(), 1);
        assert_eq!(
            count_attached_tls_routes(&store, ParentKind::Gateway, &gw_key, &listener),
            1
        );

        // The status of the listener does not matter.
        listener.accepted = false;
        assert_eq!(
            count_attached_tls_routes(&store, ParentKind::Gateway, &gw_key, &listener),
            1,
            "an unaccepted listener must count its accepted routes"
        );
    }

    // --- Gateway spec.tls (mTLS) ---

    fn ca_config_map(store: &ConfigStore, ns: &str, name: &str, pem: &str) {
        store.config_maps.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: name.to_string(),
            },
            crate::store::SecretState::from_config_map(std::collections::HashMap::from([(
                "ca.crt".to_string(),
                pem.to_string(),
            )])),
        );
    }

    fn ca_ref(name: &str) -> crate::gateway_types::ObjectReference {
        crate::gateway_types::ObjectReference {
            group: String::new(),
            kind: "ConfigMap".to_string(),
            name: name.to_string(),
            namespace: None,
        }
    }

    fn validation(
        refs: Vec<&str>,
        mode: Option<&str>,
    ) -> crate::gateway_types::FrontendTLSListenerConfig {
        crate::gateway_types::FrontendTLSListenerConfig {
            validation: Some(crate::gateway_types::FrontendTLSValidation {
                ca_certificate_refs: refs.into_iter().map(ca_ref).collect(),
                mode: mode.map(str::to_string),
            }),
        }
    }

    /// The Gateway of `gateway-with-clientcertificate-validation.yaml`: HTTPS on
    /// 443 (default validation) and 8443 (per-port validation), both serving the
    /// same certificate Secret.
    fn client_validation_listeners(store: &ConfigStore) -> Vec<crate::gateway_types::Listener> {
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-validity-checks-certificate".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );
        let tls = |_: &str| crate::gateway_types::GatewayTLSConfig {
            mode: None,
            certificate_refs: vec![crate::gateway_types::SecretObjectReference {
                group: Some(String::new()),
                kind: Some("Secret".to_string()),
                name: "tls-validity-checks-certificate".to_string(),
                namespace: Some("default".to_string()),
            }],
        };
        let mut https = make_listener_spec("https", 443, "HTTPS", None);
        https.tls = Some(tls("https"));
        let mut per_port = make_listener_spec(
            "https-with-hostname",
            8443,
            "HTTPS",
            Some("second-example.org"),
        );
        per_port.tls = Some(tls("per-port"));
        vec![https, per_port]
    }

    fn cond<'a>(conds: &'a [Condition], type_: &str) -> &'a Condition {
        conds
            .iter()
            .find(|c| c.type_ == type_)
            .unwrap_or_else(|| panic!("no {type_} condition"))
    }

    #[test]
    fn test_frontend_validation_default_and_per_port_resolve_to_their_config_maps() {
        let store = make_store_with_class();
        ca_config_map(
            &store,
            "default",
            "tls-validity-checks-ca-certificate",
            TEST_CERT_PEM,
        );
        ca_config_map(
            &store,
            "default",
            "tls-validity-checks-per-port-ca-certificate",
            TEST_CERT_PEM,
        );
        let listeners = client_validation_listeners(&store);
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["tls-validity-checks-ca-certificate"], None),
                per_port: vec![crate::gateway_types::TLSPortConfig {
                    port: 8443,
                    tls: validation(vec!["tls-validity-checks-per-port-ca-certificate"], None),
                }],
            }),
        };

        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, conditions, _) = evaluate_gateway(
            "client-validation-default",
            "default",
            1,
            "my-class",
            &listeners,
            &gateway_tls,
            None,
            None,
            &store,
        );

        assert!(
            state
                .listeners
                .iter()
                .all(|l| l.accepted && l.resolved_refs),
            "{:?}",
            state.listeners
        );
        for (_, conds, _) in &conditions {
            assert_eq!(cond(conds, "Accepted").status, "True");
            assert_eq!(cond(conds, "ResolvedRefs").status, "True");
        }
        let default_refs = match gateway_tls.frontend_validation_for_port(443) {
            Some(ClientValidationOutcome::Valid(v)) => v,
            other => panic!("port 443 should use the default validation, got {other:?}"),
        };
        assert_eq!(
            default_refs.ca_config_maps[0].name,
            "tls-validity-checks-ca-certificate"
        );
        assert_eq!(
            default_refs.mode,
            crate::store::CLIENT_VALIDATION_ALLOW_VALID_ONLY
        );
        assert!(default_refs.ref_error.is_none());
        let per_port_refs = match gateway_tls.frontend_validation_for_port(8443) {
            Some(ClientValidationOutcome::Valid(v)) => v,
            other => panic!("port 8443 should use the per-port validation, got {other:?}"),
        };
        assert_eq!(
            per_port_refs.ca_config_maps[0].name,
            "tls-validity-checks-per-port-ca-certificate"
        );
        assert!(!gateway_tls.has_insecure_fallback());
        // A port without listeners still resolves to the default (perPort is port-keyed).
        assert!(matches!(
            gateway_tls.frontend_validation_for_port(9443),
            Some(ClientValidationOutcome::Valid(_))
        ));
    }

    #[test]
    fn test_frontend_validation_insecure_fallback_sets_gateway_flag() {
        let store = make_store_with_class();
        ca_config_map(&store, "default", "ca", TEST_CERT_PEM);
        ca_config_map(&store, "default", "per-port-ca", TEST_CERT_PEM);
        let listeners = client_validation_listeners(&store);
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["ca"], Some("AllowInsecureFallback")),
                per_port: vec![crate::gateway_types::TLSPortConfig {
                    port: 8443,
                    tls: validation(vec!["per-port-ca"], Some("AllowInsecureFallback")),
                }],
            }),
        };
        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, _, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &listeners,
            &gateway_tls,
            None,
            None,
            &store,
        );
        assert!(
            state
                .listeners
                .iter()
                .all(|l| l.accepted && l.resolved_refs)
        );
        assert!(gateway_tls.has_insecure_fallback());
        match gateway_tls.frontend_validation_for_port(443) {
            Some(ClientValidationOutcome::Valid(v)) => assert_eq!(v.mode, "AllowInsecureFallback"),
            other => panic!("{other:?}"),
        }

        // Strict everywhere → no flag.
        let strict = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["ca"], Some("AllowValidOnly")),
                per_port: vec![],
            }),
        };
        let (gateway_tls, _) = resolve_gateway_tls(Some(&strict), "default", &store);
        assert!(!gateway_tls.has_insecure_fallback());
    }

    /// `gateway-invalid-default-frontend-client-certificate-validation.yaml`: the
    /// default references a missing ConfigMap and perPort names port 80. Only the
    /// HTTPS listener is affected.
    #[test]
    fn test_frontend_validation_missing_config_map_rejects_only_https_listener() {
        let store = make_store_with_class();
        ca_config_map(
            &store,
            "default",
            "tls-validity-checks-per-port-ca-certificate",
            TEST_CERT_PEM,
        );
        let mut listeners = client_validation_listeners(&store);
        listeners.truncate(1); // keep https:443
        listeners.push(make_listener_spec("http", 80, "HTTP", None));
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["does-not-exist"], None),
                per_port: vec![crate::gateway_types::TLSPortConfig {
                    port: 80,
                    tls: validation(vec!["tls-validity-checks-per-port-ca-certificate"], None),
                }],
            }),
        };

        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, conditions, _) = evaluate_gateway(
            "invalid-default-client-validation-config",
            "default",
            1,
            "my-class",
            &listeners,
            &gateway_tls,
            None,
            None,
            &store,
        );

        let (_, https_conds, _) = &conditions[0];
        let resolved = cond(https_conds, "ResolvedRefs");
        assert_eq!(resolved.status, "False");
        assert_eq!(resolved.reason, "InvalidCACertificateRef");
        assert!(
            resolved.message.contains("does-not-exist"),
            "{}",
            resolved.message
        );
        let accepted = cond(https_conds, "Accepted");
        assert_eq!(accepted.status, "False");
        assert_eq!(accepted.reason, "NoValidCACertificate");
        assert_eq!(cond(https_conds, "Programmed").status, "False");
        assert!(!state.listeners[0].accepted);
        assert!(!state.listeners[0].resolved_refs);

        let (_, http_conds, _) = &conditions[1];
        assert_eq!(cond(http_conds, "Accepted").status, "True");
        assert_eq!(cond(http_conds, "ResolvedRefs").status, "True");
        assert!(state.listeners[1].accepted && state.listeners[1].resolved_refs);
    }

    #[test]
    fn test_frontend_validation_partially_invalid_refs_keep_listener_accepted_but_unresolved() {
        let store = make_store_with_class();
        ca_config_map(&store, "default", "good-ca", TEST_CERT_PEM);
        let listeners = client_validation_listeners(&store);
        let tls = crate::gateway_types::GatewayTLS {
            backend: None,
            frontend: Some(crate::gateway_types::FrontendTLSConfig {
                default: validation(vec!["good-ca", "missing-ca"], None),
                per_port: vec![],
            }),
        };
        let (gateway_tls, _) = resolve_gateway_tls(Some(&tls), "default", &store);
        let (state, conditions, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &listeners,
            &gateway_tls,
            None,
            None,
            &store,
        );
        assert!(
            state.listeners[0].accepted,
            "usable CA remains → listener accepted"
        );
        assert!(!state.listeners[0].resolved_refs);
        let (_, conds, _) = &conditions[0];
        assert_eq!(cond(conds, "Accepted").status, "True");
        assert_eq!(
            cond(conds, "ResolvedRefs").reason,
            "InvalidCACertificateRef"
        );
        match gateway_tls.frontend_validation_for_port(443) {
            Some(ClientValidationOutcome::Valid(v)) => {
                assert_eq!(v.ca_config_maps.len(), 1);
                assert_eq!(v.ca_config_maps[0].name, "good-ca");
                assert!(v.ref_error.is_some());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn test_frontend_validation_rejects_unsupported_kind_and_empty_ca_crt() {
        let store = make_store_with_class();
        let mut secret_kind = validation(vec!["some-secret"], None);
        secret_kind.validation.as_mut().unwrap().ca_certificate_refs[0].kind = "Secret".to_string();
        match resolve_frontend_validation(
            secret_kind.validation.as_ref().unwrap(),
            "default",
            &store,
        ) {
            ClientValidationOutcome::Invalid { reason, .. } => {
                assert_eq!(reason, "InvalidCACertificateKind")
            }
            other => panic!("{other:?}"),
        }

        ca_config_map(&store, "default", "empty", "");
        let empty = validation(vec!["empty"], None);
        match resolve_frontend_validation(empty.validation.as_ref().unwrap(), "default", &store) {
            ClientValidationOutcome::Invalid {
                reason, message, ..
            } => {
                assert_eq!(reason, "InvalidCACertificateRef");
                assert!(message.contains("ca.crt"), "{message}");
            }
            other => panic!("{other:?}"),
        }

        // Cross-namespace without a ReferenceGrant.
        ca_config_map(&store, "other", "ca", TEST_CERT_PEM);
        let mut cross = validation(vec!["ca"], None);
        cross.validation.as_mut().unwrap().ca_certificate_refs[0].namespace =
            Some("other".to_string());
        match resolve_frontend_validation(cross.validation.as_ref().unwrap(), "default", &store) {
            ClientValidationOutcome::Invalid { reason, .. } => {
                assert_eq!(reason, "RefNotPermitted")
            }
            other => panic!("{other:?}"),
        }
        store.reference_grants.insert(
            NamespacedName {
                namespace: "other".to_string(),
                name: "allow".to_string(),
            },
            crate::store::ReferenceGrantState {
                namespace: "other".to_string(),
                from: vec![crate::store::ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "Gateway".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![crate::store::ReferenceGrantTo {
                    group: String::new(),
                    kind: "ConfigMap".to_string(),
                    name: None,
                }],
            },
        );
        assert!(matches!(
            resolve_frontend_validation(cross.validation.as_ref().unwrap(), "default", &store),
            ClientValidationOutcome::Valid(_)
        ));
    }

    /// `gateway-tls-backend-client-certificate.yaml`: the Gateway names a client
    /// certificate Secret; the Gateway reports ResolvedRefs for it.
    #[test]
    fn test_backend_client_certificate_ref_resolution() {
        let store = make_store_with_class();
        let cert_ref = crate::gateway_types::SecretObjectReference {
            group: Some(String::new()),
            kind: Some("Secret".to_string()),
            name: "tls-checks-client-certificate".to_string(),
            namespace: None,
        };
        let tls = crate::gateway_types::GatewayTLS {
            backend: Some(crate::gateway_types::GatewayBackendTLS {
                client_certificate_ref: Some(cert_ref.clone()),
            }),
            frontend: None,
        };

        // Missing Secret.
        let (state, cond) = resolve_gateway_tls(Some(&tls), "default", &store);
        assert!(state.backend_client_cert_ref.is_none());
        let (ok, reason, _) = cond.expect("a backend ref always yields a ResolvedRefs condition");
        assert!(!ok);
        assert_eq!(reason, "InvalidClientCertificateRef");

        // Present and well-formed.
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-checks-client-certificate".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );
        let (state, cond) = resolve_gateway_tls(Some(&tls), "default", &store);
        assert_eq!(
            state.backend_client_cert_ref,
            Some(NamespacedName {
                namespace: "default".to_string(),
                name: "tls-checks-client-certificate".to_string()
            })
        );
        let (ok, reason, _) = cond.unwrap();
        assert!(ok);
        assert_eq!(reason, "ResolvedRefs");

        // Malformed key data.
        store.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "tls-checks-client-certificate".to_string(),
            },
            crate::store::SecretState::from_secret(
                std::collections::HashMap::from([
                    ("tls.crt".to_string(), TEST_CERT_PEM.to_string()),
                    ("tls.key".to_string(), "not a key".to_string()),
                ]),
                None,
            ),
        );
        let (_, cond) = resolve_gateway_tls(Some(&tls), "default", &store);
        assert_eq!(cond.unwrap().1, "InvalidClientCertificateRef");

        // Cross-namespace needs a ReferenceGrant.
        store.secrets.insert(
            NamespacedName {
                namespace: "certs".to_string(),
                name: "client".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );
        let mut cross = cert_ref;
        cross.name = "client".to_string();
        cross.namespace = Some("certs".to_string());
        assert_eq!(
            resolve_backend_client_cert(&cross, "default", &store)
                .unwrap_err()
                .0,
            "RefNotPermitted"
        );

        // No spec.tls.backend → no Gateway ResolvedRefs condition at all.
        let (_, cond) = resolve_gateway_tls(None, "default", &store);
        assert!(cond.is_none());
    }

    #[test]
    fn test_gateway_tls_state_marks_client_cert_secret_as_referenced() {
        let store = ConfigStore::new();
        assert!(!store.is_secret_referenced("default", "client"));
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gw".to_string(),
            },
            GatewayState {
                tls: GatewayTlsState {
                    backend_client_cert_ref: Some(NamespacedName {
                        namespace: "default".to_string(),
                        name: "client".to_string(),
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert!(store.is_secret_referenced("default", "client"));
        assert!(!store.is_secret_referenced("default", "other"));
    }

    #[test]
    fn foreign_conditions_and_ssa_reordering_do_not_trigger_gateway_status_diff() {
        use crate::gateway_types::{GatewayStatus, ListenerStatus};

        let gw_acc = status::build_condition("Accepted", true, "Accepted", "Gateway accepted", 2);
        let gw_prog = status::build_condition("Programmed", true, "Programmed", "Programmed", 2);
        let foreign_gw = status::build_condition(
            "conformance.gateway.networking.k8s.io/StaleCondition",
            true,
            "ForeignReason",
            "owned by another controller",
            1,
        );

        let l_acc = status::build_condition("Accepted", true, "Accepted", "Listener accepted", 2);
        let l_prog =
            status::build_condition("Programmed", true, "Programmed", "Listener programmed", 2);
        let l_conf = status::build_condition("Conflicted", false, "NoConflicts", "No conflicts", 2);
        let l_refs = status::build_condition("ResolvedRefs", true, "ResolvedRefs", "Resolved", 2);
        let foreign_listener = status::build_condition(
            "conformance.gateway.networking.k8s.io/ListenerForeignCondition",
            false,
            "Foreign",
            "written by external tool",
            1,
        );

        // Current status has foreign conditions on both Gateway and Listener,
        // plus reversed listener and condition order.
        let current_status = GatewayStatus {
            addresses: vec![],
            conditions: vec![gw_prog.clone(), foreign_gw, gw_acc.clone()],
            listeners: vec![
                ListenerStatus {
                    name: "https".to_string(),
                    attached_routes: 1,
                    supported_kinds: vec![],
                    conditions: vec![
                        l_refs.clone(),
                        l_conf.clone(),
                        l_prog.clone(),
                        l_acc.clone(),
                    ],
                },
                ListenerStatus {
                    name: "http".to_string(),
                    attached_routes: 2,
                    supported_kinds: vec![],
                    conditions: vec![
                        foreign_listener,
                        l_prog.clone(),
                        l_acc.clone(),
                        l_refs.clone(),
                        l_conf.clone(),
                    ],
                },
            ],
            attached_listener_sets: Some(0),
        };

        let desired_gw = vec![gw_acc.clone(), gw_prog.clone()];
        let desired_listeners = vec![
            (
                "http".to_string(),
                vec![
                    l_acc.clone(),
                    l_prog.clone(),
                    l_conf.clone(),
                    l_refs.clone(),
                ],
                vec![],
            ),
            (
                "https".to_string(),
                vec![
                    l_acc.clone(),
                    l_prog.clone(),
                    l_conf.clone(),
                    l_refs.clone(),
                ],
                vec![],
            ),
        ];

        let (cur, des) = owned_gateway_condition_diff_lists(
            Some(&current_status),
            &desired_gw,
            &desired_listeners,
        );
        assert!(
            status::conditions_equal(&cur, &des),
            "foreign conditions and SSA reordering must not trigger a Gateway status patch"
        );

        // Removing an owned condition (InsecureFrontendValidationMode) MUST still trigger a diff.
        let mut with_insecure = current_status.clone();
        with_insecure.conditions.push(status::build_condition(
            "InsecureFrontendValidationMode",
            true,
            "ConfigurationChanged",
            "fallback active",
            2,
        ));
        let (cur, des) = owned_gateway_condition_diff_lists(
            Some(&with_insecure),
            &desired_gw,
            &desired_listeners,
        );
        assert!(
            !status::conditions_equal(&cur, &des),
            "removal of an owned condition must trigger a Gateway status patch"
        );

        // Changing an owned listener condition MUST still trigger a diff.
        let mut changed_listeners = desired_listeners.clone();
        changed_listeners[0].1[3] =
            status::build_condition("ResolvedRefs", false, "InvalidCertificateRef", "bad ref", 2);
        let (cur, des) = owned_gateway_condition_diff_lists(
            Some(&current_status),
            &desired_gw,
            &changed_listeners,
        );
        assert!(
            !status::conditions_equal(&cur, &des),
            "change in an owned listener condition must trigger a Gateway status patch"
        );

        // Removing a listener from spec while a foreign manager owns a condition
        // on that listener: first reconcile must request cleanup while minkgw's
        // owned condition is still present; second reconcile after our SSA apply
        // drops our fields must leave the foreign-only listener entry alone.
        let kept_desired = vec![desired_listeners[0].clone()];
        let kept_json = vec![serde_json::json!({ "name": "http", "attachedRoutes": 2 })];
        let mut with_removed_still_owned = current_status.clone();
        with_removed_still_owned.listeners[0]
            .conditions
            .push(status::build_condition(
                "conformance.gateway.networking.k8s.io/Foreign",
                true,
                "Seeded",
                "foreign",
                1,
            ));
        assert!(
            status::listeners_need_patch(
                &with_removed_still_owned.listeners,
                &kept_desired,
                &kept_json,
                OWNED_LISTENER_CONDITIONS,
            ),
            "first reconcile after listener removal must prune minkgw-owned conditions"
        );

        let mut after_ssa_cleanup = with_removed_still_owned;
        after_ssa_cleanup.listeners[0]
            .conditions
            .retain(|c| !OWNED_LISTENER_CONDITIONS.contains(&c.type_.as_str()));
        assert!(
            !status::listeners_need_patch(
                &after_ssa_cleanup.listeners,
                &kept_desired,
                &kept_json,
                OWNED_LISTENER_CONDITIONS,
            ),
            "second reconcile must ignore an obsolete listener retained solely by a foreign manager"
        );
    }

    #[test]
    fn test_gateway_listener_external_auth_validation_and_conditions() {
        use crate::gateway_types::{
            BackendObjectReference, ForwardBodyConfig, GRPCAuthConfig, HTTPAuthConfig,
            HTTPExternalAuthFilter, ListenerFilter, ListenerFilters,
        };
        use crate::store::{ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo, ServiceKey};

        let store = make_store_with_class();
        store.service_port_map.insert(
            ServiceKey {
                namespace: "default".into(),
                name: "auth-svc".into(),
                port: 9001,
            },
            9001,
        );

        let mk_ea_listener = |name: &str, proto: &str, ea: Option<HTTPExternalAuthFilter>| {
            let mut l = make_listener_spec(name, 80, proto, Some("app.example.com"));
            l.filters = Some(ListenerFilters {
                requests: vec![ListenerFilter {
                    filter_type: "ExternalAuth".into(),
                    external_auth: ea,
                    extension_ref: None,
                }],
            });
            l
        };

        let valid_ea = HTTPExternalAuthFilter {
            protocol: "GRPC".into(),
            backend_ref: BackendObjectReference {
                group: None,
                kind: Some("Service".into()),
                name: "auth-svc".into(),
                namespace: None,
                port: Some(9001),
            },
            grpc: Some(GRPCAuthConfig {
                allowed_headers: vec!["Authorization".into(), "X-User".into()],
            }),
            http: None,
            forward_body: Some(ForwardBodyConfig {
                max_size: Some(1024),
            }),
        };

        // 1. Valid GRPC ExternalAuth
        let (state, conds, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[mk_ea_listener("ok", "HTTP", Some(valid_ea.clone()))],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(state.listeners[0].accepted);
        assert!(state.listeners[0].resolved_refs);
        assert_eq!(state.listeners[0].external_auth_filters.len(), 1);
        assert!(!state.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            state.listeners[0].external_auth_filters[0].forward_body_max_size,
            Some(1024)
        );
        assert_eq!(crate::store::auth_backend_names(&state.listeners).len(), 1);
        assert_eq!(
            conds[0].1.iter().filter(|c| c.type_ == "Accepted").count(),
            1
        );

        // 2. Unsupported HTTP protocol, http config on GRPC, negative maxSize, port=0 -> UnsupportedValue
        let mut http_ea = valid_ea.clone();
        http_ea.protocol = "HTTP".into();
        let mut extra_http_ea = valid_ea.clone();
        extra_http_ea.http = Some(HTTPAuthConfig::default());
        let mut neg_body_ea = valid_ea.clone();
        neg_body_ea.forward_body = Some(ForwardBodyConfig { max_size: Some(-1) });
        let mut zero_port_ea = valid_ea.clone();
        zero_port_ea.backend_ref.port = Some(0);

        for bad in [http_ea.clone(), extra_http_ea, neg_body_ea, zero_port_ea] {
            let (st, cs, _) = evaluate_gateway(
                "gw",
                "default",
                1,
                "my-class",
                &[mk_ea_listener("bad", "HTTP", Some(bad))],
                &GatewayTlsState::default(),
                None,
                None,
                &store,
            );
            assert!(!st.listeners[0].accepted);
            assert!(st.listeners[0].resolved_refs);
            assert!(st.listeners[0].external_auth_filters[0].fail_closed_invalid);
            assert!(crate::store::auth_backend_names(&st.listeners).is_empty());
            let accepted_conds: Vec<_> = cs[0].1.iter().filter(|c| c.type_ == "Accepted").collect();
            assert_eq!(accepted_conds.len(), 1, "must update Accepted in-place");
            assert_eq!(accepted_conds[0].status, "False");
            assert_eq!(accepted_conds[0].reason, "UnsupportedValue");
            let prog = cs[0].1.iter().find(|c| c.type_ == "Programmed").unwrap();
            assert_eq!(prog.status, "False");
        }

        // 3. Non-HTTP/HTTPS listener + ExtensionRef + unknown filter type
        let tcp_bad = mk_ea_listener("tcp", "TCP", Some(valid_ea.clone()));
        let (st_tcp, cs_tcp, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[tcp_bad],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(!st_tcp.listeners[0].accepted);
        assert_eq!(
            cs_tcp[0]
                .1
                .iter()
                .find(|c| c.type_ == "Accepted")
                .unwrap()
                .reason,
            "InvalidListenerFilter"
        );

        let mut ext_ref_l = make_listener_spec("ext", 80, "HTTP", None);
        ext_ref_l.filters = Some(ListenerFilters {
            requests: vec![ListenerFilter {
                filter_type: "ExtensionRef".into(),
                external_auth: None,
                extension_ref: None,
            }],
        });
        let (st_ext, cs_ext, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[ext_ref_l],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(st_ext.listeners[0].accepted);
        assert!(!st_ext.listeners[0].resolved_refs);
        assert!(st_ext.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            cs_ext[0]
                .1
                .iter()
                .find(|c| c.type_ == "ResolvedRefs")
                .unwrap()
                .reason,
            "InvalidListenerFilterRef"
        );

        let mut unk_l = make_listener_spec("unk", 80, "HTTP", None);
        unk_l.filters = Some(ListenerFilters {
            requests: vec![ListenerFilter {
                filter_type: "FutureFilter".into(),
                external_auth: None,
                extension_ref: None,
            }],
        });
        let (st_unk, cs_unk, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[unk_l],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(!st_unk.listeners[0].accepted);
        assert!(st_unk.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            cs_unk[0]
                .1
                .iter()
                .find(|c| c.type_ == "Accepted")
                .unwrap()
                .reason,
            "InvalidListenerFilter"
        );

        // 4. Higher-priority InvalidGatewayClass preserved
        let (_, cs_gc, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "unknown-class",
            &[mk_ea_listener("bad", "HTTP", Some(http_ea))],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert_eq!(
            cs_gc[0]
                .1
                .iter()
                .find(|c| c.type_ == "Accepted")
                .unwrap()
                .reason,
            "InvalidGatewayClass"
        );

        // 5. Cross-ns RefNotPermitted checked BEFORE BackendNotFound
        let mut cross_ns_ea = valid_ea;
        cross_ns_ea.backend_ref.namespace = Some("auth".into());
        cross_ns_ea.backend_ref.name = "missing-until-granted".into();
        let (st_no_grant, cs_no_grant, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[mk_ea_listener("xns", "HTTP", Some(cross_ns_ea.clone()))],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(st_no_grant.listeners[0].accepted);
        assert!(!st_no_grant.listeners[0].resolved_refs);
        assert!(st_no_grant.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            cs_no_grant[0]
                .1
                .iter()
                .find(|c| c.type_ == "ResolvedRefs")
                .unwrap()
                .reason,
            "RefNotPermitted"
        );

        store.reference_grants.insert(
            NamespacedName {
                namespace: "auth".into(),
                name: "allow-gw".into(),
            },
            ReferenceGrantState {
                namespace: "auth".into(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "Gateway".into(),
                    namespace: "default".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: None,
                }],
            },
        );
        let (st_missing_svc, cs_missing_svc, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[mk_ea_listener("xns", "HTTP", Some(cross_ns_ea.clone()))],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(!st_missing_svc.listeners[0].resolved_refs);
        assert!(st_missing_svc.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            cs_missing_svc[0]
                .1
                .iter()
                .find(|c| c.type_ == "ResolvedRefs")
                .unwrap()
                .reason,
            "BackendNotFound"
        );

        store.service_port_map.insert(
            ServiceKey {
                namespace: "auth".into(),
                name: "missing-until-granted".into(),
                port: 9001,
            },
            9001,
        );
        let (st_ok, _, _) = evaluate_gateway(
            "gw",
            "default",
            1,
            "my-class",
            &[mk_ea_listener("xns", "HTTP", Some(cross_ns_ea))],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
        );
        assert!(st_ok.listeners[0].accepted);
        assert!(st_ok.listeners[0].resolved_refs);
        assert!(!st_ok.listeners[0].external_auth_filters[0].fail_closed_invalid);
    }

    #[test]
    fn static_address_conflict_backoff_progression() {
        assert_eq!(static_address_conflict_backoff(0), Duration::from_secs(2));
        assert_eq!(static_address_conflict_backoff(1), Duration::from_secs(2));
        assert_eq!(static_address_conflict_backoff(2), Duration::from_secs(4));
        assert_eq!(static_address_conflict_backoff(3), Duration::from_secs(8));
        assert_eq!(static_address_conflict_backoff(4), Duration::from_secs(16));
        assert_eq!(static_address_conflict_backoff(5), Duration::from_secs(30));
        assert_eq!(static_address_conflict_backoff(10), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn reconcile_gateway_static_cluster_ip_retains_working_service_and_recovers() {
        use crate::gateway_types::{GatewayAddress, GatewaySpec, Listener};
        use crate::store::GatewayClassState;
        use kube::client::Body;
        use minkgw_types::BackendEndpoint;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct ApiState {
            live_svc: Option<serde_json::Value>,
            competing_svcs: Vec<serde_json::Value>,
            gw_status: Option<serde_json::Value>,
            next_rv: u64,
        }

        let mut tpl = super::super::provisioner::DataplaneTemplate::from_env();
        tpl.service_type = "ClusterIP".into();
        tpl.grpc_tls_secret = None;
        tpl.pdb_enabled = false;
        tpl.manage_replicas = true;

        let gw_uid = "gw-static-recover-uid";
        let expected_svc_name = super::super::provisioner::service_object_name("gw", gw_uid);

        let api_state = Arc::new(Mutex::new(ApiState::default()));
        let api_state_cb = Arc::clone(&api_state);
        let svc_name_cb = expected_svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let api_state_cb = Arc::clone(&api_state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let body_bytes = req.into_body().collect_bytes().await.unwrap();
                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");

                let mut st = api_state_cb.lock().unwrap();
                if path == "/api/v1/services" && method == http::Method::GET {
                    let mut items = st.competing_svcs.clone();
                    if let Some(live) = st.live_svc.clone() {
                        items.push(live);
                    }
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.ends_with(&format!("/services/{svc_name_cb}"))
                    && method == http::Method::GET
                {
                    return match st.live_svc.clone() {
                        Some(obj) => Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                            .unwrap()),
                        None => Ok(http::Response::builder()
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
                            .unwrap()),
                    };
                }

                if path.ends_with("/services") && method == http::Method::POST {
                    let mut val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    if dry_run {
                        val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                        val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }
                    st.next_rv += 1;
                    val["metadata"]["uid"] = serde_json::json!("svc-uid-1");
                    val["metadata"]["resourceVersion"] = serde_json::json!(st.next_rv.to_string());
                    val["metadata"]["managedFields"] = serde_json::json!([{
                        "manager": field_manager,
                        "operation": "Update",
                        "apiVersion": "v1"
                    }]);
                    st.live_svc = Some(val.clone());
                    return Ok(http::Response::builder()
                        .status(201)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                if path.ends_with(&format!("/services/{svc_name_cb}"))
                    && method == http::Method::PATCH
                {
                    let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                    if is_merge_patch {
                        resp_obj["metadata"]["managedFields"] = val
                            .pointer("/metadata/managedFields")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!([]));
                    } else {
                        let mut mf = resp_obj
                            .pointer("/metadata/managedFields")
                            .and_then(|m| m.as_array())
                            .cloned()
                            .unwrap_or_default();
                        mf.push(serde_json::json!({
                            "manager": field_manager,
                            "operation": "Apply",
                            "apiVersion": "v1"
                        }));
                        resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                    }
                    st.next_rv += 1;
                    resp_obj["metadata"]["resourceVersion"] =
                        serde_json::json!(st.next_rv.to_string());
                    st.live_svc = Some(resp_obj.clone());
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                        .unwrap());
                }

                if path.ends_with(&format!("/services/{svc_name_cb}"))
                    && method == http::Method::DELETE
                {
                    st.live_svc = None;
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Success"
                            }))
                            .unwrap(),
                        ))
                        .unwrap());
                }

                if path.ends_with("/gateways/gw/status") && method == http::Method::PATCH {
                    let mut val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    st.gw_status = val.get("status").cloned();
                    val["spec"] = serde_json::json!({
                        "gatewayClassName": "minkgw",
                        "listeners": []
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                if path.contains("/poddisruptionbudgets")
                    || path.contains("/horizontalpodautoscalers")
                {
                    if method == http::Method::GET {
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
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(body_bytes))
                        .unwrap());
                }

                // Deployments PATCH
                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "default");
        let store = Arc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );
        store.republish_service_endpoints("default", &expected_svc_name, Some("svc-uid-1"));
        store.update_endpointslice(
            "default",
            "gw-eps-1",
            &expected_svc_name,
            vec![],
            crate::store::SliceEndpoints {
                owner_service_uid: Some("svc-uid-1".into()),
                ports: std::collections::BTreeMap::from([(
                    5353,
                    vec![BackendEndpoint {
                        address: "10.0.0.5".into(),
                        port: 5353,
                    }],
                )]),
                port_names: Default::default(),
            },
        );
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client,
        });

        let mk_gw = |generation: i64, ip: &str| {
            Arc::new(Gateway {
                metadata: kube::api::ObjectMeta {
                    name: Some("gw".into()),
                    namespace: Some("default".into()),
                    uid: Some(gw_uid.into()),
                    generation: Some(generation),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "minkgw".into(),
                    listeners: vec![Listener {
                        name: "udp".into(),
                        port: 5353,
                        protocol: "UDP".into(),
                        ..Default::default()
                    }],
                    addresses: vec![GatewayAddress {
                        type_: Some("IPAddress".into()),
                        value: ip.into(),
                    }],
                    infrastructure: None,
                    tls: None,
                    allowed_listeners: None,
                },
                status: None,
            })
        };

        // 1. Reconcile gen=1 on 10.96.0.41 -> succeeds cleanly.
        let act1 = reconcile_gateway_with_template(mk_gw(1, "10.96.0.41"), Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(act1, Action::await_change());
        assert!(store.static_address_conflicts.is_empty());
        {
            let st = api_state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.41")
            );
            assert_eq!(
                st.gw_status
                    .as_ref()
                    .unwrap()
                    .pointer("/addresses/0/value")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.41")
            );
        }

        // 2. Competing Service holds 10.96.0.42. Updating Gateway gen=2 to 10.96.0.42 retains 10.96.0.41,
        //    sets Programmed=False/AddressNotUsable, and requeues with 2s then 4s backoff.
        api_state.lock().unwrap().competing_svcs = vec![serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "other-svc", "namespace": "other-ns" },
            "spec": { "clusterIP": "10.96.0.42", "clusterIPs": ["10.96.0.42"] }
        })];
        let gw_gen2 = mk_gw(2, "10.96.0.42");
        let act2 = reconcile_gateway_with_template(Arc::clone(&gw_gen2), Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(act2, Action::requeue(Duration::from_secs(2)));
        {
            let st = api_state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.41")
            );
            let prog = st
                .gw_status
                .as_ref()
                .unwrap()
                .pointer("/conditions")
                .and_then(|c| c.as_array())
                .unwrap()
                .iter()
                .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("Programmed"))
                .unwrap()
                .clone();
            assert_eq!(prog.get("status").and_then(|v| v.as_str()), Some("False"));
            assert_eq!(
                prog.get("reason").and_then(|v| v.as_str()),
                Some("AddressNotUsable")
            );
        }
        let act3 = reconcile_gateway_with_template(Arc::clone(&gw_gen2), Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(act3, Action::requeue(Duration::from_secs(4)));

        // 3. Free competing Service without editing Gateway (still gen=2):
        //    reconcile completes swap to 10.96.0.42 and clears conflict state.
        api_state.lock().unwrap().competing_svcs.clear();
        let act4 = reconcile_gateway_with_template(gw_gen2, Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(act4, Action::await_change());
        assert!(store.static_address_conflicts.is_empty());
        {
            let st = api_state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.42")
            );
            assert_eq!(
                st.gw_status
                    .as_ref()
                    .unwrap()
                    .pointer("/addresses/0/value")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.42")
            );
        }
    }

    #[tokio::test]
    async fn reconcile_gateway_restored_service_watch_events_preserve_uid_and_recover() {
        use crate::gateway_types::{GatewayAddress, GatewaySpec, GatewayStatus, Listener};
        use crate::reconcilers::provisioner::ServiceReplacementState;
        use crate::store::GatewayClassState;
        use kube::client::Body;
        use minkgw_types::BackendEndpoint;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct WatchApiState {
            live_svc: Option<serde_json::Value>,
            gw_status: Option<serde_json::Value>,
            deletes: usize,
            real_posts: usize,
            next_rv: u64,
            next_uid: u64,
        }

        let mut tpl = super::super::provisioner::DataplaneTemplate::from_env();
        tpl.service_type = "ClusterIP".into();
        tpl.grpc_tls_secret = None;
        tpl.pdb_enabled = false;
        tpl.manage_replicas = true;

        let gw_uid = "gw-watch-loop-uid";
        let expected_svc_name = super::super::provisioner::service_object_name("gw", gw_uid);

        let api_state = Arc::new(Mutex::new(WatchApiState::default()));
        let api_state_cb = Arc::clone(&api_state);
        let svc_name_cb = expected_svc_name.clone();

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let api_state_cb = Arc::clone(&api_state_cb);
            let svc_name_cb = svc_name_cb.clone();
            async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let path = uri.path().to_string();
                let query = uri.query().unwrap_or("").to_string();
                let is_merge_patch = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.contains("merge-patch"));
                let body_bytes = req.into_body().collect_bytes().await.unwrap();
                let field_manager = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("fieldManager="))
                    .unwrap_or("")
                    .to_string();
                let dry_run = query.split('&').any(|kv| kv == "dryRun=All");

                let mut st = api_state_cb.lock().unwrap();
                if path == "/api/v1/services" && method == http::Method::GET {
                    let items: Vec<_> = st.live_svc.clone().into_iter().collect();
                    return Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "ServiceList",
                                    "items": items
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.ends_with(&format!("/services/{svc_name_cb}"))
                    && method == http::Method::GET
                {
                    return match st.live_svc.clone() {
                        Some(obj) => Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&obj).unwrap()))
                            .unwrap()),
                        None => Ok(http::Response::builder()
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
                            .unwrap()),
                    };
                }

                if path.ends_with("/services") && method == http::Method::POST {
                    let mut val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    if dry_run {
                        val["metadata"]["name"] = serde_json::json!("minkgw-ip-probe-dryrun");
                        val["metadata"]["uid"] = serde_json::json!("dryrun-uid");
                        return Ok(http::Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&val).unwrap()))
                            .unwrap());
                    }
                    st.real_posts += 1;
                    let has_port_82 = val
                        .pointer("/spec/ports")
                        .and_then(|v| v.as_array())
                        .is_some_and(|ports| {
                            ports
                                .iter()
                                .any(|p| p.get("port").and_then(|x| x.as_i64()) == Some(82))
                        });
                    if val.pointer("/metadata/name").and_then(|v| v.as_str()) == Some(&svc_name_cb)
                        && has_port_82
                    {
                        return Ok(http::Response::builder()
                            .status(403)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "Forbidden",
                                    "message": "services forbidden: port 82 denied",
                                    "code": 403
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                    st.next_rv += 1;
                    st.next_uid += 1;
                    val["metadata"]["uid"] = serde_json::json!(format!("svc-uid-{}", st.next_uid));
                    val["metadata"]["resourceVersion"] = serde_json::json!(st.next_rv.to_string());
                    val["metadata"]["managedFields"] = serde_json::json!([{
                        "manager": field_manager,
                        "operation": "Update",
                        "apiVersion": "v1"
                    }]);
                    st.live_svc = Some(val.clone());
                    return Ok(http::Response::builder()
                        .status(201)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                if path.ends_with(&format!("/services/{svc_name_cb}"))
                    && method == http::Method::PATCH
                {
                    let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    let mut resp_obj = st.live_svc.clone().unwrap_or_else(|| val.clone());
                    if is_merge_patch {
                        resp_obj["metadata"]["managedFields"] = val
                            .pointer("/metadata/managedFields")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!([]));
                    } else {
                        if let Some(ports) = val.pointer("/spec/ports") {
                            resp_obj["spec"]["ports"] = ports.clone();
                        }
                        let mut mf = resp_obj
                            .pointer("/metadata/managedFields")
                            .and_then(|m| m.as_array())
                            .cloned()
                            .unwrap_or_default();
                        if !mf.iter().any(|e| {
                            e.get("manager").and_then(|m| m.as_str())
                                == Some(field_manager.as_str())
                        }) {
                            mf.push(serde_json::json!({
                                "manager": field_manager,
                                "operation": "Apply",
                                "apiVersion": "v1"
                            }));
                        }
                        resp_obj["metadata"]["managedFields"] = serde_json::Value::Array(mf);
                    }
                    st.next_rv += 1;
                    resp_obj["metadata"]["resourceVersion"] =
                        serde_json::json!(st.next_rv.to_string());
                    st.live_svc = Some(resp_obj.clone());
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp_obj).unwrap()))
                        .unwrap());
                }

                if path.ends_with(&format!("/services/{svc_name_cb}"))
                    && method == http::Method::DELETE
                {
                    st.deletes += 1;
                    st.live_svc = None;
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Success"
                            }))
                            .unwrap(),
                        ))
                        .unwrap());
                }

                if path.ends_with("/gateways/gw/status") && method == http::Method::PATCH {
                    let mut val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    st.gw_status = val.get("status").cloned();
                    val["spec"] = serde_json::json!({
                        "gatewayClassName": "minkgw",
                        "listeners": []
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                if path.contains("/poddisruptionbudgets")
                    || path.contains("/horizontalpodautoscalers")
                {
                    if method == http::Method::GET {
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
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(body_bytes))
                        .unwrap());
                }

                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body_bytes))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "infra");
        let store = Arc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );
        let gw_key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        store
            .compiled_fingerprint
            .store(1, std::sync::atomic::Ordering::Release);
        store.set_compiled_slice(&gw_key, 1);
        assert!(store.record_applied("dp-1", gw_key.clone(), 1));
        store.republish_service_endpoints("infra", &expected_svc_name, Some("svc-uid-1"));
        store.update_endpointslice(
            "infra",
            "gw-eps-1",
            &expected_svc_name,
            vec![],
            crate::store::SliceEndpoints {
                owner_service_uid: Some("svc-uid-1".into()),
                ports: std::collections::BTreeMap::from([(
                    80,
                    vec![BackendEndpoint {
                        address: "10.0.0.5".into(),
                        port: 80,
                    }],
                )]),
                port_names: Default::default(),
            },
        );
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client,
        });

        let mk_gw =
            |generation: i64, ip: &str, ports: &[u16], status_json: Option<serde_json::Value>| {
                let status: Option<GatewayStatus> =
                    status_json.map(|v| serde_json::from_value(v).unwrap());
                Arc::new(Gateway {
                    metadata: kube::api::ObjectMeta {
                        name: Some("gw".into()),
                        namespace: Some("infra".into()),
                        uid: Some(gw_uid.into()),
                        generation: Some(generation),
                        ..Default::default()
                    },
                    spec: GatewaySpec {
                        gateway_class_name: "minkgw".into(),
                        listeners: ports
                            .iter()
                            .map(|&port| Listener {
                                name: format!("p{port}"),
                                port,
                                protocol: "UDP".into(),
                                ..Default::default()
                            })
                            .collect(),
                        addresses: vec![GatewayAddress {
                            type_: Some("IPAddress".into()),
                            value: ip.into(),
                        }],
                        infrastructure: None,
                        tls: None,
                        allowed_listeners: None,
                    },
                    status,
                })
            };

        // 1. Gen 1 (10.96.0.41, ports 80/81) creates svc-uid-1 and publishes Programmed=True at gen 1.
        let act1 = reconcile_gateway_with_template(
            mk_gw(1, "10.96.0.41", &[80, 81], None),
            Arc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        assert_eq!(act1, Action::await_change());
        assert!(store.service_replacements.is_empty());
        let gen1_status = {
            let st = api_state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str()),
                Some("svc-uid-1")
            );
            let gs = st.gw_status.clone().unwrap();
            let prog = gs
                .pointer("/conditions")
                .and_then(|c| c.as_array())
                .unwrap()
                .iter()
                .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("Programmed"))
                .unwrap();
            assert_eq!(prog.get("status").and_then(|v| v.as_str()), Some("True"));
            assert_eq!(
                prog.get("observedGeneration").and_then(|v| v.as_i64()),
                Some(1)
            );
            gs
        };

        // 2. Gen 2 (10.96.0.44, ports 80/82): real POST returns 403 -> rollback restores 10.96.0.41
        //    (ports 80/81) as svc-uid-2, updates status to Programmed=False/NoResources at gen 2,
        //    and returns Action::requeue(30s).
        let act2 = reconcile_gateway_with_template(
            mk_gw(2, "10.96.0.44", &[80, 82], Some(gen1_status)),
            Arc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        assert_eq!(act2, Action::requeue(Duration::from_secs(30)));
        let gen2_status = {
            let mut st = api_state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str()),
                Some("svc-uid-2")
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.41")
            );
            let gs = st.gw_status.clone().unwrap();
            let prog = gs
                .pointer("/conditions")
                .and_then(|c| c.as_array())
                .unwrap()
                .iter()
                .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("Programmed"))
                .unwrap();
            assert_eq!(prog.get("status").and_then(|v| v.as_str()), Some("False"));
            assert_eq!(
                prog.get("reason").and_then(|v| v.as_str()),
                Some("NoResources")
            );
            assert_eq!(
                prog.get("observedGeneration").and_then(|v| v.as_i64()),
                Some(2)
            );
            st.deletes = 0;
            st.real_posts = 0;
            gs
        };

        // 3. Own Service event (`service::forget`) and 5 watch-triggered reconciles at gen 2 must NOT
        //    clear RestoredBackoff or delete/recreate svc-uid-2 during backoff.
        super::super::service::forget(&store, "infra", &expected_svc_name);
        let gw_key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        assert!(store.service_replacements.contains_key(&gw_key));
        for _ in 0..5 {
            let cur_status = api_state.lock().unwrap().gw_status.clone();
            let act_watch = reconcile_gateway_with_template(
                mk_gw(2, "10.96.0.44", &[80, 82], cur_status),
                Arc::clone(&ctx),
                &tpl,
            )
            .await
            .unwrap();
            assert_ne!(act_watch, Action::await_change());
            assert_ne!(act_watch, Action::requeue(Duration::from_secs(1)));
            assert!(matches!(
                store.service_replacements.get(&gw_key).as_deref(),
                Some(ServiceReplacementState::RestoredBackoff {
                    restored_uid,
                    attempts: 1,
                    ..
                }) if restored_uid == "svc-uid-2"
            ));
        }
        {
            let st = api_state.lock().unwrap();
            assert_eq!(st.deletes, 0);
            assert_eq!(st.real_posts, 0);
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str()),
                Some("svc-uid-2")
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.41")
            );
            let gs = st.gw_status.as_ref().unwrap();
            let prog = gs
                .pointer("/conditions")
                .and_then(|c| c.as_array())
                .unwrap()
                .iter()
                .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("Programmed"))
                .unwrap();
            assert_eq!(prog.get("status").and_then(|v| v.as_str()), Some("False"));
            assert_eq!(
                prog.get("reason").and_then(|v| v.as_str()),
                Some("NoResources")
            );
            assert_eq!(
                prog.get("observedGeneration").and_then(|v| v.as_i64()),
                Some(2)
            );
        }

        // 4. EndpointSlice for svc-uid-2 becomes ready, and Gen 3 drops denied
        //    port 82 while keeping 10.96.0.44 -> replaces svc-uid-2 with svc-uid-3
        //    immediately during backoff, while withholding status.addresses until
        //    svc-uid-3's own watch & EndpointSlice are observed!
        store.republish_service_endpoints("infra", &expected_svc_name, Some("svc-uid-2"));
        store.update_endpointslice(
            "infra",
            "gw-eps-2",
            &expected_svc_name,
            vec![],
            crate::store::SliceEndpoints {
                owner_service_uid: Some("svc-uid-2".into()),
                ports: std::collections::BTreeMap::from([(
                    80,
                    vec![BackendEndpoint {
                        address: "10.0.0.5".into(),
                        port: 80,
                    }],
                )]),
                port_names: Default::default(),
            },
        );
        let act3 = reconcile_gateway_with_template(
            mk_gw(3, "10.96.0.44", &[80, 81], Some(gen2_status)),
            Arc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        assert_eq!(
            act3,
            Action::requeue(Duration::from_secs(1)),
            "svc-uid-3 must withhold status.addresses until its own Service UID and EndpointSlice are observed"
        );
        assert!(store.service_replacements.is_empty());
        {
            let st = api_state.lock().unwrap();
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str()),
                Some("svc-uid-3")
            );
            assert_eq!(
                st.live_svc
                    .as_ref()
                    .unwrap()
                    .pointer("/spec/clusterIP")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.44")
            );
            assert!(
                st.gw_status
                    .as_ref()
                    .unwrap()
                    .pointer("/addresses")
                    .and_then(|a| a.as_array())
                    .is_some_and(Vec::is_empty),
                "svc-uid-2's slice must not advertise 10.96.0.44 for svc-uid-3"
            );
        }

        // Once svc-uid-3 and its own EndpointSlice arrive, Gen 3 publishes 10.96.0.44.
        let gen3_status = api_state.lock().unwrap().gw_status.clone();
        store.republish_service_endpoints("infra", &expected_svc_name, Some("svc-uid-3"));
        store.update_endpointslice(
            "infra",
            "gw-eps-3",
            &expected_svc_name,
            vec![],
            crate::store::SliceEndpoints {
                owner_service_uid: Some("svc-uid-3".into()),
                ports: std::collections::BTreeMap::from([(
                    80,
                    vec![BackendEndpoint {
                        address: "10.0.0.6".into(),
                        port: 80,
                    }],
                )]),
                port_names: Default::default(),
            },
        );
        let act3_ready = reconcile_gateway_with_template(
            mk_gw(3, "10.96.0.44", &[80, 81], gen3_status),
            Arc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        assert_eq!(act3_ready, Action::await_change());
        {
            let st = api_state.lock().unwrap();
            assert_eq!(
                st.gw_status
                    .as_ref()
                    .unwrap()
                    .pointer("/addresses/0/value")
                    .and_then(|v| v.as_str()),
                Some("10.96.0.44")
            );
            let prog = st
                .gw_status
                .as_ref()
                .unwrap()
                .pointer("/conditions")
                .and_then(|c| c.as_array())
                .unwrap()
                .iter()
                .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("Programmed"))
                .unwrap();
            assert_eq!(prog.get("status").and_then(|v| v.as_str()), Some("True"));
            assert_eq!(
                prog.get("observedGeneration").and_then(|v| v.as_i64()),
                Some(3)
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires MINKGW_TEST_APISERVER_URL and Gateway API CRDs"]
    async fn real_apiserver_static_cluster_ip_review_scenarios() {
        use crate::gateway_types::{GatewayInfrastructure, Listener};
        use crate::reconcilers::provisioner::{self, FIELD_MANAGER, SERVICE_CREATE_FIELD_MANAGER};
        use crate::store::GatewayClassState;
        use k8s_openapi::api::apps::v1::Deployment;
        use k8s_openapi::api::core::v1::Service;
        use kube::api::{DeleteParams, Patch, PatchParams, PostParams};
        use minkgw_types::BackendEndpoint;
        use std::collections::BTreeMap;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let url = std::env::var("MINKGW_TEST_APISERVER_URL")
            .expect("MINKGW_TEST_APISERVER_URL must be set");
        let token = std::env::var("MINKGW_TEST_APISERVER_TOKEN")
            .unwrap_or_else(|_| "static-token".to_string());

        let kubeconfig_yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: test\n  cluster:\n    server: {url}\n    insecure-skip-tls-verify: true\nusers:\n- name: admin\n  user:\n    token: {token}\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: admin\ncurrent-context: test\n"
        );
        let kc = kube::config::Kubeconfig::from_yaml(&kubeconfig_yaml).unwrap();
        let cfg =
            kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
                .await
                .unwrap();
        let client = kube::Client::try_from(cfg).unwrap();

        let ns = "infra";
        let gws_api: Api<Gateway> = Api::namespaced(client.clone(), ns);
        let svcs_api: Api<Service> = Api::namespaced(client.clone(), ns);
        let deps_api: Api<Deployment> = Api::namespaced(client.clone(), ns);

        let mut tpl = provisioner::DataplaneTemplate::from_env();
        tpl.service_type = "ClusterIP".into();
        tpl.grpc_tls_secret = None;
        tpl.pdb_enabled = false;
        tpl.manage_replicas = true;

        let store = Arc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client: client.clone(),
        });

        let pp = PatchParams::apply("test-driver").force();
        let create_pp = PostParams::default();
        use k8s_openapi::api::admissionregistration::v1::{
            ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
        };
        let vap_api: Api<ValidatingAdmissionPolicy> = Api::all(client.clone());
        let vapb_api: Api<ValidatingAdmissionPolicyBinding> = Api::all(client.clone());
        let dry_probe_pp = PostParams {
            dry_run: true,
            ..Default::default()
        };

        // --- Scenario 1: Unowned Service at generated name is untouched in static AND dynamic modes ---
        Box::pin(async {
        let mut gw1 = gws_api
            .patch(
                "gw-unowned",
                &pp,
                &Patch::Apply(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": "gw-unowned", "namespace": ns },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "addresses": [{ "type": "IPAddress", "value": "10.96.0.43" }],
                        "listeners": [
                            { "name": "p80", "port": 80, "protocol": "HTTP" },
                            { "name": "p81", "port": 81, "protocol": "HTTP" }
                        ]
                    }
                })),
            )
            .await
            .unwrap();
        let gw1_uid = gw1.metadata.uid.clone().unwrap();
        let svc1_name = provisioner::service_object_name("gw-unowned", &gw1_uid);

        let foreign_created = svcs_api
            .create(
                &create_pp,
                &serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": { "name": svc1_name, "namespace": ns },
                    "spec": {
                        "type": "ClusterIP",
                        "clusterIP": "10.96.0.43",
                        "selector": { "owner": "elsewhere" },
                        "ports": [{ "name": "foreign-9000", "port": 9000, "targetPort": 9000, "protocol": "TCP" }]
                    }
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let foreign_uid = foreign_created.metadata.uid.clone().unwrap();
        let foreign_rv = foreign_created.metadata.resource_version.clone().unwrap();

        let act = reconcile_gateway_with_template(Arc::new(gw1), Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(act, Action::requeue(Duration::from_secs(2)));

        let live_foreign = svcs_api.get(&svc1_name).await.unwrap();
        assert_eq!(
            live_foreign.metadata.uid.as_deref(),
            Some(foreign_uid.as_str())
        );
        assert_eq!(
            live_foreign.metadata.resource_version.as_deref(),
            Some(foreign_rv.as_str())
        );
        assert!(live_foreign.metadata.owner_references.is_none());
        assert_eq!(
            live_foreign.spec.as_ref().unwrap().selector.as_ref(),
            Some(&BTreeMap::from([("owner".into(), "elsewhere".into())]))
        );
        let foreign_ports: Vec<i32> = live_foreign
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.port)
            .collect();
        assert_eq!(foreign_ports, vec![9000]);

        let live_gw1 = gws_api.get("gw-unowned").await.unwrap();
        let prog1 = live_gw1
            .status
            .as_ref()
            .unwrap()
            .conditions
            .iter()
            .find(|c| c.type_ == "Programmed")
            .unwrap();
        assert_eq!(prog1.status, "False");
        assert_eq!(prog1.reason, "AddressNotUsable");

        // Clearing spec.addresses must STILL keep ownership check, leave foreign Service completely untouched,
        // update Programmed=False/NoResources at the new generation, and recover when the foreign Service is deleted.
        gw1 = gws_api
            .patch(
                "gw-unowned",
                &pp,
                &Patch::Apply(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": "gw-unowned", "namespace": ns },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "listeners": [
                            { "name": "p80", "port": 80, "protocol": "HTTP" },
                            { "name": "p81", "port": 81, "protocol": "HTTP" }
                        ]
                    }
                })),
            )
            .await
            .unwrap();
        assert!(gw1.spec.addresses.is_empty());
        let dyn_gen = gw1.metadata.generation.unwrap();
        let act_dyn =
            reconcile_gateway_with_template(Arc::new(gw1.clone()), Arc::clone(&ctx), &tpl)
                .await
                .unwrap();
        assert_eq!(act_dyn, Action::requeue(Duration::from_secs(2)));

        let live_foreign_after = svcs_api.get(&svc1_name).await.unwrap();
        assert_eq!(
            live_foreign_after.metadata.uid.as_deref(),
            Some(foreign_uid.as_str())
        );
        assert_eq!(
            live_foreign_after.metadata.resource_version.as_deref(),
            Some(foreign_rv.as_str())
        );
        assert!(live_foreign_after.metadata.owner_references.is_none());
        assert_eq!(
            live_foreign_after.spec.as_ref().unwrap().selector.as_ref(),
            Some(&BTreeMap::from([("owner".into(), "elsewhere".into())]))
        );
        let foreign_ports_after: Vec<i32> = live_foreign_after
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.port)
            .collect();
        assert_eq!(foreign_ports_after, vec![9000]);

        let live_gw1_dyn = gws_api.get("gw-unowned").await.unwrap();
        let prog1_dyn = live_gw1_dyn
            .status
            .as_ref()
            .unwrap()
            .conditions
            .iter()
            .find(|c| c.type_ == "Programmed")
            .unwrap();
        assert_eq!(prog1_dyn.status, "False");
        assert_eq!(prog1_dyn.reason, "NoResources");
        assert_eq!(prog1_dyn.observed_generation, Some(dyn_gen));

        svcs_api
            .delete(&svc1_name, &DeleteParams::default())
            .await
            .unwrap();
        let mut rx1 = store.events.subscribe();
        crate::reconcilers::service::forget(&store, ns, &svc1_name);
        let (_, ev1) = rx1.try_recv().unwrap();
        assert_eq!(
            crate::triggers::gateways_for(&ev1, &[Arc::new(gw1.clone())], &store).len(),
            1
        );
        let act_recovered1 =
            reconcile_gateway_with_template(Arc::new(live_gw1_dyn), Arc::clone(&ctx), &tpl)
                .await
                .unwrap();
        assert_eq!(act_recovered1, Action::requeue(Duration::from_secs(1)));
        assert!(store.static_address_conflicts.is_empty());
        let owned_svc1 = svcs_api.get(&svc1_name).await.unwrap();
        assert_ne!(
            owned_svc1.metadata.uid.as_deref(),
            Some(foreign_uid.as_str())
        );
        assert_eq!(
            owned_svc1
                .metadata
                .owner_references
                .as_ref()
                .and_then(|r| r.first())
                .map(|r| r.uid.as_str()),
            Some(gw1_uid.as_str())
        );
        let owned_ports1: Vec<i32> = owned_svc1
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.port)
            .collect();
        assert_eq!(owned_ports1, vec![80, 81]);

        let dep1_name = provisioner::object_name("gw-unowned", &gw1_uid);
        let _ = deps_api.delete(&dep1_name, &DeleteParams::default()).await;
        let _ = svcs_api.delete(&svc1_name, &DeleteParams::default()).await;
        let _ = gws_api.delete("gw-unowned", &DeleteParams::default()).await;
            store.static_address_conflicts.clear();
        })
        .await;

        // --- Scenario 2: Removing ports and annotations on static Service prunes them cleanly ---
        Box::pin(async {
            let gw2_created = gws_api
                .patch(
                    "gw-prune",
                    &pp,
                    &Patch::Apply(serde_json::json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": { "name": "gw-prune", "namespace": ns },
                        "spec": {
                            "gatewayClassName": "minkgw",
                            "addresses": [{ "type": "IPAddress", "value": "10.96.0.45" }],
                            "infrastructure": {
                                "annotations": { "example.com/keep": "1" }
                            },
                            "listeners": [
                                { "name": "p80", "port": 80, "protocol": "HTTP" },
                                { "name": "p81", "port": 81, "protocol": "HTTP" }
                            ]
                        }
                    })),
                )
                .await
                .unwrap();
            let mut gw2_ref = provisioner::gateway_ref(
                &gw2_created,
                vec![
                    provisioner::ListenerPort {
                        port: 80,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                    provisioner::ListenerPort {
                        port: 81,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                ],
            )
            .unwrap();
            gw2_ref.static_addresses =
                provisioner::resolve_static_addresses(&gw2_created.spec.addresses, &tpl).unwrap();

            let svc2 = provisioner::apply(&client, &gw2_ref, &tpl)
                .await
                .unwrap()
                .service;
            let svc2_name = svc2.metadata.name.clone().unwrap();
            let managers2: Vec<&str> = svc2
                .metadata
                .managed_fields
                .iter()
                .flatten()
                .filter_map(|e| e.manager.as_deref())
                .collect();
            assert!(!managers2.contains(&SERVICE_CREATE_FIELD_MANAGER));
            assert!(managers2.contains(&FIELD_MANAGER));
            assert_eq!(
                svc2.metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get("example.com/keep"))
                    .map(String::as_str),
                Some("1")
            );

            // Update listeners to 80/82 and remove annotation.
            let mut gw2_upd = gw2_created.clone();
            gw2_upd.spec.infrastructure = Some(GatewayInfrastructure {
                labels: None,
                annotations: None,
                parameters_ref: None,
            });
            gw2_upd.spec.listeners = vec![
                Listener {
                    name: "p80".into(),
                    port: 80,
                    protocol: "HTTP".into(),
                    ..Default::default()
                },
                Listener {
                    name: "p82".into(),
                    port: 82,
                    protocol: "HTTP".into(),
                    ..Default::default()
                },
            ];
            let mut gw2_ref_upd = provisioner::gateway_ref(
                &gw2_upd,
                vec![
                    provisioner::ListenerPort {
                        port: 80,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                    provisioner::ListenerPort {
                        port: 82,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                ],
            )
            .unwrap();
            gw2_ref_upd.static_addresses =
                provisioner::resolve_static_addresses(&gw2_upd.spec.addresses, &tpl).unwrap();

            provisioner::apply(&client, &gw2_ref_upd, &tpl)
                .await
                .unwrap();
            let live_svc2 = svcs_api.get(&svc2_name).await.unwrap();
            let live_ports2: Vec<i32> = live_svc2
                .spec
                .as_ref()
                .unwrap()
                .ports
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| p.port)
                .collect();
            assert_eq!(live_ports2, vec![80, 82], "port 81 must be pruned");
            assert!(
                live_svc2
                    .metadata
                    .annotations
                    .as_ref()
                    .is_none_or(|a| !a.contains_key("example.com/keep")),
                "removed annotation must be pruned"
            );
            assert_eq!(
                live_svc2.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.45")
            );

            // Dynamic transition keeps 10.96.0.45 and prunes port 82 when only port 80 remains.
            gw2_ref_upd.ports = vec![provisioner::ListenerPort {
                port: 80,
                protocol: provisioner::L4Protocol::Tcp,
            }];
            gw2_ref_upd.static_addresses.clear();
            provisioner::apply(&client, &gw2_ref_upd, &tpl)
                .await
                .unwrap();
            let dyn_svc2 = svcs_api.get(&svc2_name).await.unwrap();
            let dyn_ports2: Vec<i32> = dyn_svc2
                .spec
                .as_ref()
                .unwrap()
                .ports
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| p.port)
                .collect();
            assert_eq!(dyn_ports2, vec![80]);
            assert_eq!(
                dyn_svc2.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.45")
            );

            let dep2_name =
                provisioner::object_name("gw-prune", gw2_created.metadata.uid.as_deref().unwrap());
            let _ = deps_api.delete(&dep2_name, &DeleteParams::default()).await;
            let _ = svcs_api.delete(&svc2_name, &DeleteParams::default()).await;
            let _ = gws_api.delete("gw-prune", &DeleteParams::default()).await;
        })
        .await;

        // --- Scenario 3: Conflicting replacement IP keeps working Service and recovers automatically when freed ---
        Box::pin(async {
            svcs_api
                .create(
                    &create_pp,
                    &serde_json::from_value(serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": { "name": "competing-svc", "namespace": ns },
                        "spec": {
                            "type": "ClusterIP",
                            "clusterIP": "10.96.0.46",
                            "ports": [{ "name": "http", "port": 80, "protocol": "TCP" }]
                        }
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();

            let gw3 = gws_api
                .patch(
                    "gw-swap",
                    &pp,
                    &Patch::Apply(serde_json::json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": { "name": "gw-swap", "namespace": ns },
                        "spec": {
                            "gatewayClassName": "minkgw",
                            "addresses": [{ "type": "IPAddress", "value": "10.96.0.47" }],
                            "listeners": [
                                { "name": "udp", "port": 5353, "protocol": "UDP" }
                            ]
                        }
                    })),
                )
                .await
                .unwrap();
            let gw3_uid = gw3.metadata.uid.as_deref().unwrap().to_string();
            let svc3_name = provisioner::service_object_name("gw-swap", &gw3_uid);

            let act_init = reconcile_gateway_with_template(Arc::new(gw3), Arc::clone(&ctx), &tpl)
                .await
                .unwrap();
            assert_eq!(
                act_init,
                Action::requeue(Duration::from_secs(1)),
                "initial reconcile must withhold readiness until Service UID and EndpointSlice are observed"
            );
            let init_svc3 = svcs_api.get(&svc3_name).await.unwrap();
            assert_eq!(
                init_svc3.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.47")
            );
            crate::reconcilers::service::reconcile_service_inner(&init_svc3, &store).unwrap();
            store.update_endpointslice(ns, "gw-swap-eps", &svc3_name, vec![], crate::store::SliceEndpoints { owner_service_uid: init_svc3.metadata.uid.clone(), ports: std::collections::BTreeMap::from([(
                    5353,
                    vec![BackendEndpoint {
                        address: "10.0.0.5".into(),
                        port: 5353,
                    }],
                )]), port_names: Default::default() });
            let gw3_ready = gws_api.get("gw-swap").await.unwrap();
            let act_init_ready =
                reconcile_gateway_with_template(Arc::new(gw3_ready), Arc::clone(&ctx), &tpl)
                    .await
                    .unwrap();
            assert_eq!(act_init_ready, Action::await_change());

            // Update Gateway to already-allocated 10.96.0.46.
            let gw3_gen2 = gws_api
                .patch(
                    "gw-swap",
                    &pp,
                    &Patch::Apply(serde_json::json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": { "name": "gw-swap", "namespace": ns },
                        "spec": {
                            "gatewayClassName": "minkgw",
                            "addresses": [{ "type": "IPAddress", "value": "10.96.0.46" }],
                            "listeners": [
                                { "name": "udp", "port": 5353, "protocol": "UDP" }
                            ]
                        }
                    })),
                )
                .await
                .unwrap();

            let act_conflict =
                reconcile_gateway_with_template(Arc::new(gw3_gen2.clone()), Arc::clone(&ctx), &tpl)
                    .await
                    .unwrap();
            assert_eq!(act_conflict, Action::requeue(Duration::from_secs(2)));

            // Working Service 10.96.0.47 MUST still exist while Gateway shows AddressNotUsable!
            let working_svc3 = svcs_api.get(&svc3_name).await.unwrap();
            assert_eq!(
                working_svc3.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.47")
            );
            let live_gw3 = gws_api.get("gw-swap").await.unwrap();
            let prog3 = live_gw3
                .status
                .as_ref()
                .unwrap()
                .conditions
                .iter()
                .find(|c| c.type_ == "Programmed")
                .unwrap();
            assert_eq!(prog3.status, "False");
            assert_eq!(prog3.reason, "AddressNotUsable");

            // Free competing Service without editing Gateway -> Service deletion triggers recovery!
            svcs_api
                .delete("competing-svc", &DeleteParams::default())
                .await
                .unwrap();
            let mut rx = store.events.subscribe();
            crate::reconcilers::service::forget(&store, ns, "competing-svc");
            let (_, ev) = rx.try_recv().unwrap();
            let gw_slice = [Arc::new(gw3_gen2.clone())];
            let woken = crate::triggers::gateways_for(&ev, &gw_slice, &store);
            assert_eq!(woken.len(), 1);

            let act_recovered =
                reconcile_gateway_with_template(Arc::new(live_gw3), Arc::clone(&ctx), &tpl)
                    .await
                    .unwrap();
            assert_eq!(
                act_recovered,
                Action::requeue(Duration::from_secs(1)),
                "replacement Service must withhold readiness until its UID and EndpointSlice are observed"
            );
            assert!(store.static_address_conflicts.is_empty());

            let recovered_svc3 = svcs_api.get(&svc3_name).await.unwrap();
            assert_eq!(
                recovered_svc3.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.46")
            );
            assert_ne!(recovered_svc3.metadata.uid, init_svc3.metadata.uid);
            crate::reconcilers::service::reconcile_service_inner(&recovered_svc3, &store).unwrap();
            store.update_endpointslice(ns, "gw-swap-eps-2", &svc3_name, vec![], crate::store::SliceEndpoints { owner_service_uid: recovered_svc3.metadata.uid.clone(), ports: std::collections::BTreeMap::from([(
                    5353,
                    vec![BackendEndpoint {
                        address: "10.0.0.6".into(),
                        port: 5353,
                    }],
                )]), port_names: Default::default() });
            let gw3_recovered = gws_api.get("gw-swap").await.unwrap();
            let act_recovered_ready =
                reconcile_gateway_with_template(Arc::new(gw3_recovered), Arc::clone(&ctx), &tpl)
                    .await
                    .unwrap();
            assert_eq!(act_recovered_ready, Action::await_change());

            let dep3_name = provisioner::object_name("gw-swap", &gw3_uid);
            let _ = deps_api.delete(&dep3_name, &DeleteParams::default()).await;
            let _ = svcs_api.delete(&svc3_name, &DeleteParams::default()).await;
            let _ = gws_api.delete("gw-swap", &DeleteParams::default()).await;
        })
        .await;

        // --- Scenario 4: ValidatingAdmissionPolicy 403 on dry-run preflight preserves working Service UID and IP ---
        Box::pin(async {
            let vap_name = "minkgw-deny-service-ip-10-96-0-44";
        let vapb_name = "minkgw-deny-service-ip-10-96-0-44-binding";

        let vap: ValidatingAdmissionPolicy = serde_json::from_value(serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": vap_name },
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["services"]
                    }]
                },
                "validations": [{
                    "expression": "!(has(object.spec.clusterIP) && object.spec.clusterIP == '10.96.0.44')",
                    "message": "clusterIP 10.96.0.44 denied by admission policy",
                    "reason": "Forbidden"
                }]
            }
        }))
        .unwrap();
        vap_api.create(&create_pp, &vap).await.unwrap();
        let vapb: ValidatingAdmissionPolicyBinding = serde_json::from_value(serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": vapb_name },
            "spec": {
                "policyName": vap_name,
                "validationActions": ["Deny"]
            }
        }))
        .unwrap();
        vapb_api.create(&create_pp, &vapb).await.unwrap();

        // Wait briefly for apiserver admission plugin to synchronize the ValidatingAdmissionPolicy.
        let policy_probe: Service = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "generateName": "vap-ready-", "namespace": ns },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.0.44",
                "ports": [{ "port": 80, "protocol": "TCP" }]
            }
        }))
        .unwrap();
        let mut policy_active = false;
        for _ in 0..50 {
            match svcs_api.create(&dry_probe_pp, &policy_probe).await {
                Err(kube::Error::Api(ae)) if ae.code == 403 => {
                    policy_active = true;
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        assert!(
            policy_active,
            "ValidatingAdmissionPolicy did not become active in time"
        );

        let gw4 = gws_api
            .patch(
                "gw-admission",
                &pp,
                &Patch::Apply(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": "gw-admission", "namespace": ns },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "addresses": [{ "type": "IPAddress", "value": "10.96.0.41" }],
                        "listeners": [{ "name": "p80", "port": 80, "protocol": "HTTP" }]
                    }
                })),
            )
            .await
            .unwrap();
        let gw4_uid = gw4.metadata.uid.as_deref().unwrap().to_string();
        let svc4_name = provisioner::service_object_name("gw-admission", &gw4_uid);
        let mut gw4_ref = provisioner::gateway_ref(
            &gw4,
            vec![provisioner::ListenerPort {
                port: 80,
                protocol: provisioner::L4Protocol::Tcp,
            }],
        )
        .unwrap();
        gw4_ref.static_addresses =
            provisioner::resolve_static_addresses(&gw4.spec.addresses, &tpl).unwrap();
        let svc4_orig = provisioner::apply(&client, &gw4_ref, &tpl).await.unwrap().service;
        let svc4_orig_uid = svc4_orig.metadata.uid.clone().unwrap();
        assert_eq!(
            svc4_orig.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.96.0.41")
        );

        // Request 10.96.0.44 while ValidatingAdmissionPolicy denies CREATE for that IP:
        // must fail cleanly with 403 without deleting the working 10.96.0.41 Service.
        gw4_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
            value: "10.96.0.44".into(),
            ip: "10.96.0.44".parse().unwrap(),
        }];
        let adm_err = provisioner::apply(&client, &gw4_ref, &tpl)
            .await
            .unwrap_err();
        assert!(matches!(
            adm_err,
            provisioner::ProvisionError::Kube(kube::Error::Api(ref ae)) if ae.code == 403
        ));
        let svc4_after = svcs_api.get(&svc4_name).await.unwrap();
        assert_eq!(
            svc4_after.metadata.uid.as_deref(),
            Some(svc4_orig_uid.as_str()),
            "working Service must NOT be deleted when dry-run admission denies replacement with 403"
        );
        assert_eq!(
            svc4_after.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.96.0.41")
        );

        let dep4_name = provisioner::object_name("gw-admission", &gw4_uid);
        let _ = deps_api.delete(&dep4_name, &DeleteParams::default()).await;
        let _ = svcs_api.delete(&svc4_name, &DeleteParams::default()).await;
        let _ = gws_api
            .delete("gw-admission", &DeleteParams::default())
            .await;
        let _ = vapb_api.delete(vapb_name, &DeleteParams::default()).await;
        let _ = vap_api.delete(vap_name, &DeleteParams::default()).await;

        // Wait briefly for policy removal before Scenario 5 uses 10.96.0.44.
            for _ in 0..50 {
                if svcs_api.create(&dry_probe_pp, &policy_probe).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;

        // --- Scenario 5: NodePort replacement preserves allocated nodePorts across IP change and port pruning ---
        Box::pin(async {
            let mut tpl_np = tpl.clone();
            tpl_np.service_type = "NodePort".into();
            let gw5 = gws_api
                .patch(
                    "gw-nodeport",
                    &pp,
                    &Patch::Apply(serde_json::json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": { "name": "gw-nodeport", "namespace": ns },
                        "spec": {
                            "gatewayClassName": "minkgw",
                            "addresses": [{ "type": "IPAddress", "value": "10.96.0.42" }],
                            "listeners": [
                                { "name": "p80", "port": 80, "protocol": "HTTP" },
                                { "name": "p82", "port": 82, "protocol": "HTTP" }
                            ]
                        }
                    })),
                )
                .await
                .unwrap();
            let gw5_uid = gw5.metadata.uid.as_deref().unwrap().to_string();
            let svc5_name = provisioner::service_object_name("gw-nodeport", &gw5_uid);
            let mut gw5_ref = provisioner::gateway_ref(
                &gw5,
                vec![
                    provisioner::ListenerPort {
                        port: 80,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                    provisioner::ListenerPort {
                        port: 82,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                ],
            )
            .unwrap();
            gw5_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
                value: "10.96.0.42".into(),
                ip: "10.96.0.42".parse().unwrap(),
            }];

            let svc5_init = provisioner::apply(&client, &gw5_ref, &tpl_np)
                .await
                .unwrap()
                .service;
            assert_eq!(
                svc5_init.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.42")
            );
            let init_ports = svc5_init.spec.as_ref().unwrap().ports.as_ref().unwrap();
            let np80 = init_ports
                .iter()
                .find(|p| p.port == 80)
                .and_then(|p| p.node_port)
                .expect("listener 80 must get a nodePort");
            let np82 = init_ports
                .iter()
                .find(|p| p.port == 82)
                .and_then(|p| p.node_port)
                .expect("listener 82 must get a nodePort");

            // Switch static IP .42 -> .44: nodePorts for ports 80 and 82 must stay identical.
            gw5_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
                value: "10.96.0.44".into(),
                ip: "10.96.0.44".parse().unwrap(),
            }];
            let svc5_swapped = provisioner::apply(&client, &gw5_ref, &tpl_np)
                .await
                .unwrap()
                .service;
            assert_eq!(
                svc5_swapped.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.44")
            );
            let swapped_ports = svc5_swapped.spec.as_ref().unwrap().ports.as_ref().unwrap();
            assert_eq!(
                swapped_ports
                    .iter()
                    .find(|p| p.port == 80)
                    .and_then(|p| p.node_port),
                Some(np80)
            );
            assert_eq!(
                swapped_ports
                    .iter()
                    .find(|p| p.port == 82)
                    .and_then(|p| p.node_port),
                Some(np82)
            );

            // Drop port 82 while keeping 10.96.0.44: port 82 is pruned and port 80 retains np80.
            gw5_ref.ports = vec![provisioner::ListenerPort {
                port: 80,
                protocol: provisioner::L4Protocol::Tcp,
            }];
            let svc5_pruned = provisioner::apply(&client, &gw5_ref, &tpl_np)
                .await
                .unwrap()
                .service;
            let pruned_ports = svc5_pruned.spec.as_ref().unwrap().ports.as_ref().unwrap();
            assert_eq!(pruned_ports.len(), 1);
            assert_eq!(pruned_ports[0].port, 80);
            assert_eq!(pruned_ports[0].node_port, Some(np80));

            let dep5_name = provisioner::object_name("gw-nodeport", &gw5_uid);
            let _ = deps_api.delete(&dep5_name, &DeleteParams::default()).await;
            let _ = svcs_api.delete(&svc5_name, &DeleteParams::default()).await;
            let _ = gws_api
                .delete("gw-nodeport", &DeleteParams::default())
                .await;
        })
        .await;

        // --- Scenario 6: Admission rejection targeting generated Service name + new port restores prior IP, ports, and selector ---
        Box::pin(async {
        let vap6_name = "minkgw-deny-sample-port-82";
        let vapb6_name = "minkgw-deny-sample-port-82-binding";
        let vap6: ValidatingAdmissionPolicy = serde_json::from_value(serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": vap6_name },
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["services"]
                    }]
                },
                "validations": [{
                    "expression": "!(object.metadata.name.startsWith('minkgw-sample-') && object.spec.ports.exists(p, p.port == 82))",
                    "message": "minkgw-sample Service with port 82 denied by admission policy",
                    "reason": "Forbidden"
                }]
            }
        }))
        .unwrap();
        vap_api.create(&create_pp, &vap6).await.unwrap();
        let vapb6: ValidatingAdmissionPolicyBinding = serde_json::from_value(serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": vapb6_name },
            "spec": {
                "policyName": vap6_name,
                "validationActions": ["Deny"]
            }
        }))
        .unwrap();
        vapb_api.create(&create_pp, &vapb6).await.unwrap();

        let policy6_probe: Service = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "minkgw-sample-policy-probe", "namespace": ns },
            "spec": {
                "type": "ClusterIP",
                "ports": [{ "port": 82, "protocol": "TCP" }]
            }
        }))
        .unwrap();
        let mut policy6_active = false;
        for _ in 0..50 {
            match svcs_api.create(&dry_probe_pp, &policy6_probe).await {
                Err(kube::Error::Api(ae)) if ae.code == 403 => {
                    policy6_active = true;
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        assert!(
            policy6_active,
            "ValidatingAdmissionPolicy for Scenario 6 did not become active in time"
        );

        let gw6 = gws_api
            .patch(
                "sample",
                &pp,
                &Patch::Apply(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": "sample", "namespace": ns },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "addresses": [{ "type": "IPAddress", "value": "10.96.0.41" }],
                        "listeners": [
                            { "name": "p80", "port": 80, "protocol": "HTTP" },
                            { "name": "p81", "port": 81, "protocol": "HTTP" }
                        ]
                    }
                })),
            )
            .await
            .unwrap();
        let gw6_gen1 = gw6.metadata.generation.unwrap();
        let gw6_uid = gw6.metadata.uid.as_deref().unwrap().to_string();
        let svc6_name = provisioner::service_object_name("sample", &gw6_uid);
        let act6_init = reconcile_gateway_with_template(Arc::new(gw6), Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(act6_init, Action::requeue(Duration::from_secs(1)));
        let svc6_orig = svcs_api.get(&svc6_name).await.unwrap();
        assert_eq!(
            svc6_orig.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.96.0.41")
        );

        // Update both IP (.41 -> .44) and listeners (80/81 -> 80/82):
        // probe passes (generateName doesn't match), real POST gets 403 -> rollback restores 10.96.0.41 + ports 80/81 + selector,
        // updates Programmed=False/NoResources at gen2, and suppresses repeat deletes on re-reconciles!
        let gw6_gen2 = gws_api
            .patch(
                "sample",
                &pp,
                &Patch::Apply(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": "sample", "namespace": ns },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "addresses": [{ "type": "IPAddress", "value": "10.96.0.44" }],
                        "listeners": [
                            { "name": "p80", "port": 80, "protocol": "HTTP" },
                            { "name": "p82", "port": 82, "protocol": "HTTP" }
                        ]
                    }
                })),
            )
            .await
            .unwrap();
        let gen6_2 = gw6_gen2.metadata.generation.unwrap();
        assert!(gen6_2 > gw6_gen1);

        let act6_fail = reconcile_gateway_with_template(Arc::new(gw6_gen2), Arc::clone(&ctx), &tpl)
            .await
            .unwrap();
        assert_eq!(
            act6_fail,
            Action::requeue(Duration::from_secs(30)),
            "expected 30s backoff requeue after admission 403 rollback, got {act6_fail:?}"
        );

        let svc6_restored = svcs_api.get(&svc6_name).await.unwrap();
        let restored6_uid = svc6_restored.metadata.uid.clone().unwrap();
        assert_eq!(
            svc6_restored.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.96.0.41")
        );
        let restored_ports6: Vec<i32> = svc6_restored
            .spec
            .as_ref()
            .unwrap()
            .ports
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.port)
            .collect();
        assert_eq!(restored_ports6, vec![80, 81]);
        assert_eq!(
            svc6_restored.spec.as_ref().unwrap().selector.as_ref(),
            svc6_orig.spec.as_ref().unwrap().selector.as_ref()
        );
        let managers6: Vec<&str> = svc6_restored
            .metadata
            .managed_fields
            .iter()
            .flatten()
            .filter_map(|e| e.manager.as_deref())
            .collect();
        assert!(!managers6.contains(&SERVICE_CREATE_FIELD_MANAGER));
        assert!(managers6.contains(&FIELD_MANAGER));

        let live_gw6_gen2 = gws_api.get("sample").await.unwrap();
        let prog6 = live_gw6_gen2
            .status
            .as_ref()
            .unwrap()
            .conditions
            .iter()
            .find(|c| c.type_ == "Programmed")
            .unwrap();
        assert_eq!(prog6.status, "False");
        assert_eq!(prog6.reason, "NoResources");
        assert_eq!(prog6.observed_generation, Some(gen6_2));

        // Reprocessing the restored Service 5 times (watch burst) MUST keep its UID completely stable!
        for _ in 0..5 {
            let gw6_cur = gws_api.get("sample").await.unwrap();
            let act_suppressed =
                reconcile_gateway_with_template(Arc::new(gw6_cur), Arc::clone(&ctx), &tpl)
                    .await
                    .unwrap();
            assert_ne!(
                act_suppressed,
                Action::await_change(),
                "expected suppressed backoff requeue, got {act_suppressed:?}"
            );
            assert_ne!(
                act_suppressed,
                Action::requeue(Duration::from_secs(1)),
                "expected backoff delay rather than 1s probe requeue, got {act_suppressed:?}"
            );
            assert!(
                matches!(
                    ctx.store
                        .service_replacements
                        .get(&NamespacedName {
                            namespace: ns.to_string(),
                            name: "sample".to_string(),
                        })
                        .as_deref(),
                    Some(provisioner::ServiceReplacementState::RestoredBackoff {
                        restored_uid,
                        attempts: 1,
                        ..
                    }) if restored_uid == &restored6_uid
                ),
                "expected RestoredBackoff attempts=1 targeting restored UID during watch burst"
            );
            let cur_svc6 = svcs_api.get(&svc6_name).await.unwrap();
            assert_eq!(
                cur_svc6.metadata.uid.as_deref(),
                Some(restored6_uid.as_str()),
                "reprocessing restored Service must NOT delete and recreate it during backoff"
            );
            assert_eq!(
                cur_svc6.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.41")
            );
        }

        // Fix Gateway by dropping denied port 82 while keeping 10.96.0.44 -> recovers immediately!
        let gw6_gen3 = gws_api
            .patch(
                "sample",
                &pp,
                &Patch::Apply(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": "sample", "namespace": ns },
                    "spec": {
                        "gatewayClassName": "minkgw",
                        "addresses": [{ "type": "IPAddress", "value": "10.96.0.44" }],
                        "listeners": [
                            { "name": "p80", "port": 80, "protocol": "HTTP" },
                            { "name": "p81", "port": 81, "protocol": "HTTP" }
                        ]
                    }
                })),
            )
            .await
            .unwrap();
        let act6_fixed =
            reconcile_gateway_with_template(Arc::new(gw6_gen3), Arc::clone(&ctx), &tpl)
                .await
                .unwrap();
        assert_eq!(act6_fixed, Action::requeue(Duration::from_secs(1)));
        assert!(store.service_replacements.is_empty());
        let svc6_fixed = svcs_api.get(&svc6_name).await.unwrap();
        assert_eq!(
            svc6_fixed.spec.as_ref().unwrap().cluster_ip.as_deref(),
            Some("10.96.0.44")
        );

        let dep6_name = provisioner::object_name("sample", &gw6_uid);
        let _ = deps_api.delete(&dep6_name, &DeleteParams::default()).await;
        let _ = svcs_api.delete(&svc6_name, &DeleteParams::default()).await;
        let _ = gws_api.delete("sample", &DeleteParams::default()).await;
        let _ = vapb_api.delete(vapb6_name, &DeleteParams::default()).await;
        let _ = vap_api.delete(vap6_name, &DeleteParams::default()).await;
            store.service_replacements.clear();
        })
        .await;

        // --- Scenario 7: Delayed NodePort deletion (finalizer cleared 1s after deletionTimestamp) preserves both nodePorts ---
        Box::pin(async {
            let mut tpl7 = tpl.clone();
            tpl7.service_type = "NodePort".into();
            let gw7 = gws_api
                .patch(
                    "gw-np-delay",
                    &pp,
                    &Patch::Apply(serde_json::json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": { "name": "gw-np-delay", "namespace": ns },
                        "spec": {
                            "gatewayClassName": "minkgw",
                            "addresses": [{ "type": "IPAddress", "value": "10.96.0.42" }],
                            "listeners": [
                                { "name": "p80", "port": 80, "protocol": "HTTP" },
                                { "name": "p81", "port": 81, "protocol": "HTTP" }
                            ]
                        }
                    })),
                )
                .await
                .unwrap();
            let gw7_uid = gw7.metadata.uid.as_deref().unwrap().to_string();
            let svc7_name = provisioner::service_object_name("gw-np-delay", &gw7_uid);
            let mut gw7_ref = provisioner::gateway_ref(
                &gw7,
                vec![
                    provisioner::ListenerPort {
                        port: 80,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                    provisioner::ListenerPort {
                        port: 81,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                ],
            )
            .unwrap();
            gw7_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
                value: "10.96.0.42".into(),
                ip: "10.96.0.42".parse().unwrap(),
            }];
            let svc7_init = provisioner::apply(&client, &gw7_ref, &tpl7)
                .await
                .unwrap()
                .service;
            let svc7_init_uid = svc7_init.metadata.uid.clone().unwrap();
            let init7_ports = svc7_init.spec.as_ref().unwrap().ports.as_ref().unwrap();
            let np7_80 = init7_ports
                .iter()
                .find(|p| p.port == 80)
                .and_then(|p| p.node_port)
                .unwrap();
            let np7_81 = init7_ports
                .iter()
                .find(|p| p.port == 81)
                .and_then(|p| p.node_port)
                .unwrap();

            svcs_api
                .patch(
                    &svc7_name,
                    &PatchParams::default(),
                    &Patch::Merge(serde_json::json!({
                        "metadata": { "finalizers": ["minkgw.dev/test-hold"] }
                    })),
                )
                .await
                .unwrap();

            let svcs_bg = svcs_api.clone();
            let svc7_name_bg = svc7_name.clone();
            let releaser = tokio::spawn(async move {
                loop {
                    if let Ok(Some(s)) = svcs_bg.get_opt(&svc7_name_bg).await
                        && s.metadata.deletion_timestamp.is_some()
                    {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        svcs_bg
                            .patch(
                                &svc7_name_bg,
                                &PatchParams::default(),
                                &Patch::Merge(serde_json::json!({
                                    "metadata": { "finalizers": [] }
                                })),
                            )
                            .await
                            .unwrap();
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });

            gw7_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
                value: "10.96.0.44".into(),
                ip: "10.96.0.44".parse().unwrap(),
            }];
            let svc7_swapped = provisioner::apply(&client, &gw7_ref, &tpl7)
                .await
                .unwrap()
                .service;
            releaser.await.unwrap();

            assert_ne!(
                svc7_swapped.metadata.uid.as_deref(),
                Some(svc7_init_uid.as_str())
            );
            assert_eq!(
                svc7_swapped.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.44")
            );
            let swapped7_ports = svc7_swapped.spec.as_ref().unwrap().ports.as_ref().unwrap();
            assert_eq!(
                swapped7_ports
                    .iter()
                    .find(|p| p.port == 80)
                    .and_then(|p| p.node_port),
                Some(np7_80)
            );
            assert_eq!(
                swapped7_ports
                    .iter()
                    .find(|p| p.port == 81)
                    .and_then(|p| p.node_port),
                Some(np7_81)
            );

            let dep7_name = provisioner::object_name("gw-np-delay", &gw7_uid);
            let _ = deps_api.delete(&dep7_name, &DeleteParams::default()).await;
            let _ = svcs_api.delete(&svc7_name, &DeleteParams::default()).await;
            let _ = gws_api
                .delete("gw-np-delay", &DeleteParams::default())
                .await;
        })
        .await;

        // --- Scenario 8: Cross-reconcile delayed NodePort deletion finishes (GET 404) and still preserves both nodePorts ---
        Box::pin(async {
            let store8 = crate::store::ConfigStore::new();
            let mut tpl8 = tpl.clone();
            tpl8.service_type = "NodePort".into();
            let gw8 = gws_api
                .patch(
                    "gw-np-xrec",
                    &pp,
                    &Patch::Apply(serde_json::json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": { "name": "gw-np-xrec", "namespace": ns },
                        "spec": {
                            "gatewayClassName": "minkgw",
                            "addresses": [{ "type": "IPAddress", "value": "10.96.0.45" }],
                            "listeners": [
                                { "name": "p80", "port": 80, "protocol": "HTTP" },
                                { "name": "p81", "port": 81, "protocol": "HTTP" }
                            ]
                        }
                    })),
                )
                .await
                .unwrap();
            let gw8_uid = gw8.metadata.uid.as_deref().unwrap().to_string();
            let svc8_name = provisioner::service_object_name("gw-np-xrec", &gw8_uid);
            let mut gw8_ref = provisioner::gateway_ref(
                &gw8,
                vec![
                    provisioner::ListenerPort {
                        port: 80,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                    provisioner::ListenerPort {
                        port: 81,
                        protocol: provisioner::L4Protocol::Tcp,
                    },
                ],
            )
            .unwrap();
            gw8_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
                value: "10.96.0.45".into(),
                ip: "10.96.0.45".parse().unwrap(),
            }];
            let svc8_init = provisioner::apply_with_store(&client, &store8, &gw8_ref, &tpl8)
                .await
                .unwrap()
                .service;
            let svc8_init_uid = svc8_init.metadata.uid.clone().unwrap();
            let init8_ports = svc8_init.spec.as_ref().unwrap().ports.as_ref().unwrap();
            let np8_80 = init8_ports
                .iter()
                .find(|p| p.port == 80)
                .and_then(|p| p.node_port)
                .unwrap();
            let np8_81 = init8_ports
                .iter()
                .find(|p| p.port == 81)
                .and_then(|p| p.node_port)
                .unwrap();

            svcs_api
                .patch(
                    &svc8_name,
                    &PatchParams::default(),
                    &Patch::Merge(serde_json::json!({
                        "metadata": { "finalizers": ["minkgw.dev/test-hold"] }
                    })),
                )
                .await
                .unwrap();

            gw8_ref.static_addresses = vec![provisioner::RequestedStaticAddress {
                value: "10.96.0.46".into(),
                ip: "10.96.0.46".parse().unwrap(),
            }];
            let term_res = provisioner::apply_with_store_delete_wait(
                &client,
                &store8,
                &gw8_ref,
                &tpl8,
                Duration::from_millis(200),
                Duration::from_millis(50),
            )
            .await;
            assert!(
                matches!(
                    term_res,
                    Err(provisioner::ProvisionError::ServiceTerminating { .. })
                ),
                "expected ServiceTerminating when finalizer outlives delete wait, got {term_res:?}"
            );
            assert!(
                !store8.service_replacements.is_empty(),
                "PendingDeletion state must remain in store after ServiceTerminating"
            );

            // Now clear the finalizer and wait until the old Service completely disappears (GET -> 404).
            svcs_api
                .patch(
                    &svc8_name,
                    &PatchParams::default(),
                    &Patch::Merge(serde_json::json!({
                        "metadata": { "finalizers": [] }
                    })),
                )
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if svcs_api.get_opt(&svc8_name).await.unwrap().is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("old Service should finish deleting after finalizer removal");

            let svc8_swapped = provisioner::apply_with_store(&client, &store8, &gw8_ref, &tpl8)
                .await
                .unwrap()
                .service;
            assert_ne!(
                svc8_swapped.metadata.uid.as_deref(),
                Some(svc8_init_uid.as_str())
            );
            assert_eq!(
                svc8_swapped.spec.as_ref().unwrap().cluster_ip.as_deref(),
                Some("10.96.0.46")
            );
            let swapped8_ports = svc8_swapped.spec.as_ref().unwrap().ports.as_ref().unwrap();
            assert_eq!(
                swapped8_ports
                    .iter()
                    .find(|p| p.port == 80)
                    .and_then(|p| p.node_port),
                Some(np8_80)
            );
            assert_eq!(
                swapped8_ports
                    .iter()
                    .find(|p| p.port == 81)
                    .and_then(|p| p.node_port),
                Some(np8_81)
            );
            assert!(
                store8.service_replacements.is_empty(),
                "PendingDeletion state should be cleared after replacement succeeds"
            );

            let dep8_name = provisioner::object_name("gw-np-xrec", &gw8_uid);
            let _ = deps_api.delete(&dep8_name, &DeleteParams::default()).await;
            let _ = svcs_api.delete(&svc8_name, &DeleteParams::default()).await;
            let _ = gws_api.delete("gw-np-xrec", &DeleteParams::default()).await;
        })
        .await;
    }

    /// Kubernetes reports on the Deployment why it cannot start pods. Whoever made
    /// the Gateway looks at its status, and may not know of the Deployment.
    #[tokio::test]
    async fn a_gateway_without_a_data_plane_says_why_its_pods_do_not_start() {
        use kube::client::Body;
        use std::sync::Mutex;

        let forbidden = r#"pods "gw-1" is forbidden: violates PodSecurity "restricted:latest""#;
        let refused = json!([
            { "type": "Progressing", "status": "True", "reason": "NewReplicaSetCreated" },
            {
                "type": "ReplicaFailure", "status": "True", "reason": "FailedCreate",
                "message": forbidden
            },
        ]);
        let late = json!([
            { "type": "Available", "status": "False", "message": "no minimum availability" },
            {
                "type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded",
                "message": "ReplicaSet \"gw-1\" has timed out progressing."
            },
        ]);
        let starting = json!([
            { "type": "Available", "status": "False", "message": "no minimum availability" },
            { "type": "Progressing", "status": "True", "message": "is progressing" },
        ]);
        let waiting = "Waiting for a data plane to apply the current configuration";
        for (conditions, reason, message) in [
            (refused, "NoResources", forbidden),
            (late, "NoResources", "has timed out progressing"),
            (starting, "Pending", waiting),
            (json!(null), "Pending", waiting),
        ] {
            let statuses = Arc::new(Mutex::new(Vec::new()));
            let written = Arc::clone(&statuses);
            let api = tower::service_fn(move |req: http::Request<Body>| {
                let (written, conditions) = (Arc::clone(&written), conditions.clone());
                async move {
                    let path = req.uri().path().to_string();
                    let is_get = req.method() == http::Method::GET;
                    let body = req.into_body().collect_bytes().await.unwrap();
                    let mut object: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    if path.ends_with("/status") {
                        written.lock().unwrap().push(object["status"].clone());
                        object["spec"] = json!({ "gatewayClassName": "minkgw", "listeners": [] });
                    } else if path.contains("/deployments") {
                        object["status"] = json!({ "conditions": conditions });
                    } else if path.contains("/services") {
                        object["spec"]["clusterIP"] = json!("10.96.1.10");
                    }
                    if is_get {
                        object = json!({
                            "apiVersion": "v1", "kind": "Status", "status": "Failure",
                            "reason": "NotFound", "code": 404
                        });
                    } else {
                        object["metadata"]["uid"] = json!("uid-of-it");
                        object["metadata"]["resourceVersion"] = json!("1");
                    }
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(if is_get { 404 } else { 200 })
                            .body(Body::from(object.to_string().into_bytes()))
                            .unwrap(),
                    )
                }
            });
            let store = Arc::new(ConfigStore::new());
            store.gateway_classes.insert(
                "minkgw".into(),
                crate::store::GatewayClassState {
                    accepted: true,
                    ..Default::default()
                },
            );
            let ctx = Arc::new(ReconcileContext {
                store,
                client: kube::Client::new(api, "default"),
            });
            let mut template = crate::reconcilers::provisioner::DataplaneTemplate::from_env();
            template.grpc_tls_secret = None;
            let gw = Arc::new(make_pure_gw("infra", "gw", "minkgw", "uid-1", 1, false));
            reconcile_gateway_with_template(gw, ctx, &template)
                .await
                .unwrap();

            let statuses = statuses.lock().unwrap();
            let conditions = statuses.last().unwrap()["conditions"].as_array().unwrap();
            let programmed = conditions.iter().find(|c| c["type"] == "Programmed");
            let programmed = programmed.unwrap();
            assert_eq!(programmed["status"], "False");
            assert_eq!(programmed["reason"], reason);
            let text = programmed["message"].as_str().unwrap();
            assert!(text.contains(message), "{text}");
        }
    }

    #[tokio::test]
    async fn mip0002_reconcile_gateway_existing_deployment_and_deleted_class_lkg() {
        use kube::client::Body;
        use std::sync::{Arc as StdArc, Mutex};

        let store = StdArc::new(ConfigStore::new());
        let existing_deploy_owner = StdArc::new(Mutex::new(None::<(String, String)>));
        let status_patches = StdArc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let deploy_gets = StdArc::new(std::sync::atomic::AtomicUsize::new(0));
        let deploy_writes = StdArc::new(std::sync::atomic::AtomicUsize::new(0));

        let eo_srv = StdArc::clone(&existing_deploy_owner);
        let sp_srv = StdArc::clone(&status_patches);
        let dg_srv = StdArc::clone(&deploy_gets);
        let dw_srv = StdArc::clone(&deploy_writes);

        let svc_fn = tower::service_fn(move |req: http::Request<Body>| {
            let eo = StdArc::clone(&eo_srv);
            let sp = StdArc::clone(&sp_srv);
            let dg = StdArc::clone(&dg_srv);
            let dw = StdArc::clone(&dw_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let bytes = req.into_body().collect_bytes().await.unwrap();

                if path.contains("/deployments/") && method == http::Method::GET {
                    dg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some((owner_name, owner_uid)) = eo.lock().unwrap().clone() {
                        let deploy_name = path.rsplit('/').next().unwrap_or("minkgw-deploy");
                        return Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&json!({
                                        "apiVersion": "apps/v1",
                                        "kind": "Deployment",
                                        "metadata": {
                                            "name": deploy_name,
                                            "namespace": "ns-lkg-gw",
                                            "uid": "mock-deploy-uid",
                                            "resourceVersion": "1",
                                            "ownerReferences": [{
                                                "apiVersion": "gateway.networking.k8s.io/v1",
                                                "kind": "Gateway",
                                                "name": owner_name,
                                                "uid": owner_uid,
                                                "controller": true
                                            }]
                                        }
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap(),
                        );
                    }
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                        ))
                        .unwrap());
                }

                if path.contains("/deployments")
                    && matches!(
                        method,
                        http::Method::POST | http::Method::PATCH | http::Method::PUT
                    )
                {
                    dw.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }

                if path.ends_with("/status") && method == http::Method::PATCH {
                    let mut val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    sp.lock().unwrap().push(val["status"].clone());
                    val["spec"] = json!({ "gatewayClassName": "cls-ret", "listeners": [] });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                if path.contains("/secrets/")
                    || path.contains("/services/")
                    || path.contains("/poddisruptionbudgets/")
                    || path.contains("/horizontalpodautoscalers/")
                {
                    if method == http::Method::GET {
                        return Ok(http::Response::builder()
                            .status(404)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                            ))
                            .unwrap());
                    }
                    let mut val: serde_json::Value =
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                    val["metadata"]["uid"] = json!("mock-obj-uid");
                    val["metadata"]["resourceVersion"] = json!("1");
                    if path.contains("/services") {
                        val["spec"]["clusterIP"] = json!("10.96.1.10");
                    }
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&val).unwrap()))
                        .unwrap());
                }

                let mut val: serde_json::Value =
                    serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                val["metadata"]["uid"] = json!("mock-obj-uid");
                val["metadata"]["resourceVersion"] = json!("1");
                if path.ends_with("/services") {
                    val["spec"]["clusterIP"] = json!("10.96.1.10");
                }
                Ok(http::Response::builder()
                    .status(201)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&val).unwrap()))
                    .unwrap())
            }
        });

        let client = kube::Client::new(svc_fn, "default");
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client,
        });
        let tpl = crate::reconcilers::provisioner::DataplaneTemplate::from_env();

        let mk_gw = |name: &str, uid: &str, class_name: &str| -> StdArc<Gateway> {
            StdArc::new(
                serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": { "name": name, "namespace": "ns-lkg-gw", "uid": uid, "generation": 1 },
                    "spec": {
                        "gatewayClassName": class_name,
                        "listeners": [{ "name": "http", "port": 80, "protocol": "HTTP" }]
                    }
                }))
                .unwrap(),
            )
        };

        // 1. Deleted class + non-existing Gateway -> skipped without writing status.
        store.gateway_classes.insert(
            "cls-deleted".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 0,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Retained {
                    policy: None,
                    cm_rv: None,
                    enforce_digest: "default".into(),
                    audit_digest: "none".into(),
                    reason: "GatewayClassDeleted".into(),
                    message: "deleted".into(),
                },
            },
        );
        *existing_deploy_owner.lock().unwrap() = None;
        reconcile_gateway_with_template(
            mk_gw("gw-del-new", "uid-del-new", "cls-deleted"),
            StdArc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        assert_eq!(deploy_gets.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            status_patches.lock().unwrap().is_empty(),
            "new Gateway referencing deleted class must be skipped without status writes"
        );
        assert!(!store.gateways.contains_key(&NamespacedName {
            namespace: "ns-lkg-gw".into(),
            name: "gw-del-new".into(),
        }));

        // 2. Deleted class + existing Deployment controlled by Gateway UID -> adopted Accepted=True!
        *existing_deploy_owner.lock().unwrap() =
            Some(("gw-del-exist".into(), "uid-del-exist".into()));
        reconcile_gateway_with_template(
            mk_gw("gw-del-exist", "uid-del-exist", "cls-deleted"),
            StdArc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        assert!(store.gateways.contains_key(&NamespacedName {
            namespace: "ns-lkg-gw".into(),
            name: "gw-del-exist".into(),
        }));
        assert_eq!(
            store
                .provisioned_gateways
                .get(&NamespacedName {
                    namespace: "ns-lkg-gw".into(),
                    name: "gw-del-exist".into(),
                })
                .as_deref()
                .map(String::as_str),
            Some("uid-del-exist")
        );
        let st_del = status_patches.lock().unwrap().pop().unwrap();
        assert!(
            st_del["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "Accepted" && c["status"] == "True")
        );

        // 3. Retained (existing class InvalidParameters) + new Gateway -> stays False/InvalidGatewayClass across repeated reconciles.
        store.gateway_classes.insert(
            "cls-ret".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 2,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Retained {
                    policy: None,
                    cm_rv: None,
                    enforce_digest: "default".into(),
                    audit_digest: "none".into(),
                    reason: "InvalidParameters".into(),
                    message: "bad".into(),
                },
            },
        );
        *existing_deploy_owner.lock().unwrap() = None;
        let writes_before_ret_new = deploy_writes.load(std::sync::atomic::Ordering::SeqCst);
        for pass in 0..2 {
            reconcile_gateway_with_template(
                mk_gw("gw-ret-new", "uid-ret-new", "cls-ret"),
                StdArc::clone(&ctx),
                &tpl,
            )
            .await
            .unwrap();
            let st_ret_new = status_patches.lock().unwrap().pop().unwrap();
            assert!(
                st_ret_new["conditions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["type"] == "Accepted"
                        && c["status"] == "False"
                        && c["reason"] == "InvalidGatewayClass"),
                "rejected Gateway must stay Accepted=False/InvalidGatewayClass on reconcile #{pass}"
            );
        }
        assert_eq!(
            deploy_writes.load(std::sync::atomic::Ordering::SeqCst),
            writes_before_ret_new,
            "rejected Gateway must never provision a Deployment"
        );
        assert!(!store.provisioned_gateways.contains_key(&NamespacedName {
            namespace: "ns-lkg-gw".into(),
            name: "gw-ret-new".into(),
        }));

        // 4. Retained + colliding Deployment owned by a different Gateway UID -> rejected on both reconciles.
        *existing_deploy_owner.lock().unwrap() = Some(("gw-other".into(), "uid-other".into()));
        reconcile_gateway_with_template(
            mk_gw("gw-ret-wrong", "uid-ret-wrong", "cls-ret"),
            StdArc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        let st_wrong_owner = status_patches.lock().unwrap().pop().unwrap();
        assert!(
            st_wrong_owner["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "Accepted"
                    && c["status"] == "False"
                    && c["reason"] == "InvalidGatewayClass")
        );
        assert_eq!(
            deploy_writes.load(std::sync::atomic::Ordering::SeqCst),
            writes_before_ret_new
        );

        // 5. Retained + existing Deployment owned by matching UID -> stays Accepted=True.
        *existing_deploy_owner.lock().unwrap() =
            Some(("gw-ret-exist".into(), "uid-ret-exist".into()));
        reconcile_gateway_with_template(
            mk_gw("gw-ret-exist", "uid-ret-exist", "cls-ret"),
            StdArc::clone(&ctx),
            &tpl,
        )
        .await
        .unwrap();
        let st_ret_exist = status_patches.lock().unwrap().pop().unwrap();
        assert!(
            st_ret_exist["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "Accepted" && c["status"] == "True")
        );

        // 6. Deleted classes synthesized from non-UTF-8 binary AND malformed JSON LKG records
        //    must still skip unowned Gateways without status patches while adopting + withholding
        //    UID-owned Gateways until the LKG Secret is repaired.
        let lkg_ns = crate::tls_policy::controller_namespace();
        let corrupt_secret: k8s_openapi::api::core::v1::Secret = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": crate::tls_policy::LKG_SECRET_NAME, "namespace": lkg_ns }
        }))
        .map(|mut s: k8s_openapi::api::core::v1::Secret| {
            s.data = Some(std::collections::BTreeMap::from([
                (
                    "cls-del-bin".to_string(),
                    k8s_openapi::ByteString(vec![0xff, 0xfe]),
                ),
                (
                    "cls-del-json".to_string(),
                    k8s_openapi::ByteString(b"{corrupt-json".to_vec()),
                ),
            ]));
            s
        })
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&corrupt_secret, &store).unwrap();
        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
            &store,
            &std::collections::HashSet::new(),
            &lkg_ns,
        );
        for class_name in ["cls-del-bin", "cls-del-json"] {
            let st = store.gateway_classes.get(class_name).unwrap();
            assert!(st.deleted);
            assert!(st.policy_state.is_unresolved());

            // 6a. Absent Deployment -> skipped cleanly with zero status patches and zero Deployment writes.
            *existing_deploy_owner.lock().unwrap() = None;
            let patches_before = status_patches.lock().unwrap().len();
            let writes_before = deploy_writes.load(std::sync::atomic::Ordering::SeqCst);
            let new_gw_name = format!("gw-new-{class_name}");
            let new_gw_uid = format!("uid-new-{class_name}");
            reconcile_gateway_with_template(
                mk_gw(&new_gw_name, &new_gw_uid, class_name),
                StdArc::clone(&ctx),
                &tpl,
            )
            .await
            .unwrap();
            assert_eq!(
                status_patches.lock().unwrap().len(),
                patches_before,
                "unowned Gateway for deleted corrupt class {class_name} must receive zero status patches"
            );
            assert_eq!(
                deploy_writes.load(std::sync::atomic::Ordering::SeqCst),
                writes_before
            );
            assert!(!store.gateways.contains_key(&NamespacedName {
                namespace: "ns-lkg-gw".into(),
                name: new_gw_name,
            }));

            // 6b. UID-owned existing Deployment -> adopted AND withheld until LKG repair.
            let exist_gw_name = format!("gw-exist-{class_name}");
            let exist_gw_uid = format!("uid-exist-{class_name}");
            *existing_deploy_owner.lock().unwrap() =
                Some((exist_gw_name.clone(), exist_gw_uid.clone()));
            reconcile_gateway_with_template(
                mk_gw(&exist_gw_name, &exist_gw_uid, class_name),
                StdArc::clone(&ctx),
                &tpl,
            )
            .await
            .unwrap();
            let exist_key = NamespacedName {
                namespace: "ns-lkg-gw".into(),
                name: exist_gw_name,
            };
            assert!(store.gateways.contains_key(&exist_key));
            assert!(store.is_gateway_withheld(&exist_key));
            let (_cfg_unres, withheld_unres) =
                crate::compiler::compile_config_with_withheld(&store);
            assert!(withheld_unres.contains(&exist_key));
        }

        // 7. Repairing LKG entries transitions deleted classes back to Retained and releases withheld Gateways.
        let crate::tls_policy::ValidatedTlsPolicy::Active(repaired_policy) =
            crate::tls_policy::validate_tls_policy_yaml(
                "audit:\n  blockedKeyAlgorithms: [P-256]\n",
            )
            .unwrap()
        else {
            panic!("expected Active policy");
        };
        let repaired_audit_digest = repaired_policy.audit_digest.clone();
        let mk_repaired_json = |class_name: &str| {
            serde_json::to_string(&crate::tls_policy::LkgPolicyRecord {
                version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
                gateway_class: class_name.to_string(),
                cm_namespace: "minkgw".into(),
                cm_name: "repaired".into(),
                cm_rv: "12".into(),
                policy: (*repaired_policy).clone(),
            })
            .unwrap()
        };
        let repaired_secret: k8s_openapi::api::core::v1::Secret = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": crate::tls_policy::LKG_SECRET_NAME, "namespace": lkg_ns },
            "stringData": {
                "cls-del-bin": mk_repaired_json("cls-del-bin"),
                "cls-del-json": mk_repaired_json("cls-del-json")
            }
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&repaired_secret, &store).unwrap();
        crate::reconcilers::gateway_class::refresh_deleted_classes_from_lkg(&store, &lkg_ns);
        let (cfg_repaired, withheld_repaired) =
            crate::compiler::compile_config_with_withheld(&store);
        store.commit_compiled_withheld(&withheld_repaired);
        for class_name in ["cls-del-bin", "cls-del-json"] {
            let exist_key = NamespacedName {
                namespace: "ns-lkg-gw".into(),
                name: format!("gw-exist-{class_name}"),
            };
            assert!(!store.is_gateway_withheld(&exist_key));
            let scoped =
                crate::compiler::scope_config(&cfg_repaired, &exist_key.namespace, &exist_key.name);
            assert_eq!(scoped.gateway_tls_crypto_policies.len(), 1);
            assert_eq!(
                scoped.gateway_tls_crypto_policies[0].audit_policy_digest,
                repaired_audit_digest
            );
        }
    }

    #[test]
    fn mip0002_gateway_x509_audit_listener_backend_client_and_frontend_ca() {
        let store = ConfigStore::new();
        let class_enf = "mip2-gw-audit-cls";
        let class_aud = "mip2-gw-aud-only";

        let enf_policy = crate::tls_policy::CanonicalTlsPolicy::from_rule_sets(
            Some(crate::tls_policy::CanonicalRuleSet {
                min_tls_version: minkgw_types::TLS1_2.into(),
                blocked_key_algorithms: vec!["P-256".into()],
                min_rsa_bits: 0,
                kx_groups: vec![],
                signature_algorithms: vec![],
                cipher_suites: vec![],
                exempt_frontend: false,
                exempt_backend: false,
            }),
            None,
        )
        .unwrap();
        let aud_policy = crate::tls_policy::CanonicalTlsPolicy::from_rule_sets(
            None,
            Some(crate::tls_policy::CanonicalRuleSet {
                min_tls_version: minkgw_types::TLS1_2.into(),
                blocked_key_algorithms: vec!["P-256".into()],
                min_rsa_bits: 0,
                kx_groups: vec![],
                signature_algorithms: vec![],
                cipher_suites: vec![],
                exempt_frontend: false,
                exempt_backend: false,
            }),
        )
        .unwrap();

        let pair = |alg| {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let (p256_cert, p256_key) = pair(&rcgen::PKCS_ECDSA_P256_SHA256);
        let (p384_cert, p384_key) = pair(&rcgen::PKCS_ECDSA_P384_SHA384);

        store.secrets.insert(
            NamespacedName {
                namespace: "ns-aud".into(),
                name: "sec-p256".into(),
            },
            crate::store::SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".into(), p256_cert.clone()),
                    ("tls.key".into(), p256_key),
                ]),
                None,
            ),
        );
        store.secrets.insert(
            NamespacedName {
                namespace: "ns-aud".into(),
                name: "sec-p384".into(),
            },
            crate::store::SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".into(), p384_cert.clone()),
                    ("tls.key".into(), p384_key.clone()),
                ]),
                None,
            ),
        );
        store.config_maps.insert(
            NamespacedName {
                namespace: "ns-aud".into(),
                name: "ca-p256".into(),
            },
            crate::store::SecretState::from_config_map(HashMap::from([(
                "ca.crt".into(),
                p256_cert.clone(),
            )])),
        );
        store.config_maps.insert(
            NamespacedName {
                namespace: "ns-aud".into(),
                name: "ca-mixed".into(),
            },
            crate::store::SecretState::from_config_map(HashMap::from([(
                "ca.crt".into(),
                format!("{p256_cert}\n{p384_cert}"),
            )])),
        );

        let tls_spec: crate::gateway_types::GatewayTLS = serde_json::from_value(json!({
            "frontend": {
                "default": {
                    "validation": {
                        "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca-p256" }]
                    }
                },
                "perPort": [{
                    "port": 8443,
                    "tls": {
                        "validation": {
                            "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca-mixed" }]
                        }
                    }
                }]
            },
            "backend": {
                "clientCertificateRef": { "name": "sec-p256" }
            }
        }))
        .unwrap();

        let listeners: Vec<crate::gateway_types::Listener> = serde_json::from_value(json!([
            {
                "name": "https-bad",
                "port": 443,
                "protocol": "HTTPS",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{ "name": "sec-p256" }, { "name": "sec-p384" }]
                }
            },
            {
                "name": "https-mixed-ca",
                "port": 8443,
                "protocol": "HTTPS",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{ "name": "sec-p384" }]
                }
            },
            {
                "name": "https-bad-ca",
                "port": 9443,
                "protocol": "HTTPS",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{ "name": "sec-p384" }]
                }
            }
        ]))
        .unwrap();

        // The policy judges the certificate even when the key does not match it.
        store.secrets.insert(
            NamespacedName {
                namespace: "ns-aud".into(),
                name: "sec-mismatched".into(),
            },
            crate::store::SecretState::from_secret(
                HashMap::from([
                    ("tls.crt".into(), p256_cert.clone()),
                    ("tls.key".into(), p384_key.clone()),
                ]),
                None,
            ),
        );
        let mut mismatched = listeners[0].clone();
        mismatched.tls.as_mut().unwrap().certificate_refs[0].name = "sec-mismatched".into();
        let (mismatched_state, _, _) = evaluate_gateway_with_policy(
            "",
            "ns-aud",
            1,
            class_enf,
            true,
            Some(&enf_policy),
            &[mismatched],
            &GatewayTlsState::default(),
            None,
            None,
            &store,
            &mut GatewayTlsPolicyAudit::default(),
        );
        assert!(mismatched_state.listeners[0].tls_cert_blocked);
        assert!(!mismatched_state.listeners[0].resolved_refs);

        // 1. Enforce: listener sec-p256 -> tls_cert_blocked + ResolvedRefs=False + UnusedCertificateRefs warning;
        //    backend clientCertificateRef -> blocked; default ca-p256 -> Invalid + NoValidCACertificate;
        //    perPort 8443 ca-mixed -> Valid (keeps ResolvedRefs=True) with metric & Warning Event.
        let mut audit_enf = GatewayTlsPolicyAudit::default();
        let (gw_tls_enf, backend_rr) = resolve_gateway_tls_with_policy(
            Some(&tls_spec),
            "gw-enf",
            "ns-aud",
            class_enf,
            Some(&enf_policy),
            &store,
            &mut audit_enf,
        );
        assert!(gw_tls_enf.backend_client_cert_blocked);
        assert!(matches!(
            backend_rr,
            Some((false, "InvalidCertificateRef", _))
        ));
        assert!(matches!(
            gw_tls_enf.frontend_default,
            Some(ClientValidationOutcome::Invalid { ref reason, .. }) if reason == "InvalidCACertificateRef"
        ));
        assert!(matches!(
            gw_tls_enf.frontend_validation_for_port(8443),
            Some(ClientValidationOutcome::Valid(_))
        ));

        let (gw_state, per_l, _) = evaluate_gateway_with_policy(
            "gw-enf",
            "ns-aud",
            1,
            class_enf,
            true,
            Some(&enf_policy),
            &listeners,
            &gw_tls_enf,
            None,
            None,
            &store,
            &mut audit_enf,
        );
        assert_eq!(gw_state.gateway_class_name, class_enf);
        assert!(gw_state.listeners[0].tls_cert_blocked);
        assert!(!gw_state.listeners[0].resolved_refs);
        assert!(gw_state.listeners[1].accepted);
        assert!(gw_state.listeners[1].resolved_refs);
        assert!(!gw_state.listeners[2].accepted);
        assert!(
            per_l[2]
                .1
                .iter()
                .any(|c| c.type_ == "Accepted" && c.reason == "NoValidCACertificate")
        );
        assert!(
            audit_enf
                .warning_events
                .iter()
                .any(|e| e.reason == "UnusedCertificateRefs")
        );
        assert!(
            audit_enf
                .warning_events
                .iter()
                .any(|e| e.reason == "TlsPolicyNonCompliant")
        );

        let counts = BTreeMap::from([
            (
                (class_enf.to_string(), "listener"),
                audit_enf.noncompliant_listeners.len() as u64,
            ),
            (
                (class_enf.to_string(), "frontend_ca"),
                audit_enf.noncompliant_frontend_cas.len() as u64,
            ),
            (
                (class_enf.to_string(), "backend_client"),
                audit_enf.noncompliant_backend_client.len() as u64,
            ),
        ]);
        TLS_POLICY_METRICS.set_owner_noncompliant("Gateway", "ns-aud", "gw-enf", counts);
        assert_eq!(
            TLS_POLICY_METRICS.noncompliant_count(class_enf, "listener"),
            1
        );
        assert_eq!(
            TLS_POLICY_METRICS.noncompliant_count(class_enf, "frontend_ca"),
            2
        );
        assert_eq!(
            TLS_POLICY_METRICS.noncompliant_count(class_enf, "backend_client"),
            1
        );

        // 2. Audit mode: keeps ResolvedRefs=True and emits TlsPolicyAuditViolation Warning Events.
        let mut audit_aud = GatewayTlsPolicyAudit::default();
        let (gw_tls_aud, backend_rr_aud) = resolve_gateway_tls_with_policy(
            Some(&tls_spec),
            "gw-aud",
            "ns-aud",
            class_aud,
            Some(&aud_policy),
            &store,
            &mut audit_aud,
        );
        assert!(!gw_tls_aud.backend_client_cert_blocked);
        assert!(matches!(backend_rr_aud, Some((true, "ResolvedRefs", _))));
        let (gw_aud_state, _, _) = evaluate_gateway_with_policy(
            "gw-aud",
            "ns-aud",
            1,
            class_aud,
            true,
            Some(&aud_policy),
            &listeners,
            &gw_tls_aud,
            None,
            None,
            &store,
            &mut audit_aud,
        );
        assert!(!gw_aud_state.listeners[0].tls_cert_blocked);
        assert!(gw_aud_state.listeners[0].resolved_refs);
        assert!(
            audit_aud
                .warning_events
                .iter()
                .any(|e| e.reason == "TlsPolicyAuditViolation")
        );
    }

    fn make_pure_gw(
        ns: &str,
        name: &str,
        class: &str,
        uid: &str,
        generation: i64,
        deleting: bool,
    ) -> Gateway {
        let mut val = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": name,
                "namespace": ns,
                "uid": uid,
                "generation": generation,
            },
            "spec": {
                "gatewayClassName": class,
                "listeners": [{
                    "name": "http",
                    "protocol": "HTTP",
                    "port": 80,
                }],
            },
        });
        if deleting {
            val["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        }
        serde_json::from_value(val).expect("Gateway deserializes")
    }

    fn make_dp_service(
        ns: &str,
        name: &str,
        uid: &str,
        cluster_ip: &str,
    ) -> k8s_openapi::api::core::v1::Service {
        serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": name,
                "namespace": ns,
                "uid": uid,
            },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": cluster_ip,
                "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
            },
        }))
        .expect("Service deserializes")
    }

    fn seed_ready_dp_endpoints(store: &ConfigStore, ns: &str, svc_name: &str, uid: &str) {
        let key = (ns.to_string(), svc_name.to_string());
        store
            .live_services
            .insert(key.clone(), Some(uid.to_string()));
        store
            .service_published_ports
            .insert(key.clone(), std::collections::BTreeSet::from([8080u16]));
        store.service_ready_pods.insert(
            key,
            std::collections::HashMap::from([(
                format!("{svc_name}-eps"),
                vec!["pod-0".to_string()],
            )]),
        );
    }

    #[test]
    fn needs_owned_deployment_lookup_matrix() {
        let store = ConfigStore::new();
        let gw = make_pure_gw("infra", "gw", "minkgw", "uid-1", 1, false);
        // Unknown class -> None
        assert!(needs_owned_deployment_lookup(&gw, &store).is_none());

        // Accepted class -> None
        store.gateway_classes.insert(
            "minkgw".to_string(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Default,
            },
        );
        assert!(needs_owned_deployment_lookup(&gw, &store).is_none());

        // Unresolved pre_sync -> None
        store.gateway_classes.insert(
            "minkgw".to_string(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Unresolved {
                    reason: "Pending".to_string(),
                    message: "waiting".into(),
                    pre_sync: true,
                },
            },
        );
        assert!(needs_owned_deployment_lookup(&gw, &store).is_none());

        // Retained non-accepted class, not cached -> Some
        store.gateway_classes.insert(
            "minkgw".to_string(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Retained {
                    policy: None,
                    cm_rv: None,
                    enforce_digest: minkgw_types::DIGEST_DEFAULT.to_string(),
                    audit_digest: minkgw_types::DIGEST_NONE.to_string(),
                    reason: "Deleted".to_string(),
                    message: "retained".into(),
                },
            },
        );
        let lookup = needs_owned_deployment_lookup(&gw, &store);
        assert!(lookup.is_some());
        let (deploy_name, gw_ref) = lookup.unwrap();
        assert_eq!(
            deploy_name,
            super::super::provisioner::object_name("gw", &gw_ref.uid)
        );

        // Deleting Gateway -> None
        let deleting = make_pure_gw("infra", "gw", "minkgw", "uid-1", 1, true);
        assert!(needs_owned_deployment_lookup(&deleting, &store).is_none());

        // Already cached with matching UID -> None
        store.provisioned_gateways.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "gw".into(),
            },
            "uid-1".into(),
        );
        assert!(needs_owned_deployment_lookup(&gw, &store).is_none());
    }

    #[test]
    fn reconcile_gateway_pre_covers_validation_deletion_class_gates_and_writes() {
        let store = ConfigStore::new();
        let key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };

        // Missing metadata.name -> Err(MissingField)
        let nameless: Gateway = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"namespace": "infra"},
            "spec": {"gatewayClassName": "minkgw", "listeners": []},
        }))
        .unwrap();
        assert!(matches!(
            reconcile_gateway_pre(&nameless, &store, DeploymentLookup::NotNeeded),
            Err(ReconcileError::MissingField(f)) if f == "metadata.name"
        ));

        // Unknown class -> Skip without writing store
        let gw = make_pure_gw("infra", "gw", "minkgw", "uid-1", 2, false);
        assert!(matches!(
            reconcile_gateway_pre(&gw, &store, DeploymentLookup::NotNeeded).unwrap(),
            GatewayPreReconcile::Skip(a) if a == Action::await_change()
        ));
        assert!(!store.gateways.contains_key(&key));

        // pre_sync Unresolved class -> Skip
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Unresolved {
                    reason: "Pending".to_string(),
                    message: "waiting".into(),
                    pre_sync: true,
                },
            },
        );
        assert!(matches!(
            reconcile_gateway_pre(&gw, &store, DeploymentLookup::NotNeeded).unwrap(),
            GatewayPreReconcile::Skip(a) if a == Action::await_change()
        ));

        // Deleted retained class: Absent evicts & skips, Present caches UID & continues.
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Retained {
                    policy: None,
                    cm_rv: None,
                    enforce_digest: minkgw_types::DIGEST_DEFAULT.to_string(),
                    audit_digest: minkgw_types::DIGEST_NONE.to_string(),
                    reason: "Deleted".to_string(),
                    message: "retained".into(),
                },
            },
        );
        assert!(matches!(
            reconcile_gateway_pre(&gw, &store, DeploymentLookup::Absent).unwrap(),
            GatewayPreReconcile::Skip(a) if a == Action::await_change()
        ));
        assert!(!store.provisioned_gateways.contains_key(&key));

        let prepared = match reconcile_gateway_pre(&gw, &store, DeploymentLookup::Present).unwrap()
        {
            GatewayPreReconcile::Continue(p) => p,
            _ => panic!("expected Continue for existing Deployment"),
        };
        assert!(prepared.gw_accepted);
        assert_eq!(
            store.provisioned_gateways.get(&key).as_deref(),
            Some(&"uid-1".to_string())
        );

        // Normal accepted class writes store and publishes Event::Gateway.
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Default,
            },
        );
        let mut rx = store.events.subscribe();
        let gw_gen3 = make_pure_gw("infra", "gw", "minkgw", "uid-1", 3, false);
        let prepared =
            match reconcile_gateway_pre(&gw_gen3, &store, DeploymentLookup::NotNeeded).unwrap() {
                GatewayPreReconcile::Continue(p) => p,
                _ => panic!("expected Continue"),
            };
        assert!(prepared.gc_accepted);
        assert!(prepared.gw_accepted);
        assert_eq!(prepared.gw_reason, "Accepted");
        assert_eq!(prepared.generation, 3);
        assert!(store.gateways.contains_key(&key));
        assert_eq!(rx.try_recv().unwrap().1, Event::Gateway(key.clone()));

        // Class transitions from accepted -> deleted+Retained between lookup helper
        // (returning NotNeeded) and reconcile_gateway_pre: Gateway must survive
        // until ownership is actually checked.
        store.provisioned_gateways.remove(&key);
        assert!(needs_owned_deployment_lookup(&gw_gen3, &store).is_none());
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Retained {
                    policy: None,
                    cm_rv: None,
                    enforce_digest: minkgw_types::DIGEST_DEFAULT.to_string(),
                    audit_digest: minkgw_types::DIGEST_NONE.to_string(),
                    reason: "Deleted".to_string(),
                    message: "retained".into(),
                },
            },
        );
        assert!(matches!(
            reconcile_gateway_pre(&gw_gen3, &store, DeploymentLookup::NotNeeded).unwrap(),
            GatewayPreReconcile::NeedsDeploymentLookup { .. }
        ));
        assert!(store.gateways.contains_key(&key));
        assert!(!store.provisioned_gateways.contains_key(&key));

        // Confirmed Present retains Gateway and caches UID.
        assert!(matches!(
            reconcile_gateway_pre(&gw_gen3, &store, DeploymentLookup::Present).unwrap(),
            GatewayPreReconcile::Continue(_)
        ));
        assert_eq!(
            store.provisioned_gateways.get(&key).as_deref(),
            Some(&"uid-1".to_string())
        );

        // Confirmed Absent (with empty UID cache) evicts Gateway.
        store.provisioned_gateways.remove(&key);
        assert!(matches!(
            reconcile_gateway_pre(&gw_gen3, &store, DeploymentLookup::Absent).unwrap(),
            GatewayPreReconcile::Skip(a) if a == Action::await_change()
        ));
        assert!(!store.gateways.contains_key(&key));
        assert_eq!(rx.try_recv().unwrap().1, Event::Gateway(key.clone()));

        // Restore accepted class for deletion check.
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Default,
            },
        );
        let _ = reconcile_gateway_pre(&gw_gen3, &store, DeploymentLookup::NotNeeded).unwrap();
        assert_eq!(rx.try_recv().unwrap().1, Event::Gateway(key.clone()));

        // Deletion evicts and emits Event::Gateway.
        let deleting = make_pure_gw("infra", "gw", "minkgw", "uid-1", 3, true);
        assert!(matches!(
            reconcile_gateway_pre(&deleting, &store, DeploymentLookup::NotNeeded).unwrap(),
            GatewayPreReconcile::Skip(a) if a == Action::await_change()
        ));
        assert!(!store.gateways.contains_key(&key));
        assert_eq!(rx.try_recv().unwrap().1, Event::Gateway(key));
    }

    /// A ListenerSet may have the namespace and name of its Gateway. Its routes
    /// are attached to its own listeners, not to the Gateway's.
    #[test]
    fn attached_routes_leave_out_routes_of_a_listener_set_named_like_the_gateway() {
        let tpl = crate::reconcilers::provisioner::DataplaneTemplate::from_env();
        let key = |name: &str| NamespacedName {
            namespace: "infra".into(),
            name: name.into(),
        };
        let gw = make_pure_gw("infra", "gw", "minkgw", "uid-1", 1, false);
        let section = gw.spec.listeners[0].name.clone();
        for route_kind in ["HTTPRoute", "GRPCRoute"] {
            for section_name in [None, Some(section.clone())] {
                for (parent_kind, expected) in
                    [(ParentKind::ListenerSet, 0), (ParentKind::Gateway, 1)]
                {
                    let store = ConfigStore::new();
                    store.gateway_classes.insert(
                        "minkgw".into(),
                        crate::store::GatewayClassState {
                            accepted: true,
                            ..Default::default()
                        },
                    );
                    let GatewayPreReconcile::Continue(prepared) =
                        reconcile_gateway_pre(&gw, &store, DeploymentLookup::NotNeeded).unwrap()
                    else {
                        panic!("expected Continue");
                    };
                    let parent_refs = vec![ParentRefState {
                        parent_kind,
                        gateway_namespace: "infra".into(),
                        gateway_name: "gw".into(),
                        section_name: section_name.clone(),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }];
                    if route_kind == "HTTPRoute" {
                        let route = HTTPRouteState {
                            namespace: "infra".into(),
                            hostnames: vec![],
                            parent_refs,
                            rules: vec![],
                            generation: 1,
                            creation_timestamp: None,
                        };
                        store.http_routes.insert(key("route"), route);
                    } else {
                        let route = crate::store::GRPCRouteState {
                            namespace: "infra".into(),
                            hostnames: vec![],
                            parent_refs,
                            rules: vec![],
                            generation: 1,
                            creation_timestamp: None,
                        };
                        store.grpc_routes.insert(key("route"), route);
                    }
                    let post = reconcile_gateway_post(
                        &gw,
                        &store,
                        &prepared,
                        &tpl,
                        ProvisioningOutcome::NotAccepted,
                        ProbeOutcome::NoProbeRequired,
                    );
                    assert_eq!(
                        post.listener_attached_routes,
                        [expected],
                        "{route_kind} on a {parent_kind:?}, section {section_name:?}"
                    );
                }
            }
        }
    }

    /// Whoever waits for `Programmed` reads the address next (#137).
    #[test]
    fn gateway_is_programmed_only_with_an_address() {
        let store = ConfigStore::new();
        let tpl = crate::reconcilers::provisioner::DataplaneTemplate::from_env();
        let key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Default,
            },
        );
        let new_gw = make_pure_gw("infra", "gw", "minkgw", "uid-1", 1, false);
        let prepared =
            match reconcile_gateway_pre(&new_gw, &store, DeploymentLookup::NotNeeded).unwrap() {
                GatewayPreReconcile::Continue(p) => p,
                _ => panic!("expected Continue"),
            };
        let svc = make_dp_service("infra", "minkgw-gw", "svc-uid", "10.96.0.10");
        let svc_without_ip = make_dp_service("infra", "minkgw-gw", "svc-uid", "");
        let status_of = |gw: &Gateway, svc: &k8s_openapi::api::core::v1::Service, probe| {
            let outcome = ProvisioningOutcome::Provisioned {
                service: Box::new(svc.clone()),
                pod_problem: None,
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            };
            let post = reconcile_gateway_post(gw, &store, &prepared, &tpl, outcome, probe);
            let status = post.desired_status["status"].clone();
            let conditions = status["conditions"].as_array().unwrap();
            let programmed = conditions.iter().find(|c| c["type"] == "Programmed");
            let programmed = programmed.expect("a Programmed condition");
            let answer = (
                programmed["status"].as_str().unwrap().to_string(),
                programmed["reason"].as_str().unwrap().to_string(),
                status["addresses"].as_array().unwrap().len(),
            );
            (answer, status)
        };
        let unassigned = ("False".to_string(), "AddressNotAssigned".to_string(), 0);

        // The data plane applies the config before its Service has endpoints.
        store.compiled_fingerprint.store(1, Ordering::Release);
        store.set_compiled_slice(&key, 1);
        assert!(store.record_applied("dp-0", key.clone(), 1));
        for probe in [
            ProbeOutcome::WaitingForEndpoints,
            ProbeOutcome::NoProbeRequired,
            ProbeOutcome::Probed(true),
        ] {
            assert_eq!(status_of(&new_gw, &svc, probe).0, unassigned);
        }

        // Ready, but not reachable, or without an IP.
        seed_ready_dp_endpoints(&store, "infra", "minkgw-gw", "svc-uid");
        assert_eq!(
            status_of(&new_gw, &svc, ProbeOutcome::Probed(false)).0,
            unassigned
        );
        assert_eq!(
            status_of(&new_gw, &svc_without_ip, ProbeOutcome::NoProbeRequired).0,
            unassigned
        );

        let (answer, status) = status_of(&new_gw, &svc, ProbeOutcome::Probed(true));
        assert_eq!(answer, ("True".into(), "Programmed".into(), 1));

        // A running Gateway loses its last ready endpoint.
        let mut running_gw = new_gw.clone();
        running_gw.status = serde_json::from_value(status).ok();
        store.service_ready_pods.clear();
        assert_eq!(
            status_of(&running_gw, &svc, ProbeOutcome::WaitingForEndpoints).0,
            unassigned
        );

        // An edit makes it invalid while its data plane still has a config: it
        // does not wait for an address.
        let mut invalid_gw = serde_json::to_value(&running_gw).unwrap();
        invalid_gw["spec"]["addresses"] = json!([{"type": "example.com/custom", "value": "a"}]);
        let invalid_gw: Gateway = serde_json::from_value(invalid_gw).unwrap();
        let rejected = match reconcile_gateway_pre(&invalid_gw, &store, DeploymentLookup::NotNeeded)
            .unwrap()
        {
            GatewayPreReconcile::Continue(p) => p,
            _ => panic!("expected Continue"),
        };
        assert!(!rejected.gw_accepted);
        assert!(store.is_programmed_for(&key));
        let post = reconcile_gateway_post(
            &invalid_gw,
            &store,
            &rejected,
            &tpl,
            ProvisioningOutcome::NotAccepted,
            ProbeOutcome::NoProbeRequired,
        );
        let programmed = post
            .gateway_conditions
            .iter()
            .find(|c| c.type_ == "Programmed");
        let programmed = programmed.unwrap();
        assert_eq!(
            (programmed.status.as_str(), programmed.reason.as_str()),
            ("False", "Invalid")
        );
        assert_eq!(programmed.message, rejected.gw_message);

        // Without a data plane, that is what the Gateway waits for first.
        store.forget_data_plane("dp-0");
        assert_eq!(
            status_of(&running_gw, &svc, ProbeOutcome::WaitingForEndpoints).0,
            ("False".into(), "Pending".into(), 0)
        );
    }

    #[test]
    fn reconcile_gateway_post_covers_outcomes_probes_conflicts_and_unchanged_diff() {
        let store = ConfigStore::new();
        let tpl = crate::reconcilers::provisioner::DataplaneTemplate::from_env();
        let key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: crate::store::GatewayClassPolicyState::Default,
            },
        );
        let gw = make_pure_gw("infra", "gw", "minkgw", "uid-1", 1, false);
        let prepared =
            match reconcile_gateway_pre(&gw, &store, DeploymentLookup::NotNeeded).unwrap() {
                GatewayPreReconcile::Continue(p) => p,
                _ => panic!("expected Continue"),
            };
        let svc = make_dp_service("infra", "minkgw-gw", "svc-uid", "10.96.0.10");

        // Unready endpoints -> WaitingForEndpoints; even if endpoints become ready
        // before reconcile_gateway_post runs, addresses stay withheld until probed.
        assert_eq!(
            needs_tcp_probe(&gw, &store, &svc, &[], &tpl),
            TcpProbeCheck::WaitingForEndpoints
        );
        seed_ready_dp_endpoints(&store, "infra", "minkgw-gw", "svc-uid");
        let post_unready = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::Provisioned {
                service: Box::new(svc.clone()),
                pod_problem: None,
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            },
            ProbeOutcome::WaitingForEndpoints,
        );
        assert_eq!(
            post_unready.desired_status["status"]["addresses"],
            json!([])
        );
        assert_eq!(post_unready.action, Action::requeue(ADDRESS_PROBE_INTERVAL));

        // Ready endpoints + Probed(false) -> probe requested, addresses withheld.
        assert!(matches!(
            needs_tcp_probe(&gw, &store, &svc, &[], &tpl),
            TcpProbeCheck::Probe(_)
        ));
        let post_unreachable = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::Provisioned {
                service: Box::new(svc.clone()),
                pod_problem: None,
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            },
            ProbeOutcome::Probed(false),
        );
        assert_eq!(
            post_unreachable.desired_status["status"]["addresses"],
            json!([])
        );
        assert_eq!(
            post_unreachable.action,
            Action::requeue(ADDRESS_PROBE_INTERVAL)
        );

        // Ready endpoints + Probed(true) -> publishes address & await_change.
        let post_ok = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::Provisioned {
                service: Box::new(svc.clone()),
                pod_problem: None,
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            },
            ProbeOutcome::Probed(true),
        );
        assert_eq!(
            post_ok.desired_status["status"]["addresses"],
            json!([{"type": "IPAddress", "value": "10.96.0.10"}])
        );
        assert_eq!(post_ok.action, Action::await_change());
        assert!(store.provisioned_gateways.contains_key(&key));

        // While a data plane serves the config, new pods that do not start
        // leave the Gateway programmed.
        store.compiled_fingerprint.store(1, Ordering::Release);
        store.set_compiled_slice(&key, 1);
        assert!(store.record_applied("infra/old-pod", key.clone(), 1));
        let post_rollout = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::Provisioned {
                service: Box::new(svc.clone()),
                pod_problem: Some("quota".into()),
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            },
            ProbeOutcome::Probed(true),
        );
        let conditions = &post_rollout.desired_status["status"]["conditions"];
        let mut conditions = conditions.as_array().unwrap().iter();
        assert!(conditions.any(|c| c["type"] == "Programmed" && c["status"] == "True"));
        store.forget_data_plane("infra/old-pod");
        assert!(store.gateway_dataplane_service.contains_key(&key));

        // Unchanged status diff (including attached route & ListenerSet counts).
        store.listener_sets.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "ls-1".into(),
            },
            crate::store::ListenerSetState {
                name: "ls-1".into(),
                namespace: "infra".into(),
                parent_gateway: key.clone(),
                generation: 1,
                accepted: true,
                not_accepted_reason: None,
                creation_timestamp: 0,
                listeners: Vec::new(),
            },
        );
        let post_with_ls = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::Provisioned {
                service: Box::new(svc.clone()),
                pod_problem: None,
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            },
            ProbeOutcome::Probed(true),
        );
        assert_eq!(
            post_with_ls.desired_status["status"]["attachedListenerSets"],
            json!(1)
        );
        let mut gw_with_status = gw.clone();
        gw_with_status.status =
            serde_json::from_value(post_with_ls.desired_status["status"].clone()).ok();
        assert_eq!(
            needs_tcp_probe(&gw_with_status, &store, &svc, &[], &tpl),
            TcpProbeCheck::NoProbeRequired
        );
        let post_unchanged = reconcile_gateway_post(
            &gw_with_status,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::Provisioned {
                service: Box::new(svc),
                pod_problem: None,
                static_addrs: Vec::new(),
                uid: "uid-1".into(),
            },
            ProbeOutcome::NoProbeRequired,
        );
        assert!(!post_unchanged.attached_routes_changed);
        assert!(!post_unchanged.addresses_changed);
        assert!(!post_unchanged.conditions_changed);

        // StaticAddressUnusable clears dataplane mapping and sets Programmed=False/AddressNotUsable.
        let post_static_err = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::StaticAddressUnusable("bad ip".into()),
            ProbeOutcome::NoProbeRequired,
        );
        assert!(!store.gateway_dataplane_service.contains_key(&key));
        assert!(
            post_static_err.desired_status["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "Programmed"
                    && c["status"] == "False"
                    && c["reason"] == "AddressNotUsable")
        );

        // NotAccepted clears mismatched provisioned_gateways UID.
        store
            .provisioned_gateways
            .insert(key.clone(), "old-uid".into());
        let _ = reconcile_gateway_post(
            &gw,
            &store,
            &prepared,
            &tpl,
            ProvisioningOutcome::NotAccepted,
            ProbeOutcome::NoProbeRequired,
        );
        assert!(!store.provisioned_gateways.contains_key(&key));

        // All 5 ProvisionFailure variants + backoff escalation + generation reset.
        let failures = [
            (
                ProvisionFailure::AddressNotUsable {
                    message: "in use".into(),
                    retryable: true,
                },
                "AddressNotUsable",
                true,
            ),
            (
                ProvisionFailure::ServiceNotOwned {
                    message: "foreign".into(),
                },
                "NoResources",
                true,
            ),
            (
                ProvisionFailure::ServiceTerminating {
                    namespace: "infra".into(),
                    name: "old-svc".into(),
                },
                "Pending",
                true,
            ),
            (
                ProvisionFailure::ServiceReplacementDeferred {
                    reason: "Pending",
                    message: "deferred".into(),
                    requeue_after: Duration::from_secs(7),
                    wake_on_service_event: false,
                },
                "Pending",
                false,
            ),
            (
                ProvisionFailure::ApiRejected {
                    message: "forbidden".into(),
                },
                "NoResources",
                false,
            ),
        ];
        for (failure, expected_reason, expect_conflict) in failures {
            let post = reconcile_gateway_post(
                &gw,
                &store,
                &prepared,
                &tpl,
                ProvisioningOutcome::Failed(failure),
                ProbeOutcome::NoProbeRequired,
            );
            assert!(
                post.desired_status["status"]["conditions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["type"] == "Programmed"
                        && c["status"] == "False"
                        && c["reason"] == expected_reason),
                "expected Programmed=False/{expected_reason}"
            );
            if expect_conflict {
                assert!(store.static_address_conflicts.contains_key(&key));
            }
        }

        // Generation bump resets conflict attempt counter back to 1.
        let mut prepared_gen2 = match reconcile_gateway_pre(
            &make_pure_gw("infra", "gw", "minkgw", "uid-1", 2, false),
            &store,
            DeploymentLookup::NotNeeded,
        )
        .unwrap()
        {
            GatewayPreReconcile::Continue(p) => p,
            _ => panic!("expected Continue"),
        };
        prepared_gen2.generation = 2;
        let _ = reconcile_gateway_post(
            &gw,
            &store,
            &prepared_gen2,
            &tpl,
            ProvisioningOutcome::Failed(ProvisionFailure::ServiceNotOwned {
                message: "foreign".into(),
            }),
            ProbeOutcome::NoProbeRequired,
        );
        assert_eq!(
            store.static_address_conflicts.get(&key).map(|e| *e),
            Some((2, 1))
        );
    }

    #[test]
    fn build_gateway_status_for_preserves_last_transition_time_for_top_and_listeners() {
        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        let _clock = status::pin_condition_time(t2);

        let gw: Gateway = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "gw", "namespace": "infra", "generation": 2, "resourceVersion": "2" },
            "spec": { "gatewayClassName": "minkgw", "listeners": [] },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                    { "type": "Programmed", "status": "False", "reason": "Pending", "message": "wait", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                ],
                "listeners": [{
                    "name": "http",
                    "attachedRoutes": 0,
                    "conditions": [
                        { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                        { "type": "Programmed", "status": "True", "reason": "Programmed", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                        { "type": "Conflicted", "status": "False", "reason": "NoConflicts", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                        { "type": "ResolvedRefs", "status": "True", "reason": "ResolvedRefs", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                    ]
                }],
                "attachedListenerSets": 0
            }
        }))
        .unwrap();

        let gw_conds = vec![
            status::build_condition("Accepted", true, "Accepted", "ok", 2),
            status::build_condition("Programmed", true, "Programmed", "ready", 2),
        ];
        let listener_conds = vec![(
            "http".to_string(),
            vec![
                status::build_condition("Accepted", true, "Accepted", "ok", 2),
                status::build_condition("Programmed", true, "Programmed", "ok", 2),
                status::build_condition("Conflicted", false, "NoConflicts", "ok", 2),
                status::build_condition("ResolvedRefs", true, "ResolvedRefs", "ok", 2),
            ],
            vec![(
                "gateway.networking.k8s.io".to_string(),
                "HTTPRoute".to_string(),
            )],
        )];
        let (payload, attached_changed, addr_changed, cond_changed) = build_gateway_status_for(
            &gw,
            "gw",
            "infra",
            &[],
            &[],
            &gw_conds,
            &listener_conds,
            &[1],
            0,
        );
        assert!(attached_changed);
        assert!(!addr_changed);
        assert!(cond_changed);

        fn ts_of<'a>(conds: &'a [serde_json::Value], ty: &str) -> &'a str {
            conds.iter().find(|c| c["type"] == ty).unwrap()["lastTransitionTime"]
                .as_str()
                .unwrap()
        }
        let top = payload["status"]["conditions"].as_array().unwrap();
        assert_eq!(ts_of(top, "Accepted"), t1.to_string());
        assert_eq!(ts_of(top, "Programmed"), t2.to_string());
        let l_conds = payload["status"]["listeners"][0]["conditions"]
            .as_array()
            .unwrap();
        assert_eq!(payload["status"]["listeners"][0]["attachedRoutes"], 1);
        assert_eq!(ts_of(l_conds, "Accepted"), t1.to_string());
        assert_eq!(ts_of(l_conds, "Programmed"), t1.to_string());
        assert_eq!(ts_of(l_conds, "Conflicted"), t1.to_string());
        assert_eq!(ts_of(l_conds, "ResolvedRefs"), t1.to_string());
    }

    #[tokio::test]
    async fn reconcile_gateway_stale_rv_conflict_preserves_server_last_transition_time() {
        use kube::client::Body;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        let _clock = status::pin_condition_time(t2);

        let stale_gw: Gateway = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "gw", "namespace": "infra", "uid": "gw-1", "generation": 1, "resourceVersion": "1" },
            "spec": { "gatewayClassName": "minkgw", "listeners": [] }
        }))
        .unwrap();
        let server = Arc::new(Mutex::new(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "gw", "namespace": "infra", "uid": "gw-1", "generation": 1, "resourceVersion": "2" },
            "spec": { "gatewayClassName": "minkgw", "listeners": [] },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                    { "type": "Programmed", "status": "False", "reason": "Pending", "message": "wait", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                ],
                "listeners": [],
                "attachedListenerSets": 0
            }
        })));
        let conflicts = Arc::new(AtomicUsize::new(0));
        let server_svc = Arc::clone(&server);
        let conflicts_svc = Arc::clone(&conflicts);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let server = Arc::clone(&server_svc);
            let conflicts = Arc::clone(&conflicts_svc);
            async move {
                if req.method() == http::Method::GET {
                    let body = serde_json::to_vec(&*server.lock().unwrap()).unwrap();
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
                let sent_rv = patch["metadata"]["resourceVersion"].as_str().unwrap_or("");
                let mut guard = server.lock().unwrap();
                if guard["metadata"]["resourceVersion"].as_str().unwrap_or("") != sent_rv {
                    conflicts.fetch_add(1, Ordering::SeqCst);
                    let err = serde_json::to_vec(&json!({
                        "kind": "Status", "apiVersion": "v1", "status": "Failure",
                        "reason": "Conflict", "code": 409
                    }))
                    .unwrap();
                    return Ok(http::Response::builder()
                        .status(409)
                        .header("content-type", "application/json")
                        .body(Body::from(err))
                        .unwrap());
                }
                guard["status"] = patch["status"].clone();
                guard["metadata"]["resourceVersion"] = json!("3");
                let body = serde_json::to_vec(&*guard).unwrap();
                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap())
            }
        });
        let api: Api<Gateway> = Api::namespaced(kube::Client::new(svc, "default"), "infra");
        let gw_conds = vec![
            status::build_condition("Accepted", true, "Accepted", "ok", 1),
            status::build_condition("Programmed", true, "Programmed", "ready", 1),
        ];
        let prepared = GatewayPrepared {
            key: NamespacedName {
                namespace: "infra".into(),
                name: "gw".into(),
            },
            generation: 1,
            gc_accepted: true,
            gw_accepted: true,
            gw_reason: "Accepted",
            gw_message: "ok".into(),
            gateway_tls: GatewayTlsState::default(),
            backend_resolved_refs: None,
            per_listener_conditions: Vec::new(),
            audit: GatewayTlsPolicyAudit::default(),
        };
        let post = GatewayPostReconcile {
            desired_status: json!({}),
            attached_routes_changed: true,
            addresses_changed: false,
            conditions_changed: true,
            addresses: Vec::new(),
            desired_addresses: Vec::new(),
            gateway_conditions: gw_conds,
            listener_attached_routes: Vec::new(),
            attached_listener_sets: 0,
            action: Action::await_change(),
        };
        status::patch_atomic_status_with_rv(&api, "gw", &stale_gw, |current| {
            build_gateway_status_patch_for(current, &prepared, &post)
        })
        .await
        .unwrap();

        assert_eq!(conflicts.load(Ordering::SeqCst), 1);
        let final_obj = server.lock().unwrap().clone();
        let conds = final_obj["status"]["conditions"].as_array().unwrap();
        let ts_of = |ty: &str| {
            conds.iter().find(|c| c["type"] == ty).unwrap()["lastTransitionTime"]
                .as_str()
                .unwrap()
        };
        assert_eq!(ts_of("Accepted"), t1.to_string());
        assert_eq!(ts_of("Programmed"), t2.to_string());
    }
}
