//! ListenerSet reconciler.
//!
//! Watches ListenerSet CRs and validates them against their parent Gateway:
//!   * parent Gateway must exist and have `allowedListeners` configured
//!     to permit attachment from this ListenerSet's namespace.
//!   * per-listener validation (port/protocol/hostname + TLS mode) mirrors
//!     Gateway listener validation so the compiler can treat ListenerSet
//!     listeners identically to Gateway listeners.
//!
//! The ListenerSet's accepted state is stored in `ConfigStore.listener_sets`
//! for the compiler and HTTPRoute reconciler to consult when resolving
//! parent refs with kind=ListenerSet.

use crate::gateway_types::{Gateway, ListenerSet};
use crate::reconcilers::http_route::{label_selector_matches, selector_has_constraints};
use crate::reconcilers::listener_certs::{
    CertificateRefError, ListenerCertificates, resolve_listener_certificates,
};
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::status;
use crate::store::{
    AllowedRoutesState, ConfigStore, Event, ListenerSetState, ListenerState, NamespacedName,
    ParentKind, ParentRefState, RouteKind,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, LabelSelector};
use kube::api::Api;
use kube::runtime::controller::Action;
use serde_json::json;
use std::sync::Arc;

/// Determine whether the Gateway's `allowedListeners.namespaces.from` permits
/// attachment from `listener_set_namespace`. Default (None) = not allowed.
///
/// A selector without constraints admits no namespace: attaching listeners is
/// opt-in, so an empty selector is not read as "all". `listener_set_labels` is
/// None if the namespace has not been observed, which a selector never admits:
/// `NotIn` and `DoesNotExist` must not match labels that are not known yet.
pub fn is_allowed(
    gateway_allowed_from: Option<&str>,
    gateway_namespace: &str,
    listener_set_namespace: &str,
    gateway_selector: Option<&LabelSelector>,
    listener_set_labels: Option<&std::collections::BTreeMap<String, String>>,
) -> bool {
    match gateway_allowed_from {
        Some("All") => true,
        Some("Same") => gateway_namespace == listener_set_namespace,
        Some("Selector") => gateway_selector.is_some_and(|selector| {
            #[cfg(all(test, not(coverage)))]
            if crate::esr_model::mutations::listener_selector_ignores_expressions() {
                let labels_only = LabelSelector {
                    match_expressions: None,
                    ..selector.clone()
                };
                return selector_has_constraints(&labels_only)
                    && label_selector_matches(&labels_only, listener_set_labels);
            }
            selector_has_constraints(selector)
                && label_selector_matches(selector, listener_set_labels)
        }),
        _ => false,
    }
}

/// Why a ListenerSet listener loses to a listener with precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenerConflict {
    /// The same port and hostname.
    Hostname,
    /// Another protocol on the port.
    Protocol,
}

/// The ports and hostnames taken by listeners with precedence over a
/// ListenerSet's: those of its Gateway, then those of older siblings, then its
/// own earlier ones. Shared by the reconciler and the compiler, which can run
/// before a ListenerSet that lost a conflict reconciles.
#[derive(Debug, Default)]
pub(crate) struct ListenerClaims {
    hostnames: std::collections::HashSet<(u16, String)>,
    protocols: std::collections::HashMap<u16, String>,
}

impl ListenerClaims {
    pub(crate) fn of_gateway(listeners: &[ListenerState]) -> Self {
        let mut claims = Self::default();
        for l in listeners {
            claims
                .hostnames
                .insert((l.port, l.hostname.clone().unwrap_or_default()));
            claims.protocols.insert(l.port, l.protocol.clone());
        }
        claims
    }

    fn insert(&mut self, port: u16, hostname: Option<&str>, protocol: &str) {
        self.hostnames
            .insert((port, hostname.unwrap_or_default().to_string()));
        self.protocols
            .entry(port)
            .or_insert_with(|| protocol.to_string());
    }

    /// Claim a listener's port and hostname, unless it conflicts.
    pub(crate) fn claim(
        &mut self,
        port: u16,
        hostname: Option<&str>,
        protocol: &str,
    ) -> Result<(), ListenerConflict> {
        let name = (port, hostname.unwrap_or_default().to_string());
        if self.hostnames.contains(&name) {
            return Err(ListenerConflict::Hostname);
        }
        if self.protocols.get(&port).is_some_and(|p| p != protocol) {
            return Err(ListenerConflict::Protocol);
        }
        self.insert(port, hostname, protocol);
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ListenerSetAudit {
    pub gateway_class_name: Option<String>,
    pub noncompliant_listeners: std::collections::HashSet<(String, String)>,
    pub warning_events: Vec<crate::tls_policy::PolicyWarningEvent>,
}

/// Build the ListenerSetState from a ListenerSet CR. Returns the state
/// plus a set of per-listener (name, conditions, supported_kinds) tuples
/// for status writing.
pub fn evaluate_listener_set(
    ls: &ListenerSet,
    store: &ConfigStore,
    ls_namespace_labels: Option<&std::collections::BTreeMap<String, String>>,
) -> (
    ListenerSetState,
    Vec<Condition>,
    super::PerListenerConditions,
) {
    let (state, top_conditions, per_listener, _audit) =
        evaluate_listener_set_with_audit(ls, store, ls_namespace_labels);
    (state, top_conditions, per_listener)
}

pub fn evaluate_listener_set_with_audit(
    ls: &ListenerSet,
    store: &ConfigStore,
    ls_namespace_labels: Option<&std::collections::BTreeMap<String, String>>,
) -> (
    ListenerSetState,
    Vec<Condition>,
    super::PerListenerConditions,
    ListenerSetAudit,
) {
    let name = ls.metadata.name.clone().unwrap_or_default();
    let namespace = ls.metadata.namespace.clone().unwrap_or_default();
    let generation = ls.metadata.generation.unwrap_or(0);
    let my_creation_ts = ls
        .metadata
        .creation_timestamp
        .as_ref()
        .map(|t| t.0.as_second())
        .unwrap_or(0);

    let parent_name = ls.spec.parent_ref.name.clone();
    let parent_namespace = ls
        .spec
        .parent_ref
        .namespace
        .clone()
        .unwrap_or_else(|| namespace.clone());
    let parent_key = NamespacedName {
        namespace: parent_namespace.clone(),
        name: parent_name.clone(),
    };

    // Look up the parent Gateway
    let gateway_entry = store.gateways.get(&parent_key);
    let parent_class_name = gateway_entry
        .as_ref()
        .map(|gw| gw.gateway_class_name.clone())
        .filter(|c| !c.is_empty());
    let policy = parent_class_name
        .as_deref()
        .and_then(|c| store.gateway_classes.get(c))
        .and_then(|gc| gc.policy_state.effective_policy().cloned());
    let mut audit = ListenerSetAudit {
        gateway_class_name: parent_class_name.clone(),
        ..Default::default()
    };

    let (attach_allowed, reason, message) = match gateway_entry.as_ref() {
        None => (false, "Invalid", "parent Gateway not found"),
        Some(gw) => {
            if !is_allowed(
                gw.allowed_listener_namespaces_from.as_deref(),
                &gw.namespace,
                &namespace,
                gw.allowed_listener_selector.as_ref(),
                ls_namespace_labels,
            ) {
                (
                    false,
                    "NotAllowed",
                    "Gateway does not allow ListenerSet attachment from this namespace",
                )
            } else {
                (true, "Accepted", "ListenerSet accepted")
            }
        }
    };

    // Build (port, hostname) claims from higher-precedence listeners for
    // hostname/protocol conflict detection.
    // Precedence: parent Gateway > older sibling ListenerSets > me.
    // Tie-break on creation time by (namespace, name) alphabetical.
    let mut claims = gateway_entry
        .as_ref()
        .map(|gw| ListenerClaims::of_gateway(&gw.listeners))
        .unwrap_or_default();
    // Sibling ListenerSets that the Gateway admits, with earlier creation time.
    for entry in store.listener_sets.iter() {
        let sibling = entry.value();
        if sibling.name == name && sibling.namespace == namespace {
            continue;
        }
        if sibling.parent_gateway != parent_key || !sibling.is_attached() {
            continue;
        }
        // Sibling has precedence if it was created earlier, or if equal
        // timestamp and alphabetically before us.
        let earlier = sibling.creation_timestamp < my_creation_ts
            || (sibling.creation_timestamp == my_creation_ts
                && (sibling.namespace.as_str(), sibling.name.as_str())
                    < (namespace.as_str(), name.as_str()));
        if !earlier {
            continue;
        }
        for l in &sibling.listeners {
            if l.conflicted {
                continue;
            }
            claims.insert(l.port, l.hostname.as_deref(), &l.protocol);
        }
    }

    // Compile listeners (mirror of Gateway listener evaluation, simplified).
    let mut listener_states: Vec<ListenerState> = Vec::new();
    let mut per_listener: super::PerListenerConditions = Vec::new();

    for l in &ls.spec.listeners {
        let protocol_supported = matches!(l.protocol.as_str(), "HTTP" | "HTTPS" | "TLS" | "TCP");
        let port_unavailable = super::port_unavailable_message(l.port);
        // Also claims this port and hostname, so later listeners in the same
        // ListenerSet can detect conflicts against my own earlier ones.
        let conflict = claims
            .claim(l.port, l.hostname.as_deref(), &l.protocol)
            .err();
        let conflicted = conflict.is_some();

        let allowed_routes = AllowedRoutesState::from_spec(l.allowed_routes.as_ref());

        // Supported route kinds for this listener based on protocol. If
        // `allowedRoutes.kinds` is specified, intersect with protocol-allowed
        // kinds; any unsupported kind triggers `InvalidRouteKinds`.
        let default_kinds: Vec<(&str, &str)> = if !protocol_supported {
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
                _ => vec![],
            }
        };
        let mut invalid_route_kinds = false;
        let supported_kinds: Vec<(String, String)> = if let Some(ar) = l.allowed_routes.as_ref() {
            if !ar.kinds.is_empty() {
                let mut valid = Vec::new();
                for rgk in &ar.kinds {
                    let group = rgk.group.as_deref().unwrap_or("gateway.networking.k8s.io");
                    let kind = rgk.kind.as_str();
                    if default_kinds.iter().any(|(g, k)| *g == group && *k == kind) {
                        valid.push((group.to_string(), kind.to_string()));
                    } else {
                        invalid_route_kinds = true;
                    }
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

        let tls_mode = if l.protocol == "TLS" {
            Some(
                l.tls
                    .as_ref()
                    .and_then(|t| t.mode.as_deref())
                    .unwrap_or("Terminate")
                    .to_string(),
            )
        } else {
            None
        };

        // A missing ReferenceGrant rejects the listener (RefNotPermitted). Any
        // other problem with its certificate only fails ResolvedRefs, as on a
        // Gateway listener.
        let ListenerCertificates {
            refs: tls_cert_refs,
            error: cert_error,
        } = if matches!(l.protocol.as_str(), "HTTPS" | "TLS") {
            resolve_listener_certificates(l.tls.as_ref(), "ListenerSet", &namespace, store)
        } else {
            ListenerCertificates::default()
        };
        let ref_not_permitted = matches!(cert_error, Some(CertificateRefError::NotPermitted));
        let mut tls_cert_blocked = false;
        let mut policy_cert_error: Option<String> = None;
        if matches!(l.protocol.as_str(), "HTTPS" | "TLS") {
            let mode = l
                .tls
                .as_ref()
                .and_then(|t| t.mode.as_deref())
                .unwrap_or("Terminate");
            if mode == "Terminate"
                && let Some(tls_config) = l.tls.as_ref()
                && !ref_not_permitted
                && let Some(cls_policy) = policy.as_ref()
            {
                let class_label = parent_class_name.as_deref().unwrap_or("");
                if tls_config.certificate_refs.len() > 1 && !name.is_empty() {
                    audit.warning_events.push(
                            crate::tls_policy::PolicyWarningEvent {
                                object_api_version: "gateway.networking.k8s.io/v1",
                                object_kind: "ListenerSet",
                                object_namespace: namespace.clone(),
                                object_name: name.clone(),
                                reason: "UnusedCertificateRefs",
                                discriminator: format!("listener-extra-certs:{}", l.name),
                                message: format!(
                                    "Listener '{}' specifies {} certificateRefs; minkgw serves and audits only certificateRefs[0] and ignores certificateRefs[1..]",
                                    l.name,
                                    tls_config.certificate_refs.len()
                                ),
                            },
                        );
                }
                if let Some((cert_ns, cert_name)) = tls_cert_refs.first() {
                    let secret_key = NamespacedName {
                        namespace: cert_ns.clone(),
                        name: cert_name.clone(),
                    };
                    if let Some(secret) = store.secrets.get(&secret_key)
                        && let Some(cert_pem) = secret.data.get("tls.crt")
                    {
                        if let Some(rs) = cls_policy.effective_enforce_rule_set(true)
                            && let Some(blocked) =
                                crate::tls_policy::first_blocked_cert_in_pem(cert_pem, rs)
                        {
                            tls_cert_blocked = true;
                            let msg = format!(
                                "Listener '{}' certificate Secret {}/{} uses key algorithm {} blocked by GatewayClass '{}' enforce policy",
                                l.name, cert_ns, cert_name, blocked, class_label
                            );
                            policy_cert_error = Some(msg.clone());
                            audit
                                .noncompliant_listeners
                                .insert((cert_ns.clone(), cert_name.clone()));
                            if !name.is_empty() {
                                audit
                                    .warning_events
                                    .push(crate::tls_policy::PolicyWarningEvent {
                                        object_api_version: "gateway.networking.k8s.io/v1",
                                        object_kind: "ListenerSet",
                                        object_namespace: namespace.clone(),
                                        object_name: name.clone(),
                                        reason: "TlsPolicyNonCompliant",
                                        discriminator: format!(
                                            "listener-cert:{}:{cert_ns}:{}",
                                            l.name, cert_name
                                        ),
                                        message: msg,
                                    });
                            }
                        } else if let Some(rs) = cls_policy.effective_audit_rule_set(true)
                            && let Some(blocked) =
                                crate::tls_policy::first_blocked_cert_in_pem(cert_pem, &rs)
                        {
                            audit
                                .noncompliant_listeners
                                .insert((cert_ns.clone(), cert_name.clone()));
                            if !name.is_empty() {
                                audit.warning_events.push(
                                            crate::tls_policy::PolicyWarningEvent {
                                                object_api_version: "gateway.networking.k8s.io/v1",
                                                object_kind: "ListenerSet",
                                                object_namespace: namespace.clone(),
                                                object_name: name.clone(),
                                                reason: "TlsPolicyAuditViolation",
                                                discriminator: format!(
                                                    "listener-cert:{}:{cert_ns}:{}",
                                                    l.name, cert_name
                                                ),
                                                message: format!(
                                                    "Listener '{}' certificate Secret {}/{} uses key algorithm {} flagged by GatewayClass '{}' audit policy",
                                                    l.name, cert_ns, cert_name, blocked, class_label
                                                ),
                                            },
                                        );
                            }
                        }
                    }
                }
            }
        }

        // Frontend client certificate validation is configured on the parent
        // Gateway (spec.tls.frontend) and applies to every HTTPS listener on the
        // port, ListenerSet listeners included. An invalid block fails
        // ResolvedRefs and rejects the listener (NoValidCACertificate).
        let frontend_validation_error: Option<(String, String)> = if l.protocol == "HTTPS" {
            gateway_entry.as_ref().and_then(|gw| {
                match gw.tls.frontend_validation_for_port(l.port) {
                    Some(crate::store::ClientValidationOutcome::Invalid {
                        reason,
                        message,
                        ..
                    }) => Some((reason.clone(), message.clone())),
                    Some(crate::store::ClientValidationOutcome::Valid(v)) => v.ref_error.clone(),
                    None => None,
                }
            })
        } else {
            None
        };
        let no_valid_ca = l.protocol == "HTTPS"
            && gateway_entry.as_ref().is_some_and(|gw| {
                matches!(
                    gw.tls.frontend_validation_for_port(l.port),
                    Some(crate::store::ClientValidationOutcome::Invalid { .. })
                )
            });

        let (external_auth_filters, filter_accepted_err, filter_resolved_err) =
            crate::reconcilers::external_auth::validate_listener_filters(
                l,
                &namespace,
                "ListenerSet",
                store,
            );

        let base_resolved_refs = !invalid_route_kinds
            && !ref_not_permitted
            && frontend_validation_error.is_none()
            && filter_resolved_err.is_none();
        let resolved_refs =
            base_resolved_refs && cert_error.is_none() && policy_cert_error.is_none();
        let l_accepted = attach_allowed
            && protocol_supported
            && port_unavailable.is_none()
            && !conflicted
            && base_resolved_refs
            && !no_valid_ca
            && filter_accepted_err.is_none();
        let l_programmed = l_accepted && resolved_refs;

        listener_states.push(ListenerState {
            name: l.name.clone(),
            port: l.port,
            protocol: l.protocol.clone(),
            hostname: l.hostname.clone(),
            accepted: l_accepted,
            conflicted,
            resolved_refs,
            allowed_routes,
            tls_cert_refs,
            tls_mode,
            external_auth_filters,
            tls_cert_blocked,
        });

        // Accepted/reason depends on what went wrong (priority: NotAllowed >
        // UnsupportedProtocol > PortUnavailable > HostnameConflict /
        // ProtocolConflict > InvalidRouteKinds / RefNotPermitted > listener
        // filters > Accepted).
        let conflict = conflict.map(|conflict| match conflict {
            ListenerConflict::Hostname => (
                "HostnameConflict",
                "Hostname conflicts with higher-precedence listener",
            ),
            ListenerConflict::Protocol => (
                "ProtocolConflict",
                "Protocol conflicts with higher-precedence listener on same port",
            ),
        });
        let (accept_reason, accept_msg): (&str, &str) = if !attach_allowed {
            ("NotAllowed", "ListenerSet not allowed on parent Gateway")
        } else if !protocol_supported {
            ("UnsupportedProtocol", "Protocol not supported")
        } else if let Some(message) = port_unavailable.as_deref() {
            ("PortUnavailable", message)
        } else if let Some(conflict) = conflict {
            conflict
        } else if invalid_route_kinds {
            (
                "InvalidRouteKinds",
                "allowedRoutes.kinds includes kinds incompatible with listener protocol",
            )
        } else if ref_not_permitted {
            (
                "RefNotPermitted",
                "Cross-namespace certificate reference not permitted by ReferenceGrant",
            )
        } else if let Some((reason, message)) = filter_accepted_err.as_ref() {
            (*reason, message.as_str())
        } else if let Some((reason, message)) = filter_resolved_err.as_ref() {
            (*reason, message.as_str())
        } else if no_valid_ca {
            (
                "NoValidCACertificate",
                "No valid CA certificate for frontend client certificate validation",
            )
        } else {
            ("Accepted", "Listener accepted")
        };
        let accepted_cond = status::build_condition(
            "Accepted",
            l_accepted,
            accept_reason,
            accept_msg,
            generation,
        );
        let (resolved_reason, resolved_msg): (&str, &str) = if invalid_route_kinds {
            (
                "InvalidRouteKinds",
                "allowedRoutes.kinds includes kinds incompatible with listener protocol",
            )
        } else if ref_not_permitted {
            (
                "RefNotPermitted",
                "Cross-namespace certificate reference not permitted by ReferenceGrant",
            )
        } else if let Some((reason, message)) = frontend_validation_error.as_ref() {
            (reason.as_str(), message.as_str())
        } else if let Some((reason, message)) = filter_resolved_err.as_ref() {
            (*reason, message.as_str())
        } else if let Some(error) = cert_error.as_ref() {
            (error.reason(), error.message())
        } else if let Some(msg) = policy_cert_error.as_ref() {
            ("InvalidCertificateRef", msg.as_str())
        } else {
            ("ResolvedRefs", "All refs resolved")
        };
        // Programmed condition mirrors the Accepted failure reason when
        // not programmed — conformance expects the specific reason
        // (HostnameConflict / ProtocolConflict / NotAllowed / etc.) on
        // Programmed=False, not a generic "Pending". An accepted listener with
        // unresolved references is Invalid.
        let (programmed_reason, programmed_msg) = if l_programmed {
            ("Programmed", "Listener programmed")
        } else if l_accepted {
            ("Invalid", resolved_msg)
        } else {
            (accept_reason, accept_msg)
        };
        let programmed_cond = status::build_condition(
            "Programmed",
            l_programmed,
            programmed_reason,
            programmed_msg,
            generation,
        );
        let resolved_cond = status::build_condition(
            "ResolvedRefs",
            resolved_refs,
            resolved_reason,
            resolved_msg,
            generation,
        );
        // Conflicted condition — True when hostname/protocol conflict detected.
        let (conflict_reason, conflict_msg) = conflict.unwrap_or(("NoConflicts", "No conflicts"));
        let conflicted_cond = status::build_condition(
            "Conflicted",
            conflicted,
            conflict_reason,
            conflict_msg,
            generation,
        );
        per_listener.push((
            l.name.clone(),
            vec![
                accepted_cond,
                programmed_cond,
                resolved_cond,
                conflicted_cond,
            ],
            supported_kinds,
        ));
    }

    // ListenerSet-level Accepted: true when attachment is allowed AND at least
    // one listener is accepted. Otherwise False with a reason explaining why.
    let any_listener_ok = listener_states.iter().any(|l| l.accepted);
    let top_accepted = attach_allowed && any_listener_ok;
    let (top_reason, top_message) = if !attach_allowed {
        (reason, message)
    } else if !any_listener_ok {
        (
            "ListenersNotValid",
            "all listeners are invalid or conflict with higher-precedence listeners",
        )
    } else {
        ("Accepted", "ListenerSet accepted")
    };

    let top_conditions = vec![
        status::build_condition(
            "Accepted",
            top_accepted,
            top_reason,
            top_message,
            generation,
        ),
        status::build_condition(
            "Programmed",
            top_accepted,
            if top_accepted {
                "Programmed"
            } else {
                top_reason
            },
            if top_accepted {
                "ListenerSet programmed"
            } else {
                top_message
            },
            generation,
        ),
    ];

    let state = ListenerSetState {
        name,
        namespace,
        parent_gateway: parent_key,
        listeners: listener_states,
        accepted: top_accepted,
        generation,
        not_accepted_reason: if top_accepted {
            None
        } else {
            Some(top_reason.to_string())
        },
        creation_timestamp: my_creation_ts,
    };

    (state, top_conditions, per_listener, audit)
}

pub async fn reconcile_listener_set(
    ls: Arc<ListenerSet>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let name = ls
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?
        .to_string();
    let namespace = ls
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?
        .to_string();

    // Skip deleted objects
    if ls.metadata.deletion_timestamp.is_some() {
        ctx.store.evict_listener_set(&NamespacedName {
            namespace: namespace.clone(),
            name: name.clone(),
        });
        return Ok(Action::await_change());
    }

    // From the store cache, which the Namespace reconciler fills; it re-runs
    // this ListenerSet once it has seen the namespace's labels.
    let ns_labels = ctx.store.cached_namespace_labels(&namespace);

    let (state, top_conditions, per_listener, audit) =
        evaluate_listener_set_with_audit(&ls, &ctx.store, ns_labels.as_ref());

    let mut metric_counts: std::collections::BTreeMap<(String, &'static str), u64> =
        std::collections::BTreeMap::new();
    if let Some(class_name) = audit.gateway_class_name.as_ref()
        && !audit.noncompliant_listeners.is_empty()
    {
        metric_counts.insert(
            (class_name.clone(), "listener"),
            audit.noncompliant_listeners.len() as u64,
        );
    }
    crate::tls_policy::TLS_POLICY_METRICS.set_owner_noncompliant(
        "ListenerSet",
        &namespace,
        &name,
        metric_counts,
    );

    let key = NamespacedName {
        namespace: namespace.clone(),
        name: name.clone(),
    };
    // Keep listeners for the attached-routes counting closure below.
    let state_listeners = state.listeners.clone();
    let parent = state.parent_gateway.clone();
    let new_auth = if state.accepted {
        crate::store::auth_backend_names(&state.listeners)
    } else {
        Vec::new()
    };
    let old_auth = ctx
        .store
        .listener_sets
        .get(&key)
        .filter(|e| e.value().accepted)
        .map(|e| crate::store::auth_backend_names(&e.value().listeners))
        .unwrap_or_default();
    if ctx
        .store
        .insert_and_notify(&ctx.store.listener_sets, key.clone(), state)
    {
        if old_auth != new_auth {
            let mut changed = old_auth;
            for b in new_auth {
                if !changed.contains(&b) {
                    changed.push(b);
                }
            }
            if !changed.is_empty() {
                ctx.store.publish(Event::AuthBackends(changed));
            }
        }
        ctx.store.publish(Event::ListenerSet {
            key,
            parent: parent.clone(),
        });
    }

    if !ctx.store.gateways.contains_key(&parent) && gateway_exists(&ctx.client, &parent).await? {
        // Another controller serves the parent, and the status is that
        // controller's. If the parent is ours but not cached yet, its event
        // re-runs this ListenerSet.
        return Ok(Action::await_change());
    }

    // Write status. AttachedRoutes count is intentionally computed from the
    // store cache right before patching.

    let ls_key = NamespacedName {
        namespace: namespace.clone(),
        name: name.clone(),
    };
    let attached_routes: Vec<i64> = per_listener
        .iter()
        .map(|(listener_name, _, _)| {
            state_listeners
                .iter()
                .find(|l| l.name == *listener_name)
                .map_or(0, |l| count_attached_routes(&ctx.store, &ls_key, l))
        })
        .collect();

    let api: Api<ListenerSet> = Api::namespaced(ctx.client.clone(), &namespace);
    let status_write = status::patch_atomic_status_with_rv(&api, &name, ls.as_ref(), |current| {
        build_listener_set_status_patch(
            current,
            &name,
            &namespace,
            &top_conditions,
            &per_listener,
            &attached_routes,
        )
    })
    .await?;
    let status_stale = status_write.record(&ctx.store, ls.as_ref());

    crate::tls_policy::emit_policy_warning_events(&ctx.client, &audit.warning_events).await;

    // Parent Gateway, siblings, attached routes, Namespace labels and data
    // plane acks all re-run this ListenerSet through the store's events.
    if status_stale {
        Ok(Action::requeue(std::time::Duration::ZERO))
    } else {
        Ok(Action::await_change())
    }
}

/// Whether the API server has the Gateway, and it is not being deleted.
async fn gateway_exists(client: &kube::Client, key: &NamespacedName) -> Result<bool, kube::Error> {
    let api: Api<Gateway> = Api::namespaced(client.clone(), &key.namespace);
    let gateway = api.get_metadata_opt(&key.name).await?;
    Ok(gateway.is_some_and(|gw| gw.metadata.deletion_timestamp.is_none()))
}

/// Count the TLSRoutes, or HTTPRoutes and GRPCRoutes, attached to `listener` of
/// the ListenerSet `key`: those with an accepted parentRef to it that the
/// listener's `allowedRoutes` admit. Whether the listener is accepted does not
/// matter, as Gateway API requires.
pub(crate) fn count_attached_routes(
    store: &ConfigStore,
    key: &NamespacedName,
    listener: &ListenerState,
) -> i64 {
    if listener.protocol == "TLS" {
        return super::gateway::count_attached_tls_routes(
            store,
            ParentKind::ListenerSet,
            key,
            listener,
        );
    }
    let is_attached =
        |kind: RouteKind, parents: &[ParentRefState], route_ns: &str, hostnames: &[String]| {
            listener.admits_kind(kind)
                && parents.iter().any(|pr| {
                    pr.parent_kind == ParentKind::ListenerSet
                        && pr.accepted
                        && pr.gateway_namespace == key.namespace
                        && pr.gateway_name == key.name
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
                    &key.namespace,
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

/// Condition types owned by minkgw on `ListenerSet.status.conditions`.
pub const OWNED_LISTENER_SET_CONDITIONS: &[&str] = &["Accepted", "Programmed"];

/// Condition types owned by minkgw on `ListenerSet.status.listeners[].conditions`.
pub const OWNED_LISTENER_CONDITIONS: &[&str] =
    &["Accepted", "Programmed", "Conflicted", "ResolvedRefs"];

fn build_listener_set_status_patch(
    current: &ListenerSet,
    name: &str,
    namespace: &str,
    top_conditions: &[Condition],
    per_listener: &[status::DesiredListenerStatus],
    attached_routes: &[i64],
) -> Option<serde_json::Value> {
    let current_conditions = current
        .status
        .as_ref()
        .map(|s| s.conditions.as_slice())
        .unwrap_or(&[]);
    let current_listeners = current
        .status
        .as_ref()
        .map(|s| s.listeners.as_slice())
        .unwrap_or(&[]);

    let listener_statuses: Vec<serde_json::Value> = per_listener
        .iter()
        .enumerate()
        .map(|(idx, (lname, conds, supported_kinds))| {
            let mut preserved = conds.clone();
            if let Some(existing) = current_listeners.iter().find(|l| l.name == *lname) {
                status::preserve_last_transition_times(&existing.conditions, &mut preserved);
            }
            let attached = attached_routes.get(idx).copied().unwrap_or(0);
            json!({
                "name": lname,
                "attachedRoutes": attached,
                "conditions": status::conditions_to_json(&preserved),
                "supportedKinds": supported_kinds.iter().map(|(g, k)| json!({"group": g, "kind": k})).collect::<Vec<_>>(),
            })
        })
        .collect();

    let (owned_current_top, owned_desired_top) = (
        status::filter_and_sort_conditions(current_conditions, OWNED_LISTENER_SET_CONDITIONS),
        status::filter_and_sort_conditions(top_conditions, OWNED_LISTENER_SET_CONDITIONS),
    );
    let listener_status_changed =
        listener_set_listeners_changed(current.status.as_ref(), per_listener, &listener_statuses);
    if !listener_status_changed && status::conditions_equal(&owned_current_top, &owned_desired_top)
    {
        return None;
    }

    let mut preserved_top = top_conditions.to_vec();
    status::preserve_last_transition_times(current_conditions, &mut preserved_top);

    Some(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "ListenerSet",
        "metadata": {
            "name": name,
            "namespace": namespace,
        },
        "status": {
            "conditions": status::conditions_to_json(&preserved_top),
            "listeners": listener_statuses,
        }
    }))
}

fn listener_set_listeners_changed(
    current_status: Option<&crate::gateway_types::ListenerSetStatus>,
    desired_listeners: &[status::DesiredListenerStatus],
    listener_statuses: &[serde_json::Value],
) -> bool {
    current_status.is_none_or(|s| {
        status::listeners_need_patch(
            &s.listeners,
            desired_listeners,
            listener_statuses,
            OWNED_LISTENER_CONDITIONS,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelectorRequirement;

    use std::collections::BTreeMap;

    fn empty() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    #[test]
    fn allowed_same_matches_same_namespace() {
        assert!(is_allowed(
            Some("Same"),
            "ns-a",
            "ns-a",
            None,
            Some(&empty())
        ));
        assert!(!is_allowed(
            Some("Same"),
            "ns-a",
            "ns-b",
            None,
            Some(&empty())
        ));
    }

    #[test]
    fn allowed_all_matches_any() {
        assert!(is_allowed(
            Some("All"),
            "ns-a",
            "ns-b",
            None,
            Some(&empty())
        ));
        assert!(is_allowed(
            Some("All"),
            "ns-a",
            "ns-a",
            None,
            Some(&empty())
        ));
    }

    #[test]
    fn allowed_none_rejects() {
        assert!(!is_allowed(None, "ns-a", "ns-a", None, Some(&empty())));
    }

    fn requirement(key: &str, operator: &str, values: &[&str]) -> LabelSelectorRequirement {
        LabelSelectorRequirement {
            key: key.to_string(),
            operator: operator.to_string(),
            values: (!values.is_empty()).then(|| values.iter().map(|v| v.to_string()).collect()),
        }
    }

    /// Whether `selector` admits a namespace with `labels`; None if they are
    /// not known.
    fn selected(selector: &LabelSelector, labels: Option<&[(&str, &str)]>) -> bool {
        let labels = labels.map(|labels| {
            labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        });
        is_allowed(
            Some("Selector"),
            "infra",
            "apps",
            Some(selector),
            labels.as_ref(),
        )
    }

    #[test]
    fn allowed_selector_matches_labels() {
        let selector = LabelSelector {
            match_labels: Some(BTreeMap::from([("allowed".into(), "ns".into())])),
            match_expressions: None,
        };
        assert!(selected(&selector, Some(&[("allowed", "ns")])));
        assert!(!selected(&selector, Some(&[("allowed", "other")])));
        assert!(!selected(&selector, Some(&[])));
        assert!(!selected(&selector, None));
    }

    /// `matchExpressions` narrows what `matchLabels` admits: a namespace that
    /// it excludes must not attach listeners to the Gateway.
    #[test]
    fn allowed_selector_applies_match_expressions() {
        let both = LabelSelector {
            match_labels: Some(BTreeMap::from([("team".into(), "web".into())])),
            match_expressions: Some(vec![requirement("env", "NotIn", &["dev"])]),
        };
        assert!(selected(&both, Some(&[("team", "web"), ("env", "prod")])));
        assert!(selected(&both, Some(&[("team", "web")])));
        assert!(!selected(&both, Some(&[("team", "web"), ("env", "dev")])));
        assert!(!selected(&both, Some(&[("team", "db"), ("env", "prod")])));

        let only = |r| LabelSelector {
            match_labels: None,
            match_expressions: Some(vec![r]),
        };
        let trusted = only(requirement("tier", "In", &["gold", "silver"]));
        assert!(selected(&trusted, Some(&[("tier", "gold")])));
        assert!(!selected(&trusted, Some(&[("tier", "bronze")])));

        // Labels that are not known yet do not count as absent.
        let not_blocked = only(requirement("blocked", "DoesNotExist", &[]));
        assert!(selected(&not_blocked, Some(&[])));
        assert!(!selected(&not_blocked, Some(&[("blocked", "")])));
        assert!(!selected(&not_blocked, None));
    }

    #[test]
    fn allowed_selector_empty_rejects() {
        assert!(!selected(&LabelSelector::default(), Some(&[("a", "b")])));
        let labels = empty();
        assert!(!is_allowed(
            Some("Selector"),
            "ns-a",
            "ns-a",
            None,
            Some(&labels)
        ));
    }

    /// From the Gateway's spec to the ListenerSet's status: the excluded
    /// namespace gets no listener, although `matchLabels` admits it.
    #[test]
    fn a_namespace_that_match_expressions_excludes_cannot_attach() {
        let selector = LabelSelector {
            match_labels: Some(BTreeMap::from([("team".into(), "web".into())])),
            match_expressions: Some(vec![requirement("env", "NotIn", &["dev"])]),
        };
        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                ..Default::default()
            },
        );
        let gateway = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "generation": 1},
            "spec": {
                "gatewayClassName": "minkgw",
                "listeners": [{"name": "own", "port": 80, "protocol": "HTTP"}],
                "allowedListeners": {"namespaces": {"from": "Selector", "selector": selector}}
            }
        }))
        .unwrap();
        crate::reconcilers::gateway::reconcile_gateway_pre(
            &gateway,
            &store,
            crate::reconcilers::gateway::DeploymentLookup::NotNeeded,
        )
        .unwrap();
        let ls = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "ListenerSet",
            "metadata": {"name": "ls", "namespace": "apps", "generation": 1},
            "spec": {
                "parentRef": {"name": "gw", "namespace": "infra"},
                "listeners": [{"name": "extra", "port": 8080, "protocol": "HTTP"}]
            }
        }))
        .unwrap();
        for (env, accepted) in [("prod", true), ("dev", false)] {
            let labels = BTreeMap::from([
                ("team".to_string(), "web".to_string()),
                ("env".to_string(), env.to_string()),
            ]);
            let (state, top, _) = evaluate_listener_set(&ls, &store, Some(&labels));
            assert_eq!(state.accepted, accepted, "env={env}: {top:?}");
        }
    }

    #[test]
    fn allowed_unknown_values_reject() {
        assert!(!is_allowed(
            Some("Nonsense"),
            "ns-a",
            "ns-a",
            None,
            Some(&empty())
        ));
    }

    // -- gap-fix regression tests --

    use crate::gateway_types::{
        AllowedRoutes, GatewayTLSConfig, Listener, ListenerSet, ListenerSetSpec,
        ParentGatewayReference, RouteGroupKind, RouteNamespaces, SecretObjectReference,
    };
    use crate::store::{
        ConfigStore, GatewayState, NamespacedName, ReferenceGrantFrom, ReferenceGrantState,
        ReferenceGrantTo,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn base_gateway(ns: &str, name: &str) -> GatewayState {
        GatewayState {
            name: name.to_string(),
            namespace: ns.to_string(),
            listeners: Vec::new(),
            generation: 1,
            allowed_listener_namespaces_from: Some("All".to_string()),
            allowed_listener_selector: None,

            ..Default::default()
        }
    }

    fn ls_with_listener(
        ns: &str,
        name: &str,
        parent: &NamespacedName,
        listener: Listener,
    ) -> ListenerSet {
        ListenerSet {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: ListenerSetSpec {
                parent_ref: ParentGatewayReference {
                    group: Some("gateway.networking.k8s.io".to_string()),
                    kind: Some("Gateway".to_string()),
                    namespace: Some(parent.namespace.clone()),
                    name: parent.name.clone(),
                },
                listeners: vec![listener],
            },
            status: None,
        }
    }

    #[test]
    fn listener_set_invalid_route_kinds_on_tls_passthrough() {
        // Mirror of ListenerSetAllowedRoutesSupportedKinds: TLS Passthrough
        // listener with allowedRoutes.kinds: [HTTPRoute] must emit
        // ResolvedRefs=False reason=InvalidRouteKinds.
        let store = ConfigStore::new();
        let parent = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        store
            .gateways
            .insert(parent.clone(), base_gateway("infra", "gw"));

        let listener = Listener {
            name: "tls-only".to_string(),
            port: 443,
            protocol: "TLS".to_string(),
            hostname: Some("tls-only.com".to_string()),
            tls: Some(GatewayTLSConfig {
                mode: Some("Passthrough".to_string()),
                certificate_refs: Vec::new(),
            }),
            allowed_routes: Some(AllowedRoutes {
                namespaces: Some(RouteNamespaces {
                    from: Some("All".to_string()),
                    selector: None,
                }),
                kinds: vec![RouteGroupKind {
                    group: None,
                    kind: "HTTPRoute".to_string(),
                }],
            }),
            filters: None,
        };
        let ls = ls_with_listener("infra", "ls", &parent, listener);

        let (state, _top, per_listener) = evaluate_listener_set(&ls, &store, None);
        assert!(!state.accepted, "LS must be not accepted");
        assert_eq!(
            state.not_accepted_reason.as_deref(),
            Some("ListenersNotValid")
        );
        let (_, conds, _kinds) = &per_listener[0];
        let resolved = conds.iter().find(|c| c.type_ == "ResolvedRefs").unwrap();
        assert_eq!(resolved.status, "False");
        assert_eq!(resolved.reason, "InvalidRouteKinds");
    }

    #[test]
    fn listener_set_ref_not_permitted_cross_ns_cert_without_grant() {
        // Mirror of ListenerSetReferenceGrant: HTTPS listener with cert in
        // another namespace and no ReferenceGrant → listener ResolvedRefs=False
        // reason=RefNotPermitted, LS Accepted=False reason=ListenersNotValid.
        let store = ConfigStore::new();
        let parent = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        store
            .gateways
            .insert(parent.clone(), base_gateway("infra", "gw"));

        let listener = Listener {
            name: "https".to_string(),
            port: 443,
            protocol: "HTTPS".to_string(),
            hostname: Some("no-grant.com".to_string()),
            tls: Some(GatewayTLSConfig {
                mode: Some("Terminate".to_string()),
                certificate_refs: vec![SecretObjectReference {
                    group: Some("".to_string()),
                    kind: Some("Secret".to_string()),
                    name: "certificate".to_string(),
                    namespace: Some("web-backend".to_string()),
                }],
            }),
            allowed_routes: None,
            filters: None,
        };
        let ls = ls_with_listener("cross-ns", "ls-no-grant", &parent, listener);

        let (state, _top, per_listener) = evaluate_listener_set(&ls, &store, None);
        assert!(!state.accepted);
        assert_eq!(
            state.not_accepted_reason.as_deref(),
            Some("ListenersNotValid")
        );
        let (_, conds, _) = &per_listener[0];
        let resolved = conds.iter().find(|c| c.type_ == "ResolvedRefs").unwrap();
        assert_eq!(resolved.status, "False");
        assert_eq!(resolved.reason, "RefNotPermitted");
    }

    /// #77: `tls_cert_refs` holds only the permitted references before the
    /// first forbidden one, so a later reference never becomes the primary.
    #[test]
    fn listener_set_state_keeps_only_permitted_cert_refs() {
        let store = ConfigStore::new();
        let parent = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        store
            .gateways
            .insert(parent.clone(), base_gateway("infra", "gw"));
        let stored_refs = |names: &[(Option<&str>, &str)]| {
            let listener = Listener {
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                tls: Some(GatewayTLSConfig {
                    mode: Some("Terminate".to_string()),
                    certificate_refs: names
                        .iter()
                        .map(|(namespace, name)| SecretObjectReference {
                            group: None,
                            kind: None,
                            name: name.to_string(),
                            namespace: namespace.map(str::to_string),
                        })
                        .collect(),
                }),
                ..Default::default()
            };
            let ls = ls_with_listener("apps", "ls", &parent, listener);
            let (state, _, _) = evaluate_listener_set(&ls, &store, None);
            state.listeners[0].tls_cert_refs.clone()
        };
        let pair = |namespace: &str, name: &str| (namespace.to_string(), name.to_string());
        let foreign = (Some("certs"), "c");
        let local = (None, "d");

        assert!(stored_refs(&[foreign]).is_empty());
        assert!(stored_refs(&[foreign, local]).is_empty());
        assert_eq!(stored_refs(&[local, foreign]), vec![pair("apps", "d")]);

        store.reference_grants.insert(
            NamespacedName {
                namespace: "certs".to_string(),
                name: "rg".to_string(),
            },
            ReferenceGrantState {
                namespace: "certs".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "ListenerSet".to_string(),
                    namespace: "apps".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Secret".to_string(),
                    name: Some("c".to_string()),
                }],
            },
        );
        assert_eq!(
            stored_refs(&[foreign, local]),
            vec![pair("certs", "c"), pair("apps", "d")]
        );
        assert!(stored_refs(&[(Some("certs"), "other"), local]).is_empty());
    }

    #[test]
    fn listener_set_cert_grant_permits_cross_ns() {
        // Same as above but with a matching ReferenceGrant → accepted.
        let store = ConfigStore::new();
        let parent = NamespacedName {
            namespace: "infra".to_string(),
            name: "gw".to_string(),
        };
        store
            .gateways
            .insert(parent.clone(), base_gateway("infra", "gw"));
        store.secrets.insert(
            NamespacedName {
                namespace: "web-backend".to_string(),
                name: "certificate".to_string(),
            },
            crate::test_support::server_pair_secret(),
        );
        store.reference_grants.insert(
            NamespacedName {
                namespace: "web-backend".to_string(),
                name: "rg".to_string(),
            },
            ReferenceGrantState {
                namespace: "web-backend".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "ListenerSet".to_string(),
                    namespace: "infra".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Secret".to_string(),
                    name: None,
                }],
            },
        );

        let listener = Listener {
            name: "https".to_string(),
            port: 443,
            protocol: "HTTPS".to_string(),
            hostname: Some("with-grant.com".to_string()),
            tls: Some(GatewayTLSConfig {
                mode: Some("Terminate".to_string()),
                certificate_refs: vec![SecretObjectReference {
                    group: Some("".to_string()),
                    kind: Some("Secret".to_string()),
                    name: "certificate".to_string(),
                    namespace: Some("web-backend".to_string()),
                }],
            }),
            allowed_routes: None,
            filters: None,
        };
        let ls = ls_with_listener("infra", "ls-grant", &parent, listener);

        let (state, _top, per_listener) = evaluate_listener_set(&ls, &store, None);
        assert!(state.accepted, "LS with matching grant must be accepted");
        let (_, conds, _) = &per_listener[0];
        let resolved = conds.iter().find(|c| c.type_ == "ResolvedRefs").unwrap();
        assert_eq!(resolved.status, "True");
    }

    #[test]
    fn namespace_allowed_selector_matches_labels() {
        use crate::reconcilers::http_route::namespace_allowed;
        use crate::store::AllowedRoutesState;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
        let allowed = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([("allowed".to_string(), "ns".to_string())])),
                match_expressions: None,
            }),
            kinds: None,
        };
        let mut labels = BTreeMap::new();
        labels.insert("allowed".to_string(), "ns".to_string());
        assert!(namespace_allowed(
            &allowed,
            "other-ns",
            "gw-ns",
            Some(&labels)
        ));

        let wrong = BTreeMap::new();
        assert!(!namespace_allowed(
            &allowed,
            "other-ns",
            "gw-ns",
            Some(&wrong)
        ));
        assert!(!namespace_allowed(&allowed, "other-ns", "gw-ns", None));
    }

    #[test]
    fn namespace_allowed_selector_empty_labels_match_all() {
        use crate::reconcilers::http_route::namespace_allowed;
        use crate::store::AllowedRoutesState;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
        let allowed = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector::default()),
            kinds: None,
        };
        let labels = BTreeMap::new();
        assert!(namespace_allowed(
            &allowed,
            "any-ns",
            "gw-ns",
            Some(&labels)
        ));
        assert!(namespace_allowed(&allowed, "any-ns", "gw-ns", None));
    }

    #[test]
    fn namespace_allowed_selector_no_selector_rejects() {
        use crate::reconcilers::http_route::namespace_allowed;
        use crate::store::AllowedRoutesState;
        let allowed = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: None,
            kinds: None,
        };
        let labels = BTreeMap::new();
        assert!(!namespace_allowed(
            &allowed,
            "any-ns",
            "gw-ns",
            Some(&labels)
        ));
        assert!(!namespace_allowed(&allowed, "any-ns", "gw-ns", None));
    }

    #[test]
    fn namespace_allowed_selector_match_expressions() {
        use crate::reconcilers::http_route::namespace_allowed;
        use crate::store::AllowedRoutesState;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
            LabelSelector, LabelSelectorRequirement,
        };

        // Combined In + NotIn + Exists + DoesNotExist + matchLabels
        let allowed = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([("tier".to_string(), "app".to_string())])),
                match_expressions: Some(vec![
                    LabelSelectorRequirement {
                        key: "team".to_string(),
                        operator: "In".to_string(),
                        values: Some(vec!["blue".to_string(), "teal".to_string()]),
                    },
                    LabelSelectorRequirement {
                        key: "env".to_string(),
                        operator: "NotIn".to_string(),
                        values: Some(vec!["blocked".to_string()]),
                    },
                    LabelSelectorRequirement {
                        key: "tenant".to_string(),
                        operator: "Exists".to_string(),
                        values: None,
                    },
                    LabelSelectorRequirement {
                        key: "deprecated".to_string(),
                        operator: "DoesNotExist".to_string(),
                        values: None,
                    },
                ]),
            }),
            kinds: None,
        };

        let matching = BTreeMap::from([
            ("tier".to_string(), "app".to_string()),
            ("team".to_string(), "blue".to_string()),
            ("tenant".to_string(), "acme".to_string()),
        ]);
        // Notice "env" is absent -> NotIn matches
        assert!(namespace_allowed(
            &allowed,
            "ns-ok",
            "gw-ns",
            Some(&matching)
        ));

        // Present env=staging -> NotIn matches
        let mut with_env = matching.clone();
        with_env.insert("env".to_string(), "staging".to_string());
        assert!(namespace_allowed(
            &allowed,
            "ns-ok-env",
            "gw-ns",
            Some(&with_env)
        ));

        // env=blocked fails NotIn
        let mut blocked = matching.clone();
        blocked.insert("env".to_string(), "blocked".to_string());
        assert!(!namespace_allowed(
            &allowed,
            "ns-blocked",
            "gw-ns",
            Some(&blocked)
        ));

        // team=red fails In
        let mut wrong_team = matching.clone();
        wrong_team.insert("team".to_string(), "red".to_string());
        assert!(!namespace_allowed(
            &allowed,
            "ns-red",
            "gw-ns",
            Some(&wrong_team)
        ));

        // Missing tenant fails Exists
        let mut no_tenant = matching.clone();
        no_tenant.remove("tenant");
        assert!(!namespace_allowed(
            &allowed,
            "ns-no-tenant",
            "gw-ns",
            Some(&no_tenant)
        ));

        // Present deprecated fails DoesNotExist
        let mut deprecated = matching.clone();
        deprecated.insert("deprecated".to_string(), "true".to_string());
        assert!(!namespace_allowed(
            &allowed,
            "ns-deprecated",
            "gw-ns",
            Some(&deprecated)
        ));

        // Cache miss -> rejected even though DoesNotExist and NotIn are present
        assert!(!namespace_allowed(&allowed, "ns-pending", "gw-ns", None));

        // Invalid/unknown constraints fail closed
        let unknown_op = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![LabelSelectorRequirement {
                    key: "team".to_string(),
                    operator: "Gt".to_string(),
                    values: Some(vec!["1".to_string()]),
                }]),
            }),
            kinds: None,
        };
        assert!(!namespace_allowed(
            &unknown_op,
            "any",
            "gw-ns",
            Some(&matching)
        ));

        let empty_in_values = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![LabelSelectorRequirement {
                    key: "team".to_string(),
                    operator: "NotIn".to_string(),
                    values: Some(vec![]),
                }]),
            }),
            kinds: None,
        };
        assert!(!namespace_allowed(
            &empty_in_values,
            "any",
            "gw-ns",
            Some(&matching)
        ));

        let non_empty_exists = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![LabelSelectorRequirement {
                    key: "team".to_string(),
                    operator: "Exists".to_string(),
                    values: Some(vec!["unexpected".to_string()]),
                }]),
            }),
            kinds: None,
        };
        assert!(!namespace_allowed(
            &non_empty_exists,
            "any",
            "gw-ns",
            Some(&matching)
        ));
    }

    #[test]
    fn namespace_allowed_selector_defers_on_cache_miss_vs_absent_label() {
        use crate::reconcilers::http_route::namespace_allowed;
        use crate::store::AllowedRoutesState;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
            LabelSelector, LabelSelectorRequirement,
        };

        let empty = BTreeMap::new();

        let does_not_exist = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![LabelSelectorRequirement {
                    key: "restricted".to_string(),
                    operator: "DoesNotExist".to_string(),
                    values: None,
                }]),
            }),
            kinds: None,
        };
        // Cache miss (`None`) MUST reject rather than fabricate an empty map.
        assert!(!namespace_allowed(&does_not_exist, "ns-a", "gw-ns", None));
        // Cached namespace with genuinely absent label matches `DoesNotExist`.
        assert!(namespace_allowed(
            &does_not_exist,
            "ns-a",
            "gw-ns",
            Some(&empty)
        ));
        let with_restricted = BTreeMap::from([("restricted".to_string(), "1".to_string())]);
        assert!(!namespace_allowed(
            &does_not_exist,
            "ns-a",
            "gw-ns",
            Some(&with_restricted)
        ));

        let not_in = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![LabelSelectorRequirement {
                    key: "env".to_string(),
                    operator: "NotIn".to_string(),
                    values: Some(vec!["blocked".to_string()]),
                }]),
            }),
            kinds: None,
        };
        assert!(!namespace_allowed(&not_in, "ns-b", "gw-ns", None));
        assert!(namespace_allowed(&not_in, "ns-b", "gw-ns", Some(&empty)));
        let staging = BTreeMap::from([("env".to_string(), "staging".to_string())]);
        assert!(namespace_allowed(&not_in, "ns-b", "gw-ns", Some(&staging)));
        let blocked = BTreeMap::from([("env".to_string(), "blocked".to_string())]);
        assert!(!namespace_allowed(&not_in, "ns-b", "gw-ns", Some(&blocked)));

        // Unconstrained empty LabelSelector matches even before cache warms.
        let empty_selector = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector::default()),
            kinds: None,
        };
        assert!(namespace_allowed(&empty_selector, "ns-c", "gw-ns", None));
        assert!(namespace_allowed(
            &empty_selector,
            "ns-c",
            "gw-ns",
            Some(&empty)
        ));
    }

    #[test]
    fn listener_set_status_diff_ignores_foreign_conditions() {
        use crate::gateway_types::{ListenerSetStatus, ListenerStatus};

        let acc = status::build_condition("Accepted", true, "Accepted", "Listener accepted", 1);
        let prog =
            status::build_condition("Programmed", true, "Programmed", "Listener programmed", 1);
        let refs =
            status::build_condition("ResolvedRefs", true, "ResolvedRefs", "All refs resolved", 1);
        let conf = status::build_condition("Conflicted", false, "NoConflicts", "No conflicts", 1);
        let foreign = status::build_condition(
            "conformance.gateway.networking.k8s.io/Foreign",
            true,
            "Foreign",
            "foreign",
            1,
        );

        let cur = ListenerSetStatus {
            conditions: vec![prog.clone(), foreign.clone(), acc.clone()],
            listeners: vec![ListenerStatus {
                name: "http".to_string(),
                attached_routes: 3,
                supported_kinds: vec![],
                conditions: vec![
                    foreign.clone(),
                    refs.clone(),
                    conf.clone(),
                    prog.clone(),
                    acc.clone(),
                ],
            }],
        };

        let desired_listeners = vec![(
            "http".to_string(),
            vec![acc.clone(), prog.clone(), refs, conf],
            vec![],
        )];
        let listener_statuses = vec![serde_json::json!({
            "name": "http",
            "attachedRoutes": 3,
        })];

        assert!(!listener_set_listeners_changed(
            Some(&cur),
            &desired_listeners,
            &listener_statuses,
        ));
        let cur_top =
            status::filter_and_sort_conditions(&cur.conditions, OWNED_LISTENER_SET_CONDITIONS);
        let des_top =
            status::filter_and_sort_conditions(&[acc.clone(), prog], OWNED_LISTENER_SET_CONDITIONS);
        assert!(status::conditions_equal(&cur_top, &des_top));

        let mut with_obsolete_owned = cur.clone();
        with_obsolete_owned.listeners.push(ListenerStatus {
            name: "removed".to_string(),
            attached_routes: 0,
            supported_kinds: vec![],
            conditions: vec![acc, foreign.clone()],
        });
        assert!(listener_set_listeners_changed(
            Some(&with_obsolete_owned),
            &desired_listeners,
            &listener_statuses,
        ));

        let mut with_obsolete_foreign_only = cur;
        with_obsolete_foreign_only.listeners.push(ListenerStatus {
            name: "removed".to_string(),
            attached_routes: 0,
            supported_kinds: vec![],
            conditions: vec![foreign],
        });
        assert!(!listener_set_listeners_changed(
            Some(&with_obsolete_foreign_only),
            &desired_listeners,
            &listener_statuses,
        ));
    }

    #[test]
    fn test_listenerset_external_auth_reference_grant_and_listeners_not_valid() {
        use crate::gateway_types::{
            BackendObjectReference, HTTPExternalAuthFilter, ListenerFilter, ListenerFilters,
        };
        use crate::store::{
            GatewayState, NamespacedName, ReferenceGrantFrom, ReferenceGrantState,
            ReferenceGrantTo, ServiceKey,
        };

        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "infra".into(),
                name: "gw".into(),
            },
            GatewayState {
                name: "gw".into(),
                namespace: "infra".into(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: Some("All".into()),
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
        store.service_port_map.insert(
            ServiceKey {
                namespace: "auth".into(),
                name: "auth-svc".into(),
                port: 9001,
            },
            9001,
        );
        // Grant permits Gateway in infra — NOT ListenerSet in apps!
        store.reference_grants.insert(
            NamespacedName {
                namespace: "auth".into(),
                name: "gw-only".into(),
            },
            ReferenceGrantState {
                namespace: "auth".into(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "Gateway".into(),
                    namespace: "infra".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("auth-svc".into()),
                }],
            },
        );

        let ls = ListenerSet {
            metadata: ObjectMeta {
                name: Some("ls-auth".into()),
                namespace: Some("apps".into()),
                generation: Some(1),
                ..Default::default()
            },
            spec: ListenerSetSpec {
                parent_ref: ParentGatewayReference {
                    group: Some("gateway.networking.k8s.io".into()),
                    kind: Some("Gateway".into()),
                    name: "gw".into(),
                    namespace: Some("infra".into()),
                },
                listeners: vec![Listener {
                    name: "http-auth".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    hostname: Some("ls.example.com".into()),
                    allowed_routes: None,
                    tls: None,
                    filters: Some(ListenerFilters {
                        requests: vec![ListenerFilter {
                            filter_type: "ExternalAuth".into(),
                            external_auth: Some(HTTPExternalAuthFilter {
                                protocol: "GRPC".into(),
                                backend_ref: BackendObjectReference {
                                    group: None,
                                    kind: Some("Service".into()),
                                    name: "auth-svc".into(),
                                    namespace: Some("auth".into()),
                                    port: Some(9001),
                                },
                                grpc: None,
                                http: None,
                                forward_body: None,
                            }),
                            extension_ref: None,
                        }],
                    }),
                }],
            },
            status: None,
        };

        // Without ListenerSet grant in `apps`, ListenerSet fails closed with RefNotPermitted.
        let (st_denied, _top_denied, per_denied) = evaluate_listener_set(&ls, &store, None);
        assert!(!st_denied.accepted);
        assert_eq!(
            st_denied.not_accepted_reason.as_deref(),
            Some("ListenersNotValid")
        );
        assert!(st_denied.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            per_denied[0]
                .1
                .iter()
                .find(|c| c.type_ == "ResolvedRefs")
                .unwrap()
                .reason,
            "RefNotPermitted"
        );

        // Adding ListenerSet grant in `apps` resolves and accepts the listener.
        store.reference_grants.insert(
            NamespacedName {
                namespace: "auth".into(),
                name: "ls-grant".into(),
            },
            ReferenceGrantState {
                namespace: "auth".into(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "ListenerSet".into(),
                    namespace: "apps".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("auth-svc".into()),
                }],
            },
        );
        let (st_ok, _top_ok, per_ok) = evaluate_listener_set(&ls, &store, None);
        assert!(st_ok.accepted);
        assert!(st_ok.listeners[0].accepted);
        assert!(st_ok.listeners[0].resolved_refs);
        assert!(!st_ok.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            per_ok[0].1.iter().filter(|c| c.type_ == "Accepted").count(),
            1
        );

        // Unsupported HTTP protocol -> ListenersNotValid with fail-closed sentinel preserved.
        let mut ls_http = ls;
        ls_http.spec.listeners[0].filters.as_mut().unwrap().requests[0]
            .external_auth
            .as_mut()
            .unwrap()
            .protocol = "HTTP".into();
        let (st_http, _top_http, per_http) = evaluate_listener_set(&ls_http, &store, None);
        assert!(!st_http.accepted);
        assert_eq!(
            st_http.not_accepted_reason.as_deref(),
            Some("ListenersNotValid")
        );
        assert!(st_http.listeners[0].external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            per_http[0]
                .1
                .iter()
                .find(|c| c.type_ == "Accepted")
                .unwrap()
                .reason,
            "UnsupportedValue"
        );
    }

    #[test]
    fn build_listener_set_status_patch_preserves_last_transition_time_for_top_and_listener_conditions()
     {
        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        let _clock = status::pin_condition_time(t2);

        let ls: ListenerSet = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": { "name": "ls", "namespace": "apps", "generation": 2, "resourceVersion": "2" },
            "spec": { "parentRef": { "name": "gw" }, "listeners": [] },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                    { "type": "Programmed", "status": "False", "reason": "Pending", "message": "wait", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                ],
                "listeners": [
                    {
                        "name": "http",
                        "attachedRoutes": 0,
                        "conditions": [
                            { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                            { "type": "Programmed", "status": "False", "reason": "Pending", "message": "wait", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                        ]
                    }
                ]
            }
        }))
        .unwrap();

        let top_desired = vec![
            status::build_condition("Accepted", true, "Accepted", "ListenerSet accepted", 2),
            status::build_condition(
                "Programmed",
                true,
                "Programmed",
                "ListenerSet programmed",
                2,
            ),
        ];
        let per_listener = vec![(
            "http".to_string(),
            vec![
                status::build_condition("Accepted", true, "Accepted", "Listener accepted", 2),
                status::build_condition("Programmed", true, "Programmed", "Listener programmed", 2),
            ],
            vec![(
                "gateway.networking.k8s.io".to_string(),
                "HTTPRoute".to_string(),
            )],
        )];
        let payload =
            build_listener_set_status_patch(&ls, "ls", "apps", &top_desired, &per_listener, &[1])
                .unwrap();

        fn ts_of<'a>(conds: &'a [serde_json::Value], ty: &str) -> &'a str {
            conds.iter().find(|c| c["type"] == ty).unwrap()["lastTransitionTime"]
                .as_str()
                .unwrap()
        }
        let top_conds = payload["status"]["conditions"].as_array().unwrap();
        assert_eq!(ts_of(top_conds, "Accepted"), t1.to_string());
        assert_eq!(ts_of(top_conds, "Programmed"), t2.to_string());
        let l_conds = payload["status"]["listeners"][0]["conditions"]
            .as_array()
            .unwrap();
        assert_eq!(ts_of(l_conds, "Accepted"), t1.to_string());
        assert_eq!(ts_of(l_conds, "Programmed"), t2.to_string());
        assert_eq!(payload["status"]["listeners"][0]["attachedRoutes"], 1);
    }

    #[tokio::test]
    async fn listener_set_stale_rv_conflict_preserves_server_last_transition_time() {
        use kube::client::Body;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let t1: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:01Z".parse().unwrap();
        let t2: k8s_openapi::jiff::Timestamp = "2026-01-01T00:00:02Z".parse().unwrap();
        let _clock = status::pin_condition_time(t2);

        let stale_ls: ListenerSet = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": { "name": "ls", "namespace": "apps", "uid": "ls-1", "generation": 1, "resourceVersion": "1" },
            "spec": { "parentRef": { "name": "gw" }, "listeners": [] }
        }))
        .unwrap();
        let server = Arc::new(Mutex::new(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": { "name": "ls", "namespace": "apps", "uid": "ls-1", "generation": 1, "resourceVersion": "2" },
            "spec": { "parentRef": { "name": "gw" }, "listeners": [] },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "reason": "Accepted", "message": "ok", "observedGeneration": 1, "lastTransitionTime": t1.to_string() },
                    { "type": "Programmed", "status": "False", "reason": "Pending", "message": "wait", "observedGeneration": 1, "lastTransitionTime": t1.to_string() }
                ],
                "listeners": []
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
        let api: Api<ListenerSet> = Api::namespaced(kube::Client::new(svc, "default"), "apps");
        let top_desired = vec![
            status::build_condition("Accepted", true, "Accepted", "ok", 1),
            status::build_condition("Programmed", true, "Programmed", "ready", 1),
        ];
        status::patch_atomic_status_with_rv(&api, "ls", &stale_ls, |current| {
            build_listener_set_status_patch(current, "ls", "apps", &top_desired, &[], &[])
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

    /// The status of a ListenerSet has no part per controller, so only the one
    /// that serves the parent Gateway may write it.
    #[tokio::test]
    async fn the_status_is_left_to_the_controller_of_the_parent_gateway() {
        let gateway = |metadata: serde_json::Value| {
            let mut gateway = json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": { "name": "gw", "namespace": "infra", "uid": "gw-1" },
                "spec": { "gatewayClassName": "of-another-install", "listeners": [] }
            });
            let extra = metadata.as_object().unwrap().clone();
            gateway["metadata"].as_object_mut().unwrap().extend(extra);
            gateway
        };
        let deleting = json!({ "deletionTimestamp": "2026-01-01T00:00:00Z" });
        for (parent, writes) in [
            (Some(gateway(json!({}))), false),
            (Some(gateway(deleting)), true),
            (None, true),
        ] {
            let (written, store) = reconcile_with_uncached_parent(&parent).await;
            assert_eq!(written, writes, "{parent:?}");

            // Nor does it report on the routes of that ListenerSet, or touch
            // what the other controller reported.
            let route = json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": { "name": "route", "namespace": "apps", "generation": 1 },
                "spec": { "parentRefs": [{ "kind": "ListenerSet", "name": "ls" }], "rules": [] },
                "status": { "parents": [{
                    "parentRef": { "kind": "ListenerSet", "name": "ls" },
                    "controllerName": "example.com/another-install",
                    "conditions": []
                }] }
            });
            let ctx = Arc::new(ReconcileContext {
                store,
                client: crate::test_support::forbid_api_client(),
            });
            let route = Arc::new(serde_json::from_value(route).unwrap());
            crate::reconcilers::http_route::reconcile_http_route(route, ctx.clone())
                .await
                .unwrap();
            assert!(ctx.store.http_routes.is_empty());
        }
    }

    /// Reconcile a ListenerSet of the Gateway `parent`, which is not cached, and
    /// which the API server has if it is `Some`. Returns whether the status was
    /// written, and the store.
    async fn reconcile_with_uncached_parent(
        parent: &Option<serde_json::Value>,
    ) -> (bool, Arc<ConfigStore>) {
        use kube::client::Body;

        let listener_set = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": {
                "name": "ls", "namespace": "apps", "uid": "ls-1",
                "generation": 1, "resourceVersion": "1"
            },
            "spec": {
                "parentRef": { "name": "gw", "namespace": "infra" },
                "listeners": [{ "name": "http", "port": 80, "protocol": "HTTP" }]
            }
        });
        let patches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (parent, seen, served) = (parent.clone(), patches.clone(), listener_set.clone());
        let api = tower::service_fn(move |req: http::Request<Body>| {
            let (parent, seen, served) = (parent.clone(), seen.clone(), served.clone());
            async move {
                let is_parent = req.uri().path().ends_with("/namespaces/infra/gateways/gw");
                let (code, body) = if req.method() == http::Method::PATCH {
                    let bytes = req.into_body().collect_bytes().await.unwrap();
                    let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    seen.lock().unwrap().push(patch);
                    (200, served)
                } else if !is_parent {
                    (200, served)
                } else if let Some(gateway) = parent {
                    (200, gateway)
                } else {
                    let missing = json!({
                        "kind": "Status", "apiVersion": "v1", "status": "Failure",
                        "reason": "NotFound", "message": "not found", "code": 404
                    });
                    (404, missing)
                };
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(code)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
            }
        });
        let ctx = Arc::new(ReconcileContext {
            client: kube::Client::new(api, "default"),
            store: Arc::new(ConfigStore::new()),
        });
        let listener_set = serde_json::from_value(listener_set).unwrap();
        reconcile_listener_set(Arc::new(listener_set), ctx.clone())
            .await
            .unwrap();

        let key = NamespacedName {
            namespace: "apps".into(),
            name: "ls".into(),
        };
        assert!(!ctx.store.listener_sets.get(&key).unwrap().accepted);
        let patches = patches.lock().unwrap();
        for patch in patches.iter() {
            assert_eq!(patch["status"]["conditions"][0]["reason"], "Invalid");
        }
        (!patches.is_empty(), ctx.store.clone())
    }
}
