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

use crate::gateway_types::ListenerSet;
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::status;
use crate::store::{
    AllowedRoutesState, ConfigStore, Event, ListenerSetState, ListenerState, NamespacedName,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use serde_json::json;
use std::sync::Arc;

/// Determine whether the Gateway's `allowedListeners.namespaces.from` permits
/// attachment from `listener_set_namespace`. Default (None) = not allowed.
pub fn is_allowed(
    gateway_allowed_from: Option<&str>,
    gateway_namespace: &str,
    listener_set_namespace: &str,
    gateway_match_labels: &[(String, String)],
    listener_set_namespace_labels: &std::collections::BTreeMap<String, String>,
) -> bool {
    match gateway_allowed_from {
        None => false,
        Some("All") => true,
        Some("Same") => gateway_namespace == listener_set_namespace,
        Some("Selector") => {
            if gateway_match_labels.is_empty() {
                // Empty selector matches nothing per K8s semantics when the
                // selector is required. Conservative default.
                return false;
            }
            gateway_match_labels.iter().all(|(k, v)| {
                listener_set_namespace_labels
                    .get(k)
                    .map(|lv| lv == v)
                    .unwrap_or(false)
            })
        }
        Some(_) => false,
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
    ls_namespace_labels: &std::collections::BTreeMap<String, String>,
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
    ls_namespace_labels: &std::collections::BTreeMap<String, String>,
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
                &gw.allowed_listener_match_labels,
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
    let mut hostname_claims: std::collections::HashSet<(u16, String)> =
        std::collections::HashSet::new();
    let mut protocol_claims: std::collections::HashMap<u16, String> =
        std::collections::HashMap::new();
    if let Some(gw) = gateway_entry.as_ref() {
        for l in &gw.listeners {
            let h = l.hostname.clone().unwrap_or_default();
            hostname_claims.insert((l.port, h));
            protocol_claims.insert(l.port, l.protocol.clone());
        }
    }
    // Sibling ListenerSets on the same Gateway with earlier creation time.
    for entry in store.listener_sets.iter() {
        let sibling = entry.value();
        if sibling.name == name && sibling.namespace == namespace {
            continue;
        }
        if sibling.parent_gateway != parent_key {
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
            let h = l.hostname.clone().unwrap_or_default();
            hostname_claims.insert((l.port, h));
            protocol_claims.entry(l.port).or_insert(l.protocol.clone());
        }
    }

    // Compile listeners (mirror of Gateway listener evaluation, simplified).
    let mut listener_states: Vec<ListenerState> = Vec::new();
    let mut per_listener: super::PerListenerConditions = Vec::new();

    for l in &ls.spec.listeners {
        let protocol_supported = matches!(l.protocol.as_str(), "HTTP" | "HTTPS" | "TLS" | "TCP");
        let hostname_key = l.hostname.clone().unwrap_or_default();
        let hostname_conflicted = hostname_claims.contains(&(l.port, hostname_key.clone()));
        let protocol_conflicted = protocol_claims
            .get(&l.port)
            .map(|p| p != &l.protocol)
            .unwrap_or(false);
        let conflicted = hostname_conflicted || protocol_conflicted;

        // Claim this (port, hostname) and protocol so later listeners in the
        // same ListenerSet can detect conflicts against my own earlier ones.
        if !conflicted {
            hostname_claims.insert((l.port, hostname_key));
            protocol_claims.entry(l.port).or_insert(l.protocol.clone());
        }

        // Parse allowedRoutes. Preserve the full Kubernetes LabelSelector
        // (`matchLabels` and `matchExpressions`) so route reconcilers can
        // filter by namespace labels.
        let allowed_routes = l
            .allowed_routes
            .as_ref()
            .map(|ar| {
                let from = ar
                    .namespaces
                    .as_ref()
                    .and_then(|ns| ns.from.clone())
                    .unwrap_or_else(|| "Same".to_string());
                let namespace_selector = ar.namespaces.as_ref().and_then(|ns| ns.selector.clone());
                AllowedRoutesState {
                    namespaces_from: from,
                    namespace_selector,
                }
            })
            .unwrap_or(AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
            });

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

        let tls_cert_refs: Vec<(String, String)> = l
            .tls
            .as_ref()
            .map(|t| {
                t.certificate_refs
                    .iter()
                    .map(|r| {
                        (
                            r.namespace.clone().unwrap_or_else(|| namespace.clone()),
                            r.name.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Cross-namespace cert ref check via ReferenceGrant. HTTPS/TLS-Terminate
        // listeners whose certificateRefs point to a different namespace need a
        // ReferenceGrant(from: ListenerSet ns → to: Secret). Missing grant →
        // listener ResolvedRefs=False reason=RefNotPermitted.
        let mut ref_not_permitted = false;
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
            {
                for cert_ref in &tls_config.certificate_refs {
                    let cert_ns = cert_ref.namespace.as_deref().unwrap_or(&namespace);
                    if cert_ns != namespace {
                        let has_grant = store.reference_grants.iter().any(|entry| {
                            let rg = entry.value();
                            rg.namespace == cert_ns
                                && rg.from.iter().any(|f| {
                                    f.group == "gateway.networking.k8s.io"
                                        && f.kind == "ListenerSet"
                                        && f.namespace == namespace
                                })
                                && rg.to.iter().any(|t| {
                                    t.group.is_empty()
                                        && t.kind == "Secret"
                                        && t.name.as_deref().is_none_or(|n| n == cert_ref.name)
                                })
                        });
                        if !has_grant {
                            ref_not_permitted = true;
                            break;
                        }
                    }
                }
                if !ref_not_permitted && let Some(cls_policy) = policy.as_ref() {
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
                    if let Some(cert_ref) = tls_config.certificate_refs.first() {
                        let group = cert_ref.group.as_deref().unwrap_or("");
                        let kind = cert_ref.kind.as_deref().unwrap_or("Secret");
                        if group.is_empty() && kind == "Secret" {
                            let cert_ns = cert_ref.namespace.as_deref().unwrap_or(&namespace);
                            let secret_key = NamespacedName {
                                namespace: cert_ns.to_string(),
                                name: cert_ref.name.clone(),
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
                                        l.name, cert_ns, cert_ref.name, blocked, class_label
                                    );
                                    policy_cert_error = Some(msg.clone());
                                    audit
                                        .noncompliant_listeners
                                        .insert((cert_ns.to_string(), cert_ref.name.clone()));
                                    if !name.is_empty() {
                                        audit.warning_events.push(
                                            crate::tls_policy::PolicyWarningEvent {
                                                object_api_version: "gateway.networking.k8s.io/v1",
                                                object_kind: "ListenerSet",
                                                object_namespace: namespace.clone(),
                                                object_name: name.clone(),
                                                reason: "TlsPolicyNonCompliant",
                                                discriminator: format!(
                                                    "listener-cert:{}:{cert_ns}:{}",
                                                    l.name, cert_ref.name
                                                ),
                                                message: msg,
                                            },
                                        );
                                    }
                                } else if let Some(rs) = cls_policy.effective_audit_rule_set(true)
                                    && let Some(blocked) =
                                        crate::tls_policy::first_blocked_cert_in_pem(cert_pem, &rs)
                                {
                                    audit
                                        .noncompliant_listeners
                                        .insert((cert_ns.to_string(), cert_ref.name.clone()));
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
                                                    l.name, cert_ref.name
                                                ),
                                                message: format!(
                                                    "Listener '{}' certificate Secret {}/{} uses key algorithm {} flagged by GatewayClass '{}' audit policy",
                                                    l.name, cert_ns, cert_ref.name, blocked, class_label
                                                ),
                                            },
                                        );
                                    }
                                }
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
            store.gateway_tls.get(&parent_key).and_then(|tls| {
                match tls.frontend_validation_for_port(l.port) {
                    Some(crate::store::ClientValidationOutcome::Invalid { reason, message }) => {
                        Some((reason.clone(), message.clone()))
                    }
                    Some(crate::store::ClientValidationOutcome::Valid(v)) => v.ref_error.clone(),
                    None => None,
                }
            })
        } else {
            None
        };
        let no_valid_ca = l.protocol == "HTTPS"
            && store.gateway_tls.get(&parent_key).is_some_and(|tls| {
                matches!(
                    tls.frontend_validation_for_port(l.port),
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
        let resolved_refs = base_resolved_refs && policy_cert_error.is_none();
        let l_accepted = attach_allowed
            && protocol_supported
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
        // UnsupportedProtocol > HostnameConflict / ProtocolConflict >
        // InvalidRouteKinds / RefNotPermitted > listener filters > Accepted).
        let (accept_reason, accept_msg): (&str, &str) = if !attach_allowed {
            ("NotAllowed", "ListenerSet not allowed on parent Gateway")
        } else if !protocol_supported {
            ("UnsupportedProtocol", "Protocol not supported")
        } else if hostname_conflicted {
            (
                "HostnameConflict",
                "Hostname conflicts with higher-precedence listener",
            )
        } else if protocol_conflicted {
            (
                "ProtocolConflict",
                "Protocol conflicts with higher-precedence listener on same port",
            )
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
        // Programmed condition mirrors the Accepted failure reason when
        // not programmed — conformance expects the specific reason
        // (HostnameConflict / ProtocolConflict / NotAllowed / etc.) on
        // Programmed=False, not a generic "Pending".
        let programmed_cond = status::build_condition(
            "Programmed",
            l_programmed,
            if l_programmed {
                "Programmed"
            } else {
                accept_reason
            },
            if l_programmed {
                "Listener programmed"
            } else {
                accept_msg
            },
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
        } else if let Some(msg) = policy_cert_error.as_ref() {
            ("InvalidCertificateRef", msg.as_str())
        } else {
            ("ResolvedRefs", "All refs resolved")
        };
        let resolved_cond = status::build_condition(
            "ResolvedRefs",
            resolved_refs,
            resolved_reason,
            resolved_msg,
            generation,
        );
        // Conflicted condition — True when hostname/protocol conflict detected.
        let conflicted_cond = status::build_condition(
            "Conflicted",
            conflicted,
            if hostname_conflicted {
                "HostnameConflict"
            } else if protocol_conflicted {
                "ProtocolConflict"
            } else {
                "NoConflicts"
            },
            if conflicted {
                accept_msg
            } else {
                "No conflicts"
            },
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
        let key = NamespacedName {
            namespace: namespace.clone(),
            name: name.clone(),
        };
        crate::tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(
            "ListenerSet",
            &namespace,
            &name,
        );
        if let Some((_, gone)) = ctx.store.remove_and_notify(&ctx.store.listener_sets, &key) {
            if gone.accepted {
                let old_auth = crate::store::auth_backend_names(&gone.listeners);
                if !old_auth.is_empty() {
                    ctx.store.publish(Event::AuthBackends(old_auth));
                }
            }
            ctx.store.publish(Event::ListenerSet {
                key,
                parent: gone.parent_gateway,
            });
        }
        return Ok(Action::await_change());
    }

    // Read ListenerSet's namespace labels from the store cache (populated by
    // the Namespace reconciler). Empty when the cache hasn't warmed yet —
    // the Gateway's Selector-mode allowedListeners then rejects; the next
    // reconcile fires once the Namespace watcher sees labels.
    let ns_labels: std::collections::BTreeMap<String, String> = ctx
        .store
        .namespace_labels
        .get(&namespace)
        .map(|v| v.value().clone())
        .unwrap_or_default();

    let (state, top_conditions, per_listener, audit) =
        evaluate_listener_set_with_audit(&ls, &ctx.store, &ns_labels);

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
        ctx.store.publish(Event::ListenerSet { key, parent });
    }

    // Write status. AttachedRoutes count is intentionally 0 here — the
    // compilation loop updates it after routes are reconciled (matches how
    // Gateway.listeners[].attachedRoutes is handled).
    let current_conditions = ls
        .status
        .as_ref()
        .map(|s| s.conditions.as_slice())
        .unwrap_or(&[]);

    // Count HTTPRoutes (+ GRPCRoutes) attached to each ListenerSet listener.
    // A route is attached when:
    //   * pref.parent_kind == ListenerSet AND gateway_name/ns match this LS
    //   * pref.accepted
    //   * (section_name is None OR matches listener name)
    //   * (pref.port if set matches listener port)
    //   * listener's protocol accepts HTTPRoute/GRPCRoute
    //   * listener hostname is compatible with route hostnames
    //   * listener's allowedRoutes.namespaces permits the route's namespace
    //     (Selector mode uses the route-ns labels cache)
    let ls_namespace = namespace.clone();
    let ls_name = name.clone();
    let listener_by_name: std::collections::HashMap<String, &crate::store::ListenerState> =
        state_listeners
            .iter()
            .map(|l| (l.name.clone(), l))
            .collect();
    let count_attached = |listener_name: &str, listener_port: u16| -> i64 {
        let listener = match listener_by_name.get(listener_name) {
            Some(l) => l,
            None => return 0,
        };
        let accepts_http = matches!(listener.protocol.as_str(), "HTTP" | "HTTPS");
        let matches_pref = |pref: &crate::store::ParentRefState| -> bool {
            if pref.parent_kind != crate::store::ParentKind::ListenerSet {
                return false;
            }
            if !pref.accepted {
                return false;
            }
            if pref.gateway_namespace != ls_namespace || pref.gateway_name != ls_name {
                return false;
            }
            if let Some(ref sn) = pref.section_name
                && sn != listener_name
            {
                return false;
            }
            if let Some(p) = pref.port
                && p != listener_port
            {
                return false;
            }
            true
        };
        let passes_listener_filters = |route_ns: &str, route_hostnames: &[String]| -> bool {
            if !accepts_http {
                return false;
            }
            if !crate::reconcilers::http_route::hostnames_compatible(
                &listener.hostname,
                route_hostnames,
            ) {
                return false;
            }
            let route_ns_labels = ctx.store.cached_namespace_labels(route_ns);
            crate::reconcilers::http_route::namespace_allowed(
                &listener.allowed_routes,
                route_ns,
                &ls_namespace,
                route_ns_labels.as_ref(),
            )
        };
        let mut count = 0i64;
        for entry in ctx.store.http_routes.iter() {
            let route = entry.value();
            if route.parent_refs.iter().any(matches_pref)
                && passes_listener_filters(&route.namespace, &route.hostnames)
            {
                count += 1;
            }
        }
        for entry in ctx.store.grpc_routes.iter() {
            let route = entry.value();
            if route.parent_refs.iter().any(matches_pref)
                && passes_listener_filters(&route.namespace, &route.hostnames)
            {
                count += 1;
            }
        }
        count
    };

    let listener_port_by_name: std::collections::HashMap<String, u16> = ls
        .spec
        .listeners
        .iter()
        .map(|l| (l.name.clone(), l.port))
        .collect();

    let listener_statuses: Vec<serde_json::Value> = per_listener
        .iter()
        .map(|(lname, conds, supported_kinds)| {
            let port = listener_port_by_name.get(lname).copied().unwrap_or(0);
            let attached = count_attached(lname, port);
            json!({
                "name": lname,
                "attachedRoutes": attached,
                "conditions": conds.iter().map(|c| json!({
                    "type": c.type_,
                    "status": c.status,
                    "reason": c.reason,
                    "message": c.message,
                    "observedGeneration": c.observed_generation,
                    "lastTransitionTime": c.last_transition_time.0.to_string(),
                })).collect::<Vec<_>>(),
                "supportedKinds": supported_kinds.iter().map(|(g, k)| json!({"group": g, "kind": k})).collect::<Vec<_>>(),
            })
        })
        .collect();

    let desired_status = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "ListenerSet",
        "metadata": {
            "name": name,
            "namespace": namespace,
        },
        "status": {
            "conditions": top_conditions.iter().map(|c| json!({
                "type": c.type_,
                "status": c.status,
                "reason": c.reason,
                "message": c.message,
                "observedGeneration": c.observed_generation,
                "lastTransitionTime": c.last_transition_time.0.to_string(),
            })).collect::<Vec<_>>(),
            "listeners": listener_statuses,
        }
    });

    // Also detect listener-entry changes (attachedRoutes count, owned
    // per-listener conditions) while ignoring foreign condition types and SSA
    // list ordering.
    let (owned_current_top, owned_desired_top) = (
        status::filter_and_sort_conditions(current_conditions, OWNED_LISTENER_SET_CONDITIONS),
        status::filter_and_sort_conditions(&top_conditions, OWNED_LISTENER_SET_CONDITIONS),
    );
    let listener_status_changed =
        listener_set_listeners_changed(ls.status.as_ref(), &per_listener, &listener_statuses);

    let api: Api<ListenerSet> = Api::namespaced(ctx.client.clone(), &namespace);
    if listener_status_changed || !status::conditions_equal(&owned_current_top, &owned_desired_top)
    {
        let pp = kube::api::PatchParams::apply("minkgw").force();
        status::with_write_timeout(
            "ListenerSet status patch",
            api.patch_status(&name, &pp, &kube::api::Patch::Apply(desired_status)),
        )
        .await?;
    }

    crate::tls_policy::emit_policy_warning_events(&ctx.client, &audit.warning_events).await;

    // Parent Gateway, siblings, attached routes, Namespace labels and data
    // plane acks all re-run this ListenerSet through the store's events.
    Ok(Action::await_change())
}

/// Condition types owned by minkgw on `ListenerSet.status.conditions`.
pub const OWNED_LISTENER_SET_CONDITIONS: &[&str] = &["Accepted", "Programmed"];

/// Condition types owned by minkgw on `ListenerSet.status.listeners[].conditions`.
pub const OWNED_LISTENER_CONDITIONS: &[&str] =
    &["Accepted", "Programmed", "Conflicted", "ResolvedRefs"];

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

    use std::collections::BTreeMap;

    fn empty() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    #[test]
    fn allowed_same_matches_same_namespace() {
        assert!(is_allowed(Some("Same"), "ns-a", "ns-a", &[], &empty()));
        assert!(!is_allowed(Some("Same"), "ns-a", "ns-b", &[], &empty()));
    }

    #[test]
    fn allowed_all_matches_any() {
        assert!(is_allowed(Some("All"), "ns-a", "ns-b", &[], &empty()));
        assert!(is_allowed(Some("All"), "ns-a", "ns-a", &[], &empty()));
    }

    #[test]
    fn allowed_none_rejects() {
        assert!(!is_allowed(None, "ns-a", "ns-a", &[], &empty()));
    }

    #[test]
    fn allowed_selector_matches_labels() {
        let selector = vec![("allowed".to_string(), "ns".to_string())];
        let mut labels = BTreeMap::new();
        labels.insert("allowed".to_string(), "ns".to_string());
        assert!(is_allowed(
            Some("Selector"),
            "ns-a",
            "ns-b",
            &selector,
            &labels,
        ));
        let wrong = BTreeMap::new();
        assert!(!is_allowed(
            Some("Selector"),
            "ns-a",
            "ns-b",
            &selector,
            &wrong,
        ));
    }

    #[test]
    fn allowed_selector_empty_rejects() {
        assert!(!is_allowed(Some("Selector"), "ns-a", "ns-a", &[], &empty(),));
    }

    #[test]
    fn allowed_unknown_values_reject() {
        assert!(!is_allowed(Some("Nonsense"), "ns-a", "ns-a", &[], &empty()));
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
            allowed_listener_match_labels: Vec::new(),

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

        let (state, _top, per_listener) = evaluate_listener_set(&ls, &store, &empty());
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

        let (state, _top, per_listener) = evaluate_listener_set(&ls, &store, &empty());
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

        let (state, _top, per_listener) = evaluate_listener_set(&ls, &store, &empty());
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
                allowed_listener_match_labels: vec![],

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
        let (st_denied, _top_denied, per_denied) = evaluate_listener_set(&ls, &store, &empty());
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
        let (st_ok, _top_ok, per_ok) = evaluate_listener_set(&ls, &store, &empty());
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
        let (st_http, _top_http, per_http) = evaluate_listener_set(&ls_http, &store, &empty());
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
}
