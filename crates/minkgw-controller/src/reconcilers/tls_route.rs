//! TLSRoute reconciler with SNI-based TLS passthrough.
//!
//! Converts TLSRoute resources into TLSRouteState in ConfigStore.
//! Validates that parentRefs bind to TLS-protocol listeners of a Gateway or
//! ListenerSet.
//! Uses shared `is_reference_allowed` from mod.rs for cross-namespace backend
//! ref checking.

use super::{ReconcileContext, ReconcileError, hostname_matches, is_reference_allowed};
use crate::gateway_types::{ParentReference, TLSRoute};
use crate::reconcilers::http_route::namespace_allowed;
use crate::status;
use crate::store::{
    BackendRefState, ConfigStore, NamespacedName, ParentKind, ParentRefState, RouteKind,
    TLSRouteState,
};
use kube::api::Api;
use kube::runtime::controller::Action;
#[cfg(test)]
use serde_json::json;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Reconciler functions
// ---------------------------------------------------------------------------

/// Outcome of checking whether a single Gateway or ListenerSet listener can accept a `TLSRoute`
/// for a given `parentRef`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsListenerMatch {
    /// Listener does not match the `parentRef`'s `sectionName` or `port`.
    ParentMismatch,
    /// Listener matched `sectionName`/`port`, but its protocol or `allowedRoutes.kinds` forbids `TLSRoute`.
    KindMismatch,
    /// Listener speaks `TLS`, but its hostname does not intersect the route's hostnames.
    HostnameMismatch,
    /// Listener speaks `TLS` and matches hostnames, but `allowedRoutes` forbids the route's namespace.
    NamespaceNotAllowed,
    /// Listener allows the route, but the listener itself is not `Accepted`.
    ListenerNotAccepted,
    /// Listener is `Accepted` and allows the route.
    Allowed,
}

/// Evaluate whether a listener of a Gateway or ListenerSet in `parent_namespace`
/// allows a `TLSRoute` attachment.
///
/// Shared across TLSRoute reconciliation, config compilation, and
/// `attachedRoutes` status counting so all three enforce identical
/// `sectionName`, `port`, route kind, hostname intersection, cached-label
/// and `allowedRoutes.namespaces` checks. Counting ignores `ListenerNotAccepted`.
pub(crate) fn evaluate_tls_listener(
    listener: &crate::store::ListenerState,
    section_name: Option<&str>,
    port: Option<u16>,
    route_namespace: &str,
    parent_namespace: &str,
    route_ns_labels: Option<&std::collections::BTreeMap<String, String>>,
    route_hostnames: &[String],
) -> TlsListenerMatch {
    if section_name.is_some_and(|sn| sn != listener.name) {
        return TlsListenerMatch::ParentMismatch;
    }
    if port.is_some_and(|p| p != listener.port) {
        return TlsListenerMatch::ParentMismatch;
    }
    if !listener.admits_kind(RouteKind::Tls) {
        return TlsListenerMatch::KindMismatch;
    }
    if let Some(ref lh) = listener.hostname
        && !route_hostnames.is_empty()
        && !route_hostnames.iter().any(|rh| hostname_matches(lh, rh))
    {
        return TlsListenerMatch::HostnameMismatch;
    }
    if !namespace_allowed(
        &listener.allowed_routes,
        route_namespace,
        parent_namespace,
        route_ns_labels,
    ) {
        return TlsListenerMatch::NamespaceNotAllowed;
    }
    if !listener.accepted {
        return TlsListenerMatch::ListenerNotAccepted;
    }
    TlsListenerMatch::Allowed
}

/// Returns `true` iff `listener` is `Accepted` and allows this `TLSRoute` attachment.
pub(crate) fn tls_listener_allows_route(
    listener: &crate::store::ListenerState,
    section_name: Option<&str>,
    port: Option<u16>,
    route_namespace: &str,
    parent_namespace: &str,
    route_ns_labels: Option<&std::collections::BTreeMap<String, String>>,
    route_hostnames: &[String],
) -> bool {
    evaluate_tls_listener(
        listener,
        section_name,
        port,
        route_namespace,
        parent_namespace,
        route_ns_labels,
        route_hostnames,
    ) == TlsListenerMatch::Allowed
}

/// Validate parentRef bindings against the listeners of the `Gateway` or
/// `ListenerSet` they name.
///
/// For each parentRef, checks:
/// - The parent exists in the store, and a ListenerSet is accepted
/// - sectionName and port match a listener (if specified)
/// - Listener protocol is "TLS"
/// - Listener hostname is compatible with route hostnames
/// - Listener `allowedRoutes.namespaces` permits the route's namespace, where
///   `Same` is the namespace of the parent that owns the listener
/// - Listener itself is `Accepted`
fn bind_to_parents_tls(
    parent_refs: &[ParentReference],
    route_namespace: &str,
    route_hostnames: &[String],
    store: &ConfigStore,
) -> Vec<ParentRefState> {
    let mut results = Vec::new();
    let route_ns_labels = store.cached_namespace_labels(route_namespace);

    for pref in parent_refs {
        let group = pref.group.as_deref().unwrap_or("gateway.networking.k8s.io");
        if group != "gateway.networking.k8s.io" {
            continue;
        }
        let parent_kind = match pref.kind.as_deref().unwrap_or("Gateway") {
            "Gateway" => ParentKind::Gateway,
            "ListenerSet" => ParentKind::ListenerSet,
            _ => continue,
        };

        let parent = NamespacedName {
            namespace: pref
                .namespace
                .as_deref()
                .unwrap_or(route_namespace)
                .to_string(),
            name: pref.name.clone(),
        };
        let state = |resolved_refs: bool, reject_reason: Option<String>| ParentRefState {
            parent_kind,
            gateway_namespace: parent.namespace.clone(),
            gateway_name: parent.name.clone(),
            section_name: pref.section_name.clone(),
            port: pref.port,
            accepted: reject_reason.is_none(),
            resolved_refs,
            reject_reason,
        };

        let listeners = match parent_kind {
            ParentKind::Gateway => store.gateways.get(&parent).map(|gw| gw.listeners.clone()),
            ParentKind::ListenerSet => match store.listener_sets.get(&parent) {
                // As for an HTTPRoute, the reason is the ListenerSet's own.
                Some(ls) if !ls.accepted => {
                    let reason = ls.not_accepted_reason.as_deref().unwrap_or("NotAllowed");
                    results.push(state(true, Some(reason.to_string())));
                    continue;
                }
                ls => ls.map(|ls| ls.listeners.clone()),
            },
        };
        let Some(listeners) = listeners else {
            results.push(state(false, Some("NoMatchingParent".to_string())));
            continue;
        };

        let section_name = pref.section_name.as_deref();

        let mut accepted = false;
        let mut has_parent_match = false;
        let mut has_kind_match = false;
        let mut has_hostname_match = false;

        for l in &listeners {
            match evaluate_tls_listener(
                l,
                section_name,
                pref.port,
                route_namespace,
                &parent.namespace,
                route_ns_labels.as_ref(),
                route_hostnames,
            ) {
                TlsListenerMatch::ParentMismatch => continue,
                TlsListenerMatch::KindMismatch => {
                    has_parent_match = true;
                }
                TlsListenerMatch::HostnameMismatch => {
                    has_parent_match = true;
                    has_kind_match = true;
                }
                TlsListenerMatch::NamespaceNotAllowed | TlsListenerMatch::ListenerNotAccepted => {
                    has_parent_match = true;
                    has_kind_match = true;
                    has_hostname_match = true;
                }
                TlsListenerMatch::Allowed => {
                    has_parent_match = true;
                    has_kind_match = true;
                    has_hostname_match = true;
                    accepted = true;
                    break;
                }
            }
        }

        let reject_reason = if accepted {
            None
        } else if !has_parent_match {
            Some("NoMatchingParent".to_string())
        } else if has_kind_match && !has_hostname_match {
            Some("NoMatchingListenerHostname".to_string())
        } else {
            Some("NotAllowedByListeners".to_string())
        };

        results.push(state(true, reject_reason));
    }

    results
}

/// Check if a route hostname matches a listener hostname, handling wildcards.
/// Check if a listener hostname and route hostname can intersect (for attachment).
/// Gateway API spec: wildcards match any subdomain depth.
/// - `*.com` matches `abc.example.com` (multi-level)
/// - `*.example.com` matches `foo.example.com`
/// - `abc.example.com` matches `*.example.com`
///
/// Public wrapper for use in gateway reconciler attachedRoutes counting.
pub fn hostname_matches_pub(listener: &str, route: &str) -> bool {
    hostname_matches(listener, route)
}
// Local hostname_matches removed — now uses super::hostname_matches

/// Core reconciliation logic for TLSRoute.
/// Separated from async reconcile for testability.
pub fn reconcile_tls_route_inner(
    route: &TLSRoute,
    store: &ConfigStore,
) -> Result<(), ReconcileError> {
    let name = route
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = route
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let generation = route.metadata.generation.unwrap_or(0);

    // Bind to parent Gateways and ListenerSets (TLS protocol only)
    let mut parent_refs = bind_to_parents_tls(
        &route.spec.parent_refs,
        namespace,
        &route.spec.hostnames,
        store,
    );

    // Resolve backend refs from the first rule
    let mut backend_refs = Vec::new();
    let mut all_resolved = true;
    let mut resolved_reason = "ResolvedRefs";

    if let Some(rule) = route.spec.rules.first() {
        for bref in &rule.backend_refs {
            // Validate group and kind: only core group ("" or unset) + Service kind supported
            let group = bref.group.as_deref().unwrap_or("");
            let kind = bref.kind.as_deref().unwrap_or("Service");
            if !group.is_empty() || kind != "Service" {
                all_resolved = false;
                resolved_reason = "InvalidKind";
                continue;
            }

            let ns = bref.namespace.as_deref().unwrap_or(namespace);
            let port = bref.port.unwrap_or(0);
            let weight = bref.weight.unwrap_or(1);

            // Cross-namespace check
            if ns != namespace
                && !is_reference_allowed(
                    &store.reference_grants,
                    namespace,
                    "TLSRoute",
                    ns,
                    "Service",
                    Some(&bref.name),
                )
            {
                all_resolved = false;
                if resolved_reason == "ResolvedRefs" {
                    resolved_reason = "RefNotPermitted";
                }
                continue;
            }

            // Check if the backend Service exists in the store
            let svc_exists = store.service_port_map.iter().any(|entry| {
                let key = entry.key();
                key.namespace == ns && key.name == bref.name
            }) || store.endpoints.iter().any(|entry| {
                let key = entry.key();
                key.namespace == ns && key.name == bref.name
            });
            if !svc_exists {
                all_resolved = false;
                if resolved_reason == "ResolvedRefs" {
                    resolved_reason = "BackendNotFound";
                }
            }

            backend_refs.push(BackendRefState {
                namespace: ns.to_string(),
                name: bref.name.clone(),
                port,
                weight,
                filters: vec![],
            });
        }
    }

    // Update resolved_refs on accepted parent_refs
    for pref in &mut parent_refs {
        if pref.accepted {
            pref.resolved_refs = all_resolved;
        }
    }

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    if !super::any_parent_known(store, &parent_refs) {
        super::remove_route(store, &store.tls_routes, RouteKind::Tls, &key);
        return Ok(());
    }

    let state = TLSRouteState {
        namespace: namespace.to_string(),
        hostnames: route.spec.hostnames.clone(),
        parent_refs,
        backend_refs,
        generation,
        creation_timestamp: route.metadata.creation_timestamp.clone(),
        resolved_reason: resolved_reason.to_string(),
    };

    super::store_route(store, &store.tls_routes, RouteKind::Tls, key, state);

    Ok(())
}

/// Main reconcile function for TLSRoute resources.
pub async fn reconcile_tls_route(
    route: Arc<TLSRoute>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let name = route.metadata.name.as_deref().unwrap_or_default();
    let namespace = route.metadata.namespace.as_deref().unwrap_or_default();

    // Skip reconciliation for objects being deleted
    if route.metadata.deletion_timestamp.is_some() {
        log::info!(
            "TLSRoute {}/{} is being deleted, cleaning up",
            namespace,
            name
        );
        let key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        super::remove_route(&ctx.store, &ctx.store.tls_routes, RouteKind::Tls, &key);
        return Ok(Action::await_change());
    }

    // Snapshot startup parent-sync state BEFORE looking up parents so a concurrent
    // Stage 2 completion cannot flip parents_synced to true mid-reconcile and
    // make a stale empty/partial parent list clear a newly loaded parent's status.
    let parents_synced = ctx.store.parents_synced();
    reconcile_tls_route_inner(&route, &ctx.store)?;
    let generation = route.metadata.generation.unwrap_or(0).max(1);

    let route_key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    let desired_parents = if let Some(stored) = ctx.store.tls_routes.get(&route_key) {
        let resolved_reason = stored.resolved_reason.as_str();
        let mut desired = Vec::new();

        for pref in stored
            .parent_refs
            .iter()
            .filter(|p| super::parent_known(&ctx.store, p))
        {
            let reject_reason = pref
                .reject_reason
                .as_deref()
                .unwrap_or("NotAllowedByListeners");
            let accepted_cond = status::build_condition(
                "Accepted",
                pref.accepted,
                if pref.accepted {
                    "Accepted"
                } else {
                    reject_reason
                },
                if pref.accepted {
                    "Route accepted by parent Gateway"
                } else if reject_reason == "NoMatchingListenerHostname" {
                    "Route hostname does not match any listener hostname"
                } else {
                    "Route not allowed by listener"
                },
                generation,
            );
            let resolved_cond = status::build_condition(
                "ResolvedRefs",
                pref.resolved_refs,
                if pref.resolved_refs {
                    "ResolvedRefs"
                } else {
                    resolved_reason
                },
                if pref.resolved_refs {
                    "All backend references resolved"
                } else {
                    match resolved_reason {
                        "InvalidKind" => "Backend ref has unsupported group or kind",
                        "RefNotPermitted" => {
                            "Cross-namespace backend ref not permitted by ReferenceGrant"
                        }
                        _ => "One or more backend references could not be resolved",
                    }
                },
                generation,
            );

            desired.push(status::DesiredParentStatus::from_parent_ref_state(
                pref,
                vec![accepted_cond, resolved_cond],
            ));
        }

        let accepted_count = stored.parent_refs.iter().filter(|pr| pr.accepted).count();
        log::info!(
            "TLSRoute {}/{}: gen={}, parents={}/{} accepted, hostnames={:?}",
            namespace,
            name,
            generation,
            accepted_count,
            stored.parent_refs.len(),
            stored.hostnames
        );
        desired
    } else {
        Vec::new()
    };

    #[cfg(test)]
    super::run_before_route_status_patch_hook();
    let api: Api<TLSRoute> = Api::namespaced(ctx.client.clone(), namespace);
    let status_write = match status::patch_route_parent_status(
        &api,
        "TLSRoute",
        name,
        namespace,
        route.as_ref(),
        &desired_parents,
        parents_synced,
        |current| {
            current
                .status
                .as_ref()
                .map(|s| s.parents.as_slice())
                .unwrap_or_default()
        },
    )
    .await
    {
        Ok(write) => write,
        Err(e) => {
            log::warn!(
                "failed to write TLSRoute status for {}/{}: {}; retrying",
                namespace,
                name,
                e
            );
            return Err(e.into());
        }
    };

    if status_write.record(&ctx.store, route.as_ref()) {
        Ok(Action::requeue(std::time::Duration::ZERO))
    } else {
        Ok(Action::await_change())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{ParentReference, TLSBackendRef, TLSRouteRule, TLSRouteSpec};
    use crate::store::{
        AllowedRoutesState, ConfigStore, GatewayState, ListenerState, ReferenceGrantFrom,
        ReferenceGrantState, ReferenceGrantTo, ServiceKey,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use minkgw_types::BackendEndpoint;

    fn make_listener(
        name: &str,
        protocol: &str,
        port: u16,
        hostname: Option<&str>,
        accepted: bool,
    ) -> ListenerState {
        ListenerState {
            name: name.to_string(),
            port,
            protocol: protocol.to_string(),
            hostname: hostname.map(|h| h.to_string()),
            accepted,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "All".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        }
    }

    fn make_gateway(name: &str, ns: &str, listeners: Vec<ListenerState>) -> GatewayState {
        GatewayState {
            name: name.to_string(),
            namespace: ns.to_string(),
            listeners,
            generation: 1,
            allowed_listener_namespaces_from: None,
            allowed_listener_match_labels: Vec::new(),

            ..Default::default()
        }
    }

    fn make_tls_route(
        name: &str,
        namespace: &str,
        parent_refs: Vec<ParentReference>,
        hostnames: Vec<String>,
        backend_refs: Vec<TLSBackendRef>,
    ) -> TLSRoute {
        TLSRoute {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: TLSRouteSpec {
                parent_refs,
                hostnames,
                rules: vec![TLSRouteRule { backend_refs }],
            },
            status: None,
        }
    }

    // --- bind_to_parents_tls tests ---

    #[test]
    fn test_tls_route_accepted_with_tls_listener() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![],
        );

        let parents = bind_to_parents_tls(
            &route.spec.parent_refs,
            "default",
            &route.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(parents[0].accepted);
    }

    #[test]
    fn test_tls_route_rejected_with_http_listener() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", 80, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![],
        );

        let parents = bind_to_parents_tls(
            &route.spec.parent_refs,
            "default",
            &route.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
    }

    #[test]
    fn test_tls_route_stores_sni_hostnames() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["a.example.com".to_string(), "b.example.com".to_string()],
            vec![TLSBackendRef {
                name: "backend".to_string(),
                port: Some(443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        let stored = store.tls_routes.get(&key).expect("route should be stored");
        assert_eq!(stored.hostnames, vec!["a.example.com", "b.example.com"]);
    }

    #[test]
    fn test_tls_route_backend_refs_resolved_with_grant() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        // Add grant for cross-namespace
        let grant_key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "allow-tls".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "TLSRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );

        // Add service so it's found in the store
        store.endpoints.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "backend-svc".to_string(),
                port: 8443,
            },
            vec![BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8443,
            }],
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![TLSBackendRef {
                name: "backend-svc".to_string(),
                namespace: Some("backend-ns".to_string()),
                port: Some(8443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        let stored = store.tls_routes.get(&key).unwrap();
        assert_eq!(stored.backend_refs.len(), 1);
        assert_eq!(stored.backend_refs[0].namespace, "backend-ns");
        assert_eq!(stored.backend_refs[0].name, "backend-svc");
        assert_eq!(stored.backend_refs[0].port, 8443);
        assert!(stored.parent_refs[0].resolved_refs);
    }

    // --- reject_reason tests ---

    #[test]
    fn test_tls_route_reject_reason_no_matching_parent() {
        // Gateway doesn't exist → NoMatchingParent
        let store = ConfigStore::new();

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "nonexistent-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![],
        );

        let parents = bind_to_parents_tls(
            &route.spec.parent_refs,
            "default",
            &route.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
        assert_eq!(
            parents[0].reject_reason.as_deref(),
            Some("NoMatchingParent"),
            "gateway not found should produce NoMatchingParent"
        );
    }

    #[test]
    fn test_tls_route_reject_reason_section_name_mismatch() {
        // sectionName doesn't match any listener → NoMatchingParent
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                section_name: Some("nonexistent-listener".to_string()),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![],
        );

        let parents = bind_to_parents_tls(
            &route.spec.parent_refs,
            "default",
            &route.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
        assert_eq!(
            parents[0].reject_reason.as_deref(),
            Some("NoMatchingParent"),
            "sectionName mismatch should produce NoMatchingParent"
        );
    }

    #[test]
    fn test_tls_route_reject_reason_protocol_mismatch() {
        // HTTP listener → NotAllowedByListeners
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", 80, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![],
        );

        let parents = bind_to_parents_tls(
            &route.spec.parent_refs,
            "default",
            &route.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
        assert_eq!(
            parents[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners"),
            "protocol mismatch should produce NotAllowedByListeners"
        );
    }

    #[test]
    fn test_tls_route_reject_reason_hostname_mismatch() {
        // Hostnames don't intersect → NoMatchingListenerHostname
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener(
                    "tls",
                    "TLS",
                    443,
                    Some("other.example.com"),
                    true,
                )],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![],
        );

        let parents = bind_to_parents_tls(
            &route.spec.parent_refs,
            "default",
            &route.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
        assert_eq!(
            parents[0].reject_reason.as_deref(),
            Some("NoMatchingListenerHostname"),
            "hostname mismatch should produce NoMatchingListenerHostname"
        );
    }

    #[test]
    fn test_tls_route_less_specific_wildcard_listener_accepts_multi_level() {
        // Conformance: TLSRouteHostnameIntersection / less specific wildcard listener
        // Listener *.com should accept routes with abc.example.com and *.example.com
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "gw-wildcard-com".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "gw-wildcard-com",
                "default",
                vec![make_listener("tls", "TLS", 443, Some("*.com"), true)],
            ),
        );

        // Route with exact hostname abc.example.com → should be accepted
        let route_exact = make_tls_route(
            "route-exact",
            "default",
            vec![ParentReference {
                name: "gw-wildcard-com".to_string(),
                ..Default::default()
            }],
            vec!["abc.example.com".to_string()],
            vec![],
        );
        let parents = bind_to_parents_tls(
            &route_exact.spec.parent_refs,
            "default",
            &route_exact.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(
            parents[0].accepted,
            "*.com listener should accept route with abc.example.com (multi-level)"
        );

        // Route with wildcard *.example.com → should be accepted
        let route_wc = make_tls_route(
            "route-wc",
            "default",
            vec![ParentReference {
                name: "gw-wildcard-com".to_string(),
                ..Default::default()
            }],
            vec!["*.example.com".to_string()],
            vec![],
        );
        let parents = bind_to_parents_tls(
            &route_wc.spec.parent_refs,
            "default",
            &route_wc.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(
            parents[0].accepted,
            "*.com listener should accept route with *.example.com"
        );

        // Route with non-intersecting hostname → should be rejected
        let route_bad = make_tls_route(
            "route-bad",
            "default",
            vec![ParentReference {
                name: "gw-wildcard-com".to_string(),
                ..Default::default()
            }],
            vec!["abc.example.org".to_string()],
            vec![],
        );
        let parents = bind_to_parents_tls(
            &route_bad.spec.parent_refs,
            "default",
            &route_bad.spec.hostnames,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(
            !parents[0].accepted,
            "*.com listener should reject route with abc.example.org"
        );
    }

    // --- backend ref validation tests ---

    #[test]
    fn test_tls_route_backend_ref_invalid_kind() {
        // Non-Service backendRef → InvalidKind (ResolvedRefs=False)
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![TLSBackendRef {
                name: "backend".to_string(),
                port: Some(443),
                group: Some("example.com".to_string()),
                kind: Some("NonExistent".to_string()),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        let stored = store.tls_routes.get(&key).unwrap();
        assert!(
            !stored.parent_refs[0].resolved_refs,
            "should have unresolved refs"
        );
    }

    #[test]
    fn test_tls_route_backend_ref_nonexistent_service() {
        // Service doesn't exist in store → BackendNotFound (ResolvedRefs=False)
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![TLSBackendRef {
                name: "nonexistent-svc".to_string(),
                port: Some(443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        let stored = store.tls_routes.get(&key).unwrap();
        assert!(
            !stored.parent_refs[0].resolved_refs,
            "nonexistent service should be unresolved"
        );
    }

    #[test]
    fn test_tls_route_backend_ref_cross_ns_no_grant() {
        // Cross-namespace ref without ReferenceGrant → RefNotPermitted (ResolvedRefs=False)
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec!["secure.example.com".to_string()],
            vec![TLSBackendRef {
                name: "backend-svc".to_string(),
                namespace: Some("other-ns".to_string()),
                port: Some(443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        let stored = store.tls_routes.get(&key).unwrap();
        assert!(
            !stored.parent_refs[0].resolved_refs,
            "cross-ns without grant should be unresolved"
        );
    }

    #[test]
    fn test_tls_route_cross_ns_no_grant_unresolved() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route = make_tls_route(
            "tls-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec![],
            vec![TLSBackendRef {
                name: "backend-svc".to_string(),
                namespace: Some("other-ns".to_string()),
                port: Some(443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tls-route".to_string(),
        };
        let stored = store.tls_routes.get(&key).unwrap();
        assert!(!stored.parent_refs[0].resolved_refs);
        assert!(stored.backend_refs.is_empty());
    }

    // --- Conformance: TLSRouteMixedTerminationSameNamespace ---

    /// Verify a TLS route with hostname tls.example.com binds to the
    /// Terminate listener on a gateway with mixed TLS listeners.
    #[test]
    fn test_tls_route_binds_to_matching_terminate_listener() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "gateway-tlsroute-mixed-termination".to_string(),
        };

        let mut terminate_listener =
            make_listener("tls-terminate", "TLS", 8883, Some("tls.example.com"), true);
        terminate_listener.tls_mode = Some("Terminate".to_string());
        terminate_listener.tls_cert_refs = vec![(
            "default".to_string(),
            "tls-terminate-checks-certificate".to_string(),
        )];

        let mut passthrough_listener = make_listener(
            "tls-passthrough",
            "TLS",
            8883,
            Some("abc.example.com"),
            true,
        );
        passthrough_listener.tls_mode = Some("Passthrough".to_string());

        store.gateways.insert(
            gw_key,
            make_gateway(
                "gateway-tlsroute-mixed-termination",
                "default",
                vec![terminate_listener, passthrough_listener],
            ),
        );

        // Add service endpoint so backend resolves
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "tcp-backend".to_string(),
                port: 3000,
            },
            vec![BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 3000,
            }],
        );

        // TLSRoute with hostname tls.example.com, no sectionName
        let route = make_tls_route(
            "gateway-conformance-mixed-terminateroute",
            "default",
            vec![ParentReference {
                name: "gateway-tlsroute-mixed-termination".to_string(),
                ..Default::default()
            }],
            vec!["tls.example.com".to_string()],
            vec![TLSBackendRef {
                name: "tcp-backend".to_string(),
                port: Some(3000),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "gateway-conformance-mixed-terminateroute".to_string(),
        };
        let stored = store.tls_routes.get(&key).expect("route should be stored");
        assert_eq!(stored.parent_refs.len(), 1);
        assert!(
            stored.parent_refs[0].accepted,
            "terminate route should be accepted by gateway"
        );
        assert!(
            stored.parent_refs[0].resolved_refs,
            "terminate route backend refs should be resolved"
        );
        assert_eq!(stored.hostnames, vec!["tls.example.com"]);
        assert_eq!(stored.backend_refs.len(), 1);
        assert_eq!(stored.backend_refs[0].name, "tcp-backend");
        assert_eq!(stored.backend_refs[0].port, 3000);
    }

    /// Verify a TLS route with hostname abc.example.com binds to the
    /// Passthrough listener on a gateway with mixed TLS listeners.
    #[test]
    fn test_tls_route_binds_to_matching_passthrough_listener() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "gateway-tlsroute-mixed-termination".to_string(),
        };

        let mut terminate_listener =
            make_listener("tls-terminate", "TLS", 8883, Some("tls.example.com"), true);
        terminate_listener.tls_mode = Some("Terminate".to_string());
        terminate_listener.tls_cert_refs = vec![(
            "default".to_string(),
            "tls-terminate-checks-certificate".to_string(),
        )];

        let mut passthrough_listener = make_listener(
            "tls-passthrough",
            "TLS",
            8883,
            Some("abc.example.com"),
            true,
        );
        passthrough_listener.tls_mode = Some("Passthrough".to_string());

        store.gateways.insert(
            gw_key,
            make_gateway(
                "gateway-tlsroute-mixed-termination",
                "default",
                vec![terminate_listener, passthrough_listener],
            ),
        );

        // Add service endpoint so backend resolves
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "tcp-backend".to_string(),
                port: 8443,
            },
            vec![BackendEndpoint {
                address: "10.0.0.2".to_string(),
                port: 8443,
            }],
        );

        // TLSRoute with hostname abc.example.com, no sectionName
        let route = make_tls_route(
            "gateway-conformance-mixed-passthroughroute",
            "default",
            vec![ParentReference {
                name: "gateway-tlsroute-mixed-termination".to_string(),
                ..Default::default()
            }],
            vec!["abc.example.com".to_string()],
            vec![TLSBackendRef {
                name: "tcp-backend".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "gateway-conformance-mixed-passthroughroute".to_string(),
        };
        let stored = store.tls_routes.get(&key).expect("route should be stored");
        assert_eq!(stored.parent_refs.len(), 1);
        assert!(
            stored.parent_refs[0].accepted,
            "passthrough route should be accepted by gateway"
        );
        assert!(
            stored.parent_refs[0].resolved_refs,
            "passthrough route backend refs should be resolved"
        );
        assert_eq!(stored.hostnames, vec!["abc.example.com"]);
        assert_eq!(stored.backend_refs.len(), 1);
        assert_eq!(stored.backend_refs[0].name, "tcp-backend");
        assert_eq!(stored.backend_refs[0].port, 8443);
    }

    #[test]
    fn test_tls_route_selector_namespace_reconcile_and_compile() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
        use std::collections::BTreeMap;

        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "gw-ns".to_string(),
            name: "selector-gw".to_string(),
        };

        let mut tls_listener = make_listener("tls-blue", "TLS", 8443, Some("*.example.com"), true);
        tls_listener.tls_mode = Some("Passthrough".to_string());
        tls_listener.allowed_routes = AllowedRoutesState {
            namespaces_from: "Selector".to_string(),
            namespace_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([("team".to_string(), "blue".to_string())])),
                match_expressions: None,
            }),
            kinds: None,
        };

        store.gateways.insert(
            gw_key,
            make_gateway("selector-gw", "gw-ns", vec![tls_listener]),
        );

        // Cached Namespace labels in store.namespace_labels (updated by Namespace reconciler)
        store.namespace_labels.insert(
            "ns-blue".to_string(),
            BTreeMap::from([("team".to_string(), "blue".to_string())]),
        );
        store.namespace_labels.insert(
            "ns-red".to_string(),
            BTreeMap::from([("team".to_string(), "red".to_string())]),
        );
        // "ns-unlabeled" intentionally has no entry in namespace_labels

        for (ns, svc) in [
            ("ns-blue", "svc-blue"),
            ("ns-red", "svc-red"),
            ("ns-unlabeled", "svc-none"),
        ] {
            store.endpoints.insert(
                ServiceKey {
                    namespace: ns.to_string(),
                    name: svc.to_string(),
                    port: 8443,
                },
                vec![BackendEndpoint {
                    address: "10.0.0.10".to_string(),
                    port: 8443,
                }],
            );
        }

        let parent = vec![ParentReference {
            name: "selector-gw".to_string(),
            namespace: Some("gw-ns".to_string()),
            ..Default::default()
        }];

        let route_blue = make_tls_route(
            "route-blue",
            "ns-blue",
            parent.clone(),
            vec!["blue.example.com".to_string()],
            vec![TLSBackendRef {
                name: "svc-blue".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
        );
        let route_red = make_tls_route(
            "route-red",
            "ns-red",
            parent.clone(),
            vec!["red.example.com".to_string()],
            vec![TLSBackendRef {
                name: "svc-red".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
        );
        let route_unlabeled = make_tls_route(
            "route-unlabeled",
            "ns-unlabeled",
            parent,
            vec!["none.example.com".to_string()],
            vec![TLSBackendRef {
                name: "svc-none".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
        );

        reconcile_tls_route_inner(&route_blue, &store).unwrap();
        reconcile_tls_route_inner(&route_red, &store).unwrap();
        reconcile_tls_route_inner(&route_unlabeled, &store).unwrap();

        let stored_blue = store
            .tls_routes
            .get(&NamespacedName {
                namespace: "ns-blue".to_string(),
                name: "route-blue".to_string(),
            })
            .unwrap();
        assert!(
            stored_blue.parent_refs[0].accepted,
            "matching selector namespace must be accepted"
        );
        assert_eq!(stored_blue.parent_refs[0].reject_reason, None);

        let stored_red = store
            .tls_routes
            .get(&NamespacedName {
                namespace: "ns-red".to_string(),
                name: "route-red".to_string(),
            })
            .unwrap();
        assert!(
            !stored_red.parent_refs[0].accepted,
            "nonmatching selector namespace must be rejected"
        );
        assert_eq!(
            stored_red.parent_refs[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners")
        );

        let stored_unlabeled = store
            .tls_routes
            .get(&NamespacedName {
                namespace: "ns-unlabeled".to_string(),
                name: "route-unlabeled".to_string(),
            })
            .unwrap();
        assert!(
            !stored_unlabeled.parent_refs[0].accepted,
            "unlabeled namespace must be rejected by Selector"
        );
        assert_eq!(
            stored_unlabeled.parent_refs[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners")
        );

        let compiled = crate::compiler::compile_config(&store);
        assert_eq!(
            compiled.tls_passthrough_routes.len(),
            1,
            "only matching namespace route should compile; got: {:?}",
            compiled
                .tls_passthrough_routes
                .iter()
                .map(|r| &r.sni_hostnames)
                .collect::<Vec<_>>()
        );
        let emitted = &compiled.tls_passthrough_routes[0];
        assert_eq!(emitted.sni_hostnames, vec!["blue.example.com"]);
        assert_eq!(emitted.backend_namespace, "ns-blue");
        assert_eq!(emitted.backend_service, "svc-blue");
        assert_eq!(emitted.listener_port, 8443);
    }

    #[test]
    fn test_tls_route_gateway_decoded_match_expressions_selector_end_to_end() {
        use crate::store::{GatewayClassState, GatewayTlsState};
        use std::collections::BTreeMap;

        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );

        // Decode a Gateway YAML/JSON payload whose TLS listener uses ONLY
        // `selector.matchExpressions` (no `matchLabels`).
        let gw: crate::gateway_types::Gateway = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": "expr-gw",
                "namespace": "gw-ns",
                "generation": 1
            },
            "spec": {
                "gatewayClassName": "minkgw",
                "listeners": [{
                    "name": "tls-expr",
                    "port": 8443,
                    "protocol": "TLS",
                    "hostname": "*.example.com",
                    "tls": { "mode": "Passthrough" },
                    "allowedRoutes": {
                        "namespaces": {
                            "from": "Selector",
                            "selector": {
                                "matchExpressions": [{
                                    "key": "team",
                                    "operator": "In",
                                    "values": ["blue", "teal"]
                                }]
                            }
                        }
                    }
                }]
            }
        }))
        .unwrap();

        let (gw_state, _, gc_accepted) = crate::reconcilers::gateway::evaluate_gateway(
            "expr-gw",
            "gw-ns",
            1,
            &gw.spec.gateway_class_name,
            &gw.spec.listeners,
            &GatewayTlsState::default(),
            None,
            Vec::new(),
            &store,
        );
        assert!(gc_accepted);
        assert!(
            gw_state.listeners[0]
                .allowed_routes
                .namespace_selector
                .as_ref()
                .and_then(|s| s.match_expressions.as_ref())
                .is_some_and(|exprs| exprs.len() == 1),
            "evaluate_gateway must preserve matchExpressions in AllowedRoutesState"
        );

        let gw_key = NamespacedName {
            namespace: "gw-ns".to_string(),
            name: "expr-gw".to_string(),
        };
        store.gateways.insert(gw_key.clone(), gw_state.clone());

        store.namespace_labels.insert(
            "ns-blue".to_string(),
            BTreeMap::from([("team".to_string(), "blue".to_string())]),
        );
        store.namespace_labels.insert(
            "ns-teal".to_string(),
            BTreeMap::from([("team".to_string(), "teal".to_string())]),
        );
        store.namespace_labels.insert(
            "ns-red".to_string(),
            BTreeMap::from([("team".to_string(), "red".to_string())]),
        );

        for (ns, svc) in [
            ("ns-blue", "svc-blue"),
            ("ns-teal", "svc-teal"),
            ("ns-red", "svc-red"),
            ("ns-empty", "svc-empty"),
        ] {
            store.endpoints.insert(
                ServiceKey {
                    namespace: ns.to_string(),
                    name: svc.to_string(),
                    port: 8443,
                },
                vec![BackendEndpoint {
                    address: "10.0.0.30".to_string(),
                    port: 8443,
                }],
            );
        }

        for (route_name, ns, host, svc, expect_accepted) in [
            ("r-blue", "ns-blue", "blue.example.com", "svc-blue", true),
            ("r-teal", "ns-teal", "teal.example.com", "svc-teal", true),
            ("r-red", "ns-red", "red.example.com", "svc-red", false),
            (
                "r-empty",
                "ns-empty",
                "empty.example.com",
                "svc-empty",
                false,
            ),
        ] {
            let route = make_tls_route(
                route_name,
                ns,
                vec![ParentReference {
                    name: "expr-gw".to_string(),
                    namespace: Some("gw-ns".to_string()),
                    section_name: Some("tls-expr".to_string()),
                    port: Some(8443),
                    ..Default::default()
                }],
                vec![host.to_string()],
                vec![TLSBackendRef {
                    name: svc.to_string(),
                    port: Some(8443),
                    ..Default::default()
                }],
            );
            reconcile_tls_route_inner(&route, &store).unwrap();
            let stored = store
                .tls_routes
                .get(&NamespacedName {
                    namespace: ns.to_string(),
                    name: route_name.to_string(),
                })
                .unwrap();
            assert_eq!(
                stored.parent_refs[0].accepted, expect_accepted,
                "unexpected acceptance for {ns}/{route_name}"
            );
            if !expect_accepted {
                assert_eq!(
                    stored.parent_refs[0].reject_reason.as_deref(),
                    Some("NotAllowedByListeners")
                );
            }
        }

        let compiled = crate::compiler::compile_config(&store);
        let mut compiled_hosts: Vec<&str> = compiled
            .tls_passthrough_routes
            .iter()
            .flat_map(|r| r.sni_hostnames.iter().map(|s| s.as_str()))
            .collect();
        compiled_hosts.sort();
        assert_eq!(
            compiled_hosts,
            vec!["blue.example.com", "teal.example.com"],
            "only matchExpressions-matching namespaces should compile"
        );

        assert_eq!(
            crate::reconcilers::gateway::count_attached_tls_routes(
                &store,
                ParentKind::Gateway,
                &gw_key,
                &gw_state.listeners[0]
            ),
            2,
            "Gateway status attachedRoutes must count exactly the two allowed namespaces"
        );
    }

    #[test]
    fn test_tls_route_parent_port_filter_reconcile_and_compile() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "port-gw".to_string(),
        };

        let mut tls_listener = make_listener("tls-8443", "TLS", 8443, Some("*.example.com"), true);
        tls_listener.tls_mode = Some("Passthrough".to_string());
        store.gateways.insert(
            gw_key,
            make_gateway("port-gw", "default", vec![tls_listener]),
        );

        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "svc".to_string(),
                port: 8443,
            },
            vec![BackendEndpoint {
                address: "10.0.0.20".to_string(),
                port: 8443,
            }],
        );

        let wrong_port_route = make_tls_route(
            "wrong-port",
            "default",
            vec![ParentReference {
                name: "port-gw".to_string(),
                port: Some(9443),
                ..Default::default()
            }],
            vec!["wrong-port.example.com".to_string()],
            vec![TLSBackendRef {
                name: "svc".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
        );
        reconcile_tls_route_inner(&wrong_port_route, &store).unwrap();

        let stored_wrong = store
            .tls_routes
            .get(&NamespacedName {
                namespace: "default".to_string(),
                name: "wrong-port".to_string(),
            })
            .unwrap();
        assert!(!stored_wrong.parent_refs[0].accepted);
        assert_eq!(
            stored_wrong.parent_refs[0].reject_reason.as_deref(),
            Some("NoMatchingParent")
        );
        drop(stored_wrong);
        assert!(
            crate::compiler::compile_config(&store)
                .tls_passthrough_routes
                .is_empty(),
            "mismatched parentRef.port must compile no TLS passthrough routes"
        );

        let matching_port_route = make_tls_route(
            "matching-port",
            "default",
            vec![ParentReference {
                name: "port-gw".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
            vec!["port-match.example.com".to_string()],
            vec![TLSBackendRef {
                name: "svc".to_string(),
                port: Some(8443),
                ..Default::default()
            }],
        );
        reconcile_tls_route_inner(&matching_port_route, &store).unwrap();

        let stored_ok = store
            .tls_routes
            .get(&NamespacedName {
                namespace: "default".to_string(),
                name: "matching-port".to_string(),
            })
            .unwrap();
        assert!(stored_ok.parent_refs[0].accepted);
        assert_eq!(stored_ok.parent_refs[0].reject_reason, None);
        drop(stored_ok);

        let compiled = crate::compiler::compile_config(&store);
        assert_eq!(compiled.tls_passthrough_routes.len(), 1);
        assert_eq!(
            compiled.tls_passthrough_routes[0].sni_hostnames,
            vec!["port-match.example.com"]
        );
        assert_eq!(compiled.tls_passthrough_routes[0].listener_port, 8443);
    }

    #[test]
    fn test_tls_route_negative_selector_defers_on_cache_miss_until_namespace_cached() {
        use crate::store::{GatewayClassState, GatewayTlsState};
        use std::collections::BTreeMap;

        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );

        let gw: crate::gateway_types::Gateway = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": "neg-selector-gw",
                "namespace": "gw-ns",
                "generation": 1
            },
            "spec": {
                "gatewayClassName": "minkgw",
                "listeners": [{
                    "name": "tls-neg",
                    "port": 8443,
                    "protocol": "TLS",
                    "hostname": "*.example.com",
                    "tls": { "mode": "Passthrough" },
                    "allowedRoutes": {
                        "namespaces": {
                            "from": "Selector",
                            "selector": {
                                "matchExpressions": [
                                    {
                                        "key": "restricted",
                                        "operator": "DoesNotExist"
                                    },
                                    {
                                        "key": "env",
                                        "operator": "NotIn",
                                        "values": ["blocked"]
                                    }
                                ]
                            }
                        }
                    }
                }]
            }
        }))
        .unwrap();

        let (gw_state, _, gc_accepted) = crate::reconcilers::gateway::evaluate_gateway(
            "neg-selector-gw",
            "gw-ns",
            1,
            &gw.spec.gateway_class_name,
            &gw.spec.listeners,
            &GatewayTlsState::default(),
            None,
            Vec::new(),
            &store,
        );
        assert!(gc_accepted);
        let gw_key = NamespacedName {
            namespace: "gw-ns".to_string(),
            name: "neg-selector-gw".to_string(),
        };
        store.gateways.insert(gw_key.clone(), gw_state.clone());

        for (ns, svc) in [
            ("ns-pending", "svc-pending"),
            ("ns-restricted", "svc-restricted"),
            ("ns-blocked", "svc-blocked"),
        ] {
            store.endpoints.insert(
                ServiceKey {
                    namespace: ns.to_string(),
                    name: svc.to_string(),
                    port: 8443,
                },
                vec![BackendEndpoint {
                    address: "10.0.0.40".to_string(),
                    port: 8443,
                }],
            );
        }

        let make_route = |name: &str, ns: &str, host: &str, svc: &str| {
            make_tls_route(
                name,
                ns,
                vec![ParentReference {
                    name: "neg-selector-gw".to_string(),
                    namespace: Some("gw-ns".to_string()),
                    section_name: Some("tls-neg".to_string()),
                    port: Some(8443),
                    ..Default::default()
                }],
                vec![host.to_string()],
                vec![TLSBackendRef {
                    name: svc.to_string(),
                    port: Some(8443),
                    ..Default::default()
                }],
            )
        };

        let pending_route = make_route(
            "route-pending",
            "ns-pending",
            "pending.example.com",
            "svc-pending",
        );
        let pending_key = NamespacedName {
            namespace: "ns-pending".to_string(),
            name: "route-pending".to_string(),
        };

        // 1. Cache miss: `ns-pending` is not yet in `store.namespace_labels`.
        // Even though the selector uses DoesNotExist + NotIn, it must NOT
        // fabricate an empty map and admit the route before the Namespace arrives.
        reconcile_tls_route_inner(&pending_route, &store).unwrap();
        {
            let stored = store.tls_routes.get(&pending_key).unwrap();
            assert!(
                !stored.parent_refs[0].accepted,
                "cache miss must defer DoesNotExist/NotIn acceptance until Namespace labels are cached"
            );
            assert_eq!(
                stored.parent_refs[0].reject_reason.as_deref(),
                Some("NotAllowedByListeners")
            );
        }
        assert!(
            crate::compiler::compile_config(&store)
                .tls_passthrough_routes
                .is_empty(),
            "cache miss must compile zero routes"
        );
        assert_eq!(
            crate::reconcilers::gateway::count_attached_tls_routes(
                &store,
                ParentKind::Gateway,
                &gw_key,
                &gw_state.listeners[0]
            ),
            0,
            "cache miss must report zero attached routes"
        );

        // Defense-in-depth: even if stored parent_refs were previously accepted
        // (e.g. Namespace removed later), compiler & status counter must exclude it on cache miss.
        if let Some(mut entry) = store.tls_routes.get_mut(&pending_key) {
            entry.parent_refs[0].accepted = true;
        }
        assert!(
            crate::compiler::compile_config(&store)
                .tls_passthrough_routes
                .is_empty(),
            "compiler must exclude DoesNotExist/NotIn route while Namespace entry is missing"
        );
        assert_eq!(
            crate::reconcilers::gateway::count_attached_tls_routes(
                &store,
                ParentKind::Gateway,
                &gw_key,
                &gw_state.listeners[0]
            ),
            0,
            "attachedRoutes counter must exclude DoesNotExist/NotIn route while Namespace entry is missing"
        );

        // 2. Namespace event caches `ns-pending` with genuinely empty labels (`BTreeMap::new()`).
        // Now `DoesNotExist` and `NotIn` legitimately hold -> route is accepted, compiled, and counted.
        store
            .namespace_labels
            .insert("ns-pending".to_string(), BTreeMap::new());
        reconcile_tls_route_inner(&pending_route, &store).unwrap();
        {
            let stored = store.tls_routes.get(&pending_key).unwrap();
            assert!(
                stored.parent_refs[0].accepted,
                "cached namespace with genuinely empty labels must satisfy DoesNotExist and NotIn"
            );
            assert_eq!(stored.parent_refs[0].reject_reason, None);
        }
        let compiled = crate::compiler::compile_config(&store);
        assert_eq!(compiled.tls_passthrough_routes.len(), 1);
        assert_eq!(
            compiled.tls_passthrough_routes[0].sni_hostnames,
            vec!["pending.example.com"]
        );
        assert_eq!(
            crate::reconcilers::gateway::count_attached_tls_routes(
                &store,
                ParentKind::Gateway,
                &gw_key,
                &gw_state.listeners[0]
            ),
            1
        );

        // 3. Cached namespaces violating DoesNotExist (`restricted=yes`) or NotIn (`env=blocked`)
        // remain rejected, omitted from compiled config, and omitted from attachedRoutes.
        store.namespace_labels.insert(
            "ns-restricted".to_string(),
            BTreeMap::from([("restricted".to_string(), "yes".to_string())]),
        );
        store.namespace_labels.insert(
            "ns-blocked".to_string(),
            BTreeMap::from([("env".to_string(), "blocked".to_string())]),
        );

        for (name, ns, host, svc) in [
            (
                "route-restricted",
                "ns-restricted",
                "restricted.example.com",
                "svc-restricted",
            ),
            (
                "route-blocked",
                "ns-blocked",
                "blocked.example.com",
                "svc-blocked",
            ),
        ] {
            let route = make_route(name, ns, host, svc);
            reconcile_tls_route_inner(&route, &store).unwrap();
            let stored = store
                .tls_routes
                .get(&NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                })
                .unwrap();
            assert!(!stored.parent_refs[0].accepted);
            assert_eq!(
                stored.parent_refs[0].reject_reason.as_deref(),
                Some("NotAllowedByListeners")
            );
        }

        let compiled = crate::compiler::compile_config(&store);
        assert_eq!(compiled.tls_passthrough_routes.len(), 1);
        assert_eq!(
            compiled.tls_passthrough_routes[0].sni_hostnames,
            vec!["pending.example.com"]
        );
        assert_eq!(
            crate::reconcilers::gateway::count_attached_tls_routes(
                &store,
                ParentKind::Gateway,
                &gw_key,
                &gw_state.listeners[0]
            ),
            1
        );
    }

    #[tokio::test]
    async fn tls_route_parent_swap_cleanup_no_write_and_cold_cache() {
        use std::sync::Mutex;

        let store = Arc::new(ConfigStore::new());
        let gw_a_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-a".into(),
        };
        let gw_b_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-b".into(),
        };
        store.gateways.insert(
            gw_a_key.clone(),
            make_gateway(
                "gw-a",
                "apps",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );

        let route_json = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TLSRoute",
            "metadata": { "name": "tls-swap", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }, { "name": "gw-b" }], "hostnames": ["tls.example"], "rules": [] }
        });
        let server_obj = Arc::new(Mutex::new(route_json));
        let patches = Arc::new(Mutex::new(Vec::new()));
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client: crate::test_support::recording_status_patch_client(
                Arc::clone(&server_obj),
                Arc::clone(&patches),
            ),
        });

        let r1: TLSRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_tls_route(Arc::new(r1), ctx.clone())
            .await
            .unwrap();
        assert_eq!(patches.lock().unwrap().len(), 1);
        assert_eq!(
            patches.lock().unwrap()[0]["status"]["parents"][0]["parentRef"]["name"],
            "gw-a"
        );

        store.gateways.remove(&gw_a_key);
        store.gateways.insert(
            gw_b_key.clone(),
            make_gateway(
                "gw-b",
                "apps",
                vec![make_listener("tls", "TLS", 443, None, true)],
            ),
        );
        let r2: TLSRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_tls_route(Arc::new(r2), ctx.clone())
            .await
            .unwrap();
        assert_eq!(
            patches.lock().unwrap().len(),
            2,
            "second reconcile must rewrite status to name gw-b"
        );
        assert_eq!(
            patches.lock().unwrap()[1]["status"]["parents"][0]["parentRef"]["name"],
            "gw-b"
        );

        store.gateways.remove(&gw_b_key);
        {
            let mut guard = server_obj.lock().unwrap();
            let mut parents = guard["status"]["parents"].as_array().unwrap().clone();
            parents.insert(0, json!({
                "parentRef": { "name": "foreign-gw", "namespace": "apps" },
                "controllerName": "foreign.example/ctrl",
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "foreign", "observedGeneration": 1, "lastTransitionTime": "2025-01-01T00:00:00Z"
                }]
            }));
            guard["status"]["parents"] = serde_json::Value::Array(parents);
        }
        let r3: TLSRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_tls_route(Arc::new(r3), ctx).await.unwrap();
        assert_eq!(patches.lock().unwrap().len(), 3);
        let cleaned = patches.lock().unwrap()[2]["status"]["parents"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(cleaned.len(), 1);
        assert_eq!(cleaned[0]["controllerName"], "foreign.example/ctrl");
        assert_eq!(
            cleaned[0]["conditions"][0]["lastTransitionTime"],
            "2025-01-01T00:00:00Z"
        );

        let forbid_ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client: crate::test_support::forbid_api_client(),
        });
        let never_none: TLSRoute = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TLSRoute",
            "metadata": { "name": "tls-never", "namespace": "apps", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "foreign-gw" }], "rules": [] }
        }))
        .unwrap();
        reconcile_tls_route(Arc::new(never_none), forbid_ctx.clone())
            .await
            .unwrap();
        let never_foreign: TLSRoute =
            serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_tls_route(Arc::new(never_foreign), forbid_ctx)
            .await
            .unwrap();

        let cold_store = Arc::new(ConfigStore::new());
        cold_store.enable_parent_sync_gate();
        let cold_obj = Arc::new(Mutex::new(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TLSRoute",
            "metadata": { "name": "tls-cold", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }], "rules": [] },
            "status": { "parents": [{
                "parentRef": { "name": "gw-a", "namespace": "apps" },
                "controllerName": crate::reconcilers::CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "ok", "observedGeneration": 1, "lastTransitionTime": "2025-01-02T00:00:00Z"
                }]
            }] }
        })));
        let r_cold =
            Arc::new(serde_json::from_value::<TLSRoute>(cold_obj.lock().unwrap().clone()).unwrap());
        reconcile_tls_route(
            r_cold.clone(),
            Arc::new(ReconcileContext {
                store: Arc::clone(&cold_store),
                client: crate::test_support::forbid_api_client(),
            }),
        )
        .await
        .unwrap();
        cold_store.mark_parents_synced();
        let cold_patches = Arc::new(Mutex::new(Vec::new()));
        reconcile_tls_route(
            r_cold,
            Arc::new(ReconcileContext {
                store: cold_store,
                client: crate::test_support::recording_status_patch_client(
                    Arc::clone(&cold_obj),
                    Arc::clone(&cold_patches),
                ),
            }),
        )
        .await
        .unwrap();
        assert_eq!(cold_patches.lock().unwrap().len(), 1);
        assert_eq!(
            cold_patches.lock().unwrap()[0]["status"]["parents"],
            json!([])
        );
    }

    #[tokio::test]
    async fn tls_route_mid_reconcile_parents_synced_race_preserves_live_parent() {
        use std::sync::Mutex;

        let store = Arc::new(ConfigStore::new());
        store.enable_parent_sync_gate();
        let gw_a_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-a".into(),
        };
        let route_key = NamespacedName {
            namespace: "apps".into(),
            name: "tls-race".into(),
        };
        let route_obj = Arc::new(Mutex::new(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TLSRoute",
            "metadata": { "name": "tls-race", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }], "hostnames": ["tls.example"], "rules": [] },
            "status": { "parents": [{
                "parentRef": { "name": "gw-a", "namespace": "apps" },
                "controllerName": crate::reconcilers::CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "ok", "observedGeneration": 1, "lastTransitionTime": "2025-01-02T00:00:00Z"
                }]
            }] }
        })));
        let r_race: TLSRoute = serde_json::from_value(route_obj.lock().unwrap().clone()).unwrap();

        let hook_store = Arc::clone(&store);
        let hook_gw_key = gw_a_key.clone();
        let guard = crate::reconcilers::BeforeRouteStatusPatchGuard::install(move || {
            hook_store.gateways.insert(
                hook_gw_key.clone(),
                make_gateway(
                    "gw-a",
                    "apps",
                    vec![make_listener("tls", "TLS", 443, None, true)],
                ),
            );
            hook_store.mark_parents_synced();
        });

        reconcile_tls_route(
            Arc::new(r_race.clone()),
            Arc::new(ReconcileContext {
                store: Arc::clone(&store),
                client: crate::test_support::forbid_api_client(),
            }),
        )
        .await
        .unwrap();
        drop(guard);
        assert!(store.parents_synced());
        assert!(store.gateways.contains_key(&gw_a_key));

        let patches = Arc::new(Mutex::new(Vec::new()));
        reconcile_tls_route(
            Arc::new(r_race),
            Arc::new(ReconcileContext {
                store: Arc::clone(&store),
                client: crate::test_support::recording_status_patch_client(
                    Arc::clone(&route_obj),
                    Arc::clone(&patches),
                ),
            }),
        )
        .await
        .unwrap();
        let stored = store.tls_routes.get(&route_key).unwrap();
        assert!(stored.parent_refs[0].accepted);
        assert_eq!(patches.lock().unwrap().len(), 1);
        assert_eq!(
            patches.lock().unwrap()[0]["status"]["parents"][0]["parentRef"]["name"],
            "gw-a"
        );
    }

    fn key(namespace: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    /// Gateway `infra/gw`, which admits ListenerSets from `from`, and the
    /// reconciled ListenerSet `apps/ls` with `listeners`. The Gateway has a TLS
    /// listener of its own, also named `tls`.
    fn listener_set_store(from: &str, listeners: serde_json::Value) -> ConfigStore {
        use crate::reconcilers::{gateway, listener_set};

        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                ..Default::default()
            },
        );
        for namespace in ["infra", "apps"] {
            store.secrets.insert(
                key(namespace, "cert"),
                crate::test_support::server_pair_secret(),
            );
        }
        let own = tls_listener("tls", 8443, "gw.example.com", "All");
        let (gw, _, _) = gateway::evaluate_gateway(
            "gw",
            "infra",
            1,
            "minkgw",
            &[serde_json::from_value(own).unwrap()],
            &crate::store::GatewayTlsState::default(),
            Some(from.into()),
            vec![],
            &store,
        );
        store.gateways.insert(key("infra", "gw"), gw);
        let ls = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": { "name": "ls", "namespace": "apps", "generation": 1 },
            "spec": {
                "parentRef": { "name": "gw", "namespace": "infra" },
                "listeners": listeners,
            },
        }))
        .unwrap();
        let (ls, _, _) = listener_set::evaluate_listener_set(&ls, &store, &Default::default());
        store.listener_sets.insert(key("apps", "ls"), ls);
        store
    }

    fn tls_listener(name: &str, port: u16, hostname: &str, from: &str) -> serde_json::Value {
        json!({
            "name": name, "port": port, "protocol": "TLS", "hostname": hostname,
            "tls": { "mode": "Terminate", "certificateRefs": [{ "name": "cert" }] },
            "allowedRoutes": { "namespaces": { "from": from } },
        })
    }

    fn listener_set_ref(section_name: Option<&str>, port: Option<u16>) -> ParentReference {
        ParentReference {
            kind: Some("ListenerSet".into()),
            namespace: Some("apps".into()),
            name: "ls".into(),
            section_name: section_name.map(Into::into),
            port,
            ..Default::default()
        }
    }

    /// Bind a route for `hostname` in `namespace`; `None` if it is accepted.
    fn listener_set_rejection(
        store: &ConfigStore,
        parent: ParentReference,
        namespace: &str,
        hostname: &str,
    ) -> Option<String> {
        let parents = bind_to_parents_tls(&[parent], namespace, &[hostname.into()], store);
        let [parent] = parents.as_slice() else {
            panic!("one parent status, got {parents:?}");
        };
        assert_eq!(parent.parent_kind, ParentKind::ListenerSet);
        assert_eq!(
            (&*parent.gateway_namespace, &*parent.gateway_name),
            ("apps", "ls")
        );
        assert_eq!(parent.accepted, parent.reject_reason.is_none());
        parent.reject_reason.clone()
    }

    #[test]
    fn tls_route_binds_to_the_relevant_listeners_of_a_listener_set() {
        let store = listener_set_store(
            "All",
            json!([
                tls_listener("tls", 8444, "ls.example.com", "Same"),
                { "name": "http", "port": 80, "protocol": "HTTP" },
            ]),
        );
        let reason = |section, port, hostname| {
            listener_set_rejection(&store, listener_set_ref(section, port), "apps", hostname)
        };
        for (section, port) in [
            (None, None),
            (Some("tls"), None),
            (None, Some(8444)),
            (Some("tls"), Some(8444)),
        ] {
            assert_eq!(reason(section, port, "ls.example.com"), None);
        }
        let rejected = |reason: &str| Some(reason.to_string());
        for (section, port) in [
            (Some("absent"), None),
            // The port of the Gateway's own listener.
            (None, Some(8443)),
            (Some("tls"), Some(80)),
        ] {
            assert_eq!(
                reason(section, port, "ls.example.com"),
                rejected("NoMatchingParent")
            );
        }
        assert_eq!(
            reason(Some("http"), None, "ls.example.com"),
            rejected("NotAllowedByListeners")
        );
        // The hostname of the Gateway's own listener.
        assert_eq!(
            reason(None, None, "gw.example.com"),
            rejected("NoMatchingListenerHostname")
        );
    }

    /// `Same` is the ListenerSet's namespace, not its Gateway's.
    #[test]
    fn listener_set_allowed_routes_are_relative_to_the_listener_set() {
        let bind = |from: &str, namespace: &str| {
            let listener = tls_listener("tls", 8444, "ls.example.com", from);
            let store = listener_set_store("All", json!([listener]));
            listener_set_rejection(
                &store,
                listener_set_ref(None, None),
                namespace,
                "ls.example.com",
            )
        };
        let not_allowed = Some("NotAllowedByListeners".to_string());
        assert_eq!(bind("Same", "apps"), None);
        assert_eq!(bind("Same", "infra"), not_allowed);
        assert_eq!(bind("All", "infra"), None);
        assert_eq!(bind("None", "apps"), not_allowed);
    }

    #[test]
    fn listener_set_namespace_selector_uses_the_labels_of_the_route_namespace() {
        let mut listener = tls_listener("tls", 8444, "ls.example.com", "Selector");
        listener["allowedRoutes"]["namespaces"]["selector"] =
            json!({ "matchLabels": { "tls": "yes" } });
        let store = listener_set_store("All", json!([listener]));
        let bind = || {
            listener_set_rejection(
                &store,
                listener_set_ref(None, None),
                "other",
                "ls.example.com",
            )
        };
        assert_eq!(bind().as_deref(), Some("NotAllowedByListeners"));
        store.namespace_labels.insert(
            "other".into(),
            [("tls".to_string(), "yes".to_string())].into(),
        );
        assert_eq!(bind(), None);
    }

    /// The reasons are those an `HTTPRoute` reports.
    #[test]
    fn tls_route_does_not_bind_to_an_unusable_listener_set() {
        let listeners = json!([tls_listener("tls", 8444, "ls.example.com", "All")]);
        let bind = |store: &ConfigStore| {
            let parent = listener_set_ref(None, None);
            let http = crate::reconcilers::http_route::bind_to_parents(
                RouteKind::Http,
                std::slice::from_ref(&parent),
                "apps",
                None,
                &["ls.example.com".into()],
                store,
            );
            let reason = listener_set_rejection(store, parent, "apps", "ls.example.com");
            assert_eq!(reason, http[0].reject_reason);
            reason
        };
        // The Gateway does not admit the ListenerSet.
        let store = listener_set_store("Same", listeners.clone());
        assert_eq!(bind(&store).as_deref(), Some("NotAllowed"));

        // Every listener loses its hostname to the Gateway's.
        let conflicting = json!([tls_listener("tls", 8443, "gw.example.com", "All")]);
        let store = listener_set_store("All", conflicting);
        assert_eq!(bind(&store).as_deref(), Some("ListenersNotValid"));

        store.listener_sets.clear();
        assert_eq!(bind(&store).as_deref(), Some("NoMatchingParent"));
        let route = make_tls_route(
            "route",
            "apps",
            vec![listener_set_ref(None, None)],
            vec!["ls.example.com".into()],
            vec![],
        );
        reconcile_tls_route_inner(&route, &store).unwrap();
        assert!(store.tls_routes.is_empty(), "no known parent");
    }

    /// Parents are independent, and a `parentRef` to a Gateway does not reach
    /// the listeners of its ListenerSets.
    #[test]
    fn gateway_and_listener_set_parents_of_a_tls_route_are_independent() {
        let store = listener_set_store(
            "All",
            json!([tls_listener("ls-tls", 8444, "ls.example.com", "Same")]),
        );
        let gateway_ref = |section: Option<&str>| ParentReference {
            namespace: Some("infra".into()),
            name: "gw".into(),
            section_name: section.map(Into::into),
            ..Default::default()
        };
        let route = make_tls_route(
            "route",
            "apps",
            vec![
                gateway_ref(None),
                gateway_ref(Some("ls-tls")),
                listener_set_ref(None, None),
            ],
            vec!["ls.example.com".into()],
            vec![TLSBackendRef {
                name: "backend".into(),
                namespace: Some("infra".into()),
                port: Some(9443),
                ..Default::default()
            }],
        );
        reconcile_tls_route_inner(&route, &store).unwrap();
        let stored = store.tls_routes.get(&key("apps", "route")).unwrap();
        let parents: Vec<_> = stored
            .parent_refs
            .iter()
            .map(|p| (p.parent_kind, p.reject_reason.as_deref()))
            .collect();
        assert_eq!(
            parents,
            [
                (ParentKind::Gateway, Some("NoMatchingListenerHostname")),
                (ParentKind::Gateway, Some("NoMatchingParent")),
                (ParentKind::ListenerSet, None),
            ]
        );
        // The backend is in another namespace, without a ReferenceGrant.
        assert!(!stored.parent_refs[2].resolved_refs);
        assert_eq!(stored.resolved_reason, "RefNotPermitted");
    }
}
