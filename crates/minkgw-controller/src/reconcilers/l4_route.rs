//! TCPRoute and UDPRoute reconciler.
//!
//! Both kinds have the same shape (parentRefs plus one rule of backendRefs)
//! and the same semantics, differing only in the listener protocol they bind
//! to, so one implementation serves both through the [`L4Route`] trait.
//! Converts a route into an [`L4RouteState`] in the ConfigStore. A parentRef
//! binds to every listener of the route's protocol on the Gateway that matches
//! its optional `sectionName` and `port` (neither set = all such listeners).
//! When several routes bind the same listener every route is still `Accepted`;
//! the compiler programs only the oldest one (Gateway API conflict resolution)
//! and the listener's `attachedRoutes` counts them all.
//! Uses shared `is_reference_allowed` from mod.rs for cross-namespace backend
//! ref checking and the Service/EndpointSlice caches for `BackendNotFound`.

use super::{ReconcileContext, ReconcileError, is_reference_allowed};
use crate::gateway_types::{L4RouteRule, ParentReference, RouteParentStatus, TCPRoute, UDPRoute};
use crate::reconcilers::http_route::namespace_allowed;
use crate::status;
use crate::store::{
    BackendRefState, ConfigStore, L4RouteState, NamespacedName, ParentKind, ParentRefState,
    RouteKind,
};
use dashmap::DashMap;
use kube::Resource;
use kube::api::Api;
use kube::runtime::controller::Action;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Debug;
use std::sync::Arc;

/// What the shared reconcile needs from a TCPRoute or UDPRoute.
pub trait L4Route:
    Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
    + Clone
    + Debug
    + Serialize
    + DeserializeOwned
    + Send
    + Sync
    + 'static
{
    /// Kind name used in status patches and ReferenceGrant `from` checks.
    const KIND: &'static str;
    /// Listener protocol this kind binds to.
    const PROTOCOL: &'static str;
    /// Event tag for this kind's store changes.
    const ROUTE_KIND: RouteKind;
    /// The store map holding this kind's state.
    fn routes(store: &ConfigStore) -> &DashMap<NamespacedName, L4RouteState>;
    fn parent_refs(&self) -> &[ParentReference];
    fn rules(&self) -> &[L4RouteRule];
    fn status_parents(&self) -> &[RouteParentStatus];
}

impl L4Route for TCPRoute {
    const KIND: &'static str = "TCPRoute";
    const PROTOCOL: &'static str = "TCP";
    const ROUTE_KIND: RouteKind = RouteKind::Tcp;
    fn routes(store: &ConfigStore) -> &DashMap<NamespacedName, L4RouteState> {
        &store.tcp_routes
    }
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn rules(&self) -> &[L4RouteRule] {
        &self.spec.rules
    }
    fn status_parents(&self) -> &[RouteParentStatus] {
        self.status
            .as_ref()
            .map(|s| s.parents.as_slice())
            .unwrap_or_default()
    }
}

impl L4Route for UDPRoute {
    const KIND: &'static str = "UDPRoute";
    const PROTOCOL: &'static str = "UDP";
    const ROUTE_KIND: RouteKind = RouteKind::Udp;
    fn routes(store: &ConfigStore) -> &DashMap<NamespacedName, L4RouteState> {
        &store.udp_routes
    }
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn rules(&self) -> &[L4RouteRule] {
        &self.spec.rules
    }
    fn status_parents(&self) -> &[RouteParentStatus] {
        self.status
            .as_ref()
            .map(|s| s.parents.as_slice())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Reconciler functions
// ---------------------------------------------------------------------------

/// Validate parentRef bindings against Gateway listeners of `protocol`.
fn bind_to_parents_l4(
    protocol: &str,
    parent_refs: &[ParentReference],
    route_namespace: &str,
    route_ns_labels: Option<&std::collections::BTreeMap<String, String>>,
    store: &ConfigStore,
) -> Vec<ParentRefState> {
    let mut results = Vec::new();

    for pref in parent_refs {
        let group = pref.group.as_deref().unwrap_or("gateway.networking.k8s.io");
        let kind = pref.kind.as_deref().unwrap_or("Gateway");
        if group != "gateway.networking.k8s.io" || kind != "Gateway" {
            continue;
        }

        let gw_namespace = pref.namespace.as_deref().unwrap_or(route_namespace);
        let gw_name = &pref.name;
        let key = NamespacedName {
            namespace: gw_namespace.to_string(),
            name: gw_name.to_string(),
        };

        let gw = match store.gateways.get(&key) {
            Some(gw) => gw.clone(),
            None => {
                results.push(ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: gw_namespace.to_string(),
                    gateway_name: gw_name.to_string(),
                    section_name: pref.section_name.clone(),
                    port: pref.port,
                    accepted: false,
                    resolved_refs: false,
                    reject_reason: None,
                });
                continue;
            }
        };

        let section_name = pref.section_name.as_deref();

        // Listeners the parentRef points at: sectionName and/or port narrow the
        // set; neither set means every listener on the Gateway.
        let candidates: Vec<_> = gw
            .listeners
            .iter()
            .filter(|l| section_name.is_none_or(|sn| sn == l.name))
            .filter(|l| pref.port.is_none_or(|p| p == l.port))
            .collect();

        let allowed = |l: &&crate::store::ListenerState| {
            l.protocol == protocol
                && namespace_allowed(
                    &l.allowed_routes,
                    route_namespace,
                    &gw.namespace,
                    route_ns_labels,
                )
        };
        let (accepted, reject_reason) = if candidates.is_empty() {
            (false, Some("NoMatchingParent".to_string()))
        } else if !candidates.iter().any(|l| l.protocol == protocol) {
            // The referenced listener exists but speaks another protocol.
            (false, Some("NotAllowedByListeners".to_string()))
        } else if !candidates.iter().any(allowed) {
            (false, Some("NotAllowedByListeners".to_string()))
        } else if candidates.iter().any(|l| l.accepted && allowed(l)) {
            (true, None)
        } else {
            (false, Some("NoMatchingParent".to_string()))
        };

        results.push(ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: gw_namespace.to_string(),
            gateway_name: gw_name.to_string(),
            section_name: pref.section_name.clone(),
            port: pref.port,
            accepted,
            resolved_refs: true,
            reject_reason,
        });
    }

    results
}

/// Core reconciliation logic for a TCPRoute or UDPRoute.
/// Separated from async reconcile for testability.
pub fn reconcile_l4_route_inner<K: L4Route>(
    route: &K,
    store: &ConfigStore,
) -> Result<(), ReconcileError> {
    let meta = route.meta();
    let name = meta
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = meta
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let generation = meta.generation.unwrap_or(0);

    // Bind to parent Gateways (listeners of this kind's protocol only). Route
    // namespace labels come from the Namespace reconciler cache for
    // `namespaces.from: Selector`.
    let route_ns_labels = store.cached_namespace_labels(namespace);
    let mut parent_refs = bind_to_parents_l4(
        K::PROTOCOL,
        route.parent_refs(),
        namespace,
        route_ns_labels.as_ref(),
        store,
    );

    // Resolve backend refs from the first rule
    let mut backend_refs = Vec::new();
    let mut all_resolved = true;
    let mut resolved_refs_reason: Option<String> = None;

    if let Some(rule) = route.rules().first() {
        for bref in &rule.backend_refs {
            let ns = bref.namespace.as_deref().unwrap_or(namespace);
            let port = bref.port.unwrap_or(0);
            let weight = bref.weight.unwrap_or(1);

            // Cross-namespace check
            if ns != namespace
                && !is_reference_allowed(
                    &store.reference_grants,
                    namespace,
                    K::KIND,
                    ns,
                    "Service",
                    Some(&bref.name),
                )
            {
                all_resolved = false;
                resolved_refs_reason.get_or_insert_with(|| "RefNotPermitted".to_string());
                backend_refs.push(BackendRefState::invalid(weight));
                continue;
            }

            // The Service must exist: seen by the Service reconciler (ports) or
            // by the EndpointSlice reconciler (endpoints).
            let svc_exists = store.service_port_map.iter().any(|entry| {
                let key = entry.key();
                key.namespace == ns && key.name == bref.name
            }) || store.endpoints.iter().any(|entry| {
                let key = entry.key();
                key.namespace == ns && key.name == bref.name
            });
            if !svc_exists {
                all_resolved = false;
                resolved_refs_reason.get_or_insert_with(|| "BackendNotFound".to_string());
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

    // Update resolved_refs on parent_refs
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
        #[cfg(all(test, not(coverage)))]
        if crate::esr_model::mutations::retain_dangling_route_parent() {
            if let Some(first) = parent_refs.first_mut() {
                first.accepted = true;
            }
            let state = L4RouteState {
                namespace: namespace.to_string(),
                parent_refs,
                backend_refs,
                generation,
                creation_timestamp: meta.creation_timestamp.clone(),
                resolved_refs_reason,
            };
            super::store_route(store, K::routes(store), K::ROUTE_KIND, key, state);
            return Ok(());
        }
        super::remove_route(store, K::routes(store), K::ROUTE_KIND, &key);
        return Ok(());
    }

    let state = L4RouteState {
        namespace: namespace.to_string(),
        parent_refs,
        backend_refs,
        generation,
        creation_timestamp: meta.creation_timestamp.clone(),
        resolved_refs_reason,
    };

    super::store_route(store, K::routes(store), K::ROUTE_KIND, key, state);

    Ok(())
}

/// Main reconcile function for TCPRoute and UDPRoute resources.
pub async fn reconcile_l4_route<K: L4Route>(
    route: Arc<K>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let meta = route.meta();
    let name = meta.name.as_deref().unwrap_or_default();
    let namespace = meta.namespace.as_deref().unwrap_or_default();
    let route_key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    // Skip reconciliation for objects being deleted
    if meta.deletion_timestamp.is_some() {
        super::remove_route(&ctx.store, K::routes(&ctx.store), K::ROUTE_KIND, &route_key);
        return Ok(Action::await_change());
    }

    // Snapshot startup parent-sync state BEFORE looking up parents so a concurrent
    // Stage 2 completion cannot flip parents_synced to true mid-reconcile and
    // make a stale empty/partial parent list clear a newly loaded parent's status.
    let parents_synced = ctx.store.parents_synced();
    reconcile_l4_route_inner(route.as_ref(), &ctx.store)?;
    let generation = meta.generation.unwrap_or(0);

    let desired_parents = if let Some(stored) = K::routes(&ctx.store).get(&route_key) {
        let mut desired = Vec::new();

        for pref in stored
            .parent_refs
            .iter()
            .filter(|p| super::parent_known(&ctx.store, p))
        {
            let (accepted_reason, accepted_msg) = if pref.accepted {
                ("Accepted", "Route accepted by parent Gateway".to_string())
            } else {
                match pref.reject_reason.as_deref() {
                    Some("NotAllowedByListeners") => (
                        "NotAllowedByListeners",
                        format!(
                            "The referenced listener is not a {} listener or does not allow routes from this namespace",
                            K::PROTOCOL
                        ),
                    ),
                    _ => (
                        "NoMatchingParent",
                        "No listener on the parent Gateway matches this parentRef".to_string(),
                    ),
                }
            };

            let accepted_cond = status::build_condition(
                "Accepted",
                pref.accepted,
                accepted_reason,
                &accepted_msg,
                generation,
            );
            let resolved_reason = if pref.resolved_refs {
                "ResolvedRefs"
            } else {
                stored
                    .resolved_refs_reason
                    .as_deref()
                    .unwrap_or("BackendNotFound")
            };
            let resolved_cond = status::build_condition(
                "ResolvedRefs",
                pref.resolved_refs,
                resolved_reason,
                match resolved_reason {
                    "ResolvedRefs" => "All backend references resolved",
                    "RefNotPermitted" => {
                        "A cross-namespace backend reference is not permitted by any ReferenceGrant"
                    }
                    _ => "One or more backend Services do not exist",
                },
                generation,
            );

            desired.push(status::DesiredParentStatus::from_parent_ref_state(
                pref,
                vec![accepted_cond, resolved_cond],
            ));
        }

        desired
    } else {
        Vec::new()
    };

    #[cfg(test)]
    super::run_before_route_status_patch_hook();
    let api: Api<K> = Api::namespaced(ctx.client.clone(), namespace);
    let status_write = match status::patch_route_parent_status(
        &api,
        K::KIND,
        name,
        namespace,
        route.as_ref(),
        &desired_parents,
        parents_synced,
        |current| current.status_parents(),
    )
    .await
    {
        Ok(write) => write,
        Err(e) => {
            log::warn!(
                "failed to write {} status for {}/{}: {}; retrying",
                K::KIND,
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
    use crate::gateway_types::{
        L4BackendRef, L4RouteRule, ParentReference, TCPRouteSpec, UDPRouteSpec,
    };
    use crate::store::{AllowedRoutesState, ConfigStore, GatewayState, ListenerState};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn make_listener(name: &str, protocol: &str, port: u16, accepted: bool) -> ListenerState {
        ListenerState {
            name: name.to_string(),
            port,
            protocol: protocol.to_string(),
            hostname: None,
            accepted,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "All".to_string(),
                namespace_selector: None,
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

    fn meta(name: &str, namespace: &str) -> ObjectMeta {
        ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(namespace.to_string()),
            generation: Some(1),
            ..Default::default()
        }
    }

    fn make_tcp_route(
        name: &str,
        namespace: &str,
        parent_refs: Vec<ParentReference>,
        backend_refs: Vec<L4BackendRef>,
    ) -> TCPRoute {
        TCPRoute {
            metadata: meta(name, namespace),
            spec: TCPRouteSpec {
                parent_refs,
                rules: vec![L4RouteRule { backend_refs }],
            },
            status: None,
        }
    }

    fn make_udp_route(
        name: &str,
        namespace: &str,
        parent_refs: Vec<ParentReference>,
        backend_refs: Vec<L4BackendRef>,
    ) -> UDPRoute {
        UDPRoute {
            metadata: meta(name, namespace),
            spec: UDPRouteSpec {
                parent_refs,
                rules: vec![L4RouteRule { backend_refs }],
            },
            status: None,
        }
    }

    fn bind_to_parents_tcp(
        parent_refs: &[ParentReference],
        route_namespace: &str,
        route_ns_labels: Option<&std::collections::BTreeMap<String, String>>,
        store: &ConfigStore,
    ) -> Vec<ParentRefState> {
        bind_to_parents_l4("TCP", parent_refs, route_namespace, route_ns_labels, store)
    }

    // --- bind_to_parents tests ---

    #[test]
    fn test_tcp_route_accepted_with_tcp_listener() {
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
                vec![make_listener("tcp", "TCP", 5432, true)],
            ),
        );

        let parents = bind_to_parents_tcp(
            &[ParentReference {
                name: "my-gw".to_string(),
                section_name: Some("tcp".to_string()),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(parents[0].accepted);
    }

    #[test]
    fn test_tcp_route_rejected_with_http_listener() {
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
                vec![make_listener("http", "HTTP", 80, true)],
            ),
        );

        let parents = bind_to_parents_tcp(
            &[ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
        assert_eq!(
            parents[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners")
        );
    }

    #[test]
    fn test_tcp_route_binds_by_port_and_by_section_and_port() {
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "gw".into(),
            },
            make_gateway(
                "gw",
                "default",
                vec![
                    make_listener("one", "TCP", 9300, true),
                    make_listener("two", "TCP", 9301, true),
                    make_listener("three", "TCP", 9302, true),
                ],
            ),
        );
        // port only
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                port: Some(9300),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(p[0].accepted && p[0].reject_reason.is_none(), "{:?}", p[0]);
        // section + port that agree
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("three".into()),
                port: Some(9302),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(p[0].accepted);
        // section + port that disagree → no listener matches both
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("three".into()),
                port: Some(9300),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(!p[0].accepted);
        assert_eq!(p[0].reject_reason.as_deref(), Some("NoMatchingParent"));
        // unknown port
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                port: Some(1),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert_eq!(p[0].reject_reason.as_deref(), Some("NoMatchingParent"));
    }

    #[test]
    fn test_tcp_route_without_section_or_port_attaches_to_all_tcp_listeners() {
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "gw".into(),
            },
            make_gateway(
                "gw",
                "default",
                vec![
                    make_listener("http", "HTTP", 80, true),
                    make_listener("one", "TCP", 9310, true),
                    make_listener("two", "TCP", 9311, true),
                ],
            ),
        );
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(
            p[0].accepted,
            "a bare parentRef attaches to every TCP listener"
        );
    }

    #[test]
    fn test_tcp_route_section_name_pointing_at_http_listener_is_not_allowed() {
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "gw".into(),
            },
            make_gateway(
                "gw",
                "default",
                vec![make_listener("only-allow-http-routes", "HTTP", 5300, true)],
            ),
        );
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("only-allow-http-routes".into()),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(!p[0].accepted);
        assert_eq!(p[0].reject_reason.as_deref(), Some("NotAllowedByListeners"));
    }

    // --- UDPRoute binds UDP listeners with the same rules, and only those ---

    #[test]
    fn test_udp_route_binds_udp_listeners_not_tcp_or_tls() {
        // udproute-simple (UDP listener) and udproute-not-allowed-by-listeners
        // (TLS listener -> NotAllowedByListeners, zero attached routes).
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "gw".into(),
            },
            make_gateway(
                "gw",
                "default",
                vec![
                    make_listener("coredns", "UDP", 5300, true),
                    make_listener("tcp", "TCP", 5300, true),
                    make_listener("tls", "TLS", 443, true),
                ],
            ),
        );
        let p = bind_to_parents_l4(
            "UDP",
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("coredns".into()),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(p[0].accepted);
        let p = bind_to_parents_l4(
            "UDP",
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("tls".into()),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(!p[0].accepted);
        assert_eq!(p[0].reject_reason.as_deref(), Some("NotAllowedByListeners"));
        let p = bind_to_parents_l4(
            "UDP",
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("tcp".into()),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert_eq!(
            p[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners"),
            "a TCP listener is not a UDPRoute parent"
        );
        // Bare parentRef: attaches because a UDP listener exists.
        let p = bind_to_parents_l4(
            "UDP",
            &[ParentReference {
                name: "gw".into(),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert!(p[0].accepted);
        // And a TCPRoute on the same Gateway binds the TCP listener, not the UDP one.
        let p = bind_to_parents_tcp(
            &[ParentReference {
                name: "gw".into(),
                section_name: Some("coredns".into()),
                ..Default::default()
            }],
            "default",
            None,
            &store,
        );
        assert_eq!(p[0].reject_reason.as_deref(), Some("NotAllowedByListeners"));
    }

    #[test]
    fn test_udp_route_lands_in_udp_routes_with_its_backends() {
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "udp-gateway".into(),
            },
            make_gateway(
                "udp-gateway",
                "default",
                vec![make_listener("coredns", "UDP", 5300, true)],
            ),
        );
        store.service_port_map.insert(
            crate::store::ServiceKey {
                namespace: "default".into(),
                name: "coredns".into(),
                port: 53,
            },
            53,
        );
        let route = make_udp_route(
            "udp-coredns",
            "default",
            vec![ParentReference {
                name: "udp-gateway".into(),
                section_name: Some("coredns".into()),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "coredns".into(),
                port: Some(53),
                ..Default::default()
            }],
        );
        reconcile_l4_route_inner(&route, &store).unwrap();
        let key = NamespacedName {
            namespace: "default".into(),
            name: "udp-coredns".into(),
        };
        let stored = store.udp_routes.get(&key).expect("stored under udp_routes");
        assert!(
            store.tcp_routes.get(&key).is_none(),
            "never under tcp_routes"
        );
        assert!(stored.parent_refs[0].accepted);
        assert!(stored.parent_refs[0].resolved_refs);
        assert_eq!(stored.backend_refs[0].port, 53);
    }

    #[test]
    fn test_udp_route_cross_namespace_backend_needs_a_grant_naming_udproute() {
        // udproute-invalid-cross-namespace-backend-ref / udproute-reference-grant
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "gw".into(),
            },
            make_gateway(
                "gw",
                "default",
                vec![make_listener("udp", "UDP", 5300, true)],
            ),
        );
        let route = make_udp_route(
            "cross",
            "default",
            vec![ParentReference {
                name: "gw".into(),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "udp-echo".into(),
                namespace: Some("other".into()),
                port: Some(8080),
                ..Default::default()
            }],
        );
        reconcile_l4_route_inner(&route, &store).unwrap();
        let key = NamespacedName {
            namespace: "default".into(),
            name: "cross".into(),
        };
        {
            // Scoped: a live DashMap guard would deadlock the re-reconcile below.
            let stored = store.udp_routes.get(&key).unwrap();
            assert!(stored.parent_refs[0].accepted);
            assert!(!stored.parent_refs[0].resolved_refs);
            assert_eq!(
                stored.resolved_refs_reason.as_deref(),
                Some("RefNotPermitted")
            );
        }

        // A ReferenceGrant from UDPRoute/default to Service in `other` fixes it.
        store.reference_grants.insert(
            NamespacedName {
                namespace: "other".into(),
                name: "allow".into(),
            },
            crate::store::ReferenceGrantState {
                namespace: "other".into(),
                from: vec![crate::store::ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "UDPRoute".into(),
                    namespace: "default".into(),
                }],
                to: vec![crate::store::ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: None,
                }],
            },
        );
        store.service_port_map.insert(
            crate::store::ServiceKey {
                namespace: "other".into(),
                name: "udp-echo".into(),
                port: 8080,
            },
            8080,
        );
        reconcile_l4_route_inner(&route, &store).unwrap();
        let stored = store.udp_routes.get(&key).unwrap();
        assert!(stored.parent_refs[0].resolved_refs);
        assert!(stored.resolved_refs_reason.is_none());
        assert_eq!(stored.backend_refs.len(), 1);
    }

    // --- several routes on one listener: all Accepted, compiler picks the oldest ---

    #[test]
    fn test_two_tcp_routes_same_listener_are_both_accepted() {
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
                vec![make_listener("tcp", "TCP", 5432, true)],
            ),
        );

        // First route binds successfully
        let route1 = make_tcp_route(
            "tcp-route-1",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                section_name: Some("tcp".to_string()),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "backend-1".to_string(),
                port: Some(5432),
                ..Default::default()
            }],
        );
        reconcile_l4_route_inner(&route1, &store).unwrap();

        // Verify first route accepted
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "tcp-route-1".to_string(),
        };
        assert!(store.tcp_routes.get(&key1).unwrap().parent_refs[0].accepted);

        let route2 = make_tcp_route(
            "tcp-route-2",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                section_name: Some("tcp".to_string()),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "backend-2".to_string(),
                port: Some(5432),
                ..Default::default()
            }],
        );
        reconcile_l4_route_inner(&route2, &store).unwrap();

        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "tcp-route-2".to_string(),
        };
        let stored2 = store.tcp_routes.get(&key2).unwrap();
        assert!(
            stored2.parent_refs[0].accepted,
            "both routes report Accepted=True; the listener-attachment conflict is resolved by the compiler (oldest wins)"
        );
    }

    // --- backend ref tests ---

    #[test]
    fn test_tcp_route_backend_refs_resolved() {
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
                vec![make_listener("tcp", "TCP", 5432, true)],
            ),
        );

        store.service_port_map.insert(
            crate::store::ServiceKey {
                namespace: "default".into(),
                name: "pg-svc".into(),
                port: 5432,
            },
            5432,
        );
        let route = make_tcp_route(
            "tcp-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                section_name: Some("tcp".to_string()),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "pg-svc".to_string(),
                port: Some(5432),
                ..Default::default()
            }],
        );

        reconcile_l4_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tcp-route".to_string(),
        };
        let stored = store.tcp_routes.get(&key).unwrap();
        assert_eq!(stored.backend_refs.len(), 1);
        assert_eq!(stored.backend_refs[0].name, "pg-svc");
        assert_eq!(stored.backend_refs[0].port, 5432);
        assert!(stored.parent_refs[0].resolved_refs);
        assert!(stored.resolved_refs_reason.is_none());
    }

    #[test]
    fn test_tcp_route_nonexistent_backend_is_backend_not_found() {
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "my-gw".into(),
            },
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("tcp", "TCP", 9300, true)],
            ),
        );
        let route = make_tcp_route(
            "tcp-route-invalid-backend-ref-nonexistent",
            "default",
            vec![ParentReference {
                name: "my-gw".into(),
                section_name: Some("tcp".into()),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "nonexistent-service".into(),
                port: Some(8080),
                ..Default::default()
            }],
        );
        reconcile_l4_route_inner(&route, &store).unwrap();
        let stored = store
            .tcp_routes
            .get(&NamespacedName {
                namespace: "default".into(),
                name: "tcp-route-invalid-backend-ref-nonexistent".into(),
            })
            .unwrap();
        assert!(stored.parent_refs[0].accepted, "route is still Accepted");
        assert!(!stored.parent_refs[0].resolved_refs);
        assert_eq!(
            stored.resolved_refs_reason.as_deref(),
            Some("BackendNotFound")
        );
        // The backend is still recorded so the compiler can emit the route (it
        // simply has no endpoints until the Service appears).
        assert_eq!(stored.backend_refs.len(), 1);
    }

    #[test]
    fn test_tcp_route_cross_ns_no_grant_unresolved() {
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
                vec![make_listener("tcp", "TCP", 5432, true)],
            ),
        );

        let route = make_tcp_route(
            "tcp-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                section_name: Some("tcp".to_string()),
                ..Default::default()
            }],
            vec![L4BackendRef {
                name: "pg-svc".to_string(),
                namespace: Some("other-ns".to_string()),
                port: Some(5432),
                ..Default::default()
            }],
        );

        reconcile_l4_route_inner(&route, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "tcp-route".to_string(),
        };
        let stored = store.tcp_routes.get(&key).unwrap();
        assert!(!stored.parent_refs[0].resolved_refs);
        assert_eq!(
            stored.resolved_refs_reason.as_deref(),
            Some("RefNotPermitted")
        );
        assert_eq!(stored.backend_refs.len(), 1);
        assert!(stored.backend_refs[0].name.is_empty());
        assert_eq!(stored.backend_refs[0].weight, 1);
    }

    async fn assert_l4_status_lifecycle<K: L4Route>(protocol: &str) {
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
                vec![make_listener("l4", protocol, 9000, true)],
            ),
        );

        let route_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": K::KIND,
            "metadata": { "name": "l4-swap", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }, { "name": "gw-b" }], "rules": [] }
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

        let r1: K = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_l4_route(Arc::new(r1), ctx.clone()).await.unwrap();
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
                vec![make_listener("l4", protocol, 9000, true)],
            ),
        );
        let r2: K = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_l4_route(Arc::new(r2), ctx.clone()).await.unwrap();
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
            parents.insert(0, serde_json::json!({
                "parentRef": { "name": "foreign-gw", "namespace": "apps" },
                "controllerName": "foreign.example/ctrl",
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "foreign", "observedGeneration": 1, "lastTransitionTime": "2025-01-01T00:00:00Z"
                }]
            }));
            guard["status"]["parents"] = serde_json::Value::Array(parents);
        }
        let r3: K = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_l4_route(Arc::new(r3), ctx).await.unwrap();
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
        let never_none: K = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": K::KIND,
            "metadata": { "name": "l4-never", "namespace": "apps", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "foreign-gw" }], "rules": [] }
        }))
        .unwrap();
        reconcile_l4_route(Arc::new(never_none), forbid_ctx.clone())
            .await
            .unwrap();
        let never_foreign: K = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_l4_route(Arc::new(never_foreign), forbid_ctx)
            .await
            .unwrap();

        let cold_store = Arc::new(ConfigStore::new());
        cold_store.enable_parent_sync_gate();
        let cold_obj = Arc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": K::KIND,
            "metadata": { "name": "l4-cold", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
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
            Arc::new(serde_json::from_value::<K>(cold_obj.lock().unwrap().clone()).unwrap());
        reconcile_l4_route(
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
        reconcile_l4_route(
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
            serde_json::json!([])
        );
    }

    #[tokio::test]
    async fn tcp_and_udp_route_parent_swap_cleanup_no_write_and_cold_cache() {
        assert_l4_status_lifecycle::<TCPRoute>("TCP").await;
        assert_l4_status_lifecycle::<UDPRoute>("UDP").await;
    }

    async fn assert_l4_parents_synced_race_preserves_live_parent<K: L4Route>(protocol: &str) {
        use std::sync::Mutex;

        let store = Arc::new(ConfigStore::new());
        store.enable_parent_sync_gate();
        let gw_a_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-a".into(),
        };
        let route_key = NamespacedName {
            namespace: "apps".into(),
            name: "l4-race".into(),
        };
        let route_obj = Arc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": K::KIND,
            "metadata": { "name": "l4-race", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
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
        let route: K = serde_json::from_value(route_obj.lock().unwrap().clone()).unwrap();

        let hook_store = Arc::clone(&store);
        let hook_gw_key = gw_a_key.clone();
        let hook_protocol = protocol.to_string();
        let guard = crate::reconcilers::BeforeRouteStatusPatchGuard::install(move || {
            hook_store.gateways.insert(
                hook_gw_key.clone(),
                make_gateway(
                    "gw-a",
                    "apps",
                    vec![make_listener("l4", &hook_protocol, 9000, true)],
                ),
            );
            hook_store.mark_parents_synced();
        });

        // Must NOT patch "parents": [] even though Stage 2 flips parents_synced to true
        // right before patch_route_parent_status runs.
        reconcile_l4_route(
            Arc::new(route.clone()),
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

        // Follow-up reconcile sees gw-a in the store and keeps gw-a accepted.
        let patches = Arc::new(Mutex::new(Vec::new()));
        reconcile_l4_route(
            Arc::new(route),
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
        let stored = K::routes(&store).get(&route_key).unwrap();
        assert!(stored.parent_refs[0].accepted);
        assert_eq!(patches.lock().unwrap().len(), 1);
        assert_eq!(
            patches.lock().unwrap()[0]["status"]["parents"][0]["parentRef"]["name"],
            "gw-a"
        );
    }

    #[tokio::test]
    async fn l4_route_mid_reconcile_parents_synced_race_preserves_live_parent() {
        assert_l4_parents_synced_race_preserves_live_parent::<TCPRoute>("TCP").await;
        assert_l4_parents_synced_race_preserves_live_parent::<UDPRoute>("UDP").await;
    }
}
