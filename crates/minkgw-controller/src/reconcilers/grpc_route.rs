//! GRPCRoute reconciler with service/method matching.
//!
//! Converts GRPCRoute resources into GRPCRouteState in ConfigStore.
//! Uses shared `is_reference_allowed` from mod.rs for cross-namespace checks.

use super::http_route::bind_to_parents;
use super::{ReconcileContext, ReconcileError, is_reference_allowed};
use crate::gateway_types::{GRPCRoute, GRPCRouteFilterCRD, GRPCRouteMatch, GRPCRouteRule};
use crate::route_budget::{ROUTE_TOO_LARGE, limit_rules, listener_hostname_pairs};
use crate::status;
use crate::store::{
    BackendRefState, ConfigStore, GRPCRouteMatchState, GRPCRouteRuleState, GRPCRouteState,
    HTTPFilterState, NamespacedName, ParentKind, ParentRefState, RouteKind,
};
use kube::api::Api;
use kube::runtime::controller::Action;
use std::sync::Arc;

// -- Core logic functions --

/// Convert GRPCRouteFilterCRD entries to internal HTTPFilterState.
///
/// Returns `(filters, all_resolved)` where `all_resolved` is false when an
/// `ExtensionRef` custom filter cannot be resolved; `UnresolvedExtensionRef` is
/// preserved in `filters` so compilation emits a fail-closed error route rather
/// than skipping the filter and forwarding traffic.
fn convert_grpc_filters(spec_filters: &[GRPCRouteFilterCRD]) -> (Vec<HTTPFilterState>, bool) {
    let mut results = Vec::new();
    let mut all_resolved = true;
    for f in spec_filters {
        match f.filter_type.as_str() {
            "RequestHeaderModifier" => {
                if let Some(ref m) = f.request_header_modifier {
                    results.push(super::convert_request_header_modifier(m));
                }
            }
            "ResponseHeaderModifier" => {
                if let Some(ref m) = f.response_header_modifier {
                    results.push(super::convert_response_header_modifier(m));
                }
            }
            "ExtensionRef" => {
                log::warn!(
                    "unresolved GRPCRoute ExtensionRef filter ({:?}); affected requests will receive an error",
                    f.extension_ref
                );
                results.push(HTTPFilterState::UnresolvedExtensionRef);
                all_resolved = false;
            }
            other => {
                log::debug!("ignoring unsupported GRPCRoute filter type '{}'", other);
            }
        }
    }
    (results, all_resolved)
}

/// Convert GRPCRouteMatch specs into GRPCRouteMatchState for ConfigStore.
fn convert_grpc_matches(spec_matches: &[GRPCRouteMatch]) -> Vec<GRPCRouteMatchState> {
    spec_matches
        .iter()
        .map(|m| {
            let (service, method, match_type) = match &m.method {
                Some(mm) => {
                    let svc = mm.service.as_ref().filter(|s| !s.is_empty()).cloned();
                    let meth = mm.method.as_ref().filter(|s| !s.is_empty()).cloned();
                    let mt = mm
                        .match_type
                        .as_ref()
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| "Exact".to_string());
                    (svc, meth, mt)
                }
                None => (None, None, "Exact".to_string()),
            };
            let headers: Vec<(String, String, String)> = m
                .headers
                .iter()
                .map(|h| {
                    let mt = h.match_type.as_deref().unwrap_or("Exact").to_string();
                    (h.name.clone(), h.value.clone(), mt)
                })
                .collect();
            GRPCRouteMatchState {
                service,
                method,
                match_type,
                headers,
            }
        })
        .collect()
}

/// Bind GRPCRoute to the listeners of its parent Gateways and ListenerSets.
/// Accepted protocols: HTTP, HTTPS.
fn bind_grpc_to_parents(
    route: &GRPCRoute,
    route_namespace: &str,
    store: &ConfigStore,
) -> Vec<ParentRefState> {
    let mut results = Vec::new();
    for pref in &route.spec.parent_refs {
        // Validate group is gateway.networking.k8s.io or empty (default)
        let group = pref.group.as_deref().unwrap_or("gateway.networking.k8s.io");
        if group != "gateway.networking.k8s.io" && !group.is_empty() {
            continue;
        }

        let kind = pref.kind.as_deref().unwrap_or("Gateway");
        if kind == "ListenerSet" {
            let route_ns_labels = store.cached_namespace_labels(route_namespace);
            results.extend(bind_to_parents(
                RouteKind::Grpc,
                std::slice::from_ref(pref),
                route_namespace,
                route_ns_labels.as_ref(),
                &route.spec.hostnames,
                store,
            ));
            continue;
        }
        if kind != "Gateway" {
            continue;
        }

        let gw_namespace = pref.namespace.as_deref().unwrap_or(route_namespace);
        let gw_name = &pref.name;
        let section_name = pref.section_name.as_deref();

        let gw_key = NamespacedName {
            namespace: gw_namespace.to_string(),
            name: gw_name.clone(),
        };

        // Look up gateway in store
        let accepted = match store.gateways.get(&gw_key) {
            Some(gw) => {
                // Find matching listeners (HTTP or HTTPS for gRPC over HTTP/2)
                gw.listeners.iter().any(|l| {
                    let section_ok = section_name.map(|sn| sn == l.name).unwrap_or(true);
                    l.admits_kind(RouteKind::Grpc) && section_ok && l.accepted
                })
            }
            None => false,
        };

        results.push(ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: gw_namespace.to_string(),
            gateway_name: gw_name.clone(),
            section_name: pref.section_name.clone(),
            port: pref.port,
            accepted,
            resolved_refs: true, // will be updated per backend resolution
            reject_reason: None,
        });
    }
    results
}

/// Resolve GRPCRoute backend refs using is_reference_allowed for cross-namespace.
/// Returns (backend_refs, all_resolved, reason).
fn resolve_grpc_backend_refs(
    rule: &GRPCRouteRule,
    route_namespace: &str,
    store: &ConfigStore,
) -> (Vec<BackendRefState>, bool, &'static str) {
    let mut refs = Vec::new();
    let mut all_resolved = true;
    let mut reason = "ResolvedRefs";

    for bref in &rule.backend_refs {
        let weight = bref.weight.unwrap_or(1);
        let group = bref.group.as_deref().unwrap_or("");
        let kind = bref.kind.as_deref().unwrap_or("Service");
        if !group.is_empty() || kind != "Service" {
            all_resolved = false;
            reason = "InvalidKind";
            refs.push(BackendRefState {
                namespace: String::new(),
                name: String::new(),
                port: 0,
                weight,
                filters: vec![],
            });
            continue;
        }

        let ns = bref.namespace.as_deref().unwrap_or(route_namespace);
        let port = bref.port.unwrap_or(0);

        // Cross-namespace check
        if ns != route_namespace
            && !is_reference_allowed(
                &store.reference_grants,
                route_namespace,
                "GRPCRoute",
                ns,
                "Service",
                Some(&bref.name),
            )
        {
            all_resolved = false;
            if reason == "ResolvedRefs" {
                reason = "RefNotPermitted";
            }
            refs.push(BackendRefState {
                namespace: String::new(),
                name: String::new(),
                port: 0,
                weight,
                filters: vec![],
            });
            continue;
        }

        if !store.service_exists(ns, &bref.name) {
            all_resolved = false;
            if reason == "ResolvedRefs" {
                reason = "BackendNotFound";
            }
        }

        let (backend_filters, filters_resolved) = convert_grpc_filters(&bref.filters);
        if !filters_resolved {
            all_resolved = false;
            if reason == "ResolvedRefs" {
                reason = "InvalidKind";
            }
        }

        refs.push(BackendRefState {
            namespace: ns.to_string(),
            name: bref.name.clone(),
            port,
            weight,
            filters: backend_filters,
        });
    }

    (refs, all_resolved, reason)
}

/// Core reconciliation logic: builds GRPCRouteState from the route and inserts into store.
/// Separated from the async reconcile function so it can be unit-tested without a kube Client.
pub fn reconcile_grpc_route_inner(
    route: &GRPCRoute,
    store: &ConfigStore,
) -> Result<&'static str, ReconcileError> {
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

    // Bind to parent Gateways and ListenerSets
    let mut parent_refs = bind_grpc_to_parents(route, namespace, store);

    // Process rules
    let mut rules = Vec::new();
    let mut all_refs_resolved = true;
    let mut resolved_reason = "ResolvedRefs";
    for rule in &route.spec.rules {
        let matches = convert_grpc_matches(&rule.matches);
        let (filters, rule_filters_resolved) = convert_grpc_filters(&rule.filters);
        if !rule_filters_resolved {
            all_refs_resolved = false;
            if resolved_reason == "ResolvedRefs" {
                resolved_reason = "InvalidKind";
            }
        }
        let (backend_refs, backends_resolved, backend_reason) =
            resolve_grpc_backend_refs(rule, namespace, store);
        if !backends_resolved {
            all_refs_resolved = false;
            if resolved_reason == "ResolvedRefs" {
                resolved_reason = backend_reason;
            }
        }
        rules.push(GRPCRouteRuleState {
            matches,
            filters,
            backend_refs,
        });
    }

    // Update resolved_refs on parent_refs based on backend/filter resolution
    let pairs = listener_hostname_pairs(
        RouteKind::Grpc,
        &parent_refs,
        namespace,
        &route.spec.hostnames,
        store,
    );
    let too_large = limit_rules(&mut rules, pairs);
    for pref in &mut parent_refs {
        pref.resolved_refs = all_refs_resolved;
        if too_large && pref.accepted {
            pref.accepted = false;
            pref.reject_reason = Some("UnsupportedValue".to_string());
        }
    }

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };
    if !super::any_parent_known(store, &parent_refs) {
        super::remove_route(store, &store.grpc_routes, RouteKind::Grpc, &key);
        return Ok(resolved_reason);
    }

    let state = GRPCRouteState {
        namespace: namespace.to_string(),
        hostnames: route.spec.hostnames.clone(),
        parent_refs,
        rules,
        generation,
        creation_timestamp: route.metadata.creation_timestamp.clone(),
    };

    super::store_route(store, &store.grpc_routes, RouteKind::Grpc, key, state);

    Ok(resolved_reason)
}

/// Main reconcile function for GRPCRoute resources.
pub async fn reconcile_grpc_route(
    route: Arc<GRPCRoute>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let name = route.metadata.name.as_deref().unwrap_or_default();
    let namespace = route.metadata.namespace.as_deref().unwrap_or_default();

    // Skip reconciliation for objects being deleted
    if route.metadata.deletion_timestamp.is_some() {
        log::info!(
            "GRPCRoute {}/{} is being deleted, cleaning up",
            namespace,
            name
        );
        let key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        super::remove_route(&ctx.store, &ctx.store.grpc_routes, RouteKind::Grpc, &key);
        return Ok(Action::await_change());
    }

    // Snapshot startup parent-sync state BEFORE looking up parents so a concurrent
    // Stage 2 completion cannot flip parents_synced to true mid-reconcile and
    // make a stale empty/partial parent list clear a newly loaded parent's status.
    let parents_synced = ctx.store.parents_synced();
    let resolved_reason = reconcile_grpc_route_inner(&route, &ctx.store)?;
    let generation = route.metadata.generation.unwrap_or(0).max(1);

    let route_key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    let desired_parents = if let Some(stored) = ctx.store.grpc_routes.get(&route_key) {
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
                } else if reject_reason == "UnsupportedValue" {
                    ROUTE_TOO_LARGE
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
                        "InvalidKind" => {
                            "Backend ref or extensionRef filter has unsupported group or kind"
                        }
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
            "GRPCRoute {}/{}: gen={}, parents={}/{} accepted, rules={}",
            namespace,
            name,
            generation,
            accepted_count,
            stored.parent_refs.len(),
            stored.rules.len()
        );
        desired
    } else {
        Vec::new()
    };

    #[cfg(test)]
    super::run_before_route_status_patch_hook();
    let api: Api<GRPCRoute> = Api::namespaced(ctx.client.clone(), namespace);
    let status_write = match status::patch_route_parent_status(
        &api,
        "GRPCRoute",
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
                "failed to write GRPCRoute status for {}/{}: {}; retrying",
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
        GRPCBackendRef, GRPCMethodMatch, GRPCRouteMatch as GRPCRouteMatchInput,
        GRPCRouteRule as GRPCRouteRuleInput, GRPCRouteSpec, ParentReference,
    };
    use crate::store::{
        AllowedRoutesState, ConfigStore, GatewayState, ListenerState, ReferenceGrantFrom,
        ReferenceGrantState, ReferenceGrantTo,
    };
    use crate::store::{Event, ParentKind, RouteKind};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn make_store() -> Arc<ConfigStore> {
        Arc::new(ConfigStore::new())
    }

    fn make_listener(name: &str, protocol: &str, accepted: bool) -> ListenerState {
        ListenerState {
            name: name.to_string(),
            port: 80,
            protocol: protocol.to_string(),
            hostname: None,
            accepted,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "Same".to_string(),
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
            allowed_listener_selector: None,

            ..Default::default()
        }
    }

    fn make_grpc_route(
        name: &str,
        namespace: &str,
        parent_refs: Vec<ParentReference>,
        rules: Vec<GRPCRouteRuleInput>,
        hostnames: Vec<String>,
    ) -> GRPCRoute {
        GRPCRoute {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames,
                parent_refs,
                rules,
            },
            status: None,
        }
    }

    // --- convert_grpc_matches tests ---

    #[test]
    fn test_service_and_method_exact_match() {
        let matches = vec![GRPCRouteMatchInput {
            method: Some(GRPCMethodMatch {
                match_type: Some("Exact".to_string()),
                service: Some("mypackage.MyService".to_string()),
                method: Some("DoThing".to_string()),
            }),
            ..Default::default()
        }];
        let result = convert_grpc_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, Some("mypackage.MyService".to_string()));
        assert_eq!(result[0].method, Some("DoThing".to_string()));
        assert_eq!(result[0].match_type, "Exact");
    }

    #[test]
    fn test_service_only_no_method_matches_all_methods() {
        let matches = vec![GRPCRouteMatchInput {
            method: Some(GRPCMethodMatch {
                match_type: None,
                service: Some("mypackage.MyService".to_string()),
                method: None,
            }),
            ..Default::default()
        }];
        let result = convert_grpc_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, Some("mypackage.MyService".to_string()));
        assert_eq!(result[0].method, None);
        assert_eq!(result[0].match_type, "Exact");
    }

    #[test]
    fn test_empty_service_and_method_matches_all_grpc_traffic() {
        let matches = vec![GRPCRouteMatchInput {
            method: Some(GRPCMethodMatch {
                match_type: None,
                service: Some("".to_string()),
                method: Some("".to_string()),
            }),
            ..Default::default()
        }];
        let result = convert_grpc_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, None);
        assert_eq!(result[0].method, None);
        assert_eq!(result[0].match_type, "Exact");
    }

    #[test]
    fn test_no_method_field_at_all_matches_all() {
        let matches = vec![GRPCRouteMatchInput {
            method: None,
            ..Default::default()
        }];
        let result = convert_grpc_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, None);
        assert_eq!(result[0].method, None);
        assert_eq!(result[0].match_type, "Exact");
    }

    // --- bind_grpc_to_parents tests ---

    #[test]
    fn a_route_with_no_parent_of_ours_is_not_stored_and_publishes_nothing() {
        let store = ConfigStore::new();
        let mut events = store.events.subscribe();
        store.take_dirty();
        let route = make_grpc_route(
            "orphan",
            "default",
            vec![ParentReference {
                name: "someone-elses".to_string(),
                ..Default::default()
            }],
            vec![],
            vec![],
        );
        reconcile_grpc_route_inner(&route, &store).unwrap();
        assert!(store.grpc_routes.is_empty(), "not ours to program");
        assert!(!store.take_dirty(), "and not worth a compile");
        assert!(events.try_recv().is_err());

        // The Gateway appears (its own event re-runs the route): now it is stored
        // and its parents are told.
        store.gateways.insert(
            NamespacedName {
                namespace: "default".into(),
                name: "someone-elses".into(),
            },
            make_gateway(
                "someone-elses",
                "default",
                vec![make_listener("http", "HTTP", true)],
            ),
        );
        reconcile_grpc_route_inner(&route, &store).unwrap();
        assert_eq!(store.grpc_routes.len(), 1);
        assert!(store.take_dirty());
        match events.try_recv().unwrap().1 {
            Event::Route {
                kind: RouteKind::Grpc,
                key,
                parents,
                ..
            } => {
                assert_eq!(key.name, "orphan");
                assert_eq!(
                    parents,
                    vec![(
                        ParentKind::Gateway,
                        NamespacedName {
                            namespace: "default".into(),
                            name: "someone-elses".into()
                        }
                    )]
                );
            }
            other => panic!("unexpected event {other:?}"),
        }

        // Reconciling the same route again changes nothing: no compile, no event,
        // so the Gateway it would trigger cannot trigger it back for ever.
        reconcile_grpc_route_inner(&route, &store).unwrap();
        assert!(!store.take_dirty());
        assert!(events.try_recv().is_err());

        // Deleting the Gateway (its event re-runs the route) drops the route and
        // names the parent that lost it.
        store.gateways.clear();
        reconcile_grpc_route_inner(&route, &store).unwrap();
        assert!(store.grpc_routes.is_empty());
        assert!(
            matches!(events.try_recv().unwrap().1, Event::Route { parents, .. } if parents.len() == 1)
        );
    }

    #[test]
    fn test_parent_ref_binds_to_http_listener() {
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
                vec![make_listener("http", "HTTP", true)],
            ),
        );

        let route = make_grpc_route(
            "grpc-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec![],
            vec![],
        );

        let parents = bind_grpc_to_parents(&route, "default", &store);
        assert_eq!(parents.len(), 1);
        assert!(parents[0].accepted);
    }

    #[test]
    fn test_parent_ref_binds_to_https_listener() {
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
                vec![make_listener("https", "HTTPS", true)],
            ),
        );

        let route = make_grpc_route(
            "grpc-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec![],
            vec![],
        );

        let parents = bind_grpc_to_parents(&route, "default", &store);
        assert_eq!(parents.len(), 1);
        assert!(parents[0].accepted);
    }

    #[test]
    fn test_parent_ref_not_accepted_for_tcp_listener() {
        let store = ConfigStore::new();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway("my-gw", "default", vec![make_listener("tcp", "TCP", true)]),
        );

        let route = make_grpc_route(
            "grpc-route",
            "default",
            vec![ParentReference {
                name: "my-gw".to_string(),
                ..Default::default()
            }],
            vec![],
            vec![],
        );

        let parents = bind_grpc_to_parents(&route, "default", &store);
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].accepted);
    }

    // --- resolve_grpc_backend_refs tests ---

    fn add_service(store: &ConfigStore, namespace: &str, name: &str) {
        let service = serde_json::from_value(serde_json::json!({
            "metadata": {"namespace": namespace, "name": name, "uid": "svc-uid"},
            "spec": {"ports": [{"port": 8080}]}
        }))
        .unwrap();
        crate::reconcilers::service::reconcile_service_inner(&service, store).unwrap();
    }

    #[test]
    fn test_backend_refs_resolve_same_namespace() {
        let store = ConfigStore::new();
        add_service(&store, "default", "backend-svc");
        let rule = GRPCRouteRuleInput {
            matches: vec![],
            filters: vec![],
            backend_refs: vec![GRPCBackendRef {
                name: "backend-svc".to_string(),
                port: Some(8080),
                weight: Some(1),
                ..Default::default()
            }],
        };

        let (refs, resolved, reason) = resolve_grpc_backend_refs(&rule, "default", &store);
        assert!(resolved);
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].namespace, "default");
        assert_eq!(refs[0].name, "backend-svc");
        assert_eq!(refs[0].port, 8080);
    }

    #[test]
    fn a_backend_service_that_does_not_exist_is_not_found() {
        use crate::reconcilers::{endpointslice, service};
        let store = ConfigStore::new();
        // Without an owner, the slice outlives the Service.
        let slice = serde_json::from_value(serde_json::json!({
            "metadata": {
                "namespace": "default", "name": "backend-svc-1",
                "labels": {"kubernetes.io/service-name": "backend-svc"}
            },
            "addressType": "IPv4",
            "ports": [{"port": 8080}],
            "endpoints": [{"addresses": ["10.0.0.1"], "conditions": {"ready": true}}]
        }))
        .unwrap();
        endpointslice::reconcile_endpointslice_inner(&slice, &store).unwrap();

        let backend = |name: &str| GRPCBackendRef {
            name: name.to_string(),
            port: Some(8080),
            ..Default::default()
        };
        let resolve = |backend_refs| {
            let rule = GRPCRouteRuleInput {
                matches: vec![],
                filters: vec![],
                backend_refs,
            };
            let (refs, resolved, reason) = resolve_grpc_backend_refs(&rule, "default", &store);
            (refs.len(), resolved, reason)
        };
        let not_found = (1, false, "BackendNotFound");
        let found = (1, true, "ResolvedRefs");
        assert_eq!(resolve(vec![backend("backend-svc")]), not_found);
        add_service(&store, "default", "backend-svc");
        assert_eq!(resolve(vec![backend("backend-svc")]), found);
        // One missing Service is enough, and the first problem is reported.
        assert_eq!(
            resolve(vec![backend("backend-svc"), backend("other")]),
            (2, false, "BackendNotFound")
        );
        let wrong_kind = GRPCBackendRef {
            kind: Some("ConfigMap".into()),
            ..backend("x")
        };
        assert_eq!(
            resolve(vec![wrong_kind, backend("other")]),
            (2, false, "InvalidKind")
        );
        service::forget(&store, "default", "backend-svc");
        assert_eq!(resolve(vec![backend("backend-svc")]), not_found);
        add_service(&store, "default", "backend-svc");
        assert_eq!(resolve(vec![backend("backend-svc")]), found);
    }

    #[test]
    fn test_cross_namespace_without_grant_fails() {
        let store = ConfigStore::new();
        let rule = GRPCRouteRuleInput {
            matches: vec![],
            filters: vec![],
            backend_refs: vec![GRPCBackendRef {
                name: "backend-svc".to_string(),
                namespace: Some("other-ns".to_string()),
                port: Some(8080),
                weight: Some(1),
                ..Default::default()
            }],
        };

        let (refs, resolved, reason) = resolve_grpc_backend_refs(&rule, "default", &store);
        assert!(!resolved);
        assert_eq!(reason, "RefNotPermitted");
        assert_eq!(refs.len(), 1);
        assert!(refs[0].namespace.is_empty());
        assert!(refs[0].name.is_empty());
        assert_eq!(refs[0].port, 0);
        assert_eq!(refs[0].weight, 1);
        assert!(refs[0].filters.is_empty());
    }

    #[test]
    fn test_backend_refs_invalid_kind_preserves_weight_with_invalid_target() {
        let store = ConfigStore::new();
        let rule = GRPCRouteRuleInput {
            matches: vec![],
            filters: vec![],
            backend_refs: vec![
                GRPCBackendRef {
                    name: "valid-svc".to_string(),
                    port: Some(8080),
                    weight: Some(1),
                    ..Default::default()
                },
                GRPCBackendRef {
                    group: Some("example.com".to_string()),
                    name: "invalid-group-svc".to_string(),
                    port: Some(8080),
                    weight: Some(1),
                    ..Default::default()
                },
            ],
        };

        let (refs, resolved, reason) = resolve_grpc_backend_refs(&rule, "default", &store);
        assert!(!resolved);
        assert_eq!(reason, "InvalidKind");
        assert_eq!(refs.len(), 2);
        assert_eq!(refs.iter().map(|r| r.weight).sum::<u32>(), 2);
        assert_eq!(refs[0].namespace, "default");
        assert_eq!(refs[0].name, "valid-svc");
        assert_eq!(refs[0].port, 8080);
        assert_eq!(refs[0].weight, 1);
        assert!(refs[1].namespace.is_empty());
        assert!(refs[1].name.is_empty());
        assert_eq!(refs[1].port, 0);
        assert_eq!(refs[1].weight, 1);
    }

    #[test]
    fn test_backend_refs_missing_grant_preserves_weight_with_invalid_target() {
        let store = ConfigStore::new();
        add_service(&store, "default", "same-ns-svc");
        let rule = GRPCRouteRuleInput {
            matches: vec![],
            filters: vec![],
            backend_refs: vec![
                GRPCBackendRef {
                    name: "same-ns-svc".to_string(),
                    port: Some(8080),
                    weight: Some(1),
                    ..Default::default()
                },
                GRPCBackendRef {
                    name: "other-ns-svc".to_string(),
                    namespace: Some("other-ns".to_string()),
                    port: Some(8080),
                    weight: Some(1),
                    ..Default::default()
                },
            ],
        };

        let (refs, resolved, reason) = resolve_grpc_backend_refs(&rule, "default", &store);
        assert!(!resolved);
        assert_eq!(reason, "RefNotPermitted");
        assert_eq!(refs.len(), 2);
        assert_eq!(refs.iter().map(|r| r.weight).sum::<u32>(), 2);
        assert_eq!(refs[0].namespace, "default");
        assert_eq!(refs[0].name, "same-ns-svc");
        assert_eq!(refs[0].port, 8080);
        assert_eq!(refs[0].weight, 1);
        assert!(refs[1].namespace.is_empty());
        assert!(refs[1].name.is_empty());
        assert_eq!(refs[1].port, 0);
        assert_eq!(refs[1].weight, 1);
    }

    #[test]
    fn test_cross_namespace_with_grant_succeeds() {
        let store = ConfigStore::new();
        add_service(&store, "other-ns", "backend-svc");
        let grant_key = NamespacedName {
            namespace: "other-ns".to_string(),
            name: "allow-grpc".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "other-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "GRPCRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );

        let rule = GRPCRouteRuleInput {
            matches: vec![],
            filters: vec![],
            backend_refs: vec![GRPCBackendRef {
                name: "backend-svc".to_string(),
                namespace: Some("other-ns".to_string()),
                port: Some(8080),
                weight: Some(1),
                ..Default::default()
            }],
        };

        let (refs, resolved, reason) = resolve_grpc_backend_refs(&rule, "default", &store);
        assert!(resolved);
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].namespace, "other-ns");
    }

    // --- Full reconcile_inner tests (pure store logic, no kube Client needed) ---

    #[test]
    fn test_reconcile_grpc_route_stores_state() {
        let store = make_store();
        add_service(&store, "default", "backend");
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", true)],
            ),
        );

        let route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(3),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec!["grpc.example.com".to_string()],
                parent_refs: vec![ParentReference {
                    name: "my-gw".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRuleInput {
                    matches: vec![GRPCRouteMatchInput {
                        method: Some(GRPCMethodMatch {
                            match_type: Some("Exact".to_string()),
                            service: Some("pkg.Svc".to_string()),
                            method: Some("Do".to_string()),
                        }),
                        ..Default::default()
                    }],
                    filters: vec![],
                    backend_refs: vec![GRPCBackendRef {
                        name: "backend".to_string(),
                        port: Some(9090),
                        weight: Some(1),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };

        let result = reconcile_grpc_route_inner(&route, &store);
        assert!(result.is_ok());

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route".to_string(),
        };
        let entry = store.grpc_routes.get(&key).expect("route should be stored");
        assert_eq!(entry.generation, 3);
        assert_eq!(entry.hostnames, vec!["grpc.example.com".to_string()]);
        assert_eq!(entry.parent_refs.len(), 1);
        assert!(entry.parent_refs[0].accepted);
        assert!(entry.parent_refs[0].resolved_refs);
        assert_eq!(entry.rules.len(), 1);
        assert_eq!(entry.rules[0].matches.len(), 1);
        assert_eq!(
            entry.rules[0].matches[0].service,
            Some("pkg.Svc".to_string())
        );
        assert_eq!(entry.rules[0].matches[0].method, Some("Do".to_string()));
        assert_eq!(entry.rules[0].backend_refs.len(), 1);
        assert_eq!(entry.rules[0].backend_refs[0].name, "backend");
        assert_eq!(entry.rules[0].backend_refs[0].port, 9090);
    }

    #[test]
    fn test_reconcile_grpc_route_cross_ns_no_grant_unresolved() {
        let store = make_store();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", true)],
            ),
        );

        let route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "my-gw".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRuleInput {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![GRPCBackendRef {
                        name: "backend".to_string(),
                        namespace: Some("other-ns".to_string()),
                        port: Some(8080),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };

        let result = reconcile_grpc_route_inner(&route, &store);
        assert!(result.is_ok());

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route".to_string(),
        };
        let entry = store.grpc_routes.get(&key).expect("route should be stored");
        // ResolvedRefs should be false because cross-namespace ref without grant
        assert!(!entry.parent_refs[0].resolved_refs);
    }

    // --- Header parsing tests ---

    #[test]
    fn test_convert_grpc_matches_parses_headers() {
        use crate::gateway_types::GRPCHeaderMatch;

        let matches = vec![GRPCRouteMatchInput {
            method: Some(GRPCMethodMatch {
                match_type: Some("Exact".to_string()),
                service: Some("pkg.Svc".to_string()),
                method: Some("Call".to_string()),
            }),
            headers: vec![
                GRPCHeaderMatch {
                    match_type: Some("Exact".to_string()),
                    name: "version".to_string(),
                    value: "one".to_string(),
                },
                GRPCHeaderMatch {
                    match_type: None, // defaults to Exact
                    name: "color".to_string(),
                    value: "blue".to_string(),
                },
            ],
        }];
        let result = convert_grpc_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].headers.len(), 2);
        assert_eq!(
            result[0].headers[0],
            (
                "version".to_string(),
                "one".to_string(),
                "Exact".to_string()
            )
        );
        assert_eq!(
            result[0].headers[1],
            ("color".to_string(), "blue".to_string(), "Exact".to_string())
        );
    }

    #[test]
    fn test_convert_grpc_matches_empty_headers() {
        let matches = vec![GRPCRouteMatchInput {
            method: Some(GRPCMethodMatch {
                match_type: Some("Exact".to_string()),
                service: Some("pkg.Svc".to_string()),
                method: None,
            }),
            ..Default::default()
        }];
        let result = convert_grpc_matches(&matches);
        assert_eq!(result.len(), 1);
        assert!(result[0].headers.is_empty());
    }

    #[test]
    fn test_reconcile_grpc_route_stores_headers() {
        use crate::gateway_types::GRPCHeaderMatch;

        let store = make_store();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", true)],
            ),
        );

        let route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-hdr-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "my-gw".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRuleInput {
                    matches: vec![GRPCRouteMatchInput {
                        method: Some(GRPCMethodMatch {
                            match_type: Some("Exact".to_string()),
                            service: Some("pkg.Svc".to_string()),
                            method: Some("Do".to_string()),
                        }),
                        headers: vec![GRPCHeaderMatch {
                            match_type: Some("Exact".to_string()),
                            name: "x-version".to_string(),
                            value: "v1".to_string(),
                        }],
                    }],
                    filters: vec![],
                    backend_refs: vec![GRPCBackendRef {
                        name: "backend".to_string(),
                        port: Some(9090),
                        weight: Some(1),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };

        let result = reconcile_grpc_route_inner(&route, &store);
        assert!(result.is_ok());

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-hdr-route".to_string(),
        };
        let entry = store.grpc_routes.get(&key).expect("route should be stored");
        assert_eq!(entry.rules[0].matches[0].headers.len(), 1);
        assert_eq!(
            entry.rules[0].matches[0].headers[0],
            (
                "x-version".to_string(),
                "v1".to_string(),
                "Exact".to_string()
            )
        );
    }

    #[test]
    fn test_reconcile_grpc_route_stores_rule_and_backend_header_filters() {
        use crate::gateway_types::{GRPCRouteFilterCRD, HTTPHeaderCRD, HTTPHeaderFilterCRD};

        let store = make_store();
        add_service(&store, "default", "backend");
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", true)],
            ),
        );

        let route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-filters-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "my-gw".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRuleInput {
                    matches: vec![],
                    filters: vec![
                        GRPCRouteFilterCRD {
                            filter_type: "RequestHeaderModifier".to_string(),
                            request_header_modifier: Some(HTTPHeaderFilterCRD {
                                set: vec![HTTPHeaderCRD {
                                    name: "X-Header-Set".to_string(),
                                    value: "set-val".to_string(),
                                }],
                                add: vec![HTTPHeaderCRD {
                                    name: "X-Header-Add".to_string(),
                                    value: "add-val".to_string(),
                                }],
                                remove: vec!["X-Header-Remove".to_string()],
                            }),
                            ..Default::default()
                        },
                        GRPCRouteFilterCRD {
                            filter_type: "ResponseHeaderModifier".to_string(),
                            response_header_modifier: Some(HTTPHeaderFilterCRD {
                                set: vec![HTTPHeaderCRD {
                                    name: "X-Resp-Set".to_string(),
                                    value: "resp-val".to_string(),
                                }],
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                    ],
                    backend_refs: vec![GRPCBackendRef {
                        name: "backend".to_string(),
                        port: Some(8080),
                        weight: Some(1),
                        filters: vec![
                            GRPCRouteFilterCRD {
                                filter_type: "RequestHeaderModifier".to_string(),
                                request_header_modifier: Some(HTTPHeaderFilterCRD {
                                    add: vec![HTTPHeaderCRD {
                                        name: "X-Backend".to_string(),
                                        value: "v1".to_string(),
                                    }],
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                            GRPCRouteFilterCRD {
                                filter_type: "ResponseHeaderModifier".to_string(),
                                response_header_modifier: Some(HTTPHeaderFilterCRD {
                                    set: vec![HTTPHeaderCRD {
                                        name: "X-Backend-Resp".to_string(),
                                        value: "r1".to_string(),
                                    }],
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };

        let reason = reconcile_grpc_route_inner(&route, &store).expect("reconcile should succeed");
        assert_eq!(reason, "ResolvedRefs");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-filters-route".to_string(),
        };
        let entry = store.grpc_routes.get(&key).expect("route should be stored");
        assert!(entry.parent_refs[0].resolved_refs);
        assert_eq!(entry.rules[0].filters.len(), 2);
        assert_eq!(
            entry.rules[0].filters[0],
            HTTPFilterState::RequestHeaderModifier {
                add: vec![("X-Header-Add".to_string(), "add-val".to_string())],
                set: vec![("X-Header-Set".to_string(), "set-val".to_string())],
                remove: vec!["X-Header-Remove".to_string()],
            }
        );
        assert_eq!(
            entry.rules[0].filters[1],
            HTTPFilterState::ResponseHeaderModifier {
                add: vec![],
                set: vec![("X-Resp-Set".to_string(), "resp-val".to_string())],
                remove: vec![],
            }
        );
        assert_eq!(entry.rules[0].backend_refs[0].filters.len(), 2);
        assert_eq!(
            entry.rules[0].backend_refs[0].filters[0],
            HTTPFilterState::RequestHeaderModifier {
                add: vec![("X-Backend".to_string(), "v1".to_string())],
                set: vec![],
                remove: vec![],
            }
        );
        assert_eq!(
            entry.rules[0].backend_refs[0].filters[1],
            HTTPFilterState::ResponseHeaderModifier {
                add: vec![],
                set: vec![("X-Backend-Resp".to_string(), "r1".to_string())],
                remove: vec![],
            }
        );
    }

    #[test]
    fn test_reconcile_grpc_route_preserves_unresolved_extension_ref() {
        use crate::gateway_types::{
            GRPCRouteFilterCRD, HTTPHeaderCRD, HTTPHeaderFilterCRD, LocalObjectReference,
        };

        let store = make_store();
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            make_gateway(
                "my-gw",
                "default",
                vec![make_listener("http", "HTTP", true)],
            ),
        );

        let ext_filter = GRPCRouteFilterCRD {
            filter_type: "ExtensionRef".to_string(),
            extension_ref: Some(LocalObjectReference {
                group: "example.com".to_string(),
                kind: "CustomFilter".to_string(),
                name: "my-filter".to_string(),
            }),
            ..Default::default()
        };

        let route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-ext-ref-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "my-gw".to_string(),
                    ..Default::default()
                }],
                rules: vec![
                    // Rule 0: rule-level ExtensionRef alongside a RequestHeaderModifier
                    GRPCRouteRuleInput {
                        matches: vec![],
                        filters: vec![
                            GRPCRouteFilterCRD {
                                filter_type: "RequestHeaderModifier".to_string(),
                                request_header_modifier: Some(HTTPHeaderFilterCRD {
                                    set: vec![HTTPHeaderCRD {
                                        name: "X-Rule-Broken".to_string(),
                                        value: "1".to_string(),
                                    }],
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                            ext_filter.clone(),
                        ],
                        backend_refs: vec![GRPCBackendRef {
                            name: "backend-v1".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        }],
                    },
                    // Rule 1: healthy rule filters, plus backend 0 with ExtensionRef and backend 1 clean
                    GRPCRouteRuleInput {
                        matches: vec![],
                        filters: vec![GRPCRouteFilterCRD {
                            filter_type: "RequestHeaderModifier".to_string(),
                            request_header_modifier: Some(HTTPHeaderFilterCRD {
                                set: vec![HTTPHeaderCRD {
                                    name: "X-Rule-Ok".to_string(),
                                    value: "1".to_string(),
                                }],
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        backend_refs: vec![
                            GRPCBackendRef {
                                name: "backend-ext".to_string(),
                                port: Some(8080),
                                weight: Some(1),
                                filters: vec![ext_filter],
                                ..Default::default()
                            },
                            GRPCBackendRef {
                                name: "backend-ok".to_string(),
                                port: Some(8080),
                                weight: Some(1),
                                ..Default::default()
                            },
                        ],
                    },
                ],
            },
            status: None,
        };

        let reason = reconcile_grpc_route_inner(&route, &store).expect("reconcile should succeed");
        assert_eq!(reason, "InvalidKind");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-ext-ref-route".to_string(),
        };
        let entry = store.grpc_routes.get(&key).expect("route should be stored");
        assert!(!entry.parent_refs[0].resolved_refs);

        assert!(
            entry.rules[0]
                .filters
                .contains(&HTTPFilterState::UnresolvedExtensionRef)
        );
        assert_eq!(entry.rules[1].filters.len(), 1);
        assert!(matches!(
            entry.rules[1].filters[0],
            HTTPFilterState::RequestHeaderModifier { .. }
        ));
        assert_eq!(
            entry.rules[1].backend_refs[0].filters,
            vec![HTTPFilterState::UnresolvedExtensionRef]
        );
        assert!(entry.rules[1].backend_refs[1].filters.is_empty());
    }

    fn key(namespace: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    /// Gateway `infra/gw` and its accepted ListenerSet `apps/ls`, with one
    /// listener each: `gw.test` on port 80 and `ls.test` on 8080.
    fn listener_set_store() -> Arc<ConfigStore> {
        let store = make_store();
        let mut own = make_listener("http", "HTTP", true);
        own.hostname = Some("gw.test".into());
        own.allowed_routes.namespaces_from = "All".into();
        store
            .gateways
            .insert(key("infra", "gw"), make_gateway("gw", "infra", vec![own]));
        let mut listener = make_listener("http", "HTTP", true);
        listener.hostname = Some("ls.test".into());
        listener.port = 8080;
        store.listener_sets.insert(
            key("apps", "ls"),
            crate::store::ListenerSetState {
                name: "ls".into(),
                namespace: "apps".into(),
                parent_gateway: key("infra", "gw"),
                listeners: vec![listener],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        store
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
        let route = make_grpc_route(
            "route",
            namespace,
            vec![parent],
            vec![],
            vec![hostname.into()],
        );
        let parents = bind_grpc_to_parents(&route, namespace, store);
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
    fn grpc_route_binds_to_the_relevant_listeners_of_a_listener_set() {
        let store = listener_set_store();
        for (section, port, hostname, expected) in [
            (None, None, "ls.test", None),
            (Some("http"), None, "ls.test", None),
            (None, Some(8080), "ls.test", None),
            (Some("http"), Some(8080), "ls.test", None),
            (Some("absent"), None, "ls.test", Some("NoMatchingParent")),
            // The port and the hostname of the Gateway's own listener.
            (None, Some(80), "ls.test", Some("NoMatchingParent")),
            (None, None, "gw.test", Some("NoMatchingListenerHostname")),
        ] {
            assert_eq!(
                listener_set_rejection(&store, listener_set_ref(section, port), "apps", hostname)
                    .as_deref(),
                expected,
                "{section:?} {port:?} {hostname}"
            );
        }
        store
            .listener_sets
            .get_mut(&key("apps", "ls"))
            .unwrap()
            .listeners[0]
            .protocol = "TLS".into();
        assert_eq!(
            listener_set_rejection(&store, listener_set_ref(None, None), "apps", "ls.test")
                .as_deref(),
            Some("NotAllowedByListeners")
        );
    }

    /// `Same` is the ListenerSet's namespace, not its Gateway's.
    #[test]
    fn listener_set_allowed_routes_are_relative_to_the_listener_set() {
        let store = listener_set_store();
        let bind = |from: &str, namespace: &str| {
            let mut set = store.listener_sets.get_mut(&key("apps", "ls")).unwrap();
            let allowed = &mut set.listeners[0].allowed_routes;
            allowed.namespaces_from = from.into();
            allowed.namespace_selector = (from == "Selector").then(|| {
                serde_json::from_value(serde_json::json!({ "matchLabels": { "grpc": "yes" } }))
                    .unwrap()
            });
            drop(set);
            listener_set_rejection(&store, listener_set_ref(None, None), namespace, "ls.test")
        };
        let not_allowed = Some("NotAllowedByListeners".to_string());
        assert_eq!(bind("Same", "apps"), None);
        assert_eq!(bind("Same", "infra"), not_allowed);
        assert_eq!(bind("All", "infra"), None);
        assert_eq!(bind("None", "apps"), not_allowed);
        assert_eq!(bind("Selector", "other"), not_allowed);
        store.namespace_labels.insert(
            "other".into(),
            [("grpc".to_string(), "yes".to_string())].into(),
        );
        assert_eq!(bind("Selector", "other"), None);
    }

    #[test]
    fn grpc_route_does_not_bind_to_an_unusable_listener_set() {
        let store = listener_set_store();
        for (reason, expected) in [
            (None, "NotAllowed"),
            (Some("ListenersNotValid"), "ListenersNotValid"),
        ] {
            let mut set = store.listener_sets.get_mut(&key("apps", "ls")).unwrap();
            set.accepted = false;
            set.not_accepted_reason = reason.map(Into::into);
            drop(set);
            assert_eq!(
                listener_set_rejection(&store, listener_set_ref(None, None), "apps", "ls.test")
                    .as_deref(),
                Some(expected)
            );
        }

        store.listener_sets.clear();
        let route = make_grpc_route(
            "route",
            "apps",
            vec![listener_set_ref(None, None)],
            vec![],
            vec![],
        );
        reconcile_grpc_route_inner(&route, &store).unwrap();
        assert!(store.grpc_routes.is_empty(), "no known parent");
    }

    /// Each parent has its own status entry. A `parentRef` to a Gateway does
    /// not reach the listeners of its ListenerSets.
    #[tokio::test]
    async fn grpc_route_status_has_an_entry_per_gateway_and_listener_set() {
        use std::sync::Mutex;

        let store = listener_set_store();
        add_service(&store, "infra", "backend");
        let object = Arc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GRPCRoute",
            "metadata": { "name": "route", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": {
                "parentRefs": [
                    { "name": "gw", "namespace": "infra", "sectionName": "ls-only" },
                    { "kind": "ListenerSet", "name": "ls" },
                    { "kind": "ListenerSet", "name": "ls", "sectionName": "absent" },
                ],
                "hostnames": ["ls.test"],
                "rules": [{ "backendRefs": [{ "name": "backend", "namespace": "infra", "port": 80 }] }],
            },
        })));
        let patches = Arc::new(Mutex::new(Vec::new()));
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&store),
            client: crate::test_support::recording_status_patch_client(
                Arc::clone(&object),
                Arc::clone(&patches),
            ),
        });
        let reconcile = async || {
            let route: GRPCRoute = serde_json::from_value(object.lock().unwrap().clone()).unwrap();
            reconcile_grpc_route(Arc::new(route), Arc::clone(&ctx))
                .await
                .unwrap();
            let patches = patches.lock().unwrap();
            let parents = patches.last().unwrap()["status"]["parents"]
                .as_array()
                .unwrap();
            parents
                .iter()
                .map(|p| {
                    let reason = |i: usize| p["conditions"][i]["reason"].as_str().unwrap();
                    let kind = p["parentRef"]["kind"].as_str().unwrap_or("Gateway");
                    [kind, reason(0), reason(1)].map(String::from)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            reconcile().await,
            [
                ["Gateway", "NotAllowedByListeners", "RefNotPermitted"],
                ["ListenerSet", "Accepted", "RefNotPermitted"],
                ["ListenerSet", "NoMatchingParent", "RefNotPermitted"],
            ]
        );
        store.reference_grants.insert(
            key("infra", "grant"),
            ReferenceGrantState {
                namespace: "infra".into(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "GRPCRoute".into(),
                    namespace: "apps".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("backend".into()),
                }],
            },
        );
        assert_eq!(
            reconcile().await[1],
            ["ListenerSet", "Accepted", "ResolvedRefs"]
        );
    }

    #[tokio::test]
    async fn grpc_route_parent_swap_cleanup_no_write_and_cold_cache() {
        use std::sync::Mutex;

        let store = make_store();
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
            make_gateway("gw-a", "apps", vec![make_listener("http", "HTTP", true)]),
        );

        let route_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GRPCRoute",
            "metadata": { "name": "grpc-swap", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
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

        let r1: GRPCRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_grpc_route(Arc::new(r1), ctx.clone())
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
            make_gateway("gw-b", "apps", vec![make_listener("http", "HTTP", true)]),
        );
        let r2: GRPCRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_grpc_route(Arc::new(r2), ctx.clone())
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
        let r3: GRPCRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_grpc_route(Arc::new(r3), ctx).await.unwrap();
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
        let never_none: GRPCRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GRPCRoute",
            "metadata": { "name": "grpc-never", "namespace": "apps", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "foreign-gw" }], "rules": [] }
        }))
        .unwrap();
        reconcile_grpc_route(Arc::new(never_none), forbid_ctx.clone())
            .await
            .unwrap();
        let never_foreign: GRPCRoute =
            serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_grpc_route(Arc::new(never_foreign), forbid_ctx)
            .await
            .unwrap();

        let cold_store = make_store();
        cold_store.enable_parent_sync_gate();
        let cold_obj = Arc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GRPCRoute",
            "metadata": { "name": "grpc-cold", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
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
        let r_cold = Arc::new(
            serde_json::from_value::<GRPCRoute>(cold_obj.lock().unwrap().clone()).unwrap(),
        );
        reconcile_grpc_route(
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
        reconcile_grpc_route(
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
    async fn grpc_route_mid_reconcile_parents_synced_race_preserves_live_parent() {
        use std::sync::Mutex;

        let store = make_store();
        store.enable_parent_sync_gate();
        let gw_a_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-a".into(),
        };
        let route_key = NamespacedName {
            namespace: "apps".into(),
            name: "grpc-race".into(),
        };
        let route_obj = Arc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GRPCRoute",
            "metadata": { "name": "grpc-race", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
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
        let r_race: GRPCRoute = serde_json::from_value(route_obj.lock().unwrap().clone()).unwrap();

        let hook_store = Arc::clone(&store);
        let hook_gw_key = gw_a_key.clone();
        let guard = crate::reconcilers::BeforeRouteStatusPatchGuard::install(move || {
            hook_store.gateways.insert(
                hook_gw_key.clone(),
                make_gateway("gw-a", "apps", vec![make_listener("http", "HTTP", true)]),
            );
            hook_store.mark_parents_synced();
        });

        reconcile_grpc_route(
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
        reconcile_grpc_route(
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
        let stored = store.grpc_routes.get(&route_key).unwrap();
        assert!(stored.parent_refs[0].accepted);
        assert_eq!(patches.lock().unwrap().len(), 1);
        assert_eq!(
            patches.lock().unwrap()[0]["status"]["parents"][0]["parentRef"]["name"],
            "gw-a"
        );
    }
}
