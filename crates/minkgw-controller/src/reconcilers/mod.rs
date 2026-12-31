use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
pub mod backend_tls_policy;
pub mod configmap;
pub mod endpointslice;
pub mod external_auth;
pub mod gateway;
pub mod gateway_class;
pub mod grpc_route;
pub mod http_route;
pub mod l4_route;
pub(crate) mod listener_certs;
pub mod listener_set;
pub mod namespace;
pub mod policy_common;
pub mod provisioner;
pub mod reference_grant;
pub mod secret;
pub mod service;
pub mod tls_route;

use crate::store::{ConfigStore, NamespacedName, ReferenceGrantState};
use dashmap::DashMap;
use std::sync::Arc;

/// The default of [`controller_name`].
pub const CONTROLLER_NAME: &str = "github.com/minkgw/minkgw";

/// The `controllerName` of the GatewayClasses that this controller serves, and
/// of its entries in the status of routes and policies. Read once from the
/// `CONTROLLER_NAME` variable. Two controllers in one cluster need two names.
pub fn controller_name() -> &'static str {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        let name = std::env::var("CONTROLLER_NAME").unwrap_or_default();
        match name.trim() {
            "" => CONTROLLER_NAME.into(),
            name => name.into(),
        }
    })
}
pub const FIELD_MANAGER: &str = "minkgw";

/// Whether the data plane can use a regular expression. It has no look-around and
/// no backreferences, and a limit on the compiled size.
pub(crate) fn is_supported_regex(pattern: &str) -> bool {
    regex::RegexBuilder::new(pattern)
        .size_limit(64 * 1024)
        .build()
        .is_ok()
}

/// What of a route is not supported, by the index of the rule.
#[derive(Default)]
pub(crate) struct Unsupported {
    /// All matches are left out, or a filter turns each request into an error.
    pub rules: Vec<usize>,
    /// Some matches are left out.
    pub matches: Vec<usize>,
    /// No copies are sent.
    pub mirrors: Vec<usize>,
}

impl Unsupported {
    /// A message for the status, or `None` if everything is supported.
    pub fn message(&self) -> Option<String> {
        let list = |rules: &[usize]| {
            let rules: Vec<_> = rules.iter().map(usize::to_string).collect();
            rules.join(", ")
        };
        let parts = [
            (
                &self.rules,
                "Dropped Rule(s)",
                "a match or filter is not supported; requests for such a filter get an error",
            ),
            (
                &self.matches,
                "Dropped matches of Rule(s)",
                "their type or regular expression is not supported",
            ),
            (
                &self.mirrors,
                "Ignored RequestMirror of Rule(s)",
                "it is not supported for GRPCRoute",
            ),
        ];
        let parts: Vec<_> = parts
            .iter()
            .filter(|(rules, ..)| !rules.is_empty())
            .map(|(rules, what, why)| format!("{what} [{}]: {why}", list(rules)))
            .collect();
        (!parts.is_empty()).then(|| parts.join(". "))
    }
}

/// True when the parent a route names is one of ours: a Gateway (or ListenerSet)
/// this controller has accepted into the store. Routes get a `status.parents`
/// entry only for those; a parent that belongs to another implementation, or
/// does not exist, is that implementation's to report on.
/// Store a route's state and, if it differs from what was held, publish the
/// [`Event::Route`] its parents, ListenerSets and policies react to. Returns
/// whether anything changed.
pub fn store_route<S>(
    store: &crate::store::ConfigStore,
    map: &dashmap::DashMap<crate::store::NamespacedName, S>,
    kind: crate::store::RouteKind,
    key: crate::store::NamespacedName,
    state: S,
) -> bool
where
    S: crate::store::RouteState + PartialEq,
{
    let previous: Option<(Vec<_>, Vec<_>)> = map.get(&key).map(|p| (p.parents(), p.backends()));
    let (mut parents, mut backends) = (state.parents(), state.backends());
    if !store.insert_and_notify(map, key.clone(), state) {
        return false;
    }
    // The old parents lose a route as much as the new ones gain one.
    if let Some((old_parents, old_backends)) = previous {
        parents.extend(old_parents);
        backends.extend(old_backends);
        parents.sort();
        parents.dedup();
        backends.sort();
        backends.dedup();
    }
    store.publish(crate::store::Event::Route {
        kind,
        key,
        parents,
        backends,
    });
    true
}

/// Remove a route's state (deleted, or no longer bound to any parent we know)
/// and publish the event for the parents it had. Returns whether it was stored.
pub fn remove_route<S>(
    store: &crate::store::ConfigStore,
    map: &dashmap::DashMap<crate::store::NamespacedName, S>,
    kind: crate::store::RouteKind,
    key: &crate::store::NamespacedName,
) -> bool
where
    S: crate::store::RouteState,
{
    let Some((_, gone)) = store.remove_and_notify(map, key) else {
        return false;
    };
    store.publish(crate::store::Event::Route {
        kind,
        key: key.clone(),
        parents: gone.parents(),
        backends: gone.backends(),
    });
    true
}

/// True when at least one parentRef names a Gateway or ListenerSet this
/// controller manages. A ListenerSet is managed by the controller of its parent
/// Gateway, although the store has those of every Gateway. A route bound only to other implementations' (or not
/// yet existing) parents is not stored: it is not ours to program or report
/// on, and the parent's own event re-runs the route when it appears.
pub fn any_parent_known(
    store: &crate::store::ConfigStore,
    prefs: &[crate::store::ParentRefState],
) -> bool {
    prefs.iter().any(|p| parent_known(store, p))
}

pub fn parent_known(
    store: &crate::store::ConfigStore,
    pref: &crate::store::ParentRefState,
) -> bool {
    let key = crate::store::NamespacedName {
        namespace: pref.gateway_namespace.clone(),
        name: pref.gateway_name.clone(),
    };
    match pref.parent_kind {
        crate::store::ParentKind::Gateway => store.gateways.contains_key(&key),
        crate::store::ParentKind::ListenerSet => {
            let set = store.listener_sets.get(&key);
            let gateway = set.map(|set| set.parent_gateway.clone());
            gateway.is_some_and(|gateway| store.gateways.contains_key(&gateway))
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static BEFORE_ROUTE_STATUS_PATCH: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn run_before_route_status_patch_hook() {
    BEFORE_ROUTE_STATUS_PATCH.with(|slot| {
        if let Some(mut hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(test)]
pub(crate) struct BeforeRouteStatusPatchGuard;

#[cfg(test)]
impl BeforeRouteStatusPatchGuard {
    pub(crate) fn install<F: FnMut() + 'static>(f: F) -> Self {
        BEFORE_ROUTE_STATUS_PATCH.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(f));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for BeforeRouteStatusPatchGuard {
    fn drop(&mut self) {
        BEFORE_ROUTE_STATUS_PATCH.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

#[cfg(test)]
mod parent_known_tests {
    use super::parent_known;
    use crate::store::{ConfigStore, GatewayState, NamespacedName, ParentKind, ParentRefState};

    #[test]
    fn store_route_names_the_parents_a_route_moved_between() {
        use crate::store::{Event, L4RouteState, RouteKind};
        let store = ConfigStore::new();
        let mut events = store.events.subscribe();
        let key = NamespacedName {
            namespace: "apps".into(),
            name: "r".into(),
        };
        let state = |gw: &str| L4RouteState {
            namespace: "apps".into(),
            parent_refs: vec![pref(ParentKind::Gateway, "infra", gw)],
            backend_refs: vec![],
            generation: 1,
            creation_timestamp: None,
            resolved_refs_reason: None,
        };
        assert!(super::store_route(
            &store,
            &store.tcp_routes,
            RouteKind::Tcp,
            key.clone(),
            state("a")
        ));
        assert!(
            matches!(events.try_recv().unwrap().1, Event::Route { parents, .. } if parents == vec![(ParentKind::Gateway, NamespacedName { namespace: "infra".into(), name: "a".into() })])
        );
        assert!(
            !super::store_route(
                &store,
                &store.tcp_routes,
                RouteKind::Tcp,
                key.clone(),
                state("a")
            ),
            "unchanged"
        );
        assert!(events.try_recv().is_err());
        // Re-pointed at Gateway b: a loses a route, b gains one; both are named.
        assert!(super::store_route(
            &store,
            &store.tcp_routes,
            RouteKind::Tcp,
            key.clone(),
            state("b")
        ));
        match events.try_recv().unwrap().1 {
            Event::Route { parents, .. } => {
                let names: Vec<&str> = parents.iter().map(|(_, k)| k.name.as_str()).collect();
                assert_eq!(names, vec!["a", "b"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(super::remove_route(
            &store,
            &store.tcp_routes,
            RouteKind::Tcp,
            &key
        ));
        assert!(
            matches!(events.try_recv().unwrap().1, Event::Route { parents, .. } if parents.len() == 1)
        );
        assert!(!super::remove_route(
            &store,
            &store.tcp_routes,
            RouteKind::Tcp,
            &key
        ));
    }

    #[test]
    fn store_route_includes_and_clears_mirror_backends_for_policy_triggers() {
        use crate::gateway_types::{
            BackendTLSPolicy, BackendTLSPolicySpec, BackendTLSPolicyTargetRef,
            BackendTLSPolicyValidation,
        };
        use crate::store::{
            BackendRefState, Event, HTTPFilterState, HTTPRouteRuleState, HTTPRouteState, RouteKind,
            RouteState,
        };
        use kube::api::ObjectMeta;
        use std::sync::Arc;

        let store = ConfigStore::new();
        let mut events = store.events.subscribe();
        let key = NamespacedName {
            namespace: "apps".into(),
            name: "rt".into(),
        };
        let mirror_policy = Arc::new(BackendTLSPolicy {
            metadata: ObjectMeta {
                name: Some("mirror-btls".into()),
                namespace: Some("apps".into()),
                ..Default::default()
            },
            spec: BackendTLSPolicySpec {
                target_refs: vec![BackendTLSPolicyTargetRef {
                    group: String::new(),
                    kind: "Service".into(),
                    name: "mirror-svc".into(),
                    section_name: Some("https".into()),
                }],
                validation: BackendTLSPolicyValidation {
                    ca_certificate_refs: vec![],
                    hostname: "mirror.internal".into(),
                    subject_alt_names: vec![],
                },
            },
            status: None,
        });

        let route_with_mirror = HTTPRouteState {
            namespace: "apps".into(),
            hostnames: vec!["app.example.com".into()],
            parent_refs: vec![ParentRefState {
                accepted: true,
                resolved_refs: true,
                ..pref(ParentKind::Gateway, "apps", "gw")
            }],
            rules: vec![HTTPRouteRuleState {
                matches: vec![],
                filters: vec![HTTPFilterState::RequestMirror {
                    backend: BackendRefState {
                        namespace: "apps".into(),
                        name: "mirror-svc".into(),
                        port: 8443,
                        weight: 1,
                        filters: vec![],
                    },
                    numerator: 100,
                    denominator: 100,
                }],
                backend_refs: vec![BackendRefState {
                    namespace: "apps".into(),
                    name: "primary-svc".into(),
                    port: 8080,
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

        // The placeholder of an invalid backendRef names no Service to wake.
        let mut with_invalid = route_with_mirror.clone();
        with_invalid.rules[0].backend_refs[0].namespace.clear();
        with_invalid.rules[0].backend_refs[0].name.clear();
        let named = with_invalid.backends();
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].name, "mirror-svc");

        // RouteState::backend_refs exposes both primary and mirror Services with exact ports.
        let refs = route_with_mirror.backend_refs();
        assert!(
            refs.iter()
                .any(|b| b.namespace == "apps" && b.name == "primary-svc" && b.port == 8080)
        );
        assert!(
            refs.iter()
                .any(|b| b.namespace == "apps" && b.name == "mirror-svc" && b.port == 8443)
        );

        // Storing the route publishes mirror-svc in Event::Route { backends }, waking mirror-btls.
        assert!(super::store_route(
            &store,
            &store.http_routes,
            RouteKind::Http,
            key.clone(),
            route_with_mirror.clone()
        ));
        let (_, add_ev) = events.try_recv().unwrap();
        assert!(matches!(
            &add_ev,
            Event::Route { backends, .. }
                if backends.contains(&NamespacedName { namespace: "apps".into(), name: "mirror-svc".into() })
        ));
        assert_eq!(
            crate::triggers::backend_tls_policies_for(
                &add_ev,
                std::slice::from_ref(&mirror_policy)
            )
            .len(),
            1,
            "adding mirror filter must wake BackendTLSPolicy targeting mirror-svc"
        );

        // Removing the mirror filter drops mirror-svc from backend_refs() AND still names
        // mirror-svc in Event::Route { backends } so mirror-btls wakes to clear its ancestor.
        let mut route_without_mirror = route_with_mirror;
        route_without_mirror.rules[0].filters.clear();
        assert!(
            !route_without_mirror
                .backend_refs()
                .iter()
                .any(|b| b.name == "mirror-svc"),
            "removed mirror must no longer appear in RouteState::backend_refs"
        );
        assert!(super::store_route(
            &store,
            &store.http_routes,
            RouteKind::Http,
            key,
            route_without_mirror
        ));
        let (_, remove_ev) = events.try_recv().unwrap();
        assert!(matches!(
            &remove_ev,
            Event::Route { backends, .. }
                if backends.contains(&NamespacedName { namespace: "apps".into(), name: "mirror-svc".into() })
        ));
        assert_eq!(
            crate::triggers::backend_tls_policies_for(&remove_ev, &[mirror_policy]).len(),
            1,
            "removing mirror filter must still wake BackendTLSPolicy targeting mirror-svc to clear stale ancestor"
        );
    }

    fn pref(kind: ParentKind, ns: &str, name: &str) -> ParentRefState {
        ParentRefState {
            parent_kind: kind,
            gateway_namespace: ns.into(),
            gateway_name: name.into(),
            section_name: None,
            port: None,
            accepted: false,
            resolved_refs: false,
            reject_reason: None,
        }
    }

    #[test]
    fn only_parents_in_the_store_get_a_status_entry() {
        // bench/agentgateway: a Gateway of another implementation's class is
        // never in our store, so the route gets no entry from us.
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "bench".into(),
                name: "minkgw".into(),
            },
            GatewayState {
                name: "minkgw".into(),
                namespace: "bench".into(),
                listeners: vec![],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
        assert!(parent_known(
            &store,
            &pref(ParentKind::Gateway, "bench", "minkgw")
        ));
        assert!(!parent_known(
            &store,
            &pref(ParentKind::Gateway, "bench", "agentgateway")
        ));
        assert!(
            !parent_known(&store, &pref(ParentKind::ListenerSet, "bench", "minkgw")),
            "kind matters"
        );
    }
}

/// Per-listener status output: (listener name, conditions, supported route kinds as (group, kind)).
pub(crate) type PerListenerConditions = Vec<(String, Vec<Condition>, Vec<(String, String)>)>;

/// Why a listener on `port` is rejected with `Accepted=False/PortUnavailable`,
/// or `None` if the port is free for listeners.
pub(crate) fn port_unavailable_message(port: u16) -> Option<String> {
    minkgw_types::is_reserved_port(port).then(|| {
        format!("Port {port} is reserved for the data plane's own health and metrics endpoints")
    })
}

/// Check if a route hostname matches a listener hostname per Gateway API spec.
///
/// For route attachment purposes, wildcards match at any subdomain depth:
/// `*.com` matches `abc.example.com` (multi-level) per Gateway API intersection
/// semantics. All comparisons are case-insensitive per DNS spec.
pub fn hostname_matches(listener: &str, route: &str) -> bool {
    let l = listener.to_ascii_lowercase();
    let r = route.to_ascii_lowercase();
    if l == r {
        return true;
    }
    // Listener wildcard: *.example.com matches foo.example.com, a.b.example.com, etc.
    if let Some(l_suffix) = l.strip_prefix("*.") {
        if let Some(r_suffix) = r.strip_prefix("*.") {
            // Both wildcards: overlap if one suffix contains the other
            return l_suffix == r_suffix
                || r_suffix.ends_with(&format!(".{}", l_suffix))
                || l_suffix.ends_with(&format!(".{}", r_suffix));
        }
        // Wildcard listener, exact route: multi-level match allowed
        if let Some(prefix) = r.strip_suffix(l_suffix).and_then(|p| p.strip_suffix('.')) {
            return !prefix.is_empty();
        }
    }
    // Route wildcard, listener exact: multi-level match allowed
    if let Some(r_suffix) = r.strip_prefix("*.")
        && let Some(prefix) = l.strip_suffix(r_suffix).and_then(|p| p.strip_suffix('.'))
    {
        return !prefix.is_empty();
    }
    false
}

/// Compute the intersection of a listener hostname and a route hostname.
/// Returns None if they don't intersect, or the more specific hostname (lowercased).
///
/// Gateway API intersection semantics: a wildcard like `*.example.com` intersects
/// with ANY hostname under that domain, including multi-level subdomains like
/// `foo.bar.example.com`. This is different from DNS wildcard matching (single-level
/// only) — intersection determines which hostnames a route should be compiled for,
/// while DNS matching determines what the dataplane actually routes.
/// All comparisons are case-insensitive per DNS spec.
pub fn intersect_hostnames(listener: &str, route: &str) -> Option<String> {
    let l_wild = listener.starts_with("*.");
    let r_wild = route.starts_with("*.");
    let l_lower = listener.to_ascii_lowercase();
    let r_lower = route.to_ascii_lowercase();

    match (l_wild, r_wild) {
        (false, false) => {
            if l_lower == r_lower {
                Some(l_lower)
            } else {
                None
            }
        }
        (true, false) => {
            // Listener wildcard, route exact: route must be under listener domain
            // Multi-level allowed: *.example.com intersects foo.bar.example.com
            let suffix = &l_lower[1..]; // ".example.com"
            if r_lower.ends_with(suffix) && r_lower.len() > suffix.len() {
                Some(r_lower)
            } else {
                None
            }
        }
        (false, true) => {
            // Listener exact, route wildcard: listener must be under route domain
            let suffix = &r_lower[1..]; // ".example.com"
            if l_lower.ends_with(suffix) && l_lower.len() > suffix.len() {
                Some(l_lower)
            } else {
                None
            }
        }
        (true, true) => {
            // Both wildcards: the more specific (longer suffix) wins
            let l_suffix = &l_lower[1..];
            let r_suffix = &r_lower[1..];
            if l_suffix == r_suffix {
                Some(l_lower)
            } else if r_suffix.ends_with(l_suffix) {
                Some(r_lower)
            } else if l_suffix.ends_with(r_suffix) {
                Some(l_lower)
            } else {
                None
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    #[error("kube error: {0}")]
    Kube(#[from] kube::Error),
    #[error("provisioning: {0}")]
    Provision(#[from] provisioner::ProvisionError),
    #[error("missing field: {0}")]
    MissingField(String),
}

pub struct ReconcileContext {
    pub store: Arc<ConfigStore>,
    pub client: kube::Client,
}

/// Check whether a cross-namespace reference is allowed by examining
/// ReferenceGrant resources in the target namespace.
///
/// Same-namespace references are always allowed. Cross-namespace references
/// require a ReferenceGrant in the target namespace that permits the
/// from_namespace + from_kind to access to_kind (and optionally to_name).
pub fn is_reference_allowed(
    grants: &DashMap<NamespacedName, ReferenceGrantState>,
    from_namespace: &str,
    from_kind: &str,
    to_namespace: &str,
    to_kind: &str,
    to_name: Option<&str>,
) -> bool {
    is_reference_allowed_from(
        grants,
        "gateway.networking.k8s.io",
        from_namespace,
        from_kind,
        to_namespace,
        to_kind,
        to_name,
    )
}

/// [`is_reference_allowed`] for an explicit referencing API group.
pub fn is_reference_allowed_from(
    grants: &DashMap<NamespacedName, ReferenceGrantState>,
    from_group: &str,
    from_namespace: &str,
    from_kind: &str,
    to_namespace: &str,
    to_kind: &str,
    to_name: Option<&str>,
) -> bool {
    // Same namespace is always allowed
    if from_namespace == to_namespace {
        return true;
    }
    // Check grants in target namespace
    for entry in grants.iter() {
        let grant = entry.value();
        if grant.namespace != to_namespace {
            continue;
        }
        for from in &grant.from {
            // Gateway API spec: from.group must match the referencing resource's group
            if from.group != from_group {
                continue;
            }
            if from.namespace == from_namespace && from.kind == from_kind {
                for to in &grant.to {
                    // Gateway API spec: to.group "" means core API group (Services)
                    if !to.group.is_empty() {
                        continue;
                    }
                    if to.kind == to_kind && (to.name.is_none() || to.name.as_deref() == to_name) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

struct HeaderFilterOps {
    add: Vec<(String, String)>,
    set: Vec<(String, String)>,
    remove: Vec<String>,
}

fn extract_header_filter_ops(m: &crate::gateway_types::HTTPHeaderFilterCRD) -> HeaderFilterOps {
    HeaderFilterOps {
        add: m
            .add
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        set: m
            .set
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        remove: m.remove.clone(),
    }
}

pub(crate) fn convert_request_header_modifier(
    m: &crate::gateway_types::HTTPHeaderFilterCRD,
) -> crate::store::HTTPFilterState {
    let ops = extract_header_filter_ops(m);
    crate::store::HTTPFilterState::RequestHeaderModifier {
        add: ops.add,
        set: ops.set,
        remove: ops.remove,
    }
}

pub(crate) fn convert_response_header_modifier(
    m: &crate::gateway_types::HTTPHeaderFilterCRD,
) -> crate::store::HTTPFilterState {
    let ops = extract_header_filter_ops(m);
    crate::store::HTTPFilterState::ResponseHeaderModifier {
        add: ops.add,
        set: ops.set,
        remove: ops.remove,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ReferenceGrantFrom, ReferenceGrantTo};

    #[test]
    fn test_same_namespace_returns_true_without_grants() {
        let grants = DashMap::new();
        assert!(is_reference_allowed(
            &grants,
            "default",
            "HTTPRoute",
            "default",
            "Service",
            Some("my-svc"),
        ));
    }

    #[test]
    fn test_cross_namespace_no_grants_returns_false() {
        let grants = DashMap::new();
        assert!(!is_reference_allowed(
            &grants,
            "app-ns",
            "HTTPRoute",
            "backend-ns",
            "Service",
            Some("my-svc"),
        ));
    }

    #[test]
    fn test_cross_namespace_with_matching_grant_returns_true() {
        let grants = DashMap::new();
        let key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "allow-app".to_string(),
        };
        grants.insert(
            key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "app-ns".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None, // allow all services
                }],
            },
        );
        assert!(is_reference_allowed(
            &grants,
            "app-ns",
            "HTTPRoute",
            "backend-ns",
            "Service",
            Some("my-svc"),
        ));
    }

    #[test]
    fn test_cross_namespace_with_grant_for_wrong_kind_returns_false() {
        let grants = DashMap::new();
        let key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "allow-grpc".to_string(),
        };
        grants.insert(
            key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "GRPCRoute".to_string(), // only GRPCRoute, not HTTPRoute
                    namespace: "app-ns".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );
        assert!(!is_reference_allowed(
            &grants,
            "app-ns",
            "HTTPRoute", // HTTPRoute, but grant is for GRPCRoute
            "backend-ns",
            "Service",
            Some("my-svc"),
        ));
    }

    #[test]
    fn test_cross_namespace_grant_with_specific_name_match() {
        let grants = DashMap::new();
        let key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "allow-specific".to_string(),
        };
        grants.insert(
            key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "app-ns".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("allowed-svc".to_string()),
                }],
            },
        );
        // Matching name
        assert!(is_reference_allowed(
            &grants,
            "app-ns",
            "HTTPRoute",
            "backend-ns",
            "Service",
            Some("allowed-svc"),
        ));
        // Non-matching name
        assert!(!is_reference_allowed(
            &grants,
            "app-ns",
            "HTTPRoute",
            "backend-ns",
            "Service",
            Some("other-svc"),
        ));
    }

    #[test]
    fn the_configured_controller_name_is_used() {
        const RERUN: &str = "MINKGW_TEST_CONTROLLER_NAME";
        const TEST: &str = "reconcilers::tests::the_configured_controller_name_is_used";
        const OTHER: &str = "example.com/second-install";
        // The name is read once per process, so another one needs another process.
        if std::env::var_os(RERUN).is_none() {
            assert_eq!(controller_name(), CONTROLLER_NAME);
            let rerun = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env(RERUN, "1")
                .env("CONTROLLER_NAME", OTHER)
                .output()
                .unwrap();
            let output = String::from_utf8_lossy(&rerun.stdout);
            assert!(rerun.status.success(), "{output}");
            assert!(output.contains("1 passed"), "{output}");
            return;
        }

        // It serves its own classes, and leaves those of a default install alone.
        let evaluate = super::gateway_class::evaluate_gateway_class;
        assert!(evaluate("own", OTHER, 1).is_some());
        assert!(evaluate("default-install", CONTROLLER_NAME, 1).is_none());

        // So it does with the entries in a route's status.
        let entry = |controller: &str| {
            serde_json::from_value(serde_json::json!({
                "parentRef": {"name": "gw"},
                "controllerName": controller,
                "conditions": []
            }))
            .unwrap()
        };
        let existing = [entry(CONTROLLER_NAME), entry(OTHER)];
        let kept = crate::status::merge_route_parents(&existing, Vec::new());
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["controllerName"], CONTROLLER_NAME);
        let ours = crate::status::DesiredParentStatus {
            parent_ref: existing[0].parent_ref.clone(),
            conditions: Vec::new(),
        };
        assert_eq!(ours.to_json()["controllerName"], OTHER);
    }

    #[test]
    fn test_controller_name_constant() {
        assert_eq!(CONTROLLER_NAME, "github.com/minkgw/minkgw");
    }

    #[test]
    fn test_field_manager_constant() {
        assert_eq!(FIELD_MANAGER, "minkgw");
    }
}
