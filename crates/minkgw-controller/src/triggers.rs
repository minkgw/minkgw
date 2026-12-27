//! Dependency triggers: which objects re-reconcile when the store changes.
//!
//! A reconciler derives an object's status from other objects' state in the
//! [`ConfigStore`] (a route from its parent Gateway, a Gateway from the routes
//! attached to it, a policy from its siblings on the same target). The
//! reconciler that owns that other state publishes an [`Event`] right after
//! writing it, and the functions here turn the event into the list of objects
//! whose reconcile must run. Because the event follows the write, the dependent
//! reconcile always reads the new state; because publishers emit only on an
//! actual change, two controllers cannot keep re-triggering each other. This is
//! what replaced the timed requeues.
//!
//! The mapping functions are pure (event + the controller's reflector contents
//! → object refs) so they are unit-tested here; [`on_events_tracked`] adapts
//! one of them to the stream `Controller::reconcile_on` wants.

use std::sync::Arc;

use futures::{Stream, StreamExt};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Resource;
use kube::runtime::reflector::{ObjectRef, Store};
use tokio::sync::broadcast;

use crate::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, HTTPRoute, ListenerSet, ParentReference, TCPRoute,
    TLSRoute, UDPRoute,
};
use crate::store::{ConfigStore, Event, NamespacedName, ParentKind};

/// Subscribe a controller to the store's events, marking affected object keys in
/// `sync` and advancing `sync`'s processed event sequence so startup promotion
/// waits for dependent reconciles to converge before publishing readiness.
pub fn on_events_tracked<K, F>(
    store: &Arc<ConfigStore>,
    reader: Store<K>,
    sync: crate::registry::ControllerSync,
    map: F,
) -> impl Stream<Item = ObjectRef<K>> + Send + 'static
where
    K: Resource<DynamicType = ()> + Clone + Send + Sync + 'static,
    F: Fn(&Event, &Store<K>) -> Vec<ObjectRef<K>> + Send + Sync + 'static,
{
    let (initial_seq, rx) = store.subscribe_sequenced_events();
    sync.mark_event_seq(initial_seq);
    let store = Arc::clone(store);
    futures::stream::unfold(
        (rx, store, reader, sync, map),
        |(mut rx, store, reader, sync, map)| async move {
            loop {
                match rx.recv().await {
                    Ok((seq, event)) => {
                        let refs = map(&event, &reader);
                        if sync.is_tracking() {
                            let sibling_source = match &event {
                                Event::ListenerSet { key, .. } if sync.kind() == "ListenerSet" => {
                                    Some((Some(key.namespace.clone()), key.name.clone()))
                                }
                                Event::Policy { kind, key, .. } if sync.kind() == *kind => {
                                    Some((Some(key.namespace.clone()), key.name.clone()))
                                }
                                _ => None,
                            };
                            for r in &refs {
                                sync.mark_needed(r.namespace.clone(), r.name.clone());
                                if let Some(ref src) = sibling_source {
                                    sync.mark_sibling_needed(
                                        src.clone(),
                                        (r.namespace.clone(), r.name.clone()),
                                    );
                                }
                            }
                            sync.mark_event_seq(seq);
                        }
                        if !refs.is_empty() {
                            return Some((
                                futures::stream::iter(refs),
                                (rx, store, reader, sync, map),
                            ));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        log::warn!(
                            "{}: {n} store events missed; re-reconciling every object",
                            std::any::type_name::<K>()
                                .rsplit("::")
                                .next()
                                .unwrap_or("controller")
                        );
                        let seq = sync.is_tracking().then(|| store.event_seq());
                        let refs: Vec<ObjectRef<K>> = reader
                            .state()
                            .iter()
                            .map(|o| ObjectRef::from_obj(o.as_ref()))
                            .collect();
                        if let Some(seq) = seq {
                            for r in &refs {
                                sync.mark_needed(r.namespace.clone(), r.name.clone());
                                let key = (r.namespace.clone(), r.name.clone());
                                sync.mark_sibling_needed(key.clone(), key);
                            }
                            sync.mark_event_seq(seq);
                        }
                        if !refs.is_empty() {
                            return Some((
                                futures::stream::iter(refs),
                                (rx, store, reader, sync, map),
                            ));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    )
    .flatten()
}

fn key_of<K: Resource<DynamicType = ()>>(obj: &K) -> NamespacedName {
    NamespacedName {
        namespace: obj.meta().namespace.clone().unwrap_or_default(),
        name: obj.meta().name.clone().unwrap_or_default(),
    }
}

/// The parent a `parentRef` names, in store terms.
pub fn parent_key(pr: &ParentReference, route_namespace: &str) -> (ParentKind, NamespacedName) {
    let kind = if pr.kind.as_deref() == Some("ListenerSet") {
        ParentKind::ListenerSet
    } else {
        ParentKind::Gateway
    };
    (
        kind,
        NamespacedName {
            namespace: pr
                .namespace
                .clone()
                .unwrap_or_else(|| route_namespace.to_string()),
            name: pr.name.clone(),
        },
    )
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// What every route kind exposes for trigger mapping.
pub trait RouteRefs: Resource<DynamicType = ()> + Clone + Send + Sync + 'static {
    fn parent_refs(&self) -> &[ParentReference];
    /// Services the rules reference; a ref without a namespace is in the route's.
    fn backend_services(&self) -> Vec<NamespacedName>;

    fn parents(&self) -> Vec<(ParentKind, NamespacedName)> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.parent_refs()
            .iter()
            .map(|pr| parent_key(pr, &ns))
            .collect()
    }
}

fn service_key(namespace: Option<&str>, name: &str, route_namespace: &str) -> NamespacedName {
    NamespacedName {
        namespace: namespace.unwrap_or(route_namespace).to_string(),
        name: name.to_string(),
    }
}

impl RouteRefs for HTTPRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| {
                let direct = r
                    .backend_refs
                    .iter()
                    .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns));
                let extra = r.filters.iter().filter_map(|f| match f {
                    crate::gateway_types::HTTPRouteFilterCRD::RequestMirror { request_mirror } => {
                        let b = &request_mirror.backend_ref;
                        Some(service_key(b.namespace.as_deref(), &b.name, &ns))
                    }
                    crate::gateway_types::HTTPRouteFilterCRD::ExternalAuth { external_auth } => {
                        let b = &external_auth.backend_ref;
                        let group = b.group.as_deref().unwrap_or("");
                        let kind = b.kind.as_deref().unwrap_or("Service");
                        if group.is_empty() && kind == "Service" {
                            Some(service_key(b.namespace.as_deref(), &b.name, &ns))
                        } else {
                            None
                        }
                    }
                    _ => None,
                });
                direct.chain(extra)
            })
            .collect()
    }
}

impl RouteRefs for GRPCRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl RouteRefs for TLSRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl RouteRefs for TCPRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

impl RouteRefs for UDPRoute {
    fn parent_refs(&self) -> &[ParentReference] {
        &self.spec.parent_refs
    }
    fn backend_services(&self) -> Vec<NamespacedName> {
        let ns = self.meta().namespace.clone().unwrap_or_default();
        self.spec
            .rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .map(|b| service_key(b.namespace.as_deref(), &b.name, &ns))
            .collect()
    }
}

/// Routes whose status depends on the changed object: their parents (binding
/// and `parent_known`), the Services their rules name (`BackendNotFound`), the
/// ReferenceGrants in a namespace they reach into (`RefNotPermitted`) and their
/// own Namespace's labels (`allowedRoutes` selectors).
pub fn routes_for<K: RouteRefs>(event: &Event, routes: &[Arc<K>]) -> Vec<ObjectRef<K>> {
    let affected = |route: &K| -> bool {
        let ns = route.meta().namespace.clone().unwrap_or_default();
        match event {
            Event::Gateway(gw) => route
                .parents()
                .iter()
                .any(|(k, p)| *k == ParentKind::Gateway && p == gw),
            Event::ListenerSet { key, .. } => route
                .parents()
                .iter()
                .any(|(k, p)| *k == ParentKind::ListenerSet && p == key),
            Event::Service(svc) => route.backend_services().contains(svc),
            Event::ReferenceGrant { namespace } => route
                .backend_services()
                .iter()
                .any(|s| s.namespace != ns && s.namespace == *namespace),
            Event::Namespace(name) => ns == *name,
            Event::ParentsSynced => true,
            Event::GatewayClass(_)
            | Event::PolicyInputsSynced
            | Event::Route { .. }
            | Event::Policy { .. }
            | Event::Programmed(_)
            | Event::AuthBackends(_)
            | Event::ConfigMap(_)
            | Event::Secret(_) => false,
        }
    };
    routes
        .iter()
        .filter(|r| affected(r))
        .map(|r| ObjectRef::from_obj(r.as_ref()))
        .collect()
}

// ---------------------------------------------------------------------------
// GatewayClasses, Gateways and ListenerSets
// ---------------------------------------------------------------------------

/// True when `gc.spec.parametersRef` points to ConfigMap `ns/name`.
pub fn gateway_class_references_config_map(
    gc: &crate::gateway_types::GatewayClass,
    ns: &str,
    name: &str,
) -> bool {
    let Some(pr) = gc.spec.parameters_ref.as_ref() else {
        return false;
    };
    pr.group.is_empty()
        && pr.kind == "ConfigMap"
        && pr.name == name
        && pr.namespace.as_deref() == Some(ns)
}

/// GatewayClasses whose status/policy state depends on a ConfigMap or LKG Secret change
/// (or on Stage 0 initial cache synchronization).
pub fn gateway_classes_for(
    event: &Event,
    classes: &[Arc<crate::gateway_types::GatewayClass>],
    lkg_ns: &str,
) -> Vec<ObjectRef<crate::gateway_types::GatewayClass>> {
    let affected = |gc: &crate::gateway_types::GatewayClass| -> bool {
        match event {
            Event::PolicyInputsSynced => true,
            Event::ConfigMap(cm) => {
                gateway_class_references_config_map(gc, &cm.namespace, &cm.name)
            }
            Event::Secret(sec)
                if sec.namespace == lkg_ns && sec.name == crate::tls_policy::LKG_SECRET_NAME =>
            {
                true
            }
            _ => false,
        }
    };
    classes
        .iter()
        .filter(|gc| affected(gc))
        .map(|gc| ObjectRef::from_obj(gc.as_ref()))
        .collect()
}

fn listener_auth_services(
    listeners: &[crate::gateway_types::Listener],
    owner_ns: &str,
) -> Vec<NamespacedName> {
    listeners
        .iter()
        .filter_map(|l| l.filters.as_ref())
        .flat_map(|f| f.requests.iter())
        .filter(|r| r.filter_type == "ExternalAuth")
        .filter_map(|r| r.external_auth.as_ref())
        .filter_map(|ea| {
            let group = ea.backend_ref.group.as_deref().unwrap_or("");
            let kind = ea.backend_ref.kind.as_deref().unwrap_or("Service");
            if group.is_empty() && kind == "Service" {
                Some(service_key(
                    ea.backend_ref.namespace.as_deref(),
                    &ea.backend_ref.name,
                    owner_ns,
                ))
            } else {
                None
            }
        })
        .collect()
}

fn gateway_references_namespace(gw: &Gateway, namespace: &str) -> bool {
    let gw_ns = gw.meta().namespace.as_deref().unwrap_or_default();
    let in_ns = |n: &Option<String>| n.as_deref() == Some(namespace);
    let listener_refs = gw
        .spec
        .listeners
        .iter()
        .flat_map(|l| l.tls.iter())
        .flat_map(|t| t.certificate_refs.iter())
        .any(|r| in_ns(&r.namespace));
    let auth_refs = listener_auth_services(&gw.spec.listeners, gw_ns)
        .iter()
        .any(|s| s.namespace != gw_ns && s.namespace == namespace);
    let tls = gw.spec.tls.as_ref();
    let backend_ref = tls
        .and_then(|t| t.backend.as_ref())
        .and_then(|b| b.client_certificate_ref.as_ref())
        .is_some_and(|r| in_ns(&r.namespace));
    let frontend_refs = tls
        .and_then(|t| t.frontend.as_ref())
        .into_iter()
        .flat_map(|f| std::iter::once(&f.default).chain(f.per_port.iter().map(|p| &p.tls)))
        .flat_map(|c| c.validation.iter())
        .flat_map(|v| v.ca_certificate_refs.iter())
        .any(|r| in_ns(&r.namespace));
    listener_refs || auth_refs || backend_ref || frontend_refs
}

fn gateway_uses_selectors(gw: &Gateway) -> bool {
    let listeners = gw.spec.listeners.iter().any(|l| {
        l.allowed_routes
            .as_ref()
            .and_then(|a| a.namespaces.as_ref())
            .and_then(|n| n.from.as_deref())
            == Some("Selector")
    });
    let listener_sets = gw
        .spec
        .allowed_listeners
        .as_ref()
        .and_then(|a| a.namespaces.as_ref())
        .and_then(|n| n.from.as_deref())
        == Some("Selector");
    listeners || listener_sets
}

/// Gateways whose status depends on the changed object: their class, the
/// routes and ListenerSets attached to them (`attachedRoutes`, ports), a data
/// plane ack (`Programmed`), ReferenceGrants in a namespace their TLS or
/// ExternalAuth refs reach into, ExternalAuth backend Services, and Namespace
/// labels when a listener selects by label.
/// ListenerSet parents in a route event are resolved through `store`.
/// True when `gw.spec.tls.frontend` names ConfigMap `ns/name` as a CA source
/// (default or any per-port block; refs without a namespace are in the
/// Gateway's namespace).
pub fn gateway_references_ca_config_map(gw: &Gateway, ns: &str, name: &str) -> bool {
    let Some(frontend) = gw.spec.tls.as_ref().and_then(|t| t.frontend.as_ref()) else {
        return false;
    };
    let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
    std::iter::once(&frontend.default)
        .chain(frontend.per_port.iter().map(|pp| &pp.tls))
        .filter_map(|cfg| cfg.validation.as_ref())
        .flat_map(|v| v.ca_certificate_refs.iter())
        .any(|r| {
            r.name == name
                && r.group.is_empty()
                && (r.kind.is_empty() || r.kind == "ConfigMap")
                && r.namespace.as_deref().unwrap_or(gw_ns) == ns
        })
}

/// True when `gw.spec.tls.backend.clientCertificateRef` names Secret `ns/name`.
pub fn gateway_references_client_cert_secret(gw: &Gateway, ns: &str, name: &str) -> bool {
    let Some(r) = gw
        .spec
        .tls
        .as_ref()
        .and_then(|t| t.backend.as_ref())
        .and_then(|b| b.client_certificate_ref.as_ref())
    else {
        return false;
    };
    let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
    r.name == name
        && r.group.as_deref().unwrap_or("").is_empty()
        && r.kind.as_deref().unwrap_or("Secret") == "Secret"
        && r.namespace.as_deref().unwrap_or(gw_ns) == ns
}

/// True when any listener on `gw` references Secret `ns/name` in `tls.certificateRefs`.
pub fn gateway_references_listener_cert_secret(gw: &Gateway, ns: &str, name: &str) -> bool {
    let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
    listeners_reference_cert_secret(&gw.spec.listeners, gw_ns, ns, name)
}

/// True when any of `listeners`, owned by an object in `owner_ns`, references
/// Secret `ns/name` in `tls.certificateRefs`.
fn listeners_reference_cert_secret(
    listeners: &[crate::gateway_types::Listener],
    owner_ns: &str,
    ns: &str,
    name: &str,
) -> bool {
    listeners
        .iter()
        .flat_map(|l| l.tls.iter())
        .flat_map(|t| t.certificate_refs.iter())
        .any(|r| {
            r.name == name
                && crate::reconcilers::listener_certs::is_core_secret(r)
                && r.namespace.as_deref().unwrap_or(owner_ns) == ns
        })
}

/// Map a dataplane Service's `EndpointSlice` back to its owning `Gateway`(s).
///
/// Reads labels first and keeps an O(1) direct lookup for literal short names
/// without snapshotting the Gateway reflector cache. Only consults
/// `load_gateways` when `LABEL_GATEWAY_NAME` carries an encoded long-name label
/// (`is_encoded_gateway_label`, using `_` which is forbidden in Gateway names).
pub fn gateways_for_endpointslice<F>(
    eps: &EndpointSlice,
    load_gateways: F,
) -> Vec<ObjectRef<Gateway>>
where
    F: FnOnce() -> Vec<Arc<Gateway>>,
{
    let labels = eps.metadata.labels.as_ref();
    let (Some(label_name), Some(ns)) = (
        labels.and_then(|l| l.get(crate::reconcilers::provisioner::LABEL_GATEWAY_NAME)),
        labels.and_then(|l| l.get(crate::reconcilers::provisioner::LABEL_GATEWAY_NAMESPACE)),
    ) else {
        return Vec::new();
    };
    if !crate::reconcilers::provisioner::is_encoded_gateway_label(label_name) {
        return vec![ObjectRef::new(label_name).within(ns)];
    }
    load_gateways()
        .into_iter()
        .filter(|gw| {
            gw.metadata.namespace.as_deref() == Some(ns.as_str())
                && gw.metadata.name.as_deref().is_some_and(|gw_name| {
                    crate::reconcilers::provisioner::label_gateway_name(gw_name) == *label_name
                })
        })
        .map(|gw| ObjectRef::from_obj(gw.as_ref()))
        .collect()
}

pub fn gateways_for(
    event: &Event,
    gateways: &[Arc<Gateway>],
    store: &ConfigStore,
) -> Vec<ObjectRef<Gateway>> {
    let by_key = |keys: Vec<NamespacedName>| -> Vec<ObjectRef<Gateway>> {
        keys.into_iter()
            .map(|k| ObjectRef::<Gateway>::new(&k.name).within(&k.namespace))
            .collect()
    };
    match event {
        Event::GatewayClass(class) => gateways
            .iter()
            .filter(|gw| gw.spec.gateway_class_name == *class)
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Programmed(gw) => by_key(vec![gw.clone()]),
        Event::ListenerSet { parent, .. } => by_key(vec![parent.clone()]),
        Event::Route { parents, .. } => {
            let mut keys: Vec<NamespacedName> = parents
                .iter()
                .filter_map(|(kind, key)| match kind {
                    ParentKind::Gateway => Some(key.clone()),
                    ParentKind::ListenerSet => store
                        .listener_sets
                        .get(key)
                        .map(|ls| ls.parent_gateway.clone()),
                })
                .collect();
            keys.sort();
            keys.dedup();
            by_key(keys)
        }
        Event::ReferenceGrant { namespace } => gateways
            .iter()
            .filter(|gw| gateway_references_namespace(gw, namespace))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Service(svc) => gateways
            .iter()
            .filter(|gw| {
                let gw_ns = gw.meta().namespace.as_deref().unwrap_or_default();
                let gw_name = gw.meta().name.as_deref().unwrap_or_default();
                let key = NamespacedName {
                    namespace: gw_ns.to_string(),
                    name: gw_name.to_string(),
                };
                store.static_address_conflicts.contains_key(&key)
                    || listener_auth_services(&gw.spec.listeners, gw_ns).contains(svc)
            })
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Namespace(_) => gateways
            .iter()
            .filter(|gw| gateway_uses_selectors(gw))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::ConfigMap(cm) => gateways
            .iter()
            .filter(|gw| gateway_references_ca_config_map(gw, &cm.namespace, &cm.name))
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Secret(sec) => gateways
            .iter()
            .filter(|gw| {
                gateway_references_client_cert_secret(gw, &sec.namespace, &sec.name)
                    || gateway_references_listener_cert_secret(gw, &sec.namespace, &sec.name)
            })
            .map(|gw| ObjectRef::from_obj(gw.as_ref()))
            .collect(),
        Event::Gateway(_)
        | Event::Policy { .. }
        | Event::AuthBackends(_)
        | Event::PolicyInputsSynced
        | Event::ParentsSynced => Vec::new(),
    }
}

fn listener_set_parent(ls: &ListenerSet) -> NamespacedName {
    NamespacedName {
        namespace: ls
            .spec
            .parent_ref
            .namespace
            .clone()
            .or_else(|| ls.meta().namespace.clone())
            .unwrap_or_default(),
        name: ls.spec.parent_ref.name.clone(),
    }
}

/// ListenerSets whose status depends on the changed object: their parent
/// Gateway (acceptance, `Programmed`), GatewayClass policy changes, siblings
/// on the same parent (listener precedence), routes attached to them,
/// ExternalAuth Services/ReferenceGrants, listener certificate Secrets, and
/// Namespace labels (selectors).
pub fn listener_sets_for(event: &Event, sets: &[Arc<ListenerSet>]) -> Vec<ObjectRef<ListenerSet>> {
    let affected = |ls: &ListenerSet| -> bool {
        let ls_ns = ls.meta().namespace.as_deref().unwrap_or_default();
        match event {
            Event::Gateway(gw) | Event::Programmed(gw) => listener_set_parent(ls) == *gw,
            Event::GatewayClass(_) => true,
            Event::ListenerSet { key, parent } => {
                listener_set_parent(ls) == *parent && key_of(ls) != *key
            }
            Event::Route { parents, .. } => {
                let me = key_of(ls);
                parents
                    .iter()
                    .any(|(k, p)| *k == ParentKind::ListenerSet && *p == me)
            }
            Event::Service(svc) => listener_auth_services(&ls.spec.listeners, ls_ns).contains(svc),
            Event::ReferenceGrant { namespace } => {
                listener_auth_services(&ls.spec.listeners, ls_ns)
                    .iter()
                    .any(|s| s.namespace != ls_ns && s.namespace == *namespace)
                    || ls
                        .spec
                        .listeners
                        .iter()
                        .flat_map(|l| l.tls.iter())
                        .flat_map(|t| t.certificate_refs.iter())
                        .any(|r| {
                            r.namespace
                                .as_deref()
                                .is_some_and(|n| n != ls_ns && n == *namespace)
                        })
            }
            Event::Namespace(_) => true,
            Event::Secret(sec) => listeners_reference_cert_secret(
                &ls.spec.listeners,
                ls_ns,
                &sec.namespace,
                &sec.name,
            ),
            Event::Policy { .. }
            | Event::AuthBackends(_)
            | Event::ConfigMap(_)
            | Event::PolicyInputsSynced
            | Event::ParentsSynced => false,
        }
    };
    sets.iter()
        .filter(|ls| affected(ls))
        .map(|ls| ObjectRef::from_obj(ls.as_ref()))
        .collect()
}

// ---------------------------------------------------------------------------
// BackendTLSPolicy
// ---------------------------------------------------------------------------

/// BackendTLSPolicy targets Services and reports ancestors from the routes and
/// listeners that use them, so it also follows route and listener auth changes
/// naming one of its targets.
/// True when `policy` references ConfigMap `ns/name` in `spec.validation.caCertificateRefs`.
pub fn backend_tls_policy_references_ca_config_map(
    policy: &BackendTLSPolicy,
    ns: &str,
    name: &str,
) -> bool {
    policy.metadata.namespace.as_deref() == Some(ns)
        && policy.spec.validation.ca_certificate_refs.iter().any(|r| {
            r.name == name && (r.kind.is_empty() || r.kind == "ConfigMap") && r.group.is_empty()
        })
}

pub fn backend_tls_policies_for(
    event: &Event,
    policies: &[Arc<BackendTLSPolicy>],
) -> Vec<ObjectRef<BackendTLSPolicy>> {
    let targets = |p: &BackendTLSPolicy| -> Vec<NamespacedName> {
        let ns = p.meta().namespace.clone().unwrap_or_default();
        p.service_targets()
            .map(|t| NamespacedName {
                namespace: ns.clone(),
                name: t.name.clone(),
            })
            .collect()
    };
    let affected = |p: &BackendTLSPolicy| -> bool {
        match event {
            Event::Programmed(_) | Event::GatewayClass(_) => true,
            Event::Policy { kind, key, target } => {
                *kind == "BackendTLSPolicy"
                    && key_of(p) != *key
                    && targets(p)
                        .iter()
                        .any(|t| t.namespace == target.namespace && t.name == target.name)
            }
            Event::Route { backends, .. } | Event::AuthBackends(backends) => {
                targets(p).iter().any(|t| backends.contains(t))
            }
            Event::Service(svc) => targets(p).iter().any(|t| t == svc),
            Event::ConfigMap(cm) => {
                backend_tls_policy_references_ca_config_map(p, &cm.namespace, &cm.name)
            }
            _ => false,
        }
    };
    policies
        .iter()
        .filter(|p| affected(p))
        .map(|p| ObjectRef::from_obj(p.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{
        GatewayBackendTLS, GatewaySpec, GatewayTLS, GatewayTLSConfig, HTTPBackendRef,
        HTTPRouteRule, HTTPRouteSpec, Listener, ListenerSetSpec, ParentGatewayReference,
        SecretObjectReference,
    };
    use crate::store::{ListenerSetState, RouteKind};
    use kube::api::ObjectMeta;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn nn(ns: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: ns.into(),
            name: name.into(),
        }
    }

    fn meta(ns: &str, name: &str) -> ObjectMeta {
        ObjectMeta {
            namespace: Some(ns.into()),
            name: Some(name.into()),
            ..Default::default()
        }
    }

    fn route(
        ns: &str,
        name: &str,
        parents: Vec<ParentReference>,
        backends: Vec<HTTPBackendRef>,
    ) -> Arc<HTTPRoute> {
        Arc::new(HTTPRoute {
            metadata: meta(ns, name),
            spec: HTTPRouteSpec {
                parent_refs: parents,
                rules: vec![HTTPRouteRule {
                    backend_refs: backends,
                    ..Default::default()
                }],
                ..Default::default()
            },
            status: None,
        })
    }

    fn parent(name: &str, ns: Option<&str>, kind: Option<&str>) -> ParentReference {
        ParentReference {
            name: name.into(),
            namespace: ns.map(String::from),
            kind: kind.map(String::from),
            ..Default::default()
        }
    }

    fn backend(name: &str, ns: Option<&str>) -> HTTPBackendRef {
        HTTPBackendRef {
            name: name.into(),
            namespace: ns.map(String::from),
            ..Default::default()
        }
    }

    fn names<K: Resource<DynamicType = ()>>(refs: Vec<ObjectRef<K>>) -> Vec<String> {
        let mut v: Vec<String> = refs
            .into_iter()
            .map(|r| format!("{}/{}", r.namespace.unwrap_or_default(), r.name))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn parent_key_defaults_to_gateway_in_the_route_namespace() {
        assert_eq!(
            parent_key(&parent("gw", None, None), "apps"),
            (ParentKind::Gateway, nn("apps", "gw"))
        );
        assert_eq!(
            parent_key(&parent("ls", Some("infra"), Some("ListenerSet")), "apps"),
            (ParentKind::ListenerSet, nn("infra", "ls"))
        );
    }

    #[test]
    fn routes_follow_their_parents_only() {
        let routes = vec![
            route("apps", "a", vec![parent("gw", Some("infra"), None)], vec![]),
            route(
                "apps",
                "b",
                vec![parent("other", Some("infra"), None)],
                vec![],
            ),
            route(
                "apps",
                "c",
                vec![parent("ls", Some("infra"), Some("ListenerSet"))],
                vec![],
            ),
            route("infra", "d", vec![parent("gw", None, None)], vec![]),
        ];
        assert_eq!(
            names(routes_for(&Event::Gateway(nn("infra", "gw")), &routes)),
            vec!["apps/a", "infra/d"]
        );
        assert_eq!(
            names(routes_for(
                &Event::ListenerSet {
                    key: nn("infra", "ls"),
                    parent: nn("infra", "gw")
                },
                &routes
            )),
            vec!["apps/c"]
        );
        // A route naming a ListenerSet does not follow a Gateway of the same name.
        assert!(routes_for(&Event::Gateway(nn("infra", "ls")), &routes).is_empty());
    }

    #[test]
    fn grpc_routes_follow_their_listener_sets() {
        let route = |name: &str, parent: ParentReference| {
            Arc::new(GRPCRoute {
                metadata: meta("apps", name),
                spec: crate::gateway_types::GRPCRouteSpec {
                    hostnames: vec![],
                    parent_refs: vec![parent],
                    rules: vec![],
                },
                status: None,
            })
        };
        let routes = vec![
            route("a", parent("ls", Some("infra"), Some("ListenerSet"))),
            route("b", parent("ls", None, Some("ListenerSet"))),
            route("c", parent("ls", Some("infra"), None)),
        ];
        let event = Event::ListenerSet {
            key: nn("infra", "ls"),
            parent: nn("infra", "gw"),
        };
        assert_eq!(names(routes_for(&event, &routes)), ["apps/a"]);
    }

    #[test]
    fn routes_follow_backend_services_grants_and_their_namespace() {
        let routes = vec![
            route("apps", "same-ns", vec![], vec![backend("svc", None)]),
            route(
                "apps",
                "cross-ns",
                vec![],
                vec![backend("svc", Some("backends"))],
            ),
            route("other", "unrelated", vec![], vec![backend("svc", None)]),
        ];
        assert_eq!(
            names(routes_for(&Event::Service(nn("apps", "svc")), &routes)),
            vec!["apps/same-ns"]
        );
        assert_eq!(
            names(routes_for(&Event::Service(nn("backends", "svc")), &routes)),
            vec!["apps/cross-ns"]
        );
        // Only a route reaching *into* the grant's namespace cares about it.
        assert_eq!(
            names(routes_for(
                &Event::ReferenceGrant {
                    namespace: "backends".into()
                },
                &routes
            )),
            vec!["apps/cross-ns"]
        );
        assert!(
            routes_for(
                &Event::ReferenceGrant {
                    namespace: "apps".into()
                },
                &routes
            )
            .is_empty()
        );
        assert_eq!(
            names(routes_for(&Event::Namespace("other".into()), &routes)),
            vec!["other/unrelated"]
        );
        // Events routes never depend on.
        assert!(routes_for(&Event::Programmed(nn("infra", "gw")), &routes).is_empty());
        assert!(routes_for(&Event::GatewayClass("minkgw".into()), &routes).is_empty());
    }

    fn gateway(ns: &str, name: &str, class: &str) -> Gateway {
        Gateway {
            metadata: meta(ns, name),
            spec: GatewaySpec {
                gateway_class_name: class.into(),
                ..Default::default()
            },
            status: None,
        }
    }

    #[test]
    fn gateways_follow_class_acks_listener_sets_and_routes() {
        let store = ConfigStore::new();
        store.listener_sets.insert(
            nn("infra", "ls"),
            ListenerSetState {
                name: "ls".into(),
                namespace: "infra".into(),
                parent_gateway: nn("infra", "gw"),
                listeners: vec![],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        let gws = vec![
            Arc::new(gateway("infra", "gw", "minkgw")),
            Arc::new(gateway("infra", "foreign", "other")),
        ];
        assert_eq!(
            names(gateways_for(
                &Event::GatewayClass("minkgw".into()),
                &gws,
                &store
            )),
            vec!["infra/gw"]
        );
        assert_eq!(
            names(gateways_for(
                &Event::Programmed(nn("infra", "gw")),
                &gws,
                &store
            )),
            vec!["infra/gw"]
        );
        assert_eq!(
            names(gateways_for(
                &Event::ListenerSet {
                    key: nn("infra", "ls"),
                    parent: nn("infra", "gw")
                },
                &gws,
                &store
            )),
            vec!["infra/gw"]
        );
        // Route parents: Gateways directly, ListenerSets through their parent; deduplicated.
        let ev = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![
                (ParentKind::Gateway, nn("infra", "gw")),
                (ParentKind::ListenerSet, nn("infra", "ls")),
            ],
            backends: vec![],
        };
        assert_eq!(names(gateways_for(&ev, &gws, &store)), vec!["infra/gw"]);
        // A Gateway's own state change is its own reconcile, not a trigger.
        assert!(gateways_for(&Event::Gateway(nn("infra", "gw")), &gws, &store).is_empty());
    }

    #[test]
    fn gateways_follow_grants_in_namespaces_their_tls_refs_reach() {
        let mut gw = gateway("infra", "gw", "minkgw");
        gw.spec.listeners = vec![Listener {
            name: "https".into(),
            port: 443,
            protocol: "HTTPS".into(),
            tls: Some(GatewayTLSConfig {
                mode: None,
                certificate_refs: vec![SecretObjectReference {
                    group: None,
                    kind: None,
                    name: "cert".into(),
                    namespace: Some("certs".into()),
                }],
            }),
            ..Default::default()
        }];
        let mut mtls = gateway("infra", "mtls", "minkgw");
        mtls.spec.tls = Some(GatewayTLS {
            backend: Some(GatewayBackendTLS {
                client_certificate_ref: Some(SecretObjectReference {
                    group: None,
                    kind: None,
                    name: "client".into(),
                    namespace: Some("clients".into()),
                }),
            }),
            frontend: None,
        });
        let plain = gateway("infra", "plain", "minkgw");
        let gws = vec![Arc::new(gw), Arc::new(mtls), Arc::new(plain)];
        let store = ConfigStore::new();
        assert_eq!(
            names(gateways_for(
                &Event::ReferenceGrant {
                    namespace: "certs".into()
                },
                &gws,
                &store
            )),
            vec!["infra/gw"]
        );
        assert_eq!(
            names(gateways_for(
                &Event::ReferenceGrant {
                    namespace: "clients".into()
                },
                &gws,
                &store
            )),
            vec!["infra/mtls"]
        );
        assert!(
            gateways_for(
                &Event::ReferenceGrant {
                    namespace: "infra".into()
                },
                &gws,
                &store
            )
            .is_empty()
        );
    }

    #[test]
    fn gateways_follow_namespace_labels_only_when_they_select_by_label() {
        use crate::gateway_types::{AllowedRoutes, RouteNamespaces};
        let mut selecting = gateway("infra", "sel", "minkgw");
        selecting.spec.listeners = vec![Listener {
            name: "http".into(),
            port: 80,
            protocol: "HTTP".into(),
            allowed_routes: Some(AllowedRoutes {
                namespaces: Some(RouteNamespaces {
                    from: Some("Selector".into()),
                    selector: None,
                }),
                kinds: vec![],
            }),
            ..Default::default()
        }];
        let gws = vec![
            Arc::new(selecting),
            Arc::new(gateway("infra", "plain", "minkgw")),
        ];
        let store = ConfigStore::new();
        assert_eq!(
            names(gateways_for(&Event::Namespace("apps".into()), &gws, &store)),
            vec!["infra/sel"]
        );
    }

    fn listener_set(
        ns: &str,
        name: &str,
        parent_ns: Option<&str>,
        parent: &str,
    ) -> Arc<ListenerSet> {
        Arc::new(ListenerSet {
            metadata: meta(ns, name),
            spec: ListenerSetSpec {
                parent_ref: ParentGatewayReference {
                    group: None,
                    kind: None,
                    name: parent.into(),
                    namespace: parent_ns.map(String::from),
                },
                ..Default::default()
            },
            status: None,
        })
    }

    /// Each ListenerSet with a matching reference in any listener is woken
    /// once, whether or not the Secret exists or a grant permits it.
    #[test]
    fn listener_sets_follow_their_certificate_secrets() {
        let set = |ns: &str, name: &str, listeners: &[Vec<serde_json::Value>]| {
            let mut ls = listener_set(ns, name, Some("infra"), "gw");
            Arc::make_mut(&mut ls).spec.listeners = listeners
                .iter()
                .enumerate()
                .map(|(i, refs)| {
                    serde_json::from_value(serde_json::json!({
                        "name": format!("l{i}"), "port": 443 + i, "protocol": "HTTPS",
                        "tls": {"certificateRefs": refs}
                    }))
                    .unwrap()
                })
                .collect();
            ls
        };
        let cert = |ns: Option<&str>| match ns {
            Some(ns) => serde_json::json!({"name": "cert", "namespace": ns}),
            None => serde_json::json!({"name": "cert"}),
        };
        let other = serde_json::json!({"name": "other"});
        let sets = vec![
            set("certs", "local", &[vec![cert(None)], vec![cert(None)]]),
            set(
                "apps",
                "later-ref",
                &[vec![other.clone()], vec![other, cert(Some("certs"))]],
            ),
            set("apps", "same-name", &[vec![cert(None)]]),
            set(
                "certs",
                "other-kind",
                &[vec![
                    serde_json::json!({"name": "cert", "kind": "ConfigMap"}),
                    serde_json::json!({"name": "cert", "group": "example.com"}),
                ]],
            ),
            set("certs", "no-refs", &[vec![]]),
        ];
        assert_eq!(
            names(listener_sets_for(
                &Event::Secret(nn("certs", "cert")),
                &sets
            )),
            vec!["apps/later-ref", "certs/local"]
        );
        assert_eq!(
            names(listener_sets_for(&Event::Secret(nn("apps", "cert")), &sets)),
            vec!["apps/same-name"]
        );
        assert!(listener_sets_for(&Event::Secret(nn("infra", "cert")), &sets).is_empty());
    }

    #[test]
    fn listener_sets_follow_parent_siblings_and_routes() {
        let sets = vec![
            listener_set("infra", "a", None, "gw"),
            listener_set("apps", "b", Some("infra"), "gw"),
            listener_set("infra", "c", None, "other"),
        ];
        assert_eq!(
            names(listener_sets_for(&Event::Gateway(nn("infra", "gw")), &sets)),
            vec!["apps/b", "infra/a"]
        );
        assert_eq!(
            names(listener_sets_for(
                &Event::Programmed(nn("infra", "gw")),
                &sets
            )),
            vec!["apps/b", "infra/a"]
        );
        // A sibling's change re-evaluates the others on the same parent, never the publisher.
        assert_eq!(
            names(listener_sets_for(
                &Event::ListenerSet {
                    key: nn("infra", "a"),
                    parent: nn("infra", "gw")
                },
                &sets
            )),
            vec!["apps/b"]
        );
        let ev = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![
                (ParentKind::ListenerSet, nn("apps", "b")),
                (ParentKind::Gateway, nn("infra", "a")),
            ],
            backends: vec![],
        };
        assert_eq!(names(listener_sets_for(&ev, &sets)), vec!["apps/b"]);
    }

    #[test]
    fn backend_tls_policies_follow_routes_that_use_their_target() {
        use crate::gateway_types::{
            BackendTLSPolicySpec, BackendTLSPolicyTargetRef, BackendTLSPolicyValidation,
        };
        let policy = Arc::new(BackendTLSPolicy {
            metadata: meta("apps", "tls"),
            spec: BackendTLSPolicySpec {
                target_refs: vec![BackendTLSPolicyTargetRef {
                    group: String::new(),
                    kind: "Service".into(),
                    name: "svc".into(),
                    section_name: None,
                }],
                validation: BackendTLSPolicyValidation::default(),
            },
            status: None,
        });
        let policies = vec![policy];
        let uses = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![],
            backends: vec![nn("apps", "svc")],
        };
        assert_eq!(
            names(backend_tls_policies_for(&uses, &policies)),
            vec!["apps/tls"]
        );
        let other = Event::Route {
            kind: RouteKind::Http,
            key: nn("apps", "r"),
            parents: vec![],
            backends: vec![nn("other", "svc")],
        };
        assert!(backend_tls_policies_for(&other, &policies).is_empty());
    }

    #[tokio::test]
    async fn on_events_maps_events_and_skips_empty_results() {
        use kube::runtime::reflector::store::Writer;
        use kube::runtime::watcher;
        use std::collections::HashSet;

        let store_ = Arc::new(ConfigStore::new());
        // Simulate an event published by an already-running controller before
        // this dependent controller subscribes during startup.
        store_.publish(Event::Namespace("pre-subscription".into()));
        assert_eq!(store_.event_seq(), 1);

        let mut writer = Writer::<HTTPRoute>::default();
        let route: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "namespace": "infra", "name": "r" },
            "spec": {}
        }))
        .unwrap();
        writer.apply_watcher_event(&watcher::Event::Init);
        writer.apply_watcher_event(&watcher::Event::InitApply(route));
        writer.apply_watcher_event(&watcher::Event::InitDone);
        let reader = writer.as_reader();

        let (notifier, ready) = crate::registry::ReflectorReady::pair();
        notifier.mark_ready();
        let sync = crate::registry::ControllerSync::new("HTTPRoute", reader.clone(), ready, true);
        let stream = on_events_tracked(&store_, reader, sync.clone(), |event, _| match event {
            Event::Gateway(gw) => vec![ObjectRef::<HTTPRoute>::new("r").within(&gw.namespace)],
            _ => Vec::new(),
        });

        let initial_keys = HashSet::from([(Some("infra".to_string()), "r".to_string())]);

        // Pre-subscription event_seq=1 must not block wait_initial_settled for an empty initial set.
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            sync.wait_initial_settled(&HashSet::new(), 1),
        )
        .await
        .expect("initial_seq must prevent startup deadlock")
        .unwrap();

        let mut stream = Box::pin(stream);
        store_.publish(Event::Namespace("ignored".into()));
        store_.publish(Event::Gateway(nn("infra", "gw")));
        let got = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("an event must arrive")
            .expect("stream open");
        assert_eq!(got.name, "r");
        assert_eq!(got.namespace.as_deref(), Some("infra"));

        let cur_seq = store_.event_seq();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(80),
                sync.wait_initial_settled(&initial_keys, cur_seq),
            )
            .await
            .is_err(),
            "wait_initial_settled must block until triggered object r settles"
        );

        let tick = sync.next_tick();
        sync.record_settled((Some("infra".to_string()), "r".to_string()), tick);
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            sync.wait_initial_settled(&initial_keys, cur_seq),
        )
        .await
        .expect("wait_initial_settled must finish once r settles")
        .unwrap();

        sync.finish_tracking();
        assert!(!sync.is_tracking());
        assert_eq!(sync.tracked_counts(), None);

        store_.publish(Event::Gateway(nn("infra", "gw")));
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("stream still forwards runtime events after finish_tracking")
            .expect("stream open");
        assert_eq!(
            sync.tracked_counts(),
            None,
            "runtime events after finish_tracking must not repopulate tracking maps"
        );
    }

    #[test]
    fn external_auth_triggers_routes_gateways_listenersets_and_btls() {
        use crate::gateway_types::{
            BackendObjectReference, BackendTLSPolicySpec, BackendTLSPolicyTargetRef,
            BackendTLSPolicyValidation, HTTPExternalAuthFilter, HTTPRouteFilterCRD, HTTPRouteRule,
            Listener, ListenerFilter, ListenerFilters,
        };

        let auth_svc = nn("auth", "ext-auth");
        let ea_filter = HTTPExternalAuthFilter {
            protocol: "GRPC".into(),
            backend_ref: BackendObjectReference {
                group: None,
                kind: Some("Service".into()),
                name: "ext-auth".into(),
                namespace: Some("auth".into()),
                port: Some(9001),
            },
            grpc: None,
            http: None,
            forward_body: None,
        };

        let mut hr = route("apps", "protected", vec![parent("gw", None, None)], vec![]);
        Arc::get_mut(&mut hr).unwrap().spec.rules = vec![HTTPRouteRule {
            matches: vec![],
            filters: vec![HTTPRouteFilterCRD::ExternalAuth {
                external_auth: ea_filter.clone(),
            }],
            backend_refs: vec![],
            timeouts: None,
            retry: None,
        }];
        let routes = vec![
            hr,
            route("apps", "plain", vec![parent("gw", None, None)], vec![]),
        ];
        assert_eq!(
            names(routes_for(&Event::Service(auth_svc.clone()), &routes)),
            vec!["apps/protected"]
        );
        assert_eq!(
            names(routes_for(
                &Event::ReferenceGrant {
                    namespace: "auth".into()
                },
                &routes
            )),
            vec!["apps/protected"]
        );
        assert!(routes_for(&Event::AuthBackends(vec![auth_svc.clone()]), &routes).is_empty());

        let mut gw = gateway("infra", "auth-gw", "minkgw");
        gw.spec.listeners = vec![Listener {
            name: "http".into(),
            port: 80,
            protocol: "HTTP".into(),
            filters: Some(ListenerFilters {
                requests: vec![ListenerFilter {
                    filter_type: "ExternalAuth".into(),
                    external_auth: Some(ea_filter.clone()),
                    extension_ref: None,
                }],
            }),
            ..Default::default()
        }];
        let gws = vec![
            Arc::new(gw),
            Arc::new(gateway("infra", "plain-gw", "minkgw")),
        ];
        let store = ConfigStore::new();
        assert_eq!(
            names(gateways_for(
                &Event::Service(auth_svc.clone()),
                &gws,
                &store
            )),
            vec!["infra/auth-gw"]
        );
        assert_eq!(
            names(gateways_for(
                &Event::ReferenceGrant {
                    namespace: "auth".into()
                },
                &gws,
                &store
            )),
            vec!["infra/auth-gw"]
        );
        assert!(
            gateways_for(&Event::AuthBackends(vec![auth_svc.clone()]), &gws, &store).is_empty()
        );

        let mut ls = listener_set("apps", "auth-ls", Some("infra"), "auth-gw");
        Arc::get_mut(&mut ls).unwrap().spec.listeners = vec![Listener {
            name: "https".into(),
            port: 443,
            protocol: "HTTPS".into(),
            filters: Some(ListenerFilters {
                requests: vec![ListenerFilter {
                    filter_type: "ExternalAuth".into(),
                    external_auth: Some(ea_filter),
                    extension_ref: None,
                }],
            }),
            ..Default::default()
        }];
        let sets = vec![
            ls,
            listener_set("apps", "plain-ls", Some("infra"), "auth-gw"),
        ];
        assert_eq!(
            names(listener_sets_for(&Event::Service(auth_svc.clone()), &sets)),
            vec!["apps/auth-ls"]
        );
        assert_eq!(
            names(listener_sets_for(
                &Event::ReferenceGrant {
                    namespace: "auth".into()
                },
                &sets
            )),
            vec!["apps/auth-ls"]
        );
        assert!(listener_sets_for(&Event::AuthBackends(vec![auth_svc.clone()]), &sets).is_empty());

        let btls = Arc::new(BackendTLSPolicy {
            metadata: meta("auth", "auth-tls"),
            spec: BackendTLSPolicySpec {
                target_refs: vec![BackendTLSPolicyTargetRef {
                    group: String::new(),
                    kind: "Service".into(),
                    name: "ext-auth".into(),
                    section_name: None,
                }],
                validation: BackendTLSPolicyValidation::default(),
            },
            status: None,
        });
        // A policy for another kind of object of that name does not follow it.
        let mut foreign = BackendTLSPolicy::clone(&btls);
        foreign.metadata = meta("auth", "foreign");
        foreign.spec.target_refs[0].group = "example.org".into();
        let policies = vec![btls, Arc::new(foreign)];
        assert_eq!(
            names(backend_tls_policies_for(
                &Event::AuthBackends(vec![auth_svc]),
                &policies
            )),
            vec!["auth/auth-tls"]
        );
        assert!(
            backend_tls_policies_for(
                &Event::AuthBackends(vec![nn("other", "ext-auth")]),
                &policies
            )
            .is_empty()
        );
    }

    #[test]
    fn gateways_policies_routes_and_listenersets_handle_configmap_and_secret_events() {
        use crate::gateway_types::{
            BackendTLSPolicySpec, BackendTLSPolicyTargetRef, BackendTLSPolicyValidation,
            FrontendTLSConfig, FrontendTLSListenerConfig, FrontendTLSValidation, GatewayBackendTLS,
            GatewayTLS, GatewayTLSConfig, Listener, ListenerSetSpec, LocalObjectReference,
            ObjectReference, ParentGatewayReference, SecretObjectReference, TLSPortConfig,
        };

        let store = ConfigStore::new();

        let mut gw_ca = gateway("infra", "gw-ca", "minkgw");
        gw_ca.spec.tls = Some(GatewayTLS {
            frontend: Some(FrontendTLSConfig {
                default: FrontendTLSListenerConfig {
                    validation: Some(FrontendTLSValidation {
                        ca_certificate_refs: vec![ObjectReference {
                            group: String::new(),
                            kind: String::new(),
                            name: "default-ca".into(),
                            namespace: None,
                        }],
                        mode: None,
                    }),
                },
                per_port: vec![TLSPortConfig {
                    port: 8443,
                    tls: FrontendTLSListenerConfig {
                        validation: Some(FrontendTLSValidation {
                            ca_certificate_refs: vec![ObjectReference {
                                group: String::new(),
                                kind: "ConfigMap".into(),
                                name: "port-ca".into(),
                                namespace: Some("certs".into()),
                            }],
                            mode: None,
                        }),
                    },
                }],
            }),
            backend: None,
        });

        let mut gw_backend_secret = gateway("infra", "gw-backend-sec", "minkgw");
        gw_backend_secret.spec.tls = Some(GatewayTLS {
            frontend: None,
            backend: Some(GatewayBackendTLS {
                client_certificate_ref: Some(SecretObjectReference {
                    group: None,
                    kind: None,
                    name: "client-cert".into(),
                    namespace: None,
                }),
            }),
        });

        let mut gw_listener_secret = gateway("infra", "gw-listener-sec", "minkgw");
        gw_listener_secret.spec.listeners = vec![Listener {
            name: "https".into(),
            port: 443,
            protocol: "HTTPS".into(),
            tls: Some(GatewayTLSConfig {
                mode: Some("Terminate".into()),
                certificate_refs: vec![SecretObjectReference {
                    group: None,
                    kind: Some("Secret".into()),
                    name: "serving-cert".into(),
                    namespace: Some("certs".into()),
                }],
            }),
            ..Default::default()
        }];

        let gws = vec![
            Arc::new(gw_ca),
            Arc::new(gw_backend_secret),
            Arc::new(gw_listener_secret),
        ];

        assert_eq!(
            names(gateways_for(
                &Event::ConfigMap(nn("infra", "default-ca")),
                &gws,
                &store
            )),
            vec!["infra/gw-ca"]
        );
        assert_eq!(
            names(gateways_for(
                &Event::ConfigMap(nn("certs", "port-ca")),
                &gws,
                &store
            )),
            vec!["infra/gw-ca"]
        );
        assert!(
            gateways_for(&Event::ConfigMap(nn("other", "default-ca")), &gws, &store).is_empty()
        );

        assert_eq!(
            names(gateways_for(
                &Event::Secret(nn("infra", "client-cert")),
                &gws,
                &store
            )),
            vec!["infra/gw-backend-sec"]
        );
        assert_eq!(
            names(gateways_for(
                &Event::Secret(nn("certs", "serving-cert")),
                &gws,
                &store
            )),
            vec!["infra/gw-listener-sec"]
        );
        assert!(gateways_for(&Event::Secret(nn("infra", "serving-cert")), &gws, &store).is_empty());

        let btls = Arc::new(BackendTLSPolicy {
            metadata: meta("apps", "btls"),
            spec: BackendTLSPolicySpec {
                target_refs: vec![BackendTLSPolicyTargetRef {
                    group: String::new(),
                    kind: "Service".into(),
                    name: "svc".into(),
                    section_name: None,
                }],
                validation: BackendTLSPolicyValidation {
                    ca_certificate_refs: vec![LocalObjectReference {
                        group: String::new(),
                        kind: "ConfigMap".into(),
                        name: "backend-ca".into(),
                    }],
                    hostname: "svc.apps.svc.cluster.local".into(),
                    ..Default::default()
                },
            },
            status: None,
        });
        let policies = vec![btls];
        assert_eq!(
            names(backend_tls_policies_for(
                &Event::ConfigMap(nn("apps", "backend-ca")),
                &policies
            )),
            vec!["apps/btls"]
        );
        assert!(
            backend_tls_policies_for(&Event::ConfigMap(nn("other", "backend-ca")), &policies)
                .is_empty()
        );

        let routes = vec![route(
            "apps",
            "r",
            vec![parent("gw-ca", Some("infra"), None)],
            vec![],
        )];
        assert!(routes_for(&Event::ConfigMap(nn("infra", "default-ca")), &routes).is_empty());
        assert!(routes_for(&Event::Secret(nn("infra", "client-cert")), &routes).is_empty());

        let sets = vec![Arc::new(ListenerSet {
            metadata: meta("apps", "ls"),
            spec: ListenerSetSpec {
                parent_ref: ParentGatewayReference {
                    group: None,
                    kind: None,
                    name: "gw-ca".into(),
                    namespace: Some("infra".into()),
                },
                listeners: vec![Listener {
                    name: "https".into(),
                    port: 443,
                    protocol: "HTTPS".into(),
                    tls: Some(GatewayTLSConfig {
                        mode: Some("Terminate".into()),
                        certificate_refs: vec![SecretObjectReference {
                            group: None,
                            kind: Some("Secret".into()),
                            name: "ls-cert".into(),
                            namespace: Some("certs".into()),
                        }],
                    }),
                    ..Default::default()
                }],
            },
            status: None,
        })];
        assert!(listener_sets_for(&Event::ConfigMap(nn("infra", "default-ca")), &sets).is_empty());
        assert!(listener_sets_for(&Event::Secret(nn("infra", "client-cert")), &sets).is_empty());
        assert_eq!(
            names(listener_sets_for(
                &Event::ReferenceGrant {
                    namespace: "certs".into()
                },
                &sets
            )),
            vec!["apps/ls"]
        );
        assert!(
            listener_sets_for(
                &Event::ReferenceGrant {
                    namespace: "apps".into()
                },
                &sets
            )
            .is_empty()
        );
    }

    #[test]
    fn service_event_wakes_gateways_with_static_address_conflicts() {
        let store = ConfigStore::new();
        let gws = vec![
            Arc::new(gateway("infra", "gw-conflicted", "minkgw")),
            Arc::new(gateway("infra", "gw-healthy", "minkgw")),
        ];
        store
            .static_address_conflicts
            .insert(nn("infra", "gw-conflicted"), (2, 1));

        let mut rx = store.events.subscribe();
        assert!(!crate::reconcilers::service::forget(
            &store,
            "other-ns",
            "competing-svc"
        ));
        let (_, ev) = rx
            .try_recv()
            .expect("portless Service forget must publish Event::Service while conflict is active");
        assert_eq!(ev, Event::Service(nn("other-ns", "competing-svc")));

        assert_eq!(
            names(gateways_for(&ev, &gws, &store)),
            vec!["infra/gw-conflicted"]
        );

        store
            .static_address_conflicts
            .remove(&nn("infra", "gw-conflicted"));
        assert!(gateways_for(&ev, &gws, &store).is_empty());
        assert!(!crate::reconcilers::service::forget(
            &store,
            "other-ns",
            "unrelated"
        ));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn parents_synced_wakes_only_routes() {
        let store = ConfigStore::new();
        let routes = vec![route(
            "apps",
            "r",
            vec![ParentReference {
                name: "gw".into(),
                ..Default::default()
            }],
            vec![],
        )];
        let gws = vec![Arc::new(gateway("infra", "gw", "minkgw"))];
        let gcs = vec![Arc::new(
            serde_json::from_value::<crate::gateway_types::GatewayClass>(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": { "name": "minkgw" },
                "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
            }))
            .unwrap(),
        )];
        let sets = vec![Arc::new(ListenerSet {
            metadata: meta("apps", "ls"),
            spec: ListenerSetSpec {
                parent_ref: ParentGatewayReference {
                    group: None,
                    kind: None,
                    name: "gw".into(),
                    namespace: Some("infra".into()),
                },
                listeners: vec![],
            },
            status: None,
        })];
        let policies = vec![Arc::new(
            serde_json::from_value::<BackendTLSPolicy>(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": { "name": "p", "namespace": "apps" },
                "spec": {
                    "targetRefs": [{ "group": "", "kind": "Service", "name": "svc" }],
                    "validation": { "hostname": "svc.example" }
                }
            }))
            .unwrap(),
        )];

        assert_eq!(
            names(routes_for(&Event::ParentsSynced, &routes)),
            vec!["apps/r"]
        );
        assert!(gateway_classes_for(&Event::ParentsSynced, &gcs, "minkgw").is_empty());
        assert!(gateways_for(&Event::ParentsSynced, &gws, &store).is_empty());
        assert!(listener_sets_for(&Event::ParentsSynced, &sets).is_empty());
        assert!(backend_tls_policies_for(&Event::ParentsSynced, &policies).is_empty());
    }

    fn make_eps(gw_ns: &str, gw_name: &str) -> EndpointSlice {
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: Some(gw_ns.to_string()),
                name: Some("svc-abc".to_string()),
                labels: Some(BTreeMap::from([
                    (
                        crate::reconcilers::provisioner::LABEL_GATEWAY_NAME.to_string(),
                        crate::reconcilers::provisioner::label_gateway_name(gw_name),
                    ),
                    (
                        crate::reconcilers::provisioner::LABEL_GATEWAY_NAMESPACE.to_string(),
                        gw_ns.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn gateways_for_endpointslice_maps_253_char_names_and_avoids_snapshots_otherwise() {
        let long_name = format!("{}.{}", "g".repeat(126), "h".repeat(126));
        assert_eq!(long_name.len(), 253);

        let gws = vec![
            Arc::new(gateway("infra", "short-gw", "minkgw")),
            Arc::new(gateway("infra", &long_name, "minkgw")),
            Arc::new(gateway("other", &long_name, "minkgw")),
        ];

        let snapshot_calls = AtomicUsize::new(0);
        let load = || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            gws.clone()
        };

        // Unrelated EndpointSlice without minkgw labels returns nothing and
        // never snapshots the Gateway reflector cache.
        let unrelated = EndpointSlice::default();
        assert!(gateways_for_endpointslice(&unrelated, load).is_empty());
        assert_eq!(snapshot_calls.load(Ordering::SeqCst), 0);

        // Literal short Gateway name resolves in O(1) without snapshotting.
        let eps_short = make_eps("infra", "short-gw");
        let refs = gateways_for_endpointslice(&eps_short, load);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, "short-gw");
        assert_eq!(refs[0].namespace.as_deref(), Some("infra"));
        assert_eq!(snapshot_calls.load(Ordering::SeqCst), 0);

        // Encoded 253-char Gateway label consults the reflector and resolves to
        // the exact full Gateway name in the matching namespace.
        let eps_long = make_eps("infra", &long_name);
        let refs = gateways_for_endpointslice(&eps_long, load);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, long_name);
        assert_eq!(refs[0].namespace.as_deref(), Some("infra"));
        assert_eq!(snapshot_calls.load(Ordering::SeqCst), 1);

        // Encoded label with no matching cached Gateway yet returns empty
        // rather than fabricating a nonexistent ObjectRef with `_`.
        assert!(gateways_for_endpointslice(&eps_long, Vec::new).is_empty());
    }
}
