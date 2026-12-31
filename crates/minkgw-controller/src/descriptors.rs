//! Single controller descriptor table shared by `main.rs`, `prune.rs`, and the
//! ESR model harness (`esr_model::kinds`, MIP-0003 §6.3).

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dashmap::DashMap;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Resource;
use kube::api::Api;
use kube::runtime::controller::Action;
use kube::runtime::reflector::{ObjectRef, Store};
use serde::de::DeserializeOwned;

use crate::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant,
    TCPRoute, TLSRoute, UDPRoute,
};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{self, ReconcileContext, ReconcileError};
use crate::registry::{
    ControllerSync, Gone, TrimFn, controller, evict_by_key, spawn_shutdown,
    spawn_with_sync_shutdown, spec_controller, watch_cache_then,
};
use crate::shutdown::LeaderShutdown;
use crate::store::{ConfigStore, Event, NamespacedName, RouteKind};
use crate::triggers::{
    backend_tls_policies_for, backend_tls_policy_references_ca_config_map,
    gateway_class_references_config_map, gateway_classes_for, gateway_references_ca_config_map,
    gateway_references_client_cert_secret, gateway_references_listener_cert_secret, gateways_for,
    gateways_for_endpointslice, listener_sets_for, on_events_tracked, routes_for,
};

/// Every Kubernetes controller kind managed by `minkgw-controller`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ControllerKind {
    GatewayClass,
    Gateway,
    ListenerSet,
    HttpRoute,
    GrpcRoute,
    TlsRoute,
    TcpRoute,
    UdpRoute,
    Namespace,
    ReferenceGrant,
    EndpointSlice,
    Service,
    BackendTLSPolicy,
    ConfigMap,
    Secret,
}

impl ControllerKind {
    /// All 15 production controllers in startup/wiring order.
    pub const ALL: &'static [Self] = &[
        Self::GatewayClass,
        Self::Gateway,
        Self::ListenerSet,
        Self::HttpRoute,
        Self::GrpcRoute,
        Self::TlsRoute,
        Self::TcpRoute,
        Self::UdpRoute,
        Self::Namespace,
        Self::ReferenceGrant,
        Self::EndpointSlice,
        Self::Service,
        Self::BackendTLSPolicy,
        Self::ConfigMap,
        Self::Secret,
    ];

    pub fn of_resource(resource: &str) -> Option<Self> {
        match resource {
            "gatewayclasses" => Some(Self::GatewayClass),
            "gateways" => Some(Self::Gateway),
            "listenersets" => Some(Self::ListenerSet),
            "httproutes" => Some(Self::HttpRoute),
            "grpcroutes" => Some(Self::GrpcRoute),
            "tlsroutes" => Some(Self::TlsRoute),
            "tcproutes" => Some(Self::TcpRoute),
            "udproutes" => Some(Self::UdpRoute),
            "namespaces" => Some(Self::Namespace),
            "referencegrants" => Some(Self::ReferenceGrant),
            "endpointslices" => Some(Self::EndpointSlice),
            "services" => Some(Self::Service),
            "backendtlspolicies" => Some(Self::BackendTLSPolicy),
            "configmaps" => Some(Self::ConfigMap),
            "secrets" => Some(Self::Secret),
            _ => None,
        }
    }

    pub const fn resource(self) -> &'static str {
        match self {
            Self::GatewayClass => "gatewayclasses",
            Self::Gateway => "gateways",
            Self::ListenerSet => "listenersets",
            Self::HttpRoute => "httproutes",
            Self::GrpcRoute => "grpcroutes",
            Self::TlsRoute => "tlsroutes",
            Self::TcpRoute => "tcproutes",
            Self::UdpRoute => "udproutes",
            Self::Namespace => "namespaces",
            Self::ReferenceGrant => "referencegrants",
            Self::EndpointSlice => "endpointslices",
            Self::Service => "services",
            Self::BackendTLSPolicy => "backendtlspolicies",
            Self::ConfigMap => "configmaps",
            Self::Secret => "secrets",
        }
    }

    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::GatewayClass => "GatewayClass",
            Self::Gateway => "Gateway",
            Self::ListenerSet => "ListenerSet",
            Self::HttpRoute => "HTTPRoute",
            Self::GrpcRoute => "GRPCRoute",
            Self::TlsRoute => "TLSRoute",
            Self::TcpRoute => "TCPRoute",
            Self::UdpRoute => "UDPRoute",
            Self::Namespace => "Namespace",
            Self::ReferenceGrant => "ReferenceGrant",
            Self::EndpointSlice => "EndpointSlice",
            Self::Service => "Service",
            Self::BackendTLSPolicy => "BackendTLSPolicy",
            Self::ConfigMap => "ConfigMap",
            Self::Secret => "Secret",
        }
    }
}

/// Owned child resources watched via `Controller::owns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnedResource {
    Service,
    Deployment,
}

/// Scope of an auxiliary `watch_cache_then` Kubernetes API watch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchScope {
    All,
    ControllerNamespace,
}

pub type ReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Action, ReconcileError>> + Send + 'a>>;

/// Maps a store event and reflector cache to dependent `ObjectRef`s.
pub type TriggerFn<K> = fn(&Event, &[Arc<K>], &ConfigStore, &str) -> Vec<ObjectRef<K>>;

/// Maps a watched auxiliary resource event to dependent `ObjectRef`s.
/// The cache loader is only invoked when the mapper needs to scan cached objects.
pub type CacheWatchMapFn<K, W> =
    fn(&W, &dyn Fn() -> Vec<Arc<K>>, &ConfigStore, &DataplaneTemplate, &str) -> Vec<ObjectRef<K>>;

/// Returns keys currently stored in `ConfigStore` for a prunable kind.
pub type StoredKeysFn = fn(&ConfigStore) -> Vec<(String, String)>;

/// Race-safe absence-revalidating eviction hook used by `PruneReaders::prune`.
pub type EvictIfAbsentFn = fn(&ConfigStore, &str, &str, &mut dyn FnMut() -> bool) -> bool;

/// Store cache update invoked by `watch_cache_then` on apply.
pub type CacheApplyFn<K> = fn(&K, &ConfigStore) -> Result<(), ReconcileError>;

/// Describes one controller's `reconcile_on(watch_cache_then(...))` watch.
pub struct CacheWatch<K: Resource<DynamicType = ()> + 'static, W: 'static> {
    pub scope: WatchScope,
    pub map: CacheWatchMapFn<K, W>,
}

/// Declarative wiring for one controller kind, consumed by `main.rs`,
/// `prune.rs`, and `esr_model`.
pub struct KindDescriptor<K: Resource<DynamicType = ()> + 'static> {
    pub controller_kind: ControllerKind,
    pub kind: &'static str,
    pub resource: &'static str,
    /// `registry::spec_controller` (`true`) or `registry::controller` (`false`).
    pub spec_filter: bool,
    pub owns: &'static [OwnedResource],
    pub triggers: Option<TriggerFn<K>>,
    pub reconcile:
        for<'a> fn(Arc<K>, Arc<ReconcileContext>, &'a DataplaneTemplate) -> ReconcileFuture<'a>,
    /// Eviction hook shared by `ObjectNotFound` and `PruneReaders::prune`.
    /// Arguments: `(store, namespace, name, lkg_ns)`.
    pub gone: fn(&ConfigStore, Option<&str>, &str, &str) -> bool,
    /// Keys currently held in `ConfigStore` for this kind, or `None` when
    /// `PruneReaders` does not prune the kind.
    pub stored_keys: Option<StoredKeysFn>,
    /// Optional race-safe absence revalidation used by `PruneReaders::prune`
    /// (`Service` and `EndpointSlice`).
    pub evict_if_absent: Option<EvictIfAbsentFn>,
    /// Removes what nothing reads from an object, before it is kept in memory
    /// (`ConfigMap`, `Secret`).
    pub trim: Option<TrimFn<K>>,
    /// Store cache update invoked by `watch_cache_then` on apply (`ConfigMap`,
    /// `Secret`, `EndpointSlice`).
    pub cache_apply: Option<CacheApplyFn<K>>,
    pub config_map_watch: Option<CacheWatch<K, ConfigMap>>,
    pub secret_watch: Option<CacheWatch<K, Secret>>,
    pub endpoint_slice_watch: Option<CacheWatch<K, EndpointSlice>>,
}

/// Returns `(owner_kind_name, ControllerKind)` pairs woken when `kind` changes
/// (the inverse of `KindDescriptor::owns`).
pub fn owners_of(kind: ControllerKind) -> &'static [(&'static str, ControllerKind)] {
    match kind {
        ControllerKind::Service if GATEWAY.owns.contains(&OwnedResource::Service) => {
            &[("Gateway", ControllerKind::Gateway)]
        }
        _ => &[],
    }
}

/// Lazy reflector readers passed to [`dependents_for_config_map`],
/// [`dependents_for_secret`], and [`dependents_for_endpoint_slice`].
pub struct WatchDependentCaches<'a> {
    pub gateway_classes: &'a (dyn Fn() -> Vec<Arc<GatewayClass>> + 'a),
    pub gateways: &'a (dyn Fn() -> Vec<Arc<Gateway>> + 'a),
    pub backend_tls_policies: &'a (dyn Fn() -> Vec<Arc<BackendTLSPolicy>> + 'a),
    pub template: &'a DataplaneTemplate,
    pub lkg_ns: &'a str,
}

fn push_refs<K: Resource<DynamicType = ()>>(
    out: &mut Vec<(ControllerKind, (String, String))>,
    kind: ControllerKind,
    refs: Vec<ObjectRef<K>>,
) {
    for r in refs {
        out.push((kind, (r.namespace.unwrap_or_default(), r.name)));
    }
}

/// Fan out a `ConfigMap` watch event across every descriptor's `config_map_watch`.
pub fn dependents_for_config_map(
    cm: &ConfigMap,
    store: &ConfigStore,
    caches: &WatchDependentCaches<'_>,
) -> Vec<(ControllerKind, (String, String))> {
    let mut out = Vec::new();
    if let Some(watch) = &GATEWAY_CLASS.config_map_watch {
        push_refs(
            &mut out,
            ControllerKind::GatewayClass,
            (watch.map)(
                cm,
                caches.gateway_classes,
                store,
                caches.template,
                caches.lkg_ns,
            ),
        );
    }
    if let Some(watch) = &GATEWAY.config_map_watch {
        push_refs(
            &mut out,
            ControllerKind::Gateway,
            (watch.map)(cm, caches.gateways, store, caches.template, caches.lkg_ns),
        );
    }
    if let Some(watch) = &BACKEND_TLS_POLICY.config_map_watch {
        push_refs(
            &mut out,
            ControllerKind::BackendTLSPolicy,
            (watch.map)(
                cm,
                caches.backend_tls_policies,
                store,
                caches.template,
                caches.lkg_ns,
            ),
        );
    }
    out
}

/// Fan out a `Secret` watch event across every descriptor's `secret_watch`.
pub fn dependents_for_secret(
    secret: &Secret,
    store: &ConfigStore,
    caches: &WatchDependentCaches<'_>,
) -> Vec<(ControllerKind, (String, String))> {
    let mut out = Vec::new();
    if let Some(watch) = &GATEWAY_CLASS.secret_watch {
        push_refs(
            &mut out,
            ControllerKind::GatewayClass,
            (watch.map)(
                secret,
                caches.gateway_classes,
                store,
                caches.template,
                caches.lkg_ns,
            ),
        );
    }
    if let Some(watch) = &GATEWAY.secret_watch {
        push_refs(
            &mut out,
            ControllerKind::Gateway,
            (watch.map)(
                secret,
                caches.gateways,
                store,
                caches.template,
                caches.lkg_ns,
            ),
        );
    }
    out
}

/// Fan out an `EndpointSlice` watch event across every descriptor's `endpoint_slice_watch`.
pub fn dependents_for_endpoint_slice(
    eps: &EndpointSlice,
    store: &ConfigStore,
    caches: &WatchDependentCaches<'_>,
) -> Vec<(ControllerKind, (String, String))> {
    let mut out = Vec::new();
    if let Some(watch) = &GATEWAY.endpoint_slice_watch {
        push_refs(
            &mut out,
            ControllerKind::Gateway,
            (watch.map)(eps, caches.gateways, store, caches.template, caches.lkg_ns),
        );
    }
    out
}

fn ns_name_keys<V>(map: &DashMap<NamespacedName, V>) -> Vec<(String, String)> {
    map.iter()
        .map(|e| (e.key().namespace.clone(), e.key().name.clone()))
        .collect()
}

fn nn(ns: Option<&str>, name: &str) -> NamespacedName {
    NamespacedName {
        namespace: ns.unwrap_or_default().to_string(),
        name: name.to_string(),
    }
}

fn reconcile_gateway_class_fut<'a>(
    gc: Arc<GatewayClass>,
    ctx: Arc<ReconcileContext>,
    template: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(
        reconcilers::gateway_class::reconcile_gateway_class_with_support(
            gc,
            ctx,
            &template.controller_namespace,
            crate::tls_policy::CONTROLLER_SUPPORTS_ENFORCE,
        ),
    )
}

fn reconcile_gateway_fut<'a>(
    gw: Arc<Gateway>,
    ctx: Arc<ReconcileContext>,
    template: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::gateway::reconcile_gateway_with_template(
        gw, ctx, template,
    ))
}

fn reconcile_listener_set_fut<'a>(
    ls: Arc<ListenerSet>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::listener_set::reconcile_listener_set(ls, ctx))
}

fn reconcile_http_route_fut<'a>(
    route: Arc<HTTPRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::http_route::reconcile_http_route(route, ctx))
}

fn reconcile_grpc_route_fut<'a>(
    route: Arc<GRPCRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::grpc_route::reconcile_grpc_route(route, ctx))
}

fn reconcile_tls_route_fut<'a>(
    route: Arc<TLSRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::tls_route::reconcile_tls_route(route, ctx))
}

fn reconcile_tcp_route_fut<'a>(
    route: Arc<TCPRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::l4_route::reconcile_l4_route::<TCPRoute>(
        route, ctx,
    ))
}

fn reconcile_udp_route_fut<'a>(
    route: Arc<UDPRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::l4_route::reconcile_l4_route::<UDPRoute>(
        route, ctx,
    ))
}

fn reconcile_namespace_fut<'a>(
    ns: Arc<Namespace>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::namespace::reconcile_namespace(ns, ctx))
}

fn reconcile_reference_grant_fut<'a>(
    grant: Arc<ReferenceGrant>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::reference_grant::reconcile_reference_grant(
        grant, ctx,
    ))
}

fn reconcile_endpoint_slice_fut<'a>(
    eps: Arc<EndpointSlice>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::endpointslice::reconcile_endpointslice(
        eps, ctx,
    ))
}

fn reconcile_service_fut<'a>(
    svc: Arc<Service>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::service::reconcile_service(svc, ctx))
}

fn reconcile_backend_tls_policy_fut<'a>(
    policy: Arc<BackendTLSPolicy>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::backend_tls_policy::reconcile_backend_tls_policy(policy, ctx))
}

fn reconcile_config_map_fut<'a>(
    cm: Arc<ConfigMap>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::configmap::reconcile_configmap(cm, ctx))
}

fn reconcile_secret_fut<'a>(
    secret: Arc<Secret>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::secret::reconcile_secret(secret, ctx))
}

pub static GATEWAY_CLASS: KindDescriptor<GatewayClass> = KindDescriptor {
    controller_kind: ControllerKind::GatewayClass,
    kind: "GatewayClass",
    resource: "gatewayclasses",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, lkg_ns| gateway_classes_for(event, cache, lkg_ns)),
    reconcile: reconcile_gateway_class_fut,
    gone: |store, _, name, lkg_ns| reconcilers::gateway_class::on_deleted(store, name, lkg_ns),
    stored_keys: Some(|store| {
        store
            .gateway_classes
            .iter()
            .map(|e| (String::new(), e.key().clone()))
            .collect()
    }),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: Some(CacheWatch {
        scope: WatchScope::All,
        map: |cm, load_gcs, _, _, _| {
            let (Some(ns), Some(name)) = (
                cm.metadata.namespace.as_deref(),
                cm.metadata.name.as_deref(),
            ) else {
                return Vec::new();
            };
            load_gcs()
                .iter()
                .filter(|gc| gateway_class_references_config_map(gc, ns, name))
                .map(|gc| ObjectRef::from_obj(gc.as_ref()))
                .collect()
        },
    }),
    secret_watch: Some(CacheWatch {
        scope: WatchScope::ControllerNamespace,
        map: |sec, load_gcs, store, _, lkg_ns| {
            if sec.metadata.namespace.as_deref() != Some(lkg_ns)
                || sec.metadata.name.as_deref() != Some(crate::tls_policy::LKG_SECRET_NAME)
            {
                return Vec::new();
            }
            reconcilers::gateway_class::refresh_deleted_classes_from_lkg(store, lkg_ns);
            load_gcs()
                .iter()
                .map(|gc| ObjectRef::from_obj(gc.as_ref()))
                .collect()
        },
    }),
    endpoint_slice_watch: None,
};

pub static GATEWAY: KindDescriptor<Gateway> = KindDescriptor {
    controller_kind: ControllerKind::Gateway,
    kind: "Gateway",
    resource: "gateways",
    spec_filter: true,
    owns: &[OwnedResource::Service, OwnedResource::Deployment],
    triggers: Some(|event, cache, store, _| gateways_for(event, cache, store)),
    reconcile: reconcile_gateway_fut,
    gone: |store, ns, name, _| store.evict_gateway(&nn(ns, name)),
    stored_keys: Some(|store| ns_name_keys(&store.gateways)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: Some(CacheWatch {
        scope: WatchScope::All,
        map: |cm, load_gws, _, _, _| {
            let (Some(ns), Some(name)) = (
                cm.metadata.namespace.as_deref(),
                cm.metadata.name.as_deref(),
            ) else {
                return Vec::new();
            };
            load_gws()
                .iter()
                .filter(|gw| gateway_references_ca_config_map(gw, ns, name))
                .map(|gw| ObjectRef::from_obj(gw.as_ref()))
                .collect()
        },
    }),
    secret_watch: Some(CacheWatch {
        scope: WatchScope::All,
        map: |secret, load_gws, _, template, _| {
            let (Some(ns), Some(name)) = (
                secret.metadata.namespace.as_deref(),
                secret.metadata.name.as_deref(),
            ) else {
                return Vec::new();
            };
            let tls_source = template.is_grpc_tls_source(ns, name);
            load_gws()
                .iter()
                .filter(|gw| {
                    tls_source
                        || gateway_references_client_cert_secret(gw, ns, name)
                        || gateway_references_listener_cert_secret(gw, ns, name)
                })
                .map(|gw| ObjectRef::from_obj(gw.as_ref()))
                .collect()
        },
    }),
    endpoint_slice_watch: Some(CacheWatch {
        scope: WatchScope::All,
        map: |eps, load_gws, _, _, _| gateways_for_endpointslice(eps, load_gws),
    }),
};

pub static LISTENER_SET: KindDescriptor<ListenerSet> = KindDescriptor {
    controller_kind: ControllerKind::ListenerSet,
    kind: "ListenerSet",
    resource: "listenersets",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| listener_sets_for(event, cache)),
    reconcile: reconcile_listener_set_fut,
    gone: |store, ns, name, _| store.evict_listener_set(&nn(ns, name)),
    stored_keys: Some(|store| ns_name_keys(&store.listener_sets)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static HTTP_ROUTE: KindDescriptor<HTTPRoute> = KindDescriptor {
    controller_kind: ControllerKind::HttpRoute,
    kind: "HTTPRoute",
    resource: "httproutes",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| routes_for(event, cache)),
    reconcile: reconcile_http_route_fut,
    gone: |store, ns, name, _| {
        reconcilers::remove_route(store, &store.http_routes, RouteKind::Http, &nn(ns, name))
    },
    stored_keys: Some(|store| ns_name_keys(&store.http_routes)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static GRPC_ROUTE: KindDescriptor<GRPCRoute> = KindDescriptor {
    controller_kind: ControllerKind::GrpcRoute,
    kind: "GRPCRoute",
    resource: "grpcroutes",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| routes_for(event, cache)),
    reconcile: reconcile_grpc_route_fut,
    gone: |store, ns, name, _| {
        reconcilers::remove_route(store, &store.grpc_routes, RouteKind::Grpc, &nn(ns, name))
    },
    stored_keys: Some(|store| ns_name_keys(&store.grpc_routes)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static TLS_ROUTE: KindDescriptor<TLSRoute> = KindDescriptor {
    controller_kind: ControllerKind::TlsRoute,
    kind: "TLSRoute",
    resource: "tlsroutes",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| routes_for(event, cache)),
    reconcile: reconcile_tls_route_fut,
    gone: |store, ns, name, _| {
        reconcilers::remove_route(store, &store.tls_routes, RouteKind::Tls, &nn(ns, name))
    },
    stored_keys: Some(|store| ns_name_keys(&store.tls_routes)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static TCP_ROUTE: KindDescriptor<TCPRoute> = KindDescriptor {
    controller_kind: ControllerKind::TcpRoute,
    kind: "TCPRoute",
    resource: "tcproutes",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| routes_for(event, cache)),
    reconcile: reconcile_tcp_route_fut,
    gone: |store, ns, name, _| {
        reconcilers::remove_route(store, &store.tcp_routes, RouteKind::Tcp, &nn(ns, name))
    },
    stored_keys: Some(|store| ns_name_keys(&store.tcp_routes)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static UDP_ROUTE: KindDescriptor<UDPRoute> = KindDescriptor {
    controller_kind: ControllerKind::UdpRoute,
    kind: "UDPRoute",
    resource: "udproutes",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| routes_for(event, cache)),
    reconcile: reconcile_udp_route_fut,
    gone: |store, ns, name, _| {
        reconcilers::remove_route(store, &store.udp_routes, RouteKind::Udp, &nn(ns, name))
    },
    stored_keys: Some(|store| ns_name_keys(&store.udp_routes)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static NAMESPACE: KindDescriptor<Namespace> = KindDescriptor {
    controller_kind: ControllerKind::Namespace,
    kind: "Namespace",
    resource: "namespaces",
    spec_filter: false,
    owns: &[],
    triggers: None,
    reconcile: reconcile_namespace_fut,
    gone: |store, _, name, _| reconcilers::namespace::forget(store, name),
    // `PruneReaders` does not hold a `Namespace` reflector store.
    stored_keys: None,
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static REFERENCE_GRANT: KindDescriptor<ReferenceGrant> = KindDescriptor {
    controller_kind: ControllerKind::ReferenceGrant,
    kind: "ReferenceGrant",
    resource: "referencegrants",
    spec_filter: false,
    owns: &[],
    triggers: None,
    reconcile: reconcile_reference_grant_fut,
    gone: |store, ns, name, _| store.evict_reference_grant(&nn(ns, name)),
    stored_keys: Some(|store| ns_name_keys(&store.reference_grants)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static ENDPOINT_SLICE: KindDescriptor<EndpointSlice> = KindDescriptor {
    controller_kind: ControllerKind::EndpointSlice,
    kind: "EndpointSlice",
    resource: "endpointslices",
    spec_filter: false,
    owns: &[],
    triggers: None,
    reconcile: reconcile_endpoint_slice_fut,
    gone: |store, ns, name, _| store.evict_endpointslice(ns.unwrap_or_default(), name),
    stored_keys: Some(|store| {
        store
            .endpointslice_service
            .iter()
            .map(|e| e.key().clone())
            .collect()
    }),
    evict_if_absent: Some(|store, ns, name, is_absent| {
        store.evict_endpointslice_if_absent(ns, name, is_absent)
    }),
    trim: None,
    cache_apply: Some(reconcilers::endpointslice::reconcile_endpointslice_inner),
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static SERVICE: KindDescriptor<Service> = KindDescriptor {
    controller_kind: ControllerKind::Service,
    kind: "Service",
    resource: "services",
    spec_filter: false,
    owns: &[],
    triggers: None,
    reconcile: reconcile_service_fut,
    gone: |store, ns, name, _| reconcilers::service::forget(store, ns.unwrap_or_default(), name),
    stored_keys: Some(|store| {
        let mut keys = std::collections::HashSet::new();
        for entry in store.live_services.iter() {
            keys.insert(entry.key().clone());
        }
        for key in store
            .service_published_ports
            .iter()
            .map(|e| e.key().clone())
            .chain(
                store
                    .service_port_map
                    .iter()
                    .map(|e| (e.key().namespace.clone(), e.key().name.clone())),
            )
            .chain(
                store
                    .service_app_protocols
                    .iter()
                    .map(|e| (e.key().namespace.clone(), e.key().name.clone())),
            )
            .chain(
                store
                    .service_port_names
                    .iter()
                    .map(|e| (e.key().namespace.clone(), e.key().name.clone())),
            )
        {
            keys.insert(key);
        }
        keys.into_iter().collect()
    }),
    evict_if_absent: Some(|store, ns, name, is_absent| {
        reconcilers::service::forget_if_absent(store, ns, name, is_absent)
    }),
    trim: None,
    cache_apply: None,
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static BACKEND_TLS_POLICY: KindDescriptor<BackendTLSPolicy> = KindDescriptor {
    controller_kind: ControllerKind::BackendTLSPolicy,
    kind: "BackendTLSPolicy",
    resource: "backendtlspolicies",
    spec_filter: true,
    owns: &[],
    triggers: Some(|event, cache, _, _| backend_tls_policies_for(event, cache)),
    reconcile: reconcile_backend_tls_policy_fut,
    gone: |store, ns, name, _| {
        reconcilers::policy_common::remove_policy(
            store,
            "BackendTLSPolicy",
            &store.backend_tls_policies,
            &nn(ns, name),
        )
    },
    stored_keys: Some(|store| ns_name_keys(&store.backend_tls_policies)),
    evict_if_absent: None,
    trim: None,
    cache_apply: None,
    config_map_watch: Some(CacheWatch {
        scope: WatchScope::All,
        map: |cm, load_policies, _, _, _| {
            let (Some(ns), Some(name)) = (
                cm.metadata.namespace.as_deref(),
                cm.metadata.name.as_deref(),
            ) else {
                return Vec::new();
            };
            load_policies()
                .iter()
                .filter(|p| backend_tls_policy_references_ca_config_map(p, ns, name))
                .map(|p| ObjectRef::from_obj(p.as_ref()))
                .collect()
        },
    }),
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static CONFIG_MAP: KindDescriptor<ConfigMap> = KindDescriptor {
    controller_kind: ControllerKind::ConfigMap,
    kind: "ConfigMap",
    resource: "configmaps",
    spec_filter: false,
    owns: &[],
    triggers: None,
    reconcile: reconcile_config_map_fut,
    gone: |store, ns, name, _| store.evict_config_map(&nn(ns, name)),
    stored_keys: Some(|store| ns_name_keys(&store.config_maps)),
    evict_if_absent: None,
    trim: Some(reconcilers::configmap::trim),
    cache_apply: Some(reconcilers::configmap::reconcile_configmap_inner),
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

pub static SECRET: KindDescriptor<Secret> = KindDescriptor {
    controller_kind: ControllerKind::Secret,
    kind: "Secret",
    resource: "secrets",
    spec_filter: false,
    owns: &[],
    triggers: None,
    reconcile: reconcile_secret_fut,
    gone: |store, ns, name, lkg_ns| {
        let key = nn(ns, name);
        let evicted = store.evict_secret(&key);
        if evicted && key.namespace == lkg_ns && key.name == crate::tls_policy::LKG_SECRET_NAME {
            reconcilers::gateway_class::refresh_deleted_classes_from_lkg(store, lkg_ns);
        }
        evicted
    },
    stored_keys: Some(|store| ns_name_keys(&store.secrets)),
    evict_if_absent: None,
    trim: Some(reconcilers::secret::trim),
    cache_apply: Some(reconcilers::secret::reconcile_inner),
    config_map_watch: None,
    secret_watch: None,
    endpoint_slice_watch: None,
};

/// Spawn a production controller directly from its [`KindDescriptor`].
pub fn spawn_controller<K>(
    desc: &'static KindDescriptor<K>,
    client: &kube::Client,
    ctx: &Arc<ReconcileContext>,
    lkg_ns: &str,
    shutdown: LeaderShutdown,
) -> (Store<K>, ControllerSync, tokio::task::JoinHandle<()>)
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone + Debug + Send + Sync + 'static,
{
    let (mut ctrl, ready) = if desc.spec_filter {
        spec_controller::<K>(client, &ctx.store)
    } else {
        controller(client, desc.trim.map(|trim| (trim, lkg_ns)))
    };

    for owned in desc.owns {
        ctrl = match owned {
            OwnedResource::Service => {
                ctrl.owns(Api::<Service>::all(client.clone()), Default::default())
            }
            OwnedResource::Deployment => {
                ctrl.owns(Api::<Deployment>::all(client.clone()), Default::default())
            }
        };
    }

    let lkg_ns_owned = lkg_ns.to_string();
    if let Some(watch) = &desc.config_map_watch {
        let api = match watch.scope {
            WatchScope::All => Api::<ConfigMap>::all(client.clone()),
            WatchScope::ControllerNamespace => Api::<ConfigMap>::namespaced(client.clone(), lkg_ns),
        };
        let reader = ctrl.store();
        let store = Arc::clone(&ctx.store);
        let lkg_ns_cb = lkg_ns_owned.clone();
        let map_fn = watch.map;
        ctrl = ctrl.reconcile_on(watch_cache_then(
            api,
            CONFIG_MAP.trim.map(|trim| (trim, lkg_ns)),
            ctx.store.clone(),
            reconcilers::configmap::reconcile_configmap_inner,
            |cm, s| evict_by_key(cm, |k| s.evict_config_map(k)),
            move |cm| {
                map_fn(
                    cm,
                    &|| reader.state(),
                    &store,
                    reconcilers::gateway::dataplane_template(),
                    &lkg_ns_cb,
                )
            },
        ));
    }

    if let Some(watch) = &desc.secret_watch {
        let api = match watch.scope {
            WatchScope::All => Api::<Secret>::all(client.clone()),
            WatchScope::ControllerNamespace => Api::<Secret>::namespaced(client.clone(), lkg_ns),
        };
        let reader = ctrl.store();
        let store = Arc::clone(&ctx.store);
        let lkg_ns_cb = lkg_ns_owned.clone();
        let map_fn = watch.map;
        ctrl = ctrl.reconcile_on(watch_cache_then(
            api,
            SECRET.trim.map(|trim| (trim, lkg_ns)),
            ctx.store.clone(),
            reconcilers::secret::reconcile_inner,
            |sec, s| evict_by_key(sec, |k| s.evict_secret(k)),
            move |sec| {
                map_fn(
                    sec,
                    &|| reader.state(),
                    &store,
                    reconcilers::gateway::dataplane_template(),
                    &lkg_ns_cb,
                )
            },
        ));
    }

    if let Some(watch) = &desc.endpoint_slice_watch {
        let api = match watch.scope {
            WatchScope::All => Api::<EndpointSlice>::all(client.clone()),
            WatchScope::ControllerNamespace => {
                Api::<EndpointSlice>::namespaced(client.clone(), lkg_ns)
            }
        };
        let reader = ctrl.store();
        let store = Arc::clone(&ctx.store);
        let lkg_ns_cb = lkg_ns_owned.clone();
        let map_fn = watch.map;
        ctrl = ctrl.reconcile_on(watch_cache_then(
            api,
            None,
            ctx.store.clone(),
            reconcilers::endpointslice::reconcile_endpointslice_inner,
            |eps, s| {
                eps.metadata.name.as_deref().is_some_and(|name| {
                    s.evict_endpointslice(
                        eps.metadata.namespace.as_deref().unwrap_or_default(),
                        name,
                    )
                })
            },
            move |eps| {
                map_fn(
                    eps,
                    &|| reader.state(),
                    &store,
                    reconcilers::gateway::dataplane_template(),
                    &lkg_ns_cb,
                )
            },
        ));
    }

    let gone_lkg = lkg_ns_owned.clone();
    let gone_fn = desc.gone;
    let gone: Gone = Arc::new(move |store, ns, name| gone_fn(store, ns, name, &gone_lkg));
    let reconcile_fn = desc.reconcile;

    if let Some(trigger_fn) = desc.triggers {
        let reader = ctrl.store();
        let sync = ControllerSync::new(desc.kind, reader.clone(), ready, true);
        let trigger_store = Arc::clone(&ctx.store);
        let trigger_lkg = lkg_ns_owned;
        ctrl = ctrl.reconcile_on(on_events_tracked(
            &ctx.store,
            reader,
            sync.clone(),
            move |event, r| trigger_fn(event, &r.state(), &trigger_store, &trigger_lkg),
        ));
        let (store_reader, handle) = spawn_with_sync_shutdown(
            desc.kind,
            ctrl,
            move |obj, c| reconcile_fn(obj, c, reconcilers::gateway::dataplane_template()),
            Arc::clone(ctx),
            Some(gone),
            sync.clone(),
            shutdown,
        );
        (store_reader, sync, handle)
    } else {
        spawn_shutdown(
            desc.kind,
            ctrl,
            ready,
            move |obj, c| reconcile_fn(obj, c, reconcilers::gateway::dataplane_template()),
            Arc::clone(ctx),
            Some(gone),
            shutdown,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Of the Secrets and ConfigMaps of a cluster, the controller keeps what it
    /// can use: not the rest of their data, and no copy of it in an annotation.
    /// The names stay, so that a missing object is told from an unusable one. It
    /// asks for few of them at a time, because a page is in memory as a whole.
    #[tokio::test]
    async fn only_usable_data_of_secrets_and_config_maps_is_kept() {
        const LARGE: &str = "bGFyZQ==bGFyZQ==";
        let object = |name: &str, data: serde_json::Value| {
            json!({
                "metadata": {
                    "name": name, "namespace": "tenant", "uid": name, "resourceVersion": "1",
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": LARGE
                    },
                    "managedFields": [{"manager": LARGE}]
                },
                "data": data
            })
        };
        let lkg = crate::tls_policy::LKG_SECRET_NAME;
        let mut own_lkg = object(lkg, json!({"a-class": "cA=="}));
        own_lkg["metadata"]["namespace"] = json!("minkgw");
        let secrets = json!([
            object("release", json!({"release": "bGFyZQ=="})),
            object(
                "cert",
                json!({"tls.crt": "Yw==", "tls.key": "/w==", "ca.crt": "bGFyZQ=="})
            ),
            own_lkg,
            // Only the namespace of the controller says what this one is.
            object(lkg, json!({"a-class": "bGFyZQ==", "tls.crt": "Yw=="})),
        ]);
        let mut binary = object("cert", json!({"ca.crt": "c", "notes.txt": LARGE}));
        binary["binaryData"] = json!({"blob": "bGFyZQ=="});
        let policy = object(
            "policy",
            json!({"tlsPolicy.yaml": "p", "other.yaml": LARGE}),
        );
        let config_maps = json!([object("app", json!({"app.conf": LARGE})), binary, policy]);

        let largest_page = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let asked = Arc::clone(&largest_page);
        let api = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let query = req.uri().query().unwrap_or_default();
            let (kind, items) = match req.uri().path().rsplit('/').next() {
                Some("secrets") => ("Secret", secrets.clone()),
                Some("configmaps") => ("ConfigMap", config_maps.clone()),
                _ => ("Gateway", json!([])),
            };
            let limit = query.split('&').find_map(|q| q.strip_prefix("limit="));
            let body = (!query.contains("watch=true")).then(|| {
                if kind != "Gateway" {
                    let limit = limit.map_or(u32::MAX, |limit| limit.parse().unwrap());
                    asked.fetch_max(limit, std::sync::atomic::Ordering::Relaxed);
                }
                let list = json!({
                    "apiVersion": "v1", "kind": format!("{kind}List"),
                    "metadata": {"resourceVersion": "10"}, "items": items
                });
                kube::client::Body::from(list.to_string().into_bytes())
            });
            async move {
                match body {
                    Some(body) => Ok::<_, std::convert::Infallible>(http::Response::new(body)),
                    None => std::future::pending().await,
                }
            }
        });
        let client = kube::Client::new(api, "default");

        let check = |store: &ConfigStore| {
            let stored = |map: &dashmap::DashMap<NamespacedName, crate::store::SecretState>| {
                let mut stored: Vec<_> = map
                    .iter()
                    .map(|e| {
                        let mut keys: Vec<_> = e.data.keys().cloned().collect();
                        keys.sort();
                        format!("{}/{}: {}", e.key().namespace, e.key().name, keys.join(" "))
                    })
                    .collect();
                stored.sort();
                stored
            };
            assert_eq!(
                stored(&store.secrets),
                [
                    &format!("minkgw/{lkg}: a-class"),
                    "tenant/cert: tls.crt",
                    &format!("tenant/{lkg}: tls.crt"),
                    "tenant/release: ",
                ]
            );
            assert_eq!(store.secret_invalid_utf8_keys.len(), 1);
            assert!(
                store
                    .secret_invalid_utf8_keys
                    .iter()
                    .all(|e| e.contains("tls.key"))
            );
            assert_eq!(
                stored(&store.config_maps),
                [
                    "tenant/app: ",
                    "tenant/cert: ca.crt",
                    "tenant/policy: tlsPolicy.yaml",
                ]
            );
        };
        let until_stored = async |store: &ConfigStore| {
            let all = async {
                while store.secrets.len() + store.config_maps.len() < 7 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), all)
                .await
                .unwrap();
        };
        let new_context = || {
            Arc::new(ReconcileContext {
                store: Arc::new(ConfigStore::new()),
                client: client.clone(),
            })
        };

        // The kinds' own controllers.
        let ctx = new_context();
        let shutdown = LeaderShutdown::new();
        let (secrets, _, secret_task) =
            spawn_controller(&SECRET, &client, &ctx, "minkgw", shutdown.clone());
        let (config_maps, _, config_map_task) =
            spawn_controller(&CONFIG_MAP, &client, &ctx, "minkgw", shutdown);
        until_stored(&ctx.store).await;
        check(&ctx.store);
        let kept = format!("{:?} {:?}", secrets.state(), config_maps.state());
        assert_eq!((secrets.len(), config_maps.len()), (4, 3));
        assert!(!kept.contains("large") && !kept.contains(LARGE), "{kept}");

        // The watches of a controller that depends on them.
        let ctx = new_context();
        let (_, _, gateway_task) =
            spawn_controller(&GATEWAY, &client, &ctx, "minkgw", LeaderShutdown::new());
        until_stored(&ctx.store).await;
        check(&ctx.store);

        let largest_page = largest_page.load(std::sync::atomic::Ordering::Relaxed);
        assert!((1..=20).contains(&largest_page), "{largest_page}");
        for task in [secret_task, config_map_task, gateway_task] {
            task.abort();
        }
    }

    #[test]
    fn controller_kind_round_trips_and_owners_stay_consistent() {
        assert_eq!(ControllerKind::ALL.len(), 15);
        for &kind in ControllerKind::ALL {
            assert_eq!(ControllerKind::of_resource(kind.resource()), Some(kind));
            assert!(!kind.kind_name().is_empty());
        }
        assert_eq!(ControllerKind::of_resource("unknown"), None);

        assert_eq!(
            owners_of(ControllerKind::Service),
            &[("Gateway", ControllerKind::Gateway)]
        );
        assert!(owners_of(ControllerKind::EndpointSlice).is_empty());
        assert!(GATEWAY.owns.contains(&OwnedResource::Service));
        assert!(GATEWAY.owns.contains(&OwnedResource::Deployment));
        assert_eq!(
            GATEWAY_CLASS.secret_watch.as_ref().map(|w| w.scope),
            Some(WatchScope::ControllerNamespace)
        );
        assert_eq!(
            GATEWAY.secret_watch.as_ref().map(|w| w.scope),
            Some(WatchScope::All)
        );
    }

    #[test]
    fn descriptor_stored_keys_gone_and_evict_if_absent() {
        let store = ConfigStore::new();
        let lkg_ns = "minkgw-system";

        // GatewayClass
        store.gateway_classes.insert(
            "minkgw".into(),
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
                deleted: false,
                policy_state: Default::default(),
            },
        );
        assert_eq!(
            (GATEWAY_CLASS.stored_keys.unwrap())(&store),
            vec![(String::new(), "minkgw".to_string())]
        );
        assert!((GATEWAY_CLASS.gone)(&store, None, "minkgw", lkg_ns));
        assert!(store.gateway_classes.is_empty());

        // Namespace (not pruned)
        assert!(NAMESPACE.stored_keys.is_none());
        store
            .namespace_labels
            .insert("apps".into(), std::collections::BTreeMap::new());
        assert!((NAMESPACE.gone)(&store, None, "apps", lkg_ns));
        assert!(!store.namespace_labels.contains_key("apps"));

        // Service stored_keys + evict_if_absent
        let svc_key = ("apps".to_string(), "web".to_string());
        let svc_port_key = crate::store::ServiceKey {
            namespace: "apps".into(),
            name: "web".into(),
            port: 80,
        };
        store
            .service_published_ports
            .insert(svc_key.clone(), std::collections::BTreeSet::from([80u16]));
        store.endpoints.insert(svc_port_key.clone(), Vec::new());
        assert_eq!(
            (SERVICE.stored_keys.unwrap())(&store),
            vec![svc_key.clone()]
        );
        assert!(!(SERVICE.evict_if_absent.unwrap())(
            &store,
            "apps",
            "web",
            &mut || false
        ));
        assert!(store.service_published_ports.contains_key(&svc_key));
        assert!(store.endpoints.contains_key(&svc_port_key));
        assert!((SERVICE.evict_if_absent.unwrap())(
            &store,
            "apps",
            "web",
            &mut || true
        ));
        assert!(!store.service_published_ports.contains_key(&svc_key));
        assert!(!store.endpoints.contains_key(&svc_port_key));

        // EndpointSlice stored_keys + evict_if_absent
        let eps_key = ("apps".to_string(), "web-eps".to_string());
        store
            .endpointslice_service
            .insert(eps_key.clone(), svc_key.clone());
        store.service_ready_pods.insert(
            svc_key.clone(),
            std::collections::HashMap::from([("web-eps".to_string(), vec!["pod-0".to_string()])]),
        );
        assert_eq!(
            (ENDPOINT_SLICE.stored_keys.unwrap())(&store),
            vec![eps_key.clone()]
        );
        assert!(!(ENDPOINT_SLICE.evict_if_absent.unwrap())(
            &store,
            "apps",
            "web-eps",
            &mut || false
        ));
        assert!(store.endpointslice_service.contains_key(&eps_key));
        assert!((ENDPOINT_SLICE.evict_if_absent.unwrap())(
            &store,
            "apps",
            "web-eps",
            &mut || true
        ));
        assert!(!store.endpointslice_service.contains_key(&eps_key));
        assert!(!store.service_ready_pods.contains_key(&svc_key));

        // Secret + ConfigMap + ReferenceGrant + BackendTLSPolicy + Gateway + ListenerSet
        let cm: ConfigMap = serde_json::from_value(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "cm", "namespace": "apps"},
            "data": {"k": "v"}
        }))
        .unwrap();
        (CONFIG_MAP.cache_apply.unwrap())(&cm, &store).unwrap();
        assert_eq!(
            (CONFIG_MAP.stored_keys.unwrap())(&store),
            vec![("apps".into(), "cm".into())]
        );
        assert!((CONFIG_MAP.gone)(&store, Some("apps"), "cm", lkg_ns));

        let sec: Secret = serde_json::from_value(json!({
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "sec", "namespace": "apps"},
            "data": {"k": "dg=="}
        }))
        .unwrap();
        (SECRET.cache_apply.unwrap())(&sec, &store).unwrap();
        assert_eq!(
            (SECRET.stored_keys.unwrap())(&store),
            vec![("apps".into(), "sec".into())]
        );
        assert!((SECRET.gone)(&store, Some("apps"), "sec", lkg_ns));

        // Empty-store checks for remaining descriptors (ensures all stored_keys/gone are wired).
        assert!((GATEWAY.stored_keys.unwrap())(&store).is_empty());
        assert!((LISTENER_SET.stored_keys.unwrap())(&store).is_empty());
        assert!((HTTP_ROUTE.stored_keys.unwrap())(&store).is_empty());
        assert!((GRPC_ROUTE.stored_keys.unwrap())(&store).is_empty());
        assert!((TLS_ROUTE.stored_keys.unwrap())(&store).is_empty());
        assert!((TCP_ROUTE.stored_keys.unwrap())(&store).is_empty());
        assert!((UDP_ROUTE.stored_keys.unwrap())(&store).is_empty());
        assert!((REFERENCE_GRANT.stored_keys.unwrap())(&store).is_empty());
        assert!((BACKEND_TLS_POLICY.stored_keys.unwrap())(&store).is_empty());

        assert!(!(GATEWAY.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(LISTENER_SET.gone)(
            &store,
            Some("apps"),
            "missing",
            lkg_ns
        ));
        assert!(!(HTTP_ROUTE.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(GRPC_ROUTE.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(TLS_ROUTE.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(TCP_ROUTE.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(UDP_ROUTE.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(REFERENCE_GRANT.gone)(
            &store,
            Some("apps"),
            "missing",
            lkg_ns
        ));
        assert!(!(BACKEND_TLS_POLICY.gone)(
            &store,
            Some("apps"),
            "missing",
            lkg_ns
        ));
        assert!(!(SERVICE.gone)(&store, Some("apps"), "missing", lkg_ns));
        assert!(!(ENDPOINT_SLICE.gone)(
            &store,
            Some("apps"),
            "missing",
            lkg_ns
        ));
    }

    #[test]
    fn dependents_fan_out_helpers_route_to_matching_watchers() {
        let store = ConfigStore::new();
        let tpl = DataplaneTemplate::from_env();
        let lkg_ns = "minkgw-system";

        let gc: Arc<GatewayClass> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "minkgw"},
                "spec": {
                    "controllerName": reconcilers::CONTROLLER_NAME,
                    "parametersRef": {
                        "group": "",
                        "kind": "ConfigMap",
                        "name": "tls-policy",
                        "namespace": lkg_ns,
                    }
                }
            }))
            .unwrap(),
        );
        let gw: Arc<Gateway> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra"},
                "spec": {
                    "gatewayClassName": "minkgw",
                    "listeners": [{
                        "name": "https",
                        "protocol": "HTTPS",
                        "port": 443,
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [{"name": "tls-cert", "namespace": "infra"}]
                        }
                    }]
                }
            }))
            .unwrap(),
        );
        let btls: Arc<BackendTLSPolicy> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"name": "p", "namespace": "apps"},
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": "backend"}],
                    "validation": {
                        "hostname": "backend.example.com",
                        "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca-cm"}]
                    }
                }
            }))
            .unwrap(),
        );

        let gcs = || vec![Arc::clone(&gc)];
        let gws = || vec![Arc::clone(&gw)];
        let btlss = || vec![Arc::clone(&btls)];
        let caches = WatchDependentCaches {
            gateway_classes: &gcs,
            gateways: &gws,
            backend_tls_policies: &btlss,
            template: &tpl,
            lkg_ns,
        };

        let policy_cm: ConfigMap = serde_json::from_value(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "tls-policy", "namespace": lkg_ns}
        }))
        .unwrap();
        assert_eq!(
            dependents_for_config_map(&policy_cm, &store, &caches),
            vec![(
                ControllerKind::GatewayClass,
                (String::new(), "minkgw".into())
            )]
        );

        let ca_cm: ConfigMap = serde_json::from_value(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "ca-cm", "namespace": "apps"}
        }))
        .unwrap();
        assert_eq!(
            dependents_for_config_map(&ca_cm, &store, &caches),
            vec![(
                ControllerKind::BackendTLSPolicy,
                ("apps".into(), "p".into())
            )]
        );

        let lkg_sec: Secret = serde_json::from_value(json!({
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": crate::tls_policy::LKG_SECRET_NAME, "namespace": lkg_ns}
        }))
        .unwrap();
        assert_eq!(
            dependents_for_secret(&lkg_sec, &store, &caches),
            vec![(
                ControllerKind::GatewayClass,
                (String::new(), "minkgw".into())
            )]
        );

        let cert_sec: Secret = serde_json::from_value(json!({
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "tls-cert", "namespace": "infra"}
        }))
        .unwrap();
        assert_eq!(
            dependents_for_secret(&cert_sec, &store, &caches),
            vec![(ControllerKind::Gateway, ("infra".into(), "gw".into()))]
        );

        // Verify trigger functions are callable without panicking on unrelated events.
        let ev = Event::Namespace("other".into());
        assert!((GATEWAY_CLASS.triggers.unwrap())(&ev, &gcs(), &store, lkg_ns).is_empty());
        assert!((GATEWAY.triggers.unwrap())(&ev, &gws(), &store, lkg_ns).is_empty());
        assert!((LISTENER_SET.triggers.unwrap())(&ev, &[], &store, lkg_ns).is_empty());
        assert!((HTTP_ROUTE.triggers.unwrap())(&ev, &[], &store, lkg_ns).is_empty());
        assert!((GRPC_ROUTE.triggers.unwrap())(&ev, &[], &store, lkg_ns).is_empty());
        assert!((TLS_ROUTE.triggers.unwrap())(&ev, &[], &store, lkg_ns).is_empty());
        assert!((TCP_ROUTE.triggers.unwrap())(&ev, &[], &store, lkg_ns).is_empty());
        assert!((UDP_ROUTE.triggers.unwrap())(&ev, &[], &store, lkg_ns).is_empty());
        assert!((BACKEND_TLS_POLICY.triggers.unwrap())(&ev, &btlss(), &store, lkg_ns).is_empty());

        let load_count = std::sync::atomic::AtomicUsize::new(0);
        let long_name = "a".repeat(70);
        let encoded_label = reconcilers::provisioner::label_gateway_name(&long_name);
        let long_gw: Arc<Gateway> = Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": long_name, "namespace": "infra"},
                "spec": {"gatewayClassName": "minkgw", "listeners": []}
            }))
            .unwrap(),
        );
        let counting_gws = || {
            load_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            vec![Arc::clone(&gw), Arc::clone(&long_gw)]
        };
        let counting_caches = WatchDependentCaches {
            gateway_classes: &gcs,
            gateways: &counting_gws,
            backend_tls_policies: &btlss,
            template: &tpl,
            lkg_ns,
        };

        // Missing labels: 0 Gateway cache snapshots.
        let eps_unlabeled: EndpointSlice = serde_json::from_value(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": "gw-eps", "namespace": "infra"},
            "addressType": "IPv4"
        }))
        .unwrap();
        assert!(dependents_for_endpoint_slice(&eps_unlabeled, &store, &counting_caches).is_empty());
        assert_eq!(load_count.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Literal short name: 0 Gateway cache snapshots.
        let eps_short: EndpointSlice = serde_json::from_value(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {
                "name": "gw-eps",
                "namespace": "infra",
                "labels": {
                    reconcilers::provisioner::LABEL_GATEWAY_NAME: "gw",
                    reconcilers::provisioner::LABEL_GATEWAY_NAMESPACE: "infra",
                }
            },
            "addressType": "IPv4"
        }))
        .unwrap();
        assert_eq!(
            dependents_for_endpoint_slice(&eps_short, &store, &counting_caches),
            vec![(ControllerKind::Gateway, ("infra".into(), "gw".into()))]
        );
        assert_eq!(load_count.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Encoded long name: exactly 1 Gateway cache snapshot.
        let eps_encoded: EndpointSlice = serde_json::from_value(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {
                "name": "long-gw-eps",
                "namespace": "infra",
                "labels": {
                    reconcilers::provisioner::LABEL_GATEWAY_NAME: encoded_label,
                    reconcilers::provisioner::LABEL_GATEWAY_NAMESPACE: "infra",
                }
            },
            "addressType": "IPv4"
        }))
        .unwrap();
        assert_eq!(
            dependents_for_endpoint_slice(&eps_encoded, &store, &counting_caches),
            vec![(ControllerKind::Gateway, ("infra".into(), long_name))]
        );
        assert_eq!(load_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
