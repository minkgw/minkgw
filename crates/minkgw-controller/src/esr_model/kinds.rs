//! Per-kind controller wiring of the model (MIP-0003 §6.3): what `main.rs`
//! passes to each controller, restated once per kind as a [`Descriptor`], and
//! the scheduler state that `kube-runtime` keeps for it ([`Sched`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::Arc;

use dashmap::DashMap;
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Resource;
use kube::runtime::controller::Action;
use kube::runtime::reflector::ObjectRef;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::api_server::{Key, Kind, ObjKey, TwinHasher, extract_rv, hash_for_digest, record_rv};
use crate::gateway_types::{
    Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant, TCPRoute,
};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{self, ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, NamespacedName, RouteKind};
use crate::test_support::{TestWriters, mark_writer_ready};
use crate::triggers::{
    gateway_classes_for, gateways_for, gateways_for_endpointslice, listener_sets_for, routes_for,
};

pub(crate) type ReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Action, ReconcileError>> + 'a>>;

/// A `triggers::*_for` function: store event and reflector cache to keys.
pub(crate) type TriggerFn<K> = fn(&Event, &[Arc<K>], &ConfigStore) -> Vec<Key>;

/// A lazy read of the Gateway controller's reflector.
pub(crate) type LoadGateways<'a> = dyn Fn() -> Vec<Arc<Gateway>> + 'a;

/// How one kind is wired in `main.rs`.
pub(crate) struct Descriptor<K: 'static> {
    pub(crate) resource: &'static str,
    /// `registry::spec_controller` (`true`) or `registry::controller`.
    pub(crate) spec_filter: bool,
    /// Owners whose reconcile a watch event of this kind wakes
    /// (`Controller::owns` on the owner's controller), by owner `kind` field.
    pub(crate) wakes_owners: &'static [(&'static str, Kind)],
    /// The `triggers::*_for` function the controller maps store events with,
    /// or `None` for a controller with no event-bus subscription.
    pub(crate) triggers: Option<TriggerFn<K>>,
    pub(crate) reconcile:
        for<'a> fn(Arc<K>, Arc<ReconcileContext>, &'a DataplaneTemplate) -> ReconcileFuture<'a>,
    /// The "object gone" hook of `registry` (run on `ObjectNotFound`).
    pub(crate) gone: fn(&ConfigStore, &Key),
    /// What `PruneReaders::prune` reads for this kind, or `None` if it never
    /// looks at the kind.
    pub(crate) pruned: Option<Pruned<K>>,
    /// Another controller's `watches` on this kind through
    /// `registry::cache_then`, or `None`.
    pub(crate) cache_then: Option<CacheThen<K>>,
}

/// `Controller::watches(api, cache_then(store, cache, dependents))` on the
/// Gateway controller: every watch event of the kind first runs the owning
/// reconciler's store update, then wakes the Gateways `dependents` names.
pub(crate) struct CacheThen<K: 'static> {
    pub(crate) cache: fn(&K, &ConfigStore) -> Result<(), ReconcileError>,
    pub(crate) dependents: fn(&K, &LoadGateways<'_>) -> Vec<Key>,
}

/// One kind's part in `PruneReaders::prune`.
pub(crate) struct Pruned<K: 'static> {
    /// The keys of the store map that prune checks against the reflector.
    pub(crate) stored: fn(&ConfigStore) -> Vec<Key>,
    /// Load the kind's reflector, ready, with these objects.
    pub(crate) fill: fn(&mut TestWriters, &[K]),
}

/// What `kube-runtime` and the event bus hold for one controller apart from
/// its reflector cache: the keys waiting for a reconcile, timed requeues not
/// yet due, and store events not yet mapped. Spec-change / status-echo state
/// lives in [`ConfigStore::status_watch_gate`], shared with production.
#[derive(Clone, Default)]
pub(crate) struct Sched {
    pub(crate) queue: BTreeSet<Key>,
    pub(crate) timers: BTreeSet<Key>,
    pub(crate) pending: VecDeque<Event>,
}

/// One kind's controller in the model, independent of its Rust type.
pub(crate) trait ModelKind {
    fn fork(&self) -> Box<dyn ModelKind>;
    fn sched(&self) -> &Sched;
    fn sched_mut(&mut self) -> &mut Sched;
    fn subscribed(&self) -> bool;
    fn is_cached(&self, key: &Key) -> bool;
    /// A watch event reaches the reflector, then (if it is a change a
    /// reconcile can observe) the scheduler.
    fn deliver(&mut self, key: Key, obj: Option<Arc<Value>>, store: &ConfigStore);
    /// The owners a watch event for `key` wakes: from the cached object, or
    /// from the event's object when nothing is cached yet.
    fn owners(&self, key: &Key, obj: Option<&Arc<Value>>) -> Vec<(Kind, Key)>;
    /// Map the oldest pending store event through the trigger function.
    fn bus(&mut self, store: &ConfigStore);
    /// Run the real reconcile for a cached `key` (`None`: not in the
    /// reflector, the runtime's `ObjectNotFound`).
    fn reconcile(
        &self,
        key: &Key,
        ctx: Arc<ReconcileContext>,
        rt: &tokio::runtime::Runtime,
        template: &DataplaneTemplate,
    ) -> Option<Result<Action, ReconcileError>>;
    fn gone(&self, store: &ConfigStore, key: &Key);
    /// Whether prune would remove a store entry of this kind: one whose
    /// object is not in the reflector cache.
    fn has_stale(&self, store: &ConfigStore) -> bool;
    /// Give prune's reflector for this kind the cached objects.
    fn fill_prune_reader(&self, writers: &mut TestWriters);
    /// Run the kind's `cache_then` mapper for a watch event of `key` (on a
    /// delete, for the last object delivered), returning the Gateways it
    /// wakes. Must run before [`Self::deliver`].
    fn cache_then(
        &self,
        key: &Key,
        obj: Option<&Arc<Value>>,
        store: &ConfigStore,
        gateways: &LoadGateways<'_>,
    ) -> Vec<Key>;
    /// The cached objects, as the API server sent them.
    fn cached(&self) -> Vec<Arc<Value>>;
    fn collect_rvs(&self, out: &mut HashMap<ObjKey, Vec<u64>>);
    fn hash_into(&self, rv_ranks: &HashMap<ObjKey, Vec<u64>>, h: &mut TwinHasher);
}

struct KindModel<K: 'static> {
    desc: &'static Descriptor<K>,
    cache: BTreeMap<Key, (Arc<K>, Arc<Value>)>,
    sched: Sched,
}

impl<K: 'static> KindModel<K> {
    fn obj_key(&self, key: &Key) -> ObjKey {
        (self.desc.resource.to_string(), key.0.clone(), key.1.clone())
    }
}

impl<K> ModelKind for KindModel<K>
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone + 'static,
{
    fn fork(&self) -> Box<dyn ModelKind> {
        Box::new(Self {
            desc: self.desc,
            cache: self.cache.clone(),
            sched: self.sched.clone(),
        })
    }

    fn sched(&self) -> &Sched {
        &self.sched
    }

    fn sched_mut(&mut self) -> &mut Sched {
        &mut self.sched
    }

    fn subscribed(&self) -> bool {
        self.desc.triggers.is_some()
    }

    fn is_cached(&self, key: &Key) -> bool {
        self.cache.contains_key(key)
    }

    fn deliver(&mut self, key: Key, obj: Option<Arc<Value>>, store: &ConfigStore) {
        match obj {
            Some(obj) => {
                let typed: K = serde_json::from_value((*obj).clone()).expect("object deserializes");
                let enqueue = if self.desc.spec_filter {
                    store.observe_spec_watch_apply(&typed)
                } else {
                    true
                };
                self.cache.insert(key.clone(), (Arc::new(typed), obj));
                if enqueue {
                    self.sched.queue.insert(key);
                }
            }
            None => {
                if let Some((prev, _)) = self.cache.remove(&key)
                    && self.desc.spec_filter
                {
                    store.observe_spec_watch_delete(prev.as_ref());
                }
                self.sched.queue.insert(key);
            }
        }
    }

    fn owners(&self, key: &Key, obj: Option<&Arc<Value>>) -> Vec<(Kind, Key)> {
        if self.desc.wakes_owners.is_empty() {
            return Vec::new();
        }
        let refs: Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference> = self
            .cache
            .get(key)
            .and_then(|(o, _)| o.meta().owner_references.clone())
            .or_else(|| {
                obj.and_then(|o| {
                    serde_json::from_value(o["metadata"]["ownerReferences"].clone()).ok()
                })
            })
            .unwrap_or_default();
        refs.iter()
            .flat_map(|r| {
                self.desc
                    .wakes_owners
                    .iter()
                    .filter(move |(owner_kind, _)| r.kind == *owner_kind)
                    .map(move |(_, kind)| (*kind, (key.0.clone(), r.name.clone())))
            })
            .collect()
    }

    fn bus(&mut self, store: &ConfigStore) {
        let event = self.sched.pending.pop_front().expect("enabled");
        let Some(triggers) = self.desc.triggers else {
            return;
        };
        let cache: Vec<Arc<K>> = self.cache.values().map(|(o, _)| Arc::clone(o)).collect();
        self.sched.queue.extend(triggers(&event, &cache, store));
    }

    fn reconcile(
        &self,
        key: &Key,
        ctx: Arc<ReconcileContext>,
        rt: &tokio::runtime::Runtime,
        template: &DataplaneTemplate,
    ) -> Option<Result<Action, ReconcileError>> {
        let (obj, _) = self.cache.get(key)?;
        Some(rt.block_on((self.desc.reconcile)(Arc::clone(obj), ctx, template)))
    }

    fn gone(&self, store: &ConfigStore, key: &Key) {
        (self.desc.gone)(store, key);
    }

    fn has_stale(&self, store: &ConfigStore) -> bool {
        self.desc.pruned.as_ref().is_some_and(|pruned| {
            (pruned.stored)(store)
                .iter()
                .any(|key| !self.cache.contains_key(key))
        })
    }

    fn fill_prune_reader(&self, writers: &mut TestWriters) {
        if let Some(pruned) = &self.desc.pruned {
            let objects: Vec<K> = self.cache.values().map(|(o, _)| (**o).clone()).collect();
            (pruned.fill)(writers, &objects);
        }
    }

    fn cache_then(
        &self,
        key: &Key,
        obj: Option<&Arc<Value>>,
        store: &ConfigStore,
        gateways: &LoadGateways<'_>,
    ) -> Vec<Key> {
        let Some(mapper) = &self.desc.cache_then else {
            return Vec::new();
        };
        let typed: Option<Arc<K>> = match obj {
            Some(obj) => {
                let typed =
                    Arc::new(serde_json::from_value((**obj).clone()).expect("object deserializes"));
                // `cache_then_events` ignores the store update's only failure, missing metadata.
                let _ = (mapper.cache)(&typed, store);
                Some(typed)
            }
            None => {
                // Production `watch_cache_then` evicts on `Event::Delete` rather than
                // re-caching the deleted object (#66).
                (self.desc.gone)(store, key);
                self.cache.get(key).map(|(o, _)| Arc::clone(o))
            }
        };
        let Some(typed) = typed else {
            return Vec::new();
        };
        (mapper.dependents)(&typed, gateways)
    }

    fn cached(&self) -> Vec<Arc<Value>> {
        self.cache.values().map(|(_, v)| Arc::clone(v)).collect()
    }

    fn collect_rvs(&self, out: &mut HashMap<ObjKey, Vec<u64>>) {
        for (key, (_, source)) in &self.cache {
            record_rv(out, &self.obj_key(key), extract_rv(source));
        }
    }

    fn hash_into(&self, rv_ranks: &HashMap<ObjKey, Vec<u64>>, h: &mut TwinHasher) {
        struct HashFmt<'a>(&'a mut TwinHasher);
        impl std::fmt::Write for HashFmt<'_> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                std::hash::Hasher::write(self.0, s.as_bytes());
                Ok(())
            }
        }

        for (key, (_, source)) in &self.cache {
            key.hash(h);
            hash_for_digest(&self.obj_key(key), source, rv_ranks, h);
        }
        self.sched.queue.hash(h);
        self.sched.timers.hash(h);
        let _ =
            std::fmt::Write::write_fmt(&mut HashFmt(h), format_args!("{:?}", self.sched.pending));
    }
}

fn key_of<K>(r: ObjectRef<K>) -> Key
where
    K: Resource<DynamicType = ()>,
{
    (r.namespace.unwrap_or_default(), r.name)
}

fn keys<V>(map: &DashMap<NamespacedName, V>) -> Vec<Key> {
    map.iter()
        .map(|e| (e.key().namespace.clone(), e.key().name.clone()))
        .collect()
}

fn nn(key: &Key) -> NamespacedName {
    NamespacedName {
        namespace: key.0.clone(),
        name: key.1.clone(),
    }
}

fn reconcile_gateway<'a>(
    gw: Arc<Gateway>,
    ctx: Arc<ReconcileContext>,
    template: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::gateway::reconcile_gateway_with_template(
        gw, ctx, template,
    ))
}

fn reconcile_tcp_route<'a>(
    route: Arc<TCPRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::l4_route::reconcile_l4_route::<TCPRoute>(
        route, ctx,
    ))
}

fn reconcile_service<'a>(
    svc: Arc<Service>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::service::reconcile_service(svc, ctx))
}

fn reconcile_gateway_class<'a>(
    gc: Arc<GatewayClass>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::gateway_class::reconcile_gateway_class(gc, ctx))
}

fn reconcile_listener_set<'a>(
    ls: Arc<ListenerSet>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::listener_set::reconcile_listener_set(ls, ctx))
}

fn reconcile_http_route<'a>(
    route: Arc<HTTPRoute>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::http_route::reconcile_http_route(route, ctx))
}

fn reconcile_reference_grant<'a>(
    grant: Arc<ReferenceGrant>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::reference_grant::reconcile_reference_grant(
        grant, ctx,
    ))
}

static GATEWAY_CLASS: Descriptor<GatewayClass> = Descriptor {
    resource: "gatewayclasses",
    spec_filter: true,
    wakes_owners: &[],
    triggers: Some(|event, cache, _| {
        let lkg_ns = crate::tls_policy::controller_namespace();
        gateway_classes_for(event, cache, &lkg_ns)
            .into_iter()
            .map(key_of)
            .collect()
    }),
    reconcile: reconcile_gateway_class,
    gone: |store, key| {
        let lkg_ns = crate::tls_policy::controller_namespace();
        reconcilers::gateway_class::on_deleted(store, &key.1, &lkg_ns);
    },
    pruned: Some(Pruned {
        stored: |store| {
            store
                .gateway_classes
                .iter()
                .map(|e| (String::new(), e.key().clone()))
                .collect()
        },
        fill: |writers, objects| mark_writer_ready(&mut writers.gateway_class, objects),
    }),
    cache_then: None,
};

static LISTENER_SET: Descriptor<ListenerSet> = Descriptor {
    resource: "listenersets",
    spec_filter: true,
    wakes_owners: &[],
    triggers: Some(|event, cache, _| {
        listener_sets_for(event, cache)
            .into_iter()
            .map(key_of)
            .collect()
    }),
    reconcile: reconcile_listener_set,
    gone: |store, key| {
        store.evict_listener_set(&nn(key));
    },
    pruned: Some(Pruned {
        stored: |store| keys(&store.listener_sets),
        fill: |writers, objects| mark_writer_ready(&mut writers.listener_set, objects),
    }),
    cache_then: None,
};

static HTTP_ROUTE: Descriptor<HTTPRoute> = Descriptor {
    resource: "httproutes",
    spec_filter: true,
    wakes_owners: &[],
    triggers: Some(|event, cache, _| routes_for(event, cache).into_iter().map(key_of).collect()),
    reconcile: reconcile_http_route,
    gone: |store, key| {
        reconcilers::remove_route(store, &store.http_routes, RouteKind::Http, &nn(key));
    },
    pruned: Some(Pruned {
        stored: |store| keys(&store.http_routes),
        fill: |writers, objects| mark_writer_ready(&mut writers.http_route, objects),
    }),
    cache_then: None,
};

static REFERENCE_GRANT: Descriptor<ReferenceGrant> = Descriptor {
    resource: "referencegrants",
    spec_filter: false,
    wakes_owners: &[],
    triggers: None,
    reconcile: reconcile_reference_grant,
    gone: |store, key| {
        store.evict_reference_grant(&nn(key));
    },
    pruned: Some(Pruned {
        stored: |store| keys(&store.reference_grants),
        fill: |writers, objects| mark_writer_ready(&mut writers.reference_grant, objects),
    }),
    cache_then: None,
};

static GATEWAY: Descriptor<Gateway> = Descriptor {
    resource: "gateways",
    spec_filter: true,
    wakes_owners: &[],
    triggers: Some(|event, cache, store| {
        gateways_for(event, cache, store)
            .into_iter()
            .map(key_of)
            .collect()
    }),
    reconcile: reconcile_gateway,
    gone: |store, key| {
        store.evict_gateway(&nn(key));
    },
    pruned: Some(Pruned {
        stored: |store| keys(&store.gateways),
        fill: |writers, objects| mark_writer_ready(&mut writers.gateway, objects),
    }),
    cache_then: None,
};

static TCP_ROUTE: Descriptor<TCPRoute> = Descriptor {
    resource: "tcproutes",
    spec_filter: true,
    wakes_owners: &[],
    triggers: Some(|event, cache, _| routes_for(event, cache).into_iter().map(key_of).collect()),
    reconcile: reconcile_tcp_route,
    gone: |store, key| {
        reconcilers::remove_route(store, &store.tcp_routes, RouteKind::Tcp, &nn(key));
    },
    pruned: Some(Pruned {
        stored: |store| keys(&store.tcp_routes),
        fill: |writers, objects| mark_writer_ready(&mut writers.tcp_route, objects),
    }),
    cache_then: None,
};

static SERVICE: Descriptor<Service> = Descriptor {
    resource: "services",
    spec_filter: false,
    // `Controller::owns`: a dataplane Service wakes its Gateway.
    wakes_owners: &[("Gateway", Kind::Gateway)],
    triggers: None,
    reconcile: reconcile_service,
    gone: |store, key| {
        reconcilers::service::forget(store, &key.0, &key.1);
    },
    pruned: Some(Pruned {
        stored: |store| {
            let mut out = BTreeSet::new();
            for k in store
                .service_port_map
                .iter()
                .map(|e| (e.key().namespace.clone(), e.key().name.clone()))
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
                .chain(
                    store
                        .service_published_ports
                        .iter()
                        .map(|e| e.key().clone()),
                )
                .chain(store.service_endpoint_state.iter().filter_map(|e| {
                    matches!(e.value(), crate::store::ServiceEndpointState::Live(_))
                        .then(|| e.key().clone())
                }))
            {
                out.insert(k);
            }
            out.into_iter().collect()
        },
        fill: |writers, objects| mark_writer_ready(&mut writers.service, objects),
    }),
    cache_then: None,
};

fn reconcile_endpoint_slice<'a>(
    eps: Arc<EndpointSlice>,
    ctx: Arc<ReconcileContext>,
    _: &'a DataplaneTemplate,
) -> ReconcileFuture<'a> {
    Box::pin(reconcilers::endpointslice::reconcile_endpointslice(
        eps, ctx,
    ))
}

static ENDPOINT_SLICE: Descriptor<EndpointSlice> = Descriptor {
    resource: "endpointslices",
    spec_filter: false,
    wakes_owners: &[],
    triggers: None,
    reconcile: reconcile_endpoint_slice,
    gone: |store, key| {
        store.evict_endpointslice(&key.0, &key.1);
    },
    // `fill` is required so `Step::Prune` supplies live slices to
    // `PruneReaders::prune_with_lkg_ns` (preventing false eviction). Because
    // `Step::Watch(Kind::EndpointSlice)` runs `cache_then` and `deliver`
    // atomically (§3.3), reachable `esr_model` schedules never open a
    // `store`-vs-`cache` gap on `EndpointSlice`; stale-slice eviction is
    // covered directly by `step_prune_evicts_stale_endpoint_slice_from_store`
    // and `prune.rs` unit tests.
    pruned: Some(Pruned {
        stored: |store| {
            store
                .endpointslice_service
                .iter()
                .map(|e| e.key().clone())
                .collect()
        },
        fill: |writers, objects| mark_writer_ready(&mut writers.endpoint_slice, objects),
    }),
    cache_then: Some(CacheThen {
        cache: reconcilers::endpointslice::reconcile_endpointslice_inner,
        dependents: |eps, gateways| {
            gateways_for_endpointslice(eps, gateways)
                .into_iter()
                .map(key_of)
                .collect()
        },
    }),
};

fn model<K>(desc: &'static Descriptor<K>) -> Box<dyn ModelKind>
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone + 'static,
{
    Box::new(KindModel {
        desc,
        cache: BTreeMap::new(),
        sched: Sched::default(),
    })
}

/// A controller for `kind` with empty caches and queues.
pub(crate) fn new_model(kind: Kind) -> Box<dyn ModelKind> {
    match kind {
        Kind::GatewayClass => model(&GATEWAY_CLASS),
        Kind::Gateway => model(&GATEWAY),
        Kind::ListenerSet => model(&LISTENER_SET),
        Kind::HttpRoute => model(&HTTP_ROUTE),
        Kind::TcpRoute => model(&TCP_ROUTE),
        Kind::ReferenceGrant => model(&REFERENCE_GRANT),
        Kind::EndpointSlice => model(&ENDPOINT_SLICE),
        Kind::Service => model(&SERVICE),
    }
}
