//! Thin model adapter over the single controller descriptor table in
//! [`crate::descriptors`] (MIP-0003 §6.3), paired with the per-kind scheduler
//! state that `kube-runtime` keeps in memory ([`Sched`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Arc;

use kube::Resource;
use kube::core::DeserializeGuard;
use kube::runtime::controller::Action;
use kube::runtime::reflector::{self, ObjectRef};
use kube::runtime::watcher;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::api_server::{Key, Kind, ObjKey, TwinHasher, extract_rv, hash_for_digest, record_rv};
use crate::descriptors::{self, KindDescriptor, WatchDependentCaches};
use crate::gateway_types::{BackendTLSPolicy, Gateway, GatewayClass};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::registry::readable_event;
use crate::store::{ConfigStore, Event};
use crate::test_support::{TestWriters, mark_writer_ready};

/// Lazy readers exposed to `watch_cache_then` dependency mappers.
pub(crate) struct WatchCaches<'a> {
    pub(crate) gateway_classes: &'a (dyn Fn() -> Vec<Arc<GatewayClass>> + 'a),
    pub(crate) gateways: &'a (dyn Fn() -> Vec<Arc<Gateway>> + 'a),
    pub(crate) backend_tls_policies: &'a (dyn Fn() -> Vec<Arc<BackendTLSPolicy>> + 'a),
    pub(crate) template: &'a DataplaneTemplate,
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
    /// Whether the watch passes on this version of an object, or leaves it out
    /// because it cannot read it. `listed` if it is part of the initial LIST.
    fn passes_on(&self, obj: &Value, listed: bool) -> bool;
    /// Whether a type that expects a readable object can be made from `obj`.
    fn can_read(&self, obj: &Value) -> bool;
    /// A watch event reaches the reflector, then (if it is a change a
    /// reconcile can observe) the scheduler.
    fn deliver(&mut self, key: Key, obj: Option<Arc<Value>>, store: &ConfigStore);
    /// The owners a watch event for `key` wakes: from the cached object, or
    /// from the event's object when nothing is cached yet.
    fn owners(&self, key: &Key, obj: Option<&Arc<Value>>) -> Vec<(Kind, Key)>;
    /// Map the oldest pending store event through the trigger function,
    /// returning the keys it enqueued.
    fn bus(&mut self, store: &ConfigStore) -> Vec<Key> {
        let lkg_ns = crate::tls_policy::controller_namespace();
        self.bus_with_lkg_ns(store, &lkg_ns)
    }
    /// Same as [`Self::bus`], parameterized by controller namespace.
    fn bus_with_lkg_ns(&mut self, store: &ConfigStore, lkg_ns: &str) -> Vec<Key>;
    /// Run the real reconcile for a cached `key` (`None`: not in the
    /// reflector, the runtime's `ObjectNotFound`).
    fn reconcile(
        &self,
        key: &Key,
        ctx: Arc<ReconcileContext>,
        rt: &tokio::runtime::Runtime,
        template: &DataplaneTemplate,
    ) -> Option<Result<Action, ReconcileError>>;
    /// Snapshot the cached raw JSON object for `key`.
    fn cached_value(&self, key: &Key) -> Option<Arc<Value>>;
    /// Reconcile a pre-snapshotted raw JSON object as a future (used by per-API-call replay).
    fn reconcile_obj_async<'a>(
        &self,
        obj: &Value,
        ctx: Arc<ReconcileContext>,
        template: &'a DataplaneTemplate,
    ) -> crate::descriptors::ReconcileFuture<'a>;
    fn gone(&self, store: &ConfigStore, key: &Key) {
        let lkg_ns = crate::tls_policy::controller_namespace();
        self.gone_with_lkg_ns(store, key, &lkg_ns);
    }
    /// Same as [`Self::gone`], parameterized by controller namespace.
    fn gone_with_lkg_ns(&self, store: &ConfigStore, key: &Key, lkg_ns: &str);
    /// Whether prune would remove a store entry of this kind: one whose
    /// object is not in the reflector cache.
    fn has_stale(&self, store: &ConfigStore) -> bool;
    /// Give prune's reflector for this kind the cached objects.
    fn fill_prune_reader(&self, writers: &mut TestWriters);
    /// Run the kind's `watch_cache_then` mapper for a watch event of `key` (on
    /// a delete, for the last object delivered), returning the `(Kind, Key)`
    /// dependents it wakes. Must run before [`Self::deliver`].
    fn cache_then(
        &self,
        key: &Key,
        obj: Option<&Arc<Value>>,
        store: &ConfigStore,
        caches: &WatchCaches<'_>,
    ) -> Vec<(Kind, Key)>;
    /// The cached objects, as the API server sent them.
    fn cached(&self) -> Vec<Arc<Value>>;
    fn collect_rvs(&self, out: &mut HashMap<ObjKey, Vec<u64>>);
    fn hash_into(&self, rv_ranks: &HashMap<ObjKey, Vec<u64>>, h: &mut TwinHasher);
}

type DependentsFn<K> = fn(&K, &ConfigStore, &WatchDependentCaches<'_>) -> Vec<(Kind, Key)>;

struct KindModel<K: Resource<DynamicType = ()> + 'static> {
    desc: &'static KindDescriptor<K>,
    fill_prune: Option<fn(&mut TestWriters, &[K])>,
    dependents: Option<DependentsFn<K>>,
    cache: BTreeMap<Key, (Arc<K>, Arc<Value>)>,
    sched: Sched,
}

impl<K: Resource<DynamicType = ()> + 'static> KindModel<K> {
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
            fill_prune: self.fill_prune,
            dependents: self.dependents,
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

    fn passes_on(&self, obj: &Value, listed: bool) -> bool {
        let guarded = serde_json::from_value::<DeserializeGuard<K>>(obj.clone());
        let guarded = guarded.expect("an object with metadata");
        // The production watch has the guard for this group only.
        if guarded.0.is_ok() || K::group(&()) != "gateway.networking.k8s.io" {
            return true;
        }
        let (known, mut writer) = reflector::store();
        for (cached, _) in self.cache.values() {
            writer.apply_watcher_event(&watcher::Event::Apply(K::clone(cached)));
        }
        let event = match listed {
            true => watcher::Event::InitApply(guarded),
            false => watcher::Event::Apply(guarded),
        };
        readable_event(event, &known).is_some()
    }

    fn can_read(&self, obj: &Value) -> bool {
        serde_json::from_value::<K>(obj.clone()).is_ok()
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
        let wakes = descriptors::owners_of(self.desc.controller_kind);
        if wakes.is_empty() {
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
                wakes
                    .iter()
                    .filter(move |(owner_kind, _)| r.kind == *owner_kind)
                    .map(move |(_, kind)| (*kind, (key.0.clone(), r.name.clone())))
            })
            .collect()
    }

    fn bus_with_lkg_ns(&mut self, store: &ConfigStore, lkg_ns: &str) -> Vec<Key> {
        let event = self.sched.pending.pop_front().expect("enabled");
        let Some(triggers) = self.desc.triggers else {
            return Vec::new();
        };
        let cache: Vec<Arc<K>> = self.cache.values().map(|(o, _)| Arc::clone(o)).collect();
        let keys: Vec<Key> = triggers(&event, &cache, store, lkg_ns)
            .into_iter()
            .map(key_of)
            .collect();
        self.sched.queue.extend(keys.iter().cloned());
        keys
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

    fn cached_value(&self, key: &Key) -> Option<Arc<Value>> {
        self.cache.get(key).map(|(_, raw)| Arc::clone(raw))
    }

    fn reconcile_obj_async<'a>(
        &self,
        obj: &Value,
        ctx: Arc<ReconcileContext>,
        template: &'a DataplaneTemplate,
    ) -> crate::descriptors::ReconcileFuture<'a> {
        let typed: K = serde_json::from_value(obj.clone()).expect("object deserializes");
        (self.desc.reconcile)(Arc::new(typed), ctx, template)
    }

    fn gone_with_lkg_ns(&self, store: &ConfigStore, key: &Key, lkg_ns: &str) {
        let ns = if key.0.is_empty() {
            None
        } else {
            Some(key.0.as_str())
        };
        (self.desc.gone)(store, ns, &key.1, lkg_ns);
    }

    fn has_stale(&self, store: &ConfigStore) -> bool {
        self.desc.stored_keys.is_some_and(|stored_keys| {
            stored_keys(store)
                .iter()
                .any(|k| !self.cache.contains_key(k))
        })
    }

    fn fill_prune_reader(&self, writers: &mut TestWriters) {
        if let Some(fill) = self.fill_prune {
            let objects: Vec<K> = self.cache.values().map(|(o, _)| (**o).clone()).collect();
            fill(writers, &objects);
        }
    }

    fn cache_then(
        &self,
        key: &Key,
        obj: Option<&Arc<Value>>,
        store: &ConfigStore,
        caches: &WatchCaches<'_>,
    ) -> Vec<(Kind, Key)> {
        let Some(cache_apply) = self.desc.cache_apply else {
            return Vec::new();
        };
        let lkg_ns = caches.template.controller_namespace.as_str();
        let typed: Option<Arc<K>> = match obj {
            Some(obj) => {
                let typed =
                    Arc::new(serde_json::from_value((**obj).clone()).expect("object deserializes"));
                // `watch_cache_then` ignores the store update's only failure, missing metadata.
                let _ = cache_apply(&typed, store);
                Some(typed)
            }
            None => {
                // Production `watch_cache_then` evicts on `Event::Delete` rather than
                // re-caching the deleted object (#66).
                self.gone_with_lkg_ns(store, key, lkg_ns);
                self.cache.get(key).map(|(o, _)| Arc::clone(o))
            }
        };
        let (Some(typed), Some(dependents)) = (typed, self.dependents) else {
            return Vec::new();
        };
        let dep_caches = WatchDependentCaches {
            gateway_classes: caches.gateway_classes,
            gateways: caches.gateways,
            backend_tls_policies: caches.backend_tls_policies,
            template: caches.template,
            lkg_ns,
        };
        dependents(&typed, store, &dep_caches)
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

fn model<K>(
    desc: &'static KindDescriptor<K>,
    fill_prune: Option<fn(&mut TestWriters, &[K])>,
    dependents: Option<DependentsFn<K>>,
) -> Box<dyn ModelKind>
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone + 'static,
{
    Box::new(KindModel {
        desc,
        fill_prune,
        dependents,
        cache: BTreeMap::new(),
        sched: Sched::default(),
    })
}

/// A controller for `kind` with empty caches and queues, reading its entire
/// configuration directly from [`crate::descriptors`].
pub(crate) fn new_model(kind: Kind) -> Box<dyn ModelKind> {
    match kind {
        Kind::GatewayClass => model(
            &descriptors::GATEWAY_CLASS,
            Some(|w, objs| mark_writer_ready(&mut w.gateway_class, objs)),
            None,
        ),
        Kind::Gateway => model(
            &descriptors::GATEWAY,
            Some(|w, objs| mark_writer_ready(&mut w.gateway, objs)),
            None,
        ),
        Kind::ListenerSet => model(
            &descriptors::LISTENER_SET,
            Some(|w, objs| mark_writer_ready(&mut w.listener_set, objs)),
            None,
        ),
        Kind::HttpRoute => model(
            &descriptors::HTTP_ROUTE,
            Some(|w, objs| mark_writer_ready(&mut w.http_route, objs)),
            None,
        ),
        Kind::GrpcRoute => model(
            &descriptors::GRPC_ROUTE,
            Some(|w, objs| mark_writer_ready(&mut w.grpc_route, objs)),
            None,
        ),
        Kind::TlsRoute => model(
            &descriptors::TLS_ROUTE,
            Some(|w, objs| mark_writer_ready(&mut w.tls_route, objs)),
            None,
        ),
        Kind::TcpRoute => model(
            &descriptors::TCP_ROUTE,
            Some(|w, objs| mark_writer_ready(&mut w.tcp_route, objs)),
            None,
        ),
        Kind::UdpRoute => model(
            &descriptors::UDP_ROUTE,
            Some(|w, objs| mark_writer_ready(&mut w.udp_route, objs)),
            None,
        ),
        Kind::Namespace => model(&descriptors::NAMESPACE, None, None),
        Kind::ReferenceGrant => model(
            &descriptors::REFERENCE_GRANT,
            Some(|w, objs| mark_writer_ready(&mut w.reference_grant, objs)),
            None,
        ),
        Kind::EndpointSlice => model(
            &descriptors::ENDPOINT_SLICE,
            Some(|w, objs| mark_writer_ready(&mut w.endpoint_slice, objs)),
            Some(descriptors::dependents_for_endpoint_slice),
        ),
        Kind::Service => model(
            &descriptors::SERVICE,
            Some(|w, objs| mark_writer_ready(&mut w.service, objs)),
            None,
        ),
        Kind::BackendTLSPolicy => model(
            &descriptors::BACKEND_TLS_POLICY,
            Some(|w, objs| mark_writer_ready(&mut w.backend_tls_policy, objs)),
            None,
        ),
        Kind::ConfigMap => model(
            &descriptors::CONFIG_MAP,
            Some(|w, objs| mark_writer_ready(&mut w.config_map, objs)),
            Some(descriptors::dependents_for_config_map),
        ),
        Kind::Secret => model(
            &descriptors::SECRET,
            Some(|w, objs| mark_writer_ready(&mut w.secret, objs)),
            Some(descriptors::dependents_for_secret),
        ),
    }
}
