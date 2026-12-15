//! Per-kind controller wiring of the model (MIP-0003 §6.3): what `main.rs`
//! passes to each controller, restated once per kind as a [`Descriptor`], and
//! the scheduler state that `kube-runtime` keeps for it ([`Sched`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::Arc;

use k8s_openapi::api::core::v1::Service;
use kube::Resource;
use kube::runtime::controller::Action;
use kube::runtime::reflector::ObjectRef;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::api_server::{Key, Kind, ObjKey, TwinHasher, extract_rv, hash_for_digest, record_rv};
use crate::gateway_types::{Gateway, TCPRoute};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{self, ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, NamespacedName, RouteKind};
use crate::triggers::{gateways_for, routes_for};

pub(crate) type ReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Action, ReconcileError>> + 'a>>;

/// A `triggers::*_for` function: store event and reflector cache to keys.
pub(crate) type TriggerFn<K> = fn(&Event, &[Arc<K>], &ConfigStore) -> Vec<Key>;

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
}

/// What `kube-runtime` and the event bus hold for one controller apart from
/// its reflector cache: the keys waiting for a reconcile, timed requeues not
/// yet due, store events not yet mapped, and what `registry::spec_changes`
/// last saw per object.
#[derive(Clone, Default)]
pub(crate) struct Sched {
    pub(crate) queue: BTreeSet<Key>,
    pub(crate) timers: BTreeSet<Key>,
    pub(crate) pending: VecDeque<Event>,
    pub(crate) seen: BTreeMap<Key, u64>,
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
    fn deliver(&mut self, key: Key, obj: Option<Arc<Value>>);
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
    K: Resource<DynamicType = ()> + DeserializeOwned + 'static,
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

    fn deliver(&mut self, key: Key, obj: Option<Arc<Value>>) {
        match obj {
            Some(obj) => {
                let typed: K = serde_json::from_value((*obj).clone()).expect("object deserializes");
                let spec_key = crate::registry::spec_change_key(&typed);
                self.cache.insert(key.clone(), (Arc::new(typed), obj));
                let changed = self.sched.seen.insert(key.clone(), spec_key) != Some(spec_key);
                if changed || !self.desc.spec_filter {
                    self.sched.queue.insert(key);
                }
            }
            None => {
                self.cache.remove(&key);
                self.sched.seen.remove(&key);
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
        self.sched.seen.hash(h);
    }
}

fn key_of<K>(r: ObjectRef<K>) -> Key
where
    K: Resource<DynamicType = ()>,
{
    (r.namespace.unwrap_or_default(), r.name)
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
};

fn model<K>(desc: &'static Descriptor<K>) -> Box<dyn ModelKind>
where
    K: Resource<DynamicType = ()> + DeserializeOwned + 'static,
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
        Kind::Gateway => model(&GATEWAY),
        Kind::TcpRoute => model(&TCP_ROUTE),
        Kind::Service => model(&SERVICE),
    }
}
