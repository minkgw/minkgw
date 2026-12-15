use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use k8s_openapi::api::core::v1::Service;
use kube::runtime::controller::Action;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use super::api_server::{
    Cluster, KINDS, Key, Kind, ObjKey, TwinHasher, canonical_observable,
    canonical_observable_status, client_for, extract_rv, finalize_rv_ranks, hash_for_digest,
    incarnation_of, is_provisioned, is_reconciled_gateway_api_resource, record_rv,
};
use crate::gateway_types::{Gateway, TCPRoute};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{self, ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, GatewayClassState, NamespacedName, RouteKind};
use crate::triggers::{gateways_for, routes_for};

/// One kind's controller: its reflector cache, the objects waiting for a
/// reconcile, the store events it has not mapped yet, and what
/// `registry::spec_changes` last saw per object.
pub(crate) struct KindState<K> {
    pub(crate) cache: BTreeMap<Key, (Arc<K>, Arc<Value>)>,
    pub(crate) queue: BTreeSet<Key>,
    /// Timed requeues (`Action::requeue`, the error policy) not yet due.
    pub(crate) timers: BTreeSet<Key>,
    pub(crate) pending: VecDeque<Event>,
    pub(crate) seen: BTreeMap<Key, String>,
    pub(crate) subscribed: bool,
    pub(crate) spec_filter: bool,
}

impl<K> KindState<K> {
    pub(crate) fn new(subscribed: bool, spec_filter: bool) -> Self {
        Self {
            cache: BTreeMap::new(),
            queue: BTreeSet::new(),
            timers: BTreeSet::new(),
            pending: VecDeque::new(),
            seen: BTreeMap::new(),
            subscribed,
            spec_filter,
        }
    }

    pub(crate) fn fork(&self) -> Self {
        Self {
            cache: self.cache.clone(),
            queue: self.queue.clone(),
            timers: self.timers.clone(),
            pending: self.pending.clone(),
            seen: self.seen.clone(),
            subscribed: self.subscribed,
            spec_filter: self.spec_filter,
        }
    }
}

impl<K: serde::de::DeserializeOwned> KindState<K> {
    /// A watch event reaches the reflector, then (if it is a change a
    /// reconcile can observe) the scheduler.
    pub(crate) fn deliver(&mut self, key: Key, obj: Option<Arc<Value>>) {
        match obj {
            Some(obj) => {
                // What `registry::spec_change_key` hashes.
                let meta = &obj["metadata"];
                let spec_key = format!(
                    "{}|{}|{}|{}",
                    meta["generation"],
                    !meta["deletionTimestamp"].is_null(),
                    meta["labels"],
                    meta["annotations"]
                );
                let typed: K = serde_json::from_value((*obj).clone()).expect("object deserializes");
                self.cache.insert(key.clone(), (Arc::new(typed), obj));
                let changed = self.seen.insert(key.clone(), spec_key.clone()) != Some(spec_key);
                if changed || !self.spec_filter {
                    self.queue.insert(key);
                }
            }
            None => {
                self.cache.remove(&key);
                self.seen.remove(&key);
                self.queue.insert(key);
            }
        }
    }

    pub(crate) fn collect_rvs(&self, resource: &str, out: &mut HashMap<ObjKey, Vec<u64>>) {
        for (key, (_, source)) in &self.cache {
            let obj_key = (resource.to_string(), key.0.clone(), key.1.clone());
            record_rv(out, &obj_key, extract_rv(source));
        }
    }

    pub(crate) fn hash_into(
        &self,
        resource: &str,
        rv_ranks: &HashMap<ObjKey, Vec<u64>>,
        h: &mut impl Hasher,
    ) {
        struct HashFmt<'a, H>(&'a mut H);
        impl<H: Hasher> std::fmt::Write for HashFmt<'_, H> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                self.0.write(s.as_bytes());
                Ok(())
            }
        }

        for (key, (_, source)) in &self.cache {
            key.hash(h);
            let obj_key = (resource.to_string(), key.0.clone(), key.1.clone());
            hash_for_digest(&obj_key, source, rv_ranks, h);
        }
        self.queue.hash(h);
        self.timers.hash(h);
        let _ = std::fmt::Write::write_fmt(&mut HashFmt(h), format_args!("{:?}", self.pending));
        self.seen.hash(h);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum User {
    CreateGateway,
    DeleteGateway,
    /// A delete under a finalizer (`--cascade=foreground`, Argo CD's default):
    /// the object stays, with a deletion timestamp, until [`Step::Finalize`].
    DeleteGatewayForeground,
    CreateRoute,
    DeleteRoute,
    CreateService,
    DeleteService,
}

pub(crate) const USER_ACTIONS: [User; 7] = [
    User::CreateGateway,
    User::DeleteGateway,
    User::DeleteGatewayForeground,
    User::CreateRoute,
    User::DeleteRoute,
    User::CreateService,
    User::DeleteService,
];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Step {
    User(User),
    /// The garbage collector finishes a foreground delete.
    Finalize,
    /// Kubernetes garbage collector reaps objects whose ownerReferences are gone.
    Gc,
    Watch(Kind),
    Bus(Kind),
    Reconcile(Kind, Key),
    /// Stage 2 promotion boundary: initial Gateway/ListenerSet caches have settled.
    SyncParents,
    /// A timed requeue comes due. Only when the controller has nothing else
    /// to do: a second is long next to everything else it does.
    Timer(Kind, Key),
}

impl Step {
    /// Steps that happen with nobody touching the cluster.
    pub(crate) fn is_system(&self) -> bool {
        !matches!(self, Step::User(_))
    }

    pub(crate) fn is_timer(&self) -> bool {
        matches!(self, Step::Timer(..))
    }
}

pub(crate) fn gw_key() -> ObjKey {
    ("gateways".into(), "infra".into(), "gw".into())
}
pub(crate) fn route_key() -> ObjKey {
    ("tcproutes".into(), "apps".into(), "r".into())
}
pub(crate) fn svc_key() -> ObjKey {
    ("services".into(), "apps".into(), "backend".into())
}

pub(crate) fn gateway_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "gw", "namespace": "infra", "generation": 1},
        "spec": {
            "gatewayClassName": "minkgw",
            "listeners": [{"name": "tcp", "port": 9000, "protocol": "TCP",
                           "allowedRoutes": {"namespaces": {"from": "All"}}}]
        }
    })
}

pub(crate) fn route_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TCPRoute",
        "metadata": {"name": "r", "namespace": "apps", "generation": 1},
        "spec": {
            "parentRefs": [{"name": "gw", "namespace": "infra"}],
            "rules": [{"backendRefs": [{"name": "backend", "port": 80}]}]
        }
    })
}

pub(crate) fn service_object() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "backend", "namespace": "apps"},
        "spec": {"ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}]}
    })
}

fn model_timestamp(rv: u64) -> k8s_openapi::jiff::Timestamp {
    let base: k8s_openapi::jiff::Timestamp =
        "2026-01-01T00:00:00Z".parse().expect("valid timestamp");
    base + std::time::Duration::from_secs(rv.saturating_add(1))
}

/// What every step shares: the runtime the reconciles run on and the client
/// whose API server is the running step's [`Cluster`].
pub(crate) struct Harness {
    pub(crate) rt: tokio::runtime::Runtime,
    pub(crate) slot: Arc<Mutex<Cluster>>,
    pub(crate) client: kube::Client,
    pub(crate) template: DataplaneTemplate,
}

impl Harness {
    pub(crate) fn new() -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        let slot = Arc::new(Mutex::new(Cluster::default()));
        let client = {
            let _guard = rt.enter();
            client_for(Arc::clone(&slot))
        };
        Self {
            rt,
            slot,
            client,
            template: DataplaneTemplate::from_env(),
        }
    }
}

pub(crate) struct Sim {
    pub(crate) cluster: Cluster,
    pub(crate) store: Arc<ConfigStore>,
    pub(crate) tap: broadcast::Receiver<(u64, Event)>,
    pub(crate) gateways: KindState<Gateway>,
    pub(crate) routes: KindState<TCPRoute>,
    pub(crate) services: KindState<Service>,
    pub(crate) user_budget: u8,
    pub(crate) allowed_actions: Vec<User>,
    pub(crate) managed_classes: BTreeSet<String>,
    pub(crate) recovery_evidence: BTreeSet<ObjKey>,
    pub(crate) initial_gateways: BTreeSet<Key>,
    pub(crate) initial_gw_watch_remaining: usize,
    pub(crate) settled_initial_gateways: BTreeSet<Key>,
}

fn fresh_store() -> ConfigStore {
    let store = ConfigStore::new_for_model();
    // The GatewayClass is fixed and already accepted.
    store.gateway_classes.insert(
        "minkgw".into(),
        GatewayClassState {
            accepted: true,
            generation: 1,
            deleted: false,
            policy_state: Default::default(),
        },
    );
    store
}

impl Sim {
    /// A controller starting on `objects`: empty store and caches, the initial
    /// LIST of every watched kind waiting to be delivered, with the cold-cache
    /// parent sync gate enabled.
    pub(crate) fn starting_on(objects: &BTreeMap<ObjKey, Arc<Value>>, user_budget: u8) -> Self {
        Self::starting_on_with_gate(objects, user_budget, true)
    }

    pub(crate) fn starting_on_with_gate(
        objects: &BTreeMap<ObjKey, Arc<Value>>,
        user_budget: u8,
        gate_parents: bool,
    ) -> Self {
        let max_rv = objects
            .values()
            .filter_map(|v| extract_rv(v))
            .max()
            .unwrap_or(0);
        let mut cluster = Cluster {
            objects: objects.clone(),
            rv: max_rv,
            ..Default::default()
        };
        // A fresh controller does not reset the API server's UID allocator.
        for (key, obj) in objects {
            if let Some(n) = obj["metadata"]["uid"]
                .as_str()
                .and_then(|uid| incarnation_of(key, uid))
            {
                let seen = cluster.incarnations.entry(key.clone()).or_default();
                *seen = (*seen).max(n);
            }
        }
        let mut initial_gateways = BTreeSet::new();
        let mut initial_gw_watch_remaining = 0usize;
        for (key, obj) in objects {
            if let Some(kind) = Kind::of_resource(&key.0) {
                if kind == Kind::Gateway {
                    initial_gateways.insert((key.1.clone(), key.2.clone()));
                    initial_gw_watch_remaining += 1;
                }
                cluster
                    .watch
                    .entry(kind)
                    .or_default()
                    .push_back((key.clone(), Some(Arc::clone(obj))));
            }
        }
        let store = Arc::new(fresh_store());
        if gate_parents && !objects.is_empty() {
            store.enable_parent_sync_gate();
        }
        let tap = store.events.subscribe();
        Self {
            cluster,
            store,
            tap,
            gateways: KindState::new(true, true),
            routes: KindState::new(true, true),
            services: KindState::new(false, false),
            user_budget,
            allowed_actions: USER_ACTIONS.to_vec(),
            managed_classes: BTreeSet::from(["minkgw".to_string()]),
            recovery_evidence: BTreeSet::new(),
            initial_gateways,
            initial_gw_watch_remaining,
            settled_initial_gateways: BTreeSet::new(),
        }
    }

    pub(crate) fn fork(&self) -> Self {
        let store = Arc::new(self.store.fork_for_model());
        let tap = store.events.subscribe();
        Self {
            cluster: self.cluster.clone(),
            store,
            tap,
            gateways: self.gateways.fork(),
            routes: self.routes.fork(),
            services: self.services.fork(),
            user_budget: self.user_budget,
            allowed_actions: self.allowed_actions.clone(),
            managed_classes: self.managed_classes.clone(),
            recovery_evidence: self.recovery_evidence.clone(),
            initial_gateways: self.initial_gateways.clone(),
            initial_gw_watch_remaining: self.initial_gw_watch_remaining,
            settled_initial_gateways: self.settled_initial_gateways.clone(),
        }
    }

    /// What a user can see once the dust settles: the entire `ConfigStore`,
    /// the status of every reconciled Gateway API object, and the spec (and data
    /// for Secrets) of every provisioned object.
    pub(crate) fn observable(&self) -> String {
        let mut out = self.store.canonical_dump_for_model();
        for (key, obj) in &self.cluster.objects {
            if is_reconciled_gateway_api_resource(&key.0) {
                out.push_str(&format!(
                    "status {} {}/{}: {}\n",
                    key.0,
                    key.1,
                    key.2,
                    canonical_observable_status(&obj["status"])
                ));
            }
            if is_provisioned(obj) {
                out.push_str(&format!(
                    "provisioned {} {}/{}: {}\n",
                    key.0,
                    key.1,
                    key.2,
                    canonical_observable(&obj["spec"])
                ));
                if key.0 == "secrets" {
                    out.push_str(&format!(
                        "provisioned-data {} {}/{}: {}\n",
                        key.0,
                        key.1,
                        key.2,
                        canonical_observable(&obj["data"])
                    ));
                }
            }
        }
        out
    }

    fn collect_rv_ranks(&self) -> HashMap<ObjKey, Vec<u64>> {
        let mut collected: HashMap<ObjKey, Vec<u64>> = HashMap::new();
        for (key, obj) in &self.cluster.objects {
            record_rv(&mut collected, key, extract_rv(obj));
        }
        for events in self.cluster.watch.values() {
            for (key, obj) in events {
                if let Some(obj) = obj {
                    record_rv(&mut collected, key, extract_rv(obj));
                }
            }
        }
        self.gateways.collect_rvs("gateways", &mut collected);
        self.routes.collect_rvs("tcproutes", &mut collected);
        self.services.collect_rvs("services", &mut collected);
        for entry in self.store.config_map_rvs.iter() {
            let k = entry.key();
            let obj_key = ("configmaps".into(), k.namespace.clone(), k.name.clone());
            record_rv(&mut collected, &obj_key, entry.value().parse::<u64>().ok());
        }
        for entry in self.store.pending_lkg_cleanups.iter() {
            if let Some(rv) = entry
                .value()
                .observed_secret_rv
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
            {
                let obj_key = (
                    "secrets".into(),
                    entry.value().lkg_namespace.clone(),
                    crate::tls_policy::LKG_SECRET_NAME.to_string(),
                );
                record_rv(&mut collected, &obj_key, Some(rv));
            }
        }
        finalize_rv_ranks(collected)
    }

    /// Identity of the whole state: two states with the same digest behave
    /// identically from here on (keeps per-object version order via dense ranks).
    pub(crate) fn digest(&self) -> u128 {
        let rv_ranks = self.collect_rv_ranks();
        let mut h = TwinHasher::default();
        self.store.hash_for_model(&rv_ranks, &mut h);
        for (key, obj) in &self.cluster.objects {
            key.hash(&mut h);
            hash_for_digest(key, obj, &rv_ranks, &mut h);
        }
        for (kind, events) in &self.cluster.watch {
            for (key, obj) in events {
                (kind, key, obj.is_some()).hash(&mut h);
                if let Some(obj) = obj {
                    hash_for_digest(key, obj, &rv_ranks, &mut h);
                }
            }
        }
        self.gateways.hash_into("gateways", &rv_ranks, &mut h);
        self.routes.hash_into("tcproutes", &rv_ranks, &mut h);
        self.services.hash_into("services", &rv_ranks, &mut h);
        self.user_budget.hash(&mut h);
        self.initial_gw_watch_remaining.hash(&mut h);
        self.initial_gateways.hash(&mut h);
        self.settled_initial_gateways.hash(&mut h);
        if self.user_budget > 0 {
            for &action in &self.allowed_actions {
                let key = match action {
                    User::CreateGateway => gw_key(),
                    User::CreateRoute => route_key(),
                    User::CreateService => svc_key(),
                    User::DeleteGateway
                    | User::DeleteGatewayForeground
                    | User::DeleteRoute
                    | User::DeleteService => continue,
                };
                if !self.cluster.objects.contains_key(&key) || self.user_budget >= 2 {
                    let inc = self.cluster.incarnations.get(&key).copied().unwrap_or(0);
                    (key, inc).hash(&mut h);
                }
            }
        }
        h.finish_u128()
    }

    fn can_sync_parents(&self) -> bool {
        !self.store.parents_synced()
            && self.initial_gw_watch_remaining == 0
            && self.initial_gateways.iter().all(|k| {
                self.settled_initial_gateways.contains(k) || !self.gateways.cache.contains_key(k)
            })
    }

    pub(crate) fn enabled(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        if self.user_budget > 0 {
            let has = |k: ObjKey| self.cluster.objects.contains_key(&k);
            let gw_live = self
                .cluster
                .objects
                .get(&gw_key())
                .is_some_and(|gw| gw["metadata"]["deletionTimestamp"].is_null());
            for &action in &self.allowed_actions {
                let possible = match action {
                    User::CreateGateway => !has(gw_key()),
                    User::DeleteGateway | User::DeleteGatewayForeground => gw_live,
                    User::CreateRoute => !has(route_key()),
                    User::DeleteRoute => has(route_key()),
                    User::CreateService => !has(svc_key()),
                    User::DeleteService => has(svc_key()),
                };
                if possible {
                    steps.push(Step::User(action));
                }
            }
        }
        if self
            .cluster
            .objects
            .get(&gw_key())
            .is_some_and(|gw| !gw["metadata"]["deletionTimestamp"].is_null())
        {
            steps.push(Step::Finalize);
        }
        for kind in KINDS {
            if self.cluster.watch.get(&kind).is_some_and(|q| !q.is_empty()) {
                steps.push(Step::Watch(kind));
            }
        }
        if !self.gateways.pending.is_empty() {
            steps.push(Step::Bus(Kind::Gateway));
        }
        if !self.routes.pending.is_empty() {
            steps.push(Step::Bus(Kind::TcpRoute));
        }
        let queued = |kind, queue: &BTreeSet<Key>| {
            queue
                .iter()
                .map(move |k| Step::Reconcile(kind, k.clone()))
                .collect::<Vec<_>>()
        };
        steps.extend(queued(Kind::Gateway, &self.gateways.queue));
        steps.extend(queued(Kind::TcpRoute, &self.routes.queue));
        steps.extend(queued(Kind::Service, &self.services.queue));
        if self.can_sync_parents() {
            steps.push(Step::SyncParents);
        }
        let busy = steps.iter().any(|s| {
            matches!(
                s,
                Step::Watch(_)
                    | Step::Bus(_)
                    | Step::Reconcile(..)
                    | Step::SyncParents
                    | Step::Finalize
            )
        });
        if !busy {
            if self.cluster.has_orphans() {
                steps.push(Step::Gc);
            } else {
                let due = |kind, timers: &BTreeSet<Key>| {
                    timers
                        .iter()
                        .map(move |k| Step::Timer(kind, k.clone()))
                        .collect::<Vec<_>>()
                };
                steps.extend(due(Kind::Gateway, &self.gateways.timers));
                steps.extend(due(Kind::TcpRoute, &self.routes.timers));
                steps.extend(due(Kind::Service, &self.services.timers));
            }
        }
        steps
    }

    /// The `Gone` hooks of `main.rs`.
    fn gone(&self, kind: Kind, key: &Key) {
        let store = &self.store;
        let name = NamespacedName {
            namespace: key.0.clone(),
            name: key.1.clone(),
        };
        match kind {
            Kind::Gateway => {
                store.evict_gateway(&name);
            }
            Kind::TcpRoute => {
                reconcilers::remove_route(store, &store.tcp_routes, RouteKind::Tcp, &name);
            }
            Kind::Service => {
                reconcilers::service::forget(store, &key.0, &key.1);
            }
        }
    }

    /// What `registry` does with a reconcile's result: evict on a 404, run
    /// again later on any other error or a timed requeue.
    fn settle(&mut self, kind: Kind, key: Key, result: Result<Action, ReconcileError>) -> bool {
        let (settled, rerun) = match result {
            Ok(action) => (true, action != Action::await_change()),
            Err(e) if crate::registry::is_not_found(&e) => {
                self.gone(kind, &key);
                (true, false)
            }
            Err(_) => (false, true),
        };
        if rerun {
            match kind {
                Kind::Gateway => self.gateways.timers.insert(key),
                Kind::TcpRoute => self.routes.timers.insert(key),
                Kind::Service => self.services.timers.insert(key),
            };
        }
        settled
    }

    pub(crate) fn apply(&mut self, step: &Step, h: &Harness) {
        self.cluster.last_writes.clear();
        match step {
            Step::User(action) => {
                self.user_budget -= 1;
                match action {
                    User::CreateGateway => self.cluster.put(gw_key(), gateway_object()),
                    User::CreateRoute => self.cluster.put(route_key(), route_object()),
                    User::CreateService => self.cluster.put(svc_key(), service_object()),
                    User::DeleteGateway => drop(self.cluster.remove(&gw_key())),
                    User::DeleteRoute => drop(self.cluster.remove(&route_key())),
                    User::DeleteService => drop(self.cluster.remove(&svc_key())),
                    User::DeleteGatewayForeground => {
                        let mut gw = (*self.cluster.objects[&gw_key()]).clone();
                        gw["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
                        gw["metadata"]["finalizers"] = json!(["foregroundDeletion"]);
                        self.cluster.put(gw_key(), gw);
                    }
                }
            }
            Step::Finalize => drop(self.cluster.remove(&gw_key())),
            Step::Gc => self.cluster.gc_orphans(),
            Step::SyncParents => {
                self.store.mark_parents_synced();
                self.initial_gateways.clear();
                self.settled_initial_gateways.clear();
            }
            Step::Watch(kind) => {
                let (key, obj) = self
                    .cluster
                    .watch
                    .get_mut(kind)
                    .and_then(VecDeque::pop_front)
                    .expect("enabled");
                let short = (key.1.clone(), key.2.clone());
                match kind {
                    Kind::Gateway => {
                        self.initial_gw_watch_remaining =
                            self.initial_gw_watch_remaining.saturating_sub(1);
                        self.gateways.deliver(short, obj);
                    }
                    Kind::TcpRoute => self.routes.deliver(short, obj),
                    Kind::Service => {
                        // `Controller::owns`: a dataplane Service wakes its Gateway.
                        let owner = self
                            .services
                            .cache
                            .get(&short)
                            .and_then(|(s, _)| s.metadata.owner_references.clone())
                            .or_else(|| {
                                obj.as_ref().and_then(|o| {
                                    serde_json::from_value(o["metadata"]["ownerReferences"].clone())
                                        .ok()
                                })
                            })
                            .unwrap_or_default();
                        for o in owner.iter().filter(|o| o.kind == "Gateway") {
                            self.gateways
                                .queue
                                .insert((short.0.clone(), o.name.clone()));
                        }
                        self.services.deliver(short, obj);
                    }
                }
            }
            Step::Bus(Kind::Gateway) => {
                let event = self.gateways.pending.pop_front().expect("enabled");
                let cache: Vec<Arc<Gateway>> = self
                    .gateways
                    .cache
                    .values()
                    .map(|(o, _)| Arc::clone(o))
                    .collect();
                for r in gateways_for(&event, &cache, &self.store) {
                    self.gateways
                        .queue
                        .insert((r.namespace.unwrap_or_default(), r.name));
                }
            }
            Step::Bus(Kind::TcpRoute) => {
                let event = self.routes.pending.pop_front().expect("enabled");
                let cache: Vec<Arc<TCPRoute>> = self
                    .routes
                    .cache
                    .values()
                    .map(|(o, _)| Arc::clone(o))
                    .collect();
                for r in routes_for(&event, &cache) {
                    self.routes
                        .queue
                        .insert((r.namespace.unwrap_or_default(), r.name));
                }
            }
            Step::Bus(Kind::Service) => unreachable!("the Service controller has no subscription"),
            Step::Timer(kind, key) => {
                let (timers, queue) = match kind {
                    Kind::Gateway => (&mut self.gateways.timers, &mut self.gateways.queue),
                    Kind::TcpRoute => (&mut self.routes.timers, &mut self.routes.queue),
                    Kind::Service => (&mut self.services.timers, &mut self.services.queue),
                };
                timers.remove(key);
                queue.insert(key.clone());
            }
            Step::Reconcile(kind, key) => {
                let _clock = crate::status::pin_condition_time(model_timestamp(self.cluster.rv));
                let ctx = Arc::new(ReconcileContext {
                    store: Arc::clone(&self.store),
                    client: h.client.clone(),
                });
                *h.slot.lock().unwrap_or_else(|e| e.into_inner()) =
                    std::mem::take(&mut self.cluster);
                let result = match kind {
                    Kind::Gateway => {
                        self.gateways.queue.remove(key);
                        self.gateways.timers.remove(key);
                        self.gateways
                            .cache
                            .get(key)
                            .map(|(gw, _)| Arc::clone(gw))
                            .map(|gw| {
                                h.rt.block_on(
                                    reconcilers::gateway::reconcile_gateway_with_template(
                                        gw,
                                        ctx,
                                        &h.template,
                                    ),
                                )
                            })
                    }
                    Kind::TcpRoute => {
                        self.routes.queue.remove(key);
                        self.routes.timers.remove(key);
                        self.routes
                            .cache
                            .get(key)
                            .map(|(r, _)| Arc::clone(r))
                            .map(|r| {
                                h.rt.block_on(
                                    reconcilers::l4_route::reconcile_l4_route::<TCPRoute>(r, ctx),
                                )
                            })
                    }
                    Kind::Service => {
                        self.services.queue.remove(key);
                        self.services.timers.remove(key);
                        self.services
                            .cache
                            .get(key)
                            .map(|(s, _)| Arc::clone(s))
                            .map(|s| {
                                h.rt.block_on(reconcilers::service::reconcile_service(s, ctx))
                            })
                    }
                };
                self.cluster =
                    std::mem::take(&mut *h.slot.lock().unwrap_or_else(|e| e.into_inner()));
                let settled = match result {
                    // The runtime's `ObjectNotFound`: not in the reflector any more.
                    None => {
                        self.gone(*kind, key);
                        false
                    }
                    Some(result) => self.settle(*kind, key.clone(), result),
                };
                if *kind == Kind::Gateway && settled && self.initial_gateways.contains(key) {
                    self.settled_initial_gateways.insert(key.clone());
                }
            }
        }
        while let Ok((_, event)) = self.tap.try_recv() {
            if self.gateways.subscribed {
                self.gateways.pending.push_back(event.clone());
            }
            if self.routes.subscribed {
                self.routes.pending.push_back(event);
            }
        }
    }

    /// Run the controller's own steps in a fixed order until letting every
    /// timer come due changes nothing a user can see, bounding every step kind
    /// so a non-timer livelock in the oracle never hangs.
    pub(crate) fn run_to_rest(&mut self, h: &Harness) {
        const MAX_ORACLE_ROUNDS: usize = 200;
        const MAX_STEPS_PER_ROUND: usize = 250;
        const MAX_ORACLE_TOTAL_STEPS: usize = 2_000;

        let mut total_steps = 0usize;
        let mut recent = VecDeque::with_capacity(32);

        for _ in 0..MAX_ORACLE_ROUNDS {
            let before = self.observable();
            let mut timers_left = 8usize;
            let mut round_steps = 0usize;
            while let Some(step) = self.enabled().into_iter().find(Step::is_system) {
                if step.is_timer() {
                    if timers_left == 0 {
                        break;
                    }
                    timers_left -= 1;
                }
                total_steps += 1;
                round_steps += 1;
                if recent.len() == 32 {
                    recent.pop_front();
                }
                recent.push_back(step.clone());
                assert!(
                    total_steps <= MAX_ORACLE_TOTAL_STEPS && round_steps <= MAX_STEPS_PER_ROUND,
                    "a fresh controller exceeded its step budget ({total_steps} steps); recent: {recent:?}\n{}",
                    self.observable()
                );
                self.apply(&step, h);
            }
            let only_timers = self
                .enabled()
                .iter()
                .all(|s| s.is_timer() || !s.is_system());
            if only_timers && self.observable() == before {
                return;
            }
        }
        panic!(
            "a fresh controller did not come to rest after {MAX_ORACLE_ROUNDS} rounds; recent: {recent:?}\n{}",
            self.observable()
        );
    }
}
