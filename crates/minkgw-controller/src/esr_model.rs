//! Bounded model check of reconcile convergence, run against the real
//! reconcile functions.
//!
//! The property is *eventually stable reconciliation*: once the cluster stops
//! changing, every schedule of the controller's own steps ends in the same
//! place, and that place is what a controller started fresh on that cluster
//! would compute. It is the claim `triggers` makes informally ("the event
//! follows the write, so the dependent reconcile reads the new state"), checked
//! over every interleaving of a small world instead of the ones a unit test
//! happens to pick.
//!
//! What is real: the reconcile functions (the Gateway's goes all the way
//! through provisioning), the store, the event payloads, the `triggers`
//! mapping functions, the eviction hooks and the status-patch helpers.
//!
//! What is a model:
//! - the API server ([`Cluster`]): objects, `resourceVersion` conflicts, one
//!   ordered watch stream per kind, deletion under a finalizer, garbage
//!   collection of owned objects. An apply is a deep merge; there is no field
//!   ownership, admission or defaulting.
//! - kube-runtime: per kind, a set of object keys waiting for a reconcile; a
//!   key not in the reflector is the runtime's `ObjectNotFound`. A reconcile is
//!   one atomic step, so interleavings at its `.await`s, or between threads
//!   inside the store, are not explored.
//! - time: a timed requeue comes due only when nothing else is ready.
//! - the user: at most `budget` actions from [`User`], at any moment.
//!
//! The world is one Gateway, one TCPRoute bound to it and one backend Service.
//! `MODEL_BUDGET=<n>` explores more user actions than the default.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use k8s_openapi::api::core::v1::Service;
use kube::client::Body;
use kube::runtime::controller::Action;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::gateway_types::{Gateway, TCPRoute};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{self, ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, GatewayClassState, NamespacedName, RouteKind};
use crate::triggers::{gateways_for, routes_for};

// ---------------------------------------------------------------------------
// The API server
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Gateway,
    TcpRoute,
    Service,
}

const KINDS: [Kind; 3] = [Kind::Gateway, Kind::TcpRoute, Kind::Service];

impl Kind {
    fn of_resource(resource: &str) -> Option<Kind> {
        match resource {
            "gateways" => Some(Kind::Gateway),
            "tcproutes" => Some(Kind::TcpRoute),
            "services" => Some(Kind::Service),
            _ => None,
        }
    }
}

/// (resource, namespace, name)
type ObjKey = (String, String, String);
/// (namespace, name)
type Key = (String, String);

/// Objects, their watch streams, and nothing else: no admission, no field
/// ownership (an apply is a deep merge), garbage collection of owned objects
/// in the same step as the owner's removal.
#[derive(Clone, Default)]
struct Cluster {
    objects: BTreeMap<ObjKey, Value>,
    rv: u64,
    incarnations: BTreeMap<ObjKey, u32>,
    watch: BTreeMap<Kind, VecDeque<(ObjKey, Option<Value>)>>,
}

/// An object without what differs between two otherwise identical runs.
fn canonical(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "resourceVersion" | "managedFields" | "lastTransitionTime"
                    )
                })
                .map(|(k, v)| (k.clone(), canonical(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// Hash what [`canonical`] keeps, without building it.
fn hash_canonical(v: &Value, h: &mut impl std::hash::Hasher) {
    use std::hash::Hash;
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                if !matches!(
                    k.as_str(),
                    "resourceVersion" | "managedFields" | "lastTransitionTime"
                ) {
                    k.hash(h);
                    hash_canonical(v, h);
                }
            }
            0xfeu8.hash(h);
        }
        Value::Array(a) => {
            for v in a {
                hash_canonical(v, h);
            }
            0xffu8.hash(h);
        }
        other => other.to_string().hash(h),
    }
}

/// Two independently seeded hashers fed the same bytes: 128 bits, so a
/// collision between two of a few million states is not a practical concern.
struct TwinHasher(
    std::collections::hash_map::DefaultHasher,
    std::collections::hash_map::DefaultHasher,
);

impl Default for TwinHasher {
    fn default() -> Self {
        use std::hash::Hasher;
        let mut second = std::collections::hash_map::DefaultHasher::new();
        second.write_u8(0x5a);
        Self(std::collections::hash_map::DefaultHasher::new(), second)
    }
}

impl std::hash::Hasher for TwinHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
        self.1.write(bytes);
    }

    fn finish(&self) -> u64 {
        self.0.finish()
    }
}

fn deep_merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    b.remove(k);
                } else {
                    deep_merge(b.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

fn status_failure(code: u16, reason: &str) -> (u16, Value) {
    (
        code,
        json!({"kind": "Status", "apiVersion": "v1", "status": "Failure",
               "reason": reason, "message": reason, "code": code}),
    )
}

impl Cluster {
    fn put(&mut self, key: ObjKey, mut obj: Value) {
        if self
            .objects
            .get(&key)
            .is_some_and(|old| canonical(old) == canonical(&obj))
        {
            return;
        }
        self.rv += 1;
        if !self.objects.contains_key(&key) {
            let n = self.incarnations.entry(key.clone()).or_default();
            *n += 1;
            obj["metadata"]["uid"] = json!(format!("{}-{}-{}", key.0, key.2, n));
        }
        obj["metadata"]["resourceVersion"] = json!(self.rv.to_string());
        self.objects.insert(key.clone(), obj.clone());
        if let Some(kind) = Kind::of_resource(&key.0) {
            self.watch
                .entry(kind)
                .or_default()
                .push_back((key, Some(obj)));
        }
    }

    fn remove(&mut self, key: &ObjKey) -> Option<Value> {
        let gone = self.objects.remove(key)?;
        self.rv += 1;
        if let Some(kind) = Kind::of_resource(&key.0) {
            self.watch
                .entry(kind)
                .or_default()
                .push_back((key.clone(), None));
        }
        let uid = gone["metadata"]["uid"].clone();
        let owned: Vec<ObjKey> = self
            .objects
            .iter()
            .filter(|(_, o)| {
                o["metadata"]["ownerReferences"]
                    .as_array()
                    .is_some_and(|refs| refs.iter().any(|r| r["uid"] == uid))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in owned {
            self.remove(&k);
        }
        Some(gone)
    }

    /// The REST surface the controller uses, over `objects`.
    fn handle(&mut self, method: &http::Method, path: &str, body: &[u8]) -> (u16, Value) {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let rest = match segs.as_slice() {
            ["api", _, rest @ ..] => rest,
            ["apis", _, _, rest @ ..] => rest,
            _ => return status_failure(404, "NotFound"),
        };
        let (ns, resource, name, sub) = match rest {
            ["namespaces", ns, res] => (*ns, *res, None, None),
            ["namespaces", ns, res, name] => (*ns, *res, Some(*name), None),
            ["namespaces", ns, res, name, sub] => (*ns, *res, Some(*name), Some(*sub)),
            [res] => ("", *res, None, None),
            [res, name] => ("", *res, Some(*name), None),
            _ => return status_failure(404, "NotFound"),
        };
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let name = name
            .map(str::to_string)
            .or_else(|| body["metadata"]["name"].as_str().map(str::to_string));
        let Some(name) = name else {
            let items: Vec<Value> = self
                .objects
                .iter()
                .filter(|(k, _)| k.0 == resource && (ns.is_empty() || k.1 == ns))
                .map(|(_, o)| o.clone())
                .collect();
            return (
                200,
                json!({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": items}),
            );
        };
        let key: ObjKey = (resource.to_string(), ns.to_string(), name);
        let current = self.objects.get(&key).cloned();
        let stale = |cur: &Value| {
            body["metadata"]["resourceVersion"]
                .as_str()
                .is_some_and(|rv| cur["metadata"]["resourceVersion"] != rv)
        };
        match method.as_str() {
            "GET" => current.map_or(status_failure(404, "NotFound"), |o| (200, o)),
            "DELETE" => self
                .remove(&key)
                .map_or(status_failure(404, "NotFound"), |o| (200, o)),
            "POST" if current.is_some() => status_failure(409, "AlreadyExists"),
            "POST" => {
                self.put(key.clone(), body);
                (201, self.objects[&key].clone())
            }
            "PUT" | "PATCH" => {
                if current.as_ref().is_some_and(stale) {
                    return status_failure(409, "Conflict");
                }
                let mut next = match (current, sub) {
                    (None, Some(_)) => return status_failure(404, "NotFound"),
                    (None, None) => json!({}),
                    (Some(cur), _) => cur,
                };
                match (sub, body.is_array()) {
                    // A JSON patch (managedFields surgery): nothing we model.
                    (_, true) => {}
                    (Some(sub), _) => next[sub] = body[sub].clone(),
                    (None, _) => deep_merge(&mut next, &body),
                }
                self.put(key.clone(), next);
                (200, self.objects[&key].clone())
            }
            _ => status_failure(405, "MethodNotAllowed"),
        }
    }
}

/// One kube client for the whole exploration; the cluster it talks to is
/// whichever one the running step lent it.
fn client_for(slot: Arc<Mutex<Cluster>>) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let slot = Arc::clone(&slot);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let body = req.into_body().collect_bytes().await?;
            let (code, val) = slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .handle(&method, &path, &body);
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                http::Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&val)?))?,
            )
        }
    });
    kube::Client::new(svc, "default")
}

// ---------------------------------------------------------------------------
// The controller
// ---------------------------------------------------------------------------

/// One kind's controller: its reflector cache, the objects waiting for a
/// reconcile, the store events it has not mapped yet, and what
/// `registry::spec_changes` last saw per object.
struct KindState<K> {
    cache: BTreeMap<Key, (Arc<K>, Arc<Value>)>,
    queue: BTreeSet<Key>,
    /// Timed requeues (`Action::requeue`, the error policy) not yet due.
    timers: BTreeSet<Key>,
    pending: VecDeque<Event>,
    seen: BTreeMap<Key, String>,
    subscribed: bool,
    spec_filter: bool,
}

impl<K> KindState<K> {
    fn new(subscribed: bool, spec_filter: bool) -> Self {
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

    fn fork(&self) -> Self {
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
    fn deliver(&mut self, key: Key, obj: Option<Value>) {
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
                let typed: K = serde_json::from_value(obj.clone()).expect("object deserializes");
                self.cache
                    .insert(key.clone(), (Arc::new(typed), Arc::new(obj)));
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

    fn hash_into(&self, h: &mut impl std::hash::Hasher) {
        use std::hash::Hash;
        for (key, (_, source)) in &self.cache {
            key.hash(h);
            hash_canonical(source, h);
        }
        self.queue.hash(h);
        self.timers.hash(h);
        format!("{:?}", self.pending).hash(h);
        self.seen.hash(h);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum User {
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

const USER_ACTIONS: [User; 7] = [
    User::CreateGateway,
    User::DeleteGateway,
    User::DeleteGatewayForeground,
    User::CreateRoute,
    User::DeleteRoute,
    User::CreateService,
    User::DeleteService,
];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Step {
    User(User),
    /// The garbage collector finishes a foreground delete.
    Finalize,
    Watch(Kind),
    Bus(Kind),
    Reconcile(Kind, Key),
    /// A timed requeue comes due. Only when the controller has nothing else
    /// to do: a second is long next to everything else it does.
    Timer(Kind, Key),
}

impl Step {
    /// Steps that happen with nobody touching the cluster.
    fn is_system(&self) -> bool {
        !matches!(self, Step::User(_))
    }
}

fn gw_key() -> ObjKey {
    ("gateways".into(), "infra".into(), "gw".into())
}
fn route_key() -> ObjKey {
    ("tcproutes".into(), "apps".into(), "r".into())
}
fn svc_key() -> ObjKey {
    ("services".into(), "apps".into(), "backend".into())
}

fn gateway_object() -> Value {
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

fn route_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TCPRoute",
        "metadata": {"name": "r", "namespace": "apps", "generation": 1},
        "spec": {
            "parentRefs": [{"name": "gw", "namespace": "infra"}],
            "rules": [{"backendRefs": [{"name": "backend", "port": 80}]}]
        }
    })
}

fn service_object() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "backend", "namespace": "apps"},
        "spec": {"ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}]}
    })
}

/// What every step shares: the runtime the reconciles run on and the client
/// whose API server is the running step's [`Cluster`].
struct Harness {
    rt: tokio::runtime::Runtime,
    slot: Arc<Mutex<Cluster>>,
    client: kube::Client,
    template: DataplaneTemplate,
}

impl Harness {
    fn new() -> Self {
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

struct Sim {
    cluster: Cluster,
    store: Arc<ConfigStore>,
    tap: broadcast::Receiver<(u64, Event)>,
    gateways: KindState<Gateway>,
    routes: KindState<TCPRoute>,
    services: KindState<Service>,
    user_budget: u8,
}

macro_rules! each_store_map {
    ($m:ident) => {
        $m!(
            gateway_classes,
            gateways,
            listener_sets,
            http_routes,
            grpc_routes,
            tls_routes,
            tcp_routes,
            udp_routes,
            reference_grants,
            endpoints,
            backend_tls_policies,
            secrets,
            config_maps,
            gateway_tls,
            service_port_map,
            service_app_protocols,
            service_port_names,
            namespace_labels,
            static_address_conflicts
        )
    };
}

fn fresh_store() -> ConfigStore {
    let mut store = ConfigStore::new();
    // Thousands of stores are alive at once; the default shard count is sized
    // for contention the model does not have.
    macro_rules! shrink {
        ($($f:ident),*) => {$( store.$f = dashmap::DashMap::with_shard_amount(2); )*};
    }
    each_store_map!(shrink);
    // The GatewayClass is fixed and already accepted.
    store.gateway_classes.insert(
        "minkgw".into(),
        GatewayClassState {
            accepted: true,
            generation: 1,
        },
    );
    store
}

/// Everything in the store a reconcile or the compiler reads, in a fixed order.
/// (Not `service_replacements`, which holds wall-clock deadlines, nor the
/// compile loop's bookkeeping: neither is exercised here.)
fn store_dump(store: &ConfigStore) -> String {
    let mut out = String::new();
    macro_rules! dump {
        ($($f:ident),*) => {$({
            let mut rows: Vec<String> = store
                .$f
                .iter()
                .map(|e| format!("{:?} => {:?}", e.key(), e.value()))
                .collect();
            rows.sort();
            for row in rows {
                out.push_str(concat!(stringify!($f), ": "));
                out.push_str(&row);
                out.push('\n');
            }
        })*};
    }
    each_store_map!(dump);
    out
}

fn fork_store(store: &ConfigStore) -> ConfigStore {
    let mut copy = ConfigStore::new();
    macro_rules! copy {
        ($($f:ident),*) => {$( copy.$f = store.$f.clone(); )*};
    }
    each_store_map!(copy);
    copy
}

impl Sim {
    /// A controller starting on `objects`: empty store and caches, the initial
    /// LIST of every watched kind waiting to be delivered.
    fn starting_on(objects: &BTreeMap<ObjKey, Value>, user_budget: u8) -> Self {
        let mut cluster = Cluster {
            objects: objects.clone(),
            ..Default::default()
        };
        for (key, obj) in objects {
            if let Some(kind) = Kind::of_resource(&key.0) {
                cluster
                    .watch
                    .entry(kind)
                    .or_default()
                    .push_back((key.clone(), Some(obj.clone())));
            }
        }
        let store = Arc::new(fresh_store());
        let tap = store.events.subscribe();
        Self {
            cluster,
            store,
            tap,
            gateways: KindState::new(true, true),
            routes: KindState::new(true, true),
            services: KindState::new(false, false),
            user_budget,
        }
    }

    fn fork(&self) -> Self {
        let store = Arc::new(fork_store(&self.store));
        let tap = store.events.subscribe();
        Self {
            cluster: self.cluster.clone(),
            store,
            tap,
            gateways: self.gateways.fork(),
            routes: self.routes.fork(),
            services: self.services.fork(),
            user_budget: self.user_budget,
        }
    }

    /// What a user can see once the dust settles: the store (so the compiled
    /// config) and the status the controller wrote on each object.
    fn observable(&self) -> String {
        let mut out = store_dump(&self.store);
        for (key, obj) in &self.cluster.objects {
            if key.0 == "tcproutes" {
                out.push_str(&format!(
                    "status {}/{}: {}\n",
                    key.1,
                    key.2,
                    canonical(&obj["status"])
                ));
            }
        }
        out
    }

    /// Identity of the whole state: two states with the same digest behave
    /// the same from here on. (`Cluster::incarnations` is left out on purpose:
    /// it only decides how future uids are spelled.)
    fn digest(&self) -> u128 {
        use std::hash::{Hash, Hasher};
        let mut h = TwinHasher::default();
        store_dump(&self.store).hash(&mut h);
        for (key, obj) in &self.cluster.objects {
            key.hash(&mut h);
            hash_canonical(obj, &mut h);
        }
        for (kind, events) in &self.cluster.watch {
            for (key, obj) in events {
                (kind, key, obj.is_some()).hash(&mut h);
                if let Some(obj) = obj {
                    hash_canonical(obj, &mut h);
                }
            }
        }
        self.gateways.hash_into(&mut h);
        self.routes.hash_into(&mut h);
        self.services.hash_into(&mut h);
        self.user_budget.hash(&mut h);
        (u128::from(h.0.finish()) << 64) | u128::from(h.1.finish())
    }

    fn enabled(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        if self.user_budget > 0 {
            let has = |k: ObjKey| self.cluster.objects.contains_key(&k);
            let gw_live = self
                .cluster
                .objects
                .get(&gw_key())
                .is_some_and(|gw| gw["metadata"]["deletionTimestamp"].is_null());
            for action in USER_ACTIONS {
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
        let busy = steps
            .iter()
            .any(|s| matches!(s, Step::Watch(_) | Step::Bus(_) | Step::Reconcile(..)));
        if !busy {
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
                reconcilers::gateway::forget(store, &name);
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
    fn settle(&mut self, kind: Kind, key: Key, result: Result<Action, ReconcileError>) {
        let rerun = match result {
            Ok(action) => action != Action::await_change(),
            Err(e) if crate::registry::is_not_found(&e) => {
                self.gone(kind, &key);
                false
            }
            Err(_) => true,
        };
        if rerun {
            match kind {
                Kind::Gateway => self.gateways.timers.insert(key),
                Kind::TcpRoute => self.routes.timers.insert(key),
                Kind::Service => self.services.timers.insert(key),
            };
        }
    }

    fn apply(&mut self, step: &Step, h: &Harness) {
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
                        let mut gw = self.cluster.objects[&gw_key()].clone();
                        gw["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
                        gw["metadata"]["finalizers"] = json!(["foregroundDeletion"]);
                        self.cluster.put(gw_key(), gw);
                    }
                }
            }
            Step::Finalize => drop(self.cluster.remove(&gw_key())),
            Step::Watch(kind) => {
                let (key, obj) = self
                    .cluster
                    .watch
                    .get_mut(kind)
                    .and_then(VecDeque::pop_front)
                    .expect("enabled");
                let short = (key.1.clone(), key.2.clone());
                match kind {
                    Kind::Gateway => self.gateways.deliver(short, obj),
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
                match result {
                    // The runtime's `ObjectNotFound`: not in the reflector any more.
                    None => self.gone(*kind, key),
                    Some(result) => self.settle(*kind, key.clone(), result),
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
    /// timer come due changes nothing a user can see.
    fn run_to_rest(&mut self, h: &Harness) {
        for _ in 0..200 {
            let before = self.observable();
            // Everything that is ready, then a few rounds of timers coming due.
            let mut timers_left = 8;
            while let Some(step) = self.enabled().into_iter().find(Step::is_system) {
                if matches!(step, Step::Timer(..)) {
                    if timers_left == 0 {
                        break;
                    }
                    timers_left -= 1;
                }
                self.apply(&step, h);
            }
            let only_timers = self
                .enabled()
                .iter()
                .all(|s| matches!(s, Step::Timer(..) | Step::User(_)));
            if only_timers && self.observable() == before {
                return;
            }
        }
        panic!(
            "a fresh controller did not come to rest:\n{}",
            self.observable()
        );
    }
}

// ---------------------------------------------------------------------------
// The exploration
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Node {
    /// Every step taken from here, and where it led.
    edges: Vec<(Step, usize)>,
    /// Shortest way here from the initial state (filled in after exploring).
    parent: Option<(usize, Step)>,
}

struct Report {
    states: usize,
    edges: usize,
    resting: usize,
    violations: Vec<String>,
}

fn path_to(nodes: &[Node], mut id: usize) -> Vec<Step> {
    let mut path = Vec::new();
    while let Some((parent, step)) = &nodes[id].parent {
        path.push(step.clone());
        id = *parent;
    }
    path.reverse();
    path
}

/// Strongly connected components of the system-step graph (Tarjan, iterative).
fn components(nodes: &[Node]) -> Vec<Vec<usize>> {
    let system: Vec<Vec<usize>> = nodes
        .iter()
        .map(|n| {
            n.edges
                .iter()
                .filter(|(s, _)| s.is_system())
                .map(|(_, to)| *to)
                .collect()
        })
        .collect();
    let n = nodes.len();
    let (mut index, mut low) = (vec![usize::MAX; n], vec![0; n]);
    let mut on_stack = vec![false; n];
    let (mut stack, mut out, mut next) = (Vec::new(), Vec::new(), 0);
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work = vec![(root, 0usize)];
        while let Some(&mut (v, ref mut i)) = work.last_mut() {
            if *i == 0 {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if let Some(&w) = system[v].get(*i) {
                *i += 1;
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    out.push(comp);
                }
            }
        }
    }
    out
}

/// Explore every interleaving from `initial`, then check each place the
/// controller can come to rest.
fn check(initial: Sim, h: &Harness, max_states: usize) -> Report {
    let replay_root = initial.fork();
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let mut nodes: Vec<Node> = vec![Node::default()];
    let mut edges = 0;
    ids.insert(initial.digest(), 0);

    // Depth first, so only one path's worth of states is alive at a time.
    let mut stack: Vec<(usize, Sim)> = vec![(0, initial)];
    while let Some((id, sim)) = stack.pop() {
        for step in sim.enabled() {
            let mut next = sim.fork();
            next.apply(&step, h);
            let digest = next.digest();
            edges += 1;
            let next_id = match ids.get(&digest) {
                Some(&known) => known,
                None => {
                    let new_id = nodes.len();
                    if new_id.is_multiple_of(500_000) {
                        eprintln!("... {new_id} states so far");
                    }
                    assert!(new_id < max_states, "state space exceeds {max_states}");
                    ids.insert(digest, new_id);
                    nodes.push(Node::default());
                    stack.push((new_id, next));
                    new_id
                }
            };
            nodes[id].edges.push((step, next_id));
        }
    }

    // Shortest paths, for counterexamples a person can read.
    let mut seen = vec![false; nodes.len()];
    seen[0] = true;
    let mut queue = VecDeque::from([0usize]);
    while let Some(id) = queue.pop_front() {
        for (step, to) in nodes[id].edges.clone() {
            if !seen[to] {
                seen[to] = true;
                nodes[to].parent = Some((id, step));
                queue.push_back(to);
            }
        }
    }

    let replay = |id: usize| {
        let mut sim = replay_root.fork();
        for step in path_to(&nodes, id) {
            sim.apply(&step, h);
        }
        sim
    };
    let trace = |id: usize| {
        path_to(&nodes, id)
            .iter()
            .enumerate()
            .map(|(i, s)| format!("  {:>2}. {s:?}\n", i + 1))
            .collect::<String>()
    };

    // A component no system step leaves is where a fair schedule ends up.
    let comps = components(&nodes);
    let mut comp_of = vec![0; nodes.len()];
    for (c, members) in comps.iter().enumerate() {
        for &m in members {
            comp_of[m] = c;
        }
    }
    let mut oracle: HashMap<String, String> = HashMap::new();
    let (mut resting, mut violations) = (0, Vec::new());
    for (c, members) in comps.iter().enumerate() {
        let leaves = members.iter().any(|&m| {
            nodes[m]
                .edges
                .iter()
                .any(|(s, to)| s.is_system() && comp_of[*to] != c)
        });
        if leaves {
            continue;
        }
        resting += 1;
        // Shortest-reached member first; timers may keep the others cycling,
        // which is fine as long as nothing a user can see moves.
        let first = *members
            .iter()
            .min_by_key(|&&m| path_to(&nodes, m).len())
            .expect("non-empty component");
        let sim = replay(first);
        let actual = sim.observable();
        if members
            .iter()
            .any(|&m| m != first && replay(m).observable() != actual)
        {
            violations.push(format!(
                "LIVELOCK: {} states the controller cycles through for ever, reached by\n{}",
                members.len(),
                trace(first)
            ));
            continue;
        }
        let cluster_key = format!(
            "{:?}",
            sim.cluster
                .objects
                .iter()
                .map(|(k, v)| (k, canonical(v)))
                .collect::<Vec<_>>()
        );
        let expected = oracle.entry(cluster_key).or_insert_with(|| {
            let mut fresh = Sim::starting_on(&sim.cluster.objects, 0);
            fresh.run_to_rest(h);
            fresh.observable()
        });
        if actual != *expected {
            violations.push(format!(
                "NOT CONVERGED after\n{}--- the controller rests with\n{actual}--- a fresh controller on the same cluster computes\n{expected}",
                trace(first)
            ));
        }
    }
    violations.sort_by_key(String::len);
    Report {
        states: nodes.len(),
        edges,
        resting,
        violations,
    }
}

/// How many user actions a run explores. `MODEL_BUDGET` deepens it; each
/// extra action multiplies the state space by about a thousand.
fn budget(default: u8) -> u8 {
    std::env::var("MODEL_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

const MAX_STATES: usize = 12_000_000;

fn settled_world(h: &Harness, objects: &[(ObjKey, Value)], user_budget: u8) -> Sim {
    let mut cluster = Cluster::default();
    for (key, obj) in objects {
        cluster.put(key.clone(), obj.clone());
    }
    let mut sim = Sim::starting_on(&cluster.objects, 0);
    sim.cluster.incarnations = cluster.incarnations;
    sim.run_to_rest(h);
    sim.user_budget = user_budget;
    sim
}

fn assert_converges(report: &Report) {
    eprintln!(
        "explored {} states, {} transitions, {} resting places",
        report.states, report.edges, report.resting
    );
    assert!(
        report.violations.is_empty(),
        "{} of {} resting places are wrong; the shortest:\n{}",
        report.violations.len(),
        report.resting,
        report.violations[0]
    );
}

/// The model itself: a fresh controller on the full world binds the route.
#[test]
fn model_binds_the_route_on_a_settled_world() {
    let h = Harness::new();
    let sim = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        0,
    );
    let observable = sim.observable();
    assert!(observable.contains("tcp_routes: "), "{observable}");
    assert!(observable.contains("accepted: true"), "{observable}");
    assert!(
        observable.contains(r#""reason":"Accepted""#)
            && observable.contains(r#""reason":"ResolvedRefs""#),
        "{observable}"
    );
}

/// Startup on an empty cluster, then any one user action, in every order the
/// controller's steps can interleave with it. (`MODEL_BUDGET=2`: 40 268
/// states, four minutes unoptimised.)
#[test]
fn converges_from_an_empty_cluster() {
    let h = Harness::new();
    let report = check(
        Sim::starting_on(&BTreeMap::new(), budget(1)),
        &h,
        MAX_STATES,
    );
    assert_converges(&report);
}

/// A settled Gateway, route and backend, then any one user action (which
/// includes deleting the Gateway under a finalizer).
#[test]
fn converges_from_a_settled_world() {
    let h = Harness::new();
    let initial = settled_world(
        &h,
        &[
            (gw_key(), gateway_object()),
            (route_key(), route_object()),
            (svc_key(), service_object()),
        ],
        budget(1),
    );
    let report = check(initial, &h, MAX_STATES);
    assert_converges(&report);
}
