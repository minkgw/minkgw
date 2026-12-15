use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use kube::runtime::controller::Action;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use super::api_server::{
    Cluster, Key, Kind, ObjKey, TwinHasher, canonical_observable, canonical_observable_status,
    client_for, deep_merge, extract_rv, finalize_rv_ranks, hash_for_digest, incarnation_of,
    is_provisioned, is_reconciled_gateway_api_resource, record_rv,
};
use super::kinds::{ModelKind, Sched, new_model};
use super::world::{Op, UserAction, World};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, GatewayClassState};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Step {
    User(UserAction),
    /// The garbage collector finishes a foreground delete.
    Finalize(ObjKey),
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
    pub(crate) world: Arc<World>,
    pub(crate) cluster: Cluster,
    pub(crate) store: Arc<ConfigStore>,
    pub(crate) tap: broadcast::Receiver<(u64, Event)>,
    /// One controller per kind of the world.
    pub(crate) kinds: BTreeMap<Kind, Box<dyn ModelKind>>,
    pub(crate) user_budget: u8,
    pub(crate) allowed_actions: Vec<UserAction>,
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
    /// A controller starting on `objects` in the TCP world: empty store and
    /// caches, the initial LIST of every watched kind waiting to be
    /// delivered, with the cold-cache parent sync gate enabled.
    pub(crate) fn starting_on(objects: &BTreeMap<ObjKey, Arc<Value>>, user_budget: u8) -> Self {
        Self::starting_on_with_gate(objects, user_budget, true)
    }

    pub(crate) fn starting_on_with_gate(
        objects: &BTreeMap<ObjKey, Arc<Value>>,
        user_budget: u8,
        gate_parents: bool,
    ) -> Self {
        Self::starting_in(Arc::new(World::tcp()), objects, user_budget, gate_parents)
    }

    /// A controller of `world` starting on `objects`.
    pub(crate) fn starting_in(
        world: Arc<World>,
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
            kinds: world.kinds.iter().map(|&k| (k, new_model(k))).collect(),
            allowed_actions: world.actions.clone(),
            world,
            cluster,
            store,
            tap,
            user_budget,
            managed_classes: BTreeSet::from(["minkgw".to_string()]),
            recovery_evidence: BTreeSet::new(),
            initial_gateways,
            initial_gw_watch_remaining,
            settled_initial_gateways: BTreeSet::new(),
        }
    }

    /// A fresh controller of the same world, with the same notion of which
    /// classes are ours and which objects are recovery evidence, starting on
    /// `objects` with no user budget (the oracle of MIP-0003 §2.2).
    pub(crate) fn fresh_controller_on(&self, objects: &BTreeMap<ObjKey, Arc<Value>>) -> Self {
        let mut fresh = Self::starting_in(Arc::clone(&self.world), objects, 0, true);
        fresh.managed_classes = self.managed_classes.clone();
        fresh.recovery_evidence = self.recovery_evidence.clone();
        fresh
    }

    pub(crate) fn fork(&self) -> Self {
        let store = Arc::new(self.store.fork_for_model());
        let tap = store.events.subscribe();
        Self {
            world: Arc::clone(&self.world),
            cluster: self.cluster.clone(),
            store,
            tap,
            kinds: self.kinds.iter().map(|(&k, m)| (k, m.fork())).collect(),
            user_budget: self.user_budget,
            allowed_actions: self.allowed_actions.clone(),
            managed_classes: self.managed_classes.clone(),
            recovery_evidence: self.recovery_evidence.clone(),
            initial_gateways: self.initial_gateways.clone(),
            initial_gw_watch_remaining: self.initial_gw_watch_remaining,
            settled_initial_gateways: self.settled_initial_gateways.clone(),
        }
    }

    pub(crate) fn kind(&self, kind: Kind) -> &dyn ModelKind {
        self.kinds.get(&kind).expect("kind in world").as_ref()
    }

    pub(crate) fn kind_mut(&mut self, kind: Kind) -> &mut dyn ModelKind {
        self.kinds.get_mut(&kind).expect("kind in world").as_mut()
    }

    pub(crate) fn sched(&self, kind: Kind) -> &Sched {
        self.kind(kind).sched()
    }

    pub(crate) fn sched_mut(&mut self, kind: Kind) -> &mut Sched {
        self.kind_mut(kind).sched_mut()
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
        for model in self.kinds.values() {
            model.collect_rvs(&mut collected);
        }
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
        for model in self.kinds.values() {
            model.hash_into(&rv_ranks, &mut h);
        }
        self.user_budget.hash(&mut h);
        self.initial_gw_watch_remaining.hash(&mut h);
        self.initial_gateways.hash(&mut h);
        self.settled_initial_gateways.hash(&mut h);
        if self.user_budget > 0 {
            for action in &self.allowed_actions {
                if action.op != Op::Create {
                    continue;
                }
                let key = &action.key;
                if !self.cluster.objects.contains_key(key) || self.user_budget >= 2 {
                    let inc = self.cluster.incarnations.get(key).copied().unwrap_or(0);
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
                self.settled_initial_gateways.contains(k) || !self.kind(Kind::Gateway).is_cached(k)
            })
    }

    fn is_terminating(obj: &Value) -> bool {
        !obj["metadata"]["deletionTimestamp"].is_null()
    }

    pub(crate) fn enabled(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        if self.user_budget > 0 {
            for action in &self.allowed_actions {
                let obj = self.cluster.objects.get(&action.key);
                let possible = match action.op {
                    Op::Create => obj.is_none(),
                    Op::Delete | Op::DeleteForeground | Op::Edit(_) => {
                        obj.is_some_and(|o| !Self::is_terminating(o))
                    }
                };
                if possible {
                    steps.push(Step::User(action.clone()));
                }
            }
        }
        for (key, obj) in &self.cluster.objects {
            if Self::is_terminating(obj) {
                steps.push(Step::Finalize(key.clone()));
            }
        }
        for &kind in self.kinds.keys() {
            if self.cluster.watch.get(&kind).is_some_and(|q| !q.is_empty()) {
                steps.push(Step::Watch(kind));
            }
        }
        for (&kind, model) in &self.kinds {
            if !model.sched().pending.is_empty() {
                steps.push(Step::Bus(kind));
            }
        }
        for (&kind, model) in &self.kinds {
            steps.extend(
                model
                    .sched()
                    .queue
                    .iter()
                    .map(|k| Step::Reconcile(kind, k.clone())),
            );
        }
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
                    | Step::Finalize(_)
            )
        });
        if !busy {
            if self.cluster.has_orphans() {
                steps.push(Step::Gc);
            } else {
                for (&kind, model) in &self.kinds {
                    steps.extend(
                        model
                            .sched()
                            .timers
                            .iter()
                            .map(|k| Step::Timer(kind, k.clone())),
                    );
                }
            }
        }
        steps
    }

    /// What `registry` does with a reconcile's result: evict on a 404, run
    /// again later on any other error or a timed requeue.
    fn settle(&mut self, kind: Kind, key: Key, result: Result<Action, ReconcileError>) -> bool {
        let (settled, rerun) = match result {
            Ok(action) => (true, action != Action::await_change()),
            Err(e) if crate::registry::is_not_found(&e) => {
                self.kind(kind).gone(&self.store, &key);
                (true, false)
            }
            Err(_) => (false, true),
        };
        if rerun {
            self.sched_mut(kind).timers.insert(key);
        }
        settled
    }

    fn apply_user(&mut self, action: &UserAction) {
        let key = action.key.clone();
        match &action.op {
            Op::Create => {
                let obj = self.world.templates[&key].clone();
                self.cluster.put(key, obj);
            }
            Op::Delete => drop(self.cluster.remove(&key)),
            Op::DeleteForeground => {
                let mut obj = (*self.cluster.objects[&key]).clone();
                obj["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
                obj["metadata"]["finalizers"] = json!(["foregroundDeletion"]);
                self.cluster.put(key, obj);
            }
            Op::Edit(label) => {
                let mut obj = (*self.cluster.objects[&key]).clone();
                deep_merge(
                    &mut obj,
                    &self.world.edits[&(key.clone(), Arc::clone(label))],
                );
                self.cluster.put(key, obj);
            }
        }
    }

    pub(crate) fn apply(&mut self, step: &Step, h: &Harness) {
        self.cluster.last_writes.clear();
        match step {
            Step::User(action) => {
                self.user_budget -= 1;
                self.apply_user(action);
            }
            Step::Finalize(key) => drop(self.cluster.remove(key)),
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
                    .and_then(std::collections::VecDeque::pop_front)
                    .expect("enabled");
                let short = (key.1.clone(), key.2.clone());
                if *kind == Kind::Gateway {
                    self.initial_gw_watch_remaining =
                        self.initial_gw_watch_remaining.saturating_sub(1);
                }
                for (owner_kind, owner) in self.kind(*kind).owners(&short, obj.as_ref()) {
                    if let Some(model) = self.kinds.get_mut(&owner_kind) {
                        model.sched_mut().queue.insert(owner);
                    }
                }
                self.kind_mut(*kind).deliver(short, obj);
            }
            Step::Bus(kind) => {
                let store = Arc::clone(&self.store);
                self.kind_mut(*kind).bus(&store);
            }
            Step::Timer(kind, key) => {
                let sched = self.sched_mut(*kind);
                sched.timers.remove(key);
                sched.queue.insert(key.clone());
            }
            Step::Reconcile(kind, key) => {
                let _clock = crate::status::pin_condition_time(model_timestamp(self.cluster.rv));
                let ctx = Arc::new(ReconcileContext {
                    store: Arc::clone(&self.store),
                    client: h.client.clone(),
                });
                let sched = self.sched_mut(*kind);
                sched.queue.remove(key);
                sched.timers.remove(key);
                *h.slot.lock().unwrap_or_else(|e| e.into_inner()) =
                    std::mem::take(&mut self.cluster);
                let result = self.kind(*kind).reconcile(key, ctx, &h.rt, &h.template);
                self.cluster =
                    std::mem::take(&mut *h.slot.lock().unwrap_or_else(|e| e.into_inner()));
                let settled = match result {
                    // The runtime's `ObjectNotFound`: not in the reflector any more.
                    None => {
                        self.kind(*kind).gone(&self.store, key);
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
            for model in self.kinds.values_mut().filter(|m| m.subscribed()) {
                model.sched_mut().pending.push_back(event.clone());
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
        let mut recent = std::collections::VecDeque::with_capacity(32);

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
