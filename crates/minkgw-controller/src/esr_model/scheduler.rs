use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use kube::runtime::controller::Action;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use super::api_server::{
    ApiFault, Cluster, Key, Kind, ObjKey, RecordedResponse, TransportMode, TwinHasher,
    canonical_observable, canonical_observable_status, client_for_with_mode, extract_rv,
    finalize_rv_ranks, hash_for_digest, incarnation_of, is_provisioned,
    is_reconciled_gateway_api_resource, record_rv,
};
use super::kinds::{ModelKind, Sched, WatchCaches, new_model};
use super::world::{Op, UserAction, World};
use crate::gateway_types::{BackendTLSPolicy, Gateway, GatewayClass};
use crate::reconcilers::gateway::{
    self as gw_rec, DeploymentLookup, GatewayPostReconcile, GatewayPreReconcile, GatewayPrepared,
    GatewayProvisionPlan, ProbeOutcome, ProvisioningOutcome, TcpProbeCheck,
};
use crate::reconcilers::gateway_class::{
    self as gc_rec, GatewayClassEvaluation, LkgAction, LkgLookup,
};
use crate::reconcilers::provisioner::{
    self, DataplaneTemplate, GatewayRef, RequestedStaticAddress,
};
use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, GatewayClassPolicyState, GatewayClassState};
use crate::test_support::{TestWriters, mark_writer_ready};
use crate::tls_policy;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Step {
    User(UserAction),
    /// The garbage collector finishes a foreground delete.
    Finalize(ObjKey),
    /// Kubernetes garbage collector reaps objects whose ownerReferences are gone.
    Gc,
    /// Kubernetes' EndpointSlice controller publishes the slice of a Service
    /// whose Deployment's pods have become ready.
    Endpoints(ObjKey),
    /// Kubernetes' Deployment controller has replaced every pod of an older
    /// template. Only a Deployment that already reports a status, as a scenario
    /// may give it, has this step: the others never report one.
    Rollout(ObjKey),
    Watch(Kind),
    Bus(Kind),
    Reconcile(Kind, Key),
    /// Advances an in-flight split reconcile by its next API call (Phase 4).
    Continue(Kind, Key),
    /// Stage 2 promotion boundary: initial Gateway/ListenerSet caches have settled.
    SyncParents,
    /// A timed requeue comes due. Only when the controller has nothing else
    /// to do: a second is long next to everything else it does.
    Timer(Kind, Key),
    /// The controller process restarts: its store, caches, queues, timers and
    /// pending events are lost, and every watch starts again with a LIST.
    Restart,
    /// The next API request fails once.
    Fault(ApiFault),
    /// The periodic prune (`PruneReaders::prune`) runs.
    Prune,
}

impl Step {
    /// Steps that happen with nobody touching the cluster and nothing going
    /// wrong.
    pub(crate) fn is_system(&self) -> bool {
        !matches!(
            self,
            Step::User(_) | Step::Restart | Step::Fault(_) | Step::Prune
        )
    }

    pub(crate) fn is_timer(&self) -> bool {
        matches!(self, Step::Timer(..))
    }
}

#[derive(Clone)]
pub(crate) enum GatewayClassStage {
    ForeignDeleteLkg {
        lkg_ns: String,
        responses: Vec<RecordedResponse>,
    },
    LkgWrite {
        lkg_ns: String,
        eval: Box<GatewayClassEvaluation>,
        eval_ts: k8s_openapi::jiff::Timestamp,
        responses: Vec<RecordedResponse>,
    },
    StatusPatch {
        desired_conditions: Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition>,
        eval_ts: k8s_openapi::jiff::Timestamp,
    },
}

pub(crate) enum GatewayStage {
    LookupThenPre {
        deploy_name: String,
        gw_ref: Box<GatewayRef>,
    },
    Provisioning {
        prepared: Box<GatewayPrepared>,
        prepared_ts: k8s_openapi::jiff::Timestamp,
        gw_ref: Box<GatewayRef>,
        static_addrs: Vec<RequestedStaticAddress>,
        responses: Vec<RecordedResponse>,
    },
    StatusPatch {
        prepared: Box<GatewayPrepared>,
        prepared_ts: k8s_openapi::jiff::Timestamp,
        post: Box<GatewayPostReconcile>,
        post_ts: k8s_openapi::jiff::Timestamp,
    },
}

impl Clone for GatewayStage {
    fn clone(&self) -> Self {
        match self {
            Self::LookupThenPre {
                deploy_name,
                gw_ref,
            } => Self::LookupThenPre {
                deploy_name: deploy_name.clone(),
                gw_ref: gw_ref.clone(),
            },
            Self::Provisioning {
                prepared,
                prepared_ts,
                gw_ref,
                static_addrs,
                responses,
            } => Self::Provisioning {
                prepared: prepared.clone(),
                prepared_ts: *prepared_ts,
                gw_ref: gw_ref.clone(),
                static_addrs: static_addrs.clone(),
                responses: responses.clone(),
            },
            Self::StatusPatch {
                prepared,
                prepared_ts,
                post,
                post_ts,
            } => Self::StatusPatch {
                prepared: prepared.clone(),
                prepared_ts: *prepared_ts,
                post: post.clone(),
                post_ts: *post_ts,
            },
        }
    }
}

pub(crate) enum InFlightReconcile {
    /// Non-Gateway/non-GatewayClass reconcile stepped by replaying recorded API
    /// responses on a forked `start_store` scratch copy and running the next call live.
    Replay {
        object: Arc<Value>,
        start_store: Arc<ConfigStore>,
        responses: Vec<RecordedResponse>,
    },
    /// Gateway reconcile stepped directly across Phase 3's pure pre/post seams
    /// so store reads and writes always hit the live `ConfigStore`.
    Gateway {
        object: Arc<Value>,
        stage: GatewayStage,
    },
    /// GatewayClass reconcile stepped across explicit LKG persistence, live
    /// store application, and `/status` patch stages so post-await side effects
    /// always land on the live `ConfigStore`.
    GatewayClass {
        object: Arc<Value>,
        stage: GatewayClassStage,
    },
}

impl InFlightReconcile {
    pub(crate) fn fork(&self) -> Self {
        match self {
            Self::Replay {
                object,
                start_store,
                responses,
            } => Self::Replay {
                object: Arc::clone(object),
                // `start_store` is never mutated after snapshot capture; share via Arc.
                start_store: Arc::clone(start_store),
                responses: responses.clone(),
            },
            Self::Gateway { object, stage } => Self::Gateway {
                object: Arc::clone(object),
                stage: stage.clone(),
            },
            Self::GatewayClass { object, stage } => Self::GatewayClass {
                object: Arc::clone(object),
                stage: stage.clone(),
            },
        }
    }
}

enum StepRun<T> {
    Finished(T),
    Paused(Option<RecordedResponse>),
}

pub(crate) fn model_timestamp(rv: u64) -> k8s_openapi::jiff::Timestamp {
    let base: k8s_openapi::jiff::Timestamp =
        "2026-01-01T00:00:00Z".parse().expect("valid timestamp");
    base + std::time::Duration::from_secs(rv.saturating_add(1))
}

/// The status of `deployment` once all its pods run the current template.
pub(crate) fn finished_rollout(deployment: &Value) -> Value {
    let replicas = &deployment["spec"]["replicas"];
    json!({
        "observedGeneration": deployment["metadata"]["generation"],
        "replicas": replicas,
        "updatedReplicas": replicas,
    })
}

/// What every step shares: the runtime the reconciles run on and the client
/// whose API server is the running step's [`Cluster`].
pub(crate) struct Harness {
    pub(crate) rt: tokio::runtime::Runtime,
    pub(crate) slot: Arc<Mutex<Cluster>>,
    pub(crate) transport: Arc<Mutex<TransportMode>>,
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
        let transport = Arc::new(Mutex::new(TransportMode::Atomic));
        let client = {
            let _guard = rt.enter();
            client_for_with_mode(Arc::clone(&slot), Arc::clone(&transport))
        };
        Self {
            rt,
            slot,
            transport,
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
    /// How many fault steps (`Restart`, `Fault`, `Prune`) may still happen.
    pub(crate) fault_budget: u8,
    /// The fault steps in play.
    pub(crate) allowed_faults: Vec<Step>,
    pub(crate) managed_classes: BTreeSet<String>,
    pub(crate) recovery_evidence: BTreeSet<ObjKey>,
    /// When `true`, reconciles pause after each API call and advance via
    /// `Step::Continue(kind, key)`. Defaults to `false` so Phase 1-3 baselines
    /// stay unchanged.
    pub(crate) split_api_calls: bool,
    /// Reconciles currently paused between API calls (at most one per `(Kind, Key)`).
    pub(crate) in_flight: BTreeMap<(Kind, Key), InFlightReconcile>,
    pub(crate) initial_policy_inputs: BTreeSet<(Kind, Key)>,
    pub(crate) settled_policy_inputs: BTreeSet<(Kind, Key)>,
    pub(crate) initial_gateway_classes: BTreeSet<Key>,
    pub(crate) settled_initial_gateway_classes: BTreeSet<Key>,
    pub(crate) initial_gateways: BTreeSet<Key>,
    pub(crate) initial_listener_sets: BTreeSet<Key>,
    /// Per kind, the events of the initial LIST not yet delivered (no entry
    /// once the reflector is ready).
    pub(crate) listing: BTreeMap<Kind, usize>,
    pub(crate) settled_initial_gateways: BTreeSet<Key>,
    pub(crate) settled_initial_listener_sets: BTreeSet<Key>,
    /// Optional fixed Secrets seeded into the store at startup (used before
    /// `Kind::Secret` is modeled, e.g. for deleted-class LKG recovery #47).
    pub(crate) seed_secrets: Vec<k8s_openapi::api::core::v1::Secret>,
    /// Stage 0.5 deleted-class LKG synthesis already ran (or is not needed).
    pub(crate) synthesized_lkg_classes: bool,
    /// Stage 0.5 completed (initial GatewayClasses settled after Stage 0 and
    /// deleted-class LKG synthesis ran).
    pub(crate) stage05_done: bool,
    /// Pending `GatewayClass` bus events snapshot right after Stage 0 completed.
    pub(crate) gc_pending_before_stage05: usize,
    /// Pending `Gateway` bus events snapshot right after Stage 0.5 completed.
    pub(crate) gw_pending_before_stage1: usize,
    /// Stage 1 completed (initial Gateways settled after Stage 0/0.5).
    pub(crate) stage1_done: bool,
    /// Pending `ListenerSet` bus events snapshot right after Stage 1 completed.
    pub(crate) ls_pending_before_stage2: usize,
}

fn fresh_store(has_gateway_class_kind: bool) -> ConfigStore {
    let store = ConfigStore::new_for_model();
    if !has_gateway_class_kind {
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
    }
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
        let mut initial_gateway_classes = BTreeSet::new();
        let mut initial_gateways = BTreeSet::new();
        let mut initial_listener_sets = BTreeSet::new();
        let mut listing = BTreeMap::new();
        for (key, obj) in objects {
            if let Some(kind) = Kind::of_resource(&key.0)
                && world.kinds.contains(&kind)
            {
                if kind == Kind::GatewayClass {
                    initial_gateway_classes.insert((key.1.clone(), key.2.clone()));
                } else if kind == Kind::Gateway {
                    initial_gateways.insert((key.1.clone(), key.2.clone()));
                } else if kind == Kind::ListenerSet {
                    initial_listener_sets.insert((key.1.clone(), key.2.clone()));
                }
                *listing.entry(kind).or_insert(0) += 1;
                cluster
                    .watch
                    .entry(kind)
                    .or_default()
                    .push_back((key.clone(), Some(Arc::clone(obj))));
            }
        }
        let store = Arc::new(fresh_store(world.kinds.contains(&Kind::GatewayClass)));
        if gate_parents && !objects.is_empty() {
            store.enable_parent_sync_gate();
        }
        let mut initial_policy_inputs = BTreeSet::new();
        if world.kinds.contains(&Kind::GatewayClass)
            && (listing.contains_key(&Kind::ConfigMap) || listing.contains_key(&Kind::Secret))
        {
            store.enable_policy_sync_gate();
            for key in objects.keys() {
                if let Some(kind @ (Kind::ConfigMap | Kind::Secret)) = Kind::of_resource(&key.0)
                    && world.kinds.contains(&kind)
                {
                    initial_policy_inputs.insert((kind, (key.1.clone(), key.2.clone())));
                }
            }
        }
        let synthesized_lkg_classes = !(world.kinds.contains(&Kind::GatewayClass)
            && world.kinds.contains(&Kind::Secret)
            && listing.contains_key(&Kind::Secret));
        let stage05_done = !(world.kinds.contains(&Kind::GatewayClass)
            && (!store.policy_inputs_synced()
                || !initial_gateway_classes.is_empty()
                || !synthesized_lkg_classes));
        let stage1_done =
            stage05_done && !listing.contains_key(&Kind::Gateway) && initial_gateways.is_empty();
        let tap = store.events.subscribe();
        Self {
            kinds: world.kinds.iter().map(|&k| (k, new_model(k))).collect(),
            allowed_actions: world.actions.clone(),
            world,
            cluster,
            store,
            tap,
            user_budget,
            fault_budget: 0,
            allowed_faults: Vec::new(),
            managed_classes: BTreeSet::from(["minkgw".to_string()]),
            recovery_evidence: BTreeSet::new(),
            split_api_calls: false,
            in_flight: BTreeMap::new(),
            initial_policy_inputs,
            settled_policy_inputs: BTreeSet::new(),
            initial_gateway_classes,
            settled_initial_gateway_classes: BTreeSet::new(),
            initial_gateways,
            initial_listener_sets,
            listing,
            settled_initial_gateways: BTreeSet::new(),
            settled_initial_listener_sets: BTreeSet::new(),
            seed_secrets: Vec::new(),
            synthesized_lkg_classes,
            stage05_done,
            gc_pending_before_stage05: 0,
            gw_pending_before_stage1: 0,
            stage1_done,
            ls_pending_before_stage2: 0,
        }
    }

    /// Seed fixed Secrets into the store (and refresh deleted-class LKG
    /// projections), used by Phase 2c deleted-class recovery scenarios before
    /// `Kind::Secret` is modeled.
    pub(crate) fn with_seed_secrets(
        mut self,
        secrets: Vec<k8s_openapi::api::core::v1::Secret>,
    ) -> Self {
        self.apply_seed_secrets(&secrets);
        self.seed_secrets = secrets;
        self
    }

    fn apply_seed_secrets(&self, secrets: &[k8s_openapi::api::core::v1::Secret]) {
        if secrets.is_empty() {
            return;
        }
        let lkg_ns = crate::tls_policy::controller_namespace();
        let lkg_name = crate::tls_policy::LKG_SECRET_NAME;
        for secret in secrets {
            let _ = crate::reconcilers::secret::reconcile_inner(secret, &self.store);
            if !self.world.kinds.contains(&Kind::GatewayClass)
                && secret.metadata.namespace.as_deref() == Some(lkg_ns.as_str())
                && secret.metadata.name.as_deref() == Some(lkg_name)
                && let Some(data) = &secret.data
            {
                for class_name in data.keys() {
                    self.store.gateway_classes.remove(class_name);
                }
            }
        }
        let live_gc_names: std::collections::HashSet<String> = self
            .cluster
            .objects
            .keys()
            .filter(|k| k.0 == "gatewayclasses")
            .map(|k| k.2.clone())
            .collect();
        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
            &self.store,
            &live_gc_names,
            &lkg_ns,
        );
        crate::reconcilers::gateway_class::refresh_deleted_classes_from_lkg(&self.store, &lkg_ns);
    }

    /// A fresh controller of the same world, with the same notion of which
    /// classes are ours and which objects are recovery evidence, starting on
    /// `objects` with no user budget (the oracle of MIP-0003 §2.2).
    pub(crate) fn fresh_controller_on(&self, objects: &BTreeMap<ObjKey, Arc<Value>>) -> Self {
        let mut fresh = Self::starting_in(Arc::clone(&self.world), objects, 0, true);
        fresh.managed_classes = self.managed_classes.clone();
        fresh.recovery_evidence = self.recovery_evidence.clone();
        fresh = fresh.with_seed_secrets(self.seed_secrets.clone());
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
            fault_budget: self.fault_budget,
            allowed_faults: self.allowed_faults.clone(),
            managed_classes: self.managed_classes.clone(),
            recovery_evidence: self.recovery_evidence.clone(),
            split_api_calls: self.split_api_calls,
            in_flight: self
                .in_flight
                .iter()
                .map(|(k, v)| (k.clone(), v.fork()))
                .collect(),
            initial_policy_inputs: self.initial_policy_inputs.clone(),
            settled_policy_inputs: self.settled_policy_inputs.clone(),
            initial_gateway_classes: self.initial_gateway_classes.clone(),
            settled_initial_gateway_classes: self.settled_initial_gateway_classes.clone(),
            initial_gateways: self.initial_gateways.clone(),
            initial_listener_sets: self.initial_listener_sets.clone(),
            listing: self.listing.clone(),
            settled_initial_gateways: self.settled_initial_gateways.clone(),
            settled_initial_listener_sets: self.settled_initial_listener_sets.clone(),
            seed_secrets: self.seed_secrets.clone(),
            synthesized_lkg_classes: self.synthesized_lkg_classes,
            stage05_done: self.stage05_done,
            gc_pending_before_stage05: self.gc_pending_before_stage05,
            gw_pending_before_stage1: self.gw_pending_before_stage1,
            stage1_done: self.stage1_done,
            ls_pending_before_stage2: self.ls_pending_before_stage2,
        }
    }

    /// `Step::Restart`: a new controller process of the same world on the same
    /// API server, which keeps its objects, versions and UID allocator (and
    /// any armed fault).
    fn restart(&mut self) {
        let mut fresh = Self::starting_in(
            Arc::clone(&self.world),
            &self.cluster.objects,
            self.user_budget,
            true,
        );
        fresh.cluster.rv = self.cluster.rv;
        fresh.cluster.incarnations = std::mem::take(&mut self.cluster.incarnations);
        fresh.cluster.fault = self.cluster.fault;
        fresh.fault_budget = self.fault_budget;
        fresh.allowed_faults = std::mem::take(&mut self.allowed_faults);
        fresh.allowed_actions = std::mem::take(&mut self.allowed_actions);
        fresh.managed_classes = std::mem::take(&mut self.managed_classes);
        fresh.recovery_evidence = std::mem::take(&mut self.recovery_evidence);
        fresh.split_api_calls = self.split_api_calls;
        fresh = fresh.with_seed_secrets(std::mem::take(&mut self.seed_secrets));
        *self = fresh;
    }

    /// `Step::Prune`: the real prune, against reflectors holding what the
    /// model's caches hold. When `Kind::GatewayClass` is not modeled, the
    /// `"minkgw"` GatewayClass is fixed so its reflector holds it.
    fn prune(&self) {
        let (mut writers, syncs) = TestWriters::new();
        writers.mark_all_ready();
        if !self.kinds.contains_key(&Kind::GatewayClass) {
            let class: GatewayClass = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
                "metadata": {"name": "minkgw"},
                "spec": {"controllerName": crate::reconcilers::CONTROLLER_NAME}
            }))
            .expect("GatewayClass deserializes");
            mark_writer_ready(&mut writers.gateway_class, &[class]);
        }
        if !self.seed_secrets.is_empty() && !self.kinds.contains_key(&Kind::Secret) {
            mark_writer_ready(&mut writers.secret, &self.seed_secrets);
        }
        for model in self.kinds.values() {
            model.fill_prune_reader(&mut writers);
        }
        let _pruned = writers.prune_readers(&syncs).prune(&self.store);
        // A retained deleted GatewayClass referenced by a live Gateway is in
        // `store.gateway_classes` and absent from the reflector (so `has_stale`
        // is true), yet `reconcile_deleted_class` returns `Kept` and counts 0
        // removals (and may still refresh state without evicting it).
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
                let mut status_str = canonical_observable_status(&obj["status"]).to_string();
                if key.0 == "gatewayclasses" {
                    let lkg_prefix = format!(
                        "retaining LKG policy from {} (",
                        crate::tls_policy::LKG_SECRET_NAME
                    );
                    status_str = status_str.replace(&lkg_prefix, "retaining prior policy (");
                }
                out.push_str(&format!(
                    "status {} {}/{}: {status_str}\n",
                    key.0, key.1, key.2,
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
        for entry in self.store.status_watch_gate.iter() {
            let obj_key = entry.key();
            if let Some(n) = entry
                .value()
                .latest_rv
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
            {
                record_rv(&mut collected, obj_key, Some(n));
            }
            for rv in &entry.value().expected_rvs {
                if let Ok(n) = rv.parse::<u64>() {
                    record_rv(&mut collected, obj_key, Some(n));
                }
            }
        }
        for ((kind, key), inf) in &self.in_flight {
            let fallback_key = (kind.resource().to_string(), key.0.clone(), key.1.clone());
            match inf {
                InFlightReconcile::Replay {
                    object,
                    start_store,
                    responses,
                } => {
                    record_rv(&mut collected, &fallback_key, extract_rv(object));
                    for resp in responses {
                        let rk = resp_obj_key(&resp.body, &fallback_key);
                        record_rv(&mut collected, &rk, extract_rv(&resp.body));
                    }
                    for entry in start_store.config_map_rvs.iter() {
                        let k = entry.key();
                        let ok = ("configmaps".into(), k.namespace.clone(), k.name.clone());
                        record_rv(&mut collected, &ok, entry.value().parse::<u64>().ok());
                    }
                    for entry in start_store.status_watch_gate.iter() {
                        let ok = entry.key();
                        if let Some(n) = entry
                            .value()
                            .latest_rv
                            .as_deref()
                            .and_then(|s| s.parse::<u64>().ok())
                        {
                            record_rv(&mut collected, ok, Some(n));
                        }
                        for rv in &entry.value().expected_rvs {
                            if let Ok(n) = rv.parse::<u64>() {
                                record_rv(&mut collected, ok, Some(n));
                            }
                        }
                    }
                }
                InFlightReconcile::Gateway { object, stage } => {
                    record_rv(&mut collected, &fallback_key, extract_rv(object));
                    if let GatewayStage::Provisioning { responses, .. } = stage {
                        for resp in responses {
                            let rk = resp_obj_key(&resp.body, &fallback_key);
                            record_rv(&mut collected, &rk, extract_rv(&resp.body));
                        }
                    }
                }
                InFlightReconcile::GatewayClass { object, stage } => {
                    record_rv(&mut collected, &fallback_key, extract_rv(object));
                    match stage {
                        GatewayClassStage::ForeignDeleteLkg { responses, .. } => {
                            for resp in responses {
                                let rk = resp_obj_key(&resp.body, &fallback_key);
                                record_rv(&mut collected, &rk, extract_rv(&resp.body));
                            }
                        }
                        GatewayClassStage::LkgWrite {
                            eval, responses, ..
                        } => {
                            if let GatewayClassPolicyState::Active {
                                cm_namespace,
                                cm_name,
                                cm_rv,
                                ..
                            } = &eval.state.policy_state
                            {
                                let cm_key =
                                    ("configmaps".into(), cm_namespace.clone(), cm_name.clone());
                                record_rv(&mut collected, &cm_key, cm_rv.parse::<u64>().ok());
                            }
                            for resp in responses {
                                let rk = resp_obj_key(&resp.body, &fallback_key);
                                record_rv(&mut collected, &rk, extract_rv(&resp.body));
                            }
                        }
                        GatewayClassStage::StatusPatch { .. } => {}
                    }
                }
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
        if self.split_api_calls {
            1u8.hash(&mut h);
            for ((kind, key), inf) in &self.in_flight {
                (kind, key).hash(&mut h);
                let fallback_key = (kind.resource().to_string(), key.0.clone(), key.1.clone());
                match inf {
                    InFlightReconcile::Replay {
                        object,
                        start_store,
                        responses,
                    } => {
                        0u8.hash(&mut h);
                        hash_for_digest(&fallback_key, object, &rv_ranks, &mut h);
                        start_store.hash_for_model(&rv_ranks, &mut h);
                        responses.len().hash(&mut h);
                        for resp in responses {
                            resp.status.hash(&mut h);
                            let rk = resp_obj_key(&resp.body, &fallback_key);
                            hash_for_digest(&rk, &resp.body, &rv_ranks, &mut h);
                        }
                    }
                    InFlightReconcile::Gateway { object, stage } => {
                        1u8.hash(&mut h);
                        hash_for_digest(&fallback_key, object, &rv_ranks, &mut h);
                        match stage {
                            GatewayStage::LookupThenPre {
                                deploy_name,
                                gw_ref,
                            } => {
                                0u8.hash(&mut h);
                                deploy_name.hash(&mut h);
                                hash_gateway_ref(gw_ref, &mut h);
                            }
                            GatewayStage::Provisioning {
                                prepared,
                                gw_ref,
                                static_addrs,
                                responses,
                                ..
                            } => {
                                1u8.hash(&mut h);
                                hash_gateway_prepared(prepared, &mut h);
                                hash_gateway_ref(gw_ref, &mut h);
                                static_addrs.len().hash(&mut h);
                                for addr in static_addrs {
                                    addr.value.hash(&mut h);
                                    addr.ip.hash(&mut h);
                                }
                                responses.len().hash(&mut h);
                                for resp in responses {
                                    resp.status.hash(&mut h);
                                    let rk = resp_obj_key(&resp.body, &fallback_key);
                                    hash_for_digest(&rk, &resp.body, &rv_ranks, &mut h);
                                }
                            }
                            GatewayStage::StatusPatch { prepared, post, .. } => {
                                2u8.hash(&mut h);
                                hash_gateway_prepared(prepared, &mut h);
                                post.attached_routes_changed.hash(&mut h);
                                post.addresses_changed.hash(&mut h);
                                post.conditions_changed.hash(&mut h);
                                format!("{:?}", post.action).hash(&mut h);
                                canonical_observable(&post.desired_status)
                                    .to_string()
                                    .hash(&mut h);
                                post.desired_addresses.hash(&mut h);
                                hash_conditions_without_timestamp(&post.gateway_conditions, &mut h);
                                post.listener_attached_routes.hash(&mut h);
                                post.attached_listener_sets.hash(&mut h);
                            }
                        }
                    }
                    InFlightReconcile::GatewayClass { object, stage } => {
                        2u8.hash(&mut h);
                        hash_for_digest(&fallback_key, object, &rv_ranks, &mut h);
                        match stage {
                            GatewayClassStage::ForeignDeleteLkg { lkg_ns, responses } => {
                                0u8.hash(&mut h);
                                lkg_ns.hash(&mut h);
                                responses.len().hash(&mut h);
                                for resp in responses {
                                    resp.status.hash(&mut h);
                                    let rk = resp_obj_key(&resp.body, &fallback_key);
                                    hash_for_digest(&rk, &resp.body, &rv_ranks, &mut h);
                                }
                            }
                            GatewayClassStage::LkgWrite {
                                lkg_ns,
                                eval,
                                responses,
                                ..
                            } => {
                                1u8.hash(&mut h);
                                lkg_ns.hash(&mut h);
                                hash_gateway_class_eval(eval, &rv_ranks, &mut h);
                                responses.len().hash(&mut h);
                                for resp in responses {
                                    resp.status.hash(&mut h);
                                    let rk = resp_obj_key(&resp.body, &fallback_key);
                                    hash_for_digest(&rk, &resp.body, &rv_ranks, &mut h);
                                }
                            }
                            GatewayClassStage::StatusPatch {
                                desired_conditions, ..
                            } => {
                                2u8.hash(&mut h);
                                hash_conditions_without_timestamp(desired_conditions, &mut h);
                            }
                        }
                    }
                }
            }
        }
        self.user_budget.hash(&mut h);
        self.fault_budget.hash(&mut h);
        self.cluster.fault.hash(&mut h);
        self.initial_gw_watch_remaining().hash(&mut h);
        self.initial_ls_watch_remaining().hash(&mut h);
        // Initial LISTs matter to `Prune`, Stage 0 policy sync, Stage 0.5 LKG synthesis, and Stage 1.
        if self.fault_budget > 0
            || !self.store.policy_inputs_synced()
            || !self.stage05_done
            || !self.stage1_done
        {
            self.listing.hash(&mut h);
        }
        self.synthesized_lkg_classes.hash(&mut h);
        self.stage05_done.hash(&mut h);
        self.gc_pending_before_stage05.hash(&mut h);
        self.gw_pending_before_stage1.hash(&mut h);
        self.stage1_done.hash(&mut h);
        self.ls_pending_before_stage2.hash(&mut h);
        self.initial_policy_inputs.hash(&mut h);
        self.settled_policy_inputs.hash(&mut h);
        self.initial_gateway_classes.hash(&mut h);
        self.settled_initial_gateway_classes.hash(&mut h);
        self.initial_gateways.hash(&mut h);
        self.settled_initial_gateways.hash(&mut h);
        self.initial_listener_sets.hash(&mut h);
        self.settled_initial_listener_sets.hash(&mut h);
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

    fn initial_gw_watch_remaining(&self) -> usize {
        self.listing.get(&Kind::Gateway).copied().unwrap_or(0)
    }

    fn initial_ls_watch_remaining(&self) -> usize {
        self.listing.get(&Kind::ListenerSet).copied().unwrap_or(0)
    }

    fn can_sync_parents(&self) -> bool {
        !self.store.parents_synced()
            && self.stage1_done
            && self.ls_pending_before_stage2 == 0
            && self.initial_ls_watch_remaining() == 0
            && self.initial_listener_sets.iter().all(|k| {
                self.settled_initial_listener_sets.contains(k)
                    || !self.kind(Kind::ListenerSet).is_cached(k)
            })
    }

    fn is_terminating(obj: &Value) -> bool {
        !obj["metadata"]["deletionTimestamp"].is_null()
    }

    /// The Gateway controller's reflector contents.
    fn cached_of<K: serde::de::DeserializeOwned>(&self, kind: Kind) -> Vec<Arc<K>> {
        self.kinds
            .get(&kind)
            .map(|m| {
                m.cached()
                    .iter()
                    .map(|v| Arc::new(serde_json::from_value((**v).clone()).expect("cached kind")))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn cached_gateways(&self) -> Vec<Arc<Gateway>> {
        self.cached_of(Kind::Gateway)
    }

    /// The Deployments that still have pods of an older template.
    pub(crate) fn unfinished_rollouts(&self) -> impl Iterator<Item = ObjKey> + '_ {
        self.cluster
            .objects
            .iter()
            .filter(|(k, o)| {
                k.0 == "deployments"
                    && !Self::is_terminating(o)
                    && !o["status"].is_null()
                    && o["status"] != finished_rollout(o)
            })
            .map(|(k, _)| k.clone())
    }

    /// Services with no EndpointSlice yet whose selector matches the pod
    /// template of a Deployment: its pods become ready, and nothing else in
    /// the model makes pods. A Service that selects no modelled pods gets no
    /// slice.
    fn services_awaiting_endpoints(&self) -> impl Iterator<Item = ObjKey> + '_ {
        let live = |resource: &'static str| {
            self.cluster
                .objects
                .iter()
                .filter(move |(k, o)| k.0 == resource && !Self::is_terminating(o))
        };
        live("services")
            .filter(move |(svc_key, svc)| {
                let Some(selector) = svc["spec"]["selector"]
                    .as_object()
                    .filter(|s| !s.is_empty())
                else {
                    return false;
                };
                let selects = live("deployments").any(|(k, d)| {
                    k.1 == svc_key.1
                        && selector.iter().all(|(label, value)| {
                            d["spec"]["template"]["metadata"]["labels"][label] == *value
                        })
                });
                let sliced = self.cluster.objects.iter().any(|(k, o)| {
                    k.0 == "endpointslices"
                        && k.1 == svc_key.1
                        && o["metadata"]["labels"]["kubernetes.io/service-name"].as_str()
                            == Some(svc_key.2.as_str())
                });
                selects && !sliced
            })
            .map(|(k, _)| k.clone())
    }

    /// What the EndpointSlice controller writes for `svc`: its labels plus
    /// `kubernetes.io/service-name`, owned by it, with one ready pod on each
    /// of its target ports.
    fn endpoint_slice_of(&self, svc: &ObjKey) -> (ObjKey, Value) {
        let service = &self.cluster.objects[svc];
        let (_, ns, name) = svc;
        let mut labels = service["metadata"]["labels"].clone();
        if !labels.is_object() {
            labels = json!({});
        }
        labels["kubernetes.io/service-name"] = json!(name);
        labels["endpointslice.kubernetes.io/managed-by"] = json!("endpointslice-controller.k8s.io");
        let ports: Vec<Value> = service["spec"]["ports"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                let port = p["targetPort"]
                    .as_i64()
                    .map_or_else(|| p["port"].clone(), |t| json!(t));
                json!({"name": p["name"], "port": port, "protocol": p["protocol"]})
            })
            .collect();
        let slice_name = format!("{name}-eps");
        let slice = json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {
                "name": slice_name,
                "namespace": ns,
                "labels": labels,
                "ownerReferences": [{
                    "apiVersion": "v1", "kind": "Service", "name": name,
                    "uid": service["metadata"]["uid"],
                    "controller": true, "blockOwnerDeletion": true
                }]
            },
            "addressType": "IPv4",
            "endpoints": [{
                "addresses": ["10.0.0.1"],
                "conditions": {"ready": true},
                "targetRef": {"kind": "Pod", "namespace": ns, "name": format!("{name}-pod")}
            }],
            "ports": ports
        });
        (("endpointslices".into(), ns.clone(), slice_name), slice)
    }

    /// A fault: as up to 0.9.0, the watch of a kind lists again and again while
    /// the cluster has an object of it that cannot be read.
    fn watch_fails(&self, kind: Kind) -> bool {
        super::mutations::unreadable_object_fails_the_watch()
            && self.cluster.objects.iter().any(|(key, obj)| {
                Kind::of_resource(&key.0) == Some(kind) && !self.kind(kind).can_read(obj)
            })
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
        if self.fault_budget > 0 {
            for fault in &self.allowed_faults {
                let possible = match fault {
                    Step::Restart => true,
                    Step::Fault(_) => self.cluster.fault.is_none(),
                    // Prune waits for every reflector to be ready; one that
                    // would remove nothing changes nothing.
                    Step::Prune => {
                        self.listing.is_empty()
                            && self.kinds.values().any(|m| m.has_stale(&self.store))
                    }
                    _ => unreachable!("not a fault step: {fault:?}"),
                };
                if possible {
                    steps.push(fault.clone());
                }
            }
        }
        for (key, obj) in &self.cluster.objects {
            if Self::is_terminating(obj) {
                steps.push(Step::Finalize(key.clone()));
            }
        }
        if self.kinds.contains_key(&Kind::EndpointSlice) {
            steps.extend(self.services_awaiting_endpoints().map(Step::Endpoints));
        }
        steps.extend(self.unfinished_rollouts().map(Step::Rollout));
        for &kind in self.kinds.keys() {
            if self.cluster.watch.get(&kind).is_some_and(|q| !q.is_empty())
                && !self.watch_fails(kind)
            {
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
                    .filter(|k| !self.in_flight.contains_key(&(kind, (*k).clone())))
                    .map(|k| Step::Reconcile(kind, k.clone())),
            );
        }
        for (kind, key) in self.in_flight.keys() {
            steps.push(Step::Continue(*kind, key.clone()));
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
                    | Step::Continue(..)
                    | Step::SyncParents
                    | Step::Finalize(_)
                    | Step::Endpoints(_)
                    | Step::Rollout(_)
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

    /// A user writes through the main resource, like any client: see
    /// [`Cluster::create`] and [`Cluster::patch_main`].
    fn apply_user(&mut self, action: &UserAction) {
        let key = action.key.clone();
        match &action.op {
            Op::Create => {
                let obj = self.world.templates[&key].clone();
                self.cluster.create(key, obj);
            }
            Op::Delete => drop(self.cluster.remove(&key)),
            Op::DeleteForeground => self.cluster.patch_main(
                key,
                &json!({"metadata": {
                    "deletionTimestamp": "2026-01-01T00:00:00Z",
                    "finalizers": ["foregroundDeletion"]
                }}),
            ),
            Op::Edit(label) => {
                let patch = &self.world.edits[&(key.clone(), Arc::clone(label))];
                self.cluster.patch_main(key, patch);
            }
        }
    }

    pub(crate) fn apply(&mut self, step: &Step, h: &Harness) {
        self.cluster.last_writes.clear();
        // The compile loop has seen everything up to this step.
        self.store.take_dirty();
        match step {
            Step::User(action) => {
                self.user_budget -= 1;
                self.apply_user(action);
            }
            Step::Restart => {
                self.fault_budget -= 1;
                self.restart();
            }
            Step::Fault(fault) => {
                self.fault_budget -= 1;
                self.cluster.fault = Some(*fault);
            }
            Step::Prune => {
                self.fault_budget -= 1;
                self.prune();
            }
            Step::Finalize(key) => drop(self.cluster.remove(key)),
            Step::Gc => self.cluster.gc_orphans(),
            Step::Endpoints(svc) => {
                let (key, slice) = self.endpoint_slice_of(svc);
                self.cluster.create(key, slice);
            }
            Step::Rollout(key) => {
                let mut deployment = (*self.cluster.objects[key]).clone();
                deployment["status"] = finished_rollout(&deployment);
                let owners = deployment["metadata"]["ownerReferences"].clone();
                self.cluster.put(key.clone(), deployment);
                // The Gateway controller watches the Deployments it owns.
                if let Some(model) = self.kinds.get_mut(&Kind::Gateway) {
                    let names = owners.as_array().into_iter().flatten();
                    model.sched_mut().queue.extend(
                        names
                            .filter(|o| o["kind"] == "Gateway")
                            .filter_map(|o| o["name"].as_str())
                            .map(|name| (key.1.clone(), name.into())),
                    );
                }
            }
            Step::SyncParents => {
                self.store.mark_parents_synced();
                self.initial_gateways.clear();
                self.settled_initial_gateways.clear();
                self.initial_listener_sets.clear();
                self.settled_initial_listener_sets.clear();
                self.ls_pending_before_stage2 = 0;
            }
            Step::Watch(kind) => self.apply_watch(*kind, h),
            Step::Bus(kind) => {
                let store = Arc::clone(&self.store);
                let woken = self.kind_mut(*kind).bus(&store);
                match kind {
                    Kind::GatewayClass if !self.stage05_done => {
                        for k in woken {
                            self.settled_initial_gateway_classes.remove(&k);
                        }
                        self.gc_pending_before_stage05 =
                            self.gc_pending_before_stage05.saturating_sub(1);
                    }
                    Kind::Gateway if !self.stage1_done => {
                        for k in woken {
                            self.settled_initial_gateways.remove(&k);
                        }
                        self.gw_pending_before_stage1 =
                            self.gw_pending_before_stage1.saturating_sub(1);
                    }
                    Kind::ListenerSet if !self.store.parents_synced() => {
                        for k in woken {
                            self.settled_initial_listener_sets.remove(&k);
                        }
                        self.ls_pending_before_stage2 =
                            self.ls_pending_before_stage2.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            Step::Timer(kind, key) => {
                let sched = self.sched_mut(*kind);
                sched.timers.remove(key);
                sched.queue.insert(key.clone());
            }
            Step::Reconcile(kind, key) => {
                let _clock = crate::status::pin_condition_time(model_timestamp(self.cluster.rv));
                let sched = self.sched_mut(*kind);
                sched.queue.remove(key);
                sched.timers.remove(key);
                if self.split_api_calls {
                    self.apply_reconcile_split(*kind, key.clone(), h);
                } else {
                    let ctx = Arc::new(ReconcileContext {
                        store: Arc::clone(&self.store),
                        client: h.client.clone(),
                    });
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
                    if settled {
                        self.record_settlement(*kind, key);
                    }
                }
            }
            Step::Continue(kind, key) => {
                let _clock = crate::status::pin_condition_time(model_timestamp(self.cluster.rv));
                self.apply_continue(*kind, key.clone(), h);
            }
        }
        self.drain_tap();
        self.advance_startup_stages();
    }

    /// Take the next watch event of `kind` to its reflector, and wake whom it wakes.
    fn apply_watch(&mut self, kind: Kind, h: &Harness) {
        let (key, obj) = self
            .cluster
            .watch
            .get_mut(&kind)
            .and_then(std::collections::VecDeque::pop_front)
            .expect("enabled");
        let short = (key.1.clone(), key.2.clone());
        let listed = self.listing.contains_key(&kind);
        if let Some(left) = self.listing.get_mut(&kind) {
            *left -= 1;
            if *left == 0 {
                self.listing.remove(&kind);
            }
        }
        if let Some(obj) = &obj
            && !self.kind(kind).passes_on(obj, listed)
        {
            // The startup waits only for the objects that the reflector has.
            match kind {
                Kind::GatewayClass => self.initial_gateway_classes.remove(&short),
                Kind::Gateway => self.initial_gateways.remove(&short),
                Kind::ListenerSet => self.initial_listener_sets.remove(&short),
                _ => false,
            };
            return;
        }
        for (owner_kind, owner) in self.kind(kind).owners(&short, obj.as_ref()) {
            if let Some(model) = self.kinds.get_mut(&owner_kind) {
                model.sched_mut().queue.insert(owner);
            }
        }
        let woken = {
            let gcs = || self.cached_of::<GatewayClass>(Kind::GatewayClass);
            let gws = || self.cached_gateways();
            let btls = || self.cached_of::<BackendTLSPolicy>(Kind::BackendTLSPolicy);
            let caches = WatchCaches {
                gateway_classes: &gcs,
                gateways: &gws,
                backend_tls_policies: &btls,
                template: &h.template,
            };
            self.kind(kind)
                .cache_then(&short, obj.as_ref(), &self.store, &caches)
        };
        for (dep_kind, dep_key) in woken {
            if let Some(model) = self.kinds.get_mut(&dep_kind) {
                model.sched_mut().queue.insert(dep_key);
            }
        }
        let store = Arc::clone(&self.store);
        self.kind_mut(kind).deliver(short, obj, &store);
    }

    fn record_settlement(&mut self, kind: Kind, key: &Key) {
        match kind {
            Kind::ConfigMap | Kind::Secret
                if !self.store.policy_inputs_synced()
                    && self.initial_policy_inputs.contains(&(kind, key.clone())) =>
            {
                self.settled_policy_inputs.insert((kind, key.clone()));
            }
            Kind::GatewayClass
                if !self.stage05_done && self.initial_gateway_classes.contains(key) =>
            {
                self.settled_initial_gateway_classes.insert(key.clone());
            }
            Kind::Gateway if !self.stage1_done && self.initial_gateways.contains(key) => {
                self.settled_initial_gateways.insert(key.clone());
            }
            Kind::ListenerSet
                if !self.store.parents_synced() && self.initial_listener_sets.contains(key) =>
            {
                self.settled_initial_listener_sets.insert(key.clone());
            }
            _ => {}
        }
    }

    fn run_step_transport<T, F>(
        cluster: &mut Cluster,
        h: &Harness,
        replay: Vec<RecordedResponse>,
        execute_next: bool,
        fut: F,
    ) -> StepRun<T>
    where
        F: std::future::Future<Output = T>,
    {
        let notify = Arc::new(tokio::sync::Notify::new());
        *h.slot.lock().unwrap_or_else(|e| e.into_inner()) = std::mem::take(cluster);
        *h.transport.lock().unwrap_or_else(|e| e.into_inner()) = TransportMode::Step {
            replay,
            next_idx: 0,
            execute_next,
            live_response: None,
            paused: false,
            pause_notify: Arc::clone(&notify),
        };
        let run = h.rt.block_on(async {
            tokio::select! {
                biased;
                res = fut => StepRun::Finished(res),
                _ = notify.notified() => StepRun::Paused(None),
            }
        });
        let prev_mode = std::mem::replace(
            &mut *h.transport.lock().unwrap_or_else(|e| e.into_inner()),
            TransportMode::Atomic,
        );
        *cluster = std::mem::take(&mut *h.slot.lock().unwrap_or_else(|e| e.into_inner()));
        match run {
            StepRun::Finished(res) => StepRun::Finished(res),
            StepRun::Paused(_) => {
                let live_resp = match prev_mode {
                    TransportMode::Step { live_response, .. } => live_response,
                    TransportMode::Atomic => None,
                };
                StepRun::Paused(live_resp)
            }
        }
    }

    fn apply_reconcile_split(&mut self, kind: Kind, key: Key, h: &Harness) {
        let Some(object) = self.kind(kind).cached_value(&key) else {
            self.kind(kind).gone(&self.store, &key);
            return;
        };
        if kind == Kind::GatewayClass {
            self.apply_reconcile_gateway_class_split(key, object);
            return;
        }
        if kind == Kind::Gateway {
            let gw: Gateway =
                serde_json::from_value((*object).clone()).expect("Gateway deserializes");
            if let Some((deploy_name, gw_ref)) =
                gw_rec::needs_owned_deployment_lookup(&gw, &self.store)
            {
                self.in_flight.insert(
                    (Kind::Gateway, key),
                    InFlightReconcile::Gateway {
                        object,
                        stage: GatewayStage::LookupThenPre {
                            deploy_name,
                            gw_ref: Box::new(gw_ref),
                        },
                    },
                );
            } else {
                match gw_rec::reconcile_gateway_pre(&gw, &self.store, DeploymentLookup::NotNeeded) {
                    Ok(GatewayPreReconcile::Skip(action)) => {
                        if self.settle(Kind::Gateway, key.clone(), Ok(action)) {
                            self.record_settlement(Kind::Gateway, &key);
                        }
                    }
                    Ok(GatewayPreReconcile::NeedsDeploymentLookup {
                        deploy_name,
                        gw_ref,
                    }) => {
                        self.in_flight.insert(
                            (Kind::Gateway, key),
                            InFlightReconcile::Gateway {
                                object,
                                stage: GatewayStage::LookupThenPre {
                                    deploy_name,
                                    gw_ref,
                                },
                            },
                        );
                    }
                    Ok(GatewayPreReconcile::Continue(prepared)) => {
                        let prepared_ts = crate::status::now_timestamp();
                        self.in_flight_gateway_after_pre(
                            key,
                            object,
                            gw,
                            prepared,
                            prepared_ts,
                            &h.template,
                            h,
                        );
                    }
                    Err(e) => {
                        let _ = self.settle(Kind::Gateway, key, Err(e));
                    }
                }
            }
            return;
        }

        // Snapshot before the synchronous store write, then run against LIVE
        // `self.store` with `execute_next = false` so 0-API-call reconciles
        // settle in one step while 1+-API-call reconciles apply their store
        // writes and pause right before their 1st API call.
        let start_store = Arc::new(self.store.fork_for_model());
        let ctx = Arc::new(ReconcileContext {
            store: Arc::clone(&self.store),
            client: h.client.clone(),
        });
        let run = {
            let fut = self.kinds[&kind].reconcile_obj_async(&object, ctx, &h.template);
            Self::run_step_transport(&mut self.cluster, h, Vec::new(), false, fut)
        };
        match run {
            StepRun::Finished(res) => {
                if self.settle(kind, key.clone(), res) {
                    self.record_settlement(kind, &key);
                }
            }
            StepRun::Paused(_) => {
                self.in_flight.insert(
                    (kind, key),
                    InFlightReconcile::Replay {
                        object,
                        start_store,
                        responses: Vec::new(),
                    },
                );
            }
        }
    }

    fn apply_reconcile_gateway_class_split(&mut self, key: Key, object: Arc<Value>) {
        let gc: GatewayClass =
            serde_json::from_value((*object).clone()).expect("GatewayClass deserializes");
        let lkg_ns = tls_policy::controller_namespace();
        let Some(name) = gc.metadata.name.as_deref() else {
            let _ = self.settle(
                Kind::GatewayClass,
                key,
                Err(ReconcileError::MissingField("metadata.name".to_string())),
            );
            return;
        };

        if gc.metadata.deletion_timestamp.is_some() {
            gc_rec::on_deleted(&self.store, name, &lkg_ns);
            if self.settle(Kind::GatewayClass, key.clone(), Ok(Action::await_change())) {
                self.record_settlement(Kind::GatewayClass, &key);
            }
            return;
        }

        let Some(eval) = gc_rec::evaluate_gateway_class_with_support(
            &gc,
            &self.store,
            &lkg_ns,
            tls_policy::CONTROLLER_SUPPORTS_ENFORCE,
        ) else {
            if !matches!(
                gc_rec::lkg_lookup(&self.store, &lkg_ns, name),
                LkgLookup::Missing
            ) {
                self.in_flight.insert(
                    (Kind::GatewayClass, key),
                    InFlightReconcile::GatewayClass {
                        object,
                        stage: GatewayClassStage::ForeignDeleteLkg {
                            lkg_ns,
                            responses: Vec::new(),
                        },
                    },
                );
                return;
            }
            self.store.pending_lkg_cleanups.remove(name);
            gc_rec::release_foreign(&self.store, name);
            if self.settle(Kind::GatewayClass, key.clone(), Ok(Action::await_change())) {
                self.record_settlement(Kind::GatewayClass, &key);
            }
            return;
        };

        let eval_ts = crate::status::now_timestamp();
        self.store.pending_lkg_cleanups.remove(name);
        if eval.hold_status_patch {
            if self.store.insert_and_notify(
                &self.store.gateway_classes,
                name.to_string(),
                eval.state,
            ) {
                self.store.publish(Event::GatewayClass(name.to_string()));
            }
            self.store.mark_unresolved_gateways();
            if self.settle(
                Kind::GatewayClass,
                key.clone(),
                Ok(Action::requeue(std::time::Duration::from_millis(200))),
            ) {
                self.record_settlement(Kind::GatewayClass, &key);
            }
            return;
        }

        if !matches!(eval.lkg_action, LkgAction::None) {
            self.in_flight.insert(
                (Kind::GatewayClass, key),
                InFlightReconcile::GatewayClass {
                    object,
                    stage: GatewayClassStage::LkgWrite {
                        lkg_ns,
                        eval: Box::new(eval),
                        eval_ts,
                        responses: Vec::new(),
                    },
                },
            );
            return;
        }

        self.finish_gateway_class_post_lkg(key, object, &gc, &lkg_ns, eval, eval_ts);
    }

    fn finish_gateway_class_post_lkg(
        &mut self,
        key: Key,
        object: Arc<Value>,
        gc: &GatewayClass,
        lkg_ns: &str,
        eval: GatewayClassEvaluation,
        eval_ts: k8s_openapi::jiff::Timestamp,
    ) {
        let name = gc.metadata.name.as_deref().unwrap_or_default();
        let desired_conditions =
            gc_rec::apply_gateway_class_eval_to_store(&self.store, name, lkg_ns, eval);
        match gc_rec::plan_gateway_class_status_patch(gc, &desired_conditions) {
            Some(_) => {
                self.in_flight.insert(
                    (Kind::GatewayClass, key),
                    InFlightReconcile::GatewayClass {
                        object,
                        stage: GatewayClassStage::StatusPatch {
                            desired_conditions,
                            eval_ts,
                        },
                    },
                );
            }
            None => {
                let action = if self.store.note_status_unchanged(gc) {
                    Action::requeue(std::time::Duration::ZERO)
                } else {
                    Action::await_change()
                };
                if self.settle(Kind::GatewayClass, key.clone(), Ok(action)) {
                    self.record_settlement(Kind::GatewayClass, &key);
                }
            }
        }
    }

    fn run_gateway_lookup_and_pre(
        &mut self,
        key: Key,
        object: Arc<Value>,
        deploy_name: String,
        gw_ref: Box<GatewayRef>,
        h: &Harness,
    ) {
        let gw: Gateway = serde_json::from_value((*object).clone()).expect("Gateway deserializes");
        let ns = gw.metadata.namespace.as_deref().unwrap_or_default();
        let client = h.client.clone();
        let lookup_res = h.rt.block_on(async {
            *h.slot.lock().unwrap_or_else(|e| e.into_inner()) = std::mem::take(&mut self.cluster);
            let res =
                gw_rec::fetch_owned_deployment_lookup(&client, ns, &deploy_name, &gw_ref).await;
            self.cluster = std::mem::take(&mut *h.slot.lock().unwrap_or_else(|e| e.into_inner()));
            res
        });
        let lookup = match lookup_res {
            Ok(l) => l,
            Err(e) => {
                let _ = self.settle(Kind::Gateway, key, Err(e));
                return;
            }
        };
        match gw_rec::reconcile_gateway_pre(&gw, &self.store, lookup) {
            Ok(GatewayPreReconcile::Skip(action)) => {
                if self.settle(Kind::Gateway, key.clone(), Ok(action)) {
                    self.record_settlement(Kind::Gateway, &key);
                }
            }
            Ok(GatewayPreReconcile::NeedsDeploymentLookup {
                deploy_name,
                gw_ref,
            }) => {
                self.in_flight.insert(
                    (Kind::Gateway, key),
                    InFlightReconcile::Gateway {
                        object,
                        stage: GatewayStage::LookupThenPre {
                            deploy_name,
                            gw_ref,
                        },
                    },
                );
            }
            Ok(GatewayPreReconcile::Continue(prepared)) => {
                let prepared_ts = crate::status::now_timestamp();
                self.in_flight_gateway_after_pre(
                    key,
                    object,
                    gw,
                    prepared,
                    prepared_ts,
                    &h.template,
                    h,
                );
            }
            Err(e) => {
                let _ = self.settle(Kind::Gateway, key, Err(e));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn in_flight_gateway_after_pre(
        &mut self,
        key: Key,
        object: Arc<Value>,
        gw: Gateway,
        prepared: Box<GatewayPrepared>,
        prepared_ts: k8s_openapi::jiff::Timestamp,
        template: &DataplaneTemplate,
        h: &Harness,
    ) {
        match gw_rec::plan_gateway_provisioning(&gw, &self.store, &prepared, template) {
            GatewayProvisionPlan::Outcome(outcome) => {
                self.finish_gateway_provisioning(
                    key,
                    object,
                    gw,
                    prepared,
                    prepared_ts,
                    outcome,
                    h,
                );
            }
            GatewayProvisionPlan::Apply {
                gw_ref,
                static_addrs,
            } => {
                self.in_flight.insert(
                    (Kind::Gateway, key),
                    InFlightReconcile::Gateway {
                        object,
                        stage: GatewayStage::Provisioning {
                            prepared,
                            prepared_ts,
                            gw_ref,
                            static_addrs,
                            responses: Vec::new(),
                        },
                    },
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_gateway_provisioning(
        &mut self,
        key: Key,
        object: Arc<Value>,
        prepared: Box<GatewayPrepared>,
        prepared_ts: k8s_openapi::jiff::Timestamp,
        gw_ref: Box<GatewayRef>,
        static_addrs: Vec<RequestedStaticAddress>,
        mut responses: Vec<RecordedResponse>,
        h: &Harness,
    ) {
        let client = h.client.clone();
        let store = Arc::clone(&self.store);
        let template = h.template.clone();
        let gw_ref_step = (*gw_ref).clone();
        let run = Self::run_step_transport(&mut self.cluster, h, responses.clone(), true, async {
            provisioner::apply_with_store(&client, &store, &gw_ref_step, &template).await
        });
        match run {
            StepRun::Paused(live_resp) => {
                if let Some(resp) = live_resp {
                    responses.push(resp);
                }
                self.in_flight.insert(
                    (Kind::Gateway, key),
                    InFlightReconcile::Gateway {
                        object,
                        stage: GatewayStage::Provisioning {
                            prepared,
                            prepared_ts,
                            gw_ref,
                            static_addrs,
                            responses,
                        },
                    },
                );
            }
            StepRun::Finished(res) => {
                match gw_rec::map_provision_result(
                    res,
                    static_addrs,
                    gw_ref.uid,
                    prepared.key.namespace.as_str(),
                    prepared.key.name.as_str(),
                ) {
                    Ok(outcome) => {
                        let gw: Gateway = serde_json::from_value((*object).clone())
                            .expect("Gateway deserializes");
                        self.finish_gateway_provisioning(
                            key,
                            object,
                            gw,
                            prepared,
                            prepared_ts,
                            outcome,
                            h,
                        );
                    }
                    Err(reconcile_err) => {
                        let _ = self.settle(Kind::Gateway, key, Err(reconcile_err));
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_gateway_provisioning(
        &mut self,
        key: Key,
        object: Arc<Value>,
        gw: Gateway,
        prepared: Box<GatewayPrepared>,
        prepared_ts: k8s_openapi::jiff::Timestamp,
        outcome: ProvisioningOutcome,
        h: &Harness,
    ) {
        let probe_outcome = match &outcome {
            ProvisioningOutcome::Provisioned {
                service,
                static_addrs,
                ..
            } => {
                match gw_rec::needs_tcp_probe(&gw, &self.store, service, static_addrs, &h.template)
                {
                    TcpProbeCheck::WaitingForEndpoints => ProbeOutcome::WaitingForEndpoints,
                    TcpProbeCheck::NoProbeRequired => ProbeOutcome::NoProbeRequired,
                    TcpProbeCheck::Probe(target) => ProbeOutcome::Probed(h.rt.block_on(
                        provisioner::tcp_reachable(target, std::time::Duration::from_millis(1500)),
                    )),
                }
            }
            _ => ProbeOutcome::NoProbeRequired,
        };
        let post = gw_rec::reconcile_gateway_post(
            &gw,
            &self.store,
            &prepared,
            &h.template,
            outcome,
            probe_outcome,
        );
        let post_ts = crate::status::now_timestamp();
        if post.attached_routes_changed || post.addresses_changed || post.conditions_changed {
            self.in_flight.insert(
                (Kind::Gateway, key),
                InFlightReconcile::Gateway {
                    object,
                    stage: GatewayStage::StatusPatch {
                        prepared,
                        prepared_ts,
                        post: Box::new(post),
                        post_ts,
                    },
                },
            );
        } else {
            let status_stale = self.store.note_status_unchanged(&gw);
            let action = if status_stale {
                Action::requeue(std::time::Duration::ZERO)
            } else {
                post.action
            };
            if self.settle(Kind::Gateway, key.clone(), Ok(action)) {
                self.record_settlement(Kind::Gateway, &key);
            }
        }
    }

    fn apply_continue(&mut self, kind: Kind, key: Key, h: &Harness) {
        let Some(inf) = self.in_flight.remove(&(kind, key.clone())) else {
            return;
        };
        match inf {
            InFlightReconcile::Gateway { object, stage } => match stage {
                GatewayStage::LookupThenPre {
                    deploy_name,
                    gw_ref,
                } => {
                    self.run_gateway_lookup_and_pre(key, object, deploy_name, gw_ref, h);
                }
                GatewayStage::Provisioning {
                    prepared,
                    prepared_ts,
                    gw_ref,
                    static_addrs,
                    responses,
                } => {
                    self.step_gateway_provisioning(
                        key,
                        object,
                        prepared,
                        prepared_ts,
                        gw_ref,
                        static_addrs,
                        responses,
                        h,
                    );
                }
                GatewayStage::StatusPatch { prepared, post, .. } => {
                    let gw: Gateway =
                        serde_json::from_value((*object).clone()).expect("Gateway deserializes");
                    let ctx = ReconcileContext {
                        store: Arc::clone(&self.store),
                        client: h.client.clone(),
                    };
                    *h.slot.lock().unwrap_or_else(|e| e.into_inner()) =
                        std::mem::take(&mut self.cluster);
                    let res = h.rt.block_on(gw_rec::apply_gateway_status_tail(
                        &gw, &ctx, &prepared, *post,
                    ));
                    self.cluster =
                        std::mem::take(&mut *h.slot.lock().unwrap_or_else(|e| e.into_inner()));
                    if self.settle(Kind::Gateway, key.clone(), res) {
                        self.record_settlement(Kind::Gateway, &key);
                    }
                }
            },
            InFlightReconcile::GatewayClass { object, stage } => {
                let gc: GatewayClass =
                    serde_json::from_value((*object).clone()).expect("GatewayClass deserializes");
                let name = gc.metadata.name.as_deref().unwrap_or_default().to_string();
                let client = h.client.clone();
                match stage {
                    GatewayClassStage::ForeignDeleteLkg {
                        lkg_ns,
                        mut responses,
                    } => {
                        let run = Self::run_step_transport(
                            &mut self.cluster,
                            h,
                            responses.clone(),
                            true,
                            tls_policy::delete_lkg_entry(&client, &lkg_ns, &name),
                        );
                        match run {
                            StepRun::Paused(live_resp) => {
                                if let Some(resp) = live_resp {
                                    responses.push(resp);
                                }
                                self.in_flight.insert(
                                    (Kind::GatewayClass, key),
                                    InFlightReconcile::GatewayClass {
                                        object,
                                        stage: GatewayClassStage::ForeignDeleteLkg {
                                            lkg_ns,
                                            responses,
                                        },
                                    },
                                );
                            }
                            StepRun::Finished(Err(e)) => {
                                tls_policy::TLS_POLICY_METRICS.inc_error(&name, "lkg_write_failed");
                                let _ = self.settle(
                                    Kind::GatewayClass,
                                    key,
                                    Err(ReconcileError::Kube(e)),
                                );
                            }
                            StepRun::Finished(Ok(())) => {
                                gc_rec::mirror_lkg_cache_remove(&self.store, &lkg_ns, &name);
                                self.store.pending_lkg_cleanups.remove(&name);
                                gc_rec::release_foreign(&self.store, &name);
                                if self.settle(
                                    Kind::GatewayClass,
                                    key.clone(),
                                    Ok(Action::await_change()),
                                ) {
                                    self.record_settlement(Kind::GatewayClass, &key);
                                }
                            }
                        }
                    }
                    GatewayClassStage::LkgWrite {
                        lkg_ns,
                        eval,
                        eval_ts,
                        mut responses,
                    } => {
                        let run = match &eval.lkg_action {
                            LkgAction::None => StepRun::Finished(Ok(())),
                            LkgAction::PersistActive(bytes) => Self::run_step_transport(
                                &mut self.cluster,
                                h,
                                responses.clone(),
                                true,
                                tls_policy::persist_lkg_active(
                                    &client,
                                    &lkg_ns,
                                    &name,
                                    bytes.clone(),
                                ),
                            ),
                            LkgAction::DeleteIfPresent => Self::run_step_transport(
                                &mut self.cluster,
                                h,
                                responses.clone(),
                                true,
                                tls_policy::delete_lkg_entry(&client, &lkg_ns, &name),
                            ),
                        };
                        match run {
                            StepRun::Paused(live_resp) => {
                                if let Some(resp) = live_resp {
                                    responses.push(resp);
                                }
                                self.in_flight.insert(
                                    (Kind::GatewayClass, key),
                                    InFlightReconcile::GatewayClass {
                                        object,
                                        stage: GatewayClassStage::LkgWrite {
                                            lkg_ns,
                                            eval,
                                            eval_ts,
                                            responses,
                                        },
                                    },
                                );
                            }
                            StepRun::Finished(Err(e)) => {
                                tls_policy::TLS_POLICY_METRICS.inc_error(&name, "lkg_write_failed");
                                let _ = self.settle(
                                    Kind::GatewayClass,
                                    key,
                                    Err(ReconcileError::Kube(e)),
                                );
                            }
                            StepRun::Finished(Ok(())) => {
                                self.finish_gateway_class_post_lkg(
                                    key, object, &gc, &lkg_ns, *eval, eval_ts,
                                );
                            }
                        }
                    }
                    GatewayClassStage::StatusPatch {
                        desired_conditions, ..
                    } => {
                        *h.slot.lock().unwrap_or_else(|e| e.into_inner()) =
                            std::mem::take(&mut self.cluster);
                        let res = h.rt.block_on(gc_rec::apply_gateway_class_status_patch(
                            &gc,
                            &desired_conditions,
                            &client,
                            &self.store,
                        ));
                        self.cluster =
                            std::mem::take(&mut *h.slot.lock().unwrap_or_else(|e| e.into_inner()));
                        if self.settle(Kind::GatewayClass, key.clone(), res) {
                            self.record_settlement(Kind::GatewayClass, &key);
                        }
                    }
                }
            }
            InFlightReconcile::Replay {
                object,
                start_store,
                mut responses,
            } => {
                let scratch = Arc::new(start_store.fork_for_model());
                let ctx = Arc::new(ReconcileContext {
                    store: Arc::clone(&scratch),
                    client: h.client.clone(),
                });
                let run = {
                    let fut = self.kinds[&kind].reconcile_obj_async(&object, ctx, &h.template);
                    Self::run_step_transport(&mut self.cluster, h, responses.clone(), true, fut)
                };
                match run {
                    StepRun::Paused(live_resp) => {
                        if let Some(resp) = live_resp {
                            responses.push(resp);
                        }
                        self.in_flight.insert(
                            (kind, key),
                            InFlightReconcile::Replay {
                                object,
                                start_store,
                                responses,
                            },
                        );
                    }
                    StepRun::Finished(res) => {
                        let obj_key = (kind.resource().to_string(), key.0.clone(), key.1.clone());
                        let cached_rv = object["metadata"]["resourceVersion"]
                            .as_str()
                            .filter(|s| !s.is_empty());
                        let stale_skip = self.store.merge_status_watch_gate_from_replay(
                            &obj_key,
                            &start_store,
                            &scratch,
                            cached_rv,
                        );
                        let res = match res {
                            Ok(_) if stale_skip => Ok(Action::requeue(std::time::Duration::ZERO)),
                            other => other,
                        };
                        if self.settle(kind, key.clone(), res) {
                            self.record_settlement(kind, &key);
                        }
                    }
                }
            }
        }
    }

    fn drain_tap(&mut self) {
        while let Ok((_, event)) = self.tap.try_recv() {
            for model in self.kinds.values_mut().filter(|m| m.subscribed()) {
                model.sched_mut().pending.push_back(event.clone());
            }
        }
    }

    fn advance_startup_stages(&mut self) {
        // Stage 0 -> 0.5: wait for initial ConfigMap/Secret LISTs AND reconciles.
        if !self.store.policy_inputs_synced()
            && !self.listing.contains_key(&Kind::ConfigMap)
            && !self.listing.contains_key(&Kind::Secret)
            && self.initial_policy_inputs.iter().all(|(k, key)| {
                self.settled_policy_inputs.contains(&(*k, key.clone()))
                    || !self.kind(*k).is_cached(key)
            })
        {
            self.store.mark_policy_inputs_synced();
            self.drain_tap();
            self.initial_policy_inputs.clear();
            self.settled_policy_inputs.clear();
            if self.kinds.contains_key(&Kind::GatewayClass) {
                self.gc_pending_before_stage05 = self.sched(Kind::GatewayClass).pending.len();
            }
        }

        // Stage 0.5 -> 1: wait for Stage 0 events to reach GatewayClass and
        // initial GatewayClasses to settle, then synthesize deleted-class LKG
        // states before allowing Stage 1 Gateways to settle.
        if !self.stage05_done
            && self.store.policy_inputs_synced()
            && !self.listing.contains_key(&Kind::GatewayClass)
            && self.gc_pending_before_stage05 == 0
            && self.initial_gateway_classes.iter().all(|key| {
                self.settled_initial_gateway_classes.contains(key)
                    || !self.kind(Kind::GatewayClass).is_cached(key)
            })
        {
            if !self.synthesized_lkg_classes {
                self.synthesized_lkg_classes = true;
                let live_gc_names: std::collections::HashSet<String> = self
                    .cached_of::<GatewayClass>(Kind::GatewayClass)
                    .into_iter()
                    .filter_map(|gc| gc.metadata.name.clone())
                    .collect();
                let lkg_ns = crate::tls_policy::controller_namespace();
                crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
                    &self.store,
                    &live_gc_names,
                    &lkg_ns,
                );
                self.drain_tap();
            }
            self.stage05_done = true;
            self.initial_gateway_classes.clear();
            self.settled_initial_gateway_classes.clear();
            if self.kinds.contains_key(&Kind::Gateway) {
                self.gw_pending_before_stage1 = self.sched(Kind::Gateway).pending.len();
            }
        }

        // Stage 1 -> 2: wait for Stage 0/0.5 events to reach Gateway and initial
        // Gateways to settle, then snapshot the ListenerSet event boundary before
        // allowing SyncParents.
        if !self.stage1_done
            && self.stage05_done
            && !self.listing.contains_key(&Kind::Gateway)
            && self.gw_pending_before_stage1 == 0
            && self.initial_gateways.iter().all(|key| {
                self.settled_initial_gateways.contains(key)
                    || !self.kind(Kind::Gateway).is_cached(key)
            })
        {
            self.stage1_done = true;
            self.initial_gateways.clear();
            self.settled_initial_gateways.clear();
            if self.kinds.contains_key(&Kind::ListenerSet) {
                self.ls_pending_before_stage2 = self.sched(Kind::ListenerSet).pending.len();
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

fn hash_gateway_ref(gw_ref: &GatewayRef, h: &mut TwinHasher) {
    gw_ref.namespace.hash(h);
    gw_ref.name.hash(h);
    gw_ref.uid.hash(h);
    gw_ref.ports.len().hash(h);
    for p in &gw_ref.ports {
        p.port.hash(h);
        format!("{:?}", p.protocol).hash(h);
    }
    gw_ref.infra_labels.hash(h);
    gw_ref.infra_annotations.hash(h);
    gw_ref.static_addresses.len().hash(h);
    for addr in &gw_ref.static_addresses {
        addr.value.hash(h);
        addr.ip.hash(h);
    }
}

fn hash_gateway_prepared(prepared: &GatewayPrepared, h: &mut TwinHasher) {
    prepared.key.namespace.hash(h);
    prepared.key.name.hash(h);
    prepared.generation.hash(h);
    prepared.gc_accepted.hash(h);
    prepared.gw_accepted.hash(h);
    prepared.gw_reason.hash(h);
    prepared.gw_message.hash(h);
    format!("{:?}", prepared.gateway_tls.frontend_default).hash(h);
    let per_port = &prepared.gateway_tls.frontend_per_port;
    per_port.len().hash(h);
    for (port, outcome) in per_port {
        port.hash(h);
        format!("{outcome:?}").hash(h);
    }
    prepared
        .gateway_tls
        .backend_client_cert_ref
        .as_ref()
        .map(|k| (&k.namespace, &k.name))
        .hash(h);
    prepared.gateway_tls.backend_client_cert_blocked.hash(h);
    prepared.backend_resolved_refs.hash(h);
    prepared.per_listener_conditions.len().hash(h);
    for (name, conds, kinds) in &prepared.per_listener_conditions {
        name.hash(h);
        hash_conditions_without_timestamp(conds, h);
        kinds.hash(h);
    }

    let mut nc_listeners: Vec<_> = prepared.audit.noncompliant_listeners.iter().collect();
    nc_listeners.sort();
    nc_listeners.hash(h);
    let mut nc_fe: Vec<_> = prepared.audit.noncompliant_frontend_cas.iter().collect();
    nc_fe.sort();
    nc_fe.hash(h);
    let mut nc_be: Vec<_> = prepared.audit.noncompliant_backend_client.iter().collect();
    nc_be.sort();
    nc_be.hash(h);
    format!("{:?}", prepared.audit.warning_events).hash(h);
}

fn hash_conditions_without_timestamp(
    conditions: &[k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition],
    h: &mut TwinHasher,
) {
    conditions.len().hash(h);
    for c in conditions {
        c.type_.hash(h);
        c.status.hash(h);
        c.reason.hash(h);
        c.message.hash(h);
        c.observed_generation.hash(h);
    }
}

fn hash_gateway_class_eval(
    eval: &GatewayClassEvaluation,
    rv_ranks: &HashMap<ObjKey, Vec<u64>>,
    h: &mut TwinHasher,
) {
    eval.state.accepted.hash(h);
    eval.state.generation.hash(h);
    eval.state.deleted.hash(h);
    match &eval.state.policy_state {
        GatewayClassPolicyState::Default => 0u8.hash(h),
        GatewayClassPolicyState::Active {
            policy,
            cm_namespace,
            cm_name,
            cm_rv,
        } => {
            1u8.hash(h);
            format!("{policy:?}").hash(h);
            cm_namespace.hash(h);
            cm_name.hash(h);
            let cm_key = ("configmaps".into(), cm_namespace.clone(), cm_name.clone());
            if let Some(rank) = cm_rv.parse::<u64>().ok().and_then(|n| {
                rv_ranks
                    .get(&cm_key)
                    .and_then(|ranks| ranks.iter().position(|&x| x == n))
                    .map(|i| i + 1)
            }) {
                (0u8, rank).hash(h);
            } else {
                (1u8, cm_rv).hash(h);
            }
        }
        GatewayClassPolicyState::Retained {
            policy,
            cm_rv,
            enforce_digest,
            audit_digest,
            reason,
            message,
        } => {
            2u8.hash(h);
            format!("{policy:?}").hash(h);
            cm_rv.is_some().hash(h);
            enforce_digest.hash(h);
            audit_digest.hash(h);
            reason.hash(h);
            message.hash(h);
        }
        GatewayClassPolicyState::Unresolved {
            reason,
            message,
            pre_sync,
        } => {
            3u8.hash(h);
            reason.hash(h);
            message.hash(h);
            pre_sync.hash(h);
        }
    }
    hash_conditions_without_timestamp(&eval.conditions, h);
    match &eval.lkg_action {
        LkgAction::None => 0u8.hash(h),
        LkgAction::PersistActive(bytes) => {
            1u8.hash(h);
            bytes.hash(h);
        }
        LkgAction::DeleteIfPresent => 2u8.hash(h),
    }
    eval.metric_invalid.hash(h);
    eval.error_reason.hash(h);
    eval.hold_status_patch.hash(h);
}

fn resp_obj_key(body: &Value, fallback: &ObjKey) -> ObjKey {
    let ns = body["metadata"]["namespace"]
        .as_str()
        .unwrap_or(&fallback.1)
        .to_string();
    let name = body["metadata"]["name"]
        .as_str()
        .unwrap_or(&fallback.2)
        .to_string();
    (fallback.0.clone(), ns, name)
}
