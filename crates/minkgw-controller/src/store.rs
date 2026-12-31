use dashmap::DashMap;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, broadcast, watch};

use crate::clock::{MonotonicClock, MonotonicInstant};

use minkgw_types::{BackendEndpoint, DIGEST_DEFAULT, DIGEST_NONE};

/// Central shared state for all reconcilers. Each reconciler writes validated
/// state into the appropriate DashMap. The compilation task reads all maps to
/// build CompiledConfig. `change_notify` wakes compilation; `events` carries
/// dependency changes to the controllers that need them.
pub struct ConfigStore {
    pub gateway_classes: DashMap<String, GatewayClassState>,
    pub gateways: DashMap<NamespacedName, GatewayState>,
    pub listener_sets: DashMap<NamespacedName, ListenerSetState>,
    pub http_routes: DashMap<NamespacedName, HTTPRouteState>,
    pub grpc_routes: DashMap<NamespacedName, GRPCRouteState>,
    pub tls_routes: DashMap<NamespacedName, TLSRouteState>,
    pub tcp_routes: DashMap<NamespacedName, L4RouteState>,
    pub udp_routes: DashMap<NamespacedName, L4RouteState>,
    pub reference_grants: DashMap<NamespacedName, ReferenceGrantState>,
    pub endpoints: DashMap<ServiceKey, Vec<BackendEndpoint>>,
    pub backend_tls_policies: DashMap<NamespacedName, BackendTLSPolicyState>,
    pub secrets: DashMap<NamespacedName, SecretState>,
    /// Secret keys whose `data` value failed UTF-8 decoding (preserved so LKG lookups fail closed instead of disappearing).
    pub secret_invalid_utf8_keys: DashMap<NamespacedName, HashSet<String>>,
    /// ConfigMap data, keyed by namespace/name. Used by BackendTLSPolicy,
    /// GatewayClass parametersRef TLS policy, and Gateway frontend validation.
    pub config_maps: DashMap<NamespacedName, SecretState>,
    /// Latest Kubernetes `metadata.resourceVersion` observed per ConfigMap,
    /// included in GatewayClass status messages when citing active/retained inputs.
    pub config_map_rvs: DashMap<NamespacedName, String>,
    /// Maps (namespace, service_name, service_port) → target_port, or
    /// [`NAMED_TARGET_PORT`] if the Service gives it by name.
    /// Populated by the Service reconciler. Used by the compiler to translate
    /// service ports (referenced in HTTPRoute backendRefs) to endpoint ports
    /// (stored by EndpointSlice reconciler).
    pub service_port_map: DashMap<ServiceKey, u16>,
    /// Maps (namespace, service_name, service_port) → appProtocol string.
    /// Populated by the Service reconciler. Used by the compiler to set the
    /// backend protocol (e.g., "kubernetes.io/h2c" → H2C, "kubernetes.io/ws" → WebSocket).
    pub service_app_protocols: DashMap<ServiceKey, String>,
    /// Maps (namespace, service_name, service_port) → port name (e.g., "https", "btls").
    /// Populated by the Service reconciler. Used by the compiler to match
    /// BackendTLSPolicy sectionName to a specific service port.
    pub service_port_names: DashMap<ServiceKey, String>,
    /// Cache of Namespace labels keyed by namespace name. Populated lazily by
    /// route + listener-set reconcilers (they already fetch ns labels for
    /// `allowedRoutes.namespaces.Selector` matching). Read by the Gateway
    /// reconciler's attached-routes counter so per-listener counts stay in
    /// sync with what the route reconciler actually bound.
    pub namespace_labels: DashMap<String, std::collections::BTreeMap<String, String>>,
    /// Generation counter of the last compiled config (restarts with the
    /// controller; informational, used for /readyz and logs).
    pub compiled_version: AtomicU64,
    /// Content fingerprint of the last compiled config. Stable across
    /// controller restarts and instances: identical content => identical value.
    pub compiled_fingerprint: AtomicU64,
    /// Monotonic compile barrier counter bumped by [`ConfigStore::request_compile`].
    pub compile_requested: AtomicU64,
    /// Broadcasts the highest `compile_requested` sequence observed before a
    /// completed compilation pass (even when fingerprint is unchanged).
    compile_completed_tx: watch::Sender<u64>,
    /// Fingerprint of each Gateway's slice of the last compiled config
    /// (`compiler::scope_config`), for per-Gateway Programmed decisions.
    pub compiled_gateway_fingerprints: DashMap<NamespacedName, u64>,
    /// Expected `(enforce_digest, audit_digest)` of each Gateway's compiled slice.
    pub compiled_gateway_policy_digests: DashMap<NamespacedName, (String, String)>,
    /// Fingerprints a Gateway's slice had before its current one, with the
    /// moment each was superseded. A data plane still running one of these
    /// keeps the Gateway Programmed for [`PROGRAMMED_GRACE`] while it picks up
    /// the new slice; entries older than that are pruned as they are seen.
    pub superseded_slices: DashMap<NamespacedName, Vec<(u64, MonotonicInstant)>>,
    /// Monotonic clock used for `PROGRAMMED_GRACE` expiry and the compile loop.
    clock: std::sync::Arc<dyn MonotonicClock>,
    /// [`data_plane_node`] -> what that data plane runs: which Gateway it is dedicated to
    /// and the fingerprint / policy digests of the config it has applied.
    pub data_plane_applied: DashMap<String, AppliedState>,
    /// Makes one step of the check of [`Self::MAX_DATA_PLANE_NODES`] and the
    /// insertion into `data_plane_applied`. Removals take it too.
    data_plane_lock: std::sync::Mutex<()>,
    /// Ready pod names per `(svc_namespace, svc_name)`, partitioned by EndpointSlice name.
    pub service_ready_pods: DashMap<(String, String), HashMap<String, Vec<String>>>,
    /// Ready endpoints per `(svc_namespace, svc_name)`, partitioned by EndpointSlice name.
    pub service_slice_endpoints: DashMap<(String, String), HashMap<String, SliceEndpoints>>,
    /// The UID, if known, of every Service that exists, by `(svc_namespace, svc_name)`.
    /// The endpoints of any other Service stay unpublished: a slice without an
    /// owner outlives its Service, and says nothing about it.
    pub live_services: DashMap<(String, String), Option<String>>,
    /// Ports currently published in `endpoints` per `(svc_namespace, svc_name)` for O(1) presence checks and eviction.
    pub service_published_ports: DashMap<(String, String), BTreeSet<u16>>,
    /// The endpoints in `endpoints` by the name of their EndpointSlice port
    /// (`""` if it has none), per `(svc_namespace, svc_name)`. It is the name of
    /// the Service port they belong to. A name can stand for several port
    /// numbers, one in each slice.
    pub service_named_endpoints: DashMap<(String, String), BTreeMap<String, Vec<BackendEndpoint>>>,
    /// Reverse index mapping `(slice_namespace, slice_name)` -> `(svc_namespace, svc_name)`.
    pub endpointslice_service: DashMap<(String, String), (String, String)>,
    /// Provisioned dataplane Service `(svc_namespace, svc_name)` per Gateway.
    pub gateway_dataplane_service: DashMap<NamespacedName, (String, String)>,
    /// Gateway keys with confirmed provisioned dataplane Deployments, mapped to the Gateway's `metadata.uid`.
    pub provisioned_gateways: DashMap<NamespacedName, String>,
    /// Whether GatewayClass reconciliation holds status writes until ConfigMap/Secret caches sync.
    pub policy_sync_gated: AtomicBool,
    /// Initial ConfigMap cache settled in Stage 0.
    pub cm_synced: AtomicBool,
    /// Initial Secret cache settled in Stage 0 (including `minkgw-tls-policy-lkg`).
    pub secret_synced: AtomicBool,
    /// Whether route status cleanup holds until initial Gateway and ListenerSet passes finish.
    pub parent_sync_gated: AtomicBool,
    /// Initial Gateway and ListenerSet passes settled (Stages 1 and 2).
    pub parents_synced: AtomicBool,
    /// Gateways whose class policy is currently `Unresolved`: StreamConfig holds
    /// real snapshot pushes until resolved and notified via `withheld_notify`.
    pub withheld_gateways: DashMap<NamespacedName, ()>,
    pub withheld_notify: Notify,
    /// Deleted `GatewayClass` LKG keys queued for CAS cleanup from `minkgw-tls-policy-lkg`
    /// once the class and its last referencing `Gateway` are gone.
    pub pending_lkg_cleanups: DashMap<String, PendingLkgCleanup>,
    /// Signaled when any reconciler writes new state (triggers compilation).
    pub change_notify: Notify,
    /// Set by `notify_change`, cleared by the compilation loop right before it
    /// compiles. Lets the loop's periodic safety tick skip a full recompile when
    /// nothing has changed since the last one. Starts `true` so the first tick
    /// always produces a config.
    pub dirty: AtomicBool,
    /// Monotonic counter of store dependency events published via [`ConfigStore::publish`].
    pub event_seq: AtomicU64,
    /// Serializes `event_seq` allocation with `events` broadcast and
    /// subscription creation so delivery order matches sequence order.
    event_publish_lock: std::sync::Mutex<()>,
    /// Striped per-Service locks serializing `reconcile_service_inner` against
    /// `prune`'s absence check + `forget_if_absent`. Lock order: acquire
    /// `service_locks` before `endpoint_lock`; drop both before publishing events.
    service_locks: Box<[std::sync::Mutex<()>; 64]>,
    /// Serializes EndpointSlice mutations (`service_ready_pods`,
    /// `service_slice_endpoints`, `endpointslice_service`) and published
    /// `endpoints` updates across concurrent writers and `service::forget`.
    endpoint_lock: std::sync::Mutex<()>,
    /// Sequenced dependency events: published by a reconciler right after it
    /// has written the store, consumed by the controllers whose objects derive
    /// status from that state (see `triggers`). Publishing after the write is
    /// what makes a dependent reconcile see the new state; there are no timed requeues.
    pub events: broadcast::Sender<(u64, Event)>,
    /// Gateways currently blocked on a retryable static-address conflict
    /// (ClusterIP already allocated by another Service or colliding foreign Service),
    /// mapped to `(observed_generation, consecutive_attempts)`. Used for
    /// exponential backoff and to wake Gateways on Service deletions.
    pub static_address_conflicts: DashMap<NamespacedName, (i64, u32)>,
    /// Per-Gateway Service replacement state persisted across reconciles:
    /// remembers terminating deletion snapshots (`NodePort` + prior Service)
    /// across multi-reconcile waits and suppresses watch-triggered delete-restore
    /// loops after failed replacements during backoff.
    pub service_replacements:
        DashMap<NamespacedName, crate::reconcilers::provisioner::ServiceReplacementState>,
    /// Per-object RV tracking for [`crate::registry::spec_changes`], keyed by
    /// `(resource_plural, namespace, name)` (#65).
    pub status_watch_gate: DashMap<StatusGateKey, StatusGateEntry>,
}

/// How many events a slow subscriber may fall behind before it is told it
/// lagged (and re-reconciles everything it owns).
pub const EVENT_CAPACITY: usize = 8192;

/// A store write another controller may need to react to. Every variant names
/// the object that changed; the receiver maps it to the objects whose status
/// depends on it. Publishers emit only when the stored state actually changed,
/// which is what keeps two controllers from re-triggering each other for ever.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A GatewayClass we manage appeared, changed or went away.
    GatewayClass(String),
    /// Initial ConfigMap & Secret caches settled so GatewayClasses can evaluate parametersRef.
    PolicyInputsSynced,
    /// Initial Gateway & ListenerSet passes settled so routes can clean up stale parents.
    ParentsSynced,
    /// A Gateway's store state (listeners, TLS) changed or the Gateway was removed.
    Gateway(NamespacedName),
    /// A ListenerSet's state changed or it was removed; `parent` is its Gateway.
    ListenerSet {
        key: NamespacedName,
        parent: NamespacedName,
    },
    /// A route's state changed or it was removed. `parents` are the Gateway and
    /// ListenerSet keys it names; `backends` the Services its rules reference.
    Route {
        kind: RouteKind,
        key: NamespacedName,
        parents: Vec<(ParentKind, NamespacedName)>,
        backends: Vec<NamespacedName>,
    },
    /// A ReferenceGrant in `namespace` changed or was removed.
    ReferenceGrant { namespace: String },
    /// A Service's ports changed or the Service was removed.
    Service(NamespacedName),
    /// A Namespace's labels changed or the Namespace was removed.
    Namespace(String),
    /// A policy's state changed or it was removed; siblings on the same target
    /// re-evaluate their conflict status. `kind` is the policy kind name.
    Policy {
        kind: &'static str,
        key: NamespacedName,
        target: PolicyTargetKey,
    },
    /// Whether `gateway` runs its current config slice may have changed: a
    /// data plane acked or disconnected, or the slice was recompiled.
    Programmed(NamespacedName),
    /// One or more `ExternalAuth` backend services attached to a Gateway or
    /// ListenerSet were added, modified, or removed.
    AuthBackends(Vec<NamespacedName>),
    /// A `ConfigMap` in the store was added, modified, or removed.
    ConfigMap(NamespacedName),
    /// A `Secret` in the store was added, modified, or removed.
    Secret(NamespacedName),
}

/// How long a Gateway stays Programmed after its slice was recompiled while
/// its data planes still run the previous slice. Long enough for a stream
/// round trip under load, short enough that a data plane that never applies
/// the new slice is reported.
pub const PROGRAMMED_GRACE: Duration = Duration::from_secs(10);

/// Route kinds the store tracks, for [`Event::Route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Http,
    Grpc,
    Tls,
    Tcp,
    Udp,
}

impl RouteKind {
    /// The kind an `allowedRoutes.kinds` entry names, if it is a known one.
    fn from_spec(entry: &crate::gateway_types::RouteGroupKind) -> Option<Self> {
        let group = entry.group.as_deref();
        if group.is_some_and(|g| g != "gateway.networking.k8s.io") {
            return None;
        }
        [Self::Http, Self::Grpc, Self::Tls, Self::Tcp, Self::Udp]
            .into_iter()
            .find(|kind| kind.kind() == entry.kind)
    }

    /// The kind as ReferenceGrants and `allowedRoutes.kinds` name it.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Http => "HTTPRoute",
            Self::Grpc => "GRPCRoute",
            Self::Tls => "TLSRoute",
            Self::Tcp => "TCPRoute",
            Self::Udp => "UDPRoute",
        }
    }

    /// Whether listeners of `protocol` can take routes of this kind.
    fn uses_protocol(self, protocol: &str) -> bool {
        match self {
            Self::Http | Self::Grpc => matches!(protocol, "HTTP" | "HTTPS"),
            Self::Tls => protocol == "TLS",
            Self::Tcp => protocol == "TCP",
            Self::Udp => protocol == "UDP",
        }
    }
}

/// What one data plane node reported it is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedState {
    /// Gateway this data plane serves.
    pub gateway: NamespacedName,
    /// Fingerprint of the Gateway's config slice it applied.
    pub fingerprint: u64,
    /// Digest of the enforce ruleset installed on this pod.
    pub enforce_digest: String,
    /// Digest of the audit ruleset installed on this pod.
    pub audit_digest: String,
}

/// Deleted `GatewayClass` LKG key cleanup queued after the class and its last
/// referencing `Gateway` are gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLkgCleanup {
    pub lkg_namespace: String,
    /// Raw bytes of `data[<class>]` observed when cleanup was queued (used to
    /// verify the key was not concurrently rewritten with a new policy).
    pub expected_bytes: Option<Vec<u8>>,
    /// `Secret.metadata.resourceVersion` observed when queued (optional).
    pub observed_secret_rv: Option<String>,
}

impl Default for ConfigStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
std::thread_local! {
    /// Optional one-shot hook run inside `recompute_service_endpoints_locked`
    /// after snapshotting `service_slice_endpoints` and before writing
    /// `self.endpoints`, used by concurrency tests to verify serialization.
    static AFTER_ENDPOINT_SNAPSHOT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

impl ConfigStore {
    pub fn new() -> Self {
        Self::with_clock(std::sync::Arc::new(crate::clock::TokioClock::new()))
    }

    pub fn with_clock(clock: std::sync::Arc<dyn MonotonicClock>) -> Self {
        Self {
            gateway_classes: DashMap::new(),
            gateways: DashMap::new(),
            listener_sets: DashMap::new(),
            http_routes: DashMap::new(),
            grpc_routes: DashMap::new(),
            tls_routes: DashMap::new(),
            tcp_routes: DashMap::new(),
            udp_routes: DashMap::new(),
            reference_grants: DashMap::new(),
            endpoints: DashMap::new(),
            backend_tls_policies: DashMap::new(),
            secrets: DashMap::new(),
            secret_invalid_utf8_keys: DashMap::new(),
            config_maps: DashMap::new(),
            config_map_rvs: DashMap::new(),
            service_port_map: DashMap::new(),
            service_app_protocols: DashMap::new(),
            service_port_names: DashMap::new(),
            namespace_labels: DashMap::new(),
            compiled_version: AtomicU64::new(0),
            compiled_fingerprint: AtomicU64::new(0),
            compile_requested: AtomicU64::new(0),
            compile_completed_tx: watch::channel(0).0,
            compiled_gateway_fingerprints: DashMap::new(),
            compiled_gateway_policy_digests: DashMap::new(),
            superseded_slices: DashMap::new(),
            clock,
            data_plane_applied: DashMap::new(),
            data_plane_lock: std::sync::Mutex::new(()),
            service_ready_pods: DashMap::new(),
            service_slice_endpoints: DashMap::new(),
            live_services: DashMap::new(),
            service_published_ports: DashMap::new(),
            service_named_endpoints: DashMap::new(),
            endpointslice_service: DashMap::new(),
            gateway_dataplane_service: DashMap::new(),
            provisioned_gateways: DashMap::new(),
            policy_sync_gated: AtomicBool::new(false),
            cm_synced: AtomicBool::new(false),
            secret_synced: AtomicBool::new(false),
            parent_sync_gated: AtomicBool::new(false),
            parents_synced: AtomicBool::new(false),
            withheld_gateways: DashMap::new(),
            withheld_notify: Notify::new(),
            pending_lkg_cleanups: DashMap::new(),
            change_notify: Notify::new(),
            dirty: AtomicBool::new(true),
            event_seq: AtomicU64::new(0),
            event_publish_lock: std::sync::Mutex::new(()),
            service_locks: Self::new_service_locks(),
            endpoint_lock: std::sync::Mutex::new(()),
            events: broadcast::channel(EVENT_CAPACITY).0,
            static_address_conflicts: DashMap::new(),
            service_replacements: DashMap::new(),
            status_watch_gate: DashMap::new(),
        }
    }

    pub fn clock(&self) -> std::sync::Arc<dyn MonotonicClock> {
        std::sync::Arc::clone(&self.clock)
    }

    fn new_service_locks() -> Box<[std::sync::Mutex<()>; 64]> {
        let mut locks = Vec::with_capacity(64);
        for _ in 0..64 {
            locks.push(std::sync::Mutex::new(()));
        }
        // Always has length 64.
        let boxed = locks.into_boxed_slice();
        match boxed.try_into() {
            Ok(arr) => arr,
            Err(_) => unreachable!("service_locks length is always 64"),
        }
    }

    /// Acquire the striped per-Service mutex for `(namespace, name)`.
    /// Lock order: always acquire before `endpoint_lock`, and always drop
    /// before emitting notifications or events.
    pub(crate) fn lock_service(
        &self,
        namespace: &str,
        name: &str,
    ) -> std::sync::MutexGuard<'_, ()> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        namespace.hash(&mut h);
        name.hash(&mut h);
        let idx = (h.finish() as usize) % self.service_locks.len();
        self.service_locks[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Signal the compilation task that something changed.
    pub fn notify_change(&self) {
        self.dirty.store(true, Ordering::Release);
        self.change_notify.notify_one();
    }

    /// Request a fresh compilation pass after prior store writes and return the
    /// barrier sequence number acknowledged once that compile finishes.
    pub fn request_compile(&self) -> u64 {
        let seq = self.compile_requested.fetch_add(1, Ordering::AcqRel) + 1;
        self.notify_change();
        seq
    }

    /// Publish completion of any compile request up through `seq`.
    pub fn mark_compile_completed(&self, seq: u64) {
        self.compile_completed_tx.send_if_modified(|cur| {
            if seq > *cur {
                *cur = seq;
                true
            } else {
                false
            }
        });
    }

    /// Subscribe to compilation pass completion sequence numbers.
    pub fn subscribe_compile_completed(&self) -> watch::Receiver<u64> {
        self.compile_completed_tx.subscribe()
    }

    /// Clear the dirty flag, returning whether it was set. Called by the
    /// compilation loop immediately before compiling, so any write that lands
    /// during compilation re-marks the store dirty.
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Current monotonic event sequence number (number of events published so far).
    pub fn event_seq(&self) -> u64 {
        self.event_seq.load(Ordering::Acquire)
    }

    /// Subscribe to sequenced dependency events (`(seq, Event)`), returning the
    /// latest published sequence number observed atomically at subscription time.
    pub fn subscribe_sequenced_events(&self) -> (u64, broadcast::Receiver<(u64, Event)>) {
        let _guard = self
            .event_publish_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_seq = self.event_seq.load(Ordering::Acquire);
        let rx = self.events.subscribe();
        (current_seq, rx)
    }

    /// Publish an [`Event`] to every dependent controller. A send with no
    /// subscriber (unit tests, startup) is not an error.
    pub fn publish(&self, event: Event) {
        let _guard = self
            .event_publish_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let seq = self.event_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.events.send((seq, event));
    }

    /// `gateway`'s Programmed state may have moved: a data plane acked or
    /// left, or the compiled slice changed.
    pub fn notify_programmed(&self, gateway: &NamespacedName) {
        self.publish(Event::Programmed(gateway.clone()));
    }

    /// Return a clone of the cached labels for `namespace`, or `None` if the
    /// Namespace reconciler has not cached it yet (or it was deleted).
    pub fn cached_namespace_labels(
        &self,
        namespace: &str,
    ) -> Option<std::collections::BTreeMap<String, String>> {
        self.namespace_labels
            .get(namespace)
            .map(|v| v.value().clone())
    }

    /// Insert a value and automatically notify the compilation loop.
    /// Use this instead of directly accessing DashMap fields + manual notify_change()
    /// to prevent silent config propagation delays from missed notifications.
    /// Insert `value` and wake the compiler only if it differs from what the
    /// map held. Returns whether it did: callers publish their dependency
    /// event on `true`, so an unchanged reconcile never fans out.
    pub fn insert_and_notify<K: std::hash::Hash + Eq, V: PartialEq>(
        &self,
        map: &DashMap<K, V>,
        key: K,
        value: V,
    ) -> bool {
        let changed = map.get(&key).is_none_or(|existing| *existing != value);
        if changed {
            map.insert(key, value);
            self.notify_change();
        }
        changed
    }

    /// Remove a value and automatically notify the compilation loop.
    pub fn remove_and_notify<K: std::hash::Hash + Eq, V>(
        &self,
        map: &DashMap<K, V>,
        key: &K,
    ) -> Option<(K, V)> {
        let removed = map.remove(key);
        if removed.is_some() {
            self.notify_change();
        }
        removed
    }

    /// Remove `key` from `config_maps`, waking the compiler and publishing
    /// [`Event::ConfigMap`] if an entry was removed.
    pub fn evict_config_map(&self, key: &NamespacedName) -> bool {
        self.config_map_rvs.remove(key);
        if self.remove_and_notify(&self.config_maps, key).is_some() {
            self.publish(Event::ConfigMap(key.clone()));
            true
        } else {
            false
        }
    }

    /// Remove `key` from `secrets` (and any invalid UTF-8 tracking), waking the
    /// compiler and publishing [`Event::Secret`] if an entry was removed.
    pub fn evict_secret(&self, key: &NamespacedName) -> bool {
        let data_removed = self.remove_and_notify(&self.secrets, key).is_some();
        let invalid_removed = self.secret_invalid_utf8_keys.remove(key).is_some();
        if invalid_removed && !data_removed {
            self.notify_change();
        }
        if data_removed || invalid_removed {
            self.publish(Event::Secret(key.clone()));
            true
        } else {
            false
        }
    }

    /// Remove a ListenerSet and its TLS policy metrics, waking the compiler and
    /// publishing [`Event::ListenerSet`] (plus [`Event::AuthBackends`] for the
    /// auth backends an accepted entry referenced) if an entry was removed.
    pub fn evict_listener_set(&self, key: &NamespacedName) -> bool {
        crate::tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(
            "ListenerSet",
            &key.namespace,
            &key.name,
        );
        let Some((_, gone)) = self.remove_and_notify(&self.listener_sets, key) else {
            return false;
        };
        if gone.accepted {
            let old_auth = auth_backend_names(&gone.listeners);
            if !old_auth.is_empty() {
                self.publish(Event::AuthBackends(old_auth));
            }
        }
        self.publish(Event::ListenerSet {
            key: key.clone(),
            parent: gone.parent_gateway,
        });
        true
    }

    /// Remove a ReferenceGrant, waking the compiler and publishing
    /// [`Event::ReferenceGrant`] for its namespace if an entry was removed.
    pub fn evict_reference_grant(&self, key: &NamespacedName) -> bool {
        if self
            .remove_and_notify(&self.reference_grants, key)
            .is_none()
        {
            return false;
        }
        self.publish(Event::ReferenceGrant {
            namespace: key.namespace.clone(),
        });
        true
    }

    #[cfg(test)]
    pub(crate) fn set_gateway_tls(&self, key: &NamespacedName, tls: GatewayTlsState) {
        self.gateways.get_mut(key).unwrap().tls = tls;
    }

    #[cfg(test)]
    pub(crate) fn gateway_tls_state(&self, key: &NamespacedName) -> GatewayTlsState {
        self.gateways.get(key).unwrap().tls.clone()
    }

    /// Evict a Gateway and all derived state/metrics from the store.
    /// Returns true if an entry in `self.gateways` was removed.
    pub fn evict_gateway(&self, key: &NamespacedName) -> bool {
        self.evict_gateway_inner(key, true)
    }

    #[cfg(all(test, not(coverage)))]
    pub(crate) fn evict_gateway_omit_event(&self, key: &NamespacedName) -> bool {
        self.evict_gateway_inner(key, false)
    }

    fn evict_gateway_inner(&self, key: &NamespacedName, publish_gateway_event: bool) -> bool {
        self.static_address_conflicts.remove(key);
        self.service_replacements.remove(key);
        self.gateway_dataplane_service.remove(key);
        self.provisioned_gateways.remove(key);
        self.refresh_policy_pending_pods();
        crate::tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(
            "Gateway",
            &key.namespace,
            &key.name,
        );
        crate::tls_policy::TLS_POLICY_METRICS.remove_pending_pods(&key.namespace, &key.name);
        match self.remove_and_notify(&self.gateways, key) {
            Some((_, gone)) => {
                let old_auth = auth_backend_names(&gone.listeners);
                if !old_auth.is_empty() {
                    self.publish(Event::AuthBackends(old_auth));
                }
                if publish_gateway_event {
                    self.publish(Event::Gateway(key.clone()));
                }
                true
            }
            None => false,
        }
    }

    /// Evict all Gateways referencing `class_name` and their attached `ListenerSet`s
    /// when another controller takes ownership of the `GatewayClass`.
    pub fn release_gateways_for_class(&self, class_name: &str) -> Vec<NamespacedName> {
        let gw_keys: Vec<NamespacedName> = self
            .gateways
            .iter()
            .filter(|e| e.value().gateway_class_name == class_name)
            .map(|e| e.key().clone())
            .collect();
        for gw_key in &gw_keys {
            self.evict_gateway(gw_key);
        }
        if !gw_keys.is_empty() {
            let gw_set: HashSet<NamespacedName> = gw_keys.iter().cloned().collect();
            let ls_keys: Vec<NamespacedName> = self
                .listener_sets
                .iter()
                .filter(|e| gw_set.contains(&e.value().parent_gateway))
                .map(|e| e.key().clone())
                .collect();
            for ls_key in ls_keys {
                crate::tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(
                    "ListenerSet",
                    &ls_key.namespace,
                    &ls_key.name,
                );
                if let Some((_, gone)) = self.remove_and_notify(&self.listener_sets, &ls_key) {
                    let old_auth = auth_backend_names(&gone.listeners);
                    if !old_auth.is_empty() {
                        self.publish(Event::AuthBackends(old_auth));
                    }
                }
            }
        }
        gw_keys
    }

    /// Returns true if any cached Gateway references `class_name`.
    pub fn has_gateways_for_class(&self, class_name: &str) -> bool {
        self.gateways
            .iter()
            .any(|e| e.value().gateway_class_name == class_name)
    }

    /// Enable the pre-sync startup gate for `GatewayClass` policy reconciliation.
    pub fn enable_policy_sync_gate(&self) {
        self.policy_sync_gated.store(true, Ordering::Release);
    }

    /// True when initial ConfigMap & Secret caches are settled (or the gate is disabled in tests).
    pub fn policy_inputs_synced(&self) -> bool {
        !self.policy_sync_gated.load(Ordering::Acquire)
            || (self.cm_synced.load(Ordering::Acquire)
                && self.secret_synced.load(Ordering::Acquire))
    }

    /// Mark Stage 0 `ConfigMap` & `Secret` caches synced and wake dependent `GatewayClass`es.
    pub fn mark_policy_inputs_synced(&self) {
        self.cm_synced.store(true, Ordering::Release);
        self.secret_synced.store(true, Ordering::Release);
        if self.policy_sync_gated.load(Ordering::Acquire) {
            self.publish(Event::PolicyInputsSynced);
        }
    }

    /// Enable the cold-cache startup gate for route parent status cleanup.
    pub fn enable_parent_sync_gate(&self) {
        self.parent_sync_gated.store(true, Ordering::Release);
    }

    /// True when initial Gateway and ListenerSet passes have settled (or the
    /// gate is disabled in unit tests).
    pub fn parents_synced(&self) -> bool {
        !self.parent_sync_gated.load(Ordering::Acquire)
            || self.parents_synced.load(Ordering::Acquire)
    }

    /// Mark Stage 1+2 parent caches (`Gateway`, `ListenerSet`) synced and wake
    /// routes so any route reconciled before parents loaded can clean up stale status.
    pub fn mark_parents_synced(&self) {
        self.parents_synced.store(true, Ordering::Release);
        if self.parent_sync_gated.load(Ordering::Acquire) {
            self.publish(Event::ParentsSynced);
        }
    }

    /// True when real `CompiledConfig` pushes for `gateway` must be withheld.
    pub fn is_gateway_withheld(&self, gateway: &NamespacedName) -> bool {
        self.withheld_gateways.contains_key(gateway)
    }

    /// Record all Gateways whose `GatewayClass` is currently `Unresolved` in
    /// `withheld_gateways`. This monotonically adds unresolved Gateways without
    /// releasing previously withheld ones; only [`Self::commit_compiled_withheld`]
    /// releases them after the repaired snapshot is published.
    pub fn mark_unresolved_gateways(&self) {
        for entry in self.gateways.iter() {
            let class_name = entry.value().gateway_class_name.as_str();
            let unresolved = self
                .gateway_classes
                .get(class_name)
                .is_some_and(|gc| gc.policy_state.is_unresolved());
            if unresolved {
                self.withheld_gateways.insert(entry.key().clone(), ());
            }
        }
    }

    /// Synchronize `withheld_gateways` after compiling/publishing a snapshot whose
    /// unresolved Gateway set is `snapshot_withheld`. Re-checks live store state so
    /// any Gateway that became `Unresolved` mid-compile stays withheld, and wakes
    /// `withheld_notify` waiters for any released Gateways.
    pub fn commit_compiled_withheld(&self, snapshot_withheld: &HashSet<NamespacedName>) {
        for key in snapshot_withheld {
            self.withheld_gateways.insert(key.clone(), ());
        }
        let live_unresolved: HashSet<NamespacedName> = self
            .gateways
            .iter()
            .filter(|entry| {
                self.gateway_classes
                    .get(entry.value().gateway_class_name.as_str())
                    .is_some_and(|gc| gc.policy_state.is_unresolved())
            })
            .map(|entry| entry.key().clone())
            .collect();
        let mut released_any = false;
        let existing: Vec<NamespacedName> = self
            .withheld_gateways
            .iter()
            .map(|e| e.key().clone())
            .collect();
        for key in existing {
            if !snapshot_withheld.contains(&key)
                && !live_unresolved.contains(&key)
                && self.withheld_gateways.remove(&key).is_some()
            {
                released_any = true;
            }
        }
        if released_any {
            self.withheld_notify.notify_waiters();
        }
    }

    /// Upper bound on the data plane pods tracked for the Gateways of one
    /// namespace. The pods of one tenant can neither grow the map without bound
    /// nor take the places of another tenant's.
    pub const MAX_DATA_PLANE_NODES: usize = 1000;

    /// Whether `fingerprint` is `gateway`'s current slice, or one it had within
    /// the last [`PROGRAMMED_GRACE`]: a data plane on the previous slice while
    /// a new one streams to it is not a Gateway that stopped working.
    fn slice_is_current_or_in_grace(&self, gateway: &NamespacedName, fingerprint: u64) -> bool {
        if self
            .compiled_gateway_fingerprints
            .get(gateway)
            .is_some_and(|fp| *fp == fingerprint)
        {
            return true;
        }
        let now = self.clock.now();
        self.superseded_slices.get(gateway).is_some_and(|old| {
            old.iter().any(|(fp, superseded_at)| {
                *fp == fingerprint
                    && now.saturating_duration_since(*superseded_at) < PROGRAMMED_GRACE
            })
        })
    }

    /// True when at least one data plane runs its Gateway's current slice (or
    /// the previous one, within the grace window). False before the first
    /// compile. Policies use this aggregate; Gateways use
    /// [`Self::is_programmed_for`].
    pub fn is_programmed(&self) -> bool {
        if self.compiled_fingerprint.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.data_plane_applied.iter().any(|entry| {
            let applied = entry.value();
            self.compiled_gateway_fingerprints
                .contains_key(&applied.gateway)
                && self.slice_is_current_or_in_grace(&applied.gateway, applied.fingerprint)
        })
    }

    /// True when `gateway` is served by a data plane running the current
    /// fingerprint of its config slice, or the previous one within the grace
    /// window.
    pub fn is_programmed_for(&self, gateway: &NamespacedName) -> bool {
        if self.compiled_fingerprint.load(Ordering::Acquire) == 0
            || !self.compiled_gateway_fingerprints.contains_key(gateway)
        {
            return false;
        }
        self.data_plane_applied.iter().any(|entry| {
            entry.value().gateway == *gateway
                && self.slice_is_current_or_in_grace(gateway, entry.value().fingerprint)
        })
    }

    /// Run `change` and publish [`Event::Programmed`] for `gateway` only if its
    /// Programmed answer moved. Every reconciler that listens derives the same
    /// value, so an unchanged answer is not worth a wake.
    fn with_programmed_change<R>(&self, gateway: &NamespacedName, change: impl FnOnce() -> R) -> R {
        let before = self.is_programmed_for(gateway);
        let result = change();
        if self.is_programmed_for(gateway) != before {
            self.notify_programmed(gateway);
        }
        result
    }

    /// Record the fingerprint of `gateway`'s freshly compiled slice. The one it
    /// replaces is kept for [`PROGRAMMED_GRACE`]. Returns whether it changed.
    pub fn set_compiled_slice(&self, gateway: &NamespacedName, fingerprint: u64) -> bool {
        self.with_programmed_change(gateway, || {
            let previous = self
                .compiled_gateway_fingerprints
                .insert(gateway.clone(), fingerprint);
            match previous {
                Some(prev) if prev == fingerprint => false,
                Some(prev) => {
                    let now = self.clock.now();
                    let mut old = self.superseded_slices.entry(gateway.clone()).or_default();
                    old.retain(|(_, at)| now.saturating_duration_since(*at) < PROGRAMMED_GRACE);
                    old.push((prev, now));
                    true
                }
                None => true,
            }
        })
    }

    /// Forget a departed Gateway's slice.
    pub fn remove_compiled_slice(&self, gateway: &NamespacedName) {
        self.with_programmed_change(gateway, || {
            self.compiled_gateway_fingerprints.remove(gateway);
            self.superseded_slices.remove(gateway);
        });
        self.compiled_gateway_policy_digests.remove(gateway);
        self.gateway_dataplane_service.remove(gateway);
        crate::tls_policy::TLS_POLICY_METRICS
            .remove_pending_pods(&gateway.namespace, &gateway.name);
    }

    /// The grace window of a superseded slice ran out: prune it and, if the
    /// Gateway is no longer Programmed, say so. The compile loop schedules this
    /// [`PROGRAMMED_GRACE`] after every slice change, since nothing else would
    /// wake the Gateway's reconciler for a data plane that never caught up.
    pub fn expire_programmed_grace(&self, gateway: &NamespacedName) {
        let now = self.clock.now();
        let had_grace = self
            .superseded_slices
            .get_mut(gateway)
            .map(|mut old| {
                let before = old.len();
                old.retain(|(_, at)| now.saturating_duration_since(*at) < PROGRAMMED_GRACE);
                before > old.len()
            })
            .unwrap_or(false);
        if had_grace && !self.is_programmed_for(gateway) {
            self.notify_programmed(gateway);
        }
    }

    /// Forget a data plane that disconnected: drop its applied fingerprint and
    /// wake the Programmed trigger if its Gateway lost its only current data
    /// plane. Without this, pod churn (one dataplane Deployment per Gateway,
    /// hundreds of Gateways per conformance run) fills the node cap with dead
    /// entries and new pods' ACKs are rejected, leaving Gateways
    /// `Programmed=False/Pending`.
    pub fn forget_data_plane(&self, node_id: &str) {
        let Some(gateway) = self
            .data_plane_applied
            .get(node_id)
            .map(|s| s.gateway.clone())
        else {
            return;
        };
        self.with_programmed_change(&gateway, || {
            let _admission = self.data_plane_lock();
            self.data_plane_applied.remove(node_id);
        });
        self.refresh_policy_pending_pods();
    }

    /// Whether `node_id`, which serves a Gateway in `namespace`, may be (or
    /// already is) tracked under the node cap of that namespace.
    pub fn accepts_data_plane(&self, node_id: &str, namespace: &str) -> bool {
        self.data_plane_applied.contains_key(node_id)
            || self.data_planes_in(namespace) < Self::MAX_DATA_PLANE_NODES
    }

    fn data_plane_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.data_plane_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// How many data plane pods are tracked for the Gateways of `namespace`.
    pub(crate) fn data_planes_in(&self, namespace: &str) -> usize {
        self.data_plane_applied
            .iter()
            .filter(|applied| applied.gateway.namespace == namespace)
            .count()
    }

    /// Record that `node_id` (serving `gateway`) has applied `fingerprint`.
    /// Wakes the Programmed trigger for every Gateway whose answer moved (the
    /// one the node serves, and the one it left if it moved). Returns false if
    /// the node was rejected by the cap.
    pub fn record_applied(&self, node_id: &str, gateway: NamespacedName, fingerprint: u64) -> bool {
        self.record_applied_with_digests(
            node_id,
            gateway,
            fingerprint,
            String::new(),
            String::new(),
        )
    }

    /// Record applied fingerprint together with installed `(enforce_digest, audit_digest)`.
    pub fn record_applied_with_digests(
        &self,
        node_id: &str,
        gateway: NamespacedName,
        fingerprint: u64,
        enforce_digest: String,
        audit_digest: String,
    ) -> bool {
        if fingerprint == 0 {
            return false;
        }
        let state = AppliedState {
            gateway,
            fingerprint,
            enforce_digest,
            audit_digest,
        };
        let left = self
            .data_plane_applied
            .get(node_id)
            .map(|p| p.gateway.clone())
            .filter(|g| *g != state.gateway);
        let joined = state.gateway.clone();
        let left_before = left.as_ref().map(|g| self.is_programmed_for(g));
        let joined_before = self.is_programmed_for(&joined);
        {
            let _admission = self.data_plane_lock();
            if !self.accepts_data_plane(node_id, &joined.namespace) {
                return false;
            }
            self.data_plane_applied.insert(node_id.to_string(), state);
        }
        if let (Some(left), Some(before)) = (left, left_before)
            && self.is_programmed_for(&left) != before
        {
            self.notify_programmed(&left);
        }
        if self.is_programmed_for(&joined) != joined_before {
            self.notify_programmed(&joined);
        }
        self.refresh_policy_pending_pods();
        true
    }

    /// Recompute `minkgw_controller_dataplane_policy_pending_pods` for every tracked Gateway.
    pub fn refresh_policy_pending_pods(&self) {
        let active_gws: Vec<NamespacedName> = self
            .gateway_dataplane_service
            .iter()
            .map(|e| e.key().clone())
            .collect();
        for gw_key in &active_gws {
            let Some(svc_entry) = self.gateway_dataplane_service.get(gw_key) else {
                continue;
            };
            let svc_key = svc_entry.value().clone();
            drop(svc_entry);

            let (exp_enforce, exp_audit) = self
                .compiled_gateway_policy_digests
                .get(gw_key)
                .map(|d| d.value().clone())
                .unwrap_or_else(|| (DIGEST_DEFAULT.to_string(), DIGEST_NONE.to_string()));

            let mut ready_pods: HashSet<String> = HashSet::new();
            if let Some(slices) = self.service_ready_pods.get(&svc_key) {
                for pod_list in slices.value().values() {
                    for pod in pod_list {
                        ready_pods.insert(pod.clone());
                    }
                }
            }

            let mut pending: u64 = 0;
            for pod in &ready_pods {
                let node = data_plane_node(&svc_key.0, pod);
                let matched = self.data_plane_applied.get(&node).is_some_and(|applied| {
                    applied.gateway == *gw_key
                        && applied.enforce_digest == exp_enforce
                        && applied.audit_digest == exp_audit
                });
                if !matched {
                    pending = pending.saturating_add(1);
                }
            }

            crate::tls_policy::TLS_POLICY_METRICS.set_pending_pods(
                &gw_key.namespace,
                &gw_key.name,
                pending,
            );
        }
    }

    fn has_published_endpoints_locked(
        &self,
        svc_key: &(String, String),
        _guard: &std::sync::MutexGuard<'_, ()>,
    ) -> bool {
        self.service_published_ports
            .get(svc_key)
            .is_some_and(|ports| !ports.is_empty())
    }

    fn has_service_ports(&self, svc_key: &(String, String)) -> bool {
        self.service_port_map
            .iter()
            .any(|e| e.key().namespace == svc_key.0 && e.key().name == svc_key.1)
    }

    /// Whether the Service exists, for the `ResolvedRefs` of a route: it has
    /// ports, or published endpoints, which only a live Service has.
    pub fn service_exists(&self, namespace: &str, name: &str) -> bool {
        let svc_key = (namespace.to_string(), name.to_string());
        let named = |key: &ServiceKey| key.namespace == namespace && key.name == name;
        self.has_service_ports(&svc_key) || self.endpoints.iter().any(|e| named(e.key()))
    }

    /// Whether the endpoints of a slice belong to the Service whose entry in
    /// [`Self::live_services`] is `live`.
    fn slice_matches_service(slice_owner_uid: Option<&str>, live: Option<&Option<String>>) -> bool {
        match (live, slice_owner_uid) {
            (None, _) => false,
            (Some(Some(svc_uid)), Some(slice_uid)) => slice_uid == svc_uid,
            _ => true,
        }
    }

    fn set_published_port_locked(
        &self,
        svc_key: &(String, String),
        port: u16,
        present: bool,
        _guard: &std::sync::MutexGuard<'_, ()>,
    ) {
        if present {
            self.service_published_ports
                .entry(svc_key.clone())
                .or_default()
                .insert(port);
        } else if let Some(mut ports) = self.service_published_ports.get_mut(svc_key) {
            ports.remove(&port);
            if ports.is_empty() {
                drop(ports);
                self.service_published_ports
                    .remove_if(svc_key, |_, s| s.is_empty());
            }
        }
    }

    fn gateways_for_dataplane_service(&self, svc_key: &(String, String)) -> Vec<NamespacedName> {
        self.gateway_dataplane_service
            .iter()
            .filter(|e| *e.value() == *svc_key)
            .map(|e| e.key().clone())
            .collect()
    }

    pub(crate) fn notify_dataplane_gateways(&self, svc_key: &(String, String)) {
        for gw in self.gateways_for_dataplane_service(svc_key) {
            self.publish(Event::Programmed(gw));
        }
    }

    fn emit_endpoint_transitions(&self, transitions: Vec<((String, String), bool)>) {
        for (svc_key, wake_dataplane_gateways) in transitions {
            // Routes take a Service for existing if it has ports or endpoints
            // (`service_exists`). For one without ports, flipping endpoint
            // presence flips that, so routes must re-run.
            if !self.has_service_ports(&svc_key) {
                self.publish(Event::Service(NamespacedName {
                    namespace: svc_key.0.clone(),
                    name: svc_key.1.clone(),
                }));
            }
            // Wake any Gateway whose dataplane Service lost ready endpoints on
            // eviction/prune or relabel (paths where `gateways_for_endpointslice`
            // has no watch object or no longer sees the old Service label).
            if wake_dataplane_gateways {
                self.notify_dataplane_gateways(&svc_key);
            }
        }
    }

    fn remove_slice_pods_locked(
        &self,
        svc_key: &(String, String),
        slice_name: &str,
        _guard: &std::sync::MutexGuard<'_, ()>,
    ) -> bool {
        let removed = self
            .service_ready_pods
            .get_mut(svc_key)
            .is_some_and(|mut slices| slices.remove(slice_name).is_some());
        if removed {
            self.service_ready_pods
                .remove_if(svc_key, |_, m| m.is_empty());
        }
        removed
    }

    /// Remove a slice's stored endpoint contribution for `svc_key` and return
    /// `(removed, affected_ports)`. Only actual removal (eviction or relabel)
    /// calls this helper, so toggling readiness off/on preserves slice
    /// membership.
    fn remove_slice_endpoints_locked(
        &self,
        svc_key: &(String, String),
        slice_name: &str,
        _guard: &std::sync::MutexGuard<'_, ()>,
    ) -> (bool, BTreeSet<u16>) {
        let removed_entry = self
            .service_slice_endpoints
            .get_mut(svc_key)
            .and_then(|mut slices| slices.remove(slice_name));
        let Some(entry) = removed_entry else {
            return (false, BTreeSet::new());
        };
        self.service_slice_endpoints
            .remove_if(svc_key, |_, m| m.is_empty());
        (true, entry.ports.into_keys().collect())
    }

    /// Recompute aggregated `endpoints` entries for `ports` of `svc_key` from
    /// `service_slice_endpoints` under `endpoint_lock`. Returns `(changed,
    /// readiness_flipped)`.
    ///
    /// - Returns early when `ports` is empty without scanning `endpoints`.
    /// - Never publishes slices of a Service that is not in `live_services`
    ///   (they stay cached until it is seen, or returns).
    /// - Skips slices whose `owner_service_uid` mismatches a known live Service
    ///   UID while keeping ownerless manual slices.
    fn recompute_service_endpoints_locked(
        &self,
        svc_key: &(String, String),
        ports: BTreeSet<u16>,
        guard: &std::sync::MutexGuard<'_, ()>,
    ) -> (bool, bool) {
        if ports.is_empty() {
            return (false, false);
        }
        let live = self.live_services.get(svc_key).map(|e| e.value().clone());
        #[cfg(all(test, not(coverage)))]
        let live = if crate::esr_model::mutations::slices_stand_for_their_service() {
            live.or(Some(None))
        } else {
            live
        };
        let had_endpoints = self.has_published_endpoints_locked(svc_key, guard);
        if live.is_none() && !had_endpoints {
            return (false, false);
        }
        let updates: Vec<(ServiceKey, Vec<BackendEndpoint>)> = {
            let slices = self.service_slice_endpoints.get(svc_key);
            ports
                .into_iter()
                .map(|port| {
                    let mut aggregated = Vec::new();
                    if let Some(ref map) = slices {
                        for slice in map.values() {
                            if !Self::slice_matches_service(
                                slice.owner_service_uid.as_deref(),
                                live.as_ref(),
                            ) {
                                continue;
                            }
                            if let Some(eps) = slice.ports.get(&port) {
                                aggregated.extend(eps.iter().cloned());
                            }
                        }
                    }
                    aggregated.sort_by(|a, b| (&a.address, a.port).cmp(&(&b.address, b.port)));
                    aggregated.dedup_by(|a, b| a.address == b.address && a.port == b.port);
                    (
                        ServiceKey {
                            namespace: svc_key.0.clone(),
                            name: svc_key.1.clone(),
                            port,
                        },
                        aggregated,
                    )
                })
                .collect()
        };

        #[cfg(test)]
        if let Some(hook) = AFTER_ENDPOINT_SNAPSHOT.with(|slot| slot.borrow_mut().take()) {
            hook();
        }

        let mut changed = false;
        for (service_key, aggregated) in updates {
            let port = service_key.port;
            if aggregated.is_empty() {
                if self.endpoints.remove(&service_key).is_some() {
                    self.set_published_port_locked(svc_key, port, false, guard);
                    changed = true;
                }
            } else if self
                .endpoints
                .get(&service_key)
                .is_none_or(|existing| *existing != aggregated)
            {
                self.endpoints.insert(service_key, aggregated);
                self.set_published_port_locked(svc_key, port, true, guard);
                changed = true;
            }
        }
        changed |= self.republish_named_endpoints_locked(svc_key, live.as_ref());
        let has_endpoints = self.has_published_endpoints_locked(svc_key, guard);
        (changed, had_endpoints != has_endpoints)
    }

    /// Rebuild `service_named_endpoints[svc_key]` from the slices that belong to
    /// the Service, under `endpoint_lock`. Returns whether it changed, which it
    /// also does when only the names of the ports do.
    fn republish_named_endpoints_locked(
        &self,
        svc_key: &(String, String),
        live: Option<&Option<String>>,
    ) -> bool {
        let mut named: BTreeMap<String, Vec<BackendEndpoint>> = BTreeMap::new();
        if let Some(slices) = self.service_slice_endpoints.get(svc_key) {
            for slice in slices.values() {
                if !Self::slice_matches_service(slice.owner_service_uid.as_deref(), live) {
                    continue;
                }
                for (name, port) in &slice.port_names {
                    if let Some(endpoints) = slice.ports.get(port) {
                        #[cfg(all(test, not(coverage)))]
                        if crate::esr_model::mutations::one_slice_per_port_name() {
                            named.remove(name);
                        }
                        named
                            .entry(name.clone())
                            .or_default()
                            .extend(endpoints.iter().cloned());
                    }
                }
            }
        }
        for endpoints in named.values_mut() {
            endpoints.sort_by(|a, b| (&a.address, a.port).cmp(&(&b.address, b.port)));
            endpoints.dedup();
        }
        let changed = if named.is_empty() {
            self.service_named_endpoints.remove(svc_key).is_some()
        } else {
            let previous = self
                .service_named_endpoints
                .insert(svc_key.clone(), named.clone());
            previous.as_ref() != Some(&named)
        };
        #[cfg(all(test, not(coverage)))]
        if crate::esr_model::mutations::port_names_change_silently() {
            return false;
        }
        changed
    }

    /// The ready endpoints of a Service port: as for kube-proxy, those of the
    /// EndpointSlice ports that have its name. If there are none, those that
    /// listen on its numeric `targetPort`, for a manual slice that names its
    /// ports differently.
    ///
    /// `None` if there is no such Service or it does not have this port, even if
    /// its pods listen on that number.
    pub fn backend_endpoints(&self, key: &ServiceKey) -> Option<Vec<BackendEndpoint>> {
        let target_port = self.service_port_map.get(key).map(|port| *port)?;
        #[cfg(all(test, not(coverage)))]
        let named_ports_only_by_number =
            crate::esr_model::mutations::named_target_port_is_the_service_port();
        #[cfg(not(all(test, not(coverage))))]
        let named_ports_only_by_number = false;
        if !named_ports_only_by_number {
            let name = self.service_port_names.get(key);
            let name = name.as_deref().map_or("", String::as_str);
            let service = (key.namespace.clone(), key.name.clone());
            if let Some(named) = self.service_named_endpoints.get(&service)
                && let Some(endpoints) = named.get(name)
            {
                return Some(endpoints.clone());
            }
        }
        let target_port = match target_port {
            NAMED_TARGET_PORT if named_ports_only_by_number => key.port,
            port => port,
        };
        let endpoint_key = ServiceKey {
            port: target_port,
            ..key.clone()
        };
        let endpoints = self.endpoints.get(&endpoint_key);
        Some(endpoints.map_or_else(Vec::new, |endpoints| endpoints.clone()))
    }

    /// Evict ready pod tracking and endpoint contributions for an EndpointSlice
    /// if `is_absent` holds under `endpoint_lock` (preventing a prune TOCTOU
    /// race against a concurrent `update_endpointslice`).
    pub(crate) fn evict_endpointslice_if_absent<F: FnOnce() -> bool>(
        &self,
        namespace: &str,
        slice_name: &str,
        is_absent: F,
    ) -> bool {
        let slice_key = (namespace.to_string(), slice_name.to_string());
        let (pods_removed, slice_removed, endpoints_changed, transitions) = {
            let guard = self.endpoint_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !is_absent() {
                return false;
            }
            let Some((_, svc_key)) = self.endpointslice_service.remove(&slice_key) else {
                return false;
            };
            let pods_removed = self.remove_slice_pods_locked(&svc_key, slice_name, &guard);
            let (slice_removed, old_ports) =
                self.remove_slice_endpoints_locked(&svc_key, slice_name, &guard);
            let (endpoints_changed, flipped) =
                self.recompute_service_endpoints_locked(&svc_key, old_ports, &guard);
            let transitions = flipped.then_some((svc_key, true)).into_iter().collect();
            (pods_removed, slice_removed, endpoints_changed, transitions)
        };
        if pods_removed {
            self.refresh_policy_pending_pods();
        }
        if endpoints_changed {
            self.notify_change();
        }
        self.emit_endpoint_transitions(transitions);
        pods_removed || slice_removed || endpoints_changed
    }

    /// Evict ready pod tracking and endpoint contributions for a deleted,
    /// unlabelled, or pruned EndpointSlice using `endpointslice_service`.
    pub fn evict_endpointslice(&self, namespace: &str, slice_name: &str) -> bool {
        self.evict_endpointslice_if_absent(namespace, slice_name, || true)
    }

    /// Update ready pod membership and endpoint contributions for an EndpointSlice,
    /// evicting any previous Service entry if relabeled, skipping redundant
    /// recomputation when a slice's normalized contribution (including owner UID)
    /// is unchanged, and notifying the compiler/dependents only on actual changes.
    pub fn update_endpointslice(
        &self,
        namespace: &str,
        slice_name: &str,
        service_name: &str,
        mut ready_pods: Vec<String>,
        slice: SliceEndpoints,
    ) -> bool {
        let SliceEndpoints {
            owner_service_uid,
            ports: mut port_endpoints,
            port_names,
        } = slice;
        ready_pods.sort();
        ready_pods.dedup();
        for eps in port_endpoints.values_mut() {
            eps.sort_by(|a, b| (&a.address, a.port).cmp(&(&b.address, b.port)));
            eps.dedup_by(|a, b| a.address == b.address && a.port == b.port);
        }
        port_endpoints.retain(|_, eps| !eps.is_empty());
        let has_pods = !ready_pods.is_empty();
        let owner_service_uid = owner_service_uid.filter(|u| !u.is_empty());
        let slice_key = (namespace.to_string(), slice_name.to_string());
        let svc_key = (namespace.to_string(), service_name.to_string());

        let (pods_changed, endpoints_changed, transitions) = {
            let guard = self.endpoint_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut pods_changed = false;
            let mut endpoints_changed = false;
            let mut transitions = Vec::new();

            let prev_svc_key = self
                .endpointslice_service
                .get(&slice_key)
                .filter(|prev| **prev != svc_key)
                .map(|prev| prev.value().clone());
            if let Some(prev_svc_key) = prev_svc_key {
                pods_changed |= self.remove_slice_pods_locked(&prev_svc_key, slice_name, &guard);
                let (_, prev_ports) =
                    self.remove_slice_endpoints_locked(&prev_svc_key, slice_name, &guard);
                let (changed, flipped) =
                    self.recompute_service_endpoints_locked(&prev_svc_key, prev_ports, &guard);
                endpoints_changed |= changed;
                if flipped {
                    transitions.push((prev_svc_key, true));
                }
            }

            if !has_pods {
                pods_changed |= self.remove_slice_pods_locked(&svc_key, slice_name, &guard);
            } else {
                let mut entry = self.service_ready_pods.entry(svc_key.clone()).or_default();
                if entry.get(slice_name) != Some(&ready_pods) {
                    entry.insert(slice_name.to_string(), ready_pods);
                    pods_changed = true;
                }
            }

            let new_slice = SliceEndpoints {
                owner_service_uid,
                ports: port_endpoints,
                port_names,
            };
            let unchanged = self
                .service_slice_endpoints
                .get(&svc_key)
                .is_some_and(|slices| slices.get(slice_name) == Some(&new_slice));
            if !unchanged {
                let mut affected_ports: BTreeSet<u16> = new_slice.ports.keys().copied().collect();
                let old = {
                    let mut entry = self
                        .service_slice_endpoints
                        .entry(svc_key.clone())
                        .or_default();
                    entry.insert(slice_name.to_string(), new_slice)
                };
                if let Some(old_entry) = old {
                    affected_ports.extend(old_entry.ports.into_keys());
                }
                let (changed, flipped) =
                    self.recompute_service_endpoints_locked(&svc_key, affected_ports, &guard);
                endpoints_changed |= changed;
                if flipped {
                    transitions.push((svc_key.clone(), false));
                }
            }

            self.endpointslice_service.insert(slice_key, svc_key);
            (pods_changed, endpoints_changed, transitions)
        };

        if pods_changed {
            self.refresh_policy_pending_pods();
        }
        if endpoints_changed {
            self.notify_change();
        }
        self.emit_endpoint_transitions(transitions);
        pods_changed || endpoints_changed
    }

    /// Update published endpoints for a nameless EndpointSlice (rare fallback)
    /// while keeping `service_published_ports` in sync under `endpoint_lock`.
    pub fn set_anonymous_service_endpoints(
        &self,
        namespace: &str,
        service_name: &str,
        port_endpoints: SlicePortEndpoints,
    ) -> bool {
        let svc_key = (namespace.to_string(), service_name.to_string());
        let guard = self.endpoint_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for (port_number, endpoints) in port_endpoints {
            let service_key = ServiceKey {
                namespace: namespace.to_string(),
                name: service_name.to_string(),
                port: port_number,
            };
            if endpoints.is_empty() {
                if self.endpoints.remove(&service_key).is_some() {
                    self.set_published_port_locked(&svc_key, port_number, false, &guard);
                    changed = true;
                }
            } else if self
                .endpoints
                .get(&service_key)
                .is_none_or(|existing| *existing != endpoints)
            {
                self.endpoints.insert(service_key, endpoints);
                self.set_published_port_locked(&svc_key, port_number, true, &guard);
                changed = true;
            }
        }
        changed
    }

    /// True when `namespace/name` has at least one published ready endpoint
    /// belonging to the requested Service incarnation. When `service_uid` is
    /// non-empty, returns `false` until `live_services` has recorded it under the
    /// same `endpoint_lock`.
    pub fn has_ready_endpoints_for_service(
        &self,
        namespace: &str,
        name: &str,
        service_uid: Option<&str>,
    ) -> bool {
        let svc_key = (namespace.to_string(), name.to_string());
        let guard = self.endpoint_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(expected_uid) = service_uid.filter(|u| !u.is_empty()) {
            let matches_live = matches!(
                self.live_services.get(&svc_key).as_deref(),
                Some(Some(live)) if live == expected_uid
            );
            if !matches_live {
                return false;
            }
        }
        self.has_published_endpoints_locked(&svc_key, &guard)
    }

    /// Remove published `store.endpoints` entries for a deleted Service in
    /// O(ports) and take it out of `live_services`. Returns
    /// `(endpoints_removed, was_live)`.
    pub(crate) fn forget_live_service(&self, namespace: &str, name: &str) -> (bool, bool) {
        let svc_key = (namespace.to_string(), name.to_string());
        let _guard = self.endpoint_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.service_named_endpoints.remove(&svc_key);
        let mut removed = false;
        if let Some((_, ports)) = self.service_published_ports.remove(&svc_key) {
            for port in ports {
                let service_key = ServiceKey {
                    namespace: namespace.to_string(),
                    name: name.to_string(),
                    port,
                };
                removed |= self.endpoints.remove(&service_key).is_some();
            }
        }
        (removed, self.live_services.remove(&svc_key).is_some())
    }

    /// Remove published `store.endpoints` entries for a deleted Service in O(ports)
    /// while preserving live slice data (`service_slice_endpoints`,
    /// `service_ready_pods`, `endpointslice_service`) so a selectorless Service
    /// recreated with the same surviving manual `EndpointSlice` can rebuild its
    /// endpoints without an intervening slice event.
    pub fn clear_published_service_endpoints(&self, namespace: &str, name: &str) -> bool {
        self.forget_live_service(namespace, name).0
    }

    /// Record a live Service's UID and rebuild
    /// published `store.endpoints` entries from compatible slices in
    /// `service_slice_endpoints` (clearing any stale ports from a prior UID).
    /// Returns `(changed, wake_dataplane_gateways)` without emitting events so
    /// callers holding a per-Service lock can notify after releasing it.
    pub(crate) fn republish_service_endpoints_inner(
        &self,
        namespace: &str,
        name: &str,
        service_uid: Option<&str>,
    ) -> (bool, bool) {
        let svc_key = (namespace.to_string(), name.to_string());
        let uid = service_uid.filter(|u| !u.is_empty()).map(str::to_string);
        let guard = self.endpoint_lock.lock().unwrap_or_else(|e| e.into_inner());
        let previous = self.live_services.insert(svc_key.clone(), uid.clone());
        let state_changed = previous != Some(uid);
        let mut ports: BTreeSet<u16> = self
            .service_published_ports
            .get(&svc_key)
            .map(|p| p.value().clone())
            .unwrap_or_default();
        if let Some(slices) = self.service_slice_endpoints.get(&svc_key) {
            ports.extend(
                slices
                    .values()
                    .flat_map(|slice| slice.ports.keys().copied()),
            );
        }
        if ports.is_empty() {
            return (false, false);
        }
        let (changed, flipped) = self.recompute_service_endpoints_locked(&svc_key, ports, &guard);
        let has_endpoints = self.has_published_endpoints_locked(&svc_key, &guard);
        (changed, flipped || (state_changed && has_endpoints))
    }

    /// Record a live Service's UID, rebuild
    /// published `store.endpoints` entries from compatible slices, and wake
    /// dataplane Gateways if readiness flipped or the UID changed while
    /// endpoints are already published.
    pub fn republish_service_endpoints(
        &self,
        namespace: &str,
        name: &str,
        service_uid: Option<&str>,
    ) -> bool {
        let (changed, wake_dataplane) =
            self.republish_service_endpoints_inner(namespace, name, service_uid);
        if wake_dataplane {
            self.notify_dataplane_gateways(&(namespace.to_string(), name.to_string()));
        }
        changed
    }

    pub(crate) fn status_gate_key<K: kube::Resource<DynamicType = ()>>(obj: &K) -> StatusGateKey {
        (
            K::plural(&()).into_owned(),
            obj.meta().namespace.clone().unwrap_or_default(),
            obj.meta().name.clone().unwrap_or_default(),
        )
    }

    /// Record an `Apply`/`InitApply` watch event for a `spec_controller` kind and
    /// return `true` when it must trigger a reconcile.
    ///
    /// Drops only an uncontested echo of one of our own expected status RVs
    /// (same `spec_change_key` and `resourceVersion` in `expected_rvs`),
    /// preventing both the flip-back race after a stale-cache skip (#65) and
    /// spurious wakeups from superseded back-to-back self-writes.
    pub fn observe_spec_watch_apply<K: kube::Resource<DynamicType = ()>>(&self, obj: &K) -> bool {
        let key = Self::status_gate_key(obj);
        let spec_key = crate::registry::spec_change_key(obj);
        let rv = obj
            .meta()
            .resource_version
            .clone()
            .filter(|s| !s.is_empty());
        let mut entry = self.status_watch_gate.entry(key).or_default();
        let spec_changed = entry.seen_spec != Some(spec_key);
        entry.seen_spec = Some(spec_key);
        entry.latest_rv = rv.clone();
        #[cfg(all(test, not(coverage)))]
        if crate::esr_model::mutations::blind_spec_changes() {
            return spec_changed;
        }
        let is_expected_echo = if !spec_changed
            && let Some(rv) = rv.as_deref()
            && let Some(pos) = entry.expected_rvs.iter().position(|e| e == rv)
        {
            if pos + 1 < entry.expected_rvs.len() {
                // Superseded self-write: newer self-writes are still in flight.
                entry.expected_rvs.drain(..=pos);
            } else if pos > 0 {
                // Caught up to the newest self-write (earlier echoes coalesced);
                // keep only this settled RV.
                entry.expected_rvs.drain(..pos);
            }
            true
        } else {
            false
        };
        !is_expected_echo
    }

    /// Forget `status_watch_gate` tracking for a deleted object so a recreate
    /// starts fresh (#65).
    pub fn observe_spec_watch_delete<K: kube::Resource<DynamicType = ()>>(&self, obj: &K) {
        let key = Self::status_gate_key(obj);
        self.status_watch_gate.remove(&key);
    }

    /// Drop `status_watch_gate` entries for kind `K` that were absent from a
    /// completed watch relist (`Event::Init` .. `Event::InitDone`), bounding
    /// entries for both managed and foreign objects removed during disconnect.
    pub fn prune_spec_watch_gate<K: kube::Resource<DynamicType = ()>>(
        &self,
        live_keys: &std::collections::HashSet<StatusGateKey>,
    ) {
        let plural = K::plural(&());
        let plural_ref = plural.as_ref();
        self.status_watch_gate
            .retain(|k, _| k.0 != plural_ref || live_keys.contains(k));
    }

    /// Record the server-returned `resourceVersion` of a status patch we just
    /// wrote (or verified live on a 409 re-read) so its watch echo can be
    /// suppressed unless superseded by a stale-cache skip (#65).
    pub fn note_status_written<K: kube::Resource<DynamicType = ()>>(&self, updated: &K) {
        const MAX_EXPECTED_STATUS_RVS: usize = 16;
        let rv = updated
            .meta()
            .resource_version
            .clone()
            .filter(|s| !s.is_empty());
        if let Some(rv) = rv {
            let key = Self::status_gate_key(updated);
            let mut entry = self.status_watch_gate.entry(key).or_default();
            // Drop any expected RVs already delivered on the watch stream.
            if let Some(latest) = entry.latest_rv.as_deref()
                && let Some(pos) = entry.expected_rvs.iter().position(|e| e == latest)
            {
                entry.expected_rvs.drain(..=pos);
            }
            if entry.expected_rvs.last() != Some(&rv) {
                entry.expected_rvs.retain(|existing| existing != &rv);
                if entry.expected_rvs.len() >= MAX_EXPECTED_STATUS_RVS {
                    entry.expected_rvs.remove(0);
                }
                entry.expected_rvs.push(rv);
            }
        }
    }

    /// Record that a reconcile skipped patching status because cached `obj`
    /// already matched desired status. Returns `true` if the watch stream has
    /// already moved `latest_rv` past `obj.resourceVersion` (meaning the skip
    /// used a stale snapshot after a watch event may already have been
    /// suppressed, so the caller must requeue immediately) (#65).
    pub fn note_status_unchanged<K: kube::Resource<DynamicType = ()>>(&self, obj: &K) -> bool {
        let key = Self::status_gate_key(obj);
        let rv = obj
            .meta()
            .resource_version
            .clone()
            .filter(|s| !s.is_empty());
        let mut entry = self.status_watch_gate.entry(key).or_default();
        entry.expected_rvs.clear();
        if let Some(rv) = rv.clone() {
            entry.expected_rvs.push(rv);
        }
        entry.latest_rv.is_some() && entry.latest_rv != rv
    }

    /// Returns true if the given secret (namespace, name) is referenced by any
    /// Gateway (certificateRefs or backend client certificate) in the store.
    /// Used by the secret reconciler to avoid storing unreferenced secrets.
    pub fn is_secret_referenced(&self, namespace: &str, name: &str) -> bool {
        for entry in self.gateways.iter() {
            if entry
                .value()
                .tls
                .backend_client_cert_ref
                .as_ref()
                .is_some_and(|r| r.namespace == namespace && r.name == name)
            {
                return true;
            }
            for listener in &entry.value().listeners {
                for (cert_ns, cert_name) in &listener.tls_cert_refs {
                    if cert_ns == namespace && cert_name == name {
                        return true;
                    }
                }
            }
        }

        false
    }
}

#[cfg(all(test, not(coverage)))]
fn model_map<K: Eq + std::hash::Hash, V>() -> DashMap<K, V> {
    DashMap::with_capacity_and_shard_amount(0, 2)
}

#[cfg(all(test, not(coverage)))]
fn clone_model_map<K: Eq + std::hash::Hash + Clone, V: Clone>(
    src: &DashMap<K, V>,
) -> DashMap<K, V> {
    if src.is_empty() {
        return model_map();
    }
    let out = DashMap::with_capacity_and_shard_amount(src.len(), 2);
    for entry in src.iter() {
        out.insert(entry.key().clone(), entry.value().clone());
    }
    out
}

#[cfg(all(test, not(coverage)))]
fn dump_ord_map<K, V>(out: &mut String, label: &str, m: &DashMap<K, V>)
where
    K: Eq + std::hash::Hash + Ord + fmt::Debug + Clone,
    V: fmt::Debug + Clone,
{
    if m.is_empty() {
        return;
    }
    let mut entries: Vec<(K, V)> = m
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    out.push_str(&format!("{label}: {entries:?}\n"));
}

#[cfg(all(test, not(coverage)))]
struct HashWriter<'a, H>(&'a mut H);

#[cfg(all(test, not(coverage)))]
impl<H: std::hash::Hasher> std::fmt::Write for HashWriter<'_, H> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.write(s.as_bytes());
        Ok(())
    }
}

#[cfg(all(test, not(coverage)))]
fn hash_ord_map<K, V>(label: &str, m: &DashMap<K, V>, h: &mut impl std::hash::Hasher)
where
    K: Eq + std::hash::Hash + Ord + fmt::Debug + Clone + std::hash::Hash,
    V: fmt::Debug,
{
    use std::fmt::Write as _;
    use std::hash::Hash;

    if m.is_empty() {
        return;
    }
    let mut keys: Vec<K> = m.iter().map(|e| e.key().clone()).collect();
    keys.sort();
    label.hash(h);
    keys.len().hash(h);
    for k in &keys {
        k.hash(h);
        if let Some(v) = m.get(k) {
            let _ = write!(HashWriter(h), "{:?}", v.value());
            0xffu8.hash(h);
        }
    }
}

#[cfg(all(test, not(coverage)))]
fn dump_service_key_map<V>(out: &mut String, label: &str, m: &DashMap<ServiceKey, V>)
where
    V: fmt::Debug + Clone,
{
    if m.is_empty() {
        return;
    }
    let mut entries: Vec<(ServiceKey, V)> = m
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    entries.sort_by(|a, b| {
        (&a.0.namespace, &a.0.name, a.0.port).cmp(&(&b.0.namespace, &b.0.name, b.0.port))
    });
    out.push_str(&format!("{label}: {entries:?}\n"));
}

#[cfg(all(test, not(coverage)))]
fn hash_service_key_map<V>(label: &str, m: &DashMap<ServiceKey, V>, h: &mut impl std::hash::Hasher)
where
    V: fmt::Debug,
{
    use std::fmt::Write as _;
    use std::hash::Hash;

    if m.is_empty() {
        return;
    }
    let mut keys: Vec<ServiceKey> = m.iter().map(|e| e.key().clone()).collect();
    keys.sort_by(|a, b| (&a.namespace, &a.name, a.port).cmp(&(&b.namespace, &b.name, b.port)));
    label.hash(h);
    keys.len().hash(h);
    for k in &keys {
        k.hash(h);
        if let Some(v) = m.get(k) {
            let _ = write!(HashWriter(h), "{:?}", v.value());
            0xffu8.hash(h);
        }
    }
}

#[cfg(all(test, not(coverage)))]
fn format_redacted_gc(gc: &GatewayClassState) -> String {
    let policy_str = match &gc.policy_state {
        GatewayClassPolicyState::Default => "Default".to_string(),
        GatewayClassPolicyState::Active {
            policy,
            cm_namespace,
            cm_name,
            cm_rv: _,
        } => format!(
            "Active {{ policy: {policy:?}, cm_namespace: {cm_namespace:?}, cm_name: {cm_name:?}, cm_rv: \"<rv>\" }}"
        ),
        GatewayClassPolicyState::Retained {
            policy,
            cm_rv,
            enforce_digest,
            audit_digest,
            reason,
            message,
        } => {
            let rv = cm_rv.as_ref().map(|_| "<rv>");
            let lkg_prefix = format!(
                "retaining LKG policy from {} (",
                crate::tls_policy::LKG_SECRET_NAME
            );
            let norm_msg = message.replace(&lkg_prefix, "retaining prior policy (");
            format!(
                "Retained {{ policy: {policy:?}, cm_rv: {rv:?}, enforce_digest: {enforce_digest:?}, audit_digest: {audit_digest:?}, reason: {reason:?}, message: {norm_msg:?} }}"
            )
        }
        GatewayClassPolicyState::Unresolved {
            reason,
            message,
            pre_sync,
        } => format!(
            "Unresolved {{ reason: {reason:?}, message: {message:?}, pre_sync: {pre_sync:?} }}"
        ),
    };
    let generation = if gc.deleted {
        "<deleted>".to_string()
    } else {
        gc.generation.to_string()
    };
    format!(
        "GatewayClassState {{ accepted: {}, generation: {generation}, deleted: {}, policy_state: {policy_str} }}",
        gc.accepted, gc.deleted
    )
}

#[cfg(all(test, not(coverage)))]
impl ConfigStore {
    pub(crate) fn new_for_model() -> Self {
        Self {
            gateway_classes: model_map(),
            gateways: model_map(),
            listener_sets: model_map(),
            http_routes: model_map(),
            grpc_routes: model_map(),
            tls_routes: model_map(),
            tcp_routes: model_map(),
            udp_routes: model_map(),
            reference_grants: model_map(),
            endpoints: model_map(),
            backend_tls_policies: model_map(),
            secrets: model_map(),
            secret_invalid_utf8_keys: model_map(),
            config_maps: model_map(),
            config_map_rvs: model_map(),
            service_port_map: model_map(),
            service_app_protocols: model_map(),
            service_port_names: model_map(),
            namespace_labels: model_map(),
            compiled_version: AtomicU64::new(0),
            compiled_fingerprint: AtomicU64::new(0),
            compile_requested: AtomicU64::new(0),
            compile_completed_tx: watch::channel(0).0,
            compiled_gateway_fingerprints: model_map(),
            compiled_gateway_policy_digests: model_map(),
            superseded_slices: model_map(),
            clock: std::sync::Arc::new(crate::clock::TestClock::new()),
            data_plane_applied: model_map(),
            data_plane_lock: std::sync::Mutex::new(()),
            service_ready_pods: model_map(),
            service_slice_endpoints: model_map(),
            live_services: model_map(),
            service_published_ports: model_map(),
            service_named_endpoints: model_map(),
            endpointslice_service: model_map(),
            gateway_dataplane_service: model_map(),
            provisioned_gateways: model_map(),
            policy_sync_gated: AtomicBool::new(false),
            cm_synced: AtomicBool::new(false),
            secret_synced: AtomicBool::new(false),
            parent_sync_gated: AtomicBool::new(false),
            parents_synced: AtomicBool::new(false),
            withheld_gateways: model_map(),
            withheld_notify: Notify::new(),
            pending_lkg_cleanups: model_map(),
            change_notify: Notify::new(),
            dirty: AtomicBool::new(true),
            event_seq: AtomicU64::new(0),
            event_publish_lock: std::sync::Mutex::new(()),
            service_locks: Self::new_service_locks(),
            endpoint_lock: std::sync::Mutex::new(()),
            events: broadcast::channel(64).0,
            static_address_conflicts: model_map(),
            service_replacements: model_map(),
            status_watch_gate: model_map(),
        }
    }

    pub(crate) fn fork_for_model(&self) -> Self {
        let Self {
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
            secret_invalid_utf8_keys,
            config_maps,
            config_map_rvs,
            service_port_map,
            service_app_protocols,
            service_port_names,
            namespace_labels,
            compiled_version,
            compiled_fingerprint,
            compile_requested,
            compile_completed_tx: _,
            compiled_gateway_fingerprints,
            compiled_gateway_policy_digests,
            superseded_slices,
            clock,
            data_plane_applied,
            data_plane_lock: _,
            service_ready_pods,
            service_slice_endpoints,
            live_services,
            service_published_ports,
            service_named_endpoints,
            endpointslice_service,
            gateway_dataplane_service,
            provisioned_gateways,
            policy_sync_gated,
            cm_synced,
            secret_synced,
            parent_sync_gated,
            parents_synced,
            withheld_gateways,
            withheld_notify: _,
            pending_lkg_cleanups,
            change_notify: _,
            dirty,
            event_seq: _,
            event_publish_lock: _,
            service_locks: _,
            endpoint_lock: _,
            events: _,
            static_address_conflicts,
            service_replacements,
            status_watch_gate,
        } = self;

        Self {
            gateway_classes: clone_model_map(gateway_classes),
            gateways: clone_model_map(gateways),
            listener_sets: clone_model_map(listener_sets),
            http_routes: clone_model_map(http_routes),
            grpc_routes: clone_model_map(grpc_routes),
            tls_routes: clone_model_map(tls_routes),
            tcp_routes: clone_model_map(tcp_routes),
            udp_routes: clone_model_map(udp_routes),
            reference_grants: clone_model_map(reference_grants),
            endpoints: clone_model_map(endpoints),
            backend_tls_policies: clone_model_map(backend_tls_policies),
            secrets: clone_model_map(secrets),
            secret_invalid_utf8_keys: clone_model_map(secret_invalid_utf8_keys),
            config_maps: clone_model_map(config_maps),
            config_map_rvs: clone_model_map(config_map_rvs),
            service_port_map: clone_model_map(service_port_map),
            service_app_protocols: clone_model_map(service_app_protocols),
            service_port_names: clone_model_map(service_port_names),
            namespace_labels: clone_model_map(namespace_labels),
            compiled_version: AtomicU64::new(compiled_version.load(Ordering::Relaxed)),
            compiled_fingerprint: AtomicU64::new(compiled_fingerprint.load(Ordering::Relaxed)),
            compile_requested: AtomicU64::new(compile_requested.load(Ordering::Relaxed)),
            compile_completed_tx: watch::channel(0).0,
            compiled_gateway_fingerprints: clone_model_map(compiled_gateway_fingerprints),
            compiled_gateway_policy_digests: clone_model_map(compiled_gateway_policy_digests),
            superseded_slices: clone_model_map(superseded_slices),
            clock: std::sync::Arc::new(crate::clock::TestClock::at(clock.now())),
            data_plane_applied: clone_model_map(data_plane_applied),
            data_plane_lock: std::sync::Mutex::new(()),
            service_ready_pods: clone_model_map(service_ready_pods),
            service_slice_endpoints: clone_model_map(service_slice_endpoints),
            live_services: clone_model_map(live_services),
            service_published_ports: clone_model_map(service_published_ports),
            service_named_endpoints: clone_model_map(service_named_endpoints),
            endpointslice_service: clone_model_map(endpointslice_service),
            gateway_dataplane_service: clone_model_map(gateway_dataplane_service),
            provisioned_gateways: clone_model_map(provisioned_gateways),
            policy_sync_gated: AtomicBool::new(policy_sync_gated.load(Ordering::Relaxed)),
            cm_synced: AtomicBool::new(cm_synced.load(Ordering::Relaxed)),
            secret_synced: AtomicBool::new(secret_synced.load(Ordering::Relaxed)),
            parent_sync_gated: AtomicBool::new(parent_sync_gated.load(Ordering::Relaxed)),
            parents_synced: AtomicBool::new(parents_synced.load(Ordering::Relaxed)),
            withheld_gateways: clone_model_map(withheld_gateways),
            withheld_notify: Notify::new(),
            pending_lkg_cleanups: clone_model_map(pending_lkg_cleanups),
            change_notify: Notify::new(),
            dirty: AtomicBool::new(dirty.load(Ordering::Relaxed)),
            event_seq: AtomicU64::new(0),
            event_publish_lock: std::sync::Mutex::new(()),
            service_locks: Self::new_service_locks(),
            endpoint_lock: std::sync::Mutex::new(()),
            events: broadcast::channel(64).0,
            static_address_conflicts: clone_model_map(static_address_conflicts),
            service_replacements: clone_model_map(service_replacements),
            status_watch_gate: clone_model_map(status_watch_gate),
        }
    }

    /// Merge `status_watch_gate.expected_rvs` updates recorded on a replayed
    /// scratch store (`after` vs `before`) into `self` without clobbering
    /// `self`'s live `latest_rv`. Returns `true` when `after` performed a
    /// `note_status_unchanged` reset whose cached RV is behind `self`'s live
    /// `latest_rv`.
    pub(crate) fn merge_status_watch_gate_from_replay(
        &self,
        key: &StatusGateKey,
        before: &ConfigStore,
        after: &ConfigStore,
        cached_rv: Option<&str>,
    ) -> bool {
        const MAX_EXPECTED_STATUS_RVS: usize = 16;

        let before_expected = before
            .status_watch_gate
            .get(key)
            .map(|e| e.expected_rvs.clone())
            .unwrap_or_default();
        let Some(after_entry) = after.status_watch_gate.get(key) else {
            return false;
        };
        let after_expected = after_entry.expected_rvs.clone();
        drop(after_entry);

        if after_expected == before_expected {
            return false;
        }

        let is_unchanged =
            after_expected.len() <= 1 && after_expected.first().map(String::as_str) == cached_rv;

        let mut entry = self.status_watch_gate.entry(key.clone()).or_default();
        if !is_unchanged {
            if let Some(rv) = after_expected.last().cloned() {
                if let Some(latest) = entry.latest_rv.as_deref()
                    && let Some(pos) = entry.expected_rvs.iter().position(|e| e == latest)
                {
                    entry.expected_rvs.drain(..=pos);
                }
                if entry.expected_rvs.last() != Some(&rv) {
                    entry.expected_rvs.retain(|existing| existing != &rv);
                    if entry.expected_rvs.len() >= MAX_EXPECTED_STATUS_RVS {
                        entry.expected_rvs.remove(0);
                    }
                    entry.expected_rvs.push(rv);
                }
            }
            false
        } else {
            entry.expected_rvs = after_expected;
            entry.latest_rv.is_some() && entry.latest_rv.as_deref() != cached_rv
        }
    }

    pub(crate) fn canonical_dump_for_model(&self) -> String {
        use std::collections::BTreeMap;

        let Self {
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
            secret_invalid_utf8_keys,
            config_maps,
            config_map_rvs,
            service_port_map,
            service_app_protocols,
            service_port_names,
            namespace_labels,
            compiled_version,
            compiled_fingerprint,
            compile_requested,
            compile_completed_tx,
            compiled_gateway_fingerprints,
            compiled_gateway_policy_digests,
            superseded_slices,
            clock: _,
            data_plane_applied,
            data_plane_lock,
            service_ready_pods,
            service_slice_endpoints,
            live_services,
            service_published_ports,
            service_named_endpoints,
            endpointslice_service,
            gateway_dataplane_service,
            provisioned_gateways,
            policy_sync_gated,
            cm_synced,
            secret_synced,
            parent_sync_gated,
            parents_synced,
            withheld_gateways,
            withheld_notify,
            pending_lkg_cleanups,
            change_notify,
            dirty,
            event_seq,
            event_publish_lock,
            service_locks,
            endpoint_lock,
            events,
            static_address_conflicts,
            service_replacements,
            status_watch_gate,
        } = self;

        let _ = (
            compiled_version,
            compiled_fingerprint,
            compile_requested,
            compile_completed_tx,
            policy_sync_gated,
            cm_synced,
            secret_synced,
            parent_sync_gated,
            parents_synced,
            withheld_notify,
            change_notify,
            dirty,
            event_seq,
            event_publish_lock,
            service_locks,
            endpoint_lock,
            data_plane_lock,
            events,
            status_watch_gate,
        );

        let mut out = String::new();
        if !gateway_classes.is_empty() {
            let mut entries: Vec<(String, String)> = gateway_classes
                .iter()
                .map(|e| (e.key().clone(), format_redacted_gc(e.value())))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("gateway_classes: {entries:?}\n"));
        }
        dump_ord_map(&mut out, "gateways", gateways);
        dump_ord_map(&mut out, "listener_sets", listener_sets);
        dump_ord_map(&mut out, "http_routes", http_routes);
        dump_ord_map(&mut out, "grpc_routes", grpc_routes);
        dump_ord_map(&mut out, "tls_routes", tls_routes);
        dump_ord_map(&mut out, "tcp_routes", tcp_routes);
        dump_ord_map(&mut out, "udp_routes", udp_routes);
        dump_ord_map(&mut out, "reference_grants", reference_grants);
        dump_service_key_map(&mut out, "endpoints", endpoints);
        dump_ord_map(&mut out, "backend_tls_policies", backend_tls_policies);

        for (label, map) in [("secrets", secrets), ("config_maps", config_maps)] {
            if !map.is_empty() {
                let mut entries: Vec<(NamespacedName, BTreeMap<String, String>)> = map
                    .iter()
                    .map(|e| {
                        let data: BTreeMap<String, String> = e
                            .value()
                            .data
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        (e.key().clone(), data)
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                out.push_str(&format!("{label}: {entries:?}\n"));
            }
        }
        if !secret_invalid_utf8_keys.is_empty() {
            let mut entries: Vec<(NamespacedName, Vec<String>)> = secret_invalid_utf8_keys
                .iter()
                .map(|e| {
                    let mut keys: Vec<String> = e.value().iter().cloned().collect();
                    keys.sort();
                    (e.key().clone(), keys)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("secret_invalid_utf8_keys: {entries:?}\n"));
        }
        if !config_map_rvs.is_empty() {
            let mut entries: Vec<(NamespacedName, &str)> = config_map_rvs
                .iter()
                .map(|e| (e.key().clone(), "<rv>"))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("config_map_rvs: {entries:?}\n"));
        }

        dump_service_key_map(&mut out, "service_port_map", service_port_map);
        dump_service_key_map(&mut out, "service_app_protocols", service_app_protocols);
        dump_service_key_map(&mut out, "service_port_names", service_port_names);
        dump_ord_map(&mut out, "namespace_labels", namespace_labels);
        dump_ord_map(
            &mut out,
            "compiled_gateway_fingerprints",
            compiled_gateway_fingerprints,
        );
        dump_ord_map(
            &mut out,
            "compiled_gateway_policy_digests",
            compiled_gateway_policy_digests,
        );
        if !superseded_slices.is_empty() {
            let mut entries: Vec<(NamespacedName, Vec<u64>)> = superseded_slices
                .iter()
                .map(|e| {
                    let fps: Vec<u64> = e.value().iter().map(|(fp, _)| *fp).collect();
                    (e.key().clone(), fps)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("superseded_slices: {entries:?}\n"));
        }
        dump_ord_map(&mut out, "data_plane_applied", data_plane_applied);
        if !service_ready_pods.is_empty() {
            let mut entries: Vec<_> = service_ready_pods
                .iter()
                .map(|e| {
                    let sorted_eps: BTreeMap<String, Vec<String>> = e
                        .value()
                        .iter()
                        .map(|(ep, pods)| {
                            let mut pods = pods.clone();
                            pods.sort();
                            (ep.clone(), pods)
                        })
                        .collect();
                    (e.key().clone(), sorted_eps)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("service_ready_pods: {entries:?}\n"));
        }
        if !service_slice_endpoints.is_empty() {
            let mut entries: Vec<_> = service_slice_endpoints
                .iter()
                .map(|e| {
                    let live = live_services.get(e.key()).map(|s| s.value().clone());
                    let sorted_slices: BTreeMap<String, _> = e
                        .value()
                        .iter()
                        .map(|(slice, entry)| {
                            let uid_relation = match (&entry.owner_service_uid, live.as_ref()) {
                                (None, _) => "ownerless",
                                (Some(slice_uid), Some(Some(svc_uid))) if slice_uid == svc_uid => {
                                    "matches-live"
                                }
                                (Some(_), Some(Some(_))) => "mismatches-live",
                                (Some(_), _) => "owned",
                            };
                            (
                                slice.clone(),
                                (uid_relation, entry.ports.clone(), entry.port_names.clone()),
                            )
                        })
                        .collect();
                    (e.key().clone(), sorted_slices)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("service_slice_endpoints: {entries:?}\n"));
        }
        if !live_services.is_empty() {
            let mut entries: Vec<((String, String), &str)> = live_services
                .iter()
                .map(|e| {
                    let summary = match e.value() {
                        Some(_) => "uid",
                        None => "no uid",
                    };
                    (e.key().clone(), summary)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("live_services: {entries:?}\n"));
        }
        dump_ord_map(&mut out, "service_published_ports", service_published_ports);
        dump_ord_map(&mut out, "service_named_endpoints", service_named_endpoints);
        dump_ord_map(&mut out, "endpointslice_service", endpointslice_service);
        dump_ord_map(
            &mut out,
            "gateway_dataplane_service",
            gateway_dataplane_service,
        );
        dump_ord_map(&mut out, "provisioned_gateways", provisioned_gateways);
        dump_ord_map(&mut out, "withheld_gateways", withheld_gateways);
        if !pending_lkg_cleanups.is_empty() {
            let mut entries: Vec<(String, String, Option<Vec<u8>>, bool)> = pending_lkg_cleanups
                .iter()
                .map(|e| {
                    let v = e.value();
                    (
                        e.key().clone(),
                        v.lkg_namespace.clone(),
                        v.expected_bytes.clone(),
                        v.observed_secret_rv.is_some(),
                    )
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("pending_lkg_cleanups: {entries:?}\n"));
        }
        dump_ord_map(
            &mut out,
            "static_address_conflicts",
            static_address_conflicts,
        );
        if !service_replacements.is_empty() {
            let mut entries: Vec<(NamespacedName, String)> = service_replacements
                .iter()
                .map(|e| (e.key().clone(), e.value().canonical_summary()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str(&format!("service_replacements: {entries:?}\n"));
        }
        out
    }

    pub(crate) fn hash_for_model(
        &self,
        rv_ranks: &HashMap<(String, String, String), Vec<u64>>,
        h: &mut impl std::hash::Hasher,
    ) {
        use std::collections::BTreeMap;
        use std::hash::Hash;

        let Self {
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
            secret_invalid_utf8_keys,
            config_maps,
            config_map_rvs,
            service_port_map,
            service_app_protocols,
            service_port_names,
            namespace_labels,
            compiled_version,
            compiled_fingerprint,
            compile_requested,
            compile_completed_tx,
            compiled_gateway_fingerprints,
            compiled_gateway_policy_digests,
            superseded_slices,
            clock: _,
            data_plane_applied,
            data_plane_lock,
            service_ready_pods,
            service_slice_endpoints,
            live_services,
            service_published_ports,
            service_named_endpoints,
            endpointslice_service,
            gateway_dataplane_service,
            provisioned_gateways,
            policy_sync_gated,
            cm_synced,
            secret_synced,
            parent_sync_gated,
            parents_synced,
            withheld_gateways,
            withheld_notify,
            pending_lkg_cleanups,
            change_notify,
            dirty,
            event_seq,
            event_publish_lock,
            service_locks,
            endpoint_lock,
            events,
            static_address_conflicts,
            service_replacements,
            status_watch_gate,
        } = self;

        let _ = (
            compiled_version,
            compiled_fingerprint,
            compile_requested,
            compile_completed_tx,
            withheld_notify,
            change_notify,
            dirty,
            event_seq,
            event_publish_lock,
            service_locks,
            endpoint_lock,
            data_plane_lock,
            events,
        );

        policy_sync_gated.load(Ordering::Relaxed).hash(h);
        cm_synced.load(Ordering::Relaxed).hash(h);
        secret_synced.load(Ordering::Relaxed).hash(h);
        parent_sync_gated.load(Ordering::Relaxed).hash(h);
        parents_synced.load(Ordering::Relaxed).hash(h);

        if !gateway_classes.is_empty() {
            "gateway_classes".hash(h);
            let mut entries: Vec<(String, GatewayClassState)> = gateway_classes
                .iter()
                .map(|e| (e.key().clone(), e.value().clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.len().hash(h);
            for (k, gc) in entries {
                k.hash(h);
                gc.accepted.hash(h);
                gc.generation.hash(h);
                gc.deleted.hash(h);
                match &gc.policy_state {
                    GatewayClassPolicyState::Default => 0u8.hash(h),
                    GatewayClassPolicyState::Active {
                        policy,
                        cm_namespace,
                        cm_name,
                        cm_rv,
                    } => {
                        use std::fmt::Write as _;
                        1u8.hash(h);
                        let _ = write!(HashWriter(h), "{policy:?}");
                        0xffu8.hash(h);
                        cm_namespace.hash(h);
                        cm_name.hash(h);
                        let obj_key = (
                            "configmaps".to_string(),
                            cm_namespace.clone(),
                            cm_name.clone(),
                        );
                        if let Some(rank) = cm_rv.parse::<u64>().ok().and_then(|n| {
                            rv_ranks
                                .get(&obj_key)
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
                        use std::fmt::Write as _;
                        2u8.hash(h);
                        let _ = write!(HashWriter(h), "{policy:?}");
                        0xffu8.hash(h);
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
            }
        }

        hash_ord_map("gateways", gateways, h);
        hash_ord_map("listener_sets", listener_sets, h);
        hash_ord_map("http_routes", http_routes, h);
        hash_ord_map("grpc_routes", grpc_routes, h);
        hash_ord_map("tls_routes", tls_routes, h);
        hash_ord_map("tcp_routes", tcp_routes, h);
        hash_ord_map("udp_routes", udp_routes, h);
        hash_ord_map("reference_grants", reference_grants, h);
        hash_service_key_map("endpoints", endpoints, h);
        hash_ord_map("backend_tls_policies", backend_tls_policies, h);

        for (label, map) in [("secrets", secrets), ("config_maps", config_maps)] {
            if !map.is_empty() {
                label.hash(h);
                let mut entries: Vec<(NamespacedName, BTreeMap<String, String>)> = map
                    .iter()
                    .map(|e| {
                        let data: BTreeMap<String, String> = e
                            .value()
                            .data
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        (e.key().clone(), data)
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                entries.hash(h);
            }
        }
        if !secret_invalid_utf8_keys.is_empty() {
            "secret_invalid_utf8_keys".hash(h);
            let mut entries: Vec<(NamespacedName, Vec<String>)> = secret_invalid_utf8_keys
                .iter()
                .map(|e| {
                    let mut keys: Vec<String> = e.value().iter().cloned().collect();
                    keys.sort();
                    (e.key().clone(), keys)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.hash(h);
        }
        if !config_map_rvs.is_empty() {
            "config_map_rvs".hash(h);
            let mut entries: Vec<(NamespacedName, String)> = config_map_rvs
                .iter()
                .map(|e| (e.key().clone(), e.value().clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.len().hash(h);
            for (k, rv) in entries {
                k.hash(h);
                let obj_key = (
                    "configmaps".to_string(),
                    k.namespace.clone(),
                    k.name.clone(),
                );
                if let Some(rank) = rv.parse::<u64>().ok().and_then(|n| {
                    rv_ranks
                        .get(&obj_key)
                        .and_then(|ranks| ranks.iter().position(|&x| x == n))
                        .map(|i| i + 1)
                }) {
                    (0u8, rank).hash(h);
                } else {
                    (1u8, rv).hash(h);
                }
            }
        }

        hash_service_key_map("service_port_map", service_port_map, h);
        hash_service_key_map("service_app_protocols", service_app_protocols, h);
        hash_service_key_map("service_port_names", service_port_names, h);
        hash_ord_map("namespace_labels", namespace_labels, h);
        hash_ord_map(
            "compiled_gateway_fingerprints",
            compiled_gateway_fingerprints,
            h,
        );
        hash_ord_map(
            "compiled_gateway_policy_digests",
            compiled_gateway_policy_digests,
            h,
        );
        if !superseded_slices.is_empty() {
            "superseded_slices".hash(h);
            let mut entries: Vec<(NamespacedName, Vec<u64>)> = superseded_slices
                .iter()
                .map(|e| {
                    let fps: Vec<u64> = e.value().iter().map(|(fp, _)| *fp).collect();
                    (e.key().clone(), fps)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.hash(h);
        }
        hash_ord_map("data_plane_applied", data_plane_applied, h);
        if !service_ready_pods.is_empty() {
            "service_ready_pods".hash(h);
            let mut entries: Vec<_> = service_ready_pods
                .iter()
                .map(|e| {
                    let sorted_eps: BTreeMap<String, Vec<String>> = e
                        .value()
                        .iter()
                        .map(|(ep, pods)| {
                            let mut pods = pods.clone();
                            pods.sort();
                            (ep.clone(), pods)
                        })
                        .collect();
                    (e.key().clone(), sorted_eps)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.hash(h);
        }
        if !service_slice_endpoints.is_empty() {
            "service_slice_endpoints".hash(h);
            let mut entries: Vec<_> = service_slice_endpoints
                .iter()
                .map(|e| {
                    let sorted_slices: BTreeMap<String, _> = e
                        .value()
                        .iter()
                        .map(|(slice, entry)| {
                            let ports: BTreeMap<u16, Vec<(String, u32)>> = entry
                                .ports
                                .iter()
                                .map(|(&port, eps)| {
                                    (
                                        port,
                                        eps.iter()
                                            .map(|ep| (ep.address.clone(), ep.port))
                                            .collect(),
                                    )
                                })
                                .collect();
                            (
                                slice.clone(),
                                (
                                    entry.owner_service_uid.clone(),
                                    ports,
                                    entry.port_names.clone(),
                                ),
                            )
                        })
                        .collect();
                    (e.key().clone(), sorted_slices)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.hash(h);
        }
        hash_ord_map("live_services", live_services, h);
        hash_ord_map("service_published_ports", service_published_ports, h);
        hash_ord_map("service_named_endpoints", service_named_endpoints, h);
        hash_ord_map("endpointslice_service", endpointslice_service, h);
        hash_ord_map("gateway_dataplane_service", gateway_dataplane_service, h);
        hash_ord_map("provisioned_gateways", provisioned_gateways, h);
        hash_ord_map("withheld_gateways", withheld_gateways, h);
        if !pending_lkg_cleanups.is_empty() {
            "pending_lkg_cleanups".hash(h);
            let mut entries: Vec<(String, PendingLkgCleanup)> = pending_lkg_cleanups
                .iter()
                .map(|e| (e.key().clone(), e.value().clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.len().hash(h);
            for (k, v) in entries {
                k.hash(h);
                v.lkg_namespace.hash(h);
                v.expected_bytes.hash(h);
                match &v.observed_secret_rv {
                    None => 0u8.hash(h),
                    Some(rv) => {
                        let obj_key = (
                            "secrets".to_string(),
                            v.lkg_namespace.clone(),
                            crate::tls_policy::LKG_SECRET_NAME.to_string(),
                        );
                        if let Some(rank) = rv.parse::<u64>().ok().and_then(|n| {
                            rv_ranks
                                .get(&obj_key)
                                .and_then(|ranks| ranks.iter().position(|&x| x == n))
                                .map(|i| i + 1)
                        }) {
                            (1u8, rank).hash(h);
                        } else {
                            (2u8, rv).hash(h);
                        }
                    }
                }
            }
        }
        hash_ord_map("static_address_conflicts", static_address_conflicts, h);
        if !service_replacements.is_empty() {
            "service_replacements".hash(h);
            let mut entries: Vec<(NamespacedName, String)> = service_replacements
                .iter()
                .map(|e| (e.key().clone(), e.value().canonical_summary()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.hash(h);
        }
        if !status_watch_gate.is_empty() {
            "status_watch_gate".hash(h);
            let mut entries: Vec<(StatusGateKey, StatusGateEntry)> = status_watch_gate
                .iter()
                .map(|e| (e.key().clone(), e.value().clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.len().hash(h);
            let hash_rv = |k: &StatusGateKey, rv: &str, h: &mut _| {
                if let Some(rank) = rv.parse::<u64>().ok().and_then(|n| {
                    rv_ranks
                        .get(k)
                        .and_then(|ranks| ranks.iter().position(|&x| x == n))
                        .map(|i| i + 1)
                }) {
                    (1u8, rank).hash(h);
                } else {
                    (2u8, rv).hash(h);
                }
            };
            for (k, v) in entries {
                k.hash(h);
                v.seen_spec.hash(h);
                match &v.latest_rv {
                    None => 0u8.hash(h),
                    Some(rv) => hash_rv(&k, rv, h),
                }
                v.expected_rvs.len().hash(h);
                for rv in &v.expected_rvs {
                    hash_rv(&k, rv, h);
                }
            }
        }
    }
}

// -- State types --

/// Ready endpoints of one `EndpointSlice`, keyed by port.
pub type SlicePortEndpoints = BTreeMap<u16, Vec<BackendEndpoint>>;

/// Cached endpoints and optional owning `Service` UID for one `EndpointSlice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceEndpoints {
    pub owner_service_uid: Option<String>,
    pub ports: SlicePortEndpoints,
    /// The number of each port, by its name (`""` if it has none).
    pub port_names: BTreeMap<String, u16>,
}

/// The value in [`ConfigStore::service_port_map`] of a Service port whose
/// `targetPort` is a name. Only the EndpointSlices have the number of such a
/// port, and no endpoint has this one.
pub const NAMED_TARGET_PORT: u16 = 0;

/// Key into [`ConfigStore::status_watch_gate`]: `(resource_plural, namespace, name)`.
pub type StatusGateKey = (String, String, String);

/// Per-object watch/status RV tracking for [`crate::registry::spec_changes`] (#65).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusGateEntry {
    pub seen_spec: Option<u64>,
    /// Latest `metadata.resourceVersion` observed on the watch stream.
    pub latest_rv: Option<String>,
    /// In-flight `metadata.resourceVersion` values written to `/status` by our
    /// reconciler (in write order), or the single cached RV deemed up-to-date
    /// when skipping a status patch.
    pub expected_rvs: Vec<String>,
}

/// What every stored route kind exposes for dependency events.
pub trait RouteState {
    fn parent_refs(&self) -> &[ParentRefState];
    fn backend_refs(&self) -> Vec<&BackendRefState>;

    fn parents(&self) -> Vec<(ParentKind, NamespacedName)> {
        self.parent_refs()
            .iter()
            .map(|p| {
                (
                    p.parent_kind,
                    NamespacedName {
                        namespace: p.gateway_namespace.clone(),
                        name: p.gateway_name.clone(),
                    },
                )
            })
            .collect()
    }
    fn backends(&self) -> Vec<NamespacedName> {
        let mut v: Vec<NamespacedName> = self
            .backend_refs()
            .into_iter()
            .filter(|b| !b.name.is_empty())
            .map(|b| NamespacedName {
                namespace: b.namespace.clone(),
                name: b.name.clone(),
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }
}

impl RouteState for HTTPRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.rules
            .iter()
            .flat_map(|r| {
                let direct = r.backend_refs.iter();
                let mirrors = r.filters.iter().filter_map(|f| match f {
                    HTTPFilterState::RequestMirror { backend, .. } => Some(backend),
                    _ => None,
                });
                direct.chain(mirrors)
            })
            .collect()
    }
    fn backends(&self) -> Vec<NamespacedName> {
        let mut out: Vec<NamespacedName> = self
            .backend_refs()
            .into_iter()
            .filter(|b| !b.name.is_empty())
            .map(|b| NamespacedName {
                namespace: b.namespace.clone(),
                name: b.name.clone(),
            })
            .collect();
        for rule in &self.rules {
            for filter in &rule.filters {
                if let HTTPFilterState::ExternalAuth(ea) = filter
                    && let Some(backend) = ea.referenced_backend()
                {
                    out.push(backend);
                }
            }
        }
        out
    }
}

impl HTTPRouteState {
    /// Returns `(service_namespace, service_name, port)` for every valid
    /// `ExternalAuth` backend referenced by any rule in this route.
    pub fn external_auth_service_ports(&self) -> Vec<(&str, &str, u16)> {
        self.rules
            .iter()
            .flat_map(|r| &r.filters)
            .filter_map(|f| match f {
                HTTPFilterState::ExternalAuth(ea) if !ea.fail_closed_invalid && ea.port > 0 => {
                    Some((
                        ea.service_namespace.as_str(),
                        ea.service_name.as_str(),
                        ea.port,
                    ))
                }
                _ => None,
            })
            .collect()
    }
}

impl RouteState for GRPCRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.rules
            .iter()
            .flat_map(|r| r.backend_refs.iter())
            .collect()
    }
}

impl RouteState for TLSRouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.backend_refs.iter().collect()
    }
}

impl RouteState for L4RouteState {
    fn parent_refs(&self) -> &[ParentRefState] {
        &self.parent_refs
    }
    fn backend_refs(&self) -> Vec<&BackendRefState> {
        self.backend_refs.iter().collect()
    }
}

/// Key of the data plane pod `namespace/pod` in [`ConfigStore::data_plane_applied`].
pub fn data_plane_node(namespace: &str, pod: &str) -> String {
    format!("{namespace}/{pod}")
}

#[derive(Debug, Clone, Hash, Eq, PartialEq, PartialOrd, Ord)]
pub struct NamespacedName {
    pub namespace: String,
    pub name: String,
}

impl fmt::Display for NamespacedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum GatewayClassPolicyState {
    #[default]
    Default,
    Active {
        policy: crate::tls_policy::CanonicalTlsPolicy,
        cm_namespace: String,
        cm_name: String,
        cm_rv: String,
    },
    Retained {
        policy: Option<crate::tls_policy::CanonicalTlsPolicy>,
        cm_rv: Option<String>,
        enforce_digest: String,
        audit_digest: String,
        reason: String,
        message: String,
    },
    Unresolved {
        reason: String,
        message: String,
        pre_sync: bool,
    },
}

impl GatewayClassPolicyState {
    pub fn effective_policy(&self) -> Option<&crate::tls_policy::CanonicalTlsPolicy> {
        match self {
            Self::Active { policy, .. } => Some(policy),
            Self::Retained { policy, .. } => policy.as_ref(),
            Self::Default | Self::Unresolved { .. } => None,
        }
    }

    pub fn is_unresolved(&self) -> bool {
        matches!(self, Self::Unresolved { .. })
    }

    pub fn is_retained_or_unresolved(&self) -> bool {
        matches!(self, Self::Retained { .. } | Self::Unresolved { .. })
    }

    pub fn digests(&self) -> (&str, &str) {
        match self {
            Self::Active { policy, .. } => (&policy.enforce_digest, &policy.audit_digest),
            Self::Retained {
                enforce_digest,
                audit_digest,
                ..
            } => (enforce_digest, audit_digest),
            Self::Default | Self::Unresolved { .. } => (DIGEST_DEFAULT, DIGEST_NONE),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GatewayClassState {
    pub accepted: bool,
    pub generation: i64,
    pub deleted: bool,
    pub policy_state: GatewayClassPolicyState,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GatewayState {
    pub name: String,
    pub namespace: String,
    pub gateway_class_name: String,
    pub listeners: Vec<ListenerState>,
    pub generation: i64,
    /// ListenerSet attachment policy. None = ListenerSets not allowed (default per spec).
    pub allowed_listener_namespaces_from: Option<String>,
    /// The Gateway's allowedListeners namespace selector (only used when
    /// `allowed_listener_namespaces_from == Some("Selector")`).
    pub allowed_listener_selector:
        Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector>,
    /// `spec.tls`. Kept with the listeners so that no reader sees them without
    /// the client validation that goes with them.
    pub tls: GatewayTlsState,
}

/// Validated ListenerSet state. Mirrors the subset of ListenerSetSpec + status
/// the compiler + reconcilers need. Acceptance requires the parent Gateway to
/// exist and its `allowedListeners` to permit this ListenerSet's namespace.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenerSetState {
    pub name: String,
    pub namespace: String,
    pub parent_gateway: NamespacedName,
    pub listeners: Vec<ListenerState>,
    /// True when parent Gateway exists and allows this ListenerSet. False
    /// otherwise (routes targeting this set are rejected).
    pub accepted: bool,
    pub generation: i64,
    /// Reason string for Accepted=False conditions, e.g., "NotAllowed",
    /// "ParentNotAccepted", "Invalid".
    pub not_accepted_reason: Option<String>,
    /// Creation timestamp (unix seconds) for listener precedence ordering.
    /// Older ListenerSets win hostname/protocol conflicts.
    pub creation_timestamp: i64,
}

impl ListenerSetState {
    /// Whether the parent Gateway admits this ListenerSet, also when none of its
    /// listeners is valid. Only then do its listeners take precedence over those
    /// of younger siblings.
    pub fn is_attached(&self) -> bool {
        self.accepted || self.not_accepted_reason.as_deref() == Some("ListenersNotValid")
    }
}

/// Gateway-wide TLS state derived from `Gateway.spec.tls` (mTLS).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayTlsState {
    /// `spec.tls.frontend.default.validation`, when present.
    pub frontend_default: Option<ClientValidationOutcome>,
    /// `spec.tls.frontend.perPort[]`, keyed by port. Overrides the default for
    /// HTTPS listeners on that port.
    pub frontend_per_port: BTreeMap<u16, ClientValidationOutcome>,
    /// `spec.tls.backend.clientCertificateRef`, resolved to a Secret key when
    /// the reference is valid and compliant. The compiler inlines the Secret's PEM data.
    pub backend_client_cert_ref: Option<NamespacedName>,
    /// True when `spec.tls.backend.clientCertificateRef` was blocked by active `enforce` policy;
    /// private key material is omitted while compiler sets `GatewayBackendTls.cert_blocked = true`.
    pub backend_client_cert_blocked: bool,
}

impl GatewayTlsState {
    /// The client validation that applies to an HTTPS listener on `port`:
    /// the per-port override when there is one, otherwise the default.
    pub fn frontend_validation_for_port(&self, port: u16) -> Option<&ClientValidationOutcome> {
        self.frontend_per_port
            .get(&port)
            .or(self.frontend_default.as_ref())
    }

    /// True when any frontend validation runs in `AllowInsecureFallback` mode
    /// (drives the Gateway `InsecureFrontendValidationMode` condition).
    pub fn has_insecure_fallback(&self) -> bool {
        self.frontend_default
            .iter()
            .chain(self.frontend_per_port.values())
            .any(|o| matches!(o, ClientValidationOutcome::Valid(v) if v.mode == CLIENT_VALIDATION_INSECURE_FALLBACK))
    }
}

pub const CLIENT_VALIDATION_ALLOW_VALID_ONLY: &str = "AllowValidOnly";
pub const CLIENT_VALIDATION_INSECURE_FALLBACK: &str = "AllowInsecureFallback";

/// Result of resolving one `FrontendTLSValidation` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientValidationOutcome {
    Valid(ClientValidationRefs),
    /// Listener `ResolvedRefs=False` with this reason/message and
    /// `Accepted=False/NoValidCACertificate`.
    Invalid {
        /// The configured mode, which the compiler keeps sending while a
        /// listener on the port is still compiled.
        mode: String,
        reason: String,
        message: String,
    },
}

/// A valid frontend validation block: CA ConfigMap references (inlined by the
/// compiler from `store.config_maps`, key `ca.crt`) and the enforcement mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientValidationRefs {
    pub ca_config_maps: Vec<NamespacedName>,
    /// `AllowValidOnly` or `AllowInsecureFallback`.
    pub mode: String,
    /// Set when some (not all) caCertificateRefs failed to resolve: the
    /// listener stays accepted with the usable CAs but reports
    /// `ResolvedRefs=False` with this `(reason, message)`.
    pub ref_error: Option<(String, String)>,
}

/// Resolved or fail-closed `ExternalAuth` filter configuration attached to a
/// `Gateway`/`ListenerSet` listener or an `HTTPRoute` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAuthFilterState {
    pub protocol: String,
    pub service_namespace: String,
    pub service_name: String,
    pub port: u16,
    pub allowed_request_headers: Vec<String>,
    pub allowed_response_headers: Vec<String>,
    pub http_path_prefix: Option<String>,
    pub forward_body_max_size: Option<u32>,
    pub fail_closed_invalid: bool,
}

impl ExternalAuthFilterState {
    /// Returns a fail-closed sentinel that compiles to `ExternalAuthConfig { fail_closed_invalid: true }`
    /// so misconfigured or unpermitted filters never pass traffic through unauthenticated.
    pub fn fail_closed_sentinel() -> Self {
        Self {
            protocol: "GRPC".to_string(),
            service_namespace: String::new(),
            service_name: String::new(),
            port: 0,
            allowed_request_headers: Vec::new(),
            allowed_response_headers: Vec::new(),
            http_path_prefix: None,
            forward_body_max_size: None,
            fail_closed_invalid: true,
        }
    }

    /// Returns the resolved auth backend Service `NamespacedName` when valid and permitted.
    pub fn valid_backend(&self) -> Option<NamespacedName> {
        if !self.fail_closed_invalid && !self.service_name.is_empty() && self.port > 0 {
            Some(NamespacedName {
                namespace: self.service_namespace.clone(),
                name: self.service_name.clone(),
            })
        } else {
            None
        }
    }

    /// Returns the referenced Service `NamespacedName` whenever a service name is
    /// recorded (valid or `BackendNotFound`), excluding `RefNotPermitted`/invalid kinds.
    pub fn referenced_backend(&self) -> Option<NamespacedName> {
        if !self.service_name.is_empty() && self.port > 0 {
            Some(NamespacedName {
                namespace: self.service_namespace.clone(),
                name: self.service_name.clone(),
            })
        } else {
            None
        }
    }
}

/// Collects unique valid `ExternalAuth` backend Service names across accepted listeners.
pub fn auth_backend_names(listeners: &[ListenerState]) -> Vec<NamespacedName> {
    let mut backends = Vec::new();
    for listener in listeners.iter().filter(|l| l.accepted) {
        for filter in &listener.external_auth_filters {
            if let Some(backend) = filter.valid_backend()
                && !backends.contains(&backend)
            {
                backends.push(backend);
            }
        }
    }
    backends
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListenerState {
    pub name: String,
    pub port: u16,
    pub protocol: String,
    pub hostname: Option<String>,
    pub accepted: bool,
    pub conflicted: bool,
    pub resolved_refs: bool,
    pub allowed_routes: AllowedRoutesState,
    /// TLS certificate references for HTTPS/TLS Terminate listeners.
    /// Each entry is (secret_namespace, secret_name).
    pub tls_cert_refs: Vec<(String, String)>,
    /// TLS mode for TLS protocol listeners: "Passthrough" or "Terminate".
    /// None for non-TLS listeners.
    pub tls_mode: Option<String>,
    /// Listener-level `ExternalAuth` filters compiled in request order.
    pub external_auth_filters: Vec<ExternalAuthFilterState>,
    /// True when the listener's primary certificate violates active `enforce` policy;
    /// private key material is omitted while compiler sets `tls_cert_blocked = true`.
    pub tls_cert_blocked: bool,
}

impl ListenerState {
    /// Whether the listener's protocol and `allowedRoutes.kinds` permit routes of
    /// `kind`. Binding, `attachedRoutes` and the compiler share this check.
    pub fn admits_kind(&self, kind: RouteKind) -> bool {
        kind.uses_protocol(&self.protocol)
            && self
                .allowed_routes
                .kinds
                .as_ref()
                .is_none_or(|kinds| kinds.contains(&kind))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AllowedRoutesState {
    pub namespaces_from: String,
    /// LabelSelector for `namespaces.from: Selector`. `None` means no selector
    /// was configured; `Some(selector)` preserves both `matchLabels` and
    /// `matchExpressions`. An empty `LabelSelector::default()` matches all
    /// namespaces per Kubernetes LabelSelector semantics.
    pub namespace_selector: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector>,
    /// The known kinds in `allowedRoutes.kinds`. `None` allows every kind of the
    /// listener's protocol; an empty list, from unknown kinds only, allows none.
    pub kinds: Option<Vec<RouteKind>>,
}

impl AllowedRoutesState {
    /// The state of a listener's `allowedRoutes`, with the defaults of the API.
    /// Keeps the full `LabelSelector`, so that route reconcilers can filter by
    /// namespace labels.
    pub fn from_spec(spec: Option<&crate::gateway_types::AllowedRoutes>) -> Self {
        let namespaces = spec.and_then(|ar| ar.namespaces.as_ref());
        Self {
            namespaces_from: namespaces
                .and_then(|ns| ns.from.clone())
                .unwrap_or_else(|| "Same".to_string()),
            namespace_selector: namespaces.and_then(|ns| ns.selector.clone()),
            kinds: spec
                .filter(|ar| !ar.kinds.is_empty())
                .map(|ar| ar.kinds.iter().filter_map(RouteKind::from_spec).collect()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HTTPRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub rules: Vec<HTTPRouteRuleState>,
    pub generation: i64,
    pub creation_timestamp: Option<Time>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParentRefState {
    /// Parent resource kind. "Gateway" (default) or "ListenerSet". Kept as a
    /// String for forward-compat with new parent kinds.
    pub parent_kind: ParentKind,
    /// When parent_kind = Gateway: the Gateway's namespace.
    /// When parent_kind = ListenerSet: the parent ListenerSet's namespace.
    /// (Renamed historically from gateway_namespace — still named gateway_* in
    /// existing code for backward compat.)
    pub gateway_namespace: String,
    pub gateway_name: String,
    pub section_name: Option<String>,
    pub port: Option<u16>,
    pub accepted: bool,
    pub resolved_refs: bool,
    pub reject_reason: Option<String>,
}

/// Parent resource kind for a route's parentRef. `TCPRoute` and `UDPRoute` bind
/// only to Gateways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ParentKind {
    #[default]
    Gateway,
    ListenerSet,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HTTPRouteRuleState {
    pub matches: Vec<HTTPRouteMatchState>,
    pub filters: Vec<HTTPFilterState>,
    pub backend_refs: Vec<BackendRefState>,
    pub request_timeout_ms: Option<u64>,
    pub backend_request_timeout_ms: Option<u64>,
    /// `rules[].retry`: retry these upstream statuses, `attempts` more times.
    pub retry: Option<RouteRetryState>,
}

/// HTTPRoute rule-level retry (`HTTPRouteRetry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRetryState {
    pub codes: Vec<u16>,
    pub attempts: u32,
    /// The time between two attempts.
    pub backoff_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HTTPRouteMatchState {
    /// (path_value, match_type) e.g. ("/foo", "Prefix")
    pub path: Option<(String, String)>,
    /// (header_name, header_value, match_type) e.g. ("X-Foo", "bar", "Exact")
    pub headers: Vec<(String, String, String)>,
    pub method: Option<String>,
    /// (param_name, param_value, match_type) e.g. ("version", "v2", "Exact")
    pub query_params: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HTTPFilterState {
    RequestHeaderModifier {
        add: Vec<(String, String)>,
        set: Vec<(String, String)>,
        remove: Vec<String>,
    },
    ResponseHeaderModifier {
        add: Vec<(String, String)>,
        set: Vec<(String, String)>,
        remove: Vec<String>,
    },
    RequestRedirect {
        scheme: Option<String>,
        hostname: Option<String>,
        port: Option<u16>,
        path: Option<String>,
        path_type: Option<String>,
        status_code: u16,
    },
    URLRewrite {
        hostname: Option<String>,
        path: Option<String>,
        path_type: Option<String>,
    },
    RequestMirror {
        backend: BackendRefState,
        /// Sampling ratio numerator/denominator.
        /// Omitting both percent and fraction defaults to 100/100 (mirror all);
        /// numerator == 0 with denominator > 0 mirrors 0% of requests.
        numerator: u32,
        denominator: u32,
    },
    CORS {
        allow_origins: Vec<String>,
        allow_methods: Vec<String>,
        allow_headers: Vec<String>,
        expose_headers: Vec<String>,
        allow_credentials: bool,
        max_age: Option<u32>,
    },
    /// An `ExtensionRef` custom filter that this controller cannot resolve, or a
    /// filter of a type that it does not know.
    /// Gateway API requires requests subject to an unresolved custom filter to
    /// receive an HTTP error rather than forwarding with the filter skipped.
    UnresolvedExtensionRef,
    /// The only filter of a rule whose matches are too large to keep. All
    /// requests for the hostnames of its route get an error, so that no other
    /// route gets those that it matched.
    MatchesTooLarge,
    /// An `ExternalAuth` filter (resolved or fail-closed sentinel).
    ExternalAuth(ExternalAuthFilterState),
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackendRefState {
    pub namespace: String,
    pub name: String,
    pub port: u16,
    pub weight: u32,
    /// Per-backend filters (e.g., RequestHeaderModifier at the backendRef level).
    pub filters: Vec<HTTPFilterState>,
}

impl BackendRefState {
    /// Stands in for a backendRef with an unsupported kind or without a
    /// ReferenceGrant. It has no target but keeps its weight, so its share of
    /// the traffic fails instead of moving to the other backends.
    pub fn invalid(weight: u32) -> Self {
        Self {
            namespace: String::new(),
            name: String::new(),
            port: 0,
            weight,
            filters: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GRPCRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub rules: Vec<GRPCRouteRuleState>,
    pub generation: i64,
    pub creation_timestamp: Option<Time>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GRPCRouteRuleState {
    pub matches: Vec<GRPCRouteMatchState>,
    pub filters: Vec<HTTPFilterState>,
    pub backend_refs: Vec<BackendRefState>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GRPCRouteMatchState {
    pub service: Option<String>,
    pub method: Option<String>,
    pub match_type: String,
    /// (header_name, header_value, match_type) e.g. ("x-version", "one", "Exact")
    pub headers: Vec<(String, String, String)>,
}

impl GRPCRouteMatchState {
    /// The path of the requests that have the service and the method, and the
    /// type of the path match. For a regular expression, data planes do not use
    /// this path but match both names, each as a whole, as other implementations
    /// do.
    pub fn path(&self) -> (String, &'static str) {
        const REGEX: &str = "RegularExpression";
        const ANY_NAME: &str = "[^/]+";
        match (&self.service, &self.method) {
            (None, None) => ("/".to_string(), "Prefix"),
            _ if self.match_type == REGEX => {
                let name = |name: &Option<String>| name.clone().unwrap_or(ANY_NAME.into());
                let (service, method) = (name(&self.service), name(&self.method));
                (format!("^/(?:{service})/(?:{method})$"), REGEX)
            }
            (Some(service), Some(method)) => (format!("/{service}/{method}"), "Prefix"),
            (Some(service), None) => (format!("/{service}"), "Prefix"),
            (None, Some(method)) => (format!("^/{ANY_NAME}/{}$", regex::escape(method)), REGEX),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TLSRouteState {
    pub namespace: String,
    pub hostnames: Vec<String>,
    pub parent_refs: Vec<ParentRefState>,
    pub backend_refs: Vec<BackendRefState>,
    pub generation: i64,
    pub creation_timestamp: Option<Time>,
    /// Reason for ResolvedRefs condition when not resolved (e.g. "InvalidKind", "BackendNotFound", "RefNotPermitted")
    pub resolved_reason: String,
}

/// A TCPRoute or UDPRoute: parentRefs plus the backendRefs of its single rule.
#[derive(Debug, Clone, PartialEq)]
pub struct L4RouteState {
    pub namespace: String,
    pub parent_refs: Vec<ParentRefState>,
    pub backend_refs: Vec<BackendRefState>,
    pub generation: i64,
    /// When several routes bind the same listener, the oldest one is
    /// programmed (Gateway API conflict resolution); ties broken by name.
    pub creation_timestamp: Option<Time>,
    /// Reason for `ResolvedRefs=False`: "BackendNotFound" or "RefNotPermitted".
    pub resolved_refs_reason: Option<String>,
}

/// A core Service, or one of its ports by name, that a policy targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyTargetKey {
    pub namespace: String,
    pub name: String,
    pub section_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackendTLSPolicyState {
    /// All `targetRefs` that are core Services. Which policy a target has is
    /// not stored: it follows from the policies there are
    /// (`policy_common::find_winner`).
    pub targets: Vec<PolicyTargetKey>,
    /// Whether the policy has a usable CA. If not, `ca_cert_pem` is empty, and
    /// the targets the policy has fail closed.
    pub refs_resolved: bool,
    pub ca_cert_pem: String,
    pub hostname: String,
    pub subject_alt_names: Vec<SubjectAltNameState>,
    pub generation: i64,
    pub creation_timestamp: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubjectAltNameState {
    pub san_type: String, // "Hostname" or "URI"
    pub value: String,
}

// ---- PolicyState trait implementations ----

use crate::reconcilers::policy_common::PolicyState;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

impl PolicyState for BackendTLSPolicyState {
    fn targets(&self) -> &[PolicyTargetKey] {
        &self.targets
    }
    fn creation_timestamp(&self) -> &Option<Time> {
        &self.creation_timestamp
    }
}

/// Whether a TLS pair can be served, or why not.
pub type TlsVerdict = Result<(), String>;

/// Data of a Secret or ConfigMap, with the verdict on the TLS pair it holds.
#[derive(Debug, Clone, PartialEq)]
pub struct SecretState {
    /// Key-value data from the Secret (keys are data field names, values are decoded strings)
    pub data: HashMap<String, String>,
    /// Structural and key check of `tls.crt`/`tls.key`, made when they were
    /// stored. `None` for a ConfigMap or without a complete pair.
    tls_verdict: Option<TlsVerdict>,
}

impl SecretState {
    /// State of a Secret. The TLS pair, if complete, is validated unless its
    /// verdict is `known` from [`Self::verdict_for`].
    pub fn from_secret(data: HashMap<String, String>, known: Option<TlsVerdict>) -> Self {
        let tls_verdict = tls_pair_fields(&data).map(|(cert, key)| {
            known.unwrap_or_else(|| crate::tls::validate_server_pair(cert, key))
        });
        Self { data, tls_verdict }
    }

    /// The verdict stored here, if `data` holds the same TLS pair.
    pub fn verdict_for(&self, data: &HashMap<String, String>) -> Option<TlsVerdict> {
        (tls_pair_fields(&self.data) == tls_pair_fields(data))
            .then(|| self.tls_verdict.clone())
            .flatten()
    }

    /// State of a ConfigMap, which never supplies a private key.
    pub fn from_config_map(data: HashMap<String, String>) -> Self {
        Self {
            data,
            tls_verdict: None,
        }
    }

    /// The certificate chain and private key, or why they cannot be served.
    pub fn tls_pair(&self) -> Result<(&str, &str), &str> {
        let pair = tls_pair_fields(&self.data);
        match (&self.tls_verdict, pair) {
            (Some(Ok(())), Some(pair)) => Ok(pair),
            (Some(Err(e)), Some(_)) => Err(e),
            _ => Err("tls.crt and tls.key are both required"),
        }
    }
}

fn tls_pair_fields(data: &HashMap<String, String>) -> Option<(&str, &str)> {
    Some((data.get("tls.crt")?, data.get("tls.key")?))
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceGrantState {
    pub namespace: String,
    pub from: Vec<ReferenceGrantFrom>,
    pub to: Vec<ReferenceGrantTo>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceGrantFrom {
    pub group: String,
    pub kind: String,
    pub namespace: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceGrantTo {
    pub group: String,
    pub kind: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct ServiceKey {
    pub namespace: String,
    pub name: String,
    pub port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_notify_only_marks_dirty_on_a_change() {
        let store = ConfigStore::new();
        assert!(
            store.take_dirty(),
            "starts dirty so the first compile happens"
        );
        let key = NamespacedName {
            namespace: "ns".into(),
            name: "gc".into(),
        };
        let state = GatewayClassState {
            accepted: true,
            generation: 1,
            ..Default::default()
        };
        assert!(store.insert_and_notify(&store.gateway_classes, key.name.clone(), state.clone()));
        assert!(store.take_dirty());
        // Same value again: nothing written, compiler left alone.
        assert!(!store.insert_and_notify(&store.gateway_classes, key.name.clone(), state.clone()));
        assert!(!store.take_dirty());
        // A different value is a change.
        assert!(store.insert_and_notify(
            &store.gateway_classes,
            key.name,
            GatewayClassState {
                accepted: true,
                generation: 2,
                ..Default::default()
            }
        ));
        assert!(store.take_dirty());
    }

    #[test]
    fn publish_reaches_every_subscriber_and_needs_none() {
        let store = ConfigStore::new();
        // No subscriber yet: not an error.
        store.publish(Event::Namespace("a".into()));
        let mut one = store.events.subscribe();
        let mut two = store.events.subscribe();
        let gw = NamespacedName {
            namespace: "ns".into(),
            name: "gw".into(),
        };
        store.notify_programmed(&gw);
        assert_eq!(one.try_recv().unwrap().1, Event::Programmed(gw.clone()));
        assert_eq!(two.try_recv().unwrap().1, Event::Programmed(gw));
    }

    #[test]
    fn record_applied_names_the_gateway_a_node_left_and_the_one_it_joined() {
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(1, Ordering::Release);
        let a = NamespacedName {
            namespace: "ns".into(),
            name: "a".into(),
        };
        let b = NamespacedName {
            namespace: "ns".into(),
            name: "b".into(),
        };
        store.set_compiled_slice(&a, 1);
        store.set_compiled_slice(&b, 1);
        let mut rx = store.events.subscribe();
        assert!(store.record_applied("node", a.clone(), 1));
        assert_eq!(rx.try_recv().unwrap().1, Event::Programmed(a.clone()));
        // Same content again: silence.
        assert!(store.record_applied("node", a.clone(), 1));
        assert!(rx.try_recv().is_err());
        // Node moves to another Gateway: `a` loses its data plane, `b` gains one.
        assert!(store.record_applied("node", b.clone(), 1));
        assert_eq!(rx.try_recv().unwrap().1, Event::Programmed(a));
        assert_eq!(rx.try_recv().unwrap().1, Event::Programmed(b.clone()));
        store.forget_data_plane("node");
        assert_eq!(rx.try_recv().unwrap().1, Event::Programmed(b));
    }

    #[test]
    fn test_new_creates_empty_store() {
        let store = ConfigStore::new();
        assert!(store.gateway_classes.is_empty());
        assert!(store.gateways.is_empty());
        assert!(store.http_routes.is_empty());
        assert!(store.grpc_routes.is_empty());
        assert!(store.tls_routes.is_empty());
        assert!(store.tcp_routes.is_empty());
        assert!(store.udp_routes.is_empty());
        assert!(store.reference_grants.is_empty());
        assert!(store.endpoints.is_empty());
        assert!(store.backend_tls_policies.is_empty());
        assert!(store.secrets.is_empty());
        assert!(store.config_maps.is_empty());
        assert!(store.service_port_map.is_empty());
        assert!(store.service_app_protocols.is_empty());
        assert!(store.service_port_names.is_empty());
        assert_eq!(store.compiled_version.load(Ordering::Relaxed), 0);
        assert_eq!(store.compiled_fingerprint.load(Ordering::Relaxed), 0);
        assert!(store.data_plane_applied.is_empty());
    }

    #[tokio::test]
    async fn test_notify_change_wakes_waiting_task() {
        let store = std::sync::Arc::new(ConfigStore::new());
        let store2 = store.clone();

        let handle = tokio::spawn(async move {
            store2.change_notify.notified().await;
            true
        });

        // Small yield to let the spawned task register its waiter
        tokio::task::yield_now().await;
        store.notify_change();

        let result = tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("timeout")
            .expect("join");
        assert!(result);
    }

    #[test]
    fn test_dashmap_insert_remove() {
        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "test".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,
                ..Default::default()
            },
        );
        assert_eq!(store.gateway_classes.len(), 1);
        assert!(store.gateway_classes.get("test").unwrap().accepted);

        store.gateway_classes.remove("test");
        assert!(store.gateway_classes.is_empty());
    }

    #[tokio::test]
    async fn test_insert_and_notify_triggers_change() {
        let store = std::sync::Arc::new(ConfigStore::new());
        let store2 = store.clone();

        let handle = tokio::spawn(async move {
            store2.change_notify.notified().await;
            true
        });

        tokio::task::yield_now().await;
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-secret".to_string(),
        };
        store.insert_and_notify(
            &store.secrets,
            key,
            SecretState::from_secret(std::collections::HashMap::new(), None),
        );
        assert_eq!(store.secrets.len(), 1);

        let result = tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("timeout")
            .expect("join");
        assert!(result, "insert_and_notify should wake the change listener");
    }

    #[tokio::test]
    async fn test_remove_and_notify_triggers_change() {
        let store = std::sync::Arc::new(ConfigStore::new());
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "test-secret".to_string(),
        };
        store.secrets.insert(
            key.clone(),
            SecretState::from_secret(std::collections::HashMap::new(), None),
        );

        let store2 = store.clone();
        let handle = tokio::spawn(async move {
            store2.change_notify.notified().await;
            true
        });

        tokio::task::yield_now().await;
        let removed = store.remove_and_notify(&store.secrets, &key);
        assert!(removed.is_some());
        assert!(store.secrets.is_empty());

        let result = tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("timeout")
            .expect("join");
        assert!(result, "remove_and_notify should wake the change listener");
    }

    #[test]
    fn test_remove_and_notify_no_notify_on_missing_key() {
        let store = ConfigStore::new();
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "nonexistent".to_string(),
        };
        // Should return None and NOT notify (no change)
        let removed = store.remove_and_notify(&store.secrets, &key);
        assert!(removed.is_none());
    }

    #[test]
    fn test_is_programmed_false_with_no_data_planes() {
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(0xabc, Ordering::Release);
        assert!(!store.is_programmed());
    }

    /// Data planes that connect at the same time share the last free places.
    #[test]
    fn the_limit_of_data_planes_holds_for_simultaneous_reports() {
        const AT_ONCE: usize = 8;
        let store = ConfigStore::new();
        for i in 1..ConfigStore::MAX_DATA_PLANE_NODES {
            assert!(store.record_applied(&format!("ns/{i}"), gw("ns", "gw"), 1));
        }
        for round in 0..50 {
            let start = std::sync::Barrier::new(AT_ONCE + 2);
            let report = |node: String, namespace: &str| {
                start.wait();
                store.record_applied(&node, gw(namespace, "gw"), 2)
            };
            let report = &report;
            let admitted = std::thread::scope(|scope| {
                let known = scope.spawn(move || report("ns/1".into(), "ns"));
                let elsewhere = scope.spawn(move || report(format!("other/{round}"), "other"));
                let new: Vec<_> = (0..AT_ONCE)
                    .map(|i| scope.spawn(move || report(format!("ns/new-{i}"), "ns")))
                    .collect();
                assert!(known.join().unwrap() && elsewhere.join().unwrap());
                new.into_iter()
                    .map(|n| usize::from(n.join().unwrap()))
                    .sum::<usize>()
            });
            assert_eq!(admitted, 1, "round {round}");
            assert_eq!(
                store.data_planes_in("ns"),
                ConfigStore::MAX_DATA_PLANE_NODES
            );
            // The place is free again.
            (0..AT_ONCE).for_each(|i| store.forget_data_plane(&format!("ns/new-{i}")));
        }
    }

    fn dedicated(ns: &str, name: &str, fp: u64) -> AppliedState {
        AppliedState {
            gateway: NamespacedName {
                namespace: ns.into(),
                name: name.into(),
            },
            fingerprint: fp,
            enforce_digest: String::new(),
            audit_digest: String::new(),
        }
    }
    fn gw(ns: &str, name: &str) -> NamespacedName {
        NamespacedName {
            namespace: ns.into(),
            name: name.into(),
        }
    }

    #[test]
    fn test_is_programmed_false_before_first_compile() {
        let store = ConfigStore::new();
        store
            .data_plane_applied
            .insert("node-1".to_string(), dedicated("ns", "gw", 0xabc));
        assert!(!store.is_programmed());
        assert!(!store.is_programmed_for(&gw("ns", "gw")));
    }

    #[test]
    fn test_is_programmed_true_when_a_data_plane_runs_its_current_slice() {
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(0xabc, Ordering::Release);
        store
            .compiled_gateway_fingerprints
            .insert(gw("ns", "gw"), 0x111);
        store
            .data_plane_applied
            .insert("node-1".to_string(), dedicated("ns", "gw", 0x111));
        assert!(store.is_programmed());
        assert!(store.is_programmed_for(&gw("ns", "gw")));
        assert!(
            !store.is_programmed_for(&gw("ns", "other")),
            "a Gateway with no data plane"
        );
    }

    #[test]
    fn test_is_programmed_false_when_every_data_plane_runs_other_content() {
        // Fingerprints are content hashes, not ordered: "newer" has no meaning,
        // only equality with the compiled slice counts.
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(0xabc, Ordering::Release);
        store
            .compiled_gateway_fingerprints
            .insert(gw("ns", "gw"), 0x111);
        store
            .data_plane_applied
            .insert("node-1".to_string(), dedicated("ns", "gw", 0xdef));
        store
            .data_plane_applied
            .insert("node-2".to_string(), dedicated("ns", "gw", 0x123));
        assert!(!store.is_programmed());
    }

    #[test]
    fn test_is_programmed_for_uses_the_gateway_slice_fingerprint() {
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(0xabc, Ordering::Release);
        store
            .compiled_gateway_fingerprints
            .insert(gw("ns", "a"), 0xa);
        store
            .compiled_gateway_fingerprints
            .insert(gw("ns", "b"), 0xb);
        // Dedicated data plane for `a` on the current slice.
        store
            .data_plane_applied
            .insert("dp-a".to_string(), dedicated("ns", "a", 0xa));
        assert!(store.is_programmed_for(&gw("ns", "a")));
        // `b` has no data plane yet.
        assert!(!store.is_programmed_for(&gw("ns", "b")));
        // A dedicated data plane on a stale slice does not count.
        store
            .data_plane_applied
            .insert("dp-b".to_string(), dedicated("ns", "b", 0xbad));
        assert!(!store.is_programmed_for(&gw("ns", "b")));
        // The aggregate is true because at least one node is current.
        assert!(store.is_programmed());
        // A data plane dedicated to `a` never programs `b`.
        store
            .data_plane_applied
            .insert("dp-a2".to_string(), dedicated("ns", "a", 0xb));
        assert!(!store.is_programmed_for(&gw("ns", "b")));
    }

    #[test]
    fn programmed_survives_a_slice_change_while_the_data_plane_catches_up() {
        // A Gateway whose data plane runs the previous slice stays Programmed
        // while the new slice is in flight (PERF-CP-3); the old behaviour
        // flipped it to False on every recompile.
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(1, Ordering::Release);
        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xa));
        assert!(store.record_applied("dp", gw("ns", "gw"), 0xa));
        assert!(store.is_programmed_for(&gw("ns", "gw")));

        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xb), "changed");
        assert!(
            store.is_programmed_for(&gw("ns", "gw")),
            "previous slice within the grace window"
        );
        assert!(store.is_programmed(), "the aggregate follows the same rule");
        assert!(!store.set_compiled_slice(&gw("ns", "gw"), 0xb), "unchanged");

        // The data plane catches up: programmed, no grace needed.
        assert!(store.record_applied("dp", gw("ns", "gw"), 0xb));
        assert!(store.is_programmed_for(&gw("ns", "gw")));
        // A slice the data plane never ran does not count, grace or not.
        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xc));
        assert!(store.set_compiled_slice(&gw("ns", "gw"), 0xd));
        assert!(
            store.is_programmed_for(&gw("ns", "gw")),
            "0xb superseded twice but still inside the window"
        );
        store
            .data_plane_applied
            .insert("dp".into(), dedicated("ns", "gw", 0x999));
        assert!(!store.is_programmed_for(&gw("ns", "gw")));
    }

    #[test]
    fn programmed_lapses_when_the_grace_window_passes() {
        let clock = std::sync::Arc::new(crate::clock::TestClock::new());
        let store = ConfigStore::with_clock(clock.clone());
        store.compiled_fingerprint.store(1, Ordering::Release);
        store.set_compiled_slice(&gw("ns", "gw"), 0xa);
        store.record_applied("dp", gw("ns", "gw"), 0xa);
        store.set_compiled_slice(&gw("ns", "gw"), 0xb);

        // One millisecond before the deadline the superseded slice keeps it Programmed.
        clock.advance(PROGRAMMED_GRACE - Duration::from_millis(1));
        assert!(store.is_programmed_for(&gw("ns", "gw")));
        assert!(store.is_programmed());
        let mut rx = store.events.subscribe();
        store.expire_programmed_grace(&gw("ns", "gw"));
        assert!(rx.try_recv().is_err(), "grace window has not elapsed yet");

        // Reaching PROGRAMMED_GRACE ends the grace window and announces the lapse.
        clock.advance(Duration::from_millis(1));
        assert!(!store.is_programmed_for(&gw("ns", "gw")));
        assert!(!store.is_programmed());
        store.expire_programmed_grace(&gw("ns", "gw"));
        assert_eq!(
            rx.try_recv().unwrap().1,
            Event::Programmed(gw("ns", "gw")),
            "the lapse is announced"
        );
        assert!(
            store
                .superseded_slices
                .get(&gw("ns", "gw"))
                .is_none_or(|v| v.is_empty()),
            "pruned"
        );
        store.expire_programmed_grace(&gw("ns", "gw"));
        assert!(rx.try_recv().is_err(), "nothing left to announce");
    }

    #[test]
    fn programmed_events_fire_only_when_the_answer_moves() {
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(1, Ordering::Release);
        let mut rx = store.events.subscribe();
        // First slice: no data plane yet, still not programmed -> silence.
        store.set_compiled_slice(&gw("ns", "gw"), 0xa);
        assert!(rx.try_recv().is_err());
        // Data plane runs it: False -> True.
        store.record_applied("dp", gw("ns", "gw"), 0xa);
        assert_eq!(rx.try_recv().unwrap().1, Event::Programmed(gw("ns", "gw")));
        // Recompile: still True through the grace window -> silence.
        store.set_compiled_slice(&gw("ns", "gw"), 0xb);
        assert!(rx.try_recv().is_err());
        // Ack of the new slice: still True -> silence.
        store.record_applied("dp", gw("ns", "gw"), 0xb);
        assert!(rx.try_recv().is_err());
        // Only data plane leaves: True -> False.
        store.forget_data_plane("dp");
        assert_eq!(rx.try_recv().unwrap().1, Event::Programmed(gw("ns", "gw")));
        // Slice removed for a departed Gateway that was not programmed -> silence.
        store.remove_compiled_slice(&gw("ns", "gw"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_forget_data_plane_frees_the_cap_and_may_unprogram() {
        let store = ConfigStore::new();
        store.compiled_fingerprint.store(9, Ordering::Release);
        store
            .compiled_gateway_fingerprints
            .insert(gw("ns", "gw"), 9);
        assert!(store.record_applied("dp-1", gw("ns", "gw"), 9));
        assert!(store.is_programmed());

        store.forget_data_plane("dp-1");
        assert!(
            !store.is_programmed(),
            "the only current data plane is gone"
        );
        assert!(store.data_plane_applied.get("dp-1").is_none());
        assert!(store.accepts_data_plane("dp-replacement", "ns"));
        // Forgetting an unknown node is a no-op.
        store.forget_data_plane("never-seen");
    }

    #[test]
    fn test_record_applied_ignores_zero_and_enforces_cap_per_namespace() {
        let store = ConfigStore::new();
        assert!(!store.record_applied("node-1", gw("ns", "gw"), 0));
        for i in 0..ConfigStore::MAX_DATA_PLANE_NODES {
            assert!(store.record_applied(&format!("node-{i}"), gw("ns", "gw"), 1));
        }
        assert!(!store.record_applied("one-too-many", gw("ns", "gw"), 1));
        // A known node is still accepted at the cap.
        assert!(store.record_applied("node-0", gw("ns", "gw"), 2));
        // The cap is for all Gateways of the namespace, and for no other.
        assert!(!store.record_applied("one-too-many", gw("ns", "other"), 1));
        assert!(store.record_applied("neighbour", gw("neighbours", "gw"), 1));
        store.forget_data_plane("node-1");
        assert!(store.record_applied("replacement", gw("ns", "other"), 1));
    }

    #[tokio::test]
    async fn test_record_applied_wakes_programmed_waiters_on_catch_up() {
        let store = std::sync::Arc::new(ConfigStore::new());
        store.compiled_fingerprint.store(7, Ordering::Release);
        let mut events = store.events.subscribe();
        let waiter = tokio::spawn(async move {
            matches!(events.recv().await, Ok((_, Event::Programmed(g))) if g == gw("ns", "gw"))
        });
        store
            .compiled_gateway_fingerprints
            .insert(gw("ns", "gw"), 7);
        tokio::task::yield_now().await;
        // Stale fingerprint: recorded, not programmed, nothing to announce.
        assert!(store.record_applied("node-1", gw("ns", "gw"), 6));
        assert!(!store.is_programmed());
        // Current fingerprint: programmed flips and waiters wake.
        assert!(store.record_applied("node-1", gw("ns", "gw"), 7));
        assert!(store.is_programmed());
        let woke = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("waiter must be woken")
            .unwrap();
        assert!(woke);
    }

    #[test]
    fn test_namespaced_name_display() {
        let nn = NamespacedName {
            namespace: "default".to_string(),
            name: "my-gateway".to_string(),
        };
        assert_eq!(nn.to_string(), "default/my-gateway");
    }

    #[test]
    fn test_is_secret_referenced_false_when_empty() {
        let store = ConfigStore::new();
        assert!(!store.is_secret_referenced("default", "my-secret"));
    }

    #[test]
    fn test_is_secret_referenced_by_gateway_tls_cert() {
        let store = ConfigStore::new();
        store.gateways.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "gw".to_string(),
            },
            GatewayState {
                name: "gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "https".to_string(),
                    port: 443,
                    protocol: "HTTPS".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![("default".to_string(), "tls-cert".to_string())],
                    tls_mode: Some("Terminate".to_string()),
                    external_auth_filters: vec![],
                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,
                ..Default::default()
            },
        );

        assert!(store.is_secret_referenced("default", "tls-cert"));
        assert!(!store.is_secret_referenced("default", "other-secret"));
        assert!(!store.is_secret_referenced("other-ns", "tls-cert"));
    }

    /// P1: concurrent EndpointSlice update and eviction for the same Service
    /// must serialize slice mutation, reverse-index updates, and published
    /// `store.endpoints` updates so a writer paused after its snapshot cannot
    /// restore a backend whose slice has already been evicted.
    #[test]
    fn update_and_evict_endpointslice_serialize_snapshot_and_publish() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        use std::time::Duration;

        let store = Arc::new(ConfigStore::new());
        let mk_eps = |addr: &str| {
            BTreeMap::from([(
                8080u16,
                vec![BackendEndpoint {
                    address: addr.to_string(),
                    port: 8080,
                }],
            )])
        };
        store.republish_service_endpoints("apps", "svc", None);
        assert!(store.update_endpointslice(
            "apps",
            "slice-a",
            "svc",
            vec![],
            SliceEndpoints {
                owner_service_uid: None,
                ports: mk_eps("10.0.0.1"),
                port_names: BTreeMap::new()
            }
        ));
        assert!(store.update_endpointslice(
            "apps",
            "slice-b",
            "svc",
            vec![],
            SliceEndpoints {
                owner_service_uid: None,
                ports: mk_eps("10.0.0.2"),
                port_names: BTreeMap::new()
            }
        ));

        let (entered_tx, entered_rx) = mpsc::channel();
        let evict_done = Arc::new(AtomicBool::new(false));

        let store_t1 = Arc::clone(&store);
        let evict_done_t1 = Arc::clone(&evict_done);
        let t1 = std::thread::spawn(move || {
            AFTER_ENDPOINT_SNAPSHOT.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    entered_tx.send(()).unwrap();
                    // Give Writer 2 ample time to call `evict_endpointslice`
                    // and block on `endpoint_lock`; without serialization
                    // Writer 2 would complete eviction here and Writer 1 would
                    // then overwrite `store.endpoints` with stale `slice-b`.
                    std::thread::sleep(Duration::from_millis(50));
                    assert!(
                        !evict_done_t1.load(Ordering::SeqCst),
                        "evict_endpointslice must not overtake a writer between snapshot and publish"
                    );
                }));
            });
            store_t1.update_endpointslice(
                "apps",
                "slice-a",
                "svc",
                vec![],
                SliceEndpoints {
                    owner_service_uid: None,
                    ports: mk_eps("10.0.0.10"),
                    port_names: BTreeMap::new(),
                },
            )
        });

        let store_t2 = Arc::clone(&store);
        let evict_done_t2 = Arc::clone(&evict_done);
        let t2 = std::thread::spawn(move || {
            entered_rx.recv().unwrap();
            let evicted = store_t2.evict_endpointslice("apps", "slice-b");
            evict_done_t2.store(true, Ordering::SeqCst);
            evicted
        });

        assert!(t1.join().unwrap());
        assert!(t2.join().unwrap());
        assert!(evict_done.load(Ordering::SeqCst));

        let key = ServiceKey {
            namespace: "apps".into(),
            name: "svc".into(),
            port: 8080,
        };
        let published = store.endpoints.get(&key).unwrap();
        assert_eq!(
            *published,
            vec![BackendEndpoint {
                address: "10.0.0.10".into(),
                port: 8080,
            }],
            "deleted slice-b must not be restored by concurrent slice-a publish"
        );
        assert!(
            !store
                .endpointslice_service
                .contains_key(&("apps".into(), "slice-b".into()))
        );
        assert!(
            store
                .endpointslice_service
                .contains_key(&("apps".into(), "slice-a".into()))
        );
    }

    /// After `service::forget`, a delayed Apply modifying slice A must stay
    /// cached but unpublished, evicting A must not resurrect sibling B,
    /// and recreating the Service restores only surviving sibling B.
    #[test]
    fn evicting_one_slice_after_service_forget_does_not_resurrect_sibling() {
        let store = ConfigStore::new();
        let mk_eps = |addr: &str| {
            BTreeMap::from([(
                8080u16,
                vec![BackendEndpoint {
                    address: addr.to_string(),
                    port: 8080,
                }],
            )])
        };
        let svc_key = ("apps".to_string(), "svc".to_string());
        let key = ServiceKey {
            namespace: "apps".into(),
            name: "svc".into(),
            port: 8080,
        };

        store.republish_service_endpoints("apps", "svc", None);
        store.update_endpointslice(
            "apps",
            "slice-a",
            "svc",
            vec![],
            SliceEndpoints {
                owner_service_uid: None,
                ports: mk_eps("10.0.0.1"),
                port_names: BTreeMap::new(),
            },
        );
        store.update_endpointslice(
            "apps",
            "slice-b",
            "svc",
            vec![],
            SliceEndpoints {
                owner_service_uid: None,
                ports: mk_eps("10.0.0.2"),
                port_names: BTreeMap::new(),
            },
        );
        assert!(store.clear_published_service_endpoints("apps", "svc"));
        assert!(!store.endpoints.contains_key(&key));
        assert!(!store.live_services.contains_key(&svc_key));

        // Intervening delayed Apply on slice-a must remain cached but unpublished.
        assert!(!store.update_endpointslice(
            "apps",
            "slice-a",
            "svc",
            vec![],
            SliceEndpoints {
                owner_service_uid: None,
                ports: mk_eps("10.0.0.99"),
                port_names: BTreeMap::new()
            }
        ));
        assert!(
            !store.endpoints.contains_key(&key),
            "delayed Apply after forget must not publish slice-a or sibling slice-b"
        );
        assert!(
            !store.service_published_ports.contains_key(&svc_key),
            "service_published_ports must stay empty while the Service is gone"
        );

        // Evicting slice-a must still leave slice-b unpublished.
        store
            .dirty
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(store.evict_endpointslice("apps", "slice-a"));
        assert!(
            !store.dirty.load(std::sync::atomic::Ordering::SeqCst),
            "evicting slice-a after forget must not publish changes"
        );
        assert!(
            !store.endpoints.contains_key(&key),
            "evicting slice-a after forget must not resurrect slice-b"
        );
        assert!(!store.live_services.contains_key(&svc_key));

        // Recreating the Service restores surviving sibling slice-b.
        assert!(store.republish_service_endpoints("apps", "svc", None));
        assert_eq!(
            *store.endpoints.get(&key).unwrap(),
            vec![BackendEndpoint {
                address: "10.0.0.2".into(),
                port: 8080,
            }]
        );
        assert_eq!(
            store.service_published_ports.get(&svc_key).as_deref(),
            Some(&BTreeSet::from([8080]))
        );

        // Forgetting again and evicting the last slice changes nothing published.
        assert!(store.clear_published_service_endpoints("apps", "svc"));
        assert!(!store.live_services.contains_key(&svc_key));
        store
            .dirty
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(store.evict_endpointslice("apps", "slice-b"));
        assert!(
            !store.dirty.load(std::sync::atomic::Ordering::SeqCst),
            "evicting last slice after forget must not publish changes"
        );
        assert!(
            !store.live_services.contains_key(&svc_key),
            "a slice eviction must not bring the Service back"
        );
    }

    /// Verify delayed EndpointSlice Apply behavior:
    /// - After `service::forget`, a delayed Apply stays unpublished so a route
    ///   immediately sees `ResolvedRefs=False (BackendNotFound)`.
    /// - For a portless Service, deleting or relabeling the last slice publishes `Event::Service` so the route
    ///   re-runs and flips `ResolvedRefs=False (BackendNotFound)`.
    #[test]
    fn delayed_slice_apply_then_delete_or_relabel_requeues_routes() {
        use crate::gateway_types::{
            L4BackendRef, L4RouteRule, ParentReference, TCPRoute, TCPRouteSpec,
        };
        use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
        use crate::reconcilers::l4_route::reconcile_l4_route_inner;
        use crate::reconcilers::service::{forget, reconcile_service_inner};
        use crate::triggers::routes_for;
        use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        use kube::runtime::reflector::ObjectRef;
        use std::sync::Arc;

        let mk_slice = |name: &str, svc: &str, addr: &str| EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("apps".into()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".into(),
                    svc.into(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".into(),
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
            endpoints: Some(vec![Endpoint {
                addresses: vec![addr.into()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        };

        let mk_store_and_route = || {
            let store = ConfigStore::new();
            store.gateways.insert(
                NamespacedName {
                    namespace: "apps".into(),
                    name: "gw".into(),
                },
                GatewayState {
                    name: "gw".into(),
                    namespace: "apps".into(),
                    listeners: vec![ListenerState {
                        name: "tcp".into(),
                        port: 9000,
                        protocol: "TCP".into(),
                        hostname: None,
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".into(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],
                        tls_cert_blocked: false,
                    }],
                    generation: 1,
                    ..Default::default()
                },
            );
            let route = Arc::new(TCPRoute {
                metadata: ObjectMeta {
                    name: Some("r1".into()),
                    namespace: Some("apps".into()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: TCPRouteSpec {
                    parent_refs: vec![ParentReference {
                        name: "gw".into(),
                        section_name: Some("tcp".into()),
                        ..Default::default()
                    }],
                    rules: vec![L4RouteRule {
                        backend_refs: vec![L4BackendRef {
                            name: "backend".into(),
                            port: Some(8080),
                            ..Default::default()
                        }],
                    }],
                },
                status: None,
            });
            let route_key = NamespacedName {
                namespace: "apps".into(),
                name: "r1".into(),
            };
            (store, route, route_key)
        };

        // Case 1: known Service deleted (`forget`), delayed Apply arrives.
        // The Service is not live, so endpoints remain empty
        // and the route immediately flips to BackendNotFound.
        {
            let (store, route, route_key) = mk_store_and_route();
            let svc = Service {
                metadata: ObjectMeta {
                    name: Some("backend".into()),
                    namespace: Some("apps".into()),
                    ..Default::default()
                },
                spec: Some(ServiceSpec {
                    ports: Some(vec![ServicePort {
                        port: 8080,
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            };
            reconcile_service_inner(&svc, &store).unwrap();
            reconcile_endpointslice_inner(&mk_slice("backend-eps", "backend", "10.0.0.1"), &store)
                .unwrap();
            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            assert!(store.tcp_routes.get(&route_key).unwrap().parent_refs[0].resolved_refs);

            assert!(forget(&store, "apps", "backend"));
            let svc_key = ("apps".to_string(), "backend".to_string());
            assert!(!store.live_services.contains_key(&svc_key));

            // Readiness toggle OFF (zero ready addresses) must not bring the Service back.
            let mut not_ready = mk_slice("backend-eps", "backend", "10.0.0.1");
            not_ready.endpoints.as_mut().unwrap()[0]
                .conditions
                .as_mut()
                .unwrap()
                .ready = Some(false);
            reconcile_endpointslice_inner(&not_ready, &store).unwrap();
            assert_eq!(
                store.live_services.get(&svc_key).as_deref(),
                None,
                "an empty ready set must not bring the Service back"
            );
            assert!(store.endpoints.is_empty());

            // Readiness toggle back ON must remain cached but unpublished.
            reconcile_endpointslice_inner(&mk_slice("backend-eps", "backend", "10.0.0.2"), &store)
                .unwrap();
            assert!(!store.live_services.contains_key(&svc_key));
            assert!(store.endpoints.is_empty());

            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            let stored = store.tcp_routes.get(&route_key).unwrap();
            assert!(!stored.parent_refs[0].resolved_refs);
            assert_eq!(
                stored.resolved_refs_reason.as_deref(),
                Some("BackendNotFound")
            );

            // Nor does the eviction of the last slice.
            assert!(store.evict_endpointslice("apps", "backend-eps"));
            assert!(
                !store.live_services.contains_key(&svc_key),
                "a slice eviction must not bring the Service back"
            );
        }

        // Case 2: portless Service: slice Apply
        // publishes endpoints, then Delete or relabel emits Event::Service.
        let run_case = |relabel_instead_of_delete: bool| {
            let (store, route, route_key) = mk_store_and_route();
            store.republish_service_endpoints("apps", "backend", None);

            reconcile_endpointslice_inner(&mk_slice("backend-eps", "backend", "10.0.0.2"), &store)
                .unwrap();
            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            assert!(store.tcp_routes.get(&route_key).unwrap().parent_refs[0].resolved_refs);

            let (_, mut events) = store.subscribe_sequenced_events();
            if relabel_instead_of_delete {
                reconcile_endpointslice_inner(
                    &mk_slice("backend-eps", "other-svc", "10.0.0.2"),
                    &store,
                )
                .unwrap();
            } else {
                assert!(store.evict_endpointslice("apps", "backend-eps"));
            }

            let mut emitted = Vec::new();
            while let Ok((_, ev)) = events.try_recv() {
                emitted.push(ev);
            }
            let backend_nn = NamespacedName {
                namespace: "apps".into(),
                name: "backend".into(),
            };
            assert!(
                emitted.contains(&Event::Service(backend_nn)),
                "removing last Service evidence (relabel={relabel_instead_of_delete}) must publish Event::Service: {emitted:?}"
            );
            let woken: Vec<ObjectRef<TCPRoute>> = emitted
                .iter()
                .flat_map(|ev| routes_for(ev, std::slice::from_ref(&route)))
                .collect();
            assert!(
                woken.contains(&ObjectRef::<TCPRoute>::new("r1").within("apps")),
                "Event::Service must requeue TCPRoute (relabel={relabel_instead_of_delete}): {woken:?}"
            );

            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            let stored = store.tcp_routes.get(&route_key).unwrap();
            assert!(!stored.parent_refs[0].resolved_refs);
            assert_eq!(
                stored.resolved_refs_reason.as_deref(),
                Some("BackendNotFound")
            );
        };

        run_case(false);
        run_case(true);
    }

    /// `service_published_ports` must stay in exact sync with `store.endpoints`
    /// across slice updates, anonymous updates, and clears, and republishing a
    /// Service with no slices or published ports must skip recomputation.
    #[test]
    fn service_published_ports_tracks_updates_and_skips_empty_republish() {
        let store = ConfigStore::new();
        let svc_key = ("apps".to_string(), "svc".to_string());
        let mk_eps = |port: u16, addr: &str| {
            BTreeMap::from([(
                port,
                vec![BackendEndpoint {
                    address: addr.to_string(),
                    port: u32::from(port),
                }],
            )])
        };

        AFTER_ENDPOINT_SNAPSHOT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(|| {
                panic!("republish_service_endpoints with no slices/ports must not recompute");
            }));
        });
        assert!(!store.republish_service_endpoints("apps", "svc", Some("uid-1")));
        AFTER_ENDPOINT_SNAPSHOT.with(|slot| {
            assert!(slot.borrow_mut().take().is_some());
        });
        assert!(!store.service_published_ports.contains_key(&svc_key));

        assert!(store.update_endpointslice(
            "apps",
            "slice-1",
            "svc",
            vec![],
            SliceEndpoints {
                owner_service_uid: Some("uid-1".into()),
                ports: mk_eps(8080, "10.0.0.1"),
                port_names: BTreeMap::new()
            }
        ));
        assert_eq!(
            store.service_published_ports.get(&svc_key).as_deref(),
            Some(&BTreeSet::from([8080]))
        );

        assert!(store.set_anonymous_service_endpoints("apps", "svc", mk_eps(9090, "10.0.0.2")));
        assert_eq!(
            store.service_published_ports.get(&svc_key).as_deref(),
            Some(&BTreeSet::from([8080, 9090]))
        );

        assert!(store.set_anonymous_service_endpoints(
            "apps",
            "svc",
            BTreeMap::from([(9090u16, vec![])]),
        ));
        assert_eq!(
            store.service_published_ports.get(&svc_key).as_deref(),
            Some(&BTreeSet::from([8080]))
        );

        assert!(store.clear_published_service_endpoints("apps", "svc"));
        assert!(!store.service_published_ports.contains_key(&svc_key));
        assert!(store.endpoints.is_empty());
    }

    /// Duplicate delivery of an identical slice (even with unsorted/duplicate
    /// entries) must skip endpoint recomputation and avoid waking the compiler.
    #[test]
    fn unchanged_endpointslice_skips_recompute_and_notify() {
        use std::sync::atomic::Ordering;

        let store = ConfigStore::new();
        let eps_first = BTreeMap::from([(
            8080u16,
            vec![
                BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                },
                BackendEndpoint {
                    address: "10.0.0.2".into(),
                    port: 8080,
                },
            ],
        )]);
        assert!(store.update_endpointslice(
            "apps",
            "slice-1",
            "svc",
            vec!["pod-b".into(), "pod-a".into()],
            SliceEndpoints {
                owner_service_uid: None,
                ports: eps_first,
                port_names: BTreeMap::new()
            }
        ));
        store.dirty.store(false, Ordering::SeqCst);

        // Install a failing hook: if recompute runs on an unchanged slice, fail.
        AFTER_ENDPOINT_SNAPSHOT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(|| {
                panic!("recompute_service_endpoints_locked must not run for an unchanged slice");
            }));
        });
        let eps_dup = BTreeMap::from([(
            8080u16,
            vec![
                BackendEndpoint {
                    address: "10.0.0.2".into(),
                    port: 8080,
                },
                BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                },
                BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                },
            ],
        )]);
        assert!(!store.update_endpointslice(
            "apps",
            "slice-1",
            "svc",
            vec!["pod-a".into(), "pod-b".into(), "pod-a".into()],
            SliceEndpoints {
                owner_service_uid: None,
                ports: eps_dup,
                port_names: BTreeMap::new()
            }
        ));
        assert!(!store.dirty.load(Ordering::SeqCst));
        // Clean up unused hook so it does not leak to another test on this thread.
        AFTER_ENDPOINT_SNAPSHOT.with(|slot| {
            assert!(
                slot.borrow_mut().take().is_some(),
                "hook should remain uninvoked when recompute was skipped"
            );
        });
    }
}
