//! One way to run a controller.
//!
//! Every kind the controller watches goes through [`spawn_shutdown`] (or
//! [`spawn_with_sync_shutdown`]): it wires the kube-runtime `Controller`,
//! applies the single error policy (a 404 evicts the object from the
//! [`ConfigStore`], anything else requeues), evicts on `ObjectNotFound` from the
//! runtime, records per-kind reconcile statistics, and hands back the reflector
//! store the prune task reads. Kind-specific behaviour is limited to the
//! reconcile function, the watches a caller adds to the `Controller` before
//! passing it in, and the [`Gone`] eviction hook.

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures::StreamExt;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::{self, ObjectRef, Store};
use kube::runtime::{WatchStreamExt, watcher};
use kube::{Api, Resource, ResourceExt};
use serde::de::DeserializeOwned;
use tokio::sync::{Notify, watch};

use crate::reconcilers::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, NamespacedName};

/// Error surfaced when a reflector stream closes or its writer drops before `InitDone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("reflector closed before completing initial list")]
pub struct ReflectorClosedError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReflectorState {
    Pending,
    Ready,
}

/// Multi-consumer readiness handle for a reflector's initial LIST (`InitDone`).
///
/// `kube-runtime` 4.2's `Store::wait_until_ready()` polls a shared oneshot
/// receiver (`DelayedInit`) that only retains the last task's waker. Publishing
/// `InitDone` once per reflector on a Tokio `watch` channel ensures every
/// subscriber (promotion, pruning, shutdown) wakes reliably while leaving
/// `Store::wait_until_ready()` exclusively to `kube-runtime`'s `Runner`.
#[derive(Clone, Debug)]
pub struct ReflectorReady {
    rx: watch::Receiver<ReflectorState>,
}

#[derive(Debug)]
pub struct ReflectorReadyNotifier {
    tx: watch::Sender<ReflectorState>,
}

impl ReflectorReadyNotifier {
    pub fn mark_ready(&self) {
        self.tx.send_if_modified(|state| {
            if *state == ReflectorState::Pending {
                *state = ReflectorState::Ready;
                true
            } else {
                false
            }
        });
    }
}

impl ReflectorReady {
    pub fn pair() -> (ReflectorReadyNotifier, Self) {
        let (tx, rx) = watch::channel(ReflectorState::Pending);
        (ReflectorReadyNotifier { tx }, Self { rx })
    }

    pub fn is_ready(&self) -> bool {
        *self.rx.borrow() == ReflectorState::Ready
    }

    pub async fn wait_until_ready(&self) -> Result<(), ReflectorClosedError> {
        let mut rx = self.rx.clone();
        loop {
            if *rx.borrow() == ReflectorState::Ready {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return if *rx.borrow() == ReflectorState::Ready {
                    Ok(())
                } else {
                    Err(ReflectorClosedError)
                };
            }
        }
    }
}

/// Wrap a `reflector(writer, ...)` stream so `InitDone` (yielded after
/// `writer.apply_watcher_event` has updated the store) marks the returned
/// [`ReflectorReady`] ready, and dropping the stream before `InitDone` closes
/// it with [`ReflectorClosedError`].
pub fn track_reflector_ready<K, S>(
    stream: S,
) -> (
    impl futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>>,
    ReflectorReady,
)
where
    K: Resource<DynamicType = ()> + 'static,
    S: futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>>,
{
    let (notifier, ready) = ReflectorReady::pair();
    let tracked = stream.inspect(move |item| {
        if matches!(item, Ok(watcher::Event::InitDone)) {
            notifier.mark_ready();
        }
    });
    (tracked, ready)
}

/// Error surfaced when waiting for a controller's initial cache and reconciles.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    #[error("{0} reflector store closed before completing initial list")]
    ReflectorClosed(&'static str),
    #[error("{0} controller task stopped before initial reconciles settled")]
    ControllerClosed(&'static str),
}

trait ErasedStore: Send + Sync {
    fn live_keys(&self) -> HashSet<(Option<String>, String)>;
}

impl<K> ErasedStore for Store<K>
where
    K: Resource<DynamicType = ()> + Clone + Send + Sync + 'static,
{
    fn live_keys(&self) -> HashSet<(Option<String>, String)> {
        self.state()
            .iter()
            .map(|obj| (obj.namespace(), obj.name_any()))
            .collect()
    }
}

pub type ObjKey = (Option<String>, String);

#[derive(Default)]
struct StartupTracking {
    settled_at: HashMap<ObjKey, u64>,
    needed_after: HashMap<ObjKey, u64>,
    sibling_needed: HashMap<(ObjKey, ObjKey), u64>,
}

struct ControllerSyncInner {
    kind: &'static str,
    store: Box<dyn ErasedStore>,
    ready: ReflectorReady,
    has_event_stream: bool,
    tracking: AtomicBool,
    clock: AtomicU64,
    maps: Mutex<Option<StartupTracking>>,
    last_event_seq: AtomicU64,
    closed: AtomicBool,
    notify: Notify,
}

/// Tracks reflector sync and startup initial-object reconcile convergence for one controller kind.
///
/// Once startup promotion completes (or is skipped), [`ControllerSync::finish_tracking`]
/// clears and releases the per-key maps so long-lived controllers never accumulate keys.
#[derive(Clone)]
pub struct ControllerSync {
    inner: Arc<ControllerSyncInner>,
}

impl ControllerSync {
    pub fn new<K>(
        kind: &'static str,
        store: Store<K>,
        ready: ReflectorReady,
        has_event_stream: bool,
    ) -> Self
    where
        K: Resource<DynamicType = ()> + Clone + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(ControllerSyncInner {
                kind,
                store: Box::new(store),
                ready,
                has_event_stream,
                tracking: AtomicBool::new(true),
                clock: AtomicU64::new(1),
                maps: Mutex::new(Some(StartupTracking::default())),
                last_event_seq: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }

    pub fn reflector_ready(&self) -> ReflectorReady {
        self.inner.ready.clone()
    }

    pub fn is_reflector_ready(&self) -> bool {
        self.inner.ready.is_ready()
    }

    pub fn kind(&self) -> &'static str {
        self.inner.kind
    }

    pub fn is_tracking(&self) -> bool {
        self.inner.tracking.load(Ordering::Acquire)
    }

    /// Release startup tracking maps and stop recording future reconciles/events.
    pub fn finish_tracking(&self) {
        self.inner.tracking.store(false, Ordering::Release);
        {
            let mut guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        self.inner.notify.notify_waiters();
    }

    #[cfg(test)]
    pub fn tracked_counts(&self) -> Option<(usize, usize)> {
        self.inner
            .maps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|m| (m.settled_at.len(), m.needed_after.len()))
    }

    pub fn next_tick(&self) -> u64 {
        self.inner.clock.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn mark_needed(&self, ns: Option<String>, name: String) {
        if !self.is_tracking() {
            return;
        }
        let tick = self.next_tick();
        {
            let mut guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
            let Some(maps) = guard.as_mut() else {
                return;
            };
            maps.needed_after
                .entry((ns, name))
                .and_modify(|v| {
                    if tick > *v {
                        *v = tick;
                    }
                })
                .or_insert(tick);
        }
        self.inner.notify.notify_waiters();
    }

    /// Record that `target` must settle at or after a fresh tick because sibling
    /// object `source` of the same controller kind changed.
    pub fn mark_sibling_needed(&self, source: ObjKey, target: ObjKey) {
        if !self.is_tracking() {
            return;
        }
        let tick = self.next_tick();
        {
            let mut guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
            let Some(maps) = guard.as_mut() else {
                return;
            };
            maps.sibling_needed
                .entry((source, target))
                .and_modify(|v| {
                    if tick > *v {
                        *v = tick;
                    }
                })
                .or_insert(tick);
        }
        self.inner.notify.notify_waiters();
    }

    pub fn mark_event_seq(&self, seq: u64) {
        if !self.is_tracking() {
            return;
        }
        self.inner.last_event_seq.fetch_max(seq, Ordering::AcqRel);
        self.inner.notify.notify_waiters();
    }

    pub fn record_settled(&self, key: (Option<String>, String), tick: u64) {
        if !self.is_tracking() {
            return;
        }
        {
            let mut guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
            let Some(maps) = guard.as_mut() else {
                return;
            };
            maps.settled_at
                .entry(key)
                .and_modify(|v| {
                    if tick > *v {
                        *v = tick;
                    }
                })
                .or_insert(tick);
        }
        self.inner.notify.notify_waiters();
    }

    pub fn mark_closed(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }

    /// Wait until the reflector completes its initial LIST (`InitDone`) and return
    /// the live object keys present in the reflector store at that moment.
    pub async fn wait_reflector_ready(
        &self,
    ) -> Result<HashSet<(Option<String>, String)>, SyncError> {
        self.inner
            .ready
            .wait_until_ready()
            .await
            .map_err(|_| SyncError::ReflectorClosed(self.inner.kind))?;
        Ok(self.inner.store.live_keys())
    }

    /// Wait until `on_events_tracked` has processed store events up to `min_event_seq`.
    pub async fn wait_event_seq(&self, min_event_seq: u64) -> Result<(), SyncError> {
        if !self.inner.has_event_stream {
            return Ok(());
        }
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(SyncError::ControllerClosed(self.inner.kind));
            }
            if self.inner.last_event_seq.load(Ordering::Acquire) >= min_event_seq
                || !self.is_tracking()
            {
                return Ok(());
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }

    /// Capture fixed per-key tick requirements for `initial_keys`, ignoring any
    /// newly arriving keys added after reflector initialization.
    pub fn snapshot_requirements(
        &self,
        initial_keys: &HashSet<(Option<String>, String)>,
    ) -> Vec<((Option<String>, String), u64)> {
        let guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
        let Some(maps) = guard.as_ref() else {
            return Vec::new();
        };
        initial_keys
            .iter()
            .map(|k| {
                let req = maps.needed_after.get(k).copied().unwrap_or(1).max(1);
                (k.clone(), req)
            })
            .collect()
    }

    /// Wait until every still-live key in `requirements` has settled at or after
    /// its captured requirement tick, regardless of unrelated ongoing churn.
    pub async fn wait_requirements(
        &self,
        requirements: &[((Option<String>, String), u64)],
    ) -> Result<(), SyncError> {
        if requirements.is_empty() {
            return Ok(());
        }
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(SyncError::ControllerClosed(self.inner.kind));
            }
            let live = self.inner.store.live_keys();
            let all_settled = {
                let guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
                match guard.as_ref() {
                    None => true,
                    Some(maps) => requirements.iter().all(|(k, req)| {
                        if !live.contains(k) {
                            return true;
                        }
                        maps.settled_at.get(k).is_some_and(|s| *s >= *req)
                    }),
                }
            };
            if all_settled {
                return Ok(());
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }

    /// Wait for event processing through `min_event_seq`, then wait for the
    /// resulting fixed requirements on `initial_keys` to settle.
    pub async fn wait_initial_settled(
        &self,
        initial_keys: &HashSet<ObjKey>,
        min_event_seq: u64,
    ) -> Result<(), SyncError> {
        if initial_keys.is_empty() {
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(SyncError::ControllerClosed(self.inner.kind));
            }
            return Ok(());
        }
        self.wait_event_seq(min_event_seq).await?;
        let reqs = self.snapshot_requirements(initial_keys);
        self.wait_requirements(&reqs).await
    }

    /// Snapshot sibling-driven requirements among `initial_keys` whose recorded
    /// tick has not yet been settled.
    pub fn snapshot_sibling_requirements(
        &self,
        initial_keys: &HashSet<ObjKey>,
    ) -> Vec<(ObjKey, u64)> {
        let guard = self.inner.maps.lock().unwrap_or_else(|e| e.into_inner());
        let Some(maps) = guard.as_ref() else {
            return Vec::new();
        };
        let mut by_target: HashMap<ObjKey, u64> = HashMap::new();
        for ((src, target), &tick) in &maps.sibling_needed {
            if !initial_keys.contains(src) || !initial_keys.contains(target) {
                continue;
            }
            let settled = maps.settled_at.get(target).copied().unwrap_or(0);
            if tick > settled {
                by_target
                    .entry(target.clone())
                    .and_modify(|cur| {
                        if tick > *cur {
                            *cur = tick;
                        }
                    })
                    .or_insert(tick);
            }
        }
        by_target.into_iter().collect()
    }

    /// Wait for `initial_keys` to settle after `min_event_seq`, then run up to
    /// `initial_keys.len()` bounded sibling-convergence passes so any multi-hop
    /// sibling precedence cascade within `initial_keys` converges.
    pub async fn wait_initial_siblings_settled(
        &self,
        store: &ConfigStore,
        initial_keys: &HashSet<ObjKey>,
        min_event_seq: u64,
    ) -> Result<(), SyncError> {
        self.wait_initial_settled(initial_keys, min_event_seq)
            .await?;
        for _ in 0..initial_keys.len() {
            let seq = store.event_seq();
            self.wait_event_seq(seq).await?;
            let reqs = self.snapshot_sibling_requirements(initial_keys);
            if reqs.is_empty() {
                break;
            }
            self.wait_requirements(&reqs).await?;
        }
        Ok(())
    }
}

struct ControllerTaskDropGuard {
    sync: ControllerSync,
}

impl Drop for ControllerTaskDropGuard {
    fn drop(&mut self) {
        self.sync.mark_closed();
    }
}

/// Requeue after a failed reconcile. One value for every kind: the API server
/// or a dependency was unavailable, and thirty seconds is long enough not to
/// hammer it and short enough that conformance-style waits still pass.
pub const ERROR_REQUEUE: Duration = Duration::from_secs(30);

/// A reconcile that takes longer than this is logged at warn level; the usual
/// cause is an API write stuck until `status::API_WRITE_TIMEOUT`.
const SLOW_RECONCILE: Duration = Duration::from_secs(5);

/// Evict an object that Kubernetes no longer has from the store. Called with
/// the object's namespace (None for cluster-scoped kinds) and name; returns
/// true when something was removed.
pub type Gone = Arc<dyn Fn(&ConfigStore, Option<&str>, &str) -> bool + Send + Sync>;

/// [`Gone`] for kinds stored in a `DashMap<NamespacedName, _>`: remove the key
/// and wake the compiler.
#[allow(dead_code)]
pub fn gone_map<V>(map: fn(&ConfigStore) -> &DashMap<NamespacedName, V>) -> Gone
where
    V: Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = NamespacedName {
            namespace: ns.unwrap_or_default().to_string(),
            name: name.to_string(),
        };
        store.remove_and_notify(map(store), &key).is_some()
    })
}

/// A `watches` mapper that caches the watched object in the [`ConfigStore`]
/// before naming the objects that depend on it.
///
/// Dependents (a BackendTLSPolicy reading a CA ConfigMap, a Gateway reading a
/// client-cert Secret) resolve their references from the store, and the
/// controller that owns the cache runs on its own schedule. Without this the
/// dependent reconcile can run first and see the previous contents; the
/// conformance suite's "change the CA ConfigMap" step catches exactly that.
/// `cache` is the owning reconciler's pure store update, so both writers agree.
pub fn cache_then<O, K, D>(
    store: Arc<ConfigStore>,
    cache: fn(&O, &ConfigStore) -> Result<(), ReconcileError>,
    dependents: D,
) -> impl Fn(O) -> Vec<ObjectRef<K>> + Send + Sync + 'static
where
    O: Send + Sync + 'static,
    K: Resource<DynamicType = ()>,
    D: Fn(&O) -> Vec<ObjectRef<K>> + Send + Sync + 'static,
{
    move |obj: O| {
        // The only failure is missing metadata, and such an object has no
        // dependents to name either.
        let _ = cache(&obj, &store);
        dependents(&obj)
    }
}

/// Per-kind reconcile statistics, exposed as Prometheus text on the
/// controller's health port (`/metrics`).
#[derive(Default)]
pub struct KindStats {
    pub reconciles: AtomicU64,
    pub errors: AtomicU64,
    pub duration_micros: AtomicU64,
    pub max_micros: AtomicU64,
}

#[derive(Default)]
pub struct ReconcileStats {
    kinds: DashMap<&'static str, KindStats>,
}

pub static STATS: LazyLock<ReconcileStats> = LazyLock::new(ReconcileStats::default);

impl ReconcileStats {
    pub fn record(&self, kind: &'static str, took: Duration, failed: bool) {
        let entry = self.kinds.entry(kind).or_default();
        let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        entry.reconciles.fetch_add(1, Ordering::Relaxed);
        if failed {
            entry.errors.fetch_add(1, Ordering::Relaxed);
        }
        entry.duration_micros.fetch_add(micros, Ordering::Relaxed);
        entry.max_micros.fetch_max(micros, Ordering::Relaxed);
    }

    /// Prometheus text exposition of every kind seen so far.
    pub fn render(&self) -> String {
        let mut kinds: Vec<_> = self
            .kinds
            .iter()
            .map(|e| {
                (
                    *e.key(),
                    e.reconciles.load(Ordering::Relaxed),
                    e.errors.load(Ordering::Relaxed),
                    e.duration_micros.load(Ordering::Relaxed),
                    e.max_micros.load(Ordering::Relaxed),
                )
            })
            .collect();
        kinds.sort_by_key(|k| k.0);
        let mut out = String::new();
        out.push_str("# TYPE minkgw_controller_reconciles_total counter\n");
        for (k, n, ..) in &kinds {
            out.push_str(&format!(
                "minkgw_controller_reconciles_total{{kind=\"{k}\"}} {n}\n"
            ));
        }
        out.push_str("# TYPE minkgw_controller_reconcile_errors_total counter\n");
        for (k, _, e, ..) in &kinds {
            out.push_str(&format!(
                "minkgw_controller_reconcile_errors_total{{kind=\"{k}\"}} {e}\n"
            ));
        }
        out.push_str("# TYPE minkgw_controller_reconcile_duration_seconds_sum counter\n");
        for (k, _, _, d, _) in &kinds {
            out.push_str(&format!(
                "minkgw_controller_reconcile_duration_seconds_sum{{kind=\"{k}\"}} {:.6}\n",
                *d as f64 / 1e6
            ));
        }
        out.push_str("# TYPE minkgw_controller_reconcile_duration_seconds_max gauge\n");
        for (k, _, _, _, m) in &kinds {
            out.push_str(&format!(
                "minkgw_controller_reconcile_duration_seconds_max{{kind=\"{k}\"}} {:.6}\n",
                *m as f64 / 1e6
            ));
        }
        out
    }
}

/// True for the API server telling us the object is gone.
pub fn is_not_found(err: &ReconcileError) -> bool {
    matches!(err, ReconcileError::Kube(e) if crate::status::api_code(e) == Some(404))
}

fn tracked_watch<K>(
    client: &kube::Client,
) -> (
    Store<K>,
    impl futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>> + Send + 'static,
    ReflectorReady,
)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
{
    let (reader, writer) = reflector::store::<K>();
    let (stream, ready) = track_reflector_ready(
        reflector::reflector(
            writer,
            watcher(Api::<K>::all(client.clone()), watcher::Config::default()),
        )
        .default_backoff(),
    );
    (reader, stream, ready)
}

/// The controller for a kind, fed by a watch that includes deletions.
///
/// `Controller::new` reconciles on applied objects only: a deleted object
/// produces no reconcile request, so the runtime never reports it as
/// `ObjectNotFound` and the [`Gone`] hook never runs. The timed requeues used
/// to paper over this (the next tick found the object gone); without them the
/// compiled config kept every route ever created (seen 2026-09-07: 180 routes
/// compiled for a suite that has ~30 live at any time). `touched_objects`
/// includes deletes, so a deletion is evicted as soon as the watch reports it.
pub fn controller<K>(client: &kube::Client) -> (Controller<K>, ReflectorReady)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
{
    let (reader, stream, ready) = tracked_watch::<K>(client);
    (
        Controller::for_stream(stream.touched_objects(), reader),
        ready,
    )
}

/// The controller for a Gateway API kind: [`controller`] plus a filter that
/// drops watch events carrying no change to what a reconcile reads.
///
/// Every status write the controller makes comes straight back on the kind's
/// own watch as an `Apply`, so without the filter each route event cost a
/// second Gateway reconcile that found nothing to do (the attached-routes bench
/// reconciled Gateways about twice per route). The filter keys on
/// `metadata.generation` (the API server bumps it on spec changes only, for
/// kinds with a status subresource), labels, annotations and whether a
/// deletion timestamp is set; a status-only or `managedFields`-only update
/// hashes the same and is skipped. The reflector still sees every event, so
/// the store the reconcilers read stays current. Only for kinds whose
/// `generation` is maintained: core kinds without a status subresource
/// (Service, EndpointSlice, Secret, ConfigMap, Namespace) never bump it, and
/// the filter would swallow their data changes; they keep [`controller`].
pub fn spec_controller<K>(client: &kube::Client) -> (Controller<K>, ReflectorReady)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
{
    let (reader, stream, ready) = tracked_watch::<K>(client);
    let stream = spec_changes(stream).touched_objects();
    (Controller::for_stream(stream, reader), ready)
}

/// What a reconcile can observe change on an object short of its spec:
/// generation stands in for the spec itself.
pub(crate) fn spec_change_key<K: Resource>(obj: &K) -> u64 {
    use std::hash::{Hash, Hasher};
    let meta = obj.meta();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    meta.generation.hash(&mut h);
    meta.deletion_timestamp.is_some().hash(&mut h);
    if let Some(labels) = meta.labels.as_ref() {
        for (k, v) in labels.iter() {
            (k, v).hash(&mut h);
        }
    }
    if let Some(annotations) = meta.annotations.as_ref() {
        for (k, v) in annotations.iter() {
            (k, v).hash(&mut h);
        }
    }
    h.finish()
}

/// Drop `Apply`/`InitApply` events whose [`spec_change_key`] matches the last
/// one seen for the object; pass everything else (deletes, init markers,
/// errors) through. Deletes forget the object so a recreate is a change.
pub fn spec_changes<K, S>(
    stream: S,
) -> impl futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>>
where
    K: Resource<DynamicType = ()> + 'static,
    S: futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>>,
{
    let mut seen: std::collections::HashMap<ObjectRef<K>, u64> = std::collections::HashMap::new();
    stream.filter_map(move |item| {
        let keep = match &item {
            Ok(watcher::Event::Apply(obj)) | Ok(watcher::Event::InitApply(obj)) => {
                let key = spec_change_key(obj);
                seen.insert(ObjectRef::from_obj(obj), key) != Some(key)
            }
            Ok(watcher::Event::Delete(obj)) => {
                seen.remove(&ObjectRef::from_obj(obj));
                true
            }
            _ => true,
        };
        futures::future::ready(keep.then_some(item))
    })
}

/// Run `ctrl` for `kind` with explicit shutdown cancellation and return both
/// its reflector store and task [`tokio::task::JoinHandle`].
pub fn spawn_with_sync_shutdown<K, R, Fut>(
    kind: &'static str,
    ctrl: Controller<K>,
    reconcile: R,
    ctx: Arc<ReconcileContext>,
    gone: Option<Gone>,
    sync: ControllerSync,
    shutdown: crate::shutdown::LeaderShutdown,
) -> (Store<K>, tokio::task::JoinHandle<()>)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
    R: Fn(Arc<K>, Arc<ReconcileContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Action, ReconcileError>> + Send + 'static,
{
    let reader = ctrl.store();
    let sync_for_shutdown = sync.clone();
    let graceful_trigger = shutdown.graceful_token();
    let ctrl = ctrl.graceful_shutdown_on(async move {
        graceful_trigger.cancelled().await;
    });

    let sync_for_timed = sync.clone();
    let timed = move |obj: Arc<K>, ctx: Arc<ReconcileContext>| {
        let sync = sync_for_timed.clone();
        let tracked = if sync.is_tracking() {
            Some(((obj.namespace(), obj.name_any()), sync.next_tick()))
        } else {
            None
        };
        let started = Instant::now();
        let label = format!("{}/{}", obj.namespace().unwrap_or_default(), obj.name_any());
        let fut = reconcile(obj, ctx);
        async move {
            let result = fut.await;
            let took = started.elapsed();
            STATS.record(kind, took, result.is_err());
            if took > SLOW_RECONCILE {
                log::warn!("{kind} {label}: reconcile took {took:?}");
            }
            if let Some((key, started_tick)) = tracked
                && (result.is_ok() || result.as_ref().is_err_and(is_not_found))
            {
                sync.record_settled(key, started_tick);
            }
            result
        }
    };

    let gone_for_errors = gone.clone();
    let error_policy =
        move |obj: Arc<K>, err: &ReconcileError, ctx: Arc<ReconcileContext>| -> Action {
            if is_not_found(err) {
                if let Some(evict) = gone_for_errors.as_ref()
                    && evict(&ctx.store, obj.namespace().as_deref(), &obj.name_any())
                {
                    log::info!(
                        "{kind} {}/{}: removed from store (object deleted)",
                        obj.namespace().unwrap_or_default(),
                        obj.name_any()
                    );
                }
                return Action::await_change();
            }
            log::warn!(
                "{kind} {}/{}: reconcile failed: {err}; requeue in {ERROR_REQUEUE:?}",
                obj.namespace().unwrap_or_default(),
                obj.name_any()
            );
            Action::requeue(ERROR_REQUEUE)
        };

    let store = Arc::clone(&ctx.store);
    let sync_for_stream = sync.clone();
    let handle = tokio::spawn(async move {
        let _closed_guard = ControllerTaskDropGuard {
            sync: sync_for_stream.clone(),
        };
        let mut run_fut = std::pin::pin!(ctrl.run(timed, error_policy, ctx).for_each(move |res| {
            let store = Arc::clone(&store);
            let gone = gone.clone();
            let sync = sync_for_stream.clone();
            async move {
                match res {
                    Ok(o) => log::debug!("reconciled {kind}: {:?}", o),
                    Err(kube::runtime::controller::Error::ObjectNotFound(obj_ref)) => {
                        let tick = sync.is_tracking().then(|| sync.next_tick());
                        if let Some(evict) = gone.as_ref()
                            && evict(&store, obj_ref.namespace.as_deref(), &obj_ref.name)
                        {
                            log::info!(
                                "{kind} {}/{}: removed from store (object deleted)",
                                obj_ref.namespace.as_deref().unwrap_or_default(),
                                obj_ref.name
                            );
                        }
                        if let Some(tick) = tick {
                            sync.record_settled((obj_ref.namespace, obj_ref.name), tick);
                        }
                    }
                    Err(e) => log::warn!("{kind} controller error: {e:?}"),
                }
            }
        }));
        tokio::select! {
            biased;
            _ = shutdown.forceful_cancelled() => {
                log::info!("{kind} controller aborting (involuntary leadership shutdown)");
            }
            _ = &mut run_fut => {
                log::info!("{kind} controller stopped cleanly");
            }
            _ = async {
                shutdown.graceful_cancelled().await;
                // If the reflector store never completed initial sync (e.g. an
                // uninstalled optional CRD or SIGTERM during startup), kube-runtime's
                // Runner remains blocked waiting for initial store readiness because
                // `TakeUntil` keeps the reflector Writer alive. Reading our own
                // watch-backed ReflectorReady flag avoids touching kube-runtime's
                // shared oneshot while guaranteeing zero reconciliations were started
                // or can start because TakeUntil checks the trigger before polling
                // the inner stream in this same task.
                if !sync_for_shutdown.is_reflector_ready() {
                    return;
                }
                std::future::pending::<()>().await;
            } => {
                log::info!("{kind} controller stopped cleanly before initial store sync");
            }
        }
    });

    (reader, handle)
}

/// Run `ctrl` for `kind` with explicit shutdown cancellation and return its
/// reflector store, [`ControllerSync`], and task [`tokio::task::JoinHandle`].
pub fn spawn_shutdown<K, R, Fut>(
    kind: &'static str,
    ctrl: Controller<K>,
    ready: ReflectorReady,
    reconcile: R,
    ctx: Arc<ReconcileContext>,
    gone: Option<Gone>,
    shutdown: crate::shutdown::LeaderShutdown,
) -> (Store<K>, ControllerSync, tokio::task::JoinHandle<()>)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
    R: Fn(Arc<K>, Arc<ReconcileContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Action, ReconcileError>> + Send + 'static,
{
    let sync = ControllerSync::new(kind, ctrl.store(), ready, false);
    let (reader, handle) =
        spawn_with_sync_shutdown(kind, ctrl, reconcile, ctx, gone, sync.clone(), shutdown);
    (reader, sync, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gone_map_removes_the_key_and_reports_it() {
        let store = ConfigStore::new();
        let key = NamespacedName {
            namespace: "ns".into(),
            name: "r".into(),
        };
        store.http_routes.insert(
            key.clone(),
            crate::store::HTTPRouteState {
                namespace: "ns".into(),
                hostnames: vec![],
                parent_refs: vec![],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        let evict = gone_map(|s| &s.http_routes);
        assert!(evict(&store, Some("ns"), "r"));
        assert!(store.http_routes.is_empty());
        assert!(
            !evict(&store, Some("ns"), "r"),
            "second eviction is a no-op"
        );
    }

    fn gateway(generation: i64, programmed: &str) -> crate::gateway_types::Gateway {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        let mut gw = crate::gateway_types::Gateway::new("gw", Default::default());
        gw.metadata = ObjectMeta {
            name: Some("gw".into()),
            namespace: Some("ns".into()),
            generation: Some(generation),
            ..Default::default()
        };
        gw.status = Some(serde_json::from_value(serde_json::json!({
            "conditions": [{"type": "Programmed", "status": programmed, "reason": "x", "message": "", "lastTransitionTime": "2026-09-10T00:00:00Z"}]
        }))
        .expect("status"));
        gw
    }

    fn passed(events: Vec<watcher::Event<crate::gateway_types::Gateway>>) -> Vec<String> {
        futures::executor::block_on(async {
            spec_changes(futures::stream::iter(events.into_iter().map(Ok)))
                .map(|e| match e.expect("no errors") {
                    watcher::Event::Apply(o) => {
                        format!("apply gen={}", o.metadata.generation.unwrap_or(0))
                    }
                    watcher::Event::InitApply(o) => {
                        format!("init-apply gen={}", o.metadata.generation.unwrap_or(0))
                    }
                    watcher::Event::Delete(_) => "delete".to_string(),
                    watcher::Event::Init => "init".to_string(),
                    watcher::Event::InitDone => "init-done".to_string(),
                })
                .collect()
                .await
        })
    }

    /// The controller's own status write comes back on the watch as an Apply
    /// with the same generation: it must not cost a reconcile. A spec change
    /// (generation bump) must.
    #[test]
    fn spec_changes_drops_status_only_applies_and_keeps_spec_changes() {
        use watcher::Event::*;
        let got = passed(vec![
            Init,
            InitApply(gateway(1, "False")),
            InitDone,
            Apply(gateway(1, "True")),  // our Programmed write echoed back
            Apply(gateway(1, "True")),  // attachedRoutes bump, still generation 1
            Apply(gateway(2, "True")),  // user edited the spec
            Apply(gateway(2, "False")), // status only again
        ]);
        assert_eq!(
            got,
            vec!["init", "init-apply gen=1", "init-done", "apply gen=2"]
        );
    }

    /// Labels and annotations are read by reconcilers, so a change to either
    /// passes even at the same generation; a delete always passes and forgets
    /// the object so that a recreate at the same generation is seen.
    #[test]
    fn spec_changes_keeps_metadata_changes_and_deletes() {
        use watcher::Event::*;
        let mut relabelled = gateway(1, "True");
        relabelled.metadata.labels = Some(
            [("team".to_string(), "a".to_string())]
                .into_iter()
                .collect(),
        );
        let mut annotated = gateway(1, "True");
        annotated.metadata.annotations = Some(
            [("note".to_string(), "b".to_string())]
                .into_iter()
                .collect(),
        );
        let mut deleting = gateway(1, "True");
        deleting.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::now(),
            ));
        let got = passed(vec![
            Apply(gateway(1, "True")),
            Apply(relabelled),
            Apply(annotated),
            Apply(deleting),
            Delete(gateway(1, "True")),
            Apply(gateway(1, "True")), // recreated at generation 1
        ]);
        assert_eq!(
            got,
            vec![
                "apply gen=1",
                "apply gen=1",
                "apply gen=1",
                "apply gen=1",
                "delete",
                "apply gen=1"
            ]
        );
    }

    #[test]
    fn stats_render_prometheus_text_per_kind() {
        let stats = ReconcileStats::default();
        stats.record("HTTPRoute", Duration::from_millis(10), false);
        stats.record("HTTPRoute", Duration::from_millis(30), true);
        stats.record("Gateway", Duration::from_millis(5), false);
        let text = stats.render();
        assert!(text.contains("minkgw_controller_reconciles_total{kind=\"HTTPRoute\"} 2"));
        assert!(text.contains("minkgw_controller_reconcile_errors_total{kind=\"HTTPRoute\"} 1"));
        assert!(text.contains("minkgw_controller_reconcile_errors_total{kind=\"Gateway\"} 0"));
        assert!(text.contains(
            "minkgw_controller_reconcile_duration_seconds_sum{kind=\"HTTPRoute\"} 0.040000"
        ));
        assert!(text.contains(
            "minkgw_controller_reconcile_duration_seconds_max{kind=\"HTTPRoute\"} 0.030000"
        ));
        // Kinds are sorted for stable scrapes.
        assert!(text.find("kind=\"Gateway\"").unwrap() < text.find("kind=\"HTTPRoute\"").unwrap());
    }

    #[test]
    fn cache_then_stores_the_object_before_naming_dependents() {
        use crate::gateway_types::BackendTLSPolicy;
        use k8s_openapi::api::core::v1::ConfigMap;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let seen_by_dependents = Arc::clone(&store);
        let mapper = cache_then::<ConfigMap, BackendTLSPolicy, _>(
            Arc::clone(&store),
            crate::reconcilers::configmap::reconcile_configmap_inner,
            move |cm: &ConfigMap| {
                let key = NamespacedName {
                    namespace: "ns".into(),
                    name: "ca".into(),
                };
                let cached = seen_by_dependents
                    .config_maps
                    .get(&key)
                    .expect("cached before fan-out");
                assert_eq!(cached.data.get("ca.crt").map(String::as_str), Some("NEW"));
                assert_eq!(cm.metadata.name.as_deref(), Some("ca"));
                vec![ObjectRef::new("policy").within("ns")]
            },
        );
        let refs = mapper(ConfigMap {
            metadata: ObjectMeta {
                name: Some("ca".into()),
                namespace: Some("ns".into()),
                ..Default::default()
            },
            data: Some(
                [("ca.crt".to_string(), "NEW".to_string())]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        });
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, "policy");
    }

    #[test]
    fn not_found_is_the_only_eviction_error() {
        let api_error = |code: u16, reason: &str| {
            ReconcileError::Kube(kube::Error::Api(
                serde_json::from_value(serde_json::json!({
                    "status": "Failure",
                    "message": reason,
                    "reason": reason,
                    "code": code,
                }))
                .unwrap(),
            ))
        };
        assert!(is_not_found(&api_error(404, "NotFound")));
        assert!(!is_not_found(&api_error(409, "Conflict")));
        assert!(!is_not_found(&ReconcileError::MissingField("x".into())));
    }

    fn dummy_test_client() -> kube::Client {
        let svc = tower::service_fn(|req: http::Request<kube::client::Body>| async move {
            panic!(
                "unexpected HTTP request in registry test: {} {}",
                req.method(),
                req.uri().path()
            );
            #[allow(unreachable_code)]
            Ok::<http::Response<kube::client::Body>, std::convert::Infallible>(http::Response::new(
                kube::client::Body::empty(),
            ))
        });
        kube::Client::new(svc, "default")
    }

    #[tokio::test]
    async fn concurrent_promotion_prune_and_controller_all_wake_on_empty_init_done() {
        use crate::gateway_types::Gateway;
        use futures::SinkExt;

        let (reader, writer) = reflector::store::<Gateway>();
        let (mut event_tx, event_rx) =
            futures::channel::mpsc::unbounded::<Result<watcher::Event<Gateway>, watcher::Error>>();
        let (tracked, ready) = track_reflector_ready(reflector::reflector(writer, event_rx));
        let ctrl = Controller::for_stream(tracked.touched_objects(), reader);

        let shutdown = crate::shutdown::LeaderShutdown::new();
        let (reconciled_tx, mut reconciled_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let (_reader, sync, ctrl_handle) = spawn_shutdown(
            "Gateway",
            ctrl,
            ready.clone(),
            move |obj: Arc<Gateway>, _ctx: Arc<ReconcileContext>| {
                let tx = reconciled_tx.clone();
                async move {
                    let _ = tx.send(obj.name_any());
                    Ok(Action::await_change())
                }
            },
            Arc::new(ReconcileContext {
                store: Arc::new(ConfigStore::new()),
                client: dummy_test_client(),
            }),
            None,
            shutdown.clone(),
        );

        let sync_promo = sync.clone();
        let promo_task = tokio::spawn(async move { sync_promo.wait_reflector_ready().await });
        let prune_ready = sync.reflector_ready();
        let prune_task = tokio::spawn(async move { prune_ready.wait_until_ready().await });

        tokio::time::sleep(Duration::from_millis(20)).await;

        event_tx.send(Ok(watcher::Event::Init)).await.unwrap();
        event_tx.send(Ok(watcher::Event::InitDone)).await.unwrap();

        let initial_keys = tokio::time::timeout(Duration::from_secs(1), promo_task)
            .await
            .expect("promotion task must wake on empty InitDone")
            .unwrap()
            .expect("promotion must succeed");
        assert!(initial_keys.is_empty());

        tokio::time::timeout(Duration::from_secs(1), prune_task)
            .await
            .expect("prune task must wake on empty InitDone")
            .unwrap()
            .expect("prune must succeed");

        let gw: Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "namespace": "default", "name": "gw-next" },
            "spec": { "gatewayClassName": "minkgw", "listeners": [] }
        }))
        .unwrap();
        event_tx.send(Ok(watcher::Event::Apply(gw))).await.unwrap();

        let reconciled = tokio::time::timeout(Duration::from_secs(1), reconciled_rx.recv())
            .await
            .expect("kube-runtime Runner must wake after InitDone and reconcile Apply")
            .expect("reconcile channel must remain open");
        assert_eq!(reconciled, "gw-next");

        shutdown.cancel_graceful();
        tokio::time::timeout(Duration::from_secs(1), ctrl_handle)
            .await
            .expect("controller handle must stop on graceful shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn reflector_ready_propagates_writer_closed_before_init_done() {
        use crate::gateway_types::Gateway;

        let (reader, writer) = reflector::store::<Gateway>();
        let (event_tx, event_rx) =
            futures::channel::mpsc::unbounded::<Result<watcher::Event<Gateway>, watcher::Error>>();
        let (tracked, ready) = track_reflector_ready(reflector::reflector(writer, event_rx));
        let ctrl = Controller::for_stream(tracked.touched_objects(), reader);

        let shutdown = crate::shutdown::LeaderShutdown::new();
        let (_reader, sync, ctrl_handle) = spawn_shutdown(
            "Gateway",
            ctrl,
            ready.clone(),
            move |_obj: Arc<Gateway>, _ctx: Arc<ReconcileContext>| async {
                Ok(Action::await_change())
            },
            Arc::new(ReconcileContext {
                store: Arc::new(ConfigStore::new()),
                client: dummy_test_client(),
            }),
            None,
            shutdown.clone(),
        );

        let sync_promo = sync.clone();
        let promo_task = tokio::spawn(async move { sync_promo.wait_reflector_ready().await });
        let prune_task = tokio::spawn(async move { ready.wait_until_ready().await });

        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(event_tx);

        let promo_res = tokio::time::timeout(Duration::from_secs(1), promo_task)
            .await
            .expect("promotion task must wake when reflector closes")
            .unwrap();
        assert_eq!(promo_res, Err(SyncError::ReflectorClosed("Gateway")));

        let prune_res = tokio::time::timeout(Duration::from_secs(1), prune_task)
            .await
            .expect("prune task must wake when reflector closes")
            .unwrap();
        assert_eq!(prune_res, Err(ReflectorClosedError));

        shutdown.cancel_forceful();
        tokio::time::timeout(Duration::from_secs(1), ctrl_handle)
            .await
            .expect("controller handle must stop")
            .unwrap();
    }

    #[tokio::test]
    async fn reflector_ready_remains_ready_across_watch_error_and_relist() {
        use crate::gateway_types::Gateway;
        use futures::SinkExt;

        let (_reader, writer) = reflector::store::<Gateway>();
        let (mut event_tx, event_rx) =
            futures::channel::mpsc::unbounded::<Result<watcher::Event<Gateway>, watcher::Error>>();
        let (tracked, ready) = track_reflector_ready(reflector::reflector(writer, event_rx));
        let driver = tokio::spawn(tracked.for_each(|_| futures::future::ready(())));

        assert!(!ready.is_ready());
        let pre_ready = ready.clone();
        let pre_wait = tokio::spawn(async move { pre_ready.wait_until_ready().await });

        event_tx.send(Ok(watcher::Event::Init)).await.unwrap();
        event_tx.send(Ok(watcher::Event::InitDone)).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), pre_wait)
            .await
            .expect("pre-existing waiter must resolve after InitDone")
            .unwrap()
            .unwrap();
        assert!(ready.is_ready());

        // Watch error followed by a fresh Init/InitDone relist must never revert readiness.
        event_tx
            .send(Err(watcher::Error::NoResourceVersion))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(ready.is_ready());

        event_tx.send(Ok(watcher::Event::Init)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(ready.is_ready());

        event_tx.send(Ok(watcher::Event::InitDone)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(ready.is_ready());
        tokio::time::timeout(Duration::from_secs(1), ready.wait_until_ready())
            .await
            .expect("post-relist waiter must return immediately")
            .unwrap();

        drop(event_tx);
        let _ = driver.await;
    }

    #[tokio::test]
    async fn graceful_shutdown_waits_after_init_done_and_exits_immediately_before_init_done() {
        use crate::gateway_types::Gateway;
        use futures::SinkExt;

        // 1. Before InitDone: graceful shutdown exits promptly via !is_reflector_ready() guard.
        let (reader_pre, writer_pre) = reflector::store::<Gateway>();
        let (_tx_pre, rx_pre) =
            futures::channel::mpsc::unbounded::<Result<watcher::Event<Gateway>, watcher::Error>>();
        let (tracked_pre, ready_pre) =
            track_reflector_ready(reflector::reflector(writer_pre, rx_pre));
        let ctrl_pre = Controller::for_stream(tracked_pre.touched_objects(), reader_pre);
        let shutdown_pre = crate::shutdown::LeaderShutdown::new();
        let sync_pre = ControllerSync::new("Gateway", ctrl_pre.store(), ready_pre, false);
        let (_r_pre, handle_pre) = spawn_with_sync_shutdown(
            "Gateway",
            ctrl_pre,
            move |_obj: Arc<Gateway>, _ctx: Arc<ReconcileContext>| async {
                Ok(Action::await_change())
            },
            Arc::new(ReconcileContext {
                store: Arc::new(ConfigStore::new()),
                client: dummy_test_client(),
            }),
            None,
            sync_pre.clone(),
            shutdown_pre.clone(),
        );
        assert!(!sync_pre.is_reflector_ready());
        shutdown_pre.cancel_graceful();
        tokio::time::timeout(Duration::from_secs(1), handle_pre)
            .await
            .expect("graceful shutdown before InitDone must exit promptly")
            .unwrap();

        // 2. After InitDone with an in-flight reconcile: graceful shutdown waits until it finishes.
        let (reader_post, writer_post) = reflector::store::<Gateway>();
        let (mut tx_post, rx_post) =
            futures::channel::mpsc::unbounded::<Result<watcher::Event<Gateway>, watcher::Error>>();
        let (tracked_post, ready_post) =
            track_reflector_ready(reflector::reflector(writer_post, rx_post));
        let ctrl_post = Controller::for_stream(tracked_post.touched_objects(), reader_post);
        let shutdown_post = crate::shutdown::LeaderShutdown::new();
        let sync_post = ControllerSync::new("Gateway", ctrl_post.store(), ready_post, false);

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
        let release_slot = Arc::new(Mutex::new(Some(release_rx)));

        let (_r_post, handle_post) = spawn_with_sync_shutdown(
            "Gateway",
            ctrl_post,
            move |_obj: Arc<Gateway>, _ctx: Arc<ReconcileContext>| {
                let entered = entered_slot.lock().unwrap().take();
                let release = release_slot.lock().unwrap().take();
                async move {
                    if let Some(tx) = entered {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release {
                        let _ = rx.await;
                    }
                    Ok(Action::await_change())
                }
            },
            Arc::new(ReconcileContext {
                store: Arc::new(ConfigStore::new()),
                client: dummy_test_client(),
            }),
            None,
            sync_post.clone(),
            shutdown_post.clone(),
        );

        let gw: Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "namespace": "default", "name": "gw-drain" },
            "spec": { "gatewayClassName": "minkgw", "listeners": [] }
        }))
        .unwrap();
        tx_post.send(Ok(watcher::Event::Init)).await.unwrap();
        tx_post
            .send(Ok(watcher::Event::InitApply(gw)))
            .await
            .unwrap();
        tx_post.send(Ok(watcher::Event::InitDone)).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("reconcile must start after InitDone")
            .unwrap();
        assert!(sync_post.is_reflector_ready());

        shutdown_post.cancel_graceful();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !handle_post.is_finished(),
            "graceful shutdown after InitDone must wait for in-flight reconcile"
        );

        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), handle_post)
            .await
            .expect("controller must exit promptly once in-flight reconcile finishes")
            .unwrap();
    }
}
