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
use kube::core::{DeserializeGuard, error_boundary::InvalidObject};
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

/// Object-shaped eviction helper for [`watch_cache_then`] on kinds whose
/// [`ConfigStore`] eviction takes a [`NamespacedName`].
pub fn evict_by_key<O, F>(obj: &O, evict: F) -> bool
where
    O: Resource,
    F: FnOnce(&NamespacedName) -> bool,
{
    let Some(name) = obj.meta().name.as_deref() else {
        return false;
    };
    evict(&NamespacedName {
        namespace: obj.meta().namespace.clone().unwrap_or_default(),
        name: name.to_string(),
    })
}

/// Update `store` from a raw watch event stream before emitting dependent
/// `ObjectRef<K>`s for `Controller::reconcile_on`.
///
/// Dependents (a BackendTLSPolicy reading a CA ConfigMap, a Gateway reading a
/// client-cert Secret or dataplane EndpointSlice) resolve their references from
/// the store, and the controller that owns the cache runs on its own schedule.
/// Unlike `Controller::watches` (which decodes via `touched_objects` and passes
/// deleted objects with `deletionTimestamp == None` to the same mapper as live
/// objects), inspecting `watcher::Event` runs `cache` on `Apply`/`InitApply`
/// and `evict` on `Delete`, so a late delete event on a dependent watch cannot
/// resurrect an already-evicted entry (#66).
pub fn cache_then_events<O, K, S, D>(
    stream: S,
    store: Arc<ConfigStore>,
    cache: fn(&O, &ConfigStore) -> Result<(), ReconcileError>,
    evict: fn(&O, &ConfigStore) -> bool,
    dependents: D,
) -> impl futures::Stream<Item = ObjectRef<K>> + Send + 'static
where
    O: Resource + Send + Sync + 'static,
    K: Resource<DynamicType = ()> + 'static,
    S: futures::Stream<Item = Result<watcher::Event<O>, watcher::Error>> + Send + 'static,
    D: Fn(&O) -> Vec<ObjectRef<K>> + Send + Sync + 'static,
{
    stream
        .filter_map(move |item| {
            let refs = match item {
                Ok(watcher::Event::Apply(obj)) | Ok(watcher::Event::InitApply(obj)) => {
                    // The only failure is missing metadata, and such an object has no
                    // dependents to name either.
                    let _ = cache(&obj, &store);
                    dependents(&obj)
                }
                Ok(watcher::Event::Delete(obj)) => {
                    evict(&obj, &store);
                    dependents(&obj)
                }
                Ok(watcher::Event::Init | watcher::Event::InitDone) => Vec::new(),
                Err(e) => {
                    log::warn!("dependent watch error: {e}");
                    Vec::new()
                }
            };
            futures::future::ready((!refs.is_empty()).then_some(refs))
        })
        .flat_map(futures::stream::iter)
}

/// Watch `api` with default backoff, running `cache` on apply and `evict` on
/// delete before emitting dependent `ObjectRef<K>`s to `Controller::reconcile_on` (#66).
/// Each object goes through `trim` first.
pub fn watch_cache_then<O, K, D>(
    api: Api<O>,
    trim: Option<Trim<'_, O>>,
    store: Arc<ConfigStore>,
    cache: fn(&O, &ConfigStore) -> Result<(), ReconcileError>,
    evict: fn(&O, &ConfigStore) -> bool,
    dependents: D,
) -> impl futures::Stream<Item = ObjectRef<K>> + Send + 'static
where
    O: Resource<DynamicType = ()> + Clone + Debug + DeserializeOwned + Send + Sync + 'static,
    K: Resource<DynamicType = ()> + 'static,
    D: Fn(&O) -> Vec<ObjectRef<K>> + Send + Sync + 'static,
{
    let stream = watcher(api, watch_config(trim))
        .modify(trimming(trim))
        .default_backoff();
    cache_then_events(stream, store, cache, evict, dependents)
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

/// Turn an event for an object that this version may be unable to read, such as
/// one with a value of a newer CRD, into an event for one that it can read. One
/// unreadable object would otherwise make each list of its kind fail, so that the
/// watch never becomes ready. A version that cannot be read is left out: the last
/// one in `known`, if any, stays until the object is deleted. A list replaces
/// what is known, so it gets that last one again.
pub(crate) fn readable_event<K>(
    event: watcher::Event<DeserializeGuard<K>>,
    known: &Store<K>,
) -> Option<watcher::Event<K>>
where
    K: Resource<DynamicType = ()> + Clone + 'static,
{
    let last_known = |unreadable: InvalidObject| {
        let name = unreadable.metadata.name.as_deref().unwrap_or_default();
        let mut key = ObjectRef::new(name);
        key.namespace = unreadable.metadata.namespace;
        let last = known.get(&key)?;
        // Another object can have the name by now.
        (last.meta().uid == unreadable.metadata.uid).then(|| K::clone(&last))
    };
    let report = |unreadable: &InvalidObject| {
        log::error!(
            "ignoring a version of {} {}/{} that cannot be read: {}",
            K::kind(&()),
            unreadable.metadata.namespace.as_deref().unwrap_or_default(),
            unreadable.metadata.name.as_deref().unwrap_or_default(),
            unreadable.error
        );
    };
    Some(match event {
        watcher::Event::Apply(object) => watcher::Event::Apply(object.0.inspect_err(report).ok()?),
        watcher::Event::InitApply(object) => {
            let object = object.0.inspect_err(report);
            watcher::Event::InitApply(object.map_or_else(last_known, Some)?)
        }
        watcher::Event::Delete(object) => {
            watcher::Event::Delete(object.0.map_or_else(last_known, Some)?)
        }
        watcher::Event::Init => watcher::Event::Init,
        watcher::Event::InitDone => watcher::Event::InitDone,
    })
}

/// Objects per page of a list whose objects are trimmed. Such an object can have
/// 1 MiB that is not kept, and a whole page is in memory before the first of its
/// objects is trimmed.
const TRIMMED_PAGE_SIZE: u32 = 20;

/// Removes what nothing reads from an object, before it is kept in memory. The
/// second argument is the namespace of the controller.
pub type TrimFn<K> = fn(&mut K, &str);

/// A [`TrimFn`] with the namespace of the controller.
pub type Trim<'a, K> = (TrimFn<K>, &'a str);

fn trimming<K>(trim: Option<Trim<'_, K>>) -> impl FnMut(&mut K) + Send + use<K> {
    let trim = trim.map(|(trim, namespace)| (trim, namespace.to_string()));
    move |object| {
        if let Some((trim, namespace)) = &trim {
            trim(object, namespace);
        }
    }
}

fn watch_config<K>(trim: Option<Trim<'_, K>>) -> watcher::Config {
    let config = watcher::Config::default();
    match trim {
        Some(_) => config.page_size(TRIMMED_PAGE_SIZE),
        None => config,
    }
}

fn tracked_watch<K>(
    client: &kube::Client,
    trim: Option<Trim<'_, K>>,
) -> (
    Store<K>,
    impl futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>> + Send + 'static,
    ReflectorReady,
)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
{
    let (reader, writer) = reflector::store::<K>();
    let config = watch_config(trim);
    // The guard parses each object twice, so the core kinds, which do not gain
    // values that this version cannot read, do without it.
    let events = if K::group(&()) == "gateway.networking.k8s.io" {
        let known = reader.clone();
        watcher(Api::<DeserializeGuard<K>>::all(client.clone()), config)
            .filter_map(move |event| {
                let event = event.map(|event| readable_event(event, &known)).transpose();
                futures::future::ready(event)
            })
            .left_stream()
    } else {
        watcher(Api::<K>::all(client.clone()), config).right_stream()
    };
    let events = events.modify(trimming(trim));
    let (stream, ready) =
        track_reflector_ready(reflector::reflector(writer, events).default_backoff());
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
/// Each object goes through `trim` before it is kept.
pub fn controller<K>(
    client: &kube::Client,
    trim: Option<Trim<'_, K>>,
) -> (Controller<K>, ReflectorReady)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
{
    let (reader, stream, ready) = tracked_watch(client, trim);
    (
        Controller::for_stream(stream.touched_objects(), reader),
        ready,
    )
}

/// The controller for a Gateway API kind: [`controller`] plus an RV-validated
/// echo filter backed by [`ConfigStore::status_watch_gate`].
///
/// Every status write the controller makes comes straight back on the kind's
/// own watch as an `Apply`, so without filtering each route event cost a
/// second Gateway reconcile that found nothing to do (the attached-routes bench
/// reconciled Gateways about twice per route). Dropping every status-only
/// update blindly is unsound (#65): if another trigger runs the reconciler
/// before our own status write echoes back, the reconciler compares desired
/// status against the stale reflector cache, may skip writing, and the
/// delayed echo would then be dropped permanently.
///
/// Instead, [`spec_changes`] drops an `Apply`/`InitApply` only when
/// [`spec_change_key`] is unchanged **and** `metadata.resourceVersion` equals
/// the RV our most recent reconcile wrote or verified up-to-date. External
/// status edits, timed-out writes, and flip-back races therefore still trigger
/// reconciliation. Core kinds without a status subresource keep [`controller`].
pub fn spec_controller<K>(
    client: &kube::Client,
    store: &Arc<ConfigStore>,
) -> (Controller<K>, ReflectorReady)
where
    K: Resource<DynamicType = ()> + Clone + Debug + Send + Sync + DeserializeOwned + 'static,
{
    let (reader, stream, ready) = tracked_watch::<K>(client, None);
    let stream = spec_changes(stream, Arc::clone(store)).touched_objects();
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

/// Drop `Apply`/`InitApply` events that are uncontested echoes of our own
/// expected status RV (unchanged [`spec_change_key`] and matching
/// `metadata.resourceVersion` in [`ConfigStore::status_watch_gate`]); pass
/// everything else (spec/metadata changes, unexpected status RVs, deletes,
/// init markers, errors) through (#65).
pub fn spec_changes<K, S>(
    stream: S,
    store: Arc<ConfigStore>,
) -> impl futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>>
where
    K: Resource<DynamicType = ()> + 'static,
    S: futures::Stream<Item = Result<watcher::Event<K>, watcher::Error>>,
{
    let mut init_seen: Option<std::collections::HashSet<crate::store::StatusGateKey>> = None;
    stream.filter_map(move |item| {
        let keep = match &item {
            Ok(watcher::Event::Init) => {
                init_seen = Some(std::collections::HashSet::new());
                true
            }
            Ok(watcher::Event::InitApply(obj)) => {
                if let Some(seen) = init_seen.as_mut() {
                    seen.insert(ConfigStore::status_gate_key(obj));
                }
                store.observe_spec_watch_apply(obj)
            }
            Ok(watcher::Event::InitDone) => {
                if let Some(seen) = init_seen.take() {
                    store.prune_spec_watch_gate::<K>(&seen);
                }
                true
            }
            Ok(watcher::Event::Apply(obj)) => store.observe_spec_watch_apply(obj),
            Ok(watcher::Event::Delete(obj)) => {
                store.observe_spec_watch_delete(obj);
                true
            }
            Err(_) => {
                init_seen = None;
                true
            }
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

    /// Routes that this version supports in part, or cannot read at all, do not
    /// keep the controller from seeing the others. What it knows of a route that
    /// it can no longer read stays, also through another list, until that route
    /// is gone.
    #[tokio::test]
    async fn an_unreadable_route_does_not_block_the_watch_of_its_kind() {
        use crate::gateway_types::HTTPRoute;
        use crate::store::HTTPRouteState;
        use kube::client::Body;
        use serde_json::json;

        let route = |name: &str, uid: &str, spec: &serde_json::Value| {
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {
                    "name": name, "namespace": "tenant", "uid": uid, "resourceVersion": "1"
                },
                "spec": spec
            })
        };
        let filter = |filter: serde_json::Value| json!({"rules": [{"filters": [filter]}]});
        let list = |version: &str, items: &[serde_json::Value]| {
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRouteList",
                "metadata": {"resourceVersion": version},
                "items": items
            })
        };
        let empty = json!({});
        let unreadable = json!({"rules": "of a later version"});
        let other_vendor = filter(json!({
            "type": "ExtensionRef",
            "extensionRef": {"group": "example.com", "kind": "Auth", "name": "x"}
        }));
        let new_type = filter(json!({"type": "New", "new": {}}));
        let lists = [
            list(
                "10",
                &[
                    route("good", "a", &empty),
                    route("changed", "b", &empty),
                    route("omitted", "c", &empty),
                    route("replaced", "d", &empty),
                    route("other-vendor", "e", &other_vendor),
                    route("new-type", "f", &new_type),
                    route("unreadable", "g", &unreadable),
                ],
            ),
            list(
                "20",
                &[
                    route("good", "a", &unreadable),
                    route("changed", "b", &unreadable),
                    route("replaced", "other", &unreadable),
                    route("other-vendor", "e", &other_vendor),
                    route("new-type", "f", &new_type),
                    route("unreadable", "g", &unreadable),
                ],
            ),
        ];
        // `good` becomes unreadable, and then the watch has to list again.
        let expired =
            json!({"kind": "Status", "status": "Failure", "reason": "Expired", "code": 410});
        let changes = [
            json!({"type": "MODIFIED", "object": route("good", "a", &unreadable)}),
            json!({"type": "ERROR", "object": expired}),
        ];
        let deleted = [json!({"type": "DELETED", "object": route("good", "a", &unreadable)})];
        let lines = |events: &[serde_json::Value]| -> String {
            events.iter().map(|event| format!("{event}\n")).collect()
        };
        let watches = [lines(&changes), lines(&deleted)];
        let listed = AtomicU64::new(0);
        let api = tower::service_fn(move |req: http::Request<Body>| {
            let query = req.uri().query().unwrap_or_default();
            let body = if !query.contains("watch=true") {
                let n = listed.fetch_add(1, Ordering::Relaxed);
                lists.get(n as usize).map(|list| list.to_string())
            } else if query.contains("resourceVersion=10") {
                Some(watches[0].clone())
            } else if query.contains("resourceVersion=20") {
                Some(watches[1].clone())
            } else {
                None
            };
            async move {
                match body {
                    Some(body) => {
                        let body = Body::from(body.into_bytes());
                        Ok::<_, std::convert::Infallible>(http::Response::new(body))
                    }
                    None => std::future::pending().await,
                }
            }
        });
        let client = kube::Client::new(api, "default");
        let (routes, stream, ready) = tracked_watch::<HTTPRoute>(&client, None);
        let mut stream = std::pin::pin!(stream);
        let store = ConfigStore::new();
        // After each list, what the store has once the routes are pruned.
        let mut kept = Vec::new();
        let events = async {
            loop {
                match stream.next().await.unwrap() {
                    Ok(watcher::Event::InitDone) if kept.is_empty() => {
                        for route in routes.state() {
                            let state = HTTPRouteState {
                                namespace: "tenant".into(),
                                hostnames: vec![],
                                parent_refs: vec![],
                                rules: vec![],
                                generation: 1,
                                creation_timestamp: None,
                            };
                            let key = crate::store::NamespacedName {
                                namespace: "tenant".into(),
                                name: route.name_any(),
                            };
                            store.http_routes.insert(key, state);
                        }
                        kept.push(prune_and_name(&store, &routes));
                    }
                    Ok(watcher::Event::InitDone) => kept.push(prune_and_name(&store, &routes)),
                    Ok(watcher::Event::Delete(route)) => break route.name_any(),
                    _ => {}
                }
            }
        };
        let deleted = tokio::time::timeout(Duration::from_secs(10), events)
            .await
            .ok();
        ready.wait_until_ready().await.unwrap();
        assert_eq!(
            kept,
            [
                "changed good new-type omitted other-vendor replaced",
                "changed good new-type other-vendor",
            ]
        );
        assert_eq!(deleted.as_deref(), Some("good"));
        assert_eq!(
            prune_and_name(&store, &routes),
            "changed new-type other-vendor"
        );
    }

    /// The HTTPRoutes in the store after those that `routes` lacks are pruned.
    fn prune_and_name(
        store: &ConfigStore,
        routes: &Store<crate::gateway_types::HTTPRoute>,
    ) -> String {
        crate::prune::prune_http_routes(store, routes, "minkgw");
        let mut names: Vec<_> = (store.http_routes.iter())
            .map(|route| route.key().name.clone())
            .collect();
        names.sort();
        names.join(" ")
    }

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

    fn gateway(generation: i64, rv: &str, programmed: &str) -> crate::gateway_types::Gateway {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        let mut gw = crate::gateway_types::Gateway::new("gw", Default::default());
        gw.metadata = ObjectMeta {
            name: Some("gw".into()),
            namespace: Some("ns".into()),
            generation: Some(generation),
            resource_version: Some(rv.into()),
            ..Default::default()
        };
        gw.status = Some(serde_json::from_value(serde_json::json!({
            "conditions": [{"type": "Programmed", "status": programmed, "reason": "x", "message": "", "lastTransitionTime": "2026-09-10T00:00:00Z"}]
        }))
        .expect("status"));
        gw
    }

    fn passed(
        store: Arc<ConfigStore>,
        events: Vec<watcher::Event<crate::gateway_types::Gateway>>,
    ) -> Vec<String> {
        futures::executor::block_on(async {
            spec_changes(futures::stream::iter(events.into_iter().map(Ok)), store)
                .map(|e| match e.expect("no errors") {
                    watcher::Event::Apply(o) => {
                        format!(
                            "apply gen={} rv={}",
                            o.metadata.generation.unwrap_or(0),
                            o.metadata.resource_version.as_deref().unwrap_or("")
                        )
                    }
                    watcher::Event::InitApply(o) => {
                        format!(
                            "init-apply gen={} rv={}",
                            o.metadata.generation.unwrap_or(0),
                            o.metadata.resource_version.as_deref().unwrap_or("")
                        )
                    }
                    watcher::Event::Delete(_) => "delete".to_string(),
                    watcher::Event::Init => "init".to_string(),
                    watcher::Event::InitDone => "init-done".to_string(),
                })
                .collect()
                .await
        })
    }

    /// An uncontested echo of our own status write (same generation and matching
    /// `expected_rv`) is dropped; spec changes and unrecognised status RVs pass (#65).
    #[test]
    fn spec_changes_drops_expected_status_echo_and_keeps_spec_and_unexpected_status() {
        use watcher::Event::*;
        let store = Arc::new(ConfigStore::new());
        let g1_rv1 = gateway(1, "1", "False");
        let g1_rv2 = gateway(1, "2", "True");
        let g1_rv3 = gateway(1, "3", "False");
        let g2_rv4 = gateway(2, "4", "True");
        let g2_rv5 = gateway(2, "5", "False");

        assert_eq!(
            passed(Arc::clone(&store), vec![Init, InitApply(g1_rv1), InitDone],),
            vec!["init", "init-apply gen=1 rv=1", "init-done"]
        );

        // Our status patch returned rv=2: its watch echo is dropped.
        store.note_status_written(&g1_rv2);
        assert!(passed(Arc::clone(&store), vec![Apply(g1_rv2)]).is_empty());

        // An unexpected status RV (external edit or timed-out write) must pass.
        assert_eq!(
            passed(Arc::clone(&store), vec![Apply(g1_rv3)]),
            vec!["apply gen=1 rv=3"]
        );

        // A spec edit (generation bump) always passes, even if rv happened to match.
        store.note_status_written(&g2_rv4);
        assert_eq!(
            passed(Arc::clone(&store), vec![Apply(g2_rv4)]),
            vec!["apply gen=2 rv=4"]
        );

        // Subsequent own status write at gen=2 is dropped again.
        store.note_status_written(&g2_rv5);
        assert!(passed(Arc::clone(&store), vec![Apply(g2_rv5)]).is_empty());
    }

    /// #65: flip-back race in both linearizations:
    /// 1. Stale-cache skip runs BEFORE the earlier status echo arrives -> the
    ///    skip resets `expected_rv` to the stale RV, so the echo passes.
    /// 2. The earlier status echo arrives and is suppressed AFTER kube-runtime
    ///    grabbed the stale snapshot -> `note_status_unchanged` detects
    ///    `latest_rv != cached.rv` and requests an immediate requeue.
    #[test]
    fn spec_changes_closes_flip_back_race_in_both_orders() {
        use watcher::Event::*;

        // Order 1: skip runs before watch delivers our earlier status patch (rv=7).
        let store = Arc::new(ConfigStore::new());
        let rv5 = gateway(1, "5", "True");
        let rv7 = gateway(1, "7", "False");
        assert_eq!(
            passed(Arc::clone(&store), vec![InitApply(rv5.clone())]),
            vec!["init-apply gen=1 rv=5"]
        );
        // Step A: reconcile writes status -> server returns rv=7.
        store.note_status_written(&rv7);
        // Step B: next reconcile runs with stale rv=5, desired flipped back -> skips.
        assert!(
            !store.note_status_unchanged(&rv5),
            "watch has not yet moved past rv=5"
        );
        // Step C: watch delivers rv=7 -> must NOT be dropped because expected_rv is 5!
        assert_eq!(
            passed(Arc::clone(&store), vec![Apply(rv7.clone())]),
            vec!["apply gen=1 rv=7"]
        );

        // Order 2: watch delivers rv=7 and suppresses it while reconcile holds stale rv=5.
        let store2 = Arc::new(ConfigStore::new());
        assert_eq!(
            passed(Arc::clone(&store2), vec![InitApply(rv5.clone())]),
            vec!["init-apply gen=1 rv=5"]
        );
        store2.note_status_written(&rv7);
        assert!(
            passed(Arc::clone(&store2), vec![Apply(rv7)]).is_empty(),
            "echo matches expected_rv=7 before stale skip runs"
        );
        assert!(
            store2.note_status_unchanged(&rv5),
            "skip against stale rv=5 must detect latest_rv=7 and requeue"
        );
    }

    /// Back-to-back self-writes ahead of the watch stream suppress both
    /// superseded and final echoes (including coalesced echoes), while a
    /// stale-cache skip clears the queue so subsequent writes still pass.
    #[test]
    fn spec_changes_suppresses_back_to_back_self_writes_and_coalesced_echoes() {
        use watcher::Event::*;
        let rv5 = gateway(1, "5", "True");
        let rv6 = gateway(1, "6", "False");
        let rv7 = gateway(1, "7", "True");
        let rv8 = gateway(1, "8", "True");

        // In-order delivery of two back-to-back self-writes.
        let store = Arc::new(ConfigStore::new());
        assert_eq!(
            passed(Arc::clone(&store), vec![InitApply(rv5.clone())]),
            vec!["init-apply gen=1 rv=5"]
        );
        store.note_status_written(&rv6);
        store.note_status_written(&rv7);
        assert!(
            passed(
                Arc::clone(&store),
                vec![Apply(rv6.clone()), Apply(rv7.clone())]
            )
            .is_empty(),
            "both back-to-back self-writes must be suppressed"
        );
        // Settled RV stays suppressed on relist, and next write trims already-seen rv=7.
        store.note_status_written(&rv8);
        assert!(
            passed(Arc::clone(&store), vec![Apply(rv8.clone())]).is_empty(),
            "next write after catch-up must be suppressed"
        );

        // Coalesced echo (apiserver skips rv=6 and delivers rv=7 directly).
        let store_coalesced = Arc::new(ConfigStore::new());
        assert_eq!(
            passed(Arc::clone(&store_coalesced), vec![InitApply(rv5.clone())]),
            vec!["init-apply gen=1 rv=5"]
        );
        store_coalesced.note_status_written(&rv6);
        store_coalesced.note_status_written(&rv7);
        assert!(
            passed(Arc::clone(&store_coalesced), vec![Apply(rv7.clone())]).is_empty(),
            "coalesced newest self-write must be suppressed"
        );

        // Stale skip invalidates queued self-writes so pending echoes pass.
        let store_skip = Arc::new(ConfigStore::new());
        assert_eq!(
            passed(Arc::clone(&store_skip), vec![InitApply(rv5.clone())]),
            vec!["init-apply gen=1 rv=5"]
        );
        store_skip.note_status_written(&rv6);
        store_skip.note_status_written(&rv7);
        assert!(!store_skip.note_status_unchanged(&rv5));
        assert_eq!(
            passed(Arc::clone(&store_skip), vec![Apply(rv6), Apply(rv7)]),
            vec!["apply gen=1 rv=6", "apply gen=1 rv=7"],
            "stale skip must invalidate earlier queued self-writes"
        );
    }

    /// Labels and annotations are read by reconcilers, so a change to either
    /// passes even at the same generation; a delete always passes and forgets
    /// the object so that a recreate at the same generation is seen.
    #[test]
    fn spec_changes_keeps_metadata_changes_and_deletes() {
        use watcher::Event::*;
        let store = Arc::new(ConfigStore::new());
        let base = gateway(1, "1", "True");
        let mut relabelled = gateway(1, "2", "True");
        relabelled.metadata.labels = Some(
            [("team".to_string(), "a".to_string())]
                .into_iter()
                .collect(),
        );
        let mut annotated = gateway(1, "3", "True");
        annotated.metadata.annotations = Some(
            [("note".to_string(), "b".to_string())]
                .into_iter()
                .collect(),
        );
        let mut deleting = gateway(1, "4", "True");
        deleting.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::now(),
            ));
        // Even if expected_rv matched, metadata/deletion changes and recreate after delete pass.
        store.note_status_written(&relabelled);
        let got = passed(
            Arc::clone(&store),
            vec![
                Apply(base.clone()),
                Apply(relabelled),
                Apply(annotated),
                Apply(deleting),
                Delete(base.clone()),
                Apply(base), // recreated at generation 1
            ],
        );
        assert_eq!(
            got,
            vec![
                "apply gen=1 rv=1",
                "apply gen=1 rv=2",
                "apply gen=1 rv=3",
                "apply gen=1 rv=4",
                "delete",
                "apply gen=1 rv=1"
            ]
        );
    }

    #[test]
    fn spec_changes_prunes_status_watch_gate_on_relist_and_ignores_aborted_init() {
        use watcher::Event::*;
        let store = Arc::new(ConfigStore::new());
        let mk_gw = |name: &str, rv: &str| {
            let mut gw = gateway(1, rv, "True");
            gw.metadata.name = Some(name.into());
            gw
        };
        let keep = mk_gw("gw-keep", "1");
        let gone = mk_gw("gw-gone", "2");
        let keep_key = (
            "gateways".to_string(),
            "ns".to_string(),
            "gw-keep".to_string(),
        );
        let gone_key = (
            "gateways".to_string(),
            "ns".to_string(),
            "gw-gone".to_string(),
        );
        let other_kind_key = (
            "tcproutes".to_string(),
            "ns".to_string(),
            "route-1".to_string(),
        );

        assert!(store.observe_spec_watch_apply(&keep));
        assert!(store.observe_spec_watch_apply(&gone));
        store
            .status_watch_gate
            .insert(other_kind_key.clone(), Default::default());

        // Aborted relist (Err between Init and InitDone) must not prune gw-gone.
        let run =
            |events: Vec<Result<watcher::Event<crate::gateway_types::Gateway>, watcher::Error>>| {
                let s = Arc::clone(&store);
                futures::executor::block_on(async {
                    spec_changes(futures::stream::iter(events), s)
                        .collect::<Vec<_>>()
                        .await
                })
            };
        let _ = run(vec![
            Ok(Init),
            Ok(InitApply(keep.clone())),
            Err(watcher::Error::NoResourceVersion),
            Ok(InitDone),
        ]);
        assert!(store.status_watch_gate.contains_key(&keep_key));
        assert!(store.status_watch_gate.contains_key(&gone_key));
        assert!(store.status_watch_gate.contains_key(&other_kind_key));

        // Completed relist containing only gw-keep prunes gw-gone and preserves other kinds.
        let _ = run(vec![Ok(Init), Ok(InitApply(keep)), Ok(InitDone)]);
        assert!(store.status_watch_gate.contains_key(&keep_key));
        assert!(!store.status_watch_gate.contains_key(&gone_key));
        assert!(store.status_watch_gate.contains_key(&other_kind_key));

        // Empty completed relist prunes gw-keep while preserving other kinds.
        let _ = run(vec![Ok(Init), Ok(InitDone)]);
        assert!(!store.status_watch_gate.contains_key(&keep_key));
        assert!(store.status_watch_gate.contains_key(&other_kind_key));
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

    #[tokio::test]
    async fn cache_then_events_caches_on_apply_and_evicts_on_delete() {
        use crate::gateway_types::{BackendTLSPolicy, Gateway};
        use crate::store::ServiceKey;
        use k8s_openapi::ByteString;
        use k8s_openapi::api::core::v1::{ConfigMap, Secret};
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        use std::collections::BTreeMap;

        // 1. ConfigMap: Apply caches before fan-out; Delete (deletion_timestamp=None)
        // evicts rather than resurrecting, and still wakes dependents.
        let store = Arc::new(ConfigStore::new());
        let cm = ConfigMap {
            metadata: ObjectMeta {
                name: Some("ca".into()),
                namespace: Some("ns".into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([("ca.crt".into(), "NEW".into())])),
            ..Default::default()
        };
        let key = NamespacedName {
            namespace: "ns".into(),
            name: "ca".into(),
        };
        let seen_states = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_for_dep = Arc::clone(&seen_states);
        let store_for_dep = Arc::clone(&store);
        let key_for_dep = key.clone();
        let refs: Vec<ObjectRef<BackendTLSPolicy>> = cache_then_events(
            futures::stream::iter([
                Ok(watcher::Event::Init),
                Ok(watcher::Event::Apply(cm.clone())),
                Ok(watcher::Event::Delete(cm.clone())),
                // Late duplicate Delete after already evicted must not resurrect.
                Ok(watcher::Event::Delete(cm)),
                Ok(watcher::Event::InitDone),
            ]),
            Arc::clone(&store),
            crate::reconcilers::configmap::reconcile_configmap_inner,
            |obj, s| evict_by_key(obj, |k| s.evict_config_map(k)),
            move |_| {
                seen_for_dep.lock().unwrap().push(
                    store_for_dep
                        .config_maps
                        .get(&key_for_dep)
                        .and_then(|v| v.data.get("ca.crt").cloned()),
                );
                vec![ObjectRef::new("policy").within("ns")]
            },
        )
        .collect()
        .await;
        assert_eq!(refs.len(), 3);
        assert_eq!(
            *seen_states.lock().unwrap(),
            vec![Some("NEW".into()), None, None]
        );
        assert!(!store.config_maps.contains_key(&key));

        // 2. Secret: Delete after prior eviction must not resurrect.
        let sec = Secret {
            metadata: ObjectMeta {
                name: Some("tls".into()),
                namespace: Some("ns".into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                "tls.crt".into(),
                ByteString(b"CERT".to_vec()),
            )])),
            ..Default::default()
        };
        let sec_key = NamespacedName {
            namespace: "ns".into(),
            name: "tls".into(),
        };
        let sec_refs: Vec<ObjectRef<Gateway>> = cache_then_events(
            futures::stream::iter([
                Ok(watcher::Event::InitApply(sec.clone())),
                Ok(watcher::Event::Delete(sec)),
            ]),
            Arc::clone(&store),
            crate::reconcilers::secret::reconcile_inner,
            |obj, s| evict_by_key(obj, |k| s.evict_secret(k)),
            |_| vec![ObjectRef::new("gw").within("ns")],
        )
        .collect()
        .await;
        assert_eq!(sec_refs.len(), 2);
        assert!(!store.secrets.contains_key(&sec_key));

        // 3. EndpointSlice: Delete evicts both store.endpoints and endpointslice_service.
        let eps = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("svc-eps".into()),
                namespace: Some("ns".into()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".into(),
                    "svc".into(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".into(),
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
            endpoints: Some(vec![Endpoint {
                addresses: vec!["10.0.0.1".into()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        };
        let eps_refs: Vec<ObjectRef<Gateway>> = cache_then_events(
            futures::stream::iter([
                Ok(watcher::Event::Apply(eps.clone())),
                Ok(watcher::Event::Delete(eps)),
            ]),
            Arc::clone(&store),
            crate::reconcilers::endpointslice::reconcile_endpointslice_inner,
            |obj, s| {
                obj.metadata.name.as_deref().is_some_and(|name| {
                    s.evict_endpointslice(
                        obj.metadata.namespace.as_deref().unwrap_or_default(),
                        name,
                    )
                })
            },
            |_| vec![ObjectRef::new("gw").within("ns")],
        )
        .collect()
        .await;
        assert_eq!(eps_refs.len(), 2);
        assert!(!store.endpoints.contains_key(&ServiceKey {
            namespace: "ns".into(),
            name: "svc".into(),
            port: 8080,
        }));
        assert!(store.endpointslice_service.is_empty());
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
