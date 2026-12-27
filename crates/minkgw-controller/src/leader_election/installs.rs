//! Detects other minkgw installs that serve the same `controllerName`.
//!
//! Each install elects its leader with a Lease in its own namespace, so two
//! installs both have a leader, and these overwrite each other's dataplanes. A
//! controller therefore does not compete for its Lease while the leader of
//! another install is active, and of two active leaders one steps down.
//!
//! Many users may write Leases in their namespace, so a Lease alone proves
//! nothing: it could stop the controller of the cluster. An install only counts
//! if a ClusterRoleBinding of the chart names a ServiceAccount in its namespace,
//! which takes a cluster admin.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::rbac::v1::ClusterRoleBinding;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, ListParams};

use super::{LeaderElector, with_clock_write_timeout};
use crate::clock::MonotonicInstant;
use crate::reconcilers::{CONTROLLER_NAME, controller_name};
use crate::status::api_code;

/// On the Lease of a controller that detects other installs, the
/// `controllerName` that it serves.
const CONTROLLER_NAME_ANNOTATION: &str = "minkgw.dev/controller-name";
/// The `leaseTransitions` that the annotations belong to. Releases up to `0.8.2`
/// keep the annotations when they take a Lease over, but raise that count.
const TRANSITIONS_ANNOTATION: &str = "minkgw.dev/lease-transitions";
/// On a Lease that its holder released to give way to another install.
const YIELDED_ANNOTATION: &str = "minkgw.dev/yielded";

const BINDING_SELECTOR: &str = "app.kubernetes.io/component=controller";
const CHART_LABEL: &str = "helm.sh/chart";
const CHART_PREFIX: &str = "minkgw-";

/// How often a waiting controller and a leader look for other installs.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long an install counts as active after its last sign of life. Its leader
/// may be restarting, and must not lose its place to one that waits.
const ABSENCE_GRACE: Duration = Duration::from_secs(60);

/// Record on `lease`, whose `leaseTransitions` is final, who writes it.
pub(super) fn annotate(lease: &mut Lease, yielded: bool) {
    let transitions = transitions(lease).to_string();
    let annotations = lease.metadata.annotations.get_or_insert_default();
    annotations.insert(CONTROLLER_NAME_ANNOTATION.into(), controller_name().into());
    annotations.insert(TRANSITIONS_ANNOTATION.into(), transitions);
    if yielded {
        annotations.insert(YIELDED_ANNOTATION.into(), "true".into());
    } else {
        annotations.remove(YIELDED_ANNOTATION);
    }
}

fn transitions(lease: &Lease) -> i32 {
    let spec = lease.spec.as_ref();
    spec.and_then(|s| s.lease_transitions).unwrap_or(0)
}

/// The Lease of another install with the same `controllerName`.
#[derive(Debug, Clone, PartialEq)]
struct Rival {
    namespace: String,
    held: bool,
    acquired: Option<Timestamp>,
    renewed: Option<Timestamp>,
    /// Whether that controller also detects other installs. Releases up to
    /// `0.8.2` do not, and never step down.
    detects: bool,
}

impl Rival {
    fn from_lease(namespace: &str, lease: &Lease, controller_name: &str) -> Option<Self> {
        let current = transitions(lease).to_string();
        let annotations = lease
            .metadata
            .annotations
            .as_ref()
            .filter(|a| a.get(TRANSITIONS_ANNOTATION) == Some(&current));
        if annotations.is_some_and(|a| a.contains_key(YIELDED_ANNOTATION)) {
            return None;
        }
        let name = annotations.and_then(|a| a.get(CONTROLLER_NAME_ANNOTATION));
        if name.map_or(CONTROLLER_NAME, String::as_str) != controller_name {
            return None;
        }
        let spec = lease.spec.as_ref()?;
        Some(Self {
            namespace: namespace.to_string(),
            held: spec.holder_identity.as_ref().is_some_and(|h| !h.is_empty()),
            acquired: spec.acquire_time.as_ref().map(|t| t.0),
            renewed: spec.renew_time.as_ref().map(|t| t.0),
            detects: name.is_some(),
        })
    }

    /// Whether this one stays if both are active. Both sides decide from the
    /// same two Leases: the older leader stays.
    fn outranks(&self, own_namespace: &str, own_acquired: Option<Timestamp>) -> bool {
        !self.detects || (self.acquired, self.namespace.as_str()) < (own_acquired, own_namespace)
    }
}

/// The namespaces, other than `own`, that a ClusterRoleBinding of the chart names.
fn installed_in(bindings: &[ClusterRoleBinding], own: &str) -> BTreeSet<String> {
    bindings
        .iter()
        .filter(|binding| {
            let labels = binding.metadata.labels.as_ref();
            let chart = labels.and_then(|labels| labels.get(CHART_LABEL));
            chart.is_some_and(|chart| chart.starts_with(CHART_PREFIX))
        })
        .flat_map(|binding| binding.subjects.iter().flatten())
        .filter(|subject| subject.kind == "ServiceAccount")
        .filter_map(|subject| subject.namespace.clone())
        .filter(|namespace| namespace != own)
        .collect()
}

/// The last look at a rival's Lease.
struct Seen {
    renewed: Option<Timestamp>,
    /// Until when the rival counts as active. On this node's clock, because the
    /// clock behind `renewed` can be wrong by any amount.
    active_until: MonotonicInstant,
}

/// What this controller has seen of the other installs.
pub(super) struct Installs<'a> {
    elector: &'a LeaderElector,
    controller_name: &'a str,
    seen: HashMap<String, Seen>,
    /// The last answer of [`Self::active`].
    last_active: Option<String>,
}

impl<'a> Installs<'a> {
    pub(super) fn new(elector: &'a LeaderElector, controller_name: &'a str) -> Self {
        Self {
            elector,
            controller_name,
            seen: HashMap::new(),
            last_active: None,
        }
    }

    async fn lease(&self, namespace: &str) -> Result<Option<Lease>, kube::Error> {
        let leases: Api<Lease> = Api::namespaced(self.elector.client.clone(), namespace);
        with_clock_write_timeout(
            self.elector.clock.as_ref(),
            "get the Lease of an install",
            leases.get_opt(&self.elector.config.lease_name),
        )
        .await
    }

    async fn rivals(&self) -> Result<Vec<Rival>, kube::Error> {
        let bindings: Api<ClusterRoleBinding> = Api::all(self.elector.client.clone());
        let bindings = with_clock_write_timeout(
            self.elector.clock.as_ref(),
            "list the ClusterRoleBindings of installs",
            bindings.list(&ListParams::default().labels(BINDING_SELECTOR)),
        )
        .await?;
        let mut rivals = Vec::new();
        for namespace in installed_in(&bindings.items, &self.elector.config.namespace) {
            let lease = self.lease(&namespace).await?;
            rivals.extend(
                lease.and_then(|l| Rival::from_lease(&namespace, &l, self.controller_name)),
            );
        }
        Ok(rivals)
    }

    /// Note the state of a rival's Lease. Returns whether it changed since the
    /// last look, which proves that its controller runs.
    fn look(&mut self, rival: &Rival) -> bool {
        let last = self.seen.get(&rival.namespace);
        let changed = last.is_some_and(|last| last.renewed != rival.renewed);
        if changed || last.is_none() {
            let wait = if changed {
                ABSENCE_GRACE
            } else {
                self.first_wait(rival)
            };
            let seen = Seen {
                renewed: rival.renewed,
                active_until: self.elector.clock.now() + wait,
            };
            self.seen.insert(rival.namespace.clone(), seen);
        }
        changed
    }

    /// How long a rival counts as active that was not seen before: until the
    /// grace period after its last renewal, if its clock is right. Its clock can
    /// also be slow, so the holder of a Lease always gets the time to renew it.
    fn first_wait(&self, rival: &Rival) -> Duration {
        let now = self.elector.now_micro_time().0;
        let idle = rival.renewed.map_or(Duration::MAX, |renewed| {
            now.duration_since(renewed)
                .try_into()
                .unwrap_or(Duration::ZERO)
        });
        let least = if rival.held {
            POLL_INTERVAL
        } else {
            Duration::ZERO
        };
        ABSENCE_GRACE.saturating_sub(idle).max(least)
    }

    fn recently_active(&mut self, rival: &Rival) -> bool {
        self.look(rival);
        let now = self.elector.clock.now();
        self.seen
            .get(&rival.namespace)
            .is_some_and(|seen| now < seen.active_until)
    }

    /// The namespace of another install that is active, or was until just now.
    ///
    /// While the API server cannot be asked, the last answer stays valid, and
    /// without one this is an error. Only missing permissions count as no other
    /// install: they must not keep the only one from working.
    pub(super) async fn active(&mut self) -> Result<Option<String>, kube::Error> {
        match self.rivals().await {
            Ok(rivals) => {
                self.last_active = rivals
                    .into_iter()
                    .filter(|rival| self.recently_active(rival))
                    .map(|rival| rival.namespace)
                    .next();
            }
            Err(e) => {
                let refused = api_code(&e) == Some(403);
                if self.last_active.is_none() && !refused {
                    return Err(e);
                }
                log::warn!("cannot look for other minkgw installs: {e}");
                // The other install could not renew its Lease either.
                let active = self.last_active.as_ref();
                if let Some(seen) = active.and_then(|namespace| self.seen.get_mut(namespace)) {
                    seen.active_until = self.elector.clock.now() + ABSENCE_GRACE;
                }
            }
        }
        Ok(self.last_active.clone())
    }

    /// Look for other active leaders until one outranks this one, and return its
    /// namespace. For a leader.
    pub(super) async fn outranked(&mut self) -> String {
        loop {
            match self.outranked_now().await {
                Ok(Some(namespace)) => return namespace,
                Ok(None) => {}
                Err(e) => log::warn!("cannot look for other minkgw installs: {e}"),
            }
            self.elector.clock.sleep(POLL_INTERVAL).await;
        }
    }

    async fn outranked_now(&mut self) -> Result<Option<String>, kube::Error> {
        let rivals = self.rivals().await?;
        // A Lease that changed since the last look has a running leader.
        let leaders: Vec<Rival> = rivals
            .into_iter()
            .filter(|rival| self.look(rival) && rival.held)
            .collect();
        self.elector
            .metrics
            .set_install_conflict(!leaders.is_empty());
        if leaders.is_empty() {
            return Ok(None);
        }

        let own = &self.elector.config.namespace;
        let Some(lease) = self.lease(own).await? else {
            return Ok(None);
        };
        let acquired = lease.spec.and_then(|s| s.acquire_time).map(|t| t.0);
        for rival in leaders {
            if rival.outranks(own, acquired) {
                return Ok(Some(rival.namespace));
            }
            log::error!(
                "another minkgw install in namespace {} also serves controllerName {}; \
                 it has to step down, because this one was first. {ADVICE}",
                rival.namespace,
                self.controller_name
            );
        }
        Ok(None)
    }
}

pub(super) const ADVICE: &str =
    "Remove one of the two installs, or give each its own controller.controllerName";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{MonotonicClock, TokioClock};
    use crate::health::ControllerHealth;
    use crate::leader_election::{LeaderElectionConfig, LeaderMetrics, LeaseTiming};
    use crate::shutdown::wait_for_leader_lost;
    use crate::test_support::{json_response, status_error};
    use kube::client::Body;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;

    const LEASE: &str = "minkgw-controller";

    /// The Leases per namespace, and the namespaces with a ClusterRoleBinding.
    #[derive(Default)]
    struct Cluster {
        leases: BTreeMap<String, Value>,
        installed: BTreeSet<String>,
        forbid_bindings: bool,
        down: bool,
        /// The next list of the bindings times out.
        slow_list: bool,
        version: u64,
    }

    impl Cluster {
        fn answer(&mut self, method: &http::Method, path: &str, body: &[u8]) -> (u16, Value) {
            if self.down {
                return (503, status_error(503, "ServiceUnavailable", "down"));
            }
            if path.ends_with("/clusterrolebindings") {
                if std::mem::take(&mut self.slow_list) {
                    return (408, status_error(408, "Timeout", "slow"));
                }
                if self.forbid_bindings {
                    return (403, status_error(403, "Forbidden", "no"));
                }
                let items: Vec<Value> = self.installed.iter().map(|ns| binding(ns)).collect();
                let kind = "ClusterRoleBindingList";
                let version = "rbac.authorization.k8s.io/v1";
                let list = json!({
                    "apiVersion": version, "kind": kind, "metadata": {}, "items": items
                });
                return (200, list);
            }
            let namespace = path.split('/').nth(5).unwrap().to_string();
            let current = self.leases.get(&namespace);
            if *method == http::Method::GET {
                return match current {
                    Some(lease) => (200, lease.clone()),
                    None => (404, status_error(404, "NotFound", "none")),
                };
            }
            let mut lease: Value = serde_json::from_slice(body).unwrap();
            let version = |lease: &Value| lease["metadata"]["resourceVersion"].clone();
            if current.map_or(Value::Null, version) != version(&lease) {
                return (409, status_error(409, "Conflict", "changed"));
            }
            self.version += 1;
            lease["metadata"]["resourceVersion"] = json!(self.version.to_string());
            self.leases.insert(namespace, lease.clone());
            (200, lease)
        }
    }

    fn binding(namespace: &str) -> Value {
        json!({
            "metadata": { "name": namespace, "labels": { "helm.sh/chart": "minkgw-0.8.2" } },
            "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "c" },
            "subjects": [{ "kind": "ServiceAccount", "name": "c", "namespace": namespace }]
        })
    }

    /// A cluster and the clock that all its nodes share.
    #[derive(Clone)]
    struct World {
        cluster: Arc<Mutex<Cluster>>,
        clock: Arc<TokioClock>,
        origin: Timestamp,
    }

    impl World {
        fn new(installed: &[&str]) -> Self {
            Self {
                cluster: Arc::new(Mutex::new(Cluster {
                    installed: installed.iter().map(ToString::to_string).collect(),
                    ..Default::default()
                })),
                clock: Arc::new(TokioClock::new()),
                origin: "2026-01-01T00:00:00Z".parse().unwrap(),
            }
        }

        fn elector(&self, namespace: &str, identity: &str) -> LeaderElector {
            let cluster = Arc::clone(&self.cluster);
            let api = tower::service_fn(move |req: http::Request<Body>| {
                let cluster = Arc::clone(&cluster);
                async move {
                    let (method, path) = (req.method().clone(), req.uri().path().to_string());
                    let body = req.into_body().collect_bytes().await.unwrap();
                    let answer = cluster.lock().unwrap().answer(&method, &path, &body);
                    json_response(answer.0, &answer.1)
                }
            });
            LeaderElector::with_clock(
                kube::Client::new(api, "default"),
                LeaderElectionConfig {
                    lease_name: LEASE.into(),
                    namespace: namespace.into(),
                    identity: identity.into(),
                    pod_name: None,
                    pod_selector: None,
                },
                LeaseTiming::default(),
                Arc::new(LeaderMetrics::default()),
                Arc::clone(&self.clock) as _,
                Some(self.origin),
            )
            .detect_other_installs(CONTROLLER_NAME)
        }

        /// A Lease as the controller of `namespace` last renewed it, `age`
        /// seconds ago. `name` is `None` for releases up to 0.8.2.
        fn put_lease(&self, namespace: &str, name: Option<&str>, holder: &str, age: u64) {
            let now = self.origin + self.clock.now().as_duration();
            let renewed = (now - Duration::from_secs(age)).to_string();
            let annotations = name.map(
                |name| json!({ CONTROLLER_NAME_ANNOTATION: name, TRANSITIONS_ANNOTATION: "0" }),
            );
            let lease = json!({
                "metadata": { "name": LEASE, "annotations": annotations },
                "spec": {
                    "leaseTransitions": 0,
                    "holderIdentity": holder, "leaseDurationSeconds": 15,
                    "acquireTime": renewed, "renewTime": renewed,
                }
            });
            let mut cluster = self.cluster.lock().unwrap();
            cluster.leases.insert(namespace.into(), lease);
        }

        async fn active(&self) -> Option<String> {
            let elector = self.elector("own", "own-0");
            Installs::new(&elector, CONTROLLER_NAME)
                .active()
                .await
                .unwrap()
        }
    }

    /// The pod of an install: like `main`, it leads until another install
    /// outranks it, releases the Lease and starts again.
    struct Pod {
        elector: LeaderElector,
        stop: CancellationToken,
        task: JoinHandle<()>,
    }

    impl Pod {
        fn start(world: &World, namespace: &str, identity: &str) -> Self {
            let elector = world.elector(namespace, identity);
            let stop = CancellationToken::new();
            let task = tokio::spawn({
                let (elector, stop) = (elector.clone(), stop.clone());
                async move {
                    let health = Arc::new(ControllerHealth::new());
                    while let Some(won) = elector
                        .acquire(Arc::clone(&health), stop.clone(), None)
                        .await
                    {
                        let end = CancellationToken::new();
                        let (mut leads, renewal) =
                            elector.spawn_renewal(won.acquired_at, end.clone(), end.clone());
                        tokio::select! {
                            _ = stop.cancelled() => {}
                            _ = elector.wait_until_outranked() => {}
                            _ = wait_for_leader_lost(&mut leads) => {}
                        }
                        elector.metrics.set_is_leader(false);
                        end.cancel();
                        renewal.await.unwrap();
                        elector.release().await;
                        // The container starts again.
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            });
            Self {
                elector,
                stop,
                task,
            }
        }

        fn leads(&self) -> bool {
            self.elector.metrics.is_leader()
        }

        /// Whether it has been the leader at some time.
        fn led(&self) -> bool {
            self.elector.metrics.lease_transitions() > 0
        }

        async fn stop(self) {
            self.stop.cancel();
            self.task.await.unwrap();
        }
    }

    async fn seconds(n: u64) {
        tokio::time::sleep(Duration::from_secs(n)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn one_of_two_installs_leads_whenever_the_second_one_starts() {
        for offset_ms in (0..=16_000).step_by(500) {
            let world = World::new(&["a", "b"]);
            let a = Pod::start(&world, "a", "a-0");
            tokio::time::sleep(Duration::from_millis(offset_ms)).await;
            let b = Pod::start(&world, "b", "b-0");
            seconds(30).await;
            assert_ne!(a.leads(), b.leads(), "offset {offset_ms}ms");

            let (first, second, namespace) = if a.leads() { (a, b, "a") } else { (b, a, "b") };
            assert!(second.elector.metrics.install_conflict());
            for _ in 0..100 {
                seconds(3).await;
                assert!(first.leads() && !second.leads(), "offset {offset_ms}ms");
            }

            // A restart of the leader does not hand its place to the other one.
            first.stop().await;
            seconds(20).await;
            assert!(!second.leads(), "offset {offset_ms}ms");
            let first = Pod::start(&world, namespace, "new-pod");
            seconds(70).await;
            assert!(first.leads() && !second.leads(), "offset {offset_ms}ms");

            // Uninstalling it does, without waiting for the grace period.
            world.cluster.lock().unwrap().installed.remove(namespace);
            first.stop().await;
            seconds(12).await;
            assert!(second.leads(), "offset {offset_ms}ms");
            second.stop().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_leader_gives_way_to_a_release_that_cannot_detect_it() {
        let world = World::new(&["a", "old"]);
        let a = Pod::start(&world, "a", "a-0");
        seconds(30).await;
        assert!(a.leads());
        for _ in 0..20 {
            world.put_lease("old", None, "old-0", 0);
            seconds(2).await;
        }
        assert!(!a.leads());

        // Once that one is gone for good, this one takes over.
        seconds(55).await;
        assert!(!a.leads());
        seconds(20).await;
        assert!(a.leads());
        a.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_leader_gives_way_to_an_install_that_was_rolled_back() {
        let world = World::new(&["a", "b"]);
        let a = Pod::start(&world, "a", "a-0");
        let b = Pod::start(&world, "b", "b-0");
        seconds(30).await;
        let (first, second, rolled_back) = if a.leads() { (a, b, "b") } else { (b, a, "a") };
        second.stop().await;

        // 0.8.2 takes the Lease over and keeps the annotations that it finds.
        let renew = |take: bool| {
            let now = (world.origin + world.clock.now().as_duration()).to_string();
            let mut cluster = world.cluster.lock().unwrap();
            let lease = cluster.leases.get_mut(rolled_back).unwrap();
            assert!(lease["metadata"]["annotations"].is_object());
            lease["spec"]["holderIdentity"] = json!("old-pod");
            lease["spec"]["renewTime"] = json!(now);
            if take {
                lease["spec"]["acquireTime"] = json!(now);
                let transitions = lease["spec"]["leaseTransitions"].as_i64().unwrap();
                lease["spec"]["leaseTransitions"] = json!(transitions + 1);
            }
        };
        renew(true);
        for _ in 0..20 {
            seconds(2).await;
            renew(false);
        }
        assert!(!first.leads());
        first.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_winner_can_restart_right_after_the_other_one_stepped_down() {
        let world = World::new(&["a", "b"]);
        let a = Pod::start(&world, "a", "a-0");
        let b = Pod::start(&world, "b", "b-0");
        while a.leads() == b.leads() || !(a.led() && b.led()) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(world.clock.now().as_duration() < Duration::from_secs(60));
        }
        let (first, second, namespace) = if a.leads() { (a, b, "a") } else { (b, a, "b") };
        first.stop().await;
        let first = Pod::start(&world, namespace, "new-pod");
        seconds(POLL_INTERVAL.as_secs()).await;
        assert!(first.leads() && !second.leads());
        seconds(120).await;
        assert!(first.leads() && !second.leads());
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_install_whose_clock_was_fast_is_waited_for_only_once() {
        let world = World::new(&["own", "other"]);
        world.put_lease("other", Some(CONTROLLER_NAME), "pod", 0);
        {
            let mut cluster = world.cluster.lock().unwrap();
            let lease = cluster.leases.get_mut("other").unwrap();
            lease["spec"]["renewTime"] = json!("2026-01-01T01:00:00Z");
        }
        let elector = world.elector("own", "own-0");
        let mut installs = Installs::new(&elector, CONTROLLER_NAME);
        assert_eq!(installs.active().await.unwrap().as_deref(), Some("other"));
        seconds(50).await;
        assert_eq!(installs.active().await.unwrap().as_deref(), Some("other"));
        seconds(10).await;
        assert_eq!(installs.active().await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_install_waits_for_a_leader_whose_clock_is_slow() {
        let world = World::new(&["a", "b"]);
        let slow = World {
            origin: world.origin - Duration::from_secs(90),
            ..world.clone()
        };
        let a = Pod::start(&slow, "a", "a-0");
        seconds(5).await;
        assert!(a.leads());
        let b = Pod::start(&world, "b", "b-0");
        seconds(120).await;
        assert!(a.leads() && !b.led());

        a.stop().await;
        seconds(75).await;
        assert!(b.leads());
        b.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_api_server_outage_does_not_make_a_waiting_install_lead() {
        for outage in [1, 5, 8, 9, 12, 20, 45, 120] {
            for start in [0, 3, 6, 9] {
                for restart in [false, true] {
                    let case = format!("{outage}s after {start}s, restart: {restart}");
                    let world = World::new(&["a", "b"]);
                    let down = |down| world.cluster.lock().unwrap().down = down;
                    let a = Pod::start(&world, "a", "a-0");
                    seconds(5).await;
                    let mut b = Pod::start(&world, "b", "b-0");
                    seconds(30 + start).await;
                    down(true);
                    if restart {
                        b.stop().await;
                        b = Pod::start(&world, "b", "b-1");
                    }
                    seconds(outage).await;
                    down(false);
                    seconds(60).await;
                    assert!(a.leads() && !b.led(), "{case}");

                    a.stop().await;
                    seconds(75).await;
                    assert!(b.leads(), "{case}");
                    b.stop().await;
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_install_looks_again_after_a_timeout() {
        let world = World::new(&["a", "b"]);
        let a = Pod::start(&world, "a", "a-0");
        seconds(15).await;
        world.cluster.lock().unwrap().slow_list = true;
        let b = Pod::start(&world, "b", "b-0");
        seconds(60).await;
        assert!(!world.cluster.lock().unwrap().slow_list);
        assert!(a.leads() && !b.led());
        a.stop().await;
        b.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn only_active_installs_with_the_same_name_count() {
        let world = World::new(&["own", "other"]);
        assert_eq!(world.active().await, None, "no Lease");
        for (name, holder, age, counts) in [
            (None, "pod", 0, true),
            (Some(CONTROLLER_NAME), "pod", 0, true),
            (Some(CONTROLLER_NAME), "", 5, true),
            (Some(CONTROLLER_NAME), "", 61, false),
            (Some(CONTROLLER_NAME), "pod", 61, true),
            (Some("example.com/second-install"), "pod", 0, false),
        ] {
            world.put_lease("other", name, holder, age);
            let expected = counts.then(|| "other".to_string());
            let case = format!("{name:?} {holder:?} {age}s");
            assert_eq!(world.active().await, expected, "{case}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lease_in_a_namespace_without_an_install_is_ignored() {
        let world = World::new(&["own"]);
        world.put_lease("tenant", Some(CONTROLLER_NAME), "fake", 0);
        assert_eq!(world.active().await, None);

        let labels = |chart: &str| {
            let mut binding = binding("tenant");
            binding["metadata"]["labels"] = json!({ "helm.sh/chart": chart });
            serde_json::from_value::<ClusterRoleBinding>(binding).unwrap()
        };
        assert!(installed_in(&[labels("cert-manager-v1.19.0")], "own").is_empty());
        assert!(installed_in(&[labels("minkgw-0.9.0")], "tenant").is_empty());
        assert_eq!(installed_in(&[labels("minkgw-0.9.0")], "own").len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_holder_with_an_old_renewal_gets_one_poll_to_renew() {
        for renews in [true, false] {
            let world = World::new(&["own", "other"]);
            let elector = world.elector("own", "own-0");
            let mut installs = Installs::new(&elector, CONTROLLER_NAME);
            world.put_lease("other", Some(CONTROLLER_NAME), "pod", 3600);
            assert_eq!(installs.active().await.unwrap().as_deref(), Some("other"));
            seconds(POLL_INTERVAL.as_secs()).await;
            if renews {
                world.put_lease("other", Some(CONTROLLER_NAME), "pod", 3600);
            }
            assert_eq!(installs.active().await.unwrap().is_some(), renews);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_controller_that_may_not_look_still_works() {
        let world = World::new(&["a", "b"]);
        world.cluster.lock().unwrap().forbid_bindings = true;
        let a = Pod::start(&world, "a", "a-0");
        seconds(60).await;
        assert!(a.leads());
        a.stop().await;
    }
}
