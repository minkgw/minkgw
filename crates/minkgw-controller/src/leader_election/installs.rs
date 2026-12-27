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
use crate::reconcilers::CONTROLLER_NAME;

/// On the Lease of a controller that detects other installs, the
/// `controllerName` that it serves.
pub(super) const CONTROLLER_NAME_ANNOTATION: &str = "minkgw.dev/controller-name";

const BINDING_SELECTOR: &str = "app.kubernetes.io/component=controller";
const CHART_LABEL: &str = "helm.sh/chart";
const CHART_PREFIX: &str = "minkgw-";

/// How often a waiting controller and a leader look for other installs.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long an install counts as active after its last sign of life. Its leader
/// may be restarting, and must not lose its place to one that waits.
const ABSENCE_GRACE: Duration = Duration::from_secs(60);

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
        let annotations = lease.metadata.annotations.as_ref();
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

/// What this controller has seen of the other installs.
pub(super) struct Installs<'a> {
    elector: &'a LeaderElector,
    controller_name: &'a str,
    /// Per namespace: the last renewal, and when it was seen to change.
    renewals: HashMap<String, (Option<Timestamp>, Option<MonotonicInstant>)>,
}

impl<'a> Installs<'a> {
    pub(super) fn new(elector: &'a LeaderElector, controller_name: &'a str) -> Self {
        Self {
            elector,
            controller_name,
            renewals: HashMap::new(),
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

    /// When this rival's Lease was last seen to change. Unlike its `renewTime`,
    /// this does not depend on the other node's clock.
    fn last_change(&mut self, rival: &Rival) -> Option<MonotonicInstant> {
        let now = self.elector.clock.now();
        let seen = self
            .renewals
            .entry(rival.namespace.clone())
            .or_insert((rival.renewed, None));
        if seen.0 != rival.renewed {
            *seen = (rival.renewed, Some(now));
        }
        seen.1
    }

    fn recently_active(&mut self, rival: &Rival) -> bool {
        let last_change = self.last_change(rival);
        let now = self.elector.clock.now();
        let wall_now = self.elector.now_micro_time().0;
        last_change.is_some_and(|at| now.saturating_duration_since(at) < ABSENCE_GRACE)
            || rival
                .renewed
                .is_some_and(|at| wall_now < at + ABSENCE_GRACE)
    }

    /// The namespace of another install that is active, or was until just now.
    /// Failing to look must not keep the only install from working, so an error
    /// counts as none.
    pub(super) async fn active(&mut self) -> Option<String> {
        let rivals = match self.rivals().await {
            Ok(rivals) => rivals,
            Err(e) => {
                log::warn!("cannot look for other minkgw installs: {e}");
                return None;
            }
        };
        rivals
            .into_iter()
            .filter(|rival| self.recently_active(rival))
            .map(|rival| rival.namespace)
            .next()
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
        let now = self.elector.clock.now();
        let rivals = self.rivals().await?;
        // A Lease that changed since the last look has a running leader.
        let leaders: Vec<Rival> = rivals
            .into_iter()
            .filter(|rival| self.last_change(rival).is_some_and(|at| at >= now) && rival.held)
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
        version: u64,
    }

    impl Cluster {
        fn answer(&mut self, method: &http::Method, path: &str, body: &[u8]) -> (u16, Value) {
            if path.ends_with("/clusterrolebindings") {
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
            let annotations = name.map(|name| json!({ CONTROLLER_NAME_ANNOTATION: name }));
            let lease = json!({
                "metadata": { "name": LEASE, "annotations": annotations },
                "spec": {
                    "holderIdentity": holder, "leaseDurationSeconds": 15,
                    "acquireTime": renewed, "renewTime": renewed,
                }
            });
            let mut cluster = self.cluster.lock().unwrap();
            cluster.leases.insert(namespace.into(), lease);
        }

        async fn active(&self) -> Option<String> {
            let elector = self.elector("own", "own-0");
            Installs::new(&elector, CONTROLLER_NAME).active().await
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
                        let (_leads, renewal) =
                            elector.spawn_renewal(won.acquired_at, end.clone(), end.clone());
                        tokio::select! {
                            _ = stop.cancelled() => {}
                            _ = elector.wait_until_outranked() => {}
                        }
                        elector.metrics.set_is_leader(false);
                        end.cancel();
                        renewal.await.unwrap();
                        elector.release().await;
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
    async fn only_active_installs_with_the_same_name_count() {
        let world = World::new(&["own", "other"]);
        assert_eq!(world.active().await, None, "no Lease");
        for (name, holder, age, counts) in [
            (None, "pod", 0, true),
            (Some(CONTROLLER_NAME), "pod", 0, true),
            (Some(CONTROLLER_NAME), "", 5, true),
            (Some(CONTROLLER_NAME), "", 61, false),
            (Some(CONTROLLER_NAME), "pod", 61, false),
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
    async fn a_running_leader_counts_although_the_clocks_disagree() {
        let world = World::new(&["own", "other"]);
        let elector = world.elector("own", "own-0");
        let mut installs = Installs::new(&elector, CONTROLLER_NAME);
        world.put_lease("other", Some(CONTROLLER_NAME), "pod", 3600);
        assert_eq!(installs.active().await, None);
        seconds(10).await;
        world.put_lease("other", Some(CONTROLLER_NAME), "pod", 3600);
        assert_eq!(installs.active().await.as_deref(), Some("other"));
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
