use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::health::ControllerHealth;
use crate::leader_election::{
    INVOLUNTARY_LABEL_CLEANUP_TIMEOUT, LABEL_CLEANUP_TIMEOUT, LeaderElector,
};

pub const ORDERED_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const RENEWAL_TASK_JOIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Two-mode shutdown signal for active leader tasks (reconcilers and promotion):
///
/// - `cancel_graceful()` (voluntary shutdown): stops watches and new work while
///   allowing already in-flight Kubernetes writes to drain to completion.
/// - `cancel_forceful()` (involuntary lease loss or post-timeout escalation):
///   cancels both graceful and forceful signals so tasks abort immediately.
#[derive(Clone, Debug)]
pub struct LeaderShutdown {
    graceful: CancellationToken,
    forceful: CancellationToken,
}

impl Default for LeaderShutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaderShutdown {
    pub fn new() -> Self {
        let forceful = CancellationToken::new();
        let graceful = forceful.child_token();
        Self { graceful, forceful }
    }

    pub fn cancel_graceful(&self) {
        self.graceful.cancel();
    }

    pub fn cancel_forceful(&self) {
        self.forceful.cancel();
    }

    pub fn is_graceful_cancelled(&self) -> bool {
        self.graceful.is_cancelled()
    }

    pub fn is_forceful_cancelled(&self) -> bool {
        self.forceful.is_cancelled()
    }

    pub fn graceful_token(&self) -> CancellationToken {
        self.graceful.clone()
    }

    pub fn forceful_token(&self) -> CancellationToken {
        self.forceful.clone()
    }

    pub async fn graceful_cancelled(&self) {
        self.graceful.cancelled().await;
    }

    pub async fn forceful_cancelled(&self) {
        self.forceful.cancelled().await;
    }
}

pub enum ThreadDrain<T> {
    Pending(oneshot::Receiver<T>),
    Exited { drained: bool },
}

pub async fn wait_for_grpc_exit(drain: &mut ThreadDrain<Result<(), String>>) -> String {
    match drain {
        ThreadDrain::Pending(rx) => match rx.await {
            Ok(Ok(())) => {
                *drain = ThreadDrain::Exited { drained: true };
                "gRPC server exited unexpectedly".to_string()
            }
            Ok(Err(err)) => {
                *drain = ThreadDrain::Exited { drained: true };
                format!("gRPC server failed: {err}")
            }
            Err(_) => {
                *drain = ThreadDrain::Exited { drained: false };
                "gRPC server thread terminated unexpectedly".to_string()
            }
        },
        ThreadDrain::Exited { .. } => std::future::pending().await,
    }
}

pub async fn wait_for_comp_exit(drain: &mut ThreadDrain<Result<(), String>>) -> String {
    match drain {
        ThreadDrain::Pending(rx) => match rx.await {
            Ok(Ok(())) => {
                *drain = ThreadDrain::Exited { drained: true };
                "compilation loop exited unexpectedly".to_string()
            }
            Ok(Err(err)) => {
                *drain = ThreadDrain::Exited { drained: true };
                format!("compilation loop failed: {err}")
            }
            Err(_) => {
                *drain = ThreadDrain::Exited { drained: false };
                "compilation thread terminated unexpectedly".to_string()
            }
        },
        ThreadDrain::Exited { .. } => std::future::pending().await,
    }
}

pub async fn wait_for_leader_lost(leader_lost_rx: &mut watch::Receiver<bool>) {
    loop {
        if !*leader_lost_rx.borrow() {
            return;
        }
        if leader_lost_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Active-leader runtime handles participating in the ordered fencing shutdown sequence.
pub struct LeaderRuntime {
    pub health: Arc<ControllerHealth>,
    pub elector: LeaderElector,
    pub leader_shutdown: LeaderShutdown,
    pub grpc_shutdown: CancellationToken,
    pub renewal_shutdown: CancellationToken,
    pub leader_tasks: Vec<tokio::task::JoinHandle<()>>,
    pub comp_done: ThreadDrain<Result<(), String>>,
    pub grpc_done: ThreadDrain<Result<(), String>>,
    pub still_leader: bool,
    pub leader_lost_rx: watch::Receiver<bool>,
    pub renewal_handle: Option<tokio::task::JoinHandle<()>>,
}

impl LeaderRuntime {
    async fn until_fenced(&mut self) {
        wait_for_leader_lost(&mut self.leader_lost_rx).await;
    }

    fn fence_now(&mut self) {
        self.still_leader = false;
        self.leader_shutdown.cancel_forceful();
        self.grpc_shutdown.cancel();
    }

    async fn stop_renewal(&mut self) {
        self.renewal_shutdown.cancel();
        if let Some(handle) = self.renewal_handle.take() {
            let abort = handle.abort_handle();
            if crate::clock::timeout(
                self.elector.clock().as_ref(),
                RENEWAL_TASK_JOIN_TIMEOUT,
                handle,
            )
            .await
            .is_err()
            {
                abort.abort();
            }
        }
    }

    async fn drain_grpc_bounded(&mut self, cap: Duration) {
        if let ThreadDrain::Pending(rx) =
            std::mem::replace(&mut self.grpc_done, ThreadDrain::Exited { drained: false })
        {
            let _ = crate::clock::timeout(self.elector.clock().as_ref(), cap, rx).await;
        }
    }

    async fn fenced_cleanup(&mut self) {
        let cap = INVOLUNTARY_LABEL_CLEANUP_TIMEOUT;
        let elector = self.elector.clone();
        let label_fut = elector.clear_label_with_timeout(cap);
        tokio::join!(label_fut, self.drain_grpc_bounded(cap));
    }

    /// Ordered shutdown sequence enforcing fencing safety (MIP-0001 §2.2 & §2.3):
    /// 1. Mark health shutting down, set `minkgw_controller_is_leader=0`, cancel
    ///    leader reconcilers and compilation loop (and cancel gRPC immediately when
    ///    involuntarily fenced so dataplane streams drop inside the `10s` deadline).
    /// 2. Await bounded exit of leader tasks & compilation loop while keeping the
    ///    monotonic renewal deadline / ownership monitor active.
    /// 3. Clear `minkgw.dev/leader` from this Pod.
    /// 4. Close gRPC listener & active `StreamConfig` streams before stopping renewal
    ///    and checking final ownership.
    /// 5. Voluntarily release the Lease via CAS `replace()` ONLY when `still_leader`,
    ///    all drains confirmed, and ownership remained intact through drain.
    pub async fn shutdown(self) {
        self.shutdown_with_timeout(ORDERED_SHUTDOWN_DRAIN_TIMEOUT)
            .await;
    }

    pub async fn shutdown_with_timeout(mut self, stop_timeout: Duration) {
        let mut fenced = !self.still_leader || !*self.leader_lost_rx.borrow();
        self.health.begin_shutdown();
        self.elector.metrics().set_is_leader(false);

        if !fenced {
            self.leader_shutdown.cancel_graceful();
        } else {
            self.fence_now();
        }

        let leader_tasks = std::mem::take(&mut self.leader_tasks);
        let abort_handles: Vec<_> = leader_tasks.iter().map(|h| h.abort_handle()).collect();
        let comp_done =
            std::mem::replace(&mut self.comp_done, ThreadDrain::Exited { drained: false });
        let involuntary_grpc = if fenced {
            match std::mem::replace(&mut self.grpc_done, ThreadDrain::Exited { drained: false }) {
                ThreadDrain::Pending(rx) => Some(rx),
                ThreadDrain::Exited { .. } => None,
            }
        } else {
            None
        };

        let mut leader_drained = false;
        let drain_clock = Arc::clone(self.elector.clock());
        let drain_fut = crate::clock::timeout(drain_clock.as_ref(), stop_timeout, async {
            let tasks_fut = futures::future::join_all(leader_tasks);
            let comp_fut = async {
                match comp_done {
                    ThreadDrain::Pending(rx) => matches!(rx.await, Ok(Ok(()))),
                    ThreadDrain::Exited { drained } => drained,
                }
            };
            let grpc_fut = async {
                if let Some(rx) = involuntary_grpc {
                    let _ = rx.await;
                }
            };
            let (task_results, comp_ok, ()) = tokio::join!(tasks_fut, comp_fut, grpc_fut);
            task_results.iter().all(|r| r.is_ok()) && comp_ok
        });

        if !fenced {
            tokio::pin!(drain_fut);
            tokio::select! {
                biased;
                _ = self.until_fenced() => {
                    fenced = true;
                    leader_drained = false;
                    self.fence_now();
                }
                res = &mut drain_fut => {
                    leader_drained = matches!(res, Ok(true));
                    if !*self.leader_lost_rx.borrow() {
                        fenced = true;
                        self.fence_now();
                    }
                }
            }
        } else {
            let _ = drain_fut.await;
        }

        if !leader_drained || fenced {
            self.leader_shutdown.cancel_forceful();
        }

        for abort in abort_handles {
            abort.abort();
        }

        if fenced {
            self.fenced_cleanup().await;
        } else {
            let elector = self.elector.clone();
            let mut label_fut =
                std::pin::pin!(elector.clear_label_with_timeout(LABEL_CLEANUP_TIMEOUT));
            tokio::select! {
                biased;
                _ = self.until_fenced() => {
                    fenced = true;
                    self.fence_now();
                    let cap = INVOLUNTARY_LABEL_CLEANUP_TIMEOUT;
                    let rem_clock = Arc::clone(self.elector.clock());
                    let rem_label = crate::clock::timeout(
                        rem_clock.as_ref(),
                        cap,
                        &mut label_fut,
                    );
                    let _ = tokio::join!(rem_label, self.drain_grpc_bounded(cap));
                }
                _ = &mut label_fut => {}
            }
        }

        if !fenced {
            self.grpc_shutdown.cancel();
            let mut grpc_drained = false;
            match std::mem::replace(&mut self.grpc_done, ThreadDrain::Exited { drained: false }) {
                ThreadDrain::Exited { drained } => {
                    grpc_drained = drained;
                    if !*self.leader_lost_rx.borrow() {
                        fenced = true;
                        self.fence_now();
                    }
                }
                ThreadDrain::Pending(rx) => {
                    let grpc_clock = Arc::clone(self.elector.clock());
                    let grpc_wait = crate::clock::timeout(grpc_clock.as_ref(), stop_timeout, rx);
                    tokio::pin!(grpc_wait);
                    tokio::select! {
                        biased;
                        _ = self.until_fenced() => {
                            fenced = true;
                            self.fence_now();
                            let _ = crate::clock::timeout(
                                self.elector.clock().as_ref(),
                                INVOLUNTARY_LABEL_CLEANUP_TIMEOUT,
                                &mut grpc_wait,
                            )
                            .await;
                        }
                        res = &mut grpc_wait => {
                            grpc_drained = matches!(res, Ok(Ok(_)));
                            if !*self.leader_lost_rx.borrow() {
                                fenced = true;
                                self.fence_now();
                            }
                        }
                    }
                }
            }

            self.stop_renewal().await;

            let ownership_confirmed = !fenced && *self.leader_lost_rx.borrow();
            #[cfg(all(test, not(coverage)))]
            let should_release =
                if crate::esr_model::mutations::release_lease_despite_unconfirmed_drain() {
                    ownership_confirmed
                } else {
                    leader_drained && grpc_drained && ownership_confirmed
                };
            #[cfg(not(all(test, not(coverage))))]
            let should_release = leader_drained && grpc_drained && ownership_confirmed;

            if should_release {
                self.elector.release().await;
            } else {
                log::warn!(
                    "ordered shutdown: skipping voluntary lease release (leader_drained={}, grpc_drained={}, ownership_confirmed={})",
                    leader_drained,
                    grpc_drained,
                    ownership_confirmed
                );
            }
        }

        self.stop_renewal().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use minkgw_types::CompiledConfig;
    use minkgw_types::ConfigRequest;
    use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;

    use crate::gateway_types::Gateway;
    use crate::grpc_server::ConfigServer;
    use crate::leader_election::{LEADER_METRICS, LeaderMetrics, LeaseTiming};
    use crate::reconcilers::{ReconcileContext, ReconcileError};
    use crate::registry::{spawn_shutdown, track_reflector_ready};
    use crate::store::ConfigStore;
    use crate::test_support::{
        build_controller_patch_harness, call_stream_config, json_response, lease_json,
        mock_lease_counting_client, mock_stalled_lease_and_pod_client, pod_json,
        spawn_test_config_server, test_gateway_json, test_leader_config, yield_many,
    };

    #[tokio::test]
    async fn leader_shutdown_separates_graceful_and_forceful_cancellation() {
        let shutdown = LeaderShutdown::new();
        assert!(!shutdown.is_graceful_cancelled());
        assert!(!shutdown.is_forceful_cancelled());
        assert!(!shutdown.graceful_token().is_cancelled());
        assert!(!shutdown.forceful_token().is_cancelled());

        shutdown.cancel_graceful();
        assert!(shutdown.is_graceful_cancelled());
        assert!(shutdown.graceful_token().is_cancelled());
        assert!(!shutdown.is_forceful_cancelled());
        assert!(!shutdown.forceful_token().is_cancelled());

        let escalated = LeaderShutdown::new();
        escalated.cancel_forceful();
        assert!(escalated.is_graceful_cancelled());
        assert!(escalated.is_forceful_cancelled());
        assert!(escalated.graceful_token().is_cancelled());
        assert!(escalated.forceful_token().is_cancelled());
    }

    #[tokio::test]
    async fn ordered_shutdown_on_involuntary_loss_stops_reconcilers_compiler_and_live_grpc_without_releasing_lease()
     {
        use kube::client::Body;

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let health = Arc::new(ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        health.set_active_leader(true);

        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();
        LEADER_METRICS.set_is_leader(true);

        let rec_stopped = Arc::new(AtomicBool::new(false));
        let rec_stopped_task = Arc::clone(&rec_stopped);
        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.forceful_cancelled().await;
            rec_stopped_task.store(true, Ordering::SeqCst);
        });

        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let comp_store = Arc::clone(&store);
        let comp_tx = tx.clone();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            crate::compiler::compilation_loop_until(comp_store, comp_tx, comp_shutdown.cancelled())
                .await;
            let _ = comp_done_tx.send(Ok(()));
        });

        // Start a real TCP tonic server and connect a live StreamConfig client.
        let (grpc_addr, grpc_done_rx) =
            spawn_test_config_server(tx, Arc::clone(&store), grpc_shutdown.clone(), None).await;

        let mut dp_client = ConfigDistributionClient::connect(format!("http://{grpc_addr}"))
            .await
            .unwrap();
        let mut dp_stream = dp_client
            .stream_config(ConfigRequest {
                node_id: "dp-live".into(),
                last_known_version: 0,
                schema_version: minkgw_types::SCHEMA_VERSION.into(),
                last_applied_version: 0,
                last_applied_fingerprint: 0x5150,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                last_applied_enforce_digest: String::new(),
                last_applied_audit_digest: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        let initial = dp_stream.message().await.unwrap().unwrap();
        assert_eq!(initial.version, 1);
        assert!(store.data_plane_applied.contains_key("dp-live"));

        let label_cleared = Arc::new(AtomicBool::new(false));
        let lease_touched = Arc::new(AtomicBool::new(false));
        let label_cleared_srv = Arc::clone(&label_cleared);
        let lease_touched_srv = Arc::clone(&lease_touched);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let label_cleared_srv = Arc::clone(&label_cleared_srv);
            let lease_touched_srv = Arc::clone(&lease_touched_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        let pod = pod_json(
                            "ctrl-self",
                            Some("9"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })),
                        );
                        return json_response(200, &pod);
                    }
                    if method == http::Method::PATCH {
                        label_cleared_srv.store(true, Ordering::SeqCst);
                        return json_response(200, &pod_json("ctrl-self", None, None));
                    }
                }

                if path.contains("/leases/") {
                    lease_touched_srv.store(true, Ordering::SeqCst);
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let elector = LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
        );

        // Execute involuntary fencing shutdown (`still_leader = false`).
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(false);
        LeaderRuntime {
            health: Arc::clone(&health),
            elector,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![rec_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: false,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown()
        .await;

        assert!(!health.is_ready(), "/readyz must immediately become 503");
        assert!(
            rec_stopped.load(Ordering::SeqCst),
            "leader reconciler must stop"
        );
        assert!(
            label_cleared.load(Ordering::SeqCst),
            "leader label must be cleared"
        );
        assert!(
            !lease_touched.load(Ordering::SeqCst),
            "involuntary loss must NOT call release()"
        );

        // Live client stream must close promptly and server session must be removed.
        let next_msg = tokio::time::timeout(Duration::from_secs(2), dp_stream.message())
            .await
            .expect("live gRPC stream must terminate on fence");
        assert!(
            matches!(next_msg, Ok(None) | Err(_)),
            "expected stream EOF or error after shutdown, got {next_msg:?}"
        );
        assert!(!store.data_plane_applied.contains_key("dp-live"));
    }

    #[tokio::test]
    async fn ordered_shutdown_on_voluntary_sigterm_closes_streams_before_cas_release_lease() {
        use kube::client::Body;
        use std::sync::Mutex;

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let health = Arc::new(ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        health.set_active_leader(true);

        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let ev_rec = Arc::clone(&events);
        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
            ev_rec.lock().unwrap().push("reconciler_stopped");
        });

        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let ev_comp = Arc::clone(&events);
        let comp_store = Arc::clone(&store);
        let comp_tx = tx.clone();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            crate::compiler::compilation_loop_until(comp_store, comp_tx, comp_shutdown.cancelled())
                .await;
            ev_comp.lock().unwrap().push("compiler_stopped");
            let _ = comp_done_tx.send(Ok(()));
        });

        // Start real tonic gRPC server and connect a live dataplane stream.
        let (grpc_addr, grpc_done_rx) = spawn_test_config_server(
            tx,
            Arc::clone(&store),
            grpc_shutdown.clone(),
            Some(Arc::clone(&events)),
        )
        .await;

        let mut dp_client = ConfigDistributionClient::connect(format!("http://{grpc_addr}"))
            .await
            .unwrap();
        let mut dp_stream = dp_client
            .stream_config(ConfigRequest {
                node_id: "dp-vol".into(),
                last_known_version: 0,
                schema_version: minkgw_types::SCHEMA_VERSION.into(),
                last_applied_version: 0,
                last_applied_fingerprint: 0,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                last_applied_enforce_digest: String::new(),
                last_applied_audit_digest: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        let _ = dp_stream.message().await.unwrap().unwrap();

        let ev_client = Arc::clone(&events);
        let client_reader = tokio::spawn(async move {
            while let Ok(Some(_)) = dp_stream.message().await {}
            ev_client.lock().unwrap().push("client_stream_ended");
        });

        let ev_kube = Arc::clone(&events);
        let grpc_check = grpc_shutdown.clone();
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let ev_kube = Arc::clone(&ev_kube);
            let grpc_check = grpc_check.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        let pod = pod_json(
                            "ctrl-self",
                            Some("9"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })),
                        );
                        return json_response(200, &pod);
                    }
                    if method == http::Method::PATCH {
                        assert!(
                            !grpc_check.is_cancelled(),
                            "leader pod label must be cleared BEFORE shutting down gRPC streams on voluntary shutdown"
                        );
                        ev_kube.lock().unwrap().push("label_cleared");
                        return json_response(200, &pod_json("ctrl-self", None, None));
                    }
                }

                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    if method == http::Method::GET {
                        let lease = lease_json("ctrl-self", None, 1, 15, "11");
                        return json_response(200, &lease);
                    }
                    if method == http::Method::PUT {
                        assert!(
                            grpc_check.is_cancelled(),
                            "gRPC listener and streams must be closed BEFORE release CAS PUT"
                        );
                        ev_kube.lock().unwrap().push("lease_released");
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let updated: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(updated["metadata"]["resourceVersion"], "11");
                        assert_eq!(updated["spec"]["holderIdentity"], "");
                        assert_eq!(updated["spec"]["leaseDurationSeconds"], 1);
                        return json_response(200, &updated);
                    }
                }

                panic!("unexpected API request: {method} {path}");
            }
        });

        let elector = LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
        );

        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![rec_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown()
        .await;
        client_reader.await.unwrap();

        let log = events.lock().unwrap().clone();
        let pos = |name: &str| {
            log.iter()
                .position(|e| *e == name)
                .unwrap_or_else(|| panic!("missing event {name} in {log:?}"))
        };
        assert!(pos("reconciler_stopped") < pos("label_cleared"), "{log:?}");
        assert!(pos("compiler_stopped") < pos("label_cleared"), "{log:?}");
        assert!(pos("label_cleared") < pos("grpc_server_stopped"), "{log:?}");
        assert!(
            pos("grpc_server_stopped") < pos("lease_released"),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_grpc_drain_times_out() {
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
        });

        let (comp_done_tx, comp_done_rx) = oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (_grpc_done_tx_held, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let lease_requests = Arc::new(AtomicUsize::new(0));
        let elector = LeaderElector::new(
            mock_lease_counting_client(Arc::clone(&lease_requests)),
            test_leader_config("ctrl-self", true),
        );

        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![rec_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(50))
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_compiler_drain_times_out() {
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
        });

        let (_comp_done_tx_held, comp_done_rx) = oneshot::channel();
        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let lease_requests = Arc::new(AtomicUsize::new(0));
        let elector = LeaderElector::new(
            mock_lease_counting_client(Arc::clone(&lease_requests)),
            test_leader_config("ctrl-self", true),
        );

        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![rec_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(50))
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_reconciler_hangs() {
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let rec_handle = tokio::spawn(std::future::pending::<()>());

        let (comp_done_tx, comp_done_rx) = oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let lease_requests = Arc::new(AtomicUsize::new(0));
        let elector = LeaderElector::new(
            mock_lease_counting_client(Arc::clone(&lease_requests)),
            test_leader_config("ctrl-self", true),
        );

        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![rec_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(50))
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_comp_done_tx_dropped() {
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
        });

        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        drop(comp_done_tx);

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let lease_requests = Arc::new(AtomicUsize::new(0));
        let elector = LeaderElector::new(
            mock_lease_counting_client(Arc::clone(&lease_requests)),
            test_leader_config("ctrl-self", true),
        );

        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![rec_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(50))
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(Ordering::SeqCst), 0);
    }

    fn spawn_test_gateway_controller(
        client: kube::Client,
        leader_shutdown: &LeaderShutdown,
    ) -> tokio::task::JoinHandle<()> {
        use futures::StreamExt;
        use kube::runtime::WatchStreamExt;
        use kube::runtime::controller::Action;
        use kube::runtime::reflector::{self, reflector};
        use kube::runtime::watcher;

        let gw: Gateway = serde_json::from_value(test_gateway_json()).unwrap();
        let (reader, writer) = reflector::store::<Gateway>();
        let ev_stream = futures::stream::iter(vec![
            Ok::<_, watcher::Error>(watcher::Event::Init),
            Ok(watcher::Event::InitApply(gw)),
            Ok(watcher::Event::InitDone),
        ])
        .chain(futures::stream::pending());
        let (tracked, ready) = track_reflector_ready(reflector(writer, ev_stream));
        let ctrl = kube::runtime::Controller::for_stream(tracked.touched_objects(), reader);

        let ctx = Arc::new(ReconcileContext {
            store: Arc::new(ConfigStore::new()),
            client,
        });

        let (_gw_reader, _gw_sync, gw_handle) = spawn_shutdown(
            "Gateway",
            ctrl,
            ready,
            |_obj: Arc<Gateway>, ctx: Arc<ReconcileContext>| async move {
                let api: kube::Api<Gateway> = kube::Api::namespaced(ctx.client.clone(), "default");
                let pp = kube::api::PatchParams::default();
                let patch = kube::api::Patch::Merge(serde_json::json!({ "status": {} }));
                api.patch_status("gw", &pp, &patch)
                    .await
                    .map_err(ReconcileError::Kube)?;
                Ok(Action::await_change())
            },
            ctx,
            None,
            leader_shutdown.clone(),
        );
        gw_handle
    }

    #[tokio::test]
    async fn ordered_shutdown_withholds_lease_release_when_inflight_controller_status_patch_exceeds_timeout()
     {
        let harness = build_controller_patch_harness();
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let gw_handle = spawn_test_gateway_controller(harness.client.clone(), &leader_shutdown);
        harness.patch_started_rx.await.unwrap();

        let (comp_done_tx, comp_done_rx) = oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let elector = LeaderElector::new(harness.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown: leader_shutdown.clone(),
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![gw_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(80))
        .await;

        assert_eq!(harness.lease_requests.load(Ordering::SeqCst), 0);
        assert!(leader_shutdown.is_forceful_cancelled());
        assert!(grpc_shutdown.is_cancelled());
    }

    #[tokio::test]
    async fn ordered_shutdown_waits_for_inflight_controller_status_patch_before_releasing_lease() {
        let harness = build_controller_patch_harness();
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let gw_handle = spawn_test_gateway_controller(harness.client.clone(), &leader_shutdown);
        harness.patch_started_rx.await.unwrap();

        let (comp_done_tx, comp_done_rx) = oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        let ev_grpc = Arc::clone(&harness.events);
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            ev_grpc.lock().unwrap().push("grpc_stopped");
            let _ = grpc_done_tx.send(Ok(()));
        });

        let elector = LeaderElector::new(harness.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        let shutdown_task = tokio::spawn(
            LeaderRuntime {
                health,
                elector,
                leader_shutdown,
                grpc_shutdown,
                renewal_shutdown: CancellationToken::new(),
                leader_tasks: vec![gw_handle],
                comp_done: ThreadDrain::Pending(comp_done_rx),
                grpc_done: ThreadDrain::Pending(grpc_done_rx),
                still_leader: true,
                leader_lost_rx,
                renewal_handle: None,
            }
            .shutdown_with_timeout(Duration::from_secs(2)),
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let snapshot = harness.events.lock().unwrap().clone();
            assert!(!snapshot.contains(&"label_cleared"), "{snapshot:?}");
            assert!(!snapshot.contains(&"grpc_stopped"), "{snapshot:?}");
            assert!(!snapshot.contains(&"lease_released"), "{snapshot:?}");
        }

        harness.patch_release_tx.send(true).unwrap();
        shutdown_task.await.unwrap();

        let log = harness.events.lock().unwrap().clone();
        let pos = |name: &str| {
            log.iter()
                .position(|e| *e == name)
                .unwrap_or_else(|| panic!("missing event {name} in {log:?}"))
        };
        assert!(pos("patch_started") < pos("patch_completed"), "{log:?}");
        assert!(pos("patch_completed") < pos("label_cleared"), "{log:?}");
        assert!(pos("label_cleared") < pos("grpc_stopped"), "{log:?}");
        assert!(pos("grpc_stopped") < pos("lease_released"), "{log:?}");
    }

    #[tokio::test]
    async fn ordered_shutdown_aborts_inflight_controller_status_patch_immediately_on_involuntary_loss()
     {
        let harness = build_controller_patch_harness();
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let gw_handle = spawn_test_gateway_controller(harness.client.clone(), &leader_shutdown);
        harness.patch_started_rx.await.unwrap();

        let (comp_done_tx, comp_done_rx) = oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let started = tokio::time::Instant::now();
        let elector = LeaderElector::new(harness.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(false);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown: leader_shutdown.clone(),
            grpc_shutdown: grpc_shutdown.clone(),
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![gw_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: false,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_secs(5))
        .await;

        assert!(started.elapsed() < Duration::from_millis(1000));
        assert!(leader_shutdown.is_forceful_cancelled());
        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(harness.lease_requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_drains_unready_optional_crd_controller_and_releases_lease() {
        use kube::runtime::WatchStreamExt;
        use kube::runtime::controller::Action;
        use kube::runtime::reflector::{self, reflector};
        use kube::runtime::watcher;

        let harness = build_controller_patch_harness();
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();

        let (reader, writer) = reflector::store::<Gateway>();
        let (tracked, ready) = track_reflector_ready(reflector(
            writer,
            futures::stream::pending::<Result<watcher::Event<Gateway>, watcher::Error>>(),
        ));
        let ctrl = kube::runtime::Controller::for_stream(tracked.touched_objects(), reader);

        let ctx = Arc::new(ReconcileContext {
            store: Arc::new(ConfigStore::new()),
            client: harness.client.clone(),
        });
        let (_udp_reader, _udp_sync, udp_handle) = spawn_shutdown(
            "UDPRoute",
            ctrl,
            ready,
            |_obj: Arc<Gateway>, _ctx: Arc<ReconcileContext>| async { Ok(Action::await_change()) },
            ctx,
            None,
            leader_shutdown.clone(),
        );

        tokio::time::sleep(Duration::from_millis(20)).await;

        let (comp_done_tx, comp_done_rx) = oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let started = tokio::time::Instant::now();
        let elector = LeaderElector::new(harness.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: vec![udp_handle],
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_secs(5))
        .await;

        assert!(started.elapsed() < Duration::from_millis(1000));
        assert!(harness.lease_requests.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn ordered_shutdown_releases_lease_after_early_grpc_exit_and_withholds_on_grpc_panic() {
        // 1. Clean early gRPC failure (e.g., bind failed): wait_for_grpc_exit sets Exited { drained: true }
        //    so shutdown releases the Lease promptly.
        let harness = build_controller_patch_harness();
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();
        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });
        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let _ = grpc_done_tx.send(Err("address already in use".to_string()));
        let mut grpc_drain = ThreadDrain::Pending(grpc_done_rx);
        let reason = wait_for_grpc_exit(&mut grpc_drain).await;
        assert!(reason.contains("address already in use"), "{reason}");

        let elector = LeaderElector::new(harness.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: Vec::new(),
            comp_done: ThreadDrain::Pending(comp_done_rx),
            grpc_done: grpc_drain,
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(200))
        .await;
        assert!(
            harness.events.lock().unwrap().contains(&"lease_released"),
            "explicit gRPC bind/serve error must release the Lease"
        );

        // 2. Dropped gRPC sender (panic): wait_for_grpc_exit sets Exited { drained: false }
        //    so voluntary Lease release is withheld.
        let harness2 = build_controller_patch_harness();
        let health2 = Arc::new(ControllerHealth::new());
        let leader_shutdown2 = LeaderShutdown::new();
        let grpc_shutdown2 = CancellationToken::new();
        let (comp_done_tx2, comp_done_rx2) = oneshot::channel::<Result<(), String>>();
        let comp_shutdown2 = leader_shutdown2.graceful_token();
        tokio::spawn(async move {
            comp_shutdown2.cancelled().await;
            let _ = comp_done_tx2.send(Ok(()));
        });
        let (grpc_done_tx2, grpc_done_rx2) = oneshot::channel::<Result<(), String>>();
        drop(grpc_done_tx2);
        let mut grpc_drain2 = ThreadDrain::Pending(grpc_done_rx2);
        let reason2 = wait_for_grpc_exit(&mut grpc_drain2).await;
        assert!(reason2.contains("terminated unexpectedly"), "{reason2}");

        let elector2 = LeaderElector::new(harness2.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx2, leader_lost_rx2) = watch::channel(true);
        LeaderRuntime {
            health: health2,
            elector: elector2,
            leader_shutdown: leader_shutdown2,
            grpc_shutdown: grpc_shutdown2,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: Vec::new(),
            comp_done: ThreadDrain::Pending(comp_done_rx2),
            grpc_done: grpc_drain2,
            still_leader: true,
            leader_lost_rx: leader_lost_rx2,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(200))
        .await;
        assert_eq!(
            harness2.lease_requests.load(Ordering::SeqCst),
            0,
            "dropped gRPC thread sender must withhold Lease release"
        );
    }

    #[tokio::test]
    async fn ordered_shutdown_releases_lease_after_early_comp_error_and_withholds_on_comp_panic() {
        // 1. Clean early compilation error (e.g., runtime build failed): wait_for_comp_exit
        //    sets Exited { drained: true } so shutdown releases the Lease promptly.
        let harness = build_controller_patch_harness();
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let grpc_shutdown = CancellationToken::new();
        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let _ = comp_done_tx.send(Err("failed to build compilation runtime".to_string()));
        let mut comp_drain = ThreadDrain::Pending(comp_done_rx);
        let reason = wait_for_comp_exit(&mut comp_drain).await;
        assert!(
            reason.contains("failed to build compilation runtime"),
            "{reason}"
        );

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let elector = LeaderElector::new(harness.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx, leader_lost_rx) = watch::channel(true);
        LeaderRuntime {
            health,
            elector,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: Vec::new(),
            comp_done: comp_drain,
            grpc_done: ThreadDrain::Pending(grpc_done_rx),
            still_leader: true,
            leader_lost_rx,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(200))
        .await;
        assert!(
            harness.events.lock().unwrap().contains(&"lease_released"),
            "explicit compilation runtime error must release the Lease"
        );

        // 2. Dropped compilation sender (panic): wait_for_comp_exit sets Exited { drained: false }
        //    so voluntary Lease release is withheld.
        let harness2 = build_controller_patch_harness();
        let health2 = Arc::new(ControllerHealth::new());
        let leader_shutdown2 = LeaderShutdown::new();
        let grpc_shutdown2 = CancellationToken::new();
        let (comp_done_tx2, comp_done_rx2) = oneshot::channel::<Result<(), String>>();
        drop(comp_done_tx2);
        let mut comp_drain2 = ThreadDrain::Pending(comp_done_rx2);
        let reason2 = wait_for_comp_exit(&mut comp_drain2).await;
        assert!(reason2.contains("terminated unexpectedly"), "{reason2}");

        let (grpc_done_tx2, grpc_done_rx2) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown2 = grpc_shutdown2.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown2.cancelled().await;
            let _ = grpc_done_tx2.send(Ok(()));
        });

        let elector2 = LeaderElector::new(harness2.client, test_leader_config("ctrl-self", true));
        let (_leader_lost_tx2, leader_lost_rx2) = watch::channel(true);
        LeaderRuntime {
            health: health2,
            elector: elector2,
            leader_shutdown: leader_shutdown2,
            grpc_shutdown: grpc_shutdown2,
            renewal_shutdown: CancellationToken::new(),
            leader_tasks: Vec::new(),
            comp_done: comp_drain2,
            grpc_done: ThreadDrain::Pending(grpc_done_rx2),
            still_leader: true,
            leader_lost_rx: leader_lost_rx2,
            renewal_handle: None,
        }
        .shutdown_with_timeout(Duration::from_millis(200))
        .await;
        assert_eq!(
            harness2.lease_requests.load(Ordering::SeqCst),
            0,
            "dropped compilation thread sender must withhold Lease release"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn voluntary_shutdown_fences_grpc_at_10s_deadline_when_drain_and_label_stall() {
        let lease_puts = Arc::new(AtomicUsize::new(0));
        let client = mock_stalled_lease_and_pod_client(Arc::clone(&lease_puts));
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let renewal_shutdown = CancellationToken::new();
        let grpc_shutdown = CancellationToken::new();
        let metrics = Arc::new(LeaderMetrics::default());
        metrics.set_is_leader(true);

        let elector = LeaderElector::with_options(
            client,
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            Arc::clone(&metrics),
        );
        let t0 = elector.clock().now();
        let (leader_lost_rx, renewal_handle) = elector.spawn_renewal(
            t0,
            leader_shutdown.graceful_token(),
            renewal_shutdown.clone(),
        );

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let grpc_srv = ConfigServer {
            tx,
            store,
            shutdown: grpc_shutdown.clone(),
        };

        tokio::time::advance(Duration::from_millis(9_900)).await;
        yield_many().await;
        assert!(call_stream_config(&grpc_srv).await.is_ok());

        let (_comp_done_tx_held, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let shutdown_task = tokio::spawn(
            LeaderRuntime {
                health,
                elector,
                leader_shutdown: leader_shutdown.clone(),
                grpc_shutdown: grpc_shutdown.clone(),
                renewal_shutdown,
                leader_tasks: Vec::new(),
                comp_done: ThreadDrain::Pending(comp_done_rx),
                grpc_done: ThreadDrain::Pending(grpc_done_rx),
                still_leader: true,
                leader_lost_rx,
                renewal_handle: Some(renewal_handle),
            }
            .shutdown(),
        );
        yield_many().await;

        // At t = 10.1s (just past the 10s renewal deadline), gRPC must be fenced immediately.
        tokio::time::advance(Duration::from_millis(200)).await;
        yield_many().await;
        let err = call_stream_config(&grpc_srv).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert!(leader_shutdown.is_forceful_cancelled());
        assert!(grpc_shutdown.is_cancelled());
        assert!(!metrics.is_leader());

        // At t = 15.1s (when standby can take over), gRPC remains Unavailable and shutdown finishes.
        tokio::time::advance(Duration::from_secs(5)).await;
        yield_many().await;
        let err = call_stream_config(&grpc_srv).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        shutdown_task.await.unwrap();
        assert_eq!(lease_puts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn voluntary_shutdown_fences_grpc_at_10s_deadline_during_stalled_label_cleanup() {
        let lease_puts = Arc::new(AtomicUsize::new(0));
        let client = mock_stalled_lease_and_pod_client(Arc::clone(&lease_puts));
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let renewal_shutdown = CancellationToken::new();
        let grpc_shutdown = CancellationToken::new();
        let metrics = Arc::new(LeaderMetrics::default());
        metrics.set_is_leader(true);

        let elector = LeaderElector::with_options(
            client,
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            Arc::clone(&metrics),
        );
        let t0 = elector.clock().now();
        let (leader_lost_rx, renewal_handle) = elector.spawn_renewal(
            t0,
            leader_shutdown.graceful_token(),
            renewal_shutdown.clone(),
        );

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let grpc_srv = ConfigServer {
            tx,
            store,
            shutdown: grpc_shutdown.clone(),
        };

        tokio::time::advance(Duration::from_millis(9_900)).await;
        yield_many().await;
        assert!(call_stream_config(&grpc_srv).await.is_ok());

        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });
        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let shutdown_task = tokio::spawn(
            LeaderRuntime {
                health,
                elector,
                leader_shutdown,
                grpc_shutdown,
                renewal_shutdown,
                leader_tasks: Vec::new(),
                comp_done: ThreadDrain::Pending(comp_done_rx),
                grpc_done: ThreadDrain::Pending(grpc_done_rx),
                still_leader: true,
                leader_lost_rx,
                renewal_handle: Some(renewal_handle),
            }
            .shutdown(),
        );
        yield_many().await;

        // At t = 10.1s (while Phase 2 Pod label cleanup is stalled), deadline expiry still fences.
        tokio::time::advance(Duration::from_millis(200)).await;
        yield_many().await;
        let err = call_stream_config(&grpc_srv).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);

        tokio::time::advance(Duration::from_secs(5)).await;
        yield_many().await;
        let err = call_stream_config(&grpc_srv).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        shutdown_task.await.unwrap();
        assert_eq!(lease_puts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn voluntary_shutdown_stops_renewing_and_fences_immediately_on_ownership_loss() {
        use kube::client::Body;
        use std::sync::Mutex;

        let holder = Arc::new(Mutex::new("ctrl-self".to_string()));
        let lease_puts = Arc::new(AtomicUsize::new(0));
        let holder_srv = Arc::clone(&holder);
        let lease_puts_srv = Arc::clone(&lease_puts);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let holder = Arc::clone(&holder_srv);
            let lease_puts = Arc::clone(&lease_puts_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path.contains("/leases/") {
                    if method == http::Method::PUT {
                        lease_puts.fetch_add(1, Ordering::SeqCst);
                    }
                    let current = holder.lock().unwrap().clone();
                    let lease = lease_json(&current, None, 1, 15, "11");
                    return json_response(200, &lease);
                }

                // Pod GET stalls so shutdown sits in Phase 2 waiting for label cleanup.
                std::future::pending::<()>().await;
                unreachable!()
            }
        });
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let renewal_shutdown = CancellationToken::new();
        let grpc_shutdown = CancellationToken::new();
        let metrics = Arc::new(LeaderMetrics::default());
        metrics.set_is_leader(true);

        let elector = LeaderElector::with_options(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
            LeaseTiming::default(),
            metrics,
        );
        let t0 = elector.clock().now();
        let (leader_lost_rx, renewal_handle) = elector.spawn_renewal(
            t0,
            leader_shutdown.graceful_token(),
            renewal_shutdown.clone(),
        );

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let grpc_srv = ConfigServer {
            tx,
            store,
            shutdown: grpc_shutdown.clone(),
        };

        tokio::time::advance(Duration::from_millis(500)).await;
        yield_many().await;
        assert!(call_stream_config(&grpc_srv).await.is_ok());

        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });
        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let shutdown_task = tokio::spawn(
            LeaderRuntime {
                health,
                elector,
                leader_shutdown,
                grpc_shutdown,
                renewal_shutdown,
                leader_tasks: Vec::new(),
                comp_done: ThreadDrain::Pending(comp_done_rx),
                grpc_done: ThreadDrain::Pending(grpc_done_rx),
                still_leader: true,
                leader_lost_rx,
                renewal_handle: Some(renewal_handle),
            }
            .shutdown(),
        );
        yield_many().await;

        // Flip Lease holder while voluntary shutdown is in Phase 2 label cleanup.
        tokio::time::advance(Duration::from_millis(500)).await;
        yield_many().await;
        *holder.lock().unwrap() = "ctrl-other".to_string();

        // At t = 2.0s read-only probe detects "ctrl-other" (0 Lease PUTs) and fences immediately.
        tokio::time::advance(Duration::from_millis(1_100)).await;
        yield_many().await;
        let err = call_stream_config(&grpc_srv).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(lease_puts.load(Ordering::SeqCst), 0);

        tokio::time::advance(Duration::from_millis(600)).await;
        yield_many().await;
        shutdown_task.await.unwrap();
        assert_eq!(lease_puts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn ordered_shutdown_phase3_fencing_awaits_bounded_grpc_teardown() {
        let lease_requests = Arc::new(AtomicUsize::new(0));
        let health = Arc::new(ControllerHealth::new());
        let leader_shutdown = LeaderShutdown::new();
        let renewal_shutdown = CancellationToken::new();
        let grpc_shutdown = CancellationToken::new();
        let elector = LeaderElector::new(
            mock_lease_counting_client(Arc::clone(&lease_requests)),
            test_leader_config("ctrl-self", false),
        );
        let (leader_lost_tx, leader_lost_rx) = watch::channel(true);
        let (comp_done_tx, comp_done_rx) = oneshot::channel::<Result<(), String>>();
        let _ = comp_done_tx.send(Ok(()));

        let (grpc_done_tx, grpc_done_rx) = oneshot::channel::<Result<(), String>>();
        let grpc_torn_down = Arc::new(AtomicBool::new(false));
        let grpc_srv_shutdown = grpc_shutdown.clone();
        let grpc_torn_down_flag = Arc::clone(&grpc_torn_down);
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            // Trigger ownership loss in Phase 3 while gRPC server teardown is in flight.
            let _ = leader_lost_tx.send(false);
            tokio::time::sleep(Duration::from_millis(200)).await;
            grpc_torn_down_flag.store(true, Ordering::SeqCst);
            let _ = grpc_done_tx.send(Ok(()));
        });

        let shutdown_task = tokio::spawn(
            LeaderRuntime {
                health,
                elector,
                leader_shutdown: leader_shutdown.clone(),
                grpc_shutdown: grpc_shutdown.clone(),
                renewal_shutdown,
                leader_tasks: Vec::new(),
                comp_done: ThreadDrain::Pending(comp_done_rx),
                grpc_done: ThreadDrain::Pending(grpc_done_rx),
                still_leader: true,
                leader_lost_rx,
                renewal_handle: None,
            }
            .shutdown(),
        );
        yield_many().await;

        assert!(grpc_shutdown.is_cancelled());
        assert!(leader_shutdown.is_forceful_cancelled());
        assert!(!shutdown_task.is_finished());
        assert!(!grpc_torn_down.load(Ordering::SeqCst));

        tokio::time::advance(Duration::from_millis(250)).await;
        yield_many().await;
        shutdown_task.await.unwrap();
        assert!(grpc_torn_down.load(Ordering::SeqCst));
        assert_eq!(lease_requests.load(Ordering::SeqCst), 0);
    }
}
