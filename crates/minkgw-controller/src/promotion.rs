use std::sync::Arc;
use std::time::Duration;

use minkgw_types::CompiledConfig;
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::health::ControllerHealth;
use crate::leader_election::LeaderElector;
use crate::registry::{ControllerSync, SyncError};
use crate::shutdown::LeaderShutdown;
use crate::status::{api_code, with_write_timeout};
use crate::store::ConfigStore;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstalledOptionalApis {
    pub listener_sets: bool,
    pub reference_grants: bool,
    pub grpc_routes: bool,
    pub tls_routes: bool,
    pub tcp_routes: bool,
    pub udp_routes: bool,
    pub backend_tls_policies: bool,
}

#[derive(Clone)]
pub struct PromotionSyncs {
    pub gateway_class: ControllerSync,
    pub gateway: ControllerSync,
    pub http_route: ControllerSync,
    pub namespace: ControllerSync,
    pub service: ControllerSync,
    pub endpoint_slice: ControllerSync,
    pub secret: ControllerSync,
    pub config_map: ControllerSync,
    pub listener_set: ControllerSync,
    pub reference_grant: ControllerSync,
    pub grpc_route: ControllerSync,
    pub tls_route: ControllerSync,
    pub tcp_route: ControllerSync,
    pub udp_route: ControllerSync,
    pub backend_tls_policy: ControllerSync,
}

impl PromotionSyncs {
    pub fn active_for(&self, installed: &InstalledOptionalApis) -> Vec<&ControllerSync> {
        let mut active = vec![
            &self.gateway_class,
            &self.gateway,
            &self.http_route,
            &self.namespace,
            &self.service,
            &self.endpoint_slice,
            &self.secret,
            &self.config_map,
        ];
        if installed.listener_sets {
            active.push(&self.listener_set);
        }
        if installed.reference_grants {
            active.push(&self.reference_grant);
        }
        if installed.grpc_routes {
            active.push(&self.grpc_route);
        }
        if installed.tls_routes {
            active.push(&self.tls_route);
        }
        if installed.tcp_routes {
            active.push(&self.tcp_route);
        }
        if installed.udp_routes {
            active.push(&self.udp_route);
        }
        if installed.backend_tls_policies {
            active.push(&self.backend_tls_policy);
        }
        active
    }

    pub fn all(&self) -> [&ControllerSync; 15] {
        [
            &self.gateway_class,
            &self.gateway,
            &self.http_route,
            &self.namespace,
            &self.service,
            &self.endpoint_slice,
            &self.secret,
            &self.config_map,
            &self.listener_set,
            &self.reference_grant,
            &self.grpc_route,
            &self.tls_route,
            &self.tcp_route,
            &self.udp_route,
            &self.backend_tls_policy,
        ]
    }

    pub fn finish_tracking(&self) {
        for sync in self.all() {
            sync.finish_tracking();
        }
    }
}

pub struct PromotionSignals {
    pub compiled_rx: watch::Receiver<CompiledConfig>,
    pub grpc_ready_rx: oneshot::Receiver<()>,
    pub promo_failed_tx: oneshot::Sender<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PromotionError {
    #[error("{0} controller sync failed: {1}")]
    Reflector(&'static str, #[source] SyncError),
    #[error("compilation watch channel closed before first snapshot")]
    CompileChannelClosed,
    #[error("gRPC readiness signal closed before server startup")]
    GrpcReadyChannelClosed,
}

pub async fn discover_installed_optional_gateway_apis(
    client: &kube::Client,
) -> Result<InstalledOptionalApis, kube::Error> {
    let v1_list = with_write_timeout(
        "list gateway.networking.k8s.io/v1 api resources",
        client.list_api_group_resources("gateway.networking.k8s.io/v1"),
    )
    .await?;
    let has_v1 = |plural: &str| v1_list.resources.iter().any(|r| r.name == plural);

    let reference_grants = match with_write_timeout(
        "list gateway.networking.k8s.io/v1beta1 api resources",
        client.list_api_group_resources("gateway.networking.k8s.io/v1beta1"),
    )
    .await
    {
        Ok(v1beta1_list) => v1beta1_list
            .resources
            .iter()
            .any(|r| r.name == "referencegrants"),
        Err(err) if api_code(&err) == Some(404) => false,
        Err(err) => return Err(err),
    };

    Ok(InstalledOptionalApis {
        listener_sets: has_v1("listenersets"),
        reference_grants,
        grpc_routes: has_v1("grpcroutes"),
        tls_routes: has_v1("tlsroutes"),
        tcp_routes: has_v1("tcproutes"),
        udp_routes: has_v1("udproutes"),
        backend_tls_policies: has_v1("backendtlspolicies"),
    })
}

pub async fn discover_installed_with_retry(
    client: &kube::Client,
    cancel: &CancellationToken,
) -> Option<InstalledOptionalApis> {
    loop {
        if cancel.is_cancelled() {
            return None;
        }
        let res = tokio::select! {
            _ = cancel.cancelled() => return None,
            res = discover_installed_optional_gateway_apis(client) => res,
        };
        match res {
            Ok(installed) => return Some(installed),
            Err(e) => {
                log::warn!("leader election: CRD discovery failed: {e}; retrying in 1s");
                tokio::select! {
                    _ = cancel.cancelled() => return None,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        }
    }
}

pub async fn wait_for_promotion_ready(
    client: &kube::Client,
    store: &ConfigStore,
    syncs: &PromotionSyncs,
    compiled_rx: &mut watch::Receiver<CompiledConfig>,
    grpc_ready_rx: oneshot::Receiver<()>,
    cancel: &CancellationToken,
) -> Result<bool, PromotionError> {
    let Some(installed) = discover_installed_with_retry(client, cancel).await else {
        return Ok(false);
    };

    let active = syncs.active_for(&installed);
    let ready_futs = active.iter().map(|sync| async move {
        sync.wait_reflector_ready()
            .await
            .map(|keys| (*sync, keys))
            .map_err(|e| PromotionError::Reflector(sync.kind(), e))
    });
    let initial_pairs = tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = futures::future::try_join_all(ready_futs) => res?,
    };

    let keys_for = |kind: &str| {
        initial_pairs
            .iter()
            .find(|(s, _)| s.kind() == kind)
            .map(|(_, k)| k)
    };

    // Stage 0: leaf/cache kinds settle their initial snapshots in parallel.
    let leaf_futs = initial_pairs
        .iter()
        .filter(|(s, _)| {
            matches!(
                s.kind(),
                "Namespace"
                    | "Service"
                    | "EndpointSlice"
                    | "Secret"
                    | "ConfigMap"
                    | "ReferenceGrant"
            )
        })
        .map(|(sync, keys)| async move {
            sync.wait_initial_settled(keys, 0)
                .await
                .map_err(|e| PromotionError::Reflector(sync.kind(), e))
        });
    tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = futures::future::try_join_all(leaf_futs) => res?,
    };
    store.mark_policy_inputs_synced();
    let seq_0 = store.event_seq();

    // Stage 0.5: GatewayClasses settle Stage 0 ConfigMap/Secret/LKG inputs
    // and synthesize deleted-class LKG entries before Gateways run.
    if let Some(gc_keys) = keys_for("GatewayClass") {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(false),
            res = syncs.gateway_class.wait_initial_settled(gc_keys, seq_0) => {
                res.map_err(|e| PromotionError::Reflector(syncs.gateway_class.kind(), e))?;
            }
        }
        let live_gc_names: std::collections::HashSet<String> =
            gc_keys.iter().map(|(_, name)| name.clone()).collect();
        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
            store,
            &live_gc_names,
            &crate::tls_policy::controller_namespace(),
        );
    }
    let seq_gc = store.event_seq();

    // Stage 1: Gateways process Stage 0/0.5 events and settle initial Gateways.
    if let Some(gw_keys) = keys_for("Gateway") {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(false),
            res = syncs.gateway.wait_initial_settled(gw_keys, seq_gc) => {
                res.map_err(|e| PromotionError::Reflector(syncs.gateway.kind(), e))?;
            }
        }
    }
    let seq_1 = store.event_seq();

    // Stage 2: ListenerSets (when installed) settle Stage 1 events and
    // converge any multi-hop sibling precedence cascade.
    if let Some(ls_keys) = keys_for("ListenerSet") {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(false),
            res = syncs
                .listener_set
                .wait_initial_siblings_settled(store, ls_keys, seq_1) => {
                res.map_err(|e| PromotionError::Reflector(syncs.listener_set.kind(), e))?;
            }
        }
    }
    store.mark_parents_synced();
    let seq_2 = store.event_seq();

    // Stage 3: Active route kinds process Stage 0-2 parent/service/grant/ns events in parallel.
    let route_futs = initial_pairs
        .iter()
        .filter(|(s, _)| {
            matches!(
                s.kind(),
                "HTTPRoute" | "GRPCRoute" | "TLSRoute" | "TCPRoute" | "UDPRoute"
            )
        })
        .map(|(sync, keys)| async move {
            sync.wait_initial_settled(keys, seq_2)
                .await
                .map_err(|e| PromotionError::Reflector(sync.kind(), e))
        });
    tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = futures::future::try_join_all(route_futs) => res?,
    };
    let seq_3 = store.event_seq();

    // Stage 4: BackendTLSPolicies (when installed) process Stage 0-3 route/service
    // events and converge any multi-hop sibling precedence cascade.
    if let Some(btls_keys) = keys_for("BackendTLSPolicy") {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(false),
            res = syncs
                .backend_tls_policy
                .wait_initial_siblings_settled(store, btls_keys, seq_3) => {
                res.map_err(|e| PromotionError::Reflector(syncs.backend_tls_policy.kind(), e))?;
            }
        }
    }

    // Stage 5: Post-reconcile compile barrier, initial snapshot (version > 0), and gRPC bind.
    let mut compile_completed_rx = store.subscribe_compile_completed();
    let compile_target = store.request_compile();
    tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = compile_completed_rx.wait_for(|&seq| seq >= compile_target) => {
            if res.is_err() {
                return Err(PromotionError::CompileChannelClosed);
            }
        }
    }

    tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = compiled_rx.wait_for(|c| c.version > 0) => {
            if res.is_err() {
                return Err(PromotionError::CompileChannelClosed);
            }
        }
    }

    tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = grpc_ready_rx => {
            if res.is_err() {
                return Err(PromotionError::GrpcReadyChannelClosed);
            }
        }
    }

    Ok(true)
}

pub async fn run_promotion_task(
    store: Arc<ConfigStore>,
    elector: LeaderElector,
    syncs: PromotionSyncs,
    mut signals: PromotionSignals,
    shutdown: LeaderShutdown,
    health: Arc<ControllerHealth>,
) {
    let graceful = shutdown.graceful_token();
    let ready_res = wait_for_promotion_ready(
        elector.client(),
        &store,
        &syncs,
        &mut signals.compiled_rx,
        signals.grpc_ready_rx,
        &graceful,
    )
    .await;
    syncs.finish_tracking();

    match ready_res {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            log::error!(
                "leader election: promotion gate failed ({e}); shutting down to release Lease"
            );
            let _ = signals.promo_failed_tx.send(e.to_string());
            return;
        }
    }

    if elector.config().leader_label_target().is_none() {
        health.set_active_leader(true);
        log::debug!(
            "leader election: POD_NAME or CONTROLLER_POD_SELECTOR unset; skipping leader pod label promotion"
        );
        return;
    }

    loop {
        if shutdown.is_graceful_cancelled() {
            return;
        }
        let sync_res = tokio::select! {
            biased;
            _ = shutdown.forceful_cancelled() => return,
            res = elector.sync_label() => res,
        };
        match sync_res {
            Ok(()) => {
                if !shutdown.is_graceful_cancelled() {
                    health.set_active_leader(true);
                }
                return;
            }
            Err(e) => {
                log::warn!("leader election: leader pod label sync failed: {e}; retrying in 1s");
            }
        }
        tokio::select! {
            biased;
            _ = shutdown.graceful_cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

pub async fn wait_for_promo_failure(rx: &mut Option<oneshot::Receiver<String>>) -> String {
    match rx.take() {
        Some(receiver) => match receiver.await {
            Ok(reason) => reason,
            Err(_) => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use k8s_openapi::api::core::v1::{ConfigMap, Secret};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta};

    use crate::compiler;
    use crate::gateway_types::{BackendTLSPolicy, Gateway, HTTPRoute, ListenerSet};
    use crate::reconcilers;
    use crate::store::{
        ClientValidationOutcome, Event, GatewayClassState, GatewayState, GatewayTlsState,
        NamespacedName,
    };
    use crate::test_support::{
        TestWriters, json_response, lease_json, make_gw, mark_writer_ready, mock_discovery_client,
        pod_json, status_error, test_leader_config,
    };
    use crate::triggers::{
        backend_tls_policies_for, gateway_classes_for, gateways_for, listener_sets_for,
        on_events_tracked, routes_for,
    };

    #[tokio::test]
    async fn promotion_waits_for_delayed_initial_route_even_with_preexisting_version() {
        use futures::StreamExt;

        let store = Arc::new(ConfigStore::new());
        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        // Pre-populate compilation so version >= 1 BEFORE initial HTTPRoute hr-1 settles.
        store.notify_change();
        compiled_rx
            .wait_for(|c| c.version >= 1)
            .await
            .expect("initial snapshot compiled");

        let (mut writers, syncs) = TestWriters::new();

        // Attach real on_events_tracked consumers so continuous dependency churn flows through.
        let mut drainers = Vec::new();
        {
            let r = writers.gateway_class.as_reader();
            let lkg_ns = crate::tls_policy::controller_namespace();
            let stream =
                on_events_tracked(&store, r, syncs.gateway_class.clone(), move |ev, rdr| {
                    gateway_classes_for(ev, &rdr.state(), &lkg_ns)
                });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let s = Arc::clone(&store);
            let r = writers.gateway.as_reader();
            let stream = on_events_tracked(&store, r, syncs.gateway.clone(), move |ev, rdr| {
                gateways_for(ev, &rdr.state(), &s)
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.listener_set.as_reader();
            let stream = on_events_tracked(&store, r, syncs.listener_set.clone(), |ev, rdr| {
                listener_sets_for(ev, &rdr.state())
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.http_route.as_reader();
            let stream = on_events_tracked(&store, r, syncs.http_route.clone(), |ev, rdr| {
                routes_for(ev, &rdr.state())
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.grpc_route.as_reader();
            let stream = on_events_tracked(&store, r, syncs.grpc_route.clone(), |ev, rdr| {
                routes_for(ev, &rdr.state())
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.tls_route.as_reader();
            let stream = on_events_tracked(&store, r, syncs.tls_route.clone(), |ev, rdr| {
                routes_for(ev, &rdr.state())
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.tcp_route.as_reader();
            let stream = on_events_tracked(&store, r, syncs.tcp_route.clone(), |ev, rdr| {
                routes_for(ev, &rdr.state())
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.udp_route.as_reader();
            let stream = on_events_tracked(&store, r, syncs.udp_route.clone(), |ev, rdr| {
                routes_for(ev, &rdr.state())
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.backend_tls_policy.as_reader();
            let stream =
                on_events_tracked(&store, r, syncs.backend_tls_policy.clone(), |ev, rdr| {
                    backend_tls_policies_for(ev, &rdr.state())
                });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }

        writers.mark_core_ready();
        mark_writer_ready(&mut writers.listener_set, &[]);
        mark_writer_ready(&mut writers.reference_grant, &[]);
        mark_writer_ready(&mut writers.grpc_route, &[]);
        mark_writer_ready(&mut writers.tls_route, &[]);
        mark_writer_ready(&mut writers.tcp_route, &[]);
        mark_writer_ready(&mut writers.udp_route, &[]);
        mark_writer_ready(&mut writers.backend_tls_policy, &[]);

        let initial_gw = (*make_gw("default", "gw-1")).clone();
        mark_writer_ready(&mut writers.gateway, &[initial_gw]);

        let initial_hr: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "namespace": "default", "name": "hr-1" },
            "spec": {
                "parentRefs": [{ "name": "gw-1" }]
            }
        }))
        .unwrap();
        mark_writer_ready(&mut writers.http_route, &[initial_hr]);

        // Pre-settle hr-1 early (before gw-1 settles and emits Event::Gateway) to prove
        // causal Stage 1 -> Stage 3 dependency tracking still forces hr-1 to re-settle.
        let early_hr_tick = syncs.http_route.next_tick();
        syncs.http_route.record_settled(
            (Some("default".to_string()), "hr-1".to_string()),
            early_hr_tick,
        );

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        // Spawn promotion BEFORE churn starts so wait_reflector_ready snapshots only
        // initial_keys = {gw-1} and {hr-1}, parking in Stage 1 waiting on gw-1.
        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            let res = wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            )
            .await;
            promo_syncs.finish_tracking();
            res
        });

        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must stay parked in Stage 1 until initial Gateway gw-1 settles"
        );

        // Now start a continuous background stream of unrelated EndpointSlice / post-init
        // HTTPRoute / Service-event churn whose newly created keys never settle.
        let churn_store = Arc::clone(&store);
        let churn_eps_sync = syncs.endpoint_slice.clone();
        let churn_hr_sync = syncs.http_route.clone();
        let mut churn_hr_writer = writers.http_route;
        let churn_task = tokio::spawn(async move {
            let mut idx: u64 = 0;
            loop {
                idx += 1;
                let route_name = format!("churn-rt-{idx}");
                let route: HTTPRoute = serde_json::from_value(serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": { "namespace": "default", "name": route_name },
                    "spec": {
                        "rules": [{
                            "backendRefs": [{ "name": "churn-svc", "port": 80 }]
                        }]
                    }
                }))
                .unwrap();
                churn_hr_writer.apply_watcher_event(&kube::runtime::watcher::Event::Apply(route));
                let _ = churn_eps_sync.next_tick();
                churn_hr_sync.mark_needed(Some("default".to_string()), route_name);
                churn_store.publish(Event::Service(NamespacedName {
                    namespace: "default".to_string(),
                    name: "churn-svc".to_string(),
                }));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        // Publish Event::Gateway(gw-1) and settle gw-1 in Stage 1 while churn runs.
        let gw_tick = syncs.gateway.next_tick();
        store.publish(Event::Gateway(NamespacedName {
            namespace: "default".to_string(),
            name: "gw-1".to_string(),
        }));
        syncs
            .gateway
            .record_settled((Some("default".to_string()), "gw-1".to_string()), gw_tick);

        // Stage 3 must STILL block waiting for hr-1 to settle *after* Event::Gateway,
        // even though hr-1 settled early and compiled_rx.version >= 1.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must block until hr-1 settles after Stage 1 Event::Gateway"
        );

        // Now settle hr-1 with a new tick while the unrelated churn stream continues at full speed.
        let tick = syncs.http_route.next_tick();
        syncs
            .http_route
            .record_settled((Some("default".to_string()), "hr-1".to_string()), tick);

        let res = tokio::time::timeout(Duration::from_secs(2), promo_handle)
            .await
            .expect("promotion must complete promptly despite ongoing unrelated churn")
            .unwrap()
            .unwrap();
        assert!(res);

        // Startup tracking maps must be dropped and remain unpopulated while churn continues.
        for s in syncs.all() {
            assert!(
                !s.is_tracking(),
                "{} must stop tracking after promotion",
                s.kind()
            );
            assert_eq!(
                s.tracked_counts(),
                None,
                "{} must release startup tracking maps after promotion",
                s.kind()
            );
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let post_tick = syncs.http_route.next_tick();
        syncs.http_route.record_settled(
            (Some("default".to_string()), "after-promo".to_string()),
            post_tick,
        );
        for s in syncs.all() {
            assert_eq!(s.tracked_counts(), None);
        }

        churn_task.abort();
        for d in drainers {
            d.abort();
        }
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_acknowledges_compile_when_fingerprint_is_unchanged() {
        let store = Arc::new(ConfigStore::new());
        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        store.notify_change();
        compiled_rx.wait_for(|c| c.version >= 1).await.unwrap();
        let baseline_ack = *store.subscribe_compile_completed().borrow();

        let (mut writers, syncs) = TestWriters::new();
        writers.mark_all_ready();

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        let ready = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_promotion_ready(
                &client,
                &store,
                &syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            ),
        )
        .await
        .expect("promotion must acknowledge unchanged-fingerprint compile without hanging")
        .unwrap();
        assert!(ready);
        assert_eq!(compiled_rx.borrow().version, 1);
        assert!(*store.subscribe_compile_completed().borrow() > baseline_ack);
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_fails_when_core_reflector_writer_drops() {
        use kube::client::Body;

        let store = Arc::new(ConfigStore::new());
        let (_tx, compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let (mut writers, syncs) = TestWriters::new();
        mark_writer_ready(&mut writers.gateway_class, &[]);
        mark_writer_ready(&mut writers.http_route, &[]);
        mark_writer_ready(&mut writers.namespace, &[]);
        mark_writer_ready(&mut writers.service, &[]);
        mark_writer_ready(&mut writers.endpoint_slice, &[]);
        mark_writer_ready(&mut writers.secret, &[]);
        mark_writer_ready(&mut writers.config_map, &[]);
        mark_writer_ready(&mut writers.listener_set, &[]);
        mark_writer_ready(&mut writers.reference_grant, &[]);
        mark_writer_ready(&mut writers.grpc_route, &[]);
        mark_writer_ready(&mut writers.tls_route, &[]);
        mark_writer_ready(&mut writers.tcp_route, &[]);
        mark_writer_ready(&mut writers.udp_route, &[]);
        mark_writer_ready(&mut writers.backend_tls_policy, &[]);

        // Drop the core Gateway reflector writer before InitDone.
        drop(writers.gateway);

        let set_leader_patches = Arc::new(AtomicUsize::new(0));
        let clear_patches = Arc::new(AtomicUsize::new(0));
        let lease_released = Arc::new(AtomicBool::new(false));
        let set_leader_patches_srv = Arc::clone(&set_leader_patches);
        let clear_patches_srv = Arc::clone(&clear_patches);
        let lease_released_srv = Arc::clone(&lease_released);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let set_leader_patches_srv = Arc::clone(&set_leader_patches_srv);
            let clear_patches_srv = Arc::clone(&clear_patches_srv);
            let lease_released_srv = Arc::clone(&lease_released_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if path == "/apis/gateway.networking.k8s.io/v1" {
                    let list = serde_json::json!({
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "gateway.networking.k8s.io/v1",
                        "resources": [
                            {"name": "gatewayclasses", "singularName": "", "namespaced": false, "kind": "GatewayClass", "verbs": ["list"]},
                            {"name": "gateways", "singularName": "", "namespaced": true, "kind": "Gateway", "verbs": ["list"]},
                            {"name": "httproutes", "singularName": "", "namespaced": true, "kind": "HTTPRoute", "verbs": ["list"]},
                        ]
                    });
                    return json_response(200, &list);
                }

                if path == "/apis/gateway.networking.k8s.io/v1beta1" {
                    return json_response(404, &status_error(404, "NotFound", "absent"));
                }

                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        let pod = pod_json(
                            "ctrl-self",
                            Some("5"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller"
                            })),
                        );
                        return json_response(200, &pod);
                    }
                    if method == http::Method::PATCH {
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        if body.pointer("/metadata/labels/minkgw.dev~1leader")
                            == Some(&serde_json::Value::Null)
                        {
                            clear_patches_srv.fetch_add(1, Ordering::SeqCst);
                        } else {
                            set_leader_patches_srv.fetch_add(1, Ordering::SeqCst);
                        }
                        return json_response(200, &pod_json("ctrl-self", Some("6"), None));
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
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let updated: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(
                            updated.pointer("/metadata/resourceVersion"),
                            Some(&serde_json::json!("11"))
                        );
                        assert_eq!(
                            updated.pointer("/spec/leaseDurationSeconds"),
                            Some(&serde_json::json!(1))
                        );
                        if updated.pointer("/spec/holderIdentity") == Some(&serde_json::json!("")) {
                            lease_released_srv.store(true, Ordering::SeqCst);
                        }
                        return json_response(200, &updated);
                    }
                }

                panic!("unexpected API request during failure handoff: {method} {path}");
            }
        });

        let elector = LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("ctrl-self", true),
        );
        let (_grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        let shutdown = LeaderShutdown::new();
        let (promo_failed_tx, promo_failed_rx) = oneshot::channel::<String>();
        let mut promo_failed_rx = Some(promo_failed_rx);

        let promo_handle = tokio::spawn(run_promotion_task(
            Arc::clone(&store),
            elector.clone(),
            syncs.clone(),
            PromotionSignals {
                compiled_rx,
                grpc_ready_rx,
                promo_failed_tx,
            },
            shutdown.clone(),
            Arc::new(ControllerHealth::new()),
        ));

        let reason = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_promo_failure(&mut promo_failed_rx),
        )
        .await
        .expect("dropped core reflector must trigger main shutdown handoff");
        assert!(
            reason.contains("Gateway"),
            "expected Gateway reflector error, got: {reason}"
        );

        shutdown.cancel_graceful();
        let _ = promo_handle.await;
        elector.clear_label().await;
        elector.release().await;

        assert_eq!(set_leader_patches.load(Ordering::SeqCst), 0);
        assert_eq!(clear_patches.load(Ordering::SeqCst), 1);
        assert!(
            lease_released.load(Ordering::SeqCst),
            "terminal promotion failure handoff must release the Lease"
        );
        for s in syncs.all() {
            assert_eq!(s.tracked_counts(), None);
        }
    }

    #[tokio::test]
    async fn promotion_releases_tracking_maps_when_pod_labeling_is_disabled() {
        let store = Arc::new(ConfigStore::new());
        let (tx, compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop_until(comp_store, tx, std::future::pending::<()>()).await;
        });
        let (mut writers, syncs) = TestWriters::new();
        for s in syncs.all() {
            assert!(s.is_tracking());
            assert!(s.tracked_counts().is_some());
        }
        writers.mark_core_ready();

        let elector = LeaderElector::new(
            mock_discovery_client(&[], None),
            test_leader_config("dev-host", false),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        let (promo_failed_tx, promo_failed_rx) = oneshot::channel::<String>();
        let health = Arc::new(ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        assert!(!health.is_ready());
        let _ = grpc_ready_tx.send(());

        tokio::time::timeout(
            Duration::from_secs(2),
            run_promotion_task(
                store,
                elector,
                syncs.clone(),
                PromotionSignals {
                    compiled_rx,
                    grpc_ready_rx,
                    promo_failed_tx,
                },
                LeaderShutdown::new(),
                Arc::clone(&health),
            ),
        )
        .await
        .expect(
            "unlabeled promotion gate must complete once informers, compile, and gRPC are ready",
        );

        assert!(
            health.is_ready(),
            "unified promotion gate must mark active leader ready even without pod labeling"
        );
        assert!(
            promo_failed_rx.await.is_err(),
            "disabled pod labeling must exit cleanly without triggering failure"
        );
        for s in syncs.all() {
            assert!(!s.is_tracking());
            assert_eq!(s.tracked_counts(), None);
        }
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_reports_grpc_failure_when_pod_labeling_is_disabled() {
        let store = Arc::new(ConfigStore::new());
        let (tx, compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop_until(comp_store, tx, std::future::pending::<()>()).await;
        });
        let (mut writers, syncs) = TestWriters::new();
        writers.mark_core_ready();

        let elector = LeaderElector::new(
            mock_discovery_client(&[], None),
            test_leader_config("dev-host", false),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        drop(grpc_ready_tx);
        let (promo_failed_tx, promo_failed_rx) = oneshot::channel::<String>();
        let health = Arc::new(ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();

        tokio::time::timeout(
            Duration::from_secs(2),
            run_promotion_task(
                store,
                elector,
                syncs,
                PromotionSignals {
                    compiled_rx,
                    grpc_ready_rx,
                    promo_failed_tx,
                },
                LeaderShutdown::new(),
                Arc::clone(&health),
            ),
        )
        .await
        .expect("unlabeled promotion gate must exit when gRPC ready channel closes");

        assert!(!health.is_ready());
        let err = promo_failed_rx.await.expect(
            "closed gRPC readiness channel must surface promo failure even without pod labeling",
        );
        assert!(err.contains("gRPC readiness signal closed"), "{err}");
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_delays_readiness_until_leader_pod_label_sync_succeeds() {
        use kube::client::Body;

        let store = Arc::new(ConfigStore::new());
        let (tx, compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop_until(comp_store, tx, std::future::pending::<()>()).await;
        });
        let (mut writers, syncs) = TestWriters::new();
        writers.mark_core_ready();

        let patch_attempts = Arc::new(AtomicUsize::new(0));
        let first_patch_failed = Arc::new(tokio::sync::Notify::new());
        let patch_attempts_srv = Arc::clone(&patch_attempts);
        let first_patch_failed_srv = Arc::clone(&first_patch_failed);

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let patch_attempts_srv = Arc::clone(&patch_attempts_srv);
            let first_patch_failed_srv = Arc::clone(&first_patch_failed_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if path == "/apis/gateway.networking.k8s.io/v1" {
                    let list = serde_json::json!({
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "gateway.networking.k8s.io/v1",
                        "resources": []
                    });
                    return json_response(200, &list);
                }

                if path == "/apis/gateway.networking.k8s.io/v1beta1" {
                    return json_response(404, &status_error(404, "NotFound", "absent"));
                }

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "items": [pod_json(
                            "minkgw-ctrl-1",
                            Some("1"),
                            Some(serde_json::json!({ "app.kubernetes.io/component": "controller" })),
                        )]
                    });
                    return json_response(200, &list);
                }

                if path == "/api/v1/namespaces/minkgw-system/pods/minkgw-ctrl-1" {
                    if method == http::Method::GET {
                        let pod = pod_json(
                            "minkgw-ctrl-1",
                            Some("1"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller"
                            })),
                        );
                        return json_response(200, &pod);
                    }
                    if method == http::Method::PATCH {
                        let _ = req.into_body().collect_bytes().await.unwrap();
                        let attempt = patch_attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            first_patch_failed_srv.notify_waiters();
                            return json_response(
                                500,
                                &status_error(500, "InternalError", "injected patch failure"),
                            );
                        }
                        let updated = pod_json(
                            "minkgw-ctrl-1",
                            Some("2"),
                            Some(serde_json::json!({
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            })),
                        );
                        return json_response(200, &updated);
                    }
                }

                panic!("unexpected API request in labeled promotion test: {method} {path}");
            }
        });

        let elector = LeaderElector::new(
            kube::Client::new(svc, "minkgw-system"),
            test_leader_config("minkgw-ctrl-1", true),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        let (promo_failed_tx, promo_failed_rx) = oneshot::channel::<String>();
        let health = Arc::new(ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        assert!(!health.is_ready());
        let _ = grpc_ready_tx.send(());

        let promo_handle = tokio::spawn(run_promotion_task(
            store,
            elector,
            syncs,
            PromotionSignals {
                compiled_rx,
                grpc_ready_rx,
                promo_failed_tx,
            },
            LeaderShutdown::new(),
            Arc::clone(&health),
        ));

        tokio::time::timeout(Duration::from_secs(2), first_patch_failed.notified())
            .await
            .expect("first leader pod label PATCH attempt must fire");
        assert!(
            !health.is_ready(),
            "/readyz must remain 503 while leader pod label sync is failing"
        );

        tokio::time::timeout(Duration::from_secs(3), promo_handle)
            .await
            .expect("promotion task must complete after retry succeeds")
            .expect("promotion task must not panic");

        assert!(
            health.is_ready(),
            "/readyz must flip to 200 only once leader pod label sync succeeds"
        );
        assert_eq!(patch_attempts.load(Ordering::SeqCst), 2);
        assert!(promo_failed_rx.await.is_err());
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_waits_for_slow_installed_optional_crd_and_skips_absent_one() {
        let store = Arc::new(ConfigStore::new());
        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        store.notify_change();
        compiled_rx.wait_for(|c| c.version >= 1).await.unwrap();

        let (mut writers, syncs) = TestWriters::new();
        writers.mark_core_ready();
        // GRPCRoute IS installed in v1 below, but its reflector is slow (>2s).
        // All other optional CRDs (ListenerSet, TLSRoute, TCPRoute, UDPRoute,
        // BackendTLSPolicy, ReferenceGrant) are absent in discovery; dropping
        // ReferenceGrant and leaving ListenerSet uninitialized proves absent
        // optional CRDs are skipped completely.
        drop(writers.reference_grant);

        let client = mock_discovery_client(
            &["gatewayclasses", "gateways", "httproutes", "grpcroutes"],
            None,
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            )
            .await
        });

        // Wait longer than the legacy 2s timeout: promotion MUST still be blocked
        // waiting on installed GRPCRoute!
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(2100)) => {}
            res = &mut promo_handle => {
                panic!("promotion bypassed slow installed optional GRPCRoute CRD: {res:?}");
            }
        }

        // Now complete GRPCRoute initial list; absent optional CRDs must not block.
        mark_writer_ready(&mut writers.grpc_route, &[]);
        let res = tokio::time::timeout(Duration::from_secs(2), promo_handle)
            .await
            .expect("promotion must finish promptly once installed GRPCRoute settles")
            .unwrap()
            .unwrap();
        assert!(res);
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_reconciles_backend_tls_policy_and_gateway_tls_after_leaf_caches_settle() {
        use futures::StreamExt;
        use std::collections::BTreeMap;
        use std::sync::Mutex;

        let store = Arc::new(ConfigStore::new());
        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            version: 0,
            ..Default::default()
        });
        let compiled_check_rx = tx.subscribe();
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        store.gateway_classes.insert(
            "minkgw".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );

        let cm = ConfigMap {
            metadata: ObjectMeta {
                namespace: Some("default".into()),
                name: Some("ca-cm".into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                "ca.crt".into(),
                reconcilers::gateway::tests::TEST_CERT_PEM.into(),
            )])),
            ..Default::default()
        };
        let sec = Secret {
            metadata: ObjectMeta {
                namespace: Some("default".into()),
                name: Some("tls-sec".into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([
                (
                    "tls.crt".into(),
                    k8s_openapi::ByteString(
                        reconcilers::gateway::tests::TEST_CERT_PEM
                            .as_bytes()
                            .to_vec(),
                    ),
                ),
                (
                    "tls.key".into(),
                    k8s_openapi::ByteString(
                        reconcilers::gateway::tests::TEST_KEY_PEM
                            .as_bytes()
                            .to_vec(),
                    ),
                ),
            ])),
            ..Default::default()
        };
        let gw: Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "namespace": "default", "name": "gw-tls", "generation": 1 },
            "spec": {
                "gatewayClassName": "minkgw",
                "listeners": [{
                    "name": "https",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{ "name": "tls-sec" }]
                    }
                }],
                "tls": {
                    "frontend": {
                        "default": {
                            "validation": {
                                "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca-cm" }]
                            }
                        }
                    },
                    "backend": {
                        "clientCertificateRef": { "name": "tls-sec" }
                    }
                }
            }
        }))
        .unwrap();
        let btls: BackendTLSPolicy = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha3",
            "kind": "BackendTLSPolicy",
            "metadata": { "namespace": "default", "name": "btls-1", "generation": 1 },
            "spec": {
                "targetRefs": [{ "group": "", "kind": "Service", "name": "svc-1" }],
                "validation": {
                    "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca-cm" }],
                    "hostname": "svc-1.default.svc.cluster.local"
                }
            }
        }))
        .unwrap();

        let (mut writers, syncs) = TestWriters::new();

        // Forward real on_events_tracked notifications into mpsc queues for Gateway and BackendTLSPolicy.
        // Do NOT wire `.watches(ConfigMap/Secret)` to simulate independent watches being held.
        let (gw_trig_tx, mut gw_trig_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (btls_trig_tx, mut btls_trig_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let mut drainers = Vec::new();
        {
            let r = writers.gateway_class.as_reader();
            let lkg_ns = crate::tls_policy::controller_namespace();
            let stream =
                on_events_tracked(&store, r, syncs.gateway_class.clone(), move |ev, rdr| {
                    gateway_classes_for(ev, &rdr.state(), &lkg_ns)
                });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {}
            }));
        }
        {
            let r = writers.gateway.as_reader();
            let s = Arc::clone(&store);
            let stream = on_events_tracked(&store, r, syncs.gateway.clone(), move |ev, rdr| {
                gateways_for(ev, &rdr.state(), &s)
            });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {
                    let _ = gw_trig_tx.send(());
                }
            }));
        }
        {
            let r = writers.backend_tls_policy.as_reader();
            let stream =
                on_events_tracked(&store, r, syncs.backend_tls_policy.clone(), |ev, rdr| {
                    backend_tls_policies_for(ev, &rdr.state())
                });
            drainers.push(tokio::spawn(async move {
                tokio::pin!(stream);
                while stream.next().await.is_some() {
                    let _ = btls_trig_tx.send(());
                }
            }));
        }

        // Mark everything ready EXCEPT ConfigMap and Secret (which still block in Stage 0).
        mark_writer_ready(&mut writers.gateway_class, &[]);
        mark_writer_ready(&mut writers.namespace, &[]);
        mark_writer_ready(&mut writers.service, &[]);
        mark_writer_ready(&mut writers.endpoint_slice, &[]);
        mark_writer_ready(&mut writers.http_route, &[]);
        mark_writer_ready(&mut writers.listener_set, &[]);
        mark_writer_ready(&mut writers.reference_grant, &[]);
        mark_writer_ready(&mut writers.grpc_route, &[]);
        mark_writer_ready(&mut writers.tls_route, &[]);
        mark_writer_ready(&mut writers.tcp_route, &[]);
        mark_writer_ready(&mut writers.udp_route, &[]);
        mark_writer_ready(&mut writers.gateway, std::slice::from_ref(&gw));
        mark_writer_ready(&mut writers.backend_tls_policy, std::slice::from_ref(&btls));

        let reconcile_gw =
            |gw: &Gateway, store: &ConfigStore, gw_sync: &crate::registry::ControllerSync| {
                let started_tick = gw_sync.next_tick();
                let ns = gw.metadata.namespace.as_deref().unwrap_or("default");
                let name = gw.metadata.name.as_deref().unwrap_or_default();
                let generation = gw.metadata.generation.unwrap_or(1);
                let (gateway_tls, backend_resolved_refs) =
                    reconcilers::gateway::resolve_gateway_tls(gw.spec.tls.as_ref(), ns, store);
                let (state, _, _) = reconcilers::gateway::evaluate_gateway(
                    name,
                    ns,
                    generation,
                    &gw.spec.gateway_class_name,
                    &gw.spec.listeners,
                    &gateway_tls,
                    None,
                    Vec::new(),
                    store,
                );
                let key = NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                };
                let tls_changed = if gateway_tls == GatewayTlsState::default() {
                    store.gateway_tls.remove(&key).is_some()
                } else {
                    store.gateway_tls.insert(key.clone(), gateway_tls.clone())
                        != Some(gateway_tls.clone())
                };
                let state_changed =
                    store.insert_and_notify(&store.gateways, key.clone(), state.clone());
                if tls_changed && !state_changed {
                    store.notify_change();
                }
                if state_changed || tls_changed {
                    store.publish(Event::Gateway(key));
                }
                gw_sync.record_settled((Some(ns.to_string()), name.to_string()), started_tick);
                (backend_resolved_refs, gateway_tls, state)
            };

        let last_btls_conds: Arc<Mutex<Vec<Condition>>> = Arc::new(Mutex::new(Vec::new()));
        let reconcile_btls = |btls: &BackendTLSPolicy,
                              store: &ConfigStore,
                              btls_sync: &crate::registry::ControllerSync,
                              conds_out: &Mutex<Vec<Condition>>| {
            let started_tick = btls_sync.next_tick();
            let conds = reconcilers::policy_common::reconcile_publishing(
                store,
                &store.backend_tls_policies,
                "BackendTLSPolicy",
                &btls.metadata,
                || reconcilers::backend_tls_policy::reconcile_inner(btls, store),
            )
            .unwrap();
            *conds_out.lock().unwrap() = conds.clone();
            let ns = btls.metadata.namespace.clone();
            let name = btls.metadata.name.clone().unwrap_or_default();
            btls_sync.record_settled((ns, name), started_tick);
            conds
        };

        // Initial reconciles run BEFORE leaf ConfigMap/Secret caches are populated and
        // record initial settlement ticks that would have allowed promotion to skip re-reconcile
        // if ConfigMap/Secret did not emit sequenced dependency events.
        let (backend_cond, initial_gw_tls, initial_gw_state) =
            reconcile_gw(&gw, &store, &syncs.gateway);
        assert!(!initial_gw_state.listeners[0].resolved_refs);
        assert!(initial_gw_tls.backend_client_cert_ref.is_none());
        assert!(matches!(
            initial_gw_tls.frontend_default,
            Some(ClientValidationOutcome::Invalid { .. })
        ));
        assert!(matches!(backend_cond, Some((false, _, _))));

        let initial_btls_conds =
            reconcile_btls(&btls, &store, &syncs.backend_tls_policy, &last_btls_conds);
        assert!(
            initial_btls_conds
                .iter()
                .any(|c| c.type_ == "Accepted" && c.status == "False")
        );
        assert!(
            initial_btls_conds
                .iter()
                .any(|c| c.type_ == "ResolvedRefs" && c.status == "False")
        );

        // Spawn reactive Gateway & BackendTLSPolicy workers driven solely by `on_events_tracked`.
        let gw_worker_store = Arc::clone(&store);
        let gw_worker_sync = syncs.gateway.clone();
        let gw_worker_obj = gw.clone();
        let gw_worker = tokio::spawn(async move {
            while gw_trig_rx.recv().await.is_some() {
                reconcile_gw(&gw_worker_obj, &gw_worker_store, &gw_worker_sync);
            }
        });
        let btls_worker_store = Arc::clone(&store);
        let btls_worker_sync = syncs.backend_tls_policy.clone();
        let btls_worker_obj = btls.clone();
        let btls_worker_conds = Arc::clone(&last_btls_conds);
        let btls_worker = tokio::spawn(async move {
            while btls_trig_rx.recv().await.is_some() {
                reconcile_btls(
                    &btls_worker_obj,
                    &btls_worker_store,
                    &btls_worker_sync,
                    &btls_worker_conds,
                );
            }
        });

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            )
            .await
        });

        // Still blocked in Stage 0 because ConfigMap and Secret have not settled yet.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must stay blocked until ConfigMap and Secret settle in Stage 0"
        );

        // Now populate and settle Stage 0 ConfigMap and Secret.
        mark_writer_ready(&mut writers.config_map, std::slice::from_ref(&cm));
        reconcilers::configmap::reconcile_configmap_inner(&cm, &store).unwrap();
        let cm_tick = syncs.config_map.next_tick();
        syncs
            .config_map
            .record_settled((Some("default".into()), "ca-cm".into()), cm_tick);

        mark_writer_ready(&mut writers.secret, std::slice::from_ref(&sec));
        reconcilers::secret::reconcile_inner(&sec, &store).unwrap();
        let sec_tick = syncs.secret.next_tick();
        syncs
            .secret
            .record_settled((Some("default".into()), "tls-sec".into()), sec_tick);

        let res = tokio::time::timeout(Duration::from_secs(2), promo_handle)
            .await
            .expect(
                "promotion must finish promptly after ConfigMap/Secret events trigger re-reconcile",
            )
            .unwrap()
            .unwrap();
        assert!(res);

        let gw_key = NamespacedName {
            namespace: "default".into(),
            name: "gw-tls".into(),
        };
        let tls_state = store
            .gateway_tls
            .get(&gw_key)
            .expect("gateway_tls must be populated");
        assert_eq!(
            tls_state.backend_client_cert_ref,
            Some(NamespacedName {
                namespace: "default".into(),
                name: "tls-sec".into(),
            })
        );
        assert!(matches!(
            tls_state.frontend_default,
            Some(ClientValidationOutcome::Valid(_))
        ));

        let gw_state = store
            .gateways
            .get(&gw_key)
            .expect("gateway state must be populated");
        assert!(gw_state.listeners[0].resolved_refs);

        let btls_key = NamespacedName {
            namespace: "default".into(),
            name: "btls-1".into(),
        };
        assert!(
            store
                .backend_tls_policies
                .get(&btls_key)
                .expect("btls policy must be populated")
                .accepted
        );
        let final_btls_conds = last_btls_conds.lock().unwrap().clone();
        assert!(
            final_btls_conds
                .iter()
                .any(|c| c.type_ == "Accepted" && c.status == "True")
        );
        assert!(
            final_btls_conds
                .iter()
                .any(|c| c.type_ == "ResolvedRefs" && c.status == "True")
        );

        let compiled = compiled_check_rx.borrow().clone();
        assert!(compiled.version >= 1);
        assert!(compiled.gateway_backend_tls.iter().any(|entry| {
            entry.gateway_namespace == "default"
                && entry.gateway_name == "gw-tls"
                && entry.cert_pem == reconcilers::gateway::tests::TEST_CERT_PEM
                && entry.key_pem == reconcilers::gateway::tests::TEST_KEY_PEM
        }));
        assert!(compiled.listeners.iter().any(|l| {
            l.gateway_namespace == "default"
                && l.gateway_name == "gw-tls"
                && l.port == 443
                && l.protocol == "HTTPS"
                && l.tls_cert_ref.is_some()
                && l.client_validation.is_some()
        }));

        gw_worker.abort();
        btls_worker.abort();
        for d in drainers {
            d.abort();
        }
        comp_task.abort();
    }

    #[tokio::test]
    async fn promotion_converges_three_sibling_listener_sets_in_adversarial_order() {
        use futures::StreamExt;
        use std::collections::{BTreeMap, HashMap};

        let store = Arc::new(ConfigStore::new());
        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            version: 0,
            ..Default::default()
        });
        let compiled_check_rx = tx.subscribe();
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        store.gateway_classes.insert(
            "minkgw".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,

                ..Default::default()
            },
        );
        let parent_gw: Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "namespace": "default", "name": "gw", "generation": 1 },
            "spec": {
                "gatewayClassName": "minkgw",
                "allowedListeners": {
                    "namespaces": { "from": "All" }
                }
            }
        }))
        .unwrap();
        let gw_key = NamespacedName {
            namespace: "default".into(),
            name: "gw".into(),
        };
        store.insert_and_notify(
            &store.gateways,
            gw_key.clone(),
            GatewayState {
                name: "gw".into(),
                namespace: "default".into(),
                listeners: Vec::new(),
                generation: 1,
                allowed_listener_namespaces_from: Some("All".into()),
                allowed_listener_match_labels: Vec::new(),

                ..Default::default()
            },
        );

        let ls_a: ListenerSet = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": {
                "namespace": "default",
                "name": "ls-a",
                "generation": 1,
                "creationTimestamp": "2026-01-01T00:00:01Z"
            },
            "spec": {
                "parentRef": { "name": "gw" },
                "listeners": [{
                    "name": "http-a",
                    "port": 80,
                    "protocol": "HTTP",
                    "hostname": "a.example.test"
                }]
            }
        }))
        .unwrap();
        let ls_b: ListenerSet = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": {
                "namespace": "default",
                "name": "ls-b",
                "generation": 1,
                "creationTimestamp": "2026-01-01T00:00:02Z"
            },
            "spec": {
                "parentRef": { "name": "gw" },
                "listeners": [{
                    "name": "tls-b",
                    "port": 80,
                    "protocol": "TLS",
                    "hostname": "c.example.test",
                    "tls": { "mode": "Passthrough" }
                }]
            }
        }))
        .unwrap();
        let ls_c: ListenerSet = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": {
                "namespace": "default",
                "name": "ls-c",
                "generation": 1,
                "creationTimestamp": "2026-01-01T00:00:03Z"
            },
            "spec": {
                "parentRef": { "name": "gw" },
                "listeners": [{
                    "name": "http-c",
                    "port": 80,
                    "protocol": "HTTP",
                    "hostname": "c.example.test"
                }]
            }
        }))
        .unwrap();

        let ls_map: Arc<HashMap<String, ListenerSet>> = Arc::new(HashMap::from([
            ("ls-a".to_string(), ls_a.clone()),
            ("ls-b".to_string(), ls_b.clone()),
            ("ls-c".to_string(), ls_c.clone()),
        ]));

        let (mut writers, syncs) = TestWriters::new();
        let gc_reader = writers.gateway_class.as_reader();
        let lkg_ns = crate::tls_policy::controller_namespace();
        let gc_stream = on_events_tracked(
            &store,
            gc_reader,
            syncs.gateway_class.clone(),
            move |ev, rdr| gateway_classes_for(ev, &rdr.state(), &lkg_ns),
        );
        let _gc_drainer = tokio::spawn(async move {
            tokio::pin!(gc_stream);
            while gc_stream.next().await.is_some() {}
        });
        let (gw_trig_tx, mut gw_trig_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let gw_reader = writers.gateway.as_reader();
        let gw_store = Arc::clone(&store);
        let gw_stream =
            on_events_tracked(&store, gw_reader, syncs.gateway.clone(), move |ev, rdr| {
                gateways_for(ev, &rdr.state(), &gw_store)
            });
        let gw_drainer = tokio::spawn(async move {
            tokio::pin!(gw_stream);
            while gw_stream.next().await.is_some() {
                let _ = gw_trig_tx.send(());
            }
        });
        let gw_worker_sync = syncs.gateway.clone();
        let gw_worker = tokio::spawn(async move {
            while gw_trig_rx.recv().await.is_some() {
                let tick = gw_worker_sync.next_tick();
                gw_worker_sync.record_settled((Some("default".into()), "gw".into()), tick);
            }
        });

        let (ls_trig_tx, mut ls_trig_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let ls_reader = writers.listener_set.as_reader();
        let ls_stream =
            on_events_tracked(&store, ls_reader, syncs.listener_set.clone(), |ev, rdr| {
                listener_sets_for(ev, &rdr.state())
            });
        let ls_drainer = tokio::spawn(async move {
            tokio::pin!(ls_stream);
            while let Some(r) = ls_stream.next().await {
                let _ = ls_trig_tx.send(r.name);
            }
        });

        mark_writer_ready(&mut writers.gateway_class, &[]);
        mark_writer_ready(&mut writers.namespace, &[]);
        mark_writer_ready(&mut writers.service, &[]);
        mark_writer_ready(&mut writers.endpoint_slice, &[]);
        mark_writer_ready(&mut writers.secret, &[]);
        mark_writer_ready(&mut writers.config_map, &[]);
        mark_writer_ready(&mut writers.http_route, &[]);
        mark_writer_ready(&mut writers.reference_grant, &[]);
        mark_writer_ready(&mut writers.grpc_route, &[]);
        mark_writer_ready(&mut writers.tls_route, &[]);
        mark_writer_ready(&mut writers.tcp_route, &[]);
        mark_writer_ready(&mut writers.udp_route, &[]);
        mark_writer_ready(&mut writers.backend_tls_policy, &[]);
        mark_writer_ready(&mut writers.gateway, &[parent_gw]);
        mark_writer_ready(&mut writers.listener_set, &[ls_a, ls_b, ls_c]);

        fn reconcile_ls(
            ls_map: &HashMap<String, ListenerSet>,
            name: &str,
            store: &ConfigStore,
            ls_sync: &crate::registry::ControllerSync,
        ) {
            let ls = ls_map.get(name).unwrap();
            let started_tick = ls_sync.next_tick();
            let (state, _, _) =
                reconcilers::listener_set::evaluate_listener_set(ls, store, &BTreeMap::new());
            let key = NamespacedName {
                namespace: "default".into(),
                name: name.to_string(),
            };
            let parent = state.parent_gateway.clone();
            if store.insert_and_notify(&store.listener_sets, key.clone(), state) {
                store.publish(Event::ListenerSet { key, parent });
            }
            ls_sync.record_settled((Some("default".into()), name.to_string()), started_tick);
        }

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        // Start promotion parked in Stage 1 waiting for parent Gateway gw to settle.
        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            )
            .await
        });
        tokio::task::yield_now().await;

        // Pass 1 in adversarial order: ls-b (accepted), ls-c (rejected), ls-a (accepted, emits event).
        reconcile_ls(&ls_map, "ls-b", &store, &syncs.listener_set);
        reconcile_ls(&ls_map, "ls-c", &store, &syncs.listener_set);
        reconcile_ls(&ls_map, "ls-a", &store, &syncs.listener_set);

        let key_of = |name: &str| NamespacedName {
            namespace: "default".into(),
            name: name.to_string(),
        };
        assert!(store.listener_sets.get(&key_of("ls-b")).unwrap().listeners[0].accepted);
        assert!(!store.listener_sets.get(&key_of("ls-c")).unwrap().listeners[0].accepted);
        assert!(store.listener_sets.get(&key_of("ls-a")).unwrap().listeners[0].accepted);

        // Unblock Stage 1 so promotion enters Stage 2 ListenerSet convergence.
        syncs
            .gateway
            .wait_event_seq(store.event_seq())
            .await
            .unwrap();
        let gw_tick = syncs.gateway.next_tick();
        syncs
            .gateway
            .record_settled((Some("default".into()), "gw".into()), gw_tick);

        // Wait until Pass 1 triggers from Event::ListenerSet(ls-a) reach on_events_tracked.
        syncs
            .listener_set
            .wait_event_seq(store.event_seq())
            .await
            .unwrap();
        while ls_trig_rx.try_recv().is_ok() {}

        // Pass 2 in adversarial order: ls-c runs BEFORE ls-b releases its port-80 claim.
        reconcile_ls(&ls_map, "ls-c", &store, &syncs.listener_set);
        reconcile_ls(&ls_map, "ls-b", &store, &syncs.listener_set);
        reconcile_ls(&ls_map, "ls-a", &store, &syncs.listener_set);

        // After Pass 2, ls-b has yielded to ls-a, but ls-c is STILL rejected because ls-c ran first!
        assert!(!store.listener_sets.get(&key_of("ls-b")).unwrap().listeners[0].accepted);
        assert!(!store.listener_sets.get(&key_of("ls-c")).unwrap().listeners[0].accepted);

        // Promotion MUST remain blocked after Pass 2 (proving >2 passes are waited when needed).
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must stay blocked until Pass 3 converges ls-c after ls-b yielded in Pass 2"
        );

        // Start continuous non-sibling Event::Namespace churn to verify wait_initial_siblings_settled
        // is immune to generic needed_after churn and still terminates cleanly once siblings converge.
        let churn_store = Arc::clone(&store);
        let ns_churn = tokio::spawn(async move {
            loop {
                churn_store.publish(Event::Namespace("churn-ns".into()));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        // Drive Pass 3+ from on_events_tracked triggers until promotion finishes.
        let worker_ls_map = Arc::clone(&ls_map);
        let worker_store = Arc::clone(&store);
        let worker_sync = syncs.listener_set.clone();
        let ls_worker = tokio::spawn(async move {
            while let Some(first) = ls_trig_rx.recv().await {
                let mut batch = std::collections::BTreeSet::from([first]);
                while let Ok(more) = ls_trig_rx.try_recv() {
                    batch.insert(more);
                }
                for name in batch {
                    reconcile_ls(&worker_ls_map, &name, &worker_store, &worker_sync);
                }
            }
        });

        let res = match tokio::time::timeout(Duration::from_secs(2), promo_handle).await {
            Ok(inner) => inner.unwrap().unwrap(),
            Err(_) => {
                let ls_states: Vec<_> = ["ls-a", "ls-b", "ls-c"]
                    .iter()
                    .map(|n| {
                        let s = store.listener_sets.get(&key_of(n));
                        (
                            *n,
                            s.as_ref().map(|v| {
                                v.listeners.iter().map(|l| l.accepted).collect::<Vec<_>>()
                            }),
                        )
                    })
                    .collect();
                let sync_counts = syncs.listener_set.tracked_counts();
                let compile_seq = *store.subscribe_compile_completed().borrow();
                let ev_seq = store.event_seq();
                let ver = compiled_check_rx.borrow().version;
                panic!(
                    "promotion must converge all 3 siblings despite Namespace churn; ls_states={ls_states:?}, sync_counts={sync_counts:?}, ev_seq={ev_seq}, compile_seq={compile_seq}, ver={ver}"
                );
            }
        };
        assert!(res);

        ns_churn.abort();
        ls_worker.abort();
        ls_drainer.abort();
        gw_worker.abort();
        gw_drainer.abort();

        // Final ListenerSet state: ls-a and ls-c both accepted, ls-b rejected.
        assert!(store.listener_sets.get(&key_of("ls-a")).unwrap().listeners[0].accepted);
        assert!(!store.listener_sets.get(&key_of("ls-b")).unwrap().listeners[0].accepted);
        assert!(store.listener_sets.get(&key_of("ls-c")).unwrap().listeners[0].accepted);

        // Published CompiledConfig snapshot contains both ls-a and ls-c HTTP listeners and excludes ls-b.
        let compiled = compiled_check_rx.borrow().clone();
        assert!(compiled.version >= 1);
        let listener_hosts: std::collections::BTreeSet<&str> = compiled
            .listeners
            .iter()
            .filter(|l| l.gateway_name == "gw")
            .map(|l| l.hostname.as_str())
            .collect();
        assert!(listener_hosts.contains("a.example.test"));
        assert!(listener_hosts.contains("c.example.test"));
        assert_eq!(
            compiled
                .listeners
                .iter()
                .filter(|l| l.gateway_name == "gw" && l.protocol == "TLS")
                .count(),
            0
        );

        comp_task.abort();
    }

    #[tokio::test]
    async fn mip0002_stage0_5_holds_presync_status_until_inputs_sync() {
        use futures::StreamExt;
        use std::collections::BTreeMap;

        let store = Arc::new(ConfigStore::new());
        store.enable_policy_sync_gate();
        assert!(!store.policy_inputs_synced());

        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        let gc: crate::gateway_types::GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "gc-presync", "generation": 1 },
            "spec": {
                "controllerName": reconcilers::CONTROLLER_NAME,
                "parametersRef": {
                    "group": "",
                    "kind": "ConfigMap",
                    "namespace": "minkgw",
                    "name": "cm-presync"
                }
            }
        }))
        .unwrap();
        let cm = ConfigMap {
            metadata: ObjectMeta {
                namespace: Some("minkgw".into()),
                name: Some("cm-presync".into()),
                resource_version: Some("99".into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                crate::tls_policy::TLS_POLICY_DATA_KEY.into(),
                "audit:\n  blockedKeyAlgorithms: [P-256]\n".into(),
            )])),
            ..Default::default()
        };

        // Pre-sync evaluation holds GatewayClass.status writes (no Accepted=False flap).
        let presync_eval = reconcilers::gateway_class::evaluate_gateway_class_with_support(
            &gc,
            &store,
            "minkgw-presync-test",
            false,
        )
        .unwrap();
        assert!(presync_eval.hold_status_patch);
        assert!(matches!(
            presync_eval.state.policy_state,
            crate::store::GatewayClassPolicyState::Unresolved { pre_sync: true, .. }
        ));
        store
            .gateway_classes
            .insert("gc-presync".into(), presync_eval.state);

        let (mut writers, syncs) = TestWriters::new();
        let (gc_trig_tx, mut gc_trig_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let gc_reader = writers.gateway_class.as_reader();
        let lkg_ns = "minkgw-presync-test".to_string();
        let gc_stream = on_events_tracked(
            &store,
            gc_reader,
            syncs.gateway_class.clone(),
            move |ev, rdr| gateway_classes_for(ev, &rdr.state(), &lkg_ns),
        );
        let gc_drainer = tokio::spawn(async move {
            tokio::pin!(gc_stream);
            while gc_stream.next().await.is_some() {
                let _ = gc_trig_tx.send(());
            }
        });

        let gc_worker_store = Arc::clone(&store);
        let gc_worker_sync = syncs.gateway_class.clone();
        let gc_obj = gc.clone();
        let gc_worker = tokio::spawn(async move {
            while gc_trig_rx.recv().await.is_some() {
                let tick = gc_worker_sync.next_tick();
                let eval = reconcilers::gateway_class::evaluate_gateway_class_with_support(
                    &gc_obj,
                    &gc_worker_store,
                    "minkgw-presync-test",
                    false,
                )
                .unwrap();
                assert!(!eval.hold_status_patch);
                gc_worker_store.insert_and_notify(
                    &gc_worker_store.gateway_classes,
                    "gc-presync".into(),
                    eval.state,
                );
                gc_worker_sync.record_settled((None, "gc-presync".into()), tick);
            }
        });

        // Initial GatewayClass settled pre-sync (no ConfigMap yet).
        mark_writer_ready(&mut writers.gateway_class, std::slice::from_ref(&gc));
        let gc_init_tick = syncs.gateway_class.next_tick();
        syncs
            .gateway_class
            .record_settled((None, "gc-presync".into()), gc_init_tick);

        // Other Stage 0 / optional caches ready, EXCEPT ConfigMap and Secret.
        mark_writer_ready(&mut writers.namespace, &[]);
        mark_writer_ready(&mut writers.service, &[]);
        mark_writer_ready(&mut writers.endpoint_slice, &[]);
        mark_writer_ready(&mut writers.gateway, &[]);
        mark_writer_ready(&mut writers.http_route, &[]);
        mark_writer_ready(&mut writers.listener_set, &[]);
        mark_writer_ready(&mut writers.reference_grant, &[]);
        mark_writer_ready(&mut writers.grpc_route, &[]);
        mark_writer_ready(&mut writers.tls_route, &[]);
        mark_writer_ready(&mut writers.tcp_route, &[]);
        mark_writer_ready(&mut writers.udp_route, &[]);
        mark_writer_ready(&mut writers.backend_tls_policy, &[]);

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            )
            .await
        });

        // Must stay blocked while ConfigMap/Secret caches are unsynced.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must hold Stage 0 until ConfigMap & Secret sync"
        );

        // Settle delayed Stage 0 ConfigMap and Secret -> triggers Event::PolicyInputsSynced ->
        // wakes Stage 0.5 gc_worker -> GatewayClass becomes Active -> promotion succeeds!
        mark_writer_ready(&mut writers.config_map, std::slice::from_ref(&cm));
        reconcilers::configmap::reconcile_configmap_inner(&cm, &store).unwrap();
        let cm_tick = syncs.config_map.next_tick();
        syncs
            .config_map
            .record_settled((Some("minkgw".into()), "cm-presync".into()), cm_tick);
        mark_writer_ready(&mut writers.secret, &[]);

        let res = tokio::time::timeout(Duration::from_secs(2), promo_handle)
            .await
            .expect("promotion must finish after PolicyInputsSynced wakes Stage 0.5")
            .unwrap()
            .unwrap();
        assert!(res);
        assert!(store.policy_inputs_synced());
        assert!(
            matches!(
                store
                    .gateway_classes
                    .get("gc-presync")
                    .unwrap()
                    .policy_state,
                crate::store::GatewayClassPolicyState::Active { .. }
            ),
            "GatewayClass must be Active before promotion finishes"
        );

        gc_worker.abort();
        gc_drainer.abort();
        comp_task.abort();
    }

    #[tokio::test]
    async fn mip0002_stage0_5_synthesizes_deleted_class_lkg_across_restart() {
        use std::collections::BTreeMap;

        let store = Arc::new(ConfigStore::new());
        let lkg_ns = crate::tls_policy::controller_namespace();

        let (rec_json, enforce_digest) = {
            let crate::tls_policy::ValidatedTlsPolicy::Active(policy) =
                crate::tls_policy::validate_tls_policy_yaml_with_support(
                    "enforce:\n  blockedKeyAlgorithms: [P-256]\n",
                    true,
                )
                .unwrap()
            else {
                panic!("expected Active");
            };
            let rec = crate::tls_policy::LkgPolicyRecord {
                version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
                gateway_class: "gc-deleted-restart".into(),
                cm_namespace: "minkgw".into(),
                cm_name: "p-cm".into(),
                cm_rv: "11".into(),
                policy: (*policy).clone(),
            };
            (serde_json::to_string(&rec).unwrap(), policy.enforce_digest)
        };

        let lkg_secret = Secret {
            metadata: ObjectMeta {
                namespace: Some(lkg_ns.clone()),
                name: Some(crate::tls_policy::LKG_SECRET_NAME.into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                "gc-deleted-restart".into(),
                k8s_openapi::ByteString(rec_json.into_bytes()),
            )])),
            ..Default::default()
        };

        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        let (mut writers, syncs) = TestWriters::new();
        writers.mark_all_ready();
        mark_writer_ready(&mut writers.secret, std::slice::from_ref(&lkg_secret));
        reconcilers::secret::reconcile_inner(&lkg_secret, &store).unwrap();
        let sec_tick = syncs.secret.next_tick();
        syncs.secret.record_settled(
            (Some(lkg_ns), crate::tls_policy::LKG_SECRET_NAME.into()),
            sec_tick,
        );

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_promotion_ready(
                &client,
                &store,
                &syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(res);

        let synthesized = store
            .gateway_classes
            .get("gc-deleted-restart")
            .expect("Stage 0.5 must synthesize deleted GatewayClass from LKG Secret");
        assert!(!synthesized.accepted);
        assert!(synthesized.deleted);
        assert!(matches!(
            &synthesized.policy_state,
            crate::store::GatewayClassPolicyState::Retained {
                policy: Some(p),
                ..
            } if p.enforce_digest == enforce_digest
        ));

        comp_task.abort();
    }

    #[tokio::test]
    async fn mip0003_stage3_holds_parent_cleanup_until_parents_synced() {
        use futures::StreamExt;

        let store = Arc::new(ConfigStore::new());
        store.enable_parent_sync_gate();
        assert!(!store.parents_synced());

        let (tx, mut compiled_rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            ..Default::default()
        });
        let comp_store = Arc::clone(&store);
        let comp_task = tokio::spawn(async move {
            compiler::compilation_loop(comp_store, tx).await;
        });

        let route: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt-presync", "namespace": "apps", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "gw-missing", "namespace": "infra" }],
                "rules": []
            }
        }))
        .unwrap();

        let (mut writers, syncs) = TestWriters::new();
        let (hr_trig_tx, mut hr_trig_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let hr_reader = writers.http_route.as_reader();
        let hr_stream =
            on_events_tracked(&store, hr_reader, syncs.http_route.clone(), |ev, rdr| {
                routes_for(ev, &rdr.state())
            });
        let hr_drainer = tokio::spawn(async move {
            tokio::pin!(hr_stream);
            while hr_stream.next().await.is_some() {
                let _ = hr_trig_tx.send(());
            }
        });

        let hr_worker_store = Arc::clone(&store);
        let hr_worker_sync = syncs.http_route.clone();
        let saw_synced_on_rerun = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_flag = Arc::clone(&saw_synced_on_rerun);
        let hr_worker = tokio::spawn(async move {
            while hr_trig_rx.recv().await.is_some() {
                let tick = hr_worker_sync.next_tick();
                if hr_worker_store.parents_synced() {
                    saw_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                hr_worker_sync.record_settled((Some("apps".into()), "rt-presync".into()), tick);
            }
        });

        mark_writer_ready(&mut writers.http_route, std::slice::from_ref(&route));
        let hr_init_tick = syncs.http_route.next_tick();
        syncs
            .http_route
            .record_settled((Some("apps".into()), "rt-presync".into()), hr_init_tick);

        // Ready all other caches EXCEPT Gateway so Stage 1 holds.
        mark_writer_ready(&mut writers.gateway_class, &[]);
        mark_writer_ready(&mut writers.namespace, &[]);
        mark_writer_ready(&mut writers.service, &[]);
        mark_writer_ready(&mut writers.endpoint_slice, &[]);
        mark_writer_ready(&mut writers.secret, &[]);
        mark_writer_ready(&mut writers.config_map, &[]);
        mark_writer_ready(&mut writers.listener_set, &[]);
        mark_writer_ready(&mut writers.reference_grant, &[]);
        mark_writer_ready(&mut writers.grpc_route, &[]);
        mark_writer_ready(&mut writers.tls_route, &[]);
        mark_writer_ready(&mut writers.tcp_route, &[]);
        mark_writer_ready(&mut writers.udp_route, &[]);
        mark_writer_ready(&mut writers.backend_tls_policy, &[]);

        let client = mock_discovery_client(
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "listenersets",
                "grpcroutes",
                "tlsroutes",
                "tcproutes",
                "udproutes",
                "backendtlspolicies",
            ],
            Some(&["referencegrants"]),
        );
        let (grpc_ready_tx, grpc_ready_rx) = oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let cancel = CancellationToken::new();

        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &cancel,
            )
            .await
        });

        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must hold while Gateways are unsynced"
        );
        assert!(!store.parents_synced());

        // Settle Gateway -> Stage 2 completes -> mark_parents_synced publishes Event::ParentsSynced ->
        // Stage 3 route worker reruns with parents_synced() == true and promotion finishes.
        mark_writer_ready(&mut writers.gateway, &[]);

        let res = tokio::time::timeout(Duration::from_secs(2), promo_handle)
            .await
            .expect("promotion must finish after ParentsSynced wakes Stage 3")
            .unwrap()
            .unwrap();
        assert!(res);
        assert!(store.parents_synced());
        assert!(saw_synced_on_rerun.load(std::sync::atomic::Ordering::SeqCst));

        hr_worker.abort();
        hr_drainer.abort();
        comp_task.abort();
    }
}
