use std::sync::Arc;

use minkgw_controller::compiler;
use minkgw_controller::dataplane_auth::DataPlaneAuthenticator;
use minkgw_controller::descriptors;
use minkgw_controller::gateway_class_restore;
use minkgw_controller::grpc_server;
use minkgw_controller::health;
use minkgw_controller::leader_election::{LeaderElectionConfig, LeaderElector};
use minkgw_controller::listen;
use minkgw_controller::promotion::{
    PromotionSignals, PromotionSyncs, run_promotion_task, wait_for_promo_failure,
};
use minkgw_controller::prune::{PruneReaders, spawn_prune_task};
use minkgw_controller::reconcilers::ReconcileContext;
use minkgw_controller::shutdown::{
    LeaderRuntime, LeaderShutdown, ThreadDrain, wait_for_comp_exit, wait_for_grpc_exit,
    wait_for_leader_lost,
};
use minkgw_controller::store::ConfigStore;
use minkgw_controller::tls::GrpcTlsPaths;
use minkgw_controller::tls_policy;
use minkgw_types::*;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// `/healthz`, `/readyz` and `/metrics`.
const HEALTH_PORT: u16 = 8082;
/// The config stream of the dataplanes.
const GRPC_PORT: u16 = 50051;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Install rustls crypto provider before any TLS operations (required by tonic TLS feature)
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls crypto provider");
    env_logger::init();

    // Shutdown signal shared with pre-lease acquisition so standby pods exit
    // immediately on SIGTERM/SIGINT instead of waiting terminationGracePeriodSeconds.
    let process_shutdown = CancellationToken::new();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    {
        let process_shutdown = process_shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    log::info!("received SIGINT, initiating shutdown");
                }
                _ = sigterm.recv() => {
                    log::info!("received SIGTERM, initiating shutdown");
                }
            }
            process_shutdown.cancel();
        });
    }

    // Bind :8082 /healthz, /readyz, /metrics BEFORE acquire_lease() so warm
    // standby pods pass kubelet probes and never crash-loop.
    let health = Arc::new(health::ControllerHealth::new());
    let health_listener = listen::bind_all_interfaces(HEALTH_PORT)
        .await
        .map_err(|e| format!("failed to bind controller health port {HEALTH_PORT}: {e}"))?;
    let (_health_addr, health_server_handle) =
        health::spawn_health_server(health_listener, Arc::clone(&health)).await?;

    // kube-client 4 defaults `read_timeout` to None. Restore the kube 3 safety net
    // so a dead connection cannot hang a request indefinitely; watches are bounded
    // by the 290 s server-side timeout and bookmarks, so a healthy stream never
    // trips it. Individual writes get a much tighter bound via
    // `status::with_write_timeout`.
    let mut kube_config = kube::Config::infer().await?;
    kube_config.read_timeout = Some(std::time::Duration::from_secs(295));
    let client = kube::Client::try_from(kube_config.clone())?;

    // --- Leader election: wait interruptibly until this instance holds the Lease ---
    let leader_config = LeaderElectionConfig::from_env()?;
    let tls_paths =
        GrpcTlsPaths::from_env().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let elector = LeaderElector::new(client.clone(), leader_config)
        .detect_other_installs(minkgw_controller::reconcilers::controller_name());
    let Some(acquisition) = elector
        .acquire(Arc::clone(&health), process_shutdown.clone(), tls_paths)
        .await
    else {
        health.begin_shutdown();
        log::info!("standby controller received shutdown before acquiring lease; exiting cleanly");
        health_server_handle.abort();
        return Ok(());
    };

    let leader_shutdown = LeaderShutdown::new();
    let renewal_shutdown = CancellationToken::new();
    let grpc_shutdown = CancellationToken::new();
    let (mut leader_lost_rx, renewal_handle) = elector.spawn_renewal(
        acquisition.acquired_at,
        leader_shutdown.graceful_token(),
        renewal_shutdown.clone(),
    );
    let grpc_tls = acquisition.grpc_tls;

    let store = Arc::new(ConfigStore::new());
    store.enable_policy_sync_gate();
    store.enable_parent_sync_gate();
    let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig {
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        ..Default::default()
    });

    let ctx = Arc::new(ReconcileContext {
        store: Arc::clone(&store),
        client: client.clone(),
    });

    // Run compilation loop on a dedicated thread with its own tokio runtime.
    // This guarantees it can never be starved by reconciler tasks flooding
    // the main runtime's worker threads during heavy resource churn.
    let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let comp_store = Arc::clone(&store);
    let comp_tx = tx.clone();
    let comp_shutdown = leader_shutdown.graceful_token();
    if let Err(e) = std::thread::Builder::new()
        .name("compilation-loop".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let msg = format!("failed to build compilation runtime: {e}");
                    log::error!("{msg}");
                    let _ = comp_done_tx.send(Err(msg));
                    return;
                }
            };
            rt.block_on(async move {
                compiler::compilation_loop_until(comp_store, comp_tx, comp_shutdown.cancelled())
                    .await;
                if !comp_shutdown.is_cancelled() {
                    log::error!(
                        "BUG: compilation_loop exited — no more configs will be sent to data planes"
                    );
                }
                let _ = comp_done_tx.send(Ok(()));
            });
        })
    {
        let reason = format!("failed to spawn compilation thread: {e}");
        log::error!("{reason}; shutting down to release Lease");
        LeaderRuntime {
            health: Arc::clone(&health),
            elector,
            leader_shutdown,
            grpc_shutdown,
            renewal_shutdown,
            leader_tasks: Vec::new(),
            comp_done: ThreadDrain::Exited { drained: true },
            grpc_done: ThreadDrain::Exited { drained: true },
            still_leader: true,
            leader_lost_rx,
            renewal_handle: Some(renewal_handle),
        }
        .shutdown()
        .await;
        health_server_handle.abort();
        return Err(reason.into());
    }

    let mut leader_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    // ── Controllers ─────────────────────────────────────────────────────────
    // Every kind is declared once in `minkgw_controller::descriptors` (shared
    // with `prune.rs` and `esr_model::kinds`) and spawned here via
    // `descriptors::spawn_controller`.
    let lkg_ns = tls_policy::controller_namespace();
    let (gc_reader, gc_sync, gc_handle) = descriptors::spawn_controller(
        &descriptors::GATEWAY_CLASS,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(gc_handle);
    let (gw_reader, gw_sync, gw_handle) = descriptors::spawn_controller(
        &descriptors::GATEWAY,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(gw_handle);
    let (ls_reader, ls_sync, ls_handle) = descriptors::spawn_controller(
        &descriptors::LISTENER_SET,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(ls_handle);
    let (hr_reader, hr_sync, hr_handle) = descriptors::spawn_controller(
        &descriptors::HTTP_ROUTE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(hr_handle);
    let (grpc_reader, grpc_sync, grpc_handle) = descriptors::spawn_controller(
        &descriptors::GRPC_ROUTE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(grpc_handle);
    let (tls_reader, tls_sync, tls_handle) = descriptors::spawn_controller(
        &descriptors::TLS_ROUTE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(tls_handle);
    let (tcp_reader, tcp_sync, tcp_handle) = descriptors::spawn_controller(
        &descriptors::TCP_ROUTE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(tcp_handle);
    let (udp_reader, udp_sync, udp_handle) = descriptors::spawn_controller(
        &descriptors::UDP_ROUTE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(udp_handle);
    let (_ns_reader, ns_sync, ns_handle) = descriptors::spawn_controller(
        &descriptors::NAMESPACE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(ns_handle);
    let (rg_reader, rg_sync, rg_handle) = descriptors::spawn_controller(
        &descriptors::REFERENCE_GRANT,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(rg_handle);
    let (eps_reader, eps_sync, eps_handle) = descriptors::spawn_controller(
        &descriptors::ENDPOINT_SLICE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(eps_handle);
    let (svc_reader, svc_sync, svc_handle) = descriptors::spawn_controller(
        &descriptors::SERVICE,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(svc_handle);
    let (btls_reader, btls_sync, btls_handle) = descriptors::spawn_controller(
        &descriptors::BACKEND_TLS_POLICY,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(btls_handle);
    let (cm_reader, cm_sync, cm_handle) = descriptors::spawn_controller(
        &descriptors::CONFIG_MAP,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(cm_handle);
    let (secret_reader, secret_sync, secret_handle) = descriptors::spawn_controller(
        &descriptors::SECRET,
        &client,
        &ctx,
        &lkg_ns,
        leader_shutdown.clone(),
    );
    leader_tasks.push(secret_handle);

    if let Ok(config_map) = std::env::var(gateway_class_restore::CONFIG_MAP_ENV) {
        leader_tasks.push(tokio::spawn(gateway_class_restore::keep(
            client.clone(),
            lkg_ns.clone(),
            config_map,
            leader_shutdown.graceful_token(),
        )));
    }

    let promo_syncs = PromotionSyncs {
        gateway_class: gc_sync,
        gateway: gw_sync,
        http_route: hr_sync,
        namespace: ns_sync,
        service: svc_sync,
        endpoint_slice: eps_sync,
        secret: secret_sync,
        config_map: cm_sync,
        listener_set: ls_sync,
        reference_grant: rg_sync,
        grpc_route: grpc_sync,
        tls_route: tls_sync,
        tcp_route: tcp_sync,
        udp_route: udp_sync,
        backend_tls_policy: btls_sync,
    };

    // Periodic store pruning. kube-rs doesn't always emit ObjectNotFound for
    // deleted objects (e.g. deleted with no requeue pending), so every two
    // minutes each ConfigStore map is checked against the controllers' own
    // reflector caches (no LISTs against the API server).
    {
        let readers = PruneReaders {
            http_routes: hr_reader,
            gateways: gw_reader,
            listener_sets: ls_reader,
            reference_grants: rg_reader,
            grpc_routes: grpc_reader,
            tls_routes: tls_reader,
            tcp_routes: tcp_reader,
            udp_routes: udp_reader,
            backend_tls_policies: btls_reader,
            endpoint_slices: eps_reader,
            services: svc_reader,
            secrets: secret_reader,
            config_maps: cm_reader,
            gateway_classes: gc_reader,
            http_route_ready: promo_syncs.http_route.reflector_ready(),
            gateway_ready: promo_syncs.gateway.reflector_ready(),
            listener_set_ready: promo_syncs.listener_set.reflector_ready(),
            reference_grant_ready: promo_syncs.reference_grant.reflector_ready(),
            grpc_route_ready: promo_syncs.grpc_route.reflector_ready(),
            tls_route_ready: promo_syncs.tls_route.reflector_ready(),
            tcp_route_ready: promo_syncs.tcp_route.reflector_ready(),
            udp_route_ready: promo_syncs.udp_route.reflector_ready(),
            backend_tls_policy_ready: promo_syncs.backend_tls_policy.reflector_ready(),
            endpoint_slice_ready: promo_syncs.endpoint_slice.reflector_ready(),
            service_ready: promo_syncs.service.reflector_ready(),
            secret_ready: promo_syncs.secret.reflector_ready(),
            config_map_ready: promo_syncs.config_map.reflector_ready(),
            gateway_class_ready: promo_syncs.gateway_class.reflector_ready(),
        };
        leader_tasks.push(spawn_prune_task(
            Arc::clone(&store),
            client.clone(),
            leader_shutdown.graceful_token(),
            readers,
        ));
    }

    let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let compiled_rx = tx.subscribe();

    // Start gRPC server on a dedicated tokio runtime so reconciler bursts
    // cannot starve h2 keepalive processing (which caused KeepAliveTimedOut
    // errors and broken-pipe disconnects under heavy resource churn).
    let grpc_store = Arc::clone(&store);
    let grpc_server_shutdown = grpc_shutdown.clone();
    let mut still_leader = true;
    let mut fatal_failure: Option<String> = None;
    let mut comp_done = ThreadDrain::Pending(comp_done_rx);
    // Dedicated gRPC runtime shuts down cleanly via serve_with_incoming_shutdown.
    let mut grpc_done = match std::thread::Builder::new()
        .name("grpc-server".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("grpc-server")
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = grpc_done_tx.send(Err(format!("failed to build gRPC runtime: {e}")));
                    return;
                }
            };
            rt.block_on(async move {
                let bound = listen::bind_all_interfaces(GRPC_PORT)
                    .await
                    .and_then(|listener| Ok((listener.local_addr()?, listener)));
                let (addr, listener) = match bound {
                    Ok(bound) => bound,
                    Err(e) => {
                        let _ = grpc_done_tx.send(Err(format!(
                            "failed to bind controller gRPC port {GRPC_PORT}: {e}"
                        )));
                        return;
                    }
                };

                // Its own client: connections of the shared one would end with
                // this runtime while the Lease still has to be released.
                let review_client = match kube::Client::try_from(kube_config) {
                    Ok(client) => client,
                    Err(e) => {
                        let _ = grpc_done_tx.send(Err(format!(
                            "failed to build the TokenReview client: {e}"
                        )));
                        return;
                    }
                };
                let server = grpc_server::ConfigServer {
                    tx,
                    store: grpc_store,
                    shutdown: grpc_server_shutdown.clone(),
                    auth: Arc::new(DataPlaneAuthenticator::new(review_client)),
                };
                let mut builder = grpc_server::ConfigServer::transport();

                // SEC-1: Optional pre-validated TLS on gRPC server.
                if let Some(tls) = grpc_tls {
                    builder = match builder.tls_config(tls) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = grpc_done_tx.send(Err(format!(
                                "failed to configure gRPC server TLS: {e}"
                            )));
                            return;
                        }
                    };
                    log::info!("gRPC server TLS enabled");
                } else {
                    log::error!("gRPC server running WITHOUT TLS — TLS private keys and data plane tokens will transit in plaintext. Set GRPC_TLS_CERT and GRPC_TLS_KEY to enable.");
                }

                log::info!("controller gRPC server listening on {} (dedicated runtime)", addr);
                let incoming = tonic::transport::server::TcpIncoming::from(listener)
                    .with_nodelay(Some(true));
                let _ = grpc_ready_tx.send(());
                let res = builder
                    .add_service(server.into_service())
                    .serve_with_incoming_shutdown(incoming, grpc_server_shutdown.cancelled())
                    .await
                    .map_err(|e| format!("gRPC server failed: {e}"));
                let _ = grpc_done_tx.send(res);
            });
        }) {
        Ok(_) => ThreadDrain::Pending(grpc_done_rx),
        Err(e) => {
            log::error!("failed to spawn gRPC server thread: {e}; shutting down to release Lease");
            fatal_failure = Some(format!("failed to spawn gRPC server thread: {e}"));
            ThreadDrain::Exited { drained: true }
        }
    };

    if fatal_failure.is_none() {
        // Delayed leader promotion: set active_leader /readyz=200 only after
        // initial informers settle, a first snapshot compiles (version > 0),
        // gRPC binds :50051, and minkgw.dev/leader=true is synced (when
        // pod labeling is configured).
        let (promo_failed_tx, promo_failed_rx) = tokio::sync::oneshot::channel::<String>();
        let mut promo_failed_rx = Some(promo_failed_rx);
        let promo_task = tokio::spawn(run_promotion_task(
            Arc::clone(&store),
            elector.clone(),
            promo_syncs,
            PromotionSignals {
                compiled_rx,
                grpc_ready_rx,
                promo_failed_tx,
            },
            leader_shutdown.clone(),
            Arc::clone(&health),
        ));
        leader_tasks.push(promo_task);

        // Wait for shutdown signal, terminal promotion failure, early gRPC/compile
        // thread exit, another install that this one gives way to, OR leadership
        // loss. The process restarts after each of them.
        let installs_elector = elector.clone();
        tokio::select! {
            _ = process_shutdown.cancelled() => {
                log::info!("received shutdown signal, initiating ordered shutdown");
            }
            _ = installs_elector.wait_until_outranked() => {
                log::info!("releasing the Lease; dataplanes keep their last config meanwhile");
            }
            reason = wait_for_promo_failure(&mut promo_failed_rx) => {
                log::error!("leader promotion failed ({reason}); shutting down to release Lease");
                fatal_failure = Some(format!("leader promotion failed: {reason}"));
            }
            reason = wait_for_grpc_exit(&mut grpc_done) => {
                log::error!("{reason}; shutting down to release Lease");
                fatal_failure = Some(reason);
            }
            reason = wait_for_comp_exit(&mut comp_done) => {
                log::error!("{reason}; shutting down to release Lease");
                fatal_failure = Some(reason);
            }
            _ = wait_for_leader_lost(&mut leader_lost_rx) => {
                still_leader = false;
                log::error!("leadership lost, fencing and shutting down to allow new leader to take over");
            }
        }
    }

    LeaderRuntime {
        health: Arc::clone(&health),
        elector,
        leader_shutdown,
        grpc_shutdown,
        renewal_shutdown,
        leader_tasks,
        comp_done,
        grpc_done,
        still_leader,
        leader_lost_rx,
        renewal_handle: Some(renewal_handle),
    }
    .shutdown()
    .await;
    health_server_handle.abort();

    if let Some(reason) = fatal_failure {
        return Err(reason.into());
    }
    Ok(())
}
