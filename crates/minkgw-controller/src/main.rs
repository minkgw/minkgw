use std::sync::Arc;

use k8s_openapi::api::core::v1::{ConfigMap, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::Api;
use kube::runtime::Controller;
use kube::runtime::reflector::ObjectRef;
use minkgw_controller::compiler;
use minkgw_controller::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant,
    TCPRoute, TLSRoute, UDPRoute,
};
use minkgw_controller::grpc_server;
use minkgw_controller::health;
use minkgw_controller::leader_election::{LeaderElectionConfig, LeaderElector};
use minkgw_controller::promotion::{
    PromotionSignals, PromotionSyncs, run_promotion_task, wait_for_promo_failure,
};
use minkgw_controller::prune::{PruneReaders, spawn_prune_task};
use minkgw_controller::reconcilers::{
    self, ReconcileContext,
    backend_tls_policy::reconcile_backend_tls_policy,
    configmap::{reconcile_configmap, reconcile_configmap_inner},
    endpointslice::{reconcile_endpointslice, reconcile_endpointslice_inner},
    gateway::reconcile_gateway,
    gateway_class::reconcile_gateway_class,
    grpc_route::reconcile_grpc_route,
    http_route::reconcile_http_route,
    l4_route::reconcile_l4_route,
    listener_set::reconcile_listener_set,
    namespace::reconcile_namespace,
    reference_grant::reconcile_reference_grant,
    secret::{reconcile_inner as reconcile_secret_inner, reconcile_secret},
    service::reconcile_service,
    tls_route::reconcile_tls_route,
};
use minkgw_controller::registry::{
    self, ControllerSync, cache_then, controller, spawn_shutdown, spawn_with_sync_shutdown,
    spec_controller,
};
use minkgw_controller::shutdown::{
    LeaderRuntime, LeaderShutdown, ThreadDrain, wait_for_comp_exit, wait_for_grpc_exit,
    wait_for_leader_lost,
};
use minkgw_controller::store::{self, ConfigStore, Event, NamespacedName, RouteKind};
use minkgw_controller::tls::GrpcTlsPaths;
use minkgw_controller::tls_policy;
use minkgw_controller::triggers::{
    RouteRefs, backend_tls_policies_for, backend_tls_policy_references_ca_config_map,
    gateway_class_references_config_map, gateway_classes_for, gateway_references_ca_config_map,
    gateway_references_client_cert_secret, gateway_references_listener_cert_secret, gateways_for,
    listener_sets_for, on_events_tracked, routes_for,
};
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::ConfigDistributionServer;
use minkgw_types::*;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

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
    let (_health_addr, health_server_handle) =
        health::spawn_health_server("[::]:8082", Arc::clone(&health)).await?;

    // kube-client 4 defaults `read_timeout` to None. Restore the kube 3 safety net
    // so a dead connection cannot hang a request indefinitely; watches are bounded
    // by the 290 s server-side timeout and bookmarks, so a healthy stream never
    // trips it. Individual writes get a much tighter bound via
    // `status::with_write_timeout`.
    let mut kube_config = kube::Config::infer().await?;
    kube_config.read_timeout = Some(std::time::Duration::from_secs(295));
    let client = kube::Client::try_from(kube_config)?;

    // --- Leader election: wait interruptibly until this instance holds the Lease ---
    let leader_config = LeaderElectionConfig::from_env()?;
    let tls_paths =
        GrpcTlsPaths::from_env().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let elector = LeaderElector::new(client.clone(), leader_config);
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
    // Every kind goes through `registry::spawn_shutdown` (or
    // `registry::spawn_with_sync_shutdown`): shared error policy (404 → evict,
    // else requeue), ObjectNotFound eviction, per-kind timing. A kind
    // re-reconciles on its own watch and on the store's dependency events
    // (`triggers`): the reconciler owning some state publishes an event right
    // after writing it, and the controllers deriving status from that state
    // map the event to their objects. Kubernetes `watches` remain only where
    // the dependency is a Kubernetes object we do not otherwise reconcile in
    // order (ConfigMap, Secret, the dataplane's EndpointSlice), wrapped in
    // `cache_then` so the cache is written before the dependent runs.
    let lkg_ns = tls_policy::controller_namespace();
    let (gc_ctrl, gc_ready) = spec_controller::<GatewayClass>(&client);
    let gc_reader_for_cm = gc_ctrl.store();
    let gc_reader_for_secret = gc_ctrl.store();
    let gc_reader_for_events = gc_ctrl.store();
    let gc_sync = ControllerSync::new("GatewayClass", gc_reader_for_events.clone(), gc_ready, true);
    let gc_lkg_ns_secret = lkg_ns.clone();
    let gc_lkg_ns_events = lkg_ns.clone();
    let gc_lkg_ns_gone = lkg_ns.clone();
    let gc_ctrl = gc_ctrl
        .watches(
            Api::<ConfigMap>::all(client.clone()),
            Default::default(),
            cache_then(ctx.store.clone(), reconcile_configmap_inner, move |cm| {
                let (Some(ns), Some(name)) = (
                    cm.metadata.namespace.as_deref(),
                    cm.metadata.name.as_deref(),
                ) else {
                    return Vec::new();
                };
                gc_reader_for_cm
                    .state()
                    .iter()
                    .filter(|gc| gateway_class_references_config_map(gc, ns, name))
                    .map(|gc| ObjectRef::from_obj(gc.as_ref()))
                    .collect::<Vec<_>>()
            }),
        )
        .watches(
            Api::<Secret>::namespaced(client.clone(), &lkg_ns),
            Default::default(),
            cache_then(ctx.store.clone(), reconcile_secret_inner, move |sec| {
                if sec.metadata.namespace.as_deref() != Some(gc_lkg_ns_secret.as_str())
                    || sec.metadata.name.as_deref() != Some(tls_policy::LKG_SECRET_NAME)
                {
                    return Vec::new();
                }
                gc_reader_for_secret
                    .state()
                    .iter()
                    .map(|gc| ObjectRef::from_obj(gc.as_ref()))
                    .collect::<Vec<_>>()
            }),
        )
        .reconcile_on(on_events_tracked(
            &ctx.store,
            gc_reader_for_events,
            gc_sync.clone(),
            move |event, reader| gateway_classes_for(event, &reader.state(), &gc_lkg_ns_events),
        ));
    let (gc_reader, gc_handle) = registry::spawn_with_sync_shutdown(
        "GatewayClass",
        gc_ctrl,
        reconcile_gateway_class,
        ctx.clone(),
        Some(Arc::new(
            move |store: &ConfigStore, _ns: Option<&str>, name: &str| {
                reconcilers::gateway_class::on_deleted(store, name, &gc_lkg_ns_gone)
            },
        )),
        gc_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(gc_handle);

    // Gateway: owns its provisioned Service/Deployment; re-run on the
    // ConfigMaps/Secrets its spec.tls names and on the EndpointSlice of its
    // dataplane Service (address publication); everything else (class, routes,
    // ListenerSets, Programmed acks, ReferenceGrants, Namespace labels) arrives
    // as store events.
    let (gw_ctrl, gw_ready) = spec_controller::<Gateway>(&client);
    let gw_ctrl = gw_ctrl
        .owns(Api::<Service>::all(client.clone()), Default::default())
        .owns(
            Api::<k8s_openapi::api::apps::v1::Deployment>::all(client.clone()),
            Default::default(),
        );
    let gw_reader_for_cm = gw_ctrl.store();
    let gw_reader_for_secret = gw_ctrl.store();
    let gw_reader_for_eps = gw_ctrl.store();
    let gw_reader_for_events = gw_ctrl.store();
    let gw_sync = ControllerSync::new("Gateway", gw_reader_for_events.clone(), gw_ready, true);
    let gw_event_store = ctx.store.clone();
    let gw_ctrl = gw_ctrl
        .watches(
            Api::<k8s_openapi::api::core::v1::ConfigMap>::all(client.clone()),
            Default::default(),
            cache_then(ctx.store.clone(), reconcile_configmap_inner, move |cm| {
                let (Some(ns), Some(name)) = (
                    cm.metadata.namespace.as_deref(),
                    cm.metadata.name.as_deref(),
                ) else {
                    return Vec::new();
                };
                gw_reader_for_cm
                    .state()
                    .iter()
                    .filter(|gw| gateway_references_ca_config_map(gw, ns, name))
                    .map(|gw| ObjectRef::from_obj(gw.as_ref()))
                    .collect::<Vec<_>>()
            }),
        )
        .watches(
            Api::<Secret>::all(client.clone()),
            Default::default(),
            cache_then(ctx.store.clone(), reconcile_secret_inner, move |secret| {
                let (Some(ns), Some(name)) = (
                    secret.metadata.namespace.as_deref(),
                    secret.metadata.name.as_deref(),
                ) else {
                    return Vec::new();
                };
                // The gRPC TLS material is copied into every Gateway's namespace, so
                // rotating it re-provisions them all.
                let tls_source =
                    reconcilers::gateway::dataplane_template().is_grpc_tls_source(ns, name);
                gw_reader_for_secret
                    .state()
                    .iter()
                    .filter(|gw| {
                        tls_source
                            || gateway_references_client_cert_secret(gw, ns, name)
                            || gateway_references_listener_cert_secret(gw, ns, name)
                    })
                    .map(|gw| ObjectRef::from_obj(gw.as_ref()))
                    .collect::<Vec<_>>()
            }),
        )
        .watches(
            Api::<EndpointSlice>::all(client.clone()),
            Default::default(),
            cache_then(
                ctx.store.clone(),
                reconcile_endpointslice_inner,
                move |eps| gateways_for_endpointslice(eps, || gw_reader_for_eps.state()),
            ),
        )
        .reconcile_on(on_events_tracked(
            &ctx.store,
            gw_reader_for_events,
            gw_sync.clone(),
            move |event, reader| gateways_for(event, &reader.state(), &gw_event_store),
        ));
    let (gw_reader, gw_handle) = spawn_with_sync_shutdown(
        "Gateway",
        gw_ctrl,
        reconcile_gateway,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, ns: Option<&str>, name: &str| {
                let key = NamespacedName {
                    namespace: ns.unwrap_or_default().to_string(),
                    name: name.to_string(),
                };
                store.gateway_tls.remove(&key);
                store.static_address_conflicts.remove(&key);
                store.service_replacements.remove(&key);
                store.gateway_dataplane_service.remove(&key);
                store.refresh_policy_pending_pods();
                tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(
                    "Gateway",
                    &key.namespace,
                    &key.name,
                );
                tls_policy::TLS_POLICY_METRICS.remove_pending_pods(&key.namespace, &key.name);
                match store.remove_and_notify(&store.gateways, &key) {
                    Some((_, gone)) => {
                        let old_auth = store::auth_backend_names(&gone.listeners);
                        if !old_auth.is_empty() {
                            store.publish(Event::AuthBackends(old_auth));
                        }
                        store.publish(Event::Gateway(key));
                        true
                    }
                    None => false,
                }
            },
        )),
        gw_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(gw_handle);

    let (ls_ctrl, ls_ready) = spec_controller::<ListenerSet>(&client);
    let ls_event_reader = ls_ctrl.store();
    let ls_sync = ControllerSync::new("ListenerSet", ls_event_reader.clone(), ls_ready, true);
    let ls_ctrl = ls_ctrl.reconcile_on(on_events_tracked(
        &ctx.store,
        ls_event_reader,
        ls_sync.clone(),
        |event, reader| listener_sets_for(event, &reader.state()),
    ));
    let (ls_reader, ls_handle) = spawn_with_sync_shutdown(
        "ListenerSet",
        ls_ctrl,
        reconcile_listener_set,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, ns: Option<&str>, name: &str| {
                let key = NamespacedName {
                    namespace: ns.unwrap_or_default().to_string(),
                    name: name.to_string(),
                };
                tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(
                    "ListenerSet",
                    &key.namespace,
                    &key.name,
                );
                match store.remove_and_notify(&store.listener_sets, &key) {
                    Some((_, gone)) => {
                        if gone.accepted {
                            let old_auth = store::auth_backend_names(&gone.listeners);
                            if !old_auth.is_empty() {
                                store.publish(Event::AuthBackends(old_auth));
                            }
                        }
                        store.publish(Event::ListenerSet {
                            key,
                            parent: gone.parent_gateway,
                        });
                        true
                    }
                    None => false,
                }
            },
        )),
        ls_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(ls_handle);

    let (hr_ctrl, hr_sync) = route_controller::<HTTPRoute>("HTTPRoute", &client, &ctx.store);
    let (hr_reader, hr_handle) = spawn_with_sync_shutdown(
        "HTTPRoute",
        hr_ctrl,
        reconcile_http_route,
        ctx.clone(),
        Some(gone_route(|s| &s.http_routes, RouteKind::Http)),
        hr_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(hr_handle);
    let (grpc_ctrl, grpc_sync) = route_controller::<GRPCRoute>("GRPCRoute", &client, &ctx.store);
    let (grpc_reader, grpc_handle) = spawn_with_sync_shutdown(
        "GRPCRoute",
        grpc_ctrl,
        reconcile_grpc_route,
        ctx.clone(),
        Some(gone_route(|s| &s.grpc_routes, RouteKind::Grpc)),
        grpc_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(grpc_handle);
    let (tls_ctrl, tls_sync) = route_controller::<TLSRoute>("TLSRoute", &client, &ctx.store);
    let (tls_reader, tls_handle) = spawn_with_sync_shutdown(
        "TLSRoute",
        tls_ctrl,
        reconcile_tls_route,
        ctx.clone(),
        Some(gone_route(|s| &s.tls_routes, RouteKind::Tls)),
        tls_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(tls_handle);
    let (tcp_ctrl, tcp_sync) = route_controller::<TCPRoute>("TCPRoute", &client, &ctx.store);
    let (tcp_reader, tcp_handle) = spawn_with_sync_shutdown(
        "TCPRoute",
        tcp_ctrl,
        reconcile_l4_route::<TCPRoute>,
        ctx.clone(),
        Some(gone_route(|s| &s.tcp_routes, RouteKind::Tcp)),
        tcp_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(tcp_handle);
    let (udp_ctrl, udp_sync) = route_controller::<UDPRoute>("UDPRoute", &client, &ctx.store);
    let (udp_reader, udp_handle) = spawn_with_sync_shutdown(
        "UDPRoute",
        udp_ctrl,
        reconcile_l4_route::<UDPRoute>,
        ctx.clone(),
        Some(gone_route(|s| &s.udp_routes, RouteKind::Udp)),
        udp_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(udp_handle);

    // Caches the routes, Gateways and ListenerSets read from: each publishes
    // its own event on change.
    let (ns_ctrl, ns_ready) = controller::<k8s_openapi::api::core::v1::Namespace>(&client);
    let (_ns_reader, ns_sync, ns_handle) = spawn_shutdown(
        "Namespace",
        ns_ctrl,
        ns_ready,
        reconcile_namespace,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, _ns: Option<&str>, name: &str| {
                reconcilers::namespace::forget(store, name)
            },
        )),
        leader_shutdown.clone(),
    );
    leader_tasks.push(ns_handle);
    let (rg_ctrl, rg_ready) = spec_controller::<ReferenceGrant>(&client);
    let (rg_reader, rg_sync, rg_handle) = spawn_shutdown(
        "ReferenceGrant",
        rg_ctrl,
        rg_ready,
        reconcile_reference_grant,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, ns: Option<&str>, name: &str| {
                let namespace = ns.unwrap_or_default().to_string();
                let key = NamespacedName {
                    namespace: namespace.clone(),
                    name: name.to_string(),
                };
                let removed = store
                    .remove_and_notify(&store.reference_grants, &key)
                    .is_some();
                if removed {
                    store.publish(Event::ReferenceGrant { namespace });
                }
                removed
            },
        )),
        leader_shutdown.clone(),
    );
    leader_tasks.push(rg_handle);
    // EndpointSlices are keyed by their Service; the eviction hook only knows the
    // slice name, so deleted slices are reconciled away by the periodic prune of
    // `store.endpoints` against live Services (below) and by the reconciler
    // storing an empty set when the slice reports none.
    let (eps_ctrl, eps_ready) = controller::<EndpointSlice>(&client);
    let (_eps_reader, eps_sync, eps_handle) = spawn_shutdown(
        "EndpointSlice",
        eps_ctrl,
        eps_ready,
        reconcile_endpointslice,
        ctx.clone(),
        None,
        leader_shutdown.clone(),
    );
    leader_tasks.push(eps_handle);
    let (svc_ctrl, svc_ready) = controller::<Service>(&client);
    let (_svc_reader, svc_sync, svc_handle) = spawn_shutdown(
        "Service",
        svc_ctrl,
        svc_ready,
        reconcile_service,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, ns: Option<&str>, name: &str| {
                reconcilers::service::forget(store, ns.unwrap_or_default(), name)
            },
        )),
        leader_shutdown.clone(),
    );
    leader_tasks.push(svc_handle);

    // BackendTLSPolicy: re-run when the ConfigMap holding its CA changes, and
    // (as store events) on acks, siblings, and routes using its target Service
    // (ancestors).
    let (btls_ctrl, btls_ready) = spec_controller::<BackendTLSPolicy>(&client);
    let btls_cm_reader = btls_ctrl.store();
    let btls_event_reader = btls_ctrl.store();
    let btls_sync = ControllerSync::new(
        "BackendTLSPolicy",
        btls_event_reader.clone(),
        btls_ready,
        true,
    );
    let btls_ctrl = btls_ctrl
        .watches(
            Api::<k8s_openapi::api::core::v1::ConfigMap>::all(client.clone()),
            Default::default(),
            cache_then(ctx.store.clone(), reconcile_configmap_inner, move |cm| {
                let (Some(ns), Some(name)) = (
                    cm.metadata.namespace.as_deref(),
                    cm.metadata.name.as_deref(),
                ) else {
                    return Vec::new();
                };
                btls_cm_reader
                    .state()
                    .iter()
                    .filter(|p| backend_tls_policy_references_ca_config_map(p, ns, name))
                    .map(|p| ObjectRef::from_obj(p.as_ref()))
                    .collect::<Vec<_>>()
            }),
        )
        .reconcile_on(on_events_tracked(
            &ctx.store,
            btls_event_reader,
            btls_sync.clone(),
            |event, reader| backend_tls_policies_for(event, &reader.state()),
        ));
    let (btls_reader, btls_handle) = spawn_with_sync_shutdown(
        "BackendTLSPolicy",
        btls_ctrl,
        reconcile_backend_tls_policy,
        ctx.clone(),
        Some(gone_policy("BackendTLSPolicy", |s| &s.backend_tls_policies)),
        btls_sync.clone(),
        leader_shutdown.clone(),
    );
    leader_tasks.push(btls_handle);

    let (cm_ctrl, cm_ready) = controller::<k8s_openapi::api::core::v1::ConfigMap>(&client);
    let (cm_reader, cm_sync, cm_handle) = spawn_shutdown(
        "ConfigMap",
        cm_ctrl,
        cm_ready,
        reconcile_configmap,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, ns: Option<&str>, name: &str| {
                let key = NamespacedName {
                    namespace: ns.unwrap_or_default().to_string(),
                    name: name.to_string(),
                };
                store.evict_config_map(&key)
            },
        )),
        leader_shutdown.clone(),
    );
    leader_tasks.push(cm_handle);
    let (secret_ctrl, secret_ready) = controller::<Secret>(&client);
    let (secret_reader, secret_sync, secret_handle) = spawn_shutdown(
        "Secret",
        secret_ctrl,
        secret_ready,
        reconcile_secret,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, ns: Option<&str>, name: &str| {
                let key = NamespacedName {
                    namespace: ns.unwrap_or_default().to_string(),
                    name: name.to_string(),
                };
                store.evict_secret(&key)
            },
        )),
        leader_shutdown.clone(),
    );
    leader_tasks.push(secret_handle);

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
                let addr = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 50051));
                let listener = match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => listener,
                    Err(e) => {
                        let _ = grpc_done_tx.send(Err(format!(
                            "failed to bind controller gRPC listener {addr}: {e}"
                        )));
                        return;
                    }
                };

                let server = grpc_server::ConfigServer {
                    tx,
                    store: grpc_store,
                    shutdown: grpc_server_shutdown.clone(),
                };
                let mut builder = tonic::transport::Server::builder()
                    .http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))
                    .http2_keepalive_timeout(Some(std::time::Duration::from_secs(60)))
                    .http2_adaptive_window(Some(true));

                // SEC-1 / SEC-2: Optional pre-validated TLS/mTLS on gRPC server.
                if let Some(tls) = grpc_tls {
                    let mtls = tls.mtls_enabled;
                    builder = match builder.tls_config(tls.tls_config) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = grpc_done_tx.send(Err(format!(
                                "failed to configure gRPC server TLS: {e}"
                            )));
                            return;
                        }
                    };
                    if mtls {
                        log::info!("gRPC server mTLS enabled (client certs required)");
                    }
                    log::info!("gRPC server TLS enabled");
                } else {
                    log::error!("gRPC server running WITHOUT TLS — TLS private keys and auth credentials will transit in plaintext. Set GRPC_TLS_CERT and GRPC_TLS_KEY to enable.");
                }

                log::info!("controller gRPC server listening on {} (dedicated runtime)", addr);
                let incoming = tonic::transport::server::TcpIncoming::from(listener)
                    .with_nodelay(Some(true));
                let _ = grpc_ready_tx.send(());
                let res = builder
                    .add_service(
                        ConfigDistributionServer::new(server)
                            .max_encoding_message_size(64 * 1024 * 1024), // 64MB — compiled config can include TLS certs
                    )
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
        // thread exit, OR leadership loss.
        tokio::select! {
            _ = process_shutdown.cancelled() => {
                log::info!("received shutdown signal, initiating ordered shutdown");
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

/// The controller shape shared by every route kind: its own watch plus the
/// store events its status depends on (`triggers::routes_for`).
fn route_controller<K>(
    kind: &'static str,
    client: &kube::Client,
    store: &Arc<ConfigStore>,
) -> (Controller<K>, ControllerSync)
where
    K: RouteRefs + std::fmt::Debug + serde::de::DeserializeOwned,
{
    let (ctrl, ready) = spec_controller::<K>(client);
    let reader = ctrl.store();
    let sync = ControllerSync::new(kind, reader.clone(), ready, true);
    let ctrl = ctrl.reconcile_on(on_events_tracked(
        store,
        reader,
        sync.clone(),
        |event, reader| routes_for(event, &reader.state()),
    ));
    (ctrl, sync)
}

/// Eviction hook for a route kind: drop the state and tell its parents.
fn gone_route<S>(
    map: fn(&ConfigStore) -> &dashmap::DashMap<NamespacedName, S>,
    kind: RouteKind,
) -> registry::Gone
where
    S: store::RouteState + Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = NamespacedName {
            namespace: ns.unwrap_or_default().to_string(),
            name: name.to_string(),
        };
        reconcilers::remove_route(store, map(store), kind, &key)
    })
}

/// Eviction hook for a policy kind: drop the state and tell its siblings.
fn gone_policy<S>(
    kind: &'static str,
    map: fn(&ConfigStore) -> &dashmap::DashMap<NamespacedName, S>,
) -> registry::Gone
where
    S: reconcilers::policy_common::PolicyState + Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = NamespacedName {
            namespace: ns.unwrap_or_default().to_string(),
            name: name.to_string(),
        };
        tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(kind, &key.namespace, &key.name);
        match store.remove_and_notify(map(store), &key) {
            Some((_, gone)) => {
                store.publish(Event::Policy {
                    kind,
                    key,
                    target: gone.target().clone(),
                });
                true
            }
            None => false,
        }
    })
}

/// Map a dataplane Service's `EndpointSlice` back to its owning `Gateway`(s).
///
/// Reads labels first and keeps an O(1) direct lookup for literal short names
/// without snapshotting the Gateway reflector cache. Only consults
/// `load_gateways` when `LABEL_GATEWAY_NAME` carries an encoded long-name label
/// (`is_encoded_gateway_label`, using `_` which is forbidden in Gateway names).
fn gateways_for_endpointslice<F>(eps: &EndpointSlice, load_gateways: F) -> Vec<ObjectRef<Gateway>>
where
    F: FnOnce() -> Vec<Arc<Gateway>>,
{
    let labels = eps.metadata.labels.as_ref();
    let (Some(label_name), Some(ns)) = (
        labels.and_then(|l| l.get(reconcilers::provisioner::LABEL_GATEWAY_NAME)),
        labels.and_then(|l| l.get(reconcilers::provisioner::LABEL_GATEWAY_NAMESPACE)),
    ) else {
        return Vec::new();
    };
    if !reconcilers::provisioner::is_encoded_gateway_label(label_name) {
        return vec![ObjectRef::new(label_name).within(ns)];
    }
    load_gateways()
        .into_iter()
        .filter(|gw| {
            gw.metadata.namespace.as_deref() == Some(ns.as_str())
                && gw.metadata.name.as_deref().is_some_and(|gw_name| {
                    reconcilers::provisioner::label_gateway_name(gw_name) == *label_name
                })
        })
        .map(|gw| ObjectRef::from_obj(gw.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use minkgw_controller::gateway_types::GatewaySpec;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_gw(ns: &str, name: &str) -> Arc<Gateway> {
        Arc::new(Gateway {
            metadata: ObjectMeta {
                namespace: Some(ns.to_string()),
                name: Some(name.to_string()),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "minkgw".to_string(),
                listeners: vec![],
                addresses: vec![],
                infrastructure: None,
                allowed_listeners: None,
                tls: None,
            },
            status: None,
        })
    }

    fn make_eps(gw_ns: &str, gw_name: &str) -> EndpointSlice {
        EndpointSlice {
            metadata: ObjectMeta {
                namespace: Some(gw_ns.to_string()),
                name: Some("svc-abc".to_string()),
                labels: Some(BTreeMap::from([
                    (
                        reconcilers::provisioner::LABEL_GATEWAY_NAME.to_string(),
                        reconcilers::provisioner::label_gateway_name(gw_name),
                    ),
                    (
                        reconcilers::provisioner::LABEL_GATEWAY_NAMESPACE.to_string(),
                        gw_ns.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn gateways_for_endpointslice_maps_253_char_names_and_avoids_snapshots_otherwise() {
        let long_name = format!("{}.{}", "g".repeat(126), "h".repeat(126));
        assert_eq!(long_name.len(), 253);

        let gws = vec![
            make_gw("infra", "short-gw"),
            make_gw("infra", &long_name),
            make_gw("other", &long_name),
        ];

        let snapshot_calls = AtomicUsize::new(0);
        let load = || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            gws.clone()
        };

        // Unrelated EndpointSlice without minkgw labels returns nothing and
        // never snapshots the Gateway reflector cache.
        let unrelated = EndpointSlice::default();
        assert!(gateways_for_endpointslice(&unrelated, load).is_empty());
        assert_eq!(snapshot_calls.load(Ordering::SeqCst), 0);

        // Literal short Gateway name resolves in O(1) without snapshotting.
        let eps_short = make_eps("infra", "short-gw");
        let refs = gateways_for_endpointslice(&eps_short, load);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, "short-gw");
        assert_eq!(refs[0].namespace.as_deref(), Some("infra"));
        assert_eq!(snapshot_calls.load(Ordering::SeqCst), 0);

        // Encoded 253-char Gateway label consults the reflector and resolves to
        // the exact full Gateway name in the matching namespace.
        let eps_long = make_eps("infra", &long_name);
        let refs = gateways_for_endpointslice(&eps_long, load);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, long_name);
        assert_eq!(refs[0].namespace.as_deref(), Some("infra"));
        assert_eq!(snapshot_calls.load(Ordering::SeqCst), 1);

        // Encoded label with no matching cached Gateway yet returns empty
        // rather than fabricating a nonexistent ObjectRef with `_`.
        assert!(gateways_for_endpointslice(&eps_long, Vec::new).is_empty());
    }
}
