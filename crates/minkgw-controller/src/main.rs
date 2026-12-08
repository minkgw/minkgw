pub mod compiler;
#[cfg(test)]
mod conformance_tests;
pub mod gateway_types;
mod grpc_server;
pub mod health;
pub mod leader_election;
pub mod reconcilers;
pub mod registry;
pub mod rollout;
pub mod status;
pub mod store;
mod triggers;

use std::sync::Arc;

use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::Api;
use kube::runtime::Controller;
use kube::runtime::reflector::ObjectRef;
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::ConfigDistributionServer;
use minkgw_types::*;
use tokio::sync::watch;

use crate::gateway_types::BackendTLSPolicy;
use crate::gateway_types::{
    GRPCRoute, Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant, TCPRoute, TLSRoute,
    UDPRoute,
};
use crate::reconcilers::ReconcileContext;
use crate::reconcilers::backend_tls_policy::reconcile_backend_tls_policy;
use crate::reconcilers::configmap::{reconcile_configmap, reconcile_configmap_inner};
use crate::reconcilers::endpointslice::reconcile_endpointslice;
use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
use crate::reconcilers::gateway::reconcile_gateway;
use crate::reconcilers::gateway_class::reconcile_gateway_class;
use crate::reconcilers::grpc_route::reconcile_grpc_route;
use crate::reconcilers::http_route::reconcile_http_route;
use crate::reconcilers::l4_route::reconcile_l4_route;
use crate::reconcilers::listener_set::reconcile_listener_set;
use crate::reconcilers::namespace::reconcile_namespace;
use crate::reconcilers::reference_grant::reconcile_reference_grant;
use crate::reconcilers::secret::{reconcile_inner as reconcile_secret_inner, reconcile_secret};
use crate::reconcilers::service::reconcile_service;
use crate::reconcilers::tls_route::reconcile_tls_route;
use crate::registry::{
    ControllerSync, SyncError, cache_then, controller, spawn_shutdown, spawn_with_sync_shutdown,
    spec_controller,
};
use crate::store::{ConfigStore, Event, RouteKind};
use crate::triggers::{
    RouteRefs, backend_tls_policies_for, backend_tls_policy_references_ca_config_map,
    gateway_references_ca_config_map, gateway_references_client_cert_secret,
    gateway_references_listener_cert_secret, gateways_for, listener_sets_for, on_events_tracked,
    routes_for,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Install rustls crypto provider before any TLS operations (required by tonic TLS feature)
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls crypto provider");
    env_logger::init();

    // Shutdown signal shared with pre-lease acquisition so standby pods exit
    // immediately on SIGTERM/SIGINT instead of waiting terminationGracePeriodSeconds.
    let process_shutdown = health::ShutdownToken::new();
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
    let leader_config = leader_election::LeaderElectionConfig::from_env()?;
    let tls_paths =
        health::GrpcTlsPaths::from_env().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let Some(acquisition) = leader_election::acquire_lease(
        client.clone(),
        &leader_config,
        Arc::clone(&health),
        process_shutdown.clone(),
        tls_paths,
    )
    .await
    else {
        health.begin_shutdown();
        log::info!("standby controller received shutdown before acquiring lease; exiting cleanly");
        health_server_handle.abort();
        return Ok(());
    };

    let leader_shutdown = health::LeaderShutdown::new();
    let renewal_shutdown = health::ShutdownToken::new();
    let grpc_shutdown = health::ShutdownToken::new();
    let (mut leader_lost_rx, renewal_handle) = leader_election::spawn_renewal_task(
        client.clone(),
        &leader_config,
        acquisition.acquired_at,
        leader_shutdown.graceful_token(),
        renewal_shutdown.clone(),
    );
    let grpc_tls = acquisition.grpc_tls;

    let store = Arc::new(ConfigStore::new());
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
        ordered_shutdown(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            Vec::new(),
            ThreadDrain::Exited { drained: true },
            ThreadDrain::Exited { drained: true },
            &client,
            &leader_config,
            true,
            &mut leader_lost_rx,
            &renewal_shutdown,
            Some(renewal_handle),
        )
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
    let (gc_ctrl, gc_ready) = spec_controller::<GatewayClass>(&client);
    let (gc_reader, gc_sync, gc_handle) = spawn_shutdown(
        "GatewayClass",
        gc_ctrl,
        gc_ready,
        reconcile_gateway_class,
        ctx.clone(),
        Some(Arc::new(
            |store: &ConfigStore, _ns: Option<&str>, name: &str| {
                reconcilers::gateway_class::forget(store, name)
            },
        )),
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
                let key = crate::store::NamespacedName {
                    namespace: ns.unwrap_or_default().to_string(),
                    name: name.to_string(),
                };
                store.gateway_tls.remove(&key);
                match store.remove_and_notify(&store.gateways, &key) {
                    Some((_, gone)) => {
                        let old_auth = crate::store::auth_backend_names(&gone.listeners);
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
                let key = crate::store::NamespacedName {
                    namespace: ns.unwrap_or_default().to_string(),
                    name: name.to_string(),
                };
                match store.remove_and_notify(&store.listener_sets, &key) {
                    Some((_, gone)) => {
                        if gone.accepted {
                            let old_auth = crate::store::auth_backend_names(&gone.listeners);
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
                let key = crate::store::NamespacedName {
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
                let key = crate::store::NamespacedName {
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
                let key = crate::store::NamespacedName {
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
        let prune_store = Arc::clone(&store);
        let prune_client = client.clone();
        let prune_shutdown = leader_shutdown.graceful_token();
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
        let prune_handle = tokio::spawn(async move {
            // Never prune against a cache that has not finished its initial
            // list: an empty store would look like "everything was deleted".
            let mut prune_cancel_rx = prune_shutdown.subscribe();
            let Some(installed) =
                discover_installed_with_retry(&prune_client, &mut prune_cancel_rx).await
            else {
                return;
            };
            let ready = tokio::select! {
                biased;
                _ = prune_shutdown.cancelled() => return,
                res = readers.wait_until_ready(&installed) => res,
            };
            if let Err(e) = ready {
                log::warn!("prune: reflector store closed before ready ({e}); pruning disabled");
                return;
            }
            loop {
                tokio::select! {
                    biased;
                    _ = prune_shutdown.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(120)) => {}
                }
                let pruned = readers.prune(&prune_store);
                if pruned > 0 {
                    log::info!("prune: removed {pruned} stale entries from store");
                    prune_store.notify_change();
                }
            }
        });
        leader_tasks.push(prune_handle);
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
            client.clone(),
            Arc::clone(&store),
            leader_config.clone(),
            promo_syncs,
            compiled_rx,
            grpc_ready_rx,
            leader_shutdown.clone(),
            promo_failed_tx,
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

    ordered_shutdown(
        &health,
        &leader_shutdown,
        &grpc_shutdown,
        leader_tasks,
        comp_done,
        grpc_done,
        &client,
        &leader_config,
        still_leader,
        &mut leader_lost_rx,
        &renewal_shutdown,
        Some(renewal_handle),
    )
    .await;
    health_server_handle.abort();

    if let Some(reason) = fatal_failure {
        return Err(reason.into());
    }
    Ok(())
}

const ORDERED_SHUTDOWN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const RENEWAL_TASK_JOIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

enum ThreadDrain<T> {
    Pending(tokio::sync::oneshot::Receiver<T>),
    Exited { drained: bool },
}

async fn wait_for_grpc_exit(drain: &mut ThreadDrain<Result<(), String>>) -> String {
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

async fn wait_for_comp_exit(drain: &mut ThreadDrain<Result<(), String>>) -> String {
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

async fn wait_for_leader_lost(leader_lost_rx: &mut watch::Receiver<bool>) {
    loop {
        if !*leader_lost_rx.borrow() {
            return;
        }
        if leader_lost_rx.changed().await.is_err() {
            return;
        }
    }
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
#[allow(clippy::too_many_arguments)]
async fn ordered_shutdown(
    health: &health::ControllerHealth,
    leader_shutdown: &health::LeaderShutdown,
    grpc_shutdown: &health::ShutdownToken,
    leader_tasks: Vec<tokio::task::JoinHandle<()>>,
    comp_done: ThreadDrain<Result<(), String>>,
    grpc_done: ThreadDrain<Result<(), String>>,
    client: &kube::Client,
    leader_config: &leader_election::LeaderElectionConfig,
    still_leader: bool,
    leader_lost_rx: &mut watch::Receiver<bool>,
    renewal_shutdown: &health::ShutdownToken,
    renewal_handle: Option<tokio::task::JoinHandle<()>>,
) {
    ordered_shutdown_with_timeout(
        health,
        leader_shutdown,
        grpc_shutdown,
        leader_tasks,
        comp_done,
        grpc_done,
        client,
        leader_config,
        still_leader,
        ORDERED_SHUTDOWN_DRAIN_TIMEOUT,
        leader_lost_rx,
        renewal_shutdown,
        renewal_handle,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn ordered_shutdown_with_timeout(
    health: &health::ControllerHealth,
    leader_shutdown: &health::LeaderShutdown,
    grpc_shutdown: &health::ShutdownToken,
    leader_tasks: Vec<tokio::task::JoinHandle<()>>,
    comp_done: ThreadDrain<Result<(), String>>,
    mut grpc_done: ThreadDrain<Result<(), String>>,
    client: &kube::Client,
    leader_config: &leader_election::LeaderElectionConfig,
    still_leader: bool,
    stop_timeout: std::time::Duration,
    leader_lost_rx: &mut watch::Receiver<bool>,
    renewal_shutdown: &health::ShutdownToken,
    mut renewal_handle: Option<tokio::task::JoinHandle<()>>,
) {
    let mut fenced = !still_leader || !*leader_lost_rx.borrow();
    health.begin_shutdown();
    leader_election::LEADER_METRICS.set_is_leader(false);

    if !fenced {
        leader_shutdown.cancel_graceful();
    } else {
        leader_shutdown.cancel_forceful();
        grpc_shutdown.cancel();
    }

    let abort_handles: Vec<_> = leader_tasks.iter().map(|h| h.abort_handle()).collect();
    let involuntary_grpc = if fenced {
        match std::mem::replace(&mut grpc_done, ThreadDrain::Exited { drained: false }) {
            ThreadDrain::Pending(rx) => Some(rx),
            ThreadDrain::Exited { .. } => None,
        }
    } else {
        None
    };

    let mut leader_drained = false;
    let drain_fut = tokio::time::timeout(stop_timeout, async {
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
            _ = wait_for_leader_lost(leader_lost_rx) => {
                fenced = true;
                leader_drained = false;
                leader_shutdown.cancel_forceful();
                grpc_shutdown.cancel();
            }
            res = &mut drain_fut => {
                leader_drained = matches!(res, Ok(true));
                if !*leader_lost_rx.borrow() {
                    fenced = true;
                    grpc_shutdown.cancel();
                }
            }
        }
    } else {
        let _ = drain_fut.await;
    }

    if !leader_drained || fenced {
        leader_shutdown.cancel_forceful();
    }

    for abort in abort_handles {
        abort.abort();
    }

    if fenced {
        let cap = leader_election::INVOLUNTARY_LABEL_CLEANUP_TIMEOUT;
        let label_fut =
            leader_election::clear_leader_pod_label_with_timeout(client, leader_config, cap);
        let rem_grpc_fut = async {
            if let ThreadDrain::Pending(rx) =
                std::mem::replace(&mut grpc_done, ThreadDrain::Exited { drained: false })
            {
                let _ = tokio::time::timeout(cap, rx).await;
            }
        };
        tokio::join!(label_fut, rem_grpc_fut);
    } else {
        let mut label_fut = std::pin::pin!(leader_election::clear_leader_pod_label_with_timeout(
            client,
            leader_config,
            leader_election::LABEL_CLEANUP_TIMEOUT,
        ));
        tokio::select! {
            biased;
            _ = wait_for_leader_lost(leader_lost_rx) => {
                fenced = true;
                leader_shutdown.cancel_forceful();
                grpc_shutdown.cancel();
                let cap = leader_election::INVOLUNTARY_LABEL_CLEANUP_TIMEOUT;
                let rem_label = tokio::time::timeout(cap, &mut label_fut);
                let rem_grpc = async {
                    if let ThreadDrain::Pending(rx) =
                        std::mem::replace(&mut grpc_done, ThreadDrain::Exited { drained: false })
                    {
                        let _ = tokio::time::timeout(cap, rx).await;
                    }
                };
                let _ = tokio::join!(rem_label, rem_grpc);
            }
            _ = &mut label_fut => {}
        }
    }

    if !fenced {
        grpc_shutdown.cancel();
        let mut grpc_drained = false;
        match grpc_done {
            ThreadDrain::Exited { drained } => {
                grpc_drained = drained;
                if !*leader_lost_rx.borrow() {
                    fenced = true;
                }
            }
            ThreadDrain::Pending(rx) => {
                let grpc_wait = tokio::time::timeout(stop_timeout, rx);
                tokio::pin!(grpc_wait);
                tokio::select! {
                    biased;
                    _ = wait_for_leader_lost(leader_lost_rx) => {
                        fenced = true;
                    }
                    res = &mut grpc_wait => {
                        grpc_drained = matches!(res, Ok(Ok(_)));
                        if !*leader_lost_rx.borrow() {
                            fenced = true;
                        }
                    }
                }
            }
        }

        renewal_shutdown.cancel();
        if let Some(handle) = renewal_handle.take() {
            let abort = handle.abort_handle();
            if tokio::time::timeout(RENEWAL_TASK_JOIN_TIMEOUT, handle)
                .await
                .is_err()
            {
                abort.abort();
            }
        }

        let ownership_confirmed = !fenced && *leader_lost_rx.borrow();
        if leader_drained && grpc_drained && ownership_confirmed {
            leader_election::release_lease(client.clone(), leader_config).await;
        } else {
            log::warn!(
                "ordered shutdown: skipping voluntary lease release (leader_drained={}, grpc_drained={}, ownership_confirmed={})",
                leader_drained,
                grpc_drained,
                ownership_confirmed
            );
        }
    }

    renewal_shutdown.cancel();
    if let Some(handle) = renewal_handle.take() {
        let abort = handle.abort_handle();
        if tokio::time::timeout(RENEWAL_TASK_JOIN_TIMEOUT, handle)
            .await
            .is_err()
        {
            abort.abort();
        }
    }
}

/// Reflector stores for every kind the prune task reconciles against.
struct PruneReaders {
    http_routes: kube::runtime::reflector::Store<HTTPRoute>,
    gateways: kube::runtime::reflector::Store<Gateway>,
    listener_sets: kube::runtime::reflector::Store<ListenerSet>,
    reference_grants: kube::runtime::reflector::Store<ReferenceGrant>,
    grpc_routes: kube::runtime::reflector::Store<GRPCRoute>,
    tls_routes: kube::runtime::reflector::Store<TLSRoute>,
    tcp_routes: kube::runtime::reflector::Store<TCPRoute>,
    udp_routes: kube::runtime::reflector::Store<UDPRoute>,
    backend_tls_policies: kube::runtime::reflector::Store<BackendTLSPolicy>,
    secrets: kube::runtime::reflector::Store<Secret>,
    config_maps: kube::runtime::reflector::Store<k8s_openapi::api::core::v1::ConfigMap>,
    gateway_classes: kube::runtime::reflector::Store<GatewayClass>,
    http_route_ready: registry::ReflectorReady,
    gateway_ready: registry::ReflectorReady,
    listener_set_ready: registry::ReflectorReady,
    reference_grant_ready: registry::ReflectorReady,
    grpc_route_ready: registry::ReflectorReady,
    tls_route_ready: registry::ReflectorReady,
    tcp_route_ready: registry::ReflectorReady,
    udp_route_ready: registry::ReflectorReady,
    backend_tls_policy_ready: registry::ReflectorReady,
    secret_ready: registry::ReflectorReady,
    config_map_ready: registry::ReflectorReady,
    gateway_class_ready: registry::ReflectorReady,
}

/// Live (namespace, name) pairs from a reflector store.
fn live_names<K>(
    reader: &kube::runtime::reflector::Store<K>,
) -> std::collections::HashSet<(String, String)>
where
    K: kube::Resource<DynamicType = ()> + Clone + 'static,
{
    use kube::ResourceExt;
    reader
        .state()
        .iter()
        .map(|r| (r.namespace().unwrap_or_default(), r.name_any()))
        .collect()
}

/// Remove entries from `map` whose (namespace, name) is no longer in the live
/// set using `evict`, returning how many entries were actually removed.
fn prune_map_with<V, F>(
    map: &dashmap::DashMap<crate::store::NamespacedName, V>,
    live: &std::collections::HashSet<(String, String)>,
    label: &str,
    mut evict: F,
) -> usize
where
    F: FnMut(&crate::store::NamespacedName) -> bool,
{
    let stale: Vec<_> = map
        .iter()
        .filter(|entry| {
            let key = entry.key();
            !live.contains(&(key.namespace.clone(), key.name.clone()))
        })
        .map(|entry| entry.key().clone())
        .collect();
    let mut removed = 0;
    for key in &stale {
        if evict(key) {
            removed += 1;
            log::info!("pruned stale {label} {key} from store");
        }
    }
    removed
}

/// Remove entries from `map` whose (namespace, name) is no longer in the live set.
fn prune_map<V>(
    map: &dashmap::DashMap<crate::store::NamespacedName, V>,
    live: &std::collections::HashSet<(String, String)>,
    label: &str,
) -> usize {
    prune_map_with(map, live, label, |key| map.remove(key).is_some())
}

impl PruneReaders {
    async fn wait_until_ready(
        &self,
        installed: &InstalledOptionalApis,
    ) -> Result<(), registry::ReflectorClosedError> {
        for ready in [
            &self.http_route_ready,
            &self.gateway_ready,
            &self.secret_ready,
            &self.config_map_ready,
            &self.gateway_class_ready,
        ] {
            ready.wait_until_ready().await?;
        }
        if installed.listener_sets {
            self.listener_set_ready.wait_until_ready().await?;
        }
        if installed.reference_grants {
            self.reference_grant_ready.wait_until_ready().await?;
        }
        if installed.grpc_routes {
            self.grpc_route_ready.wait_until_ready().await?;
        }
        if installed.tls_routes {
            self.tls_route_ready.wait_until_ready().await?;
        }
        if installed.tcp_routes {
            self.tcp_route_ready.wait_until_ready().await?;
        }
        if installed.udp_routes {
            self.udp_route_ready.wait_until_ready().await?;
        }
        if installed.backend_tls_policies {
            self.backend_tls_policy_ready.wait_until_ready().await?;
        }
        Ok(())
    }

    /// One prune cycle. Returns how many entries were removed.
    fn prune(&self, store: &ConfigStore) -> usize {
        let mut pruned = 0;
        pruned += prune_map(
            &store.http_routes,
            &live_names(&self.http_routes),
            "HTTPRoute",
        );
        let live_gw = live_names(&self.gateways);
        let stale_gw_auth: Vec<_> = store
            .gateways
            .iter()
            .filter(|e| !live_gw.contains(&(e.key().namespace.clone(), e.key().name.clone())))
            .flat_map(|e| crate::store::auth_backend_names(&e.value().listeners))
            .collect();
        pruned += prune_map(&store.gateways, &live_gw, "Gateway");
        if !stale_gw_auth.is_empty() {
            store.publish(Event::AuthBackends(stale_gw_auth));
        }
        if self.listener_set_ready.is_ready() {
            let live_ls = live_names(&self.listener_sets);
            let stale_ls_auth: Vec<_> = store
                .listener_sets
                .iter()
                .filter(|e| {
                    !live_ls.contains(&(e.key().namespace.clone(), e.key().name.clone()))
                        && e.value().accepted
                })
                .flat_map(|e| crate::store::auth_backend_names(&e.value().listeners))
                .collect();
            pruned += prune_map(&store.listener_sets, &live_ls, "ListenerSet");
            if !stale_ls_auth.is_empty() {
                store.publish(Event::AuthBackends(stale_ls_auth));
            }
        }
        if self.reference_grant_ready.is_ready() {
            pruned += prune_map(
                &store.reference_grants,
                &live_names(&self.reference_grants),
                "ReferenceGrant",
            );
        }
        if self.grpc_route_ready.is_ready() {
            pruned += prune_map(
                &store.grpc_routes,
                &live_names(&self.grpc_routes),
                "GRPCRoute",
            );
        }
        if self.tls_route_ready.is_ready() {
            pruned += prune_map(&store.tls_routes, &live_names(&self.tls_routes), "TLSRoute");
        }
        if self.tcp_route_ready.is_ready() {
            pruned += prune_map(&store.tcp_routes, &live_names(&self.tcp_routes), "TCPRoute");
        }
        if self.udp_route_ready.is_ready() {
            pruned += prune_map(&store.udp_routes, &live_names(&self.udp_routes), "UDPRoute");
        }
        if self.backend_tls_policy_ready.is_ready() {
            pruned += prune_map(
                &store.backend_tls_policies,
                &live_names(&self.backend_tls_policies),
                "BackendTLSPolicy",
            );
        }
        // Secrets/ConfigMaps deleted from Kubernetes must not linger in memory,
        // and pruning must emit the same dependency events as normal eviction so
        // Gateway and BackendTLSPolicy reconcilers recompute derived state.
        pruned += prune_map_with(
            &store.secrets,
            &live_names(&self.secrets),
            "Secret",
            |key| store.evict_secret(key),
        );
        pruned += prune_map_with(
            &store.config_maps,
            &live_names(&self.config_maps),
            "ConfigMap",
            |key| store.evict_config_map(key),
        );

        // GatewayClass is cluster-scoped and keyed by name.
        let live_gc: std::collections::HashSet<String> = {
            use kube::ResourceExt;
            self.gateway_classes
                .state()
                .iter()
                .map(|gc| gc.name_any())
                .collect()
        };
        let stale: Vec<String> = store
            .gateway_classes
            .iter()
            .filter(|entry| !live_gc.contains(entry.key()))
            .map(|entry| entry.key().clone())
            .collect();
        for key in &stale {
            store.gateway_classes.remove(key);
            log::info!("pruned stale GatewayClass {key} from store");
        }
        pruned + stale.len()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct InstalledOptionalApis {
    listener_sets: bool,
    reference_grants: bool,
    grpc_routes: bool,
    tls_routes: bool,
    tcp_routes: bool,
    udp_routes: bool,
    backend_tls_policies: bool,
}

#[derive(Clone)]
struct PromotionSyncs {
    gateway_class: ControllerSync,
    gateway: ControllerSync,
    http_route: ControllerSync,
    namespace: ControllerSync,
    service: ControllerSync,
    endpoint_slice: ControllerSync,
    secret: ControllerSync,
    config_map: ControllerSync,
    listener_set: ControllerSync,
    reference_grant: ControllerSync,
    grpc_route: ControllerSync,
    tls_route: ControllerSync,
    tcp_route: ControllerSync,
    udp_route: ControllerSync,
    backend_tls_policy: ControllerSync,
}

impl PromotionSyncs {
    fn active_for(&self, installed: &InstalledOptionalApis) -> Vec<&ControllerSync> {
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

    fn all(&self) -> [&ControllerSync; 15] {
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

    fn finish_tracking(&self) {
        for sync in self.all() {
            sync.finish_tracking();
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum PromotionError {
    #[error("{0} controller sync failed: {1}")]
    Reflector(&'static str, #[source] SyncError),
    #[error("compilation watch channel closed before first snapshot")]
    CompileChannelClosed,
    #[error("gRPC readiness signal closed before server startup")]
    GrpcReadyChannelClosed,
}

async fn discover_installed_optional_gateway_apis(
    client: &kube::Client,
) -> Result<InstalledOptionalApis, kube::Error> {
    let v1_list = status::with_write_timeout(
        "list gateway.networking.k8s.io/v1 api resources",
        client.list_api_group_resources("gateway.networking.k8s.io/v1"),
    )
    .await?;
    let has_v1 = |plural: &str| v1_list.resources.iter().any(|r| r.name == plural);

    let reference_grants = match status::with_write_timeout(
        "list gateway.networking.k8s.io/v1beta1 api resources",
        client.list_api_group_resources("gateway.networking.k8s.io/v1beta1"),
    )
    .await
    {
        Ok(v1beta1_list) => v1beta1_list
            .resources
            .iter()
            .any(|r| r.name == "referencegrants"),
        Err(kube::Error::Api(ae)) if ae.code == 404 => false,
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

async fn discover_installed_with_retry(
    client: &kube::Client,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Option<InstalledOptionalApis> {
    loop {
        if *cancel_rx.borrow() {
            return None;
        }
        let res = tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => return None,
            res = discover_installed_optional_gateway_apis(client) => res,
        };
        match res {
            Ok(installed) => return Some(installed),
            Err(e) => {
                log::warn!("leader election: CRD discovery failed: {e}; retrying in 1s");
                tokio::select! {
                    _ = cancel_rx.wait_for(|v| *v) => return None,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
            }
        }
    }
}

async fn wait_for_promotion_ready(
    client: &kube::Client,
    store: &ConfigStore,
    syncs: &PromotionSyncs,
    compiled_rx: &mut watch::Receiver<CompiledConfig>,
    grpc_ready_rx: tokio::sync::oneshot::Receiver<()>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<bool, PromotionError> {
    let Some(installed) = discover_installed_with_retry(client, cancel_rx).await else {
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
        _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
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
                "GatewayClass"
                    | "Namespace"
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
        _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
        res = futures::future::try_join_all(leaf_futs) => res?,
    };
    let seq_0 = store.event_seq();

    // Stage 1: Gateways process Stage 0 events and settle initial Gateways.
    if let Some(gw_keys) = keys_for("Gateway") {
        tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
            res = syncs.gateway.wait_initial_settled(gw_keys, seq_0) => {
                res.map_err(|e| PromotionError::Reflector(syncs.gateway.kind(), e))?;
            }
        }
    }
    let seq_1 = store.event_seq();

    // Stage 2: ListenerSets (when installed) settle Stage 1 events and
    // converge any multi-hop sibling precedence cascade.
    if let Some(ls_keys) = keys_for("ListenerSet") {
        tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
            res = syncs
                .listener_set
                .wait_initial_siblings_settled(store, ls_keys, seq_1) => {
                res.map_err(|e| PromotionError::Reflector(syncs.listener_set.kind(), e))?;
            }
        }
    }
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
        _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
        res = futures::future::try_join_all(route_futs) => res?,
    };
    let seq_3 = store.event_seq();

    // Stage 4: BackendTLSPolicies (when installed) process Stage 0-3 route/service
    // events and converge any multi-hop sibling precedence cascade.
    if let Some(btls_keys) = keys_for("BackendTLSPolicy") {
        tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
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
        _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
        res = compile_completed_rx.wait_for(|&seq| seq >= compile_target) => {
            if res.is_err() {
                return Err(PromotionError::CompileChannelClosed);
            }
        }
    }

    tokio::select! {
        _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
        res = compiled_rx.wait_for(|c| c.version > 0) => {
            if res.is_err() {
                return Err(PromotionError::CompileChannelClosed);
            }
        }
    }

    tokio::select! {
        _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
        res = grpc_ready_rx => {
            if res.is_err() {
                return Err(PromotionError::GrpcReadyChannelClosed);
            }
        }
    }

    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn run_promotion_task(
    client: kube::Client,
    store: Arc<ConfigStore>,
    leader: leader_election::LeaderElectionConfig,
    syncs: PromotionSyncs,
    mut compiled_rx: watch::Receiver<CompiledConfig>,
    grpc_ready_rx: tokio::sync::oneshot::Receiver<()>,
    shutdown: health::LeaderShutdown,
    promo_failed_tx: tokio::sync::oneshot::Sender<String>,
    health: Arc<health::ControllerHealth>,
) {
    let mut graceful_rx = shutdown.graceful_token().subscribe();
    let ready_res = wait_for_promotion_ready(
        &client,
        &store,
        &syncs,
        &mut compiled_rx,
        grpc_ready_rx,
        &mut graceful_rx,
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
            let _ = promo_failed_tx.send(e.to_string());
            return;
        }
    }

    if leader.leader_label_target().is_none() {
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
            res = leader_election::sync_leader_pod_label(&client, &leader) => res,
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
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
        }
    }
}

async fn wait_for_promo_failure(rx: &mut Option<tokio::sync::oneshot::Receiver<String>>) -> String {
    match rx.take() {
        Some(receiver) => match receiver.await {
            Ok(reason) => reason,
            Err(_) => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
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
    map: fn(&ConfigStore) -> &dashmap::DashMap<crate::store::NamespacedName, S>,
    kind: RouteKind,
) -> registry::Gone
where
    S: crate::store::RouteState + Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = crate::store::NamespacedName {
            namespace: ns.unwrap_or_default().to_string(),
            name: name.to_string(),
        };
        reconcilers::remove_route(store, map(store), kind, &key)
    })
}

/// Eviction hook for a policy kind: drop the state and tell its siblings.
fn gone_policy<S>(
    kind: &'static str,
    map: fn(&ConfigStore) -> &dashmap::DashMap<crate::store::NamespacedName, S>,
) -> registry::Gone
where
    S: reconcilers::policy_common::PolicyState + Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = crate::store::NamespacedName {
            namespace: ns.unwrap_or_default().to_string(),
            name: name.to_string(),
        };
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
    use crate::gateway_types::GatewaySpec;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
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

    struct TestReflectorWriter<K: 'static + Clone + kube::runtime::reflector::Lookup>
    where
        K::DynamicType: Eq + std::hash::Hash + Clone,
    {
        writer: kube::runtime::reflector::store::Writer<K>,
        notifier: registry::ReflectorReadyNotifier,
    }

    impl<K: 'static + Clone + kube::runtime::reflector::Lookup> TestReflectorWriter<K>
    where
        K::DynamicType: Eq + std::hash::Hash + Clone,
    {
        fn new() -> (
            Self,
            kube::runtime::reflector::Store<K>,
            registry::ReflectorReady,
        )
        where
            K::DynamicType: Default,
        {
            let (reader, writer) = kube::runtime::reflector::store::<K>();
            let (notifier, ready) = registry::ReflectorReady::pair();
            (Self { writer, notifier }, reader, ready)
        }

        fn as_reader(&self) -> kube::runtime::reflector::Store<K> {
            self.writer.as_reader()
        }

        fn apply_watcher_event(&mut self, event: &kube::runtime::watcher::Event<K>) {
            self.writer.apply_watcher_event(event);
            if matches!(event, kube::runtime::watcher::Event::InitDone) {
                self.notifier.mark_ready();
            }
        }
    }

    struct TestWriters {
        gateway_class: TestReflectorWriter<GatewayClass>,
        gateway: TestReflectorWriter<Gateway>,
        http_route: TestReflectorWriter<HTTPRoute>,
        namespace: TestReflectorWriter<k8s_openapi::api::core::v1::Namespace>,
        service: TestReflectorWriter<Service>,
        endpoint_slice: TestReflectorWriter<EndpointSlice>,
        secret: TestReflectorWriter<Secret>,
        config_map: TestReflectorWriter<k8s_openapi::api::core::v1::ConfigMap>,
        listener_set: TestReflectorWriter<ListenerSet>,
        reference_grant: TestReflectorWriter<ReferenceGrant>,
        grpc_route: TestReflectorWriter<GRPCRoute>,
        tls_route: TestReflectorWriter<TLSRoute>,
        tcp_route: TestReflectorWriter<TCPRoute>,
        udp_route: TestReflectorWriter<UDPRoute>,
        backend_tls_policy: TestReflectorWriter<BackendTLSPolicy>,
    }

    fn mark_writer_ready<K>(w: &mut TestReflectorWriter<K>, items: &[K])
    where
        K: 'static + kube::runtime::reflector::Lookup + Clone,
        K::DynamicType: Eq + std::hash::Hash + Clone,
    {
        w.apply_watcher_event(&kube::runtime::watcher::Event::Init);
        for item in items {
            w.apply_watcher_event(&kube::runtime::watcher::Event::InitApply(item.clone()));
        }
        w.apply_watcher_event(&kube::runtime::watcher::Event::InitDone);
    }

    impl TestWriters {
        fn new() -> (Self, PromotionSyncs) {
            macro_rules! pair {
                ($ty:ty, $kind:expr, $track:expr) => {{
                    let (writer, reader, ready) = TestReflectorWriter::<$ty>::new();
                    let sync = ControllerSync::new($kind, reader, ready, $track);
                    (writer, sync)
                }};
            }

            let (gateway_class, gc_sync) = pair!(GatewayClass, "GatewayClass", false);
            let (gateway, gw_sync) = pair!(Gateway, "Gateway", true);
            let (http_route, hr_sync) = pair!(HTTPRoute, "HTTPRoute", true);
            let (namespace, ns_sync) =
                pair!(k8s_openapi::api::core::v1::Namespace, "Namespace", false);
            let (service, svc_sync) = pair!(Service, "Service", false);
            let (endpoint_slice, eps_sync) = pair!(EndpointSlice, "EndpointSlice", false);
            let (secret, secret_sync) = pair!(Secret, "Secret", false);
            let (config_map, cm_sync) =
                pair!(k8s_openapi::api::core::v1::ConfigMap, "ConfigMap", false);
            let (listener_set, ls_sync) = pair!(ListenerSet, "ListenerSet", true);
            let (reference_grant, rg_sync) = pair!(ReferenceGrant, "ReferenceGrant", false);
            let (grpc_route, grpc_sync) = pair!(GRPCRoute, "GRPCRoute", true);
            let (tls_route, tls_sync) = pair!(TLSRoute, "TLSRoute", true);
            let (tcp_route, tcp_sync) = pair!(TCPRoute, "TCPRoute", true);
            let (udp_route, udp_sync) = pair!(UDPRoute, "UDPRoute", true);
            let (backend_tls_policy, btls_sync) = pair!(BackendTLSPolicy, "BackendTLSPolicy", true);

            (
                Self {
                    gateway_class,
                    gateway,
                    http_route,
                    namespace,
                    service,
                    endpoint_slice,
                    secret,
                    config_map,
                    listener_set,
                    reference_grant,
                    grpc_route,
                    tls_route,
                    tcp_route,
                    udp_route,
                    backend_tls_policy,
                },
                PromotionSyncs {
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
                },
            )
        }

        fn mark_core_ready(&mut self) {
            mark_writer_ready(&mut self.gateway_class, &[]);
            mark_writer_ready(&mut self.gateway, &[]);
            mark_writer_ready(&mut self.http_route, &[]);
            mark_writer_ready(&mut self.namespace, &[]);
            mark_writer_ready(&mut self.service, &[]);
            mark_writer_ready(&mut self.endpoint_slice, &[]);
            mark_writer_ready(&mut self.secret, &[]);
            mark_writer_ready(&mut self.config_map, &[]);
        }

        fn mark_all_ready(&mut self) {
            self.mark_core_ready();
            mark_writer_ready(&mut self.listener_set, &[]);
            mark_writer_ready(&mut self.reference_grant, &[]);
            mark_writer_ready(&mut self.grpc_route, &[]);
            mark_writer_ready(&mut self.tls_route, &[]);
            mark_writer_ready(&mut self.tcp_route, &[]);
            mark_writer_ready(&mut self.udp_route, &[]);
            mark_writer_ready(&mut self.backend_tls_policy, &[]);
        }
    }

    fn mock_discovery_client(
        v1_resources: &'static [&'static str],
        v1beta1_resources: Option<&'static [&'static str]>,
    ) -> kube::Client {
        use kube::client::Body;

        let svc = tower::service_fn(move |req: http::Request<Body>| async move {
            let path = req.uri().path().to_string();
            let make_resources = |names: &[&str]| {
                names
                    .iter()
                    .map(|name| {
                        serde_json::json!({
                            "name": name,
                            "singularName": "",
                            "namespaced": true,
                            "kind": "Resource",
                            "verbs": ["get", "list", "watch"]
                        })
                    })
                    .collect::<Vec<_>>()
            };

            if path == "/apis/gateway.networking.k8s.io/v1" {
                let list = serde_json::json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "gateway.networking.k8s.io/v1",
                    "resources": make_resources(v1_resources),
                });
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&list).unwrap()))
                        .unwrap(),
                );
            }

            if path == "/apis/gateway.networking.k8s.io/v1beta1" {
                if let Some(names) = v1beta1_resources {
                    let list = serde_json::json!({
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "gateway.networking.k8s.io/v1beta1",
                        "resources": make_resources(names),
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&list).unwrap()))
                        .unwrap());
                } else {
                    let status = serde_json::json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "reason": "NotFound",
                        "code": 404
                    });
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&status).unwrap()))
                        .unwrap());
                }
            }

            panic!("unexpected discovery request: {path}");
        });

        kube::Client::new(svc, "default")
    }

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
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);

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
                &mut cancel_rx,
            )
            .await;
            promo_syncs.finish_tracking();
            res
        });

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(80), &mut promo_handle)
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
                churn_store.publish(Event::Service(crate::store::NamespacedName {
                    namespace: "default".to_string(),
                    name: "churn-svc".to_string(),
                }));
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });

        // Publish Event::Gateway(gw-1) and settle gw-1 in Stage 1 while churn runs.
        let gw_tick = syncs.gateway.next_tick();
        store.publish(Event::Gateway(crate::store::NamespacedName {
            namespace: "default".to_string(),
            name: "gw-1".to_string(),
        }));
        syncs
            .gateway
            .record_settled((Some("default".to_string()), "gw-1".to_string()), gw_tick);

        // Stage 3 must STILL block waiting for hr-1 to settle *after* Event::Gateway,
        // even though hr-1 settled early and compiled_rx.version >= 1.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(80), &mut promo_handle)
                .await
                .is_err(),
            "promotion must block until hr-1 settles after Stage 1 Event::Gateway"
        );

        // Now settle hr-1 with a new tick while the unrelated churn stream continues at full speed.
        let tick = syncs.http_route.next_tick();
        syncs
            .http_route
            .record_settled((Some("default".to_string()), "hr-1".to_string()), tick);

        let res = tokio::time::timeout(std::time::Duration::from_secs(2), promo_handle)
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
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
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
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);

        let ready = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wait_for_promotion_ready(
                &client,
                &store,
                &syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &mut cancel_rx,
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
        use std::sync::atomic::AtomicBool;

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
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&list).unwrap()))
                            .unwrap(),
                    );
                }

                if path == "/apis/gateway.networking.k8s.io/v1beta1" {
                    let status = serde_json::json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "reason": "NotFound",
                        "code": 404
                    });
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&status).unwrap()))
                        .unwrap());
                }

                if path == "/api/v1/namespaces/minkgw-system/pods/ctrl-self" {
                    if method == http::Method::GET {
                        let pod = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "ctrl-self",
                                "namespace": "minkgw-system",
                                "resourceVersion": "5",
                                "labels": { "app.kubernetes.io/component": "controller" }
                            }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                            .unwrap());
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
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "Pod",
                                    "metadata": {
                                        "name": "ctrl-self",
                                        "namespace": "minkgw-system",
                                        "resourceVersion": "6"
                                    }
                                }))
                                .unwrap(),
                            ))
                            .unwrap());
                    }
                }

                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    if method == http::Method::GET {
                        let lease = serde_json::json!({
                            "apiVersion": "coordination.k8s.io/v1",
                            "kind": "Lease",
                            "metadata": {
                                "name": "minkgw-controller",
                                "namespace": "minkgw-system",
                                "resourceVersion": "11"
                            },
                            "spec": {
                                "holderIdentity": "ctrl-self",
                                "leaseDurationSeconds": 15,
                                "leaseTransitions": 1
                            }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap());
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
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&updated).unwrap()))
                            .unwrap());
                    }
                }

                panic!("unexpected API request during failure handoff: {method} {path}");
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let leader_cfg = leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".to_string(),
            namespace: "minkgw-system".to_string(),
            identity: "ctrl-self".to_string(),
            pod_name: Some("ctrl-self".to_string()),
            pod_selector: Some("app.kubernetes.io/component=controller".to_string()),
        };
        let (_grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let shutdown = health::LeaderShutdown::new();
        let (promo_failed_tx, promo_failed_rx) = tokio::sync::oneshot::channel::<String>();
        let mut promo_failed_rx = Some(promo_failed_rx);

        let promo_handle = tokio::spawn(run_promotion_task(
            client.clone(),
            Arc::clone(&store),
            leader_cfg.clone(),
            syncs.clone(),
            compiled_rx,
            grpc_ready_rx,
            shutdown.clone(),
            promo_failed_tx,
            Arc::new(health::ControllerHealth::new()),
        ));

        let reason = tokio::time::timeout(
            std::time::Duration::from_secs(2),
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
        leader_election::clear_leader_pod_label(&client, &leader_cfg).await;
        leader_election::release_lease(client, &leader_cfg).await;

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

        let client = mock_discovery_client(&[], None);
        let leader_cfg = leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".to_string(),
            namespace: "minkgw-system".to_string(),
            identity: "dev-host".to_string(),
            pod_name: None,
            pod_selector: None,
        };
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let (promo_failed_tx, promo_failed_rx) = tokio::sync::oneshot::channel::<String>();
        let health = Arc::new(health::ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        assert!(!health.is_ready());
        let _ = grpc_ready_tx.send(());

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run_promotion_task(
                client,
                store,
                leader_cfg,
                syncs.clone(),
                compiled_rx,
                grpc_ready_rx,
                health::LeaderShutdown::new(),
                promo_failed_tx,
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

        let client = mock_discovery_client(&[], None);
        let leader_cfg = leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".to_string(),
            namespace: "minkgw-system".to_string(),
            identity: "dev-host".to_string(),
            pod_name: None,
            pod_selector: None,
        };
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        drop(grpc_ready_tx);
        let (promo_failed_tx, promo_failed_rx) = tokio::sync::oneshot::channel::<String>();
        let health = Arc::new(health::ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run_promotion_task(
                client,
                store,
                leader_cfg,
                syncs,
                compiled_rx,
                grpc_ready_rx,
                health::LeaderShutdown::new(),
                promo_failed_tx,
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
        use std::sync::atomic::Ordering;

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
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&list).unwrap()))
                            .unwrap(),
                    );
                }

                if path == "/apis/gateway.networking.k8s.io/v1beta1" {
                    let status = serde_json::json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "reason": "NotFound",
                        "code": 404
                    });
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&status).unwrap()))
                        .unwrap());
                }

                if method == http::Method::GET && path == "/api/v1/namespaces/minkgw-system/pods" {
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "items": [{
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "minkgw-ctrl-1",
                                "namespace": "minkgw-system",
                                "resourceVersion": "1",
                                "labels": { "app.kubernetes.io/component": "controller" }
                            }
                        }]
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&list).unwrap()))
                        .unwrap());
                }

                if path == "/api/v1/namespaces/minkgw-system/pods/minkgw-ctrl-1" {
                    if method == http::Method::GET {
                        let pod = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "minkgw-ctrl-1",
                                "namespace": "minkgw-system",
                                "resourceVersion": "1",
                                "labels": { "app.kubernetes.io/component": "controller" }
                            }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                            .unwrap());
                    }
                    if method == http::Method::PATCH {
                        let _ = req.into_body().collect_bytes().await.unwrap();
                        let attempt = patch_attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            first_patch_failed_srv.notify_waiters();
                            let status = serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "InternalError",
                                "code": 500
                            });
                            return Ok(http::Response::builder()
                                .status(500)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&status).unwrap()))
                                .unwrap());
                        }
                        let updated = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "minkgw-ctrl-1",
                                "namespace": "minkgw-system",
                                "resourceVersion": "2",
                                "labels": {
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                }
                            }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&updated).unwrap()))
                            .unwrap());
                    }
                }

                panic!("unexpected API request in labeled promotion test: {method} {path}");
            }
        });

        let client = kube::Client::new(svc, "minkgw-system");
        let leader_cfg = leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".to_string(),
            namespace: "minkgw-system".to_string(),
            identity: "minkgw-ctrl-1".to_string(),
            pod_name: Some("minkgw-ctrl-1".to_string()),
            pod_selector: Some("app.kubernetes.io/component=controller".to_string()),
        };
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let (promo_failed_tx, promo_failed_rx) = tokio::sync::oneshot::channel::<String>();
        let health = Arc::new(health::ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        assert!(!health.is_ready());
        let _ = grpc_ready_tx.send(());

        let promo_handle = tokio::spawn(run_promotion_task(
            client,
            store,
            leader_cfg,
            syncs,
            compiled_rx,
            grpc_ready_rx,
            health::LeaderShutdown::new(),
            promo_failed_tx,
            Arc::clone(&health),
        ));

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            first_patch_failed.notified(),
        )
        .await
        .expect("first leader pod label PATCH attempt must fire");
        assert!(
            !health.is_ready(),
            "/readyz must remain 503 while leader pod label sync is failing"
        );

        tokio::time::timeout(std::time::Duration::from_secs(3), promo_handle)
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
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);

        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &mut cancel_rx,
            )
            .await
        });

        // Wait longer than the legacy 2s timeout: promotion MUST still be blocked
        // waiting on installed GRPCRoute!
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_millis(2100)) => {}
            res = &mut promo_handle => {
                panic!("promotion bypassed slow installed optional GRPCRoute CRD: {res:?}");
            }
        }

        // Now complete GRPCRoute initial list; absent optional CRDs must not block.
        mark_writer_ready(&mut writers.grpc_route, &[]);
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), promo_handle)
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
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
            },
        );

        let cm = k8s_openapi::api::core::v1::ConfigMap {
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

        let reconcile_gw = |gw: &Gateway, store: &ConfigStore, gw_sync: &ControllerSync| {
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
            let key = crate::store::NamespacedName {
                namespace: ns.to_string(),
                name: name.to_string(),
            };
            let tls_changed = if gateway_tls == crate::store::GatewayTlsState::default() {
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

        let last_btls_conds: Arc<
            Mutex<Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition>>,
        > = Arc::new(Mutex::new(Vec::new()));
        let reconcile_btls = |btls: &BackendTLSPolicy,
                              store: &ConfigStore,
                              btls_sync: &ControllerSync,
                              conds_out: &Mutex<
            Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition>,
        >| {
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
            Some(crate::store::ClientValidationOutcome::Invalid { .. })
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
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);

        let promo_store = Arc::clone(&store);
        let promo_syncs = syncs.clone();
        let mut promo_handle = tokio::spawn(async move {
            wait_for_promotion_ready(
                &client,
                &promo_store,
                &promo_syncs,
                &mut compiled_rx,
                grpc_ready_rx,
                &mut cancel_rx,
            )
            .await
        });

        // Still blocked in Stage 0 because ConfigMap and Secret have not settled yet.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(80), &mut promo_handle)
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

        let res = tokio::time::timeout(std::time::Duration::from_secs(2), promo_handle)
            .await
            .expect(
                "promotion must finish promptly after ConfigMap/Secret events trigger re-reconcile",
            )
            .unwrap()
            .unwrap();
        assert!(res);

        let gw_key = crate::store::NamespacedName {
            namespace: "default".into(),
            name: "gw-tls".into(),
        };
        let tls_state = store
            .gateway_tls
            .get(&gw_key)
            .expect("gateway_tls must be populated");
        assert_eq!(
            tls_state.backend_client_cert_ref,
            Some(crate::store::NamespacedName {
                namespace: "default".into(),
                name: "tls-sec".into(),
            })
        );
        assert!(matches!(
            tls_state.frontend_default,
            Some(crate::store::ClientValidationOutcome::Valid(_))
        ));

        let gw_state = store
            .gateways
            .get(&gw_key)
            .expect("gateway state must be populated");
        assert!(gw_state.listeners[0].resolved_refs);

        let btls_key = crate::store::NamespacedName {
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
            crate::store::GatewayClassState {
                accepted: true,
                generation: 1,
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
        let gw_key = crate::store::NamespacedName {
            namespace: "default".into(),
            name: "gw".into(),
        };
        store.insert_and_notify(
            &store.gateways,
            gw_key.clone(),
            crate::store::GatewayState {
                name: "gw".into(),
                namespace: "default".into(),
                listeners: Vec::new(),
                generation: 1,
                allowed_listener_namespaces_from: Some("All".into()),
                allowed_listener_match_labels: Vec::new(),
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
            ls_sync: &ControllerSync,
        ) {
            let ls = ls_map.get(name).unwrap();
            let started_tick = ls_sync.next_tick();
            let (state, _, _) =
                reconcilers::listener_set::evaluate_listener_set(ls, store, &BTreeMap::new());
            let key = crate::store::NamespacedName {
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
        let (grpc_ready_tx, grpc_ready_rx) = tokio::sync::oneshot::channel::<()>();
        grpc_ready_tx.send(()).unwrap();
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);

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
                &mut cancel_rx,
            )
            .await
        });
        tokio::task::yield_now().await;

        // Pass 1 in adversarial order: ls-b (accepted), ls-c (rejected), ls-a (accepted, emits event).
        reconcile_ls(&ls_map, "ls-b", &store, &syncs.listener_set);
        reconcile_ls(&ls_map, "ls-c", &store, &syncs.listener_set);
        reconcile_ls(&ls_map, "ls-a", &store, &syncs.listener_set);

        let key_of = |name: &str| crate::store::NamespacedName {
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
            tokio::time::timeout(std::time::Duration::from_millis(80), &mut promo_handle)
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
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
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

        let res = match tokio::time::timeout(std::time::Duration::from_secs(2), promo_handle).await
        {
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

    #[test]
    fn prune_emits_configmap_and_secret_events_once_per_removed_key() {
        let store = ConfigStore::new();
        let (_, mut events) = store.subscribe_sequenced_events();
        let (mut writers, syncs) = TestWriters::new();
        let readers = PruneReaders {
            http_routes: writers.http_route.as_reader(),
            gateways: writers.gateway.as_reader(),
            listener_sets: writers.listener_set.as_reader(),
            reference_grants: writers.reference_grant.as_reader(),
            grpc_routes: writers.grpc_route.as_reader(),
            tls_routes: writers.tls_route.as_reader(),
            tcp_routes: writers.tcp_route.as_reader(),
            udp_routes: writers.udp_route.as_reader(),
            backend_tls_policies: writers.backend_tls_policy.as_reader(),
            secrets: writers.secret.as_reader(),
            config_maps: writers.config_map.as_reader(),
            gateway_classes: writers.gateway_class.as_reader(),
            http_route_ready: syncs.http_route.reflector_ready(),
            gateway_ready: syncs.gateway.reflector_ready(),
            listener_set_ready: syncs.listener_set.reflector_ready(),
            reference_grant_ready: syncs.reference_grant.reflector_ready(),
            grpc_route_ready: syncs.grpc_route.reflector_ready(),
            tls_route_ready: syncs.tls_route.reflector_ready(),
            tcp_route_ready: syncs.tcp_route.reflector_ready(),
            udp_route_ready: syncs.udp_route.reflector_ready(),
            backend_tls_policy_ready: syncs.backend_tls_policy.reflector_ready(),
            secret_ready: syncs.secret.reflector_ready(),
            config_map_ready: syncs.config_map.reflector_ready(),
            gateway_class_ready: syncs.gateway_class.reflector_ready(),
        };
        writers.mark_all_ready();

        let live_cm = k8s_openapi::api::core::v1::ConfigMap {
            metadata: ObjectMeta {
                namespace: Some("default".into()),
                name: Some("live-cm".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let live_sec = Secret {
            metadata: ObjectMeta {
                namespace: Some("default".into()),
                name: Some("live-sec".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        mark_writer_ready(&mut writers.config_map, std::slice::from_ref(&live_cm));
        mark_writer_ready(&mut writers.secret, std::slice::from_ref(&live_sec));

        let nn = |name: &str| crate::store::NamespacedName {
            namespace: "default".into(),
            name: name.into(),
        };
        let empty_data = || crate::store::SecretState {
            data: std::collections::HashMap::new(),
        };

        store.config_maps.insert(nn("live-cm"), empty_data());
        store.config_maps.insert(nn("settings"), empty_data());
        store.config_maps.insert(nn("ca-cm"), empty_data());
        store.secrets.insert(nn("live-sec"), empty_data());
        store.secrets.insert(nn("tls-sec"), empty_data());

        let removed = readers.prune(&store);
        assert_eq!(removed, 3);
        assert_eq!(store.config_maps.len(), 1);
        assert!(store.config_maps.contains_key(&nn("live-cm")));
        assert_eq!(store.secrets.len(), 1);
        assert!(store.secrets.contains_key(&nn("live-sec")));

        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        assert_eq!(emitted.len(), 3);
        assert_eq!(
            emitted
                .iter()
                .filter(|ev| **ev == Event::ConfigMap(nn("settings")))
                .count(),
            1
        );
        assert_eq!(
            emitted
                .iter()
                .filter(|ev| **ev == Event::ConfigMap(nn("ca-cm")))
                .count(),
            1
        );
        assert_eq!(
            emitted
                .iter()
                .filter(|ev| **ev == Event::Secret(nn("tls-sec")))
                .count(),
            1
        );

        let repeat = readers.prune(&store);
        assert_eq!(repeat, 0);
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));

        assert!(store.evict_config_map(&nn("live-cm")));
        assert!(!store.evict_config_map(&nn("live-cm")));
        assert!(store.evict_secret(&nn("live-sec")));
        assert!(!store.evict_secret(&nn("live-sec")));

        let mut evicted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            evicted.push(ev);
        }
        assert_eq!(
            evicted,
            vec![
                Event::ConfigMap(nn("live-cm")),
                Event::Secret(nn("live-sec")),
            ]
        );
    }

    #[tokio::test]
    async fn prune_wait_until_ready_ignores_uninstalled_optional_crds() {
        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        let readers = PruneReaders {
            http_routes: writers.http_route.as_reader(),
            gateways: writers.gateway.as_reader(),
            listener_sets: writers.listener_set.as_reader(),
            reference_grants: writers.reference_grant.as_reader(),
            grpc_routes: writers.grpc_route.as_reader(),
            tls_routes: writers.tls_route.as_reader(),
            tcp_routes: writers.tcp_route.as_reader(),
            udp_routes: writers.udp_route.as_reader(),
            backend_tls_policies: writers.backend_tls_policy.as_reader(),
            secrets: writers.secret.as_reader(),
            config_maps: writers.config_map.as_reader(),
            gateway_classes: writers.gateway_class.as_reader(),
            http_route_ready: syncs.http_route.reflector_ready(),
            gateway_ready: syncs.gateway.reflector_ready(),
            listener_set_ready: syncs.listener_set.reflector_ready(),
            reference_grant_ready: syncs.reference_grant.reflector_ready(),
            grpc_route_ready: syncs.grpc_route.reflector_ready(),
            tls_route_ready: syncs.tls_route.reflector_ready(),
            tcp_route_ready: syncs.tcp_route.reflector_ready(),
            udp_route_ready: syncs.udp_route.reflector_ready(),
            backend_tls_policy_ready: syncs.backend_tls_policy.reflector_ready(),
            secret_ready: syncs.secret.reflector_ready(),
            config_map_ready: syncs.config_map.reflector_ready(),
            gateway_class_ready: syncs.gateway_class.reflector_ready(),
        };

        // Mark only the 5 core kinds (plus Namespace/Service/EndpointSlice via mark_core_ready),
        // leaving all 7 optional CRDs unready/pending.
        writers.mark_core_ready();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            readers.wait_until_ready(&InstalledOptionalApis::default()),
        )
        .await
        .expect("prune readiness must not hang on uninstalled optional CRDs")
        .unwrap();

        // Populate a core Secret (will be pruned) AND an optional GRPCRoute (not ready -> must stay).
        let stale_key = crate::store::NamespacedName {
            namespace: "default".into(),
            name: "stale".into(),
        };
        store.secrets.insert(
            stale_key.clone(),
            crate::store::SecretState {
                data: std::collections::HashMap::new(),
            },
        );
        store.grpc_routes.insert(
            stale_key.clone(),
            crate::store::GRPCRouteState {
                namespace: "default".into(),
                hostnames: vec![],
                parent_refs: vec![],
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let pruned = readers.prune(&store);
        assert_eq!(pruned, 1);
        assert!(!store.secrets.contains_key(&stale_key));
        assert!(store.grpc_routes.contains_key(&stale_key));
    }

    #[tokio::test]
    async fn ordered_shutdown_on_involuntary_loss_stops_reconcilers_compiler_and_live_grpc_without_releasing_lease()
     {
        use kube::client::Body;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use std::sync::atomic::AtomicBool;

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let health = Arc::new(health::ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        health.set_active_leader(true);

        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();
        leader_election::LEADER_METRICS.set_is_leader(true);

        let rec_stopped = Arc::new(AtomicBool::new(false));
        let rec_stopped_task = Arc::clone(&rec_stopped);
        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.forceful_cancelled().await;
            rec_stopped_task.store(true, Ordering::SeqCst);
        });

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let comp_store = Arc::clone(&store);
        let comp_tx = tx.clone();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            compiler::compilation_loop_until(comp_store, comp_tx, comp_shutdown.cancelled()).await;
            let _ = comp_done_tx.send(Ok(()));
        });

        // Start a real TCP tonic server and connect a live StreamConfig client.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = listener.local_addr().unwrap();
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let server = grpc_server::ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: grpc_shutdown.clone(),
        };
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            let incoming =
                tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true));
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(server))
                .serve_with_incoming_shutdown(incoming, grpc_srv_shutdown.cancelled())
                .await
                .unwrap();
            let _ = grpc_done_tx.send(Ok(()));
        });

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
                        let pod = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "ctrl-self",
                                "namespace": "minkgw-system",
                                "resourceVersion": "9",
                                "labels": {
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                }
                            }
                        });
                        return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                                .unwrap(),
                        );
                    }
                    if method == http::Method::PATCH {
                        label_cleared_srv.store(true, Ordering::SeqCst);
                        let resp = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": { "name": "ctrl-self", "namespace": "minkgw-system" }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                            .unwrap());
                    }
                }

                if path.contains("/leases/") {
                    lease_touched_srv.store(true, Ordering::SeqCst);
                }
                panic!("unexpected request: {method} {path}");
            }
        });

        let kube_client = kube::Client::new(svc, "minkgw-system");
        let leader_cfg = leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-self".into(),
            pod_name: Some("ctrl-self".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        };

        // Execute involuntary fencing shutdown (`still_leader = false`).
        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(false);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![rec_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &kube_client,
            &leader_cfg,
            false,
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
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
            "involuntary loss must NOT call release_lease()"
        );

        // Live client stream must close promptly and server session must be removed.
        let next_msg = tokio::time::timeout(std::time::Duration::from_secs(2), dp_stream.message())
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
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use std::sync::Mutex;

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let health = Arc::new(health::ControllerHealth::new());
        health.set_standby_ready(true);
        health.mark_lease_acquired();
        health.set_active_leader(true);

        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let ev_rec = Arc::clone(&events);
        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
            ev_rec.lock().unwrap().push("reconciler_stopped");
        });

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let ev_comp = Arc::clone(&events);
        let comp_store = Arc::clone(&store);
        let comp_tx = tx.clone();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            compiler::compilation_loop_until(comp_store, comp_tx, comp_shutdown.cancelled()).await;
            ev_comp.lock().unwrap().push("compiler_stopped");
            let _ = comp_done_tx.send(Ok(()));
        });

        // Start real tonic gRPC server and connect a live dataplane stream.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = listener.local_addr().unwrap();
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let server = grpc_server::ConfigServer {
            tx,
            store: Arc::clone(&store),
            shutdown: grpc_shutdown.clone(),
        };
        let grpc_srv_shutdown = grpc_shutdown.clone();
        let ev_srv = Arc::clone(&events);
        tokio::spawn(async move {
            let incoming =
                tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true));
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(server))
                .serve_with_incoming_shutdown(incoming, grpc_srv_shutdown.cancelled())
                .await
                .unwrap();
            ev_srv.lock().unwrap().push("grpc_server_stopped");
            let _ = grpc_done_tx.send(Ok(()));
        });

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
                        let pod = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "ctrl-self",
                                "namespace": "minkgw-system",
                                "resourceVersion": "9",
                                "labels": {
                                    "app.kubernetes.io/component": "controller",
                                    "minkgw.dev/leader": "true"
                                }
                            }
                        });
                        return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                                .unwrap(),
                        );
                    }
                    if method == http::Method::PATCH {
                        assert!(
                            !grpc_check.is_cancelled(),
                            "leader pod label must be cleared BEFORE shutting down gRPC streams on voluntary shutdown"
                        );
                        ev_kube.lock().unwrap().push("label_cleared");
                        let resp = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": { "name": "ctrl-self", "namespace": "minkgw-system" }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                            .unwrap());
                    }
                }

                if path
                    == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
                {
                    if method == http::Method::GET {
                        let lease = serde_json::json!({
                            "apiVersion": "coordination.k8s.io/v1",
                            "kind": "Lease",
                            "metadata": {
                                "name": "minkgw-controller",
                                "namespace": "minkgw-system",
                                "resourceVersion": "11"
                            },
                            "spec": {
                                "holderIdentity": "ctrl-self",
                                "leaseDurationSeconds": 15,
                                "leaseTransitions": 1
                            }
                        });
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap());
                    }
                    if method == http::Method::PUT {
                        assert!(
                            grpc_check.is_cancelled(),
                            "gRPC listener and streams must be closed BEFORE release_lease CAS PUT"
                        );
                        ev_kube.lock().unwrap().push("lease_released");
                        let bytes = req.into_body().collect_bytes().await.unwrap();
                        let updated: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(updated["metadata"]["resourceVersion"], "11");
                        assert_eq!(updated["spec"]["holderIdentity"], "");
                        assert_eq!(updated["spec"]["leaseDurationSeconds"], 1);
                        return Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&updated).unwrap()))
                            .unwrap());
                    }
                }

                panic!("unexpected API request: {method} {path}");
            }
        });

        let kube_client = kube::Client::new(svc, "minkgw-system");
        let leader_cfg = leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-self".into(),
            pod_name: Some("ctrl-self".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        };

        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![rec_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &kube_client,
            &leader_cfg,
            true,
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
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

    fn mock_lease_counting_client(
        lease_requests: Arc<std::sync::atomic::AtomicUsize>,
    ) -> kube::Client {
        use kube::client::Body;

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let lease_requests = Arc::clone(&lease_requests);
            async move {
                let path = req.uri().path().to_string();
                if path.contains("/leases/") {
                    lease_requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let lease = serde_json::json!({
                        "apiVersion": "coordination.k8s.io/v1",
                        "kind": "Lease",
                        "metadata": {
                            "name": "minkgw-controller",
                            "namespace": "minkgw-system",
                            "resourceVersion": "11"
                        },
                        "spec": {
                            "holderIdentity": "ctrl-self",
                            "leaseDurationSeconds": 15,
                            "leaseTransitions": 1
                        }
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap(),
                    );
                }

                let pod = serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "ctrl-self",
                        "namespace": "minkgw-system",
                        "resourceVersion": "5"
                    }
                });
                Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                    .unwrap())
            }
        });

        kube::Client::new(svc, "minkgw-system")
    }

    fn test_leader_config() -> leader_election::LeaderElectionConfig {
        leader_election::LeaderElectionConfig {
            lease_name: "minkgw-controller".into(),
            namespace: "minkgw-system".into(),
            identity: "ctrl-self".into(),
            pod_name: Some("ctrl-self".into()),
            pod_selector: Some("app.kubernetes.io/component=controller".into()),
        }
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_grpc_drain_times_out() {
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
        });

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (_grpc_done_tx_held, grpc_done_rx) =
            tokio::sync::oneshot::channel::<Result<(), String>>();
        let lease_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = mock_lease_counting_client(Arc::clone(&lease_requests));
        let leader_cfg = test_leader_config();

        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![rec_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(50),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_compiler_drain_times_out() {
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
        });

        let (_comp_done_tx_held, comp_done_rx) = tokio::sync::oneshot::channel();
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let lease_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = mock_lease_counting_client(Arc::clone(&lease_requests));
        let leader_cfg = test_leader_config();

        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![rec_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(50),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_reconciler_hangs() {
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let rec_handle = tokio::spawn(std::future::pending::<()>());

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let lease_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = mock_lease_counting_client(Arc::clone(&lease_requests));
        let leader_cfg = test_leader_config();

        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![rec_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(50),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordered_shutdown_skips_lease_release_when_comp_done_tx_dropped() {
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let rec_shutdown = leader_shutdown.clone();
        let rec_handle = tokio::spawn(async move {
            rec_shutdown.graceful_cancelled().await;
        });

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        drop(comp_done_tx);

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let lease_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = mock_lease_counting_client(Arc::clone(&lease_requests));
        let leader_cfg = test_leader_config();

        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![rec_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(50),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(lease_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    fn test_gateway_json() -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": "gw",
                "namespace": "default"
            },
            "spec": {
                "gatewayClassName": "minkgw",
                "listeners": []
            }
        })
    }

    struct ControllerPatchHarness {
        client: kube::Client,
        lease_requests: Arc<std::sync::atomic::AtomicUsize>,
        events: Arc<std::sync::Mutex<Vec<&'static str>>>,
        patch_started_rx: tokio::sync::oneshot::Receiver<()>,
        patch_release_tx: watch::Sender<bool>,
    }

    fn build_controller_patch_harness() -> ControllerPatchHarness {
        use kube::client::Body;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let lease_requests = Arc::new(AtomicUsize::new(0));
        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let (patch_started_tx, patch_started_rx) = tokio::sync::oneshot::channel::<()>();
        let patch_started_slot = Arc::new(Mutex::new(Some(patch_started_tx)));
        let (patch_release_tx, patch_release_rx) = watch::channel(false);

        let lease_req_srv = Arc::clone(&lease_requests);
        let events_srv = Arc::clone(&events);
        let started_srv = Arc::clone(&patch_started_slot);
        let release_srv = patch_release_rx.clone();

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let lease_requests = Arc::clone(&lease_req_srv);
            let events = Arc::clone(&events_srv);
            let patch_started = Arc::clone(&started_srv);
            let mut patch_release = release_srv.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();

                if path.contains("/gateways/") && path.ends_with("/status") {
                    events.lock().unwrap().push("patch_started");
                    if let Some(tx) = patch_started.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let _ = patch_release.wait_for(|&released| released).await;
                    events.lock().unwrap().push("patch_completed");
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&test_gateway_json()).unwrap(),
                            ))
                            .unwrap(),
                    );
                }

                if path.contains("/leases/") {
                    lease_requests.fetch_add(1, Ordering::SeqCst);
                    if method == http::Method::PUT {
                        events.lock().unwrap().push("lease_released");
                    }
                    let lease = serde_json::json!({
                        "apiVersion": "coordination.k8s.io/v1",
                        "kind": "Lease",
                        "metadata": {
                            "name": "minkgw-controller",
                            "namespace": "minkgw-system",
                            "resourceVersion": "11"
                        },
                        "spec": {
                            "holderIdentity": "ctrl-self",
                            "leaseDurationSeconds": 15,
                            "leaseTransitions": 1
                        }
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                        .unwrap());
                }

                if path.contains("/pods/") {
                    if method == http::Method::PATCH {
                        events.lock().unwrap().push("label_cleared");
                    }
                    let pod = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": "ctrl-self",
                            "namespace": "minkgw-system",
                            "resourceVersion": "5",
                            "labels": {
                                "app.kubernetes.io/component": "controller",
                                "minkgw.dev/leader": "true"
                            }
                        }
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&pod).unwrap()))
                        .unwrap());
                }

                panic!("unexpected API request in controller shutdown test: {method} {path}");
            }
        });

        ControllerPatchHarness {
            client: kube::Client::new(svc, "minkgw-system"),
            lease_requests,
            events,
            patch_started_rx,
            patch_release_tx,
        }
    }

    fn spawn_test_gateway_controller(
        client: kube::Client,
        leader_shutdown: &health::LeaderShutdown,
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
        let (tracked, ready) = registry::track_reflector_ready(reflector(writer, ev_stream));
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
                    .map_err(reconcilers::ReconcileError::Kube)?;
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
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let gw_handle = spawn_test_gateway_controller(harness.client.clone(), &leader_shutdown);
        harness.patch_started_rx.await.unwrap();

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let leader_cfg = test_leader_config();
        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![gw_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &harness.client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(80),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert_eq!(
            harness
                .lease_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(leader_shutdown.is_forceful_cancelled());
        assert!(grpc_shutdown.is_cancelled());
    }

    #[tokio::test]
    async fn ordered_shutdown_waits_for_inflight_controller_status_patch_before_releasing_lease() {
        let harness = build_controller_patch_harness();
        let health = Arc::new(health::ControllerHealth::new());
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let gw_handle = spawn_test_gateway_controller(harness.client.clone(), &leader_shutdown);
        harness.patch_started_rx.await.unwrap();

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        let ev_grpc = Arc::clone(&harness.events);
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            ev_grpc.lock().unwrap().push("grpc_stopped");
            let _ = grpc_done_tx.send(Ok(()));
        });

        let sd_health = Arc::clone(&health);
        let sd_leader = leader_shutdown.clone();
        let sd_grpc = grpc_shutdown.clone();
        let sd_client = harness.client.clone();
        let shutdown_task = tokio::spawn(async move {
            let leader_cfg = test_leader_config();
            let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
            let renewal_shutdown = health::ShutdownToken::new();
            ordered_shutdown_with_timeout(
                &sd_health,
                &sd_leader,
                &sd_grpc,
                vec![gw_handle],
                ThreadDrain::Pending(comp_done_rx),
                ThreadDrain::Pending(grpc_done_rx),
                &sd_client,
                &leader_cfg,
                true,
                std::time::Duration::from_secs(2),
                &mut leader_lost_rx,
                &renewal_shutdown,
                None,
            )
            .await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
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
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let gw_handle = spawn_test_gateway_controller(harness.client.clone(), &leader_shutdown);
        harness.patch_started_rx.await.unwrap();

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let started = tokio::time::Instant::now();
        let leader_cfg = test_leader_config();
        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(false);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![gw_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &harness.client,
            &leader_cfg,
            false,
            std::time::Duration::from_secs(5),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert!(started.elapsed() < std::time::Duration::from_millis(1000));
        assert!(leader_shutdown.is_forceful_cancelled());
        assert!(grpc_shutdown.is_cancelled());
        assert_eq!(
            harness
                .lease_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn ordered_shutdown_drains_unready_optional_crd_controller_and_releases_lease() {
        use kube::runtime::WatchStreamExt;
        use kube::runtime::controller::Action;
        use kube::runtime::reflector::{self, reflector};
        use kube::runtime::watcher;

        let harness = build_controller_patch_harness();
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();

        let (reader, writer) = reflector::store::<Gateway>();
        let (tracked, ready) = registry::track_reflector_ready(reflector(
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

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let started = tokio::time::Instant::now();
        let leader_cfg = test_leader_config();
        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            vec![udp_handle],
            ThreadDrain::Pending(comp_done_rx),
            ThreadDrain::Pending(grpc_done_rx),
            &harness.client,
            &leader_cfg,
            true,
            std::time::Duration::from_secs(5),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;

        assert!(started.elapsed() < std::time::Duration::from_millis(1000));
        assert!(
            harness
                .lease_requests
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        );
    }

    #[tokio::test]
    async fn ordered_shutdown_releases_lease_after_early_grpc_exit_and_withholds_on_grpc_panic() {
        // 1. Clean early gRPC failure (e.g., bind failed): wait_for_grpc_exit sets Exited { drained: true }
        //    so ordered_shutdown releases the Lease promptly.
        let harness = build_controller_patch_harness();
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();
        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let _ = grpc_done_tx.send(Err("address already in use".to_string()));
        let mut grpc_drain = ThreadDrain::Pending(grpc_done_rx);
        let reason = wait_for_grpc_exit(&mut grpc_drain).await;
        assert!(reason.contains("address already in use"), "{reason}");

        let leader_cfg = test_leader_config();
        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            Vec::new(),
            ThreadDrain::Pending(comp_done_rx),
            grpc_drain,
            &harness.client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(200),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;
        assert!(
            harness.events.lock().unwrap().contains(&"lease_released"),
            "explicit gRPC bind/serve error must release the Lease"
        );

        // 2. Dropped gRPC sender (panic): wait_for_grpc_exit sets Exited { drained: false }
        //    so voluntary Lease release is withheld.
        let harness2 = build_controller_patch_harness();
        let health2 = health::ControllerHealth::new();
        let leader_shutdown2 = health::LeaderShutdown::new();
        let grpc_shutdown2 = health::ShutdownToken::new();
        let (comp_done_tx2, comp_done_rx2) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let comp_shutdown2 = leader_shutdown2.graceful_token();
        tokio::spawn(async move {
            comp_shutdown2.cancelled().await;
            let _ = comp_done_tx2.send(Ok(()));
        });
        let (grpc_done_tx2, grpc_done_rx2) = tokio::sync::oneshot::channel::<Result<(), String>>();
        drop(grpc_done_tx2);
        let mut grpc_drain2 = ThreadDrain::Pending(grpc_done_rx2);
        let reason2 = wait_for_grpc_exit(&mut grpc_drain2).await;
        assert!(reason2.contains("terminated unexpectedly"), "{reason2}");

        let (_leader_lost_tx2, mut leader_lost_rx2) = watch::channel(true);
        let renewal_shutdown2 = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health2,
            &leader_shutdown2,
            &grpc_shutdown2,
            Vec::new(),
            ThreadDrain::Pending(comp_done_rx2),
            grpc_drain2,
            &harness2.client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(200),
            &mut leader_lost_rx2,
            &renewal_shutdown2,
            None,
        )
        .await;
        assert_eq!(
            harness2
                .lease_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "dropped gRPC thread sender must withhold Lease release"
        );
    }

    #[tokio::test]
    async fn ordered_shutdown_releases_lease_after_early_comp_error_and_withholds_on_comp_panic() {
        // 1. Clean early compilation error (e.g., runtime build failed): wait_for_comp_exit
        //    sets Exited { drained: true } so ordered_shutdown releases the Lease promptly.
        let harness = build_controller_patch_harness();
        let health = health::ControllerHealth::new();
        let leader_shutdown = health::LeaderShutdown::new();
        let grpc_shutdown = health::ShutdownToken::new();
        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let _ = comp_done_tx.send(Err("failed to build compilation runtime".to_string()));
        let mut comp_drain = ThreadDrain::Pending(comp_done_rx);
        let reason = wait_for_comp_exit(&mut comp_drain).await;
        assert!(
            reason.contains("failed to build compilation runtime"),
            "{reason}"
        );

        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let leader_cfg = test_leader_config();
        let (_leader_lost_tx, mut leader_lost_rx) = watch::channel(true);
        let renewal_shutdown = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health,
            &leader_shutdown,
            &grpc_shutdown,
            Vec::new(),
            comp_drain,
            ThreadDrain::Pending(grpc_done_rx),
            &harness.client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(200),
            &mut leader_lost_rx,
            &renewal_shutdown,
            None,
        )
        .await;
        assert!(
            harness.events.lock().unwrap().contains(&"lease_released"),
            "explicit compilation runtime error must release the Lease"
        );

        // 2. Dropped compilation sender (panic): wait_for_comp_exit sets Exited { drained: false }
        //    so voluntary Lease release is withheld.
        let harness2 = build_controller_patch_harness();
        let health2 = health::ControllerHealth::new();
        let leader_shutdown2 = health::LeaderShutdown::new();
        let grpc_shutdown2 = health::ShutdownToken::new();
        let (comp_done_tx2, comp_done_rx2) = tokio::sync::oneshot::channel::<Result<(), String>>();
        drop(comp_done_tx2);
        let mut comp_drain2 = ThreadDrain::Pending(comp_done_rx2);
        let reason2 = wait_for_comp_exit(&mut comp_drain2).await;
        assert!(reason2.contains("terminated unexpectedly"), "{reason2}");

        let (grpc_done_tx2, grpc_done_rx2) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown2 = grpc_shutdown2.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown2.cancelled().await;
            let _ = grpc_done_tx2.send(Ok(()));
        });

        let (_leader_lost_tx2, mut leader_lost_rx2) = watch::channel(true);
        let renewal_shutdown2 = health::ShutdownToken::new();
        ordered_shutdown_with_timeout(
            &health2,
            &leader_shutdown2,
            &grpc_shutdown2,
            Vec::new(),
            comp_drain2,
            ThreadDrain::Pending(grpc_done_rx2),
            &harness2.client,
            &leader_cfg,
            true,
            std::time::Duration::from_millis(200),
            &mut leader_lost_rx2,
            &renewal_shutdown2,
            None,
        )
        .await;
        assert_eq!(
            harness2
                .lease_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "dropped compilation thread sender must withhold Lease release"
        );
    }

    async fn call_stream_config(server: &grpc_server::ConfigServer) -> Result<(), tonic::Status> {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::ConfigDistribution;
        server
            .stream_config(tonic::Request::new(minkgw_types::ConfigRequest {
                node_id: "dp-1".into(),
                last_known_version: 0,
                schema_version: minkgw_types::SCHEMA_VERSION.into(),
                last_applied_version: 0,
                last_applied_fingerprint: 0,
                gateway_namespace: "default".into(),
                gateway_name: "gw".into(),
            }))
            .await
            .map(|_resp| ())
    }

    async fn yield_many() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    fn mock_stalled_lease_and_pod_client(
        lease_puts: Arc<std::sync::atomic::AtomicUsize>,
    ) -> kube::Client {
        use kube::client::Body;
        use std::sync::atomic::Ordering;

        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let lease_puts = Arc::clone(&lease_puts);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                if path.contains("/leases/") && method == http::Method::PUT {
                    lease_puts.fetch_add(1, Ordering::SeqCst);
                    let lease = serde_json::json!({
                        "apiVersion": "coordination.k8s.io/v1",
                        "kind": "Lease",
                        "metadata": {
                            "name": "minkgw-controller",
                            "namespace": "minkgw-system",
                            "resourceVersion": "11"
                        },
                        "spec": {
                            "holderIdentity": "",
                            "leaseDurationSeconds": 1,
                            "leaseTransitions": 1
                        }
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap(),
                    );
                }
                std::future::pending::<()>().await;
                unreachable!()
            }
        });

        kube::Client::new(svc, "minkgw-system")
    }

    #[tokio::test(start_paused = true)]
    async fn voluntary_shutdown_fences_grpc_at_10s_deadline_when_drain_and_label_stall() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let lease_puts = Arc::new(AtomicUsize::new(0));
        let client = mock_stalled_lease_and_pod_client(Arc::clone(&lease_puts));
        let leader_cfg = test_leader_config();
        let health = Arc::new(health::ControllerHealth::new());
        let leader_shutdown = health::LeaderShutdown::new();
        let renewal_shutdown = health::ShutdownToken::new();
        let grpc_shutdown = health::ShutdownToken::new();
        let metrics = Arc::new(leader_election::LeaderMetrics::default());
        metrics.set_is_leader(true);

        let t0 = tokio::time::Instant::now();
        let (mut leader_lost_rx, renewal_handle) = leader_election::spawn_renewal_task_with_options(
            client.clone(),
            &leader_cfg,
            t0,
            leader_shutdown.graceful_token(),
            renewal_shutdown.clone(),
            leader_election::LeaseTiming::default(),
            Arc::clone(&metrics),
        );

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let grpc_srv = grpc_server::ConfigServer {
            tx,
            store,
            shutdown: grpc_shutdown.clone(),
        };

        tokio::time::advance(Duration::from_millis(9_900)).await;
        yield_many().await;
        assert!(call_stream_config(&grpc_srv).await.is_ok());

        let (_comp_done_tx_held, comp_done_rx) =
            tokio::sync::oneshot::channel::<Result<(), String>>();
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let sd_health = Arc::clone(&health);
        let sd_leader = leader_shutdown.clone();
        let sd_grpc = grpc_shutdown.clone();
        let sd_renewal = renewal_shutdown.clone();
        let sd_client = client.clone();
        let sd_cfg = leader_cfg.clone();
        let shutdown_task = tokio::spawn(async move {
            ordered_shutdown(
                &sd_health,
                &sd_leader,
                &sd_grpc,
                Vec::new(),
                ThreadDrain::Pending(comp_done_rx),
                ThreadDrain::Pending(grpc_done_rx),
                &sd_client,
                &sd_cfg,
                true,
                &mut leader_lost_rx,
                &sd_renewal,
                Some(renewal_handle),
            )
            .await;
        });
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
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let lease_puts = Arc::new(AtomicUsize::new(0));
        let client = mock_stalled_lease_and_pod_client(Arc::clone(&lease_puts));
        let leader_cfg = test_leader_config();
        let health = Arc::new(health::ControllerHealth::new());
        let leader_shutdown = health::LeaderShutdown::new();
        let renewal_shutdown = health::ShutdownToken::new();
        let grpc_shutdown = health::ShutdownToken::new();
        let metrics = Arc::new(leader_election::LeaderMetrics::default());
        metrics.set_is_leader(true);

        let t0 = tokio::time::Instant::now();
        let (mut leader_lost_rx, renewal_handle) = leader_election::spawn_renewal_task_with_options(
            client.clone(),
            &leader_cfg,
            t0,
            leader_shutdown.graceful_token(),
            renewal_shutdown.clone(),
            leader_election::LeaseTiming::default(),
            Arc::clone(&metrics),
        );

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let grpc_srv = grpc_server::ConfigServer {
            tx,
            store,
            shutdown: grpc_shutdown.clone(),
        };

        tokio::time::advance(Duration::from_millis(9_900)).await;
        yield_many().await;
        assert!(call_stream_config(&grpc_srv).await.is_ok());

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let sd_health = Arc::clone(&health);
        let sd_leader = leader_shutdown.clone();
        let sd_grpc = grpc_shutdown.clone();
        let sd_renewal = renewal_shutdown.clone();
        let sd_client = client.clone();
        let sd_cfg = leader_cfg.clone();
        let shutdown_task = tokio::spawn(async move {
            ordered_shutdown(
                &sd_health,
                &sd_leader,
                &sd_grpc,
                Vec::new(),
                ThreadDrain::Pending(comp_done_rx),
                ThreadDrain::Pending(grpc_done_rx),
                &sd_client,
                &sd_cfg,
                true,
                &mut leader_lost_rx,
                &sd_renewal,
                Some(renewal_handle),
            )
            .await;
        });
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
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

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
                    let lease = serde_json::json!({
                        "apiVersion": "coordination.k8s.io/v1",
                        "kind": "Lease",
                        "metadata": {
                            "name": "minkgw-controller",
                            "namespace": "minkgw-system",
                            "resourceVersion": "11"
                        },
                        "spec": {
                            "holderIdentity": current,
                            "leaseDurationSeconds": 15,
                            "leaseTransitions": 1
                        }
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&lease).unwrap()))
                            .unwrap(),
                    );
                }

                // Pod GET stalls so ordered_shutdown sits in Phase 2 waiting for label cleanup.
                std::future::pending::<()>().await;
                unreachable!()
            }
        });
        let client = kube::Client::new(svc, "minkgw-system");
        let leader_cfg = test_leader_config();
        let health = Arc::new(health::ControllerHealth::new());
        let leader_shutdown = health::LeaderShutdown::new();
        let renewal_shutdown = health::ShutdownToken::new();
        let grpc_shutdown = health::ShutdownToken::new();
        let metrics = Arc::new(leader_election::LeaderMetrics::default());
        metrics.set_is_leader(true);

        let t0 = tokio::time::Instant::now();
        let (mut leader_lost_rx, renewal_handle) = leader_election::spawn_renewal_task_with_options(
            client.clone(),
            &leader_cfg,
            t0,
            leader_shutdown.graceful_token(),
            renewal_shutdown.clone(),
            leader_election::LeaseTiming::default(),
            Arc::clone(&metrics),
        );

        let store = Arc::new(ConfigStore::new());
        let (tx, _rx) = watch::channel(CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            ..Default::default()
        });
        let grpc_srv = grpc_server::ConfigServer {
            tx,
            store,
            shutdown: grpc_shutdown.clone(),
        };

        tokio::time::advance(Duration::from_millis(500)).await;
        yield_many().await;
        assert!(call_stream_config(&grpc_srv).await.is_ok());

        let (comp_done_tx, comp_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let comp_shutdown = leader_shutdown.graceful_token();
        tokio::spawn(async move {
            comp_shutdown.cancelled().await;
            let _ = comp_done_tx.send(Ok(()));
        });
        let (grpc_done_tx, grpc_done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let grpc_srv_shutdown = grpc_shutdown.clone();
        tokio::spawn(async move {
            grpc_srv_shutdown.cancelled().await;
            let _ = grpc_done_tx.send(Ok(()));
        });

        let sd_health = Arc::clone(&health);
        let sd_leader = leader_shutdown.clone();
        let sd_grpc = grpc_shutdown.clone();
        let sd_renewal = renewal_shutdown.clone();
        let sd_client = client.clone();
        let sd_cfg = leader_cfg.clone();
        let shutdown_task = tokio::spawn(async move {
            ordered_shutdown(
                &sd_health,
                &sd_leader,
                &sd_grpc,
                Vec::new(),
                ThreadDrain::Pending(comp_done_rx),
                ThreadDrain::Pending(grpc_done_rx),
                &sd_client,
                &sd_cfg,
                true,
                &mut leader_lost_rx,
                &sd_renewal,
                Some(renewal_handle),
            )
            .await;
        });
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
}
