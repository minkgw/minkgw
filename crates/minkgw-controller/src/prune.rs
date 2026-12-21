use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use k8s_openapi::api::core::v1::{ConfigMap, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::runtime::reflector::Store;
use kube::{Resource, ResourceExt};
use tokio_util::sync::CancellationToken;

use crate::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant,
    TCPRoute, TLSRoute, UDPRoute,
};
use crate::promotion::{InstalledOptionalApis, discover_installed_with_retry};
use crate::reconcilers::policy_common::remove_policy;
use crate::registry::{ReflectorClosedError, ReflectorReady};
use crate::store::{ConfigStore, NamespacedName, RouteKind, RouteState};

#[cfg(test)]
std::thread_local! {
    /// Optional one-shot hook run inside `PruneReaders::prune_with_lkg_ns`
    /// after snapshotting `stale_svcs` and before revalidating/forgetting.
    static BEFORE_SERVICE_PRUNE_EVICT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Optional one-shot hook run inside `PruneReaders::prune_with_lkg_ns`
    /// after snapshotting `live_eps` and before scanning/evicting EndpointSlices.
    static BEFORE_ENDPOINTSLICE_PRUNE_EVICT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Reflector stores for every kind the prune task reconciles against.
pub struct PruneReaders {
    pub http_routes: Store<HTTPRoute>,
    pub gateways: Store<Gateway>,
    pub listener_sets: Store<ListenerSet>,
    pub reference_grants: Store<ReferenceGrant>,
    pub grpc_routes: Store<GRPCRoute>,
    pub tls_routes: Store<TLSRoute>,
    pub tcp_routes: Store<TCPRoute>,
    pub udp_routes: Store<UDPRoute>,
    pub backend_tls_policies: Store<BackendTLSPolicy>,
    pub endpoint_slices: Store<EndpointSlice>,
    pub services: Store<Service>,
    pub secrets: Store<Secret>,
    pub config_maps: Store<ConfigMap>,
    pub gateway_classes: Store<GatewayClass>,
    pub http_route_ready: ReflectorReady,
    pub gateway_ready: ReflectorReady,
    pub listener_set_ready: ReflectorReady,
    pub reference_grant_ready: ReflectorReady,
    pub grpc_route_ready: ReflectorReady,
    pub tls_route_ready: ReflectorReady,
    pub tcp_route_ready: ReflectorReady,
    pub udp_route_ready: ReflectorReady,
    pub backend_tls_policy_ready: ReflectorReady,
    pub endpoint_slice_ready: ReflectorReady,
    pub service_ready: ReflectorReady,
    pub secret_ready: ReflectorReady,
    pub config_map_ready: ReflectorReady,
    pub gateway_class_ready: ReflectorReady,
}

/// Live (namespace, name) pairs from a reflector store.
fn live_names<K>(reader: &Store<K>) -> HashSet<(String, String)>
where
    K: Resource<DynamicType = ()> + Clone + 'static,
{
    reader
        .state()
        .iter()
        .map(|r| (r.namespace().unwrap_or_default(), r.name_any()))
        .collect()
}

/// Remove entries from `map` whose (namespace, name) is no longer in the live
/// set using `evict`, returning how many entries were actually removed.
fn prune_map_with<V, F>(
    map: &DashMap<NamespacedName, V>,
    live: &HashSet<(String, String)>,
    label: &str,
    mut evict: F,
) -> usize
where
    F: FnMut(&NamespacedName) -> bool,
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

/// Remove stale route entries from `map` through the route eviction hook, so
/// the parents they were attached to recompute their status (#51).
fn prune_routes<S: RouteState>(
    store: &ConfigStore,
    map: &DashMap<NamespacedName, S>,
    live: &HashSet<(String, String)>,
    kind: RouteKind,
    label: &str,
) -> usize {
    prune_map_with(map, live, label, |key| {
        #[cfg(all(test, not(coverage)))]
        if crate::esr_model::mutations::raw_prune_removal() {
            return map.remove(key).is_some();
        }
        crate::reconcilers::remove_route(store, map, kind, key)
    })
}

impl PruneReaders {
    pub async fn wait_until_ready(
        &self,
        installed: &InstalledOptionalApis,
    ) -> Result<(), ReflectorClosedError> {
        for ready in [
            &self.http_route_ready,
            &self.gateway_ready,
            &self.service_ready,
            &self.endpoint_slice_ready,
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
    pub fn prune(&self, store: &ConfigStore) -> usize {
        self.prune_with_lkg_ns(store, &crate::tls_policy::controller_namespace())
    }

    /// One prune cycle using an explicit LKG Secret namespace (tests override namespace).
    pub fn prune_with_lkg_ns(&self, store: &ConfigStore, lkg_ns: &str) -> usize {
        let mut pruned = 0;
        // Every kind is evicted the way its controller's "object gone" hook
        // evicts it, events included, so dependents see the removal (#51).
        pruned += prune_routes(
            store,
            &store.http_routes,
            &live_names(&self.http_routes),
            RouteKind::Http,
            "HTTPRoute",
        );
        let live_gw = live_names(&self.gateways);
        pruned += prune_map_with(&store.gateways, &live_gw, "Gateway", |key| {
            store.evict_gateway(key)
        });
        if self.listener_set_ready.is_ready() {
            pruned += prune_map_with(
                &store.listener_sets,
                &live_names(&self.listener_sets),
                "ListenerSet",
                |key| store.evict_listener_set(key),
            );
        }
        if self.reference_grant_ready.is_ready() {
            pruned += prune_map_with(
                &store.reference_grants,
                &live_names(&self.reference_grants),
                "ReferenceGrant",
                |key| store.evict_reference_grant(key),
            );
        }
        if self.grpc_route_ready.is_ready() {
            pruned += prune_routes(
                store,
                &store.grpc_routes,
                &live_names(&self.grpc_routes),
                RouteKind::Grpc,
                "GRPCRoute",
            );
        }
        if self.tls_route_ready.is_ready() {
            pruned += prune_routes(
                store,
                &store.tls_routes,
                &live_names(&self.tls_routes),
                RouteKind::Tls,
                "TLSRoute",
            );
        }
        if self.tcp_route_ready.is_ready() {
            pruned += prune_routes(
                store,
                &store.tcp_routes,
                &live_names(&self.tcp_routes),
                RouteKind::Tcp,
                "TCPRoute",
            );
        }
        if self.udp_route_ready.is_ready() {
            pruned += prune_routes(
                store,
                &store.udp_routes,
                &live_names(&self.udp_routes),
                RouteKind::Udp,
                "UDPRoute",
            );
        }
        if self.backend_tls_policy_ready.is_ready() {
            pruned += prune_map_with(
                &store.backend_tls_policies,
                &live_names(&self.backend_tls_policies),
                "BackendTLSPolicy",
                |key| remove_policy(store, "BackendTLSPolicy", &store.backend_tls_policies, key),
            );
        }
        if self.service_ready.is_ready() {
            let live_svcs = live_names(&self.services);
            let mut stale_svcs: HashSet<(String, String)> = HashSet::new();
            for entry in store.service_endpoint_state.iter() {
                if matches!(entry.value(), crate::store::ServiceEndpointState::Live(_))
                    && !live_svcs.contains(entry.key())
                {
                    stale_svcs.insert(entry.key().clone());
                }
            }
            for key in store
                .service_published_ports
                .iter()
                .map(|e| e.key().clone())
                .chain(
                    store
                        .service_port_map
                        .iter()
                        .map(|e| (e.key().namespace.clone(), e.key().name.clone())),
                )
                .chain(
                    store
                        .service_app_protocols
                        .iter()
                        .map(|e| (e.key().namespace.clone(), e.key().name.clone())),
                )
                .chain(
                    store
                        .service_port_names
                        .iter()
                        .map(|e| (e.key().namespace.clone(), e.key().name.clone())),
                )
            {
                if !live_svcs.contains(&key) {
                    stale_svcs.insert(key);
                }
            }
            #[cfg(test)]
            if let Some(hook) = BEFORE_SERVICE_PRUNE_EVICT.with(|slot| slot.borrow_mut().take()) {
                hook();
            }
            for (ns, name) in stale_svcs {
                let obj_ref =
                    kube::runtime::reflector::ObjectRef::<Service>::new(&name).within(&ns);
                if crate::reconcilers::service::forget_if_absent(store, &ns, &name, || {
                    self.services.get(&obj_ref).is_none()
                }) {
                    pruned += 1;
                    log::info!("pruned stale Service {ns}/{name} from store");
                }
            }
        }
        if self.endpoint_slice_ready.is_ready() {
            let live_eps = live_names(&self.endpoint_slices);
            #[cfg(test)]
            if let Some(hook) =
                BEFORE_ENDPOINTSLICE_PRUNE_EVICT.with(|slot| slot.borrow_mut().take())
            {
                hook();
            }
            let stale_slices: Vec<(String, String)> = store
                .endpointslice_service
                .iter()
                .filter(|entry| !live_eps.contains(entry.key()))
                .map(|entry| entry.key().clone())
                .collect();
            for (ns, slice_name) in stale_slices {
                let obj_ref =
                    kube::runtime::reflector::ObjectRef::<EndpointSlice>::new(&slice_name)
                        .within(&ns);
                if store.evict_endpointslice_if_absent(&ns, &slice_name, || {
                    self.endpoint_slices.get(&obj_ref).is_none()
                }) {
                    pruned += 1;
                    log::info!("pruned stale EndpointSlice {ns}/{slice_name} from store");
                }
            }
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

        // GatewayClass is cluster-scoped and keyed by name. Share deleted-class
        // retention/withholding/cleanup with on_deleted so missing or corrupt
        // LKG Secret state never drops in-memory policy or safety withholding
        // while Gateways still reference the class.
        struct LkgSecretSnapshot {
            rv: Option<String>,
            data: std::collections::BTreeMap<String, Vec<u8>>,
        }
        let lkg_secret_meta = self
            .secrets
            .state()
            .iter()
            .find(|s| {
                s.metadata.namespace.as_deref() == Some(lkg_ns)
                    && s.metadata.name.as_deref() == Some(crate::tls_policy::LKG_SECRET_NAME)
            })
            .map(|s| LkgSecretSnapshot {
                rv: s.metadata.resource_version.clone(),
                data: s
                    .data
                    .as_ref()
                    .map(|d| d.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect())
                    .unwrap_or_default(),
            });
        let live_gc: HashSet<String> = self
            .gateway_classes
            .state()
            .iter()
            .map(|gc| gc.name_any())
            .collect();
        let is_referenced = |class_name: &str| {
            self.gateways
                .state()
                .iter()
                .any(|gw| gw.spec.gateway_class_name == class_name)
                || store.has_gateways_for_class(class_name)
        };
        let stale: Vec<String> = store
            .gateway_classes
            .iter()
            .filter(|entry| !live_gc.contains(entry.key()))
            .map(|entry| entry.key().clone())
            .collect();
        let mut pruned_gc = 0;
        for key in &stale {
            let referenced_by_gateway = is_referenced(key);
            if matches!(
                crate::reconcilers::gateway_class::reconcile_deleted_class(
                    store,
                    key,
                    lkg_ns,
                    Some(referenced_by_gateway),
                ),
                crate::reconcilers::gateway_class::DeletedClassOutcome::Forgotten
            ) {
                pruned_gc += 1;
                log::info!("pruned stale GatewayClass {key} from store");
            }
        }
        let cancel_pending: Vec<String> = store
            .pending_lkg_cleanups
            .iter()
            .filter(|e| {
                let class_name = e.key().as_str();
                live_gc.contains(class_name)
                    || is_referenced(class_name)
                    || store.gateway_classes.contains_key(class_name)
            })
            .map(|e| e.key().clone())
            .collect();
        for class_name in cancel_pending {
            store.pending_lkg_cleanups.remove(&class_name);
        }
        if let Some(LkgSecretSnapshot {
            rv: lkg_secret_rv,
            data,
        }) = lkg_secret_meta
        {
            for (entry_key, raw_bytes) in data {
                if !entry_key.is_empty()
                    && !live_gc.contains(entry_key.as_str())
                    && !is_referenced(entry_key.as_str())
                    && !store.gateway_classes.contains_key(entry_key.as_str())
                {
                    store.pending_lkg_cleanups.insert(
                        entry_key,
                        crate::store::PendingLkgCleanup {
                            lkg_namespace: lkg_ns.to_string(),
                            expected_bytes: Some(raw_bytes),
                            observed_secret_rv: lkg_secret_rv.clone(),
                        },
                    );
                }
            }
        }
        pruned + pruned_gc
    }

    /// Live eligibility check shared between pre-GET screening and pre-PATCH re-verification.
    fn is_lkg_cleanup_eligible(&self, store: &ConfigStore, class_name: &str) -> bool {
        !self
            .gateway_classes
            .state()
            .iter()
            .any(|gc| gc.name_any() == class_name)
            && !self
                .gateways
                .state()
                .iter()
                .any(|gw| gw.spec.gateway_class_name == class_name)
            && !store
                .gateway_classes
                .get(class_name)
                .is_some_and(|gc| !gc.deleted)
            && !store.has_gateways_for_class(class_name)
    }

    /// Execute queued single-key LKG Secret deletions after checking reflector,
    /// store, and current-request eligibility both before API reads and immediately
    /// before patching `minkgw-tls-policy-lkg`, while verifying live API server
    /// ownership and `resourceVersion`. Failed cleanups remain in
    /// `store.pending_lkg_cleanups` for retry on subsequent cycles.
    pub async fn drain_pending_lkg_cleanups(
        &self,
        client: &kube::Client,
        store: &ConfigStore,
    ) -> usize {
        let entries: Vec<(String, crate::store::PendingLkgCleanup)> = store
            .pending_lkg_cleanups
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect();
        let mut deleted = 0;
        for (class_name, req) in entries {
            match crate::reconcilers::gateway_class::cleanup_pending_lkg_entry_with_check(
                client,
                store,
                &class_name,
                &req,
                || self.is_lkg_cleanup_eligible(store, &class_name),
            )
            .await
            {
                Ok(crate::reconcilers::gateway_class::LkgCleanupOutcome::Deleted) => deleted += 1,
                Ok(crate::reconcilers::gateway_class::LkgCleanupOutcome::Aborted) => {}
                Err(e) => {
                    log::warn!(
                        "prune: failed durable LKG cleanup for deleted GatewayClass '{class_name}' (will retry): {e}"
                    );
                }
            }
        }
        deleted
    }
}

/// Spawn periodic reflector-backed store pruning until `shutdown` is cancelled.
pub fn spawn_prune_task(
    store: Arc<ConfigStore>,
    client: kube::Client,
    shutdown: CancellationToken,
    readers: PruneReaders,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Never prune against a cache that has not finished its initial
        // list: an empty store would look like "everything was deleted".
        let Some(installed) = discover_installed_with_retry(&client, &shutdown).await else {
            return;
        };
        let ready = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            res = readers.wait_until_ready(&installed) => res,
        };
        if let Err(e) = ready {
            log::warn!("prune: reflector store closed before ready ({e}); pruning disabled");
            return;
        }
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(120)) => {}
            }
            let pruned = readers.prune(&store);
            if pruned > 0 {
                log::info!("prune: removed {pruned} stale entries from store");
                store.notify_change();
            }
            let cleaned_lkg = readers.drain_pending_lkg_cleanups(&client, &store).await;
            if cleaned_lkg > 0 {
                log::info!("prune: deleted {cleaned_lkg} stale TLS policy LKG entries");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use crate::store::{Event, GRPCRouteState, SecretState};
    use crate::test_support::{TestWriters, mark_writer_ready};

    #[test]
    fn prune_emits_configmap_and_secret_events_once_per_removed_key() {
        let store = ConfigStore::new();
        let (_, mut events) = store.subscribe_sequenced_events();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);
        writers.mark_all_ready();

        let live_cm = ConfigMap {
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

        let nn = |name: &str| NamespacedName {
            namespace: "default".into(),
            name: name.into(),
        };
        let empty_data = || SecretState {
            data: HashMap::new(),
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

    /// #51: prune evicts through the same functions as the eviction hooks, so
    /// it tells each pruned entry's dependents what the hook would have.
    #[test]
    fn prune_publishes_the_eviction_event_of_every_kind() {
        use crate::store::{
            BackendTLSPolicyState, HTTPRouteState, L4RouteState, ListenerSetState, ParentKind,
            ParentRefState, PolicyTargetKey, ReferenceGrantState, RouteKind, TLSRouteState,
        };

        let store = ConfigStore::new();
        let (_, mut events) = store.subscribe_sequenced_events();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);
        writers.mark_all_ready();

        let key = NamespacedName {
            namespace: "apps".into(),
            name: "stale".into(),
        };
        let gw = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        let parent_refs = vec![ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: gw.namespace.clone(),
            gateway_name: gw.name.clone(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }];
        let l4 = L4RouteState {
            namespace: key.namespace.clone(),
            parent_refs: parent_refs.clone(),
            backend_refs: vec![],
            generation: 1,
            creation_timestamp: None,
            resolved_refs_reason: None,
        };
        store.http_routes.insert(
            key.clone(),
            HTTPRouteState {
                namespace: key.namespace.clone(),
                hostnames: vec![],
                parent_refs: parent_refs.clone(),
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.grpc_routes.insert(
            key.clone(),
            GRPCRouteState {
                namespace: key.namespace.clone(),
                hostnames: vec![],
                parent_refs: parent_refs.clone(),
                rules: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.tls_routes.insert(
            key.clone(),
            TLSRouteState {
                namespace: key.namespace.clone(),
                hostnames: vec![],
                parent_refs: parent_refs.clone(),
                backend_refs: vec![],
                generation: 1,
                creation_timestamp: None,
                resolved_reason: String::new(),
            },
        );
        store.tcp_routes.insert(key.clone(), l4.clone());
        store.udp_routes.insert(key.clone(), l4);
        store.listener_sets.insert(
            key.clone(),
            ListenerSetState {
                name: key.name.clone(),
                namespace: key.namespace.clone(),
                parent_gateway: gw.clone(),
                listeners: vec![],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        store.reference_grants.insert(
            key.clone(),
            ReferenceGrantState {
                namespace: key.namespace.clone(),
                from: vec![],
                to: vec![],
            },
        );
        let target = PolicyTargetKey {
            group: String::new(),
            kind: "Service".into(),
            namespace: key.namespace.clone(),
            name: "backend".into(),
            section_name: None,
        };
        store.backend_tls_policies.insert(
            key.clone(),
            BackendTLSPolicyState {
                target: target.clone(),
                ca_cert_pem: String::new(),
                hostname: "backend.example".into(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );

        assert_eq!(readers.prune(&store), 8);
        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        for kind in [
            RouteKind::Http,
            RouteKind::Grpc,
            RouteKind::Tls,
            RouteKind::Tcp,
            RouteKind::Udp,
        ] {
            assert!(
                emitted.iter().any(|ev| matches!(
                    ev,
                    Event::Route { kind: k, key: rk, parents, .. }
                        if *k == kind && *rk == key && parents.contains(&(ParentKind::Gateway, gw.clone()))
                )),
                "no route event for pruned {kind:?}: {emitted:?}"
            );
        }
        assert!(emitted.contains(&Event::ListenerSet {
            key: key.clone(),
            parent: gw.clone(),
        }));
        assert!(emitted.contains(&Event::ReferenceGrant {
            namespace: key.namespace.clone(),
        }));
        assert!(emitted.contains(&Event::Policy {
            kind: "BackendTLSPolicy",
            key: key.clone(),
            target,
        }));
    }

    /// #64: periodic prune must clear `store.endpoints` (even for slices
    /// without Pod `targetRef`s) alongside `service_ready_pods`, and wake any
    /// Gateway whose dataplane Service lost its last ready endpoint even when
    /// no watch delete event arrived.
    #[test]
    fn prune_evicts_stale_endpointslice_endpoints() {
        use crate::gateway_types::{Gateway, GatewaySpec};
        use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
        use crate::store::{Event, NamespacedName, ServiceKey};
        use crate::triggers::gateways_for;
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        use kube::runtime::reflector::ObjectRef;
        use std::collections::BTreeMap;

        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);
        writers.mark_all_ready();

        let mk_slice = |ns: &str, name: &str, svc: &str, addr: &str| EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some(ns.into()),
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

        let backend_eps = mk_slice("apps", "stale-eps", "backend", "10.0.0.1");
        let gw_eps = mk_slice("infra", "minkgw-gw-eps", "minkgw-gw", "10.0.0.2");
        let gw_key = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        store
            .gateway_dataplane_service
            .insert(gw_key.clone(), ("infra".into(), "minkgw-gw".into()));
        let gw_obj = Arc::new(Gateway {
            metadata: ObjectMeta {
                name: Some("gw".into()),
                namespace: Some("infra".into()),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "minkgw".into(),
                listeners: vec![],
                addresses: vec![],
                infrastructure: None,
                allowed_listeners: None,
                tls: None,
            },
            status: None,
        });

        reconcile_endpointslice_inner(&backend_eps, &store).unwrap();
        reconcile_endpointslice_inner(&gw_eps, &store).unwrap();
        store.republish_service_endpoints("infra", "minkgw-gw", Some("gw-svc-uid"));
        let backend_key = ServiceKey {
            namespace: "apps".into(),
            name: "backend".into(),
            port: 8080,
        };
        let gw_svc_key = ServiceKey {
            namespace: "infra".into(),
            name: "minkgw-gw".into(),
            port: 8080,
        };
        assert!(store.endpoints.contains_key(&backend_key));
        assert!(store.endpoints.contains_key(&gw_svc_key));

        // Subscribe after initial populate so we observe only events emitted by prune
        // (with no watch delete arriving for either slice).
        let (_, mut events) = store.subscribe_sequenced_events();
        // 2 stale Services (apps/backend via service_published_ports and
        // infra/minkgw-gw via Live(uid)/service_published_ports) + 2 stale slices.
        assert_eq!(readers.prune(&store), 4);
        assert!(!store.endpoints.contains_key(&backend_key));
        assert!(!store.endpoints.contains_key(&gw_svc_key));
        assert!(store.endpointslice_service.is_empty());

        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        assert!(
            emitted.contains(&Event::Programmed(gw_key.clone())),
            "pruning a dataplane Service's last ready slice must emit Event::Programmed: {emitted:?}"
        );
        let woken_gws: Vec<ObjectRef<Gateway>> = emitted
            .iter()
            .flat_map(|ev| gateways_for(ev, std::slice::from_ref(&gw_obj), &store))
            .collect();
        assert!(
            woken_gws.contains(&ObjectRef::<Gateway>::new("gw").within("infra")),
            "prune must wake the Gateway whose dataplane lost its last ready endpoint: {woken_gws:?}"
        );
    }

    #[tokio::test]
    async fn prune_wait_until_ready_ignores_uninstalled_optional_crds() {
        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);

        // Mark only the 5 core kinds (plus Namespace/Service/EndpointSlice via mark_core_ready),
        // leaving all 7 optional CRDs unready/pending.
        writers.mark_core_ready();

        tokio::time::timeout(
            Duration::from_secs(1),
            readers.wait_until_ready(&InstalledOptionalApis::default()),
        )
        .await
        .expect("prune readiness must not hang on uninstalled optional CRDs")
        .unwrap();

        // Populate a core Secret (will be pruned) AND an optional GRPCRoute (not ready -> must stay).
        let stale_key = NamespacedName {
            namespace: "default".into(),
            name: "stale".into(),
        };
        store.secrets.insert(
            stale_key.clone(),
            SecretState {
                data: HashMap::new(),
            },
        );
        store.grpc_routes.insert(
            stale_key.clone(),
            GRPCRouteState {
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

    #[test]
    fn mip0002_prune_preserves_deleted_class_when_lkg_secret_disappears_while_referenced() {
        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);

        let crate::tls_policy::ValidatedTlsPolicy::Active(policy) =
            crate::tls_policy::validate_tls_policy_yaml(
                "audit:\n  blockedKeyAlgorithms: [P-256]\n",
            )
            .unwrap()
        else {
            panic!("expected Active policy");
        };

        // Deleted retained class + deleted Unresolved class, with NO LKG Secret in reflector or store.
        store.gateway_classes.insert(
            "cls-del-ret".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Retained {
                    enforce_digest: policy.enforce_digest.clone(),
                    audit_digest: policy.audit_digest.clone(),
                    policy: Some(*policy),
                    cm_rv: Some("1".into()),
                    reason: "GatewayClassDeleted".into(),
                    message: "deleted".into(),
                },
            },
        );
        store.gateway_classes.insert(
            "cls-del-unres".into(),
            crate::store::GatewayClassState {
                accepted: false,
                generation: 1,
                deleted: true,
                policy_state: crate::store::GatewayClassPolicyState::Unresolved {
                    reason: "InvalidLkgRecord".into(),
                    message: "corrupt".into(),
                    pre_sync: false,
                },
            },
        );

        let gw_ret_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-ret".into(),
        };
        let gw_unres_key = NamespacedName {
            namespace: "apps".into(),
            name: "gw-unres".into(),
        };
        store.gateways.insert(
            gw_ret_key.clone(),
            crate::store::GatewayState {
                name: "gw-ret".into(),
                namespace: "apps".into(),
                gateway_class_name: "cls-del-ret".into(),
                ..Default::default()
            },
        );
        store.gateways.insert(
            gw_unres_key.clone(),
            crate::store::GatewayState {
                name: "gw-unres".into(),
                namespace: "apps".into(),
                gateway_class_name: "cls-del-unres".into(),
                ..Default::default()
            },
        );

        let gw_ret_obj: crate::gateway_types::Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "namespace": "apps", "name": "gw-ret" },
            "spec": { "gatewayClassName": "cls-del-ret", "listeners": [] }
        }))
        .unwrap();
        let gw_unres_obj: crate::gateway_types::Gateway =
            serde_json::from_value(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": { "namespace": "apps", "name": "gw-unres" },
                "spec": { "gatewayClassName": "cls-del-unres", "listeners": [] }
            }))
            .unwrap();
        mark_writer_ready(&mut writers.gateway_class, &[]);
        mark_writer_ready(&mut writers.secret, &[]);
        mark_writer_ready(&mut writers.gateway, &[gw_ret_obj, gw_unres_obj]);

        // Cycle 1: LKG Secret is absent, yet live Gateways remain -> retain policy and keep withholding Unresolved.
        let pruned_while_referenced = readers.prune(&store);
        assert_eq!(pruned_while_referenced, 0);
        assert!(
            store
                .gateway_classes
                .get("cls-del-ret")
                .is_some_and(|gc| gc.deleted && gc.policy_state.effective_policy().is_some())
        );
        assert!(
            store
                .gateway_classes
                .get("cls-del-unres")
                .is_some_and(|gc| gc.deleted && gc.policy_state.is_unresolved())
        );
        let (cfg, withheld) = crate::compiler::compile_config_with_withheld(&store);
        assert!(withheld.contains(&gw_unres_key));
        assert!(store.is_gateway_withheld(&gw_unres_key));
        assert_eq!(
            crate::compiler::scope_config(&cfg, "apps", "gw-ret")
                .gateway_tls_crypto_policies
                .len(),
            1
        );

        // Cycle 2: Once the Gateways leave, prune evicts the Gateways and forgets both deleted classes.
        mark_writer_ready(&mut writers.gateway, &[]);
        let pruned_after_gw_delete = readers.prune(&store);
        assert_eq!(pruned_after_gw_delete, 4);
        assert!(!store.gateways.contains_key(&gw_ret_key));
        assert!(!store.gateways.contains_key(&gw_unres_key));
        assert!(!store.gateway_classes.contains_key("cls-del-ret"));
        assert!(!store.gateway_classes.contains_key("cls-del-unres"));
    }

    #[tokio::test]
    async fn mip0002_prune_queues_and_drains_durable_lkg_cleanup() {
        use k8s_openapi::ByteString;
        use kube::client::Body;
        use std::sync::{
            Arc as StdArc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let lkg_ns = "minkgw-test-prune-lkg";
        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);

        let crate::tls_policy::ValidatedTlsPolicy::Active(policy) =
            crate::tls_policy::validate_tls_policy_yaml(
                "audit:\n  blockedKeyAlgorithms: [P-256]\n",
            )
            .unwrap()
        else {
            panic!("expected Active policy");
        };
        let mk_rec = |class_name: &str| {
            serde_json::to_string(&crate::tls_policy::LkgPolicyRecord {
                version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
                gateway_class: class_name.to_string(),
                cm_namespace: "minkgw".into(),
                cm_name: "cm".into(),
                cm_rv: "5".into(),
                policy: (*policy).clone(),
            })
            .unwrap()
        };

        let server_data: StdArc<Mutex<serde_json::Map<String, serde_json::Value>>> =
            StdArc::new(Mutex::new(serde_json::Map::from_iter([
                (
                    "cls-orphan".to_string(),
                    serde_json::to_value(ByteString(mk_rec("cls-orphan").into_bytes())).unwrap(),
                ),
                (
                    "cls-live".to_string(),
                    serde_json::to_value(ByteString(mk_rec("cls-live").into_bytes())).unwrap(),
                ),
            ])));
        let server_rv = StdArc::new(AtomicUsize::new(10));
        let fail_next_patch = StdArc::new(std::sync::atomic::AtomicBool::new(false));
        let patch_count = StdArc::new(AtomicUsize::new(0));
        let patch_rv_seen: StdArc<Mutex<Option<String>>> = StdArc::new(Mutex::new(None));
        struct GcGetHook {
            entered: tokio::sync::oneshot::Sender<()>,
            release: tokio::sync::oneshot::Receiver<()>,
        }
        let gc_get_hook: StdArc<Mutex<Option<GcGetHook>>> = StdArc::new(Mutex::new(None));

        let data_srv = StdArc::clone(&server_data);
        let rv_srv = StdArc::clone(&server_rv);
        let fail_srv = StdArc::clone(&fail_next_patch);
        let patch_count_srv = StdArc::clone(&patch_count);
        let rv_seen_srv = StdArc::clone(&patch_rv_seen);
        let gc_hook_srv = StdArc::clone(&gc_get_hook);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let data = StdArc::clone(&data_srv);
            let rv = StdArc::clone(&rv_srv);
            let fail = StdArc::clone(&fail_srv);
            let patch_count = StdArc::clone(&patch_count_srv);
            let rv_seen = StdArc::clone(&rv_seen_srv);
            let gc_hook = StdArc::clone(&gc_hook_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let bytes = req.into_body().collect_bytes().await.unwrap();
                if path
                    == format!(
                        "/api/v1/namespaces/{lkg_ns}/secrets/{}",
                        crate::tls_policy::LKG_SECRET_NAME
                    )
                    && method == http::Method::GET
                {
                    let cur_rv = rv.load(Ordering::SeqCst).to_string();
                    let resp = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": crate::tls_policy::LKG_SECRET_NAME,
                            "namespace": lkg_ns,
                            "resourceVersion": cur_rv
                        },
                        "data": serde_json::Value::Object(data.lock().unwrap().clone())
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                            .unwrap(),
                    );
                }
                if path
                    == format!(
                        "/api/v1/namespaces/{lkg_ns}/secrets/{}",
                        crate::tls_policy::LKG_SECRET_NAME
                    )
                    && method == http::Method::PATCH
                {
                    patch_count.fetch_add(1, Ordering::SeqCst);
                    if fail.swap(false, Ordering::SeqCst) {
                        return Ok(http::Response::builder()
                            .status(500)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"InternalError","code":500}"#.to_vec(),
                            ))
                            .unwrap());
                    }
                    let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let expected_rv = patch
                        .pointer("/metadata/resourceVersion")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    *rv_seen.lock().unwrap() = expected_rv.clone();
                    let cur_rv = rv.load(Ordering::SeqCst).to_string();
                    if expected_rv.as_deref() != Some(cur_rv.as_str()) {
                        return Ok(http::Response::builder()
                            .status(409)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}"#.to_vec(),
                            ))
                            .unwrap());
                    }
                    let mut guard = data.lock().unwrap();
                    if let Some(obj) = patch.get("data").and_then(|d| d.as_object()) {
                        for (k, v) in obj {
                            if v.is_null() {
                                guard.remove(k);
                            } else {
                                guard.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    let next_rv = (rv.fetch_add(1, Ordering::SeqCst) + 1).to_string();
                    let resp = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": crate::tls_policy::LKG_SECRET_NAME,
                            "namespace": lkg_ns,
                            "resourceVersion": next_rv
                        },
                        "data": serde_json::Value::Object(guard.clone())
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                        .unwrap());
                }
                if path == "/apis/gateway.networking.k8s.io/v1/gatewayclasses/cls-orphan"
                    && method == http::Method::GET
                {
                    let hook = gc_hook.lock().unwrap().take();
                    if let Some(GcGetHook { entered, release }) = hook {
                        let _ = entered.send(());
                        let _ = release.await;
                    }
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                        ))
                        .unwrap());
                }
                panic!("unexpected HTTP request: {method} {path}");
            }
        });
        let client = kube::Client::new(svc, "default");

        let live_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-live", "generation": 1 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        let lkg_sec: Secret = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": crate::tls_policy::LKG_SECRET_NAME,
                "namespace": lkg_ns,
                "resourceVersion": "10"
            },
            "data": serde_json::Value::Object(server_data.lock().unwrap().clone())
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&lkg_sec, &store).unwrap();
        mark_writer_ready(&mut writers.gateway_class, std::slice::from_ref(&live_gc));
        mark_writer_ready(&mut writers.secret, &[lkg_sec]);
        mark_writer_ready(&mut writers.gateway, &[]);

        // 1. Prune queues the orphaned key from reflector Secret (even if not in store.gateway_classes).
        readers.prune_with_lkg_ns(&store, lkg_ns);
        let queued = store
            .pending_lkg_cleanups
            .get("cls-orphan")
            .unwrap()
            .clone();
        assert_eq!(queued.observed_secret_rv.as_deref(), Some("10"));
        assert!(!store.pending_lkg_cleanups.contains_key("cls-live"));

        // 2. If a Gateway referencing cls-orphan appears in reflector before draining, drain aborts without PATCH.
        let gw_reappeared: Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "namespace": "apps", "name": "gw-late" },
            "spec": { "gatewayClassName": "cls-orphan", "listeners": [] }
        }))
        .unwrap();
        mark_writer_ready(&mut writers.gateway, std::slice::from_ref(&gw_reappeared));
        assert_eq!(readers.drain_pending_lkg_cleanups(&client, &store).await, 0);
        assert_eq!(patch_count.load(Ordering::SeqCst), 0);
        assert!(!store.pending_lkg_cleanups.contains_key("cls-orphan"));
        assert!(server_data.lock().unwrap().contains_key("cls-orphan"));

        // 2b. Mid-drain Gateway reappearance after Secret GET / during GatewayClass GET (mock GET still returns 404)
        //     must recheck reflectors before PATCH, abort with 0 deletions and 0 PATCHes, and keep the key.
        mark_writer_ready(&mut writers.gateway, &[]);
        readers.prune_with_lkg_ns(&store, lkg_ns);
        assert!(store.pending_lkg_cleanups.contains_key("cls-orphan"));
        {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            *gc_get_hook.lock().unwrap() = Some(GcGetHook {
                entered: entered_tx,
                release: release_rx,
            });
            let (deleted, ()) =
                tokio::join!(readers.drain_pending_lkg_cleanups(&client, &store), async {
                    tokio::time::timeout(Duration::from_secs(2), entered_rx)
                        .await
                        .expect("drain must reach GatewayClass GET")
                        .unwrap();
                    mark_writer_ready(&mut writers.gateway, std::slice::from_ref(&gw_reappeared));
                    assert!(
                        readers
                            .gateways
                            .state()
                            .iter()
                            .any(|gw| gw.spec.gateway_class_name == "cls-orphan")
                    );
                    let _ = release_tx.send(());
                });
            assert_eq!(deleted, 0);
        }
        assert_eq!(patch_count.load(Ordering::SeqCst), 0);
        assert!(!store.pending_lkg_cleanups.contains_key("cls-orphan"));
        assert!(server_data.lock().unwrap().contains_key("cls-orphan"));

        // 2c. Mid-drain GatewayClass reappearance in reflector while mock GET returns 404 must abort before PATCH.
        mark_writer_ready(&mut writers.gateway, &[]);
        readers.prune_with_lkg_ns(&store, lkg_ns);
        let recreated_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-orphan", "generation": 2 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            *gc_get_hook.lock().unwrap() = Some(GcGetHook {
                entered: entered_tx,
                release: release_rx,
            });
            let (deleted, ()) =
                tokio::join!(readers.drain_pending_lkg_cleanups(&client, &store), async {
                    tokio::time::timeout(Duration::from_secs(2), entered_rx)
                        .await
                        .expect("drain must reach GatewayClass GET")
                        .unwrap();
                    mark_writer_ready(&mut writers.gateway_class, &[live_gc.clone(), recreated_gc]);
                    let _ = release_tx.send(());
                });
            assert_eq!(deleted, 0);
        }
        assert_eq!(patch_count.load(Ordering::SeqCst), 0);
        assert!(!store.pending_lkg_cleanups.contains_key("cls-orphan"));
        assert!(server_data.lock().unwrap().contains_key("cls-orphan"));

        // 2d. Mid-drain superseded cleanup request aborts without PATCH and preserves the newer request.
        mark_writer_ready(&mut writers.gateway_class, &[live_gc]);
        readers.prune_with_lkg_ns(&store, lkg_ns);
        let newer_req = crate::store::PendingLkgCleanup {
            lkg_namespace: lkg_ns.to_string(),
            expected_bytes: queued.expected_bytes.clone(),
            observed_secret_rv: Some("11".into()),
        };
        {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            *gc_get_hook.lock().unwrap() = Some(GcGetHook {
                entered: entered_tx,
                release: release_rx,
            });
            let (deleted, ()) =
                tokio::join!(readers.drain_pending_lkg_cleanups(&client, &store), async {
                    tokio::time::timeout(Duration::from_secs(2), entered_rx)
                        .await
                        .expect("drain must reach GatewayClass GET")
                        .unwrap();
                    store
                        .pending_lkg_cleanups
                        .insert("cls-orphan".into(), newer_req.clone());
                    let _ = release_tx.send(());
                });
            assert_eq!(deleted, 0);
        }
        assert_eq!(patch_count.load(Ordering::SeqCst), 0);
        assert!(server_data.lock().unwrap().contains_key("cls-orphan"));
        assert_eq!(
            store
                .pending_lkg_cleanups
                .get("cls-orphan")
                .as_deref()
                .cloned(),
            Some(newer_req)
        );

        // 3. Prune normalizes queue, transient 500 retains queue entry, and retry deletes it with CAS RV.
        readers.prune_with_lkg_ns(&store, lkg_ns);
        assert!(store.pending_lkg_cleanups.contains_key("cls-orphan"));

        fail_next_patch.store(true, Ordering::SeqCst);
        assert_eq!(readers.drain_pending_lkg_cleanups(&client, &store).await, 0);
        assert!(store.pending_lkg_cleanups.contains_key("cls-orphan"));

        assert_eq!(readers.drain_pending_lkg_cleanups(&client, &store).await, 1);
        assert_eq!(*patch_rv_seen.lock().unwrap(), Some("10".to_string()));
        assert!(!store.pending_lkg_cleanups.contains_key("cls-orphan"));
        let final_map = server_data.lock().unwrap().clone();
        assert!(!final_map.contains_key("cls-orphan"));
        assert!(final_map.contains_key("cls-live"));

        // 4. Cold restart with final Secret does not recreate cls-orphan.
        let fresh_store = ConfigStore::new();
        let fresh_sec: Secret = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": crate::tls_policy::LKG_SECRET_NAME, "namespace": lkg_ns },
            "data": serde_json::Value::Object(final_map)
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&fresh_sec, &fresh_store).unwrap();
        crate::reconcilers::gateway_class::synthesize_deleted_class_lkg_states(
            &fresh_store,
            &HashSet::new(),
            lkg_ns,
        );
        assert!(!fresh_store.gateway_classes.contains_key("cls-orphan"));
        assert!(fresh_store.gateway_classes.contains_key("cls-live"));
    }

    struct PostPatchBarrierHook {
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    }

    struct LkgPruneFixture {
        lkg_ns: &'static str,
        store: ConfigStore,
        writers: TestWriters,
        readers: PruneReaders,
        client: kube::Client,
        live_gc: GatewayClass,
        server_data: std::sync::Arc<std::sync::Mutex<serde_json::Map<String, serde_json::Value>>>,
        server_rv: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        post_patch_hook: std::sync::Arc<std::sync::Mutex<Option<PostPatchBarrierHook>>>,
    }

    fn mk_lkg_record_json(class_name: &str, cm_rv: &str, yaml: &str) -> String {
        let crate::tls_policy::ValidatedTlsPolicy::Active(policy) =
            crate::tls_policy::validate_tls_policy_yaml(yaml).unwrap()
        else {
            panic!("expected Active policy");
        };
        serde_json::to_string(&crate::tls_policy::LkgPolicyRecord {
            version: crate::tls_policy::LkgPolicyRecord::CURRENT_VERSION,
            gateway_class: class_name.to_string(),
            cm_namespace: "minkgw".into(),
            cm_name: "cm".into(),
            cm_rv: cm_rv.to_string(),
            policy: (*policy).clone(),
        })
        .unwrap()
    }

    fn setup_lkg_prune_fixture() -> LkgPruneFixture {
        let initial_orphan = mk_lkg_record_json(
            "cls-orphan",
            "5",
            "audit:\n  blockedKeyAlgorithms: [P-256]\n",
        );
        setup_lkg_prune_fixture_with_orphan_bytes(initial_orphan.into_bytes())
    }

    fn setup_lkg_prune_fixture_with_orphan_bytes(initial_orphan_bytes: Vec<u8>) -> LkgPruneFixture {
        use k8s_openapi::ByteString;
        use kube::client::Body;
        use std::sync::{
            Arc as StdArc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let lkg_ns = "minkgw-test-prune-lkg";
        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        let readers = writers.prune_readers(&syncs);

        let initial_live =
            mk_lkg_record_json("cls-live", "5", "audit:\n  blockedKeyAlgorithms: [P-256]\n");
        let server_data = StdArc::new(Mutex::new(serde_json::Map::from_iter([
            (
                "cls-orphan".to_string(),
                serde_json::to_value(ByteString(initial_orphan_bytes)).unwrap(),
            ),
            (
                "cls-live".to_string(),
                serde_json::to_value(ByteString(initial_live.into_bytes())).unwrap(),
            ),
        ])));
        let server_rv = StdArc::new(AtomicUsize::new(10));
        let post_patch_hook: StdArc<Mutex<Option<PostPatchBarrierHook>>> =
            StdArc::new(Mutex::new(None));

        let data_srv = StdArc::clone(&server_data);
        let rv_srv = StdArc::clone(&server_rv);
        let hook_srv = StdArc::clone(&post_patch_hook);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let data = StdArc::clone(&data_srv);
            let rv = StdArc::clone(&rv_srv);
            let patch_hook = StdArc::clone(&hook_srv);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let secret_path = format!(
                    "/api/v1/namespaces/{lkg_ns}/secrets/{}",
                    crate::tls_policy::LKG_SECRET_NAME
                );
                if path == secret_path && method == http::Method::GET {
                    let cur_rv = rv.load(Ordering::SeqCst).to_string();
                    let resp = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {
                            "name": crate::tls_policy::LKG_SECRET_NAME,
                            "namespace": lkg_ns,
                            "resourceVersion": cur_rv
                        },
                        "data": serde_json::Value::Object(data.lock().unwrap().clone())
                    });
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                            .unwrap(),
                    );
                }
                if path == secret_path && method == http::Method::PATCH {
                    let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let expected_rv = patch
                        .pointer("/metadata/resourceVersion")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let cur_rv = rv.load(Ordering::SeqCst).to_string();
                    if expected_rv.as_deref() != Some(cur_rv.as_str()) {
                        return Ok(http::Response::builder()
                            .status(409)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}"#.to_vec(),
                            ))
                            .unwrap());
                    }
                    let resp_bytes = {
                        let mut guard = data.lock().unwrap();
                        if let Some(obj) = patch.get("data").and_then(|d| d.as_object()) {
                            for (k, v) in obj {
                                if v.is_null() {
                                    guard.remove(k);
                                } else {
                                    guard.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        let next_rv = (rv.fetch_add(1, Ordering::SeqCst) + 1).to_string();
                        let resp = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {
                                "name": crate::tls_policy::LKG_SECRET_NAME,
                                "namespace": lkg_ns,
                                "resourceVersion": next_rv
                            },
                            "data": serde_json::Value::Object(guard.clone())
                        });
                        serde_json::to_vec(&resp).unwrap()
                    };
                    let hook = patch_hook.lock().unwrap().take();
                    if let Some(PostPatchBarrierHook { entered, release }) = hook {
                        let _ = entered.send(());
                        let _ = release.await;
                    }
                    return Ok(http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(resp_bytes))
                        .unwrap());
                }
                if path == "/apis/gateway.networking.k8s.io/v1/gatewayclasses/cls-orphan"
                    && method == http::Method::GET
                {
                    return Ok(http::Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_vec(),
                        ))
                        .unwrap());
                }
                panic!("unexpected HTTP request: {method} {path}");
            }
        });
        let client = kube::Client::new(svc, "default");

        let live_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-live", "generation": 1 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        let lkg_sec: Secret = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": crate::tls_policy::LKG_SECRET_NAME,
                "namespace": lkg_ns,
                "resourceVersion": "10"
            },
            "data": serde_json::Value::Object(server_data.lock().unwrap().clone())
        }))
        .unwrap();
        crate::reconcilers::secret::reconcile_inner(&lkg_sec, &store).unwrap();
        mark_writer_ready(&mut writers.gateway_class, std::slice::from_ref(&live_gc));
        mark_writer_ready(&mut writers.secret, &[lkg_sec]);
        mark_writer_ready(&mut writers.gateway, &[]);
        readers.prune_with_lkg_ns(&store, lkg_ns);
        assert!(store.pending_lkg_cleanups.contains_key("cls-orphan"));

        LkgPruneFixture {
            lkg_ns,
            store,
            writers,
            readers,
            client,
            live_gc,
            server_data,
            server_rv,
            post_patch_hook,
        }
    }

    #[tokio::test]
    async fn mip0002_prune_post_patch_reappearance_preserves_replacement_cache() {
        use k8s_openapi::ByteString;
        use std::sync::atomic::Ordering;

        let mut fx = setup_lkg_prune_fixture();
        // Use identical serialized bytes (cm_rv: "5") so only the post-PATCH `is_eligible()`
        // guard prevents erasing the replacement cache entry written before the PATCH response returns.
        let replacement_record = mk_lkg_record_json(
            "cls-orphan",
            "5",
            "audit:\n  blockedKeyAlgorithms: [P-256]\n",
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fx.post_patch_hook.lock().unwrap() = Some(PostPatchBarrierHook {
            entered: entered_tx,
            release: release_rx,
        });

        let recreated_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-orphan", "generation": 2 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();

        let (deleted, ()) = tokio::join!(
            fx.readers.drain_pending_lkg_cleanups(&fx.client, &fx.store),
            async {
                tokio::time::timeout(Duration::from_secs(2), entered_rx)
                    .await
                    .expect("drain must complete server PATCH before barrier")
                    .unwrap();
                assert_eq!(fx.server_rv.load(Ordering::SeqCst), 11);
                assert!(!fx.server_data.lock().unwrap().contains_key("cls-orphan"));

                // Class reappears, reconciler cancels queued cleanup, replacement policy is written at RV 12
                // and delivered to store via secret::reconcile_inner before the old RV 10->11 response returns.
                mark_writer_ready(
                    &mut fx.writers.gateway_class,
                    &[fx.live_gc.clone(), recreated_gc.clone()],
                );
                fx.store.pending_lkg_cleanups.remove("cls-orphan");

                fx.server_data.lock().unwrap().insert(
                    "cls-orphan".to_string(),
                    serde_json::to_value(ByteString(replacement_record.clone().into_bytes()))
                        .unwrap(),
                );
                fx.server_rv.store(12, Ordering::SeqCst);
                let replacement_sec: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "12"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&replacement_sec, &fx.store).unwrap();

                let _ = release_tx.send(());
            }
        );

        assert_eq!(deleted, 1);
        assert_eq!(fx.server_rv.load(Ordering::SeqCst), 12);
        assert!(fx.server_data.lock().unwrap().contains_key("cls-orphan"));

        let lkg_key = NamespacedName {
            namespace: fx.lkg_ns.to_string(),
            name: crate::tls_policy::LKG_SECRET_NAME.to_string(),
        };
        assert_eq!(
            fx.store
                .secrets
                .get(&lkg_key)
                .and_then(|s| s.data.get("cls-orphan").cloned()),
            Some(replacement_record)
        );

        let default_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-orphan", "generation": 3 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        let eval = crate::reconcilers::gateway_class::evaluate_gateway_class_with_support(
            &default_gc,
            &fx.store,
            fx.lkg_ns,
            false,
        )
        .unwrap();
        assert_eq!(
            eval.lkg_action,
            crate::reconcilers::gateway_class::LkgAction::DeleteIfPresent
        );
    }

    #[tokio::test]
    async fn mip0002_prune_post_patch_newer_watch_delivery_preserved_while_queued() {
        use k8s_openapi::ByteString;
        use std::sync::atomic::Ordering;

        let mut fx = setup_lkg_prune_fixture();
        let newer_record = mk_lkg_record_json(
            "cls-orphan",
            "12",
            "audit:\n  blockedKeyAlgorithms: [P-384]\n",
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fx.post_patch_hook.lock().unwrap() = Some(PostPatchBarrierHook {
            entered: entered_tx,
            release: release_rx,
        });

        // Phase 1: newer UTF-8 replacement delivered while `req` is still queued and eligible.
        let mut replacement_sec_rv12: Option<Secret> = None;
        let (deleted, ()) = tokio::join!(
            fx.readers.drain_pending_lkg_cleanups(&fx.client, &fx.store),
            async {
                tokio::time::timeout(Duration::from_secs(2), entered_rx)
                    .await
                    .expect("drain must complete server PATCH before barrier")
                    .unwrap();
                assert!(fx.readers.is_lkg_cleanup_eligible(&fx.store, "cls-orphan"));
                assert!(fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));

                fx.server_data.lock().unwrap().insert(
                    "cls-orphan".to_string(),
                    serde_json::to_value(ByteString(newer_record.clone().into_bytes())).unwrap(),
                );
                fx.server_rv.store(12, Ordering::SeqCst);
                let replacement_sec: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "12"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&replacement_sec, &fx.store).unwrap();
                replacement_sec_rv12 = Some(replacement_sec);

                let _ = release_tx.send(());
            }
        );

        assert_eq!(deleted, 1);
        assert!(!fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));
        let lkg_key = NamespacedName {
            namespace: fx.lkg_ns.to_string(),
            name: crate::tls_policy::LKG_SECRET_NAME.to_string(),
        };
        assert_eq!(
            fx.store
                .secrets
                .get(&lkg_key)
                .and_then(|s| s.data.get("cls-orphan").cloned()),
            Some(newer_record)
        );

        let default_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-orphan", "generation": 3 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        let eval = crate::reconcilers::gateway_class::evaluate_gateway_class_with_support(
            &default_gc,
            &fx.store,
            fx.lkg_ns,
            false,
        )
        .unwrap();
        assert_eq!(
            eval.lkg_action,
            crate::reconcilers::gateway_class::LkgAction::DeleteIfPresent
        );

        // Phase 2: cleaning a valid-UTF-8 entry preserves a newer non-UTF-8 watch delivery in
        // `store.secret_invalid_utf8_keys` while `req` is still queued.
        mark_writer_ready(&mut fx.writers.secret, &[replacement_sec_rv12.unwrap()]);
        fx.readers.prune_with_lkg_ns(&fx.store, fx.lkg_ns);
        assert!(fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));

        let (entered2_tx, entered2_rx) = tokio::sync::oneshot::channel();
        let (release2_tx, release2_rx) = tokio::sync::oneshot::channel();
        *fx.post_patch_hook.lock().unwrap() = Some(PostPatchBarrierHook {
            entered: entered2_tx,
            release: release2_rx,
        });

        let (deleted2, ()) = tokio::join!(
            fx.readers.drain_pending_lkg_cleanups(&fx.client, &fx.store),
            async {
                tokio::time::timeout(Duration::from_secs(2), entered2_rx)
                    .await
                    .expect("drain must complete second server PATCH before barrier")
                    .unwrap();
                assert!(fx.readers.is_lkg_cleanup_eligible(&fx.store, "cls-orphan"));
                assert!(fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));

                fx.server_data.lock().unwrap().insert(
                    "cls-orphan".to_string(),
                    serde_json::to_value(ByteString(vec![0xff, 0xfe])).unwrap(),
                );
                fx.server_rv.store(14, Ordering::SeqCst);
                let corrupt_sec: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "14"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&corrupt_sec, &fx.store).unwrap();

                let _ = release2_tx.send(());
            }
        );

        assert_eq!(deleted2, 1);
        assert!(!fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));
        assert!(
            fx.store
                .secret_invalid_utf8_keys
                .get(&lkg_key)
                .is_some_and(|keys| keys.contains("cls-orphan"))
        );
        let eval2 = crate::reconcilers::gateway_class::evaluate_gateway_class_with_support(
            &default_gc,
            &fx.store,
            fx.lkg_ns,
            false,
        )
        .unwrap();
        assert_eq!(
            eval2.lkg_action,
            crate::reconcilers::gateway_class::LkgAction::DeleteIfPresent
        );
    }

    #[tokio::test]
    async fn mip0002_prune_post_patch_identical_bytes_watch_delivery_preserved_while_queued() {
        use k8s_openapi::ByteString;
        use std::sync::atomic::Ordering;

        let mut fx = setup_lkg_prune_fixture();
        let initial_record = mk_lkg_record_json(
            "cls-orphan",
            "5",
            "audit:\n  blockedKeyAlgorithms: [P-256]\n",
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fx.post_patch_hook.lock().unwrap() = Some(PostPatchBarrierHook {
            entered: entered_tx,
            release: release_rx,
        });

        let (deleted, ()) = tokio::join!(
            fx.readers.drain_pending_lkg_cleanups(&fx.client, &fx.store),
            async {
                tokio::time::timeout(Duration::from_secs(2), entered_rx)
                    .await
                    .expect("drain must complete server PATCH before barrier")
                    .unwrap();
                assert!(fx.readers.is_lkg_cleanup_eligible(&fx.store, "cls-orphan"));
                assert!(fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));

                // Deliver RV 11 (deletion), then RV 12 restoring exact bytes from RV 10 before HTTP 200 returns.
                let sec_rv11: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "11"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&sec_rv11, &fx.store).unwrap();
                mark_writer_ready(&mut fx.writers.secret, &[sec_rv11]);

                fx.server_data.lock().unwrap().insert(
                    "cls-orphan".to_string(),
                    serde_json::to_value(ByteString(initial_record.clone().into_bytes())).unwrap(),
                );
                fx.server_rv.store(12, Ordering::SeqCst);
                let sec_rv12: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "12"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&sec_rv12, &fx.store).unwrap();
                mark_writer_ready(&mut fx.writers.secret, &[sec_rv12]);

                let _ = release_tx.send(());
            }
        );

        assert_eq!(deleted, 1);
        assert!(!fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));
        let lkg_key = NamespacedName {
            namespace: fx.lkg_ns.to_string(),
            name: crate::tls_policy::LKG_SECRET_NAME.to_string(),
        };
        assert_eq!(
            fx.store
                .secrets
                .get(&lkg_key)
                .and_then(|s| s.data.get("cls-orphan").cloned()),
            Some(initial_record)
        );

        let default_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-orphan", "generation": 3 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        let eval = crate::reconcilers::gateway_class::evaluate_gateway_class_with_support(
            &default_gc,
            &fx.store,
            fx.lkg_ns,
            false,
        )
        .unwrap();
        assert_eq!(
            eval.lkg_action,
            crate::reconcilers::gateway_class::LkgAction::DeleteIfPresent
        );
    }

    #[tokio::test]
    async fn mip0002_prune_post_patch_corrupt_binary_watch_delivery_preserved_while_queued() {
        use k8s_openapi::ByteString;
        use std::sync::atomic::Ordering;

        let mut fx = setup_lkg_prune_fixture_with_orphan_bytes(vec![0xfe]);
        let lkg_key = NamespacedName {
            namespace: fx.lkg_ns.to_string(),
            name: crate::tls_policy::LKG_SECRET_NAME.to_string(),
        };
        assert!(
            fx.store
                .secret_invalid_utf8_keys
                .get(&lkg_key)
                .is_some_and(|keys| keys.contains("cls-orphan"))
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fx.post_patch_hook.lock().unwrap() = Some(PostPatchBarrierHook {
            entered: entered_tx,
            release: release_rx,
        });

        let (deleted, ()) = tokio::join!(
            fx.readers.drain_pending_lkg_cleanups(&fx.client, &fx.store),
            async {
                tokio::time::timeout(Duration::from_secs(2), entered_rx)
                    .await
                    .expect("drain must complete server PATCH before barrier")
                    .unwrap();
                assert!(fx.readers.is_lkg_cleanup_eligible(&fx.store, "cls-orphan"));
                assert!(fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));

                // Deliver RV 11 (deletion), then RV 12 with new corrupt binary [0xff, 0xfe] before HTTP 200 returns.
                let sec_rv11: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "11"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&sec_rv11, &fx.store).unwrap();
                mark_writer_ready(&mut fx.writers.secret, &[sec_rv11]);

                fx.server_data.lock().unwrap().insert(
                    "cls-orphan".to_string(),
                    serde_json::to_value(ByteString(vec![0xff, 0xfe])).unwrap(),
                );
                fx.server_rv.store(12, Ordering::SeqCst);
                let sec_rv12: Secret = serde_json::from_value(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": crate::tls_policy::LKG_SECRET_NAME,
                        "namespace": fx.lkg_ns,
                        "resourceVersion": "12"
                    },
                    "data": serde_json::Value::Object(fx.server_data.lock().unwrap().clone())
                }))
                .unwrap();
                crate::reconcilers::secret::reconcile_inner(&sec_rv12, &fx.store).unwrap();
                mark_writer_ready(&mut fx.writers.secret, &[sec_rv12]);

                let _ = release_tx.send(());
            }
        );

        assert_eq!(deleted, 1);
        assert!(!fx.store.pending_lkg_cleanups.contains_key("cls-orphan"));
        assert!(
            fx.store
                .secret_invalid_utf8_keys
                .get(&lkg_key)
                .is_some_and(|keys| keys.contains("cls-orphan"))
        );

        let default_gc: GatewayClass = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "cls-orphan", "generation": 3 },
            "spec": { "controllerName": crate::reconcilers::CONTROLLER_NAME }
        }))
        .unwrap();
        let eval = crate::reconcilers::gateway_class::evaluate_gateway_class_with_support(
            &default_gc,
            &fx.store,
            fx.lkg_ns,
            false,
        )
        .unwrap();
        assert_eq!(
            eval.lkg_action,
            crate::reconcilers::gateway_class::LkgAction::DeleteIfPresent
        );
    }

    #[test]
    fn prune_forgets_stale_services_including_portless_after_empty_relist() {
        use crate::store::{ServiceEndpointState, ServiceKey};
        use k8s_openapi::api::core::v1::{ServicePort, ServiceSpec};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

        let store = ConfigStore::new();
        let (mut writers, syncs) = TestWriters::new();
        writers.mark_all_ready();
        // Keep api-eps live so only the Service reflector is empty (relist with no Delete).
        let surviving_slice: EndpointSlice = serde_json::from_value(serde_json::json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "api-eps",
                "namespace": "apps",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "addressType": "IPv4"
        }))
        .unwrap();
        mark_writer_ready(&mut writers.endpoint_slice, &[surviving_slice]);
        // Simulate a completed empty Service relist with no Delete events.
        mark_writer_ready(&mut writers.service, &[]);

        // 1. Port-bearing Service with published endpoints.
        let svc_ported = Service {
            metadata: ObjectMeta {
                name: Some("api".into()),
                namespace: Some("apps".into()),
                uid: Some("uid-api".into()),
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
        crate::reconcilers::service::reconcile_service_inner(&svc_ported, &store).unwrap();
        store.update_endpointslice(
            "apps",
            "api-eps",
            "api",
            Some("uid-api".into()),
            vec![],
            std::collections::BTreeMap::from([(
                8080,
                vec![minkgw_types::BackendEndpoint {
                    address: "10.0.0.10".into(),
                    port: 8080,
                }],
            )]),
        );

        // 2. Portless Service with no EndpointSlices (only Live(uid) in service_endpoint_state).
        let svc_portless = Service {
            metadata: ObjectMeta {
                name: Some("headless".into()),
                namespace: Some("apps".into()),
                uid: Some("uid-portless".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                cluster_ip: Some("None".into()),
                ports: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        crate::reconcilers::service::reconcile_service_inner(&svc_portless, &store).unwrap();

        let api_key = ("apps".to_string(), "api".to_string());
        let portless_key = ("apps".to_string(), "headless".to_string());
        let ep_key = ServiceKey {
            namespace: "apps".into(),
            name: "api".into(),
            port: 8080,
        };
        assert!(store.endpoints.contains_key(&ep_key));
        assert_eq!(
            store.service_endpoint_state.get(&portless_key).as_deref(),
            Some(&ServiceEndpointState::Live(Some("uid-portless".into())))
        );

        let readers = writers.prune_readers(&syncs);
        let pruned = readers.prune(&store);
        assert!(
            pruned >= 2,
            "expected both stale Services to be pruned, got {pruned}"
        );

        assert!(!store.service_port_map.contains_key(&ep_key));
        assert!(!store.endpoints.contains_key(&ep_key));
        assert_eq!(
            store.service_endpoint_state.get(&api_key).as_deref(),
            Some(&ServiceEndpointState::Deleted),
            "api still has a slice tracked, so its state transitions to Deleted"
        );
        assert!(
            !store.service_endpoint_state.contains_key(&portless_key),
            "portless Service without slices must be removed completely on prune"
        );

        // 3. Fresh store populated ONLY from a surviving manual EndpointSlice
        //    (no Live entry and no port mappings): prune must still find it via
        //    service_published_ports, withdraw its endpoint, wake the route, and
        //    allow a later Service recreate to restore the manual slice.
        {
            use crate::gateway_types::{
                L4BackendRef, L4RouteRule, ParentReference, TCPRoute, TCPRouteSpec,
            };
            use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
            use crate::reconcilers::l4_route::reconcile_l4_route_inner;
            use crate::store::{
                AllowedRoutesState, Event, GatewayState, ListenerState, NamespacedName,
            };
            use crate::triggers::routes_for;
            use k8s_openapi::api::discovery::v1::{
                Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
            };
            use std::collections::BTreeMap;

            let store = ConfigStore::new();
            let (mut writers, syncs) = TestWriters::new();
            writers.mark_all_ready();
            mark_writer_ready(&mut writers.service, &[]);

            let manual_slice: EndpointSlice = EndpointSlice {
                metadata: ObjectMeta {
                    name: Some("manual-eps".into()),
                    namespace: Some("apps".into()),
                    labels: Some(BTreeMap::from([(
                        "kubernetes.io/service-name".into(),
                        "manual".into(),
                    )])),
                    ..Default::default()
                },
                address_type: "IPv4".into(),
                ports: Some(vec![EndpointPort {
                    port: Some(8080),
                    ..Default::default()
                }]),
                endpoints: Some(vec![Endpoint {
                    addresses: vec!["10.0.0.77".into()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
            };
            mark_writer_ready(
                &mut writers.endpoint_slice,
                std::slice::from_ref(&manual_slice),
            );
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
                    name: Some("r-manual".into()),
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
                            name: "manual".into(),
                            port: Some(8080),
                            ..Default::default()
                        }],
                    }],
                },
                status: None,
            });
            let route_key = NamespacedName {
                namespace: "apps".into(),
                name: "r-manual".into(),
            };
            let manual_key = ("apps".to_string(), "manual".to_string());
            let manual_ep_key = ServiceKey {
                namespace: "apps".into(),
                name: "manual".into(),
                port: 8080,
            };

            let gw_obj: crate::gateway_types::Gateway = serde_json::from_value(serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": { "namespace": "apps", "name": "gw" },
                "spec": {
                    "gatewayClassName": "minkgw",
                    "listeners": [{ "name": "tcp", "protocol": "TCP", "port": 9000 }]
                }
            }))
            .unwrap();
            mark_writer_ready(&mut writers.gateway, std::slice::from_ref(&gw_obj));
            mark_writer_ready(&mut writers.tcp_route, std::slice::from_ref(route.as_ref()));

            reconcile_endpointslice_inner(&manual_slice, &store).unwrap();
            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            assert!(store.tcp_routes.get(&route_key).unwrap().parent_refs[0].resolved_refs);
            assert!(store.service_published_ports.contains_key(&manual_key));
            assert!(!store.service_endpoint_state.contains_key(&manual_key));

            let (_, mut events) = store.subscribe_sequenced_events();
            let readers = writers.prune_readers(&syncs);
            assert_eq!(readers.prune(&store), 1);
            assert!(!store.endpoints.contains_key(&manual_ep_key));
            assert!(!store.service_published_ports.contains_key(&manual_key));
            assert_eq!(
                store.service_endpoint_state.get(&manual_key).as_deref(),
                Some(&ServiceEndpointState::Deleted)
            );
            let mut emitted = Vec::new();
            while let Ok((_, ev)) = events.try_recv() {
                emitted.push(ev);
            }
            assert!(emitted.contains(&Event::Service(NamespacedName {
                namespace: "apps".into(),
                name: "manual".into(),
            })));
            let woken = emitted
                .iter()
                .flat_map(|ev| routes_for(ev, std::slice::from_ref(&route)))
                .collect::<Vec<_>>();
            assert!(woken.contains(
                &kube::runtime::reflector::ObjectRef::<TCPRoute>::new("r-manual").within("apps")
            ));

            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            assert!(!store.tcp_routes.get(&route_key).unwrap().parent_refs[0].resolved_refs);

            // Recreating the selectorless Service restores the surviving manual slice.
            let manual_svc = Service {
                metadata: ObjectMeta {
                    name: Some("manual".into()),
                    namespace: Some("apps".into()),
                    uid: Some("uid-manual".into()),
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
            crate::reconcilers::service::reconcile_service_inner(&manual_svc, &store).unwrap();
            assert!(store.endpoints.contains_key(&manual_ep_key));
            assert!(store.service_published_ports.contains_key(&manual_key));
            reconcile_l4_route_inner(route.as_ref(), &store).unwrap();
            assert!(store.tcp_routes.get(&route_key).unwrap().parent_refs[0].resolved_refs);
        }
    }

    #[test]
    fn prune_revalidates_service_absence_when_apply_races_after_snapshot() {
        use crate::store::{ServiceEndpointState, ServiceKey};
        use k8s_openapi::api::core::v1::{ServicePort, ServiceSpec};
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        use kube::runtime::watcher::Event;
        use std::collections::BTreeMap;

        let store = Arc::new(ConfigStore::new());
        let (mut writers, syncs) = TestWriters::new();
        writers.mark_all_ready();
        // Initial Service snapshot omits apps/api.
        mark_writer_ready(&mut writers.service, &[]);

        let api_svc = Service {
            metadata: ObjectMeta {
                name: Some("api".into()),
                namespace: Some("apps".into()),
                uid: Some("uid-new".into()),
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
        let api_slice = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("api-eps".into()),
                namespace: Some("apps".into()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".into(),
                    "api".into(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".into(),
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
            endpoints: Some(vec![Endpoint {
                addresses: vec!["10.0.0.20".into()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        };
        mark_writer_ready(
            &mut writers.endpoint_slice,
            std::slice::from_ref(&api_slice),
        );

        // Seed stale prior state so apps/api is included in stale_svcs snapshot.
        let old_svc = Service {
            metadata: ObjectMeta {
                uid: Some("uid-old".into()),
                ..api_svc.metadata.clone()
            },
            ..api_svc.clone()
        };
        crate::reconcilers::service::reconcile_service_inner(&old_svc, &store).unwrap();

        let readers = writers.prune_readers(&syncs);
        let mut svc_writer = writers.service;
        let store_for_hook = Arc::clone(&store);
        let api_svc_for_hook = api_svc.clone();
        let api_slice_for_hook = api_slice.clone();
        let hook_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_ran_flag = Arc::clone(&hook_ran);
        BEFORE_SERVICE_PRUNE_EVICT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                hook_ran_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                // Deliver Apply(apps/api) and reconcile Service + EndpointSlice between
                // prune's snapshot and its per-Service forget_if_absent check.
                svc_writer.apply_watcher_event(&Event::Apply(api_svc_for_hook.clone()));
                crate::reconcilers::service::reconcile_service_inner(
                    &api_svc_for_hook,
                    &store_for_hook,
                )
                .unwrap();
                crate::reconcilers::endpointslice::reconcile_endpointslice_inner(
                    &api_slice_for_hook,
                    &store_for_hook,
                )
                .unwrap();
            }));
        });

        let pruned = readers.prune(&store);
        BEFORE_SERVICE_PRUNE_EVICT.with(|slot| {
            let _ = slot.borrow_mut().take();
        });
        assert!(hook_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(pruned, 0);
        let api_key = ("apps".to_string(), "api".to_string());
        let ep_key = ServiceKey {
            namespace: "apps".into(),
            name: "api".into(),
            port: 8080,
        };
        assert_eq!(
            store.service_endpoint_state.get(&api_key).as_deref(),
            Some(&ServiceEndpointState::Live(Some("uid-new".into())))
        );
        assert!(store.service_port_map.contains_key(&ep_key));
        assert!(store.endpoints.contains_key(&ep_key));
    }

    #[test]
    fn prune_revalidates_endpointslice_absence_when_apply_races_after_snapshot() {
        use crate::store::ServiceKey;
        use k8s_openapi::api::core::v1::{ObjectReference, ServicePort, ServiceSpec};
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        use kube::runtime::watcher::Event;
        use std::collections::BTreeMap;

        let store = Arc::new(ConfigStore::new());
        let (mut writers, syncs) = TestWriters::new();
        writers.mark_all_ready();

        let api_svc = Service {
            metadata: ObjectMeta {
                name: Some("api".into()),
                namespace: Some("apps".into()),
                uid: Some("uid-api".into()),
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
        mark_writer_ready(&mut writers.service, std::slice::from_ref(&api_svc));
        crate::reconcilers::service::reconcile_service_inner(&api_svc, &store).unwrap();
        // Initial EndpointSlice snapshot omits apps/api-eps.
        mark_writer_ready(&mut writers.endpoint_slice, &[]);

        let api_slice = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("api-eps".into()),
                namespace: Some("apps".into()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".into(),
                    "api".into(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".into(),
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
            endpoints: Some(vec![Endpoint {
                addresses: vec!["10.0.0.42".into()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                target_ref: Some(ObjectReference {
                    kind: Some("Pod".into()),
                    name: Some("pod-1".into()),
                    namespace: Some("apps".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        };

        let readers = writers.prune_readers(&syncs);
        let mut eps_writer = writers.endpoint_slice;
        let store_for_hook = Arc::clone(&store);
        let api_slice_for_hook = api_slice.clone();
        let hook_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_ran_flag = Arc::clone(&hook_ran);
        BEFORE_ENDPOINTSLICE_PRUNE_EVICT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                hook_ran_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                // Deliver Apply(apps/api-eps) and reconcile it between prune's
                // live_eps snapshot and its per-slice evict_endpointslice_if_absent check.
                eps_writer.apply_watcher_event(&Event::Apply(api_slice_for_hook.clone()));
                crate::reconcilers::endpointslice::reconcile_endpointslice_inner(
                    &api_slice_for_hook,
                    &store_for_hook,
                )
                .unwrap();
            }));
        });

        let pruned = readers.prune(&store);
        BEFORE_ENDPOINTSLICE_PRUNE_EVICT.with(|slot| {
            let _ = slot.borrow_mut().take();
        });
        assert!(hook_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(pruned, 0);
        let slice_key = ("apps".to_string(), "api-eps".to_string());
        let svc_key = ("apps".to_string(), "api".to_string());
        let ep_key = ServiceKey {
            namespace: "apps".into(),
            name: "api".into(),
            port: 8080,
        };
        assert!(store.endpointslice_service.contains_key(&slice_key));
        assert_eq!(
            store
                .service_ready_pods
                .get(&svc_key)
                .and_then(|m| m.get("api-eps").cloned()),
            Some(vec!["pod-1".to_string()])
        );
        assert!(store.endpoints.contains_key(&ep_key));
    }
}
