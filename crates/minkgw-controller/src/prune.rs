use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::runtime::reflector::Store;
use kube::{Resource, ResourceExt};
use tokio_util::sync::CancellationToken;

use crate::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant,
    TCPRoute, TLSRoute, UDPRoute,
};
use crate::promotion::{InstalledOptionalApis, discover_installed_with_retry};
use crate::registry::{ReflectorClosedError, ReflectorReady};
use crate::store::{ConfigStore, Event, NamespacedName, auth_backend_names};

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

/// Remove entries from `map` whose (namespace, name) is no longer in the live set.
fn prune_map<V>(
    map: &DashMap<NamespacedName, V>,
    live: &HashSet<(String, String)>,
    label: &str,
) -> usize {
    prune_map_with(map, live, label, |key| map.remove(key).is_some())
}

impl PruneReaders {
    pub async fn wait_until_ready(
        &self,
        installed: &InstalledOptionalApis,
    ) -> Result<(), ReflectorClosedError> {
        for ready in [
            &self.http_route_ready,
            &self.gateway_ready,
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
        let mut pruned = 0;
        pruned += prune_map(
            &store.http_routes,
            &live_names(&self.http_routes),
            "HTTPRoute",
        );
        let live_gw = live_names(&self.gateways);
        pruned += prune_map_with(&store.gateways, &live_gw, "Gateway", |key| {
            store.evict_gateway(key)
        });
        if self.listener_set_ready.is_ready() {
            let live_ls = live_names(&self.listener_sets);
            let stale_ls_auth: Vec<_> = store
                .listener_sets
                .iter()
                .filter(|e| {
                    !live_ls.contains(&(e.key().namespace.clone(), e.key().name.clone()))
                        && e.value().accepted
                })
                .flat_map(|e| auth_backend_names(&e.value().listeners))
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
        if self.endpoint_slice_ready.is_ready() {
            let live_eps = live_names(&self.endpoint_slices);
            let stale_slices: Vec<(String, String)> = store
                .endpointslice_service
                .iter()
                .filter(|entry| !live_eps.contains(entry.key()))
                .map(|entry| entry.key().clone())
                .collect();
            for (ns, slice_name) in stale_slices {
                if store.evict_endpointslice_pods(&ns, &slice_name) {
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
        let lkg_ns = crate::tls_policy::controller_namespace();
        let live_gc: HashSet<String> = self
            .gateway_classes
            .state()
            .iter()
            .map(|gc| gc.name_any())
            .collect();
        let stale: Vec<String> = store
            .gateway_classes
            .iter()
            .filter(|entry| !live_gc.contains(entry.key()))
            .map(|entry| entry.key().clone())
            .collect();
        let mut pruned_gc = 0;
        for key in &stale {
            let referenced_by_gateway = self
                .gateways
                .state()
                .iter()
                .any(|gw| gw.spec.gateway_class_name == *key)
                || store.has_gateways_for_class(key);
            if matches!(
                crate::reconcilers::gateway_class::reconcile_deleted_class(
                    store,
                    key,
                    &lkg_ns,
                    Some(referenced_by_gateway),
                ),
                crate::reconcilers::gateway_class::DeletedClassOutcome::Forgotten
            ) {
                pruned_gc += 1;
                log::info!("pruned stale GatewayClass {key} from store");
            }
        }
        pruned + pruned_gc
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
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use crate::store::{GRPCRouteState, SecretState};
    use crate::test_support::{TestWriters, mark_writer_ready};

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
            endpoint_slices: writers.endpoint_slice.as_reader(),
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
            endpoint_slice_ready: syncs.endpoint_slice.reflector_ready(),
            secret_ready: syncs.secret.reflector_ready(),
            config_map_ready: syncs.config_map.reflector_ready(),
            gateway_class_ready: syncs.gateway_class.reflector_ready(),
        };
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
            endpoint_slices: writers.endpoint_slice.as_reader(),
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
            endpoint_slice_ready: syncs.endpoint_slice.reflector_ready(),
            secret_ready: syncs.secret.reflector_ready(),
            config_map_ready: syncs.config_map.reflector_ready(),
            gateway_class_ready: syncs.gateway_class.reflector_ready(),
        };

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
            endpoint_slices: writers.endpoint_slice.as_reader(),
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
            endpoint_slice_ready: syncs.endpoint_slice.reflector_ready(),
            secret_ready: syncs.secret.reflector_ready(),
            config_map_ready: syncs.config_map.reflector_ready(),
            gateway_class_ready: syncs.gateway_class.reflector_ready(),
        };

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
}
