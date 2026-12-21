//! Service reconciler that populates service_port_map with port mappings.
//!
//! Watches Service resources and extracts (service_port → target_port) mappings.
//! The compiler uses these mappings to translate service ports (referenced in
//! HTTPRoute backendRefs) to endpoint ports (stored by EndpointSlice reconciler).
//!
//! Without this, backends with port != targetPort (e.g., Service port 8080 →
//! container port 3000) produce empty BackendGroups and 503 responses.

use super::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, Event, NamespacedName, ServiceKey};
use k8s_openapi::api::core::v1::Service;
use kube::runtime::controller::Action;
use std::sync::Arc;

/// Core reconciliation logic for Service resources.
/// Separated from the async function for unit testability.
pub fn reconcile_service_inner(svc: &Service, store: &ConfigStore) -> Result<(), ReconcileError> {
    let namespace = svc
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let name = svc
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;

    // Handle deletion: remove all port mappings for this service
    if svc.metadata.deletion_timestamp.is_some() {
        forget(store, namespace, name);
        return Ok(());
    }

    let spec = match &svc.spec {
        Some(s) => s,
        None => return Ok(()),
    };

    let (changed, endpoints_restored, wake_dataplane) = {
        let _svc_guard = store.lock_service(namespace, name);
        let before = snapshot(store, namespace, name);

        // Collect current service port keys so we can remove stale mappings
        let mut current_keys = Vec::new();

        for port in spec.ports.as_deref().unwrap_or(&[]) {
            let service_port = match port.port {
                p if p > 0 => p as u16,
                _ => continue,
            };

            // Resolve target port: can be a number or a named port.
            // For our purposes, we only handle numeric target ports.
            // If targetPort is unset, it defaults to the service port.
            let target_port = match &port.target_port {
                Some(k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(p)) => {
                    *p as u16
                }
                Some(k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::String(_)) => {
                    // Named target port — we can't resolve this without pod spec.
                    // Skip; the EndpointSlice already uses the resolved numeric port.
                    // Fall back to assuming service_port == target_port.
                    service_port
                }
                None => service_port,
            };

            let key = ServiceKey {
                namespace: namespace.to_string(),
                name: name.to_string(),
                port: service_port,
            };
            store.service_port_map.insert(key.clone(), target_port);

            // Store appProtocol if present (used for H2C, WebSocket backend detection)
            if let Some(ref app_protocol) = port.app_protocol {
                store
                    .service_app_protocols
                    .insert(key.clone(), app_protocol.clone());
            } else {
                store.service_app_protocols.remove(&key);
            }

            // Store port name if present (used for BackendTLSPolicy sectionName resolution)
            if let Some(ref port_name) = port.name
                && !port_name.is_empty()
            {
                store
                    .service_port_names
                    .insert(key.clone(), port_name.clone());
            } else {
                store.service_port_names.remove(&key);
            }

            current_keys.push(key);
        }

        // Remove stale mappings for ports that no longer exist on this service
        store.service_port_map.retain(|key, _| {
            if key.namespace == namespace && key.name == name {
                current_keys.contains(key)
            } else {
                true
            }
        });
        store.service_app_protocols.retain(|key, _| {
            if key.namespace == namespace && key.name == name {
                current_keys.contains(key)
            } else {
                true
            }
        });
        store.service_port_names.retain(|key, _| {
            if key.namespace == namespace && key.name == name {
                current_keys.contains(key)
            } else {
                true
            }
        });

        let (endpoints_restored, wake_dataplane) =
            store.republish_service_endpoints_inner(namespace, name, svc.metadata.uid.as_deref());
        let changed = snapshot(store, namespace, name) != before;
        (changed, endpoints_restored, wake_dataplane)
    };
    if wake_dataplane {
        store.notify_dataplane_gateways(&(namespace.to_string(), name.to_string()));
    }
    if changed || endpoints_restored {
        store.notify_change();
        store.publish(Event::Service(NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        }));
    }
    Ok(())
}

/// Everything the store holds for one Service, for change detection.
fn snapshot(
    store: &ConfigStore,
    namespace: &str,
    name: &str,
) -> Vec<(u16, u16, Option<String>, Option<String>)> {
    let mut v: Vec<_> = store
        .service_port_map
        .iter()
        .filter(|e| e.key().namespace == namespace && e.key().name == name)
        .map(|e| {
            (
                e.key().port,
                *e.value(),
                store.service_app_protocols.get(e.key()).map(|p| p.clone()),
                store.service_port_names.get(e.key()).map(|p| p.clone()),
            )
        })
        .collect();
    v.sort();
    v
}

/// Drop a Service's port mappings and published endpoints if `is_absent` holds
/// under the per-Service lock (preventing a prune TOCTOU race against a
/// concurrent `reconcile_service_inner`).
pub(crate) fn forget_if_absent<F: FnOnce() -> bool>(
    store: &ConfigStore,
    namespace: &str,
    name: &str,
    is_absent: F,
) -> bool {
    let (removed, endpoints_removed, state_changed, has_conflicts) = {
        let _svc_guard = store.lock_service(namespace, name);
        if !is_absent() {
            return false;
        }
        let mine = |key: &ServiceKey| key.namespace == namespace && key.name == name;
        let mut removed = false;
        store.service_port_map.retain(|k, _| {
            if mine(k) {
                removed = true;
                false
            } else {
                true
            }
        });
        store.service_app_protocols.retain(|k, _| {
            if mine(k) {
                removed = true;
                false
            } else {
                true
            }
        });
        store.service_port_names.retain(|k, _| {
            if mine(k) {
                removed = true;
                false
            } else {
                true
            }
        });
        let (endpoints_removed, state_changed) =
            store.forget_service_endpoint_state(namespace, name);
        store
            .service_replacements
            .retain(|_, st| !st.should_clear_on_service_delete(namespace, name));
        let has_conflicts = !store.static_address_conflicts.is_empty();
        (removed, endpoints_removed, state_changed, has_conflicts)
    };
    if removed || endpoints_removed {
        store.notify_change();
    }
    if endpoints_removed {
        store.notify_dataplane_gateways(&(namespace.to_string(), name.to_string()));
    }
    if removed || endpoints_removed || has_conflicts {
        store.publish(Event::Service(NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        }));
    }
    removed || endpoints_removed || state_changed
}

/// Drop a Service's port mappings and published endpoints (deleted); routes
/// naming it re-run. Live EndpointSlice contributions remain tracked in
/// `service_slice_endpoints` so a recreated selectorless Service whose manual
/// EndpointSlice survived deletion rebuilds its backends immediately.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    forget_if_absent(store, namespace, name, || true)
}

/// Main reconcile function for Service resources.
pub async fn reconcile_service(
    svc: Arc<Service>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_service_inner(&svc, &ctx.store)?;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ConfigStore;
    use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
    use std::sync::Arc;

    fn make_store() -> Arc<ConfigStore> {
        Arc::new(ConfigStore::new())
    }

    fn make_service(name: &str, namespace: &str, ports: Vec<ServicePort>) -> Service {
        Service {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(ports),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_basic_port_mapping() {
        let store = make_store();
        let svc = make_service(
            "backend",
            "default",
            vec![ServicePort {
                port: 8080,
                target_port: Some(IntOrString::Int(3000)),
                ..Default::default()
            }],
        );

        reconcile_service_inner(&svc, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 8080,
        };
        assert_eq!(*store.service_port_map.get(&key).unwrap(), 3000);
    }

    #[test]
    fn test_same_port_mapping() {
        let store = make_store();
        let svc = make_service(
            "backend",
            "default",
            vec![ServicePort {
                port: 8080,
                target_port: Some(IntOrString::Int(8080)),
                ..Default::default()
            }],
        );

        reconcile_service_inner(&svc, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 8080,
        };
        assert_eq!(*store.service_port_map.get(&key).unwrap(), 8080);
    }

    #[test]
    fn test_no_target_port_defaults_to_service_port() {
        let store = make_store();
        let svc = make_service(
            "backend",
            "default",
            vec![ServicePort {
                port: 9090,
                target_port: None,
                ..Default::default()
            }],
        );

        reconcile_service_inner(&svc, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 9090,
        };
        assert_eq!(*store.service_port_map.get(&key).unwrap(), 9090);
    }

    #[test]
    fn test_multiple_ports() {
        let store = make_store();
        let svc = make_service(
            "multi",
            "default",
            vec![
                ServicePort {
                    port: 8080,
                    target_port: Some(IntOrString::Int(3000)),
                    ..Default::default()
                },
                ServicePort {
                    port: 8443,
                    target_port: Some(IntOrString::Int(3443)),
                    ..Default::default()
                },
            ],
        );

        reconcile_service_inner(&svc, &store).unwrap();

        let key1 = ServiceKey {
            namespace: "default".to_string(),
            name: "multi".to_string(),
            port: 8080,
        };
        let key2 = ServiceKey {
            namespace: "default".to_string(),
            name: "multi".to_string(),
            port: 8443,
        };
        assert_eq!(*store.service_port_map.get(&key1).unwrap(), 3000);
        assert_eq!(*store.service_port_map.get(&key2).unwrap(), 3443);
    }

    #[test]
    fn test_stale_ports_removed_on_update() {
        let store = make_store();
        // First: service with 2 ports
        let svc1 = make_service(
            "backend",
            "default",
            vec![
                ServicePort {
                    port: 8080,
                    target_port: Some(IntOrString::Int(3000)),
                    ..Default::default()
                },
                ServicePort {
                    port: 9090,
                    target_port: Some(IntOrString::Int(4000)),
                    ..Default::default()
                },
            ],
        );
        reconcile_service_inner(&svc1, &store).unwrap();
        assert_eq!(store.service_port_map.len(), 2);

        // Update: remove port 9090
        let svc2 = make_service(
            "backend",
            "default",
            vec![ServicePort {
                port: 8080,
                target_port: Some(IntOrString::Int(3000)),
                ..Default::default()
            }],
        );
        reconcile_service_inner(&svc2, &store).unwrap();

        assert_eq!(store.service_port_map.len(), 1);
        let removed = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 9090,
        };
        assert!(store.service_port_map.get(&removed).is_none());
    }

    #[test]
    fn test_app_protocol_stored() {
        let store = make_store();
        let svc = Service {
            metadata: ObjectMeta {
                name: Some("backend".to_string()),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(vec![
                    ServicePort {
                        port: 8081,
                        target_port: Some(IntOrString::Int(3001)),
                        app_protocol: Some("kubernetes.io/h2c".to_string()),
                        ..Default::default()
                    },
                    ServicePort {
                        port: 8082,
                        target_port: Some(IntOrString::Int(3000)),
                        app_protocol: Some("kubernetes.io/ws".to_string()),
                        ..Default::default()
                    },
                    ServicePort {
                        port: 8080,
                        target_port: Some(IntOrString::Int(3000)),
                        app_protocol: None,
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };

        reconcile_service_inner(&svc, &store).unwrap();

        let h2c_key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 8081,
        };
        assert_eq!(
            store.service_app_protocols.get(&h2c_key).map(|v| v.clone()),
            Some("kubernetes.io/h2c".to_string()),
            "should store h2c appProtocol"
        );

        let ws_key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 8082,
        };
        assert_eq!(
            store.service_app_protocols.get(&ws_key).map(|v| v.clone()),
            Some("kubernetes.io/ws".to_string()),
            "should store ws appProtocol"
        );

        let http_key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 8080,
        };
        assert!(
            store.service_app_protocols.get(&http_key).is_none(),
            "should not store appProtocol for ports without one"
        );
    }

    #[test]
    fn test_port_name_stored() {
        let store = make_store();
        let svc = Service {
            metadata: ObjectMeta {
                name: Some("backend".to_string()),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(vec![
                    ServicePort {
                        name: Some("https".to_string()),
                        port: 443,
                        target_port: Some(IntOrString::Int(8443)),
                        ..Default::default()
                    },
                    ServicePort {
                        name: Some("http".to_string()),
                        port: 80,
                        target_port: Some(IntOrString::Int(8080)),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };

        reconcile_service_inner(&svc, &store).unwrap();

        let https_key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 443,
        };
        assert_eq!(
            store.service_port_names.get(&https_key).map(|v| v.clone()),
            Some("https".to_string()),
            "should store port name 'https' for port 443"
        );

        let http_key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 80,
        };
        assert_eq!(
            store.service_port_names.get(&http_key).map(|v| v.clone()),
            Some("http".to_string()),
            "should store port name 'http' for port 80"
        );
    }

    #[test]
    fn test_named_target_port_falls_back_to_service_port() {
        let store = make_store();
        let svc = make_service(
            "backend",
            "default",
            vec![ServicePort {
                port: 8080,
                target_port: Some(IntOrString::String("http".to_string())),
                ..Default::default()
            }],
        );

        reconcile_service_inner(&svc, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend".to_string(),
            port: 8080,
        };
        // Named target port can't be resolved, defaults to service port
        assert_eq!(*store.service_port_map.get(&key).unwrap(), 8080);
    }

    /// #64: deleting a Service must clear its `store.endpoints` entries and
    /// publish `Event::Service` even when only endpoints were cached.
    #[test]
    fn forget_clears_endpoints_and_publishes_service_event() {
        use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
        use crate::store::{Event, NamespacedName};
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };

        let store = make_store();
        let (_, mut events) = store.subscribe_sequenced_events();

        let eps = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("backend-eps".into()),
                namespace: Some("default".into()),
                labels: Some(std::collections::BTreeMap::from([(
                    "kubernetes.io/service-name".into(),
                    "backend".into(),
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
        reconcile_endpointslice_inner(&eps, &store).unwrap();
        let key = ServiceKey {
            namespace: "default".into(),
            name: "backend".into(),
            port: 8080,
        };
        assert!(store.endpoints.contains_key(&key));

        store
            .dirty
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(forget(&store, "default", "backend"));
        assert!(!store.endpoints.contains_key(&key));
        // Live EndpointSlice state stays tracked until the slice itself is
        // deleted/pruned so a recreated selectorless Service can rebuild its
        // endpoints immediately without an intervening slice event.
        assert!(
            store
                .endpointslice_service
                .contains_key(&("default".into(), "backend-eps".into()))
        );
        assert!(store.dirty.load(std::sync::atomic::Ordering::SeqCst));
        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        assert!(
            emitted.contains(&Event::Service(NamespacedName {
                namespace: "default".into(),
                name: "backend".into(),
            })),
            "forget must publish Event::Service when endpoints were removed: {emitted:?}"
        );
        // Deleting/pruning the slice afterward removes its live tracking cleanly.
        assert!(store.evict_endpointslice("default", "backend-eps"));
        assert!(store.endpointslice_service.is_empty());
        assert!(store.service_slice_endpoints.is_empty());
    }

    /// Recreating a selectorless Service whose manual EndpointSlice (linked by
    /// label, no ownerReference) survived Service deletion must rebuild
    /// `store.endpoints` immediately without an intervening EndpointSlice event.
    #[test]
    fn delete_and_recreate_selectorless_service_rebuilds_endpoints_without_slice_event() {
        use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
        use crate::store::{Event, NamespacedName};
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use std::sync::atomic::Ordering;

        let store = make_store();
        let (_, mut events) = store.subscribe_sequenced_events();

        let svc = make_service(
            "manual",
            "default",
            vec![ServicePort {
                port: 80,
                target_port: Some(IntOrString::Int(8080)),
                ..Default::default()
            }],
        );
        let manual_slice = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("manual-eps".into()),
                namespace: Some("default".into()),
                labels: Some(std::collections::BTreeMap::from([(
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
                addresses: vec!["10.0.0.9".into()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        };

        reconcile_service_inner(&svc, &store).unwrap();
        reconcile_endpointslice_inner(&manual_slice, &store).unwrap();
        let ep_key = ServiceKey {
            namespace: "default".into(),
            name: "manual".into(),
            port: 8080,
        };
        assert_eq!(store.endpoints.get(&ep_key).unwrap().len(), 1);

        // Delete the Service: published endpoints and port mappings clear,
        // while the surviving manual EndpointSlice stays tracked.
        assert!(forget(&store, "default", "manual"));
        assert!(!store.endpoints.contains_key(&ep_key));
        assert!(store.service_port_map.is_empty());

        while events.try_recv().is_ok() {}
        store.dirty.store(false, Ordering::SeqCst);

        // Recreate the Service with NO intervening EndpointSlice event.
        reconcile_service_inner(&svc, &store).unwrap();
        let restored = store
            .endpoints
            .get(&ep_key)
            .expect("recreating selectorless Service must rebuild endpoints from surviving slice")
            .clone();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].address, "10.0.0.9");
        assert_eq!(restored[0].port, 8080);
        assert!(store.dirty.load(Ordering::SeqCst));
        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        assert!(emitted.contains(&Event::Service(NamespacedName {
            namespace: "default".into(),
            name: "manual".into(),
        })));

        // Portless headless selectorless Service delete -> recreate also
        // restores published endpoints and emits notify_change + Event::Service.
        let headless = Service {
            metadata: ObjectMeta {
                name: Some("manual".into()),
                namespace: Some("default".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                cluster_ip: Some("None".into()),
                ports: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(forget(&store, "default", "manual"));
        assert!(!store.endpoints.contains_key(&ep_key));
        while events.try_recv().is_ok() {}
        store.dirty.store(false, Ordering::SeqCst);

        reconcile_service_inner(&headless, &store).unwrap();
        assert_eq!(
            store
                .endpoints
                .get(&ep_key)
                .expect("portless headless Service recreate must rebuild endpoints")
                .len(),
            1
        );
        assert!(store.dirty.load(Ordering::SeqCst));
        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        assert!(emitted.contains(&Event::Service(NamespacedName {
            namespace: "default".into(),
            name: "manual".into(),
        })));
    }

    #[test]
    fn recreating_service_with_new_uid_ignores_old_owned_slice_but_keeps_manual_slices() {
        use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
        use k8s_openapi::api::discovery::v1::{
            Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
        };
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
        use std::collections::BTreeMap;

        let mk_svc = |uid: &str| Service {
            metadata: ObjectMeta {
                name: Some("svc".into()),
                namespace: Some("default".into()),
                uid: Some(uid.into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(vec![ServicePort {
                    port: 8080,
                    target_port: Some(IntOrString::Int(8080)),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mk_slice = |name: &str, owner_uid: Option<&str>, addr: &str| EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("default".into()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".into(),
                    "svc".into(),
                )])),
                owner_references: owner_uid.map(|uid| {
                    vec![OwnerReference {
                        api_version: "v1".into(),
                        kind: "Service".into(),
                        name: "svc".into(),
                        uid: uid.into(),
                        ..Default::default()
                    }]
                }),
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
        let ep_key = ServiceKey {
            namespace: "default".into(),
            name: "svc".into(),
            port: 8080,
        };

        // 1. Owned-only case: Service B (uid-b) must NOT inherit Service A's (uid-a) slice.
        {
            use crate::reconcilers::provisioner::service_has_ready_endpoints;

            let store = make_store();
            let svc_a = mk_svc("uid-a");
            let svc_b = mk_svc("uid-b");
            reconcile_service_inner(&svc_a, &store).unwrap();
            reconcile_endpointslice_inner(&mk_slice("slice-a", Some("uid-a"), "10.0.0.1"), &store)
                .unwrap();
            assert!(service_has_ready_endpoints(&store, &svc_a));
            assert!(
                !service_has_ready_endpoints(&store, &svc_b),
                "replacement Service B must be withheld even before the Service watch forgets A"
            );

            assert!(forget(&store, "default", "svc"));
            assert!(!service_has_ready_endpoints(&store, &svc_a));

            reconcile_service_inner(&svc_b, &store).unwrap();
            assert!(
                !store.endpoints.contains_key(&ep_key),
                "recreated Service B must not inherit A's owned EndpointSlice"
            );
            assert!(!service_has_ready_endpoints(&store, &svc_b));
        }

        // 2. Mixed owned + manual ownerless slice: manual slice survives recreate;
        //    later slice B appears and subsequent updates/deletes of slice A cannot affect B.
        {
            let store = make_store();
            reconcile_service_inner(&mk_svc("uid-a"), &store).unwrap();
            reconcile_endpointslice_inner(&mk_slice("slice-a", Some("uid-a"), "10.0.0.1"), &store)
                .unwrap();
            reconcile_endpointslice_inner(&mk_slice("slice-manual", None, "10.0.0.9"), &store)
                .unwrap();

            assert!(forget(&store, "default", "svc"));
            reconcile_service_inner(&mk_svc("uid-b"), &store).unwrap();

            let addrs = || -> Vec<String> {
                store
                    .endpoints
                    .get(&ep_key)
                    .map(|eps| eps.iter().map(|e| e.address.clone()).collect())
                    .unwrap_or_default()
            };
            assert_eq!(addrs(), vec!["10.0.0.9"]);

            reconcile_endpointslice_inner(&mk_slice("slice-b", Some("uid-b"), "10.0.0.2"), &store)
                .unwrap();
            assert_eq!(addrs(), vec!["10.0.0.2", "10.0.0.9"]);

            reconcile_endpointslice_inner(&mk_slice("slice-a", Some("uid-a"), "10.0.0.99"), &store)
                .unwrap();
            assert_eq!(addrs(), vec!["10.0.0.2", "10.0.0.9"]);

            store
                .dirty
                .store(false, std::sync::atomic::Ordering::SeqCst);
            assert!(store.evict_endpointslice("default", "slice-a"));
            assert!(
                !store.dirty.load(std::sync::atomic::Ordering::SeqCst),
                "evicting mismatched UID slice must not change published endpoints"
            );
            assert_eq!(addrs(), vec!["10.0.0.2", "10.0.0.9"]);

            // Non-core CRD with kind: Service must be ignored when extracting
            // owner_service_uid so its slice stays ownerless and published.
            let mut knative_slice = mk_slice("slice-knative", None, "10.0.0.7");
            knative_slice.metadata.owner_references = Some(vec![OwnerReference {
                api_version: "serving.knative.dev/v1".into(),
                kind: "Service".into(),
                name: "svc".into(),
                uid: "knative-uid".into(),
                ..Default::default()
            }]);
            reconcile_endpointslice_inner(&knative_slice, &store).unwrap();
            assert_eq!(
                store
                    .service_slice_endpoints
                    .get(&("default".into(), "svc".into()))
                    .unwrap()
                    .get("slice-knative")
                    .unwrap()
                    .owner_service_uid,
                None
            );
            assert_eq!(addrs(), vec!["10.0.0.2", "10.0.0.7", "10.0.0.9"]);
        }
    }

    #[test]
    fn reconcile_service_clears_port_name_when_port_becomes_unnamed() {
        let store = ConfigStore::new();
        let make_svc = |port_name: Option<&str>| Service {
            metadata: ObjectMeta {
                name: Some("api".into()),
                namespace: Some("apps".into()),
                uid: Some("uid-api".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(vec![ServicePort {
                    name: port_name.map(str::to_string),
                    port: 443,
                    target_port: Some(IntOrString::Int(8443)),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let key = ServiceKey {
            namespace: "apps".into(),
            name: "api".into(),
            port: 443,
        };

        reconcile_service_inner(&make_svc(Some("https")), &store).unwrap();
        assert_eq!(
            store.service_port_names.get(&key).as_deref(),
            Some(&"https".to_string())
        );

        let (_, mut events) = store.subscribe_sequenced_events();
        reconcile_service_inner(&make_svc(None), &store).unwrap();
        assert!(
            !store.service_port_names.contains_key(&key),
            "port becoming unnamed must clear stale service_port_names entry"
        );
        let mut emitted = Vec::new();
        while let Ok((_, ev)) = events.try_recv() {
            emitted.push(ev);
        }
        assert!(
            emitted.contains(&Event::Service(NamespacedName {
                namespace: "apps".into(),
                name: "api".into(),
            })),
            "named-to-unnamed port change must emit Event::Service: {emitted:?}"
        );
    }
}
