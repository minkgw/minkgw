//! EndpointSlice watcher that populates store.endpoints with backend addresses.
//!
//! Watches EndpointSlice resources (k8s-openapi native type) and extracts ready
//! endpoint addresses keyed by ServiceKey{namespace, name, port}. Without this,
//! all BackendGroups would have zero endpoints and traffic cannot be proxied.
//!
//! Uses the `kubernetes.io/service-name` label to identify the owning Service.

use super::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, SliceEndpoints};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::runtime::controller::Action;
use minkgw_types::BackendEndpoint;
use std::sync::Arc;

/// Label key used by Kubernetes to link EndpointSlice to its owning Service.
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Core reconciliation logic for EndpointSlice resources.
/// Separated from the async function for unit testability without a kube Client.
pub fn reconcile_endpointslice_inner(
    eps: &EndpointSlice,
    store: &ConfigStore,
) -> Result<(), ReconcileError> {
    let namespace = eps
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;

    let slice_name = eps.metadata.name.as_deref().unwrap_or("");
    if eps.metadata.deletion_timestamp.is_some() {
        if !slice_name.is_empty() {
            store.evict_endpointslice(namespace, slice_name);
        }
        return Ok(());
    }

    // Extract owning service name from label; evict any previous pod/endpoint membership if removed.
    let service_name = match eps
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SERVICE_NAME_LABEL))
    {
        Some(name) => name.clone(),
        None => {
            if !slice_name.is_empty() {
                store.evict_endpointslice(namespace, slice_name);
            }
            return Ok(()); // Not service-backed, skip
        }
    };

    let mut ready_pods: Vec<String> = Vec::new();
    let mut ready_addresses: Vec<String> = Vec::new();
    for endpoint in eps.endpoints.iter().flatten() {
        // Check readiness: ready if conditions.ready is true or conditions is absent
        let is_ready = endpoint
            .conditions
            .as_ref()
            .and_then(|c| c.ready)
            .unwrap_or(true);
        if !is_ready {
            continue;
        }
        if !slice_name.is_empty()
            && let Some(target) = endpoint.target_ref.as_ref()
            && target.kind.as_deref() == Some("Pod")
            && let Some(pod_name) = target.name.as_deref()
        {
            ready_pods.push(pod_name.to_string());
        }
        ready_addresses.extend(endpoint.addresses.iter().cloned());
    }
    ready_pods.sort();
    ready_pods.dedup();
    ready_addresses.sort();
    ready_addresses.dedup();

    // Process each port in the EndpointSlice
    let ports = eps.ports.as_deref().unwrap_or(&[]);
    let mut port_endpoints = std::collections::BTreeMap::new();
    let mut port_names = std::collections::BTreeMap::new();
    for ep_port in ports {
        let port_number = match ep_port.port {
            Some(p) => p as u16,
            None => continue, // No port number, skip
        };

        let endpoints: Vec<BackendEndpoint> = ready_addresses
            .iter()
            .map(|address| BackendEndpoint {
                address: address.clone(),
                port: port_number as u32,
            })
            .collect();
        port_endpoints.insert(port_number, endpoints);
        port_names.insert(ep_port.name.clone().unwrap_or_default(), port_number);
    }

    if !slice_name.is_empty() {
        let owner_service_uid = eps.metadata.owner_references.as_deref().and_then(|refs| {
            refs.iter()
                .find(|r| {
                    r.api_version == "v1"
                        && r.kind == "Service"
                        && r.name == service_name
                        && !r.uid.is_empty()
                })
                .map(|r| r.uid.clone())
        });
        store.update_endpointslice(
            namespace,
            slice_name,
            &service_name,
            ready_pods,
            SliceEndpoints {
                owner_service_uid,
                ports: port_endpoints,
                port_names,
            },
        );
    } else if store.set_anonymous_service_endpoints(namespace, &service_name, port_endpoints) {
        store.notify_change();
    }
    Ok(())
}

/// Main reconcile function for EndpointSlice resources.
pub async fn reconcile_endpointslice(
    eps: Arc<EndpointSlice>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_endpointslice_inner(&eps, &ctx.store)?;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ConfigStore, ServiceKey};
    use k8s_openapi::api::discovery::v1::{
        Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    /// A store that knows the Services of the slices in these tests.
    fn make_store() -> Arc<ConfigStore> {
        let store = ConfigStore::new();
        for (namespace, name) in [
            ("default", "svc"),
            ("default", "backend-svc"),
            ("default", "mixed-svc"),
            ("default", "multi-port-svc"),
            ("default", "no-cond-svc"),
            ("testing", "svc-a"),
            ("testing", "svc-b"),
            ("testing", "svc-c"),
        ] {
            store.republish_service_endpoints(namespace, name, None);
        }
        Arc::new(store)
    }

    fn make_endpoint_slice(
        name: &str,
        namespace: &str,
        service_name: &str,
        ports: Vec<EndpointPort>,
        endpoints: Vec<Endpoint>,
    ) -> EndpointSlice {
        let mut labels = BTreeMap::new();
        labels.insert(SERVICE_NAME_LABEL.to_string(), service_name.to_string());

        EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                labels: Some(labels),
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            ports: Some(ports),
            endpoints: Some(endpoints),
        }
    }

    fn make_ready_endpoint(addresses: Vec<&str>) -> Endpoint {
        Endpoint {
            addresses: addresses.into_iter().map(String::from).collect(),
            conditions: Some(EndpointConditions {
                ready: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn make_not_ready_endpoint(addresses: Vec<&str>) -> Endpoint {
        Endpoint {
            addresses: addresses.into_iter().map(String::from).collect(),
            conditions: Some(EndpointConditions {
                ready: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn an_unchanged_slice_does_not_wake_the_compiler() {
        let store = make_store();
        store.take_dirty();
        let slice = make_endpoint_slice(
            "svc-abc",
            "default",
            "svc",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.2"]),
                make_ready_endpoint(vec!["10.0.0.1"]),
            ],
        );
        reconcile_endpointslice_inner(&slice, &store).unwrap();
        assert!(store.take_dirty(), "first sight of the endpoints compiles");
        // The informer re-delivers the slice (resync, unrelated field change):
        // same ready set, no compile.
        reconcile_endpointslice_inner(&slice, &store).unwrap();
        assert!(!store.take_dirty());
        // Same addresses in another order are the same set.
        let reordered = make_endpoint_slice(
            "svc-abc",
            "default",
            "svc",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.1"]),
                make_ready_endpoint(vec!["10.0.0.2"]),
            ],
        );
        reconcile_endpointslice_inner(&reordered, &store).unwrap();
        assert!(!store.take_dirty());
        // One pod goes not-ready: that is a change.
        let one_down = make_endpoint_slice(
            "svc-abc",
            "default",
            "svc",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.1"]),
                make_not_ready_endpoint(vec!["10.0.0.2"]),
            ],
        );
        reconcile_endpointslice_inner(&one_down, &store).unwrap();
        assert!(store.take_dirty());
    }

    fn make_no_conditions_endpoint(addresses: Vec<&str>) -> Endpoint {
        Endpoint {
            addresses: addresses.into_iter().map(String::from).collect(),
            conditions: None,
            ..Default::default()
        }
    }

    #[test]
    fn test_ready_endpoints_populate_store() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.1"]),
                make_ready_endpoint(vec!["10.0.0.2"]),
            ],
        );

        let result = reconcile_endpointslice_inner(&eps, &store);
        assert!(result.is_ok());

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend-svc".to_string(),
            port: 8080,
        };
        let entry = store
            .endpoints
            .get(&key)
            .expect("endpoints should be stored");
        assert_eq!(entry.len(), 2);
        assert_eq!(entry[0].address, "10.0.0.1");
        assert_eq!(entry[0].port, 8080);
        assert_eq!(entry[1].address, "10.0.0.2");
        assert_eq!(entry[1].port, 8080);
    }

    #[test]
    fn test_service_key_correct_for_port() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend-svc".to_string(),
            port: 8080,
        };
        assert!(store.endpoints.get(&key).is_some());
    }

    #[test]
    fn test_multiple_ports_create_separate_entries() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "multi-port-svc-abc",
            "default",
            "multi-port-svc",
            vec![
                EndpointPort {
                    port: Some(8080),
                    name: Some("http".to_string()),
                    ..Default::default()
                },
                EndpointPort {
                    port: Some(9090),
                    name: Some("grpc".to_string()),
                    ..Default::default()
                },
            ],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key_http = ServiceKey {
            namespace: "default".to_string(),
            name: "multi-port-svc".to_string(),
            port: 8080,
        };
        let key_grpc = ServiceKey {
            namespace: "default".to_string(),
            name: "multi-port-svc".to_string(),
            port: 9090,
        };
        assert!(store.endpoints.get(&key_http).is_some());
        assert!(store.endpoints.get(&key_grpc).is_some());

        let http_eps = store.endpoints.get(&key_http).unwrap();
        assert_eq!(http_eps[0].port, 8080);

        let grpc_eps = store.endpoints.get(&key_grpc).unwrap();
        assert_eq!(grpc_eps[0].port, 9090);
    }

    #[test]
    fn test_no_ready_endpoints_removes_entry() {
        let store = make_store();

        // First, populate with a ready endpoint
        let eps_ready = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );
        reconcile_endpointslice_inner(&eps_ready, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "backend-svc".to_string(),
            port: 8080,
        };
        assert!(store.endpoints.get(&key).is_some());

        // Now reconcile with only not-ready endpoints
        let eps_not_ready = make_endpoint_slice(
            "backend-svc-abc",
            "default",
            "backend-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_not_ready_endpoint(vec!["10.0.0.1"])],
        );
        reconcile_endpointslice_inner(&eps_not_ready, &store).unwrap();

        assert!(
            store.endpoints.get(&key).is_none(),
            "entry should be removed when no ready endpoints"
        );
    }

    #[test]
    fn test_only_ready_endpoints_included() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "mixed-svc-abc",
            "default",
            "mixed-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![
                make_ready_endpoint(vec!["10.0.0.1"]),
                make_not_ready_endpoint(vec!["10.0.0.2"]),
                make_ready_endpoint(vec!["10.0.0.3"]),
            ],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "mixed-svc".to_string(),
            port: 8080,
        };
        let entry = store.endpoints.get(&key).unwrap();
        assert_eq!(entry.len(), 2);
        let addrs: Vec<&str> = entry.iter().map(|e| e.address.as_str()).collect();
        assert!(addrs.contains(&"10.0.0.1"));
        assert!(addrs.contains(&"10.0.0.3"));
        assert!(!addrs.contains(&"10.0.0.2"));
    }

    #[test]
    fn test_conditions_absent_means_ready() {
        let store = make_store();
        let eps = make_endpoint_slice(
            "no-cond-svc-abc",
            "default",
            "no-cond-svc",
            vec![EndpointPort {
                port: Some(8080),
                name: Some("http".to_string()),
                ..Default::default()
            }],
            vec![make_no_conditions_endpoint(vec!["10.0.0.5"])],
        );

        reconcile_endpointslice_inner(&eps, &store).unwrap();

        let key = ServiceKey {
            namespace: "default".to_string(),
            name: "no-cond-svc".to_string(),
            port: 8080,
        };
        let entry = store
            .endpoints
            .get(&key)
            .expect("absent conditions = ready");
        assert_eq!(entry.len(), 1);
        assert_eq!(entry[0].address, "10.0.0.5");
    }

    #[test]
    fn test_no_service_label_skips() {
        let store = make_store();
        let eps = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("orphan-slice".to_string()),
                namespace: Some("default".to_string()),
                labels: None, // no labels at all
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
            endpoints: Some(vec![make_ready_endpoint(vec!["10.0.0.1"])]),
        };

        let result = reconcile_endpointslice_inner(&eps, &store);
        assert!(result.is_ok());
        assert!(store.endpoints.is_empty(), "no service label = skip");
    }

    #[test]
    fn mip0002_endpointslice_relabel_and_direct_deletion_evict_pods() {
        use k8s_openapi::api::core::v1::ObjectReference;

        let store = make_store();
        let gw_a = crate::store::NamespacedName {
            namespace: "testing".into(),
            name: "gw-a".into(),
        };
        let gw_b = crate::store::NamespacedName {
            namespace: "testing".into(),
            name: "gw-b".into(),
        };
        store
            .gateway_dataplane_service
            .insert(gw_a.clone(), ("testing".into(), "svc-a".into()));
        store
            .gateway_dataplane_service
            .insert(gw_b.clone(), ("testing".into(), "svc-b".into()));
        store
            .compiled_gateway_policy_digests
            .insert(gw_a, ("def".into(), "aud".into()));
        store
            .compiled_gateway_policy_digests
            .insert(gw_b, ("def".into(), "aud".into()));

        let mk_slice = |name: &str, svc: Option<&str>, pod: &str| EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("testing".into()),
                labels: svc.map(|s| BTreeMap::from([(SERVICE_NAME_LABEL.to_string(), s.into())])),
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
                target_ref: Some(ObjectReference {
                    kind: Some("Pod".into()),
                    name: Some(pod.into()),
                    namespace: Some("testing".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        };

        // 1. Reconcile s1 with pod p1 for svc-a.
        reconcile_endpointslice_inner(&mk_slice("s1", Some("svc-a"), "p1"), &store).unwrap();
        assert_eq!(
            store
                .service_ready_pods
                .get(&("testing".into(), "svc-a".into()))
                .unwrap()
                .get("s1"),
            Some(&vec!["p1".to_string()])
        );
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("testing", "gw-a"),
            1
        );

        // 2. Relabel the same slice s1 to svc-b -> p1 evicted from svc-a, moved to svc-b.
        reconcile_endpointslice_inner(&mk_slice("s1", Some("svc-b"), "p1"), &store).unwrap();
        assert!(
            !store
                .service_ready_pods
                .contains_key(&("testing".into(), "svc-a".into())),
            "svc-a must not retain stale pod p1 after s1 relabels to svc-b"
        );
        assert_eq!(
            store
                .service_ready_pods
                .get(&("testing".into(), "svc-b".into()))
                .unwrap()
                .get("s1"),
            Some(&vec!["p1".to_string()])
        );
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("testing", "gw-a"),
            0
        );
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("testing", "gw-b"),
            1
        );

        // 3. Removing SERVICE_NAME_LABEL from s1 evicts s1 from svc-b.
        reconcile_endpointslice_inner(&mk_slice("s1", None, "p1"), &store).unwrap();
        assert!(
            !store
                .service_ready_pods
                .contains_key(&("testing".into(), "svc-b".into()))
        );
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("testing", "gw-b"),
            0
        );

        // 4. Two sibling slices s1 (p1) and s2 (p2) on svc-a, then direct Gone eviction of s1 -> p2 stays.
        reconcile_endpointslice_inner(&mk_slice("s1", Some("svc-a"), "p1"), &store).unwrap();
        reconcile_endpointslice_inner(&mk_slice("s2", Some("svc-a"), "p2"), &store).unwrap();
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("testing", "gw-a"),
            2
        );
        assert!(store.evict_endpointslice("testing", "s1"));
        let remaining = store
            .service_ready_pods
            .get(&("testing".into(), "svc-a".into()))
            .expect("sibling slice s2 must remain in service_ready_pods");
        assert!(!remaining.contains_key("s1"));
        assert_eq!(remaining.get("s2"), Some(&vec!["p2".to_string()]));
        assert_eq!(
            crate::tls_policy::TLS_POLICY_METRICS.pending_pods("testing", "gw-a"),
            1
        );
    }

    /// #64: store.endpoints must aggregate across sibling slices and evict
    /// a slice's contribution on deletion, deletionTimestamp, relabel,
    /// label removal, and port removal (even without Pod targetRefs).
    #[test]
    fn endpointslice_eviction_relabel_and_siblings_update_store_endpoints() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
        use k8s_openapi::jiff::Timestamp;

        let store = make_store();
        let key_for = |svc: &str, port: u16| ServiceKey {
            namespace: "testing".into(),
            name: svc.into(),
            port,
        };
        let addrs = |svc: &str, port: u16| -> Option<Vec<String>> {
            store
                .endpoints
                .get(&key_for(svc, port))
                .map(|eps| eps.iter().map(|e| e.address.clone()).collect())
        };

        let s1 = make_endpoint_slice(
            "s1",
            "testing",
            "svc-a",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.1"])],
        );
        let s2 = make_endpoint_slice(
            "s2",
            "testing",
            "svc-a",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.2"])],
        );

        // 1. Sibling slices aggregate rather than overwriting each other.
        reconcile_endpointslice_inner(&s1, &store).unwrap();
        reconcile_endpointslice_inner(&s2, &store).unwrap();
        assert_eq!(
            addrs("svc-a", 8080),
            Some(vec!["10.0.0.1".into(), "10.0.0.2".into()])
        );

        // 2. Evicting s1 leaves sibling s2's endpoints intact.
        assert!(store.evict_endpointslice("testing", "s1"));
        assert_eq!(addrs("svc-a", 8080), Some(vec!["10.0.0.2".into()]));

        // 3. Relabeling s2 to svc-b removes svc-a endpoints and populates svc-b.
        let s2_relabelled = make_endpoint_slice(
            "s2",
            "testing",
            "svc-b",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.2"])],
        );
        reconcile_endpointslice_inner(&s2_relabelled, &store).unwrap();
        assert_eq!(addrs("svc-a", 8080), None);
        assert_eq!(addrs("svc-b", 8080), Some(vec!["10.0.0.2".into()]));

        // 4. Removing the service-name label evicts svc-b's endpoints.
        let mut s2_unlabelled = s2_relabelled.clone();
        s2_unlabelled.metadata.labels = None;
        reconcile_endpointslice_inner(&s2_unlabelled, &store).unwrap();
        assert_eq!(addrs("svc-b", 8080), None);

        // 5. Removing a port from a slice clears that port's ServiceKey.
        let s3_two_ports = make_endpoint_slice(
            "s3",
            "testing",
            "svc-c",
            vec![
                EndpointPort {
                    port: Some(8080),
                    ..Default::default()
                },
                EndpointPort {
                    port: Some(9090),
                    ..Default::default()
                },
            ],
            vec![make_ready_endpoint(vec!["10.0.0.3"])],
        );
        reconcile_endpointslice_inner(&s3_two_ports, &store).unwrap();
        assert_eq!(addrs("svc-c", 8080), Some(vec!["10.0.0.3".into()]));
        assert_eq!(addrs("svc-c", 9090), Some(vec!["10.0.0.3".into()]));
        let s3_one_port = make_endpoint_slice(
            "s3",
            "testing",
            "svc-c",
            vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }],
            vec![make_ready_endpoint(vec!["10.0.0.3"])],
        );
        reconcile_endpointslice_inner(&s3_one_port, &store).unwrap();
        assert_eq!(addrs("svc-c", 8080), Some(vec!["10.0.0.3".into()]));
        assert_eq!(addrs("svc-c", 9090), None);

        // 6. deletionTimestamp evicts endpoints even without Pod targetRefs.
        let mut s3_terminating = s3_one_port;
        s3_terminating.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        reconcile_endpointslice_inner(&s3_terminating, &store).unwrap();
        assert_eq!(addrs("svc-c", 8080), None);
    }
}
