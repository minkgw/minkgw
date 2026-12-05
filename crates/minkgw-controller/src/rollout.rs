//! Per-Gateway dataplane rollout verification.
//!
//! `ConfigStore::is_programmed_for` intentionally returns `true` as soon as
//! *any* dataplane replica has ACKed the current fingerprint (or within the
//! grace window). During a major-schema upgrade (such as `1.0.0` -> `2.0.0`
//! introducing fail-closed `BackendTlsConfig.invalid`), an older replica can
//! keep serving Ready traffic from its last good config while a newly rolled
//! replica already reports `Programmed=True`.
//!
//! [`check_dataplane_rollout`] verifies BOTH Deployment rollout completion AND
//! that every Ready/serving `EndpointSlice` endpoint resolves to a Pod running
//! the required dataplane image before callers rely on new-schema enforcement.

use std::collections::HashMap;

use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::discovery::v1::EndpointSlice;

/// Result of verifying whether a Gateway's dataplane Deployment and serving
/// EndpointSlices have completely converged on a target image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutState {
    Complete,
    Pending(Vec<String>),
}

impl RolloutState {
    pub fn is_complete(&self) -> bool {
        matches!(self, RolloutState::Complete)
    }
}

/// Extract the active dataplane image for a Pod (preferring `container_statuses`
/// for the `dataplane` container when present, falling back to `spec.containers`).
fn pod_dataplane_image(pod: &Pod) -> Option<&str> {
    if let Some(statuses) = pod
        .status
        .as_ref()
        .and_then(|s| s.container_statuses.as_ref())
        && let Some(cs) = statuses
            .iter()
            .find(|c| c.name == "dataplane" || c.name == "minkgw-dataplane")
            .or_else(|| statuses.first())
        && !cs.image.is_empty()
    {
        return Some(cs.image.as_str());
    }
    pod.spec
        .as_ref()
        .and_then(|spec| {
            spec.containers
                .iter()
                .find(|c| c.name == "dataplane" || c.name == "minkgw-dataplane")
                .or_else(|| spec.containers.first())
        })
        .and_then(|c| c.image.as_deref())
}

/// Verify that a per-Gateway dataplane Deployment has finished rolling out AND
/// that every Ready/serving endpoint in `endpoint_slices` belongs to a Pod
/// running `required_image`.
pub fn check_dataplane_rollout(
    deployment: &Deployment,
    endpoint_slices: &[EndpointSlice],
    pods: &[Pod],
    required_image: &str,
) -> RolloutState {
    let mut reasons = Vec::new();
    let desired = deployment
        .spec
        .as_ref()
        .and_then(|s| s.replicas)
        .unwrap_or(1);
    let generation = deployment.metadata.generation.unwrap_or(0);

    match deployment.status.as_ref() {
        None => reasons.push("deployment status is missing".to_string()),
        Some(status) => {
            let observed = status.observed_generation.unwrap_or(0);
            if observed < generation {
                reasons.push(format!(
                    "deployment observedGeneration ({observed}) lags metadata.generation ({generation})"
                ));
            }
            let updated = status.updated_replicas.unwrap_or(0);
            if updated < desired {
                reasons.push(format!(
                    "deployment updatedReplicas ({updated}) < desired ({desired})"
                ));
            }
            let total = status.replicas.unwrap_or(0);
            if total != desired {
                reasons.push(format!(
                    "deployment total replicas ({total}) != desired ({desired}); old replicas still present"
                ));
            }
            let available = status.available_replicas.unwrap_or(0);
            if available < desired {
                reasons.push(format!(
                    "deployment availableReplicas ({available}) < desired ({desired})"
                ));
            }
            let unavailable = status.unavailable_replicas.unwrap_or(0);
            if unavailable > 0 {
                reasons.push(format!(
                    "deployment still has {unavailable} unavailable replicas"
                ));
            }
        }
    }

    let mut pods_by_name: HashMap<&str, &Pod> = HashMap::new();
    let mut pods_by_ip: HashMap<&str, &Pod> = HashMap::new();
    for pod in pods {
        if let Some(name) = pod.metadata.name.as_deref() {
            pods_by_name.insert(name, pod);
        }
        if let Some(ip) = pod.status.as_ref().and_then(|s| s.pod_ip.as_deref()) {
            pods_by_ip.insert(ip, pod);
        }
    }

    let mut active_endpoints = 0usize;
    for slice in endpoint_slices {
        for ep in slice.endpoints.iter().flatten() {
            let is_active = match ep.conditions.as_ref() {
                Some(cond) => cond.ready.unwrap_or(true) || cond.serving.unwrap_or(false),
                None => true,
            };
            if !is_active {
                continue;
            }
            active_endpoints += 1;

            let pod = ep
                .target_ref
                .as_ref()
                .and_then(|r| r.name.as_deref())
                .and_then(|name| pods_by_name.get(name).copied())
                .or_else(|| {
                    ep.addresses
                        .iter()
                        .find_map(|addr| pods_by_ip.get(addr.as_str()).copied())
                });

            match pod {
                None => {
                    let id = ep
                        .target_ref
                        .as_ref()
                        .and_then(|r| r.name.as_deref())
                        .or_else(|| ep.addresses.first().map(String::as_str))
                        .unwrap_or("<unknown>");
                    reasons.push(format!(
                        "ready endpoint '{id}' cannot be resolved to a known Pod"
                    ));
                }
                Some(pod) => {
                    let pod_name = pod.metadata.name.as_deref().unwrap_or("<unnamed>");
                    let image = pod_dataplane_image(pod).unwrap_or("<missing>");
                    if image != required_image {
                        reasons.push(format!(
                            "ready endpoint pod '{pod_name}' is running image '{image}', expected '{required_image}'"
                        ));
                    }
                }
            }
        }
    }

    if desired > 0 && active_endpoints == 0 {
        reasons.push("no ready/serving endpoints found in EndpointSlices".to_string());
    }

    if reasons.is_empty() {
        RolloutState::Complete
    } else {
        RolloutState::Pending(reasons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ConfigStore, NamespacedName};
    use k8s_openapi::api::apps::v1::{DeploymentSpec, DeploymentStatus};
    use k8s_openapi::api::core::v1::{
        Container, ContainerStatus, ObjectReference, PodSpec, PodStatus,
    };
    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions};
    use kube::api::ObjectMeta;

    fn make_deployment(
        generation: i64,
        desired: i32,
        observed: i64,
        replicas: i32,
        updated: i32,
        available: i32,
        unavailable: i32,
    ) -> Deployment {
        Deployment {
            metadata: ObjectMeta {
                name: Some("minkgw-gw".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(generation),
                ..Default::default()
            },
            spec: Some(DeploymentSpec {
                replicas: Some(desired),
                ..Default::default()
            }),
            status: Some(DeploymentStatus {
                observed_generation: Some(observed),
                replicas: Some(replicas),
                updated_replicas: Some(updated),
                available_replicas: Some(available),
                unavailable_replicas: if unavailable > 0 {
                    Some(unavailable)
                } else {
                    None
                },
                ..Default::default()
            }),
        }
    }

    fn make_pod(name: &str, ip: &str, image: &str) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: Some(PodSpec {
                containers: vec![Container {
                    name: "dataplane".to_string(),
                    image: Some(image.to_string()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                pod_ip: Some(ip.to_string()),
                container_statuses: Some(vec![ContainerStatus {
                    name: "dataplane".to_string(),
                    image: image.to_string(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
        }
    }

    fn make_endpoint(pod_name: &str, ip: &str, ready: bool, serving: bool) -> Endpoint {
        Endpoint {
            addresses: vec![ip.to_string()],
            conditions: Some(EndpointConditions {
                ready: Some(ready),
                serving: Some(serving),
                terminating: Some(!ready && serving),
            }),
            target_ref: Some(ObjectReference {
                kind: Some("Pod".to_string()),
                name: Some(pod_name.to_string()),
                namespace: Some("default".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn two_replica_mixed_rollout_stays_pending_even_when_gateway_is_programmed() {
        const OLD_IMAGE: &str = "ghcr.io/minkgw/minkgw-dataplane:1.0.0";
        const NEW_IMAGE: &str = "ghcr.io/minkgw/minkgw-dataplane:2.0.0";

        let gw = NamespacedName {
            namespace: "default".to_string(),
            name: "gw".to_string(),
        };
        let store = ConfigStore::new();
        store
            .compiled_fingerprint
            .store(0x200, std::sync::atomic::Ordering::Release);
        store
            .compiled_gateway_fingerprints
            .insert(gw.clone(), 0x200);
        // The single newly upgraded 2.0.0 replica ACKs the current fingerprint,
        // which is already sufficient for Gateway Programmed=True!
        assert!(store.record_applied("dp-new-1", gw.clone(), 0x200));
        assert!(
            store.is_programmed_for(&gw),
            "Gateway Programmed=True flips as soon as any single replica ACKs"
        );

        let pod_new_1 = make_pod("dp-new-1", "10.0.0.1", NEW_IMAGE);
        let pod_old_1 = make_pod("dp-old-1", "10.0.0.2", OLD_IMAGE);
        let pod_new_2 = make_pod("dp-new-2", "10.0.0.3", NEW_IMAGE);

        // Phase 1: Rolling update in progress (1 new 2.0.0 pod + 1 old 1.0.0 pod Ready).
        let rolling_dep = make_deployment(2, 2, 2, 2, 1, 2, 0);
        let mixed_slice = EndpointSlice {
            endpoints: Some(vec![
                make_endpoint("dp-new-1", "10.0.0.1", true, true),
                make_endpoint("dp-old-1", "10.0.0.2", true, true),
            ]),
            ..Default::default()
        };
        let state = check_dataplane_rollout(
            &rolling_dep,
            std::slice::from_ref(&mixed_slice),
            &[pod_new_1.clone(), pod_old_1.clone()],
            NEW_IMAGE,
        );
        match state {
            RolloutState::Pending(reasons) => {
                assert!(
                    reasons.iter().any(|r| r.contains("updatedReplicas")),
                    "expected deployment updatedReplicas pending reason, got: {reasons:?}"
                );
                assert!(
                    reasons
                        .iter()
                        .any(|r| r.contains("dp-old-1") && r.contains(OLD_IMAGE)),
                    "expected old Ready pod reason, got: {reasons:?}"
                );
            }
            RolloutState::Complete => panic!("mixed 2.0.0/1.0.0 rollout must stay Pending"),
        }

        // Phase 2: Deployment counters already caught up, but the Service
        // EndpointSlice still exposes a terminating/serving 1.0.0 pod.
        let converged_dep = make_deployment(2, 2, 2, 2, 2, 2, 0);
        let draining_slice = EndpointSlice {
            endpoints: Some(vec![
                make_endpoint("dp-new-1", "10.0.0.1", true, true),
                make_endpoint("dp-new-2", "10.0.0.3", true, true),
                make_endpoint("dp-old-1", "10.0.0.2", false, true),
            ]),
            ..Default::default()
        };
        let state = check_dataplane_rollout(
            &converged_dep,
            &[draining_slice],
            &[pod_new_1.clone(), pod_new_2.clone(), pod_old_1.clone()],
            NEW_IMAGE,
        );
        assert!(
            !state.is_complete(),
            "rollout must stay Pending while any serving EndpointSlice entry still runs 1.0.0"
        );

        // Phase 3: Every Ready/serving endpoint belongs to a 2.0.0 pod.
        let complete_slice = EndpointSlice {
            endpoints: Some(vec![
                make_endpoint("dp-new-1", "10.0.0.1", true, true),
                make_endpoint("dp-new-2", "10.0.0.3", true, true),
                // Non-ready, non-serving terminating old pod is ignored.
                make_endpoint("dp-old-1", "10.0.0.2", false, false),
            ]),
            ..Default::default()
        };
        let state = check_dataplane_rollout(
            &converged_dep,
            &[complete_slice],
            &[pod_new_1, pod_new_2, pod_old_1],
            NEW_IMAGE,
        );
        assert_eq!(state, RolloutState::Complete);
    }

    #[test]
    fn rollout_pending_when_endpoint_pod_is_unknown_or_zero_ready_endpoints() {
        const NEW_IMAGE: &str = "ghcr.io/minkgw/minkgw-dataplane:2.0.0";
        let dep = make_deployment(2, 2, 2, 2, 2, 2, 0);

        let empty_slice = EndpointSlice::default();
        assert!(!check_dataplane_rollout(&dep, &[empty_slice], &[], NEW_IMAGE).is_complete());

        let unknown_slice = EndpointSlice {
            endpoints: Some(vec![make_endpoint("dp-unknown", "10.0.0.99", true, true)]),
            ..Default::default()
        };
        assert!(!check_dataplane_rollout(&dep, &[unknown_slice], &[], NEW_IMAGE).is_complete());
    }

    #[test]
    fn two_replica_mixed_3_0_0_rollout_stays_pending_until_all_endpoints_run_3_0_0() {
        const NEW_IMAGE: &str = "ghcr.io/minkgw/minkgw-dataplane:3.0.0";

        for old_image in [
            "ghcr.io/minkgw/minkgw-dataplane:2.0.0",
            "ghcr.io/minkgw/minkgw-dataplane:1.0.0",
        ] {
            let gw = NamespacedName {
                namespace: "default".to_string(),
                name: "gw-auth".to_string(),
            };
            let store = ConfigStore::new();
            store
                .compiled_fingerprint
                .store(0x300, std::sync::atomic::Ordering::Release);
            store
                .compiled_gateway_fingerprints
                .insert(gw.clone(), 0x300);
            assert!(store.record_applied("dp-v3-1", gw.clone(), 0x300));
            assert!(
                store.is_programmed_for(&gw),
                "Gateway Programmed=True flips once any 3.0.0 replica ACKs {old_image}"
            );

            let pod_v3_1 = make_pod("dp-v3-1", "10.0.1.1", NEW_IMAGE);
            let pod_old_1 = make_pod("dp-old-1", "10.0.1.2", old_image);
            let pod_v3_2 = make_pod("dp-v3-2", "10.0.1.3", NEW_IMAGE);

            // Mixed 3.0.0 + old replica still Ready in EndpointSlice -> Pending.
            let rolling_dep = make_deployment(2, 2, 2, 2, 1, 2, 0);
            let mixed_slice = EndpointSlice {
                endpoints: Some(vec![
                    make_endpoint("dp-v3-1", "10.0.1.1", true, true),
                    make_endpoint("dp-old-1", "10.0.1.2", true, true),
                ]),
                ..Default::default()
            };
            match check_dataplane_rollout(
                &rolling_dep,
                std::slice::from_ref(&mixed_slice),
                &[pod_v3_1.clone(), pod_old_1.clone()],
                NEW_IMAGE,
            ) {
                RolloutState::Pending(reasons) => {
                    assert!(reasons.iter().any(|r| r.contains("updatedReplicas")));
                    assert!(
                        reasons
                            .iter()
                            .any(|r| r.contains("dp-old-1") && r.contains(old_image))
                    );
                }
                RolloutState::Complete => {
                    panic!("mixed 3.0.0 / {old_image} rollout must remain Pending")
                }
            }

            // Draining terminating old pod still marked serving -> Pending.
            let converged_dep = make_deployment(2, 2, 2, 2, 2, 2, 0);
            let draining_slice = EndpointSlice {
                endpoints: Some(vec![
                    make_endpoint("dp-v3-1", "10.0.1.1", true, true),
                    make_endpoint("dp-v3-2", "10.0.1.3", true, true),
                    make_endpoint("dp-old-1", "10.0.1.2", false, true),
                ]),
                ..Default::default()
            };
            assert!(
                !check_dataplane_rollout(
                    &converged_dep,
                    &[draining_slice],
                    &[pod_v3_1.clone(), pod_v3_2.clone(), pod_old_1.clone()],
                    NEW_IMAGE,
                )
                .is_complete(),
                "rollout must wait while {old_image} pod is still serving"
            );

            // All Ready/serving endpoints belong to 3.0.0 pods -> Complete.
            let complete_slice = EndpointSlice {
                endpoints: Some(vec![
                    make_endpoint("dp-v3-1", "10.0.1.1", true, true),
                    make_endpoint("dp-v3-2", "10.0.1.3", true, true),
                    make_endpoint("dp-old-1", "10.0.1.2", false, false),
                ]),
                ..Default::default()
            };
            assert_eq!(
                check_dataplane_rollout(
                    &converged_dep,
                    &[complete_slice],
                    &[pod_v3_1, pod_v3_2, pod_old_1],
                    NEW_IMAGE,
                ),
                RolloutState::Complete
            );
        }
    }
}
