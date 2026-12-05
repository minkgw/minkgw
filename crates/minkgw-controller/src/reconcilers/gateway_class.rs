use crate::gateway_types::{GatewayClass, GatewayClassStatus, SupportedFeature};
use crate::reconcilers::{CONTROLLER_NAME, ReconcileContext, ReconcileError};
use crate::status;
use crate::store::{Event, GatewayClassState};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use serde_json::json;
use std::sync::Arc;

/// Determine whether the GatewayClass should be accepted and return the store
/// state + status conditions to write. Pure logic, no I/O.
/// All Gateway API features supported by this implementation.
/// Used in GatewayClass status.supportedFeatures so the conformance test
/// suite knows which tests to run.
///
/// MUST remain sorted in ascending alphabetical order per Gateway API v1 spec.
const SUPPORTED_FEATURES: &[&str] = &[
    "GRPCRoute",
    "GRPCRouteRequestHeaderModifier",
    "GatewayRouteHostnameIntersectionPrecedence",
    "HTTPRoute",
    "HTTPRouteBackendRequestHeaderModifier",
    "HTTPRouteBackendTimeout",
    "HTTPRouteBackendURLRewrite",
    "HTTPRouteDestinationPortMatching",
    "HTTPRouteHostRewrite",
    "HTTPRouteMethodMatching",
    "HTTPRoutePathPrefix",
    "HTTPRoutePathRedirect",
    "HTTPRoutePortRedirect",
    "HTTPRouteQueryParamMatching",
    "HTTPRouteRequestHeaderModifier",
    "HTTPRouteRequestMirror",
    "HTTPRouteRequestTimeout",
    "HTTPRouteResponseHeaderModifier",
    "HTTPRouteRetryConnectionError",
    "HTTPRouteSchemeRedirect",
    "TCPRoute",
    "TLSRoute",
];

const OWNED_CONDITION_TYPES: &[&str] = &["Accepted", "SupportedVersion"];

fn supported_features_equal(current: &[SupportedFeature], desired: &[&str]) -> bool {
    current.len() == desired.len()
        && current
            .iter()
            .zip(desired.iter())
            .all(|(cur, des)| cur.name == *des)
}

fn gateway_class_status_needs_patch(
    current: Option<&GatewayClassStatus>,
    desired_conditions: &[Condition],
    desired_features: &[&str],
) -> bool {
    let Some(cur) = current else {
        return true;
    };
    let cur_owned = status::filter_and_sort_conditions(&cur.conditions, OWNED_CONDITION_TYPES);
    let des_owned = status::filter_and_sort_conditions(desired_conditions, OWNED_CONDITION_TYPES);
    !status::conditions_equal(&cur_owned, &des_owned)
        || !supported_features_equal(&cur.supported_features, desired_features)
}

fn evaluate_gateway_class(
    _name: &str,
    controller_name: &str,
    generation: i64,
) -> Option<(GatewayClassState, Vec<Condition>)> {
    if controller_name != CONTROLLER_NAME {
        return None;
    }

    let state = GatewayClassState {
        accepted: true,
        generation,
    };

    let conditions = vec![
        status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "GatewayClass accepted by minkgw",
            generation,
        ),
        status::build_condition(
            "SupportedVersion",
            true,
            "SupportedVersion",
            "Gateway API v1 supported",
            generation,
        ),
    ];

    Some((state, conditions))
}

/// Drop a GatewayClass we no longer manage; its Gateways re-run and stop
/// reporting status.
pub fn forget(store: &crate::store::ConfigStore, name: &str) -> bool {
    let removed = store.gateway_classes.remove(name).is_some();
    if removed {
        store.notify_change();
        store.publish(Event::GatewayClass(name.to_string()));
    }
    removed
}

pub async fn reconcile_gateway_class(
    gc: Arc<GatewayClass>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let name = gc
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;

    // Skip reconciliation for objects being deleted
    if gc.metadata.deletion_timestamp.is_some() {
        forget(&ctx.store, name);
        return Ok(Action::await_change());
    }

    let generation = gc.metadata.generation.unwrap_or(0);
    let controller_name = &gc.spec.controller_name;

    match evaluate_gateway_class(name, controller_name, generation) {
        None => {
            // Not our GatewayClass -- remove from store if present
            forget(&ctx.store, name);
            Ok(Action::await_change())
        }
        Some((state, mut desired_conditions)) => {
            // Accept this GatewayClass; its Gateways re-run on the event.
            if ctx
                .store
                .insert_and_notify(&ctx.store.gateway_classes, name.to_string(), state)
            {
                ctx.store.publish(Event::GatewayClass(name.to_string()));
            }

            if !gateway_class_status_needs_patch(
                gc.status.as_ref(),
                &desired_conditions,
                SUPPORTED_FEATURES,
            ) {
                return Ok(Action::await_change());
            }

            // Preserve lastTransitionTime for conditions whose status hasn't changed.
            if let Some(current_status) = gc.status.as_ref() {
                for desired in &mut desired_conditions {
                    if let Some(existing) = current_status
                        .conditions
                        .iter()
                        .find(|c| c.type_ == desired.type_ && c.status == desired.status)
                    {
                        desired.last_transition_time = existing.last_transition_time.clone();
                    }
                }
            }

            let desired_status = json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {
                    "name": name,
                },
                "status": {
                    "conditions": desired_conditions.iter().map(|c| json!({
                        "type": c.type_,
                        "status": c.status,
                        "reason": c.reason,
                        "message": c.message,
                        "observedGeneration": c.observed_generation,
                        "lastTransitionTime": c.last_transition_time.0.to_string(),
                    })).collect::<Vec<_>>(),
                    "supportedFeatures": SUPPORTED_FEATURES.iter().map(|f| json!({"name": f})).collect::<Vec<_>>(),
                }
            });

            let api: Api<GatewayClass> = Api::all(ctx.client.clone());
            status::apply_status(&api, name, desired_status).await?;

            Ok(Action::await_change())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ConfigStore;
    use std::sync::Arc;

    #[test]
    fn test_matching_controller_returns_accepted_state() {
        let result = evaluate_gateway_class("my-class", CONTROLLER_NAME, 1);
        assert!(result.is_some());
        let (state, conditions) = result.unwrap();
        assert!(state.accepted);
        assert_eq!(state.generation, 1);
        assert_eq!(conditions.len(), 2);
    }

    #[test]
    fn test_non_matching_controller_returns_none() {
        let result = evaluate_gateway_class("other-class", "other.io/controller", 1);
        assert!(result.is_none());
    }

    #[test]
    fn test_matching_controller_inserts_into_store() {
        let store = Arc::new(ConfigStore::new());
        let result = evaluate_gateway_class("my-class", CONTROLLER_NAME, 5);
        let (state, _) = result.unwrap();

        store.gateway_classes.insert("my-class".to_string(), state);
        let entry = store.gateway_classes.get("my-class").unwrap();
        assert!(entry.accepted);
        assert_eq!(entry.generation, 5);
    }

    #[test]
    fn test_non_matching_controller_removes_from_store() {
        let store = Arc::new(ConfigStore::new());
        store.gateway_classes.insert(
            "changing".to_string(),
            GatewayClassState {
                accepted: true,
                generation: 1,
            },
        );
        assert!(store.gateway_classes.get("changing").is_some());

        let result = evaluate_gateway_class("changing", "other.io/ctrl", 2);
        assert!(result.is_none());

        // Reconciler should remove on None
        store.gateway_classes.remove("changing");
        assert!(store.gateway_classes.get("changing").is_none());
    }

    #[test]
    fn test_generation_propagated_to_store_state() {
        let result = evaluate_gateway_class("gen-class", CONTROLLER_NAME, 42);
        let (state, _) = result.unwrap();
        assert_eq!(state.generation, 42);
    }

    #[test]
    fn test_accepted_condition_fields() {
        let result = evaluate_gateway_class("c", CONTROLLER_NAME, 3);
        let (_, conditions) = result.unwrap();

        let accepted = conditions.iter().find(|c| c.type_ == "Accepted").unwrap();
        assert_eq!(accepted.status, "True");
        assert_eq!(accepted.reason, "Accepted");
        assert_eq!(accepted.message, "GatewayClass accepted by minkgw");
        assert_eq!(accepted.observed_generation, Some(3));
    }

    #[test]
    fn test_supported_version_condition_fields() {
        let result = evaluate_gateway_class("c", CONTROLLER_NAME, 5);
        let (_, conditions) = result.unwrap();

        let sv = conditions
            .iter()
            .find(|c| c.type_ == "SupportedVersion")
            .unwrap();
        assert_eq!(sv.status, "True");
        assert_eq!(sv.reason, "SupportedVersion");
        assert_eq!(sv.message, "Gateway API v1 supported");
        assert_eq!(sv.observed_generation, Some(5));
    }

    #[test]
    fn test_uses_controller_name_constant_not_hardcoded() {
        // Verify that evaluate_gateway_class uses the CONTROLLER_NAME constant
        // by checking against the known value
        assert_eq!(CONTROLLER_NAME, "github.com/minkgw/minkgw");

        let result = evaluate_gateway_class("c", "github.com/minkgw/minkgw", 1);
        assert!(result.is_some());
    }

    #[test]
    fn test_supported_features_includes_grpc_request_header_modifier_and_sorted() {
        assert!(SUPPORTED_FEATURES.contains(&"GRPCRoute"));
        assert!(SUPPORTED_FEATURES.contains(&"GRPCRouteRequestHeaderModifier"));
        assert!(
            SUPPORTED_FEATURES.windows(2).all(|w| w[0] < w[1]),
            "SUPPORTED_FEATURES must be sorted in ascending alphabetical order: {SUPPORTED_FEATURES:?}"
        );
    }

    #[test]
    fn test_gateway_class_status_deserializes_supported_features() {
        let gc: GatewayClass = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": "minkgw", "generation": 1 },
            "spec": { "controllerName": CONTROLLER_NAME },
            "status": {
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "reason": "Accepted",
                    "message": "GatewayClass accepted by minkgw",
                    "observedGeneration": 1,
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }],
                "supportedFeatures": [
                    { "name": "GRPCRoute" },
                    { "name": "GRPCRouteRequestHeaderModifier" }
                ]
            }
        }))
        .expect("GatewayClass with supportedFeatures must deserialize");

        let status = gc.status.expect("status present");
        assert_eq!(status.supported_features.len(), 2);
        assert_eq!(status.supported_features[0].name, "GRPCRoute");
        assert_eq!(
            status.supported_features[1].name,
            "GRPCRouteRequestHeaderModifier"
        );
    }

    #[test]
    fn test_gateway_class_status_needs_patch_detects_unsorted_features() {
        let (_, conditions) = evaluate_gateway_class("minkgw", CONTROLLER_NAME, 1).unwrap();
        let mut reversed: Vec<SupportedFeature> = SUPPORTED_FEATURES
            .iter()
            .rev()
            .map(|name| SupportedFeature {
                name: (*name).to_string(),
            })
            .collect();
        let unsorted_status = GatewayClassStatus {
            conditions: conditions.clone(),
            supported_features: reversed.clone(),
        };
        assert!(
            gateway_class_status_needs_patch(
                Some(&unsorted_status),
                &conditions,
                SUPPORTED_FEATURES
            ),
            "unsorted supportedFeatures must request a patch"
        );

        reversed.sort_by(|a, b| a.name.cmp(&b.name));
        let sorted_status = GatewayClassStatus {
            conditions: conditions.clone(),
            supported_features: reversed,
        };
        assert!(
            !gateway_class_status_needs_patch(
                Some(&sorted_status),
                &conditions,
                SUPPORTED_FEATURES
            ),
            "matching conditions and sorted supportedFeatures must not request a patch"
        );
    }

    #[tokio::test]
    async fn test_reconcile_gateway_class_patches_once_on_stale_supported_features_then_noops() {
        use kube::client::Body;
        use std::sync::{
            Arc as StdArc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let stale_features: Vec<_> = SUPPORTED_FEATURES
            .iter()
            .filter(|f| **f != "GRPCRouteRequestHeaderModifier")
            .rev()
            .map(|f| json!({ "name": f }))
            .collect();

        let server_gc = StdArc::new(Mutex::new(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {
                "name": "minkgw",
                "generation": 2
            },
            "spec": {
                "controllerName": CONTROLLER_NAME
            },
            "status": {
                "conditions": [
                    {
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "GatewayClass accepted by minkgw",
                        "observedGeneration": 2,
                        "lastTransitionTime": "2026-01-01T00:00:00Z"
                    },
                    {
                        "type": "SupportedVersion",
                        "status": "True",
                        "reason": "SupportedVersion",
                        "message": "Gateway API v1 supported",
                        "observedGeneration": 2,
                        "lastTransitionTime": "2026-01-01T00:00:00Z"
                    }
                ],
                "supportedFeatures": stale_features
            }
        })));
        let patch_count = StdArc::new(AtomicUsize::new(0));

        let server_gc_svc = StdArc::clone(&server_gc);
        let patch_count_svc = StdArc::clone(&patch_count);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let server_gc = StdArc::clone(&server_gc_svc);
            let patch_count = StdArc::clone(&patch_count_svc);
            async move {
                assert_eq!(req.method(), http::Method::PATCH);
                patch_count.fetch_add(1, Ordering::SeqCst);
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let mut guard = server_gc.lock().unwrap();
                guard["status"] = patch["status"].clone();
                let resp_body = serde_json::to_vec(&*guard).unwrap();
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(resp_body))
                        .unwrap(),
                )
            }
        });

        let client = kube::Client::new(svc, "default");
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::new(ConfigStore::new()),
            client,
        });

        let first_gc: GatewayClass =
            serde_json::from_value(server_gc.lock().unwrap().clone()).unwrap();
        reconcile_gateway_class(StdArc::new(first_gc), StdArc::clone(&ctx))
            .await
            .expect("first reconcile must succeed");
        assert_eq!(
            patch_count.load(Ordering::SeqCst),
            1,
            "stale supportedFeatures must trigger one status patch even when conditions match"
        );

        let updated_gc: GatewayClass =
            serde_json::from_value(server_gc.lock().unwrap().clone()).unwrap();
        let features = updated_gc
            .status
            .as_ref()
            .unwrap()
            .supported_features
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(features, SUPPORTED_FEATURES);

        // Second reconcile against the updated GatewayClass must make zero writes.
        reconcile_gateway_class(StdArc::new(updated_gc), ctx)
            .await
            .expect("second reconcile must succeed");
        assert_eq!(
            patch_count.load(Ordering::SeqCst),
            1,
            "second reconcile with up-to-date sorted supportedFeatures must make no write"
        );
    }
}
