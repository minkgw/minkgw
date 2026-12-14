//! Secret reconciler.
//!
//! Caches Secret data so Gateway listeners (certificateRefs) and the Gateway
//! backend client certificate can be resolved at compile time. When a Secret
//! changes, triggers recompilation so listeners pick up new certificates.

use super::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, NamespacedName, SecretState};
use k8s_openapi::api::core::v1::Secret;
use kube::runtime::controller::Action;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Core reconciliation logic (pure store manipulation, no async I/O).
///
pub fn reconcile_inner(secret: &Secret, store: &ConfigStore) -> Result<(), ReconcileError> {
    let name = secret
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace = secret
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    // Handle deletion: remove from store
    if secret.metadata.deletion_timestamp.is_some() {
        store.evict_secret(&key);
        return Ok(());
    }

    // Store all secrets unconditionally. The F-4 scoping (only store referenced
    // secrets) caused a TOCTOU race: secrets reconciled before their Gateway
    // were filtered out, leaving HTTPS listeners without certs. The prune task
    // handles cleanup of deleted secrets.
    // TODO: Re-enable scoping with a TLS-type exemption once we have regression
    // tests covering the Gateway-before-Secret and Secret-before-Gateway orderings.

    // Decode Secret data (base64-decoded by k8s-openapi) into String map while preserving
    // non-UTF-8 key names so policy LKG lookups can distinguish binary corruption from absence.
    let mut data: HashMap<String, String> = HashMap::new();
    let mut invalid_utf8: HashSet<String> = HashSet::new();
    if let Some(d) = secret.data.as_ref() {
        for (k, v) in d {
            match String::from_utf8(v.0.clone()) {
                Ok(s) => {
                    data.insert(k.clone(), s);
                }
                Err(_) => {
                    invalid_utf8.insert(k.clone());
                }
            }
        }
    }

    // Also check stringData (takes precedence over data)
    if let Some(ref string_data) = secret.string_data {
        for (k, v) in string_data {
            invalid_utf8.remove(k);
            data.insert(k.clone(), v.clone());
        }
    }

    let invalid_changed = if invalid_utf8.is_empty() {
        store.secret_invalid_utf8_keys.remove(&key).is_some()
    } else {
        let diff = store
            .secret_invalid_utf8_keys
            .get(&key)
            .is_none_or(|existing| *existing != invalid_utf8);
        if diff {
            store
                .secret_invalid_utf8_keys
                .insert(key.clone(), invalid_utf8);
        }
        diff
    };
    let data_changed = store.insert_and_notify(&store.secrets, key.clone(), SecretState { data });
    if invalid_changed && !data_changed {
        store.notify_change();
    }
    if data_changed || invalid_changed {
        store.publish(crate::store::Event::Secret(key));
    }

    Ok(())
}

pub async fn reconcile_secret(
    secret: Arc<Secret>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_inner(&secret, &ctx.store)?;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{AllowedRoutesState, GatewayState, ListenerState};
    use k8s_openapi::api::core::v1::Secret;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn make_secret(name: &str, ns: &str) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(ns.to_string()),
                ..Default::default()
            },
            data: Some(
                [(
                    "key1".to_string(),
                    k8s_openapi::ByteString(b"value1".to_vec()),
                )]
                .into_iter()
                .collect(),
            ),
            ..Default::default()
        }
    }

    fn make_gateway_with_tls_ref(
        name: &str,
        ns: &str,
        cert_ns: &str,
        cert_name: &str,
    ) -> (NamespacedName, GatewayState) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        let state = GatewayState {
            name: name.to_string(),
            namespace: ns.to_string(),
            listeners: vec![ListenerState {
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: None,
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                },
                tls_cert_refs: vec![(cert_ns.to_string(), cert_name.to_string())],
                tls_mode: Some("Terminate".to_string()),
                external_auth_filters: vec![],
                tls_cert_blocked: false,
            }],
            generation: 1,
            allowed_listener_namespaces_from: None,
            allowed_listener_match_labels: Vec::new(),
            ..Default::default()
        };
        (key, state)
    }

    #[test]
    fn test_unreferenced_secret_still_stored() {
        // Secret scoping disabled to avoid TOCTOU race with Gateway reconciler.
        // All secrets are stored; prune task handles cleanup.
        let store = ConfigStore::new();
        let secret = make_secret("db-password", "default");

        reconcile_inner(&secret, &store).unwrap();
        assert_eq!(
            store.secrets.len(),
            1,
            "all secrets should be stored regardless of references"
        );
    }

    #[test]
    fn test_secret_referenced_by_gateway_tls_is_stored() {
        let store = ConfigStore::new();
        let (gw_key, gw_state) =
            make_gateway_with_tls_ref("my-gw", "default", "default", "tls-cert");
        store.gateways.insert(gw_key, gw_state);

        let secret = make_secret("tls-cert", "default");
        reconcile_inner(&secret, &store).unwrap();

        assert_eq!(
            store.secrets.len(),
            1,
            "TLS-referenced secret should be stored"
        );
        let stored = store
            .secrets
            .get(&NamespacedName {
                namespace: "default".to_string(),
                name: "tls-cert".to_string(),
            })
            .unwrap();
        assert_eq!(stored.data.get("key1").unwrap(), "value1");
    }

    #[test]
    fn test_cross_namespace_secret_reference() {
        let store = ConfigStore::new();
        // Gateway in "infra" ns references secret in "certs" ns
        let (gw_key, gw_state) = make_gateway_with_tls_ref("my-gw", "infra", "certs", "tls-cert");
        store.gateways.insert(gw_key, gw_state);

        let secret = make_secret("tls-cert", "certs");
        reconcile_inner(&secret, &store).unwrap();

        assert_eq!(
            store.secrets.len(),
            1,
            "cross-ns referenced secret should be stored"
        );
    }

    #[test]
    fn test_deleted_secret_removed_from_store() {
        let store = ConfigStore::new();

        // Pre-populate with a referenced secret
        let (gw_key, gw_state) =
            make_gateway_with_tls_ref("my-gw", "default", "default", "tls-cert");
        store.gateways.insert(gw_key, gw_state);
        let secret = make_secret("tls-cert", "default");
        reconcile_inner(&secret, &store).unwrap();
        assert_eq!(store.secrets.len(), 1);

        // Now the secret is deleted
        let mut deleted_secret = make_secret("tls-cert", "default");
        deleted_secret.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(1000).unwrap(),
            ));
        reconcile_inner(&deleted_secret, &store).unwrap();
        assert!(
            store.secrets.is_empty(),
            "deleted secret should be removed from store"
        );
    }

    #[test]
    fn test_same_namespace_different_name_stored() {
        // Secret scoping disabled -- all secrets stored regardless of references.
        let store = ConfigStore::new();
        let (gw_key, gw_state) =
            make_gateway_with_tls_ref("my-gw", "default", "default", "tls-cert");
        store.gateways.insert(gw_key, gw_state);

        let secret = make_secret("other-secret", "default");
        reconcile_inner(&secret, &store).unwrap();
        assert_eq!(store.secrets.len(), 1, "all secrets should be stored");
    }
}
