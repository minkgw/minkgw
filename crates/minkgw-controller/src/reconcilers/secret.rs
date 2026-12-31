//! Secret reconciler.
//!
//! Caches Secret data so Gateway listeners (certificateRefs) and the Gateway
//! backend client certificate can be resolved at compile time. A TLS pair is
//! validated once, when it arrives, and the verdict is stored with it. When a
//! Secret changes, triggers recompilation so listeners pick up new certificates.

use super::{ReconcileContext, ReconcileError};
use crate::store::{ConfigStore, NamespacedName, SecretState};
use crate::tls_policy::LKG_SECRET_NAME;
use k8s_openapi::api::core::v1::Secret;
use kube::runtime::controller::Action;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Leave out what nothing reads. A cluster has many Secrets that are not for
/// minkgw, and some are large, such as the releases of Helm.
pub fn trim(secret: &mut Secret, controller_namespace: &str) {
    let metadata = &mut secret.metadata;
    metadata.managed_fields = None;
    // `kubectl apply` keeps a copy of the whole Secret in one.
    metadata.annotations = None;
    // The keys of the controller's own one are the names of GatewayClasses.
    if metadata.name.as_deref() == Some(LKG_SECRET_NAME)
        && metadata.namespace.as_deref() == Some(controller_namespace)
    {
        return;
    }
    let is_read = |key: &str| matches!(key, "tls.crt" | "tls.key");
    if let Some(data) = &mut secret.data {
        data.retain(|key, _| is_read(key));
    }
}

/// Core reconciliation logic (pure store manipulation, no async I/O).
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

    // Store all secrets, although `trim` leaves most without data. The F-4 scoping (only store referenced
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
    // A statement of its own, so that the map guard is dropped before a new
    // pair is validated.
    let known = store.secrets.get(&key).and_then(|s| s.verdict_for(&data));
    let state = SecretState::from_secret(data, known);
    let data_changed = store.insert_and_notify(&store.secrets, key.clone(), state);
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
