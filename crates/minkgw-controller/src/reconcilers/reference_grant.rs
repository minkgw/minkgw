//! ReferenceGrant watcher that stores grant state and triggers route re-reconciliation.
//!
//! When a ReferenceGrant is created/updated/deleted, it is stored in (or removed from)
//! ConfigStore.reference_grants; the compiler is woken and `Event::ReferenceGrant`
//! re-runs the routes and Gateways that reach into the grant's namespace.

use super::{ReconcileContext, ReconcileError};
use crate::gateway_types::ReferenceGrant;
use crate::store::{
    Event, NamespacedName, ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo,
};
use kube::runtime::controller::Action;
use std::sync::Arc;

/// Core reconciliation logic for ReferenceGrant resources.
/// Separated from the async function for unit testability without a kube Client.
pub fn reconcile_reference_grant_inner(
    grant: &ReferenceGrant,
    store: &crate::store::ConfigStore,
) -> Result<(), ReconcileError> {
    let name = grant
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = grant
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    // Check for deletion -- if deletion_timestamp is set, remove from store
    if grant.metadata.deletion_timestamp.is_some() {
        store.evict_reference_grant(&key);
        return Ok(());
    }

    // Convert CRD from/to entries to store state
    let from: Vec<ReferenceGrantFrom> = grant
        .spec
        .from
        .iter()
        .map(|f| ReferenceGrantFrom {
            group: f.group.clone(),
            kind: f.kind.clone(),
            namespace: f.namespace.clone(),
        })
        .collect();

    let to: Vec<ReferenceGrantTo> = grant
        .spec
        .to
        .iter()
        .map(|t| ReferenceGrantTo {
            group: t.group.clone(),
            kind: t.kind.clone(),
            name: t.name.clone(),
        })
        .collect();

    let state = ReferenceGrantState {
        namespace: namespace.to_string(),
        from,
        to,
    };

    if store.insert_and_notify(&store.reference_grants, key, state) {
        store.publish(Event::ReferenceGrant {
            namespace: namespace.to_string(),
        });
    }

    Ok(())
}

/// Main reconcile function for ReferenceGrant resources.
pub async fn reconcile_reference_grant(
    grant: Arc<ReferenceGrant>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    reconcile_reference_grant_inner(&grant, &ctx.store)?;
    Ok(Action::await_change())
}
