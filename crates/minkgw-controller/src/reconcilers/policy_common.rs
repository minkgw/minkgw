//! Policy conflict resolution (GEP-713), used by BackendTLSPolicy.
//!
//! Oldest creation timestamp wins, with namespace/name tiebreaking.
//! The generic `find_winner` works with any DashMap of types implementing
//! `PolicyState`. It is asked whenever the answer is needed: nothing is stored
//! that would depend on the order in which policies reconcile.

use crate::reconcilers::ReconcileError;
use crate::store::{ConfigStore, Event, NamespacedName, PolicyTargetKey};
use dashmap::DashMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta, Time};

/// Run a policy's store update and publish [`Event::Policy`] for each target it
/// has or had if the stored state changed (including appearing or
/// disappearing), so siblings on the same target re-evaluate their conflict
/// status. An unchanged reconcile publishes nothing, which is what stops
/// siblings re-triggering each other.
pub fn reconcile_publishing<S, F>(
    store: &ConfigStore,
    policies: &DashMap<NamespacedName, S>,
    kind: &'static str,
    meta: &ObjectMeta,
    reconcile: F,
) -> Result<Vec<Condition>, ReconcileError>
where
    S: PolicyState + PartialEq,
    F: FnOnce() -> Result<Vec<Condition>, ReconcileError>,
{
    let key = NamespacedName {
        namespace: meta.namespace.clone().unwrap_or_default(),
        name: meta.name.clone().unwrap_or_default(),
    };
    let before = policies.get(&key).map(|s| s.clone());
    let conditions = reconcile()?;
    let after = policies.get(&key).map(|s| s.clone());
    if before != after {
        let had = before.iter().flat_map(|s| s.targets());
        let has = after.as_ref().map_or(&[][..], |s| s.targets());
        let dropped = had.filter(|t| !has.contains(t));
        for t in has.iter().chain(dropped) {
            #[cfg(all(test, not(coverage)))]
            if crate::esr_model::mutations::policy_event_for_one_target_only()
                && has.first().is_some_and(|first| first != t)
            {
                continue;
            }
            store.publish(Event::Policy {
                kind,
                key: key.clone(),
                target: t.clone(),
            });
        }
    }
    Ok(conditions)
}

/// Remove a policy's state and TLS policy metrics, publishing [`Event::Policy`]
/// for its targets so siblings re-evaluate. Returns whether it was stored.
pub fn remove_policy<S: PolicyState>(
    store: &ConfigStore,
    kind: &'static str,
    policies: &DashMap<NamespacedName, S>,
    key: &NamespacedName,
) -> bool {
    crate::tls_policy::TLS_POLICY_METRICS.clear_owner_noncompliant(kind, &key.namespace, &key.name);
    let Some((_, gone)) = store.remove_and_notify(policies, key) else {
        return false;
    };
    for t in gone.targets() {
        store.publish(Event::Policy {
            kind,
            key: key.clone(),
            target: t.clone(),
        });
    }
    true
}

/// Trait implemented by all policy state structs in the ConfigStore.
///
/// Provides the common fields needed for conflict resolution: the targets and
/// the creation timestamp.
pub trait PolicyState: Clone {
    fn targets(&self) -> &[PolicyTargetKey];
    fn creation_timestamp(&self) -> &Option<Time>;
}

/// The policy that has `target`: of all that name it, the one with the oldest
/// creation timestamp, ties broken alphabetically by namespace/name. Whether a
/// policy is valid makes no difference, so an invalid one keeps its targets.
pub fn find_winner<S: PolicyState>(
    target: &PolicyTargetKey,
    policies: &DashMap<NamespacedName, S>,
) -> Option<NamespacedName> {
    policies
        .iter()
        .filter(|entry| entry.targets().contains(target))
        .map(|entry| (entry.key().clone(), entry.creation_timestamp().clone()))
        .reduce(|best, next| {
            if is_policy_winner(&best.1, &best.0, &next.1, &next.0) {
                best
            } else {
                next
            }
        })
        .map(|(key, _)| key)
}

/// Determines if the existing policy wins over a new policy targeting the same resource.
/// Oldest creation_timestamp wins; ties broken by namespace/name alphabetically.
pub fn is_policy_winner(
    existing_timestamp: &Option<Time>,
    existing_key: &NamespacedName,
    new_timestamp: &Option<Time>,
    new_key: &NamespacedName,
) -> bool {
    match (existing_timestamp, new_timestamp) {
        (Some(e), Some(n)) => {
            if e.0 == n.0 {
                existing_key.to_string() <= new_key.to_string()
            } else {
                e.0 < n.0
            }
        }
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => existing_key.to_string() <= new_key.to_string(),
    }
}
