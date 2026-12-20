//! Declarative ESR properties that complement the fresh-controller oracle
//! (MIP-0003 §2.3 & §7):
//! - Foreign status entries (`controllerName != CONTROLLER_NAME`) survive every
//!   controller status write on routes and `BackendTLSPolicy`.
//! - No `ConfigStore` entry refers to a parent that is absent from the store at
//!   a resting place.
//! - Compiling the resting `ConfigStore` yields the same `CompiledConfig`
//!   (including `config_fingerprint`) as compiling a fresh controller's store.

use serde_json::Value;

use super::api_server::{Cluster, ObjKey};
use crate::compiler::{compile_config_with_withheld, config_fingerprint};
use crate::reconcilers::CONTROLLER_NAME;
use crate::store::{ConfigStore, NamespacedName, ParentKind, ParentRefState};

fn status_list_field(resource: &str) -> Option<&'static str> {
    match resource {
        "httproutes" | "grpcroutes" | "tlsroutes" | "tcproutes" | "udproutes" => Some("parents"),
        "backendtlspolicies" => Some("ancestors"),
        _ => None,
    }
}

fn foreign_status_entries(obj: &Value, list_field: &str) -> Vec<Value> {
    obj["status"][list_field]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["controllerName"].as_str() != Some(CONTROLLER_NAME))
        .cloned()
        .collect()
}

/// Property 1: every `/status` write to a route or `BackendTLSPolicy` preserves
/// all foreign `controllerName` entries verbatim (including order/multiset).
pub(crate) fn check_foreign_status_preserved(
    before: &Cluster,
    after: &Cluster,
    writes: &[(ObjKey, Option<String>)],
) -> Result<(), String> {
    for (key, sub) in writes {
        if sub.as_deref() != Some("status") {
            continue;
        }
        let Some(list_field) = status_list_field(&key.0) else {
            continue;
        };
        let (Some(before_obj), Some(after_obj)) = (before.objects.get(key), after.objects.get(key))
        else {
            continue;
        };
        let before_foreign = foreign_status_entries(before_obj, list_field);
        let after_foreign = foreign_status_entries(after_obj, list_field);
        if before_foreign != after_foreign {
            return Err(format!(
                "FOREIGN STATUS: {}/{}/{} status.{list_field} changed foreign entries from {before_foreign:?} to {after_foreign:?}",
                key.0, key.1, key.2
            ));
        }
    }
    Ok(())
}

fn check_route_parents(
    kind: &str,
    key: &NamespacedName,
    parent_refs: &[ParentRefState],
    store: &ConfigStore,
) -> Result<(), String> {
    let mut any_known = false;
    for pref in parent_refs {
        let parent_key = NamespacedName {
            namespace: pref.gateway_namespace.clone(),
            name: pref.gateway_name.clone(),
        };
        let (known, accepted_parent) = match pref.parent_kind {
            ParentKind::Gateway => {
                let present = store.gateways.contains_key(&parent_key);
                (present, present)
            }
            ParentKind::ListenerSet => match store.listener_sets.get(&parent_key) {
                Some(ls) => (true, ls.accepted),
                None => (false, false),
            },
        };
        any_known |= known;
        if pref.accepted && !accepted_parent {
            return Err(format!(
                "DANGLING STORE PARENT: {kind} {}/{} has accepted parent {:?} {}/{} absent or unaccepted in store",
                key.namespace, key.name, pref.parent_kind, parent_key.namespace, parent_key.name
            ));
        }
    }
    if !any_known {
        return Err(format!(
            "DANGLING STORE PARENT: {kind} {}/{} remains in store with no known parent",
            key.namespace, key.name
        ));
    }
    Ok(())
}

/// Property 2: at a resting place, no stored route, `ListenerSet`, `Gateway`,
/// or Gateway-derived map entry references a parent that is absent from the store.
pub(crate) fn check_no_dangling_store_parents(store: &ConfigStore) -> Result<(), String> {
    for entry in store.http_routes.iter() {
        check_route_parents("HTTPRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.grpc_routes.iter() {
        check_route_parents("GRPCRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.tls_routes.iter() {
        check_route_parents("TLSRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.tcp_routes.iter() {
        check_route_parents("TCPRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.udp_routes.iter() {
        check_route_parents("UDPRoute", entry.key(), &entry.value().parent_refs, store)?;
    }
    for entry in store.listener_sets.iter() {
        let ls = entry.value();
        if ls.accepted && !store.gateways.contains_key(&ls.parent_gateway) {
            return Err(format!(
                "DANGLING STORE PARENT: accepted ListenerSet {}/{} references absent Gateway {}/{}",
                entry.key().namespace,
                entry.key().name,
                ls.parent_gateway.namespace,
                ls.parent_gateway.name
            ));
        }
    }
    for entry in store.gateways.iter() {
        let gw = entry.value();
        if !store
            .gateway_classes
            .contains_key(gw.gateway_class_name.as_str())
        {
            return Err(format!(
                "DANGLING STORE PARENT: Gateway {}/{} references absent GatewayClass '{}'",
                entry.key().namespace,
                entry.key().name,
                gw.gateway_class_name
            ));
        }
    }
    for entry in store.gateway_dataplane_service.iter() {
        if !store.gateways.contains_key(entry.key()) {
            return Err(format!(
                "DANGLING STORE PARENT: gateway_dataplane_service entry {}/{} has no Gateway in store",
                entry.key().namespace,
                entry.key().name
            ));
        }
    }
    for entry in store.gateway_tls.iter() {
        if !store.gateways.contains_key(entry.key()) {
            return Err(format!(
                "DANGLING STORE PARENT: gateway_tls entry {}/{} has no Gateway in store",
                entry.key().namespace,
                entry.key().name
            ));
        }
    }
    for entry in store.provisioned_gateways.iter() {
        if !store.gateways.contains_key(entry.key()) {
            return Err(format!(
                "DANGLING STORE PARENT: provisioned_gateways entry {}/{} has no Gateway in store",
                entry.key().namespace,
                entry.key().name
            ));
        }
    }
    Ok(())
}

fn canonicalize_compiled_config(config: &mut minkgw_types::CompiledConfig) {
    use prost::Message;

    config.backends.sort_by_key(|m| m.encode_to_vec());
    config.listeners.sort_by_key(|m| m.encode_to_vec());
    config.tcp_proxy_routes.sort_by_key(|m| m.encode_to_vec());
    config.udp_proxy_routes.sort_by_key(|m| m.encode_to_vec());
    config.tls_passthrough_listener_hostnames.sort();
    config
        .gateway_backend_tls
        .sort_by_key(|m| m.encode_to_vec());
    config
        .gateway_tls_crypto_policies
        .sort_by_key(|m| m.encode_to_vec());
}

/// Property 3: compiling the resting store produces the exact same
/// `CompiledConfig`, fingerprint, and withheld Gateway set as compiling a
/// fresh controller's store.
pub(crate) fn check_compiled_config_matches_fresh(
    resting_store: &ConfigStore,
    fresh_store: &ConfigStore,
) -> Result<(), String> {
    let (mut actual, actual_withheld_set) = compile_config_with_withheld(resting_store);
    actual.fingerprint = config_fingerprint(&actual);
    canonicalize_compiled_config(&mut actual);
    let mut actual_withheld: Vec<NamespacedName> = actual_withheld_set.into_iter().collect();
    actual_withheld.sort();

    let (mut expected, expected_withheld_set) = {
        let _fresh = super::mutations::with_compiling_fresh_oracle();
        compile_config_with_withheld(fresh_store)
    };
    expected.fingerprint = config_fingerprint(&expected);
    canonicalize_compiled_config(&mut expected);
    let mut expected_withheld: Vec<NamespacedName> = expected_withheld_set.into_iter().collect();
    expected_withheld.sort();

    if actual.fingerprint != expected.fingerprint
        || actual != expected
        || actual_withheld != expected_withheld
    {
        return Err(format!(
            "COMPILED CONFIG MISMATCH:\n--- resting store compiled (fp={:#x}, withheld={actual_withheld:?}):\n{actual:?}\n--- fresh store compiled (fp={:#x}, withheld={expected_withheld:?}):\n{expected:?}",
            actual.fingerprint, expected.fingerprint
        ));
    }
    Ok(())
}
