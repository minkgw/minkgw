//! Declarative ESR properties that complement the fresh-controller oracle
//! (MIP-0003 §2.3 & §7):
//! - Foreign status entries (`controllerName != CONTROLLER_NAME`) survive every
//!   controller status write on routes and `BackendTLSPolicy`.
//! - No `ConfigStore` entry refers to a parent that is absent from the store at
//!   a resting place.
//! - At a resting place every watch has delivered its initial LIST and all later
//!   events, whatever the objects in the cluster are.
//! - Compiling the resting `ConfigStore` yields the same `CompiledConfig`
//!   (including `config_fingerprint`) as compiling a fresh controller's store.
//! - The compiled config sends a listener's TCP, UDP and TLS connections only
//!   to a Service that a route the listener admits names and may use, judged
//!   from the store that was compiled.
//! - A `ListenerSet` is accepted at a resting place only if its Gateway's
//!   `allowedListeners` admit its namespace, judged from the cluster.
//! - The compiled config reaches every Service that a `BackendTLSPolicy` in the
//!   cluster targets over TLS, as the policy with precedence says, or not at all
//!   if that one has no valid CA, at a resting place.
//! - The compiled config dials the endpoints of a Service port that the
//!   Service's EndpointSlices in the cluster give it, at a resting place.
//! - A Service or EndpointSlice step that changes the compiled config wakes the
//!   compiler.
//! - Condition `lastTransitionTime` stays unchanged for unchanged `(scope,
//!   type, status)` conditions and advances appropriately on transitions and
//!   newly added conditions across every controller `/status` write.
//! - Every Gateway `/status` write with `Programmed=True` also has an address.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::api_server::{Cluster, Kind, ObjKey};
use super::scheduler::{Sim, Step};
use crate::compiler::{compile_config, compile_config_with_withheld, config_fingerprint};
use crate::reconcilers::http_route::namespace_allowed;
use crate::reconcilers::{CONTROLLER_NAME, is_reference_allowed};
use crate::store::{
    BackendRefState, ConfigStore, ListenerState, NamespacedName, ParentKind, ParentRefState,
    RouteKind,
};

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

/// The key Secret that a Deployment's old pods mount stays until they are
/// replaced: without it, they could not start again.
pub(crate) fn check_mounted_key_kept(before: &Sim, after: &Sim) -> Result<(), String> {
    let has_key = |sim: &Sim, key: &ObjKey| {
        let secret = sim.cluster.objects.get(key);
        secret.is_some_and(|s| s["data"]["tls.key"].is_string())
    };
    for (_, namespace, name) in after.unfinished_rollouts() {
        let secret = ("secrets".into(), namespace, name);
        if has_key(before, &secret) && !has_key(after, &secret) {
            return Err(format!(
                "MOUNTED KEY: Secret {}/{} is withdrawn before the rollout has finished",
                secret.1, secret.2
            ));
        }
    }
    Ok(())
}

/// Every Gateway `/status` write that leaves it `Programmed=True` also leaves it
/// an address: who waits for the condition reads the address next (#137).
pub(crate) fn check_programmed_has_address(
    after: &Cluster,
    writes: &[(ObjKey, Option<String>)],
) -> Result<(), String> {
    for (key, sub) in writes {
        if key.0 != "gateways" || sub.as_deref() != Some("status") {
            continue;
        }
        let Some(status) = after.objects.get(key).map(|gw| &gw["status"]) else {
            continue;
        };
        let mut conditions = status["conditions"].as_array().into_iter().flatten();
        let programmed = conditions.any(|c| c["type"] == "Programmed" && c["status"] == "True");
        let has_address = status["addresses"]
            .as_array()
            .is_some_and(|a| !a.is_empty());
        if programmed && !has_address {
            return Err(format!(
                "PROGRAMMED WITHOUT ADDRESS: {}/{}/{} has status {status}",
                key.0, key.1, key.2
            ));
        }
    }
    Ok(())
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
                Some(ls) => (store.gateways.contains_key(&ls.parent_gateway), ls.accepted),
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

/// Where a compiled entry sends the connections of one listener.
struct L4Target<'a> {
    kind: RouteKind,
    gateway: NamespacedName,
    listener: &'a str,
    listener_port: u32,
    backend_namespace: &'a str,
    backend_name: &'a str,
    backend_port: u32,
}

/// What a stored TCPRoute, UDPRoute or TLSRoute contributes to a compile.
struct L4Source {
    namespace: String,
    parent_refs: Vec<ParentRefState>,
    backend_refs: Vec<BackendRefState>,
}

fn l4_sources(store: &ConfigStore, kind: RouteKind) -> Vec<L4Source> {
    let l4 = |routes: &dashmap::DashMap<NamespacedName, crate::store::L4RouteState>| {
        routes
            .iter()
            .map(|r| L4Source {
                namespace: r.namespace.clone(),
                parent_refs: r.parent_refs.clone(),
                backend_refs: r.backend_refs.clone(),
            })
            .collect()
    };
    match kind {
        RouteKind::Tcp => l4(&store.tcp_routes),
        RouteKind::Udp => l4(&store.udp_routes),
        RouteKind::Tls => store
            .tls_routes
            .iter()
            .map(|r| L4Source {
                namespace: r.namespace.clone(),
                parent_refs: r.parent_refs.clone(),
                backend_refs: r.backend_refs.clone(),
            })
            .collect(),
        RouteKind::Http | RouteKind::Grpc => Vec::new(),
    }
}

/// Whether `parent_ref` of a route in `route_namespace` addresses the target's
/// listener and that listener's `allowedRoutes` admit the namespace. `Same`
/// means the namespace of the Gateway or ListenerSet that owns the listener.
fn listener_admits(
    store: &ConfigStore,
    target: &L4Target<'_>,
    parent_ref: &ParentRefState,
    route_namespace: &str,
) -> bool {
    let parent = NamespacedName {
        namespace: parent_ref.gateway_namespace.clone(),
        name: parent_ref.gateway_name.clone(),
    };
    let listeners: Vec<ListenerState> = match parent_ref.parent_kind {
        ParentKind::Gateway if parent == target.gateway => store
            .gateways
            .get(&parent)
            .map(|gw| gw.listeners.clone())
            .unwrap_or_default(),
        ParentKind::Gateway => Vec::new(),
        ParentKind::ListenerSet => store
            .listener_sets
            .get(&parent)
            .filter(|ls| ls.parent_gateway == target.gateway)
            .map(|ls| ls.listeners.clone())
            .unwrap_or_default(),
    };
    let labels = store.cached_namespace_labels(route_namespace);
    listeners.iter().any(|l| {
        l.name == target.listener
            && u32::from(l.port) == target.listener_port
            && parent_ref
                .section_name
                .as_deref()
                .is_none_or(|section| section == l.name)
            && parent_ref.port.is_none_or(|port| port == l.port)
            && namespace_allowed(
                &l.allowed_routes,
                route_namespace,
                &parent.namespace,
                labels.as_ref(),
            )
    })
}

/// Property 5: the compiled config sends a listener's TCP, UDP and TLS
/// connections only to a Service that a route the listener admits names and
/// may use: the route is in the Service's namespace or a ReferenceGrant covers
/// it. Both are judged from the store that was compiled, so the property holds
/// in every state, not only at rest: a listener that stops admitting a
/// namespace and a grant that is deleted take effect with the store, before
/// the route reconciles again.
pub(crate) fn check_l4_backends_permitted(store: &ConfigStore) -> Result<(), String> {
    let config = compile_config(store);
    let proxied = [
        (RouteKind::Tcp, &config.tcp_proxy_routes),
        (RouteKind::Udp, &config.udp_proxy_routes),
    ]
    .into_iter()
    .flat_map(|(kind, routes)| {
        routes.iter().flat_map(move |route| {
            route.backends.iter().map(move |backend| L4Target {
                kind,
                gateway: NamespacedName {
                    namespace: route.gateway_namespace.clone(),
                    name: route.gateway_name.clone(),
                },
                listener: &route.listener_name,
                listener_port: route.listener_port,
                backend_namespace: &backend.service_namespace,
                backend_name: &backend.service_name,
                backend_port: backend.port,
            })
        })
    });
    let tls = config.tls_passthrough_routes.iter().map(|route| L4Target {
        kind: RouteKind::Tls,
        gateway: NamespacedName {
            namespace: route.gateway_namespace.clone(),
            name: route.gateway_name.clone(),
        },
        listener: &route.listener_name,
        listener_port: route.listener_port,
        backend_namespace: &route.backend_namespace,
        backend_name: &route.backend_service,
        backend_port: route.backend_port,
    });
    for target in proxied.chain(tls).filter(|t| !t.backend_name.is_empty()) {
        let permitted = l4_sources(store, target.kind).iter().any(|route| {
            route.backend_refs.iter().any(|b| {
                b.namespace == target.backend_namespace
                    && b.name == target.backend_name
                    && u32::from(b.port) == target.backend_port
            }) && is_reference_allowed(
                &store.reference_grants,
                &route.namespace,
                target.kind.kind(),
                target.backend_namespace,
                "Service",
                Some(target.backend_name),
            ) && route
                .parent_refs
                .iter()
                .filter(|parent_ref| parent_ref.accepted)
                .any(|parent_ref| listener_admits(store, &target, parent_ref, &route.namespace))
        });
        if !permitted {
            return Err(format!(
                "L4 BACKEND NOT PERMITTED: listener {} (port {}) of Gateway {}/{} sends {} connections to Service {}/{}:{}, which no route that the listener admits names and may use",
                target.listener,
                target.listener_port,
                target.gateway.namespace,
                target.gateway.name,
                target.kind.kind(),
                target.backend_namespace,
                target.backend_name,
                target.backend_port,
            ));
        }
    }
    Ok(())
}

/// Whether `labels` meet a `LabelSelector`, restated from the Kubernetes API.
fn selector_matches(selector: &Value, labels: &Value) -> bool {
    let equal = selector["matchLabels"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(key, value)| labels[key] == *value);
    let expressions = selector["matchExpressions"].as_array();
    equal
        && expressions.into_iter().flatten().all(|expression| {
            let label = &labels[expression["key"].as_str().unwrap_or_default()];
            let listed = expression["values"]
                .as_array()
                .is_some_and(|values| values.contains(label));
            match expression["operator"].as_str() {
                Some("In") => listed,
                Some("NotIn") => !listed,
                Some("Exists") => !label.is_null(),
                Some("DoesNotExist") => label.is_null(),
                _ => false,
            }
        })
}

/// Whether a `LabelSelector` asks for anything.
fn selector_asks(selector: &Value) -> bool {
    let labels = selector["matchLabels"].as_object();
    let expressions = selector["matchExpressions"].as_array();
    labels.is_some_and(|l| !l.is_empty()) || expressions.is_some_and(|e| !e.is_empty())
}

/// Property 6: at a resting place, an accepted `ListenerSet` has a Gateway whose
/// `allowedListeners` admit its namespace. Both are read from the cluster,
/// because the store may have lost part of what the Gateway asks for. A
/// selector that is missing or empty admits nobody.
pub(crate) fn check_listener_sets_permitted(
    cluster: &Cluster,
    store: &ConfigStore,
) -> Result<(), String> {
    let object = |resource: &str, namespace: &str, name: &str| {
        let key = (resource.into(), namespace.into(), name.into());
        cluster.objects.get(&key)
    };
    for set in store.listener_sets.iter().filter(|set| set.accepted) {
        let (namespace, parent) = (&set.namespace, &set.parent_gateway);
        let admitted = object("gateways", &parent.namespace, &parent.name).is_some_and(|gw| {
            let allowed = &gw["spec"]["allowedListeners"]["namespaces"];
            match allowed["from"].as_str() {
                Some("All") => true,
                Some("Same") => *namespace == parent.namespace,
                Some("Selector") => {
                    let selector = &allowed["selector"];
                    selector_asks(selector)
                        && object("namespaces", "", namespace)
                            .is_some_and(|ns| selector_matches(selector, &ns["metadata"]["labels"]))
                }
                _ => false,
            }
        });
        if !admitted {
            return Err(format!(
                "LISTENERSET NOT PERMITTED: Gateway {}/{} does not admit namespace {namespace}, but its ListenerSet {} is accepted",
                parent.namespace, parent.name, set.name
            ));
        }
    }
    Ok(())
}

/// Property 7: at a resting place, the compiled config reaches a Service that
/// a `BackendTLSPolicy` targets as the policy with precedence says: one that
/// names the port's section before one for the whole Service, then the oldest,
/// then the first by name. TLS is for that policy's hostname, and marked invalid
/// exactly if none of its CA ConfigMaps has a certificate. All of it is read
/// from the cluster, because a target that the store lost would otherwise go
/// unnoticed: a fresh controller loses it as well.
pub(crate) fn check_backend_tls_applied(
    cluster: &Cluster,
    store: &ConfigStore,
) -> Result<(), String> {
    let object = |resource: &str, namespace: &str, name: &str| {
        let key = (resource.into(), namespace.into(), name.into());
        cluster.objects.get(&key)
    };
    let policies = || {
        cluster.objects.iter().filter(|(key, object)| {
            key.0 == "backendtlspolicies" && object["metadata"]["deletionTimestamp"].is_null()
        })
    };
    for backend in &compile_config(store).backends {
        let (namespace, name) = (&backend.service_namespace, &backend.service_name);
        let service = object("services", namespace, name);
        let port_name = service
            .and_then(|s| s["spec"]["ports"].as_array())
            .and_then(|ports| ports.iter().find(|p| p["port"] == backend.port))
            .and_then(|port| port["name"].as_str());
        // Whether the best of its matching targets is less specific, its age
        // and its name order the policies.
        let winner = policies()
            .filter(|(key, _)| key.1 == *namespace)
            .filter_map(|(key, policy)| {
                let targets = policy["spec"]["targetRefs"].as_array()?.iter();
                let unspecific = targets
                    .filter(|t| t["group"].as_str().unwrap_or_default().is_empty())
                    .filter(|t| t["kind"] == "Service" && t["name"] == name.as_str())
                    .filter_map(|t| match t["sectionName"].as_str() {
                        None => Some(true),
                        section => (section == port_name).then_some(false),
                    })
                    .min()?;
                let created = policy["metadata"]["creationTimestamp"].as_str();
                Some((
                    (unspecific, created, key.2.as_str()),
                    &policy["spec"]["validation"],
                ))
            })
            .min_by_key(|(order, _)| *order);
        let expected = winner.map(|(_, validation)| {
            let refs = validation["caCertificateRefs"].as_array();
            let valid = refs.into_iter().flatten().any(|r| {
                let name = r["name"].as_str().unwrap_or_default();
                let ca = object("configmaps", namespace, name);
                ca.is_some_and(|ca| ca["data"]["ca.crt"].as_str().is_some_and(|c| !c.is_empty()))
            });
            (validation["hostname"].as_str().unwrap_or_default(), !valid)
        });
        let applied = backend.backend_tls.as_ref();
        let compiled = applied.map(|tls| (tls.hostname.as_str(), tls.invalid));
        if compiled != expected {
            return Err(format!(
                "BACKEND TLS NOT APPLIED: Service {namespace}/{name}:{} compiles to {compiled:?} (hostname, invalid), but its policies ask for {expected:?}",
                backend.port
            ));
        }
    }
    Ok(())
}

/// Property 8: at a resting place, the compiled endpoints of a Service port are
/// the ready ones of the EndpointSlice ports with its name, each at the number
/// that its slice says. If there are none and `targetPort` is not a name, they
/// are those at that number. It is read from the cluster, because a fresh
/// controller resolves a port in the same wrong way.
pub(crate) fn check_backend_endpoints(
    cluster: &Cluster,
    store: &ConfigStore,
) -> Result<(), String> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    for backend in &compile_config(store).backends {
        let (namespace, name) = (&backend.service_namespace, &backend.service_name);
        let key = ("services".into(), namespace.clone(), name.clone());
        let Some(service) = cluster.objects.get(&key) else {
            if !backend.endpoints.is_empty() {
                return Err(format!(
                    "WRONG ENDPOINTS: {namespace}/{name} is no Service, but {:?} are dialled",
                    backend.endpoints
                ));
            }
            continue;
        };
        let ports = service["spec"]["ports"].as_array().into_iter().flatten();
        let port = ports.clone().find(|p| p["port"] == backend.port);
        // (name of the slice port, its number, address)
        let mut ready = BTreeSet::new();
        for (key, slice) in &cluster.objects {
            let meta = &slice["metadata"];
            let owners = meta["ownerReferences"].as_array();
            let foreign = owners
                .into_iter()
                .flatten()
                .any(|o| o["kind"] == "Service" && o["uid"] != service["metadata"]["uid"]);
            if key.0 != "endpointslices"
                || key.1 != *namespace
                || meta["labels"]["kubernetes.io/service-name"] != name.as_str()
                || !meta["deletionTimestamp"].is_null()
                || foreign
            {
                continue;
            }
            let endpoints = slice["endpoints"].as_array().into_iter().flatten();
            for endpoint in endpoints.filter(|e| e["conditions"]["ready"] != false) {
                for address in endpoint["addresses"].as_array().into_iter().flatten() {
                    for port in slice["ports"].as_array().into_iter().flatten() {
                        let number = port["port"].as_u64().unwrap_or_default();
                        ready.insert((text(&port["name"]), number, text(address)));
                    }
                }
            }
        }
        let having = |wanted: &dyn Fn(&str, u64) -> bool| -> BTreeSet<String> {
            let found = ready
                .iter()
                .filter(|(name, number, _)| wanted(name, *number));
            found
                .map(|(_, number, ip)| format!("{ip}:{number}"))
                .collect()
        };
        let mut expected = BTreeSet::new();
        if let Some(port) = port {
            let port_name = text(&port["name"]);
            expected = having(&|name, _| name == port_name);
            let target = &port["targetPort"];
            if expected.is_empty() && !target.is_string() {
                let target = target.as_u64().unwrap_or(backend.port.into());
                expected = having(&|_, number| number == target);
            }
        }
        let endpoints = backend.endpoints.iter();
        let compiled: BTreeSet<String> = endpoints
            .map(|e| format!("{}:{}", e.address, e.port))
            .collect();
        if compiled != expected {
            return Err(format!(
                "WRONG ENDPOINTS: Service {namespace}/{name}:{} compiles to {compiled:?}, but its EndpointSlices give {expected:?}",
                backend.port
            ));
        }
    }
    Ok(())
}

/// Property 9: a step that changes the compiled config wakes the compiler. The
/// other properties compile the store themselves, so they cannot tell that
/// nobody else would.
pub(crate) fn check_compiler_woken(
    before: &ConfigStore,
    after: &ConfigStore,
) -> Result<(), String> {
    if after.dirty.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let compiled = |store| {
        let mut config = compile_config(store);
        canonicalize_compiled_config(&mut config);
        config
    };
    let (old, new) = (compiled(before), compiled(after));
    if old != new {
        return Err(format!(
            "COMPILER NOT WOKEN: the backends change from {:?} to {:?}",
            old.backends, new.backends
        ));
    }
    Ok(())
}

/// Property 10: at a resting place, the watch of every kind in the scenario has
/// delivered its initial LIST and all later events. A fresh controller can be stuck
/// in the same way, so the comparison with one does not show it.
pub(crate) fn check_watches_ready(sim: &Sim) -> Result<(), String> {
    let waiting = sim
        .cluster
        .watch
        .iter()
        .filter(|(kind, events)| sim.kinds.contains_key(kind) && !events.is_empty());
    let waiting: Vec<Kind> = waiting.map(|(kind, _)| *kind).collect();
    if sim.listing.is_empty() && waiting.is_empty() {
        return Ok(());
    }
    let listing: Vec<_> = sim.listing.keys().collect();
    Err(format!(
        "WATCH NOT READY: events wait for {waiting:?}, and the initial LIST of {listing:?} is not complete"
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedRef {
    group: String,
    kind: String,
    namespace: String,
    name: String,
    section_name: Option<String>,
    port: Option<i64>,
}

fn normalize_ref(val: &Value, default_ns: &str) -> NormalizedRef {
    let norm_str = |key: &str, default: &str| {
        val.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    };
    let section_name = val
        .get("sectionName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    NormalizedRef {
        group: norm_str("group", "gateway.networking.k8s.io"),
        kind: norm_str("kind", "Gateway"),
        namespace: norm_str("namespace", default_ns),
        name: val
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        section_name,
        port: val.get("port").and_then(Value::as_i64),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ConditionScope {
    TopLevel,
    Listener(String),
    Parent {
        controller_name: String,
        parent_ref: NormalizedRef,
    },
    Ancestor {
        controller_name: String,
        ancestor_ref: NormalizedRef,
    },
}

type ConditionMap = BTreeMap<(ConditionScope, String), (Option<String>, Option<String>)>;

fn record_conditions(out: &mut ConditionMap, scope: ConditionScope, conds: Option<&Value>) {
    let Some(arr) = conds.and_then(Value::as_array) else {
        return;
    };
    for c in arr {
        let Some(ty) = c.get("type").and_then(Value::as_str) else {
            continue;
        };
        let status = c.get("status").and_then(Value::as_str).map(str::to_string);
        let ltt = c
            .get("lastTransitionTime")
            .and_then(Value::as_str)
            .map(str::to_string);
        out.insert((scope.clone(), ty.to_string()), (status, ltt));
    }
}

fn extract_conditions(obj: &Value, default_ns: &str) -> ConditionMap {
    let mut out = ConditionMap::new();
    let Some(status) = obj.get("status") else {
        return out;
    };
    record_conditions(&mut out, ConditionScope::TopLevel, status.get("conditions"));
    if let Some(listeners) = status.get("listeners").and_then(Value::as_array) {
        for l in listeners {
            let name = l
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            record_conditions(
                &mut out,
                ConditionScope::Listener(name),
                l.get("conditions"),
            );
        }
    }
    if let Some(parents) = status.get("parents").and_then(Value::as_array) {
        for p in parents {
            let controller_name = p
                .get("controllerName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let parent_ref = normalize_ref(&p["parentRef"], default_ns);
            record_conditions(
                &mut out,
                ConditionScope::Parent {
                    controller_name,
                    parent_ref,
                },
                p.get("conditions"),
            );
        }
    }
    if let Some(ancestors) = status.get("ancestors").and_then(Value::as_array) {
        for a in ancestors {
            let controller_name = a
                .get("controllerName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let ancestor_ref = normalize_ref(&a["ancestorRef"], default_ns);
            record_conditions(
                &mut out,
                ConditionScope::Ancestor {
                    controller_name,
                    ancestor_ref,
                },
                a.get("conditions"),
            );
        }
    }
    out
}

/// Expected `lastTransitionTime` values for newly added or transitioned
/// conditions during a single `/status` write.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExpectedConditionTimes {
    /// Expected stamp for new/transitioned TopLevel, Parent, and Ancestor conditions.
    pub(crate) top_level: k8s_openapi::jiff::Timestamp,
    /// Expected stamp for new/transitioned Listener conditions.
    pub(crate) listener: k8s_openapi::jiff::Timestamp,
}

impl ExpectedConditionTimes {
    pub(crate) fn uniform(ts: k8s_openapi::jiff::Timestamp) -> Self {
        Self {
            top_level: ts,
            listener: ts,
        }
    }
}

/// Verify Kubernetes `metav1.Condition.lastTransitionTime` semantics for one
/// object across a single server-mutating reconcile step:
/// - Unchanged `(scope, type, status)` must keep its exact prior timestamp.
/// - Transitioned `status` must receive the expected stage timestamp (distinct
///   from prior).
/// - Newly added conditions must receive the expected stage timestamp.
pub(crate) fn check_object_condition_transition_times(
    key: &ObjKey,
    before_obj: &Value,
    after_obj: &Value,
    expected: ExpectedConditionTimes,
) -> Result<(), String> {
    if before_obj["metadata"]["uid"] != after_obj["metadata"]["uid"] {
        return Ok(());
    }
    let top_ts_str = expected.top_level.to_string();
    let listener_ts_str = expected.listener.to_string();
    let before_map = extract_conditions(before_obj, &key.1);
    let after_map = extract_conditions(after_obj, &key.1);
    for ((scope, cond_type), (after_status, after_ltt)) in &after_map {
        let Some(after_ltt_str) = after_ltt.as_deref().filter(|s| !s.is_empty()) else {
            return Err(format!(
                "{} {}/{}: {scope:?} condition {cond_type} missing lastTransitionTime",
                key.0, key.1, key.2
            ));
        };
        let expected_ts = match scope {
            ConditionScope::Listener(_) => listener_ts_str.as_str(),
            ConditionScope::TopLevel
            | ConditionScope::Parent { .. }
            | ConditionScope::Ancestor { .. } => top_ts_str.as_str(),
        };
        if let Some((before_status, before_ltt)) =
            before_map.get(&(scope.clone(), cond_type.clone()))
        {
            if before_status == after_status {
                if after_ltt != before_ltt {
                    return Err(format!(
                        "{} {}/{}: {scope:?} condition {cond_type} (status={after_status:?}) changed lastTransitionTime from {before_ltt:?} to {after_ltt:?}",
                        key.0, key.1, key.2
                    ));
                }
            } else if after_ltt_str != expected_ts || after_ltt == before_ltt {
                return Err(format!(
                    "{} {}/{}: {scope:?} condition {cond_type} transitioned {before_status:?} -> {after_status:?} with lastTransitionTime={after_ltt:?} (prior={before_ltt:?}, expected {expected_ts})",
                    key.0, key.1, key.2
                ));
            }
        } else if after_ltt_str != expected_ts {
            return Err(format!(
                "{} {}/{}: new {scope:?} condition {cond_type} has lastTransitionTime={after_ltt:?} (expected {expected_ts})",
                key.0, key.1, key.2
            ));
        }
    }
    Ok(())
}

/// Property 4: verify `lastTransitionTime` preservation and freshness across
/// every `/status` write issued by `Step::Reconcile` or `Step::Continue`.
pub(crate) fn check_condition_transition_times(
    step: &Step,
    before: &Sim,
    after: &Sim,
    writes: &[(ObjKey, Option<String>)],
) -> Result<(), String> {
    use super::scheduler::{GatewayClassStage, GatewayStage, InFlightReconcile};

    let step_ts = super::scheduler::model_timestamp(before.cluster.rv);
    let expected = match step {
        Step::Continue(Kind::Gateway, key) => {
            match before.in_flight.get(&(Kind::Gateway, key.clone())) {
                Some(InFlightReconcile::Gateway {
                    stage:
                        GatewayStage::StatusPatch {
                            prepared_ts,
                            post_ts,
                            ..
                        },
                    ..
                }) => ExpectedConditionTimes {
                    top_level: *post_ts,
                    listener: *prepared_ts,
                },
                _ => ExpectedConditionTimes::uniform(step_ts),
            }
        }
        Step::Continue(Kind::GatewayClass, key) => {
            match before.in_flight.get(&(Kind::GatewayClass, key.clone())) {
                Some(InFlightReconcile::GatewayClass {
                    stage: GatewayClassStage::StatusPatch { eval_ts, .. },
                    ..
                }) => ExpectedConditionTimes::uniform(*eval_ts),
                _ => ExpectedConditionTimes::uniform(step_ts),
            }
        }
        _ => ExpectedConditionTimes::uniform(step_ts),
    };
    let mut seen: BTreeSet<&ObjKey> = BTreeSet::new();
    for (key, sub) in writes {
        if sub.as_deref() != Some("status") || !seen.insert(key) {
            continue;
        }
        let (Some(before_obj), Some(after_obj)) = (
            before.cluster.objects.get(key),
            after.cluster.objects.get(key),
        ) else {
            continue;
        };
        check_object_condition_transition_times(key, before_obj, after_obj, expected)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn check_object_condition_transition_times_verifies_all_scopes_and_rules() {
        let t1_str = "2026-01-01T00:00:01Z";
        let t2_str = "2026-01-01T00:00:02Z";
        let t3_str = "2026-01-01T00:00:03Z";
        let t2: k8s_openapi::jiff::Timestamp = t2_str.parse().unwrap();
        let t3: k8s_openapi::jiff::Timestamp = t3_str.parse().unwrap();
        let gw_key: ObjKey = ("gateways".into(), "infra".into(), "gw".into());
        let rt_key: ObjKey = ("tcproutes".into(), "apps".into(), "r".into());
        let pol_key: ObjKey = ("backendtlspolicies".into(), "apps".into(), "p".into());

        // Top-level + listener: unchanged keeps t1, flipped gets t2, new gets t2 -> Ok.
        let gw_before = json!({
            "metadata": { "uid": "u1" },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str },
                    { "type": "Programmed", "status": "False", "lastTransitionTime": t1_str }
                ],
                "listeners": [{
                    "name": "http",
                    "conditions": [
                        { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }
                    ]
                }]
            }
        });
        let gw_after_ok = json!({
            "metadata": { "uid": "u1" },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str },
                    { "type": "Programmed", "status": "True", "lastTransitionTime": t2_str },
                    { "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t2_str }
                ],
                "listeners": [{
                    "name": "http",
                    "conditions": [
                        { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }
                    ]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_after_ok,
                ExpectedConditionTimes::uniform(t2),
            )
            .is_ok()
        );

        // Split-API Gateway: listener conditions stamped at prepared_ts (t2),
        // top-level conditions stamped at post_ts (t3), even when PATCH runs at t4.
        let split_expected = ExpectedConditionTimes {
            top_level: t3,
            listener: t2,
        };
        let gw_split_ok = json!({
            "metadata": { "uid": "u1" },
            "status": {
                "conditions": [
                    { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str },
                    { "type": "Programmed", "status": "True", "lastTransitionTime": t3_str },
                    { "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t3_str }
                ],
                "listeners": [{
                    "name": "http",
                    "conditions": [
                        { "type": "Accepted", "status": "True", "lastTransitionTime": t1_str },
                        { "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t2_str }
                    ]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_split_ok,
                split_expected,
            )
            .is_ok()
        );

        // Negative: new listener condition stamped earlier than preparation (t1 < t2) -> Err.
        let mut gw_split_old_listener = gw_split_ok.clone();
        gw_split_old_listener["status"]["listeners"][0]["conditions"][1]["lastTransitionTime"] =
            json!(t1_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_split_old_listener,
                split_expected,
            )
            .unwrap_err()
            .contains("Listener")
        );

        // Negative: new top-level condition stamped earlier than post (t2 < t3) -> Err.
        let mut gw_split_old_top = gw_split_ok.clone();
        gw_split_old_top["status"]["conditions"][2]["lastTransitionTime"] = json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_split_old_top,
                split_expected,
            )
            .unwrap_err()
            .contains("ResolvedRefs")
        );

        // Unchanged top-level condition resetting timestamp -> Err.
        let mut gw_bad_reset = gw_after_ok.clone();
        gw_bad_reset["status"]["conditions"][0]["lastTransitionTime"] = json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_reset,
                ExpectedConditionTimes::uniform(t2),
            )
            .unwrap_err()
            .contains("Accepted")
        );

        // Flipped condition keeping stale timestamp -> Err.
        let mut gw_bad_stale = gw_after_ok.clone();
        gw_bad_stale["status"]["conditions"][1]["lastTransitionTime"] = json!(t1_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_stale,
                ExpectedConditionTimes::uniform(t2),
            )
            .unwrap_err()
            .contains("Programmed")
        );

        // New condition stamped with stale timestamp -> Err.
        let mut gw_bad_new = gw_after_ok.clone();
        gw_bad_new["status"]["conditions"][2]["lastTransitionTime"] = json!(t1_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_new,
                ExpectedConditionTimes::uniform(t2),
            )
            .unwrap_err()
            .contains("ResolvedRefs")
        );

        // Unchanged listener condition resetting timestamp -> Err.
        let mut gw_bad_listener = gw_after_ok.clone();
        gw_bad_listener["status"]["listeners"][0]["conditions"][0]["lastTransitionTime"] =
            json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_bad_listener,
                ExpectedConditionTimes::uniform(t2),
            )
            .unwrap_err()
            .contains("Listener")
        );

        // Different UID (recreated incarnation) -> skipped.
        let mut gw_recreated = gw_bad_reset.clone();
        gw_recreated["metadata"]["uid"] = json!("u2");
        assert!(
            check_object_condition_transition_times(
                &gw_key,
                &gw_before,
                &gw_recreated,
                ExpectedConditionTimes::uniform(t2),
            )
            .is_ok()
        );

        // Route parent scope normalizes default group/kind/namespace.
        let rt_before = json!({
            "metadata": { "uid": "r1" },
            "status": {
                "parents": [{
                    "parentRef": { "name": "gw" },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }]
                }]
            }
        });
        let rt_after_ok = json!({
            "metadata": { "uid": "r1" },
            "status": {
                "parents": [{
                    "parentRef": {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "namespace": "apps",
                        "name": "gw"
                    },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "Accepted", "status": "True", "lastTransitionTime": t1_str }]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &rt_key,
                &rt_before,
                &rt_after_ok,
                ExpectedConditionTimes::uniform(t2),
            )
            .is_ok()
        );
        let mut rt_after_bad = rt_after_ok.clone();
        rt_after_bad["status"]["parents"][0]["conditions"][0]["lastTransitionTime"] = json!(t2_str);
        assert!(
            check_object_condition_transition_times(
                &rt_key,
                &rt_before,
                &rt_after_bad,
                ExpectedConditionTimes::uniform(t2),
            )
            .unwrap_err()
            .contains("Parent")
        );

        // Policy ancestor scope checks normalized ancestorRef.
        let pol_before = json!({
            "metadata": { "uid": "p1" },
            "status": {
                "ancestors": [{
                    "ancestorRef": { "name": "gw" },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t1_str }]
                }]
            }
        });
        let pol_after_bad = json!({
            "metadata": { "uid": "p1" },
            "status": {
                "ancestors": [{
                    "ancestorRef": {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "namespace": "apps",
                        "name": "gw"
                    },
                    "controllerName": "github.com/minkgw/minkgw",
                    "conditions": [{ "type": "ResolvedRefs", "status": "True", "lastTransitionTime": t2_str }]
                }]
            }
        });
        assert!(
            check_object_condition_transition_times(
                &pol_key,
                &pol_before,
                &pol_after_bad,
                ExpectedConditionTimes::uniform(t2),
            )
            .unwrap_err()
            .contains("Ancestor")
        );
    }
}
