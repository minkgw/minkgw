//! Listeners on the dataplane's own health and metrics ports (MIP-0004 section
//! 4.1): status, compiled slice and Service are each checked against literal
//! expectations, before and after the Gateway's data plane acknowledges.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::Ordering;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use serde_json::{Value, json};

use crate::compiler::{compile_config, config_fingerprint, scope_config};
use crate::gateway_types::{Gateway, ListenerSet};
use crate::reconcilers::PerListenerConditions;
use crate::reconcilers::gateway::{
    DeploymentLookup, GatewayPreReconcile, GatewayProvisionPlan, plan_gateway_provisioning,
    reconcile_gateway_pre, tests as gateway_tests,
};
use crate::reconcilers::listener_set::evaluate_listener_set;
use crate::reconcilers::provisioner::{DataplaneTemplate, desired_service};
use crate::store::{
    ClientValidationOutcome, ConfigStore, GatewayClassState, NamespacedName, SecretState,
};

const HEALTH: u16 = 8081;
const METRICS: u16 = 9090;
const SIBLING: u16 = 8000;

fn key(name: &str) -> NamespacedName {
    NamespacedName {
        namespace: "infra".to_string(),
        name: name.to_string(),
    }
}

fn store() -> ConfigStore {
    let store = ConfigStore::new();
    store.gateway_classes.insert(
        "minkgw".to_string(),
        GatewayClassState {
            accepted: true,
            generation: 1,
            ..Default::default()
        },
    );
    store.secrets.insert(
        key("cert"),
        SecretState::from_secret(
            HashMap::from([
                (
                    "tls.crt".to_string(),
                    gateway_tests::TEST_CERT_PEM.to_string(),
                ),
                (
                    "tls.key".to_string(),
                    gateway_tests::TEST_KEY_PEM.to_string(),
                ),
            ]),
            None,
        ),
    );
    store
}

/// A listener that is valid in every respect except, possibly, its port.
fn listener(name: &str, protocol: &str, port: u16) -> Value {
    let kind = match protocol {
        "HTTP" | "HTTPS" => "HTTPRoute",
        "TLS" => "TLSRoute",
        "TCP" => "TCPRoute",
        _ => "UDPRoute",
    };
    let mut listener = json!({
        "name": name,
        "protocol": protocol,
        "port": port,
        "allowedRoutes": {"kinds": [{"kind": kind}]},
    });
    if matches!(protocol, "HTTPS" | "TLS") {
        listener["tls"] = json!({"mode": "Terminate", "certificateRefs": [{"name": "cert"}]});
    }
    listener
}

/// `listener` with an `ExternalAuth` filter that cannot be enforced, which
/// normally keeps an unaccepted listener in the slice to deny its requests.
fn with_invalid_auth(mut listener: Value) -> Value {
    listener["filters"] = json!({"requests": [{"type": "ExternalAuth"}]});
    listener
}

fn gateway(listeners: &[Value]) -> Gateway {
    serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"name": "gw", "namespace": "infra", "uid": "uid-1", "generation": 1},
        "spec": {
            "gatewayClassName": "minkgw",
            "allowedListeners": {"namespaces": {"from": "Same"}},
            "listeners": listeners,
        },
    }))
    .expect("Gateway deserializes")
}

fn listener_set(listeners: &[Value]) -> ListenerSet {
    serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "ListenerSet",
        "metadata": {"name": "ls", "namespace": "infra", "uid": "uid-2", "generation": 1},
        "spec": {"parentRef": {"name": "gw"}, "listeners": listeners},
    }))
    .expect("ListenerSet deserializes")
}

/// `(status, reason)` by condition type.
type Conditions = BTreeMap<String, (String, String)>;

fn conditions(conditions: &[Condition]) -> Conditions {
    conditions
        .iter()
        .map(|c| (c.type_.clone(), (c.status.clone(), c.reason.clone())))
        .collect()
}

fn by_listener(per_listener: &PerListenerConditions) -> BTreeMap<String, Conditions> {
    per_listener
        .iter()
        .map(|(name, conds, _)| (name.clone(), conditions(conds)))
        .collect()
}

struct Observed {
    gateway: BTreeMap<String, Conditions>,
    listener_set: BTreeMap<String, Conditions>,
    listener_set_top: Conditions,
    /// `(name, port)` of every listener in the Gateway's compiled slice.
    slice: BTreeSet<(String, u32)>,
    /// `(protocol, port)` of every Service port.
    service: BTreeSet<(String, i32)>,
    fingerprint: u64,
}

fn observe(store: &ConfigStore, gw: &Gateway, ls: Option<&ListenerSet>) -> Observed {
    let GatewayPreReconcile::Continue(prepared) =
        reconcile_gateway_pre(gw, store, DeploymentLookup::NotNeeded).expect("Gateway reconciles")
    else {
        panic!("the Gateway's class is managed");
    };
    let (listener_set, listener_set_top) = match ls {
        Some(ls) => {
            let (state, top, per_listener) = evaluate_listener_set(ls, store, &BTreeMap::new());
            store.listener_sets.insert(key("ls"), state);
            (by_listener(&per_listener), conditions(&top))
        }
        None => Default::default(),
    };
    let template = DataplaneTemplate::from_env();
    let GatewayProvisionPlan::Apply { gw_ref, .. } =
        plan_gateway_provisioning(gw, store, &prepared, &template)
    else {
        panic!("an accepted Gateway is provisioned");
    };
    let service = desired_service(&gw_ref, &template)
        .spec
        .and_then(|s| s.ports)
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p.protocol.unwrap_or_default(), p.port))
        .collect();
    let slice = scope_config(&compile_config(store), "infra", "gw");
    Observed {
        gateway: by_listener(&prepared.per_listener_conditions),
        listener_set,
        listener_set_top,
        slice: slice
            .listeners
            .iter()
            .map(|l| (l.name.clone(), l.port))
            .collect(),
        service,
        fingerprint: config_fingerprint(&slice),
    }
}

/// Observe before and after a data plane reports the compiled slice.
fn before_and_after_ack(
    store: &ConfigStore,
    gw: &Gateway,
    ls: Option<&ListenerSet>,
) -> [(bool, Observed); 2] {
    let before = observe(store, gw, ls);
    store
        .compiled_fingerprint
        .store(before.fingerprint, Ordering::Release);
    store.set_compiled_slice(&key("gw"), before.fingerprint);
    store.record_applied("node-1", key("gw"), before.fingerprint);
    assert!(store.is_programmed_for(&key("gw")));
    let after = observe(store, gw, ls);
    assert_eq!(after.fingerprint, before.fingerprint);
    [(false, before), (true, after)]
}

fn status(conditions: &Conditions, type_: &str) -> String {
    conditions[type_].0.clone()
}

#[track_caller]
fn assert_port_unavailable(conditions: &Conditions, context: &str) {
    assert_eq!(
        conditions["Accepted"],
        ("False".to_string(), "PortUnavailable".to_string()),
        "{context}"
    );
    assert_eq!(status(conditions, "Programmed"), "False", "{context}");
}

fn transport(protocol: &str) -> String {
    if protocol == "UDP" { "UDP" } else { "TCP" }.to_string()
}

#[test]
fn gateway_listener_on_a_reserved_port_is_rejected_and_its_sibling_served() {
    for protocol in ["HTTP", "HTTPS", "TLS", "TCP", "UDP"] {
        for port in [HEALTH, METRICS] {
            let store = store();
            let gw = gateway(&[
                listener("reserved", protocol, port),
                listener("sibling", protocol, SIBLING),
            ]);
            for (acked, seen) in before_and_after_ack(&store, &gw, None) {
                let context = format!("{protocol} {port}, acked: {acked}");
                let reserved = &seen.gateway["reserved"];
                assert_port_unavailable(reserved, &context);
                assert_eq!(status(reserved, "ResolvedRefs"), "True", "{context}");
                let sibling = &seen.gateway["sibling"];
                assert_eq!(status(sibling, "Accepted"), "True", "{context}");
                assert_eq!(
                    status(sibling, "Programmed"),
                    if acked { "True" } else { "False" },
                    "{context}"
                );
                assert_eq!(
                    seen.slice,
                    BTreeSet::from([("sibling".to_string(), u32::from(SIBLING))]),
                    "{context}"
                );
                assert_eq!(
                    seen.service,
                    BTreeSet::from([(transport(protocol), i32::from(SIBLING))]),
                    "{context}"
                );
            }
        }
    }
}

#[test]
fn listener_set_listener_on_a_reserved_port_is_rejected_and_its_sibling_served() {
    for protocol in ["HTTP", "HTTPS", "TLS", "TCP"] {
        for port in [HEALTH, METRICS] {
            let store = store();
            let gw = gateway(&[listener("parent", "HTTP", 80)]);
            let ls = listener_set(&[
                listener("reserved", protocol, port),
                listener("sibling", protocol, SIBLING),
            ]);
            for (acked, seen) in before_and_after_ack(&store, &gw, Some(&ls)) {
                let context = format!("{protocol} {port}, acked: {acked}");
                assert_eq!(
                    status(&seen.listener_set_top, "Accepted"),
                    "True",
                    "{context}"
                );
                let reserved = &seen.listener_set["reserved"];
                assert_port_unavailable(reserved, &context);
                assert_eq!(status(reserved, "ResolvedRefs"), "True", "{context}");
                let sibling = &seen.listener_set["sibling"];
                assert_eq!(status(sibling, "Accepted"), "True", "{context}");
                assert_eq!(status(sibling, "Programmed"), "True", "{context}");
                assert_eq!(status(&seen.gateway["parent"], "Accepted"), "True");
                assert_eq!(
                    seen.slice,
                    BTreeSet::from([
                        ("parent".to_string(), 80),
                        ("sibling".to_string(), u32::from(SIBLING)),
                    ]),
                    "{context}"
                );
                assert_eq!(
                    seen.service,
                    BTreeSet::from([
                        ("TCP".to_string(), 80),
                        ("TCP".to_string(), i32::from(SIBLING)),
                    ]),
                    "{context}"
                );
            }
        }
    }
}

#[test]
fn listener_set_udp_listener_on_a_reserved_port_is_an_unsupported_protocol() {
    for port in [HEALTH, METRICS] {
        let store = store();
        let gw = gateway(&[listener("parent", "HTTP", 80)]);
        let ls = listener_set(&[
            listener("reserved", "UDP", port),
            listener("sibling", "TCP", SIBLING),
        ]);
        for (acked, seen) in before_and_after_ack(&store, &gw, Some(&ls)) {
            let reserved = &seen.listener_set["reserved"];
            assert_eq!(
                reserved["Accepted"],
                ("False".to_string(), "UnsupportedProtocol".to_string()),
                "{port}, acked: {acked}"
            );
            assert_eq!(status(reserved, "Programmed"), "False");
            assert!(seen.slice.iter().all(|(name, _)| name != "reserved"));
            assert!(seen.service.iter().all(|(_, p)| *p != i32::from(port)));
        }
    }
}

/// A fail-closed auth filter keeps an unaccepted listener in the slice so that
/// it denies its requests. On 8000 it does; on a reserved port it must not.
#[test]
fn fail_closed_auth_does_not_keep_a_reserved_listener_in_the_slice() {
    for protocol in ["HTTP", "HTTPS"] {
        for port in [HEALTH, METRICS] {
            let context = format!("{protocol} {port}");
            let listeners = [
                with_invalid_auth(listener("reserved", protocol, port)),
                with_invalid_auth(listener("denying", protocol, SIBLING)),
                listener("sibling", protocol, 8001),
            ];
            let denying = ("denying".to_string(), u32::from(SIBLING));
            let sibling = ("sibling".to_string(), 8001);

            let seen = observe(&store(), &gateway(&listeners), None);
            assert_port_unavailable(&seen.gateway["reserved"], &context);
            assert_eq!(status(&seen.gateway["denying"], "Accepted"), "False");
            assert_eq!(
                seen.slice,
                BTreeSet::from([denying.clone(), sibling.clone()]),
                "{context}"
            );

            let gw = gateway(&[listener("parent", "HTTP", 80)]);
            let seen = observe(&store(), &gw, Some(&listener_set(&listeners)));
            assert_port_unavailable(&seen.listener_set["reserved"], &context);
            assert_eq!(status(&seen.listener_set["denying"], "Accepted"), "False");
            assert_eq!(
                seen.slice,
                BTreeSet::from([denying, sibling, ("parent".to_string(), 80)]),
                "{context}"
            );
        }
    }
}

/// The port decides before anything the owner could fix without changing it.
#[test]
fn port_unavailable_is_reported_ahead_of_other_listener_errors() {
    // A client CA that does not exist rejects HTTPS listeners on its own.
    let store = store();
    let mut gw = gateway(&[
        listener("reserved", "HTTPS", HEALTH),
        listener("no-ca", "HTTPS", SIBLING),
        listener("sibling", "HTTP", 80),
    ]);
    gw.spec.tls = serde_json::from_value(json!({
        "frontend": {"default": {"validation": {
            "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "missing"}],
        }}},
    }))
    .expect("spec.tls deserializes");
    let seen = observe(&store, &gw, None);
    assert!(matches!(
        store.gateway_tls.get(&key("gw")).unwrap().frontend_default,
        Some(ClientValidationOutcome::Invalid { .. })
    ));
    assert_eq!(seen.gateway["no-ca"]["Accepted"].1, "NoValidCACertificate");
    assert_port_unavailable(&seen.gateway["reserved"], "missing client CA");

    // Both owners claim the same reserved port and hostname.
    let store = self::store();
    let gw = gateway(&[
        listener("reserved", "HTTP", HEALTH),
        listener("parent", "HTTP", 80),
    ]);
    let ls = listener_set(&[
        listener("reserved", "HTTP", HEALTH),
        listener("sibling", "HTTP", SIBLING),
    ]);
    let seen = observe(&store, &gw, Some(&ls));
    let reserved = &seen.listener_set["reserved"];
    assert_port_unavailable(reserved, "conflict with the parent");
    assert_eq!(
        reserved["Conflicted"],
        ("True".to_string(), "HostnameConflict".to_string())
    );
}

/// A GatewayClass that is not accepted still explains the rejection first.
#[test]
fn unaccepted_gateway_class_is_reported_ahead_of_the_port() {
    let (_, per_listener, _) = crate::reconcilers::gateway::evaluate_gateway(
        "gw",
        "infra",
        1,
        "absent",
        &gateway(&[listener("reserved", "HTTP", HEALTH)])
            .spec
            .listeners,
        &Default::default(),
        None,
        Vec::new(),
        &store(),
    );
    assert_eq!(
        by_listener(&per_listener)["reserved"]["Accepted"].1,
        "InvalidGatewayClass"
    );
}
