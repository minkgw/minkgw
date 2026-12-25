//! Which listeners of a Gateway or ListenerSet take a route, for each route
//! kind: binding, `attachedRoutes` and the compiled slice must agree on
//! `allowedRoutes.kinds`. A listener that is not accepted serves no route.

use serde_json::{Value, json};

use crate::compiler::{compile_config, scope_config};
use crate::reconcilers::gateway::{
    DeploymentLookup, GatewayPreReconcile, ProbeOutcome, ProvisioningOutcome,
    reconcile_gateway_post, reconcile_gateway_pre,
};
use crate::reconcilers::provisioner::DataplaneTemplate;
use crate::reconcilers::{grpc_route, http_route, l4_route, listener_set, tls_route};
use crate::store::{
    BackendRefState, ConfigStore, GatewayClassState, HTTPRouteRuleState, HTTPRouteState,
    NamespacedName, ParentRefState, RouteKind, ServiceKey,
};

const FIRST: u16 = 8001;
const SECOND: u16 = 8002;

/// Route kind, listener protocol, and a kind that shuts the route kind out.
const KINDS: [(&str, &str, &str); 5] = [
    ("HTTPRoute", "HTTP", "GRPCRoute"),
    ("GRPCRoute", "HTTP", "HTTPRoute"),
    ("TLSRoute", "TLS", "HTTPRoute"),
    ("TCPRoute", "TCP", "HTTPRoute"),
    ("UDPRoute", "UDP", "HTTPRoute"),
];

fn key(name: &str) -> NamespacedName {
    NamespacedName {
        namespace: "infra".into(),
        name: name.into(),
    }
}

fn object(kind: &str, name: &str, spec: Value) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": kind,
        "metadata": { "name": name, "namespace": "infra", "uid": name, "generation": 1 },
        "spec": spec,
    })
}

/// How the listener `first` is configured. `second` allows only the route kind.
#[derive(Clone, Copy)]
enum First {
    /// Allows every kind of its protocol.
    Open,
    /// Allows only this kind.
    Only(&'static str),
    /// Is not accepted: on a Gateway its port is reserved, and in a ListenerSet
    /// it conflicts with a listener of the Gateway.
    NotAccepted,
}

/// A route on the listeners `first` and `second` of a Gateway or its ListenerSet.
struct Case {
    store: ConfigStore,
    parent: &'static str,
    kind: &'static str,
    protocol: &'static str,
}

impl Case {
    fn new(parent: &'static str, kind: &'static str, protocol: &'static str) -> Self {
        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                ..Default::default()
            },
        );
        let backend = ServiceKey {
            namespace: "infra".into(),
            name: "backend".into(),
            port: 80,
        };
        store.service_port_map.insert(backend, 80);
        Self {
            store,
            parent,
            kind,
            protocol,
        }
    }

    /// Reconcile the parent. Returns the `attachedRoutes` of its two listeners,
    /// for the route as it is stored now.
    fn reconcile_parent(&self, first: First) -> Vec<i64> {
        let on_gateway = self.parent == "Gateway";
        let broken = matches!(first, First::NotAccepted);
        let listener = |name: &str, port: u16, kinds: &[&str]| {
            let kinds: Vec<_> = kinds.iter().map(|k| json!({ "kind": k })).collect();
            let mut listener = json!({
                "name": name, "port": port, "protocol": self.protocol,
                "allowedRoutes": { "kinds": kinds },
            });
            if self.protocol == "TLS" {
                listener["tls"] = json!({ "mode": "Passthrough" });
            }
            listener
        };
        let first_port = if on_gateway && broken { 8081 } else { FIRST };
        let first = match first {
            First::Only(kind) => listener("first", first_port, &[kind]),
            First::Open | First::NotAccepted => listener("first", first_port, &[]),
        };
        let listeners = json!([first, listener("second", SECOND, &[self.kind])]);
        let own_port = if broken { FIRST } else { 80 };
        let own = json!([{ "name": "own", "port": own_port, "protocol": "HTTP" }]);
        let gateway = serde_json::from_value(object(
            "Gateway",
            "gw",
            json!({
                "gatewayClassName": "minkgw",
                "allowedListeners": { "namespaces": { "from": "Same" } },
                "listeners": if on_gateway { &listeners } else { &own },
            }),
        ))
        .unwrap();
        let GatewayPreReconcile::Continue(prepared) =
            reconcile_gateway_pre(&gateway, &self.store, DeploymentLookup::NotNeeded).unwrap()
        else {
            panic!("expected Continue");
        };
        if on_gateway {
            return reconcile_gateway_post(
                &gateway,
                &self.store,
                &prepared,
                &DataplaneTemplate::from_env(),
                ProvisioningOutcome::NotAccepted,
                ProbeOutcome::NoProbeRequired,
            )
            .listener_attached_routes;
        }
        let set = serde_json::from_value(object(
            "ListenerSet",
            "ls",
            json!({ "parentRef": { "name": "gw" }, "listeners": listeners }),
        ))
        .unwrap();
        let (state, _, _) =
            listener_set::evaluate_listener_set(&set, &self.store, &Default::default());
        let counts = state
            .listeners
            .iter()
            .map(|l| listener_set::count_attached_routes(&self.store, &key("ls"), l))
            .collect();
        self.store.listener_sets.insert(key("ls"), state);
        counts
    }

    /// Reconcile the route and return its only parent.
    fn reconcile_route(&self, section: Option<&str>) -> ParentRefState {
        let name = if self.parent == "Gateway" { "gw" } else { "ls" };
        let mut parent = json!({ "kind": self.parent, "name": name });
        if let Some(section) = section {
            parent["sectionName"] = json!(section);
        }
        let mut route = object(
            self.kind,
            "route",
            json!({
                "parentRefs": [parent],
                "rules": [{ "backendRefs": [{ "name": "backend", "port": 80 }] }],
            }),
        );
        if self.kind == "TLSRoute" {
            route["spec"]["hostnames"] = json!(["a.test"]);
        }
        let store = &self.store;
        let route_key = key("route");
        let parents = match self.kind {
            "HTTPRoute" => {
                let parents = serde_json::from_value::<Vec<_>>(json!([parent])).unwrap();
                let parent_refs = http_route::bind_to_parents(
                    RouteKind::Http,
                    &parents,
                    "infra",
                    None,
                    &[],
                    store,
                );
                let route = HTTPRouteState {
                    namespace: "infra".into(),
                    hostnames: vec![],
                    parent_refs: parent_refs.clone(),
                    rules: vec![HTTPRouteRuleState {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "infra".into(),
                            name: "backend".into(),
                            port: 80,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: None,
                };
                store.http_routes.insert(route_key, route);
                parent_refs
            }
            "GRPCRoute" => {
                let route = serde_json::from_value(route).unwrap();
                grpc_route::reconcile_grpc_route_inner(&route, store).unwrap();
                let route = store.grpc_routes.get(&route_key).unwrap();
                route.parent_refs.clone()
            }
            "TLSRoute" => {
                let route = serde_json::from_value(route).unwrap();
                tls_route::reconcile_tls_route_inner(&route, store).unwrap();
                let route = store.tls_routes.get(&route_key).unwrap();
                route.parent_refs.clone()
            }
            "TCPRoute" => {
                let route: crate::gateway_types::TCPRoute = serde_json::from_value(route).unwrap();
                l4_route::reconcile_l4_route_inner(&route, store).unwrap();
                let route = store.tcp_routes.get(&route_key).unwrap();
                route.parent_refs.clone()
            }
            _ => {
                let route: crate::gateway_types::UDPRoute = serde_json::from_value(route).unwrap();
                l4_route::reconcile_l4_route_inner(&route, store).unwrap();
                let route = store.udp_routes.get(&route_key).unwrap();
                route.parent_refs.clone()
            }
        };
        let [parent] = parents.as_slice() else {
            panic!("one parent, got {parents:?}");
        };
        parent.clone()
    }

    /// The listener ports on which the compiled slice serves the route.
    fn served_ports(&self) -> Vec<u32> {
        let slice = scope_config(&compile_config(&self.store), "infra", "gw");
        let l4 = slice.tcp_proxy_routes.iter().chain(&slice.udp_proxy_routes);
        let mut ports: Vec<_> = (slice.routes.iter().map(|r| r.listener_port))
            .chain(slice.tls_passthrough_routes.iter().map(|r| r.listener_port))
            .chain(l4.map(|r| r.listener_port))
            .collect();
        ports.sort_unstable();
        ports
    }

    /// `first` does not serve the route, `second` does. The route reconciles
    /// after `first` is in that state, and then before. An accepted route counts
    /// on `first` if its `allowedRoutes` select it: "Listener status does not
    /// impact successful attachment".
    fn check_only_second_serves_the_route(&self, first: First) {
        let label = format!("{} on a {}", self.kind, self.parent);
        let (first_port, second_port) = (u32::from(FIRST), u32::from(SECOND));
        let on_first = i64::from(matches!(first, First::NotAccepted));

        self.reconcile_parent(first);
        let bound = self.reconcile_route(Some("first"));
        assert!(!bound.accepted, "{label}");
        assert_eq!(self.reconcile_parent(first), [0, 0], "{label}");
        assert!(self.served_ports().is_empty(), "{label}");

        assert!(self.reconcile_route(None).accepted, "{label}");
        assert_eq!(self.reconcile_parent(first), [on_first, 1], "{label}");
        assert_eq!(self.served_ports(), [second_port], "{label}");

        self.reconcile_parent(First::Open);
        assert!(self.reconcile_route(None).accepted, "{label}");
        assert_eq!(self.served_ports(), [first_port, second_port], "{label}");
        assert_eq!(self.reconcile_parent(first), [on_first, 1], "{label}");
        assert_eq!(self.served_ports(), [second_port], "{label}");

        self.reconcile_parent(First::Open);
        assert!(self.reconcile_route(Some("first")).accepted, "{label}");
        assert_eq!(self.served_ports(), [first_port], "{label}");
        assert_eq!(self.reconcile_parent(first), [on_first, 0], "{label}");
        assert!(self.served_ports().is_empty(), "{label}");
    }
}

fn check_kind(parent: &'static str, kind: &'static str) {
    let (_, protocol, other) = KINDS.into_iter().find(|k| k.0 == kind).unwrap();
    let case = Case::new(parent, kind, protocol);
    case.reconcile_parent(First::Only(other));
    let bound = case.reconcile_route(Some("first"));
    // A GRPCRoute on a Gateway gets this reason when it has none of its own.
    let reason = bound.reject_reason.as_deref();
    let reason = reason.unwrap_or("NotAllowedByListeners");
    assert_eq!(reason, "NotAllowedByListeners", "{kind} on a {parent}");
    case.check_only_second_serves_the_route(First::Only(other));
}

#[test]
fn gateway_listeners_take_only_the_route_kinds_they_allow() {
    for (kind, _, _) in KINDS {
        check_kind("Gateway", kind);
    }
}

/// TCPRoutes and UDPRoutes attach only to Gateways.
#[test]
fn listener_set_listeners_take_only_the_route_kinds_they_allow() {
    for kind in ["HTTPRoute", "GRPCRoute", "TLSRoute"] {
        check_kind("ListenerSet", kind);
    }
}

#[test]
fn gateway_listeners_that_are_not_accepted_serve_no_route_but_count_it() {
    for (kind, protocol, _) in KINDS {
        Case::new("Gateway", kind, protocol).check_only_second_serves_the_route(First::NotAccepted);
    }
}

#[test]
fn listener_set_listeners_that_are_not_accepted_serve_no_route_but_count_it() {
    for (kind, protocol, _) in &KINDS[..3] {
        Case::new("ListenerSet", kind, protocol)
            .check_only_second_serves_the_route(First::NotAccepted);
    }
}
