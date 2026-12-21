//! What a scenario is made of: the objects a user can create, the edits a user
//! can apply, the user actions in play, and the kinds whose controllers run.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use super::api_server::{Kind, ObjKey};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Op {
    Create,
    Delete,
    /// A delete under a finalizer (`--cascade=foreground`, Argo CD's default):
    /// the object stays, with a deletion timestamp, until `Step::Finalize`.
    DeleteForeground,
    /// Apply the world's merge patch with this label (a spec, label or
    /// annotation edit).
    Edit(Arc<str>),
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct UserAction {
    pub(crate) op: Op,
    pub(crate) key: ObjKey,
}

impl UserAction {
    pub(crate) fn create(key: ObjKey) -> Self {
        Self {
            op: Op::Create,
            key,
        }
    }

    pub(crate) fn delete(key: ObjKey) -> Self {
        Self {
            op: Op::Delete,
            key,
        }
    }

    pub(crate) fn delete_foreground(key: ObjKey) -> Self {
        Self {
            op: Op::DeleteForeground,
            key,
        }
    }

    pub(crate) fn edit(key: ObjKey, label: &str) -> Self {
        Self {
            op: Op::Edit(label.into()),
            key,
        }
    }
}

impl std::fmt::Debug for UserAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (resource, ns, name) = &self.key;
        match &self.op {
            Op::Create => write!(f, "Create")?,
            Op::Delete => write!(f, "Delete")?,
            Op::DeleteForeground => write!(f, "DeleteForeground")?,
            Op::Edit(label) => write!(f, "Edit[{label}]")?,
        }
        write!(f, " {resource} {ns}/{name}")
    }
}

/// A scenario's fixed world.
pub(crate) struct World {
    /// The controllers that run.
    pub(crate) kinds: Vec<Kind>,
    /// The object a user creates, per creatable key.
    pub(crate) templates: BTreeMap<ObjKey, Value>,
    /// The merge patch a user applies, per edited key and label.
    pub(crate) edits: BTreeMap<(ObjKey, Arc<str>), Value>,
    /// Every user action in play (a scenario may narrow it further through
    /// `Sim::allowed_actions`).
    pub(crate) actions: Vec<UserAction>,
}

impl World {
    /// One Gateway with a TCP listener, one TCPRoute, one backend Service:
    /// create or delete any of them, or delete the Gateway under a finalizer.
    pub(crate) fn tcp() -> Self {
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::TcpRoute,
                Kind::Service,
                Kind::EndpointSlice,
            ],
            templates: BTreeMap::from([
                (gw_key(), gateway_object()),
                (route_key(), route_object()),
                (svc_key(), service_object()),
            ]),
            edits: BTreeMap::from([
                (
                    (route_key(), Arc::from(DETACH_ROUTE)),
                    json!({"spec": {"parentRefs": [{"name": "elsewhere", "namespace": "infra"}]}}),
                ),
                (
                    (route_key(), Arc::from(ATTACH_ROUTE)),
                    json!({"spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]}}),
                ),
            ]),
            actions: vec![
                UserAction::create(gw_key()),
                UserAction::delete(gw_key()),
                UserAction::delete_foreground(gw_key()),
                UserAction::create(route_key()),
                UserAction::delete(route_key()),
                UserAction::create(svc_key()),
                UserAction::delete(svc_key()),
            ],
        }
    }

    /// The TCP world without the `EndpointSlice` controller (Phase 1's 3-kind
    /// world). Used in the PR fast tier for settled-world / route-cleanup
    /// checks whose 4-kind equivalents run in the `#[ignore]` deep tier, and
    /// for tests that specifically need Gateway's address-probe timer active.
    pub(crate) fn tcp_without_endpoint_slice() -> Self {
        let mut world = Self::tcp();
        world.kinds.retain(|k| *k != Kind::EndpointSlice);
        world
    }
}

/// Edit label: point the route at a Gateway that does not exist.
pub(crate) const DETACH_ROUTE: &str = "detach";
/// Edit label: point the route back at `infra/gw`.
pub(crate) const ATTACH_ROUTE: &str = "attach";

pub(crate) fn gw_key() -> ObjKey {
    ("gateways".into(), "infra".into(), "gw".into())
}
pub(crate) fn route_key() -> ObjKey {
    ("tcproutes".into(), "apps".into(), "r".into())
}
pub(crate) fn svc_key() -> ObjKey {
    ("services".into(), "apps".into(), "backend".into())
}

pub(crate) fn gateway_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "gw", "namespace": "infra", "generation": 1},
        "spec": {
            "gatewayClassName": "minkgw",
            "listeners": [{"name": "tcp", "port": 9000, "protocol": "TCP",
                           "allowedRoutes": {"namespaces": {"from": "All"}}}]
        }
    })
}

pub(crate) fn route_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TCPRoute",
        "metadata": {"name": "r", "namespace": "apps", "generation": 1},
        "spec": {
            "parentRefs": [{"name": "gw", "namespace": "infra"}],
            "rules": [{"backendRefs": [{"name": "backend", "port": 80}]}]
        }
    })
}

pub(crate) fn service_object() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "backend", "namespace": "apps"},
        "spec": {"ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}]}
    })
}

// ---------------------------------------------------------------------------
// Phase 2c worlds & templates
// ---------------------------------------------------------------------------

pub(crate) const EDIT_HOSTNAME_MISMATCH: &str = "mismatch-hostname";
pub(crate) const EDIT_HOSTNAME_MATCH: &str = "match-hostname";

pub(crate) fn gc_key() -> ObjKey {
    ("gatewayclasses".into(), String::new(), "minkgw".into())
}
pub(crate) fn gw_a_key() -> ObjKey {
    ("gateways".into(), "infra".into(), "gw-a".into())
}
pub(crate) fn gw_b_key() -> ObjKey {
    ("gateways".into(), "infra".into(), "gw-b".into())
}
pub(crate) fn ls_key() -> ObjKey {
    ("listenersets".into(), "infra".into(), "ls".into())
}
pub(crate) fn http_route_key() -> ObjKey {
    ("httproutes".into(), "apps".into(), "hr".into())
}
pub(crate) fn backend_svc_key() -> ObjKey {
    ("services".into(), "backend-ns".into(), "backend".into())
}
pub(crate) fn ref_grant_key() -> ObjKey {
    (
        "referencegrants".into(),
        "backend-ns".into(),
        "allow".into(),
    )
}

pub(crate) fn gateway_class_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "minkgw", "generation": 1},
        "spec": {"controllerName": crate::reconcilers::CONTROLLER_NAME}
    })
}

pub(crate) fn http_gateway_object(name: &str, hostname: &str, allow_listeners: bool) -> Value {
    let mut spec = json!({
        "gatewayClassName": "minkgw",
        "listeners": [{
            "name": "http",
            "port": 80,
            "protocol": "HTTP",
            "hostname": hostname,
            "allowedRoutes": {"namespaces": {"from": "All"}}
        }]
    });
    if allow_listeners {
        spec["allowedListeners"] = json!({"namespaces": {"from": "All"}});
    }
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": name, "namespace": "infra", "generation": 1},
        "spec": spec
    })
}

pub(crate) fn http_route_object(
    parent_refs: Value,
    hostnames: Value,
    backend_ns: Option<&str>,
) -> Value {
    let mut backend_ref = json!({"name": "backend", "port": 80});
    if let Some(ns) = backend_ns {
        backend_ref["namespace"] = json!(ns);
    }
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
        "metadata": {"name": "hr", "namespace": "apps", "generation": 1},
        "spec": {
            "parentRefs": parent_refs,
            "hostnames": hostnames,
            "rules": [{"backendRefs": [backend_ref]}]
        }
    })
}

pub(crate) fn listener_set_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "ListenerSet",
        "metadata": {"name": "ls", "namespace": "infra", "generation": 1},
        "spec": {
            "parentRef": {"name": "gw", "namespace": "infra", "group": "gateway.networking.k8s.io", "kind": "Gateway"},
            "listeners": [{
                "name": "extra-http",
                "port": 8080,
                "protocol": "HTTP",
                "hostname": "ls.example.com",
                "allowedRoutes": {"namespaces": {"from": "All"}}
            }]
        }
    })
}

pub(crate) fn backend_service_object() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "backend", "namespace": "backend-ns"},
        "spec": {"ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}]}
    })
}

pub(crate) fn reference_grant_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
        "metadata": {"name": "allow", "namespace": "backend-ns", "generation": 1},
        "spec": {
            "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "apps"}],
            "to": [{"group": "", "kind": "Service", "name": "backend"}]
        }
    })
}

impl World {
    /// HTTPRoute hostname intersection world: Gateway (`*.example.com`),
    /// HTTPRoute (`app.example.com`) with edits toggling hostname mismatch,
    /// and a backend Service.
    pub(crate) fn http_hostname() -> Self {
        Self {
            kinds: vec![Kind::Gateway, Kind::HttpRoute, Kind::Service],
            templates: BTreeMap::from([
                (gw_key(), http_gateway_object("gw", "*.example.com", false)),
                (
                    http_route_key(),
                    http_route_object(
                        json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                        json!(["app.example.com"]),
                        None,
                    ),
                ),
                (svc_key(), service_object()),
            ]),
            edits: BTreeMap::from([
                (
                    (http_route_key(), Arc::from(EDIT_HOSTNAME_MISMATCH)),
                    json!({"spec": {"hostnames": ["other.test"]}}),
                ),
                (
                    (http_route_key(), Arc::from(EDIT_HOSTNAME_MATCH)),
                    json!({"spec": {"hostnames": ["app.example.com"]}}),
                ),
            ]),
            actions: vec![
                UserAction::edit(http_route_key(), EDIT_HOSTNAME_MISMATCH),
                UserAction::edit(http_route_key(), EDIT_HOSTNAME_MATCH),
                UserAction::delete(http_route_key()),
                UserAction::create(http_route_key()),
            ],
        }
    }

    /// Two-parent HTTPRoute world (#52): route names `[gw-a, gw-b]`, letting
    /// the explorer create and delete each parent independently.
    pub(crate) fn http_two_parents() -> Self {
        Self {
            kinds: vec![Kind::Gateway, Kind::HttpRoute, Kind::Service],
            templates: BTreeMap::from([
                (
                    gw_a_key(),
                    http_gateway_object("gw-a", "*.example.com", false),
                ),
                (
                    gw_b_key(),
                    http_gateway_object("gw-b", "*.example.com", false),
                ),
                (
                    http_route_key(),
                    http_route_object(
                        json!([
                            {"name": "gw-a", "namespace": "infra"},
                            {"name": "gw-b", "namespace": "infra"}
                        ]),
                        json!(["app.example.com"]),
                        None,
                    ),
                ),
                (svc_key(), service_object()),
            ]),
            edits: BTreeMap::new(),
            actions: vec![
                UserAction::create(gw_a_key()),
                UserAction::delete(gw_a_key()),
                UserAction::create(gw_b_key()),
                UserAction::delete(gw_b_key()),
            ],
        }
    }

    /// ListenerSet world: Gateway (`allowedListeners: All`), ListenerSet, and
    /// HTTPRoute targeting the ListenerSet.
    pub(crate) fn listener_set() -> Self {
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::ListenerSet,
                Kind::HttpRoute,
                Kind::Service,
            ],
            templates: BTreeMap::from([
                (gw_key(), http_gateway_object("gw", "*.example.com", true)),
                (ls_key(), listener_set_object()),
                (
                    http_route_key(),
                    http_route_object(
                        json!([{"group": "gateway.networking.k8s.io", "kind": "ListenerSet", "name": "ls", "namespace": "infra"}]),
                        json!(["ls.example.com"]),
                        None,
                    ),
                ),
                (svc_key(), service_object()),
            ]),
            edits: BTreeMap::new(),
            actions: vec![
                UserAction::create(ls_key()),
                UserAction::delete(ls_key()),
                UserAction::delete_foreground(ls_key()),
                UserAction::delete(gw_key()),
                UserAction::delete(http_route_key()),
                UserAction::create(http_route_key()),
            ],
        }
    }

    /// Cross-namespace ReferenceGrant world: Gateway + HTTPRoute in `apps`
    /// targeting a Service in `backend-ns` authorized by a ReferenceGrant in
    /// `backend-ns`.
    pub(crate) fn reference_grant() -> Self {
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::HttpRoute,
                Kind::ReferenceGrant,
                Kind::Service,
            ],
            templates: BTreeMap::from([
                (gw_key(), http_gateway_object("gw", "*.example.com", false)),
                (
                    http_route_key(),
                    http_route_object(
                        json!([{"name": "gw", "namespace": "infra"}]),
                        json!(["app.example.com"]),
                        Some("backend-ns"),
                    ),
                ),
                (backend_svc_key(), backend_service_object()),
                (ref_grant_key(), reference_grant_object()),
            ]),
            edits: BTreeMap::new(),
            actions: vec![
                UserAction::create(ref_grant_key()),
                UserAction::delete(ref_grant_key()),
                UserAction::create(backend_svc_key()),
                UserAction::delete(backend_svc_key()),
            ],
        }
    }

    /// Gateway + GatewayClass world (no fixed class in `fresh_store`).
    pub(crate) fn gateway_with_class() -> Self {
        Self {
            kinds: vec![Kind::GatewayClass, Kind::Gateway],
            templates: BTreeMap::from([
                (gc_key(), gateway_class_object()),
                (gw_key(), gateway_object()),
            ]),
            edits: BTreeMap::new(),
            actions: vec![
                UserAction::create(gc_key()),
                UserAction::delete(gc_key()),
                UserAction::delete(gw_key()),
            ],
        }
    }
}
