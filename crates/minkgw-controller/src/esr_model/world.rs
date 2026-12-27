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
                (
                    (route_key(), Arc::from(BUMP_ROUTE_WEIGHT)),
                    json!({"spec": {"rules": [{"backendRefs": [{"name": "backend", "port": 80, "weight": 2}]}]}}),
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
/// Edit label: change backend weight while keeping port 80 and all conditions True.
pub(crate) const BUMP_ROUTE_WEIGHT: &str = "bump-weight";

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
    reference_grant_for("HTTPRoute")
}

/// A grant in `backend-ns` that lets routes of `route_kind` in `apps` use its
/// Service `backend`.
pub(crate) fn reference_grant_for(route_kind: &str) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
        "metadata": {"name": "allow", "namespace": "backend-ns", "generation": 1},
        "spec": {
            "from": [{"group": "gateway.networking.k8s.io", "kind": route_kind, "namespace": "apps"}],
            "to": [{"group": "", "kind": "Service", "name": "backend"}]
        }
    })
}

/// Edit label: the `open` listener admits only the Gateway's own namespace.
pub(crate) const CLOSE_LISTENER: &str = "close-listener";
/// Edit label: the `open` listener admits every namespace again.
pub(crate) const OPEN_LISTENER: &str = "open-listener";

/// The route kinds that [`World::l4_admission`] is built for.
#[derive(Clone, Copy)]
pub(crate) enum L4Kind {
    Tcp,
    Udp,
    Tls,
}

impl L4Kind {
    pub(crate) fn controller(self) -> Kind {
        match self {
            Self::Tcp => Kind::TcpRoute,
            Self::Udp => Kind::UdpRoute,
            Self::Tls => Kind::TlsRoute,
        }
    }

    fn protocol(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Tls => "TLS",
        }
    }

    /// The route `apps/r` of this kind.
    pub(crate) fn route_key(self) -> ObjKey {
        (
            self.controller().resource().into(),
            "apps".into(),
            "r".into(),
        )
    }

    /// The route names Gateway `infra/gw` without a section, so every listener
    /// that admits it serves it, and a backend in `backend-ns`.
    pub(crate) fn route_object(self) -> Value {
        let mut route = json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": self.controller().kind_name(),
            "metadata": {"name": "r", "namespace": "apps", "generation": 1},
            "spec": {
                "parentRefs": [{"name": "gw", "namespace": "infra"}],
                "rules": [{"backendRefs": [{"name": "backend", "namespace": "backend-ns", "port": 80}]}]
            }
        });
        if matches!(self, Self::Tls) {
            route["spec"]["hostnames"] = json!(["app.example.com"]);
        }
        route
    }

    /// Gateway `infra/gw` with listener `open`, which admits routes from
    /// `open_from`, and listener `own` for the Gateway's namespace only.
    pub(crate) fn gateway_object(self, open_from: &str) -> Value {
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "generation": 1},
            "spec": {"gatewayClassName": "minkgw", "listeners": self.listeners(open_from)}
        })
    }

    fn listeners(self, open_from: &str) -> Value {
        let listener = |name: &str, port: u16, from: &str| {
            let mut listener = json!({
                "name": name, "port": port, "protocol": self.protocol(),
                "allowedRoutes": {"namespaces": {"from": from}}
            });
            if matches!(self, Self::Tls) {
                listener["tls"] = json!({"mode": "Passthrough"});
            }
            listener
        };
        json!([
            listener("open", 9000, open_from),
            listener("own", 9001, "Same")
        ])
    }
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

    /// A Gateway that admits ListenerSets by a namespace selector with
    /// `matchLabels` (`team: alpha`) and `matchExpressions` (`env` is not
    /// `dev`), and a ListenerSet in `apps`, whose labels change.
    pub(crate) fn listener_set_selector() -> Self {
        let labels =
            |team: &str, env: &str| json!({"metadata": {"labels": {"team": team, "env": env}}});
        Self {
            kinds: vec![Kind::Gateway, Kind::ListenerSet, Kind::Namespace],
            templates: BTreeMap::from([
                (gw_key(), selecting_gateway_object()),
                (apps_ls_key(), in_namespace(listener_set_object(), "apps")),
                (apps_ns_key(), env_namespace_object("prod")),
            ]),
            edits: BTreeMap::from([
                (
                    (apps_ns_key(), Arc::from(EDIT_NS_ENV_DEV)),
                    labels("alpha", "dev"),
                ),
                (
                    (apps_ns_key(), Arc::from(EDIT_NS_ENV_PROD)),
                    labels("alpha", "prod"),
                ),
                (
                    (apps_ns_key(), Arc::from(EDIT_NS_LABEL_BETA)),
                    labels("beta", "prod"),
                ),
                (
                    (gw_key(), Arc::from(EDIT_GW_EXCLUDE_PROD)),
                    json!({"spec": {"allowedListeners": allowed_listeners_except("prod")}}),
                ),
                (
                    (gw_key(), Arc::from(EDIT_GW_EMPTY_SELECTOR)),
                    json!({"spec": {"allowedListeners": {"namespaces": {"selector": {
                        "matchLabels": {"team": null},
                        "matchExpressions": []
                    }}}}}),
                ),
            ]),
            actions: vec![
                UserAction::edit(apps_ns_key(), EDIT_NS_ENV_DEV),
                UserAction::edit(apps_ns_key(), EDIT_NS_ENV_PROD),
                UserAction::edit(apps_ns_key(), EDIT_NS_LABEL_BETA),
                UserAction::edit(gw_key(), EDIT_GW_EXCLUDE_PROD),
                UserAction::edit(gw_key(), EDIT_GW_EMPTY_SELECTOR),
                UserAction::delete(apps_ns_key()),
                UserAction::create(apps_ns_key()),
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

    /// A Gateway with one listener open to every namespace and one for its own
    /// namespace only, a route of `kind` from another namespace that names the
    /// Gateway without a section, and the route's backend in a third namespace
    /// under a ReferenceGrant. The grant comes and goes, and the open listener
    /// stops and starts admitting other namespaces.
    pub(crate) fn l4_admission(kind: L4Kind) -> Self {
        let listeners = |from: &str| json!({"spec": {"listeners": kind.listeners(from)}});
        Self {
            kinds: vec![
                Kind::Gateway,
                kind.controller(),
                Kind::ReferenceGrant,
                Kind::Service,
            ],
            templates: BTreeMap::from([
                (gw_key(), kind.gateway_object("All")),
                (kind.route_key(), kind.route_object()),
                (backend_svc_key(), backend_service_object()),
                (
                    ref_grant_key(),
                    reference_grant_for(kind.controller().kind_name()),
                ),
            ]),
            edits: BTreeMap::from([
                ((gw_key(), Arc::from(CLOSE_LISTENER)), listeners("Same")),
                ((gw_key(), Arc::from(OPEN_LISTENER)), listeners("All")),
            ]),
            actions: vec![
                UserAction::create(ref_grant_key()),
                UserAction::delete(ref_grant_key()),
                UserAction::edit(gw_key(), CLOSE_LISTENER),
                UserAction::edit(gw_key(), OPEN_LISTENER),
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

    /// HTTPS listener TLS Secret world: Gateway referencing `infra/tls-cert`
    /// with edits covering malformed key (`InvalidCertificateRef`), mismatched
    /// key (valid PKCS#8 data rotation), and valid key recovery.
    pub(crate) fn tls_secret() -> Self {
        Self {
            kinds: vec![Kind::Gateway, Kind::Secret],
            templates: BTreeMap::from([
                (gw_key(), https_gateway_object()),
                (tls_secret_key(), tls_secret_object(true)),
            ]),
            edits: BTreeMap::from([
                (
                    (tls_secret_key(), Arc::from(EDIT_SECRET_MALFORMED_KEY)),
                    json!({"data": {"tls.key": b64("not-a-valid-pem-key")}}),
                ),
                (
                    (tls_secret_key(), Arc::from(EDIT_SECRET_MISMATCHED_KEY)),
                    json!({"data": {"tls.key": b64(crate::test_support::MISMATCHED_KEY_PEM)}}),
                ),
                (
                    (tls_secret_key(), Arc::from(EDIT_SECRET_VALID_KEY)),
                    json!({"data": {"tls.key": b64(crate::reconcilers::gateway::tests::TEST_KEY_PEM)}}),
                ),
            ]),
            actions: vec![
                UserAction::create(tls_secret_key()),
                UserAction::delete(tls_secret_key()),
                UserAction::edit(tls_secret_key(), EDIT_SECRET_MALFORMED_KEY),
                UserAction::edit(tls_secret_key(), EDIT_SECRET_MISMATCHED_KEY),
                UserAction::edit(tls_secret_key(), EDIT_SECRET_VALID_KEY),
            ],
        }
    }

    /// ListenerSet certificate world: Gateway `infra/gw`, ListenerSets in
    /// `certs` and `apps` that reference Secret `certs/tls-cert`, the grant for
    /// the latter, and a control ListenerSet in `other` that references
    /// `other/tls-cert`. Edits introduce each malformed pair and repair it.
    pub(crate) fn listener_set_tls_secret() -> Self {
        let secret = ls_tls_secret_key();
        let mut edits: BTreeMap<_, _> = crate::test_support::malformed_server_pairs()
            .into_iter()
            .map(|(fault, cert, key)| {
                (
                    (secret.clone(), Arc::from(fault)),
                    json!({"data": {"tls.crt": b64(&cert), "tls.key": b64(key)}}),
                )
            })
            .collect();
        edits.insert(
            (secret.clone(), Arc::from(EDIT_SECRET_VALID_KEY)),
            json!({"data": tls_secret_object(true)["data"]}),
        );
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::ListenerSet,
                Kind::TlsRoute,
                Kind::ReferenceGrant,
                Kind::Secret,
            ],
            templates: BTreeMap::from([(
                secret,
                in_namespace(tls_secret_object(true), LS_CERT_NAMESPACE),
            )]),
            edits,
            actions: vec![],
        }
    }

    /// BackendTLSPolicy + CA ConfigMap world: Gateway, HTTPRoute, backend
    /// Service, BackendTLSPolicy, and same-namespace CA ConfigMap.
    pub(crate) fn backend_tls_policy() -> Self {
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::HttpRoute,
                Kind::Service,
                Kind::BackendTLSPolicy,
                Kind::ConfigMap,
            ],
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
                (btls_key(), backend_tls_policy_object()),
                (ca_cm_key(), ca_config_map_object(true)),
            ]),
            edits: BTreeMap::from([
                (
                    (ca_cm_key(), Arc::from(EDIT_CA_CM_EMPTY)),
                    json!({"data": {"ca.crt": ""}}),
                ),
                (
                    (ca_cm_key(), Arc::from(EDIT_CA_CM_VALID)),
                    json!({"data": {"ca.crt": crate::reconcilers::gateway::tests::TEST_CERT_PEM}}),
                ),
                (
                    (btls_key(), Arc::from(EDIT_BTLS_HOSTNAME)),
                    json!({"spec": {"validation": {"hostname": "alt.example.com"}}}),
                ),
            ]),
            actions: vec![
                UserAction::create(ca_cm_key()),
                UserAction::delete(ca_cm_key()),
                UserAction::edit(ca_cm_key(), EDIT_CA_CM_EMPTY),
                UserAction::edit(ca_cm_key(), EDIT_CA_CM_VALID),
                UserAction::create(btls_key()),
                UserAction::delete(btls_key()),
                UserAction::edit(btls_key(), EDIT_BTLS_HOSTNAME),
            ],
        }
    }

    /// One BackendTLSPolicy (`btls`) with two target Services, both used by one
    /// HTTPRoute, and the policy `rival` for the second Service alone. Names
    /// decide between the two policies, which are equally old. `btls` loses
    /// and regains its second target, and `rival` its CA. A further policy,
    /// first by name and without a CA, has targets in another API group that
    /// are named like the Services, so it must not count.
    pub(crate) fn backend_tls_policy_targets(rival: &str) -> Self {
        let mut route = http_route_object(
            json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
            json!(["app.example.com"]),
            None,
        );
        route["spec"]["rules"][0]["backendRefs"] = json!([
            {"name": "backend", "port": 80},
            {"name": SECOND_BACKEND, "port": 80}
        ]);
        let mut second = service_object();
        second["metadata"]["name"] = json!(SECOND_BACKEND);
        let targets = |names: &[&str]| {
            let targets = names
                .iter()
                .map(|name| json!({"group": "", "kind": "Service", "name": name}));
            json!({"spec": {"targetRefs": targets.collect::<Vec<_>>()}})
        };
        let both = targets(&["backend", SECOND_BACKEND]);
        let mut policy = backend_tls_policy_object();
        policy["spec"]["targetRefs"] = both["spec"]["targetRefs"].clone();
        let mut rival_policy = backend_tls_policy_object();
        rival_policy["metadata"]["name"] = json!(rival);
        rival_policy["spec"]["targetRefs"] =
            targets(&[SECOND_BACKEND])["spec"]["targetRefs"].clone();
        rival_policy["spec"]["validation"] = json!({
            "hostname": "rival.example.com",
            "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "rival-ca"}]
        });
        let mut foreign_policy = backend_tls_policy_object();
        foreign_policy["metadata"]["name"] = json!("a-another-group");
        let foreign_targets = ["backend", SECOND_BACKEND]
            .map(|name| json!({"group": "example.org", "kind": "Service", "name": name}));
        foreign_policy["spec"] = json!({
            "targetRefs": foreign_targets,
            "validation": {
                "hostname": "another-group.example.com",
                "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "absent-ca"}]
            }
        });
        let mut rival_ca = ca_config_map_object(true);
        rival_ca["metadata"]["name"] = json!("rival-ca");
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::HttpRoute,
                Kind::Service,
                Kind::BackendTLSPolicy,
                Kind::ConfigMap,
            ],
            templates: BTreeMap::from([
                (gw_key(), http_gateway_object("gw", "*.example.com", false)),
                (http_route_key(), route),
                (svc_key(), service_object()),
                (
                    ("services".into(), "apps".into(), SECOND_BACKEND.into()),
                    second,
                ),
                (btls_key(), policy),
                (rival_btls_key(rival), rival_policy),
                (rival_btls_key("a-another-group"), foreign_policy),
                (ca_cm_key(), ca_config_map_object(true)),
                (rival_ca_key(), rival_ca),
            ]),
            edits: BTreeMap::from([
                (
                    (btls_key(), Arc::from(EDIT_BTLS_ONE_TARGET)),
                    targets(&["backend"]),
                ),
                ((btls_key(), Arc::from(EDIT_BTLS_BOTH_TARGETS)), both),
            ]),
            actions: vec![
                UserAction::edit(btls_key(), EDIT_BTLS_ONE_TARGET),
                UserAction::edit(btls_key(), EDIT_BTLS_BOTH_TARGETS),
                UserAction::delete(btls_key()),
                UserAction::create(btls_key()),
                UserAction::delete(rival_btls_key(rival)),
                UserAction::create(rival_btls_key(rival)),
                UserAction::delete(rival_ca_key()),
                UserAction::create(rival_ca_key()),
            ],
        }
    }

    /// Namespace label selector world: Gateway listener selecting routes in
    /// namespaces labeled `team: alpha`, HTTPRoute in `apps`, Service in `apps`,
    /// and Namespace `apps` whose labels toggle between `alpha` and `beta`.
    pub(crate) fn namespace_selector() -> Self {
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::HttpRoute,
                Kind::Service,
                Kind::Namespace,
            ],
            templates: BTreeMap::from([
                (gw_key(), selector_gateway_object()),
                (
                    http_route_key(),
                    http_route_object(
                        json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
                        json!(["app.example.com"]),
                        None,
                    ),
                ),
                (svc_key(), service_object()),
                (apps_ns_key(), namespace_object("alpha")),
            ]),
            edits: BTreeMap::from([
                (
                    (apps_ns_key(), Arc::from(EDIT_NS_LABEL_BETA)),
                    json!({"metadata": {"labels": {"team": "beta"}}}),
                ),
                (
                    (apps_ns_key(), Arc::from(EDIT_NS_LABEL_ALPHA)),
                    json!({"metadata": {"labels": {"team": "alpha"}}}),
                ),
            ]),
            actions: vec![
                UserAction::edit(apps_ns_key(), EDIT_NS_LABEL_BETA),
                UserAction::edit(apps_ns_key(), EDIT_NS_LABEL_ALPHA),
                UserAction::delete(apps_ns_key()),
                UserAction::create(apps_ns_key()),
            ],
        }
    }

    /// Policy-bearing GatewayClass + policy ConfigMap + LKG Secret world.
    pub(crate) fn policy_gateway_class() -> Self {
        let lkg_ns = crate::tls_policy::controller_namespace();
        Self {
            kinds: vec![
                Kind::GatewayClass,
                Kind::Gateway,
                Kind::ConfigMap,
                Kind::Secret,
            ],
            templates: BTreeMap::from([
                (gc_key(), policy_gateway_class_object(&lkg_ns)),
                (gw_key(), gateway_object()),
                (
                    policy_cm_key(&lkg_ns),
                    policy_config_map_object(&lkg_ns, true),
                ),
            ]),
            edits: BTreeMap::from([
                (
                    (policy_cm_key(&lkg_ns), Arc::from(EDIT_POLICY_CM_INVALID)),
                    json!({"data": {crate::tls_policy::TLS_POLICY_DATA_KEY: "not: [valid: yaml"}}),
                ),
                (
                    (policy_cm_key(&lkg_ns), Arc::from(EDIT_POLICY_CM_VALID)),
                    json!({"data": {crate::tls_policy::TLS_POLICY_DATA_KEY: VALID_TLS_POLICY_YAML}}),
                ),
            ]),
            actions: vec![
                UserAction::edit(policy_cm_key(&lkg_ns), EDIT_POLICY_CM_INVALID),
                UserAction::edit(policy_cm_key(&lkg_ns), EDIT_POLICY_CM_VALID),
                UserAction::delete(policy_cm_key(&lkg_ns)),
                UserAction::delete(gc_key()),
            ],
        }
    }

    /// Selectorless Service + TCPRoute + manual EndpointSlice world for live
    /// replay (avoids k3s's built-in endpointslice-controller creating slices
    /// for selector-backed Services with no pods).
    pub(crate) fn backend_endpoint_slice() -> Self {
        Self {
            kinds: vec![Kind::TcpRoute, Kind::Service, Kind::EndpointSlice],
            templates: BTreeMap::from([
                (svc_key(), service_object()),
                (route_key(), route_object()),
                (
                    backend_eps_key(),
                    backend_endpoint_slice_object("10.244.0.10"),
                ),
            ]),
            edits: BTreeMap::from([(
                (backend_eps_key(), Arc::from(EDIT_EPS_ADDRESS)),
                json!({
                    "endpoints": [{
                        "addresses": ["10.244.0.20"],
                        "conditions": {"ready": true}
                    }]
                }),
            )]),
            actions: vec![
                UserAction::create(backend_eps_key()),
                UserAction::edit(backend_eps_key(), EDIT_EPS_ADDRESS),
                UserAction::delete(backend_eps_key()),
            ],
        }
    }
}

/// The slices of [`World::named_target_port`]: pods from before and after a
/// rollout that moves the container port behind the name `web`.
pub(crate) const OLD_SLICE: &str = "backend-old";
pub(crate) const NEW_SLICE: &str = "backend-new";
/// Edit label: the pods of a slice are not ready.
pub(crate) const EDIT_EPS_NOT_READY: &str = "eps-not-ready";
/// Edit label: they are ready again.
pub(crate) const EDIT_EPS_READY: &str = "eps-ready";
/// Edit label: the two ports of a slice swap their names.
pub(crate) const EDIT_EPS_SWAP_NAMES: &str = "eps-swap-names";
/// Edit label: the pods of a slice have no port named `web`.
pub(crate) const EDIT_EPS_WITHOUT_NAME: &str = "eps-without-name";
/// Edit label: the Service gives the number of the old pods' `web` port.
pub(crate) const EDIT_SVC_NUMERIC: &str = "svc-numeric";
/// Edit label: the Service port has another name, which no slice has yet.
pub(crate) const EDIT_SVC_RENAME: &str = "svc-rename";

pub(crate) fn slice_key(name: &str) -> ObjKey {
    ("endpointslices".into(), "apps".into(), name.into())
}

impl World {
    /// One HTTPRoute to both ports of a Service, `http` (80) with the named
    /// `targetPort: web` and `admin` (81) with number 80, so that a name taken
    /// for the Service port's number dials the wrong port. Its two slices
    /// disagree on the number of `web`. The slices are manual: no modelled pod
    /// stands behind the Service. Nobody deletes the Service: its slices have no
    /// owner and would stay, and a fresh controller takes a Service that has
    /// endpoints for an existing one, while a running one remembers the deletion.
    pub(crate) fn named_target_port() -> Self {
        let mut route = http_route_object(
            json!([{"name": "gw", "namespace": "infra", "sectionName": "http"}]),
            json!(["app.example.com"]),
            None,
        );
        route["spec"]["rules"][0]["backendRefs"] =
            json!([{"name": "backend", "port": 80}, {"name": "backend", "port": 81}]);
        let service_ports = |name: &str, target: Value| {
            json!([
                {"name": name, "port": 80, "targetPort": target, "protocol": "TCP"},
                {"name": "admin", "port": 81, "targetPort": 80, "protocol": "TCP"}
            ])
        };
        let mut service = service_object();
        service["spec"]["ports"] = service_ports("http", json!("web"));
        let slice_ports = |http: u16, admin: u16| {
            json!([
                {"name": "http", "port": http, "protocol": "TCP"},
                {"name": "admin", "port": admin, "protocol": "TCP"}
            ])
        };
        let slice = |name: &str, address: &str, http: u16| {
            let mut slice = backend_endpoint_slice_object(address);
            slice["metadata"]["name"] = json!(name);
            slice["ports"] = slice_ports(http, 80);
            slice
        };
        let endpoints = |address: &str, ready: bool| json!({"endpoints": [{"addresses": [address], "conditions": {"ready": ready}}]});
        let mut edits = BTreeMap::new();
        for (name, address, http) in [
            (OLD_SLICE, "10.244.0.10", 9292),
            (NEW_SLICE, "10.244.0.20", 9393),
        ] {
            let without = json!({"ports": [{"name": "admin", "port": 80, "protocol": "TCP"}]});
            for (label, patch) in [
                (EDIT_EPS_NOT_READY, endpoints(address, false)),
                (EDIT_EPS_READY, endpoints(address, true)),
                (EDIT_EPS_SWAP_NAMES, json!({"ports": slice_ports(80, http)})),
                (EDIT_EPS_WITHOUT_NAME, without),
            ] {
                edits.insert((slice_key(name), Arc::from(label)), patch);
            }
        }
        for (label, ports) in [
            (EDIT_SVC_NUMERIC, service_ports("http", json!(9292))),
            (EDIT_SVC_RENAME, service_ports("web", json!("web"))),
        ] {
            let patch = json!({"spec": {"ports": ports}});
            edits.insert((svc_key(), Arc::from(label)), patch);
        }
        let mut actions: Vec<_> = edits
            .keys()
            .map(|(key, label)| UserAction::edit(key.clone(), label))
            .collect();
        for key in [slice_key(OLD_SLICE), slice_key(NEW_SLICE)] {
            actions.extend([UserAction::create(key.clone()), UserAction::delete(key)]);
        }
        Self {
            kinds: vec![
                Kind::Gateway,
                Kind::HttpRoute,
                Kind::Service,
                Kind::EndpointSlice,
            ],
            templates: BTreeMap::from([
                (gw_key(), http_gateway_object("gw", "*.example.com", false)),
                (http_route_key(), route),
                (svc_key(), service),
                (slice_key(OLD_SLICE), slice(OLD_SLICE, "10.244.0.10", 9292)),
                (slice_key(NEW_SLICE), slice(NEW_SLICE, "10.244.0.20", 9393)),
            ]),
            edits,
            actions,
        }
    }
}

pub(crate) const EDIT_SECRET_MALFORMED_KEY: &str = "secret-malformed-key";
pub(crate) const EDIT_SECRET_MISMATCHED_KEY: &str = "secret-mismatched-key";
pub(crate) const EDIT_SECRET_VALID_KEY: &str = "secret-valid-key";
pub(crate) const EDIT_CA_CM_EMPTY: &str = "ca-cm-empty";
pub(crate) const EDIT_CA_CM_VALID: &str = "ca-cm-valid";
pub(crate) const EDIT_BTLS_HOSTNAME: &str = "btls-hostname";
pub(crate) const EDIT_NS_LABEL_BETA: &str = "ns-label-beta";
pub(crate) const EDIT_NS_LABEL_ALPHA: &str = "ns-label-alpha";
pub(crate) const EDIT_POLICY_CM_INVALID: &str = "policy-cm-invalid";
pub(crate) const EDIT_POLICY_CM_VALID: &str = "policy-cm-valid";
pub(crate) const EDIT_EPS_ADDRESS: &str = "eps-address";

const VALID_TLS_POLICY_YAML: &str = "audit:\n  blockedKeyAlgorithms: [P-256]\n";

fn b64(s: &str) -> Value {
    serde_json::to_value(k8s_openapi::ByteString(s.as_bytes().to_vec()))
        .expect("ByteString serializes to base64")
}

pub(crate) fn tls_secret_key() -> ObjKey {
    ("secrets".into(), "infra".into(), "tls-cert".into())
}

pub(crate) fn btls_key() -> ObjKey {
    ("backendtlspolicies".into(), "apps".into(), "btls".into())
}

pub(crate) fn ca_cm_key() -> ObjKey {
    ("configmaps".into(), "apps".into(), "backend-ca".into())
}

pub(crate) fn backend_eps_key() -> ObjKey {
    ("endpointslices".into(), "apps".into(), "backend-eps".into())
}

pub(crate) fn backend_endpoint_slice_object(addr: &str) -> Value {
    json!({
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {
            "name": "backend-eps",
            "namespace": "apps",
            "labels": {
                "kubernetes.io/service-name": "backend",
                "endpointslice.kubernetes.io/managed-by": "minkgw-esr-replay"
            }
        },
        "addressType": "IPv4",
        "endpoints": [{
            "addresses": [addr],
            "conditions": {"ready": true}
        }],
        "ports": [{"port": 8080, "protocol": "TCP"}]
    })
}

pub(crate) fn apps_ns_key() -> ObjKey {
    ("namespaces".into(), String::new(), "apps".into())
}

pub(crate) fn policy_cm_key(lkg_ns: &str) -> ObjKey {
    ("configmaps".into(), lkg_ns.to_string(), "tls-policy".into())
}

pub(crate) fn lkg_secret_key(lkg_ns: &str) -> ObjKey {
    (
        "secrets".into(),
        lkg_ns.to_string(),
        crate::tls_policy::LKG_SECRET_NAME.to_string(),
    )
}

pub(crate) fn https_gateway_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "gw", "namespace": "infra", "generation": 1},
        "spec": {
            "gatewayClassName": "minkgw",
            "listeners": [{
                "name": "https",
                "port": 443,
                "protocol": "HTTPS",
                "hostname": "app.example.com",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{"name": "tls-cert", "namespace": "infra"}]
                },
                "allowedRoutes": {"namespaces": {"from": "Same"}}
            }]
        }
    })
}

pub(crate) const LS_CERT_NAMESPACE: &str = "certs";

pub(crate) fn ls_tls_secret_key() -> ObjKey {
    (
        "secrets".into(),
        LS_CERT_NAMESPACE.into(),
        "tls-cert".into(),
    )
}

pub(crate) fn https_ls_key(namespace: &str) -> ObjKey {
    ("listenersets".into(), namespace.into(), "ls-tls".into())
}

/// ListenerSet with one HTTPS listener whose certificate is Secret `tls-cert`,
/// in `cert_namespace` if given.
pub(crate) fn https_listener_set_object(
    namespace: &str,
    port: u16,
    cert_namespace: Option<&str>,
) -> Value {
    let mut cert_ref = json!({"name": "tls-cert"});
    if let Some(ns) = cert_namespace {
        cert_ref["namespace"] = json!(ns);
    }
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "ListenerSet",
        "metadata": {"name": "ls-tls", "namespace": namespace, "generation": 1},
        "spec": {
            "parentRef": {"name": "gw", "namespace": "infra"},
            "listeners": [{
                "name": "https",
                "port": port,
                "protocol": "HTTPS",
                "hostname": format!("{namespace}.example.com"),
                "tls": {"mode": "Terminate", "certificateRefs": [cert_ref]}
            }]
        }
    })
}

/// TLSRoute `tr` for `hostname` on ListenerSet `name`, all in `namespace`.
pub(crate) fn listener_set_tls_route_object(namespace: &str, name: &str, hostname: &str) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TLSRoute",
        "metadata": {"name": "tr", "namespace": namespace, "generation": 1},
        "spec": {
            "parentRefs": [{"kind": "ListenerSet", "name": name}],
            "hostnames": [hostname],
            "rules": [{"backendRefs": [{"name": "tcp", "port": 9000}]}]
        }
    })
}

pub(crate) fn tls_route_key(namespace: &str) -> ObjKey {
    ("tlsroutes".into(), namespace.into(), "tr".into())
}

pub(crate) fn in_namespace(mut object: Value, namespace: &str) -> Value {
    object["metadata"]["namespace"] = json!(namespace);
    object
}

pub(crate) fn tls_secret_object(valid_key: bool) -> Value {
    let key_pem = if valid_key {
        crate::reconcilers::gateway::tests::TEST_KEY_PEM
    } else {
        "not-a-valid-pem-key"
    };
    json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "tls-cert", "namespace": "infra"},
        "type": "kubernetes.io/tls",
        "data": {
            "tls.crt": b64(crate::reconcilers::gateway::tests::TEST_CERT_PEM),
            "tls.key": b64(key_pem),
        }
    })
}

pub(crate) fn ca_config_map_object(valid: bool) -> Value {
    let data = if valid {
        json!({"ca.crt": crate::reconcilers::gateway::tests::TEST_CERT_PEM})
    } else {
        json!({"ca.crt": ""})
    };
    json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "backend-ca", "namespace": "apps"},
        "data": data
    })
}

pub(crate) fn backend_tls_policy_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "BackendTLSPolicy",
        "metadata": {"name": "btls", "namespace": "apps", "generation": 1},
        "spec": {
            "targetRefs": [{"group": "", "kind": "Service", "name": "backend"}],
            "validation": {
                "hostname": "backend.example.com",
                "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "backend-ca"}]
            }
        }
    })
}

/// The second Service of [`World::backend_tls_policy_targets`].
pub(crate) const SECOND_BACKEND: &str = "backend-2";
/// Edit labels: the `targetRefs` of policy `btls`.
pub(crate) const EDIT_BTLS_ONE_TARGET: &str = "btls-one-target";
pub(crate) const EDIT_BTLS_BOTH_TARGETS: &str = "btls-both-targets";

pub(crate) fn rival_btls_key(name: &str) -> ObjKey {
    ("backendtlspolicies".into(), "apps".into(), name.into())
}

pub(crate) fn rival_ca_key() -> ObjKey {
    ("configmaps".into(), "apps".into(), "rival-ca".into())
}

pub(crate) fn selector_gateway_object() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "gw", "namespace": "infra", "generation": 1},
        "spec": {
            "gatewayClassName": "minkgw",
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP",
                "hostname": "*.example.com",
                "allowedRoutes": {
                    "namespaces": {
                        "from": "Selector",
                        "selector": {"matchLabels": {"team": "alpha"}}
                    }
                }
            }]
        }
    })
}

pub(crate) fn namespace_object(team: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": "apps", "labels": {"team": team}}
    })
}

/// Edit labels: the `env` label of Namespace `apps`.
pub(crate) const EDIT_NS_ENV_DEV: &str = "ns-env-dev";
pub(crate) const EDIT_NS_ENV_PROD: &str = "ns-env-prod";
/// Edit label: the Gateway's selector excludes `prod` instead of `dev`.
pub(crate) const EDIT_GW_EXCLUDE_PROD: &str = "gw-exclude-prod";
/// Edit label: the Gateway's selector asks for nothing, which admits nobody.
pub(crate) const EDIT_GW_EMPTY_SELECTOR: &str = "gw-empty-selector";

pub(crate) fn apps_ls_key() -> ObjKey {
    ("listenersets".into(), "apps".into(), "ls".into())
}

fn allowed_listeners_except(env: &str) -> Value {
    json!({"namespaces": {
        "from": "Selector",
        "selector": {
            "matchLabels": {"team": "alpha"},
            "matchExpressions": [{"key": "env", "operator": "NotIn", "values": [env]}]
        }
    }})
}

pub(crate) fn selecting_gateway_object() -> Value {
    let mut gateway = http_gateway_object("gw", "*.example.com", false);
    gateway["spec"]["allowedListeners"] = allowed_listeners_except("dev");
    gateway
}

pub(crate) fn env_namespace_object(env: &str) -> Value {
    let mut namespace = namespace_object("alpha");
    namespace["metadata"]["labels"]["env"] = json!(env);
    namespace
}

pub(crate) fn policy_gateway_class_object(lkg_ns: &str) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "minkgw", "generation": 1},
        "spec": {
            "controllerName": crate::reconcilers::CONTROLLER_NAME,
            "parametersRef": {
                "group": "",
                "kind": "ConfigMap",
                "name": "tls-policy",
                "namespace": lkg_ns
            }
        }
    })
}

pub(crate) fn policy_config_map_object(lkg_ns: &str, valid: bool) -> Value {
    let yaml = if valid {
        VALID_TLS_POLICY_YAML
    } else {
        "not: [valid: yaml"
    };
    json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "tls-policy", "namespace": lkg_ns},
        "data": {crate::tls_policy::TLS_POLICY_DATA_KEY: yaml}
    })
}
