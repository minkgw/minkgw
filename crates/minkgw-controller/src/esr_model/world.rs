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
