//! Reconciled state for the certificate permission cases of MIP-0004 §4.2
//! (#77). The compiler tests inspect its slices, and the tests of
//! `minkgw-dataplane` replay them on a data plane (feature `test-support`).
//! Failures never print key material.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use minkgw_types::{BackendEndpoint, CompiledConfig};
use prost::Message;
use serde_json::json;

use crate::compiler::{compile_config, scope_config};
use crate::gateway_types::{ListenerSet, ReferenceGrant};
use crate::reconcilers::{gateway, listener_set, reference_grant};
use crate::store::{
    BackendRefState, ClientValidationOutcome, ClientValidationRefs, ConfigStore, GatewayClassState,
    GatewayTlsState, HTTPRouteMatchState, HTTPRouteRuleState, HTTPRouteState, NamespacedName,
    ParentKind, ParentRefState, SecretState, ServiceKey,
};

const APP_PORT: u16 = 8080;

fn key(namespace: &str, name: &str) -> NamespacedName {
    NamespacedName {
        namespace: namespace.into(),
        name: name.into(),
    }
}

const AUTH_PORT: u16 = 9001;
const CLIENT_CA: &str = "client-ca";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Owner {
    Gateway,
    ListenerSet,
}

impl Owner {
    pub const ALL: [Owner; 2] = [Owner::Gateway, Owner::ListenerSet];

    pub fn kind(self) -> &'static str {
        match self {
            Owner::Gateway => "Gateway",
            Owner::ListenerSet => "ListenerSet",
        }
    }

    pub fn namespace(self) -> &'static str {
        match self {
            Owner::Gateway => "infra",
            Owner::ListenerSet => "apps",
        }
    }
}

pub struct Pair {
    pub cert: String,
    pub key: String,
}

/// Gateway `infra/gw`, optionally ListenerSet `apps/ls`, certificate C
/// in `certs` and D in the listener owner's namespace.
pub struct Fixture {
    pub store: ConfigStore,
    pub owner: Owner,
    /// Of the only listener.
    pub port: u16,
    pub c: Pair,
    pub d: Pair,
}

pub(crate) fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

pub(crate) fn insert_pair(store: &ConfigStore, secret: NamespacedName, pair: &Pair) {
    let data = [("tls.crt", &pair.cert), ("tls.key", &pair.key)];
    let data = data.map(|(field, pem)| (field.to_string(), pem.clone()));
    let state = SecretState::from_secret(HashMap::from(data), None);
    store.secrets.insert(secret, state);
}

fn grant(kind: &str, namespace: &str, deleted: bool) -> ReferenceGrant {
    let mut object = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "ReferenceGrant",
        "metadata": { "name": "cert-c", "namespace": "certs" },
        "spec": {
            "from": [{
                "group": "gateway.networking.k8s.io",
                "kind": kind,
                "namespace": namespace,
            }],
            "to": [{ "group": "", "kind": "Secret", "name": "cert-c" }],
        },
    });
    if deleted {
        object["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
    }
    serde_json::from_value(object).unwrap()
}

impl Fixture {
    /// `c` and `d` are for `localhost`, the hostname of the listener.
    pub fn new(owner: Owner, port: u16, c: Pair, d: Pair) -> Self {
        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                ..Default::default()
            },
        );
        insert_pair(&store, key("certs", "cert-c"), &c);
        insert_pair(&store, key(owner.namespace(), "cert-d"), &d);
        Self {
            store,
            owner,
            port,
            c,
            d,
        }
    }

    fn service(&self, name: &str, port: u16) -> ServiceKey {
        ServiceKey {
            namespace: self.owner.namespace().into(),
            name: name.into(),
            port,
        }
    }

    fn add_service(&self, service: ServiceKey, endpoint: SocketAddr) {
        self.store
            .service_port_map
            .insert(service.clone(), endpoint.port());
        let endpoint_state = BackendEndpoint {
            address: endpoint.ip().to_string(),
            port: endpoint.port().into(),
        };
        let resolved = ServiceKey {
            port: endpoint.port(),
            ..service
        };
        self.store.endpoints.insert(resolved, vec![endpoint_state]);
    }

    /// Route `localhost` on the listener to a Service at `endpoint`.
    pub fn route_to(&self, endpoint: SocketAddr) {
        let namespace = self.owner.namespace();
        let service = self.service("app", APP_PORT);
        let (parent_kind, name) = match self.owner {
            Owner::Gateway => (ParentKind::Gateway, "gw"),
            Owner::ListenerSet => (ParentKind::ListenerSet, "ls"),
        };
        let route = HTTPRouteState {
            namespace: namespace.into(),
            hostnames: vec!["localhost".into()],
            parent_refs: vec![ParentRefState {
                parent_kind,
                gateway_namespace: namespace.into(),
                gateway_name: name.into(),
                section_name: Some("https".into()),
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }],
            rules: vec![HTTPRouteRuleState {
                matches: vec![HTTPRouteMatchState {
                    path: Some(("/".into(), "Prefix".into())),
                    headers: vec![],
                    method: None,
                    query_params: vec![],
                }],
                filters: vec![],
                backend_refs: vec![BackendRefState {
                    namespace: namespace.into(),
                    name: service.name.clone(),
                    port: APP_PORT,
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
        self.store
            .http_routes
            .insert(key(namespace, "route"), route);
        self.add_service(service, endpoint);
    }

    /// Accept only clients with a certificate signed by `ca`, a ConfigMap of
    /// the Gateway. The Gateway must have reconciled.
    pub fn validate_clients(&self, ca: &str) {
        let data = HashMap::from([("ca.crt".to_string(), ca.to_string())]);
        self.store
            .config_maps
            .insert(key("infra", CLIENT_CA), SecretState::from_config_map(data));
        self.store
            .gateways
            .get_mut(&key("infra", "gw"))
            .unwrap()
            .tls = GatewayTlsState {
            frontend_default: Some(ClientValidationOutcome::Valid(ClientValidationRefs {
                ca_config_maps: vec![key("infra", CLIENT_CA)],
                mode: "AllowValidOnly".into(),
                ref_error: None,
            })),
            ..Default::default()
        };
    }

    /// Evict the ConfigMap with the client CA. The Gateway does not reconcile.
    pub fn evict_client_ca(&self) {
        self.store.config_maps.remove(&key("infra", CLIENT_CA));
    }

    /// Create the auth Service of the listener's filter.
    pub fn add_auth_service(&self, endpoint: SocketAddr) {
        self.add_service(self.service("auth", AUTH_PORT), endpoint);
    }

    pub fn remove_auth_service(&self) {
        let service = self.service("auth", AUTH_PORT);
        self.store.service_port_map.remove(&service);
        self.store
            .endpoints
            .retain(|key, _| key.name != service.name);
    }

    pub fn grant_c_to(&self, kind: &str, namespace: &str) {
        reference_grant::reconcile_reference_grant_inner(
            &grant(kind, namespace, false),
            &self.store,
        )
        .unwrap();
    }

    pub fn revoke_grant(&self) {
        reference_grant::reconcile_reference_grant_inner(
            &grant(self.owner.kind(), self.owner.namespace(), true),
            &self.store,
        )
        .unwrap();
        assert!(self.store.reference_grants.is_empty());
    }

    /// Reconcile the Gateway, then the ListenerSet if it owns the
    /// listener. Returns the listener's conditions.
    pub fn reconcile(&self, secondary: bool) -> Vec<Condition> {
        let mut refs = vec![json!({ "name": "cert-c", "namespace": "certs" })];
        if secondary {
            refs.push(json!({ "name": "cert-d" }));
        }
        let listener = json!({
            "name": "https",
            "port": self.port,
            "protocol": "HTTPS",
            "hostname": "localhost",
            "tls": { "mode": "Terminate", "certificateRefs": refs },
            "filters": { "requests": [{
                "type": "ExternalAuth",
                "externalAuth": {
                    "protocol": "GRPC",
                    "backendRef": { "name": "auth", "port": AUTH_PORT },
                },
            }] },
        });
        let gateway_listeners = match self.owner {
            Owner::Gateway => vec![serde_json::from_value(listener.clone()).unwrap()],
            Owner::ListenerSet => vec![],
        };
        let (gw, mut conditions, _) = gateway::evaluate_gateway(
            "gw",
            "infra",
            1,
            "minkgw",
            &gateway_listeners,
            &GatewayTlsState::default(),
            Some("All".into()),
            vec![],
            &self.store,
        );
        self.store.gateways.insert(key("infra", "gw"), gw);
        if self.owner == Owner::ListenerSet {
            let ls: ListenerSet = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "ListenerSet",
                "metadata": { "name": "ls", "namespace": "apps", "generation": 1 },
                "spec": {
                    "parentRef": { "name": "gw", "namespace": "infra" },
                    "listeners": [listener],
                },
            }))
            .unwrap();
            let (state, _, per_listener) =
                listener_set::evaluate_listener_set(&ls, &self.store, &BTreeMap::new());
            self.store.listener_sets.insert(key("apps", "ls"), state);
            conditions = per_listener;
        }
        conditions.remove(0).1
    }

    pub fn stored_refs(&self) -> Vec<(String, String)> {
        match self.owner {
            Owner::Gateway => self
                .store
                .gateways
                .get(&key("infra", "gw"))
                .unwrap()
                .listeners[0]
                .tls_cert_refs
                .clone(),
            Owner::ListenerSet => self
                .store
                .listener_sets
                .get(&key("apps", "ls"))
                .unwrap()
                .listeners[0]
                .tls_cert_refs
                .clone(),
        }
    }

    /// The full config and the Gateway's scoped slice.
    pub fn outputs(&self) -> [CompiledConfig; 2] {
        let full = compile_config(&self.store);
        let slice = scope_config(&full, "infra", "gw");
        [full, slice]
    }

    pub fn assert_serves_c(&self, denies: bool) {
        for config in self.outputs() {
            assert_eq!(config.listeners.len(), 1, "{:?}", self.owner);
            let listener = &config.listeners[0];
            let served = listener.tls_cert_ref.as_ref().expect("certificate C");
            assert!(served.cert_pem == self.c.cert && served.key_pem == self.c.key);
            assert_eq!(
                listener.external_auth_filters[0].fail_closed_invalid,
                denies
            );
            let bytes = config.encode_to_vec();
            assert!(!contains(&bytes, &self.d.cert) && !contains(&bytes, &self.d.key));
        }
    }

    pub fn assert_denies_without_certificate(&self) {
        for config in self.outputs() {
            assert_eq!(config.listeners.len(), 1, "{:?}", self.owner);
            let listener = &config.listeners[0];
            assert_eq!(listener.name, "https");
            assert_eq!(listener.external_auth_filters.len(), 1);
            assert!(listener.external_auth_filters[0].fail_closed_invalid);
            assert!(
                listener.tls_cert_ref.is_none(),
                "{:?}: listener kept a certificate it may not use",
                self.owner
            );
            let bytes = config.encode_to_vec();
            for (name, pair) in [("C", &self.c), ("D", &self.d)] {
                assert!(
                    !contains(&bytes, &pair.cert),
                    "{:?}: {name} leaked",
                    self.owner
                );
                assert!(
                    !contains(&bytes, &pair.key),
                    "{:?}: key of {name} leaked",
                    self.owner
                );
            }
        }
    }

    pub fn assert_ref_not_permitted(&self, conditions: &[Condition]) {
        let condition = |type_: &str| conditions.iter().find(|c| c.type_ == type_).unwrap();
        assert_eq!(condition("ResolvedRefs").status, "False");
        assert_eq!(condition("ResolvedRefs").reason, "RefNotPermitted");
        assert_eq!(condition("Programmed").status, "False");
        assert!(self.stored_refs().is_empty(), "{:?}", self.owner);
    }
}
