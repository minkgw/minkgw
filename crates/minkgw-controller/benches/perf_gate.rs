//! Controller scenario of the performance gate, run by
//! `scripts/ci/perf-gate.py` (`make perf-gate`).

#[path = "../../minkgw-dataplane-core/benches/perf_gate/harness.rs"]
mod harness;

use std::collections::HashMap;
use std::hint::black_box;

use minkgw_controller::compiler::compile_config;
use minkgw_controller::store::*;
use minkgw_types::BackendEndpoint;

use harness::{Scenario, perf_region};

const HOSTS: usize = 10;
const ROUTES_PER_HOST: usize = 50;
/// A self-signed CA certificate whose key was discarded.
const CA_PEM: &str = include_str!("perf_gate_ca.pem");

fn main() {
    harness::main(&[Scenario {
        name: "compile_config",
        run: compile,
    }]);
}

fn key(name: &str) -> NamespacedName {
    NamespacedName {
        namespace: "default".into(),
        name: name.into(),
    }
}

fn listener(name: &str, port: u16, protocol: &str) -> ListenerState {
    ListenerState {
        name: name.into(),
        port,
        protocol: protocol.into(),
        hostname: None,
        accepted: true,
        conflicted: false,
        resolved_refs: true,
        allowed_routes: AllowedRoutesState {
            namespaces_from: "Same".into(),
            namespace_selector: None,
            kinds: None,
        },
        tls_cert_refs: if protocol == "HTTPS" {
            vec![("default".into(), "cert".into())]
        } else {
            vec![]
        },
        tls_mode: None,
        external_auth_filters: vec![],
        tls_cert_blocked: false,
    }
}

/// One Gateway with an HTTP and an HTTPS listener, the latter with client
/// certificate validation, and `HOSTS` × `ROUTES_PER_HOST` HTTPRoutes attached
/// to both, each with its own Service.
fn populated_store() -> ConfigStore {
    let store = ConfigStore::new();
    store.gateways.insert(
        key("gw"),
        GatewayState {
            name: "gw".into(),
            namespace: "default".into(),
            listeners: vec![
                listener("http", 80, "HTTP"),
                listener("https", 443, "HTTPS"),
            ],
            generation: 1,
            tls: GatewayTlsState {
                frontend_default: Some(ClientValidationOutcome::Valid(ClientValidationRefs {
                    ca_config_maps: vec![key("client-ca")],
                    mode: "AllowValidOnly".into(),
                    ref_error: None,
                })),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    store.secrets.insert(
        key("cert"),
        // The pair is stored as already validated, so it needs no real key.
        SecretState::from_secret(
            HashMap::from([
                ("tls.crt".into(), CA_PEM.into()),
                ("tls.key".into(), "not read by the compiler".into()),
            ]),
            Some(Ok(())),
        ),
    );
    store.config_maps.insert(
        key("client-ca"),
        SecretState::from_config_map(HashMap::from([("ca.crt".into(), CA_PEM.into())])),
    );
    for h in 0..HOSTS {
        for r in 0..ROUTES_PER_HOST {
            let service = format!("svc-{h}-{r}");
            store.endpoints.insert(
                ServiceKey {
                    namespace: "default".into(),
                    name: service.clone(),
                    port: 8080,
                },
                (1..=3)
                    .map(|n| BackendEndpoint {
                        address: format!("10.{h}.{r}.{n}"),
                        port: 8080,
                    })
                    .collect(),
            );
            store.http_routes.insert(
                key(&format!("route-{h}-{r}")),
                HTTPRouteState {
                    namespace: "default".into(),
                    hostnames: vec![format!("host-{h}.example.com")],
                    parent_refs: vec![ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".into(),
                        gateway_name: "gw".into(),
                        section_name: None,
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }],
                    rules: vec![HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some((format!("/api/v1/resource-{r}/items"), "Prefix".into())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".into(),
                            name: service,
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: None,
                },
            );
        }
    }
    store
}

fn compile() {
    let store = populated_store();
    let config = compile_config(&store);
    assert_eq!(config.routes.len(), 2 * HOSTS * ROUTES_PER_HOST);
    assert_eq!(config.backends.len(), HOSTS * ROUTES_PER_HOST);
    assert!(
        config
            .listeners
            .iter()
            .any(|l| l.tls_cert_ref.is_some() && l.client_validation.is_some()),
        "the HTTPS listener has a certificate and validates client certificates"
    );
    perf_region(3, &mut || {
        black_box(compile_config(&store));
    });
}
