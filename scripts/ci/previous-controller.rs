//! The config server of a previous release with one HTTPS listener, for the
//! mixed-version tests of minkgw-dataplane (MIP-0004 §4.2). It is built inside
//! the sources of that release by mixed-versions.sh, so it is not part of this
//! workspace.
//!
//! Arguments: its own port, the port of the listener, the address of the backend
//! and a directory with `cert.pem`, `key.pem` and, to validate clients, `ca.pem`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use minkgw_controller::compiler::compile_config;
use minkgw_controller::grpc_server::ConfigServer;
use minkgw_controller::store::{
    AllowedRoutesState, BackendRefState, ClientValidationOutcome, ClientValidationRefs,
    ConfigStore, GatewayClassState, GatewayState, GatewayTlsState, HTTPRouteMatchState,
    HTTPRouteRuleState, HTTPRouteState, ListenerState, NamespacedName, ParentKind, ParentRefState,
    SecretState, ServiceKey,
};
use minkgw_types::BackendEndpoint;
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::ConfigDistributionServer;

const HOST: &str = "localhost";

fn key(namespace: &str, name: &str) -> NamespacedName {
    NamespacedName {
        namespace: namespace.into(),
        name: name.into(),
    }
}

fn store(port: u16, backend: SocketAddr, pems: &Path) -> ConfigStore {
    let read = |file: &str| std::fs::read_to_string(pems.join(file));
    let store = ConfigStore::new();
    store.gateway_classes.insert(
        "minkgw".into(),
        GatewayClassState {
            accepted: true,
            ..Default::default()
        },
    );
    let pair = [("tls.crt", "cert.pem"), ("tls.key", "key.pem")];
    let pair = pair.map(|(field, file)| (field.to_string(), read(file).unwrap()));
    store.secrets.insert(
        key("infra", "cert"),
        SecretState {
            data: HashMap::from(pair),
        },
    );
    store.gateways.insert(
        key("infra", "gw"),
        GatewayState {
            name: "gw".into(),
            namespace: "infra".into(),
            gateway_class_name: "minkgw".into(),
            listeners: vec![ListenerState {
                name: "https".into(),
                port,
                protocol: "HTTPS".into(),
                hostname: Some(HOST.into()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".into(),
                    namespace_selector: None,
                },
                tls_cert_refs: vec![("infra".into(), "cert".into())],
                tls_mode: Some("Terminate".into()),
                external_auth_filters: vec![],
                tls_cert_blocked: false,
            }],
            generation: 1,
            ..Default::default()
        },
    );
    if let Ok(ca) = read("ca.pem") {
        store.config_maps.insert(
            key("infra", "client-ca"),
            SecretState {
                data: HashMap::from([("ca.crt".into(), ca)]),
            },
        );
        let validation = ClientValidationRefs {
            ca_config_maps: vec![key("infra", "client-ca")],
            mode: "AllowValidOnly".into(),
            ref_error: None,
        };
        store.gateway_tls.insert(
            key("infra", "gw"),
            GatewayTlsState {
                frontend_default: Some(ClientValidationOutcome::Valid(validation)),
                ..Default::default()
            },
        );
    }
    store.http_routes.insert(
        key("infra", "route"),
        HTTPRouteState {
            namespace: "infra".into(),
            hostnames: vec![HOST.into()],
            parent_refs: vec![ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: "infra".into(),
                gateway_name: "gw".into(),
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
                    namespace: "infra".into(),
                    name: "app".into(),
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
        },
    );
    let service = |port| ServiceKey {
        namespace: "infra".into(),
        name: "app".into(),
        port,
    };
    store.service_port_map.insert(service(80), backend.port());
    store.endpoints.insert(
        service(backend.port()),
        vec![BackendEndpoint {
            address: backend.ip().to_string(),
            port: backend.port().into(),
        }],
    );
    store
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [grpc_port, port, backend, pems] = &args[..] else {
        panic!("expected four arguments");
    };
    let store = store(
        port.parse().unwrap(),
        backend.parse().unwrap(),
        Path::new(pems),
    );
    let mut config = compile_config(&store);
    config.version = 1;
    let server = ConfigServer {
        tx: tokio::sync::watch::channel(config).0,
        store: Arc::new(store),
        shutdown: Default::default(),
    };
    tonic::transport::Server::builder()
        .add_service(ConfigDistributionServer::new(server))
        .serve(format!("127.0.0.1:{grpc_port}").parse().unwrap())
        .await
        .unwrap();
}
