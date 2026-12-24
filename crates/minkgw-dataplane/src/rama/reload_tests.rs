//! Requests in flight while a config changes how the dataplane authenticates
//! to a TLS backend (MIP-0004 §4.2). The worlds of `dp_model` use plaintext
//! backends, so this covers the TLS half over real sockets.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use minkgw_dataplane_core::config_receiver::{ProxyState, apply_config};
use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
use minkgw_dataplane_core::tls::{PortServerConfigs, crypto_provider};
use minkgw_types::proto::envoy::service::auth::v3::OkHttpResponse;
use minkgw_types::{
    BackendEndpoint, BackendGroup, BackendTlsConfig, CompiledConfig, ExternalAuthConfig,
    GatewayBackendTls, PathRule, RouteConfig,
};
use rama::http::body::util::BodyExt;
use rama::http::{Body, Request};
use rama::rt::Executor;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::WebPkiClientVerifier;

use super::client::Upstream;
use super::ext_authz_tests::{ok_response, spawn_auth_grpc};
use super::frontend_tls_tests::{Issued, certs, issue};
use super::proxy::{ProxyService, ext_authz_test_metrics};

const PATIENCE: Duration = Duration::from_secs(10);
const HOST: &str = "app.example.com";

/// A request at the backend: which connection it came on, the server name and
/// the client certificate of that connection, and the config that sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Arrival {
    connection: usize,
    server_name: String,
    client: Vec<u8>,
    config: String,
}

/// A TLS backend that trusts the client certificates of both `clients`.
async fn tls_backend(server: &Issued, clients: [&Issued; 2]) -> (SocketAddr, Arrivals) {
    let mut roots = rustls::RootCertStore::empty();
    for client in clients {
        roots.add(certs(&client.ca).remove(0)).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
        .build()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(server.key.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs(&server.cert), key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let arrivals = Arrivals::default();
    let log = Arc::clone(&arrivals);
    tokio::spawn(async move {
        let mut connection = 0;
        while let Ok((tcp, _)) = listener.accept().await {
            connection += 1;
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let tls = stream.get_ref().1;
                let server_name = tls.server_name().unwrap_or_default().to_string();
                let client = tls.peer_certificates().unwrap()[0].to_vec();
                let mut raw = Vec::new();
                while matches!(stream.read_buf(&mut raw).await, Ok(1..)) {
                    if !raw.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let head = String::from_utf8(std::mem::take(&mut raw)).unwrap();
                    let config = head.lines().find_map(|l| l.strip_prefix("x-config: "));
                    log.lock().unwrap().push(Arrival {
                        connection,
                        server_name: server_name.clone(),
                        client: client.clone(),
                        config: config.unwrap_or_default().to_string(),
                    });
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    (addr, arrivals)
}

type Arrivals = Arc<Mutex<Vec<Arrival>>>;

/// A config whose requests carry `name`, and which reaches the backend as
/// `server_name` with the certificate `client`.
fn config(
    name: &str,
    [backend, authz]: [SocketAddr; 2],
    server: &Issued,
    server_name: &str,
    client: &Issued,
) -> CompiledConfig {
    let group = |service: &str, addr: SocketAddr| BackendGroup {
        service_namespace: "ns".into(),
        service_name: service.into(),
        port: 443,
        endpoints: vec![BackendEndpoint {
            address: addr.ip().to_string(),
            port: addr.port().into(),
        }],
        ..Default::default()
    };
    CompiledConfig {
        routes: vec![RouteConfig {
            host: HOST.into(),
            paths: vec![PathRule {
                path: "/".into(),
                match_type: "Prefix".into(),
            }],
            service_namespace: "ns".into(),
            service_name: "app".into(),
            port: 443,
            request_headers: Some(minkgw_types::HeaderMutation {
                set: [("x-config".to_string(), name.to_string())].into(),
                ..Default::default()
            }),
            external_auth_filters: vec![ExternalAuthConfig {
                protocol: "GRPC".into(),
                service_namespace: "ns".into(),
                service_name: "authz".into(),
                port: 443,
                ..Default::default()
            }],
            ..Default::default()
        }],
        backends: vec![
            BackendGroup {
                backend_tls: Some(BackendTlsConfig {
                    ca_cert_pem: server.ca.clone(),
                    hostname: server_name.into(),
                    ..Default::default()
                }),
                ..group("app", backend)
            },
            group("authz", authz),
        ],
        // The tests run without a Gateway's name in the environment.
        gateway_backend_tls: vec![GatewayBackendTls {
            cert_pem: client.cert.clone(),
            key_pem: client.key.clone(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// A request that waits for auth while the backend's TLS settings and the
/// client certificate change uses the old ones, a later one the new ones. A
/// new client certificate alone also takes a new connection. A config that
/// changes nothing here leaves the pooled connection in use.
#[tokio::test]
async fn a_reload_changes_the_tls_identity_of_later_requests_only() {
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    // As `main` does.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = issue("*.backend.test", ServerAuth);
    let [old, new] = ["old", "new"].map(|name| issue(name, ClientAuth));
    let (backend, arrivals) = tls_backend(&server, [&old, &new]).await;

    let asked = Arc::new(AtomicUsize::new(0));
    let allowed = Arc::new(Semaphore::new(0));
    let (asked_bg, allowed_bg) = (Arc::clone(&asked), Arc::clone(&allowed));
    let (authz, _) = spawn_auth_grpc(Arc::new(move |_| {
        let (asked, allowed) = (Arc::clone(&asked_bg), Arc::clone(&allowed_bg));
        Box::pin(async move {
            asked.fetch_add(1, Ordering::SeqCst);
            allowed.acquire().await.unwrap().forget();
            Ok(tonic::Response::new(ok_response(OkHttpResponse::default())))
        })
    }))
    .await;

    let state = ProxyState {
        snapshot: Default::default(),
        lbs: Default::default(),
        l4_config: Default::default(),
        frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()),
    };
    let publish = |name: &str, server_name: &str, client: &Issued| {
        let config = config(name, [backend, authz], &server, server_name, client);
        apply_config(config, &state).unwrap();
    };
    let proxy = Arc::new(ProxyService::new(
        state.snapshot.clone(),
        ext_authz_test_metrics(),
        Arc::new(Outliers::new(OutlierConfig::default())),
        Upstream::new(Executor::default()),
    ));
    let send = || {
        let proxy = Arc::clone(&proxy);
        tokio::spawn(async move {
            let request = Request::builder()
                .uri("/")
                .header("host", HOST)
                .body(Body::empty())
                .unwrap();
            let response = proxy.handle(request).await;
            assert_eq!(response.status().as_u16(), 200);
            let body = response.into_body().collect().await.unwrap();
            assert_eq!(body.to_bytes().as_ref(), b"ok");
        })
    };
    let finish = async |request: tokio::task::JoinHandle<()>| {
        allowed.add_permits(1);
        let done = tokio::time::timeout(PATIENCE, request).await;
        done.expect("an answer in time").unwrap();
    };

    publish("a", "a.backend.test", &old);
    let held = send();
    tokio::time::timeout(PATIENCE, async {
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the authorization server is asked");
    publish("b", "b.backend.test", &new);
    finish(held).await;
    finish(send()).await;
    publish("c", "b.backend.test", &new);
    finish(send()).await;
    // Only the client certificate changes, then nothing does.
    for name in ["d", "e"] {
        publish(name, "b.backend.test", &old);
        finish(send()).await;
    }

    let arrival = |connection, server_name: &str, client: &Issued, config: &str| Arrival {
        connection,
        server_name: server_name.into(),
        client: certs(&client.cert)[0].to_vec(),
        config: config.into(),
    };
    assert_eq!(
        *arrivals.lock().unwrap(),
        [
            arrival(1, "a.backend.test", &old, "a"),
            arrival(2, "b.backend.test", &new, "b"),
            arrival(2, "b.backend.test", &new, "c"),
            arrival(3, "b.backend.test", &old, "d"),
            arrival(3, "b.backend.test", &old, "e"),
        ]
    );
}
