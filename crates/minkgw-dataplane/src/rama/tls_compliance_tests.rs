//! End-to-end integration tests for MIP-0002 Phase 3 compliance telemetry,
//! audit-only mode, live `audit` -> `enforce` flips, stale-policy connection
//! tracking (including WebSocket upgrades), and `minkgw_tls_noncompliant_certs`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use minkgw_dataplane_core::config_receiver::{ProxyState, apply_config_with_recorder};
use minkgw_dataplane_core::drain::Drain;
use minkgw_dataplane_core::ext_authz::{
    AuthCheckInput, AuthPhase, ExtAuthzClient, ExternalAuthFilter,
};
use minkgw_dataplane_core::l4_proxy::{Handoffs, run_l4_proxy_with_recorder};
use minkgw_dataplane_core::metrics::ProxyMetrics;
use minkgw_dataplane_core::mirror::{mirror_buffered, select_mirrors};
use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
use minkgw_dataplane_core::router::{MirrorTarget, RequestHeaders};
use minkgw_dataplane_core::tls::{PortServerConfigs, crypto_provider};
use minkgw_types::{
    BackendEndpoint, BackendGroup, BackendTlsConfig, ClientValidation, CompiledConfig,
    GatewayBackendTls, GatewayTlsCryptoPolicy, Listener, PathRule, RouteConfig, TlsCertRef,
    TlsCryptoRuleSet, TlsPassthroughRoute,
};
use prometheus::Registry;
use rama::Service;
use rama::extensions::ExtensionsRef;
use rama::http::server::HttpServer;
use rama::net::stream::SocketInfo;
use rama::rt::Executor;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, SignatureAlgorithm as RcgenSigAlg,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::client::Upstream;
use super::proxy::ProxyService;
use super::tls::PortTlsAcceptor;

struct Issued {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn issue_with_alg(
    cn: &str,
    sig_alg: &'static RcgenSigAlg,
    usage: ExtendedKeyUsagePurpose,
) -> Issued {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("{cn} CA"));
    let ca_key = KeyPair::generate_for(sig_alg).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, &ca_key);

    let mut leaf_params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    leaf_params.distinguished_name.push(DnType::CommonName, cn);
    leaf_params.extended_key_usages = vec![usage];
    let leaf_key = KeyPair::generate_for(sig_alg).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    Issued {
        ca_pem: ca_cert.pem(),
        cert_pem: leaf_cert.pem(),
        key_pem: leaf_key.serialize_pem(),
    }
}

fn root_store(ca_pem: &str) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    Arc::new(roots)
}

fn server_config_from_issued(issued: &Issued, alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(issued.cert_pem.as_bytes())
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(issued.key_pem.as_bytes()).unwrap();
    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn client_config_with_groups(
    ca_pem: &str,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    client_cert: Option<&Issued>,
) -> Arc<ClientConfig> {
    let mut provider = (*crypto_provider()).clone();
    provider.kx_groups = groups;
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(root_store(ca_pem));
    let mut cfg = match client_cert {
        Some(cc) => {
            let certs: Vec<_> = CertificateDer::pem_slice_iter(cc.cert_pem.as_bytes())
                .map(|c| c.unwrap())
                .collect();
            let key = PrivateKeyDer::from_pem_slice(cc.key_pem.as_bytes()).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn block_p256_rule() -> TlsCryptoRuleSet {
    TlsCryptoRuleSet {
        min_tls_version: "TLS1_2".to_string(),
        blocked_key_algorithms: vec!["P-256".to_string()],
        ..Default::default()
    }
}

fn applied_info_series(registry: &Registry) -> Vec<(String, String, i64)> {
    let Some(mf) = registry
        .gather()
        .into_iter()
        .find(|mf| mf.name() == "minkgw_tls_policy_applied_info")
    else {
        return Vec::new();
    };
    mf.get_metric()
        .iter()
        .map(|m| {
            let mut enf = String::new();
            let mut aud = String::new();
            for lp in m.get_label() {
                if lp.name() == "enforce_digest" {
                    enf = lp.value().to_string();
                } else if lp.name() == "audit_digest" {
                    aud = lp.value().to_string();
                }
            }
            (enf, aud, m.get_gauge().get_value() as i64)
        })
        .collect()
}

fn noncompliant_cert_series(registry: &Registry) -> Vec<(String, String, i64)> {
    let Some(mf) = registry
        .gather()
        .into_iter()
        .find(|mf| mf.name() == "minkgw_tls_noncompliant_certs")
    else {
        return Vec::new();
    };
    mf.get_metric()
        .iter()
        .map(|m| {
            let mut role = String::new();
            let mut alg = String::new();
            for lp in m.get_label() {
                if lp.name() == "role" {
                    role = lp.value().to_string();
                } else if lp.name() == "algorithm" {
                    alg = lp.value().to_string();
                }
            }
            (role, alg, m.get_gauge().get_value() as i64)
        })
        .collect()
}

fn make_proxy_state(metrics: &ProxyMetrics) -> Arc<ProxyState> {
    let tls = Arc::new(
        PortServerConfigs::with_bootstrap_cert()
            .unwrap()
            .with_compliance_recorder(Arc::clone(&metrics.tls_compliance)),
    );
    Arc::new(ProxyState {
        snapshot: Default::default(),
        lbs: Default::default(),
        l4_config: Default::default(),
        frontend_tls: tls,
    })
}

fn https_config(
    port: u16,
    server: &Issued,
    backend_addr: SocketAddr,
    policy: Option<GatewayTlsCryptoPolicy>,
    client_ca: Option<&Issued>,
    backend_tls: Option<&Issued>,
    gateway_client_cert: Option<&Issued>,
) -> CompiledConfig {
    let listener = Listener {
        name: "https".to_string(),
        port: u32::from(port),
        protocol: "HTTPS".to_string(),
        hostname: "app.example.com".to_string(),
        tls_cert_ref: Some(TlsCertRef {
            cert_pem: server.cert_pem.clone(),
            key_pem: server.key_pem.clone(),
        }),
        client_validation: client_ca.map(|ca| ClientValidation {
            ca_cert_pems: vec![ca.ca_pem.clone()],
            mode: "AllowValidOnly".to_string(),
        }),
        ..Default::default()
    };
    let route = RouteConfig {
        host: "app.example.com".to_string(),
        listener_name: "https".to_string(),
        listener_hostname: "app.example.com".to_string(),
        listener_port: u32::from(port),
        service_namespace: "default".to_string(),
        service_name: "app".to_string(),
        port: u32::from(backend_addr.port()),
        protocol: "HTTP".to_string(),
        paths: vec![PathRule {
            path: "/".to_string(),
            match_type: "Prefix".to_string(),
        }],
        ..Default::default()
    };
    CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![listener],
        routes: vec![route],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(backend_addr.port()),
            endpoints: vec![BackendEndpoint {
                address: backend_addr.ip().to_string(),
                port: u32::from(backend_addr.port()),
            }],
            backend_tls: backend_tls.map(|bt| BackendTlsConfig {
                ca_cert_pem: bt.ca_pem.clone(),
                hostname: "backend.example.com".to_string(),
                ..Default::default()
            }),
            service_exists: true,
        }],
        gateway_backend_tls: gateway_client_cert
            .map(|cc| {
                vec![GatewayBackendTls {
                    gateway_namespace: String::new(),
                    gateway_name: String::new(),
                    cert_pem: cc.cert_pem.clone(),
                    key_pem: cc.key_pem.clone(),
                    cert_blocked: false,
                }]
            })
            .unwrap_or_default(),
        gateway_tls_crypto_policies: policy.into_iter().collect(),
        ..Default::default()
    }
}

async fn spawn_http_backend(body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    addr
}

async fn spawn_https_frontend(
    state: Arc<ProxyState>,
    metrics: Arc<ProxyMetrics>,
    port: u16,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exec = Executor::default();
    let upstream = Upstream::new_with_snapshot_and_compliance(
        exec.clone(),
        state.snapshot.clone(),
        Some(Arc::clone(&metrics.tls_compliance)),
    );
    let proxy = Arc::new(
        ProxyService::new(
            state.snapshot.clone(),
            metrics,
            Arc::new(Outliers::new(OutlierConfig::default())),
            upstream,
        )
        .with_upgrades(exec.clone(), Some(Duration::from_secs(30))),
    );
    let acceptor = PortTlsAcceptor::new(
        Arc::clone(&state.frontend_tls),
        HttpServer::auto(exec.clone()).service(proxy),
    );
    tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let rama_tcp = rama::tcp::TcpStream::new(tcp);
                let local = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                rama_tcp
                    .extensions()
                    .insert(SocketInfo::new(Some(local.into()), peer.into()));
                let _ = acc.serve(rama_tcp).await;
            });
        }
    });
    addr
}

async fn wait_for_gauge(gauge: &prometheus::IntGauge, expected: i64) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if gauge.get() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for gauge == {expected}, actual == {}",
            gauge.get()
        )
    });
}

#[tokio::test]
async fn live_audit_to_enforce_flip_tracks_stale_policy_and_zero_allowed_semantics() {
    let (metrics_val, _registry) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let server_cert = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("hello").await;
    let port = 443u16;

    // Start in audit-only mode blocking P-256.
    let audit_policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(block_p256_rule()),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-p256-00000001".into(),
    };
    apply_config_with_recorder(
        https_config(
            port,
            &server_cert,
            backend,
            Some(audit_policy),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();

    // 1. P-256-only client succeeds under audit and records audited kx_group violation.
    let p256_connector = TlsConnector::from(client_config_with_groups(
        &server_cert.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
        None,
    ));
    let mut pre_flip = p256_connector
        .connect(name.clone(), TcpStream::connect(front).await.unwrap())
        .await
        .expect("secp256r1-only must succeed under audit mode");
    pre_flip
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = pre_flip.read(&mut buf).await.unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("200 OK"));
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "kx_group", "secp256r1"])
            .get(),
        1
    );
    assert_eq!(
        metrics
            .tls_connections_stale_policy
            .with_label_values(&["frontend"])
            .get(),
        0
    );

    // 2. Mixed [secp256r1, X25519] client succeeds under audit with ZERO new violations.
    let mixed_connector = TlsConnector::from(client_config_with_groups(
        &server_cert.ca_pem,
        vec![
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
        ],
        None,
    ));
    let mut mixed_audit = mixed_connector
        .connect(name.clone(), TcpStream::connect(front).await.unwrap())
        .await
        .expect("mixed [secp256r1, X25519] must succeed under audit");
    mixed_audit
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = Vec::new();
    let _ = mixed_audit.read_to_end(&mut tmp).await;
    drop(mixed_audit);
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "kx_group", "secp256r1"])
            .get(),
        1,
        "mixed [secp256r1, X25519] must NOT trigger a kx_group audit violation"
    );

    // 3. Flip live to enforce blocking P-256 while pre_flip stays open.
    let enforce_policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(block_p256_rule()),
        audit: None,
        enforce_policy_digest: "enf-p256-00000002".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };
    apply_config_with_recorder(
        https_config(
            port,
            &server_cert,
            backend,
            Some(enforce_policy),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let stale_fe = metrics
        .tls_connections_stale_policy
        .with_label_values(&["frontend"]);
    wait_for_gauge(&stale_fe, 1).await;

    // 4. Post-flip secp256r1-only client is rejected with failure + rejected violation.
    let rejected = p256_connector
        .connect(name.clone(), TcpStream::connect(front).await.unwrap())
        .await;
    assert!(rejected.is_err(), "secp256r1-only must fail under enforce");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        metrics
            .tls_handshake_failures_total
            .with_label_values(&["frontend", "kx_group"])
            .get(),
        1
    );
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "rejected", "kx_group", "secp256r1"])
            .get(),
        1
    );

    // 5. Mixed [secp256r1, X25519] client still succeeds under enforce.
    let mut mixed_enforce = mixed_connector
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .expect("mixed [secp256r1, X25519] must succeed under enforce");
    mixed_enforce
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tmp.clear();
    let _ = mixed_enforce.read_to_end(&mut tmp).await;
    drop(mixed_enforce);

    // 6. Closing the pre-flip connection returns stale_policy gauge to 0.
    let _ = pre_flip.shutdown().await;
    drop(pre_flip);
    wait_for_gauge(&stale_fe, 0).await;
}

#[tokio::test]
async fn websocket_upgrade_over_https_holds_frontend_stale_policy_guard_until_closed() {
    let (metrics_val, _registry) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let server_cert = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    // Minimal WebSocket echo backend.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ws_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
            let _ = sock.write_all(resp).await;
            let mut msg = [0u8; 64];
            while let Ok(n) = sock.read(&mut msg).await {
                if n == 0 {
                    break;
                }
                if sock.write_all(&msg[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    let port = 443u16;
    let audit_policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(block_p256_rule()),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-ws-0000000001".into(),
    };
    apply_config_with_recorder(
        https_config(
            port,
            &server_cert,
            ws_addr,
            Some(audit_policy),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let connector = TlsConnector::from(client_config_with_groups(
        &server_cert.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    ));
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut ws = connector
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    ws.write_all(
        b"GET /ws HTTP/1.1\r\nHost: app.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp_buf = [0u8; 256];
    let n = ws.read(&mut resp_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&resp_buf[..n])
            .unwrap()
            .contains("101 Switching Protocols")
    );

    // Flip live to enforce while the upgraded WebSocket stays open.
    let enforce_policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(block_p256_rule()),
        audit: None,
        enforce_policy_digest: "enf-ws-0000000002".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };
    apply_config_with_recorder(
        https_config(
            port,
            &server_cert,
            ws_addr,
            Some(enforce_policy),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let stale_fe = metrics
        .tls_connections_stale_policy
        .with_label_values(&["frontend"]);
    wait_for_gauge(&stale_fe, 1).await;

    // Traffic still flows through the upgraded tunnel while stale_policy == 1.
    ws.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    ws.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    assert_eq!(stale_fe.get(), 1);

    let _ = ws.shutdown().await;
    drop(ws);
    wait_for_gauge(&stale_fe, 0).await;
}

struct EmptyHeaders;

impl RequestHeaders for EmptyHeaders {
    fn get(&self, _name: &str) -> Option<&[u8]> {
        None
    }

    fn contains(&self, _name: &str) -> bool {
        false
    }

    fn for_each(&self, _visit: &mut dyn FnMut(&str, &[u8])) {}
}

#[tokio::test]
async fn audit_only_mode_covers_mtls_upstream_tlsroute_mirror_ext_authz_and_noncompliant_certs() {
    let (metrics_val, registry) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);

    let p256_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let p256_term = issue_with_alg(
        "term.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let p256_client_ca = issue_with_alg(
        "cli.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let p256_backend = issue_with_alg(
        "backend.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let p256_gw_client = issue_with_alg(
        "gw-client.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let p384_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    // Spawn a TLS backend accepting HTTP/1.1 requests.
    let tls_backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_backend_addr = tls_backend_listener.local_addr().unwrap();
    let tls_backend_acceptor = TlsAcceptor::from(server_config_from_issued(
        &p256_backend,
        vec![b"http/1.1".to_vec()],
    ));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_backend_listener.accept().await {
            let acc = tls_backend_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    // Spawn a TLS endpoint for ext_authz (completes h2 TLS handshake; RPC fails with 502 but TLS audit runs).
    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();
    let auth_acceptor = TlsAcceptor::from(server_config_from_issued(
        &p256_backend,
        vec![b"h2".to_vec()],
    ));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = auth_listener.accept().await {
            let acc = auth_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let audit_policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(block_p256_rule()),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-all-0000000001".into(),
    };

    let mut cfg = https_config(
        443,
        &p256_srv,
        tls_backend_addr,
        Some(audit_policy.clone()),
        Some(&p256_client_ca),
        Some(&p256_backend),
        Some(&p256_gw_client),
    );
    // Add a TLSRoute Terminate listener (with P-256 cert) and an ext_authz backend.
    cfg.listeners.push(Listener {
        name: "tls-term".to_string(),
        port: 9443,
        protocol: "TLS".to_string(),
        hostname: "term.example.com".to_string(),
        ..Default::default()
    });
    cfg.tls_passthrough_routes.push(TlsPassthroughRoute {
        listener_name: "tls-term".to_string(),
        listener_port: 9443,
        listener_hostname: "term.example.com".to_string(),
        sni_hostnames: vec!["term.example.com".to_string()],
        route_hostnames: vec!["term.example.com".to_string()],
        backend_namespace: "default".to_string(),
        backend_service: "app".to_string(),
        backend_port: u32::from(tls_backend_addr.port()),
        tls_mode: "Terminate".to_string(),
        cert_pem: p256_srv.cert_pem.clone(),
        key_pem: p256_srv.key_pem.clone(),
        ..Default::default()
    });
    cfg.backends.push(BackendGroup {
        service_namespace: "default".to_string(),
        service_name: "authz".to_string(),
        port: u32::from(auth_addr.port()),
        endpoints: vec![BackendEndpoint {
            address: auth_addr.ip().to_string(),
            port: u32::from(auth_addr.port()),
        }],
        backend_tls: Some(BackendTlsConfig {
            ca_cert_pem: p256_backend.ca_pem.clone(),
            hostname: "backend.example.com".to_string(),
            ..Default::default()
        }),
        service_exists: true,
    });

    apply_config_with_recorder(cfg, &state, Some(&metrics.tls_compliance)).unwrap();

    // Verify noncompliant cert inventory counts all 4 roles accurately!
    let certs = noncompliant_cert_series(&registry);
    assert!(
        certs.contains(&("listener".into(), "p256".into(), 2)),
        "certs={certs:?}"
    );
    assert!(
        certs.contains(&("frontend_ca".into(), "p256".into(), 1)),
        "certs={certs:?}"
    );
    assert!(
        certs.contains(&("backend_client".into(), "p256".into(), 1)),
        "certs={certs:?}"
    );
    assert!(
        certs.contains(&("backend_ca".into(), "p256".into(), 2)),
        "certs={certs:?}"
    );

    // 1. Frontend mTLS + backend Upstream (both P-256, audit-only succeeds!).
    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), 443).await;
    let mtls_connector = TlsConnector::from(client_config_with_groups(
        &p256_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        Some(&p256_client_ca),
    ));
    let mut s = mtls_connector
        .connect(
            ServerName::try_from("app.example.com".to_string()).unwrap(),
            TcpStream::connect(front).await.unwrap(),
        )
        .await
        .expect("frontend mTLS + backend P-256 must succeed under audit-only");
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = Vec::new();
    let _ = s.read_to_end(&mut body).await;
    assert!(String::from_utf8_lossy(&body).contains("200 OK"));

    // 2. RequestMirror over TLS to P-256 backend.
    let snap = state.snapshot.load();
    let mirror_target = MirrorTarget {
        service_namespace: Arc::from("default"),
        service_name: Arc::from("app"),
        port: tls_backend_addr.port(),
        numerator: 1,
        denominator: 1,
    };
    let mirrors = select_mirrors(
        &[mirror_target],
        "GET",
        "/",
        "app.example.com",
        &EmptyHeaders,
        &snap,
        &metrics,
    );
    mirror_buffered(&mirrors, &rama::bytes::Bytes::new(), None, &metrics);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 3. ext_authz gRPC TLS dial to P-256 backend.
    let auth_client = ExtAuthzClient::with_timeout(Duration::from_secs(2));
    let filter = ExternalAuthFilter {
        protocol: Arc::from("GRPC"),
        service_namespace: Arc::from("default"),
        service_name: Arc::from("authz"),
        port: auth_addr.port(),
        allow_all_request_headers: false,
        allowed_request_headers: Vec::new(),
        forward_body_max_size: 0,
        fail_closed_invalid: false,
    };
    let input = AuthCheckInput {
        method: "GET",
        path_and_query: "/",
        host: "app.example.com",
        socket_is_tls: true,
        protocol: "HTTP/1.1",
        headers: &EmptyHeaders,
        body: None,
        peer_addr: None,
        local_addr: None,
        local_port: 443,
        sni: Some("app.example.com"),
        client_cert: None,
        traceparent: None,
        time: std::time::SystemTime::UNIX_EPOCH,
    };
    let _ = auth_client
        .check(&filter, AuthPhase::PreRouting, &input, &snap, &metrics)
        .await;

    // 4. TLSRoute Terminate listener via run_l4_proxy_with_recorder.
    let term_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let term_state = make_proxy_state(&metrics);
    let term_cfg = CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "tls-term".to_string(),
            port: u32::from(term_port),
            protocol: "TLS".to_string(),
            hostname: "term.example.com".to_string(),
            ..Default::default()
        }],
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            listener_name: "tls-term".to_string(),
            listener_port: u32::from(term_port),
            listener_hostname: "term.example.com".to_string(),
            sni_hostnames: vec!["term.example.com".to_string()],
            route_hostnames: vec!["term.example.com".to_string()],
            backend_namespace: "default".to_string(),
            backend_service: "app".to_string(),
            backend_port: u32::from(tls_backend_addr.port()),
            tls_mode: "Terminate".to_string(),
            cert_pem: p256_term.cert_pem.clone(),
            key_pem: p256_term.key_pem.clone(),
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(tls_backend_addr.port()),
            endpoints: vec![BackendEndpoint {
                address: tls_backend_addr.ip().to_string(),
                port: u32::from(tls_backend_addr.port()),
            }],
            backend_tls: Some(BackendTlsConfig {
                ca_cert_pem: p256_backend.ca_pem.clone(),
                hostname: "backend.example.com".to_string(),
                ..Default::default()
            }),
            service_exists: true,
        }],
        gateway_tls_crypto_policies: vec![audit_policy.clone()],
        ..Default::default()
    };
    apply_config_with_recorder(term_cfg, &term_state, Some(&metrics.tls_compliance)).unwrap();
    let (http_tx, _http_rx) = mpsc::channel(4);
    let (https_tx, _https_rx) = mpsc::channel(4);
    let drain = Drain::default();
    let l4_task = tokio::spawn(run_l4_proxy_with_recorder(
        term_state.l4_config.clone(),
        term_state.lbs.clone(),
        Handoffs {
            http: http_tx,
            https: https_tx,
        },
        drain.clone(),
        Some(Arc::clone(&metrics.tls_compliance)),
    ));
    let term_addr: SocketAddr = (Ipv4Addr::LOCALHOST, term_port).into();
    let term_connector = TlsConnector::from(client_config_with_groups(
        &p256_term.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    ));
    let mut term_stream = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(tcp) = TcpStream::connect(term_addr).await {
                return term_connector
                    .connect(
                        ServerName::try_from("term.example.com".to_string()).unwrap(),
                        tcp,
                    )
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    term_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut term_buf = Vec::new();
    let _ = term_stream.read_to_end(&mut term_buf).await;
    assert!(String::from_utf8_lossy(&term_buf).contains("200 OK"));
    drain.start();
    let _ = tokio::time::timeout(Duration::from_secs(2), l4_task).await;

    // Verify audited violations incremented across frontend & backend, and zero rejected!
    assert!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "server_cert_key", "p256"])
            .get()
            >= 2,
        "expected HTTPS + TLSRoute Terminate audited server_cert_key"
    );
    assert!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "client_cert_key", "p256"])
            .get()
            >= 1,
        "expected mTLS audited client_cert_key"
    );
    assert!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["backend", "audited", "backend_cert_key", "p256"])
            .get()
            >= 3,
        "expected Upstream + Mirror + ext_authz + TLSRoute Terminate audited backend_cert_key"
    );
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "rejected", "server_cert_key", "p256"])
            .get(),
        0
    );
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["backend", "rejected", "backend_cert_key", "p256"])
            .get(),
        0
    );

    // Rotate to P-384 everywhere and confirm noncompliant cert gauge clears completely.
    let p384_ca = issue_with_alg(
        "cli.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let p384_backend = issue_with_alg(
        "backend.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let p384_gw_client = issue_with_alg(
        "gw-client.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let rotated = https_config(
        443,
        &p384_srv,
        tls_backend_addr,
        Some(audit_policy),
        Some(&p384_ca),
        Some(&p384_backend),
        Some(&p384_gw_client),
    );
    apply_config_with_recorder(rotated, &state, Some(&metrics.tls_compliance)).unwrap();
    assert!(
        noncompliant_cert_series(&registry).is_empty(),
        "rotating all certs/CAs to P-384 must clear minkgw_tls_noncompliant_certs"
    );
}

#[test]
fn applied_policy_info_label_swap_and_bootstrap_exclusion() {
    let (metrics, registry) = ProxyMetrics::isolated();
    let state = make_proxy_state(&metrics);
    let dummy_backend: SocketAddr = "127.0.0.1:8080".parse().unwrap();

    // HTTPS listener with NO tls_cert_ref (falls back to bootstrap cert) must NOT
    // count bootstrap in minkgw_tls_noncompliant_certs.
    let bootstrap_only = |policy: Option<GatewayTlsCryptoPolicy>| CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "https".to_string(),
            port: 443,
            protocol: "HTTPS".to_string(),
            hostname: "app.example.com".to_string(),
            ..Default::default()
        }],
        routes: vec![RouteConfig {
            host: "app.example.com".to_string(),
            listener_name: "https".to_string(),
            listener_port: 443,
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: 8080,
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: 8080,
            endpoints: vec![BackendEndpoint {
                address: dummy_backend.ip().to_string(),
                port: 8080,
            }],
            backend_tls: None,
            service_exists: true,
        }],
        gateway_tls_crypto_policies: policy.into_iter().collect(),
        ..Default::default()
    };

    apply_config_with_recorder(bootstrap_only(None), &state, Some(&metrics.tls_compliance))
        .unwrap();
    assert_eq!(
        applied_info_series(&registry),
        vec![("default".into(), "none".into(), 1)]
    );
    assert!(noncompliant_cert_series(&registry).is_empty());

    let p_aud = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(block_p256_rule()),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-1".into(),
    };
    apply_config_with_recorder(
        bootstrap_only(Some(p_aud)),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();
    assert_eq!(
        applied_info_series(&registry),
        vec![("default".into(), "aud-1".into(), 1)]
    );
    assert!(noncompliant_cert_series(&registry).is_empty());

    let p_both = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(block_p256_rule()),
        audit: Some(block_p256_rule()),
        enforce_policy_digest: "enf-1".into(),
        audit_policy_digest: "aud-1".into(),
    };
    apply_config_with_recorder(
        bootstrap_only(Some(p_both)),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();
    assert_eq!(
        applied_info_series(&registry),
        vec![("enf-1".into(), "aud-1".into(), 1)]
    );
    assert!(noncompliant_cert_series(&registry).is_empty());

    apply_config_with_recorder(bootstrap_only(None), &state, Some(&metrics.tls_compliance))
        .unwrap();
    assert_eq!(
        applied_info_series(&registry),
        vec![("default".into(), "none".into(), 1)]
    );
}

fn tls12_only_client_config(ca_pem: &str) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(root_store(ca_pem))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[tokio::test]
async fn tls12_only_client_audited_post_handshake_without_false_negatives_or_positives() {
    let (metrics_val, _registry) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let server_cert = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("tls12").await;
    let port = 443u16;

    // 1. Audit policy requiring TLS 1.3 must flag a TLS 1.2-only client post-handshake.
    let tls13_audit = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            ..Default::default()
        }),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-tls13-00000001".into(),
    };
    apply_config_with_recorder(
        https_config(
            port,
            &server_cert,
            backend,
            Some(tls13_audit),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let connector = TlsConnector::from(tls12_only_client_config(&server_cert.ca_pem));
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();

    let mut s = connector
        .connect(name.clone(), TcpStream::connect(front).await.unwrap())
        .await
        .expect("TLS 1.2-only client must succeed in audit-only mode");
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = Vec::new();
    let _ = s.read_to_end(&mut tmp).await;
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "tls_version", "TLSv1.2"])
            .get(),
        1,
        "TLS 1.2-only client must be flagged post-handshake under TLS 1.3 audit policy"
    );

    // 2. Audit policy permitting TLS 1.2 (with ECDSA P-384 cert) must emit ZERO violations
    //    for the same TLS 1.2-only client (no false positives).
    let tls12_ok_audit = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            blocked_key_algorithms: vec!["P-256".to_string()],
            ..Default::default()
        }),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-tls12-ok-00001".into(),
    };
    apply_config_with_recorder(
        https_config(
            port,
            &server_cert,
            backend,
            Some(tls12_ok_audit),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let mut s2 = connector
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    s2.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tmp.clear();
    let _ = s2.read_to_end(&mut tmp).await;
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "tls_version", "TLSv1.2"])
            .get(),
        1,
        "TLS 1.2-only client must NOT trigger tls_version when TLS 1.2 is permitted"
    );
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "server_cert_key", "p384"])
            .get(),
        0
    );
    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "signature_scheme", "other"])
            .get(),
        0
    );
}

#[tokio::test]
async fn min_tls12_with_tls13_only_cipher_suites_flags_tls_version_for_tls12_client() {
    let (metrics_val, _registry) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let server_cert = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("tls13-suites-only").await;
    let port = 443u16;

    // `min_tls_version: TLS1_2` paired with a TLS 1.3-only cipher suite list
    // excludes TLS 1.2 from `CompiledRuleSet::protocol_versions`, so a TLS 1.2
    // client must still be flagged as `reason="tls_version"`.
    let policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
            ..Default::default()
        }),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-13suites-00001".into(),
    };
    apply_config_with_recorder(
        https_config(port, &server_cert, backend, Some(policy), None, None, None),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let connector = TlsConnector::from(tls12_only_client_config(&server_cert.ca_pem));
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();

    let mut s = connector
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .expect("TLS 1.2 client must succeed in audit-only mode");
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = Vec::new();
    let _ = s.read_to_end(&mut tmp).await;

    assert_eq!(
        metrics
            .tls_policy_violations_total
            .with_label_values(&["frontend", "audited", "tls_version", "TLSv1.2"])
            .get(),
        1,
        "min_tls_version=TLS1_2 with TLS 1.3-only cipher_suites must flag TLSv1.2 client"
    );
}

fn p256_only_sig_client_config(ca_pem: &str) -> Arc<ClientConfig> {
    let provider = minkgw_dataplane_core::tls_policy::CompiledRuleSet::compile(&TlsCryptoRuleSet {
        min_tls_version: "TLS1_2".to_string(),
        signature_algorithms: vec!["ecdsa_secp256r1_sha256".to_string()],
        ..Default::default()
    })
    .unwrap()
    .provider;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(root_store(ca_pem))
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn p384_sig_only_audit_policy(digest: &str) -> GatewayTlsCryptoPolicy {
    GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
            ..Default::default()
        }),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: digest.into(),
    }
}

async fn flush_client_tls(conn: &mut rustls::ClientConnection, tcp: &mut TcpStream) {
    let mut out = Vec::new();
    while conn.wants_write() {
        out.clear();
        conn.write_tls(&mut out).unwrap();
        if !out.is_empty() {
            tcp.write_all(&out).await.unwrap();
        }
    }
}

async fn read_client_tls_once(conn: &mut rustls::ClientConnection, tcp: &mut TcpStream) {
    let mut buf = [0u8; 8192];
    let n = tcp.read(&mut buf).await.unwrap();
    assert!(n > 0, "server closed connection mid-handshake");
    let mut rd = &buf[..n];
    while !rd.is_empty() {
        let consumed = conn.read_tls(&mut rd).unwrap();
        conn.process_new_packets().unwrap();
        if consumed == 0 {
            break;
        }
    }
}

#[tokio::test]
async fn stale_policy_gauge_tracks_mid_handshake_policy_rotation_until_close() {
    let (metrics_val, _registry) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let server_cert = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("mid-rotate").await;
    let port = 443u16;

    let pol_a = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(block_p256_rule()),
        audit: None,
        enforce_policy_digest: "enf-a-0000000001".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };
    let pol_b = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            blocked_key_algorithms: vec!["P-256".to_string()],
            ..Default::default()
        }),
        audit: None,
        enforce_policy_digest: "enf-b-0000000002".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };

    apply_config_with_recorder(
        https_config(port, &server_cert, backend, Some(pol_a), None, None, None),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();
    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;

    // 1. HTTPS mid-handshake rotation: send ClientHello, read server flight so
    //    PortConfig::get_config has selected policy A and server awaits client Finished.
    let cli_cfg = client_config_with_groups(
        &server_cert.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut cli_conn = rustls::ClientConnection::new(Arc::clone(&cli_cfg), name.clone()).unwrap();
    let mut tcp = TcpStream::connect(front).await.unwrap();
    flush_client_tls(&mut cli_conn, &mut tcp).await;
    while !cli_conn.wants_write() {
        read_client_tls_once(&mut cli_conn, &mut tcp).await;
    }
    assert!(cli_conn.wants_write());

    // Rotate to Policy B BEFORE finishing the handshake.
    apply_config_with_recorder(
        https_config(port, &server_cert, backend, Some(pol_b), None, None, None),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();

    // Finish handshake and keep connection open via HTTP/1.1 keep-alive.
    flush_client_tls(&mut cli_conn, &mut tcp).await;
    std::io::Write::write_all(
        &mut cli_conn.writer(),
        b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n",
    )
    .unwrap();
    flush_client_tls(&mut cli_conn, &mut tcp).await;
    let mut resp_bytes = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        read_client_tls_once(&mut cli_conn, &mut tcp).await;
        match std::io::Read::read(&mut cli_conn.reader(), &mut tmp) {
            Ok(n) if n > 0 => resp_bytes.extend_from_slice(&tmp[..n]),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("unexpected reader error: {e}"),
        }
        if String::from_utf8_lossy(&resp_bytes).contains("mid-rotate") {
            break;
        }
    }

    let stale_fe = metrics
        .tls_connections_stale_policy
        .with_label_values(&["frontend"]);
    assert_eq!(
        stale_fe.get(),
        1,
        "HTTPS connection selected under policy A must count as stale after mid-handshake flip to B"
    );
    drop(cli_conn);
    drop(tcp);
    wait_for_gauge(&stale_fe, 0).await;

    // 2. TLSRoute Terminate mid-handshake rotation: same guarantee via L4Config epoch.
    let term_cert = issue_with_alg(
        "term.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let term_cli_cfg = client_config_with_groups(
        &term_cert.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let term_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let term_cfg = |digest: &str, min_ver: &str| CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "tls-term".to_string(),
            port: u32::from(term_port),
            protocol: "TLS".to_string(),
            hostname: "term.example.com".to_string(),
            ..Default::default()
        }],
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            listener_name: "tls-term".to_string(),
            listener_port: u32::from(term_port),
            listener_hostname: "term.example.com".to_string(),
            sni_hostnames: vec!["term.example.com".to_string()],
            route_hostnames: vec!["term.example.com".to_string()],
            backend_namespace: "default".to_string(),
            backend_service: "app".to_string(),
            backend_port: u32::from(backend.port()),
            tls_mode: "Terminate".to_string(),
            cert_pem: term_cert.cert_pem.clone(),
            key_pem: term_cert.key_pem.clone(),
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(backend.port()),
            endpoints: vec![BackendEndpoint {
                address: backend.ip().to_string(),
                port: u32::from(backend.port()),
            }],
            backend_tls: None,
            service_exists: true,
        }],
        gateway_tls_crypto_policies: vec![GatewayTlsCryptoPolicy {
            gateway_namespace: String::new(),
            gateway_name: String::new(),
            enforce: Some(TlsCryptoRuleSet {
                min_tls_version: min_ver.to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                ..Default::default()
            }),
            audit: None,
            enforce_policy_digest: digest.into(),
            audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
        }],
        ..Default::default()
    };
    let (metrics_term_val, _reg2) = ProxyMetrics::isolated();
    let metrics_term = Arc::new(metrics_term_val);
    let term_state = make_proxy_state(&metrics_term);
    apply_config_with_recorder(
        term_cfg("enf-term-a-00001", "TLS1_2"),
        &term_state,
        Some(&metrics_term.tls_compliance),
    )
    .unwrap();
    let (http_tx, _http_rx) = mpsc::channel(4);
    let (https_tx, _https_rx) = mpsc::channel(4);
    let drain = Drain::default();
    let l4_task = tokio::spawn(run_l4_proxy_with_recorder(
        term_state.l4_config.clone(),
        term_state.lbs.clone(),
        Handoffs {
            http: http_tx,
            https: https_tx,
        },
        drain.clone(),
        Some(Arc::clone(&metrics_term.tls_compliance)),
    ));
    let term_addr: SocketAddr = (Ipv4Addr::LOCALHOST, term_port).into();
    let mut term_tcp = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(s) = TcpStream::connect(term_addr).await {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let term_name = ServerName::try_from("term.example.com".to_string()).unwrap();
    let mut term_cli = rustls::ClientConnection::new(term_cli_cfg, term_name).unwrap();
    flush_client_tls(&mut term_cli, &mut term_tcp).await;
    while !term_cli.wants_write() {
        read_client_tls_once(&mut term_cli, &mut term_tcp).await;
    }
    assert!(term_cli.wants_write());

    // Rotate TLSRoute Terminate policy to B before client Finished.
    apply_config_with_recorder(
        term_cfg("enf-term-b-00002", "TLS1_3"),
        &term_state,
        Some(&metrics_term.tls_compliance),
    )
    .unwrap();
    flush_client_tls(&mut term_cli, &mut term_tcp).await;
    std::io::Write::write_all(
        &mut term_cli.writer(),
        b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: keep-alive\r\n\r\n",
    )
    .unwrap();
    flush_client_tls(&mut term_cli, &mut term_tcp).await;
    resp_bytes.clear();
    loop {
        read_client_tls_once(&mut term_cli, &mut term_tcp).await;
        match std::io::Read::read(&mut term_cli.reader(), &mut tmp) {
            Ok(n) if n > 0 => resp_bytes.extend_from_slice(&tmp[..n]),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("unexpected term reader error: {e}"),
        }
        if String::from_utf8_lossy(&resp_bytes).contains("mid-rotate") {
            break;
        }
    }
    let stale_term = metrics_term
        .tls_connections_stale_policy
        .with_label_values(&["frontend"]);
    assert_eq!(
        stale_term.get(),
        1,
        "TLSRoute Terminate connection selected under policy A must count as stale after flip to B"
    );
    drop(term_cli);
    drop(term_tcp);
    wait_for_gauge(&stale_term, 0).await;
    drain.start();
    let _ = tokio::time::timeout(Duration::from_secs(2), l4_task).await;
}

#[tokio::test]
async fn signing_scheme_audit_counted_once_on_full_and_once_on_resumed_frontends() {
    let p256_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("sig-once").await;
    let cli_cfg = p256_only_sig_client_config(&p256_srv.ca_pem);

    // 1. HTTPS frontend
    let (metrics_val, _reg) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let port = 443u16;
    apply_config_with_recorder(
        https_config(
            port,
            &p256_srv,
            backend,
            Some(p384_sig_only_audit_policy("aud-sig-https-01")),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();
    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let connector = TlsConnector::from(Arc::clone(&cli_cfg));
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();

    // First (full) handshake: read full response so TLS 1.3 NewSessionTicket arrives.
    let mut s1 = connector
        .connect(name.clone(), TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        s1.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    s1.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = s1.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("sig-once"));

    let sig_counter = metrics.tls_policy_violations_total.with_label_values(&[
        "frontend",
        "audited",
        "signature_scheme",
        "ecdsa_secp256r1_sha256",
    ]);
    assert_eq!(
        sig_counter.get(),
        1,
        "HTTPS full handshake must count signature_scheme audit violation exactly once"
    );

    // Second (resumed) handshake: signing callback does NOT run, offered-set fallback records 1.
    let mut s2 = connector
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        s2.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    s2.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = s2.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("sig-once"));
    assert_eq!(
        sig_counter.get(),
        2,
        "HTTPS resumed handshake must fall back to offered-set audit and increment by exactly 1"
    );

    // 2. TLSRoute Terminate frontend
    let p256_term = issue_with_alg(
        "term.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let term_cli_cfg = p256_only_sig_client_config(&p256_term.ca_pem);
    let (metrics_t_val, _reg2) = ProxyMetrics::isolated();
    let metrics_t = Arc::new(metrics_t_val);
    let term_state = make_proxy_state(&metrics_t);
    let term_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let term_cfg = CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "tls-term".to_string(),
            port: u32::from(term_port),
            protocol: "TLS".to_string(),
            hostname: "term.example.com".to_string(),
            ..Default::default()
        }],
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            listener_name: "tls-term".to_string(),
            listener_port: u32::from(term_port),
            listener_hostname: "term.example.com".to_string(),
            sni_hostnames: vec!["term.example.com".to_string()],
            route_hostnames: vec!["term.example.com".to_string()],
            backend_namespace: "default".to_string(),
            backend_service: "app".to_string(),
            backend_port: u32::from(backend.port()),
            tls_mode: "Terminate".to_string(),
            cert_pem: p256_term.cert_pem.clone(),
            key_pem: p256_term.key_pem.clone(),
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(backend.port()),
            endpoints: vec![BackendEndpoint {
                address: backend.ip().to_string(),
                port: u32::from(backend.port()),
            }],
            backend_tls: None,
            service_exists: true,
        }],
        gateway_tls_crypto_policies: vec![p384_sig_only_audit_policy("aud-sig-term-001")],
        ..Default::default()
    };
    apply_config_with_recorder(term_cfg, &term_state, Some(&metrics_t.tls_compliance)).unwrap();
    let (http_tx, _http_rx) = mpsc::channel(4);
    let (https_tx, _https_rx) = mpsc::channel(4);
    let drain = Drain::default();
    let l4_task = tokio::spawn(run_l4_proxy_with_recorder(
        term_state.l4_config.clone(),
        term_state.lbs.clone(),
        Handoffs {
            http: http_tx,
            https: https_tx,
        },
        drain.clone(),
        Some(Arc::clone(&metrics_t.tls_compliance)),
    ));
    let term_addr: SocketAddr = (Ipv4Addr::LOCALHOST, term_port).into();
    let term_connector = TlsConnector::from(term_cli_cfg);
    let term_name = ServerName::try_from("term.example.com".to_string()).unwrap();

    let mut t1 = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(tcp) = TcpStream::connect(term_addr).await {
                return term_connector
                    .connect(term_name.clone(), tcp)
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        t1.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    t1.write_all(b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = t1.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("sig-once"));

    let term_sig_counter = metrics_t.tls_policy_violations_total.with_label_values(&[
        "frontend",
        "audited",
        "signature_scheme",
        "ecdsa_secp256r1_sha256",
    ]);
    assert_eq!(
        term_sig_counter.get(),
        1,
        "TLSRoute Terminate full handshake must count signature_scheme audit violation exactly once"
    );

    let mut t2 = term_connector
        .connect(term_name, TcpStream::connect(term_addr).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        t2.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    t2.write_all(b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = t2.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("sig-once"));
    assert_eq!(
        term_sig_counter.get(),
        2,
        "TLSRoute Terminate resumed handshake must fall back to offered-set audit and increment by 1"
    );
    drain.start();
    let _ = tokio::time::timeout(Duration::from_secs(2), l4_task).await;
}

#[tokio::test]
async fn tls_route_terminate_backend_audit_uses_resolved_upstream_ip() {
    let (metrics_val, _reg) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let front_cert = issue_with_alg(
        "term.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend_cert = issue_with_alg(
        "backend.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    // Bind backend on 127.0.0.2 while client connects from 127.0.0.1.
    let backend_ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let client_ip = std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let backend_listener = TcpListener::bind(SocketAddr::new(backend_ip, 0))
        .await
        .unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_acceptor = TlsAcceptor::from(server_config_from_issued(&backend_cert, Vec::new()));
    tokio::spawn(async move {
        if let Ok((tcp, _)) = backend_listener.accept().await
            && let Ok(mut tls) = backend_acceptor.accept(tcp).await
        {
            let mut req = [0u8; 4096];
            let _ = tls.read(&mut req).await;
            let _ = tls
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npeer-ok",
                )
                .await;
            let _ = tls.shutdown().await;
        }
    });

    let term_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let kx_audit = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: None,
        audit: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            kx_groups: vec!["secp384r1".to_string()],
            ..Default::default()
        }),
        enforce_policy_digest: minkgw_types::DIGEST_NONE.into(),
        audit_policy_digest: "aud-kx-peer-ip-001".into(),
    };
    let cfg = CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "tls-term".to_string(),
            port: u32::from(term_port),
            protocol: "TLS".to_string(),
            hostname: "term.example.com".to_string(),
            ..Default::default()
        }],
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            listener_name: "tls-term".to_string(),
            listener_port: u32::from(term_port),
            listener_hostname: "term.example.com".to_string(),
            sni_hostnames: vec!["term.example.com".to_string()],
            route_hostnames: vec!["term.example.com".to_string()],
            backend_namespace: "default".to_string(),
            backend_service: "app".to_string(),
            backend_port: u32::from(backend_addr.port()),
            tls_mode: "Terminate".to_string(),
            cert_pem: front_cert.cert_pem.clone(),
            key_pem: front_cert.key_pem.clone(),
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(backend_addr.port()),
            endpoints: vec![BackendEndpoint {
                address: backend_addr.ip().to_string(),
                port: u32::from(backend_addr.port()),
            }],
            backend_tls: Some(BackendTlsConfig {
                ca_cert_pem: backend_cert.ca_pem.clone(),
                hostname: "backend.example.com".to_string(),
                ..Default::default()
            }),
            service_exists: true,
        }],
        gateway_tls_crypto_policies: vec![kx_audit],
        ..Default::default()
    };
    apply_config_with_recorder(cfg, &state, Some(&metrics.tls_compliance)).unwrap();

    let (http_tx, _http_rx) = mpsc::channel(4);
    let (https_tx, _https_rx) = mpsc::channel(4);
    let drain = Drain::default();
    let l4_task = tokio::spawn(run_l4_proxy_with_recorder(
        state.l4_config.clone(),
        state.lbs.clone(),
        Handoffs {
            http: http_tx,
            https: https_tx,
        },
        drain.clone(),
        Some(Arc::clone(&metrics.tls_compliance)),
    ));

    let term_addr: SocketAddr = (Ipv4Addr::LOCALHOST, term_port).into();
    let cli_cfg = client_config_with_groups(
        &front_cert.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let connector = TlsConnector::from(cli_cfg);
    let term_name = ServerName::try_from("term.example.com".to_string()).unwrap();
    let mut s = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(tcp) = TcpStream::connect(term_addr).await {
                return connector.connect(term_name.clone(), tcp).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("peer-ok"));
    drain.start();
    let _ = tokio::time::timeout(Duration::from_secs(2), l4_task).await;

    let events = metrics.tls_compliance.take_recorded_events();
    let fe_ips: Vec<_> = events
        .iter()
        .filter(|e| e.direction == minkgw_dataplane_core::tls_compliance::TlsDirection::Frontend)
        .map(|e| e.peer_ip)
        .collect();
    let be_ips: Vec<_> = events
        .iter()
        .filter(|e| e.direction == minkgw_dataplane_core::tls_compliance::TlsDirection::Backend)
        .map(|e| e.peer_ip)
        .collect();
    assert!(
        fe_ips.contains(&Some(client_ip)),
        "expected frontend event with client peer_ip {client_ip}, got {fe_ips:?}"
    );
    assert!(
        be_ips.contains(&Some(backend_ip)),
        "expected backend event with upstream peer_ip {backend_ip}, got {be_ips:?}"
    );
    assert!(
        !be_ips.contains(&Some(client_ip)),
        "backend event must NOT carry downstream client IP {client_ip}: {be_ips:?}"
    );
}

fn mixed_p384_then_p256_sig_client_config(ca_pem: &str) -> Arc<ClientConfig> {
    let provider = minkgw_dataplane_core::tls_policy::CompiledRuleSet::compile(&TlsCryptoRuleSet {
        min_tls_version: "TLS1_2".to_string(),
        signature_algorithms: vec![
            "ecdsa_secp384r1_sha384".to_string(),
            "ecdsa_secp256r1_sha256".to_string(),
        ],
        ..Default::default()
    })
    .unwrap()
    .provider;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(root_store(ca_pem))
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[tokio::test]
async fn mixed_sig_offer_on_p256_listener_audits_full_and_resumed_frontends() {
    let p256_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("mixed-sig").await;
    let cli_cfg = mixed_p384_then_p256_sig_client_config(&p256_srv.ca_pem);

    // 1. HTTPS frontend
    let (metrics_val, _reg) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let port = 443u16;
    apply_config_with_recorder(
        https_config(
            port,
            &p256_srv,
            backend,
            Some(p384_sig_only_audit_policy("aud-mixed-https-1")),
            None,
            None,
            None,
        ),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();
    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let connector = TlsConnector::from(cli_cfg);
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();

    let mut s1 = connector
        .connect(name.clone(), TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        s1.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    s1.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = s1.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("mixed-sig"));

    let sig_counter = metrics.tls_policy_violations_total.with_label_values(&[
        "frontend",
        "audited",
        "signature_scheme",
        "ecdsa_secp256r1_sha256",
    ]);
    assert_eq!(sig_counter.get(), 1);

    let mut s2 = connector
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        s2.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    s2.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = s2.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("mixed-sig"));
    assert_eq!(
        sig_counter.get(),
        2,
        "resumed mixed-offer HTTPS handshake on P-256 listener must audit ecdsa_secp256r1_sha256"
    );

    // 2. TLSRoute Terminate frontend
    let p256_term = issue_with_alg(
        "term.example.com",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let term_cli_cfg = mixed_p384_then_p256_sig_client_config(&p256_term.ca_pem);
    let (metrics_t_val, _reg2) = ProxyMetrics::isolated();
    let metrics_t = Arc::new(metrics_t_val);
    let term_state = make_proxy_state(&metrics_t);
    let term_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let term_cfg = CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "tls-term".to_string(),
            port: u32::from(term_port),
            protocol: "TLS".to_string(),
            hostname: "term.example.com".to_string(),
            ..Default::default()
        }],
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            listener_name: "tls-term".to_string(),
            listener_port: u32::from(term_port),
            listener_hostname: "term.example.com".to_string(),
            sni_hostnames: vec!["term.example.com".to_string()],
            route_hostnames: vec!["term.example.com".to_string()],
            backend_namespace: "default".to_string(),
            backend_service: "app".to_string(),
            backend_port: u32::from(backend.port()),
            tls_mode: "Terminate".to_string(),
            cert_pem: p256_term.cert_pem.clone(),
            key_pem: p256_term.key_pem.clone(),
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(backend.port()),
            endpoints: vec![BackendEndpoint {
                address: backend.ip().to_string(),
                port: u32::from(backend.port()),
            }],
            backend_tls: None,
            service_exists: true,
        }],
        gateway_tls_crypto_policies: vec![p384_sig_only_audit_policy("aud-mixed-term-01")],
        ..Default::default()
    };
    apply_config_with_recorder(term_cfg, &term_state, Some(&metrics_t.tls_compliance)).unwrap();
    let (http_tx, _http_rx) = mpsc::channel(4);
    let (https_tx, _https_rx) = mpsc::channel(4);
    let drain = Drain::default();
    let l4_task = tokio::spawn(run_l4_proxy_with_recorder(
        term_state.l4_config.clone(),
        term_state.lbs.clone(),
        Handoffs {
            http: http_tx,
            https: https_tx,
        },
        drain.clone(),
        Some(Arc::clone(&metrics_t.tls_compliance)),
    ));
    let term_addr: SocketAddr = (Ipv4Addr::LOCALHOST, term_port).into();
    let term_connector = TlsConnector::from(term_cli_cfg);
    let term_name = ServerName::try_from("term.example.com".to_string()).unwrap();

    let mut t1 = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(tcp) = TcpStream::connect(term_addr).await {
                return term_connector
                    .connect(term_name.clone(), tcp)
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        t1.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    t1.write_all(b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = t1.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("mixed-sig"));

    let term_sig_counter = metrics_t.tls_policy_violations_total.with_label_values(&[
        "frontend",
        "audited",
        "signature_scheme",
        "ecdsa_secp256r1_sha256",
    ]);
    assert_eq!(term_sig_counter.get(), 1);

    let mut t2 = term_connector
        .connect(term_name, TcpStream::connect(term_addr).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        t2.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    t2.write_all(b"GET / HTTP/1.1\r\nHost: term.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = t2.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("mixed-sig"));
    assert_eq!(
        term_sig_counter.get(),
        2,
        "resumed mixed-offer TLSRoute Terminate handshake on P-256 listener must audit ecdsa_secp256r1_sha256"
    );
    drain.start();
    let _ = tokio::time::timeout(Duration::from_secs(2), l4_task).await;
}

#[tokio::test]
async fn tls13_only_client_rejected_by_tls12_only_suites_records_tls13_label() {
    let p384_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend = spawn_http_backend("unused").await;
    let (metrics_val, _reg) = ProxyMetrics::isolated();
    let metrics = Arc::new(metrics_val);
    let state = make_proxy_state(&metrics);
    let port = 443u16;
    let policy = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string()],
            ..Default::default()
        }),
        audit: None,
        enforce_policy_digest: "enf-tls12-suites".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };
    apply_config_with_recorder(
        https_config(port, &p384_srv, backend, Some(policy), None, None, None),
        &state,
        Some(&metrics.tls_compliance),
    )
    .unwrap();
    let front = spawn_https_frontend(Arc::clone(&state), Arc::clone(&metrics), port).await;
    let cli_cfg = client_config_with_groups(
        &p384_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();
    let err = TlsConnector::from(cli_cfg)
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await;
    assert!(err.is_err());
    let rejected = metrics.tls_policy_violations_total.with_label_values(&[
        "frontend",
        "rejected",
        "tls_version",
        "TLSv1.3",
    ]);
    for _ in 0..50 {
        if rejected.get() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        rejected.get(),
        1,
        "TLS 1.3-only client rejected by effective TLS 1.2-only policy must record algorithm=TLSv1.3"
    );
}

#[tokio::test]
async fn expired_backend_cert_without_policy_counts_as_other_and_silent_upstream_counts_as_timeout()
{
    // 1. Expired backend cert with NO policy -> failure="other" == 1, backend_cert_key == 0.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, &ca_key);

    let mut leaf_params = CertificateParams::new(vec!["backend.example.com".to_string()]).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let expired_srv = Issued {
        ca_pem: ca_cert.pem(),
        cert_pem: leaf_cert.pem(),
        key_pem: leaf_key.serialize_pem(),
    };

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_acceptor = TlsAcceptor::from(server_config_from_issued(&expired_srv, Vec::new()));
    let _exp_srv = tokio::spawn(async move {
        if let Ok((tcp, _)) = backend_listener.accept().await {
            let _ = backend_acceptor.accept(tcp).await;
        }
    });

    let front_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (m1_val, _r1) = ProxyMetrics::isolated();
    let m1 = Arc::new(m1_val);
    let s1 = make_proxy_state(&m1);
    apply_config_with_recorder(
        https_config(
            443,
            &front_srv,
            backend_addr,
            None,
            None,
            Some(&expired_srv),
            None,
        ),
        &s1,
        Some(&m1.tls_compliance),
    )
    .unwrap();
    let front = spawn_https_frontend(Arc::clone(&s1), Arc::clone(&m1), 443).await;
    let cli_cfg = client_config_with_groups(
        &front_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut tls = TlsConnector::from(cli_cfg)
        .connect(name, TcpStream::connect(front).await.unwrap())
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert_eq!(
        m1.tls_handshake_failures_total
            .with_label_values(&["backend", "other"])
            .get(),
        1,
        "expired backend cert without policy must count as backend failure=other"
    );
    assert_eq!(
        m1.tls_handshake_failures_total
            .with_label_values(&["backend", "backend_cert_key"])
            .get(),
        0,
        "expired backend cert without policy must NOT count as backend_cert_key"
    );

    // 2. Silent upstream backend with ConnectLimit::from_secs(1) -> failure="timeout" == 1.
    let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent_listener.local_addr().unwrap();
    let _silent_srv = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((sock, _)) = silent_listener.accept().await {
            sockets.push(sock);
        }
    });
    let (m2_val, _r2) = ProxyMetrics::isolated();
    let m2 = Arc::new(m2_val);
    let s2 = make_proxy_state(&m2);
    let port = 443u16;
    apply_config_with_recorder(
        https_config(
            port,
            &front_srv,
            silent_addr,
            None,
            None,
            Some(&front_srv),
            None,
        ),
        &s2,
        Some(&m2.tls_compliance),
    )
    .unwrap();
    let exec = Executor::default();
    let upstream = Upstream::new_with_snapshot_and_compliance(
        exec.clone(),
        s2.snapshot.clone(),
        Some(Arc::clone(&m2.tls_compliance)),
    )
    .with_connect_limit(minkgw_dataplane_core::connect::ConnectLimit::from_secs(1));
    let proxy = Arc::new(ProxyService::new(
        s2.snapshot.clone(),
        Arc::clone(&m2),
        Arc::new(Outliers::new(OutlierConfig::default())),
        upstream,
    ));
    let acceptor = PortTlsAcceptor::new(
        Arc::clone(&s2.frontend_tls),
        HttpServer::auto(exec).service(proxy),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front_timeout = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let rama_tcp = rama::tcp::TcpStream::new(tcp);
                let local = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                rama_tcp
                    .extensions()
                    .insert(SocketInfo::new(Some(local.into()), peer.into()));
                let _ = acc.serve(rama_tcp).await;
            });
        }
    });
    let cli_cfg2 = client_config_with_groups(
        &front_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let name2 = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut tls2 = TlsConnector::from(cli_cfg2)
        .connect(name2, TcpStream::connect(front_timeout).await.unwrap())
        .await
        .unwrap();
    tls2.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = tls2.read_to_end(&mut buf).await;
    let resp_str = String::from_utf8_lossy(&buf);
    assert!(
        resp_str.contains("502") || resp_str.contains("504"),
        "expected 502 or 504 from silent TLS upstream, got: {resp_str}"
    );
    assert_eq!(
        m2.tls_handshake_failures_total
            .with_label_values(&["backend", "timeout"])
            .get(),
        1,
        "silent TLS upstream hitting ConnectLimit must record backend failure=timeout"
    );
}

#[tokio::test]
async fn stalled_tcp_connect_and_unusable_ca_bundle_attribution() {
    let front_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    // 1. Stalled TCP connect (Unreachable drops SYNs) hitting ConnectLimit -> backend/timeout == 0.
    let unreachable = minkgw_dataplane_core::connect::test_support::Unreachable::start();
    let (m1_val, _r1) = ProxyMetrics::isolated();
    let m1 = Arc::new(m1_val);
    let s1 = make_proxy_state(&m1);
    let port = 443u16;
    apply_config_with_recorder(
        https_config(
            port,
            &front_srv,
            unreachable.addr,
            None,
            None,
            Some(&front_srv),
            None,
        ),
        &s1,
        Some(&m1.tls_compliance),
    )
    .unwrap();
    let exec = Executor::default();
    let upstream = Upstream::new_with_snapshot_and_compliance(
        exec.clone(),
        s1.snapshot.clone(),
        Some(Arc::clone(&m1.tls_compliance)),
    )
    .with_connect_limit(minkgw_dataplane_core::connect::ConnectLimit::from_secs(1));
    let proxy = Arc::new(ProxyService::new(
        s1.snapshot.clone(),
        Arc::clone(&m1),
        Arc::new(Outliers::new(OutlierConfig::default())),
        upstream,
    ));
    let acceptor = PortTlsAcceptor::new(
        Arc::clone(&s1.frontend_tls),
        HttpServer::auto(exec).service(proxy),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front1 = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let rama_tcp = rama::tcp::TcpStream::new(tcp);
                let local = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                rama_tcp
                    .extensions()
                    .insert(SocketInfo::new(Some(local.into()), peer.into()));
                let _ = acc.serve(rama_tcp).await;
            });
        }
    });
    let cli_cfg = client_config_with_groups(
        &front_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut tls = TlsConnector::from(Arc::clone(&cli_cfg))
        .connect(name.clone(), TcpStream::connect(front1).await.unwrap())
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert_eq!(
        m1.tls_handshake_failures_total
            .with_label_values(&["backend", "timeout"])
            .get(),
        0,
        "stalled TCP connect must NOT increment backend TLS handshake timeout failure"
    );

    // 2. Unusable CA bundle (PEM-decoded garbage DER) with enforce blocking P-256 ->
    //    backend/other == 1, trust_anchor_key == 0, violations == 0.
    let garbage_ca = Issued {
        ca_pem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_string(),
        cert_pem: String::new(),
        key_pem: String::new(),
    };
    let enforce_p256 = GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(block_p256_rule()),
        audit: None,
        enforce_policy_digest: "enf-unusable-ca".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };
    let unused_backend = spawn_http_backend("unused").await;
    let (m2_val, _r2) = ProxyMetrics::isolated();
    let m2 = Arc::new(m2_val);
    let s2 = make_proxy_state(&m2);
    apply_config_with_recorder(
        https_config(
            port,
            &front_srv,
            unused_backend,
            Some(enforce_p256),
            None,
            Some(&garbage_ca),
            None,
        ),
        &s2,
        Some(&m2.tls_compliance),
    )
    .unwrap();
    let front2 = spawn_https_frontend(Arc::clone(&s2), Arc::clone(&m2), port).await;
    let mut tls2 = TlsConnector::from(cli_cfg)
        .connect(name, TcpStream::connect(front2).await.unwrap())
        .await
        .unwrap();
    tls2.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    buf.clear();
    let _ = tls2.read_to_end(&mut buf).await;
    assert_eq!(
        m2.tls_handshake_failures_total
            .with_label_values(&["backend", "other"])
            .get(),
        1,
        "unusable CA bundle with enforce active must record backend failure=other"
    );
    assert_eq!(
        m2.tls_handshake_failures_total
            .with_label_values(&["backend", "trust_anchor_key"])
            .get(),
        0,
        "unusable CA bundle with enforce active must NOT record trust_anchor_key"
    );
    assert_eq!(
        m2.tls_policy_violations_total
            .with_label_values(&["backend", "rejected", "trust_anchor_key", "p256"])
            .get(),
        0,
        "unusable CA bundle must NOT record a policy violation"
    );
}

#[tokio::test]
async fn controller_blocked_backend_client_cert_counted_across_all_four_paths() {
    let front_srv = issue_with_alg(
        "app.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let term_srv = issue_with_alg(
        "term.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let backend_srv = issue_with_alg(
        "backend.example.com",
        &PKCS_ECDSA_P384_SHA384,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let p256_client = issue_with_alg(
        "gw-client",
        &PKCS_ECDSA_P256_SHA256,
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    let enforce_p256 = || GatewayTlsCryptoPolicy {
        gateway_namespace: String::new(),
        gateway_name: String::new(),
        enforce: Some(block_p256_rule()),
        audit: None,
        enforce_policy_digest: "enf-ctrl-blocked-01".into(),
        audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
    };

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let _accept_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = backend_listener.accept().await {
            accepts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let assert_counts = |m: &ProxyMetrics, path: &str| {
        assert_eq!(
            m.tls_handshake_failures_total
                .with_label_values(&["backend", "client_cert_key"])
                .get(),
            1,
            "{path}: expected backend/client_cert_key failure == 1"
        );
        assert_eq!(
            m.tls_policy_violations_total
                .with_label_values(&["backend", "rejected", "client_cert_key", "other"])
                .get(),
            1,
            "{path}: expected backend/rejected/client_cert_key/other violation == 1"
        );
    };

    // 1. HTTPRoute with GatewayBackendTls.cert_blocked = true.
    let (m_http_val, _r1) = ProxyMetrics::isolated();
    let m_http = Arc::new(m_http_val);
    let s_http = make_proxy_state(&m_http);
    let mut cfg_http = https_config(
        443,
        &front_srv,
        backend_addr,
        Some(enforce_p256()),
        None,
        Some(&backend_srv),
        Some(&p256_client),
    );
    cfg_http.gateway_backend_tls[0].cert_blocked = true;
    apply_config_with_recorder(cfg_http, &s_http, Some(&m_http.tls_compliance)).unwrap();
    let front_http = spawn_https_frontend(Arc::clone(&s_http), Arc::clone(&m_http), 443).await;
    let cli_cfg = client_config_with_groups(
        &front_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let name = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut tls = TlsConnector::from(cli_cfg)
        .connect(name, TcpStream::connect(front_http).await.unwrap())
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("502"));
    assert_counts(&m_http, "HTTPRoute");

    // 2. TLSRoute Terminate with GatewayBackendTls.cert_blocked = true.
    let (m_tls_val, _r2) = ProxyMetrics::isolated();
    let m_tls = Arc::new(m_tls_val);
    let s_tls = make_proxy_state(&m_tls);
    let term_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let cfg_tls = CompiledConfig {
        version: 1,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        listeners: vec![Listener {
            name: "tls-term".to_string(),
            port: u32::from(term_port),
            protocol: "TLS".to_string(),
            hostname: "term.example.com".to_string(),
            ..Default::default()
        }],
        tls_passthrough_routes: vec![TlsPassthroughRoute {
            listener_name: "tls-term".to_string(),
            listener_port: u32::from(term_port),
            listener_hostname: "term.example.com".to_string(),
            sni_hostnames: vec!["term.example.com".to_string()],
            route_hostnames: vec!["term.example.com".to_string()],
            backend_namespace: "default".to_string(),
            backend_service: "app".to_string(),
            backend_port: u32::from(backend_addr.port()),
            tls_mode: "Terminate".to_string(),
            cert_pem: term_srv.cert_pem.clone(),
            key_pem: term_srv.key_pem.clone(),
            ..Default::default()
        }],
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: u32::from(backend_addr.port()),
            endpoints: vec![BackendEndpoint {
                address: backend_addr.ip().to_string(),
                port: u32::from(backend_addr.port()),
            }],
            backend_tls: Some(BackendTlsConfig {
                ca_cert_pem: backend_srv.ca_pem.clone(),
                hostname: "backend.example.com".to_string(),
                ..Default::default()
            }),
            service_exists: true,
        }],
        gateway_backend_tls: vec![GatewayBackendTls {
            gateway_namespace: String::new(),
            gateway_name: String::new(),
            cert_pem: p256_client.cert_pem.clone(),
            key_pem: p256_client.key_pem.clone(),
            cert_blocked: true,
        }],
        gateway_tls_crypto_policies: vec![enforce_p256()],
        ..Default::default()
    };
    apply_config_with_recorder(cfg_tls, &s_tls, Some(&m_tls.tls_compliance)).unwrap();
    let (http_tx, _http_rx) = mpsc::channel(4);
    let (https_tx, _https_rx) = mpsc::channel(4);
    let drain = Drain::default();
    let l4_task = tokio::spawn(run_l4_proxy_with_recorder(
        s_tls.l4_config.clone(),
        s_tls.lbs.clone(),
        Handoffs {
            http: http_tx,
            https: https_tx,
        },
        drain.clone(),
        Some(Arc::clone(&m_tls.tls_compliance)),
    ));
    let term_addr: SocketAddr = (Ipv4Addr::LOCALHOST, term_port).into();
    let term_cli_cfg = client_config_with_groups(
        &term_srv.ca_pem,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        None,
    );
    let term_name = ServerName::try_from("term.example.com".to_string()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(tcp) = TcpStream::connect(term_addr).await {
                let _ = TlsConnector::from(term_cli_cfg.clone())
                    .connect(term_name.clone(), tcp)
                    .await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    for _ in 0..50 {
        if m_tls
            .tls_handshake_failures_total
            .with_label_values(&["backend", "client_cert_key"])
            .get()
            == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drain.start();
    let _ = tokio::time::timeout(Duration::from_secs(2), l4_task).await;
    assert_counts(&m_tls, "TLSRoute Terminate");

    // 3. Mirror with backend_client_cert_blocked = true.
    struct EmptyHeaders;
    impl RequestHeaders for EmptyHeaders {
        fn get(&self, _name: &str) -> Option<&[u8]> {
            None
        }
        fn for_each(&self, _f: &mut dyn FnMut(&str, &[u8])) {}
    }
    let (m_mir_val, _r3) = ProxyMetrics::isolated();
    let snap = s_http.snapshot.load();
    assert!(snap.backend_client_cert_blocked);
    let target = MirrorTarget {
        service_namespace: Arc::from("default"),
        service_name: Arc::from("app"),
        port: backend_addr.port(),
        numerator: 1,
        denominator: 1,
    };
    assert!(
        select_mirrors(
            &[target],
            "GET",
            "/",
            "app.example.com",
            &EmptyHeaders,
            &snap,
            &m_mir_val,
        )
        .is_empty()
    );
    assert_counts(&m_mir_val, "Mirror");

    // 4. ext_authz with backend_client_cert_blocked = true.
    let (m_ea_val, _r4) = ProxyMetrics::isolated();
    let ea_client = ExtAuthzClient::new();
    let ea_filter = ExternalAuthFilter::from_proto(&minkgw_types::ExternalAuthConfig {
        protocol: "GRPC".to_string(),
        service_namespace: "default".to_string(),
        service_name: "app".to_string(),
        port: u32::from(backend_addr.port()),
        ..Default::default()
    });
    let hdrs = EmptyHeaders;
    let input = AuthCheckInput {
        method: "GET",
        path_and_query: "/",
        host: "app.example.com",
        socket_is_tls: true,
        protocol: "HTTP/1.1",
        headers: &hdrs,
        body: None,
        peer_addr: None,
        local_addr: None,
        local_port: 8443,
        sni: Some("app.example.com"),
        client_cert: None,
        traceparent: None,
        time: std::time::SystemTime::now(),
    };
    let decision = ea_client
        .check(&ea_filter, AuthPhase::PreRouting, &input, &snap, &m_ea_val)
        .await;
    assert!(matches!(
        decision,
        minkgw_dataplane_core::ext_authz::AuthDecision::Deny(r) if r.status == 502
    ));
    assert_counts(&m_ea_val, "ext_authz");

    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        accepts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "controller-blocked backend client cert must fail closed before dialing on all 4 paths"
    );
}
