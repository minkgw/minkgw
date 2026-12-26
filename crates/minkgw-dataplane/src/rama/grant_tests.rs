//! MIP-0004 §4.2 "Cross-namespace certificate permission", data plane side: the
//! slices that the controller compiles without a ReferenceGrant, streamed by its
//! gRPC server to the real config receiver and used over real sockets.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;

use minkgw_controller::compiler::scope_config;
use minkgw_controller::dataplane_auth::{fake, gateway_audience};
use minkgw_controller::grant_fixture::{Fixture, Owner, Pair};
use minkgw_controller::grpc_server::ConfigServer;
use minkgw_controller::store::{ConfigStore, NamespacedName};
use minkgw_dataplane_core::config_receiver::{NodeIdentity, ProxyState, stream_configs};
use minkgw_dataplane_core::metrics::ProxyMetrics;
use minkgw_dataplane_core::readiness::Readiness;
use minkgw_types::proto::envoy::service::auth::v3::OkHttpResponse;
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
    ConfigDistribution, ConfigDistributionServer,
};
use minkgw_types::{AppliedAck, AppliedReport, CompiledConfig, ConfigRequest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, HandshakeKind, SignatureScheme};

use super::ext_authz_tests::{ok_response, spawn_auth_grpc};
use super::frontend_tls_tests::{
    IN_TIME, Issued, Proxy, assert_ok, backend, certs, client, free_port, request, server_cert,
};
use super::proxy::ext_authz_test_metrics;

pub(super) const HOST: &str = "localhost";
pub(super) const NODE: &str = "dp";
/// How its controller knows it.
pub(super) const NODE_KEY: &str = "infra/dp";
/// The gauge behind [`Ack::cert_expiry`] is shared by the whole process.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A data plane of the fixture's Gateway.
pub(super) fn node() -> NodeIdentity {
    NodeIdentity {
        node_id: NODE.into(),
        gateway_namespace: "infra".into(),
        gateway_name: "gw".into(),
    }
}

/// The mounted token of [`node`].
pub(super) struct TokenFile(pub(super) std::path::PathBuf);

impl TokenFile {
    pub(super) fn new() -> Self {
        static FILES: AtomicUsize = AtomicUsize::new(0);
        let n = FILES.fetch_add(1, Ordering::Relaxed);
        let file = format!("minkgw-grant-token-{}-{n}", std::process::id());
        let path = std::env::temp_dir().join(file);
        let token = fake::token("infra", NODE, &gateway_audience("infra", "gw"));
        std::fs::write(&path, token).unwrap();
        Self(path)
    }
}

impl Drop for TokenFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// An authorization server that allows every request, and its calls.
pub(super) async fn allow_all() -> (SocketAddr, Arc<AtomicUsize>) {
    let allow = |_| {
        let allowed = Ok(tonic::Response::new(ok_response(OkHttpResponse::default())));
        Box::pin(std::future::ready(allowed)) as _
    };
    spawn_auth_grpc(Arc::new(allow)).await
}

/// What the data plane has installed when its report arrives.
pub(super) struct Ack {
    fingerprint: u64,
    applied_enforce_digest: String,
    applied_audit_digest: String,
    /// What the port presents for `localhost`, or `None` when blocked fail-closed.
    pub(super) leaf: Option<CertificateDer<'static>>,
    /// Zero as long as no listener certificate is installed.
    cert_expiry: f64,
}

/// The controller's gRPC server, looking at the data plane at each report.
struct Controller {
    server: ConfigServer,
    state: Arc<ProxyState>,
    metrics: Arc<ProxyMetrics>,
    port: u16,
    acks: Arc<Mutex<Vec<Ack>>>,
}

#[tonic::async_trait]
impl ConfigDistribution for Controller {
    type StreamConfigStream = <ConfigServer as ConfigDistribution>::StreamConfigStream;

    async fn stream_config(
        &self,
        request: tonic::Request<ConfigRequest>,
    ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
        self.server.stream_config(request).await
    }

    async fn report_applied(
        &self,
        request: tonic::Request<AppliedReport>,
    ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
        let installed = self.state.frontend_tls.config_for_port(self.port);
        let installed = installed.expect("the port has a TLS configuration at the ACK");
        let report = request.get_ref();
        let ack = Ack {
            fingerprint: report.fingerprint,
            applied_enforce_digest: report.applied_enforce_digest.clone(),
            applied_audit_digest: report.applied_audit_digest.clone(),
            leaf: presented(installed).await,
            cert_expiry: self.metrics.tls_cert_expiry_seconds.get(),
        };
        self.acks.lock().unwrap().push(ack);
        self.server.report_applied(request).await
    }
}

/// Accepts every certificate, also the ones that webpki cannot read.
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The leaf that `server` presents in a handshake in memory, or `None` when
/// the listener fails closed with a blocked certificate tombstone.
async fn presented(server: Arc<rustls::ServerConfig>) -> Option<CertificateDer<'static>> {
    let (near, far) = tokio::io::duplex(1 << 14);
    let name = ServerName::try_from(HOST).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth();
    let (accepted, connected) = tokio::join!(
        tokio_rustls::TlsAcceptor::from(server).accept(far),
        tokio_rustls::TlsConnector::from(Arc::new(client)).connect(name, near),
    );
    match accepted {
        Ok(_) => Some(leaf(
            &connected.expect("the client accepts every certificate"),
        )),
        Err(err)
            if err
                .to_string()
                .contains("no server certificate chain resolved") =>
        {
            None
        }
        Err(err) => panic!("the port accepts a handshake: {err:?}"),
    }
}

/// The certificate of a full handshake.
fn leaf<S>(tls: &TlsStream<S>) -> CertificateDer<'static> {
    let connection = tls.get_ref().1;
    assert_eq!(connection.handshake_kind(), Some(HandshakeKind::Full));
    connection.peer_certificates().unwrap()[0].clone()
}

/// A data plane with its controller, and the backend and authorization server
/// that the fixture's Services point to.
pub(super) struct Pod {
    pub(super) fixture: Fixture,
    pub(super) proxy: Proxy,
    configs: watch::Sender<CompiledConfig>,
    version: u64,
    store: Arc<ConfigStore>,
    acks: Arc<Mutex<Vec<Ack>>>,
    /// Trusts C, D and the bootstrap certificate.
    trust: Arc<rustls::ClientConfig>,
    pub(super) auth: SocketAddr,
    /// Requests that reached the authorization server and the backend.
    pub(super) calls: [Arc<AtomicUsize>; 2],
    token: std::path::PathBuf,
    /// The API server fails this many of the next TokenReviews.
    failing_reviews: Arc<AtomicUsize>,
}

impl Pod {
    /// Run `steps` on a cold pod that is connected to its controller.
    async fn run(owner: Owner, steps: impl AsyncFnOnce(&mut Self)) {
        Self::run_with(owner, server_cert(HOST), steps).await;
    }

    /// The same with `c` as the certificate C.
    pub(super) async fn run_with(owner: Owner, c: Issued, steps: impl AsyncFnOnce(&mut Self)) {
        let _alone = ONE_AT_A_TIME.lock().await;
        let d = server_cert(HOST);
        let proxy = Proxy::start().await;
        let trust = client(&[&c.ca, &d.ca, &proxy.bootstrap_cert], None);
        // Every handshake has to present a certificate.
        let mut trust = Arc::unwrap_or_clone(trust);
        trust.resumption = rustls::client::Resumption::disabled();
        let trust = Arc::new(trust);
        let pair = |issued: Issued| Pair {
            cert: issued.cert,
            key: issued.key,
        };
        let port = free_port().await;
        let fixture = Fixture::new(owner, port, pair(c), pair(d));
        let (app, app_calls) = backend("app").await;
        fixture.route_to(app);
        let (auth, auth_calls) = allow_all().await;

        let (configs, _) = watch::channel(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let (acks, metrics) = (Arc::default(), ext_authz_test_metrics());
        let failing_reviews = Arc::<AtomicUsize>::default();
        let failing = Arc::clone(&failing_reviews);
        let (reviews, _) = fake::answering(move |token, audiences| {
            let less = |n: usize| n.checked_sub(1);
            let fails = failing.try_update(Ordering::SeqCst, Ordering::SeqCst, less);
            let code = if fails.is_ok() { 503 } else { 201 };
            (code, fake::review(token.trim_end_matches('+'), audiences))
        });
        let controller = ConfigDistributionServer::new(Controller {
            server: ConfigServer {
                tx: configs.clone(),
                store: Arc::clone(&store),
                shutdown: Default::default(),
                auth: reviews,
            },
            state: Arc::clone(&proxy.state),
            metrics: Arc::clone(&metrics),
            port,
            acks: Arc::clone(&acks),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(controller)
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );

        let node = node();
        let state = Arc::clone(&proxy.state);
        let readiness = Readiness::new(0);
        let endpoint = || {
            Ok(tonic::transport::Endpoint::from_shared(format!(
                "http://{addr}"
            ))?)
        };
        let token = TokenFile::new();
        let receiver = stream_configs(
            endpoint, &token.0, &addr, &node, &state, &readiness, &metrics,
        );
        let mut pod = Self {
            fixture,
            proxy,
            configs,
            version: 0,
            store,
            acks,
            trust,
            auth,
            calls: [auth_calls, app_calls],
            token: token.0.clone(),
            failing_reviews,
        };
        tokio::select! {
            () = receiver => unreachable!("the receiver never returns"),
            () = steps(&mut pod) => {}
        }
    }

    /// Mount a new token of the same pod, as the kubelet does.
    fn rotate_token(&self) {
        let token = std::fs::read_to_string(&self.token).unwrap();
        std::fs::write(&self.token, token + "+").unwrap();
    }

    /// The full config that the controller compiles now.
    pub(super) fn compiled(&self) -> CompiledConfig {
        let [full, _] = self.fixture.outputs();
        full
    }

    /// Publish `config` and return what is installed at the ACK of its slice.
    pub(super) async fn deliver(&mut self, config: CompiledConfig) -> Ack {
        self.version += 1;
        let fingerprint = scope_config(&config, "infra", "gw").fingerprint;
        self.configs.send_replace(CompiledConfig {
            version: self.version,
            ..config
        });
        let ack = tokio::time::timeout(IN_TIME, async {
            loop {
                // The report counts once the controller has recorded it.
                let recorded = self.store.data_plane_applied.get(NODE_KEY);
                if recorded.is_some_and(|applied| applied.fingerprint == fingerprint) {
                    return self.acks.lock().unwrap().pop();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let ack = ack.await.expect("an ACK in time").expect("a report");
        assert_eq!(ack.fingerprint, fingerprint);
        ack
    }

    /// The leaf of a fresh handshake over a socket, and the calls to the
    /// authorization server and the backend that a request causes.
    async fn visit(&mut self) -> (CertificateDer<'static>, std::io::Result<String>, [usize; 2]) {
        let calls = || {
            self.calls
                .each_ref()
                .map(|calls| calls.load(Ordering::SeqCst))
        };
        let before = calls();
        let (port, trust) = (self.fixture.port, Arc::clone(&self.trust));
        let tcp = self.proxy.connect(port).await;
        let mut tls = self.proxy.handshake(tcp, &trust, HOST).await.unwrap();
        let response = tokio::time::timeout(IN_TIME, request(&mut tls, HOST)).await;
        let response = response.expect("request decided in time");
        let after = calls();
        let calls = [after[0] - before[0], after[1] - before[1]];
        (leaf(&tls), response, calls)
    }

    /// Bring the pod to serve C, and then to deny every request because the
    /// authorization server is gone, while the grant is still there.
    async fn serve_c_without_auth(&mut self, secondary: bool) {
        let c = certs(&self.fixture.c.cert).remove(0);
        let owner = self.fixture.owner;
        self.fixture.add_auth_service(self.auth);
        self.fixture.grant_c_to(owner.kind(), owner.namespace());
        self.fixture.reconcile(secondary);
        let ack = self.deliver(self.compiled()).await;
        assert!(ack.leaf.as_ref() == Some(&c) && ack.cert_expiry > 0.0);
        let (leaf, response, calls) = self.visit().await;
        assert!(leaf == c, "{owner:?}: C is served");
        assert_ok(response, "a request while C is permitted");
        assert_eq!(calls, [1, 1]);

        self.fixture.remove_auth_service();
        self.fixture.reconcile(secondary);
        self.deliver(self.compiled()).await;
        let (leaf, response, calls) = self.visit().await;
        assert!(leaf == c, "{owner:?}: C is still served");
        assert_denied(response, calls);
    }

    /// Install `config`, compiled without permission to use C.
    async fn assert_withdraws_c(&mut self, config: CompiledConfig, case: &str) {
        let bootstrap = certs(&self.proxy.bootstrap_cert).remove(0);
        let ack = self.deliver(config).await;
        assert!(
            ack.leaf.as_ref() == Some(&bootstrap),
            "{case}: the ACK came too early"
        );
        assert_eq!(ack.cert_expiry, 0.0, "{case}: a certificate is installed");
        let (leaf, response, calls) = self.visit().await;
        assert!(leaf == bootstrap, "{case}: not the bootstrap certificate");
        assert_denied(response, calls);
    }
}

/// The listener's filter answered, not the route or the authorization server.
fn assert_denied(response: std::io::Result<String>, calls: [usize; 2]) {
    let response = response.unwrap();
    assert!(response.starts_with("HTTP/1.1 500 "), "{response}");
    assert_eq!(
        calls,
        [0, 0],
        "calls to the authorization server and backend"
    );
}

#[tokio::test]
async fn never_granted_certificate_leaves_a_cold_pod_with_its_bootstrap_certificate() {
    for owner in Owner::ALL {
        Pod::run(owner, async |pod| {
            pod.fixture.reconcile(false);
            let config = pod.compiled();
            pod.assert_withdraws_c(config, &format!("{owner:?}")).await;
        })
        .await;
    }
}

/// Each slice after the revocation meets a pod that still serves C: the one
/// compiled before the owner of the listener reconciles, and the one after.
async fn revoked_certificate_is_withdrawn(secondary: bool) {
    for owner in Owner::ALL {
        for reconciled in [false, true] {
            Pod::run(owner, async |pod| {
                pod.serve_c_without_auth(secondary).await;
                pod.fixture.revoke_grant();
                if reconciled {
                    pod.fixture.reconcile(secondary);
                }
                let case = format!("{owner:?}, reconciled: {reconciled}");
                let config = pod.compiled();
                pod.assert_withdraws_c(config, &case).await;
            })
            .await;
        }
    }
}

#[tokio::test]
async fn revoked_certificate_is_withdrawn_from_a_warm_pod() {
    revoked_certificate_is_withdrawn(false).await;
}

#[tokio::test]
async fn revoked_primary_certificate_is_not_replaced_by_the_secondary() {
    revoked_certificate_is_withdrawn(true).await;
}

/// A TokenReview that fails once must not leave the Gateway unprogrammed until
/// its next change.
#[tokio::test]
async fn gateway_is_programmed_after_a_failed_review_without_another_config() {
    Pod::run(Owner::ALL[0], async |pod| {
        pod.fixture.reconcile(false);
        pod.deliver(pod.compiled()).await;

        pod.fixture.add_auth_service(pod.auth);
        pod.fixture.reconcile(false);
        let config = pod.compiled();
        let gateway = NamespacedName {
            namespace: "infra".into(),
            name: "gw".into(),
        };
        let slice = scope_config(&config, "infra", "gw").fingerprint;
        pod.store.compiled_fingerprint.store(1, Ordering::Release);
        pod.store.set_compiled_slice(&gateway, slice);
        assert!(!pod.store.is_programmed_for(&gateway));

        pod.rotate_token();
        pod.failing_reviews.store(1, Ordering::SeqCst);
        pod.deliver(config).await;
        assert_eq!(pod.failing_reviews.load(Ordering::SeqCst), 0);
        assert!(pod.store.is_programmed_for(&gateway));
    })
    .await;
}

#[tokio::test]
async fn enforce_policy_applied_over_sockets_for_gateway_and_listener_set() {
    use minkgw_controller::store::GatewayClassState;
    use minkgw_controller::tls_policy::{ValidatedTlsPolicy, validate_tls_policy_yaml};
    use minkgw_dataplane_core::tls::crypto_provider;

    let parse_policy = |yaml: &str| {
        let ValidatedTlsPolicy::Active(policy) =
            validate_tls_policy_yaml(yaml).expect("valid enforce policy")
        else {
            panic!("expected Active policy");
        };
        policy
    };
    let tls13_allow_ecdsa =
        parse_policy("enforce:\n  minTlsVersion: \"1.3\"\n  blockedKeyAlgorithms: [RSA]\n");
    let block_p256 = parse_policy("enforce:\n  blockedKeyAlgorithms: [P-256]\n");

    for owner in Owner::ALL {
        Pod::run(owner, async |pod| {
            let c = certs(&pod.fixture.c.cert).remove(0);
            pod.fixture.add_auth_service(pod.auth);
            pod.fixture.grant_c_to(owner.kind(), owner.namespace());

            // 1. Active enforce requiring TLS 1.3 (P-256 certs allowed).
            pod.fixture.store.gateway_classes.insert(
                "minkgw".into(),
                GatewayClassState {
                    accepted: true,
                    policy_state: minkgw_controller::store::GatewayClassPolicyState::Active {
                        policy: (*tls13_allow_ecdsa).clone(),
                        cm_namespace: "minkgw".into(),
                        cm_name: "tls-policy".into(),
                        cm_rv: "1".into(),
                    },
                    ..Default::default()
                },
            );
            pod.fixture.reconcile(false);
            let ack = pod.deliver(pod.compiled()).await;
            assert_eq!(
                ack.applied_enforce_digest, tls13_allow_ecdsa.enforce_digest,
                "{owner:?}: ACK must report active enforce digest"
            );
            assert_eq!(
                ack.applied_audit_digest,
                minkgw_types::DIGEST_NONE,
                "{owner:?}: ACK must report DIGEST_NONE when no audit policy is active"
            );
            assert!(
                ack.leaf.as_ref() == Some(&c) && ack.cert_expiry > 0.0,
                "{owner:?}"
            );

            // TLS 1.3 client succeeds over the real socket.
            let (leaf_cert, response, calls) = pod.visit().await;
            assert!(
                leaf_cert == c,
                "{owner:?}: C is served under TLS 1.3 enforce"
            );
            assert_ok(response, "TLS 1.3 request under enforce");
            assert_eq!(calls, [1, 1]);

            // TLS 1.2-only client must be rejected by the enforced TLS 1.3 policy.
            let tls12_only = Arc::new(
                rustls::ClientConfig::builder_with_provider(crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AnyCertificate))
                    .with_no_client_auth(),
            );
            let tcp = pod.proxy.connect(pod.fixture.port).await;
            let tls12_res = pod.proxy.handshake(tcp, &tls12_only, HOST).await;
            assert!(
                tls12_res.is_err(),
                "{owner:?}: TLS 1.2 client must be rejected under minTlsVersion=1.3"
            );

            // 2. Active enforce blocking P-256 installs a fail-closed tombstone.
            pod.fixture.remove_auth_service();
            pod.fixture.store.gateway_classes.insert(
                "minkgw".into(),
                GatewayClassState {
                    accepted: true,
                    policy_state: minkgw_controller::store::GatewayClassPolicyState::Active {
                        policy: (*block_p256).clone(),
                        cm_namespace: "minkgw".into(),
                        cm_name: "tls-policy".into(),
                        cm_rv: "2".into(),
                    },
                    ..Default::default()
                },
            );
            pod.fixture.reconcile(false);
            let blocked_ack = pod.deliver(pod.compiled()).await;
            assert_eq!(
                blocked_ack.applied_enforce_digest, block_p256.enforce_digest,
                "{owner:?}: ACK must report blocking enforce digest"
            );
            assert_eq!(
                blocked_ack.applied_audit_digest,
                minkgw_types::DIGEST_NONE,
                "{owner:?}"
            );
            assert!(
                blocked_ack.leaf.is_none(),
                "{owner:?}: blocked cert must fail closed without serving a certificate"
            );
            let tcp = pod.proxy.connect(pod.fixture.port).await;
            let blocked_res = pod.proxy.handshake(tcp, &pod.trust, HOST).await;
            assert!(
                blocked_res.is_err(),
                "{owner:?}: real socket handshake must fail closed when cert is blocked by enforce"
            );
        })
        .await;
    }
}
