//! MIP-0004 §4.2 "Mixed versions and client validation": the CA-only trace with
//! the data plane and the controller of the last release with config schema
//! 4.0.0. `scripts/ci/mixed-versions.sh` builds both and runs these tests, which
//! are ignored otherwise.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use minkgw_controller::grant_fixture::{Fixture, Owner, Pair};
use minkgw_controller::grpc_server::ConfigServer;
use minkgw_controller::store::ConfigStore;
use minkgw_dataplane_core::bootstrap::StartupGate;
use minkgw_dataplane_core::config_receiver::stream_configs;
use minkgw_dataplane_core::readiness::Readiness;
use minkgw_dataplane_core::tls::reject_all_observer;
use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
    ConfigDistribution, ConfigDistributionServer,
};
use minkgw_types::{AppliedAck, AppliedReport, CompiledConfig, ConfigRequest};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Code, Request, Response, Status};

use super::frontend_tls_tests::{
    IN_TIME, Issued, Proxy, assert_ok, backend, client, free_port, handshake, issue, request,
    server_cert, tls_error,
};
use super::grant_tests::{HOST, NODE_KEY, TokenFile, allow_all, node};
use super::proxy::ext_authz_test_metrics;
use super::tls::SELECTED;

/// How long a process may take to start or to reconnect.
const PATIENCE: Duration = Duration::from_secs(20);
const PREVIOUS_SCHEMA: &str = "4.0.0";
/// The readiness port of every data plane process.
const HEALTH_PORT: u16 = 8081;

pub(super) async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(PATIENCE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not in time: {what}"));
}

/// Start the program that `variable` names.
fn previous(variable: &str, configure: impl FnOnce(&mut Command)) -> Child {
    let program = std::env::var(variable)
        .unwrap_or_else(|_| panic!("{variable} is not set, run scripts/ci/mixed-versions.sh"));
    let mut command = Command::new(program);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    configure(&mut command);
    command.spawn().unwrap()
}

/// The previous controller with a listener for C.
pub(super) struct PreviousController {
    pub(super) addr: SocketAddr,
    _process: Child,
    pems: PathBuf,
}

impl PreviousController {
    pub(super) async fn start(
        port: u16,
        c: &Issued,
        client_ca: Option<&Issued>,
        backend: SocketAddr,
    ) -> Self {
        let grpc = free_port().await;
        let pems = std::env::temp_dir().join(format!("minkgw-pems-{}-{grpc}", std::process::id()));
        std::fs::create_dir(&pems).unwrap();
        let write = |file: &str, pem: &str| std::fs::write(pems.join(file), pem).unwrap();
        write("cert.pem", &c.cert);
        write("key.pem", &c.key);
        if let Some(clients) = client_ca {
            write("ca.pem", &clients.ca);
        }
        let process = previous("MINKGW_PREVIOUS_CONTROLLER", |command| {
            command
                .args([grpc.to_string(), port.to_string(), backend.to_string()])
                .arg(&pems);
        });
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, grpc));
        eventually("the previous controller listens", async || {
            TcpStream::connect(addr).await.is_ok()
        })
        .await;
        Self {
            addr,
            _process: process,
            pems,
        }
    }
}

impl Drop for PreviousController {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.pems);
    }
}

/// The previous data plane, which gets its configs from `controller`.
pub(super) fn previous_dataplane(controller: SocketAddr) -> Child {
    let node = node();
    previous("MINKGW_PREVIOUS_DATAPLANE", |command| {
        command
            .env("CONTROLLER_ADDR", controller.to_string())
            .env("GRPC_TLS_INSECURE", "true")
            .env("HOSTNAME", node.node_id)
            .env("GATEWAY_NAMESPACE", node.gateway_namespace)
            .env("GATEWAY_NAME", node.gateway_name);
    })
}

/// This controller, with the slice of the CA-only trace once it is published:
/// C and `AllowValidOnly`, but no client CA any more.
struct Controller {
    addr: SocketAddr,
    configs: watch::Sender<CompiledConfig>,
    store: Arc<ConfigStore>,
    fixture: Fixture,
}

impl Controller {
    async fn start(port: u16, c: &Issued, clients: &Issued, app: SocketAddr) -> Self {
        let d = server_cert(HOST);
        let c = Pair {
            cert: c.cert.clone(),
            key: c.key.clone(),
        };
        let d = Pair {
            cert: d.cert,
            key: d.key,
        };
        let fixture = Fixture::new(Owner::Gateway, port, c, d);
        fixture.route_to(app);
        fixture.add_auth_service(allow_all().await.0);
        fixture.grant_c_to("Gateway", "infra");
        fixture.reconcile(false);
        fixture.validate_clients(&clients.ca);
        fixture.evict_client_ca();

        let (configs, _) = watch::channel(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer {
            tx: configs.clone(),
            store: Arc::clone(&store),
            shutdown: Default::default(),
            auth: minkgw_controller::dataplane_auth::fake::authenticator(),
        };
        Self {
            addr: serve(server).await,
            configs,
            store,
            fixture,
        }
    }

    /// Publish the slice and return its fingerprint.
    fn publish(&self) -> u64 {
        let [full, slice] = self.fixture.outputs();
        let listener = &slice.listeners[0];
        assert!(listener.tls_cert_ref.is_some());
        let validation = listener.client_validation.as_ref().unwrap();
        assert_eq!(validation.mode, "AllowValidOnly");
        assert!(validation.ca_cert_pems.is_empty() && slice.fingerprint != 0);
        self.configs
            .send_replace(CompiledConfig { version: 1, ..full });
        slice.fingerprint
    }
}

async fn serve(server: impl ConfigDistribution) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(ConfigDistributionServer::new(server))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    addr
}

/// Between a data plane and its controller: passes every call on and records it.
#[derive(Clone)]
struct Tap {
    addr: SocketAddr,
    /// The controller. A change ends the streams of the one before.
    controller: watch::Sender<SocketAddr>,
    log: Arc<Mutex<Log>>,
    /// A report takes one of these before it goes on.
    reports: Arc<Semaphore>,
}

#[derive(Default)]
struct Log {
    /// The schema and the fingerprint of each data plane that connected, and
    /// the controller's answer.
    streams: Vec<(String, u64, Code)>,
    /// The fingerprints of the configs that were sent.
    deliveries: Vec<u64>,
    reports: Vec<u64>,
}

impl Tap {
    async fn to(controller: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap = Self {
            addr: listener.local_addr().unwrap(),
            controller: watch::channel(controller).0,
            log: Arc::default(),
            reports: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
        };
        let server = tonic::transport::Server::builder()
            .add_service(ConfigDistributionServer::new(tap.clone()))
            .serve_with_incoming(TcpListenerStream::new(listener));
        tokio::spawn(server);
        tap
    }

    /// End the streams, forget what happened and connect to `controller`.
    fn switch_to(&self, controller: SocketAddr) {
        *self.log.lock().unwrap() = Log::default();
        self.controller.send_replace(controller);
    }

    fn see<T>(&self, look: impl FnOnce(&Log) -> T) -> T {
        look(&self.log.lock().unwrap())
    }

    /// Wait until the controller has rejected the first connection of a data
    /// plane and a reconnect. Nothing else may have happened.
    async fn assert_rejected(&self, schema: &str, applied: u64) {
        eventually("a rejected reconnect", async || {
            self.see(|log| log.streams.len() >= 2)
        })
        .await;
        self.see(|log| {
            let rejected = (schema.to_string(), applied, Code::FailedPrecondition);
            assert!(
                log.streams.iter().all(|s| *s == rejected),
                "{:?}",
                log.streams
            );
            assert!(log.deliveries.is_empty() && log.reports.is_empty());
        });
    }

    async fn upstream(
        &self,
    ) -> Result<ConfigDistributionClient<tonic::transport::Channel>, Status> {
        let controller = *self.controller.borrow();
        ConfigDistributionClient::connect(format!("http://{controller}"))
            .await
            .map_err(|e| Status::unavailable(e.to_string()))
    }
}

#[tonic::async_trait]
impl ConfigDistribution for Tap {
    type StreamConfigStream = ReceiverStream<Result<CompiledConfig, Status>>;

    async fn stream_config(
        &self,
        request: Request<ConfigRequest>,
    ) -> Result<Response<Self::StreamConfigStream>, Status> {
        let mut switched = self.controller.subscribe();
        let (metadata, extensions, asked) = request.into_parts();
        let request = Request::from_parts(metadata, extensions, asked.clone());
        let answer = self.upstream().await?.stream_config(request).await;
        let code = answer.as_ref().err().map_or(Code::Ok, Status::code);
        let entry = (asked.schema_version, asked.last_applied_fingerprint, code);
        self.log.lock().unwrap().streams.push(entry);
        let mut configs = answer?.into_inner();
        let (tx, rx) = mpsc::channel(1);
        let log = Arc::clone(&self.log);
        tokio::spawn(async move {
            loop {
                let config = tokio::select! {
                    _ = switched.changed() => return,
                    config = configs.message() => config,
                };
                let Ok(Some(config)) = config else { return };
                log.lock().unwrap().deliveries.push(config.fingerprint);
                if tx.send(Ok(config)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn report_applied(
        &self,
        request: Request<AppliedReport>,
    ) -> Result<Response<AppliedAck>, Status> {
        let fingerprint = request.get_ref().fingerprint;
        self.log.lock().unwrap().reports.push(fingerprint);
        self.reports.acquire().await.unwrap().forget();
        self.upstream().await?.report_applied(request).await
    }
}

/// A request on a fresh connection to `port`.
async fn visit(port: u16, client: &Arc<rustls::ClientConfig>) -> std::io::Result<String> {
    let visit = async {
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        request(&mut handshake(tcp, client, HOST).await?, HOST).await
    };
    tokio::time::timeout(IN_TIME, visit)
        .await
        .expect("a connection is decided in time")
}

/// Whether the readiness probe of the data plane process succeeds.
async fn is_ready() -> bool {
    let probe = async {
        let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, HEALTH_PORT)).await?;
        let probe = b"GET /readyz HTTP/1.1\r\nHost: pod\r\nConnection: close\r\n\r\n";
        tokio::io::AsyncWriteExt::write_all(&mut tcp, probe).await?;
        let mut response = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut tcp, &mut response).await?;
        std::io::Result::Ok(response)
    };
    probe
        .await
        .is_ok_and(|response| response.starts_with("HTTP/1.1 200 "))
}

/// What every pairing uses: C, the formerly valid client and the backend.
struct Trace {
    port: u16,
    c: Issued,
    clients: Issued,
    app: SocketAddr,
    requests: Arc<AtomicUsize>,
}

impl Trace {
    async fn new() -> Self {
        let (app, requests) = backend("app").await;
        Self {
            port: free_port().await,
            c: server_cert(HOST),
            clients: issue("client", rcgen::ExtendedKeyUsagePurpose::ClientAuth),
            app,
            requests,
        }
    }

    async fn previous_controller(&self) -> PreviousController {
        PreviousController::start(self.port, &self.c, Some(&self.clients), self.app).await
    }

    async fn controller(&self) -> Controller {
        Controller::start(self.port, &self.c, &self.clients, self.app).await
    }

    /// A client without tickets from earlier connections.
    fn client(&self, authenticated: bool) -> Arc<rustls::ClientConfig> {
        client(&[&self.c.ca], authenticated.then_some(&self.clients))
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// The data plane process validates clients with the CA.
    async fn assert_only_authenticated_client_succeeds(&self) {
        let before = self.requests();
        assert_ok(visit(self.port, &self.client(true)).await, "authenticated");
        assert_eq!(self.requests(), before + 1);
        let anonymous = visit(self.port, &self.client(false)).await;
        assert!(anonymous.is_err(), "{anonymous:?}");
        assert_eq!(self.requests(), before + 1);
    }
}

#[tokio::test]
#[ignore = "needs the binaries of scripts/ci/mixed-versions.sh"]
async fn previous_cold_dataplane_stays_unconfigured_on_this_controller() {
    let trace = Trace::new().await;
    let controller = trace.controller().await;
    controller.publish();
    let tap = Tap::to(controller.addr).await;
    let mut pod = previous_dataplane(tap.addr);
    tap.assert_rejected(PREVIOUS_SCHEMA, 0).await;
    assert!(controller.store.data_plane_applied.is_empty());
    assert!(!is_ready().await);
    let listener = TcpStream::connect((Ipv4Addr::LOCALHOST, trace.port)).await;
    assert!(listener.is_err(), "a listener without a config");
    assert!(pod.try_wait().unwrap().is_none(), "the pod has exited");
}

#[tokio::test]
#[ignore = "needs the binaries of scripts/ci/mixed-versions.sh"]
async fn previous_warm_dataplane_keeps_its_policy_on_this_controller() {
    let trace = Trace::new().await;
    let previous = trace.previous_controller().await;
    let tap = Tap::to(previous.addr).await;
    let _pod = previous_dataplane(tap.addr);
    eventually("the healthy slice is served", async || is_ready().await).await;
    trace.assert_only_authenticated_client_succeeds().await;
    let healthy = tap.see(|log| {
        let healthy = *log.reports.last().unwrap();
        assert_eq!(log.streams, [(PREVIOUS_SCHEMA.to_string(), 0, Code::Ok)]);
        assert_eq!(log.deliveries, [healthy]);
        healthy
    });

    let controller = trace.controller().await;
    assert_ne!(controller.publish(), healthy);
    tap.switch_to(controller.addr);
    tap.assert_rejected(PREVIOUS_SCHEMA, healthy).await;
    assert!(controller.store.data_plane_applied.is_empty());
    trace.assert_only_authenticated_client_succeeds().await;
}

/// Why `server` refuses `client` in a handshake in memory.
async fn refusal(
    server: &Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
) -> rustls::Error {
    let (near, far) = tokio::io::duplex(1 << 14);
    let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
    let accept = tokio_rustls::TlsAcceptor::from(Arc::clone(server)).accept(far);
    let connect = tokio_rustls::TlsConnector::from(client).connect(name, near);
    let error = tokio::join!(accept, connect)
        .0
        .expect_err("refused by the server");
    tls_error(&error).expect("a TLS error")
}

/// How a server that rejects every client certificate refuses a client that has
/// verified C. A client that does not trust the server's certificate ends the
/// handshake with an alert, which is another error.
fn expected_refusal(authenticated: bool) -> rustls::Error {
    if authenticated {
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
    } else {
        rustls::Error::NoCertificatesPresented
    }
}

#[tokio::test]
#[ignore = "needs the binaries of scripts/ci/mixed-versions.sh"]
async fn this_receiver_pairs_with_this_controller_only() {
    // Each client is the first of a cold data plane once.
    for order in [[false, true], [true, false]] {
        let trace = Trace::new().await;
        let previous = trace.previous_controller().await;
        let controller = trace.controller().await;
        let mut proxy = Proxy::without_listeners();
        let tap = Tap::to(previous.addr).await;
        let (state, readiness) = (Arc::clone(&proxy.state), Readiness::new(0));
        let endpoint = || {
            Ok(tonic::transport::Endpoint::from_shared(format!(
                "http://{}",
                tap.addr
            ))?)
        };
        let (addr, node, metrics) = (tap.addr.to_string(), node(), ext_authz_test_metrics());
        let gate = StartupGate::new(std::time::Instant::now());
        let may_start = || gate.poll(std::time::Instant::now(), &readiness, false);
        let token = TokenFile::new();
        let receiver = stream_configs(
            endpoint, &token.0, &addr, &node, &state, &readiness, &metrics,
        );

        let steps = async {
            tap.assert_rejected(minkgw_types::SCHEMA_VERSION, 0).await;
            assert!(state.frontend_tls.config_for_port(trace.port).is_none());

            tap.reports.forget_permits(Semaphore::MAX_PERMITS);
            tap.switch_to(controller.addr);
            eventually("a stream", async || tap.see(|log| log.streams.len() == 1)).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let fingerprint = controller.publish();
            eventually("a report", async || tap.see(|log| !log.reports.is_empty())).await;
            tap.see(|log| assert_eq!(log.reports, [fingerprint]));
            // The controller has not seen the report yet.
            let recorded = || {
                let applied = controller.store.data_plane_applied.get(NODE_KEY);
                applied.is_some_and(|applied| applied.fingerprint == fingerprint)
            };
            assert!(!recorded());
            let installed = state.frontend_tls.config_for_port(trace.port).unwrap();
            // Not any strict verifier, but the config built to reject everyone.
            let built = reject_all_observer::take_configs(trace.port);
            assert_eq!(built.len(), 1, "configs that reject every client");
            assert!(Arc::ptr_eq(&built[0], &installed));
            for authenticated in order {
                let refusal = refusal(&installed, trace.client(authenticated)).await;
                assert_eq!(refusal, expected_refusal(authenticated));
            }
            // The gate still waits, so nothing has tried to bind the port.
            assert!(!readiness.config_received.load(Ordering::Acquire));
            assert_eq!(may_start(), Ok(false));
            drop(
                TcpListener::bind((Ipv4Addr::UNSPECIFIED, trace.port))
                    .await
                    .expect("the port is free"),
            );
            tap.reports.add_permits(Semaphore::MAX_PERMITS);
            eventually("the report is recorded", async || recorded()).await;
            eventually("the gate opens", async || may_start() == Ok(true)).await;
            proxy.start_listeners();

            for authenticated in order {
                let tcp = proxy.connect(trace.port).await;
                let client = trace.client(authenticated);
                let answer = match proxy.handshake(tcp, &client, HOST).await {
                    Ok(mut tls) => request(&mut tls, HOST).await,
                    Err(refused) => Err(refused),
                };
                assert!(answer.is_err(), "authenticated: {authenticated}");
                let refusal = proxy.next_refusal().await;
                assert_eq!(refusal, expected_refusal(authenticated));
                let selected = SELECTED.take();
                assert_eq!(selected.len(), 1, "one handshake");
                assert!(Arc::ptr_eq(&selected[0], &installed));
            }
            assert_eq!(trace.requests(), 0);

            // The old controller rejects the pod meanwhile, so this one forgets it.
            tap.switch_to(previous.addr);
            tap.assert_rejected(minkgw_types::SCHEMA_VERSION, fingerprint)
                .await;
            eventually("no record", async || {
                controller.store.data_plane_applied.is_empty()
            })
            .await;
            // Without reports, only the reconnect itself can record the fingerprint.
            tap.reports.forget_permits(Semaphore::MAX_PERMITS);
            tap.switch_to(controller.addr);
            eventually("a reconnect", async || {
                tap.see(|log| !log.streams.is_empty())
            })
            .await;
            let accepted = (
                minkgw_types::SCHEMA_VERSION.to_string(),
                fingerprint,
                Code::Ok,
            );
            tap.see(|log| assert_eq!(log.streams, [accepted]));
            eventually("the fingerprint of the reconnect", async || recorded()).await;
        };
        tokio::select! {
            () = receiver => unreachable!("the receiver never returns"),
            () = steps => {}
        }
    }
}

/// Start the pinned `v0.8.0` (`b15b5f1`, schema `5.0.0`) data plane pointed at
/// `controller`. `v0.8.0` requires `GRPC_TOKEN_PATH` even over plaintext gRPC.
fn v080_dataplane(controller: SocketAddr, token: &TokenFile) -> Child {
    let node = node();
    previous("MINKGW_V080_DATAPLANE", |command| {
        command
            .env("CONTROLLER_ADDR", controller.to_string())
            .env("GRPC_TLS_INSECURE", "true")
            .env("GRPC_TOKEN_PATH", &token.0)
            .env("HOSTNAME", node.node_id)
            .env("GATEWAY_NAMESPACE", node.gateway_namespace)
            .env("GATEWAY_NAME", node.gateway_name);
    })
}

/// Build a valid Phase-2 `enforce` policy entry for `infra/gw` matching the
/// controller's canonical digest format.
fn phase2_enforce_policy() -> minkgw_types::GatewayTlsCryptoPolicy {
    let yaml = "enforce:\n  minTlsVersion: \"1.3\"\n  blockedKeyAlgorithms: [RSA]\n";
    let minkgw_controller::tls_policy::ValidatedTlsPolicy::Active(policy) =
        minkgw_controller::tls_policy::validate_tls_policy_yaml(yaml)
            .expect("valid Phase-2 enforce policy")
    else {
        panic!("expected Active TLS policy");
    };
    policy.to_proto("infra", "gw")
}

/// Build a baseline (no enforce) and an enforce-bearing `CompiledConfig` pair
/// from `trace` with distinct fingerprints.
async fn v080_skew_configs(trace: &Trace) -> (CompiledConfig, CompiledConfig) {
    let c = Pair {
        cert: trace.c.cert.clone(),
        key: trace.c.key.clone(),
    };
    let d = server_cert(HOST);
    let d = Pair {
        cert: d.cert,
        key: d.key,
    };
    let fixture = Fixture::new(Owner::Gateway, trace.port, c, d);
    fixture.route_to(trace.app);
    fixture.add_auth_service(allow_all().await.0);
    fixture.grant_c_to("Gateway", "infra");
    fixture.reconcile(false);
    fixture.validate_clients(&trace.clients.ca);
    let baseline = fixture.outputs().into_iter().next().unwrap();
    let baseline = minkgw_controller::compiler::scope_config(&baseline, "infra", "gw");
    let baseline_fp = baseline.fingerprint;
    assert_ne!(baseline_fp, 0);

    let mut enforce = baseline.clone();
    enforce.gateway_tls_crypto_policies = vec![phase2_enforce_policy()];
    enforce = minkgw_controller::compiler::scope_config(&enforce, "infra", "gw");
    assert_ne!(enforce.fingerprint, 0);
    assert_ne!(enforce.fingerprint, baseline_fp);

    (
        CompiledConfig {
            version: 1,
            ..baseline
        },
        CompiledConfig {
            version: 2,
            ..enforce
        },
    )
}

async fn start_v080_controller(initial: CompiledConfig) -> Controller {
    let dummy_c = server_cert(HOST);
    let dummy_d = server_cert(HOST);
    let fixture = Fixture::new(
        Owner::Gateway,
        0,
        Pair {
            cert: dummy_c.cert,
            key: dummy_c.key,
        },
        Pair {
            cert: dummy_d.cert,
            key: dummy_d.key,
        },
    );
    let (configs, _) = watch::channel(initial);
    let store = Arc::new(ConfigStore::new());
    let server = ConfigServer {
        tx: configs.clone(),
        store: Arc::clone(&store),
        shutdown: Default::default(),
        auth: minkgw_controller::dataplane_auth::fake::authenticator(),
    };
    Controller {
        addr: serve(server).await,
        configs,
        store,
        fixture,
    }
}

#[tokio::test]
#[ignore = "needs the binaries of scripts/ci/mixed-versions.sh"]
async fn v080_warm_dataplane_refuses_phase2_enforce_and_keeps_baseline() {
    let trace = Trace::new().await;
    let (baseline, enforce) = v080_skew_configs(&trace).await;
    let (baseline_fp, enforce_fp) = (baseline.fingerprint, enforce.fingerprint);

    let controller = start_v080_controller(baseline).await;
    let tap = Tap::to(controller.addr).await;
    let token = TokenFile::new();
    let mut pod = v080_dataplane(tap.addr, &token);

    eventually("v0.8.0 pod becomes ready on baseline", async || {
        is_ready().await
    })
    .await;
    eventually("baseline ACK recorded by Tap", async || {
        tap.see(|log| log.reports.contains(&baseline_fp))
    })
    .await;
    tap.see(|log| {
        assert_eq!(
            log.streams,
            [(minkgw_types::SCHEMA_VERSION.to_string(), 0, Code::Ok)]
        );
        assert_eq!(log.deliveries, [baseline_fp]);
        assert_eq!(log.reports, [baseline_fp]);
    });
    trace.assert_only_authenticated_client_succeeds().await;

    // Push Phase-2 enforce payload; v0.8.0 must receive it, NOT ACK it, reset
    // AppliedConfig::default() (reconnect fingerprint == 0), and keep serving
    // the prior working baseline policy.
    controller.configs.send_replace(enforce);
    eventually("v0.8.0 receives enforce payload", async || {
        tap.see(|log| log.deliveries.contains(&enforce_fp))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    tap.see(|log| {
        assert!(
            !log.reports.contains(&enforce_fp),
            "v0.8.0 must not ACK Phase-2 enforce payload: {:?}",
            log.reports
        );
    });
    assert!(
        controller
            .store
            .data_plane_applied
            .get(NODE_KEY)
            .is_none_or(|a| a.fingerprint != enforce_fp),
        "controller must never record enforce fingerprint from v0.8.0"
    );

    // Force reconnect and assert last_applied_fingerprint == 0.
    tap.switch_to(controller.addr);
    eventually("v0.8.0 reconnects after enforce refusal", async || {
        tap.see(|log| !log.streams.is_empty())
    })
    .await;
    tap.see(|log| {
        assert_eq!(
            log.streams[0],
            (minkgw_types::SCHEMA_VERSION.to_string(), 0, Code::Ok),
            "v0.8.0 must reset AppliedConfig::default() on refusal"
        );
    });
    trace.assert_only_authenticated_client_succeeds().await;
    assert!(pod.try_wait().unwrap().is_none(), "v0.8.0 pod must stay up");
}

#[tokio::test]
#[ignore = "needs the binaries of scripts/ci/mixed-versions.sh"]
async fn v080_cold_dataplane_stays_unready_on_phase2_enforce() {
    let trace = Trace::new().await;
    let (_, enforce) = v080_skew_configs(&trace).await;
    let enforce_fp = enforce.fingerprint;
    let enforce_v1 = CompiledConfig {
        version: 1,
        ..enforce
    };

    let controller = start_v080_controller(enforce_v1).await;
    let tap = Tap::to(controller.addr).await;
    let token = TokenFile::new();
    let mut pod = v080_dataplane(tap.addr, &token);

    eventually("cold v0.8.0 connects and receives enforce", async || {
        tap.see(|log| !log.streams.is_empty() && log.deliveries.contains(&enforce_fp))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    tap.see(|log| {
        assert_eq!(
            log.streams[0],
            (minkgw_types::SCHEMA_VERSION.to_string(), 0, Code::Ok)
        );
        assert!(
            log.reports.is_empty(),
            "cold v0.8.0 must send no ReportApplied: {:?}",
            log.reports
        );
    });
    assert!(controller.store.data_plane_applied.is_empty());
    assert!(!is_ready().await, "cold v0.8.0 must stay unready");
    let listener = TcpStream::connect((Ipv4Addr::LOCALHOST, trace.port)).await;
    assert!(listener.is_err(), "cold v0.8.0 must not open the listener");
    assert!(pod.try_wait().unwrap().is_none(), "v0.8.0 pod has exited");
}
