//! MIP-0004 section 4.2, "TLSRoute rotation trace", from the Secrets to the
//! installed config. Gateway `infra/gw` terminates TLS for a TLSRoute on
//! listener A and serves B over HTTPS, each with a Secret of its own. A belongs
//! to the Gateway or to its ListenerSet `apps/ls`, and then its Secret, route
//! and backend are in `apps` too. A's Secret
//! breaks in the same change that rotates B's. The slices the controller
//! compiles then, with their computed fingerprints, run through the receiver.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use minkgw_dataplane_core::config_receiver::{
    ConfigStream, ConfigTransport, NodeIdentity, ProxyState, receive_configs,
};
use minkgw_dataplane_core::l4_proxy::{L4Config, MuxDecision, TlsMode, sni_mux_decision_for_port};
use minkgw_dataplane_core::metrics::ProxyMetrics;
use minkgw_dataplane_core::readiness::Readiness;
use minkgw_dataplane_core::tls::{PortServerConfigs, crypto_provider};
use minkgw_types::{AppliedReport, BackendEndpoint, CompiledConfig, ConfigRequest};
use prost::Message;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde_json::json;
use tokio::sync::mpsc;

use crate::compiler::{compile_config, config_fingerprint, scope_config};
use crate::gateway_types::{ListenerSet, TLSRoute};
use crate::grant_fixture::Owner;
use crate::reconcilers::gateway::tests::{TEST_CERT_PEM, TEST_KEY_PEM};
use crate::reconcilers::{PerListenerConditions, gateway, listener_set, secret, tls_route};
use crate::store::{
    BackendRefState, ConfigStore, GatewayClassState, GatewayTlsState, HTTPRouteRuleState,
    HTTPRouteState, NamespacedName, ParentKind, ParentRefState, ServiceKey,
};
use crate::test_support::malformed_server_pairs;

const A_PORT: u16 = 8443;
const B_PORT: u16 = 443;
const A_HOST: &str = "a.example.com";
const B_HOST: &str = "b.example.com";
const PLAIN_HOST: &str = "plain.example.com";
const A_ENDPOINT: &str = "10.0.0.9";

fn key(namespace: &str, name: &str) -> NamespacedName {
    NamespacedName {
        namespace: namespace.into(),
        name: name.into(),
    }
}

fn infra(name: &str) -> NamespacedName {
    key("infra", name)
}

/// A new certificate and key for B, in PEM.
fn b_pair() -> (String, String) {
    let pair = rcgen::generate_simple_self_signed(vec![B_HOST.into()]).unwrap();
    (pair.cert.pem(), pair.signing_key.serialize_pem())
}

fn leaf(cert_pem: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()
}

/// `(Accepted, ResolvedRefs, reason of ResolvedRefs, Programmed)` per listener.
type Statuses = BTreeMap<String, (String, String, String, String)>;

fn status(accepted: &str, resolved: &str, reason: &str, programmed: &str) -> [String; 4] {
    [accepted, resolved, reason, programmed].map(String::from)
}

struct Controller {
    store: ConfigStore,
    /// Of listener A.
    owner: Owner,
    /// Whether A precedes B on the Gateway.
    a_first: bool,
    version: u64,
}

impl Controller {
    fn new(owner: Owner, a_first: bool, b: &(String, String)) -> Self {
        let store = ConfigStore::new();
        store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                ..Default::default()
            },
        );
        let controller = Self {
            store,
            owner,
            a_first,
            version: 0,
        };
        controller.apply_secret("a", TEST_CERT_PEM, TEST_KEY_PEM);
        controller.apply_secret("b", &b.0, &b.1);
        controller.set_endpoint(owner.namespace(), "tcp", 9000, A_ENDPOINT);
        controller.set_endpoint("infra", "web", 80, "10.0.0.1");
        controller.reconcile();
        let parent = |section: &str| ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "infra".into(),
            gateway_name: "gw".into(),
            section_name: Some(section.into()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        controller.store.http_routes.insert(
            infra("web"),
            HTTPRouteState {
                namespace: "infra".into(),
                hostnames: vec![],
                parent_refs: vec![parent("b"), parent("plain")],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "infra".into(),
                        name: "web".into(),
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
        controller
    }

    fn apply_secret(&self, name: &str, cert: &str, key: &str) {
        let namespace = if name == "a" {
            self.owner.namespace()
        } else {
            "infra"
        };
        let object = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": name, "namespace": namespace },
            "stringData": { "tls.crt": cert, "tls.key": key },
        }));
        secret::reconcile_inner(&object.unwrap(), &self.store).unwrap();
    }

    fn set_endpoint(&self, namespace: &str, service: &str, port: u16, address: &str) {
        self.store.endpoints.insert(
            ServiceKey {
                namespace: namespace.into(),
                name: service.into(),
                port,
            },
            vec![BackendEndpoint {
                address: address.into(),
                port: port.into(),
            }],
        );
    }

    /// Reconcile the Gateway, then the ListenerSet if it owns A, then A's route,
    /// which stays accepted.
    fn reconcile(&self) -> Statuses {
        let tls = |name: &str, port: u16, protocol: &str, hostname: &str| {
            json!({
                "name": name, "port": port, "protocol": protocol, "hostname": hostname,
                "tls": { "mode": "Terminate", "certificateRefs": [{ "name": name }] },
            })
        };
        let a = tls("a", A_PORT, "TLS", A_HOST);
        let mut listeners = vec![
            tls("b", B_PORT, "HTTPS", B_HOST),
            json!({ "name": "plain", "port": 80, "protocol": "HTTP", "hostname": PLAIN_HOST }),
        ];
        if self.owner == Owner::Gateway {
            listeners.insert(if self.a_first { 0 } else { 1 }, a.clone());
        }
        let (state, mut conditions, _) = gateway::evaluate_gateway(
            "gw",
            "infra",
            1,
            "minkgw",
            &serde_json::from_value::<Vec<_>>(listeners.into()).unwrap(),
            &GatewayTlsState::default(),
            Some("All".into()),
            None,
            &self.store,
        );
        self.store.gateways.insert(infra("gw"), state);
        if self.owner == Owner::ListenerSet {
            conditions.extend(self.reconcile_listener_set(a));
        }
        self.reconcile_route();
        conditions
            .into_iter()
            .map(|(name, conditions, _)| {
                let get = |type_: &str| conditions.iter().find(|c| c.type_ == type_).unwrap();
                let refs = get("ResolvedRefs");
                let status = (
                    get("Accepted").status.clone(),
                    refs.status.clone(),
                    refs.reason.clone(),
                    get("Programmed").status.clone(),
                );
                (name, status)
            })
            .collect()
    }

    fn reconcile_listener_set(&self, a: serde_json::Value) -> PerListenerConditions {
        let ls: ListenerSet = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "ListenerSet",
            "metadata": { "name": "ls", "namespace": "apps", "generation": 1 },
            "spec": { "parentRef": { "name": "gw", "namespace": "infra" }, "listeners": [a] },
        }))
        .unwrap();
        let (state, _, conditions) = listener_set::evaluate_listener_set(&ls, &self.store, None);
        self.store.listener_sets.insert(key("apps", "ls"), state);
        conditions
    }

    fn reconcile_route(&self) {
        let namespace = self.owner.namespace();
        let parent = match self.owner {
            Owner::Gateway => "gw",
            Owner::ListenerSet => "ls",
        };
        let route: TLSRoute = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TLSRoute",
            "metadata": { "name": "a", "namespace": namespace, "generation": 1 },
            "spec": {
                "parentRefs": [{ "kind": self.owner.kind(), "name": parent, "sectionName": "a" }],
                "hostnames": [A_HOST],
                "rules": [{ "backendRefs": [{ "name": "tcp", "port": 9000 }] }],
            },
        }))
        .unwrap();
        tls_route::reconcile_tls_route_inner(&route, &self.store).unwrap();
        let stored = self.store.tls_routes.get(&key(namespace, "a")).unwrap();
        assert!(stored.parent_refs[0].accepted && stored.parent_refs[0].resolved_refs);
    }

    /// Compile and scope as the compilation loop does, which also stamps the
    /// version. The fingerprint is the one `scope_config` computed.
    fn publish(&mut self) -> CompiledConfig {
        self.version += 1;
        let full = compile_config(&self.store);
        self.store
            .compiled_fingerprint
            .store(config_fingerprint(&full), Ordering::Release);
        let mut slice = scope_config(&full, "infra", "gw");
        slice.version = self.version;
        assert_ne!(slice.fingerprint, 0);
        self.store
            .set_compiled_slice(&infra("gw"), slice.fingerprint);
        slice
    }

    /// Record the reported fingerprint and reconcile again.
    fn acknowledge(&self, report: &AppliedReport) -> Statuses {
        self.store
            .record_applied(&report.node_id, infra("gw"), report.fingerprint);
        assert!(self.store.is_programmed_for(&infra("gw")));
        self.reconcile()
    }
}

/// Plain `assert!`s on PEM data here, so a failure never prints key material.
fn assert_slice(slice: &CompiledConfig, a: Option<(&str, &str)>, b: &(String, String), case: &str) {
    let [route] = slice.tls_passthrough_routes.as_slice() else {
        panic!("{case}: one TLSRoute entry");
    };
    assert_eq!(route.tls_mode, "Terminate", "{case}");
    assert_eq!(route.sni_hostnames, [A_HOST], "{case}");
    assert_eq!(route.listener_port, u32::from(A_PORT), "{case}");
    assert_eq!(route.backend_service, "tcp", "{case}");
    assert_eq!(route.backend_port, 9000, "{case}");
    assert!(!route.tls_cert_blocked, "{case}");
    let (cert, key) = a.unwrap_or_default();
    assert!(
        route.cert_pem == cert && route.key_pem == key,
        "{case}: A's pair"
    );

    let listener = |port: u16| {
        let mut on_port = slice.listeners.iter().filter(|l| l.port == u32::from(port));
        on_port
            .next()
            .unwrap_or_else(|| panic!("{case}: port {port}"))
    };
    assert_eq!(slice.listeners.len(), 3, "{case}");
    let on_a = listener(A_PORT);
    assert_eq!(on_a.tls_cert_ref.is_some(), a.is_some(), "{case}");
    assert!(!on_a.tls_cert_blocked, "{case}");
    let on_b = listener(B_PORT);
    let served = on_b.tls_cert_ref.as_ref().expect("B's certificate");
    assert!(
        served.cert_pem == b.0 && served.key_pem == b.1,
        "{case}: B's pair"
    );
    assert!(!on_b.tls_cert_blocked, "{case}");
}

/// What is installed when the report of a config arrives.
struct Applied {
    report: AppliedReport,
    l4: Arc<L4Config>,
    https: Arc<rustls::ServerConfig>,
    endpoint: std::net::SocketAddr,
}

/// The controller's end of one stream, from which nothing else ever arrives.
struct Link {
    configs: Option<mpsc::UnboundedReceiver<CompiledConfig>>,
    waiting: mpsc::UnboundedSender<()>,
    state: Arc<ProxyState>,
    applied: Arc<Mutex<Vec<Applied>>>,
}

struct Configs {
    configs: mpsc::UnboundedReceiver<CompiledConfig>,
    waiting: mpsc::UnboundedSender<()>,
}

impl ConfigStream for Configs {
    async fn next_config(&mut self) -> Result<Option<CompiledConfig>, tonic::Status> {
        self.waiting.send(()).unwrap();
        Ok(self.configs.recv().await)
    }
}

impl ConfigTransport for Link {
    type Stream = Configs;

    async fn open_stream(&mut self, _: ConfigRequest) -> Result<Configs, tonic::Status> {
        Ok(Configs {
            configs: self.configs.take().expect("one stream"),
            waiting: self.waiting.clone(),
        })
    }

    async fn send_report(&mut self, report: AppliedReport) -> Result<(), tonic::Status> {
        let web = (Arc::from("infra"), Arc::from("web"), 80);
        self.applied.lock().unwrap().push(Applied {
            report,
            l4: self.state.l4_config.load_full(),
            https: self.state.frontend_tls.config_for_port(B_PORT).unwrap(),
            endpoint: self.state.snapshot.load().namespaced_lbs[&web]
                .select()
                .unwrap(),
        });
        Ok(())
    }
}

/// A data plane whose receiver runs only inside [`Pod::receive`].
struct Pod {
    receiver: Pin<Box<dyn Future<Output = ()>>>,
    configs: mpsc::UnboundedSender<CompiledConfig>,
    waiting: mpsc::UnboundedReceiver<()>,
    applied: Arc<Mutex<Vec<Applied>>>,
    readiness: Arc<Readiness>,
}

impl Pod {
    async fn start(node_id: &str) -> Self {
        // A process may register these only once.
        static METRICS: OnceLock<ProxyMetrics> = OnceLock::new();
        let state = Arc::new(ProxyState {
            snapshot: Default::default(),
            lbs: Default::default(),
            l4_config: Default::default(),
            frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()),
        });
        let readiness = Arc::new(Readiness::new(0));
        let applied = Arc::new(Mutex::new(Vec::new()));
        let (configs, rx) = mpsc::unbounded_channel();
        let (waiting_tx, waiting) = mpsc::unbounded_channel();
        let mut link = Some(Link {
            configs: Some(rx),
            waiting: waiting_tx,
            state: Arc::clone(&state),
            applied: Arc::clone(&applied),
        });
        let node = NodeIdentity {
            node_id: node_id.into(),
            gateway_namespace: "infra".into(),
            gateway_name: "gw".into(),
        };
        let gate = Arc::clone(&readiness);
        let receiver = Box::pin(async move {
            let metrics = METRICS.get_or_init(ProxyMetrics::new);
            let connect = async || Ok(link.take().expect("one connection"));
            receive_configs(connect, "controller", &node, &state, &gate, metrics).await;
        });
        let mut pod = Self {
            receiver,
            configs,
            waiting,
            applied,
            readiness,
        };
        pod.until_waiting().await;
        assert!(!pod.readiness.config_received.load(Ordering::SeqCst));
        pod
    }

    /// Run the receiver until it asks for the next config.
    async fn until_waiting(&mut self) {
        tokio::select! {
            () = &mut self.receiver => unreachable!("the receiver never returns"),
            waiting = self.waiting.recv() => waiting.unwrap(),
            () = tokio::time::sleep(Duration::from_secs(10)) => panic!("the receiver hangs"),
        }
    }

    /// Deliver `config` unchanged; it must be reported by its own fingerprint.
    async fn receive(&mut self, config: &CompiledConfig, case: &str) -> Applied {
        // Over the wire, as from the real server.
        let config = CompiledConfig::decode(config.encode_to_vec().as_slice()).unwrap();
        let fingerprint = config.fingerprint;
        self.configs.send(config).unwrap();
        self.until_waiting().await;
        assert!(
            self.readiness.config_received.load(Ordering::SeqCst),
            "{case}"
        );
        let mut applied = std::mem::take(&mut *self.applied.lock().unwrap());
        assert_eq!(applied.len(), 1, "{case}: one report");
        let applied = applied.remove(0);
        assert_eq!(applied.report.fingerprint, fingerprint, "{case}");
        applied
    }
}

/// The certificate `server` presents to a client that asks for B's name and
/// trusts only `trusted`.
fn presented(
    server: &Arc<rustls::ServerConfig>,
    trusted: &CertificateDer<'static>,
) -> CertificateDer<'static> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(B_HOST).unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut unread = wire.as_slice();
        while !unread.is_empty() {
            server.read_tls(&mut unread).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        let mut unread = wire.as_slice();
        while !unread.is_empty() {
            client.read_tls(&mut unread).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    client.peer_certificates().unwrap()[0].clone()
}

/// A keeps its route either way, and serves its pair only when `a_serves`. B
/// presents `b_cert` and reaches `endpoint`.
fn assert_installed(
    applied: &Applied,
    owner: Owner,
    a_serves: bool,
    b_cert: &str,
    endpoint: &str,
    case: &str,
) {
    let [a] = applied.l4.tls_listeners.as_slice() else {
        panic!("{case}: one TLS listener");
    };
    assert_eq!(a.tls_mode, TlsMode::Terminate, "{case}");
    assert_eq!(a.cert.is_some(), a_serves, "{case}");
    let target = &a.routes[A_HOST].backends[0];
    assert_eq!(
        (&*target.namespace, &*target.service, target.port),
        (owner.namespace(), "tcp", 9000),
        "{case}"
    );
    let tcp = (Arc::from(owner.namespace()), Arc::from("tcp"), 9000);
    let backend = applied.l4.namespaced_lbs[&tcp].select().unwrap();
    assert_eq!(
        backend,
        format!("{A_ENDPOINT}:9000").parse().unwrap(),
        "{case}"
    );
    match sni_mux_decision_for_port(&applied.l4, Some(A_HOST), A_PORT) {
        MuxDecision::TlsTerminate { service, cert, .. } if a_serves => {
            assert_eq!(service, "tcp", "{case}");
            assert_eq!(cert.cert[0], leaf(TEST_CERT_PEM), "{case}");
        }
        MuxDecision::Reject if !a_serves => {}
        _ => panic!("{case}: unexpected decision for A"),
    }

    assert!(applied.l4.http_ports.contains(&80), "{case}");
    assert_eq!(
        applied.endpoint,
        format!("{endpoint}:80").parse().unwrap(),
        "{case}"
    );
    let b_cert = leaf(b_cert);
    assert_eq!(presented(&applied.https, &b_cert), b_cert, "{case}");
}

fn assert_statuses(statuses: &Statuses, a: [String; 4], case: &str) {
    let healthy = status("True", "True", "ResolvedRefs", "True");
    for (name, expected) in [("a", a), ("b", healthy.clone()), ("plain", healthy)] {
        let (accepted, resolved, reason, programmed) = statuses[name].clone();
        assert_eq!(
            [accepted, resolved, reason, programmed],
            expected,
            "{case}: listener {name}"
        );
    }
}

#[tokio::test]
async fn a_tls_route_listener_loses_its_certificate_while_another_listener_rotates() {
    let healthy = || status("True", "True", "ResolvedRefs", "True");
    let broken = || status("True", "False", "InvalidCertificateRef", "False");
    let good = Some((TEST_CERT_PEM, TEST_KEY_PEM));

    for (fault, bad_cert, bad_key) in malformed_server_pairs() {
        for (owner, a_first) in [
            (Owner::Gateway, true),
            (Owner::Gateway, false),
            // The Gateway's listeners always precede those of the ListenerSet.
            (Owner::ListenerSet, false),
        ] {
            let case = |step: &str| format!("{fault}, {owner:?}, A first: {a_first}, {step}");
            let (original, rotated) = (b_pair(), b_pair());
            let mut controller = Controller::new(owner, a_first, &original);

            let at = case("healthy");
            let first = controller.publish();
            assert_slice(&first, good, &original, &at);
            // One warm pod for each of the two faulty slices, which may be equal.
            let mut warm = [Pod::start("warm-0").await, Pod::start("warm-1").await];
            for pod in &mut warm {
                let applied = pod.receive(&first, &at).await;
                assert_installed(&applied, owner, true, &original.0, "10.0.0.1", &at);
                assert_statuses(&controller.acknowledge(&applied.report), healthy(), &at);
            }

            // Both Secrets change before a listener owner reconciles.
            controller.apply_secret("a", &bad_cert, bad_key);
            controller.apply_secret("b", &rotated.0, &rotated.1);
            let before = controller.publish();
            let statuses = controller.reconcile();
            let (_, resolved, reason, programmed) = &statuses["a"];
            assert_eq!(
                (&**resolved, &**reason, &**programmed),
                ("False", "InvalidCertificateRef", "False"),
                "{}",
                case("reconciled")
            );
            let after = controller.publish();

            let mut pods = Vec::new();
            let slices = [
                ("before reconciliation", &before),
                ("after reconciliation", &after),
            ];
            for ((step, slice), warm) in slices.into_iter().zip(warm) {
                assert_slice(slice, None, &rotated, &case(step));
                assert_ne!(slice.fingerprint, first.fingerprint, "{}", case(step));
                let cold = Pod::start("cold").await;
                for (start, mut pod) in [("warm", warm), ("cold", cold)] {
                    let at = case(&format!("{step}, {start}"));
                    let applied = pod.receive(slice, &at).await;
                    assert_installed(&applied, owner, false, &rotated.0, "10.0.0.1", &at);
                    assert_statuses(&controller.acknowledge(&applied.report), broken(), &at);
                    pods.push((at, pod));
                }
            }

            controller.set_endpoint("infra", "web", 80, "10.0.0.2");
            let moved = controller.publish();
            assert_slice(&moved, None, &rotated, &case("B's endpoint"));
            assert_ne!(moved.fingerprint, after.fingerprint);
            for (at, pod) in &mut pods {
                let at = format!("{at}, B's endpoint");
                let applied = pod.receive(&moved, &at).await;
                assert_installed(&applied, owner, false, &rotated.0, "10.0.0.2", &at);
                assert_statuses(&controller.acknowledge(&applied.report), broken(), &at);
            }

            controller.apply_secret("a", TEST_CERT_PEM, TEST_KEY_PEM);
            controller.reconcile();
            let repaired = controller.publish();
            assert_slice(&repaired, good, &rotated, &case("repaired"));
            assert_ne!(repaired.fingerprint, moved.fingerprint);
            for (at, pod) in &mut pods {
                let at = format!("{at}, repaired");
                let applied = pod.receive(&repaired, &at).await;
                assert_installed(&applied, owner, true, &rotated.0, "10.0.0.2", &at);
                assert_statuses(&controller.acknowledge(&applied.report), healthy(), &at);
            }
        }
    }
}

#[tokio::test]
async fn enforce_policy_active_and_blocking_on_gateway_and_listener_set() {
    let parse_policy = |yaml: &str| {
        let crate::tls_policy::ValidatedTlsPolicy::Active(policy) =
            crate::tls_policy::validate_tls_policy_yaml(yaml).expect("valid enforce policy")
        else {
            panic!("expected Active policy");
        };
        policy
    };
    let allow_p256_tls13 =
        parse_policy("enforce:\n  minTlsVersion: \"1.3\"\n  blockedKeyAlgorithms: [P-521]\n");
    let block_p256 = parse_policy("enforce:\n  blockedKeyAlgorithms: [RSA, P-256]\n");

    let healthy = || status("True", "True", "ResolvedRefs", "True");
    let pending = || status("True", "True", "ResolvedRefs", "False");
    let blocked = || status("True", "False", "InvalidCertificateRef", "False");

    for (owner, a_first) in [
        (Owner::Gateway, true),
        (Owner::Gateway, false),
        (Owner::ListenerSet, false),
    ] {
        let (original, _) = (b_pair(), b_pair());
        let mut controller = Controller::new(owner, a_first, &original);

        // 1. Default -> Active(enforce allowing RSA + P-256, requiring TLS 1.3).
        //    Listeners stay Programmed=False until the pod ACKs the enforce digest.
        controller.store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                policy_state: crate::store::GatewayClassPolicyState::Active {
                    policy: (*allow_p256_tls13).clone(),
                    cm_namespace: "minkgw".into(),
                    cm_name: "tls-policy".into(),
                    cm_rv: "1".into(),
                },
                ..Default::default()
            },
        );
        let statuses = controller.reconcile();
        let a_pre_ack = match owner {
            Owner::Gateway => pending(),
            Owner::ListenerSet => healthy(),
        };
        for (name, expected) in [("a", a_pre_ack), ("b", pending()), ("plain", pending())] {
            let (accepted, resolved, reason, programmed) = statuses[name].clone();
            assert_eq!(
                [accepted, resolved, reason, programmed],
                expected,
                "{owner:?} active allow before ACK: listener {name}"
            );
        }
        let slice = controller.publish();
        assert_eq!(slice.gateway_tls_crypto_policies.len(), 1);
        assert_eq!(
            slice.gateway_tls_crypto_policies[0].enforce_policy_digest,
            allow_p256_tls13.enforce_digest
        );
        let mut pod = Pod::start(&format!("enforce-{owner:?}-{a_first}")).await;
        let applied = pod
            .receive(&slice, &format!("{owner:?} active allow"))
            .await;
        assert_eq!(
            applied.report.applied_enforce_digest,
            allow_p256_tls13.enforce_digest
        );
        assert_eq!(
            applied.report.applied_audit_digest,
            minkgw_types::DIGEST_NONE
        );
        assert_installed(
            &applied,
            owner,
            true,
            &original.0,
            "10.0.0.1",
            "active allow",
        );
        assert!(controller.store.record_applied_with_digests(
            &applied.report.node_id,
            infra("gw"),
            applied.report.fingerprint,
            applied.report.applied_enforce_digest.clone(),
            applied.report.applied_audit_digest.clone(),
        ));
        assert!(controller.store.is_programmed_for(&infra("gw")));
        assert_statuses(
            &controller.reconcile(),
            healthy(),
            &format!("{owner:?} active allow after ACK"),
        );

        // 2. Active(enforce blocking RSA + P-256): both A (TLS Terminate) and B (HTTPS)
        //    become ResolvedRefs=False and carry blocked-certificate tombstones.
        controller.store.gateway_classes.insert(
            "minkgw".into(),
            GatewayClassState {
                accepted: true,
                policy_state: crate::store::GatewayClassPolicyState::Active {
                    policy: (*block_p256).clone(),
                    cm_namespace: "minkgw".into(),
                    cm_name: "tls-policy".into(),
                    cm_rv: "2".into(),
                },
                ..Default::default()
            },
        );
        let statuses = controller.reconcile();
        for (name, expected) in [("a", blocked()), ("b", blocked()), ("plain", healthy())] {
            let (accepted, resolved, reason, programmed) = statuses[name].clone();
            assert_eq!(
                [accepted, resolved, reason, programmed],
                expected,
                "{owner:?} active block before publish: listener {name}"
            );
        }
        let blocked_slice = controller.publish();
        let after_publish = controller.reconcile();
        for (name, expected) in [("a", blocked()), ("b", blocked()), ("plain", healthy())] {
            let (accepted, resolved, reason, programmed) = after_publish[name].clone();
            assert_eq!(
                [accepted, resolved, reason, programmed],
                expected,
                "{owner:?} active block before ACK (grace window): listener {name}"
            );
        }
        let on_a = blocked_slice
            .listeners
            .iter()
            .find(|l| l.port == u32::from(A_PORT))
            .expect("listener A");
        let on_b = blocked_slice
            .listeners
            .iter()
            .find(|l| l.port == u32::from(B_PORT))
            .expect("listener B");
        assert!(on_a.tls_cert_blocked, "{owner:?}: TLS listener A blocked");
        assert!(on_b.tls_cert_blocked, "{owner:?}: HTTPS listener B blocked");
        assert!(
            blocked_slice.tls_passthrough_routes[0].tls_cert_blocked,
            "{owner:?}: TLSRoute Terminate blocked"
        );
        let applied_blocked = pod
            .receive(&blocked_slice, &format!("{owner:?} active block"))
            .await;
        assert_eq!(
            applied_blocked.report.applied_enforce_digest,
            block_p256.enforce_digest
        );
        assert_eq!(
            applied_blocked.report.applied_audit_digest,
            minkgw_types::DIGEST_NONE
        );
        assert!(
            matches!(
                sni_mux_decision_for_port(&applied_blocked.l4, Some(A_HOST), A_PORT),
                MuxDecision::Reject
            ),
            "{owner:?}: listener A must fail closed on blocked cert"
        );
        assert!(controller.store.record_applied_with_digests(
            &applied_blocked.report.node_id,
            infra("gw"),
            applied_blocked.report.fingerprint,
            applied_blocked.report.applied_enforce_digest.clone(),
            applied_blocked.report.applied_audit_digest.clone(),
        ));
        let recorded = controller
            .store
            .data_plane_applied
            .get(&format!("infra/{}", applied_blocked.report.node_id))
            .or_else(|| {
                controller
                    .store
                    .data_plane_applied
                    .get(&applied_blocked.report.node_id)
            })
            .expect("recorded applied state for blocking slice");
        assert_eq!(recorded.fingerprint, blocked_slice.fingerprint);
        assert_eq!(recorded.enforce_digest, block_p256.enforce_digest);
        let after_block_ack = controller.reconcile();
        for (name, expected) in [("a", blocked()), ("b", blocked()), ("plain", healthy())] {
            let (accepted, resolved, reason, programmed) = after_block_ack[name].clone();
            assert_eq!(
                [accepted, resolved, reason, programmed],
                expected,
                "{owner:?} active block after ACK: listener {name}"
            );
        }
    }
}
