#![cfg(test)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::jiff::Timestamp;
use kube::client::Body;
use kube::runtime::reflector;
use kube::runtime::watcher;
use minkgw_types::CompiledConfig;
use minkgw_types::ConfigRequest;
use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
    ConfigDistribution, ConfigDistributionServer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::gateway_types::{
    BackendTLSPolicy, GRPCRoute, Gateway, GatewayClass, GatewaySpec, HTTPRoute, ListenerSet,
    ReferenceGrant, TCPRoute, TLSRoute, UDPRoute,
};
use crate::grpc_server::ConfigServer;
use crate::leader_election::{LEASE_DURATION_SECONDS, LeaderElectionConfig};
use crate::promotion::PromotionSyncs;
use crate::registry::{ControllerSync, ReflectorReady, ReflectorReadyNotifier};
use crate::store::ConfigStore;

/// Distinct ECDSA P-256 PKCS#8 private key that does NOT match `TEST_CERT_PEM`.
pub(crate) const MISMATCHED_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHH+S3VP487JmG3H3
0u6+YTasa+gFUvncdoQQ1CDSMyihRANCAAQ/sa7T1kS2UCObOQ7VZMViLMc0xW19
y03/D7taJRgPzBnE/7uQIJckktB7oXAc2ZRjoifAFrlrr07q5gK0l2L9
-----END PRIVATE KEY-----
";

pub(crate) fn json_response(
    status: u16,
    val: &serde_json::Value,
) -> Result<http::Response<Body>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(val).unwrap()))
        .unwrap())
}

pub(crate) fn status_error(code: u16, reason: &str, message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "Status",
        "apiVersion": "v1",
        "status": "Failure",
        "reason": reason,
        "message": message,
        "code": code
    })
}

pub(crate) fn forbid_api_client() -> kube::Client {
    let svc = tower::service_fn(|req: http::Request<Body>| async move {
        panic!("unexpected API call: {} {}", req.method(), req.uri());
        #[allow(unreachable_code)]
        json_response(500, &serde_json::json!({}))
    });
    kube::Client::new(svc, "default")
}

pub(crate) fn recording_status_patch_client(
    server_obj: Arc<Mutex<serde_json::Value>>,
    patches: Arc<Mutex<Vec<serde_json::Value>>>,
) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let server_obj = Arc::clone(&server_obj);
        let patches = Arc::clone(&patches);
        async move {
            let method = req.method().clone();
            if method == http::Method::GET {
                return json_response(200, &server_obj.lock().unwrap());
            }
            if method == http::Method::PATCH {
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let patch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                patches.lock().unwrap().push(patch.clone());
                let mut guard = server_obj.lock().unwrap();
                if let Some(status) = patch.get("status").cloned() {
                    guard["status"] = status;
                }
                return json_response(200, &guard);
            }
            panic!("unexpected API request: {method} {}", req.uri());
        }
    });
    kube::Client::new(svc, "default")
}

pub(crate) fn lease_json(
    holder: &str,
    renew_time: Option<&str>,
    transitions: i32,
    duration_secs: i32,
    rv: &str,
) -> serde_json::Value {
    let mut spec = serde_json::json!({
        "holderIdentity": holder,
        "leaseDurationSeconds": duration_secs,
        "leaseTransitions": transitions
    });
    if let Some(ts) = renew_time {
        spec["acquireTime"] = serde_json::json!(ts);
        spec["renewTime"] = serde_json::json!(ts);
    }
    serde_json::json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {
            "name": "minkgw-controller",
            "namespace": "minkgw-system",
            "resourceVersion": rv
        },
        "spec": spec
    })
}

pub(crate) fn make_lease(
    holder: &str,
    renew_time: Timestamp,
    transitions: i32,
    rv: &str,
) -> serde_json::Value {
    let ts = renew_time.to_string();
    lease_json(holder, Some(&ts), transitions, LEASE_DURATION_SECONDS, rv)
}

pub(crate) fn pod_json(
    name: &str,
    rv: Option<&str>,
    labels: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "name": name,
        "namespace": "minkgw-system"
    });
    if let Some(rv) = rv {
        metadata["resourceVersion"] = serde_json::json!(rv);
    }
    if let Some(labels) = labels {
        metadata["labels"] = labels;
    }
    serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": metadata
    })
}

pub(crate) async fn http_request(addr: SocketAddr, raw_req: &str) -> (String, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status_line = head.lines().next().unwrap().to_string();
    (status_line, head.to_string(), body.to_string())
}

pub(crate) async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let (status, _head, body) = http_request(addr, &req).await;
    (status, body)
}

pub(crate) fn test_leader_config(identity: &str, with_pod_label: bool) -> LeaderElectionConfig {
    LeaderElectionConfig {
        lease_name: "minkgw-controller".into(),
        namespace: "minkgw-system".into(),
        identity: identity.into(),
        pod_name: with_pod_label.then(|| identity.into()),
        pod_selector: with_pod_label.then(|| "app.kubernetes.io/component=controller".into()),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum StallMode {
    None,
    StallAllGets,
    StallPutsAfter {
        commit_delay: Duration,
        response_delay: Duration,
        stall_after_commits: usize,
    },
    DelayFirstPutThenStallAll {
        commit_delay: Duration,
        response_delay: Duration,
    },
}

pub(crate) struct MockLeaseState {
    pub(crate) live: Option<serde_json::Value>,
    pub(crate) next_rv: u64,
    pub(crate) put_count: usize,
    pub(crate) commit_count: usize,
    pub(crate) conflict_count: usize,
    pub(crate) stall: StallMode,
    pub(crate) conflict_next_put: bool,
    pub(crate) put_status_override: Option<u16>,
    pub(crate) get_mode: Arc<AtomicU8>,
}

impl MockLeaseState {
    pub(crate) fn new(initial: Option<serde_json::Value>) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            live: initial,
            next_rv: 10,
            put_count: 0,
            commit_count: 0,
            conflict_count: 0,
            stall: StallMode::None,
            conflict_next_put: false,
            put_status_override: None,
            get_mode: Arc::new(AtomicU8::new(0)),
        }))
    }
}

pub(crate) fn mock_lease_client(state: Arc<Mutex<MockLeaseState>>) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let state = Arc::clone(&state);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();

            if path == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases"
                && method == http::Method::POST
            {
                let bytes = req.into_body().collect_bytes().await.unwrap();
                let mut obj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let mut guard = state.lock().unwrap();
                if guard.live.is_some() {
                    guard.conflict_count += 1;
                    return json_response(
                        409,
                        &status_error(409, "AlreadyExists", "lease already exists"),
                    );
                }
                guard.next_rv += 1;
                let rv = guard.next_rv.to_string();
                obj["metadata"]["resourceVersion"] = serde_json::json!(rv);
                obj["metadata"]["namespace"] = serde_json::json!("minkgw-system");
                guard.live = Some(obj.clone());
                return json_response(201, &obj);
            }

            if path
                == "/apis/coordination.k8s.io/v1/namespaces/minkgw-system/leases/minkgw-controller"
            {
                if method == http::Method::GET {
                    let (stall, get_mode) = {
                        let guard = state.lock().unwrap();
                        (guard.stall, guard.get_mode.load(Ordering::SeqCst))
                    };
                    if matches!(stall, StallMode::StallAllGets) {
                        std::future::pending::<()>().await;
                    }
                    match get_mode {
                        1 => {
                            return json_response(
                                500,
                                &status_error(500, "InternalError", "injected GET error"),
                            );
                        }
                        2 => {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        _ => {}
                    }
                    let guard = state.lock().unwrap();
                    if let Some(ref obj) = guard.live {
                        return json_response(200, obj);
                    }
                    return json_response(404, &status_error(404, "NotFound", "lease not found"));
                }

                if method == http::Method::PUT {
                    let bytes = req.into_body().collect_bytes().await.unwrap();
                    let mut obj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    let (stall, prior_commits, put_override) = {
                        let mut guard = state.lock().unwrap();
                        guard.put_count += 1;
                        (guard.stall, guard.commit_count, guard.put_status_override)
                    };

                    if let Some(code) = put_override {
                        let reason = if code == 404 { "NotFound" } else { "Error" };
                        return json_response(
                            code,
                            &status_error(code, reason, "injected PUT error"),
                        );
                    }

                    let (commit_delay, response_delay) = match stall {
                        StallMode::StallPutsAfter {
                            commit_delay,
                            response_delay,
                            stall_after_commits,
                        } => {
                            if prior_commits >= stall_after_commits {
                                std::future::pending::<()>().await;
                                unreachable!()
                            }
                            (commit_delay, response_delay)
                        }
                        StallMode::DelayFirstPutThenStallAll {
                            commit_delay,
                            response_delay,
                        } => {
                            if prior_commits >= 1 {
                                std::future::pending::<()>().await;
                                unreachable!()
                            }
                            (commit_delay, response_delay)
                        }
                        _ => (Duration::ZERO, Duration::ZERO),
                    };

                    if !commit_delay.is_zero() {
                        tokio::time::sleep(commit_delay).await;
                    }

                    let resp_obj = {
                        let mut guard = state.lock().unwrap();
                        if guard.conflict_next_put {
                            guard.conflict_next_put = false;
                            guard.conflict_count += 1;
                            return json_response(
                                409,
                                &status_error(409, "Conflict", "injected conflict"),
                            );
                        }
                        let sent_rv = obj
                            .pointer("/metadata/resourceVersion")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let current_rv = guard
                            .live
                            .as_ref()
                            .and_then(|l| l.pointer("/metadata/resourceVersion"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if sent_rv != current_rv {
                            guard.conflict_count += 1;
                            return json_response(
                                409,
                                &status_error(
                                    409,
                                    "Conflict",
                                    &format!("stale rv {sent_rv} != {current_rv}"),
                                ),
                            );
                        }
                        guard.next_rv += 1;
                        let next_rv = guard.next_rv.to_string();
                        obj["metadata"]["resourceVersion"] = serde_json::json!(next_rv);
                        guard.commit_count += 1;
                        guard.live = Some(obj.clone());
                        obj
                    };

                    if response_delay > commit_delay {
                        tokio::time::sleep(response_delay - commit_delay).await;
                    }
                    return json_response(200, &resp_obj);
                }
            }

            panic!("unexpected Lease API request: {method} {path}");
        }
    });

    kube::Client::new(svc, "minkgw-system")
}

pub(crate) fn mock_discovery_client(
    v1_resources: &'static [&'static str],
    v1beta1_resources: Option<&'static [&'static str]>,
) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| async move {
        let path = req.uri().path().to_string();
        let make_resources = |names: &[&str]| {
            names
                .iter()
                .map(|name| {
                    serde_json::json!({
                        "name": name,
                        "singularName": "",
                        "namespaced": true,
                        "kind": "Resource",
                        "verbs": ["get", "list", "watch"]
                    })
                })
                .collect::<Vec<_>>()
        };

        if path == "/apis/gateway.networking.k8s.io/v1" {
            let list = serde_json::json!({
                "kind": "APIResourceList",
                "apiVersion": "v1",
                "groupVersion": "gateway.networking.k8s.io/v1",
                "resources": make_resources(v1_resources),
            });
            return json_response(200, &list);
        }

        if path == "/apis/gateway.networking.k8s.io/v1beta1" {
            if let Some(names) = v1beta1_resources {
                let list = serde_json::json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "gateway.networking.k8s.io/v1beta1",
                    "resources": make_resources(names),
                });
                return json_response(200, &list);
            }
            return json_response(404, &status_error(404, "NotFound", "group not installed"));
        }

        panic!("unexpected discovery request: {path}");
    });

    kube::Client::new(svc, "default")
}

pub(crate) fn mock_lease_counting_client(lease_requests: Arc<AtomicUsize>) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let lease_requests = Arc::clone(&lease_requests);
        async move {
            let path = req.uri().path().to_string();
            if path.contains("/leases/") {
                lease_requests.fetch_add(1, Ordering::SeqCst);
                let lease = lease_json("ctrl-self", None, 1, 15, "11");
                return json_response(200, &lease);
            }

            let pod = pod_json("ctrl-self", Some("5"), None);
            json_response(200, &pod)
        }
    });

    kube::Client::new(svc, "minkgw-system")
}

pub(crate) fn mock_stalled_lease_and_pod_client(lease_puts: Arc<AtomicUsize>) -> kube::Client {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let lease_puts = Arc::clone(&lease_puts);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            if path.contains("/leases/") && method == http::Method::PUT {
                lease_puts.fetch_add(1, Ordering::SeqCst);
                let lease = lease_json("", None, 1, 1, "11");
                return json_response(200, &lease);
            }
            std::future::pending::<()>().await;
            unreachable!()
        }
    });

    kube::Client::new(svc, "minkgw-system")
}

pub(crate) fn make_gw(ns: &str, name: &str) -> Arc<Gateway> {
    Arc::new(Gateway {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            namespace: Some(ns.to_string()),
            name: Some(name.to_string()),
            ..Default::default()
        },
        spec: GatewaySpec {
            gateway_class_name: "minkgw".to_string(),
            listeners: vec![],
            addresses: vec![],
            infrastructure: None,
            allowed_listeners: None,
            tls: None,
        },
        status: None,
    })
}

pub(crate) fn test_gateway_json() -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {
            "name": "gw",
            "namespace": "default"
        },
        "spec": {
            "gatewayClassName": "minkgw",
            "listeners": []
        }
    })
}

pub(crate) struct ControllerPatchHarness {
    pub(crate) client: kube::Client,
    pub(crate) lease_requests: Arc<AtomicUsize>,
    pub(crate) events: Arc<Mutex<Vec<&'static str>>>,
    pub(crate) patch_started_rx: oneshot::Receiver<()>,
    pub(crate) patch_release_tx: watch::Sender<bool>,
}

pub(crate) fn build_controller_patch_harness() -> ControllerPatchHarness {
    let lease_requests = Arc::new(AtomicUsize::new(0));
    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let (patch_started_tx, patch_started_rx) = oneshot::channel::<()>();
    let patch_started_slot = Arc::new(Mutex::new(Some(patch_started_tx)));
    let (patch_release_tx, patch_release_rx) = watch::channel(false);

    let lease_req_srv = Arc::clone(&lease_requests);
    let events_srv = Arc::clone(&events);
    let started_srv = Arc::clone(&patch_started_slot);
    let release_srv = patch_release_rx;

    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let lease_requests = Arc::clone(&lease_req_srv);
        let events = Arc::clone(&events_srv);
        let patch_started = Arc::clone(&started_srv);
        let mut patch_release = release_srv.clone();
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();

            if path.contains("/gateways/") && path.ends_with("/status") {
                events.lock().unwrap().push("patch_started");
                if let Some(tx) = patch_started.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = patch_release.wait_for(|&released| released).await;
                events.lock().unwrap().push("patch_completed");
                return json_response(200, &test_gateway_json());
            }

            if path.contains("/leases/") {
                lease_requests.fetch_add(1, Ordering::SeqCst);
                if method == http::Method::PUT {
                    events.lock().unwrap().push("lease_released");
                }
                let lease = lease_json("ctrl-self", None, 1, 15, "11");
                return json_response(200, &lease);
            }

            if path.contains("/pods/") {
                if method == http::Method::PATCH {
                    events.lock().unwrap().push("label_cleared");
                }
                let pod = pod_json(
                    "ctrl-self",
                    Some("5"),
                    Some(serde_json::json!({
                        "app.kubernetes.io/component": "controller",
                        "minkgw.dev/leader": "true"
                    })),
                );
                return json_response(200, &pod);
            }

            panic!("unexpected API request in controller shutdown test: {method} {path}");
        }
    });

    ControllerPatchHarness {
        client: kube::Client::new(svc, "minkgw-system"),
        lease_requests,
        events,
        patch_started_rx,
        patch_release_tx,
    }
}

pub(crate) async fn spawn_test_config_server(
    tx: watch::Sender<CompiledConfig>,
    store: Arc<ConfigStore>,
    shutdown: CancellationToken,
    events: Option<Arc<Mutex<Vec<&'static str>>>>,
) -> (SocketAddr, oneshot::Receiver<Result<(), String>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = oneshot::channel::<Result<(), String>>();
    let server = ConfigServer {
        tx,
        store,
        shutdown: shutdown.clone(),
    };
    tokio::spawn(async move {
        let incoming =
            tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true));
        tonic::transport::Server::builder()
            .add_service(ConfigDistributionServer::new(server))
            .serve_with_incoming_shutdown(incoming, shutdown.cancelled())
            .await
            .unwrap();
        if let Some(events) = events {
            events.lock().unwrap().push("grpc_server_stopped");
        }
        let _ = done_tx.send(Ok(()));
    });
    (addr, done_rx)
}

pub(crate) async fn call_stream_config(server: &ConfigServer) -> Result<(), tonic::Status> {
    server
        .stream_config(tonic::Request::new(ConfigRequest {
            node_id: "dp-1".into(),
            last_known_version: 0,
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            last_applied_version: 0,
            last_applied_fingerprint: 0,
            gateway_namespace: "default".into(),
            gateway_name: "gw".into(),
            last_applied_enforce_digest: String::new(),
            last_applied_audit_digest: String::new(),
        }))
        .await
        .map(|_resp| ())
}

pub(crate) async fn yield_many() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

pub(crate) struct TestReflectorWriter<K: 'static + Clone + reflector::Lookup>
where
    K::DynamicType: Eq + std::hash::Hash + Clone,
{
    writer: reflector::store::Writer<K>,
    notifier: ReflectorReadyNotifier,
}

impl<K: 'static + Clone + reflector::Lookup> TestReflectorWriter<K>
where
    K::DynamicType: Eq + std::hash::Hash + Clone,
{
    pub(crate) fn new() -> (Self, reflector::Store<K>, ReflectorReady)
    where
        K::DynamicType: Default,
    {
        let (reader, writer) = reflector::store::<K>();
        let (notifier, ready) = ReflectorReady::pair();
        (Self { writer, notifier }, reader, ready)
    }

    pub(crate) fn as_reader(&self) -> reflector::Store<K> {
        self.writer.as_reader()
    }

    pub(crate) fn apply_watcher_event(&mut self, event: &watcher::Event<K>) {
        self.writer.apply_watcher_event(event);
        if matches!(event, watcher::Event::InitDone) {
            self.notifier.mark_ready();
        }
    }
}

pub(crate) fn mark_writer_ready<K>(w: &mut TestReflectorWriter<K>, items: &[K])
where
    K: 'static + reflector::Lookup + Clone,
    K::DynamicType: Eq + std::hash::Hash + Clone,
{
    w.apply_watcher_event(&watcher::Event::Init);
    for item in items {
        w.apply_watcher_event(&watcher::Event::InitApply(item.clone()));
    }
    w.apply_watcher_event(&watcher::Event::InitDone);
}

pub(crate) struct TestWriters {
    pub(crate) gateway_class: TestReflectorWriter<GatewayClass>,
    pub(crate) gateway: TestReflectorWriter<Gateway>,
    pub(crate) http_route: TestReflectorWriter<HTTPRoute>,
    pub(crate) namespace: TestReflectorWriter<Namespace>,
    pub(crate) service: TestReflectorWriter<Service>,
    pub(crate) endpoint_slice: TestReflectorWriter<EndpointSlice>,
    pub(crate) secret: TestReflectorWriter<Secret>,
    pub(crate) config_map: TestReflectorWriter<ConfigMap>,
    pub(crate) listener_set: TestReflectorWriter<ListenerSet>,
    pub(crate) reference_grant: TestReflectorWriter<ReferenceGrant>,
    pub(crate) grpc_route: TestReflectorWriter<GRPCRoute>,
    pub(crate) tls_route: TestReflectorWriter<TLSRoute>,
    pub(crate) tcp_route: TestReflectorWriter<TCPRoute>,
    pub(crate) udp_route: TestReflectorWriter<UDPRoute>,
    pub(crate) backend_tls_policy: TestReflectorWriter<BackendTLSPolicy>,
}

impl TestWriters {
    pub(crate) fn new() -> (Self, PromotionSyncs) {
        macro_rules! pair {
            ($ty:ty, $kind:expr, $track:expr) => {{
                let (writer, reader, ready) = TestReflectorWriter::<$ty>::new();
                let sync = ControllerSync::new($kind, reader, ready, $track);
                (writer, sync)
            }};
        }

        let (gateway_class, gc_sync) = pair!(GatewayClass, "GatewayClass", true);
        let (gateway, gw_sync) = pair!(Gateway, "Gateway", true);
        let (http_route, hr_sync) = pair!(HTTPRoute, "HTTPRoute", true);
        let (namespace, ns_sync) = pair!(Namespace, "Namespace", false);
        let (service, svc_sync) = pair!(Service, "Service", false);
        let (endpoint_slice, eps_sync) = pair!(EndpointSlice, "EndpointSlice", false);
        let (secret, secret_sync) = pair!(Secret, "Secret", false);
        let (config_map, cm_sync) = pair!(ConfigMap, "ConfigMap", false);
        let (listener_set, ls_sync) = pair!(ListenerSet, "ListenerSet", true);
        let (reference_grant, rg_sync) = pair!(ReferenceGrant, "ReferenceGrant", false);
        let (grpc_route, grpc_sync) = pair!(GRPCRoute, "GRPCRoute", true);
        let (tls_route, tls_sync) = pair!(TLSRoute, "TLSRoute", true);
        let (tcp_route, tcp_sync) = pair!(TCPRoute, "TCPRoute", true);
        let (udp_route, udp_sync) = pair!(UDPRoute, "UDPRoute", true);
        let (backend_tls_policy, btls_sync) = pair!(BackendTLSPolicy, "BackendTLSPolicy", true);

        (
            Self {
                gateway_class,
                gateway,
                http_route,
                namespace,
                service,
                endpoint_slice,
                secret,
                config_map,
                listener_set,
                reference_grant,
                grpc_route,
                tls_route,
                tcp_route,
                udp_route,
                backend_tls_policy,
            },
            PromotionSyncs {
                gateway_class: gc_sync,
                gateway: gw_sync,
                http_route: hr_sync,
                namespace: ns_sync,
                service: svc_sync,
                endpoint_slice: eps_sync,
                secret: secret_sync,
                config_map: cm_sync,
                listener_set: ls_sync,
                reference_grant: rg_sync,
                grpc_route: grpc_sync,
                tls_route: tls_sync,
                tcp_route: tcp_sync,
                udp_route: udp_sync,
                backend_tls_policy: btls_sync,
            },
        )
    }

    pub(crate) fn mark_core_ready(&mut self) {
        mark_writer_ready(&mut self.gateway_class, &[]);
        mark_writer_ready(&mut self.gateway, &[]);
        mark_writer_ready(&mut self.http_route, &[]);
        mark_writer_ready(&mut self.namespace, &[]);
        mark_writer_ready(&mut self.service, &[]);
        mark_writer_ready(&mut self.endpoint_slice, &[]);
        mark_writer_ready(&mut self.secret, &[]);
        mark_writer_ready(&mut self.config_map, &[]);
    }

    pub(crate) fn mark_all_ready(&mut self) {
        self.mark_core_ready();
        mark_writer_ready(&mut self.listener_set, &[]);
        mark_writer_ready(&mut self.reference_grant, &[]);
        mark_writer_ready(&mut self.grpc_route, &[]);
        mark_writer_ready(&mut self.tls_route, &[]);
        mark_writer_ready(&mut self.tcp_route, &[]);
        mark_writer_ready(&mut self.udp_route, &[]);
        mark_writer_ready(&mut self.backend_tls_policy, &[]);
    }

    /// The prune task's view of these reflectors and their readiness.
    pub(crate) fn prune_readers(&self, syncs: &PromotionSyncs) -> crate::prune::PruneReaders {
        crate::prune::PruneReaders {
            http_routes: self.http_route.as_reader(),
            gateways: self.gateway.as_reader(),
            listener_sets: self.listener_set.as_reader(),
            reference_grants: self.reference_grant.as_reader(),
            grpc_routes: self.grpc_route.as_reader(),
            tls_routes: self.tls_route.as_reader(),
            tcp_routes: self.tcp_route.as_reader(),
            udp_routes: self.udp_route.as_reader(),
            backend_tls_policies: self.backend_tls_policy.as_reader(),
            endpoint_slices: self.endpoint_slice.as_reader(),
            services: self.service.as_reader(),
            secrets: self.secret.as_reader(),
            config_maps: self.config_map.as_reader(),
            gateway_classes: self.gateway_class.as_reader(),
            http_route_ready: syncs.http_route.reflector_ready(),
            gateway_ready: syncs.gateway.reflector_ready(),
            listener_set_ready: syncs.listener_set.reflector_ready(),
            reference_grant_ready: syncs.reference_grant.reflector_ready(),
            grpc_route_ready: syncs.grpc_route.reflector_ready(),
            tls_route_ready: syncs.tls_route.reflector_ready(),
            tcp_route_ready: syncs.tcp_route.reflector_ready(),
            udp_route_ready: syncs.udp_route.reflector_ready(),
            backend_tls_policy_ready: syncs.backend_tls_policy.reflector_ready(),
            endpoint_slice_ready: syncs.endpoint_slice.reflector_ready(),
            service_ready: syncs.service.reflector_ready(),
            secret_ready: syncs.secret.reflector_ready(),
            config_map_ready: syncs.config_map.reflector_ready(),
            gateway_class_ready: syncs.gateway_class.reflector_ready(),
        }
    }
}
