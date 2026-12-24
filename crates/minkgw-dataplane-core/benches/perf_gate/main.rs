//! Dataplane scenarios of the performance gate, run by
//! `scripts/ci/perf-gate.py` (`make perf-gate`).
//!
//! The scenarios use only the crate's public API.

mod harness;

use std::hint::black_box;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arc_swap::ArcSwap;
use http::{HeaderMap, HeaderValue};
use minkgw_dataplane_core::config_receiver::{ProxyState, apply_config};
use minkgw_dataplane_core::drain::Drain;
use minkgw_dataplane_core::l4_proxy::{Handoffs, L4Config, run_l4_proxy};
use minkgw_dataplane_core::metrics::ProxyMetrics;
use minkgw_dataplane_core::plan::{Plan, RequestFacts, plan_request};
use minkgw_dataplane_core::router::{ProxySnapshot, ServiceLbMap};
use minkgw_dataplane_core::tls::{PortServerConfigs, crypto_provider, generate_self_signed_cert};
use minkgw_types::{
    BackendEndpoint, BackendGroup, ClientValidation, CompiledConfig, HeaderMatch, Listener,
    PathRule, RouteConfig, TlsCertRef,
};
use rustls::server::Acceptor;

use harness::{Scenario, perf_region};

const HTTP_PORT: u32 = 80;
const HTTPS_PORT: u32 = 443;
/// HTTPS with client certificate validation.
const MTLS_PORT: u32 = 8443;
const HOSTS: usize = 10;
const ROUTES_PER_HOST: usize = 50;

fn main() {
    harness::main(&[
        Scenario {
            name: "plan_request_exact",
            run: plan_request_exact,
        },
        Scenario {
            name: "plan_request_prefix_scan",
            run: plan_request_prefix_scan,
        },
        Scenario {
            name: "plan_request_no_match",
            run: plan_request_no_match,
        },
        Scenario {
            name: "apply_config_cold",
            run: apply_config_cold,
        },
        Scenario {
            name: "apply_config_endpoint_update",
            run: apply_config_endpoint_update,
        },
        Scenario {
            name: "frontend_tls_select",
            run: frontend_tls_select,
        },
        Scenario {
            name: "listener_manager_idle_100_ticks",
            run: listener_manager_idle,
        },
    ]);
}

fn proxy_state() -> ProxyState {
    ProxyState {
        snapshot: Arc::default(),
        lbs: Arc::default(),
        l4_config: Arc::default(),
        frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().expect("bootstrap cert")),
    }
}

fn apply(config: CompiledConfig, state: &ProxyState) {
    apply_config(config, state).expect("config applies");
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

fn host(h: usize) -> String {
    format!("host-{h}.example.com")
}

fn service(h: usize, r: usize) -> String {
    format!("svc-{h}-{r}")
}

/// `HOSTS` hosts on the HTTP port with `ROUTES_PER_HOST` routes each: every
/// tenth is an exact path, every tenth also needs a header, the rest are
/// prefixes. Each has its own Service with three endpoints.
fn http_config() -> CompiledConfig {
    let indices = (0..HOSTS).flat_map(|h| (0..ROUTES_PER_HOST).map(move |r| (h, r)));
    CompiledConfig {
        schema_version: "3.0.0".into(),
        version: 1,
        fingerprint: 1,
        listeners: vec![Listener {
            name: "http".into(),
            port: HTTP_PORT,
            protocol: "HTTP".into(),
            ..Default::default()
        }],
        routes: indices
            .clone()
            .map(|(h, r)| RouteConfig {
                host: host(h),
                route_hostname: host(h),
                paths: vec![PathRule {
                    path: format!("/api/v1/resource-{r}/items"),
                    match_type: if r % 10 == 0 { "Exact" } else { "Prefix" }.into(),
                }],
                header_matches: if r % 10 == 1 {
                    vec![HeaderMatch {
                        name: "x-version".into(),
                        value: "canary".into(),
                        match_type: "Exact".into(),
                    }]
                } else {
                    Vec::new()
                },
                protocol: "HTTP".into(),
                service_name: service(h, r),
                service_namespace: "default".into(),
                port: 8080,
                listener_name: "http".into(),
                listener_port: HTTP_PORT,
                ..Default::default()
            })
            .collect(),
        backends: indices
            .map(|(h, r)| BackendGroup {
                service_name: service(h, r),
                service_namespace: "default".into(),
                port: 8080,
                endpoints: (1..=3)
                    .map(|n| BackendEndpoint {
                        address: format!("10.{h}.{r}.{n}"),
                        port: 8080,
                    })
                    .collect(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

/// Adds HTTPS listeners to `config`: an exact and a wildcard hostname on
/// [`HTTPS_PORT`], and one with client certificate validation on [`MTLS_PORT`].
fn with_https_listeners(mut config: CompiledConfig) -> CompiledConfig {
    let listener = |name: &str, port, hostname: &str| {
        let (cert_pem, key_pem) = generate_self_signed_cert().expect("generated certificate");
        Listener {
            name: name.into(),
            port,
            protocol: "HTTPS".into(),
            hostname: hostname.into(),
            client_validation: (port == MTLS_PORT).then(|| ClientValidation {
                ca_cert_pems: vec![cert_pem.clone()],
                mode: "AllowValidOnly".into(),
            }),
            tls_cert_ref: Some(TlsCertRef { cert_pem, key_pem }),
            ..Default::default()
        }
    };
    config.listeners.extend([
        listener("exact", HTTPS_PORT, "app.example.com"),
        listener("wildcard", HTTPS_PORT, "*.example.org"),
        listener("mtls", MTLS_PORT, "mtls.example.com"),
    ]);
    config
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// Plans GET requests for `path` on one host of [`http_config`]. `expected` is
/// the Service that must be picked, `None` for a request no route matches.
fn plan_requests(path: &str, expected: Option<&str>) {
    let state = proxy_state();
    apply(http_config(), &state);
    let snapshot: Arc<ProxySnapshot> = state.snapshot.load_full();
    let metrics = ProxyMetrics::new();
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("host", "host-5.example.com"),
        ("user-agent", "perf-gate/1.0"),
        ("accept", "application/json"),
        ("accept-encoding", "gzip, br"),
        ("x-request-id", "5f0c0d6e-8b8a-4c51-9d54-0c5c7f0a1c11"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }

    let plan = || {
        let mut plan = pin!(plan_request(
            &snapshot,
            RequestFacts {
                host: "host-5.example.com",
                path,
                path_and_query: path,
                query: None,
                method: "GET",
                headers: &headers,
                local_port: HTTP_PORT as u16,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            &metrics,
        ));
        match plan.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(plan) => plan,
            Poll::Pending => panic!("planning a request waited for something"),
        }
    };
    // The first request also resolves the pool's metrics.
    let planned = match plan() {
        Plan::Forward(forward) => Some(forward.service_name.to_string()),
        _ => None,
    };
    assert_eq!(planned.as_deref(), expected);
    perf_region(1000, &mut || {
        black_box(plan());
    });
}

fn plan_request_exact() {
    plan_requests("/api/v1/resource-20/items", Some("svc-5-20"));
}

fn plan_request_prefix_scan() {
    plan_requests("/api/v1/resource-2/items/42", Some("svc-5-2"));
}

fn plan_request_no_match() {
    plan_requests("/api/v2/other", None);
}

// ---------------------------------------------------------------------------
// Config updates
// ---------------------------------------------------------------------------

/// The first config of a dataplane, without HTTPS listeners, so that the count
/// is about routes and endpoints and not about loading certificates.
fn apply_config_cold() {
    const N: u32 = 5;
    let mut inputs: Vec<_> = (0..N).map(|_| (http_config(), proxy_state())).collect();
    let mut applied = Vec::with_capacity(inputs.len());
    perf_region(N, &mut || {
        let (config, state) = inputs.pop().expect("one input per iteration");
        apply(config, &state);
        applied.push(state);
    });
    for state in applied {
        assert_eq!(state.lbs.load().len(), HOSTS * ROUTES_PER_HOST);
    }
}

/// One endpoint of one Service changes, which is what a rollout sends most.
/// The certificates and every other endpoint stay the same.
fn apply_config_endpoint_update() {
    const N: u32 = 6;
    let base = with_https_listeners(http_config());
    let mut changed = base.clone();
    changed.backends[7].endpoints[1].address = "10.200.0.1".into();
    let state = proxy_state();
    apply(base.clone(), &state);

    let mut inputs: Vec<_> = (0..N)
        .map(|i| if i % 2 == 0 { &base } else { &changed })
        .cloned()
        .collect();
    let untouched = |lbs: &ServiceLbMap| {
        let pool = lbs.load().get(&(Arc::from("svc-1-0"), 8080)).cloned();
        pool.expect("svc-1-0 has a pool")
    };
    let before = untouched(&state.lbs);
    perf_region(N, &mut || {
        apply(inputs.pop().expect("one input per iteration"), &state);
    });
    assert!(
        Arc::ptr_eq(&before, &untouched(&state.lbs)),
        "an endpoint update replaced the pool of another Service"
    );
}

// ---------------------------------------------------------------------------
// Frontend TLS
// ---------------------------------------------------------------------------

/// A complete ClientHello for `server_name`.
fn client_hello(server_name: &'static str) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = server_name.try_into().expect("valid server name");
    let mut client = rustls::ClientConnection::new(Arc::new(config), name).expect("client");
    let mut hello = Vec::new();
    client.write_tls(&mut hello).expect("write to a Vec");
    hello
}

/// Picks the `ServerConfig` and the certificate for a mix of ClientHellos: an
/// exact and a wildcard listener hostname, a port with client certificate
/// validation and a name no listener has.
fn frontend_tls_select() {
    let state = proxy_state();
    apply(with_https_listeners(http_config()), &state);
    let tls = &state.frontend_tls;
    let connections = [
        (HTTPS_PORT, "app.example.com"),
        (HTTPS_PORT, "shop.example.org"),
        (MTLS_PORT, "mtls.example.com"),
        (HTTPS_PORT, "unknown.example.net"),
    ]
    .map(|(port, sni)| {
        let mut acceptor = Acceptor::default();
        acceptor
            .read_tls(&mut client_hello(sni).as_slice())
            .expect("read from a slice");
        let accepted = acceptor.accept().ok().flatten().expect("a ClientHello");
        (port as u16, accepted)
    });
    let select = |(port, accepted): &(u16, rustls::server::Accepted)| {
        let config = tls.config_for_port(*port).expect("an HTTPS port");
        let key = config.cert_resolver.resolve(accepted.client_hello());
        (config, key.expect("a certificate for every ClientHello"))
    };

    let certs: Vec<_> = connections.iter().map(|c| select(c).1).collect();
    assert!(
        certs[..3]
            .iter()
            .enumerate()
            .all(|(i, cert)| certs[..i].iter().all(|other| other.cert[0] != cert.cert[0])),
        "each listener hostname has its own certificate"
    );
    perf_region(1000, &mut || {
        for connection in &connections {
            black_box(select(connection));
        }
    });
}

// ---------------------------------------------------------------------------
// Listener manager
// ---------------------------------------------------------------------------

/// `N` ports that were free a moment ago.
fn free_ports<const N: usize>() -> [u16; N] {
    let listeners: [std::net::TcpListener; N] = std::array::from_fn(|_| {
        std::net::TcpListener::bind(("0.0.0.0", 0)).expect("bind an ephemeral port")
    });
    std::array::from_fn(|i| listeners[i].local_addr().expect("bound address").port())
}

/// The listener manager with every port bound and an unchanged config, on
/// paused time. One iteration is 100 passes.
fn listener_manager_idle() {
    let ports: [u16; 16] = free_ports();
    let mut l4 = L4Config::default();
    l4.http_ports.extend(&ports[..8]);
    l4.https_ports.extend(&ports[8..]);
    let (http, _http_rx) = tokio::sync::mpsc::channel(1);
    let (https, _https_rx) = tokio::sync::mpsc::channel(1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let manager = runtime.spawn(run_l4_proxy(
        Arc::new(ArcSwap::from_pointee(l4)),
        Arc::default(),
        Handoffs { http, https },
        Drain::default(),
    ));
    let sleep = |passes| {
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(passes)).await });
    };
    sleep(5);
    for port in ports {
        assert!(
            std::net::TcpListener::bind(("0.0.0.0", port)).is_err(),
            "the listener manager did not bind port {port}"
        );
    }
    perf_region(10, &mut || sleep(100));
    assert!(!manager.is_finished(), "the listener manager stopped");
}
