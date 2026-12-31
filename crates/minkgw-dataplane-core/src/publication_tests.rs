//! Readers between the stores of one publication (MIP-0004 §4.2).
//!
//! [`apply_config`] publishes the frontend TLS table, the name-only pool map,
//! the HTTP snapshot and the L4 config one after the other. [`Readers`] load
//! each of them through production code after every store and record which
//! config they got. They also keep what they loaded and use it again later, as a
//! request or connection does that a publication overtakes.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;

use http::HeaderMap;
use minkgw_types::{
    BackendEndpoint, BackendGroup, BackendTlsConfig, ClientValidation, CompiledConfig,
    ExternalAuthConfig, L4ProxyRoute, Listener, MirrorBackend, PathRule, RouteConfig, TlsCertRef,
    WeightedBackend,
};
use tokio::runtime::Runtime;

use super::{ProxyState, apply_config};
use crate::l4_proxy::{L4Config, PortRole, port_role, select_upstream};
use crate::listener_manager::ListenerManager;
use crate::listener_manager::tests::{ScriptedBinder, ScriptedTask};
use crate::metrics::shared_metrics;
use crate::plan::{
    Forward, ListenerResolution, Plan, RequestFacts, plan_request, resolve_listener,
};
use crate::router::ProxySnapshot;
use crate::tls::PortServerConfigs;
use crate::tls::port_config_tests::{ca_signed_pair, handshake};

/// A point during a publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stored {
    Nothing,
    FrontendTls,
    Lbs,
    Snapshot,
    L4,
}

type Hook = Box<dyn FnMut(Stored)>;

thread_local! {
    static AFTER_STORE: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Called by [`super::publish_config`] after each store.
pub(super) fn after_store(stored: Stored) {
    AFTER_STORE.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(stored);
        }
    });
}

const HTTP: u16 = 80;
const HTTPS: u16 = 443;
/// HTTP in config `a`. HTTPS with required client certificates in `b`.
const MOVED: u16 = 8000;
const TCP: u16 = 5000;
const ONLY_A: u16 = 5001;
const ONLY_B: u16 = 5002;
const HOST: &str = "app.example";

/// The config that a reader got, or None before the first one.
type Generation = Option<&'static str>;

struct Fixture {
    name: &'static str,
    ca: String,
    cert: TlsCertRef,
}

impl Fixture {
    fn new(name: &'static str) -> Self {
        let (ca, cert_pem, key_pem) = ca_signed_pair("localhost", false);
        let cert = TlsCertRef { cert_pem, key_pem };
        Self { name, ca, cert }
    }

    /// The last part of every endpoint address of this config.
    fn octet(name: &str) -> u8 {
        name.as_bytes()[0]
    }

    fn only_port(&self) -> u16 {
        if self.name == "a" { ONLY_A } else { ONLY_B }
    }

    /// Every part names the config or, for the Services that both have, points
    /// to an endpoint of its own.
    fn config(&self) -> CompiledConfig {
        let name = self.name;
        let listener = |port: u16, protocol: &str| Listener {
            name: format!("{protocol}-{port}"),
            port: port.into(),
            protocol: protocol.into(),
            tls_cert_ref: (protocol == "HTTPS").then(|| self.cert.clone()),
            client_validation: (protocol == "HTTPS" && port == MOVED).then(|| ClientValidation {
                ca_cert_pems: vec![self.ca.clone()],
                mode: "AllowValidOnly".into(),
            }),
            ..Default::default()
        };
        let group = |service: &str, backend_tls| BackendGroup {
            service_namespace: "ns".into(),
            service_name: service.into(),
            port: 8080,
            endpoints: vec![BackendEndpoint {
                address: format!("10.0.0.{}", Self::octet(name)),
                port: 8080,
            }],
            backend_tls,
            service_exists: true,
        };
        let route = |port: u16| RouteConfig {
            host: HOST.into(),
            paths: vec![PathRule {
                path: "/".into(),
                match_type: "Prefix".into(),
            }],
            service_namespace: "ns".into(),
            service_name: "web".into(),
            port: 8080,
            listener_port: port.into(),
            external_auth_filters: vec![ExternalAuthConfig {
                protocol: "GRPC".into(),
                service_namespace: "ns".into(),
                service_name: format!("auth-{name}"),
                port: 9000,
                ..Default::default()
            }],
            mirror_backends: vec![MirrorBackend {
                service_namespace: "ns".into(),
                service_name: format!("mirror-{name}"),
                port: 8080,
                numerator: 100,
                denominator: 100,
            }],
            ..Default::default()
        };
        CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            listeners: vec![
                listener(HTTP, "HTTP"),
                listener(HTTPS, "HTTPS"),
                listener(MOVED, if name == "a" { "HTTP" } else { "HTTPS" }),
                listener(TCP, "TCP"),
                listener(self.only_port(), "TCP"),
            ],
            routes: vec![route(HTTP), route(MOVED)],
            backends: vec![
                group(
                    "web",
                    Some(BackendTlsConfig {
                        ca_cert_pem: self.ca.clone(),
                        hostname: format!("web-{name}.example"),
                        ..Default::default()
                    }),
                ),
                group("db", None),
            ],
            tcp_proxy_routes: vec![L4ProxyRoute {
                listener_name: "TCP-5000".into(),
                listener_port: TCP.into(),
                backends: vec![WeightedBackend {
                    service_namespace: "ns".into(),
                    service_name: "db".into(),
                    port: 8080,
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }
}

fn state() -> ProxyState {
    ProxyState {
        snapshot: Arc::default(),
        lbs: Arc::default(),
        l4_config: Arc::default(),
        frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()),
    }
}

/// What one reader of each kind got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    /// A TLS handshake.
    tls: Generation,
    /// A lookup in the name-only pool map.
    lbs: Generation,
    /// An HTTP request.
    http: Generation,
    /// A TCP connection.
    tcp: Generation,
    /// The listener manager's pass, by the ports it leaves bound.
    listeners: Generation,
}

struct Readers {
    fixtures: Rc<[Fixture; 2]>,
    state: ProxyState,
    runtime: Runtime,
    manager: ListenerManager<ScriptedTask>,
    binder: ScriptedBinder,
    /// Loaded at an earlier point and still in use.
    requests: Vec<(Generation, Arc<ProxySnapshot>)>,
    connections: Vec<(Generation, Arc<L4Config>)>,
    seen: Vec<(Stored, Seen)>,
}

impl Readers {
    fn new(fixtures: Rc<[Fixture; 2]>, state: &ProxyState) -> Self {
        Self {
            fixtures,
            state: ProxyState {
                snapshot: Arc::clone(&state.snapshot),
                lbs: Arc::clone(&state.lbs),
                l4_config: Arc::clone(&state.l4_config),
                frontend_tls: Arc::clone(&state.frontend_tls),
            },
            runtime: tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap(),
            manager: ListenerManager::new(),
            binder: ScriptedBinder::default(),
            requests: Vec::new(),
            connections: Vec::new(),
            seen: Vec::new(),
        }
    }

    /// Let every kind of reader run once, and those of earlier points go on.
    fn read(&mut self, stored: Stored) {
        let http = self.state.snapshot.load_full();
        let l4 = self.state.l4_config.load_full();
        let seen = Seen {
            tls: self.handshake(),
            lbs: self.by_name(),
            http: self.request(&http, HTTP, false),
            tcp: self.connect(&l4),
            listeners: self.pass(),
        };
        self.seen.push((stored, seen));
        self.requests.push((seen.http, http));
        self.connections.push((seen.tcp, l4));
        for (generation, snapshot) in &self.requests {
            assert_eq!(self.request(snapshot, HTTP, false), *generation);
        }
        for (generation, l4) in &self.connections {
            assert_eq!(self.connect(l4), *generation, "after {stored:?}");
            self.cross_moved_port(l4, stored);
        }
    }

    fn by_endpoint(&self, addr: &str) -> &'static str {
        let mut names = self.fixtures.iter().map(|f| f.name);
        let name = names.find(|n| addr == format!("10.0.0.{}:8080", Fixture::octet(n)));
        name.expect("an endpoint of one of the configs")
    }

    fn handshake(&self) -> Generation {
        let config = self.state.frontend_tls.config_for_port(HTTPS)?;
        let trusted = |f: &&Fixture| handshake(config.clone(), &f.ca, None).is_ok();
        let served = self.fixtures.iter().find(trusted);
        Some(served.expect("the certificate of one of the configs").name)
    }

    fn by_name(&self) -> Generation {
        let pools = self.state.lbs.load();
        let addr = pools.get(&(Arc::from("db"), 8080))?.select().unwrap();
        Some(self.by_endpoint(&addr.to_string()))
    }

    /// Plan a request on `port`. All that the plan takes from the config must
    /// come from the same one.
    fn request(&self, snapshot: &ProxySnapshot, port: u16, tls: bool) -> Generation {
        let headers = HeaderMap::new();
        let facts = RequestFacts {
            host: HOST,
            path: "/",
            path_and_query: "/",
            query: None,
            method: "GET",
            headers: &headers,
            local_port: port,
            socket_is_tls: tls,
            sni: None,
            peer_ip: None,
        };
        let plan = plan_request(snapshot, facts, shared_metrics());
        let Plan::Forward(plan) = self.runtime.block_on(plan) else {
            return None;
        };
        Some(self.source_of(&plan))
    }

    fn source_of(&self, plan: &Forward) -> &'static str {
        let addr = plan.pool.as_ref().and_then(|pool| pool.select()).unwrap();
        let name = self.by_endpoint(&addr.to_string());
        let policy = plan.backend_tls.as_ref().unwrap();
        assert_eq!(policy.hostname.as_ref(), format!("web-{name}.example"));
        let auth = &plan.external_auth_filters[0];
        assert_eq!(auth.service_name.as_ref(), format!("auth-{name}"));
        let mirror = &plan.deferred_mirrors[0];
        assert_eq!(mirror.service_name.as_ref(), format!("mirror-{name}"));
        name
    }

    fn connect(&self, l4: &L4Config) -> Generation {
        let target = l4.tcp_proxy.get(&TCP)?;
        let (_, addr) = select_upstream(l4, &self.state.lbs, target, "TCP", TCP).unwrap();
        Some(self.by_endpoint(&addr))
    }

    fn pass(&mut self) -> Generation {
        let tick = self.manager.tick(&self.state.l4_config, &mut self.binder);
        self.runtime.block_on(tick);
        let bound: BTreeSet<u16> = self.binder.live().into_iter().map(|(_, p)| p).collect();
        if bound.is_empty() {
            return None;
        }
        let expected = |f: &&Fixture| bound == [HTTP, HTTPS, MOVED, TCP, f.only_port()].into();
        let found = self.fixtures.iter().find(expected);
        Some(found.expect("the ports of one of the configs").name)
    }

    /// Continue a connection to [`MOVED`] whose role was decided by `l4`. A
    /// client without a certificate must never reach the HTTPS listener.
    fn cross_moved_port(&self, l4: &L4Config, stored: Stored) {
        let snapshot = self.state.snapshot.load();
        // Control: the snapshot refuses only plaintext on the moved port.
        if self.request(&snapshot, HTTP, false) == Some("b") {
            let over_tls = self.request(&snapshot, MOVED, true);
            assert_eq!(over_tls, Some("b"), "TLS on HTTPS after {stored:?}");
        }
        match port_role(l4, MOVED) {
            PortRole::Http => {
                let served = self.request(&snapshot, MOVED, false);
                assert_ne!(served, Some("b"), "plaintext on HTTPS after {stored:?}");
                let refused = matches!(
                    resolve_listener(&snapshot, MOVED, false, None, HOST),
                    ListenerResolution::Misdirected
                );
                assert_eq!(refused, served.is_none(), "after {stored:?}");
            }
            // The stack refuses a connection to a port that is not in the table.
            PortRole::Tls => {
                if let Some(config) = self.state.frontend_tls.config_for_port(MOVED) {
                    let ca = &self.fixtures[1].ca;
                    assert!(handshake(config, ca, None).is_err(), "after {stored:?}");
                }
            }
            PortRole::Tcp => panic!("{MOVED} has no TCP listener"),
        }
    }
}

/// Publish `configs` in order with readers at every point, and compare what
/// they saw with the order of the stores.
fn publish(configs: &[usize]) {
    let fixtures = Rc::new(["a", "b"].map(Fixture::new));
    let state = state();
    let readers = Rc::new(RefCell::new(Readers::new(Rc::clone(&fixtures), &state)));
    let hooked = Rc::clone(&readers);
    AFTER_STORE.set(Some(Box::new(move |stored| {
        hooked.borrow_mut().read(stored)
    })));

    let mut old = None;
    for &index in configs {
        after_store(Stored::Nothing);
        apply_config(fixtures[index].config(), &state).unwrap();
        let new = Some(fixtures[index].name);
        let at = |stored, tls, lbs, http, l4| {
            let seen = Seen {
                tls,
                lbs,
                http,
                tcp: l4,
                listeners: l4,
            };
            (stored, seen)
        };
        let expected = [
            at(Stored::Nothing, old, old, old, old),
            at(Stored::FrontendTls, new, old, old, old),
            at(Stored::Lbs, new, new, old, old),
            at(Stored::Snapshot, new, new, new, old),
            at(Stored::L4, new, new, new, new),
        ];
        assert_eq!(std::mem::take(&mut readers.borrow_mut().seen), expected);
        old = new;
    }
    AFTER_STORE.set(None);
}

#[test]
fn readers_between_the_stores_get_one_whole_config_each() {
    publish(&[0]);
    publish(&[0, 1]);
    publish(&[1, 0, 1]);
}
