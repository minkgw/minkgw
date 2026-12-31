//! The request world: requests that pass auth, are mirrored, sent, retried and
//! cancelled while configs are published.
//!
//! Every peer is in memory and the paused clock never moves, so each event runs
//! until all tasks wait. The harness then compares what the authorization
//! servers, the mirrors, the backends and the clients saw with its own account.
//! The account gives each request the config that was current when it arrived.
//! In a config whose host is claimed by a listener without routes, the route
//! belongs to a listener for a wildcard of the host, and a request gets 404
//! without reaching the authorization server, the mirror or a backend.
//! Where the authorization servers set a header, the backend gets it as they
//! set it, although each client sends one of that name and lists it in
//! `Connection`; without an authorization server, the backend gets none. If they
//! overwrite it with an empty value, the backend gets none either, unless no
//! authorization server is asked. Then it gets what the client sent.
//! Where clients claim another origin, each backend and authorization server is
//! told that one if the claim arrives. Otherwise it is told HTTPS if the request
//! arrived over TLS, and the client's own host, whatever the route rewrites it to.
//! However a client spells the host, its request is accounted for alike, and one
//! with several `Host` fields or an invalid one gets 400 and reaches nobody. No request uses the
//! open route for a wildcard of the host that a config may have beside it.
//! Where the route is for `/admin`, next to an open one for `/`, a request for any
//! spelling of `/admin` is accounted for alike. The authorization servers and the
//! backend are told the same path. A path that names `/admin` only to a backend
//! that decodes slashes gets 400 after the filter of the listener.
//! Where clients ask for an upgrade, a backend is offered only the protocols that
//! do not carry HTTP. If it accepts one, the client gets a tunnel to it, and the
//! `101` has the headers that the route and the authorization servers set, like
//! every other response.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use minkgw_model_check::search::{Inconclusive, World};
use rama::ServiceInput;
use rama::bytes::Bytes;
use rama::extensions::ExtensionsRef;
use rama::http::body::util::BodyExt;
use rama::http::io::upgrade::{self, Upgraded};
use rama::http::{Body, Request};
use rama::rt::Executor;
use rama::tls::SecureTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use minkgw_dataplane_core::choice::{Choices, Positions};
use minkgw_dataplane_core::config_receiver::{ProxyState, apply_config};
use minkgw_dataplane_core::ext_authz::ExtAuthzClient;
use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::tls::PortServerConfigs;
use minkgw_types::proto::envoy::service::auth::v3::{CheckRequest, OkHttpResponse};
use minkgw_types::{
    BackendEndpoint, BackendGroup, CompiledConfig, ExternalAuthConfig, HeaderMutation, Listener,
    MirrorBackend, PathRule, RouteConfig, UrlRewriteFilter,
};

use super::super::client::Upstream;
use super::super::ext_authz_tests::{
    AuthHandler, auth_in_memory, denied_response, envoy_hv, ok_response,
};
use super::super::proxy::{ProxyService, effect_log, ext_authz_test_metrics};
use super::{LOG, Mutation, Seen, pool_of, record};

pub(super) const NAMESPACE: &str = "ns";
pub(super) const WEB: &str = "web";
pub(super) const PORT: u16 = 80;
pub(super) const HOST: &str = "app.example.com";
/// The ways to write `HOST` that a request may use.
const SPELLINGS: [&str; 3] = [HOST, "APP.example.com", "app.example.com.:80"];
/// The hostname of the listener that has the route when another claims `HOST`.
const WILDCARD: &str = "*.example.com";
const REQUEST: &str = "x-request";
const CONFIG: &str = "x-config";
/// What a backend sends after the head of a `200` or a `101`.
const BODY: &str = "ok";
/// The header that an authorization server sets on a request it allows.
const USER: &str = "x-auth-user";
/// The host and the scheme that a backend is told the client used.
const ORIGIN: [&str; 2] = ["x-forwarded-proto", "x-forwarded-host"];
/// The header that an authorization server adds to the response to a request it
/// allows, so that the client gets one from each filter.
const SESSION: &str = "x-session";
/// The headers of a request that ask for an upgrade.
const UPGRADE: [&str; 3] = ["connection", "upgrade", "http2-settings"];
/// Selects the mirror of both configs, which sample different fractions.
const ROLL: f64 = 0.25;

/// The two configs. They have the same host, path and Service names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    A,
    B,
}

impl Kind {
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    fn auth(self) -> [u8; 4] {
        [10, 0, 1, 1 + self as u8]
    }

    fn mirror(self) -> [u8; 4] {
        [10, 0, 2, 1 + self as u8]
    }

    /// Only A retries the 503 that the backends send.
    fn retries(self) -> bool {
        self == Self::A
    }
}

/// Which auth filters a config has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Auth {
    pub(super) listener: bool,
    pub(super) route: bool,
}

impl Auth {
    /// How many filters check a request.
    fn filters(self) -> usize {
        usize::from(self.listener) + usize::from(self.route)
    }
}

/// What the authorization servers do with the header `x-auth-user` of the
/// requests they allow. Each client sends one of its choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum User {
    /// Set it. The client also names the header in `Connection`.
    Set,
    /// Overwrite it with an empty value.
    Clear,
}

/// A path as a client writes it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Spelling {
    pub(super) sent: &'static str,
    /// What the authorization servers and the backend are told.
    pub(super) told: &'static str,
    /// Whether it is clear which route the request belongs to.
    pub(super) clear: bool,
}

#[derive(Clone, Debug)]
pub(super) struct Requests {
    pub(super) name: &'static str,
    /// The auth filters of A and of B.
    pub(super) auth: [Auth; 2],
    /// Whether a listener without routes claims the host in A and in B. The
    /// route, and the listener's auth filter, then belong to a listener for
    /// `*.example.com` on the same port.
    pub(super) claimed: [bool; 2],
    /// Both configs name the same endpoints, so they must share a pool.
    pub(super) same_endpoints: bool,
    pub(super) requests: usize,
    pub(super) publications: u8,
    /// How many times a backend may answer 503.
    pub(super) failures: u8,
    pub(super) cancellations: u8,
    pub(super) max_states: usize,
    pub(super) user: Option<User>,
    /// The `Host` fields of each request, in turn.
    pub(super) hosts: &'static [&'static [&'static str]],
    /// Every other request, from the first on, arrives over TLS. Each client
    /// claims the other scheme and another host in `ORIGIN`, twice, but the
    /// requests of this parity name both headers in `Connection`, so that they
    /// arrive without. The route of both configs rewrites the host.
    pub(super) claims_origin: Option<usize>,
    /// Both configs have a second route, for a wildcard of the host, without
    /// auth and mirrors.
    pub(super) open_wildcard: bool,
    /// The protocols that each request, in turn, asks to upgrade to, and those
    /// of them that a backend may be offered. If there are any, the
    /// authorization servers add an `x-session` to the responses to what they allow.
    pub(super) offers: &'static [(&'static str, Option<&'static str>)],
    /// The path of each request, in turn. If there are any, the route is for
    /// `/admin`, and both configs have another one for `/`, without auth and
    /// mirrors.
    pub(super) paths: &'static [Spelling],
}

impl Requests {
    fn auth(&self, kind: Kind) -> Auth {
        self.auth[kind as usize]
    }

    fn claimed(&self, kind: Kind) -> bool {
        self.claimed[kind as usize]
    }

    /// The `Host` fields of request `n`.
    fn hosts(&self, n: usize) -> &'static [&'static str] {
        self.hosts[n % self.hosts.len()]
    }

    /// What request `n` asks to upgrade to, and what of it a backend is offered.
    fn offer(&self, n: usize) -> Option<(&'static str, Option<&'static str>)> {
        (!self.offers.is_empty()).then(|| self.offers[n % self.offers.len()])
    }

    fn path(&self, n: usize) -> Option<Spelling> {
        (!self.paths.is_empty()).then(|| self.paths[n % self.paths.len()])
    }

    /// How the event of request `n` names the path that a peer was told.
    fn told_path(&self, n: usize) -> String {
        self.path(n)
            .map_or_else(String::new, |path| told_path(path.told))
    }

    /// Whether a backend can accept an upgrade of request `n`.
    fn may_switch(&self, n: usize) -> bool {
        matches!(self.offer(n), Some((_, Some(_))))
    }

    /// How the event of request `n` names the upgrade that the backend is offered.
    fn offered(&self, n: usize) -> String {
        match self.offer(n) {
            Some((_, Some(protocol))) => offered(&[vec!["upgrade"], vec![protocol], vec![]]),
            Some((_, None)) => offered(&[vec![], vec![], vec![]]),
            None => String::new(),
        }
    }

    /// How the event of a response names its sessions: one of the authorization
    /// server of `kind` for each of the `allowed` filters that let the request pass.
    fn session(&self, kind: Kind, allowed: usize) -> String {
        match self.offers {
            [] => String::new(),
            _ => sessions(&vec![kind.name(); allowed]),
        }
    }

    /// Whether the values that client `n` claims in `ORIGIN` arrive.
    fn keeps_claims(&self, n: usize) -> bool {
        self.claims_origin.is_some_and(|dropped| n % 2 != dropped)
    }

    /// Every value of the two `ORIGIN` headers of request `n`: what it came
    /// with, or else `https` if it arrived over TLS, and its own host.
    fn told(&self, n: usize) -> [Vec<&'static str>; 2] {
        if self.keeps_claims(n) {
            return claims(n).map(|value| vec![value; 2]);
        }
        let scheme = is_tls(n).then_some("https");
        [Vec::from_iter(scheme), self.hosts(n).to_vec()]
    }

    /// How the event of request `n` names the origin that the backend was told.
    fn origin(&self, n: usize) -> String {
        match self.claims_origin {
            Some(_) => origin(&self.told(n)),
            None => String::new(),
        }
    }

    /// The same for an authorization server, which gets a header with several
    /// values as one, joined by commas.
    fn checked_origin(&self, n: usize) -> String {
        match self.claims_origin {
            Some(_) => origin(&self.told(n).map(joined_by_commas)),
            None => String::new(),
        }
    }

    /// The event of the authorization server of `kind` that gets a check of
    /// request `n`.
    fn checked(&self, n: usize, kind: Kind) -> String {
        checked(n, kind.auth(), &self.checked_origin(n), &self.told_path(n))
    }

    fn endpoints(&self, kind: Kind) -> [[u8; 4]; 2] {
        match kind {
            Kind::B if !self.same_endpoints => [[10, 0, 0, 3], [10, 0, 0, 4]],
            _ => [[10, 0, 0, 1], [10, 0, 0, 2]],
        }
    }

    fn config(&self, kind: Kind) -> CompiledConfig {
        let group = |service: &str, port: u16, addresses: &[[u8; 4]]| BackendGroup {
            service_namespace: NAMESPACE.into(),
            service_name: service.into(),
            port: port.into(),
            endpoints: addresses
                .iter()
                .map(|&ip| BackendEndpoint {
                    address: std::net::Ipv4Addr::from(ip).to_string(),
                    port: port.into(),
                })
                .collect(),
            ..Default::default()
        };
        let filters = |wanted: bool| {
            let filter = ExternalAuthConfig {
                protocol: "GRPC".into(),
                service_namespace: NAMESPACE.into(),
                service_name: "authz".into(),
                port: 9001,
                ..Default::default()
            };
            Vec::from_iter(wanted.then_some(filter))
        };
        let marked = |name: &str| {
            Some(HeaderMutation {
                set: HashMap::from([(CONFIG.into(), name.into())]),
                ..Default::default()
            })
        };
        let auth = self.auth(kind);
        let listener = |name: &str, hostname: &str, wanted: bool| Listener {
            name: name.into(),
            hostname: hostname.into(),
            port: PORT.into(),
            protocol: "HTTP".into(),
            external_auth_filters: filters(wanted),
            ..Default::default()
        };
        let (listeners, listener_hostname) = if self.claimed(kind) {
            let listeners = vec![
                listener("wildcard", WILDCARD, auth.listener),
                listener("claims", HOST, false),
            ];
            (listeners, WILDCARD)
        } else {
            (vec![listener("http", "", auth.listener)], "")
        };
        let route = RouteConfig {
            host: HOST.into(),
            listener_port: PORT.into(),
            listener_hostname: listener_hostname.into(),
            paths: vec![PathRule {
                path: if self.paths.is_empty() { "/" } else { "/admin" }.into(),
                match_type: "Prefix".into(),
            }],
            service_namespace: NAMESPACE.into(),
            service_name: WEB.into(),
            port: PORT.into(),
            max_retries: 1,
            retry_codes: vec![if kind.retries() { 503 } else { 502 }],
            request_headers: marked(kind.name()),
            response_headers: marked(kind.name()),
            mirror_backends: vec![MirrorBackend {
                service_namespace: NAMESPACE.into(),
                service_name: "mirror".into(),
                port: PORT.into(),
                numerator: if kind == Kind::A { 50 } else { 30 },
                denominator: 100,
            }],
            external_auth_filters: filters(auth.route),
            url_rewrite: self.claims_origin.map(|_| UrlRewriteFilter {
                hostname: "rewritten.internal".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let open = RouteConfig {
            request_headers: marked("open"),
            response_headers: marked("open"),
            mirror_backends: Vec::new(),
            external_auth_filters: Vec::new(),
            ..route.clone()
        };
        let for_wildcard = self.open_wildcard.then(|| RouteConfig {
            host: WILDCARD.into(),
            ..open.clone()
        });
        let for_all_paths = (!self.paths.is_empty()).then(|| RouteConfig {
            paths: vec![PathRule {
                path: "/".into(),
                match_type: "Prefix".into(),
            }],
            ..open.clone()
        });
        CompiledConfig {
            listeners,
            routes: std::iter::once(route)
                .chain(for_wildcard)
                .chain(for_all_paths)
                .collect(),
            backends: vec![
                group(WEB, PORT, &self.endpoints(kind)),
                group("mirror", PORT, &[kind.mirror()]),
                group("authz", 9001, &[kind.auth()]),
            ],
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum RequestStep {
    /// Publish the other config.
    Publish,
    /// The next request arrives.
    Arrive,
    /// The authorization server answers this request.
    Allow(usize),
    Deny(usize),
    /// The backend answers this request with 503.
    Unavailable(usize),
    /// It answers with 200 and holds the body back.
    Head(usize),
    /// It answers with 101.
    Switch(usize),
    /// It sends the body, or the same through the tunnel, which the client then
    /// closes.
    Body(usize),
    /// The client goes away.
    Cancel(usize),
}

impl fmt::Display for RequestStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Phase {
    ListenerAuth,
    RouteAuth,
    /// An endpoint has the request.
    Sent {
        endpoint: [u8; 4],
        retried: bool,
    },
    /// The client has the head of the response.
    Receiving {
        endpoint: [u8; 4],
    },
    /// The client has a tunnel to the endpoint.
    Switched {
        endpoint: [u8; 4],
    },
}

/// A request in flight: its config, the pool of that config, and its progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct InFlight {
    kind: Kind,
    pool: usize,
    phase: Phase,
}

/// What should happen, restated from the design.
#[derive(Clone, Debug)]
struct Account {
    current: (Kind, usize),
    /// How many endpoints each pool has handed out.
    selected: Vec<usize>,
    /// Every request that has arrived, or None once it is over.
    requests: Vec<Option<InFlight>>,
    published: u8,
    failed: u8,
    cancelled: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct RequestKey {
    /// The current config, and its pool.
    current: (Kind, usize),
    /// The next endpoint of each pool that is still in use. Pools are numbered
    /// by their first use here, so that forgotten ones leave no trace.
    next: Vec<usize>,
    requests: Vec<Option<InFlight>>,
    published: u8,
    failed: u8,
    cancelled: u8,
    violated: bool,
}

impl RequestKey {
    /// Whether a client has a tunnel to a backend.
    pub(super) fn has_open_tunnel(&self) -> bool {
        let mut in_flight = self.requests.iter().flatten();
        in_flight.any(|request| matches!(request.phase, Phase::Switched { .. }))
    }
}

impl fmt::Display for RequestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "config {:?} is current, requests {:?}",
            self.current.0, self.requests
        )
    }
}

fn ip(address: [u8; 4]) -> String {
    std::net::Ipv4Addr::from(address).to_string()
}

impl Account {
    fn new() -> Self {
        Self {
            current: (Kind::A, 0),
            selected: vec![0],
            requests: Vec::new(),
            published: 0,
            failed: 0,
            cancelled: 0,
        }
    }

    fn in_flight(&mut self, request: usize) -> &mut Option<InFlight> {
        &mut self.requests[request]
    }

    fn send(&mut self, world: &Requests, n: usize, request: InFlight, retried: bool) -> String {
        let turn = &mut self.selected[request.pool];
        let endpoint = world.endpoints(request.kind)[*turn % 2];
        *turn += 1;
        let phase = Phase::Sent { endpoint, retried };
        *self.in_flight(n) = Some(InFlight { phase, ..request });
        let asked = world.auth(request.kind).filters() > 0;
        let user = match world.user {
            // What the client sent under that name never arrives.
            Some(User::Set) if asked => users(&["checked"]),
            Some(User::Clear) if !asked => users(&["client"]),
            _ => users(&[]),
        };
        let name = request.kind.name();
        let (origin, offered) = (world.origin(n), world.offered(n));
        let path = world.told_path(n);
        format!(
            "r{n} sent to {} by {name}{user}{origin}{offered}{path}",
            ip(endpoint)
        )
    }

    /// The events that `step` should lead to.
    fn expect(&mut self, world: &Requests, step: RequestStep) -> Vec<String> {
        let (n, answered) = match step {
            RequestStep::Publish => {
                self.published += 1;
                let pool = if world.same_endpoints {
                    self.current.1
                } else {
                    self.selected.push(0);
                    self.selected.len() - 1
                };
                self.current = (self.current.0.other(), pool);
                return Vec::new();
            }
            RequestStep::Arrive => {
                let (kind, pool) = self.current;
                let hosts = world.hosts(self.requests.len());
                let refused = !matches!(hosts, [host] if SPELLINGS.contains(host));
                if refused || world.claimed(kind) {
                    self.requests.push(None);
                    let n = self.requests.len() - 1;
                    let status = if refused { 400 } else { 404 };
                    let session = world.session(kind, 0);
                    return vec![
                        format!("r{n} got {status}{session}"),
                        format!("r{n} is complete"),
                    ];
                }
                let phase = Phase::ListenerAuth;
                self.requests.push(Some(InFlight { kind, pool, phase }));
                let n = self.requests.len() - 1;
                if world.auth(kind).listener {
                    return vec![world.checked(n, kind)];
                }
                (n, step)
            }
            RequestStep::Allow(n)
            | RequestStep::Deny(n)
            | RequestStep::Unavailable(n)
            | RequestStep::Head(n)
            | RequestStep::Switch(n)
            | RequestStep::Body(n)
            | RequestStep::Cancel(n) => (n, step),
        };
        let request = self.in_flight(n).expect("the request is in flight");
        let name = request.kind.name();
        let auth = world.auth(request.kind);
        // Once a backend has the request, every filter has allowed it.
        let session = world.session(request.kind, auth.filters());
        match answered {
            RequestStep::Arrive | RequestStep::Allow(_) => {
                if world.path(n).is_some_and(|path| !path.clear) {
                    *self.in_flight(n) = None;
                    let session = world.session(request.kind, usize::from(auth.listener));
                    return vec![
                        format!("r{n} got 400{session}"),
                        format!("r{n} is complete"),
                    ];
                }
                if request.phase == Phase::ListenerAuth && world.auth(request.kind).route {
                    let phase = Phase::RouteAuth;
                    *self.in_flight(n) = Some(InFlight { phase, ..request });
                    return vec![world.checked(n, request.kind)];
                }
                let mirrored = format!("mirrored to {}", ip(request.kind.mirror()));
                vec![mirrored, self.send(world, n, request, false)]
            }
            RequestStep::Deny(_) => {
                *self.in_flight(n) = None;
                // The listener's filter has allowed what the route's denies.
                let allowed = request.phase == Phase::RouteAuth && auth.listener;
                let session = world.session(request.kind, usize::from(allowed));
                vec![
                    format!("r{n} got 403{session}"),
                    format!("r{n} is complete"),
                ]
            }
            RequestStep::Unavailable(_) => {
                self.failed += 1;
                let retried = matches!(request.phase, Phase::Sent { retried: true, .. });
                if request.kind.retries() && !retried {
                    return vec![self.send(world, n, request, true)];
                }
                *self.in_flight(n) = None;
                vec![
                    format!("r{n} got 503 by {name}{session}"),
                    format!("r{n} is complete"),
                ]
            }
            RequestStep::Head(_) | RequestStep::Switch(_) => {
                let Phase::Sent { endpoint, .. } = request.phase else {
                    unreachable!("only a sent request is answered")
                };
                let (status, phase) = match answered {
                    RequestStep::Switch(_) => (101, Phase::Switched { endpoint }),
                    _ => (200, Phase::Receiving { endpoint }),
                };
                *self.in_flight(n) = Some(InFlight { phase, ..request });
                vec![format!("r{n} got {status} by {name}{session}")]
            }
            RequestStep::Body(_) => {
                *self.in_flight(n) = None;
                let mut events = vec![format!("r{n} is complete")];
                if let Phase::Switched { endpoint } = request.phase {
                    events.push(format!("{} lost its connection", ip(endpoint)));
                }
                events
            }
            RequestStep::Cancel(_) => {
                self.cancelled += 1;
                *self.in_flight(n) = None;
                let peer = match request.phase {
                    Phase::ListenerAuth | Phase::RouteAuth => {
                        format!("r{n} left {}", ip(request.kind.auth()))
                    }
                    Phase::Sent { endpoint, .. }
                    | Phase::Receiving { endpoint }
                    | Phase::Switched { endpoint } => {
                        format!("{} lost its connection", ip(endpoint))
                    }
                };
                vec![format!("r{n} stopped"), peer]
            }
            RequestStep::Publish => unreachable!("handled above"),
        }
    }
}

type Waiting<T> = Arc<Mutex<BTreeMap<usize, T>>>;

/// Remove what `request` waits for.
fn take<T>(waiting: &Waiting<T>, request: usize) -> Option<T> {
    waiting.lock().expect("no holder panics").remove(&request)
}

fn put<T>(waiting: &Waiting<T>, request: usize, value: T) {
    let mut waiting = waiting.lock().expect("no holder panics");
    waiting.insert(request, value);
}

/// Records an event if it is dropped before it is finished.
struct Unfinished(Option<String>);

impl Unfinished {
    fn new(event: String) -> Self {
        Self(Some(event))
    }

    fn finish(mut self) {
        self.0 = None;
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(event) = self.0.take() {
            record(event);
        }
    }
}

/// An authorization server that answers when the script says so, and sets
/// `x-auth-user` on what it allows as the world's `user` has it, and adds an
/// `x-session` to the response if the world has `offers`. It reports a check that the dataplane
/// gives up.
fn auth_server(
    kind: Kind,
    answers: Waiting<oneshot::Sender<bool>>,
    world: &Requests,
) -> AuthHandler {
    let user = world.user.map(|user| match user {
        User::Set => "checked",
        User::Clear => "",
    });
    let (claims_origin, has_paths) = (world.claims_origin.is_some(), !world.paths.is_empty());
    let sets_session = !world.offers.is_empty();
    Arc::new(move |check: tonic::Request<CheckRequest>| {
        let answers = Arc::clone(&answers);
        Box::pin(async move {
            let attributes = check.into_inner().attributes.unwrap_or_default();
            let http = attributes.request.and_then(|r| r.http).unwrap_or_default();
            let request = http.headers[REQUEST].parse().expect("a number");
            let told = ORIGIN.map(|name| Vec::from_iter(http.headers.get(name)));
            let origin = match claims_origin {
                true => origin(&told),
                false => String::new(),
            };
            let path = match has_paths {
                true => told_path(&http.path),
                false => String::new(),
            };
            record(checked(request, kind.auth(), &origin, &path));
            let (answer, answered) = oneshot::channel();
            put(&answers, request, answer);
            let pending = Unfinished::new(format!("r{request} left {}", ip(kind.auth())));
            let user = user.map(|user| envoy_hv(USER, user, Some(false)));
            let session = sets_session.then(|| envoy_hv(SESSION, kind.name(), Some(true)));
            let answer = match answered.await {
                Ok(true) => ok_response(OkHttpResponse {
                    headers: Vec::from_iter(user),
                    response_headers_to_add: Vec::from_iter(session),
                    ..Default::default()
                }),
                _ => denied_response(7, 403, Vec::new(), ""),
            };
            pending.finish();
            Ok(tonic::Response::new(answer))
        })
    })
}

type Answers = mpsc::UnboundedSender<&'static str>;

/// The value of each field of a request head that has this name, in any case and
/// in order.
fn fields<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    let fields = head.lines().filter_map(|line| line.split_once(':'));
    let named = fields.filter(|(field, _)| field.eq_ignore_ascii_case(name));
    named.map(|(_, value)| value.trim()).collect()
}

/// How a request's event names the users that the backend was told: every
/// value, so that an empty or a second one shows.
fn users(values: &[&str]) -> String {
    match values {
        [] => String::new(),
        values => format!(" as {values:?}"),
    }
}

/// How a request's event names every value of each of the `UPGRADE` headers.
fn offered(values: &[Vec<&str>; 3]) -> String {
    let [connection, upgrade, settings] = values;
    format!(" offering {connection:?} {upgrade:?} {settings:?}")
}

/// How the event of a response names every session that the client gets.
fn sessions(values: &[&str]) -> String {
    format!(" with {values:?}")
}

/// Whether request `n` arrives over TLS, where the world is about origins.
fn is_tls(n: usize) -> bool {
    n.is_multiple_of(2)
}

fn scheme(is_tls: bool) -> &'static str {
    if is_tls { "https" } else { "http" }
}

/// The scheme and the host that client `n` claims.
fn claims(n: usize) -> [&'static str; 2] {
    [scheme(!is_tls(n)), "bank.example"]
}

fn joined_by_commas(values: Vec<&str>) -> Vec<String> {
    let joined = (!values.is_empty()).then(|| values.join(","));
    Vec::from_iter(joined)
}

/// How a request's event names every value of the two `ORIGIN` headers.
fn origin<T: fmt::Debug>(values: &[Vec<T>; 2]) -> String {
    let [schemes, hosts] = values;
    format!(" from {schemes:?} {hosts:?}")
}

/// How the event of a request names the path that a peer was told.
fn told_path(path: &str) -> String {
    format!(" for {path}")
}

/// The event of an authorization server that gets a check.
fn checked(n: usize, server: [u8; 4], origin: &str, path: &str) -> String {
    format!("r{n} checked by {}{origin}{path}", ip(server))
}

/// One connection of a backend. It reports each request and the end, and sends
/// what the script hands it.
async fn backend(
    mut io: DuplexStream,
    address: [u8; 4],
    exchanges: Waiting<Answers>,
    world: Requests,
) {
    let (answers, mut script) = mpsc::unbounded_channel();
    let mut raw = Vec::new();
    loop {
        tokio::select! {
            read = io.read_buf(&mut raw) => {
                if !matches!(read, Ok(1..)) {
                    return record(format!("{} lost its connection", ip(address)));
                }
                if !raw.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let head = String::from_utf8(std::mem::take(&mut raw)).expect("text");
                let field = |name: &str| fields(&head, name).concat();
                let request = field(REQUEST).parse().expect("a number");
                let user = users(&fields(&head, USER));
                let config = field(CONFIG);
                let told = ORIGIN.map(|name| fields(&head, name));
                let origin = match world.claims_origin {
                    Some(_) => origin(&told),
                    None => String::new(),
                };
                let offered = match world.offers {
                    [] => String::new(),
                    _ => offered(&UPGRADE.map(|name| fields(&head, name))),
                };
                let path = match world.paths {
                    [] => String::new(),
                    _ => told_path(head.split(' ').nth(1).expect("a request line")),
                };
                record(format!(
                    "r{request} sent to {} by {config}{user}{origin}{offered}{path}",
                    ip(address)
                ));
                put(&exchanges, request, answers.clone());
            }
            Some(answer) = script.recv() => {
                // A failure shows as the end of the connection.
                let _ = io.write_all(answer.as_bytes()).await;
            }
        }
    }
}

/// One roll for the request's mirror. Nothing else is drawn.
struct Script(Option<f64>);

impl Positions for Script {
    fn position(&mut self) -> u64 {
        panic!("an unexpected position")
    }
}

impl Choices for Script {
    fn roll(&mut self) -> f64 {
        self.0.take().expect("an unexpected roll")
    }
}

/// Send request `n` and read the response. Aborting it is what the server does
/// with a request whose client has left. It has a `Host` field for each of
/// the world's `hosts`. With a `user` the client claims to be a user of its
/// choice. With `claims_origin` it claims another scheme and host. With `offers`
/// it asks for an upgrade, and reads from the tunnel if it gets a `101`.
async fn client(proxy: Arc<ProxyService>, n: usize, world: Requests) {
    let pending = Unfinished::new(format!("r{n} stopped"));
    let path = world.path(n).map_or("/", |path| path.sent);
    let mut request = Request::builder().uri(path).header(REQUEST, n);
    for host in world.hosts(n) {
        request = request.header("host", *host);
    }
    if let Some(user) = world.user {
        request = request.header(USER, "client");
        if user == User::Set {
            request = request.header("connection", USER);
        }
    }
    if world.claims_origin.is_some() {
        for (name, value) in ORIGIN.into_iter().zip(claims(n)) {
            request = request.header(name, value).header(name, value);
            if !world.keeps_claims(n) {
                request = request.header("connection", name);
            }
        }
    }
    if let Some((protocols, _)) = world.offer(n) {
        for (name, value) in UPGRADE.into_iter().zip(["upgrade", protocols, "AAMA"]) {
            request = request.header(name, value);
        }
    }
    let request = request.body(Body::empty()).expect("a valid request");
    if world.claims_origin.is_some() && is_tls(n) {
        request.extensions().insert(SecureTransport::default());
    }
    let (switch, on_upgrade) = upgrade::pending();
    request.extensions().insert(on_upgrade);
    let mut script = Script(Some(ROLL));
    let response = proxy.handle_with_choices(request, &mut script).await;
    let config = response.headers().get(CONFIG);
    let config = config.map(|v| format!(" by {}", v.to_str().expect("text")));
    let status = response.status().as_u16();
    let session = match world.offers {
        [] => String::new(),
        _ => {
            let values = response.headers().get_all(SESSION).into_iter();
            let values = values.map(|v| v.to_str().expect("text"));
            sessions(&Vec::from_iter(values))
        }
    };
    record(format!(
        "r{n} got {status}{}{session}",
        config.unwrap_or_default()
    ));
    // A request that is refused, denied or has no route draws nothing.
    let drawn = !matches!(status, 400 | 403 | 404);
    assert_eq!(script.0.is_none(), drawn, "the roll of r{n}");
    let (mut tunnel, accepted) = tokio::io::duplex(1 << 12);
    let whole = if status == 101 {
        switch.fulfill(Upgraded::new(ServiceInput::new(accepted), Bytes::new()));
        let mut sent = [0; BODY.len()];
        tunnel.read_exact(&mut sent).await.is_ok() && sent == *BODY.as_bytes()
    } else {
        response.into_body().collect().await.is_ok()
    };
    record(format!(
        "r{n} is {}",
        if whole { "complete" } else { "cut" }
    ));
    pending.finish();
}

fn empty_state() -> ProxyState {
    static TLS: OnceLock<Arc<PortServerConfigs>> = OnceLock::new();
    let table = || Arc::new(PortServerConfigs::with_bootstrap_cert().expect("a certificate"));
    ProxyState {
        snapshot: Default::default(),
        lbs: Default::default(),
        l4_config: Default::default(),
        frontend_tls: Arc::clone(TLS.get_or_init(table)),
    }
}

/// The config of `kind` as the controller sends it.
fn published(world: &Requests, kind: Kind) -> CompiledConfig {
    let mut config = world.config(kind);
    if Mutation::ForgetListenersWithoutRoutes.is_active() {
        let routes = &config.routes;
        let has_route = |l: &Listener| routes.iter().any(|r| r.listener_hostname == l.hostname);
        config.listeners.retain(has_route);
    }
    config
}

pub(super) struct RequestHarness {
    world: Requests,
    account: Account,
    state: ProxyState,
    /// The production pool behind each pool of the account.
    pools: Vec<Arc<Pool>>,
    proxy: Arc<ProxyService>,
    checks: Waiting<oneshot::Sender<bool>>,
    exchanges: Waiting<Answers>,
    clients: Vec<JoinHandle<()>>,
    violated: bool,
    runtime: tokio::runtime::Runtime,
}

impl Drop for RequestHarness {
    fn drop(&mut self) {
        LOG.set(None);
    }
}

impl RequestHarness {
    fn new(world: &Requests) -> Result<Self, Inconclusive> {
        let failed = |what: &str, e: &dyn fmt::Display| Inconclusive(format!("{what}: {e}"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .map_err(|e| failed("no runtime", &e))?;
        LOG.set(Some(Vec::new()));
        effect_log::take();
        let state = empty_state();
        apply_config(published(world, Kind::A), &state).map_err(|e| failed("no config", &e))?;
        let pool = pool_of(&state.snapshot.load());
        let pool = pool.ok_or_else(|| Inconclusive("no pool".into()))?;
        let (checks, exchanges) = (Waiting::default(), Waiting::default());

        let proxy = runtime.block_on(async {
            let mut auth = ExtAuthzClient::with_timeout(Duration::from_secs(60));
            for kind in [Kind::A, Kind::B] {
                let server = auth_server(kind, Arc::clone(&checks), world);
                let channel = auth_in_memory(server).await;
                auth = auth.with_channel((kind.auth(), 9001).into(), channel);
            }
            let client = Upstream::new(Executor::default());
            let mut endpoints = [Kind::A, Kind::B]
                .map(|kind| world.endpoints(kind))
                .concat();
            endpoints.sort_unstable();
            endpoints.dedup();
            for address in endpoints {
                // Enough that no request has to dial.
                for _ in 0..world.requests {
                    let (near, far) = tokio::io::duplex(1 << 12);
                    let exchanges = Arc::clone(&exchanges);
                    tokio::spawn(backend(far, address, exchanges, world.clone()));
                    client
                        .add_idle(SocketAddr::from((address, PORT)), near)
                        .await;
                }
            }
            let outliers = Arc::new(Outliers::new(OutlierConfig::default()));
            let metrics = ext_authz_test_metrics();
            let proxy = ProxyService::new(state.snapshot.clone(), metrics, outliers, client);
            Arc::new(proxy.with_ext_authz(Arc::new(auth)))
        });
        Ok(Self {
            world: world.clone(),
            account: Account::new(),
            state,
            pools: vec![pool],
            proxy,
            checks,
            exchanges,
            clients: Vec::new(),
            violated: false,
            runtime,
        })
    }

    /// Publish the config that is current in the account.
    fn publish(&mut self) -> Result<Option<String>, Inconclusive> {
        let (kind, pool) = self.account.current;
        let config = published(&self.world, kind);
        let applied = if Mutation::RebuildPools.is_active() {
            let fresh = empty_state();
            let applied = apply_config(config, &fresh);
            self.state.snapshot.store(fresh.snapshot.load_full());
            applied
        } else {
            apply_config(config, &self.state)
        };
        applied.map_err(Inconclusive)?;
        let found = pool_of(&self.state.snapshot.load());
        let found = found.ok_or_else(|| Inconclusive("no pool".into()))?;
        let known = self.pools.iter().position(|p| Arc::ptr_eq(p, &found));
        let expected = (pool < self.pools.len()).then_some(pool);
        self.pools.push(found);
        self.pools.truncate(self.account.selected.len());
        Ok((known != expected)
            .then(|| format!("config {kind:?} got pool {known:?}, not {expected:?}")))
    }

    fn answer(&self, request: usize, answer: &'static str) -> Result<(), Inconclusive> {
        let exchanges = self.exchanges.lock().expect("no holder panics");
        exchanges
            .get(&request)
            .and_then(|script| script.send(answer).ok())
            .ok_or_else(|| Inconclusive(format!("r{request} is at no backend")))
    }

    /// Run `step` until every task waits. `phase` is that of a request that
    /// the step cancels.
    fn run(&mut self, step: RequestStep, phase: Option<Phase>) -> Result<(), Inconclusive> {
        match step {
            RequestStep::Publish => {}
            RequestStep::Arrive => {
                let (proxy, n) = (Arc::clone(&self.proxy), self.clients.len());
                let request = client(proxy, n, self.world.clone());
                self.clients.push(self.runtime.spawn(request));
            }
            RequestStep::Allow(n) | RequestStep::Deny(n) => {
                let allow = matches!(step, RequestStep::Allow(_));
                take(&self.checks, n)
                    .and_then(|answer| answer.send(allow).ok())
                    .ok_or_else(|| Inconclusive(format!("r{n} waits for no check")))?;
            }
            RequestStep::Unavailable(n) => {
                self.answer(n, "HTTP/1.1 503 X\r\ncontent-length: 0\r\n\r\n")?;
            }
            RequestStep::Head(n) => {
                self.answer(n, "HTTP/1.1 200 X\r\ncontent-length: 2\r\n\r\n")?;
            }
            RequestStep::Switch(n) => {
                self.answer(
                    n,
                    "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n",
                )?;
            }
            RequestStep::Body(n) => self.answer(n, BODY)?,
            RequestStep::Cancel(n) => {
                let outlives = match phase {
                    Some(Phase::ListenerAuth) => Mutation::OutliveListenerAuth,
                    Some(Phase::RouteAuth) => Mutation::OutliveRouteAuth,
                    _ => Mutation::OutliveExchange,
                };
                if !outlives.is_active() {
                    self.clients[n].abort();
                }
            }
        }
        self.runtime.block_on(async {
            let start = tokio::time::Instant::now();
            // Yielding keeps the runtime busy, so the clock cannot move.
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            if tokio::time::Instant::now() == start {
                Ok(())
            } else {
                Err(Inconclusive("the clock moved by itself".into()))
            }
        })
    }
}

impl World for Requests {
    type Harness = RequestHarness;
    type Key = RequestKey;
    type Step = RequestStep;
    type Effects = Seen;

    fn inherit_fault() -> impl Fn() + Sync {
        super::Mutation::inherit()
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn bounds(&self) -> String {
        format!(
            "requests={} publications={} failures={} cancellations={} same_endpoints={} claimed={:?} hosts={:?} offers={:?} user={:?} paths={:?}",
            self.requests,
            self.publications,
            self.failures,
            self.cancellations,
            self.same_endpoints,
            self.claimed,
            self.hosts,
            self.offers,
            self.user,
            Vec::from_iter(self.paths.iter().map(|path| path.sent))
        )
    }

    fn start(&self) -> Result<RequestHarness, Inconclusive> {
        RequestHarness::new(self)
    }

    fn key(harness: &RequestHarness) -> RequestKey {
        let account = &harness.account;
        let mut used = Vec::new();
        let mut number = |pool: usize| {
            used.iter().position(|&p| p == pool).unwrap_or_else(|| {
                used.push(pool);
                used.len() - 1
            })
        };
        let current = (account.current.0, number(account.current.1));
        let requests = account.requests.iter().map(|request| {
            request.map(|r| InFlight {
                pool: number(r.pool),
                ..r
            })
        });
        let requests = requests.collect();
        RequestKey {
            current,
            next: used.iter().map(|&p| account.selected[p] % 2).collect(),
            requests,
            published: account.published,
            failed: account.failed,
            cancelled: account.cancelled,
            violated: harness.violated,
        }
    }

    fn apply(harness: &mut RequestHarness, step: &RequestStep) -> Result<Seen, Inconclusive> {
        let world = harness.world.clone();
        let phase = match *step {
            RequestStep::Cancel(n) => harness.account.in_flight(n).map(|r| r.phase),
            _ => None,
        };
        let expected = harness.account.expect(&world, *step);
        let wrong_pool = match step {
            RequestStep::Publish => harness.publish()?,
            _ => None,
        };
        harness.run(*step, phase)?;
        let events = LOG.with_borrow_mut(|log| log.replace(Vec::new()));
        let events = events.ok_or_else(|| Inconclusive("another harness ended".into()))?;
        let violation =
            wrong_pool.or_else(|| (events != expected).then(|| format!("instead of {expected:?}")));
        harness.violated |= violation.is_some();
        Ok(Seen { events, violation })
    }

    fn enabled(
        &self,
        _prefix: &[RequestStep],
        key: &RequestKey,
    ) -> Result<Vec<RequestStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let mut steps = Vec::new();
        if key.published < self.publications {
            steps.push(RequestStep::Publish);
        }
        if key.requests.len() < self.requests {
            steps.push(RequestStep::Arrive);
        }
        for (n, request) in key.requests.iter().enumerate() {
            let Some(request) = request else { continue };
            match request.phase {
                Phase::ListenerAuth | Phase::RouteAuth => {
                    steps.extend([RequestStep::Allow(n), RequestStep::Deny(n)]);
                }
                Phase::Sent { .. } => {
                    steps.push(RequestStep::Head(n));
                    if self.may_switch(n) {
                        steps.push(RequestStep::Switch(n));
                    }
                    if key.failed < self.failures {
                        steps.push(RequestStep::Unavailable(n));
                    }
                }
                Phase::Receiving { .. } | Phase::Switched { .. } => {
                    steps.push(RequestStep::Body(n));
                }
            }
            if key.cancelled < self.cancellations {
                steps.push(RequestStep::Cancel(n));
            }
        }
        Ok(steps)
    }

    /// Every peer answers in the end, and only so many times with 503.
    fn is_system(step: &RequestStep) -> bool {
        use RequestStep::{Allow, Body, Deny, Head, Switch};
        matches!(step, Allow(_) | Deny(_) | Head(_) | Switch(_) | Body(_))
    }

    fn is_timer(_step: &RequestStep) -> bool {
        false
    }

    fn is_good(key: &RequestKey) -> bool {
        key.requests.iter().all(Option::is_none)
    }
}

/// An empty value is not an absent field, and two values are not one.
#[test]
fn a_backend_tells_apart_every_list_of_values_of_a_field() {
    let reported = |values: &[&str]| {
        let line = |value: &&str| format!("{USER}: {value}\r\n");
        let lines: String = values.iter().map(line).collect();
        let head = format!("GET / HTTP/1.1\r\nhost: {HOST}\r\n{lines}\r\n");
        users(&fields(&head, USER))
    };
    assert_eq!(reported(&[]), "");
    assert_eq!(reported(&["checked"]), users(&["checked"]));
    let lists: [&[&str]; 6] = [
        &[],
        &[""],
        &["checked"],
        &["checked", ""],
        &["checked", "checked"],
        &["client", "checked"],
    ];
    for (i, one) in lists.iter().enumerate() {
        for other in &lists[i + 1..] {
            assert_ne!(reported(one), reported(other), "{one:?} and {other:?}");
        }
    }
}

/// A value under the name of another field is no offer, and the case of a name
/// means nothing.
#[test]
fn a_backend_tells_apart_the_fields_of_an_offer() {
    let reported = |lines: &str| {
        let head = format!("GET / HTTP/1.1\r\nhost: {HOST}\r\n{lines}\r\n");
        offered(&UPGRADE.map(|name| fields(&head, name)))
    };
    let offer = offered(&[vec!["upgrade"], vec!["websocket"], vec![]]);
    for lines in [
        "connection: upgrade\r\nupgrade: websocket\r\n",
        "Connection: upgrade\r\nUPGRADE: websocket\r\n",
    ] {
        assert_eq!(reported(lines), offer, "{lines:?}");
    }
    for lines in [
        "connection: upgrade\r\nconnection: websocket\r\n",
        "upgrade: upgrade\r\nupgrade: websocket\r\n",
        "connection: upgrade\r\nhttp2-settings: websocket\r\n",
        "connection: upgrade\r\nupgrade: WebSocket\r\n",
        "",
    ] {
        assert_ne!(reported(lines), offer, "{lines:?}");
    }
}
