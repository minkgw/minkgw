//! One request's decisions, independent of the network stack.
//!
//! A stack adapter extracts [`RequestFacts`] from its own request object, calls
//! [`plan_request`] once per request and then either writes the [`Reply`] or
//! forwards the request as the [`Forward`] plan says. Everything the Gateway
//! API decides before a byte reaches a backend lives here: listener
//! isolation, misdirected-request detection, redirects, CORS, body limits,
//! weighted backend choice, timeouts, URL rewrites and mirrors.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::choice::{Choices, WorkerChoices};
use crate::ext_authz::ExternalAuthFilter;
use crate::metrics::{ProxyMetrics, RouteMetrics};
use crate::mirror::{Mirror, select_mirrors_with_choices};
use crate::pool::Pool;
use crate::request_path::{has_dot_segment, is_plain, matching_path, with_decoded_slashes};
use crate::router::{
    BackendTlsEntry, BackendTlsInfo, ClientIdentity, CorsConfig, ListenerBucket, MirrorTarget,
    PathRoute, ProxySnapshot, RequestHeaders, WeightedSelection, cors_allow_origin_value,
    cors_headers_value, cors_methods_value, cors_origin_matches, detect_misdirected_request,
    exceeds_body_limit, header_str, listener_scheme_and_port, max_request_body_bytes,
    select_listener_bucket, select_weighted_backend,
};
use crate::types::BackendProtocol;

/// The name that listeners and routes are matched by, from a request's `Host`
/// or authority: without a port, in lower case and without a trailing dot, so
/// that no spelling of a host misses its route and gets a less specific one.
/// An empty one is a request without a host.
///
/// None unless `authority` is a DNS name or IP address with an optional port
/// (RFC 9110 §7.2). That is less than a URI authority or a `reg-name` may be:
/// a backend could read user information, a percent-encoded name or an empty
/// label as another host than routing and auth did.
pub fn routing_host(authority: &str) -> Option<String> {
    if authority.is_empty() {
        return Some(String::new());
    }
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let (address, port) = literal.split_once(']')?;
        let address: std::net::Ipv6Addr = address.parse().ok()?;
        (format!("[{address}]"), port)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        let (name, port) = authority.split_at(end);
        let name = name.strip_suffix('.').unwrap_or(name);
        let is_label = |label: &str| {
            let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
            !label.is_empty() && label.bytes().all(allowed)
        };
        if !name.split('.').all(is_label) {
            return None;
        }
        (name.to_ascii_lowercase(), port)
    };
    is_port_suffix(port).then_some(host)
}

/// Whether `suffix` is nothing or `:port`. RFC 3986 lets the port be empty.
fn is_port_suffix(suffix: &str) -> bool {
    suffix.is_empty()
        || suffix.strip_prefix(':').is_some_and(|port| {
            port.is_empty()
                || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok())
        })
}

/// What the stack knows about a request before routing.
pub struct RequestFacts<'a, H: RequestHeaders + ?Sized> {
    /// The request's [`routing_host`] (from `Host`, else the URI authority).
    pub host: &'a str,
    /// The [`forwarded_path`](crate::request_path::forwarded_path).
    pub path: &'a str,
    /// That path plus the query.
    pub path_and_query: &'a str,
    pub query: Option<&'a str>,
    /// Method name as it appeared on the request line (`GET`, `POST`, ...).
    pub method: &'a str,
    pub headers: &'a H,
    /// Port of the listener socket the connection arrived on.
    pub local_port: u16,
    /// The connection is TLS-terminated by this data plane.
    pub socket_is_tls: bool,
    /// SNI from the TLS handshake, if any.
    pub sni: Option<&'a str>,
    /// Peer address of the connection.
    pub peer_ip: Option<IpAddr>,
}

/// A response the data plane sends itself instead of proxying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    /// Whether the downstream connection may be reused afterwards.
    pub keepalive: bool,
}

impl Reply {
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: vec![(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"))],
            body: Bytes::new(),
            keepalive: true,
        }
    }

    /// A JSON body with its Content-Length set; `empty` pins the length to
    /// zero, so a body assigned afterwards would never reach the client.
    pub fn json(status: u16, body: String) -> Self {
        Self {
            status,
            headers: vec![
                (http::header::CONTENT_LENGTH, HeaderValue::from(body.len())),
                (
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
            ],
            body: Bytes::from(body),
            keepalive: true,
        }
    }

    pub fn text(status: u16, body: &'static str) -> Self {
        Self {
            status,
            headers: vec![(http::header::CONTENT_LENGTH, HeaderValue::from(body.len()))],
            body: Bytes::from_static(body.as_bytes()),
            keepalive: true,
        }
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    /// Canonical gRPC Trailers-Only `UNAVAILABLE` (code 14) response: HTTP 200
    /// with `content-type: application/grpc` and empty body so HTTP/2 sends
    /// `HEADERS + END_STREAM`.
    pub fn grpc_unavailable() -> Self {
        Self {
            status: 200,
            headers: vec![
                (
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/grpc"),
                ),
                (
                    HeaderName::from_static("grpc-status"),
                    HeaderValue::from_static("14"),
                ),
                (
                    HeaderName::from_static("grpc-message"),
                    HeaderValue::from_static("unavailable"),
                ),
            ],
            body: Bytes::new(),
            keepalive: true,
        }
    }
}

/// One stage of header mutations (add, set, remove).
#[derive(Debug, Clone, Default)]
pub struct HeaderMutationSet {
    pub add: Arc<Vec<(HeaderName, HeaderValue)>>,
    pub set: Arc<Vec<(HeaderName, HeaderValue)>>,
    pub remove: Arc<Vec<HeaderName>>,
}

impl HeaderMutationSet {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.set.is_empty() && self.remove.is_empty()
    }
}

/// Header mutations (add, set, remove) for one direction, with an optional
/// second stage applied immediately after (e.g. per-backend mutations after
/// rule-level mutations).
#[derive(Debug, Clone, Default)]
pub struct HeaderMutations {
    pub add: Arc<Vec<(HeaderName, HeaderValue)>>,
    pub set: Arc<Vec<(HeaderName, HeaderValue)>>,
    pub remove: Arc<Vec<HeaderName>>,
    pub then: Option<HeaderMutationSet>,
}

/// Headers that frame an HTTP message or control its connection. Only the
/// proxy decides them, so neither an authorization server's reply nor a
/// route's header modifiers may set or remove them: honouring them let a
/// message carry a length other than its body's, stalled a request, or
/// switched a backend connection to a protocol the client never asked for.
const PROXY_OWNED_HEADERS: [&str; 10] = [
    "content-length",
    "transfer-encoding",
    "te",
    "connection",
    "keep-alive",
    "upgrade",
    "proxy-connection",
    "trailer",
    "http2-settings",
    "expect",
];

/// Whether `name` is one of the headers that only the proxy sets.
pub fn is_proxy_owned_header(name: &str) -> bool {
    PROXY_OWNED_HEADERS
        .iter()
        .any(|owned| name.eq_ignore_ascii_case(owned))
}

/// The header operations a stack's request/response object must offer so
/// the core can apply mutations to it. `http::HeaderMap` implements it; a
/// stack whose header type is not a plain map wraps it.
pub trait HeaderSink {
    fn get(&self, name: &HeaderName) -> Option<&[u8]>;
    /// Every value of `name`, one for each line of the header.
    fn get_all(&self, name: &HeaderName) -> impl Iterator<Item = &[u8]>;
    /// Replace every value of `name` with `value`.
    fn insert(&mut self, name: HeaderName, value: HeaderValue);
    /// Add another value for `name`, keeping existing ones.
    fn append(&mut self, name: HeaderName, value: HeaderValue);
    fn remove(&mut self, name: &HeaderName);
}

impl HeaderSink for HeaderMap {
    fn get(&self, name: &HeaderName) -> Option<&[u8]> {
        HeaderMap::get(self, name).map(|v| v.as_bytes())
    }
    fn get_all(&self, name: &HeaderName) -> impl Iterator<Item = &[u8]> {
        HeaderMap::get_all(self, name).iter().map(|v| v.as_bytes())
    }
    fn insert(&mut self, name: HeaderName, value: HeaderValue) {
        HeaderMap::insert(self, name, value);
    }
    fn append(&mut self, name: HeaderName, value: HeaderValue) {
        HeaderMap::append(self, name, value);
    }
    fn remove(&mut self, name: &HeaderName) {
        HeaderMap::remove(self, name);
    }
}

fn apply_header_stage<H: HeaderSink>(
    remove: &[HeaderName],
    set: &[(HeaderName, HeaderValue)],
    add: &[(HeaderName, HeaderValue)],
    headers: &mut H,
) {
    for name in remove {
        headers.remove(name);
    }
    for (name, value) in set {
        headers.insert(name.clone(), value.clone());
    }
    for (name, value) in add {
        // Cookies cannot share a line (RFC 9110 §5.3).
        if *name == http::header::SET_COOKIE {
            headers.append(name.clone(), value.clone());
        } else {
            let merged = appended_value(headers.get_all(name), value);
            headers.insert(name.clone(), merged);
        }
    }
}

impl HeaderMutations {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty()
            && self.set.is_empty()
            && self.remove.is_empty()
            && self.then.as_ref().is_none_or(HeaderMutationSet::is_empty)
    }

    /// Chain a second stage of mutations (such as per-backend filters) after
    /// the current stage (such as rule-level filters).
    pub fn with_then(self, second: HeaderMutationSet) -> Self {
        if second.is_empty() {
            return self;
        }
        if self.is_empty() {
            return Self {
                add: second.add,
                set: second.set,
                remove: second.remove,
                then: None,
            };
        }
        Self {
            then: Some(second),
            ..self
        }
    }

    /// Apply removes, then sets (overwrite), then adds (comma-append when the
    /// header exists, as the Gateway API defines `add`, but a line of its own
    /// for each `Set-Cookie`), for the primary stage followed by the optional
    /// second stage.
    pub fn apply<H: HeaderSink>(&self, headers: &mut H) {
        apply_header_stage(&self.remove, &self.set, &self.add, headers);
        if let Some(next) = &self.then {
            apply_header_stage(&next.remove, &next.set, &next.add, headers);
        }
    }
}

/// The `existing` values and `value`, joined by commas into one header value
/// (Gateway API `add` semantics).
fn appended_value<'a>(
    existing: impl Iterator<Item = &'a [u8]>,
    value: &HeaderValue,
) -> HeaderValue {
    let mut merged = Vec::new();
    for line in existing {
        merged.reserve(line.len() + 1 + value.len());
        merged.extend_from_slice(line);
        merged.push(b',');
    }
    if merged.is_empty() {
        return value.clone();
    }
    merged.extend_from_slice(value.as_bytes());
    HeaderValue::from_bytes(&merged).unwrap_or_else(|_| value.clone())
}

/// Everything the stack needs to proxy one request and account for it.
pub struct Forward {
    pub service_name: Arc<str>,
    pub port: u16,
    /// The endpoint pool for the chosen backend. It is empty while the Service
    /// has no ready endpoint, and `None` if there is no such Service or port.
    pub pool: Option<Arc<Pool>>,
    /// BackendTLSPolicy for the chosen backend; overrides `upstream_tls`.
    pub backend_tls: Option<Arc<BackendTlsInfo>>,
    /// Client certificate this Gateway presents to TLS backends.
    pub client_identity: Option<Arc<ClientIdentity>>,
    /// Active backend `enforce` crypto rule set for this Gateway, if any.
    pub enforce_backend: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    /// Active backend effective `enforce ∩ audit` crypto rule set for this Gateway, if any.
    pub audit_backend: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    /// Precomputed policy key summarizing backend `enforce` and `cert_blocked` (`0` when none).
    pub backend_tls_policy_key: u64,
    /// Precomputed non-zero key for active backend `audit` digest (`0` when none).
    pub audit_backend_key: u64,
    /// Backend enforce-policy epoch captured from the request's `ProxySnapshot`
    /// (`None` for plaintext routes to avoid refcount traffic on hot path).
    pub backend_enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    pub upstream_tls: bool,
    pub upstream_sni: Arc<str>,
    pub upstream_verify: bool,
    pub protocol: BackendProtocol,
    /// Per-attempt backend timeout (HTTPRoute `timeouts.backendRequest`).
    pub backend_request_timeout: Option<Duration>,
    /// Overall deadline for the request across retries (HTTPRoute `timeouts.request`).
    pub request_timeout: Option<Duration>,
    /// A route timeout is configured, so upstream timeouts are 504 not 502.
    pub has_timeout: bool,
    pub max_retries: u32,
    pub retry_codes: Arc<Vec<u16>>,
    pub retry_backoff: Duration,
    /// Request body limit.
    pub max_request_body_bytes: u64,
    pub request_headers: HeaderMutations,
    pub response_headers: HeaderMutations,
    pub rewrite_path: Option<String>,
    pub rewrite_hostname: Option<Arc<str>>,
    /// CORS for a simple/actual request: the matched Origin, its config and
    /// whether the request carried credentials.
    pub cors: Option<(String, Arc<CorsConfig>, bool)>,
    /// Request counter and latency histogram for this service and protocol,
    /// resolved once per endpoint pool.
    pub metrics: Arc<RouteMetrics>,
    /// The request's span when tracing is on: the stack sends its
    /// `traceparent` to the backend and ends it where the request is counted.
    pub trace: Option<crate::otel::Span>,
    /// Post-routing `HTTPRouteRule` `ExternalAuth` filters executed before
    /// upstream dispatch (GEP-1494).
    pub external_auth_filters: Arc<Vec<ExternalAuthFilter>>,
    /// Mirrors selected for this request, to be sent with its body.
    pub mirrors: Vec<Mirror>,
    /// Mirrors to select once post-routing `ExternalAuth` allows.
    pub deferred_mirrors: Vec<MirrorTarget>,
}

impl Forward {
    /// Set the backend's `traceparent` to this request's span. A client
    /// `tracestate` without a valid `traceparent` belongs to no trace the
    /// backend will see, so it is dropped.
    pub fn apply_trace<H: HeaderSink>(&self, headers: &mut H) {
        if let Some(span) = &self.trace {
            headers.insert(
                HeaderName::from_static(crate::otel::TRACEPARENT),
                span.traceparent(),
            );
            if !span.continued() {
                headers.remove(&HeaderName::from_static(crate::otel::TRACESTATE));
            }
        }
    }

    /// Count the request in the route's metrics and end its span.
    pub fn finish(&self, status: u16) {
        self.metrics.count(status);
        if let Some(span) = &self.trace {
            span.end(status);
        }
    }
}

/// Label for the protocol dimension of the request metrics.
pub fn protocol_label(protocol: BackendProtocol) -> &'static str {
    match protocol {
        BackendProtocol::Http => "http",
        BackendProtocol::Grpc => "grpc",
        BackendProtocol::H2c => "h2c",
        BackendProtocol::WebSocket => "ws",
    }
}

/// Deferred attribution for a controller-blocked Gateway backend client
/// certificate on a route with post-routing `ExternalAuth` filters.
#[derive(Debug, Clone)]
pub struct BlockedBackendTlsAttribution {
    pub service_namespace: Arc<str>,
    pub service_name: Arc<str>,
    pub port: u16,
    pub sni: Option<Arc<str>>,
}

pub enum Plan {
    Respond(Reply),
    /// Direct response (redirect, invalid-backend 500, or invalid-TLS 502) that
    /// is gated behind the matched route's post-routing `ExternalAuth` filters.
    PostAuthRespond {
        external_auth_filters: Arc<Vec<ExternalAuthFilter>>,
        request_timeout: Option<Duration>,
        max_request_body_bytes: u64,
        cors: Option<(String, Arc<CorsConfig>, bool)>,
        reply: Reply,
        blocked_backend_tls: Option<Box<BlockedBackendTlsAttribution>>,
    },
    Forward(Box<Forward>),
}

/// Result of resolving which listener claims a request before any pre-routing
/// filter executes (enforcing 421 Misdirected Request before auth and
/// GEP-5224 Listener Match Invariance across pre-routing mutations).
pub enum ListenerResolution<'a> {
    Matched(&'a ListenerBucket),
    Unmatched,
    Misdirected,
}

/// Resolve the listener claiming `(local_port, socket_is_tls, sni, host)`,
/// enforcing HTTP/2 SNI-vs-Host `421 Misdirected Request` isolation first.
/// A plaintext request to an HTTPS port is misdirected too: its connection is
/// older than the listener and has skipped its client validation.
pub fn resolve_listener<'a>(
    snap: &'a ProxySnapshot,
    local_port: u16,
    socket_is_tls: bool,
    sni: Option<&str>,
    host: &str,
) -> ListenerResolution<'a> {
    let (_scheme, port) = listener_scheme_and_port(local_port, socket_is_tls);
    if socket_is_tls {
        let port_buckets: &[ListenerBucket] = snap
            .listeners_by_port
            .get(&port)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        if detect_misdirected_request(sni, host, port_buckets) {
            log::debug!("421 Misdirected: sni={sni:?} host={host} port={port}");
            return ListenerResolution::Misdirected;
        }
    } else if snap.https_ports.contains(&port) {
        log::debug!("421 Misdirected: plaintext request to HTTPS port {port}, host={host}");
        return ListenerResolution::Misdirected;
    }

    let bucket = snap
        .listeners_by_port
        .get(&port)
        .and_then(|bs| select_listener_bucket(host, bs))
        .or_else(|| select_listener_bucket(host, &snap.any_port_listeners));
    match bucket {
        Some(b) => ListenerResolution::Matched(b),
        None => ListenerResolution::Unmatched,
    }
}

/// Decide what to do with one request after resolving its listener.
pub async fn plan_request<H: RequestHeaders + ?Sized>(
    snap: &ProxySnapshot,
    facts: RequestFacts<'_, H>,
    metrics: &ProxyMetrics,
) -> Plan {
    let bucket = match resolve_listener(
        snap,
        facts.local_port,
        facts.socket_is_tls,
        facts.sni,
        facts.host,
    ) {
        ListenerResolution::Misdirected => return Plan::Respond(Reply::empty(421)),
        ListenerResolution::Matched(b) => Some(b),
        ListenerResolution::Unmatched => None,
    };
    plan_request_with_choices(snap, bucket, facts, metrics, &mut WorkerChoices)
}

fn respond_after_auth(
    pr: &PathRoute,
    reply: Reply,
    cors: Option<(String, Arc<CorsConfig>, bool)>,
) -> Plan {
    if pr.external_auth_filters.is_empty() {
        Plan::Respond(reply)
    } else {
        Plan::PostAuthRespond {
            external_auth_filters: Arc::clone(&pr.external_auth_filters),
            request_timeout: pr.request_timeout,
            max_request_body_bytes: max_request_body_bytes(),
            cors,
            reply,
            blocked_backend_tls: None,
        }
    }
}

/// The answer of a route none of whose backends may get the request. gRPC routes
/// return UNAVAILABLE per Gateway API; HTTP routes return 500.
fn respond_without_backend(pr: &PathRoute, cors: Option<(String, Arc<CorsConfig>, bool)>) -> Plan {
    let reply = match pr.protocol {
        BackendProtocol::Grpc => Reply::grpc_unavailable(),
        _ => Reply::empty(500),
    };
    respond_after_auth(pr, reply, cors)
}

/// Match routes and plan forwarding within an already-resolved [`ListenerBucket`].
/// Callers invoking pre-routing `ExternalAuth` filters must use [`resolve_listener`]
/// first and pass the resulting bucket here so pre-routing mutations never re-run
/// listener selection (GEP-5224 Listener Match Invariance).
pub async fn plan_request_with_listener<H: RequestHeaders + ?Sized>(
    snap: &ProxySnapshot,
    bucket: Option<&ListenerBucket>,
    facts: RequestFacts<'_, H>,
    metrics: &ProxyMetrics,
) -> Plan {
    plan_request_with_choices(snap, bucket, facts, metrics, &mut WorkerChoices)
}

/// [`plan_request_with_listener`] with the backend and the immediate mirrors
/// that `choices` pick. Mirrors that wait for post-routing auth draw nothing
/// here: the stack selects them after the allow, from the same `choices`.
///
/// Not `async`, because a future inside the wrappers' futures costs every
/// request over a hundred instructions.
pub fn plan_request_with_choices<H: RequestHeaders + ?Sized>(
    snap: &ProxySnapshot,
    bucket: Option<&ListenerBucket>,
    facts: RequestFacts<'_, H>,
    metrics: &ProxyMetrics,
    choices: &mut impl Choices,
) -> Plan {
    let (original_scheme, local_port) =
        listener_scheme_and_port(facts.local_port, facts.socket_is_tls);
    let host = facts.host;

    log::debug!(
        "route lookup: host={} local_port={} chosen_listener={:?}",
        host,
        local_port,
        bucket.map(|b| b.listener_hostname.as_ref())
    );
    let plain = is_plain(facts.path);
    let path = if plain {
        Cow::Borrowed(facts.path)
    } else {
        matching_path(facts.path)
    };
    let route_for = |path: &str| {
        bucket.and_then(|b| b.match_request(host, path, facts.method, facts.headers, facts.query))
    };
    let matched = route_for(&path);
    // A backend can take an encoded slash for a slash. The route of the path that
    // it then sees must be the same, or its filters could be avoided this way.
    if !plain
        && let Some(path) = with_decoded_slashes(&path)
        && (has_dot_segment(&path)
            || matched.map(std::ptr::from_ref) != route_for(&path).map(std::ptr::from_ref))
    {
        log::debug!(
            "the encoded slashes in the path of a request to {host} make its route unclear"
        );
        return Plan::Respond(Reply::empty(400));
    }
    let Some(pr) = matched else {
        let mut reply = Reply::text(404, "no route");
        reply.keepalive = false;
        return Plan::Respond(reply);
    };
    log::debug!(
        "matched route: listener={} path={} backend={}:{}",
        pr.listener_name,
        pr.path,
        pr.service_name,
        pr.port
    );

    // Gateway API v1.7.0: an unresolved ExtensionRef custom filter MUST NOT be
    // skipped and MUST return an HTTP error response (even for GRPCRoute, where
    // invalid backends instead return gRPC UNAVAILABLE).
    if pr.unresolved_filter {
        return Plan::Respond(Reply::empty(500));
    }

    // Compute matched CORS response context before RequestRedirect so post-routing
    // denials on redirect rules also preserve allowed-origin CORS headers.
    let origin_header = pr
        .cors
        .as_ref()
        .and_then(|cors_cfg| header_str(facts.headers, "origin").map(|o| (cors_cfg, o)));
    let matched_cors = origin_header.and_then(|(cors_cfg, origin)| {
        if !cors_origin_matches(&cors_cfg.allow_origins, origin) {
            return None;
        }
        let has_credentials =
            facts.headers.contains("cookie") || facts.headers.contains("authorization");
        Some((origin.to_string(), Arc::clone(cors_cfg), has_credentials))
    });

    if let Some(redirect) = &pr.redirect {
        let location = redirect_location(pr, redirect, &facts, original_scheme, local_port);
        return respond_after_auth(
            pr,
            Reply::empty(redirect.status_code)
                .with_header(http::header::LOCATION, header_value(&location)),
            matched_cors,
        );
    }

    // CORS: check Origin against allow_origins. Browser CORS preflight OPTIONS
    // requests do not carry credentials and must succeed before route auth.
    let is_preflight =
        facts.method == "OPTIONS" && facts.headers.contains("access-control-request-method");
    if is_preflight && origin_header.is_some() {
        match matched_cors {
            // Non-matching origin preflight: 403 with no CORS headers.
            None => return Plan::Respond(Reply::empty(403)),
            Some((origin, cors_cfg, has_credentials)) => {
                return Plan::Respond(preflight_reply(
                    &cors_cfg,
                    &origin,
                    has_credentials,
                    facts.headers,
                ));
            }
        }
    }
    let cors = matched_cors;

    // Request body size limit.
    let max_request_body_bytes = max_request_body_bytes();
    if let Some(len) =
        header_str(facts.headers, "content-length").and_then(|v| v.parse::<u64>().ok())
        && exceeds_body_limit(len, max_request_body_bytes)
    {
        return Plan::Respond(Reply::text(413, "Request Entity Too Large"));
    }

    // Weighted backend selection; per-backend request and response headers apply
    // immediately after any rule-level header mutations.
    let (
        service_namespace,
        service_name,
        port,
        request_headers,
        response_headers,
        backend_unresolved_filter,
        backend_url_rewrite,
    ) = match select_weighted_backend(&pr.weighted_backends, pr.total_weight, choices) {
        WeightedSelection::Backend(selected) => (
            Arc::clone(&selected.service_namespace),
            Arc::clone(&selected.service_name),
            selected.port,
            route_request_headers(pr).with_then(HeaderMutationSet {
                add: Arc::clone(&selected.request_headers_add),
                set: Arc::clone(&selected.request_headers_set),
                remove: Arc::clone(&selected.request_headers_remove),
            }),
            route_response_headers(pr).with_then(HeaderMutationSet {
                add: Arc::clone(&selected.response_headers_add),
                set: Arc::clone(&selected.response_headers_set),
                remove: Arc::clone(&selected.response_headers_remove),
            }),
            selected.unresolved_filter,
            selected.url_rewrite.as_ref(),
        ),
        WeightedSelection::NoTraffic => {
            #[cfg(all(test, not(coverage)))]
            if crate::dp_model::Mutation::ZeroTotalSkipsAuth.is_active() {
                return Plan::Respond(Reply::empty(500));
            }
            return respond_without_backend(pr, cors);
        }
        WeightedSelection::Unweighted => (
            Arc::clone(&pr.service_namespace),
            Arc::clone(&pr.service_name),
            pr.port,
            route_request_headers(pr),
            route_response_headers(pr),
            false,
            None,
        ),
    };

    if backend_unresolved_filter {
        return respond_after_auth(pr, Reply::empty(500), cors);
    }

    // A route with no valid backends (e.g. invalid kind or cross-namespace ref
    // without a ReferenceGrant) compiles to an empty service name.
    if service_name.is_empty() {
        return respond_without_backend(pr, cors);
    }

    let pool = snap.lookup_pool(&service_namespace, &service_name, port);
    let backend_tls = match if !service_namespace.is_empty() {
        snap.lookup_backend_tls(&service_namespace, &service_name, port)
    } else {
        snap.lookup_backend_tls_by_name(&service_name, port)
    } {
        Some(BackendTlsEntry::Valid(info)) => Some(Arc::clone(info)),
        Some(BackendTlsEntry::Invalid(reason)) => {
            log::warn!(
                "BackendTLSPolicy for {}/{}:{} is invalid ({}); rejecting request with 502 instead of plaintext fallback",
                service_namespace,
                service_name,
                port,
                reason
            );
            return respond_after_auth(pr, Reply::empty(502), cors);
        }
        None => None,
    };
    let use_tls = backend_tls.is_some() || pr.upstream_tls;
    if use_tls && snap.backend_client_cert_blocked {
        let sni = backend_tls
            .as_ref()
            .map(|b| Arc::clone(&b.hostname))
            .filter(|h| !h.is_empty())
            .or_else(|| (!pr.upstream_sni.is_empty()).then(|| Arc::clone(&pr.upstream_sni)));
        if pr.external_auth_filters.is_empty() {
            crate::tls_compliance::record_controller_blocked_client_cert(
                &metrics.tls_compliance,
                Some(service_name.as_ref()),
                Some(port),
                sni.as_deref(),
            );
            log::warn!(
                "Gateway backend client certificate is blocked by TLS crypto policy; rejecting request to {}/{}:{} with 502",
                service_namespace,
                service_name,
                port
            );
            return Plan::Respond(Reply::empty(502));
        }
        return Plan::PostAuthRespond {
            external_auth_filters: Arc::clone(&pr.external_auth_filters),
            request_timeout: pr.request_timeout,
            max_request_body_bytes,
            cors,
            reply: Reply::empty(502),
            blocked_backend_tls: Some(Box::new(BlockedBackendTlsAttribution {
                service_namespace,
                service_name,
                port,
                sni,
            })),
        };
    }
    let client_identity = snap.backend_client_cert.clone();
    let (enforce_backend, audit_backend, audit_backend_key) = match snap.tls_policy.as_deref() {
        Some(p) => (
            p.enforce_backend.clone(),
            p.audit_backend.clone(),
            p.audit_backend_key(),
        ),
        None => (None, None, 0),
    };
    let backend_tls_policy_key = snap.backend_tls_policy_key();
    let backend_enforce_epoch = if use_tls {
        snap.backend_enforce_epoch.clone()
    } else {
        None
    };

    let route_metrics = match &pool {
        Some(p) => p.route_metrics(metrics, &service_name, pr.protocol),
        None => Arc::new(RouteMetrics::new(
            metrics,
            &service_name,
            protocol_label(pr.protocol),
        )),
    };

    let has_timeout = pr.request_timeout.is_some() || pr.backend_request_timeout.is_some();

    // With post-routing auth, no mirror is selected before the allow.
    let select_now = pr.external_auth_filters.is_empty();
    #[cfg(all(test, not(coverage)))]
    let select_now = select_now || crate::dp_model::Mutation::MirrorBeforeAuth.is_active();
    let (mirrors, deferred_mirrors) = if pr.mirror_backends.is_empty() {
        (Vec::new(), Vec::new())
    } else if select_now {
        let selected = select_mirrors_with_choices(
            &pr.mirror_backends,
            facts.method,
            facts.path_and_query,
            host,
            facts.headers,
            snap,
            metrics,
            choices,
        );
        (selected, Vec::new())
    } else {
        (Vec::new(), pr.mirror_backends.clone())
    };

    let trace = crate::otel::start_span(
        facts.headers,
        &crate::otel::RequestInfo {
            method: facts.method,
            path: facts.path,
            host,
            scheme: original_scheme,
            peer_ip: facts.peer_ip,
            service: &service_name,
            port,
        },
    );

    let rewrite_path = backend_url_rewrite
        .and_then(|rw| pr.rewrite_path_with(rw, facts.path))
        .or_else(|| pr.rewrite_path(facts.path));
    let rewrite_hostname = backend_url_rewrite
        .and_then(|rw| rw.hostname.as_ref())
        .or_else(|| pr.rewrite_hostname())
        .cloned();

    Plan::Forward(Box::new(Forward {
        service_name,
        port,
        pool,
        backend_tls,
        client_identity,
        enforce_backend,
        audit_backend,
        backend_tls_policy_key,
        audit_backend_key,
        backend_enforce_epoch,
        upstream_tls: pr.upstream_tls,
        upstream_sni: Arc::clone(&pr.upstream_sni),
        upstream_verify: pr.upstream_verify,
        protocol: pr.protocol,
        backend_request_timeout: pr.backend_request_timeout,
        request_timeout: pr.request_timeout,
        has_timeout,
        max_retries: pr.max_retries,
        retry_codes: Arc::clone(&pr.retry_codes),
        retry_backoff: pr.retry_backoff,
        max_request_body_bytes,
        request_headers,
        response_headers,
        rewrite_path,
        rewrite_hostname,
        cors,
        metrics: route_metrics,
        trace,
        external_auth_filters: Arc::clone(&pr.external_auth_filters),
        mirrors,
        deferred_mirrors,
    }))
}

/// Timeout budget for a single upstream attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptTimeout {
    /// Neither `timeouts.request` nor `timeouts.backendRequest` is configured.
    None,
    /// Bound the attempt to this duration.
    Duration(Duration),
    /// The overall `timeouts.request` deadline has already expired.
    Expired,
}

/// Compute the timeout for one upstream attempt given an optional overall
/// request deadline (`timeouts.request`) and an optional per-attempt backend
/// timeout (`timeouts.backendRequest`).
pub fn attempt_timeout(
    overall_deadline: Option<Instant>,
    backend_request_timeout: Option<Duration>,
    now: Instant,
) -> AttemptTimeout {
    let remaining = match overall_deadline {
        Some(deadline) => match deadline.checked_duration_since(now) {
            Some(rem) if !rem.is_zero() => Some(rem),
            _ => return AttemptTimeout::Expired,
        },
        None => None,
    };
    match (remaining, backend_request_timeout) {
        (Some(rem), Some(backend)) => AttemptTimeout::Duration(rem.min(backend)),
        (Some(rem), None) => AttemptTimeout::Duration(rem),
        (None, Some(backend)) => AttemptTimeout::Duration(backend),
        (None, None) => AttemptTimeout::None,
    }
}

fn route_request_headers(pr: &PathRoute) -> HeaderMutations {
    HeaderMutations {
        add: Arc::clone(&pr.request_headers_add),
        set: Arc::clone(&pr.request_headers_set),
        remove: Arc::clone(&pr.request_headers_remove),
        then: None,
    }
}

fn route_response_headers(pr: &PathRoute) -> HeaderMutations {
    HeaderMutations {
        add: Arc::clone(&pr.response_headers_add),
        set: Arc::clone(&pr.response_headers_set),
        remove: Arc::clone(&pr.response_headers_remove),
        then: None,
    }
}

fn header_value(s: &str) -> HeaderValue {
    HeaderValue::from_str(s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// `Location` for an HTTPRoute RequestRedirect filter. The query of the request
/// is kept, unless the path of the filter has a query or a fragment of its own.
fn redirect_location<H: RequestHeaders + ?Sized>(
    pr: &PathRoute,
    redirect: &crate::router::RedirectConfig,
    request: &RequestFacts<'_, H>,
    original_scheme: &str,
    original_port: u16,
) -> String {
    let path = request.path;
    let mut location = String::new();
    let effective_scheme = redirect.scheme.as_deref().unwrap_or(original_scheme);
    location.push_str(effective_scheme);
    location.push_str("://");
    location.push_str(redirect.hostname.as_deref().unwrap_or(request.host));

    // Port: explicit wins; a scheme change defaults to the new scheme's port
    // (omitted); a kept scheme keeps the listener port.
    let effective_port = if let Some(p) = redirect.port {
        Some(p)
    } else if redirect.scheme.is_some() {
        None
    } else {
        Some(original_port)
    };
    if let Some(port) = effective_port {
        let is_default_port = (effective_scheme == "http" && port == 80)
            || (effective_scheme == "https" && port == 443);
        if !is_default_port {
            location.push(':');
            location.push_str(&port.to_string());
        }
    }

    match &redirect.path {
        Some(redir_path) => match redirect.path_type.as_str() {
            "ReplaceFullPath" => location.push_str(redir_path),
            "ReplacePrefixMatch" => {
                location.push_str(&crate::router::replace_prefix_match(
                    pr.path.as_ref(),
                    redir_path,
                    path,
                ));
            }
            _ => location.push_str(path),
        },
        None => location.push_str(path),
    }
    if let Some(query) = request.query
        && !location.contains(['?', '#'])
    {
        location.push('?');
        location.push_str(query);
    }
    location
}

/// A CORS preflight answer: 200 with the negotiated CORS headers.
fn preflight_reply(
    cors: &CorsConfig,
    origin: &str,
    has_credentials: bool,
    request: &(impl RequestHeaders + ?Sized),
) -> Reply {
    let mut reply = Reply::empty(200);
    let acao = cors_allow_origin_value(cors, origin, has_credentials);
    reply.headers.push((
        HeaderName::from_static("access-control-allow-origin"),
        header_value(&acao),
    ));
    if acao != "*" {
        reply
            .headers
            .push((http::header::VARY, HeaderValue::from_static("Origin")));
    }
    let requested_method = header_str(request, "access-control-request-method").unwrap_or("");
    let methods = cors_methods_value(
        &cors.allow_methods,
        &cors.allow_methods_joined,
        requested_method,
    );
    if !methods.is_empty() {
        reply.headers.push((
            HeaderName::from_static("access-control-allow-methods"),
            header_value(methods),
        ));
    }
    let requested_headers = header_str(request, "access-control-request-headers").unwrap_or("");
    let headers = cors_headers_value(
        &cors.allow_headers,
        &cors.allow_headers_joined,
        requested_headers,
    );
    if !headers.is_empty() {
        reply.headers.push((
            HeaderName::from_static("access-control-allow-headers"),
            header_value(headers),
        ));
    }
    if !cors.expose_headers.is_empty() {
        reply.headers.push((
            HeaderName::from_static("access-control-expose-headers"),
            header_value(&cors.expose_headers_joined),
        ));
    }
    if cors.max_age > 0 {
        reply.headers.push((
            HeaderName::from_static("access-control-max-age"),
            header_value(&cors.max_age_str),
        ));
    }
    if cors.allow_credentials && acao != "*" {
        reply.headers.push((
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        ));
    }
    reply
}

/// CORS headers on a proxied (non-preflight) response.
pub fn apply_cors_response_headers<H: HeaderSink>(
    headers: &mut H,
    origin: &str,
    cors: &CorsConfig,
    has_credentials: bool,
) {
    let acao = cors_allow_origin_value(cors, origin, has_credentials);
    headers.insert(
        HeaderName::from_static("access-control-allow-origin"),
        header_value(&acao),
    );
    if acao != "*" {
        headers.append(http::header::VARY, HeaderValue::from_static("Origin"));
    }
    if cors.allow_credentials && acao != "*" {
        headers.insert(
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        );
    }
    if !cors.expose_headers.is_empty() {
        headers.insert(
            HeaderName::from_static("access-control-expose-headers"),
            header_value(&cors.expose_headers_joined),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::Script;
    use crate::mirror::{mirror_buffered, mirror_stream, select_mirrors};
    use crate::router::HostRoutes;
    use crate::types::PathMatchType;
    use hashbrown::HashMap;

    fn metrics() -> &'static ProxyMetrics {
        crate::metrics::shared_metrics()
    }

    #[test]
    fn header_add_appends_with_a_comma_and_set_overwrites() {
        let m = HeaderMutations {
            add: Arc::new(vec![(
                HeaderName::from_static("x-a"),
                HeaderValue::from_static("2"),
            )]),
            set: Arc::new(vec![(
                HeaderName::from_static("x-s"),
                HeaderValue::from_static("new"),
            )]),
            remove: Arc::new(vec![HeaderName::from_static("x-r")]),
            ..Default::default()
        };
        let mut h = HeaderMap::new();
        h.insert("x-a", HeaderValue::from_static("1"));
        h.insert("x-s", HeaderValue::from_static("old"));
        h.insert("x-r", HeaderValue::from_static("gone"));
        m.apply(&mut h);
        assert_eq!(h.get("x-a").unwrap(), "1,2");
        assert_eq!(h.get("x-s").unwrap(), "new");
        assert!(h.get("x-r").is_none());
        let mut fresh = HeaderMap::new();
        m.apply(&mut fresh);
        assert_eq!(fresh.get("x-a").unwrap(), "2", "add creates when missing");
    }

    /// A header may come on several lines. `add` joins them all, except that
    /// each cookie keeps a line of its own.
    #[test]
    fn header_add_keeps_every_line_of_the_header() {
        let add = |name, value| {
            Arc::new(vec![(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            )])
        };
        let mut h = HeaderMap::new();
        for (name, value) in [
            ("x-a", "1"),
            ("x-a", "2"),
            ("set-cookie", "a=1; HttpOnly"),
            ("set-cookie", "b=2; Secure"),
        ] {
            h.append(name, HeaderValue::from_static(value));
        }
        for (name, first, second) in [("x-a", "3", "4"), ("set-cookie", "c=3", "d=4")] {
            let m = HeaderMutations {
                add: add(name, first),
                then: Some(HeaderMutationSet {
                    add: add(name, second),
                    ..Default::default()
                }),
                ..Default::default()
            };
            m.apply(&mut h);
        }
        let lines = |name: &str| h.get_all(name).iter().collect::<Vec<_>>();
        assert_eq!(lines("x-a"), ["1,2,3,4"]);
        assert_eq!(
            lines("set-cookie"),
            ["a=1; HttpOnly", "b=2; Secure", "c=3", "d=4"]
        );
    }

    #[test]
    fn replies_carry_content_length() {
        let r = Reply::text(404, "no route");
        assert_eq!(r.headers[0].0, http::header::CONTENT_LENGTH);
        assert_eq!(r.headers[0].1, "8");
        assert_eq!(Reply::empty(421).headers[0].1, "0");
    }

    /// A snapshot with one host routing everything to `service`.
    fn catch_all_snapshot(host: &str, service: &str) -> ProxySnapshot {
        let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
        route.service_name = Arc::from(service);
        let host_routes = HostRoutes {
            exact_map: HashMap::new(),
            rules: vec![route],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([(host.to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap
    }

    /// A snapshot whose only route, with the usable backend `primary`, splits
    /// its traffic by `weights`.
    fn weighted_snapshot(weights: &[u32], edit: impl FnOnce(&mut PathRoute)) -> ProxySnapshot {
        let mut snap = catch_all_snapshot("app.example.com", "primary");
        let bucket = &mut snap.listeners_by_port.get_mut(&80).unwrap()[0];
        let route = &mut bucket.exact.get_mut("app.example.com").unwrap().rules[0];
        route.weighted_backends = crate::router::test_support::weighted_backends(weights);
        route.total_weight = weights.iter().sum();
        edit(route);
        let names = (0..weights.len()).map(|n| format!("svc-{n}"));
        for name in names.chain(["primary".into(), "mirror".into()]) {
            let pool = Arc::new(Pool::new([([127, 0, 0, 1], 80).into()]));
            snap.lbs.insert((Arc::from(name), 8080), pool);
        }
        snap
    }

    /// Plan within the only listener of `snap`.
    fn planned(
        snap: &ProxySnapshot,
        facts: RequestFacts<'_, HeaderMap>,
        script: &mut Script,
    ) -> Plan {
        let bucket = snap.listeners_by_port[&80].first();
        plan_request_with_choices(snap, bucket, facts, metrics(), script)
    }

    fn sampled_mirror(numerator: u32) -> MirrorTarget {
        MirrorTarget {
            service_namespace: Arc::from(""),
            service_name: Arc::from("mirror"),
            port: 8080,
            numerator,
            denominator: 100,
        }
    }

    /// The backend comes from the position, each partially sampled mirror from
    /// a roll of its own, and mirrors that wait for auth draw nothing yet.
    #[test]
    fn a_plan_draws_its_backend_and_its_immediate_mirrors() {
        let headers = HeaderMap::new();
        for (position, roll, backend, mirrors) in [
            (0, 0.25, "svc-0", 2),
            (1, 0.25, "svc-1", 2),
            (1, 0.5, "svc-1", 1),
            (2, 0.0, "svc-0", 2),
        ] {
            for authorized in [false, true] {
                let snap = weighted_snapshot(&[1, 1], |route| {
                    route.mirror_backends = [0, 50, 100].map(sampled_mirror).to_vec();
                    if authorized {
                        let filter = ExternalAuthFilter::from_proto(&Default::default());
                        route.external_auth_filters = Arc::new(vec![filter]);
                    }
                });
                let rolls = [roll];
                let rolls = if authorized { &[] } else { &rolls[..] };
                let mut script = Script::new(&[position], rolls);
                let facts = request_facts(&headers, "/", false);
                let Plan::Forward(plan) = planned(&snap, facts, &mut script) else {
                    panic!("the request is forwarded");
                };
                script.assert_used_up();
                assert_eq!(plan.service_name.as_ref(), backend);
                let expected = if authorized { (0, 3) } else { (mirrors, 0) };
                assert_eq!((plan.mirrors.len(), plan.deferred_mirrors.len()), expected);
            }
        }
    }

    /// Requests that the dataplane answers itself leave the rotation alone.
    #[test]
    fn answers_without_a_backend_draw_nothing() {
        let redirect = || crate::router::RedirectConfig {
            scheme: None,
            hostname: None,
            port: None,
            path: None,
            path_type: String::new(),
            status_code: 302,
        };
        let mut too_long = HeaderMap::new();
        let length = HeaderValue::from(max_request_body_bytes() + 1);
        too_long.insert(http::header::CONTENT_LENGTH, length);
        // The filters of a rule still apply if its weights are all zero.
        for weights in [&[1, 1][..], &[0, 0]] {
            for (redirects, headers, status) in [
                (true, HeaderMap::new(), 302),
                (false, too_long.clone(), 413),
            ] {
                let snap = weighted_snapshot(weights, |route| {
                    route.redirect = redirects.then(redirect);
                });
                let facts = request_facts(&headers, "/", false);
                match planned(&snap, facts, &mut Script::default()) {
                    Plan::Respond(reply) => assert_eq!(reply.status, status),
                    _ => panic!("the request is answered with {status}"),
                }
            }
        }
    }

    /// Gateway API sends no traffic to a backend of weight 0. If no backend is
    /// left, the route's own one must not step in.
    #[test]
    fn a_route_whose_weights_are_all_zero_forwards_nothing() {
        for weights in [&[0][..], &[0, 0]] {
            for authorized in [false, true] {
                for (protocol, expected) in [
                    (BackendProtocol::Http, Reply::empty(500)),
                    (BackendProtocol::Grpc, Reply::grpc_unavailable()),
                ] {
                    let snap = weighted_snapshot(weights, |route| {
                        route.protocol = protocol;
                        if authorized {
                            let filter = ExternalAuthFilter::from_proto(&Default::default());
                            route.external_auth_filters = Arc::new(vec![filter]);
                        }
                    });
                    let headers = HeaderMap::new();
                    let facts = request_facts(&headers, "/", false);
                    match planned(&snap, facts, &mut Script::default()) {
                        Plan::Respond(reply) if !authorized => assert_eq!(reply, expected),
                        Plan::PostAuthRespond { reply, .. } if authorized => {
                            assert_eq!(reply, expected);
                        }
                        Plan::Forward(plan) => panic!("{weights:?}: sent to {}", plan.service_name),
                        _ => panic!("{weights:?}: auth {authorized} is not respected"),
                    }
                }
            }
        }
    }

    fn request_facts<'a>(
        headers: &'a HeaderMap,
        path: &'a str,
        tls: bool,
    ) -> RequestFacts<'a, HeaderMap> {
        RequestFacts {
            host: "app.example.com",
            path,
            path_and_query: path,
            query: None,
            method: "GET",
            headers,
            local_port: 80,
            socket_is_tls: tls,
            sni: None,
            peer_ip: None,
        }
    }

    /// The query of the request can hold what the target needs, such as the
    /// `code` of a login. One in the path of the filter was put there on purpose.
    #[tokio::test]
    async fn a_redirect_keeps_the_query_of_the_request() {
        for (path, path_type, query, expected) in [
            (None, "", Some("a=1&b=%2F"), "/docs/intro?a=1&b=%2F"),
            (None, "", Some(""), "/docs/intro?"),
            (None, "", None, "/docs/intro"),
            (Some("/new"), "ReplaceFullPath", Some("a=1"), "/new?a=1"),
            (
                Some("/new"),
                "ReplacePrefixMatch",
                Some("a=1"),
                "/new/intro?a=1",
            ),
            (Some("/new?v=2"), "ReplaceFullPath", Some("a=1"), "/new?v=2"),
            (Some("/new#top"), "ReplaceFullPath", Some("a=1"), "/new#top"),
        ] {
            let mut snap = catch_all_snapshot("app.example.com", "docs");
            let bucket = &mut snap.listeners_by_port.get_mut(&80).unwrap()[0];
            let route = &mut bucket.exact.get_mut("app.example.com").unwrap().rules[0];
            route.path = Arc::from("/docs");
            route.redirect = Some(crate::router::RedirectConfig {
                scheme: Some("https".to_string()),
                hostname: None,
                port: None,
                path: path.map(str::to_string),
                path_type: path_type.to_string(),
                status_code: 301,
            });
            let hdrs = HeaderMap::new();
            let facts = RequestFacts {
                query,
                ..request_facts(&hdrs, "/docs/intro", false)
            };
            let Plan::Respond(reply) = plan_request(&snap, facts, metrics()).await else {
                panic!("expected a redirect for {path:?} {query:?}");
            };
            let location = reply.headers.iter().find(|(name, _)| name == "location");
            let expected = format!("https://app.example.com{expected}");
            assert_eq!(location.unwrap().1, expected, "{path:?} {query:?}");
        }
    }

    /// Tracing off (no tracer installed): no span, and the client's
    /// `traceparent` reaches the backend untouched. With a span, the backend's
    /// `traceparent` continues the client's trace with this span as parent.
    #[tokio::test]
    async fn forwarded_requests_carry_the_span_to_the_backend() {
        const CLIENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let snap = catch_all_snapshot("app.example.com", "orders");
        let mut headers = HeaderMap::new();
        headers.insert(crate::otel::TRACEPARENT, HeaderValue::from_static(CLIENT));
        let Plan::Forward(mut f) =
            plan_request(&snap, request_facts(&headers, "/", false), metrics()).await
        else {
            panic!("expected a forward")
        };
        assert!(f.trace.is_none(), "tracing is off without an endpoint");
        let mut upstream = headers.clone();
        f.apply_trace(&mut upstream);
        assert_eq!(upstream.get(crate::otel::TRACEPARENT).unwrap(), CLIENT);

        f.trace = Some(crate::otel::test_span(&headers));
        f.apply_trace(&mut upstream);
        assert_eq!(
            upstream.get_all(crate::otel::TRACEPARENT).iter().count(),
            1,
            "replaced, not appended"
        );
        let sent =
            crate::otel::parse_traceparent(upstream[crate::otel::TRACEPARENT].as_bytes()).unwrap();
        let client = crate::otel::parse_traceparent(CLIENT.as_bytes()).unwrap();
        assert_eq!(sent.trace_id, client.trace_id);
        assert_ne!(sent.span_id, client.span_id);
        f.finish(200);

        // A tracestate is kept with the trace it belongs to, dropped with a new one.
        let mut continued = headers.clone();
        continued.insert(
            crate::otel::TRACESTATE,
            HeaderValue::from_static("vendor=1"),
        );
        let mut upstream = continued.clone();
        f.apply_trace(&mut upstream);
        assert_eq!(upstream.get(crate::otel::TRACESTATE).unwrap(), "vendor=1");
        let mut orphan = HeaderMap::new();
        orphan.insert(
            crate::otel::TRACESTATE,
            HeaderValue::from_static("vendor=1"),
        );
        f.trace = Some(crate::otel::test_span(&orphan));
        let mut upstream = orphan.clone();
        f.apply_trace(&mut upstream);
        assert!(!upstream.contains_key(crate::otel::TRACESTATE));
        assert!(upstream.contains_key(crate::otel::TRACEPARENT));
    }

    #[test]
    fn attempt_timeout_enforces_tighter_of_remaining_request_budget_and_backend_timeout() {
        let t0 = Instant::now();
        let dl_10s = Some(t0 + Duration::from_secs(10));
        let dl_300ms = Some(t0 + Duration::from_millis(300));

        // request: 10s, backendRequest: 500ms => backendRequest wins (500ms)
        assert_eq!(
            attempt_timeout(dl_10s, Some(Duration::from_millis(500)), t0),
            AttemptTimeout::Duration(Duration::from_millis(500))
        );
        // request: 300ms, backendRequest: 500ms => request budget wins (300ms)
        assert_eq!(
            attempt_timeout(dl_300ms, Some(Duration::from_millis(500)), t0),
            AttemptTimeout::Duration(Duration::from_millis(300))
        );
        // Retry at t0 + 200ms with request: 300ms, backendRequest: 250ms => remaining 100ms wins
        assert_eq!(
            attempt_timeout(
                dl_300ms,
                Some(Duration::from_millis(250)),
                t0 + Duration::from_millis(200)
            ),
            AttemptTimeout::Duration(Duration::from_millis(100))
        );
        // Overall deadline reached or passed => Expired
        assert_eq!(
            attempt_timeout(
                dl_300ms,
                Some(Duration::from_millis(250)),
                t0 + Duration::from_millis(300)
            ),
            AttemptTimeout::Expired
        );
        assert_eq!(
            attempt_timeout(
                dl_300ms,
                Some(Duration::from_millis(250)),
                t0 + Duration::from_millis(450)
            ),
            AttemptTimeout::Expired
        );
        // Only backendRequest set
        assert_eq!(
            attempt_timeout(None, Some(Duration::from_millis(500)), t0),
            AttemptTimeout::Duration(Duration::from_millis(500))
        );
        // Neither set
        assert_eq!(attempt_timeout(None, None, t0), AttemptTimeout::None);
    }

    #[tokio::test]
    async fn plan_request_preserves_request_and_backend_timeouts_separately() {
        let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
        route.service_name = Arc::from("orders");
        route.request_timeout = Some(Duration::from_secs(10));
        route.backend_request_timeout = Some(Duration::from_millis(500));
        let host_routes = HostRoutes {
            exact_map: HashMap::new(),
            rules: vec![route],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([("app.example.com".to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);

        let headers = HeaderMap::new();
        let Plan::Forward(f) =
            plan_request(&snap, request_facts(&headers, "/", false), metrics()).await
        else {
            panic!("expected Forward");
        };
        assert_eq!(f.request_timeout, Some(Duration::from_secs(10)));
        assert_eq!(f.backend_request_timeout, Some(Duration::from_millis(500)));
        assert!(f.has_timeout);
    }

    #[tokio::test]
    async fn mirror_zero_percent_never_connects_while_omitted_mirrors() {
        use tokio::net::TcpListener;

        let zero_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let zero_addr = zero_listener.local_addr().unwrap();
        let full_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let full_addr = full_listener.local_addr().unwrap();

        let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
        route.service_name = Arc::from("primary");
        route.mirror_backends = vec![
            crate::router::MirrorTarget {
                service_namespace: Arc::from(""),
                service_name: Arc::from("mirror-zero"),
                port: zero_addr.port(),
                numerator: 0,
                denominator: 100,
            },
            crate::router::MirrorTarget {
                service_namespace: Arc::from(""),
                service_name: Arc::from("mirror-full"),
                port: full_addr.port(),
                numerator: 100,
                denominator: 100,
            },
        ];
        let host_routes = HostRoutes {
            exact_map: HashMap::new(),
            rules: vec![route],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([("app.example.com".to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.lbs.insert(
            (Arc::from("mirror-zero"), zero_addr.port()),
            Arc::new(Pool::new([zero_addr])),
        );
        snap.lbs.insert(
            (Arc::from("mirror-full"), full_addr.port()),
            Arc::new(Pool::new([full_addr])),
        );

        let headers = HeaderMap::new();
        let Plan::Forward(plan) =
            plan_request(&snap, request_facts(&headers, "/mirror", false), metrics()).await
        else {
            panic!("expected Forward");
        };
        mirror_buffered(&plan.mirrors, &Bytes::new(), None, metrics());

        // 100/100 mirror must connect promptly.
        tokio::time::timeout(Duration::from_secs(2), full_listener.accept())
            .await
            .expect("100% mirror should receive a connection")
            .expect("accept succeeded");

        // 0/100 mirror must NOT connect.
        assert!(
            tokio::time::timeout(Duration::from_millis(150), zero_listener.accept())
                .await
                .is_err(),
            "0% mirror must not receive any traffic"
        );
    }

    /// HTTPRoute `backendRefs`: "the proportion of requests that would otherwise
    /// have been routed to an invalid backend MUST receive a 500 status code".
    #[tokio::test]
    async fn invalid_weighted_backend_answers_its_share_with_500() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            CompiledConfig, PathRule, RouteConfig, UpstreamTlsConfig, WeightedBackend,
        };

        let invalid = WeightedBackend {
            weight: 1,
            ..Default::default()
        };
        let valid = WeightedBackend {
            service_namespace: "default".into(),
            service_name: "ok".into(),
            port: 8080,
            weight: 3,
            ..Default::default()
        };
        for weighted_backends in [vec![invalid.clone(), valid.clone()], vec![valid, invalid]] {
            for (protocol, expected, tls) in [
                ("HTTP", BackendProtocol::Http, true),
                ("H2C", BackendProtocol::H2c, false),
            ] {
                let weighted_backends = weighted_backends.clone();
                let state = ProxyState {
                    snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
                    lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
                    frontend_tls: Arc::new(
                        crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap(),
                    ),
                    l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                        crate::l4_proxy::L4Config::default(),
                    )),
                };
                let config = CompiledConfig {
                    schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                    version: 1,
                    routes: vec![RouteConfig {
                        host: "app.example.com".into(),
                        paths: vec![PathRule {
                            path: "/".into(),
                            match_type: "Prefix".into(),
                        }],
                        protocol: protocol.into(),
                        service_namespace: "default".into(),
                        service_name: "ok".into(),
                        port: 8080,
                        upstream_tls: tls.then(|| UpstreamTlsConfig {
                            enabled: true,
                            verify_cert: true,
                            sni: "ok".into(),
                        }),
                        listener_port: 80,
                        weighted_backends,
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                apply_config(config, &state).unwrap();
                let snap = state.snapshot.load();

                let headers = HeaderMap::new();
                let (mut failed, mut forwarded) = (0, 0);
                for _ in 0..40 {
                    match plan_request(&snap, request_facts(&headers, "/", false), metrics()).await
                    {
                        Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                            assert_eq!(reply.status, 500);
                            failed += 1;
                        }
                        Plan::Forward(fwd) => {
                            assert_eq!((fwd.upstream_tls, fwd.protocol), (tls, expected));
                            forwarded += 1;
                        }
                    }
                }
                assert_eq!((failed, forwarded), (10, 30));
            }
        }
    }

    #[tokio::test]
    async fn invalid_backend_tls_policy_returns_502_without_plaintext_fallback() {
        let mut snap = catch_all_snapshot("app.example.com", "backend");
        snap.backend_tls.insert(
            (Arc::from("default"), Arc::from("backend"), 8080),
            BackendTlsEntry::Invalid(Arc::from("missing ca.crt")),
        );

        let headers = HeaderMap::new();
        match plan_request(&snap, request_facts(&headers, "/", false), metrics()).await {
            Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                assert_eq!(reply.status, 502)
            }
            Plan::Forward(_) => panic!("invalid BackendTLSPolicy must fail closed with 502"),
        }
    }

    #[tokio::test]
    async fn same_name_services_across_namespaces_use_exact_pool_and_tls_policy() {
        use crate::config_receiver::{ProxyState, apply_config};
        use crate::router::BackendTlsEntry;
        use minkgw_types::{
            BackendEndpoint, BackendGroup, BackendTlsConfig, CompiledConfig, PathRule, RouteConfig,
            WeightedBackend,
        };
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let make_ca_pem = |cn: &str| {
            let mut params = CertificateParams::new(vec![]).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            params.self_signed(&key).unwrap().pem()
        };
        let ca_a = make_ca_pem("ns-a-ca");
        let ca_d = make_ca_pem("ns-d-ca");

        // Single Gateway with four namespaces that each expose `api:443`:
        // - ns-a/api:443: valid BackendTLSPolicy (hostname a.internal, endpoint 10.0.1.1:8443)
        // - ns-b/api:443: invalid BackendTLSPolicy (must fail closed with 502)
        // - ns-c/api:443: no BackendTLSPolicy (must forward plaintext to 10.0.3.1:8443)
        // - ns-d/api:443: valid BackendTLSPolicy (hostname d.internal, endpoint 10.0.4.1:8443)
        let config = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            routes: vec![
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/a".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns-a".into(),
                    service_name: "api".into(),
                    port: 443,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/b".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns-b".into(),
                    service_name: "api".into(),
                    port: 443,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/c".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns-c".into(),
                    service_name: "api".into(),
                    port: 443,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/d".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns-d".into(),
                    service_name: "api".into(),
                    port: 443,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                // Weighted route splitting between ns-a/api:443 (valid TLS) and ns-c/api:443 (no TLS).
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/weighted".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns-a".into(),
                    service_name: "api".into(),
                    port: 443,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![
                        WeightedBackend {
                            service_namespace: "ns-a".into(),
                            service_name: "api".into(),
                            port: 443,
                            weight: 1,
                            request_headers: None,
                            ..Default::default()
                        },
                        WeightedBackend {
                            service_namespace: "ns-c".into(),
                            service_name: "api".into(),
                            port: 443,
                            weight: 1,
                            request_headers: None,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns-a".into(),
                    service_name: "api".into(),
                    port: 443,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.1.1".into(),
                        port: 8443,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: ca_a,
                        hostname: "a.internal".into(),
                        subject_alt_names: vec![],
                        invalid: false,
                    }),
                    service_exists: true,
                },
                BackendGroup {
                    service_namespace: "ns-b".into(),
                    service_name: "api".into(),
                    port: 443,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.2.1".into(),
                        port: 8443,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: String::new(),
                        hostname: "b.internal".into(),
                        subject_alt_names: vec![],
                        invalid: true,
                    }),
                    service_exists: true,
                },
                BackendGroup {
                    service_namespace: "ns-c".into(),
                    service_name: "api".into(),
                    port: 443,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.3.1".into(),
                        port: 8443,
                    }],
                    backend_tls: None,
                    service_exists: true,
                },
                BackendGroup {
                    service_namespace: "ns-d".into(),
                    service_name: "api".into(),
                    port: 443,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.4.1".into(),
                        port: 8443,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: ca_d,
                        hostname: "d.internal".into(),
                        subject_alt_names: vec![],
                        invalid: false,
                    }),
                    service_exists: true,
                },
            ],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();

        // Sanity-check that ns-b's invalid entry is stored, proving isolation comes from exact lookup.
        assert!(matches!(
            snap.lookup_backend_tls("ns-b", "api", 443),
            Some(BackendTlsEntry::Invalid(_))
        ));

        let headers = HeaderMap::new();

        // /a -> ns-a/api:443: exact endpoint 10.0.1.1:8443 and a.internal TLS policy.
        let Plan::Forward(fa) =
            plan_request(&snap, request_facts(&headers, "/a", false), metrics()).await
        else {
            panic!("/a should forward to ns-a/api:443");
        };
        assert_eq!(
            fa.pool.as_ref().unwrap().select().unwrap().to_string(),
            "10.0.1.1:8443"
        );
        assert_eq!(
            fa.backend_tls.as_ref().unwrap().hostname.as_ref(),
            "a.internal"
        );

        // /b -> ns-b/api:443 (gRPC): invalid policy fails closed with 502.
        match plan_request(&snap, request_facts(&headers, "/b", false), metrics()).await {
            Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                assert_eq!(reply.status, 502)
            }
            Plan::Forward(_) => panic!("/b must fail closed with 502 due to ns-b invalid policy"),
        }

        // /c -> ns-c/api:443: NO policy of its own -> must NOT fail closed from ns-b or inherit ns-a/ns-d TLS.
        let Plan::Forward(fc) =
            plan_request(&snap, request_facts(&headers, "/c", false), metrics()).await
        else {
            panic!(
                "/c should forward to ns-c/api:443 without being affected by other namespaces' policies"
            );
        };
        assert_eq!(
            fc.pool.as_ref().unwrap().select().unwrap().to_string(),
            "10.0.3.1:8443"
        );
        assert!(
            fc.backend_tls.is_none(),
            "ns-c/api:443 has no BackendTLSPolicy"
        );

        // /d -> ns-d/api:443: exact endpoint 10.0.4.1:8443 and d.internal TLS policy (deterministic, no hash-order collision).
        let Plan::Forward(fd) =
            plan_request(&snap, request_facts(&headers, "/d", false), metrics()).await
        else {
            panic!("/d should forward to ns-d/api:443");
        };
        assert_eq!(
            fd.pool.as_ref().unwrap().select().unwrap().to_string(),
            "10.0.4.1:8443"
        );
        assert_eq!(
            fd.backend_tls.as_ref().unwrap().hostname.as_ref(),
            "d.internal"
        );

        // /weighted -> alternates between ns-a (10.0.1.1:8443 + a.internal TLS) and ns-c (10.0.3.1:8443 + no TLS).
        let mut saw_a = false;
        let mut saw_c = false;
        for _ in 0..4 {
            let Plan::Forward(fw) = plan_request(
                &snap,
                request_facts(&headers, "/weighted", false),
                metrics(),
            )
            .await
            else {
                panic!("/weighted should forward");
            };
            let ep = fw.pool.as_ref().unwrap().select().unwrap().to_string();
            match ep.as_str() {
                "10.0.1.1:8443" => {
                    assert_eq!(
                        fw.backend_tls.as_ref().unwrap().hostname.as_ref(),
                        "a.internal"
                    );
                    saw_a = true;
                }
                "10.0.3.1:8443" => {
                    assert!(fw.backend_tls.is_none());
                    saw_c = true;
                }
                other => panic!("unexpected weighted endpoint {other}"),
            }
        }
        assert!(
            saw_a && saw_c,
            "weighted route must select both ns-a and ns-c with matching pool and TLS"
        );
    }

    #[tokio::test]
    async fn mirror_request_enforces_backend_tls_policy_and_suppresses_invalid_without_blocking_primary()
     {
        use crate::router::{BackendTlsEntry, BackendTlsInfo};
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        // Build CA + leaf certificate for `mirror.internal`.
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let mut leaf_params = CertificateParams::new(vec!["mirror.internal".to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

        let server_tls_cfg = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_tls_cfg));

        // Listener 1: TLS mirror backend with valid BackendTLSPolicy (`mirror.internal`).
        let valid_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let valid_tls_addr = valid_tls_listener.local_addr().unwrap();

        // Listener 2: Mirror backend with INVALID BackendTLSPolicy (must never be dialed).
        let invalid_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let invalid_tls_addr = invalid_tls_listener.local_addr().unwrap();

        // Listener 3: TLS mirror backend whose BackendTLSPolicy expects `wrong.internal` (handshake must fail; no plaintext).
        let mismatch_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mismatch_tls_addr = mismatch_tls_listener.local_addr().unwrap();

        let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
        route.service_namespace = Arc::from("ns-app");
        route.service_name = Arc::from("primary");
        route.port = 8080;
        route.mirror_backends = vec![
            crate::router::MirrorTarget {
                service_namespace: Arc::from("ns-tls-ok"),
                service_name: Arc::from("mirror-svc"),
                port: valid_tls_addr.port(),
                numerator: 100,
                denominator: 100,
            },
            crate::router::MirrorTarget {
                service_namespace: Arc::from("ns-tls-invalid"),
                service_name: Arc::from("mirror-svc"),
                port: invalid_tls_addr.port(),
                numerator: 100,
                denominator: 100,
            },
            crate::router::MirrorTarget {
                service_namespace: Arc::from("ns-tls-mismatch"),
                service_name: Arc::from("mirror-svc"),
                port: mismatch_tls_addr.port(),
                numerator: 100,
                denominator: 100,
            },
        ];

        let host_routes = HostRoutes {
            exact_map: HashMap::new(),
            rules: vec![route],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([("app.example.com".to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("ns-app"), Arc::from("primary"), 8080),
            Arc::new(Pool::new(["10.0.0.1:8080".parse().unwrap()])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("ns-tls-ok"),
                Arc::from("mirror-svc"),
                valid_tls_addr.port(),
            ),
            Arc::new(Pool::new([valid_tls_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("ns-tls-invalid"),
                Arc::from("mirror-svc"),
                invalid_tls_addr.port(),
            ),
            Arc::new(Pool::new([invalid_tls_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("ns-tls-mismatch"),
                Arc::from("mirror-svc"),
                mismatch_tls_addr.port(),
            ),
            Arc::new(Pool::new([mismatch_tls_addr])),
        );

        let ca_der = ca_cert.der().to_vec();
        snap.backend_tls.insert(
            (
                Arc::from("ns-tls-ok"),
                Arc::from("mirror-svc"),
                valid_tls_addr.port(),
            ),
            BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
                ca_certs_der: Arc::new(vec![ca_der.clone()]),
                hostname: Arc::from("mirror.internal"),
                subject_alt_names: Arc::new(vec![]),
                stack: Default::default(),
            })),
        );
        snap.backend_tls.insert(
            (
                Arc::from("ns-tls-invalid"),
                Arc::from("mirror-svc"),
                invalid_tls_addr.port(),
            ),
            BackendTlsEntry::Invalid(Arc::from("missing ca.crt")),
        );
        snap.backend_tls.insert(
            (
                Arc::from("ns-tls-mismatch"),
                Arc::from("mirror-svc"),
                mismatch_tls_addr.port(),
            ),
            BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
                ca_certs_der: Arc::new(vec![ca_der]),
                hostname: Arc::from("wrong.internal"),
                subject_alt_names: Arc::new(vec![]),
                stack: Default::default(),
            })),
        );

        // Primary request must still plan cleanly to Forward even though one mirror is invalid.
        let headers = HeaderMap::new();
        let Plan::Forward(fwd) = plan_request(
            &snap,
            request_facts(&headers, "/tls-mirror", false),
            metrics(),
        )
        .await
        else {
            panic!("primary request must proceed even when a mirror has invalid TLS policy");
        };
        assert_eq!(fwd.service_name.as_ref(), "primary");
        mirror_buffered(&fwd.mirrors, &Bytes::new(), None, metrics());

        // 1. Valid TLS mirror completes verified TLS handshake and delivers the HTTP/1.1 request over TLS.
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(2), valid_tls_listener.accept())
            .await
            .expect("valid TLS mirror should connect")
            .unwrap();
        let mut tls_stream = tokio::time::timeout(Duration::from_secs(2), acceptor.accept(tcp))
            .await
            .expect("TLS accept should complete")
            .expect("mirror client must speak verified TLS, not plaintext");
        let mut buf = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), tls_stream.read_to_end(&mut buf)).await;
        let req_text = String::from_utf8_lossy(&buf);
        assert!(
            req_text.starts_with("GET /tls-mirror HTTP/1.1\r\n"),
            "expected HTTP/1.1 request over TLS, got {req_text:?}"
        );

        // 2. Invalid BackendTLSPolicy mirror is suppressed before connecting.
        assert!(
            tokio::time::timeout(Duration::from_millis(150), invalid_tls_listener.accept())
                .await
                .is_err(),
            "mirror with invalid BackendTLSPolicy must be suppressed without connecting"
        );

        // 3. Hostname-mismatched TLS mirror fails handshake and never sends plaintext.
        let (mismatch_tcp, _) =
            tokio::time::timeout(Duration::from_secs(2), mismatch_tls_listener.accept())
                .await
                .expect("mismatch TLS mirror connects before handshake")
                .unwrap();
        let handshake = tokio::time::timeout(Duration::from_secs(2), acceptor.accept(mismatch_tcp))
            .await
            .expect("handshake should finish");
        match handshake {
            Err(_) => {} // Client rejected server certificate during handshake.
            Ok(mut s) => {
                // Server may finish its side before client alert arrives; no HTTP request bytes may be sent.
                let mut mismatch_buf = Vec::new();
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    s.read_to_end(&mut mismatch_buf),
                )
                .await;
                assert!(
                    mismatch_buf.is_empty(),
                    "hostname-mismatched mirror must never transmit request bytes, got {:?}",
                    String::from_utf8_lossy(&mismatch_buf)
                );
            }
        }
    }

    #[tokio::test]
    async fn mirror_request_deadline_cancels_stalled_tls_handshake_and_releases_permit() {
        use crate::router::{BackendTlsEntry, BackendTlsInfo};
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        // Stalled backend: accepts TCP connection and never completes TLS handshake.
        let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_listener.local_addr().unwrap();

        let mut snap = ProxySnapshot::default();
        snap.namespaced_lbs.insert(
            (
                Arc::from("ns-stall"),
                Arc::from("mirror-stall"),
                stalled_addr.port(),
            ),
            Arc::new(Pool::new([stalled_addr])),
        );
        snap.backend_tls.insert(
            (
                Arc::from("ns-stall"),
                Arc::from("mirror-stall"),
                stalled_addr.port(),
            ),
            BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
                ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
                hostname: Arc::from("stall.internal"),
                subject_alt_names: Arc::new(vec![]),
                stack: Default::default(),
            })),
        );

        let target = MirrorTarget {
            service_namespace: Arc::from("ns-stall"),
            service_name: Arc::from("mirror-stall"),
            port: stalled_addr.port(),
            numerator: 100,
            denominator: 100,
        };
        let mut mirrors = select_mirrors(
            &[target],
            "GET",
            "/stalled",
            "app.example.com",
            &HeaderMap::new(),
            &snap,
            metrics(),
        );
        mirrors[0].limits.step = Duration::from_millis(80);
        let mut feed = mirror_stream(&mirrors, Some(0), metrics());
        let handle = feed.targets.remove(0).task;

        // Server accepts TCP and intentionally stalls without replying with ServerHello.
        let (mut server_stream, _) =
            tokio::time::timeout(Duration::from_secs(2), stalled_listener.accept())
                .await
                .expect("mirror should open TCP connection")
                .unwrap();

        // Read ClientHello bytes, then wait for EOF proving the client dropped the stream on timeout.
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut closed = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), server_stream.read(&mut buf))
                .await
            {
                Ok(Ok(0)) => {
                    closed = true;
                    break;
                }
                Ok(Ok(_)) => continue, // drained ClientHello bytes; keep waiting for EOF
                Ok(Err(_)) => {
                    closed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        assert!(
            closed,
            "stalled mirror TLS handshake must drop the TCP stream at its deadline"
        );

        // Awaiting the spawned task deterministically proves the task exited cleanly
        // and released its slot.
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("stalled mirror task must exit promptly after deadline")
            .expect("stalled mirror task must not panic");
    }

    #[tokio::test]
    async fn apply_config_caches_mirror_tls_client_config_per_snapshot() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, BackendTlsConfig, CompiledConfig, MirrorBackend,
            PathRule, RouteConfig,
        };
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();

        let config = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_namespace: "ns-app".into(),
                service_name: "primary".into(),
                port: 8080,
                protocol: "HTTP".into(),
                listener_port: 80,
                mirror_backends: vec![MirrorBackend {
                    service_namespace: "ns-mirror".into(),
                    service_name: "shadow".into(),
                    port: 8443,
                    numerator: 100,
                    denominator: 100,
                }],
                ..Default::default()
            }],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns-app".into(),
                    service_name: "primary".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.1".into(),
                        port: 8080,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: ca_pem.clone(),
                        hostname: "primary.internal".into(),
                        subject_alt_names: vec![],
                        invalid: false,
                    }),
                    service_exists: true,
                },
                BackendGroup {
                    service_namespace: "ns-mirror".into(),
                    service_name: "shadow".into(),
                    port: 8443,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.2".into(),
                        port: 8443,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: ca_pem,
                        hostname: "shadow.internal".into(),
                        subject_alt_names: vec![],
                        invalid: false,
                    }),
                    service_exists: true,
                },
            ],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();

        // Mirror target TLS ClientConfig is prebuilt once per snapshot and reused via Arc::ptr_eq.
        let cfg1 = snap
            .lookup_mirror_tls_config("ns-mirror", "shadow", 8443)
            .expect("apply_config must prebuild mirror TLS ClientConfig")
            .expect("valid mirror TLS config");
        let cfg2 = snap
            .lookup_mirror_tls_config("ns-mirror", "shadow", 8443)
            .expect("second lookup must hit snapshot cache")
            .expect("valid mirror TLS config");
        let (raw1, _) = cfg1.for_dial();
        let (raw2, _) = cfg2.for_dial();
        assert!(
            Arc::ptr_eq(&raw1, &raw2),
            "mirror TLS ClientConfig must be reused per snapshot"
        );
        assert_eq!(raw1.alpn_protocols, vec![b"http/1.1".to_vec()]);
        // Non-mirror backends do not populate mirror_tls_configs unnecessarily.
        assert!(
            snap.lookup_mirror_tls_config("ns-app", "primary", 8080)
                .is_none()
        );
    }

    #[tokio::test]
    async fn grpc_route_plan_carries_rule_and_per_backend_header_mutations() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, HeaderMutation, PathRule, RouteConfig,
            WeightedBackend,
        };
        use std::collections::HashMap as StdHashMap;

        let config = CompiledConfig {
            routes: vec![
                RouteConfig {
                    host: "grpc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/pkg.Echo/RuleMod".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "grpc-v1".into(),
                    port: 8080,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    request_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Header-Set".into(), "set-val".into())]),
                        add: StdHashMap::from([("X-Header-Add".into(), "add-val".into())]),
                        remove: vec!["X-Header-Remove".into()],
                    }),
                    response_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Resp-Set".into(), "resp-val".into())]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                RouteConfig {
                    host: "grpc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/pkg.Echo/BackendMod".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "grpc-v2".into(),
                    port: 8080,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    request_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Rule-Also".into(), "rule".into())]),
                        ..Default::default()
                    }),
                    response_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Rule-Resp".into(), "rule-resp".into())]),
                        ..Default::default()
                    }),
                    weighted_backends: vec![
                        WeightedBackend {
                            service_namespace: "ns".into(),
                            service_name: "grpc-v2".into(),
                            port: 8080,
                            weight: 1,
                            request_headers: Some(HeaderMutation {
                                add: StdHashMap::from([("X-Backend-Only".into(), "v2".into())]),
                                ..Default::default()
                            }),
                            response_headers: Some(HeaderMutation {
                                set: StdHashMap::from([(
                                    "X-Backend-Resp".into(),
                                    "from-v2".into(),
                                )]),
                                ..Default::default()
                            }),
                            unresolved_filter: false,
                            url_rewrite: None,
                        },
                        WeightedBackend {
                            service_namespace: "ns".into(),
                            service_name: "grpc-v3".into(),
                            port: 8080,
                            weight: 1,
                            request_headers: Some(HeaderMutation {
                                add: StdHashMap::from([("X-Other-Backend".into(), "v3".into())]),
                                ..Default::default()
                            }),
                            response_headers: None,
                            unresolved_filter: false,
                            url_rewrite: None,
                        },
                    ],
                    ..Default::default()
                },
                // Single backend carrying only a per-backend ResponseHeaderModifier.
                RouteConfig {
                    host: "grpc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/pkg.Echo/SingleBackendRespOnly".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "grpc-v2".into(),
                    port: 8080,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "grpc-v2".into(),
                        port: 8080,
                        weight: 1,
                        request_headers: None,
                        response_headers: Some(HeaderMutation {
                            set: StdHashMap::from([("X-Only-Backend-Resp".into(), "ok".into())]),
                            ..Default::default()
                        }),
                        unresolved_filter: false,
                        url_rewrite: None,
                    }],
                    ..Default::default()
                },
            ],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "grpc-v1".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.1".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "grpc-v2".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.2".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "grpc-v3".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.3".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = metrics();

        // Rule-level request + response header modifiers on a GRPC route.
        let mut req_headers = HeaderMap::new();
        req_headers.insert("x-header-set", HeaderValue::from_static("original"));
        req_headers.insert("x-header-add", HeaderValue::from_static("existing"));
        req_headers.insert("x-header-remove", HeaderValue::from_static("bye"));
        req_headers.insert("some-other-header", HeaderValue::from_static("keep"));

        let plan = plan_request(
            &snap,
            RequestFacts {
                host: "grpc.example.com",
                path: "/pkg.Echo/RuleMod",
                path_and_query: "/pkg.Echo/RuleMod",
                query: None,
                method: "POST",
                headers: &req_headers,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await;
        let Plan::Forward(fwd) = plan else {
            panic!("expected Forward plan for gRPC route");
        };
        assert_eq!(fwd.protocol, BackendProtocol::Grpc);
        assert_eq!(fwd.service_name.as_ref(), "grpc-v1");

        fwd.request_headers.apply(&mut req_headers);
        assert_eq!(
            req_headers.get("x-header-set").unwrap().as_bytes(),
            b"set-val"
        );
        assert_eq!(
            req_headers.get("x-header-add").unwrap().as_bytes(),
            b"existing,add-val"
        );
        assert!(req_headers.get("x-header-remove").is_none());
        assert_eq!(
            req_headers.get("some-other-header").unwrap().as_bytes(),
            b"keep"
        );

        let mut resp_headers = HeaderMap::new();
        fwd.response_headers.apply(&mut resp_headers);
        assert_eq!(
            resp_headers.get("x-resp-set").unwrap().as_bytes(),
            b"resp-val"
        );

        // Per-backend request + response header modifiers combined with rule-level
        // header modifiers on a GRPC route (both backends weighted 1).
        crate::choice::reset_position();
        let empty_hdrs = HeaderMap::new();

        // Selection 1 -> grpc-v2: receives rule + grpc-v2 headers, never grpc-v3 headers.
        let plan2a = plan_request(
            &snap,
            RequestFacts {
                host: "grpc.example.com",
                path: "/pkg.Echo/BackendMod",
                path_and_query: "/pkg.Echo/BackendMod",
                query: None,
                method: "POST",
                headers: &empty_hdrs,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await;
        let Plan::Forward(fwd2a) = plan2a else {
            panic!("expected Forward plan for grpc-v2");
        };
        assert_eq!(fwd2a.protocol, BackendProtocol::Grpc);
        assert_eq!(fwd2a.service_name.as_ref(), "grpc-v2");
        let mut req_a = HeaderMap::new();
        fwd2a.request_headers.apply(&mut req_a);
        assert_eq!(req_a.get("x-rule-also").unwrap().as_bytes(), b"rule");
        assert_eq!(req_a.get("x-backend-only").unwrap().as_bytes(), b"v2");
        assert!(req_a.get("x-other-backend").is_none());
        let mut resp_a = HeaderMap::new();
        fwd2a.response_headers.apply(&mut resp_a);
        assert_eq!(resp_a.get("x-rule-resp").unwrap().as_bytes(), b"rule-resp");
        assert_eq!(resp_a.get("x-backend-resp").unwrap().as_bytes(), b"from-v2");

        // Selection 2 -> grpc-v3: receives rule + grpc-v3 headers, never grpc-v2 headers.
        let plan2b = plan_request(
            &snap,
            RequestFacts {
                host: "grpc.example.com",
                path: "/pkg.Echo/BackendMod",
                path_and_query: "/pkg.Echo/BackendMod",
                query: None,
                method: "POST",
                headers: &empty_hdrs,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await;
        let Plan::Forward(fwd2b) = plan2b else {
            panic!("expected Forward plan for grpc-v3");
        };
        assert_eq!(fwd2b.service_name.as_ref(), "grpc-v3");
        let mut req_b = HeaderMap::new();
        fwd2b.request_headers.apply(&mut req_b);
        assert_eq!(req_b.get("x-rule-also").unwrap().as_bytes(), b"rule");
        assert_eq!(req_b.get("x-other-backend").unwrap().as_bytes(), b"v3");
        assert!(req_b.get("x-backend-only").is_none());
        let mut resp_b = HeaderMap::new();
        fwd2b.response_headers.apply(&mut resp_b);
        assert_eq!(resp_b.get("x-rule-resp").unwrap().as_bytes(), b"rule-resp");
        assert!(resp_b.get("x-backend-resp").is_none());

        // Single-backend gRPC route where ResponseHeaderModifier lives solely on the backend.
        let plan_single = plan_request(
            &snap,
            RequestFacts {
                host: "grpc.example.com",
                path: "/pkg.Echo/SingleBackendRespOnly",
                path_and_query: "/pkg.Echo/SingleBackendRespOnly",
                query: None,
                method: "POST",
                headers: &empty_hdrs,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await;
        let Plan::Forward(fwd_single) = plan_single else {
            panic!("expected Forward plan for SingleBackendRespOnly");
        };
        let mut single_resp = HeaderMap::new();
        fwd_single.response_headers.apply(&mut single_resp);
        assert_eq!(
            single_resp.get("x-only-backend-resp").unwrap().as_bytes(),
            b"ok"
        );
    }

    #[test]
    fn header_mutations_with_then_chains_rule_and_backend_stages_in_order() {
        let mut chained = HeaderMutations {
            remove: Arc::new(vec![HeaderName::from_static("x-rule-rm")]),
            set: Arc::new(vec![
                (
                    HeaderName::from_static("x-rule-only"),
                    HeaderValue::from_static("r"),
                ),
                (
                    HeaderName::from_static("x-override"),
                    HeaderValue::from_static("rule"),
                ),
                (
                    HeaderName::from_static("x-backend-rm"),
                    HeaderValue::from_static("temp"),
                ),
            ]),
            add: Arc::new(vec![(
                HeaderName::from_static("x-chain"),
                HeaderValue::from_static("rule"),
            )]),
            then: None,
        }
        .with_then(HeaderMutationSet {
            remove: Arc::new(vec![HeaderName::from_static("x-backend-rm")]),
            set: Arc::new(vec![
                (
                    HeaderName::from_static("x-override"),
                    HeaderValue::from_static("backend"),
                ),
                (
                    HeaderName::from_static("x-rule-rm"),
                    HeaderValue::from_static("restored"),
                ),
            ]),
            add: Arc::new(vec![
                (
                    HeaderName::from_static("x-chain"),
                    HeaderValue::from_static("backend"),
                ),
                (
                    HeaderName::from_static("x-backend-only"),
                    HeaderValue::from_static("b"),
                ),
            ]),
        });

        let mut h = HeaderMap::new();
        h.insert("x-rule-rm", HeaderValue::from_static("initial"));
        h.insert("x-chain", HeaderValue::from_static("client"));
        chained.apply(&mut h);

        assert_eq!(h.get("x-rule-only").unwrap(), "r");
        assert_eq!(h.get("x-backend-only").unwrap(), "b");
        assert_eq!(h.get("x-override").unwrap(), "backend");
        assert_eq!(h.get("x-chain").unwrap(), "client,rule,backend");
        assert!(h.get("x-backend-rm").is_none());
        assert_eq!(h.get("x-rule-rm").unwrap(), "restored");

        // When first stage is empty, with_then promotes second stage directly.
        chained = HeaderMutations::default().with_then(HeaderMutationSet {
            set: Arc::new(vec![(
                HeaderName::from_static("x-b"),
                HeaderValue::from_static("1"),
            )]),
            ..Default::default()
        });
        assert!(chained.then.is_none());
        let mut h2 = HeaderMap::new();
        chained.apply(&mut h2);
        assert_eq!(h2.get("x-b").unwrap(), "1");
    }

    fn assert_grpc_unavailable(reply: &Reply) {
        assert_eq!(reply.status, 200);
        assert!(reply.body.is_empty());
        assert!(
            reply
                .headers
                .iter()
                .any(|(k, v)| k == http::header::CONTENT_TYPE && v == "application/grpc"),
            "expected application/grpc content-type, got {:?}",
            reply.headers
        );
        assert!(
            reply
                .headers
                .iter()
                .any(|(k, v)| k.as_str() == "grpc-status" && v == "14"),
            "expected grpc-status: 14, got {:?}",
            reply.headers
        );
    }

    #[tokio::test]
    async fn unresolved_extension_ref_returns_error_while_sibling_forwards() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, HeaderMutation, PathRule, RouteConfig,
            WeightedBackend,
        };
        use std::collections::HashMap as StdHashMap;

        let config = CompiledConfig {
            routes: vec![
                // Non-gRPC empty target must still return HTTP 500
                RouteConfig {
                    host: "http.example.com".into(),
                    paths: vec![PathRule {
                        path: "/broken".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: String::new(),
                    service_name: String::new(),
                    port: 0,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                // Broken gRPC rule (unresolved ExtensionRef compiled with unresolved_filter: true)
                RouteConfig {
                    host: "grpc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/pkg.Echo/Broken".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: String::new(),
                    service_name: String::new(),
                    port: 0,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    unresolved_filter: true,
                    ..Default::default()
                },
                // Healthy sibling rule
                RouteConfig {
                    host: "grpc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/pkg.Echo/Healthy".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "grpc-ok".into(),
                    port: 8080,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    request_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Ok".into(), "yes".into())]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                // Weighted split: one backend with unresolved ExtensionRef (HTTP 500) + one valid backend
                RouteConfig {
                    host: "grpc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/pkg.Echo/Split".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: String::new(),
                    service_name: String::new(),
                    port: 0,
                    protocol: "GRPC".into(),
                    listener_port: 80,
                    weighted_backends: vec![
                        WeightedBackend {
                            service_namespace: String::new(),
                            service_name: String::new(),
                            port: 0,
                            weight: 1,
                            request_headers: None,
                            response_headers: None,
                            unresolved_filter: true,
                            url_rewrite: None,
                        },
                        WeightedBackend {
                            service_namespace: "ns".into(),
                            service_name: "grpc-ok".into(),
                            port: 8080,
                            weight: 1,
                            request_headers: None,
                            response_headers: None,
                            unresolved_filter: false,
                            url_rewrite: None,
                        },
                    ],
                    ..Default::default()
                },
            ],
            backends: vec![BackendGroup {
                service_namespace: "ns".into(),
                service_name: "grpc-ok".into(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.9".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = metrics();
        let hdrs = HeaderMap::new();

        match plan_request(
            &snap,
            RequestFacts {
                host: "http.example.com",
                path: "/broken",
                path_and_query: "/broken",
                query: None,
                method: "GET",
                headers: &hdrs,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                assert_eq!(reply.status, 500)
            }
            Plan::Forward(_) => panic!("broken HTTP route must return 500"),
        }

        match plan_request(
            &snap,
            RequestFacts {
                host: "grpc.example.com",
                path: "/pkg.Echo/Broken",
                path_and_query: "/pkg.Echo/Broken",
                query: None,
                method: "POST",
                headers: &hdrs,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                assert!(
                    (400..600).contains(&reply.status),
                    "unresolved ExtensionRef must return HTTP 4xx/5xx error, got {}",
                    reply.status
                );
                assert_eq!(reply.status, 500);
            }
            Plan::Forward(_) => panic!("unresolved ExtensionRef gRPC rule must return HTTP 500"),
        }

        match plan_request(
            &snap,
            RequestFacts {
                host: "grpc.example.com",
                path: "/pkg.Echo/Healthy",
                path_and_query: "/pkg.Echo/Healthy",
                query: None,
                method: "POST",
                headers: &hdrs,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Forward(fwd) => {
                assert_eq!(fwd.service_name.as_ref(), "grpc-ok");
                let mut h = HeaderMap::new();
                fwd.request_headers.apply(&mut h);
                assert_eq!(h.get("x-ok").unwrap().as_bytes(), b"yes");
            }
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                panic!("sibling healthy rule must forward, got {}", r.status)
            }
        }

        let mut error_500_count = 0usize;
        let mut forward_count = 0usize;
        for _ in 0..2 {
            match plan_request(
                &snap,
                RequestFacts {
                    host: "grpc.example.com",
                    path: "/pkg.Echo/Split",
                    path_and_query: "/pkg.Echo/Split",
                    query: None,
                    method: "POST",
                    headers: &hdrs,
                    local_port: 80,
                    socket_is_tls: false,
                    sni: None,
                    peer_ip: None,
                },
                metrics,
            )
            .await
            {
                Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                    assert!(
                        (400..600).contains(&reply.status),
                        "backend unresolved ExtensionRef must return HTTP 4xx/5xx error, got {}",
                        reply.status
                    );
                    assert_eq!(reply.status, 500);
                    error_500_count += 1;
                }
                Plan::Forward(fwd) => {
                    assert_eq!(fwd.service_name.as_ref(), "grpc-ok");
                    forward_count += 1;
                }
            }
        }
        assert_eq!(error_500_count, 1);
        assert_eq!(forward_count, 1);
    }

    #[tokio::test]
    async fn grpc_invalid_backend_equal_weight_returns_unavailable_for_invalid_share_and_forwards_healthy_share()
     {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, PathRule, RouteConfig, WeightedBackend,
        };

        let config = CompiledConfig {
            routes: vec![RouteConfig {
                host: "grpc.example.com".into(),
                paths: vec![PathRule {
                    path: "/pkg.Echo/Echo".into(),
                    match_type: "Prefix".into(),
                }],
                service_namespace: "ns".into(),
                service_name: "grpc-ok".into(),
                port: 8080,
                protocol: "GRPC".into(),
                listener_port: 80,
                weighted_backends: vec![
                    WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "grpc-ok".into(),
                        port: 8080,
                        weight: 1,
                        request_headers: None,
                        response_headers: None,
                        unresolved_filter: false,
                        url_rewrite: None,
                    },
                    WeightedBackend {
                        service_namespace: String::new(),
                        service_name: String::new(),
                        port: 0,
                        weight: 1,
                        request_headers: None,
                        response_headers: None,
                        unresolved_filter: false,
                        url_rewrite: None,
                    },
                ],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "ns".into(),
                service_name: "grpc-ok".into(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.9".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = metrics();
        let hdrs = HeaderMap::new();

        let mut unavailable_count = 0usize;
        let mut forward_count = 0usize;
        for _ in 0..2 {
            match plan_request(
                &snap,
                RequestFacts {
                    host: "grpc.example.com",
                    path: "/pkg.Echo/Echo",
                    path_and_query: "/pkg.Echo/Echo",
                    query: None,
                    method: "POST",
                    headers: &hdrs,
                    local_port: 80,
                    socket_is_tls: false,
                    sni: None,
                    peer_ip: None,
                },
                metrics,
            )
            .await
            {
                Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                    assert_grpc_unavailable(&reply);
                    unavailable_count += 1;
                }
                Plan::Forward(fwd) => {
                    assert_eq!(fwd.service_name.as_ref(), "grpc-ok");
                    assert_eq!(fwd.protocol, BackendProtocol::Grpc);
                    forward_count += 1;
                }
            }
        }
        assert_eq!(unavailable_count, 1);
        assert_eq!(forward_count, 1);
    }

    #[tokio::test]
    async fn grpc_weighted_backends_distinguish_invalid_backend_unresolved_filter_and_healthy_target()
     {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, PathRule, RouteConfig, WeightedBackend,
        };

        let config = CompiledConfig {
            routes: vec![RouteConfig {
                host: "grpc.example.com".into(),
                paths: vec![PathRule {
                    path: "/pkg.Echo/TriSplit".into(),
                    match_type: "Prefix".into(),
                }],
                service_namespace: "ns".into(),
                service_name: "grpc-ok".into(),
                port: 8080,
                protocol: "GRPC".into(),
                listener_port: 80,
                weighted_backends: vec![
                    WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "grpc-ok".into(),
                        port: 8080,
                        weight: 1,
                        request_headers: None,
                        response_headers: None,
                        unresolved_filter: false,
                        url_rewrite: None,
                    },
                    WeightedBackend {
                        service_namespace: String::new(),
                        service_name: String::new(),
                        port: 0,
                        weight: 1,
                        request_headers: None,
                        response_headers: None,
                        unresolved_filter: false,
                        url_rewrite: None,
                    },
                    WeightedBackend {
                        // Even if a backend carries an unresolved custom filter, HTTP 500 wins.
                        service_namespace: "ns".into(),
                        service_name: "grpc-ok".into(),
                        port: 8080,
                        weight: 1,
                        request_headers: None,
                        response_headers: None,
                        unresolved_filter: true,
                        url_rewrite: None,
                    },
                ],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "ns".into(),
                service_name: "grpc-ok".into(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.9".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = metrics();
        let hdrs = HeaderMap::new();

        let mut forward_count = 0usize;
        let mut unavailable_count = 0usize;
        let mut http_500_count = 0usize;
        for _ in 0..3 {
            match plan_request(
                &snap,
                RequestFacts {
                    host: "grpc.example.com",
                    path: "/pkg.Echo/TriSplit",
                    path_and_query: "/pkg.Echo/TriSplit",
                    query: None,
                    method: "POST",
                    headers: &hdrs,
                    local_port: 80,
                    socket_is_tls: false,
                    sni: None,
                    peer_ip: None,
                },
                metrics,
            )
            .await
            {
                Plan::Forward(fwd) => {
                    assert_eq!(fwd.service_name.as_ref(), "grpc-ok");
                    forward_count += 1;
                }
                Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. }
                    if reply.status == 500 =>
                {
                    http_500_count += 1;
                }
                Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                    assert_grpc_unavailable(&reply);
                    unavailable_count += 1;
                }
            }
        }
        assert_eq!(forward_count, 1);
        assert_eq!(unavailable_count, 1);
        assert_eq!(http_500_count, 1);
    }

    #[tokio::test]
    async fn hostname_intersection_precedence_and_intra_listener_fallback_preserve_isolation() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, HeaderMatch, PathRule, RouteConfig,
        };

        // Listener 1 (port 80): exact listener `abc.example.com`
        //   - Older wildcard route (`*.example.com`, intersected -> `abc.example.com`)
        //     matching /path/prefix (and even an Exact path rule to verify hostname beats Exact)
        //   - Newer exact route (`abc.example.com`, intersected -> `abc.example.com`)
        //     matching shorter /path + Header-A: A
        // Listener 2 (port 80): catch-all listener `""`
        //   - Catch-all route (`"*"`, / -> catchall-svc): must NOT receive traffic
        //     claimed by Listener 1 even when Listener 1 returns 404 (GatewayHTTPListenerIsolation).
        let config = CompiledConfig {
            routes: vec![
                // Older wildcard route placed FIRST in config array
                RouteConfig {
                    host: "abc.example.com".into(),
                    route_hostname: "*.example.com".into(),
                    paths: vec![PathRule {
                        path: "/path/prefix/longer".into(),
                        match_type: "Exact".into(),
                    }],
                    header_matches: vec![HeaderMatch {
                        name: "Header-B".into(),
                        value: "B".into(),
                        match_type: "Exact".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    listener_hostname: "abc.example.com".into(),
                    ..Default::default()
                },
                // Newer exact route placed SECOND in config array, shorter Prefix /path
                RouteConfig {
                    host: "abc.example.com".into(),
                    route_hostname: "abc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/path".into(),
                        match_type: "Prefix".into(),
                    }],
                    header_matches: vec![HeaderMatch {
                        name: "Header-A".into(),
                        value: "A".into(),
                        match_type: "Exact".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v2".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    listener_hostname: "abc.example.com".into(),
                    ..Default::default()
                },
                // Catch-all listener (`""`) route for isolation check
                RouteConfig {
                    host: "*".into(),
                    route_hostname: "*".into(),
                    paths: vec![PathRule {
                        path: "/".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-catchall".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    listener_hostname: String::new(),
                    ..Default::default()
                },
                // Wildcard listener (`*.example.com`) with gRPC routes
                RouteConfig {
                    host: "*.example.com".into(),
                    route_hostname: "*.com".into(),
                    paths: vec![],
                    service_namespace: "ns".into(),
                    service_name: "grpc-v1".into(),
                    port: 8080,
                    protocol: "GRPC".into(),
                    listener_port: 8080,
                    listener_hostname: "*.example.com".into(),
                    ..Default::default()
                },
                RouteConfig {
                    host: "*.example.com".into(),
                    route_hostname: "*.example.com".into(),
                    paths: vec![],
                    service_namespace: "ns".into(),
                    service_name: "grpc-v2".into(),
                    port: 8080,
                    protocol: "GRPC".into(),
                    listener_port: 8080,
                    listener_hostname: "*.example.com".into(),
                    ..Default::default()
                },
            ],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.1".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-v2".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.2".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-catchall".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.3".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "grpc-v1".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.4".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "grpc-v2".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.5".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = metrics();

        // Both Header-A and Header-B present: exact route (svc-v2) beats wildcard Exact-path route (svc-v1)
        let mut h_both = HeaderMap::new();
        h_both.insert("header-a", HeaderValue::from_static("A"));
        h_both.insert("header-b", HeaderValue::from_static("B"));
        match plan_request(
            &snap,
            RequestFacts {
                host: "abc.example.com",
                path: "/path/prefix/longer",
                path_and_query: "/path/prefix/longer",
                query: None,
                method: "GET",
                headers: &h_both,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Forward(fwd) => assert_eq!(fwd.service_name.as_ref(), "svc-v2"),
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                panic!("expected svc-v2, got {}", r.status)
            }
        }

        // Only Header-B present: falls through within same listener to wildcard route (svc-v1)
        let mut h_b = HeaderMap::new();
        h_b.insert("header-b", HeaderValue::from_static("B"));
        match plan_request(
            &snap,
            RequestFacts {
                host: "abc.example.com",
                path: "/path/prefix/longer",
                path_and_query: "/path/prefix/longer",
                query: None,
                method: "GET",
                headers: &h_b,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Forward(fwd) => assert_eq!(fwd.service_name.as_ref(), "svc-v1"),
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                panic!("expected svc-v1, got {}", r.status)
            }
        }

        // Listener isolation: unmatched request on abc.example.com returns 404, never leaks to svc-catchall
        let empty = HeaderMap::new();
        match plan_request(
            &snap,
            RequestFacts {
                host: "abc.example.com",
                path: "/unmatched",
                path_and_query: "/unmatched",
                query: None,
                method: "GET",
                headers: &empty,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
                assert_eq!(reply.status, 404)
            }
            Plan::Forward(fwd) => panic!(
                "GatewayHTTPListenerIsolation violated: leaked to {}",
                fwd.service_name
            ),
        }

        // gRPC: more specific wildcard `*.example.com` beats older less specific `*.com`
        match plan_request(
            &snap,
            RequestFacts {
                host: "abc.example.com",
                path: "/pkg.Echo/Call",
                path_and_query: "/pkg.Echo/Call",
                query: None,
                method: "POST",
                headers: &empty,
                local_port: 8080,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            },
            metrics,
        )
        .await
        {
            Plan::Forward(fwd) => assert_eq!(fwd.service_name.as_ref(), "grpc-v2"),
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                panic!("expected grpc-v2, got {}", r.status)
            }
        }
    }

    #[test]
    fn routing_host_is_one_name_for_every_spelling_of_a_host() {
        for spelling in [
            "app.example.com",
            "APP.example.com",
            "App.Example.Com:8080",
            "app.example.com.",
            "app.example.com.:80",
            "app.example.com:",
        ] {
            assert_eq!(
                routing_host(spelling).as_deref(),
                Some("app.example.com"),
                "{spelling}"
            );
        }
        assert_eq!(
            routing_host("[2001:DB8::1]:80").as_deref(),
            Some("[2001:db8::1]")
        );
        assert_eq!(routing_host("10.0.0.1:80").as_deref(), Some("10.0.0.1"));
        assert_eq!(routing_host("my_app").as_deref(), Some("my_app"));
        assert_eq!(routing_host("").as_deref(), Some(""));
    }

    #[test]
    fn routing_host_refuses_what_a_host_field_may_not_hold() {
        for invalid in [
            // More than a host and a port.
            "app.example.com/",
            "a, b",
            "app example.com",
            "user@app.example.com",
            "app.example.com:x@other.example.com",
            "app.example.com:80@other.example.com",
            // Not a port.
            "app.example.com:abc",
            "app.example.com:+80",
            "app.example.com:80:80",
            "app.example.com:65536",
            // Not a name.
            ".",
            ":80",
            ".:80",
            "app.example.com..",
            "app..example.com",
            ".example.com",
            "%61pp.example.com",
            "*.example.com",
            // Not an IP literal.
            "[::1",
            "[::1]x",
            "[::1]80",
            "[::1]:x",
            "[]",
            "[@]",
            "[app.example.com]",
            "[10.0.0.1]",
            "a[b]",
            "2001:db8::1",
        ] {
            assert_eq!(routing_host(invalid), None, "{invalid}");
        }
    }

    /// A listener claims its hostname whether or not it has a route: requests
    /// for it must not reach the routes of a less specific listener on the port
    /// (GatewayHTTPListenerIsolation).
    #[tokio::test]
    async fn a_listener_without_routes_keeps_its_hostname_from_less_specific_listeners() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, Listener, PathRule, RouteConfig,
        };

        let listener = |name: &str, hostname: &str, protocol: &str, port: u32| Listener {
            name: name.into(),
            hostname: hostname.into(),
            protocol: protocol.into(),
            port,
            ..Default::default()
        };
        // A route of the wildcard listener, for a hostname that the route and
        // that listener have in common.
        let route = |host: &str, port: u32| RouteConfig {
            host: host.into(),
            route_hostname: host.into(),
            paths: vec![PathRule {
                path: "/".into(),
                match_type: "Prefix".into(),
            }],
            service_namespace: "tenant".into(),
            service_name: "tenant-svc".into(),
            port: 8080,
            protocol: "HTTP".into(),
            listener_name: "wildcard".into(),
            listener_port: port,
            listener_hostname: "*.example.com".into(),
            ..Default::default()
        };
        let config = CompiledConfig {
            listeners: vec![
                listener("owner", "app.example.com", "HTTP", 80),
                listener("wildcard", "*.example.com", "HTTP", 80),
                listener("owner", "app.example.com", "HTTPS", 443),
                listener("wildcard", "*.example.com", "HTTPS", 443),
            ],
            routes: vec![
                route("app.example.com", 80),
                route("*.example.com", 80),
                route("app.example.com", 443),
                route("*.example.com", 443),
            ],
            backends: vec![BackendGroup {
                service_namespace: "tenant".into(),
                service_name: "tenant-svc".into(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let headers = HeaderMap::new();

        // `Ok(service)` for a forwarded request, `Err(status)` for a reply.
        let outcome = async |host: &'static str, port: u16, sni: Option<&'static str>| {
            let facts = RequestFacts {
                host,
                path: "/",
                path_and_query: "/",
                query: None,
                method: "GET",
                headers: &headers,
                local_port: port,
                socket_is_tls: port == 443,
                sni,
                peer_ip: None,
            };
            match plan_request(&snap, facts, metrics()).await {
                Plan::Forward(forward) => Ok(forward.service_name.to_string()),
                Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => Err(reply.status),
            }
        };
        let tenant = Ok("tenant-svc".to_string());

        // The wildcard listener serves the other names of its domain.
        assert_eq!(outcome("other.example.com", 80, None).await, tenant);
        assert_eq!(
            outcome("other.example.com", 443, Some("other.example.com")).await,
            tenant
        );
        // The owner's hostname stays with its listener, which has no route.
        assert_eq!(outcome("app.example.com", 80, None).await, Err(404));
        assert_eq!(
            outcome("app.example.com", 443, Some("app.example.com")).await,
            Err(404)
        );
        // A handshake for the wildcard listener does not open the owner's hostname.
        assert_eq!(
            outcome("app.example.com", 443, Some("other.example.com")).await,
            Err(421)
        );
    }

    #[tokio::test]
    async fn backend_ref_url_rewrite_applies_full_prefix_hostname_split_and_fallback() {
        use crate::choice::reset_position;
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, PathRule, RouteConfig, UrlRewriteFilter,
            WeightedBackend,
        };

        let config = CompiledConfig {
            routes: vec![
                // Conformance subcase 1: /full -> ReplaceFullPath /rewritten-full
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/full".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-v1".into(),
                        port: 8080,
                        weight: 1,
                        url_rewrite: Some(UrlRewriteFilter {
                            hostname: String::new(),
                            path: "/rewritten-full".into(),
                            path_type: "ReplaceFullPath".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Conformance subcase 2 + exact + strip "/" edge cases: /prefix -> ReplacePrefixMatch /rewritten-prefix
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/prefix".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-v1".into(),
                        port: 8080,
                        weight: 1,
                        url_rewrite: Some(UrlRewriteFilter {
                            hostname: "backend.internal".into(),
                            path: "/rewritten-prefix".into(),
                            path_type: "ReplacePrefixMatch".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Strip prefix to "/" edge case
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/strip".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-v1".into(),
                        port: 8080,
                        weight: 1,
                        url_rewrite: Some(UrlRewriteFilter {
                            hostname: String::new(),
                            path: "/".into(),
                            path_type: "ReplacePrefixMatch".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Empty replacePrefixMatch ("") edge case
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/strip-empty".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-v1".into(),
                        port: 8080,
                        weight: 1,
                        url_rewrite: Some(UrlRewriteFilter {
                            hostname: String::new(),
                            path: String::new(),
                            path_type: "ReplacePrefixMatch".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Weighted split with distinct per-backend rewrites + rule-level fallback composition
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/split".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    url_rewrite: Some(UrlRewriteFilter {
                        hostname: "rule-fallback.internal".into(),
                        path: "/rule-default".into(),
                        path_type: "ReplaceFullPath".into(),
                    }),
                    weighted_backends: vec![
                        WeightedBackend {
                            service_namespace: "ns".into(),
                            service_name: "svc-v1".into(),
                            port: 8080,
                            weight: 2,
                            // Overrides rule path, keeps rule hostname fallback
                            url_rewrite: Some(UrlRewriteFilter {
                                hostname: String::new(),
                                path: "/v1-prefix".into(),
                                path_type: "ReplacePrefixMatch".into(),
                            }),
                            ..Default::default()
                        },
                        WeightedBackend {
                            service_namespace: "ns".into(),
                            service_name: "svc-v2".into(),
                            port: 8080,
                            weight: 1,
                            // Overrides both hostname and path
                            url_rewrite: Some(UrlRewriteFilter {
                                hostname: "v2.internal".into(),
                                path: "/v2-full".into(),
                                path_type: "ReplaceFullPath".into(),
                            }),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.1".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-v2".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.2".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        reset_position();
        let snap = state.snapshot.load();
        let metrics = metrics();
        let hdrs = HeaderMap::new();

        let plan_for = |path: &str| {
            let snap = &snap;
            let hdrs = &hdrs;
            let p = path.to_string();
            async move {
                match plan_request(
                    snap,
                    RequestFacts {
                        host: "example.com",
                        path: &p,
                        path_and_query: &p,
                        query: None,
                        method: "GET",
                        headers: hdrs,
                        local_port: 80,
                        socket_is_tls: false,
                        sni: None,
                        peer_ip: None,
                    },
                    metrics,
                )
                .await
                {
                    Plan::Forward(fwd) => fwd,
                    Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                        panic!("expected Forward for {p}, got {}", r.status)
                    }
                }
            }
        };

        let fwd = plan_for("/full/original").await;
        assert_eq!(fwd.rewrite_path.as_deref(), Some("/rewritten-full"));
        assert!(fwd.rewrite_hostname.is_none());

        let fwd = plan_for("/prefix/original").await;
        assert_eq!(
            fwd.rewrite_path.as_deref(),
            Some("/rewritten-prefix/original")
        );
        assert_eq!(fwd.rewrite_hostname.as_deref(), Some("backend.internal"));

        let fwd = plan_for("/prefix").await;
        assert_eq!(fwd.rewrite_path.as_deref(), Some("/rewritten-prefix"));

        let fwd = plan_for("/strip/original").await;
        assert_eq!(fwd.rewrite_path.as_deref(), Some("/original"));

        let fwd = plan_for("/strip").await;
        assert_eq!(fwd.rewrite_path.as_deref(), Some("/"));

        let fwd = plan_for("/strip-empty/original").await;
        assert_eq!(fwd.rewrite_path.as_deref(), Some("/original"));

        let fwd = plan_for("/strip-empty").await;
        assert_eq!(fwd.rewrite_path.as_deref(), Some("/"));

        // Weighted split over total_weight = 3 calls
        let mut v1_hits = 0usize;
        let mut v2_hits = 0usize;
        for _ in 0..3 {
            let fwd = plan_for("/split/sub").await;
            match fwd.service_name.as_ref() {
                "svc-v1" => {
                    assert_eq!(fwd.rewrite_path.as_deref(), Some("/v1-prefix/sub"));
                    assert_eq!(
                        fwd.rewrite_hostname.as_deref(),
                        Some("rule-fallback.internal")
                    );
                    v1_hits += 1;
                }
                "svc-v2" => {
                    assert_eq!(fwd.rewrite_path.as_deref(), Some("/v2-full"));
                    assert_eq!(fwd.rewrite_hostname.as_deref(), Some("v2.internal"));
                    v2_hits += 1;
                }
                other => panic!("unexpected backend {other}"),
            }
        }
        assert_eq!(v1_hits, 2);
        assert_eq!(v2_hits, 1);
    }

    #[tokio::test]
    async fn trailing_slash_path_prefix_normalization_in_matching_rewrite_and_precedence() {
        use crate::config_receiver::{ProxyState, apply_config};
        use minkgw_types::{
            BackendEndpoint, BackendGroup, CompiledConfig, HeaderMatch, PathRule, RouteConfig,
            UrlRewriteFilter, WeightedBackend,
        };

        let config = CompiledConfig {
            routes: vec![
                // Configured prefix with trailing '/' and empty ReplacePrefixMatch ("")
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/strip-empty/".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-v1".into(),
                        port: 8080,
                        weight: 1,
                        url_rewrite: Some(UrlRewriteFilter {
                            hostname: String::new(),
                            path: String::new(),
                            path_type: "ReplacePrefixMatch".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Configured prefix with trailing '/' and non-empty ReplacePrefixMatch ("/xyz")
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/foo/".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    weighted_backends: vec![WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-v1".into(),
                        port: 8080,
                        weight: 1,
                        url_rewrite: Some(UrlRewriteFilter {
                            hostname: String::new(),
                            path: "/xyz".into(),
                            path_type: "ReplacePrefixMatch".into(),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                // Precedence tie: "/tie" appears BEFORE "/tie/" and must not lose to "/tie/"'s trailing slash
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/tie".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "example.com".into(),
                    paths: vec![PathRule {
                        path: "/tie/".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v2".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                // Header specificity: "/hdr" + header must beat un-headered "/hdr/"
                RouteConfig {
                    host: "hdr.example.com".into(),
                    paths: vec![PathRule {
                        path: "/hdr/".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v2".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "hdr.example.com".into(),
                    paths: vec![PathRule {
                        path: "/hdr".into(),
                        match_type: "Prefix".into(),
                    }],
                    header_matches: vec![HeaderMatch {
                        name: "x-env".into(),
                        value: "canary".into(),
                        match_type: "Exact".into(),
                    }],
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    protocol: "HTTP".into(),
                    listener_port: 80,
                    ..Default::default()
                },
            ],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-v1".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.1".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
                BackendGroup {
                    service_namespace: "ns".into(),
                    service_name: "svc-v2".into(),
                    port: 8080,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.2".into(),
                        port: 8080,
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let state = ProxyState {
            snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(ProxySnapshot::default())),
            lbs: Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::new())),
            frontend_tls: Arc::new(crate::tls::PortServerConfigs::with_bootstrap_cert().unwrap()),
            l4_config: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::l4_proxy::L4Config::default(),
            )),
        };
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = metrics();
        let empty_hdrs = HeaderMap::new();

        let plan_with = |host: &str, path: &str, headers: &HeaderMap| {
            let snap = &snap;
            let host = host.to_string();
            let path = path.to_string();
            let headers = headers.clone();
            async move {
                plan_request(
                    snap,
                    RequestFacts {
                        host: &host,
                        path: &path,
                        path_and_query: &path,
                        query: None,
                        method: "GET",
                        headers: &headers,
                        local_port: 80,
                        socket_is_tls: false,
                        sni: None,
                        peer_ip: None,
                    },
                    metrics,
                )
                .await
            }
        };

        // 1. /strip-empty/ with replacePrefixMatch ""
        for (req, expected) in [
            ("/strip-empty", "/"),
            ("/strip-empty/", "/"),
            ("/strip-empty/original", "/original"),
        ] {
            match plan_with("example.com", req, &empty_hdrs).await {
                Plan::Forward(fwd) => {
                    assert_eq!(fwd.rewrite_path.as_deref(), Some(expected), "req={req}")
                }
                Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                    panic!("expected Forward for {req}, got {}", r.status)
                }
            }
        }
        match plan_with("example.com", "/strip-empty2", &empty_hdrs).await {
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => assert_eq!(r.status, 404),
            Plan::Forward(_) => panic!("expected 404 for partial segment /strip-empty2"),
        }

        // 2. /foo/ with replacePrefixMatch "/xyz"
        for (req, expected) in [
            ("/foo", "/xyz"),
            ("/foo/", "/xyz/"),
            ("/foo/bar", "/xyz/bar"),
            ("/foo/bar/", "/xyz/bar/"),
        ] {
            match plan_with("example.com", req, &empty_hdrs).await {
                Plan::Forward(fwd) => {
                    assert_eq!(fwd.rewrite_path.as_deref(), Some(expected), "req={req}")
                }
                Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                    panic!("expected Forward for {req}, got {}", r.status)
                }
            }
        }

        // 3. Normalized prefix length keeps /tie ahead of later /tie/ and preserves header precedence
        for req in ["/tie", "/tie/", "/tie/sub"] {
            match plan_with("example.com", req, &empty_hdrs).await {
                Plan::Forward(fwd) => assert_eq!(fwd.service_name.as_ref(), "svc-v1", "req={req}"),
                Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                    panic!("expected Forward for {req}, got {}", r.status)
                }
            }
        }

        let mut canary_hdrs = HeaderMap::new();
        canary_hdrs.insert("x-env", "canary".parse().unwrap());
        match plan_with("hdr.example.com", "/hdr/test", &canary_hdrs).await {
            Plan::Forward(fwd) => assert_eq!(fwd.service_name.as_ref(), "svc-v1"),
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => {
                panic!("expected Forward for /hdr/test, got {}", r.status)
            }
        }
    }

    #[test]
    fn resolve_listener_classifies_misdirected_matched_and_unmatched() {
        let make_tls_bucket = |host: &str, svc: &str| {
            let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
            route.service_name = Arc::from(svc);
            let host_routes = HostRoutes {
                exact_map: HashMap::new(),
                rules: vec![route],
                catch_all: None,
            };
            ListenerBucket {
                listener_hostname: Arc::from(host),
                exact: HashMap::from([(host.to_string(), host_routes)]),
                domain_wildcards: HashMap::new(),
                catch_all: None,
                external_auth_filters: Arc::new(Vec::new()),
            }
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(
            443,
            vec![
                make_tls_bucket("a.example.com", "svc-a"),
                make_tls_bucket("b.example.com", "svc-b"),
            ],
        );

        // Coalesced HTTPS SNI != Host -> 421 Misdirected Request before listener auth/routing.
        assert!(matches!(
            resolve_listener(&snap, 443, true, Some("a.example.com"), "b.example.com"),
            ListenerResolution::Misdirected
        ));

        // Matching SNI and Host resolves to the listener claiming that hostname.
        match resolve_listener(&snap, 443, true, Some("a.example.com"), "a.example.com") {
            ListenerResolution::Matched(b) => {
                assert_eq!(b.listener_hostname.as_ref(), "a.example.com")
            }
            other => panic!(
                "expected Matched(a.example.com), got {:?}",
                matches!(other, ListenerResolution::Misdirected)
            ),
        }

        // Unmatched hostname without catch-all resolves to Unmatched.
        assert!(matches!(
            resolve_listener(&snap, 443, true, None, "other.example.com"),
            ListenerResolution::Unmatched
        ));
    }

    #[tokio::test]
    async fn plan_request_with_listener_preserves_listener_match_invariance() {
        let make_bucket = |host: &str, svc: &str| {
            let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
            route.service_name = Arc::from(svc);
            let host_routes = HostRoutes {
                exact_map: HashMap::new(),
                rules: vec![route],
                catch_all: None,
            };
            ListenerBucket {
                listener_hostname: Arc::from(host),
                exact: HashMap::from([(host.to_string(), host_routes)]),
                domain_wildcards: HashMap::new(),
                catch_all: None,
                external_auth_filters: Arc::new(Vec::new()),
            }
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(
            80,
            vec![
                make_bucket("a.example.com", "svc-a"),
                make_bucket("b.example.com", "svc-b"),
            ],
        );

        let bucket_a = match resolve_listener(&snap, 80, false, None, "a.example.com") {
            ListenerResolution::Matched(b) => b,
            _ => panic!("expected bucket a.example.com"),
        };

        // Pre-routing auth mutates Host/:authority to b.example.com; route planning stays pinned
        // to the initially matched listener bucket and fails closed with 404 rather than crossing
        // into b.example.com's listener.
        let hdrs = HeaderMap::new();
        let mutated_facts = RequestFacts {
            host: "b.example.com",
            path: "/",
            path_and_query: "/",
            query: None,
            method: "GET",
            headers: &hdrs,
            local_port: 80,
            socket_is_tls: false,
            sni: None,
            peer_ip: None,
        };

        match plan_request_with_listener(&snap, Some(bucket_a), mutated_facts, metrics()).await {
            Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => assert_eq!(r.status, 404),
            Plan::Forward(f) => panic!(
                "Host mutation must not cross listener boundary, routed to {}",
                f.service_name
            ),
        }
    }

    #[tokio::test]
    async fn post_routing_external_auth_gates_redirect_empty_backend_and_invalid_tls() {
        let auth_filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let mut redirect_route =
            crate::router::test_support::path_route("/redirect", PathMatchType::Prefix);
        redirect_route.redirect = Some(crate::router::RedirectConfig {
            scheme: Some("https".to_string()),
            hostname: Some("other.example.com".to_string()),
            port: None,
            path: None,
            path_type: String::new(),
            status_code: 302,
        });
        redirect_route.external_auth_filters = Arc::clone(&auth_filter);

        let mut empty_backend_route =
            crate::router::test_support::path_route("/empty", PathMatchType::Prefix);
        empty_backend_route.service_name = Arc::from("");
        empty_backend_route.port = 0;
        empty_backend_route.external_auth_filters = Arc::clone(&auth_filter);

        let mut invalid_tls_route =
            crate::router::test_support::path_route("/bad-tls", PathMatchType::Prefix);
        invalid_tls_route.service_namespace = Arc::from("ns");
        invalid_tls_route.service_name = Arc::from("svc-bad");
        invalid_tls_route.port = 443;
        invalid_tls_route.external_auth_filters = Arc::clone(&auth_filter);

        let mut unresolved_route =
            crate::router::test_support::path_route("/unresolved", PathMatchType::Prefix);
        unresolved_route.unresolved_filter = true;
        unresolved_route.external_auth_filters = Arc::clone(&auth_filter);

        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: HashMap::new(),
                    rules: vec![
                        redirect_route,
                        empty_backend_route,
                        invalid_tls_route,
                        unresolved_route,
                    ],
                    catch_all: None,
                },
            )]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.backend_tls.insert(
            (Arc::from("ns"), Arc::from("svc-bad"), 443),
            BackendTlsEntry::Invalid(Arc::from("bad ca")),
        );

        let hdrs = HeaderMap::new();
        for (path, expected_status) in [("/redirect", 302), ("/empty", 500), ("/bad-tls", 502)] {
            match plan_request(&snap, request_facts(&hdrs, path, false), metrics()).await {
                Plan::PostAuthRespond {
                    external_auth_filters,
                    reply,
                    ..
                } => {
                    assert_eq!(external_auth_filters.len(), 1);
                    assert_eq!(reply.status, expected_status);
                }
                Plan::Respond(r) => panic!(
                    "expected PostAuthRespond for {path}, got immediate Respond {}",
                    r.status
                ),
                Plan::Forward(_) => panic!("expected PostAuthRespond for {path}, got Forward"),
            }
        }

        // Unresolved ExtensionRef still returns immediate 500 before route auth.
        match plan_request(&snap, request_facts(&hdrs, "/unresolved", false), metrics()).await {
            Plan::Respond(reply) => assert_eq!(reply.status, 500),
            other => panic!(
                "expected immediate Respond(500) for unresolved filter, got forward={}",
                matches!(other, Plan::Forward(_))
            ),
        }
    }

    #[tokio::test]
    async fn controller_blocked_client_cert_defers_telemetry_with_post_auth() {
        let auth_filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let mut with_auth =
            crate::router::test_support::path_route("/blocked-auth", PathMatchType::Prefix);
        with_auth.service_namespace = Arc::from("ns");
        with_auth.service_name = Arc::from("svc-blocked");
        with_auth.port = 443;
        with_auth.upstream_tls = true;
        with_auth.upstream_sni = Arc::from("blocked.example.com");
        with_auth.external_auth_filters = auth_filter;

        let mut without_auth =
            crate::router::test_support::path_route("/blocked-no-auth", PathMatchType::Prefix);
        without_auth.service_namespace = Arc::from("ns");
        without_auth.service_name = Arc::from("svc-blocked");
        without_auth.port = 443;
        without_auth.upstream_tls = true;
        without_auth.upstream_sni = Arc::from("blocked.example.com");

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: HashMap::from([(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: HashMap::new(),
                    rules: vec![with_auth, without_auth],
                    catch_all: None,
                },
            )]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.backend_client_cert_blocked = true;

        let (m, _reg) = ProxyMetrics::isolated();
        let counts = || {
            (
                m.tls_handshake_failures_total
                    .with_label_values(&["backend", "client_cert_key"])
                    .get(),
                m.tls_policy_violations_total
                    .with_label_values(&["backend", "rejected", "client_cert_key", "other"])
                    .get(),
            )
        };
        let hdrs = HeaderMap::new();

        match plan_request(&snap, request_facts(&hdrs, "/blocked-auth", false), &m).await {
            Plan::PostAuthRespond {
                reply,
                blocked_backend_tls: Some(attr),
                ..
            } => {
                assert_eq!(reply.status, 502);
                assert_eq!(attr.service_namespace.as_ref(), "ns");
                assert_eq!(attr.service_name.as_ref(), "svc-blocked");
                assert_eq!(attr.port, 443);
                assert_eq!(attr.sni.as_deref(), Some("blocked.example.com"));
            }
            _ => panic!("expected PostAuthRespond(502) with blocked_backend_tls attribution"),
        }
        assert_eq!(counts(), (0, 0));

        match plan_request(&snap, request_facts(&hdrs, "/blocked-no-auth", false), &m).await {
            Plan::Respond(reply) => assert_eq!(reply.status, 502),
            _ => panic!("expected immediate Respond(502) without auth"),
        }
        assert_eq!(counts(), (1, 1));
    }

    /// The planner must not select a mirror that auth may still deny.
    #[cfg(not(coverage))]
    #[tokio::test]
    async fn selecting_mirrors_before_auth_is_detected() {
        let mutation = crate::dp_model::Mutation::MirrorBeforeAuth;
        for (premature, expected) in [(false, (0, 1)), (true, (1, 0))] {
            let _active = premature.then(|| mutation.activate());
            let plan = plan_with_auth_and_mirror().await;
            assert_eq!((plan.mirrors.len(), plan.deferred_mirrors.len()), expected);
        }
    }

    #[tokio::test]
    async fn post_routing_external_auth_defers_mirrors_in_forward_plan() {
        let plan = plan_with_auth_and_mirror().await;
        assert_eq!(plan.external_auth_filters.len(), 1);
        assert!(plan.mirrors.is_empty());
        assert_eq!(plan.deferred_mirrors.len(), 1);
        assert_eq!(plan.deferred_mirrors[0].service_name.as_ref(), "mirror-svc");
    }

    /// The plan for a request whose route has an auth filter and a mirror.
    async fn plan_with_auth_and_mirror() -> Box<Forward> {
        let auth_filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);
        let mut route = crate::router::test_support::path_route("/", PathMatchType::Prefix);
        route.service_namespace = Arc::from("default");
        route.service_name = Arc::from("svc-main");
        route.port = 8080;
        route.external_auth_filters = Arc::clone(&auth_filter);
        route.mirror_backends = vec![MirrorTarget {
            service_namespace: Arc::from("default"),
            service_name: Arc::from("mirror-svc"),
            port: 8080,
            numerator: 100,
            denominator: 100,
        }];

        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: HashMap::new(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("default"), Arc::from("mirror-svc"), 8080),
            Arc::new(Pool::new(["10.0.0.9:8080".parse().unwrap()])),
        );

        let hdrs = HeaderMap::new();
        match plan_request(&snap, request_facts(&hdrs, "/mirror", false), metrics()).await {
            Plan::Forward(fwd) => fwd,
            _ => panic!("expected Plan::Forward with deferred_mirrors"),
        }
    }
}
