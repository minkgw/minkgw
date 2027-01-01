//! The Rama request service: the core plans the request, this carries it
//! out with Rama's HTTP client.
//!
//! Rama 0.4 has its own HTTP types (headers, method, URI) rather than the
//! `http` crate's, so the core's header traits are implemented here on thin
//! newtypes and nothing is copied per request beyond what forwarding needs.

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use log::{info, warn};
use rama::Service;
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::http::body::util::{BodyExt, Full};
use rama::http::body::{Frame, SizeHint};
use rama::http::header::{
    CONNECTION, CONTENT_LENGTH, HOST, TE, TRAILER, TRANSFER_ENCODING, UPGRADE, X_FORWARDED_FOR,
    X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP,
};
use rama::http::io::upgrade::handle_upgrade;
use rama::http::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, StreamingBody,
    Version,
};
use rama::net::Protocol;
use rama::net::address::Authority;
use rama::net::client::{ConnectionError, ConnectionErrorDomain};
use rama::net::stream::SocketInfo;
use rama::net::uri::{PathRef, Uri};
use rama::rt::Executor;
use rama::tls::SecureTransport;

use minkgw_dataplane_core::choice::{Choices, WorkerChoices};
use minkgw_dataplane_core::clock;
use minkgw_dataplane_core::connect::ConnectTimeout;
use minkgw_dataplane_core::ext_authz::{
    AuthCheckInput, AuthDecision, AuthPhase, ExtAuthzClient, ExternalAuthFilter, HeaderMutationOp,
    apply_header_mutation_ops, record_body_too_large,
};
use minkgw_dataplane_core::metrics::{ProxyMetrics, status_label};
use minkgw_dataplane_core::mirror::{
    Mirror, MirrorFeed, is_permitted_trailer, mirror_buffered, mirror_stream,
    select_mirrors_with_choices,
};
use minkgw_dataplane_core::otel::traceparent_for_callout;
use minkgw_dataplane_core::outlier::Outliers;
use minkgw_dataplane_core::plan::{
    Forward, HeaderSink, ListenerResolution, Plan, Reply, RequestFacts,
    apply_cors_response_headers, plan_request_with_choices, resolve_listener, routing_host,
};
use minkgw_dataplane_core::request_path::forwarded_path;
use minkgw_dataplane_core::router::{
    ProxySnapshot, RequestHeaders, SnapshotSlot, access_log_enabled, max_request_body_bytes,
    should_retry_status,
};
use minkgw_dataplane_core::types::BackendProtocol;
use minkgw_dataplane_core::upgrade::copy_upgraded;

use super::client::{
    TlsPolicyError, Upstream, UpstreamTarget, UpstreamTlsMode, UpstreamTlsRequest,
};
#[cfg(all(test, not(coverage)))]
use super::dp_model::{self, Mutation};
use super::tls::{backend_tls_key, client_identity_key};

/// Request bodies up to this size are buffered when the route allows retries,
/// so a failed attempt can be replayed. Larger bodies stream and get one
/// attempt.
const RETRY_BUFFER_MAX: u64 = 64 * 1024;

/// How long a client may take to send a body that an authorization server gets
/// first. Routing has not happened yet, so no timeout of a route applies.
const AUTH_BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// Read view of Rama's header map for the core.
pub(super) struct Headers<'a>(pub(super) &'a HeaderMap);

impl RequestHeaders for Headers<'_> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(|v| v.as_bytes())
    }
    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) {
        for (name, value) in self.0.iter() {
            f(name.as_str(), value.as_bytes());
        }
    }
}

/// Write view of Rama's header map for the core's mutations.
pub(super) struct HeadersMut<'a>(pub(super) &'a mut HeaderMap);

fn rama_name(name: &http::HeaderName) -> Option<HeaderName> {
    HeaderName::from_bytes(name.as_str().as_bytes()).ok()
}

fn rama_value(value: &http::HeaderValue) -> Option<HeaderValue> {
    HeaderValue::from_bytes(value.as_bytes()).ok()
}

impl HeaderSink for HeadersMut<'_> {
    fn get(&self, name: &http::HeaderName) -> Option<&[u8]> {
        self.0.get(name.as_str()).map(|v| v.as_bytes())
    }
    fn get_all(&self, name: &http::HeaderName) -> impl Iterator<Item = &[u8]> {
        self.0
            .get_all(name.as_str())
            .into_iter()
            .map(|v| v.as_bytes())
    }
    fn insert(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        if let (Some(n), Some(v)) = (rama_name(&name), rama_value(&value)) {
            self.0.insert(n, v);
        }
    }
    fn append(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        if let (Some(n), Some(v)) = (rama_name(&name), rama_value(&value)) {
            self.0.append(n, v);
        }
    }
    fn remove(&mut self, name: &http::HeaderName) {
        self.0.remove(name.as_str());
    }
}

/// Write view of a backend's response for the changes of a route and of an
/// authorization server. In a `101` they cannot change `Sec-WebSocket-*`, which
/// answers the client's handshake: a change breaks the connection (RFC 6455
/// §4.1).
struct ResponseHeadersMut<'a> {
    headers: HeadersMut<'a>,
    is_upgrade: bool,
}

impl<'a> ResponseHeadersMut<'a> {
    fn new(response: &'a mut Response) -> Self {
        Self {
            is_upgrade: response.status() == StatusCode::SWITCHING_PROTOCOLS,
            headers: HeadersMut(response.headers_mut()),
        }
    }

    fn may_change(&self, name: &http::HeaderName) -> bool {
        !(self.is_upgrade && name.as_str().starts_with("sec-websocket-"))
    }
}

impl HeaderSink for ResponseHeadersMut<'_> {
    fn get(&self, name: &http::HeaderName) -> Option<&[u8]> {
        self.headers.get(name)
    }
    fn get_all(&self, name: &http::HeaderName) -> impl Iterator<Item = &[u8]> {
        self.headers.get_all(name)
    }
    fn insert(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        if self.may_change(&name) {
            self.headers.insert(name, value);
        }
    }
    fn append(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        if self.may_change(&name) {
            self.headers.append(name, value);
        }
    }
    fn remove(&mut self, name: &http::HeaderName) {
        if self.may_change(name) {
            self.headers.remove(name);
        }
    }
}

pub struct ProxyService {
    snapshot: SnapshotSlot,
    metrics: Arc<ProxyMetrics>,
    outliers: Arc<Outliers>,
    client: Upstream,
    ext_authz: Arc<ExtAuthzClient>,
    /// Runs upgraded connections, which outlive the HTTP connection.
    upgrades: Executor,
    /// How long an upgraded connection may carry no bytes; `None` is no limit.
    upgrade_idle: Option<Duration>,
}

impl ProxyService {
    pub fn new(
        snapshot: SnapshotSlot,
        metrics: Arc<ProxyMetrics>,
        outliers: Arc<Outliers>,
        client: Upstream,
    ) -> Self {
        Self {
            snapshot,
            metrics,
            outliers,
            client,
            ext_authz: Arc::new(ExtAuthzClient::new()),
            upgrades: Executor::default(),
            upgrade_idle: None,
        }
    }

    /// Run upgraded connections on `exec`, and close one that has carried no
    /// bytes for `idle`. If `exec` is graceful, so is this service: the drain
    /// waits until both are gone.
    pub fn with_upgrades(mut self, exec: Executor, idle: Option<Duration>) -> Self {
        self.upgrades = exec;
        self.upgrade_idle = idle;
        self
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn with_ext_authz(mut self, ext_authz: Arc<ExtAuthzClient>) -> Self {
        self.ext_authz = ext_authz;
        self
    }
}

impl Service<Request> for ProxyService {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        Ok(self.handle(req).await)
    }
}

/// The parts of the downstream request the upstream attempts are built from.
struct Incoming {
    method: Method,
    version: Version,
    /// The downstream URI; each attempt sends it with the backend as authority.
    uri: Uri,
}

#[derive(Clone, Debug, PartialEq)]
enum AttemptError {
    /// Nothing reached the backend: the dial or the TLS handshake failed, or
    /// they took longer than the `ConnectLimit`.
    Connect(String),
    /// The upstream closed or reset the TCP/HTTP connection before sending response headers.
    ConnectionReset(String),
    /// Our own deadline fired.
    Timeout,
    /// The exchange failed after the connection was up.
    Exchange(String),
    /// The request body grew past the route's limit while streaming.
    BodyTooLarge,
    /// The client broke its request body or cut it off.
    BadBody(String),
    /// Backend TLS policy rejected the dial (`cert_blocked`, blocked SPKI,
    /// invalid SNI, or `client_identity_withheld`); fail closed with 502
    /// without retrying or ejecting the endpoint.
    TlsPolicy(String),
}

fn socket_addr_from_rama(addr: rama::net::address::SocketAddress) -> SocketAddr {
    SocketAddr::new(addr.ip_addr, addr.port)
}

struct BufferedBody {
    bytes: Bytes,
    trailers: Option<HeaderMap>,
}

impl BufferedBody {
    const EMPTY: Self = Self {
        bytes: Bytes::new(),
        trailers: None,
    };

    fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref().filter(|t| !t.is_empty())
    }

    fn to_body(&self) -> Body {
        let body = Body::new(Full::new(self.bytes.clone()));
        match self.trailers() {
            Some(trailers) => body.with_trailer_headers(trailers.clone()),
            None => body,
        }
    }
}

/// The client's request body on its way to the backend. It notes why it ended
/// early, because an HTTP/2 connection reports that only as a reset stream.
struct ClientBody {
    inner: Body,
    fault: Arc<OnceLock<AttemptError>>,
}

impl StreamingBody for ClientBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx).map_err(Into::into);
        if let Poll::Ready(Some(Err(e))) = &polled {
            let _ = self.fault.set(match classify(e) {
                AttemptError::BodyTooLarge => AttemptError::BodyTooLarge,
                _ => AttemptError::BadBody(e.to_string()),
            });
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Wait before the next attempt, but not beyond the deadline of the request.
async fn back_off(backoff: Duration, deadline: Option<Instant>) {
    let left = deadline.map(|deadline| deadline.saturating_duration_since(clock::now()));
    tokio::time::sleep(left.map_or(backoff, |left| backoff.min(left))).await;
}

/// An answer to a request whose body was not read to its end. The rest of the
/// body would otherwise be parsed as the next request on this connection.
fn unread_body_response(status: StatusCode) -> Response {
    let mut resp = status_response(status);
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

/// The request body on its way to the primary, copied to the mirrors.
struct MirroredBody {
    inner: Body,
    feed: MirrorFeed,
}

impl StreamingBody for MirroredBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx).map_err(Into::into);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.feed.data(data);
                    // The client may not poll again after the last data.
                    if self.inner.is_end_stream() {
                        self.feed.end(None);
                    }
                } else if let Some(trailers) = frame.trailers_ref() {
                    self.feed.end(Some(&Headers(trailers)));
                }
            }
            Poll::Ready(None) => self.feed.end(None),
            // The mirrors must not take the body for complete.
            Poll::Ready(Some(Err(_))) => self.feed = MirrorFeed::default(),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

async fn ensure_buffered_body(
    req: &mut Request,
    buffered_body: &mut Option<BufferedBody>,
    max_auth_size: u32,
    max_request_body_bytes: u64,
    phase: AuthPhase,
    metrics: &ProxyMetrics,
    overall_deadline: Option<Instant>,
) -> Result<(), Reply> {
    let cap = u64::from(max_auth_size);
    let limit = if max_request_body_bytes > 0 {
        cap.min(max_request_body_bytes)
    } else {
        cap
    };
    if let Some(existing) = buffered_body.as_ref() {
        if (existing.bytes.len() as u64) > limit {
            record_body_too_large(metrics, phase);
            return Err(Reply::text(413, "Request Entity Too Large"));
        }
        return Ok(());
    }

    let content_len = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let lower_hint = StreamingBody::size_hint(req.body()).lower();
    if content_len.is_some_and(|len| len > limit) || lower_hint > limit {
        record_body_too_large(metrics, phase);
        let mut reply = Reply::text(413, "Request Entity Too Large");
        reply.keepalive = false;
        return Err(reply);
    }

    let body = std::mem::replace(req.body_mut(), Body::empty());
    let limited = body.limited(usize::try_from(limit).unwrap_or(usize::MAX));
    let collect = limited.collect();
    let collected = match overall_deadline {
        Some(dl) => {
            match tokio::time::timeout_at(tokio::time::Instant::from_std(dl), collect).await {
                Ok(res) => res,
                Err(_) => {
                    let mut reply = Reply::empty(504);
                    reply.keepalive = false;
                    return Err(reply);
                }
            }
        }
        None => match tokio::time::timeout(AUTH_BODY_TIMEOUT, collect).await {
            Ok(res) => res,
            Err(_) => {
                let mut reply = Reply::empty(408);
                reply.keepalive = false;
                return Err(reply);
            }
        },
    };

    match collected {
        Ok(c) => {
            let trailers = c.trailers().cloned();
            let bytes = c.to_bytes();
            *buffered_body = Some(BufferedBody { bytes, trailers });
            Ok(())
        }
        Err(err) => {
            let boxed: BoxError = Box::new(err);
            if classify(&boxed) == AttemptError::BodyTooLarge {
                record_body_too_large(metrics, phase);
                let mut reply = Reply::text(413, "Request Entity Too Large");
                reply.keepalive = false;
                Err(reply)
            } else {
                let mut reply = Reply::empty(400);
                reply.keepalive = false;
                Err(reply)
            }
        }
    }
}

#[derive(Clone)]
struct AuthConnContext {
    raw_host: String,
    host_bare: String,
    method: String,
    target: String,
    http_protocol: &'static str,
    socket_is_tls: bool,
    peer_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    local_port: u16,
    sni: Option<String>,
    client_cert: Option<Arc<str>>,
}

impl ProxyService {
    fn record_direct_reply(&self, label: &str, status: u16, start: Instant) {
        self.metrics
            .request_total
            .with_label_values(&[label, status_label(status).as_str(), "http"])
            .inc();
        self.metrics
            .request_duration
            .with_label_values(&[label, "http"])
            .observe(start.elapsed().as_secs_f64());
    }

    /// Count and log a request that the dataplane answers itself.
    fn account_direct_reply(
        &self,
        ctx: &AuthConnContext,
        path: &str,
        label: &str,
        status: u16,
        start: Instant,
    ) {
        self.record_direct_reply(label, status, start);
        let peer_ip = ctx.peer_addr.map(|peer| peer.ip());
        access_log(
            peer_ip,
            &ctx.method,
            path,
            label,
            status,
            start,
            &ctx.host_bare,
        );
    }

    /// Callers box its future, which is large, because most requests have no
    /// `ExternalAuth` filter.
    #[allow(clippy::too_many_arguments)]
    async fn run_ext_authz_chain(
        &self,
        filters: &[ExternalAuthFilter],
        phase: AuthPhase,
        ctx: &AuthConnContext,
        snap: &ProxySnapshot,
        req: &mut Request,
        buffered_body: &mut Option<BufferedBody>,
        auth_response_headers: &mut Vec<HeaderMutationOp>,
        max_request_body_bytes: u64,
        span: Option<&minkgw_dataplane_core::otel::Span>,
        overall_deadline: Option<Instant>,
    ) -> Result<(), Reply> {
        #[cfg(all(test, not(coverage)))]
        let newest = self.snapshot.load();
        #[cfg(all(test, not(coverage)))]
        let snap = if Mutation::AuthInNewestSnapshot.is_active() {
            &newest
        } else {
            snap
        };
        for filter in filters {
            if filter.forward_body_max_size > 0 {
                ensure_buffered_body(
                    req,
                    buffered_body,
                    filter.forward_body_max_size,
                    max_request_body_bytes,
                    phase,
                    &self.metrics,
                    overall_deadline,
                )
                .await?;
            }

            #[cfg(test)]
            effect_log::record(|| format!("auth {} {}", ctx.method, ctx.target));
            let tp = traceparent_for_callout(span, &Headers(req.headers()));
            let decision = {
                let hdr_view = Headers(req.headers());
                let input = AuthCheckInput {
                    method: &ctx.method,
                    path_and_query: &ctx.target,
                    host: &ctx.raw_host,
                    socket_is_tls: ctx.socket_is_tls,
                    protocol: ctx.http_protocol,
                    headers: &hdr_view,
                    body: if filter.forward_body_max_size > 0 {
                        buffered_body.as_ref().map(|b| b.bytes.as_ref())
                    } else {
                        None
                    },
                    peer_addr: ctx.peer_addr,
                    local_addr: ctx.local_addr,
                    local_port: ctx.local_port,
                    sni: ctx.sni.as_deref(),
                    client_cert: ctx.client_cert.as_deref(),
                    traceparent: tp.as_deref(),
                    time: wall_now(),
                };
                self.ext_authz
                    .check_with_deadline(
                        filter,
                        phase,
                        &input,
                        snap,
                        &self.metrics,
                        overall_deadline,
                    )
                    .await
            };

            match decision {
                AuthDecision::Allow {
                    request_mutations,
                    response_headers_to_add,
                } => {
                    #[cfg(all(test, not(coverage)))]
                    let request_mutations = {
                        let mut mutations = request_mutations;
                        if Mutation::KeepEmptyOverwrite.is_active() {
                            mutations.headers.retain(|op| op.value.is_some());
                        }
                        mutations
                    };
                    request_mutations.apply(&mut HeadersMut(req.headers_mut()));
                    auth_response_headers.extend(response_headers_to_add);
                }
                AuthDecision::Deny(reply) => return Err(reply),
            }
        }
        Ok(())
    }

    pub(super) async fn handle(&self, req: Request) -> Response {
        self.handle_with_choices(req, &mut WorkerChoices).await
    }

    /// Serve one request with the backend and the mirrors that `choices` pick,
    /// both in the plan and after post-routing auth.
    pub(super) async fn handle_with_choices(
        &self,
        mut req: Request,
        choices: &mut (impl Choices + Send),
    ) -> Response {
        let start = Instant::now();
        // Before any filter sets a header: `Connection` is about the client's.
        #[cfg(all(test, not(coverage)))]
        let before_filters = !Mutation::DropNamedHeadersLast.is_active();
        #[cfg(not(all(test, not(coverage))))]
        let before_filters = true;
        if before_filters {
            drop_nominated_headers(req.headers_mut());
        }
        #[cfg(all(test, not(coverage)))]
        let refuse_http = !Mutation::OfferHttpUpgrades.is_active();
        #[cfg(not(all(test, not(coverage))))]
        let refuse_http = true;
        if refuse_http {
            drop_http_upgrades(req.headers_mut());
        }

        let socket = req
            .extensions()
            .get_ref::<SocketInfo>()
            .map(|s| (s.local_addr(), s.peer_addr()));
        let local_addr: Option<SocketAddr> = socket
            .and_then(|(local, _)| local)
            .map(socket_addr_from_rama);
        let local_port = local_addr.map(|a| a.port()).unwrap_or(80);
        let peer_addr: Option<SocketAddr> = socket.map(|(_, peer)| socket_addr_from_rama(peer));
        let peer_ip: Option<IpAddr> = peer_addr.map(|a| a.ip());
        let sni: Option<String> = req
            .extensions()
            .get_ref::<SecureTransport>()
            .and_then(|s| s.client_hello())
            .and_then(|h| h.ext_server_name())
            .map(|d| d.as_str().to_string());
        let socket_is_tls = req.extensions().contains::<SecureTransport>();
        let client_cert: Option<Arc<str>> = req
            .extensions()
            .get_ref::<super::tls::FrontendClientCert>()
            .map(|c| Arc::clone(&c.0))
            .or_else(|| {
                req.extensions()
                    .get_ref::<rama::tls::client::NegotiatedTlsParameters>()
                    .and_then(|p| p.peer_certificate_chain.as_ref())
                    .and_then(|c| c.first())
                    .map(|leaf| {
                        Arc::from(
                            minkgw_dataplane_core::ext_authz::url_encode_cert_der_as_pem(
                                leaf.as_ref(),
                            ),
                        )
                    })
            });

        let http_protocol: &'static str = match req.version() {
            Version::HTTP_2 => "HTTP/2",
            Version::HTTP_10 => "HTTP/1.0",
            _ => "HTTP/1.1",
        };

        // Preserve original Host / :authority (including port) for ext_authz
        // AttributeContext, while deriving bare hostname (without port) for routing.
        let host_header: Option<HeaderValue> = req
            .headers()
            .get(HOST)
            .filter(|v| v.to_str().is_ok())
            .cloned();
        let uri_authority: Option<String> = if host_header.is_some() {
            None
        } else {
            req.uri().authority().map(|a| a.to_string())
        };
        let raw_host_owned: String = host_header
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .or(uri_authority.as_deref())
            .unwrap_or("")
            .to_string();
        let method_owned = req.method().as_str().to_string();
        // Routing, authorization servers and the backend all get the same path.
        // Only `OPTIONS *` has none.
        let forwarded = req.uri().path().and_then(|sent| {
            let sent = sent.as_encoded_str();
            let path = forwarded_path(&sent);
            (path != sent).then(|| path.into_owned())
        });
        #[cfg(all(test, not(coverage)))]
        let spelled = req
            .uri()
            .path()
            .map(|sent| sent.as_encoded_str().into_owned());
        #[cfg(all(test, not(coverage)))]
        let forwarded = forwarded.filter(|_| !Mutation::RoutePathAsSpelled.is_active());
        if let Some(path) = forwarded {
            req.uri_mut().set_path(PathRef::from_raw_str(&path));
        }
        let path_owned: String = req
            .uri()
            .path()
            .map(|p| p.as_encoded_str().into_owned())
            .unwrap_or_else(|| "/".to_string());
        let query_owned: Option<String> =
            req.uri().query().map(|q| q.as_encoded_str().into_owned());
        let target_owned: String = match &query_owned {
            Some(q) => format!("{path_owned}?{q}"),
            None => path_owned.clone(),
        };

        // A request with several hosts, or with one that is not a host, could
        // mean another host to the backend than to routing and auth
        // (RFC 9112 §3.2).
        let mut hosts = req.headers().get_all(HOST).iter();
        let readable = hosts.next().is_none_or(|host| host.to_str().is_ok());
        let one_host = readable && hosts.next().is_none();
        #[cfg(all(test, not(coverage)))]
        let one_host = one_host || Mutation::TakeFirstHost.is_active();
        let host = routing_host(&raw_host_owned).filter(|_| one_host);
        #[cfg(all(test, not(coverage)))]
        let host = if Mutation::RouteHostAsSpelled.is_active() {
            Some(raw_host_owned.clone())
        } else if Mutation::ReadHostAsAuthority.is_active() {
            let authority = raw_host_owned.parse::<http::uri::Authority>().ok();
            authority.map(|a| a.host().to_ascii_lowercase())
        } else {
            host
        };
        let refused = match host {
            None => Err("bad_host"),
            Some(_) if !has_one_content_length(req.headers_mut()) => Err("bad_content_length"),
            Some(host) => Ok(host),
        };
        let host_owned = match refused {
            Ok(host) => host,
            Err(label) => {
                let reply = Reply::empty(400);
                self.record_direct_reply(label, reply.status, start);
                access_log(
                    peer_ip,
                    &method_owned,
                    &path_owned,
                    label,
                    reply.status,
                    start,
                    "-",
                );
                return reply_response(reply);
            }
        };

        // Before any filter runs, so that authorization servers, route matches,
        // mirrors and the backend are all told the same origin, and what a
        // filter sets stays.
        #[cfg(all(test, not(coverage)))]
        if Mutation::ReplaceClaimedOrigin.is_active() {
            req.headers_mut().remove(X_FORWARDED_PROTO);
            req.headers_mut().remove(X_FORWARDED_HOST);
        }
        #[cfg(all(test, not(coverage)))]
        let set_origin = !Mutation::SetOriginAfterAuth.is_active();
        #[cfg(not(all(test, not(coverage))))]
        let set_origin = true;
        if set_origin {
            add_forwarded_origin(req.headers_mut(), socket_is_tls, &raw_host_owned);
        }

        // HTTP/2 carries the authority in `:authority`, not a `Host` header;
        // the backend must still see the client's authority, not ours.
        let authority = if req.headers().contains_key(HOST) {
            None
        } else {
            req.uri().authority().map(|a| a.to_string())
        };

        let ctx = AuthConnContext {
            raw_host: raw_host_owned,
            host_bare: host_owned,
            method: method_owned,
            target: target_owned,
            http_protocol,
            socket_is_tls,
            peer_addr,
            local_addr,
            local_port,
            sni,
            client_cert,
        };

        let snap = &self.snapshot.load();
        let active_policy_key = snap.backend_tls_policy_key();
        self.client
            .sync_policy_at(active_policy_key, snap.policy_generation);
        self.ext_authz
            .evict_superseded_policy_at(active_policy_key, snap.policy_generation);

        // 1. Resolve listener + enforce SNI/Host 421 Misdirected Request FIRST
        // (before running any pre-routing ExternalAuth filter).
        let bucket = match resolve_listener(
            snap,
            ctx.local_port,
            ctx.socket_is_tls,
            ctx.sni.as_deref(),
            &ctx.host_bare,
        ) {
            ListenerResolution::Misdirected => {
                let reply = Reply::empty(421);
                self.account_direct_reply(&ctx, &path_owned, GATEWAY_REPLY, reply.status, start);
                return reply_response(reply);
            }
            ListenerResolution::Matched(b) => Some(b),
            ListenerResolution::Unmatched => None,
        };

        // 2. Execute GEP-5224 pre-routing ExternalAuth filters in strict order.
        let mut buffered_body: Option<BufferedBody> = None;
        let mut auth_response_headers: Vec<HeaderMutationOp> = Vec::new();
        if let Some(b) = bucket
            && !b.external_auth_filters.is_empty()
            && let Err(reply) = Box::pin(self.run_ext_authz_chain(
                &b.external_auth_filters,
                AuthPhase::PreRouting,
                &ctx,
                snap,
                &mut req,
                &mut buffered_body,
                &mut auth_response_headers,
                max_request_body_bytes(),
                None,
                None,
            ))
            .await
        {
            let status = reply.status;
            self.account_direct_reply(&ctx, &path_owned, "ext_authz", status, start);
            return reply_response_with_auth_headers(reply, &auth_response_headers);
        }

        #[cfg(all(test, not(coverage)))]
        let newest = self.snapshot.load();
        #[cfg(all(test, not(coverage)))]
        let (snap, bucket) = if Mutation::RouteInNewestSnapshot.is_active() {
            let (port, tls) = (ctx.local_port, ctx.socket_is_tls);
            match resolve_listener(&newest, port, tls, ctx.sni.as_deref(), &ctx.host_bare) {
                ListenerResolution::Matched(b) => (&newest, Some(b)),
                _ => (&newest, None),
            }
        } else {
            (snap, bucket)
        };

        // 3. Match routes within the ALREADY-resolved listener bucket so any
        // pre-routing header mutation preserves GEP-5224 Listener Match Invariance.
        let route_plan = {
            let facts = RequestFacts {
                host: &ctx.host_bare,
                path: &path_owned,
                path_and_query: &ctx.target,
                query: query_owned.as_deref(),
                method: &ctx.method,
                headers: &Headers(req.headers()),
                local_port: ctx.local_port,
                socket_is_tls: ctx.socket_is_tls,
                sni: ctx.sni.as_deref(),
                peer_ip,
            };
            plan_request_with_choices(snap, bucket, facts, &self.metrics, choices)
        };

        let (plan, logged) = match route_plan {
            Plan::Respond(reply) => {
                let status = reply.status;
                // The planner answers 404 only if no route matches.
                let label = if status == 404 {
                    "no_route"
                } else {
                    GATEWAY_REPLY
                };
                self.account_direct_reply(&ctx, &path_owned, label, status, start);
                return reply_response_with_auth_headers(reply, &auth_response_headers);
            }
            Plan::PostAuthRespond {
                external_auth_filters,
                request_timeout,
                max_request_body_bytes,
                cors,
                reply,
                blocked_backend_tls,
            } => {
                let overall_deadline = request_timeout.map(|d| clock::now() + d);
                if !external_auth_filters.is_empty()
                    && let Err(deny) = Box::pin(self.run_ext_authz_chain(
                        &external_auth_filters,
                        AuthPhase::PostRouting,
                        &ctx,
                        snap,
                        &mut req,
                        &mut buffered_body,
                        &mut auth_response_headers,
                        max_request_body_bytes,
                        None,
                        overall_deadline,
                    ))
                    .await
                {
                    let status = deny.status;
                    self.account_direct_reply(&ctx, &path_owned, "ext_authz", status, start);
                    return reply_response_with_cors_and_auth_headers(
                        deny,
                        cors.as_ref(),
                        &auth_response_headers,
                    );
                }
                if let Some(blocked) = blocked_backend_tls {
                    minkgw_dataplane_core::tls_compliance::record_controller_blocked_client_cert(
                        &self.metrics.tls_compliance,
                        Some(blocked.service_name.as_ref()),
                        Some(blocked.port),
                        blocked.sni.as_deref(),
                    );
                    warn!(
                        "Gateway backend client certificate is blocked by TLS crypto policy; rejecting request to {}/{}:{} with 502",
                        blocked.service_namespace, blocked.service_name, blocked.port
                    );
                }
                let status = reply.status;
                self.account_direct_reply(&ctx, &path_owned, GATEWAY_REPLY, status, start);
                return reply_response_with_cors_and_auth_headers(
                    reply,
                    cors.as_ref(),
                    &auth_response_headers,
                );
            }
            Plan::Forward(plan) => {
                #[cfg(all(test, not(coverage)))]
                if let Some(path) = spelled.filter(|_| Mutation::ForwardPathAsSpelled.is_active()) {
                    req.uri_mut().set_path(PathRef::from_raw_str(&path));
                }
                let logged = access_log_enabled().then(|| {
                    (
                        ctx.method.clone(),
                        path_owned.clone(),
                        ctx.host_bare.clone(),
                    )
                });
                (plan, logged)
            }
        };

        let response = self
            .forward_with_context(
                req,
                &plan,
                peer_ip,
                authority,
                buffered_body,
                auth_response_headers,
                Some((Arc::clone(snap), ctx)),
                choices,
            )
            .await;
        let status = response.status().as_u16();
        plan.finish(status);
        plan.metrics.duration.observe(start.elapsed().as_secs_f64());
        if let Some((method, path, host)) = &logged {
            let service = &plan.service_name;
            access_log(peer_ip, method, path, service, status, start, host);
        }
        response
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn forward(
        &self,
        req: Request,
        plan: &Forward,
        peer_ip: Option<IpAddr>,
        authority: Option<String>,
    ) -> Response {
        self.forward_with_context(
            req,
            plan,
            peer_ip,
            authority,
            None,
            Vec::new(),
            None,
            &mut WorkerChoices,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_with_context(
        &self,
        req: Request,
        plan: &Forward,
        peer_ip: Option<IpAddr>,
        authority: Option<String>,
        buffered_body: Option<BufferedBody>,
        mut auth_response_headers: Vec<HeaderMutationOp>,
        auth_ctx: Option<(Arc<ProxySnapshot>, AuthConnContext)>,
        choices: &mut (impl Choices + Send),
    ) -> Response {
        match self
            .forward_inner(
                req,
                plan,
                peer_ip,
                authority,
                buffered_body,
                &mut auth_response_headers,
                auth_ctx,
                choices,
            )
            .await
        {
            Ok(mut resp) => {
                #[cfg(all(test, not(coverage)))]
                if resp.status() == StatusCode::SWITCHING_PROTOCOLS
                    && Mutation::SkipAuthHeadersOnUpgrade.is_active()
                {
                    return resp;
                }
                apply_header_mutation_ops(
                    &auth_response_headers,
                    &mut ResponseHeadersMut::new(&mut resp),
                );
                resp
            }
            Err(deny) => reply_response_with_cors_and_auth_headers(
                deny,
                plan.cors.as_ref(),
                &auth_response_headers,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_inner(
        &self,
        mut req: Request,
        plan: &Forward,
        peer_ip: Option<IpAddr>,
        authority: Option<String>,
        mut buffered_body: Option<BufferedBody>,
        auth_response_headers: &mut Vec<HeaderMutationOp>,
        auth_ctx: Option<(Arc<ProxySnapshot>, AuthConnContext)>,
        choices: &mut (impl Choices + Send),
    ) -> Result<Response, Reply> {
        // Seed incoming HTTP/2 `:authority` into `Host` before post-routing auth runs so
        // `OVERWRITE_IF_EXISTS`, `ADD_IF_ABSENT`, removals, and mirrors share one host view.
        if let Some(auth) = authority
            && !req.headers().contains_key(HOST)
            && let Ok(v) = HeaderValue::from_str(&auth)
        {
            req.headers_mut().insert(HOST, v);
        }

        // Overall deadline covering post-routing ExternalAuth, body buffering,
        // and all upstream retry attempts (HTTPRoute `timeouts.request`).
        let overall_deadline = plan.request_timeout.map(|d| clock::now() + d);

        let deferred_mirrors: Vec<Mirror>;
        let mut mirrors = plan.mirrors.as_slice();

        // Execute GEP-1494 post-routing ExternalAuth filters before endpoint check,
        // deferred traffic mirrors, or forwarding header preparation.
        if !plan.external_auth_filters.is_empty()
            && let Some((snap, ctx)) = auth_ctx.as_ref()
        {
            Box::pin(self.run_ext_authz_chain(
                &plan.external_auth_filters,
                AuthPhase::PostRouting,
                ctx,
                snap,
                &mut req,
                &mut buffered_body,
                auth_response_headers,
                plan.max_request_body_bytes,
                plan.trace.as_ref(),
                overall_deadline,
            ))
            .await?;

            if !plan.deferred_mirrors.is_empty() {
                let mirror_host = plan
                    .rewrite_hostname
                    .as_deref()
                    .or_else(|| {
                        req.headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .filter(|h| !h.is_empty())
                    })
                    .unwrap_or(&ctx.raw_host);
                #[cfg(all(test, not(coverage)))]
                let newest = self.snapshot.load_full();
                #[cfg(all(test, not(coverage)))]
                let snap = if Mutation::MirrorInNewestSnapshot.is_active() {
                    &newest
                } else {
                    snap
                };
                deferred_mirrors = select_mirrors_with_choices(
                    &plan.deferred_mirrors,
                    &ctx.method,
                    &ctx.target,
                    mirror_host,
                    &Headers(req.headers()),
                    snap,
                    &self.metrics,
                    choices,
                );
                mirrors = &deferred_mirrors;
            }
        }
        // With the path that the client sent, the backend could do something that
        // the route does not allow. Mirrors get no copy of a request that fails.
        let rewritten = match &plan.rewrite_path {
            Some(path) => match rewritten_uri(path, req.uri()) {
                Some(uri) => Some(uri),
                None => return Ok(status_response(StatusCode::URI_TOO_LONG)),
            },
            None => None,
        };
        // Mirrors whose body is at hand do not depend on the primary having an
        // endpoint. The others get theirs when it is buffered or streamed.
        let ready = match &buffered_body {
            Some(body) => Some(body),
            None if req.body().is_end_stream() => Some(&BufferedBody::EMPTY),
            None => None,
        };
        if let Some(body) = ready {
            self.mirror(std::mem::take(&mut mirrors), body);
        }
        let Some(pool) = plan.pool.as_ref().filter(|pool| !pool.is_empty()) else {
            return Ok(no_endpoint_response(plan));
        };

        // An HTTP/1 upgrade (WebSocket): once the backend answers 101 the two
        // upgraded byte streams are joined. The downstream half is only
        // available after the 101 has been written, so it is taken as a future
        // now and awaited in a task of its own. That task is spawned while the
        // HTTP connection still holds the shutdown guard.
        let is_upgrade = req.version() <= Version::HTTP_11
            && req
                .headers()
                .get_all(CONNECTION)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| {
                    v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                })
            && req.headers().contains_key(UPGRADE);
        let downstream_upgrade = is_upgrade.then(|| handle_upgrade(&req));
        let frontend_stale_guard = if is_upgrade {
            req.extensions()
                .get_ref::<super::tls::FrontendStalePolicyGuard>()
                .cloned()
        } else {
            None
        };

        let (parts, body) = req.into_parts();
        // Content-Length bodies were checked when planning; this bounds the
        // chunked and streamed ones as they flow to the backend.
        let body = if buffered_body.is_none() && plan.max_request_body_bytes > 0 {
            body.limited(usize::try_from(plan.max_request_body_bytes).unwrap_or(usize::MAX))
        } else {
            body
        };
        let mut body_fault = None;
        let body = if body.is_end_stream() {
            body
        } else {
            let fault = body_fault.insert(Arc::default());
            Body::new(ClientBody {
                inner: body,
                fault: Arc::clone(fault),
            })
        };
        let method = parts.method;
        let version = parts.version;
        let uri = rewritten.unwrap_or(parts.uri);
        let mut headers = parts.headers;

        let h2_upstream = matches!(plan.protocol, BackendProtocol::Grpc | BackendProtocol::H2c);
        strip_hop_by_hop_headers(&mut headers, is_upgrade && !h2_upstream, h2_upstream);

        // Headers the backend sees: the forwarded set, host rewrite and the
        // route's mutations, applied once; retries reuse the result.
        if let Some(ip) = peer_ip
            && let Ok(ip_value) = HeaderValue::from_str(&ip_text(ip))
        {
            // Several lines are one list (RFC 9110 §5.3).
            let mut merged = Vec::new();
            for line in headers.get_all(X_FORWARDED_FOR) {
                merged.extend_from_slice(line.as_bytes());
                merged.extend_from_slice(b", ");
            }
            let xff = if merged.is_empty() {
                ip_value.clone()
            } else {
                merged.extend_from_slice(ip_value.as_bytes());
                HeaderValue::from_bytes(&merged).unwrap_or_else(|_| ip_value.clone())
            };
            headers.insert(X_FORWARDED_FOR, xff);
            headers.insert(X_REAL_IP, ip_value);
        }
        #[cfg(all(test, not(coverage)))]
        if Mutation::SetOriginAfterAuth.is_active()
            && let Some((_, ctx)) = &auth_ctx
        {
            add_forwarded_origin(&mut headers, ctx.socket_is_tls, &ctx.raw_host);
        }
        #[cfg(all(test, not(coverage)))]
        if Mutation::ForwardRewrittenHost.is_active()
            && let Some(rewritten) = &plan.rewrite_hostname
            && let Ok(rewritten) = HeaderValue::from_str(rewritten)
        {
            headers.insert(X_FORWARDED_HOST, rewritten);
        }
        if let Some(new_host) = &plan.rewrite_hostname
            && let Ok(v) = HeaderValue::from_str(new_host)
        {
            headers.insert(HOST, v);
        }
        plan.request_headers.apply(&mut HeadersMut(&mut headers));
        plan.apply_trace(&mut HeadersMut(&mut headers));

        // Reuse pre-buffered auth body when present; otherwise buffer for replay
        // only when the route retries and the body is small.
        let mut streaming: Option<Body> = None;
        let mut buffered: Option<BufferedBody> = None;
        if let Some(buf) = buffered_body {
            if plan.max_request_body_bytes > 0
                && (buf.bytes.len() as u64) > plan.max_request_body_bytes
            {
                return Ok(status_response(StatusCode::PAYLOAD_TOO_LARGE));
            }
            if let Some(trailers) = buf.trailers() {
                frame_for_trailers(&mut headers, trailers, h2_upstream);
            } else if headers.remove(TRANSFER_ENCODING).is_some()
                && let Ok(len_val) = HeaderValue::from_str(&buf.bytes.len().to_string())
            {
                headers.insert(CONTENT_LENGTH, len_val);
            }
            buffered = Some(buf);
        } else {
            let small = StreamingBody::size_hint(&body)
                .exact()
                .is_some_and(|n| n <= RETRY_BUFFER_MAX);
            if plan.max_retries > 0 && small {
                let collect = body.collect();
                let collected = match overall_deadline {
                    Some(dl) => {
                        match tokio::time::timeout_at(tokio::time::Instant::from_std(dl), collect)
                            .await
                        {
                            Ok(res) => res,
                            Err(_) => return Ok(status_response(StatusCode::GATEWAY_TIMEOUT)),
                        }
                    }
                    None => collect.await,
                };
                match collected {
                    Ok(collected) => {
                        let trailers = collected.trailers().cloned();
                        let bytes = collected.to_bytes();
                        let body = BufferedBody { bytes, trailers };
                        if let Some(trailers) = body.trailers() {
                            frame_for_trailers(&mut headers, trailers, h2_upstream);
                        }
                        self.mirror(mirrors, &body);
                        buffered = Some(body);
                    }
                    Err(_) => return Ok(unread_body_response(StatusCode::BAD_REQUEST)),
                }
            } else if mirrors.is_empty() {
                streaming = Some(body);
            } else {
                #[cfg(test)]
                effect_log::record(|| "mirror stream".into());
                let length = StreamingBody::size_hint(&body).exact();
                let feed = mirror_stream(mirrors, length, &self.metrics);
                streaming = Some(Body::new(MirroredBody { inner: body, feed }));
            }
        }
        let retrying = buffered.is_some() && plan.max_retries > 0;
        let mut retries_left = if retrying { plan.max_retries } else { 0 };
        let mut incoming = Incoming {
            method,
            version,
            uri,
        };

        let (mut response, response_deadline) = loop {
            if retrying && retries_left < plan.max_retries && !plan.retry_backoff.is_zero() {
                back_off(plan.retry_backoff, overall_deadline).await;
            }
            let now = clock::now();
            let attempt_deadline = match minkgw_dataplane_core::plan::attempt_timeout(
                overall_deadline,
                plan.backend_request_timeout,
                now,
            ) {
                minkgw_dataplane_core::plan::AttemptTimeout::None => None,
                minkgw_dataplane_core::plan::AttemptTimeout::Duration(d) => Some(now + d),
                minkgw_dataplane_core::plan::AttemptTimeout::Expired => {
                    break (
                        status_response(if plan.has_timeout {
                            StatusCode::GATEWAY_TIMEOUT
                        } else {
                            StatusCode::BAD_GATEWAY
                        }),
                        None,
                    );
                }
            };
            #[cfg(all(test, not(coverage)))]
            let pool = &self.faulty_retry(plan, pool, retries_left, buffered.as_ref());
            let Some(backend) = pool.select() else {
                return Ok(no_endpoint_response(plan));
            };
            let body = match (&buffered, streaming.take()) {
                (Some(b), _) => b.to_body(),
                (None, Some(b)) => b,
                (None, None) => return Ok(status_response(StatusCode::BAD_GATEWAY)),
            };
            // The single-attempt path moves the headers and the URI (a shared
            // URI would be copied when its authority is set); only a retrying
            // request pays for clones.
            let (attempt_headers, attempt_uri) = if retrying {
                (headers.clone(), incoming.uri.clone())
            } else {
                (
                    std::mem::take(&mut headers),
                    std::mem::take(&mut incoming.uri),
                )
            };
            #[cfg(test)]
            effect_log::record(|| {
                let body = buffered.as_ref().map(effect_log::payload);
                let body = body.unwrap_or_else(|| "stream".into());
                format!("send {} {body}", incoming.method)
            });
            let (upstream, target) =
                self.upstream_request(&incoming, attempt_uri, attempt_headers, plan, backend, body);
            let attempt = self.attempt(upstream, target, attempt_deadline).await;
            match attempt.map_err(|e| {
                let fault = body_fault.as_ref().and_then(|fault| fault.get());
                fault.cloned().unwrap_or(e)
            }) {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if let Some(out) = self.outliers.responded(pool, &backend, status) {
                        self.note_ejection(
                            plan,
                            &backend,
                            out,
                            &format!("{status} responses in a row"),
                        );
                    }
                    if should_retry_status(status, &plan.retry_codes, retries_left) {
                        retries_left -= 1;
                        info!(
                            "upstream {} answered {status}, retrying ({retries_left} left)",
                            plan.service_name
                        );
                        continue;
                    }
                    // Before any header is added: `Connection` is about the backend's.
                    let is_upgrade = resp.status() == StatusCode::SWITCHING_PROTOCOLS;
                    strip_hop_by_hop_headers(resp.headers_mut(), is_upgrade, false);
                    break (resp, attempt_deadline);
                }
                Err(AttemptError::Connect(why)) => {
                    self.metrics
                        .upstream_connect_errors_total
                        .with_label_values(&[plan.service_name.as_ref()])
                        .inc();
                    if let Some(out) = self.outliers.connect_failed(pool, &backend) {
                        self.note_ejection(plan, &backend, out, "a connect failure");
                    }
                    if retries_left > 0 {
                        retries_left -= 1;
                        warn!(
                            "upstream connect failed for {} ({why}), retrying ({retries_left} left)",
                            plan.service_name
                        );
                        continue;
                    }
                    warn!("upstream connect failed for {}: {why}", plan.service_name);
                    break (status_response(StatusCode::BAD_GATEWAY), None);
                }
                Err(AttemptError::ConnectionReset(why)) => {
                    if retries_left > 0 && incoming.method.is_idempotent() {
                        retries_left -= 1;
                        warn!(
                            "upstream connection reset for {} ({why}), retrying ({retries_left} left)",
                            plan.service_name
                        );
                        continue;
                    }
                    warn!("upstream connection reset for {}: {why}", plan.service_name);
                    break (status_response(StatusCode::BAD_GATEWAY), None);
                }
                Err(AttemptError::Timeout) => {
                    break (
                        status_response(if plan.has_timeout {
                            StatusCode::GATEWAY_TIMEOUT
                        } else {
                            StatusCode::BAD_GATEWAY
                        }),
                        None,
                    );
                }
                Err(AttemptError::Exchange(why)) => {
                    warn!("upstream exchange with {} failed: {why}", plan.service_name);
                    break (status_response(StatusCode::BAD_GATEWAY), None);
                }
                Err(AttemptError::TlsPolicy(why)) => {
                    warn!("upstream TLS policy rejected {}: {why}", plan.service_name);
                    break (status_response(StatusCode::BAD_GATEWAY), None);
                }
                Err(AttemptError::BodyTooLarge) => {
                    break (unread_body_response(StatusCode::PAYLOAD_TOO_LARGE), None);
                }
                Err(AttemptError::BadBody(why)) => {
                    log::debug!("request to {} abandoned: {why}", plan.service_name);
                    break (unread_body_response(StatusCode::BAD_REQUEST), None);
                }
            }
        };

        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(downstream) = downstream_upgrade
        {
            let upstream = handle_upgrade(&response);
            let service = plan.service_name.clone();
            let idle = self.upgrade_idle;
            self.upgrades.spawn_task(async move {
                let _frontend_stale = frontend_stale_guard;
                match tokio::join!(downstream, upstream) {
                    (Ok(mut down), Ok(mut up)) => {
                        if let Err(e) = copy_upgraded(&mut down, &mut up, idle).await {
                            log::debug!("upgraded connection to {service} ended: {e}");
                        }
                    }
                    (d, u) => warn!(
                        "upgrade to {service} not completed: downstream {:?}, upstream {:?}",
                        d.err().map(|e| e.to_string()),
                        u.err().map(|e| e.to_string())
                    ),
                }
            });
        } else if let Some(dl) = response_deadline
            && !response.body().is_end_stream()
        {
            // Gateway API defines request and backendRequest timeouts through
            // receipt of the full backend response body, not just response headers.
            let remaining = dl.saturating_duration_since(clock::now());
            response = response.map(|body| {
                Body::new(rama::http::layer::timeout::DeadlineBody::new(
                    remaining, body,
                ))
            });
        }

        #[cfg(all(test, not(coverage)))]
        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && Mutation::SkipRouteHeadersOnUpgrade.is_active()
        {
            return Ok(response);
        }
        // Also on a `101`: it reaches the client like any other response. The
        // headers that perform the upgrade stay: no modifier can name
        // `Connection` or `Upgrade` (`plan::is_proxy_owned_header`), and the
        // sink keeps `Sec-WebSocket-*`.
        let mut sink = ResponseHeadersMut::new(&mut response);
        plan.response_headers.apply(&mut sink);
        if let Some((origin, cors, has_credentials)) = &plan.cors {
            apply_cors_response_headers(&mut sink, origin, cors, *has_credentials);
        }
        Ok(response)
    }

    /// The pool for the next attempt, which is always `pool` unless the model
    /// checks that it finds a faulty retry.
    #[cfg(all(test, not(coverage)))]
    fn faulty_retry(
        &self,
        plan: &Forward,
        pool: &Arc<minkgw_dataplane_core::pool::Pool>,
        retries_left: u32,
        body: Option<&BufferedBody>,
    ) -> Arc<minkgw_dataplane_core::pool::Pool> {
        let retry = retries_left < plan.max_retries;
        if let Some(body) = body
            && retry
            && Mutation::MirrorEveryAttempt.is_active()
        {
            self.mirror(&plan.mirrors, body);
        }
        let newest = || dp_model::pool_of(&self.snapshot.load());
        match Mutation::RetryInNewestSnapshot.is_active() && retry {
            true => newest().unwrap_or_else(|| Arc::clone(pool)),
            false => Arc::clone(pool),
        }
    }

    /// Send `mirrors` a request whose body is complete, once for all of the
    /// primary's attempts.
    fn mirror(&self, mirrors: &[Mirror], body: &BufferedBody) {
        #[cfg(test)]
        for _ in mirrors {
            effect_log::record(|| format!("mirror {}", effect_log::payload(body)));
        }
        #[cfg(all(test, not(coverage)))]
        if dp_model::captured(mirrors) {
            return;
        }
        let trailers = body.trailers().map(Headers);
        let trailers = trailers.as_ref().map(|t| t as &dyn RequestHeaders);
        mirror_buffered(mirrors, &body.bytes, trailers, &self.metrics);
    }

    async fn attempt(
        &self,
        req: Request,
        target: UpstreamTarget,
        deadline: Option<Instant>,
    ) -> Result<Response, AttemptError> {
        let fut = self.client.send(req, target);
        let result = match deadline {
            Some(dl) => {
                match tokio::time::timeout_at(tokio::time::Instant::from_std(dl), fut).await {
                    Ok(r) => r,
                    Err(_) => return Err(AttemptError::Timeout),
                }
            }
            None => fut.await,
        };
        result.map_err(|e| match classify(&e) {
            // The connect limit can end together with the route's timeout, and
            // then the client gets the status that Gateway API defines.
            AttemptError::Connect(_) if deadline.is_some_and(|dl| clock::now() >= dl) => {
                AttemptError::Timeout
            }
            error => error,
        })
    }

    /// The request one attempt sends and where it goes: same method and
    /// target, the backend as the dial target (and URI authority for HTTP/1,
    /// or the rewritten/`Host` authority for HTTP/2), the prepared headers,
    /// and the TLS parameters as request extensions (read only when dialling).
    fn upstream_request(
        &self,
        incoming: &Incoming,
        mut uri: Uri,
        mut headers: HeaderMap,
        plan: &Forward,
        backend: SocketAddr,
        body: Body,
    ) -> (Request, UpstreamTarget) {
        let use_tls = plan.backend_tls.is_some() || plan.upstream_tls;
        // Only the authority changes here: path and query pass through
        // untouched, no string round-trip.
        uri.set_scheme(if use_tls {
            Protocol::HTTPS
        } else {
            Protocol::HTTP
        });
        let h2 = matches!(plan.protocol, BackendProtocol::Grpc | BackendProtocol::H2c);
        let authority = if h2 {
            // HTTP/2 carries the request host in `:authority` (derived from the
            // URI authority), while `UpstreamTarget.addr` drives TCP dialing
            // and connection pooling.
            plan.rewrite_hostname
                .as_deref()
                .and_then(|h| Authority::try_from(h).ok())
                .or_else(|| {
                    headers
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|h| Authority::try_from(h).ok())
                })
                .unwrap_or_else(|| Authority::from(backend))
        } else {
            Authority::from(backend)
        };
        uri.set_authority(authority);
        if h2 {
            // RFC 9113 §8.3.1: send `:authority` instead of a duplicate or
            // disagreeing `Host` header on HTTP/2 requests.
            headers.remove(HOST);
        }
        let version = if h2 {
            Version::HTTP_2
        } else if incoming.version == Version::HTTP_2 {
            Version::HTTP_11
        } else {
            incoming.version
        };

        let mut req = Request::new(body);
        *req.method_mut() = incoming.method.clone();
        *req.uri_mut() = uri;
        *req.version_mut() = version;
        *req.headers_mut() = headers;

        let ext = req.extensions();
        let mut tls_key: u64 = 0;
        if use_tls {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};

            let mut hasher = DefaultHasher::new();
            let sni = plan
                .backend_tls
                .as_ref()
                .map(|b| b.hostname.as_ref())
                .unwrap_or(plan.upstream_sni.as_ref());
            sni.hash(&mut hasher);
            let mode = match plan.backend_tls.as_ref() {
                Some(btls) => {
                    1u8.hash(&mut hasher);
                    backend_tls_key(btls).hash(&mut hasher);
                    UpstreamTlsMode::BackendPolicy(Arc::clone(btls))
                }
                None if !plan.upstream_verify => {
                    2u8.hash(&mut hasher);
                    UpstreamTlsMode::Unverified
                }
                None => {
                    3u8.hash(&mut hasher);
                    UpstreamTlsMode::DefaultRoots
                }
            };
            if let Some(identity) = plan.client_identity.as_ref() {
                1u8.hash(&mut hasher);
                client_identity_key(identity).hash(&mut hasher);
            } else {
                0u8.hash(&mut hasher);
            }
            plan.backend_tls_policy_key.hash(&mut hasher);
            plan.audit_backend_key.hash(&mut hasher);
            ext.insert(UpstreamTlsRequest {
                server_name: sni.to_string(),
                mode,
                client_identity: plan.client_identity.clone(),
                enforce: plan.enforce_backend.clone(),
                audit: plan.audit_backend.clone(),
                enforce_epoch: plan.backend_enforce_epoch.clone(),
                policy_key: plan.backend_tls_policy_key,
                backend_service: Some(Arc::clone(&plan.service_name)),
                backend_port: Some(plan.port),
            });
            // Plaintext and TLS never share a key even when nothing else differs.
            tls_key = hasher.finish() | (1 << 63);
        }
        (
            req,
            UpstreamTarget {
                addr: backend,
                tls: use_tls,
                tls_key,
                h2,
            },
        )
    }

    fn note_ejection(&self, plan: &Forward, addr: &SocketAddr, out: Duration, why: &str) {
        let svc = plan.service_name.as_ref();
        self.metrics
            .upstream_ejections_total
            .with_label_values(&[svc])
            .inc();
        warn!(
            "ejected {addr} from {svc}:{} for {out:?} after {why}",
            plan.port
        );
    }
}

/// An IP address as text without a heap allocation (an IPv6 address is at
/// most 39 characters).
fn ip_text(ip: IpAddr) -> arrayvec::ArrayString<45> {
    let mut buf = arrayvec::ArrayString::<45>::new();
    let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("{ip}"));
    buf
}

/// Name the scheme and the host that the client used in `X-Forwarded-Proto` and
/// `X-Forwarded-Host`, unless the request has these headers: they may be those
/// of a load balancer in front of the Gateway. For the same reason a request
/// that came over plain HTTP gets no scheme: TLS may have ended before.
fn add_forwarded_origin(headers: &mut HeaderMap, is_tls: bool, host: &str) {
    if is_tls && !headers.contains_key(X_FORWARDED_PROTO) {
        headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    }
    if !host.is_empty()
        && !headers.contains_key(X_FORWARDED_HOST)
        && let Ok(host) = HeaderValue::from_str(host)
    {
        headers.insert(X_FORWARDED_HOST, host);
    }
}

/// The place of the Service, in the access log and in the `host` label of the
/// request metrics, for a request that the dataplane answers itself: a redirect,
/// a CORS preflight or an error. A Service cannot have a name with `_`.
const GATEWAY_REPLY: &str = "gateway_reply";

/// `service` is the name of the Service that got the request, or a word with `_`
/// that says why none did.
fn access_log(
    peer_ip: Option<IpAddr>,
    method: &str,
    path: &str,
    service: &str,
    status: u16,
    start: Instant,
    host: &str,
) {
    if access_log_enabled() {
        let peer = peer_ip.map_or_else(|| "-".to_string(), |ip| ip.to_string());
        let seconds = start.elapsed().as_secs_f64();
        let host = if host.is_empty() { "-" } else { host };
        info!(
            target: "minkgw_dataplane::access",
            "{peer} {method} {path} {service} {status} {seconds:.3}s {host}"
        );
    }
}

/// Connection-phase failures (dial, TLS) are distinguished from failures of
/// an established exchange so retries and outlier ejection only fire when
/// the backend never answered.
///
/// TCP connection resets and premature EOFs before response headers
/// (`ConnectionReset`) are retried only for idempotent methods when the route
/// configures retries, without falsely ejecting healthy endpoints that close
/// idle keep-alive sockets.
fn classify(err: &BoxError) -> AttemptError {
    let mut connection_reset: Option<String> = None;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err.as_ref());
    while let Some(e) = cur {
        if let Some(policy_err) = e.downcast_ref::<TlsPolicyError>() {
            return AttemptError::TlsPolicy(policy_err.0.clone());
        }
        if let Some(ce) = e.downcast_ref::<ConnectionError>() {
            return match ce.domain() {
                ConnectionErrorDomain::Transport | ConnectionErrorDomain::Application => {
                    AttemptError::Connect(ce.to_string())
                }
                _ => AttemptError::Exchange(ce.to_string()),
            };
        }
        if e.downcast_ref::<ConnectTimeout>().is_some() {
            return AttemptError::Connect(e.to_string());
        }
        if e.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
            return AttemptError::Timeout;
        }
        if e.downcast_ref::<rama::http::body::util::LengthLimitError>()
            .is_some()
        {
            return AttemptError::BodyTooLarge;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::ConnectionRefused {
                return AttemptError::Connect(io_err.to_string());
            }
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) && connection_reset.is_none()
            {
                connection_reset = Some(io_err.to_string());
            }
        }
        if let Some(http_err) = e.downcast_ref::<rama::http::core::Error>()
            && (http_err.is_incomplete_message() || http_err.is_closed() || http_err.is_canceled())
            && connection_reset.is_none()
        {
            connection_reset = Some(http_err.to_string());
        }
        cur = e.source();
    }
    if let Some(why) = connection_reset {
        return AttemptError::ConnectionReset(why);
    }
    AttemptError::Exchange(err.to_string())
}

fn reply_response(reply: Reply) -> Response {
    reply_response_with_auth_headers(reply, &[])
}

fn reply_response_with_auth_headers(
    reply: Reply,
    auth_response_headers: &[HeaderMutationOp],
) -> Response {
    reply_response_with_cors_and_auth_headers(reply, None, auth_response_headers)
}

fn reply_response_with_cors_and_auth_headers(
    reply: Reply,
    cors: Option<&(String, Arc<minkgw_dataplane_core::router::CorsConfig>, bool)>,
    auth_response_headers: &[HeaderMutationOp],
) -> Response {
    let body = if reply.body.is_empty() {
        Body::empty()
    } else {
        Body::new(Full::new(reply.body))
    };
    let mut resp = Response::new(body);
    *resp.status_mut() =
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in &reply.headers {
        if let (Some(n), Some(v)) = (rama_name(name), rama_value(value)) {
            if n == CONTENT_LENGTH {
                resp.headers_mut().insert(n, v);
            } else {
                resp.headers_mut().append(n, v);
            }
        }
    }
    if let Some((origin, cors_cfg, has_credentials)) = cors {
        apply_cors_response_headers(
            &mut HeadersMut(resp.headers_mut()),
            origin,
            cors_cfg,
            *has_credentials,
        );
    }
    if !auth_response_headers.is_empty() {
        apply_header_mutation_ops(auth_response_headers, &mut HeadersMut(resp.headers_mut()));
    }
    if !reply.keepalive {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

/// The answer for a backend without an endpoint: 503 while its Service has none
/// that is ready, and 500 if there is no such Service or port.
fn no_endpoint_response(plan: &Forward) -> Response {
    let (service, port) = (&plan.service_name, plan.port);
    let status = if plan.pool.is_some() {
        warn!("no ready endpoint for {service}:{port}");
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        warn!("no Service with this port for {service}:{port}");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    if plan.protocol == BackendProtocol::Grpc {
        return reply_response(Reply::grpc_unavailable());
    }
    status_response(status)
}

fn status_response(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const HTTP2_SETTINGS: HeaderName = HeaderName::from_static("http2-settings");

/// Whether a `Connection` token is one of its options, or a header that a
/// peer may not name away, and so not the name of a header to drop.
fn is_connection_option(token: &str) -> bool {
    [
        "close",
        "keep-alive",
        "connection",
        "proxy-connection",
        "te",
        "upgrade",
        "host",
        "content-length",
        "transfer-encoding",
    ]
    .iter()
    .any(|option| token.eq_ignore_ascii_case(option))
}

fn connection_tokens(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(CONNECTION)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

/// Drop the headers that `Connection` names (RFC 9110 §7.6.1) and take their
/// names out of it, so that it names only what its sender sent: a header that
/// is set later, such as an authorization server's, is not the sender's to
/// remove.
fn drop_nominated_headers(headers: &mut HeaderMap) {
    if connection_tokens(headers).all(is_connection_option) {
        return;
    }
    let (options, nominated): (Vec<String>, Vec<String>) = connection_tokens(headers)
        .map(str::to_owned)
        .partition(|token| is_connection_option(token));
    for name in nominated
        .iter()
        .filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
    {
        headers.remove(&name);
    }
    match HeaderValue::from_str(&options.join(", ")) {
        Ok(value) if !options.is_empty() => {
            headers.insert(CONNECTION, value);
        }
        _ => {
            headers.remove(CONNECTION);
        }
    }
}

/// Whether an `Upgrade` protocol carries HTTP requests: HTTP/2 in cleartext
/// (`h2c`, and `h2c-14` in drafts), another version of HTTP, or TLS (RFC 2817).
fn carries_http(protocol: &str) -> bool {
    let name = protocol.split('/').next().unwrap_or(protocol);
    let name = name.trim().to_ascii_lowercase();
    matches!(name.as_str(), "http" | "h2" | "tls") || name.starts_with("h2c")
}

/// Take the protocols that carry HTTP out of a client's `Upgrade`. An accepted
/// upgrade is a tunnel, so its requests would reach the backend without
/// routing, authorization and header changes. A server may ignore `Upgrade`
/// (RFC 9110 §7.8), and the client then goes on with HTTP/1.1.
fn drop_http_upgrades(headers: &mut HeaderMap) {
    headers.remove(HTTP2_SETTINGS);
    if !headers.contains_key(UPGRADE) {
        return;
    }
    let others = headers
        .get_all(UPGRADE)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter(|protocol| !protocol.is_empty() && !carries_http(protocol))
        .collect::<Vec<_>>()
        .join(", ");
    match HeaderValue::from_str(&others) {
        Ok(value) if !others.is_empty() => {
            headers.insert(UPGRADE, value);
        }
        _ => {
            headers.remove(UPGRADE);
        }
    }
}

/// Whether the request has at most one length for its body. The HTTP/2 server
/// accepts several and reads the first; an HTTP/1 backend could read another one
/// and take the rest for a second request (RFC 9110 §8.6). Lines that repeat the
/// length become one.
fn has_one_content_length(headers: &mut HeaderMap) -> bool {
    let mut lines = headers.get_all(CONTENT_LENGTH).iter();
    let Some(first) = lines.next() else {
        return true;
    };
    let digits = !first.is_empty() && first.as_bytes().iter().all(u8::is_ascii_digit);
    let mut repeated = false;
    for line in lines {
        repeated = true;
        if line != first {
            return false;
        }
    }
    if repeated {
        let first = first.clone();
        headers.insert(CONTENT_LENGTH, first);
    }
    digits
}

/// `uri` with another path, unless that makes it too long to be sent.
fn rewritten_uri(path: &str, uri: &Uri) -> Option<Uri> {
    // The real host follows for each attempt. Without one, a path that starts
    // with `//` would be read as a host.
    let rewritten = match uri.query() {
        Some(query) => format!("http://backend{path}?{query}"),
        None => format!("http://backend{path}"),
    };
    rewritten.parse().ok()
}

/// Strip RFC 9110 §7.6.1 hop-by-hop headers (plus `Proxy-Connection`) so
/// downstream `Connection: close` does not poison upstream keep-alive pooling
/// or emit invalid connection headers on HTTP/2. Framing headers (`Host`,
/// `Content-Length`, `Transfer-Encoding`) are left to body/framing handling.
fn strip_hop_by_hop_headers(
    headers: &mut HeaderMap,
    preserve_upgrade: bool,
    preserve_te_trailers: bool,
) {
    drop_nominated_headers(headers);

    headers.remove(CONNECTION);
    if preserve_upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }
    headers.remove(KEEP_ALIVE);
    headers.remove(PROXY_CONNECTION);
    if !preserve_upgrade {
        headers.remove(UPGRADE);
    }

    let keep_trailers = preserve_te_trailers
        && headers
            .get_all(TE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|raw| {
                raw.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
            });
    headers.remove(TE);
    if keep_trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }
}

/// Frame a buffered request so that its trailers are sent. The HTTP/1 client
/// sends them only in a chunked body, and only those that `Trailer` names.
/// HTTP/2 needs neither header.
fn frame_for_trailers(headers: &mut HeaderMap, trailers: &HeaderMap, h2_upstream: bool) {
    headers.remove(CONTENT_LENGTH);
    headers.remove(TRANSFER_ENCODING);
    if h2_upstream {
        return;
    }
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    // The client may have announced none of them, or only some.
    let announced: HashSet<HeaderName> = headers
        .get_all(TRAILER)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in trailers.keys() {
        if is_permitted_trailer(name.as_str()) && !announced.contains(name) {
            headers.append(TRAILER, HeaderValue::from(name.clone()));
        }
    }
}

/// The wall clock, for timestamps that leave the pod.
fn wall_now() -> SystemTime {
    #[cfg(test)]
    if let Some(now) = WALL_NOW.get() {
        return now;
    }
    clock::wall_now()
}

#[cfg(test)]
thread_local! {
    /// A scripted wall clock for the test on this thread.
    pub(super) static WALL_NOW: std::cell::Cell<Option<SystemTime>> =
        const { std::cell::Cell::new(None) };
}

/// The order in which a request reaches the authorization server, the mirrors
/// and the primary, recorded where each call is made. One log per test, on the
/// thread of its runtime.
#[cfg(test)]
pub(super) mod effect_log {
    use super::{BufferedBody, HeaderValue};
    use std::cell::RefCell;

    thread_local! {
        static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    pub(in super::super) fn record(effect: impl FnOnce() -> String) {
        LOG.with_borrow_mut(|log| log.push(effect()));
    }

    pub(super) fn payload(body: &BufferedBody) -> String {
        let trailers = body.trailers().into_iter().flat_map(|t| t.iter());
        trailers.fold(
            format!("{:?}", String::from_utf8_lossy(&body.bytes)),
            |out, (name, value): (_, &HeaderValue)| format!("{out} {name}={value:?}"),
        )
    }

    pub(in super::super) fn take() -> Vec<String> {
        LOG.take()
    }
}

#[cfg(test)]
pub(super) fn ext_authz_test_metrics() -> Arc<ProxyMetrics> {
    tests::test_metrics()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An HTTP/2 client need not announce its trailers, but the HTTP/1 client
    /// sends only announced ones.
    #[test]
    fn buffered_trailers_are_framed_for_the_protocol_of_the_backend() {
        let trailers = [("x-a", "1"), ("x-b", "2")].map(|(name, value)| {
            let name = HeaderName::from_static(name);
            (name, HeaderValue::from_static(value))
        });
        let trailers: HeaderMap = trailers.into_iter().collect();
        let framed = |announced: Option<&'static str>, h2| {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
            if let Some(names) = announced {
                headers.insert(TRAILER, HeaderValue::from_static(names));
            }
            frame_for_trailers(&mut headers, &trailers, h2);
            assert!(!headers.contains_key(CONTENT_LENGTH));
            let all = |name| {
                let values = headers.get_all(name).iter();
                values
                    .map(|v| v.to_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            };
            (all(TRANSFER_ENCODING), all(TRAILER).join(", "))
        };
        let chunked = vec!["chunked".to_string()];
        assert_eq!(framed(None, false), (chunked.clone(), "x-a, x-b".into()));
        assert_eq!(
            framed(Some("x-b, x-a"), false),
            (chunked, "x-b, x-a".into())
        );
        assert_eq!(framed(None, true), (vec![], String::new()));
        // A partial announcement is completed, whatever its case.
        let chunked = vec!["chunked".to_string()];
        assert_eq!(
            framed(Some("x-a"), false),
            (chunked.clone(), "x-a, x-b".into())
        );
        assert_eq!(framed(Some("X-B"), false), (chunked, "X-B, x-a".into()));
    }

    #[tokio::test]
    async fn a_body_over_the_route_limit_is_classified_as_too_large_wherever_it_sits_in_the_chain()
    {
        let over = Body::new(Full::new(Bytes::from_static(b"0123456789"))).limited(4);
        let direct: BoxError = Box::new(over.collect().await.expect_err("the limited body errors"));
        assert_eq!(classify(&direct), AttemptError::BodyTooLarge);
        #[derive(Debug)]
        struct Wrapped(BoxError);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "sending request body")
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0.as_ref())
            }
        }
        let inner: BoxError = Box::new(
            Body::new(Full::new(Bytes::from_static(b"0123456789")))
                .limited(4)
                .collect()
                .await
                .err()
                .unwrap(),
        );
        let nested: BoxError = Box::new(Wrapped(inner));
        assert_eq!(classify(&nested), AttemptError::BodyTooLarge);
        let other: BoxError = "connection reset".into();
        assert!(matches!(classify(&other), AttemptError::Exchange(_)));
    }

    async fn spawn_delayed_backend(
        steps: Vec<(Duration, u16, Duration)>,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let step_idx = hits_bg.fetch_add(1, Ordering::SeqCst);
                let (header_delay, code, body_delay) =
                    steps.get(step_idx).copied().unwrap_or_else(|| {
                        *steps
                            .last()
                            .unwrap_or(&(Duration::ZERO, 200, Duration::ZERO))
                    });
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if !header_delay.is_zero() {
                        tokio::time::sleep(header_delay).await;
                    }
                    let head = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
                    );
                    if stream.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    if !body_delay.is_zero() {
                        tokio::time::sleep(body_delay).await;
                    }
                    let _ = stream.write_all(b"ok").await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (addr, hits)
    }

    pub(super) fn test_metrics() -> Arc<ProxyMetrics> {
        static METRICS: std::sync::OnceLock<Arc<ProxyMetrics>> = std::sync::OnceLock::new();
        Arc::clone(METRICS.get_or_init(|| Arc::new(ProxyMetrics::new())))
    }

    fn test_proxy_and_plan(
        addr: SocketAddr,
        request_timeout: Option<Duration>,
        backend_request_timeout: Option<Duration>,
        max_retries: u32,
        retry_codes: Vec<u16>,
    ) -> (ProxyService, Forward) {
        use minkgw_dataplane_core::metrics::RouteMetrics;
        use minkgw_dataplane_core::outlier::OutlierConfig;
        use minkgw_dataplane_core::plan::HeaderMutations;
        use minkgw_dataplane_core::pool::Pool;
        use rama::rt::Executor;

        let metrics = test_metrics();
        let service_name: Arc<str> = Arc::from("slow-backend");
        let route_metrics = Arc::new(RouteMetrics::new(&metrics, &service_name, "http"));
        let proxy = ProxyService::new(
            SnapshotSlot::default(),
            metrics,
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );
        let plan = Forward {
            service_name,
            port: addr.port(),
            pool: Some(Arc::new(Pool::new([addr]))),
            backend_tls: None,
            client_identity: None,
            enforce_backend: None,
            backend_tls_policy_key: 0,
            audit_backend: None,
            audit_backend_key: 0,
            backend_enforce_epoch: None,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout,
            request_timeout,
            has_timeout: request_timeout.is_some() || backend_request_timeout.is_some(),
            max_retries,
            retry_codes: Arc::new(retry_codes),
            retry_backoff: Duration::ZERO,
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: route_metrics,
            trace: None,
            external_auth_filters: Arc::new(Vec::new()),
            mirrors: Vec::new(),
            deferred_mirrors: Vec::new(),
        };
        (proxy, plan)
    }

    #[tokio::test]
    async fn backend_request_timeout_fires_even_when_request_timeout_is_larger() {
        let (addr, _hits) =
            spawn_delayed_backend(vec![(Duration::from_millis(700), 200, Duration::ZERO)]).await;
        let (proxy, plan) = test_proxy_and_plan(
            addr,
            Some(Duration::from_secs(10)),
            Some(Duration::from_millis(120)),
            0,
            vec![],
        );
        let req = Request::builder().uri("/slow").body(Body::empty()).unwrap();
        let started = Instant::now();
        let resp = proxy.forward(req, &plan, None, None).await;
        let elapsed = started.elapsed();

        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(
            elapsed < Duration::from_millis(550),
            "expected backendRequest (~120ms) to abort before backend's 700ms reply, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn backend_request_timeout_terminates_slow_response_body_after_headers() {
        // Backend sends 200 + Content-Length immediately, then stalls 600ms
        // before sending its 2-byte body. With backendRequest=100ms the body
        // stream must terminate with an error rather than delivering the body.
        let (addr, _hits) =
            spawn_delayed_backend(vec![(Duration::ZERO, 200, Duration::from_millis(600))]).await;
        let (proxy, plan) = test_proxy_and_plan(
            addr,
            Some(Duration::from_secs(10)),
            Some(Duration::from_millis(100)),
            0,
            vec![],
        );
        let req = Request::builder()
            .uri("/slow-body")
            .body(Body::empty())
            .unwrap();
        let started = Instant::now();
        let resp = proxy.forward(req, &plan, None, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body_res = resp.into_body().collect().await;
        let elapsed = started.elapsed();

        assert!(
            body_res.is_err(),
            "slow response body must error once backendRequest deadline expires"
        );
        assert!(
            elapsed < Duration::from_millis(450),
            "expected slow body to abort near 100ms, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn overall_request_timeout_terminates_slow_body_after_retry() {
        // Attempt 1 spends 140ms and returns 500 -> retried.
        // Attempt 2 sends 200 headers immediately, then stalls 300ms before its
        // body. Remaining overall budget (~120ms) is tighter than
        // backendRequest (400ms), so the body must terminate near ~260ms total.
        let (addr, _hits) = spawn_delayed_backend(vec![
            (Duration::from_millis(140), 500, Duration::ZERO),
            (Duration::ZERO, 200, Duration::from_millis(300)),
        ])
        .await;
        let (proxy, plan) = test_proxy_and_plan(
            addr,
            Some(Duration::from_millis(260)),
            Some(Duration::from_millis(400)),
            2,
            vec![500],
        );
        let req = Request::builder()
            .uri("/retry-slow-body")
            .body(Body::empty())
            .unwrap();
        let started = Instant::now();
        let resp = proxy.forward(req, &plan, None, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body_res = resp.into_body().collect().await;
        let elapsed = started.elapsed();

        assert!(
            body_res.is_err(),
            "slow body on retry must be terminated by remaining overall request deadline"
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "expected overall request deadline (~260ms) to abort slow retry body, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn overall_request_timeout_budget_is_shared_across_retries() {
        use std::sync::atomic::Ordering;

        // Each attempt sleeps 160ms (< 220ms backendRequest timeout).
        // Attempt 1 returns 500 -> retried; attempt 2 starts with ~110ms left
        // of the 270ms overall request budget, so attempt 2 must time out
        // instead of getting a fresh 270ms window and succeeding with 200.
        let (addr, hits) = spawn_delayed_backend(vec![
            (Duration::from_millis(160), 500, Duration::ZERO),
            (Duration::from_millis(160), 200, Duration::ZERO),
        ])
        .await;
        let (proxy, plan) = test_proxy_and_plan(
            addr,
            Some(Duration::from_millis(270)),
            Some(Duration::from_millis(220)),
            2,
            vec![500],
        );
        let req = Request::builder()
            .uri("/retry-budget")
            .body(Body::empty())
            .unwrap();
        let started = Instant::now();
        let resp = proxy.forward(req, &plan, None, None).await;
        let elapsed = started.elapsed();

        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "second attempt should have started and timed out"
        );
        assert!(
            elapsed < Duration::from_millis(450),
            "overall request budget (~270ms) should cap total retry time, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn retry_succeeds_when_attempts_fit_within_request_and_backend_timeouts() {
        use std::sync::atomic::Ordering;

        let (addr, hits) = spawn_delayed_backend(vec![
            (Duration::from_millis(60), 500, Duration::ZERO),
            (Duration::from_millis(60), 200, Duration::from_millis(20)),
        ])
        .await;
        let (proxy, plan) = test_proxy_and_plan(
            addr,
            Some(Duration::from_millis(1000)),
            Some(Duration::from_millis(300)),
            2,
            vec![500],
        );
        let req = Request::builder()
            .uri("/retry-ok")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.forward(req, &plan, None, None).await;

        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp
            .into_body()
            .collect()
            .await
            .expect("body within deadline succeeds")
            .to_bytes();
        assert_eq!(body.as_ref(), b"ok");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn grpc_h2_request_and_response_header_modifiers_end_to_end() {
        use minkgw_dataplane_core::plan::HeaderMutations;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use tokio::net::TcpListener;

        // Real HTTP/2 backend that records every received request header and
        // returns a response header for response_headers modifier verification.
        let received = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String)>::new()));
        let received_bg = Arc::clone(&received);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let received = Arc::clone(&received_bg);
                    async move {
                        let pairs: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_string(),
                                    v.to_str().unwrap_or_default().to_string(),
                                )
                            })
                            .collect();
                        *received.lock().await = pairs;
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .header("x-resp-remove", "drop-me")
                            .header("x-resp-add", "backend-val")
                            .body(Body::empty())
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let (proxy, mut plan) = test_proxy_and_plan(addr, None, None, 0, vec![]);
        plan.protocol = BackendProtocol::Grpc;
        plan.request_headers = HeaderMutations {
            set: Arc::new(vec![
                (
                    http::HeaderName::from_static("x-header-set-1"),
                    http::HeaderValue::from_static("header-set-1"),
                ),
                (
                    http::HeaderName::from_static("x-header-set-2"),
                    http::HeaderValue::from_static("header-set-2"),
                ),
            ]),
            add: Arc::new(vec![
                (
                    http::HeaderName::from_static("x-header-add-1"),
                    http::HeaderValue::from_static("header-add-1"),
                ),
                (
                    http::HeaderName::from_static("x-header-add-2"),
                    http::HeaderValue::from_static("header-add-2"),
                ),
            ]),
            remove: Arc::new(vec![
                http::HeaderName::from_static("x-header-remove-1"),
                http::HeaderName::from_static("x-header-remove-2"),
            ]),
            ..Default::default()
        };
        plan.response_headers = HeaderMutations {
            set: Arc::new(vec![(
                http::HeaderName::from_static("x-resp-set"),
                http::HeaderValue::from_static("proxy-set"),
            )]),
            add: Arc::new(vec![(
                http::HeaderName::from_static("x-resp-add"),
                http::HeaderValue::from_static("proxy-add"),
            )]),
            remove: Arc::new(vec![http::HeaderName::from_static("x-resp-remove")]),
            ..Default::default()
        };

        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://grpc.example.com/gateway_api_conformance.echo_basic.grpcecho.GrpcEcho/EchoTwo")
            .header("content-type", "application/grpc")
            .header("x-header-set-1", "original-set-1")
            .header("x-header-add-1", "existing-add-1")
            .header("x-header-remove-1", "should-be-removed-1")
            .header("some-other-header", "keep-me")
            .body(Body::empty())
            .unwrap();

        let resp = proxy.forward(req, &plan, None, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-resp-set")
                .and_then(|v| v.to_str().ok()),
            Some("proxy-set")
        );
        assert_eq!(
            resp.headers()
                .get("x-resp-add")
                .and_then(|v| v.to_str().ok()),
            Some("backend-val,proxy-add")
        );
        assert!(resp.headers().get("x-resp-remove").is_none());

        let got = received.lock().await;
        let find = |k: &str| {
            got.iter()
                .find(|(name, _)| name == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("x-header-set-1"), Some("header-set-1"));
        assert_eq!(find("x-header-set-2"), Some("header-set-2"));
        assert_eq!(find("x-header-add-1"), Some("existing-add-1,header-add-1"));
        assert_eq!(find("x-header-add-2"), Some("header-add-2"));
        assert_eq!(find("x-header-remove-1"), None);
        assert_eq!(find("x-header-remove-2"), None);
        assert_eq!(find("some-other-header"), Some("keep-me"));
    }

    #[tokio::test]
    async fn grpc_h2_two_stage_rule_and_backend_header_modifiers_end_to_end() {
        use minkgw_dataplane_core::plan::{HeaderMutationSet, HeaderMutations};
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use tokio::net::TcpListener;

        let received = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String)>::new()));
        let received_bg = Arc::clone(&received);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let received = Arc::clone(&received_bg);
                    async move {
                        let pairs: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_string(),
                                    v.to_str().unwrap_or_default().to_string(),
                                )
                            })
                            .collect();
                        *received.lock().await = pairs;
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(Body::empty())
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let (proxy, mut plan) = test_proxy_and_plan(addr, None, None, 0, vec![]);
        plan.protocol = BackendProtocol::Grpc;
        plan.request_headers = HeaderMutations {
            set: Arc::new(vec![(
                http::HeaderName::from_static("x-rule-also"),
                http::HeaderValue::from_static("rule"),
            )]),
            ..Default::default()
        }
        .with_then(HeaderMutationSet {
            add: Arc::new(vec![(
                http::HeaderName::from_static("x-backend-only"),
                http::HeaderValue::from_static("v2"),
            )]),
            ..Default::default()
        });
        plan.response_headers = HeaderMutations {
            set: Arc::new(vec![(
                http::HeaderName::from_static("x-rule-resp"),
                http::HeaderValue::from_static("rule"),
            )]),
            ..Default::default()
        }
        .with_then(HeaderMutationSet {
            set: Arc::new(vec![(
                http::HeaderName::from_static("x-backend-resp"),
                http::HeaderValue::from_static("v2"),
            )]),
            ..Default::default()
        });

        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://grpc.example.com/pkg.Echo/BackendMod")
            .header("content-type", "application/grpc")
            .body(Body::empty())
            .unwrap();

        let resp = proxy.forward(req, &plan, None, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-rule-resp")
                .and_then(|v| v.to_str().ok()),
            Some("rule")
        );
        assert_eq!(
            resp.headers()
                .get("x-backend-resp")
                .and_then(|v| v.to_str().ok()),
            Some("v2")
        );

        let got = received.lock().await;
        let find = |k: &str| {
            got.iter()
                .find(|(name, _)| name == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("x-rule-also"), Some("rule"));
        assert_eq!(find("x-backend-only"), Some("v2"));
    }

    #[tokio::test]
    async fn grpc_h2_invalid_backend_weighted_split_returns_unavailable_and_forwards() {
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{
            HostRoutes, ListenerBucket, PathRoute, ProxySnapshot, WeightedBackendEntry,
        };
        use minkgw_dataplane_core::types::PathMatchType;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |_req: Request| {
                    let hits = Arc::clone(&hits_bg);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .body(Body::empty())
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let make_route = |path: &str,
                          service_namespace: &str,
                          service_name: &str,
                          port: u16,
                          unresolved_filter: bool,
                          weighted_backends: Vec<WeightedBackendEntry>| {
            let total_weight = weighted_backends.iter().map(|b| b.weight).sum();
            PathRoute {
                path: Arc::from(path),
                match_type: PathMatchType::Prefix,
                service_namespace: Arc::from(service_namespace),
                service_name: Arc::from(service_name),
                port,
                max_retries: 0,
                upstream_tls: false,
                upstream_sni: Arc::from(""),
                upstream_verify: false,
                protocol: BackendProtocol::Grpc,
                request_headers_add: Arc::new(Vec::new()),
                request_headers_set: Arc::new(Vec::new()),
                request_headers_remove: Arc::new(Vec::new()),
                response_headers_add: Arc::new(Vec::new()),
                response_headers_set: Arc::new(Vec::new()),
                response_headers_remove: Arc::new(Vec::new()),
                header_matches: Vec::new(),
                method_match: None,
                query_param_matches: Vec::new(),
                redirect: None,
                url_rewrite: None,
                listener_name: Arc::from("grpc"),
                mirror_backends: Vec::new(),
                weighted_backends,
                request_timeout: None,
                backend_request_timeout: None,
                cors: None,
                retry_codes: Arc::new(Vec::new()),
                retry_backoff: Duration::ZERO,
                total_weight,
                unresolved_filter,
                route_hostname_specificity: 0,
                external_auth_filters: Arc::new(Vec::new()),
            }
        };

        let weighted_entry =
            |ns: &str, name: &str, port: u16, weight: u32, unresolved_filter: bool| {
                WeightedBackendEntry {
                    service_namespace: Arc::from(ns),
                    service_name: Arc::from(name),
                    port,
                    weight,
                    request_headers_add: Arc::new(Vec::new()),
                    request_headers_set: Arc::new(Vec::new()),
                    request_headers_remove: Arc::new(Vec::new()),
                    response_headers_add: Arc::new(Vec::new()),
                    response_headers_set: Arc::new(Vec::new()),
                    response_headers_remove: Arc::new(Vec::new()),
                    unresolved_filter,
                    url_rewrite: None,
                }
            };

        let split_route = make_route(
            "/pkg.Echo/Split",
            "ns",
            "grpc-ok",
            addr.port(),
            false,
            vec![
                weighted_entry("ns", "grpc-ok", addr.port(), 1, false),
                weighted_entry("", "", 0, 1, false),
            ],
        );
        let no_pool_route =
            make_route("/pkg.Echo/NoPool", "ns", "missing-svc", 8080, false, vec![]);
        let ext_rule_route = make_route("/pkg.Echo/ExtRule", "", "", 0, true, vec![]);
        let ext_backend_split_route = make_route(
            "/pkg.Echo/ExtBackendSplit",
            "ns",
            "grpc-ok",
            addr.port(),
            false,
            vec![
                weighted_entry("ns", "grpc-ok", addr.port(), 1, false),
                weighted_entry("", "", 0, 1, true),
            ],
        );

        let host_routes = HostRoutes {
            exact_map: std::iter::empty().collect(),
            rules: vec![
                split_route,
                no_pool_route,
                ext_rule_route,
                ext_backend_split_route,
            ],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: [("grpc.example.com".to_string(), host_routes)]
                .into_iter()
                .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snapshot = ProxySnapshot::default();
        snapshot.listeners_by_port.insert(80, vec![bucket]);
        snapshot.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("grpc-ok"), addr.port()),
            Arc::new(Pool::new([addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snapshot));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let mut ok_count = 0usize;
        let mut unavailable_count = 0usize;
        for _ in 0..2 {
            let req = Request::builder()
                .method("POST")
                .version(Version::HTTP_2)
                .uri("http://grpc.example.com/pkg.Echo/Split")
                .header("content-type", "application/grpc")
                .body(Body::empty())
                .unwrap();

            let resp = proxy.handle(req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("application/grpc")
            );
            match resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
            {
                Some("0") => ok_count += 1,
                Some("14") => {
                    assert!(resp.body().is_end_stream());
                    unavailable_count += 1;
                }
                other => panic!("unexpected grpc-status: {other:?}"),
            }
        }
        assert_eq!(ok_count, 1);
        assert_eq!(unavailable_count, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let missing_req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://grpc.example.com/pkg.Echo/NoPool")
            .header("content-type", "application/grpc")
            .body(Body::empty())
            .unwrap();
        let missing_resp = proxy.handle(missing_req).await;
        assert_eq!(missing_resp.status(), StatusCode::OK);
        assert_eq!(
            missing_resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/grpc")
        );
        assert_eq!(
            missing_resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("14")
        );
        assert!(missing_resp.body().is_end_stream());

        let ext_rule_req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://grpc.example.com/pkg.Echo/ExtRule")
            .header("content-type", "application/grpc")
            .body(Body::empty())
            .unwrap();
        let ext_rule_resp = proxy.handle(ext_rule_req).await;
        assert_eq!(
            ext_rule_resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "rule-level unresolved ExtensionRef must return HTTP 500"
        );

        let mut ext_split_ok = 0usize;
        let mut ext_split_500 = 0usize;
        for _ in 0..2 {
            let req = Request::builder()
                .method("POST")
                .version(Version::HTTP_2)
                .uri("http://grpc.example.com/pkg.Echo/ExtBackendSplit")
                .header("content-type", "application/grpc")
                .body(Body::empty())
                .unwrap();

            let resp = proxy.handle(req).await;
            match resp.status() {
                StatusCode::OK => {
                    assert_eq!(
                        resp.headers()
                            .get("grpc-status")
                            .and_then(|v| v.to_str().ok()),
                        Some("0")
                    );
                    ext_split_ok += 1;
                }
                StatusCode::INTERNAL_SERVER_ERROR => ext_split_500 += 1,
                other => panic!("unexpected status for ExtBackendSplit: {other}"),
            }
        }
        assert_eq!(ext_split_ok, 1);
        assert_eq!(ext_split_500, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn http1_backend_url_rewrite_preserves_query_and_rewrites_host_end_to_end() {
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{
            HostRoutes, ListenerBucket, PathRoute, ProxySnapshot, UrlRewriteConfig,
            WeightedBackendEntry,
        };
        use minkgw_dataplane_core::types::PathMatchType;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use tokio::net::TcpListener;

        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String)>::new()));
        let captured_bg = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let captured = Arc::clone(&captured_bg);
                    async move {
                        let path = req
                            .uri()
                            .path()
                            .map(|p| p.as_encoded_str())
                            .unwrap_or_default();
                        let pq = match req.uri().query().map(|q| q.as_encoded_str()) {
                            Some(q) => format!("{path}?{q}"),
                            None => path.into_owned(),
                        };
                        let host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        captured.lock().await.push((pq, host));
                        Ok::<_, std::convert::Infallible>(Response::new(Body::from("ok")))
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let route = PathRoute {
            path: Arc::from("/prefix"),
            match_type: PathMatchType::Prefix,
            service_namespace: Arc::from("ns"),
            service_name: Arc::from("svc-a"),
            port: addr.port(),
            max_retries: 0,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            request_headers_add: Arc::new(Vec::new()),
            request_headers_set: Arc::new(Vec::new()),
            request_headers_remove: Arc::new(Vec::new()),
            response_headers_add: Arc::new(Vec::new()),
            response_headers_set: Arc::new(Vec::new()),
            response_headers_remove: Arc::new(Vec::new()),
            header_matches: Vec::new(),
            method_match: None,
            query_param_matches: Vec::new(),
            redirect: None,
            url_rewrite: None,
            listener_name: Arc::from("http"),
            mirror_backends: Vec::new(),
            weighted_backends: vec![WeightedBackendEntry {
                service_namespace: Arc::from("ns"),
                service_name: Arc::from("svc-a"),
                port: addr.port(),
                weight: 1,
                request_headers_add: Arc::new(Vec::new()),
                request_headers_set: Arc::new(Vec::new()),
                request_headers_remove: Arc::new(Vec::new()),
                response_headers_add: Arc::new(Vec::new()),
                response_headers_set: Arc::new(Vec::new()),
                response_headers_remove: Arc::new(Vec::new()),
                unresolved_filter: false,
                url_rewrite: Some(UrlRewriteConfig {
                    hostname: Some(Arc::from("backend.internal")),
                    path: Some("/rewritten-prefix".to_string()),
                    path_type: "ReplacePrefixMatch".to_string(),
                }),
            }],
            request_timeout: None,
            backend_request_timeout: None,
            cors: None,
            retry_codes: Arc::new(Vec::new()),
            retry_backoff: Duration::ZERO,
            total_weight: 1,
            unresolved_filter: false,
            route_hostname_specificity: 0,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let host_routes = HostRoutes {
            exact_map: std::iter::empty().collect(),
            rules: vec![route],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: [("example.com".to_string(), host_routes)]
                .into_iter()
                .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snapshot = ProxySnapshot::default();
        snapshot.listeners_by_port.insert(80, vec![bucket]);
        snapshot.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("svc-a"), addr.port()),
            Arc::new(Pool::new([addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snapshot));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://example.com/prefix/original?a=1&b=2")
            .header("host", "example.com")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let got = captured.lock().await;
        assert_eq!(
            got.as_slice(),
            &[(
                "/rewritten-prefix/original?a=1&b=2".to_string(),
                "backend.internal".to_string(),
            )]
        );
    }

    #[tokio::test]
    async fn h2c_backend_url_rewrite_preserves_query_and_rewrites_authority_end_to_end() {
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{
            HostRoutes, ListenerBucket, PathRoute, ProxySnapshot, UrlRewriteConfig,
            WeightedBackendEntry,
        };
        use minkgw_dataplane_core::types::PathMatchType;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use tokio::net::TcpListener;

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct SeenH2 {
            version: Version,
            path_and_query: String,
            authority: Option<String>,
            has_host_header: bool,
        }

        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<SeenH2>::new()));
        let captured_bg = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let captured = Arc::clone(&captured_bg);
                    async move {
                        let path = req
                            .uri()
                            .path()
                            .map(|p| p.as_encoded_str())
                            .unwrap_or_default();
                        let pq = match req.uri().query().map(|q| q.as_encoded_str()) {
                            Some(q) => format!("{path}?{q}"),
                            None => path.into_owned(),
                        };
                        let authority = req.uri().authority().map(|a| a.to_string());
                        let has_host_header = req.headers().contains_key("host");
                        captured.lock().await.push(SeenH2 {
                            version: req.version(),
                            path_and_query: pq,
                            authority,
                            has_host_header,
                        });
                        Ok::<_, std::convert::Infallible>(Response::new(Body::from("ok")))
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let route = PathRoute {
            path: Arc::from("/prefix"),
            match_type: PathMatchType::Prefix,
            service_namespace: Arc::from("ns"),
            service_name: Arc::from("svc-h2c"),
            port: addr.port(),
            max_retries: 0,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::H2c,
            request_headers_add: Arc::new(Vec::new()),
            request_headers_set: Arc::new(Vec::new()),
            request_headers_remove: Arc::new(Vec::new()),
            response_headers_add: Arc::new(Vec::new()),
            response_headers_set: Arc::new(Vec::new()),
            response_headers_remove: Arc::new(Vec::new()),
            header_matches: Vec::new(),
            method_match: None,
            query_param_matches: Vec::new(),
            redirect: None,
            url_rewrite: None,
            listener_name: Arc::from("http"),
            mirror_backends: Vec::new(),
            weighted_backends: vec![WeightedBackendEntry {
                service_namespace: Arc::from("ns"),
                service_name: Arc::from("svc-h2c"),
                port: addr.port(),
                weight: 1,
                request_headers_add: Arc::new(Vec::new()),
                request_headers_set: Arc::new(Vec::new()),
                request_headers_remove: Arc::new(Vec::new()),
                response_headers_add: Arc::new(Vec::new()),
                response_headers_set: Arc::new(Vec::new()),
                response_headers_remove: Arc::new(Vec::new()),
                unresolved_filter: false,
                url_rewrite: Some(UrlRewriteConfig {
                    hostname: Some(Arc::from("backend.internal")),
                    path: Some("/rewritten-prefix".to_string()),
                    path_type: "ReplacePrefixMatch".to_string(),
                }),
            }],
            request_timeout: None,
            backend_request_timeout: None,
            cors: None,
            retry_codes: Arc::new(Vec::new()),
            retry_backoff: Duration::ZERO,
            total_weight: 1,
            unresolved_filter: false,
            route_hostname_specificity: 0,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let host_routes = HostRoutes {
            exact_map: std::iter::empty().collect(),
            rules: vec![route],
            catch_all: None,
        };
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: [("example.com".to_string(), host_routes)]
                .into_iter()
                .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snapshot = ProxySnapshot::default();
        snapshot.listeners_by_port.insert(80, vec![bucket]);
        snapshot.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("svc-h2c"), addr.port()),
            Arc::new(Pool::new([addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snapshot));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // Downstream HTTP/1.1 -> H2C upstream
        let req_h1 = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://example.com/prefix/original?a=1&b=2")
            .header("host", "example.com")
            .body(Body::empty())
            .unwrap();
        let resp_h1 = proxy.handle(req_h1).await;
        assert_eq!(resp_h1.status(), StatusCode::OK);

        // Downstream HTTP/2 -> H2C upstream
        let req_h2 = Request::builder()
            .method("GET")
            .version(Version::HTTP_2)
            .uri("http://example.com/prefix/original?a=1&b=2")
            .body(Body::empty())
            .unwrap();
        let resp_h2 = proxy.handle(req_h2).await;
        assert_eq!(resp_h2.status(), StatusCode::OK);

        let got = captured.lock().await;
        let expected = SeenH2 {
            version: Version::HTTP_2,
            path_and_query: "/rewritten-prefix/original?a=1&b=2".to_string(),
            authority: Some("backend.internal".to_string()),
            has_host_header: false,
        };
        assert_eq!(got.as_slice(), &[expected.clone(), expected]);
    }

    #[tokio::test]
    async fn classify_detects_io_and_http_connection_resets_with_precedence() {
        #[derive(Debug)]
        struct Wrap {
            msg: &'static str,
            inner: BoxError,
        }
        impl std::fmt::Display for Wrap {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.msg)
            }
        }
        impl std::error::Error for Wrap {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.inner.as_ref())
            }
        }

        let refused: BoxError = Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ));
        assert!(matches!(classify(&refused), AttemptError::Connect(_)));

        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let direct: BoxError = Box::new(std::io::Error::new(kind, "reset"));
            assert!(
                matches!(classify(&direct), AttemptError::ConnectionReset(_)),
                "expected ConnectionReset for {kind:?}"
            );
            let wrapped: BoxError = Box::new(Wrap {
                msg: "upstream send failed",
                inner: Box::new(std::io::Error::new(kind, "reset")),
            });
            assert!(
                matches!(classify(&wrapped), AttemptError::ConnectionReset(_)),
                "expected ConnectionReset for wrapped {kind:?}"
            );
        }

        // Terminal BodyTooLarge deeper in the source chain must beat an outer ConnectionReset io error.
        let body_too_large: BoxError = Box::new(
            Body::new(Full::new(Bytes::from_static(b"0123456789")))
                .limited(4)
                .collect()
                .await
                .unwrap_err(),
        );
        #[derive(Debug)]
        struct ResetThenBodyTooLarge(BoxError);
        impl std::fmt::Display for ResetThenBodyTooLarge {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "body too large")
            }
        }
        impl std::error::Error for ResetThenBodyTooLarge {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0.as_ref())
            }
        }
        let reset_with_body_err: BoxError = Box::new(Wrap {
            msg: "io reset wrapper",
            inner: Box::new(ResetThenBodyTooLarge(body_too_large)),
        });
        assert_eq!(classify(&reset_with_body_err), AttemptError::BodyTooLarge);

        // Timed out deeper in the chain must still beat an outer ConnectionReset io error.
        let elapsed_err = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .unwrap_err();
        let reset_with_timeout: BoxError = Box::new(Wrap {
            msg: "wrapper",
            inner: Box::new(elapsed_err),
        });
        assert_eq!(classify(&reset_with_timeout), AttemptError::Timeout);

        // Plain string error stays Exchange.
        let plain: BoxError = "connection reset".into();
        assert!(matches!(classify(&plain), AttemptError::Exchange(_)));
    }

    async fn spawn_closing_then_healthy_backend(
        fail_attempts: usize,
        read_before_close: bool,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let idx = hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if idx < fail_attempts {
                        if read_before_close {
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                        }
                        drop(stream);
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (addr, hits)
    }

    #[tokio::test]
    async fn retry_connection_error_succeeds_across_broken_connect_and_reset_pools() {
        use minkgw_dataplane_core::metrics::RouteMetrics;
        use minkgw_dataplane_core::outlier::OutlierConfig;
        use minkgw_dataplane_core::plan::HeaderMutations;
        use minkgw_dataplane_core::pool::Pool;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (healthy_addr, healthy_hits) =
            spawn_delayed_backend(vec![(Duration::ZERO, 200, Duration::ZERO)]).await;

        // Grab an unused local port so connecting to it triggers ECONNREFUSED immediately.
        let refused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused_addr = refused_listener.local_addr().unwrap();
        drop(refused_listener);

        let metrics = test_metrics();
        let service_name: Arc<str> = Arc::from("conn-err-svc");
        let route_metrics = Arc::new(RouteMetrics::new(&metrics, &service_name, "http"));
        let proxy = ProxyService::new(
            SnapshotSlot::default(),
            Arc::clone(&metrics),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );
        let plan_refused = Forward {
            service_name: Arc::clone(&service_name),
            port: healthy_addr.port(),
            pool: Some(Arc::new(Pool::new([refused_addr, healthy_addr]))),
            backend_tls: None,
            client_identity: None,
            enforce_backend: None,
            backend_tls_policy_key: 0,
            audit_backend: None,
            audit_backend_key: 0,
            backend_enforce_epoch: None,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout: None,
            request_timeout: None,
            has_timeout: false,
            max_retries: 100,
            retry_codes: Arc::new(Vec::new()),
            retry_backoff: Duration::ZERO,
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: Arc::clone(&route_metrics),
            trace: None,
            external_auth_filters: Arc::new(Vec::new()),
            mirrors: Vec::new(),
            deferred_mirrors: Vec::new(),
        };
        for i in 0..10 {
            let req = Request::builder()
                .uri("/retry-on-connection-errors")
                .body(Body::empty())
                .unwrap();
            let resp = proxy.forward(req, &plan_refused, None, None).await;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "request {i} with ECONNREFUSED peer must succeed"
            );
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"ok");
        }
        assert_eq!(healthy_hits.load(Ordering::SeqCst), 10);

        // Now test broken endpoints that accept TCP and drop before sending response headers
        // (both immediate drop and read-then-drop).
        for read_before_close in [false, true] {
            let (reset_addr, reset_hits) =
                spawn_closing_then_healthy_backend(usize::MAX, read_before_close).await;
            let (ok_addr, ok_hits) =
                spawn_delayed_backend(vec![(Duration::ZERO, 200, Duration::ZERO)]).await;
            let reset_pool = Arc::new(Pool::new([reset_addr, ok_addr]));
            let mut plan_reset = Forward {
                service_name: Arc::clone(&service_name),
                port: ok_addr.port(),
                pool: Some(Arc::clone(&reset_pool)),
                backend_tls: None,
                client_identity: None,
                enforce_backend: None,
                backend_tls_policy_key: 0,
                audit_backend: None,
                audit_backend_key: 0,
                backend_enforce_epoch: None,
                upstream_tls: false,
                upstream_sni: Arc::from(""),
                upstream_verify: false,
                protocol: BackendProtocol::Http,
                backend_request_timeout: None,
                request_timeout: None,
                has_timeout: false,
                max_retries: 100,
                retry_codes: Arc::new(Vec::new()),
                retry_backoff: Duration::ZERO,
                max_request_body_bytes: 1024 * 1024,
                request_headers: HeaderMutations::default(),
                response_headers: HeaderMutations::default(),
                rewrite_path: None,
                rewrite_hostname: None,
                cors: None,
                metrics: Arc::clone(&route_metrics),
                trace: None,
                external_auth_filters: Arc::new(Vec::new()),
                mirrors: Vec::new(),
                deferred_mirrors: Vec::new(),
            };
            plan_reset.metrics = Arc::clone(&route_metrics);

            for i in 0..10 {
                let req = Request::builder()
                    .uri("/retry-on-connection-reset")
                    .body(Body::empty())
                    .unwrap();
                let resp = proxy.forward(req, &plan_reset, None, None).await;
                assert_eq!(
                    resp.status(),
                    StatusCode::OK,
                    "request {i} (read_before_close={read_before_close}) must retry onto healthy endpoint"
                );
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body.as_ref(), b"ok");
            }
            assert_eq!(ok_hits.load(Ordering::SeqCst), 10);
            assert!(
                reset_hits.load(Ordering::SeqCst) >= 5,
                "round-robin must have hit reset endpoint at least 5 times"
            );
            assert!(
                reset_pool.ready(&reset_addr),
                "ConnectionReset must not trigger outlier ejection"
            );
        }
    }

    #[tokio::test]
    async fn retry_connection_error_respects_budget_and_skips_malformed_http() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // First 2 connections close before headers; 3rd succeeds.
        // max_retries = 2 -> succeeds on 3rd attempt (3 hits).
        let (addr_ok, hits_ok) = spawn_closing_then_healthy_backend(2, true).await;
        let (proxy, plan_ok) = test_proxy_and_plan(addr_ok, None, None, 2, vec![]);
        let resp = proxy
            .forward(
                Request::builder()
                    .uri("/recover")
                    .body(Body::empty())
                    .unwrap(),
                &plan_ok,
                None,
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(hits_ok.load(Ordering::SeqCst), 3);

        // max_retries = 1 -> stops after 2 failed attempts with 502.
        let (addr_exhausted, hits_exhausted) = spawn_closing_then_healthy_backend(2, true).await;
        let (proxy, plan_exhausted) = test_proxy_and_plan(addr_exhausted, None, None, 1, vec![]);
        let resp = proxy
            .forward(
                Request::builder()
                    .uri("/exhausted")
                    .body(Body::empty())
                    .unwrap(),
                &plan_exhausted,
                None,
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits_exhausted.load(Ordering::SeqCst), 2);

        // max_retries = 0 -> never retries (1 hit, 502).
        let (addr_zero, hits_zero) = spawn_closing_then_healthy_backend(2, true).await;
        let (proxy, plan_zero) = test_proxy_and_plan(addr_zero, None, None, 0, vec![]);
        let resp = proxy
            .forward(
                Request::builder()
                    .uri("/no-retry")
                    .body(Body::empty())
                    .unwrap(),
                &plan_zero,
                None,
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits_zero.load(Ordering::SeqCst), 1);

        // Malformed HTTP response is a parse error, NOT a connection reset — must NOT retry.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_http_addr = listener.local_addr().unwrap();
        let bad_http_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bad_http_hits_bg = Arc::clone(&bad_http_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                bad_http_hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(b"NOT_HTTP\r\n\r\n").await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let (proxy, plan_parse) = test_proxy_and_plan(bad_http_addr, None, None, 3, vec![]);
        let resp = proxy
            .forward(
                Request::builder()
                    .uri("/bad-http")
                    .body(Body::empty())
                    .unwrap(),
                &plan_parse,
                None,
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            bad_http_hits.load(Ordering::SeqCst),
            1,
            "malformed HTTP response must not be retried as a connection reset"
        );
    }

    #[tokio::test]
    async fn retry_connection_reset_skips_non_idempotent_post_while_connect_error_retries() {
        use minkgw_dataplane_core::metrics::RouteMetrics;
        use minkgw_dataplane_core::outlier::OutlierConfig;
        use minkgw_dataplane_core::plan::HeaderMutations;
        use minkgw_dataplane_core::pool::Pool;
        use rama::rt::Executor;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        for method in [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
            Method::TRACE,
            Method::QUERY,
        ] {
            assert!(
                method.is_idempotent(),
                "{method} must be treated as idempotent"
            );
        }
        for method in [Method::POST, Method::PATCH, Method::CONNECT] {
            assert!(
                !method.is_idempotent(),
                "{method} must not be treated as idempotent"
            );
        }

        let metrics = test_metrics();
        let service_name: Arc<str> = Arc::from("conn-err-post-svc");
        let route_metrics = Arc::new(RouteMetrics::new(&metrics, &service_name, "http"));
        let proxy = ProxyService::new(
            SnapshotSlot::default(),
            Arc::clone(&metrics),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let bind_sorted_pair = || async {
            let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a1 = l1.local_addr().unwrap();
            let a2 = l2.local_addr().unwrap();
            if a1 <= a2 {
                ((l1, a1), (l2, a2))
            } else {
                ((l2, a2), (l1, a1))
            }
        };

        // 1. Pre-processing Connect failure (ECONNREFUSED): buffered POST MUST retry onto healthy endpoint.
        let ((refused_listener, refused_addr), (ok_listener, ok_addr)) = bind_sorted_pair().await;
        drop(refused_listener);
        let ok_hits_connect = Arc::new(AtomicUsize::new(0));
        let ok_hits_connect_bg = Arc::clone(&ok_hits_connect);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = ok_listener.accept().await else {
                    break;
                };
                ok_hits_connect_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let plan_refused = Forward {
            service_name: Arc::clone(&service_name),
            port: ok_addr.port(),
            pool: Some(Arc::new(Pool::new([refused_addr, ok_addr]))),
            backend_tls: None,
            client_identity: None,
            enforce_backend: None,
            backend_tls_policy_key: 0,
            audit_backend: None,
            audit_backend_key: 0,
            backend_enforce_epoch: None,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout: None,
            request_timeout: None,
            has_timeout: false,
            max_retries: 100,
            retry_codes: Arc::new(Vec::new()),
            retry_backoff: Duration::ZERO,
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: Arc::clone(&route_metrics),
            trace: None,
            external_auth_filters: Arc::new(Vec::new()),
            mirrors: Vec::new(),
            deferred_mirrors: Vec::new(),
        };
        let post_refused = Request::builder()
            .method(Method::POST)
            .uri("/connect-failure-post")
            .header(CONTENT_LENGTH, "7")
            .body(Body::from("payload"))
            .unwrap();
        let resp_refused = proxy.forward(post_refused, &plan_refused, None, None).await;
        assert_eq!(
            resp_refused.status(),
            StatusCode::OK,
            "buffered POST on ECONNREFUSED must retry onto healthy endpoint"
        );
        assert_eq!(ok_hits_connect.load(Ordering::SeqCst), 1);

        // 2. Ambiguous ConnectionReset (read-then-close): buffered POST must NOT replay onto the healthy endpoint.
        let ((reset_listener, reset_addr), (healthy_listener, healthy_addr)) =
            bind_sorted_pair().await;
        let reset_hits = Arc::new(AtomicUsize::new(0));
        let reset_hits_bg = Arc::clone(&reset_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = reset_listener.accept().await else {
                    break;
                };
                reset_hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    drop(stream);
                });
            }
        });
        let healthy_hits = Arc::new(AtomicUsize::new(0));
        let healthy_hits_bg = Arc::clone(&healthy_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = healthy_listener.accept().await else {
                    break;
                };
                healthy_hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let plan_reset = Forward {
            service_name: Arc::clone(&service_name),
            port: healthy_addr.port(),
            pool: Some(Arc::new(Pool::new([reset_addr, healthy_addr]))),
            backend_tls: None,
            client_identity: None,
            enforce_backend: None,
            backend_tls_policy_key: 0,
            audit_backend: None,
            audit_backend_key: 0,
            backend_enforce_epoch: None,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout: None,
            request_timeout: None,
            has_timeout: false,
            max_retries: 100,
            retry_codes: Arc::new(Vec::new()),
            retry_backoff: Duration::ZERO,
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: Arc::clone(&route_metrics),
            trace: None,
            external_auth_filters: Arc::new(Vec::new()),
            mirrors: Vec::new(),
            deferred_mirrors: Vec::new(),
        };
        let post_reset = Request::builder()
            .method(Method::POST)
            .uri("/ambiguous-reset-post")
            .header(CONTENT_LENGTH, "7")
            .body(Body::from("payload"))
            .unwrap();
        let resp_reset = proxy.forward(post_reset, &plan_reset, None, None).await;
        assert_eq!(
            resp_reset.status(),
            StatusCode::BAD_GATEWAY,
            "buffered POST on read-then-close ConnectionReset must fail closed with 502"
        );
        assert_eq!(reset_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            healthy_hits.load(Ordering::SeqCst),
            0,
            "healthy second endpoint must see zero requests after ambiguous POST connection reset"
        );

        // 3. Idempotent QUERY on the same read-then-close ConnectionReset MUST retry onto the healthy endpoint.
        let plan_query = Forward {
            pool: Some(Arc::new(Pool::new([reset_addr, healthy_addr]))),
            ..plan_reset
        };
        let query_reset = Request::builder()
            .method(Method::QUERY)
            .uri("/ambiguous-reset-query")
            .header(CONTENT_LENGTH, "7")
            .body(Body::from("payload"))
            .unwrap();
        let resp_query = proxy.forward(query_reset, &plan_query, None, None).await;
        assert_eq!(
            resp_query.status(),
            StatusCode::OK,
            "buffered idempotent QUERY on ConnectionReset must retry onto healthy endpoint"
        );
        assert_eq!(reset_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            healthy_hits.load(Ordering::SeqCst),
            1,
            "healthy second endpoint must receive the retried QUERY request"
        );
    }

    type MockAuthHandler = Arc<
        dyn Fn(
                tonic::Request<minkgw_types::proto::envoy::service::auth::v3::CheckRequest>,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                tonic::Response<
                                    minkgw_types::proto::envoy::service::auth::v3::CheckResponse,
                                >,
                                tonic::Status,
                            >,
                        > + Send,
                >,
            > + Send
            + Sync,
    >;

    struct ProxyMockAuth {
        hits: Arc<std::sync::atomic::AtomicUsize>,
        handler: MockAuthHandler,
    }

    #[tonic::async_trait]
    impl minkgw_types::proto::envoy::service::auth::v3::authorization_server::Authorization
        for ProxyMockAuth
    {
        async fn check(
            &self,
            request: tonic::Request<minkgw_types::proto::envoy::service::auth::v3::CheckRequest>,
        ) -> Result<
            tonic::Response<minkgw_types::proto::envoy::service::auth::v3::CheckResponse>,
            tonic::Status,
        > {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (self.handler)(request).await
        }
    }

    async fn spawn_proxy_auth_server(
        handler: MockAuthHandler,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use minkgw_types::proto::envoy::service::auth::v3::authorization_server::AuthorizationServer;
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::TcpListenerStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let svc = AuthorizationServer::new(ProxyMockAuth {
            hits: Arc::clone(&hits),
            handler,
        });
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        (addr, hits)
    }

    #[derive(Debug, Clone)]
    struct CapturedHttp {
        host: Option<String>,
        authority: Option<String>,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    async fn spawn_http_capture_backend() -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<tokio::sync::Mutex<Vec<CapturedHttp>>>,
    ) {
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);

        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let hits = Arc::clone(&hits_bg);
                    let captured = Arc::clone(&captured_bg);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let host = req
                            .headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());
                        let authority = req.uri().authority().map(|a| a.to_string());
                        let headers = req.headers().clone();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes().to_vec())
                            .unwrap_or_default();
                        captured.lock().await.push(CapturedHttp {
                            host,
                            authority,
                            headers,
                            body,
                        });
                        Ok::<_, std::convert::Infallible>(Response::new(Body::from("backend-ok")))
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });
        (addr, hits, captured)
    }

    fn envoy_hv(
        key: &str,
        value: &str,
        append: Option<bool>,
    ) -> minkgw_types::proto::envoy::config::core::v3::HeaderValueOption {
        use minkgw_types::proto::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
        #[allow(deprecated)]
        HeaderValueOption {
            header: Some(HeaderValue {
                key: key.to_string(),
                value: value.to_string(),
                raw_value: Vec::new(),
            }),
            append,
            append_action: 0,
            keep_empty_value: false,
        }
    }

    fn simple_route(ns: &str, svc: &str, port: u16) -> minkgw_dataplane_core::router::PathRoute {
        use minkgw_dataplane_core::router::PathRoute;
        use minkgw_dataplane_core::types::{BackendProtocol, PathMatchType};
        PathRoute {
            path: Arc::from("/"),
            match_type: PathMatchType::Prefix,
            service_namespace: Arc::from(ns),
            service_name: Arc::from(svc),
            port,
            max_retries: 0,
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            request_headers_add: Arc::new(Vec::new()),
            request_headers_set: Arc::new(Vec::new()),
            request_headers_remove: Arc::new(Vec::new()),
            response_headers_add: Arc::new(Vec::new()),
            response_headers_set: Arc::new(Vec::new()),
            response_headers_remove: Arc::new(Vec::new()),
            header_matches: Vec::new(),
            method_match: None,
            query_param_matches: Vec::new(),
            redirect: None,
            url_rewrite: None,
            listener_name: Arc::from("default"),
            mirror_backends: Vec::new(),
            weighted_backends: Vec::new(),
            request_timeout: None,
            backend_request_timeout: None,
            cors: None,
            retry_codes: Arc::new(Vec::new()),
            retry_backoff: Duration::ZERO,
            total_weight: 0,
            unresolved_filter: false,
            route_hostname_specificity: 0,
            external_auth_filters: Arc::new(Vec::new()),
        }
    }

    #[test]
    fn reply_response_preserves_multiple_set_cookie_headers() {
        let reply = Reply::text(302, "login")
            .with_header(
                ::http::header::LOCATION,
                ::http::HeaderValue::from_static("https://auth.example.com/login"),
            )
            .with_header(
                ::http::header::SET_COOKIE,
                ::http::HeaderValue::from_static("a=1; Path=/; HttpOnly"),
            )
            .with_header(
                ::http::header::SET_COOKIE,
                ::http::HeaderValue::from_static("b=2; Path=/; Secure"),
            );
        let resp = reply_response(reply);
        assert_eq!(resp.status(), StatusCode::FOUND);
        let cookies: Vec<&str> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            cookies,
            vec!["a=1; Path=/; HttpOnly", "b=2; Path=/; Secure"]
        );
    }

    /// A proxy for `broker.example.test` with one route to `addr`, which
    /// `configure` may change along with the listener. `auth` is the address of
    /// the authorization server `auth-ns/bridge`. The Service `scaled-to-zero` has
    /// the port of `addr` and no endpoints.
    fn proxy_for_origin_tests(
        addr: SocketAddr,
        auth: SocketAddr,
        configure: impl FnOnce(
            &mut minkgw_dataplane_core::router::PathRoute,
            &mut minkgw_dataplane_core::router::ListenerBucket,
        ),
    ) -> ProxyService {
        use minkgw_dataplane_core::outlier::OutlierConfig;
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket};

        let mut route = simple_route("default", "svc", addr.port());
        let mut bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: std::iter::empty().collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };
        configure(&mut route, &mut bucket);
        let routes = HostRoutes {
            exact_map: std::iter::empty().collect(),
            rules: vec![route],
            catch_all: None,
        };
        bucket.exact = [("broker.example.test".to_string(), routes)]
            .into_iter()
            .collect();
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        for (namespace, name, port, addr) in [
            ("default", "svc", addr.port(), addr),
            ("auth-ns", "bridge", 9001, auth),
        ] {
            snap.namespaced_lbs.insert(
                (Arc::from(namespace), Arc::from(name), port),
                Arc::new(Pool::new([addr])),
            );
        }
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("scaled-to-zero"),
                addr.port(),
            ),
            Arc::new(Pool::new([])),
        );
        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        )
    }

    /// A request to `broker.example.test:8443`. With `claims` it carries two
    /// values of its own for both headers.
    fn origin_request(is_tls: bool, claims: Option<&str>) -> Request {
        let mut request = Request::builder()
            .uri("http://broker.example.test:8443/")
            .header(HOST, "broker.example.test:8443");
        if let Some(scheme) = claims {
            for scheme in [scheme, "gopher"] {
                request = request
                    .header("x-forwarded-proto", scheme)
                    .header("x-forwarded-host", "bank.example");
            }
        }
        let request = request.body(Body::empty()).unwrap();
        if is_tls {
            request.extensions().insert(SecureTransport::default());
        }
        request
    }

    fn values(headers: &HeaderMap, name: &str) -> Vec<HeaderValue> {
        headers.get_all(name).iter().cloned().collect()
    }

    /// Portus#7: a backend behind an HTTPS listener saw no `X-Forwarded-Proto`,
    /// so it built `http://` links for HTTPS clients. Values that a request
    /// already has stay: they may be those of a load balancer.
    #[tokio::test]
    async fn backend_learns_the_scheme_and_host_unless_the_request_names_them() {
        use minkgw_dataplane_core::router::UrlRewriteConfig;

        let (addr, _hits, captured) = spawn_http_capture_backend().await;
        let proxy = proxy_for_origin_tests(addr, addr, |route, _| {
            // `X-Forwarded-Host` is what the client asked for, before any rewrite.
            route.url_rewrite = Some(UrlRewriteConfig {
                hostname: Some(Arc::from("backend.internal")),
                path: None,
                path_type: String::new(),
            });
        });
        let own_host: &[&str] = &["broker.example.test:8443"];
        let claimed_host: &[&str] = &["bank.example", "bank.example"];
        for (is_tls, claims, schemes, hosts) in [
            (true, None, &["https"][..], own_host),
            (true, Some("http"), &["http", "gopher"], claimed_host),
            // Whoever sent plain HTTP may have terminated TLS: nobody guesses.
            (false, None, &[], own_host),
            (false, Some("https"), &["https", "gopher"], claimed_host),
        ] {
            let resp = proxy.handle(origin_request(is_tls, claims)).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let got = captured.lock().await.pop().expect("one backend request");
            let told = |name| values(&got.headers, name);
            assert_eq!(told("x-forwarded-proto"), schemes, "{is_tls} {claims:?}");
            assert_eq!(told("x-forwarded-host"), hosts, "{is_tls} {claims:?}");
            assert_eq!(got.host.as_deref(), Some("backend.internal"));
        }
    }

    /// A Service without a ready endpoint is a passing state, so clients and
    /// load balancers get another answer than for a Service that does not exist.
    #[tokio::test]
    async fn a_service_without_ready_endpoints_is_unavailable_and_a_missing_one_is_an_error() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let answer = async |service: &'static str, protocol, retries| {
            let proxy = proxy_for_origin_tests(addr, addr, |route, _| {
                route.service_name = Arc::from(service);
                route.protocol = protocol;
                route.max_retries = retries;
            });
            proxy.handle(origin_request(false, None)).await
        };
        for retries in [0, 2] {
            let resp = answer("scaled-to-zero", BackendProtocol::Http, retries).await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            let resp = answer("deleted", BackendProtocol::Http, retries).await;
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        for service in ["scaled-to-zero", "deleted"] {
            let resp = answer(service, BackendProtocol::Grpc, 0).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers()["grpc-status"], "14");
        }
    }

    /// `no_route` once also meant redirects and errors of a route that matched.
    #[tokio::test]
    async fn only_a_request_without_a_route_is_counted_as_no_route() {
        use minkgw_dataplane_core::router::{PathRoute, RedirectConfig};
        use prometheus::core::Collector;

        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        type Change = fn(&mut PathRoute);
        let cases: [(Change, &str, &str); 4] = [
            (|route| route.path = Arc::from("/other"), "no_route", "404"),
            (
                |route| route.unresolved_filter = true,
                "gateway_reply",
                "500",
            ),
            (
                |route| route.service_name = Arc::from(""),
                "gateway_reply",
                "500",
            ),
            (
                |route| {
                    route.redirect = Some(RedirectConfig {
                        scheme: Some("https".to_string()),
                        hostname: None,
                        port: None,
                        path: None,
                        path_type: String::new(),
                        status_code: 301,
                    });
                },
                "gateway_reply",
                "301",
            ),
        ];
        for (change, label, status) in cases {
            let mut proxy = proxy_for_origin_tests(addr, addr, |route, _| change(route));
            proxy.metrics = Arc::new(ProxyMetrics::isolated().0);
            let resp = proxy.handle(origin_request(false, None)).await;
            assert_eq!(resp.status().as_str(), status);
            let requests = &proxy.metrics.request_total;
            let counted = |label| requests.with_label_values(&[label, status, "http"]).get();
            assert_eq!(counted(label), 1, "{label} {status}");
            let all = requests.collect();
            assert_eq!(all[0].get_metric().len(), 1, "{label} {status}");
        }
    }

    /// Behind a load balancer that terminates TLS, a route that matches its
    /// `X-Forwarded-Proto` keeps matching, and the backend is told HTTPS.
    #[tokio::test]
    async fn the_scheme_of_a_load_balancer_reaches_route_matches_and_the_backend() {
        use minkgw_dataplane_core::router::{HeaderMatchEntry, HeaderMatchType};

        let (addr, _hits, captured) = spawn_http_capture_backend().await;
        let proxy = proxy_for_origin_tests(addr, addr, |route, _| {
            route.header_matches = vec![HeaderMatchEntry {
                name: http::HeaderName::from_static("x-forwarded-proto"),
                value: "https".to_string(),
                match_type: HeaderMatchType::Exact,
            }];
        });
        let mut request = origin_request(false, None);
        request
            .headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let resp = proxy.handle(request).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let got = captured.lock().await.pop().expect("one backend request");
        assert_eq!(values(&got.headers, "x-forwarded-proto"), ["https"]);
        let host = values(&got.headers, "x-forwarded-host");
        assert_eq!(host, ["broker.example.test:8443"]);

        let resp = proxy.handle(origin_request(false, None)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn forwarded_host_is_the_http2_authority_and_a_route_can_override_the_headers() {
        let (addr, _hits, captured) = spawn_http_capture_backend().await;
        let request = || {
            let req = Request::builder()
                .uri("https://broker.example.test/")
                .version(Version::HTTP_2)
                .body(Body::empty())
                .unwrap();
            req.extensions().insert(SecureTransport::default());
            req
        };
        let proxy = proxy_for_origin_tests(addr, addr, |_, _| {});
        proxy.handle(request()).await;
        let got = captured.lock().await.pop().expect("one backend request");
        assert_eq!(got.headers["x-forwarded-host"], "broker.example.test");
        assert_eq!(got.headers["x-forwarded-proto"], "https");

        let proxy = proxy_for_origin_tests(addr, addr, |route, _| {
            route.request_headers_set = Arc::new(vec![(
                http::HeaderName::from_static("x-forwarded-proto"),
                http::HeaderValue::from_static("wss"),
            )]);
            route.request_headers_remove =
                Arc::new(vec![http::HeaderName::from_static("x-forwarded-host")]);
        });
        proxy.handle(request()).await;
        let got = captured.lock().await.pop().expect("one backend request");
        assert_eq!(got.headers["x-forwarded-proto"], "wss");
        assert!(!got.headers.contains_key("x-forwarded-host"));
    }

    /// The authorization server decides about the origin that the backend is
    /// told, whether the Gateway or the request names it, and may replace it.
    #[tokio::test]
    async fn an_authorization_server_is_told_the_origin_that_the_backend_is_and_can_replace_it() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };

        let filters = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);
        let (addr, _hits, captured) = spawn_http_capture_backend().await;
        for at_listener in [true, false] {
            for replaces in [false, true] {
                let checks = Arc::new(std::sync::Mutex::new(Vec::new()));
                let checks_bg = Arc::clone(&checks);
                let (auth, _) = spawn_proxy_auth_server(Arc::new(move |check| {
                    let attributes = check.into_inner().attributes.unwrap_or_default();
                    let http = attributes.request.and_then(|r| r.http).unwrap_or_default();
                    checks_bg.lock().unwrap().push(http.headers);
                    let own = [
                        envoy_hv("x-forwarded-proto", "wss", None),
                        envoy_hv("x-forwarded-host", "public.example", None),
                    ];
                    let headers = own.into_iter().filter(|_| replaces).collect();
                    Box::pin(async move {
                        Ok(tonic::Response::new(CheckResponse {
                            status: Some(Default::default()),
                            http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                                headers,
                                ..Default::default()
                            })),
                        }))
                    })
                }))
                .await;
                let proxy = proxy_for_origin_tests(addr, auth, |route, bucket| {
                    if at_listener {
                        bucket.external_auth_filters = Arc::clone(&filters);
                    } else {
                        route.external_auth_filters = Arc::clone(&filters);
                    }
                });

                for (is_tls, claims, schemes, hosts) in [
                    (
                        true,
                        None,
                        &["https"][..],
                        &["broker.example.test:8443"][..],
                    ),
                    (
                        false,
                        Some("https"),
                        &["https", "gopher"],
                        &["bank.example", "bank.example"],
                    ),
                ] {
                    let resp = proxy.handle(origin_request(is_tls, claims)).await;
                    assert_eq!(resp.status(), StatusCode::OK);
                    let check = checks.lock().unwrap().pop().expect("one check");
                    assert_eq!(check["x-forwarded-proto"], schemes.join(","));
                    assert_eq!(check["x-forwarded-host"], hosts.join(","));
                    let got = captured.lock().await.pop().expect("one backend request");
                    let (schemes, hosts) = match replaces {
                        true => (&["wss"][..], &["public.example"][..]),
                        false => (schemes, hosts),
                    };
                    let told = |name| values(&got.headers, name);
                    assert_eq!(told("x-forwarded-proto"), schemes, "{at_listener}");
                    assert_eq!(told("x-forwarded-host"), hosts, "{at_listener}");
                }
            }
        }
    }

    #[tokio::test]
    async fn pre_routing_421_short_circuits_before_auth_filter() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, ProxySnapshot};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::net::address::{Domain, SocketAddress};
        use rama::rt::Executor;
        use rama::tls::ProtocolVersion;
        use rama::tls::client::{ClientHello, ClientHelloExtension};
        use std::net::Ipv4Addr;
        use std::sync::atomic::Ordering;

        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                }))
            })
        }))
        .await;
        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let unprotected_auth_bucket = ListenerBucket {
            listener_hostname: Arc::from("auth.example.com"),
            exact: [(
                "auth.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![simple_route("default", "svc-auth", backend_addr.port())],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let protected_api_bucket = ListenerBucket {
            listener_hostname: Arc::from("api.example.com"),
            exact: [(
                "api.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![simple_route("default", "svc-api", backend_addr.port())],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                protocol: Arc::from("GRPC"),
                service_namespace: Arc::from("auth-ns"),
                service_name: Arc::from("bridge"),
                port: 9001,
                allow_all_request_headers: true,
                allowed_request_headers: Vec::new(),
                forward_body_max_size: 0,
                fail_closed_invalid: false,
            }]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port
            .insert(443, vec![unprotected_auth_bucket, protected_api_bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-api"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        )
        .with_ext_authz(Arc::new(ExtAuthzClient::new()));

        // Coalesced TLS connection with SNI=auth.example.com sends Host: api.example.com.
        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_2)
            .uri("https://api.example.com/secret")
            .body(Body::empty())
            .unwrap();
        let hello = ClientHello::new(
            ProtocolVersion::TLSv1_3,
            Vec::new(),
            Vec::new(),
            vec![ClientHelloExtension::ServerName(Some(Domain::from_static(
                "auth.example.com",
            )))],
        );
        req.extensions()
            .insert(SecureTransport::with_client_hello(hello));
        req.extensions().insert(SocketInfo::new(
            Some(SocketAddress {
                ip_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 443,
            }),
            SocketAddress {
                ip_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                port: 51000,
            },
        ));

        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(
            auth_hits.load(Ordering::SeqCst),
            0,
            "421 Misdirected Request must short-circuit before listener auth"
        );
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pre_routing_allow_mutates_headers_for_routing_and_attaches_response_headers() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{
            HeaderMatchEntry, HeaderMatchType, HostRoutes, ListenerBucket, ProxySnapshot,
        };
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                        headers: vec![
                            envoy_hv("x-tenant", "beta", None),
                            envoy_hv("Host", "evil.example.com", None),
                            envoy_hv(":authority", "evil2.example.com", None),
                        ],
                        headers_to_remove: vec![
                            "x-spoof".to_string(),
                            "host".to_string(),
                            ":authority".to_string(),
                        ],
                        response_headers_to_add: vec![
                            envoy_hv("set-cookie", "sess=fresh1; Path=/", Some(true)),
                            envoy_hv("set-cookie", "csrf=tok2; Path=/", Some(true)),
                        ],
                        query_parameters_to_set: Vec::new(),
                        query_parameters_to_remove: Vec::new(),
                    })),
                }))
            })
        }))
        .await;

        let (backend_a_addr, backend_a_hits, _) = spawn_http_capture_backend().await;
        let (backend_b_addr, backend_b_hits, captured_b) = spawn_http_capture_backend().await;

        let mut beta_route = simple_route("default", "svc-beta", backend_b_addr.port());
        beta_route.header_matches = vec![HeaderMatchEntry {
            name: ::http::HeaderName::from_static("x-tenant"),
            value: "beta".to_string(),
            match_type: HeaderMatchType::Exact,
        }];

        let fallback_route = simple_route("default", "svc-alpha", backend_a_addr.port());

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![beta_route, fallback_route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                protocol: Arc::from("GRPC"),
                service_namespace: Arc::from("auth-ns"),
                service_name: Arc::from("bridge"),
                port: 9001,
                allow_all_request_headers: true,
                allowed_request_headers: Vec::new(),
                forward_body_max_size: 0,
                fail_closed_invalid: false,
            }]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-alpha"),
                backend_a_addr.port(),
            ),
            Arc::new(Pool::new([backend_a_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-beta"),
                backend_b_addr.port(),
            ),
            Arc::new(Pool::new([backend_b_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/items")
            .header("host", "app.example.com")
            .header("x-spoof", "attacker")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
        assert_eq!(backend_a_hits.load(Ordering::SeqCst), 0);
        assert_eq!(backend_b_hits.load(Ordering::SeqCst), 1);

        let seen = captured_b.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].host.as_deref(), Some("app.example.com"));
        assert_eq!(
            seen[0]
                .headers
                .get("x-tenant")
                .and_then(|v| v.to_str().ok()),
            Some("beta")
        );
        assert!(!seen[0].headers.contains_key("x-spoof"));

        let cookies: Vec<&str> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["sess=fresh1; Path=/", "csrf=tok2; Path=/"]);
    }

    #[tokio::test]
    async fn pre_routing_deny_returns_302_with_multi_set_cookie_and_zero_backend_hits() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, ProxySnapshot};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 7,
                        message: "denied".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 302 }),
                        headers: vec![
                            envoy_hv("location", "https://auth.example.com/login", None),
                            envoy_hv("set-cookie", "nonce=n1; Path=/", None),
                            envoy_hv("set-cookie", "state=s2; Path=/", None),
                        ],
                        body: "redirecting".to_string(),
                    })),
                }))
            })
        }))
        .await;
        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let route = simple_route("default", "svc-app", backend_addr.port());

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                protocol: Arc::from("GRPC"),
                service_namespace: Arc::from("auth-ns"),
                service_name: Arc::from("bridge"),
                port: 9001,
                allow_all_request_headers: true,
                allowed_request_headers: Vec::new(),
                forward_body_max_size: 0,
                fail_closed_invalid: false,
            }]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/private")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get("location").and_then(|v| v.to_str().ok()),
            Some("https://auth.example.com/login")
        );
        let cookies: Vec<&str> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["nonce=n1; Path=/", "state=s2; Path=/"]);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pre_routing_forward_body_replays_to_upstream_and_rejects_oversize_with_413() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, ProxySnapshot};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let seen_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_bodies_bg = Arc::clone(&seen_bodies);
        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(move |req| {
            let seen_bodies = Arc::clone(&seen_bodies_bg);
            Box::pin(async move {
                let raw = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .map(|h| h.raw_body)
                    .unwrap_or_default();
                seen_bodies.lock().await.push(raw);
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                }))
            })
        }))
        .await;
        let (backend_addr, backend_hits, captured) = spawn_http_capture_backend().await;

        let route = simple_route("default", "svc-app", backend_addr.port());

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                protocol: Arc::from("GRPC"),
                service_namespace: Arc::from("auth-ns"),
                service_name: Arc::from("bridge"),
                port: 9001,
                allow_all_request_headers: true,
                allowed_request_headers: Vec::new(),
                forward_body_max_size: 16,
                fail_closed_invalid: false,
            }]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // 1. Body within maxSize (11 <= 16) is forwarded to auth and replayed to upstream.
        let req_ok = Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/submit")
            .header("host", "app.example.com")
            .header("content-length", "11")
            .body(Body::from("hello world"))
            .unwrap();
        let resp_ok = proxy.handle(req_ok).await;
        assert_eq!(resp_ok.status(), StatusCode::OK);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);
        assert_eq!(seen_bodies.lock().await[0], b"hello world");
        assert_eq!(captured.lock().await[0].body, b"hello world");

        // 2. Transfer-Encoding chunked body within maxSize also succeeds and sets Content-Length.
        let req_chunked = Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/submit")
            .header("host", "app.example.com")
            .header("transfer-encoding", "chunked")
            .body(Body::from("chunk-ok"))
            .unwrap();
        let resp_chunked = proxy.handle(req_chunked).await;
        assert_eq!(resp_chunked.status(), StatusCode::OK);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 2);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 2);
        assert_eq!(seen_bodies.lock().await[1], b"chunk-ok");
        assert_eq!(captured.lock().await[1].body, b"chunk-ok");

        // 3. Body > maxSize (20 > 16) is rejected 413 without calling auth or backend.
        let req_big = Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/submit")
            .header("host", "app.example.com")
            .header("content-length", "20")
            .body(Body::from("01234567890123456789"))
            .unwrap();
        let resp_big = proxy.handle(req_big).await;
        assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 2);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn pre_routing_passes_verified_mtls_client_cert_and_omits_for_plain_tls() {
        use super::super::frontend_tls_tests::{accepted_on_443, tls_table_443};
        use minkgw_dataplane_core::ext_authz::{ExternalAuthFilter, url_encode_cert_der_as_pem};
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, ProxySnapshot};
        use minkgw_dataplane_core::tls::{PortServerConfigs, crypto_provider};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::Service;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rustls::RootCertStore;
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Issue server cert + separate client CA -> signed leaf client cert.
        let (srv_pem, srv_key_pem) =
            minkgw_dataplane_core::tls::generate_self_signed_cert().unwrap();
        let srv_chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(srv_pem.as_bytes())
                .map(|c| c.unwrap())
                .collect();

        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_kp);

        let mut client_params =
            rcgen::CertificateParams::new(vec!["client.example.com".into()]).unwrap();
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let client_cert = client_params.signed_by(&client_kp, &ca_issuer).unwrap();
        let client_cert_der = client_cert.der().clone();
        let client_key_der = PrivateKeyDer::Pkcs8(client_kp.serialize_der().into());

        let expected_encoded_cert = url_encode_cert_der_as_pem(client_cert_der.as_ref());

        let seen_certs = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_certs_bg = Arc::clone(&seen_certs);
        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(move |req| {
            let seen_certs = Arc::clone(&seen_certs_bg);
            Box::pin(async move {
                let cert = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.source)
                    .map(|s| s.certificate)
                    .unwrap_or_default();
                seen_certs.lock().await.push(cert);
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                }))
            })
        }))
        .await;

        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let make_tls_server_and_run =
            |tls_table: Arc<PortServerConfigs>, proxy_snap: ProxySnapshot| {
                let slot = SnapshotSlot::default();
                slot.store(Arc::new(proxy_snap));
                let proxy = Arc::new(ProxyService::new(
                    slot,
                    test_metrics(),
                    Arc::new(Outliers::new(OutlierConfig::default())),
                    Upstream::new(Executor::default()),
                ));
                let http = HttpServer::auto(Executor::default()).service(proxy);
                let acceptor = Arc::new(super::super::tls::PortTlsAcceptor::new(tls_table, http));
                async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            let svc = Arc::clone(&acceptor);
                            tokio::spawn(async move {
                                let _ = svc.serve(accepted_on_443(stream)).await;
                            });
                        }
                    });
                    addr
                }
            };

        let build_snap = |backend_port: u16| {
            let make_bucket = || ListenerBucket {
                listener_hostname: Arc::from("localhost"),
                exact: [(
                    "localhost".to_string(),
                    HostRoutes {
                        exact_map: std::iter::empty().collect(),
                        rules: vec![simple_route("default", "svc-app", backend_port)],
                        catch_all: None,
                    },
                )]
                .into_iter()
                .collect(),
                domain_wildcards: std::iter::empty().collect(),
                catch_all: None,
                external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                    protocol: Arc::from("GRPC"),
                    service_namespace: Arc::from("auth-ns"),
                    service_name: Arc::from("bridge"),
                    port: 9001,
                    allow_all_request_headers: true,
                    allowed_request_headers: Vec::new(),
                    forward_body_max_size: 0,
                    fail_closed_invalid: false,
                }]),
            };
            let mut snap = ProxySnapshot::default();
            snap.listeners_by_port.insert(443, vec![make_bucket()]);
            snap.namespaced_lbs.insert(
                (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
                Arc::new(Pool::new([auth_addr])),
            );
            snap.namespaced_lbs.insert(
                (Arc::from("default"), Arc::from("svc-app"), backend_port),
                Arc::new(Pool::new([backend_addr])),
            );
            snap
        };

        let mtls_table = tls_table_443((&srv_pem, &srv_key_pem), Some(&ca_cert.pem()));
        let plain_table = tls_table_443((&srv_pem, &srv_key_pem), None);
        let mtls_addr = make_tls_server_and_run(mtls_table, build_snap(backend_addr.port())).await;
        let plain_addr =
            make_tls_server_and_run(plain_table, build_snap(backend_addr.port())).await;

        let mut srv_roots = RootCertStore::empty();
        for c in &srv_chain {
            srv_roots.add(c.clone()).unwrap();
        }
        let client_builder = || {
            rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
        };
        let client_cfg_with_cert = Arc::new(
            client_builder()
                .with_root_certificates(srv_roots.clone())
                .with_client_auth_cert(vec![client_cert_der.clone()], client_key_der)
                .unwrap(),
        );
        let client_cfg_plain = Arc::new(
            client_builder()
                .with_root_certificates(srv_roots)
                .with_no_client_auth(),
        );

        let send_https_req = |addr: SocketAddr, cfg: Arc<rustls::ClientConfig>| async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(cfg);
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };

        let resp_mtls = send_https_req(mtls_addr, client_cfg_with_cert).await;
        assert!(resp_mtls.starts_with("HTTP/1.1 200 OK"), "{resp_mtls}");

        let resp_plain = send_https_req(plain_addr, client_cfg_plain).await;
        assert!(resp_plain.starts_with("HTTP/1.1 200 OK"), "{resp_plain}");

        assert_eq!(auth_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(backend_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        let certs = seen_certs.lock().await;
        assert_eq!(certs[0], expected_encoded_cert);
        assert!(
            certs[1].is_empty(),
            "plain TLS must omit source.certificate"
        );
    }

    #[tokio::test]
    async fn pre_routing_two_filters_preserve_first_filter_response_headers_on_second_deny_and_body_error()
     {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, ProxySnapshot};
        use minkgw_types::proto::envoy::config::core::v3::{
            HeaderValue as EnvoyHeaderValue, HeaderValueOption,
            header_value_option::HeaderAppendAction,
        };
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        #[allow(deprecated)]
        let hv_action = |key: &str, value: &str, action: HeaderAppendAction| HeaderValueOption {
            header: Some(EnvoyHeaderValue {
                key: key.to_string(),
                value: value.to_string(),
                raw_value: Vec::new(),
            }),
            append: None,
            append_action: action as i32,
            keep_empty_value: false,
        };

        let (auth1_addr, auth1_hits) = spawn_proxy_auth_server(Arc::new(move |_| {
            let hv_action = hv_action;
            Box::pin(async move {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                        response_headers_to_add: vec![
                            envoy_hv("set-cookie", "refresh=done; Path=/", Some(true)),
                            hv_action("location", "/fallback", HeaderAppendAction::AddIfAbsent),
                            hv_action(
                                "x-stage",
                                "refreshed",
                                HeaderAppendAction::OverwriteIfExists,
                            ),
                            hv_action("x-absent", "nope", HeaderAppendAction::OverwriteIfExists),
                        ],
                        ..Default::default()
                    })),
                }))
            })
        }))
        .await;

        let (auth2_addr, auth2_hits) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 7,
                        message: "denied".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 302 }),
                        headers: vec![
                            envoy_hv("location", "/welcome", None),
                            envoy_hv("x-stage", "denied", None),
                            envoy_hv("set-cookie", "a=1; Path=/", None),
                            envoy_hv("set-cookie", "b=2; Path=/", None),
                        ],
                        body: "denied".to_string(),
                    })),
                }))
            })
        }))
        .await;

        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let route = simple_route("default", "svc-app", backend_addr.port());
        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![
                ExternalAuthFilter {
                    protocol: Arc::from("GRPC"),
                    service_namespace: Arc::from("auth-ns"),
                    service_name: Arc::from("f1"),
                    port: 9001,
                    allow_all_request_headers: true,
                    allowed_request_headers: Vec::new(),
                    forward_body_max_size: 0,
                    fail_closed_invalid: false,
                },
                ExternalAuthFilter {
                    protocol: Arc::from("GRPC"),
                    service_namespace: Arc::from("auth-ns"),
                    service_name: Arc::from("f2"),
                    port: 9002,
                    allow_all_request_headers: true,
                    allowed_request_headers: Vec::new(),
                    forward_body_max_size: 8,
                    fail_closed_invalid: false,
                },
            ]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("f1"), 9001),
            Arc::new(Pool::new([auth1_addr])),
        );
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("f2"), 9002),
            Arc::new(Pool::new([auth2_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // 1. Filter 1 allows with response_headers_to_add; Filter 2 denies with 302 + headers.
        //    Terminating reply headers must exist before auth_response_headers mutations apply.
        let req_deny = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/private")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_deny = proxy.handle(req_deny).await;
        assert_eq!(resp_deny.status(), StatusCode::FOUND);
        let cookies_deny: Vec<&str> = resp_deny
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            cookies_deny,
            vec!["a=1; Path=/", "b=2; Path=/", "refresh=done; Path=/"]
        );
        let locations_deny: Vec<&str> = resp_deny
            .headers()
            .get_all("location")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            locations_deny,
            vec!["/welcome"],
            "ADD_IF_ABSENT Location:/fallback must not append alongside terminating reply Location:/welcome"
        );
        assert_eq!(
            resp_deny
                .headers()
                .get("x-stage")
                .and_then(|v| v.to_str().ok()),
            Some("refreshed"),
            "OVERWRITE_IF_EXISTS must overwrite X-Stage present on terminating deny reply"
        );
        assert!(
            resp_deny.headers().get("x-absent").is_none(),
            "OVERWRITE_IF_EXISTS must not add X-Absent when absent from terminating deny reply"
        );

        // 2. Filter 1 allows with response_headers_to_add; Filter 2 rejects > maxSize body with 413.
        let req_big = Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/private")
            .header("host", "app.example.com")
            .header("content-length", "20")
            .body(Body::from("01234567890123456789"))
            .unwrap();
        let resp_big = proxy.handle(req_big).await;
        assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let cookies_big: Vec<&str> = resp_big
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies_big, vec!["refresh=done; Path=/"]);
        assert_eq!(
            resp_big
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok()),
            Some("/fallback")
        );
        assert!(resp_big.headers().get("x-stage").is_none());
        assert!(resp_big.headers().get("x-absent").is_none());
        assert_eq!(auth1_hits.load(Ordering::SeqCst), 2);
        assert_eq!(auth2_hits.load(Ordering::SeqCst), 1);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pre_routing_forward_body_preserves_http2_request_trailers() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, ProxySnapshot};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use tokio::net::TcpListener;

        let seen_auth_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_auth_bg = Arc::clone(&seen_auth_bodies);
        let (auth_addr, _) = spawn_proxy_auth_server(Arc::new(move |req| {
            let seen_auth = Arc::clone(&seen_auth_bg);
            Box::pin(async move {
                let raw = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .map(|h| h.raw_body)
                    .unwrap_or_default();
                seen_auth.lock().await.push(raw);
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                }))
            })
        }))
        .await;

        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<(Vec<u8>, HeaderMap)>::new()));
        let captured_bg = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_backend_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let captured = Arc::clone(&captured_bg);
                    async move {
                        let collected = req.into_body().collect().await.unwrap();
                        let trailers = collected.trailers().cloned().unwrap_or_default();
                        let bytes = collected.to_bytes().to_vec();
                        captured.lock().await.push((bytes, trailers));
                        Ok::<_, std::convert::Infallible>(Response::new(Body::from("h2-ok")))
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let mut route = simple_route("default", "svc-h2", h2_backend_addr.port());
        route.protocol = BackendProtocol::H2c;
        let bucket = ListenerBucket {
            listener_hostname: Arc::from("h2.example.com"),
            exact: [(
                "h2.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                protocol: Arc::from("GRPC"),
                service_namespace: Arc::from("auth-ns"),
                service_name: Arc::from("bridge"),
                port: 9001,
                allow_all_request_headers: true,
                allowed_request_headers: Vec::new(),
                forward_body_max_size: 64,
                fail_closed_invalid: false,
            }]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-h2"),
                h2_backend_addr.port(),
            ),
            Arc::new(Pool::new([h2_backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("sha256=deadbeef"));
        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://h2.example.com/upload")
            .body(Body::from("hello-h2").with_trailer_headers(trailers))
            .unwrap();

        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(seen_auth_bodies.lock().await[0], b"hello-h2");
        let got = captured.lock().await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, b"hello-h2");
        assert_eq!(
            got[0].1.get("x-checksum").and_then(|v| v.to_str().ok()),
            Some("sha256=deadbeef")
        );
    }

    #[tokio::test]
    async fn post_routing_allow_mutates_headers_including_host_and_attaches_response_headers() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(|req| {
            Box::pin(async move {
                let path = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .map(|h| h.path)
                    .unwrap_or_default();
                let authority_mutation = if path.starts_with("/h2") {
                    envoy_hv(":authority", "rewritten.h2.local:8443", None)
                } else if path.starts_with("/h1-authority") {
                    envoy_hv(":authority", "rewritten.authority.local", None)
                } else {
                    envoy_hv("Host", "rewritten.backend.local", None)
                };
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                        headers: vec![envoy_hv("x-user", "alice", None), authority_mutation],
                        headers_to_remove: vec!["x-old".to_string()],
                        response_headers_to_add: vec![
                            envoy_hv("set-cookie", "post1=v1; Path=/", Some(true)),
                            envoy_hv("set-cookie", "post2=v2; Path=/", Some(true)),
                        ],
                        query_parameters_to_set: Vec::new(),
                        query_parameters_to_remove: Vec::new(),
                    })),
                }))
            })
        }))
        .await;
        let (backend_addr, backend_hits, captured) = spawn_http_capture_backend().await;

        let auth_filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let mut h2_route = simple_route("default", "svc-h2", backend_addr.port());
        h2_route.path = Arc::from("/h2");
        h2_route.protocol = BackendProtocol::H2c;
        h2_route.external_auth_filters = Arc::clone(&auth_filter);

        let mut h1_route = simple_route("default", "svc-app", backend_addr.port());
        h1_route.external_auth_filters = auth_filter;

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![h2_route, h1_route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-h2"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // 1. `Host` spelling on HTTP/1.1 route -> rewritten Host observed at HTTP/1.1 upstream.
        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/profile")
            .header("host", "app.example.com")
            .header("x-old", "drop-me")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. `:authority` spelling on HTTP/1.1 route -> normalized to Host at HTTP/1.1 upstream.
        let req_auth_hdr = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/h1-authority")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(proxy.handle(req_auth_hdr).await.status(), StatusCode::OK);

        // 3. `:authority` spelling on HTTP/2 -> H2c upstream -> `:authority` updated in URI authority.
        let req_h2 = Request::builder()
            .method("GET")
            .version(Version::HTTP_2)
            .uri("https://app.example.com/h2")
            .body(Body::empty())
            .unwrap();
        assert_eq!(proxy.handle(req_h2).await.status(), StatusCode::OK);

        assert_eq!(auth_hits.load(Ordering::SeqCst), 3);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 3);

        let seen = captured.lock().await;
        assert_eq!(seen[0].host.as_deref(), Some("rewritten.backend.local"));
        assert_eq!(
            seen[0].headers.get("x-user").and_then(|v| v.to_str().ok()),
            Some("alice")
        );
        assert!(!seen[0].headers.contains_key("x-old"));
        assert_eq!(seen[1].host.as_deref(), Some("rewritten.authority.local"));
        assert_eq!(
            seen[2].authority.as_deref(),
            Some("rewritten.h2.local:8443")
        );

        let cookies: Vec<&str> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["post1=v1; Path=/", "post2=v2; Path=/"]);
    }

    #[tokio::test]
    async fn combined_pre_and_post_routing_deny_preserves_pre_auth_response_headers() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (pre_addr, pre_hits) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                        headers: vec![envoy_hv("x-pre", "verified", None)],
                        headers_to_remove: Vec::new(),
                        response_headers_to_add: vec![envoy_hv(
                            "set-cookie",
                            "pre=refreshed; Path=/",
                            Some(true),
                        )],
                        query_parameters_to_set: Vec::new(),
                        query_parameters_to_remove: Vec::new(),
                    })),
                }))
            })
        }))
        .await;

        let (post_addr, post_hits) = spawn_proxy_auth_server(Arc::new(|req| {
            Box::pin(async move {
                let x_pre = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .and_then(|h| h.headers.get("x-pre").cloned());
                assert_eq!(x_pre.as_deref(), Some("verified"));
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 7,
                        message: "forbidden".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 403 }),
                        headers: Vec::new(),
                        body: "post-route-denied".to_string(),
                    })),
                }))
            })
        }))
        .await;

        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let mut route = simple_route("default", "svc-app", backend_addr.port());
        route.external_auth_filters = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("post-bridge"),
            port: 9002,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![ExternalAuthFilter {
                protocol: Arc::from("GRPC"),
                service_namespace: Arc::from("auth-ns"),
                service_name: Arc::from("pre-bridge"),
                port: 9001,
                allow_all_request_headers: true,
                allowed_request_headers: Vec::new(),
                forward_body_max_size: 0,
                fail_closed_invalid: false,
            }]),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("pre-bridge"), 9001),
            Arc::new(Pool::new([pre_addr])),
        );
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("post-bridge"), 9002),
            Arc::new(Pool::new([post_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/secret")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let cookies: Vec<&str> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            cookies,
            vec!["pre=refreshed; Path=/"],
            "pre-routing response_headers_to_add must be preserved on post-routing deny reply"
        );
        assert_eq!(pre_hits.load(Ordering::SeqCst), 1);
        assert_eq!(post_hits.load(Ordering::SeqCst), 1);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn post_routing_deferred_mirrors_only_fire_on_allow_with_mutated_headers() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket, MirrorTarget};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::{AtomicBool, Ordering};

        let allow = Arc::new(AtomicBool::new(false));
        let allow_bg = Arc::clone(&allow);
        let (auth_addr, _) = spawn_proxy_auth_server(Arc::new(move |_| {
            let allow = allow_bg.load(Ordering::SeqCst);
            Box::pin(async move {
                if allow {
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 0,
                            message: String::new(),
                            details: Vec::new(),
                        }),
                        http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                            headers: vec![
                                envoy_hv("x-post-tag", "allowed", None),
                                envoy_hv("Host", "rewritten.mirror.internal:8443", None),
                            ],
                            ..Default::default()
                        })),
                    }))
                } else {
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 7,
                            message: "denied".to_string(),
                            details: Vec::new(),
                        }),
                        http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                            status: Some(HttpStatus { code: 403 }),
                            headers: Vec::new(),
                            body: "denied".to_string(),
                        })),
                    }))
                }
            })
        }))
        .await;

        let (main_addr, main_hits, main_captured) = spawn_http_capture_backend().await;
        let mirror_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        let mirror_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mirror_hits_bg = Arc::clone(&mirror_hits);
        let mirror_captured = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let mirror_captured_bg = Arc::clone(&mirror_captured);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            loop {
                let Ok((mut stream, _)) = mirror_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&mirror_hits_bg);
                let captured = Arc::clone(&mirror_captured_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf))
                            .await;
                    captured
                        .lock()
                        .await
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    hits.fetch_add(1, Ordering::SeqCst);
                });
            }
        });

        let mut route = simple_route("default", "svc-main", main_addr.port());
        route.external_auth_filters = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);
        route.mirror_backends = vec![MirrorTarget {
            service_namespace: Arc::from("default"),
            service_name: Arc::from("svc-mirror"),
            port: mirror_addr.port(),
            numerator: 100,
            denominator: 100,
        }];

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-main"),
                main_addr.port(),
            ),
            Arc::new(Pool::new([main_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-mirror"),
                mirror_addr.port(),
            ),
            Arc::new(Pool::new([mirror_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // 1. Auth denies -> mirror must NOT fire.
        let req_deny = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/mirrored")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(proxy.handle(req_deny).await.status(), StatusCode::FORBIDDEN);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(main_hits.load(Ordering::SeqCst), 0);
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 0);

        // 2. Auth allows -> mirror fires asynchronously and sees x-post-tag: allowed.
        allow.store(true, Ordering::SeqCst);
        let req_allow = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/mirrored")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(proxy.handle(req_allow).await.status(), StatusCode::OK);
        assert_eq!(main_hits.load(Ordering::SeqCst), 1);

        let dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while mirror_hits.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < dl,
                "deferred mirror should fire after post-routing auth allows"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            main_captured.lock().await[0].host.as_deref(),
            Some("rewritten.mirror.internal:8443")
        );
        let mirrored = mirror_captured.lock().await;
        let raw_mirror = mirrored[0].as_str();
        assert!(
            raw_mirror.starts_with("GET /mirrored HTTP/1.1\r\n"),
            "unexpected mirror request line: {raw_mirror:?}"
        );
        let raw_lower = raw_mirror.to_ascii_lowercase();
        assert!(
            raw_lower.contains("\r\nhost: rewritten.mirror.internal:8443\r\n"),
            "deferred mirror must use effective host with port: {raw_mirror:?}"
        );
        assert!(
            raw_lower.contains("\r\nx-post-tag: allowed\r\n"),
            "deferred mirror must carry post-routing mutated header: {raw_mirror:?}"
        );
    }

    #[tokio::test]
    async fn post_auth_respond_gates_redirect_and_invalid_tls() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{
            BackendTlsEntry, HostRoutes, ListenerBucket, RedirectConfig,
        };
        use minkgw_dataplane_core::types::PathMatchType;
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::{AtomicBool, Ordering};

        let allow = Arc::new(AtomicBool::new(false));
        let allow_bg = Arc::clone(&allow);
        let (auth_addr, _) = spawn_proxy_auth_server(Arc::new(move |_| {
            let allow = allow_bg.load(Ordering::SeqCst);
            Box::pin(async move {
                if allow {
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 0,
                            message: String::new(),
                            details: Vec::new(),
                        }),
                        http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                            response_headers_to_add: vec![envoy_hv(
                                "set-cookie",
                                "post=ok; Path=/",
                                Some(true),
                            )],
                            ..Default::default()
                        })),
                    }))
                } else {
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 16,
                            message: "unauthenticated".to_string(),
                            details: Vec::new(),
                        }),
                        http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                            status: Some(HttpStatus { code: 401 }),
                            headers: vec![envoy_hv("www-authenticate", "Bearer", None)],
                            body: "auth required".to_string(),
                        })),
                    }))
                }
            })
        }))
        .await;

        let filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let mut redirect_route = simple_route("default", "unused", 8080);
        redirect_route.path = Arc::from("/redirect");
        redirect_route.match_type = PathMatchType::Prefix;
        redirect_route.redirect = Some(RedirectConfig {
            scheme: Some("https".to_string()),
            hostname: Some("target.example.com".to_string()),
            port: None,
            path: None,
            path_type: String::new(),
            status_code: 302,
        });
        redirect_route.external_auth_filters = Arc::clone(&filter);

        let mut bad_tls_route = simple_route("default", "svc-bad-tls", 443);
        bad_tls_route.path = Arc::from("/bad-tls");
        bad_tls_route.match_type = PathMatchType::Prefix;
        bad_tls_route.external_auth_filters = Arc::clone(&filter);

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![redirect_route, bad_tls_route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.backend_tls.insert(
            (Arc::from("default"), Arc::from("svc-bad-tls"), 443),
            BackendTlsEntry::Invalid(Arc::from("missing ca")),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // 1. Auth denies -> redirect and invalid-TLS routes both return 401 (not 302 / 502).
        for path in ["/redirect", "/bad-tls"] {
            let req = Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri(format!("http://app.example.com{path}"))
                .header("host", "app.example.com")
                .body(Body::empty())
                .unwrap();
            let resp = proxy.handle(req).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path={path}");
        }

        // 2. Auth allows -> redirect returns 302 + Set-Cookie; invalid-TLS returns 502 + Set-Cookie.
        allow.store(true, Ordering::SeqCst);
        let req_redir = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/redirect")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_redir = proxy.handle(req_redir).await;
        assert_eq!(resp_redir.status(), StatusCode::FOUND);
        assert_eq!(
            resp_redir
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok()),
            Some("https://target.example.com/redirect")
        );
        assert_eq!(
            resp_redir
                .headers()
                .get("set-cookie")
                .and_then(|v| v.to_str().ok()),
            Some("post=ok; Path=/")
        );

        let req_tls = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/bad-tls")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_tls = proxy.handle(req_tls).await;
        assert_eq!(resp_tls.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn post_routing_request_timeout_returns_504() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (auth_addr, _) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                }))
            })
        }))
        .await;
        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let mut route = simple_route("default", "svc-app", backend_addr.port());
        route.request_timeout = Some(Duration::from_millis(80));
        route.external_auth_filters = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/slow-auth")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn post_routing_forward_body_coordinates_with_route_retries() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::tcp::TcpStream;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let seen_auth_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_auth_bg = Arc::clone(&seen_auth_bodies);
        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(move |req| {
            let seen_auth = Arc::clone(&seen_auth_bg);
            Box::pin(async move {
                let raw = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .map(|h| h.raw_body)
                    .unwrap_or_default();
                seen_auth.lock().await.push(raw);
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                }))
            })
        }))
        .await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = listener.local_addr().unwrap();
        let attempt_num = Arc::new(AtomicUsize::new(0));
        let attempt_num_bg = Arc::clone(&attempt_num);
        let upstream_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let upstream_bodies_bg = Arc::clone(&upstream_bodies);
        tokio::spawn(async move {
            let server =
                HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                    let attempt_num = Arc::clone(&attempt_num_bg);
                    let upstream_bodies = Arc::clone(&upstream_bodies_bg);
                    async move {
                        let idx = attempt_num.fetch_add(1, Ordering::SeqCst);
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes().to_vec())
                            .unwrap_or_default();
                        upstream_bodies.lock().await.push(body);
                        let status = if idx == 0 {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::OK
                        };
                        let mut resp = Response::new(Body::from("done"));
                        *resp.status_mut() = status;
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                }));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let svc = server.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(TcpStream::new(stream)).await;
                });
            }
        });

        let mut route = simple_route("default", "svc-retry", backend_addr.port());
        route.max_retries = 1;
        route.retry_codes = Arc::new(vec![503]);
        route.external_auth_filters = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 32,
            fail_closed_invalid: false,
        }]);

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-retry"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/retry")
            .header("host", "app.example.com")
            .header("content-length", "13")
            .body(Body::from("retry-payload"))
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
        assert_eq!(attempt_num.load(Ordering::SeqCst), 2);
        assert_eq!(seen_auth_bodies.lock().await[0], b"retry-payload");
        let up_bodies = upstream_bodies.lock().await;
        assert_eq!(up_bodies.len(), 2);
        assert_eq!(up_bodies[0], b"retry-payload");
        assert_eq!(up_bodies[1], b"retry-payload");
    }

    #[tokio::test]
    async fn post_routing_deny_preserves_cors_headers_only_for_allowed_origin() {
        use minkgw_dataplane_core::ext_authz::ExternalAuthFilter;
        use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{
            BackendTlsEntry, CorsConfig, HostRoutes, ListenerBucket, RedirectConfig,
        };
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::Ordering;

        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 7,
                        message: "denied".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 403 }),
                        headers: Vec::new(),
                        body: "denied".to_string(),
                    })),
                }))
            })
        }))
        .await;
        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let cors_cfg = Arc::new(CorsConfig {
            allow_origins: vec!["https://allowed.example.com".to_string()],
            allow_methods: vec!["GET".to_string()],
            allow_headers: vec!["authorization".to_string()],
            expose_headers: vec!["x-exposed".to_string()],
            allow_credentials: true,
            max_age: 600,
            max_age_str: Arc::from("600"),
            allow_methods_joined: Arc::from("GET"),
            allow_headers_joined: Arc::from("authorization"),
            expose_headers_joined: Arc::from("x-exposed"),
        });

        let filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let mut fwd_route = simple_route("default", "svc-app", backend_addr.port());
        fwd_route.path = Arc::from("/api");
        fwd_route.cors = Some(Arc::clone(&cors_cfg));
        fwd_route.external_auth_filters = Arc::clone(&filter);

        let mut redirect_route = simple_route("default", "unused", 8080);
        redirect_route.path = Arc::from("/redirect");
        redirect_route.cors = Some(Arc::clone(&cors_cfg));
        redirect_route.redirect = Some(RedirectConfig {
            scheme: Some("https".to_string()),
            hostname: Some("target.example.com".to_string()),
            port: None,
            path: None,
            path_type: String::new(),
            status_code: 302,
        });
        redirect_route.external_auth_filters = Arc::clone(&filter);

        let mut bad_tls_route = simple_route("default", "svc-bad-tls", 443);
        bad_tls_route.path = Arc::from("/bad-tls");
        bad_tls_route.cors = Some(cors_cfg);
        bad_tls_route.external_auth_filters = filter;

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![fwd_route, redirect_route, bad_tls_route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-app"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );
        snap.namespaced_lbs.insert(
            (Arc::from("default"), Arc::from("svc-bad-tls"), 443),
            Arc::new(Pool::new([backend_addr])),
        );
        snap.backend_tls.insert(
            (Arc::from("default"), Arc::from("svc-bad-tls"), 443),
            BackendTlsEntry::Invalid(Arc::from("bad-ca")),
        );

        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        // 1. Allowed origin on Plan::Forward path -> 403 preserves CORS headers + Vary.
        let req_allowed = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/api")
            .header("host", "app.example.com")
            .header("origin", "https://allowed.example.com")
            .header("authorization", "Bearer bad")
            .body(Body::empty())
            .unwrap();
        let resp_allowed = proxy.handle(req_allowed).await;
        assert_eq!(resp_allowed.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_allowed
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://allowed.example.com")
        );
        assert_eq!(
            resp_allowed
                .headers()
                .get("access-control-allow-credentials")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert!(resp_allowed.headers().contains_key("vary"));

        // 2. Disallowed origin -> 403 omits Access-Control-Allow-Origin.
        let req_disallowed = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/api")
            .header("host", "app.example.com")
            .header("origin", "https://disallowed.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_disallowed = proxy.handle(req_disallowed).await;
        assert_eq!(resp_disallowed.status(), StatusCode::FORBIDDEN);
        assert!(
            resp_disallowed
                .headers()
                .get("access-control-allow-origin")
                .is_none(),
            "disallowed origin must not receive Access-Control-Allow-Origin on denial"
        );

        // 3. Allowed origin on Plan::PostAuthRespond path -> 403 also preserves CORS headers.
        let req_post_auth = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/bad-tls")
            .header("host", "app.example.com")
            .header("origin", "https://allowed.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_post_auth = proxy.handle(req_post_auth).await;
        assert_eq!(resp_post_auth.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_post_auth
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://allowed.example.com")
        );

        // 4. Redirect rule (PostAuthRespond before forwarding): allowed origin preserves CORS,
        //    disallowed origin omits Access-Control-Allow-Origin.
        let req_redir_allowed = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/redirect")
            .header("host", "app.example.com")
            .header("origin", "https://allowed.example.com")
            .header("cookie", "sid=1")
            .body(Body::empty())
            .unwrap();
        let resp_redir_allowed = proxy.handle(req_redir_allowed).await;
        assert_eq!(resp_redir_allowed.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_redir_allowed
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://allowed.example.com")
        );
        assert_eq!(
            resp_redir_allowed
                .headers()
                .get("access-control-allow-credentials")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );

        let req_redir_disallowed = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/redirect")
            .header("host", "app.example.com")
            .header("origin", "https://disallowed.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_redir_disallowed = proxy.handle(req_redir_disallowed).await;
        assert_eq!(resp_redir_disallowed.status(), StatusCode::FORBIDDEN);
        assert!(
            resp_redir_disallowed
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        assert_eq!(auth_hits.load(Ordering::SeqCst), 5);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn post_auth_blocked_backend_client_cert_recorded_only_on_allow() {
        use minkgw_dataplane_core::outlier::OutlierConfig;
        use minkgw_dataplane_core::pool::Pool;
        use minkgw_dataplane_core::router::{HostRoutes, ListenerBucket};
        use minkgw_types::proto::envoy::service::auth::v3::{
            CheckResponse, DeniedHttpResponse, OkHttpResponse, check_response::HttpResponse,
        };
        use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
        use minkgw_types::proto::google::rpc::Status as RpcStatus;
        use rama::rt::Executor;
        use std::sync::atomic::{AtomicBool, Ordering};

        let allow = Arc::new(AtomicBool::new(false));
        let allow_srv = Arc::clone(&allow);
        let (auth_addr, auth_hits) = spawn_proxy_auth_server(Arc::new(move |_| {
            let allow_now = allow_srv.load(Ordering::SeqCst);
            Box::pin(async move {
                if allow_now {
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 0,
                            message: "ok".to_string(),
                            details: Vec::new(),
                        }),
                        http_response: Some(HttpResponse::OkResponse(OkHttpResponse::default())),
                    }))
                } else {
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 7,
                            message: "denied".to_string(),
                            details: Vec::new(),
                        }),
                        http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                            status: Some(HttpStatus { code: 403 }),
                            headers: Vec::new(),
                            body: "denied".to_string(),
                        })),
                    }))
                }
            })
        }))
        .await;
        let (backend_addr, backend_hits, _) = spawn_http_capture_backend().await;

        let filter = Arc::new(vec![ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("auth-ns"),
            service_name: Arc::from("bridge"),
            port: 9001,
            allow_all_request_headers: true,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        }]);

        let mut blocked_auth_route = simple_route("default", "svc-blocked", backend_addr.port());
        blocked_auth_route.path = Arc::from("/blocked-tls");
        blocked_auth_route.upstream_tls = true;
        blocked_auth_route.upstream_sni = Arc::from("backend.example.com");
        blocked_auth_route.external_auth_filters = filter;

        let mut blocked_no_auth_route = simple_route("default", "svc-blocked", backend_addr.port());
        blocked_no_auth_route.path = Arc::from("/blocked-tls-no-auth");
        blocked_no_auth_route.upstream_tls = true;
        blocked_no_auth_route.upstream_sni = Arc::from("backend.example.com");

        let bucket = ListenerBucket {
            listener_hostname: Arc::from("app.example.com"),
            exact: [(
                "app.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![blocked_auth_route, blocked_no_auth_route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        };

        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap.backend_client_cert_blocked = true;
        snap.namespaced_lbs.insert(
            (Arc::from("auth-ns"), Arc::from("bridge"), 9001),
            Arc::new(Pool::new([auth_addr])),
        );
        snap.namespaced_lbs.insert(
            (
                Arc::from("default"),
                Arc::from("svc-blocked"),
                backend_addr.port(),
            ),
            Arc::new(Pool::new([backend_addr])),
        );

        let (metrics_val, _reg) = minkgw_dataplane_core::metrics::ProxyMetrics::isolated();
        let metrics = Arc::new(metrics_val);
        let slot = SnapshotSlot::default();
        slot.store(Arc::new(snap));
        let proxy = ProxyService::new(
            slot,
            Arc::clone(&metrics),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        );

        let make_req = |path: &str| {
            Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri(format!("http://app.example.com{path}"))
                .header("host", "app.example.com")
                .body(Body::empty())
                .unwrap()
        };
        let counts = || {
            (
                metrics
                    .tls_handshake_failures_total
                    .with_label_values(&["backend", "client_cert_key"])
                    .get(),
                metrics
                    .tls_policy_violations_total
                    .with_label_values(&["backend", "rejected", "client_cert_key", "other"])
                    .get(),
            )
        };

        // 1. Auth denies -> 403, zero TLS failures/violations.
        let resp = proxy.handle(make_req("/blocked-tls")).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
        assert_eq!(counts(), (0, 0));

        // 2. Auth allows -> 502, exactly one TLS failure and one violation.
        allow.store(true, Ordering::SeqCst);
        let resp = proxy.handle(make_req("/blocked-tls")).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 2);
        assert_eq!(counts(), (1, 1));

        // 3. Auth denies again -> 403, counters stay at (1, 1).
        allow.store(false, Ordering::SeqCst);
        let resp = proxy.handle(make_req("/blocked-tls")).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 3);
        assert_eq!(counts(), (1, 1));

        // 4. Route without auth -> immediate 502, auth skipped, counters increment to (2, 2).
        let resp = proxy.handle(make_req("/blocked-tls-no-auth")).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 3);
        assert_eq!(counts(), (2, 2));

        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn drop_nominated_headers_removes_what_connection_names_and_keeps_its_options() {
        let mut h = HeaderMap::new();
        h.append(
            CONNECTION,
            HeaderValue::from_static("Upgrade, x-hop-a, Content-Length"),
        );
        h.append(CONNECTION, HeaderValue::from_static("X-Hop-B"));
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        h.insert("x-hop-a", HeaderValue::from_static("drop-me"));
        h.insert("x-hop-b", HeaderValue::from_static("drop-me-too"));
        h.insert("x-request-id", HeaderValue::from_static("keep-me"));

        drop_nominated_headers(&mut h);

        // The names are gone from `Connection`, so a header of that name which
        // is set from here on stays.
        let connection: Vec<_> = h.get_all(CONNECTION).iter().collect();
        assert_eq!(connection, ["Upgrade, Content-Length"]);
        assert!(!h.contains_key("x-hop-a") && !h.contains_key("x-hop-b"));
        assert_eq!(h.get(UPGRADE).unwrap(), "websocket");
        assert_eq!(h.get(CONTENT_LENGTH).unwrap(), "5");
        assert_eq!(h.get("x-request-id").unwrap(), "keep-me");

        // `Connection` goes when it named nothing but headers.
        let mut only_names = HeaderMap::new();
        only_names.insert(CONNECTION, HeaderValue::from_static("x-hop-a"));
        only_names.insert("x-hop-a", HeaderValue::from_static("drop-me"));
        drop_nominated_headers(&mut only_names);
        assert!(only_names.is_empty());

        // It is left as sent when it names none.
        let mut options = HeaderMap::new();
        options.append(CONNECTION, HeaderValue::from_static("keep-alive"));
        options.append(CONNECTION, HeaderValue::from_static("Upgrade"));
        drop_nominated_headers(&mut options);
        assert_eq!(options.get_all(CONNECTION).iter().count(), 2);
    }

    /// `Sec-WebSocket-*` can be changed in every response but a `101`.
    #[test]
    fn only_an_accepted_upgrade_keeps_its_handshake_headers() {
        let name = http::HeaderName::from_static("sec-websocket-version");
        for (status, expected) in [
            (StatusCode::SWITCHING_PROTOCOLS, &["13"][..]),
            (StatusCode::UPGRADE_REQUIRED, &["8", "7"]),
        ] {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = status;
            let mut sink = HeadersMut(response.headers_mut());
            sink.insert(name.clone(), http::HeaderValue::from_static("13"));

            let mut sink = ResponseHeadersMut::new(&mut response);
            sink.remove(&name);
            assert_eq!(
                sink.get(&name).is_some(),
                status == StatusCode::SWITCHING_PROTOCOLS
            );
            sink.insert(name.clone(), http::HeaderValue::from_static("8"));
            sink.append(name.clone(), http::HeaderValue::from_static("7"));
            let got: Vec<_> = sink.get_all(&name).collect();
            let expected: Vec<_> = expected.iter().map(|v| v.as_bytes()).collect();
            assert_eq!(got, expected, "{status}");
        }
    }

    #[test]
    fn strip_hop_by_hop_headers_handles_nominated_upgrade_te_and_framing_guards() {
        // 1. Standard request/response stripping + multi-value Connection nominations + framing guards.
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("app.example.com"));
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        h.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        h.append(
            CONNECTION,
            HeaderValue::from_static("close, x-hop-a, host, Content-Length, Transfer-Encoding"),
        );
        h.append(CONNECTION, HeaderValue::from_static("keep-alive, x-hop-b"));
        h.insert(KEEP_ALIVE, HeaderValue::from_static("timeout=5"));
        h.insert(PROXY_CONNECTION, HeaderValue::from_static("keep-alive"));
        h.insert(TE, HeaderValue::from_static("trailers"));
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        h.insert("x-hop-a", HeaderValue::from_static("drop-me"));
        h.insert("x-hop-b", HeaderValue::from_static("drop-me-too"));
        h.insert("x-request-id", HeaderValue::from_static("keep-me"));

        strip_hop_by_hop_headers(&mut h, false, false);

        assert!(!h.contains_key(CONNECTION));
        assert!(!h.contains_key(KEEP_ALIVE));
        assert!(!h.contains_key(PROXY_CONNECTION));
        assert!(!h.contains_key(TE));
        assert!(!h.contains_key(UPGRADE));
        assert!(!h.contains_key("x-hop-a"));
        assert!(!h.contains_key("x-hop-b"));
        assert_eq!(
            h.get(HOST).and_then(|v| v.to_str().ok()),
            Some("app.example.com")
        );
        assert_eq!(
            h.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some("5")
        );
        assert_eq!(
            h.get(TRANSFER_ENCODING).and_then(|v| v.to_str().ok()),
            Some("chunked")
        );
        assert_eq!(
            h.get("x-request-id").and_then(|v| v.to_str().ok()),
            Some("keep-me")
        );

        // 2. WebSocket / HTTP upgrade normalizes Connection to `upgrade` while stripping Keep-Alive.
        let mut up = HeaderMap::new();
        up.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        up.insert(KEEP_ALIVE, HeaderValue::from_static("timeout=10"));
        up.insert(UPGRADE, HeaderValue::from_static("websocket"));
        strip_hop_by_hop_headers(&mut up, true, false);
        assert_eq!(
            up.get(CONNECTION).and_then(|v| v.to_str().ok()),
            Some("upgrade")
        );
        assert_eq!(
            up.get(UPGRADE).and_then(|v| v.to_str().ok()),
            Some("websocket")
        );
        assert!(!up.contains_key(KEEP_ALIVE));

        // 3. HTTP/2 TE normalization preserves only `trailers`.
        let mut h2_te = HeaderMap::new();
        h2_te.insert(TE, HeaderValue::from_static("gzip, Trailers"));
        strip_hop_by_hop_headers(&mut h2_te, false, true);
        assert_eq!(
            h2_te.get(TE).and_then(|v| v.to_str().ok()),
            Some("trailers")
        );

        let mut h2_te_no_trailers = HeaderMap::new();
        h2_te_no_trailers.insert(TE, HeaderValue::from_static("gzip"));
        strip_hop_by_hop_headers(&mut h2_te_no_trailers, false, true);
        assert!(!h2_te_no_trailers.contains_key(TE));
    }

    #[tokio::test]
    async fn upstream_strips_client_connection_close_reuses_pool_and_strips_response_hop_by_hop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        type HeaderPairs = Vec<(String, String)>;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let seen_headers: Arc<Mutex<Vec<HeaderPairs>>> = Arc::new(Mutex::new(Vec::new()));
        let accepted_bg = Arc::clone(&accepted_conns);
        let seen_bg = Arc::clone(&seen_headers);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_bg.fetch_add(1, Ordering::SeqCst);
                let seen_conn = Arc::clone(&seen_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos + 4);
                            }
                            let mut chunk = [0u8; 4096];
                            let n = match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => break None,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                        };
                        let Some(end) = header_end else {
                            break;
                        };
                        let raw_head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        buf.drain(..end);

                        let mut lines = raw_head.split("\r\n");
                        let req_line = lines.next().unwrap_or_default().to_string();
                        let mut parsed_headers = Vec::new();
                        let mut client_asked_close = false;
                        for line in lines {
                            if line.is_empty() {
                                continue;
                            }
                            if let Some((name, val)) = line.split_once(':') {
                                let lower = name.trim().to_ascii_lowercase();
                                let trimmed = val.trim().to_string();
                                if lower == "connection"
                                    && trimmed
                                        .split(',')
                                        .any(|t| t.trim().eq_ignore_ascii_case("close"))
                                {
                                    client_asked_close = true;
                                }
                                parsed_headers.push((lower, trimmed));
                            }
                        }
                        seen_conn.lock().await.push(parsed_headers);

                        let close_after = req_line.contains("/resp-hop") || client_asked_close;
                        let resp_bytes = if req_line.contains("/resp-hop") {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close, x-resp-hop\r\nX-Resp-Hop: drop\r\nKeep-Alive: timeout=5\r\nProxy-Connection: close\r\nTE: gzip\r\nUpgrade: h2c\r\nX-Upstream-Ok: yes\r\n\r\nok".as_slice()
                        } else if client_asked_close {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"
                                .as_slice()
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Upstream-Ok: yes\r\n\r\nok"
                                .as_slice()
                        };
                        if stream.write_all(resp_bytes).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                        if close_after {
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                });
            }
        });

        let (proxy, plan) = test_proxy_and_plan(addr, None, None, 0, vec![]);

        for path in ["/one", "/two", "/three"] {
            let req = Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri(format!("http://app.example.com{path}"))
                .header("host", "app.example.com")
                .header("connection", "close, x-hop-secret")
                .header("x-hop-secret", "secret")
                .header("keep-alive", "timeout=5")
                .header("proxy-connection", "close")
                .header("te", "gzip")
                .header("upgrade", "h2c")
                .header("x-e2e-trace", "keep")
                .body(Body::empty())
                .unwrap();
            let resp = proxy.forward(req, &plan, None, None).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"ok");
        }

        assert_eq!(
            accepted_conns.load(Ordering::SeqCst),
            1,
            "all three downstream Connection: close requests must reuse a single pooled upstream socket"
        );
        let captured = seen_headers.lock().await;
        assert_eq!(captured.len(), 3);
        for req_headers in captured.iter() {
            assert!(
                !req_headers.iter().any(|(k, _)| k == "connection"
                    || k == "x-hop-secret"
                    || k == "keep-alive"
                    || k == "proxy-connection"
                    || k == "te"
                    || k == "upgrade"),
                "hop-by-hop headers leaked upstream: {req_headers:?}"
            );
            assert!(
                req_headers
                    .iter()
                    .any(|(k, v)| k == "x-e2e-trace" && v == "keep"),
                "end-to-end header missing upstream: {req_headers:?}"
            );
        }
        drop(captured);

        // Upstream response hop-by-hop headers must also be stripped before returning downstream.
        let req_resp_hop = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/resp-hop")
            .header("host", "app.example.com")
            .header("connection", "close")
            .body(Body::empty())
            .unwrap();
        let resp_hop = proxy.forward(req_resp_hop, &plan, None, None).await;
        assert_eq!(resp_hop.status(), StatusCode::OK);
        assert!(!resp_hop.headers().contains_key(CONNECTION));
        assert!(!resp_hop.headers().contains_key("x-resp-hop"));
        assert!(!resp_hop.headers().contains_key(KEEP_ALIVE));
        assert!(!resp_hop.headers().contains_key(PROXY_CONNECTION));
        assert!(!resp_hop.headers().contains_key(TE));
        assert!(!resp_hop.headers().contains_key(UPGRADE));
        assert_eq!(
            resp_hop
                .headers()
                .get("x-upstream-ok")
                .and_then(|v| v.to_str().ok()),
            Some("yes")
        );
        let body = resp_hop.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"ok");
    }

    #[tokio::test]
    async fn upstream_request_keys_tls_pool_shards_by_sni_and_verify_mode() {
        use minkgw_dataplane_core::router::BackendTlsInfo;
        use minkgw_dataplane_core::tls::generate_self_signed_cert;
        use rustls_pki_types::pem::PemObject;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (cert_pem, _) = generate_self_signed_cert().unwrap();
        let chain: Vec<Vec<u8>> =
            rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .map(|c| c.unwrap().to_vec())
                .collect();

        let backend: SocketAddr = "10.0.0.10:443".parse().unwrap();
        let (proxy, _) = test_proxy_and_plan(backend, None, None, 0, vec![]);
        let mk_plan = || test_proxy_and_plan(backend, None, None, 0, vec![]).1;
        let mk_incoming = || Incoming {
            method: Method::GET,
            version: Version::HTTP_11,
            uri: "http://app.example.com/".parse().unwrap(),
        };

        // 1. Same BackendTLSPolicy CA cert + empty SANs, differing only in SNI hostname.
        let btls_abc = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(chain.clone()),
            hostname: Arc::from("abc.example.com"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });
        let btls_other = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(chain),
            hostname: Arc::from("other.example.com"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });

        let mut plan_abc = mk_plan();
        plan_abc.backend_tls = Some(Arc::clone(&btls_abc));
        let mut plan_other = mk_plan();
        plan_other.backend_tls = Some(btls_other);

        let (req_abc_1, target_abc_1) = proxy.upstream_request(
            &mk_incoming(),
            "http://app.example.com/".parse().unwrap(),
            HeaderMap::new(),
            &plan_abc,
            backend,
            Body::empty(),
        );
        let (_, target_abc_2) = proxy.upstream_request(
            &mk_incoming(),
            "http://app.example.com/".parse().unwrap(),
            HeaderMap::new(),
            &plan_abc,
            backend,
            Body::empty(),
        );
        let (req_other, target_other) = proxy.upstream_request(
            &mk_incoming(),
            "http://app.example.com/".parse().unwrap(),
            HeaderMap::new(),
            &plan_other,
            backend,
            Body::empty(),
        );

        assert_eq!(target_abc_1, target_abc_2);
        assert_ne!(
            target_abc_1.tls_key, target_other.tls_key,
            "different BackendTLSPolicy SNIs must map to separate TLS pool shards"
        );
        assert_eq!(
            req_abc_1
                .extensions()
                .get_ref::<UpstreamTlsRequest>()
                .map(|r| r.server_name.as_str()),
            Some("abc.example.com")
        );
        assert_eq!(
            req_other
                .extensions()
                .get_ref::<UpstreamTlsRequest>()
                .map(|r| r.server_name.as_str()),
            Some("other.example.com")
        );

        // 2. Plain upstream_tls without BackendTLSPolicy: distinct upstream_sni must differ.
        let mut plan_sni_a = mk_plan();
        plan_sni_a.upstream_tls = true;
        plan_sni_a.upstream_verify = true;
        plan_sni_a.upstream_sni = Arc::from("a.example.com");

        let mut plan_sni_b = mk_plan();
        plan_sni_b.upstream_tls = true;
        plan_sni_b.upstream_verify = true;
        plan_sni_b.upstream_sni = Arc::from("b.example.com");

        let mut plan_sni_a_noverify = mk_plan();
        plan_sni_a_noverify.upstream_tls = true;
        plan_sni_a_noverify.upstream_verify = false;
        plan_sni_a_noverify.upstream_sni = Arc::from("a.example.com");

        let (_, target_sni_a) = proxy.upstream_request(
            &mk_incoming(),
            "http://app.example.com/".parse().unwrap(),
            HeaderMap::new(),
            &plan_sni_a,
            backend,
            Body::empty(),
        );
        let (_, target_sni_b) = proxy.upstream_request(
            &mk_incoming(),
            "http://app.example.com/".parse().unwrap(),
            HeaderMap::new(),
            &plan_sni_b,
            backend,
            Body::empty(),
        );
        let (_, target_sni_a_noverify) = proxy.upstream_request(
            &mk_incoming(),
            "http://app.example.com/".parse().unwrap(),
            HeaderMap::new(),
            &plan_sni_a_noverify,
            backend,
            Body::empty(),
        );

        assert_ne!(
            target_sni_a.tls_key, target_sni_b.tls_key,
            "different upstream_sni values must map to separate TLS pool shards"
        );
        assert_ne!(
            target_sni_a.tls_key, target_sni_a_noverify.tls_key,
            "verified and unverified upstream TLS must map to separate pool shards"
        );
    }

    /// A pooled connection is authenticated with the client certificate it was
    /// dialled with. Each applied config parses the certificate again, so the
    /// key must follow its content and not the allocation, which a later
    /// certificate can take over.
    #[tokio::test]
    async fn pooled_tls_connections_belong_to_the_content_of_the_client_certificate() {
        use minkgw_dataplane_core::router::ClientIdentity;

        let backend: SocketAddr = "10.0.0.10:443".parse().unwrap();
        let (proxy, mut plan) = test_proxy_and_plan(backend, None, None, 0, vec![]);
        plan.upstream_tls = true;
        let mut key = |identity: Option<&Arc<ClientIdentity>>| {
            plan.client_identity = identity.cloned();
            let incoming = Incoming {
                method: Method::GET,
                version: Version::HTTP_11,
                uri: "http://app.example.com/".parse().unwrap(),
            };
            let uri = "http://app.example.com/".parse().unwrap();
            let body = Body::empty();
            let (_, target) =
                proxy.upstream_request(&incoming, uri, HeaderMap::new(), &plan, backend, body);
            plan.client_identity = None;
            target.tls_key
        };
        let identity = |name: u8| ClientIdentity::new(vec![vec![name]], vec![name]);

        let mut slot = Arc::new(identity(0));
        let first = key(Some(&slot));
        assert_ne!(key(None), first);
        // Another certificate at the address of the first.
        *Arc::get_mut(&mut slot).unwrap() = identity(1);
        assert_ne!(key(Some(&slot)), first);
        // The first one, parsed again.
        assert_eq!(key(Some(&Arc::new(identity(0)))), first);
    }

    #[tokio::test]
    async fn backend_policy_blocked_intermediate_returns_502_without_retry_or_ejection() {
        use minkgw_dataplane_core::outlier::OutlierConfig;
        use minkgw_dataplane_core::router::BackendTlsInfo;
        use minkgw_dataplane_core::tls_policy::CompiledTlsPolicy;
        use rama::Service;
        use rama::http::server::HttpServer;
        use rama::service::service_fn;
        use rama::tls::rustls::server::{
            DynamicConfigProvider, RustlsServerConfigExt, TlsAcceptorService,
        };
        use rama::tls::server::TlsServerConfig;
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
        };
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Mint chain: P-384 root CA -> P-256 intermediate CA -> P-384 leaf ("backend.test").
        let mut root_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_p
            .distinguished_name
            .push(DnType::CommonName, "root-p384");
        let root_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let root_c = root_p.self_signed(&root_k).unwrap();
        let root_issuer = Issuer::new(root_p, &root_k);

        let mut int_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        int_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        int_p
            .distinguished_name
            .push(DnType::CommonName, "int-p256");
        let int_k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let int_c = int_p.signed_by(&int_k, &root_issuer).unwrap();
        let int_issuer = Issuer::new(int_p, &int_k);

        let mut leaf_p = CertificateParams::new(vec!["backend.test".to_string()]).unwrap();
        leaf_p
            .distinguished_name
            .push(DnType::CommonName, "backend.test");
        leaf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_c = leaf_p.signed_by(&leaf_k, &int_issuer).unwrap();

        let server_chain = vec![
            CertificateDer::from(leaf_c.der().to_vec()),
            CertificateDer::from(int_c.der().to_vec()),
        ];
        let server_key = PrivateKeyDer::from_pem_slice(leaf_k.serialize_pem().as_bytes()).unwrap();
        let mut server_tls = rustls::ServerConfig::builder_with_provider(
            minkgw_dataplane_core::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(server_chain, server_key)
        .unwrap();
        server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_tls = Arc::new(server_tls);

        struct FixedServerConfig(Arc<rustls::ServerConfig>);
        impl DynamicConfigProvider for FixedServerConfig {
            async fn get_config(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Result<Arc<rustls::ServerConfig>, BoxError> {
                Ok(Arc::clone(&self.0))
            }
        }

        let backend_svc =
            HttpServer::auto(Executor::default()).service(service_fn(|_req: Request| async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(200)
                        .body(Body::from("ok"))
                        .unwrap(),
                )
            }));
        let tls_svc = TlsAcceptorService::new(
            TlsServerConfig::new().with_dynamic_config(Arc::new(FixedServerConfig(server_tls))),
            backend_svc,
            false,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                accepts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let svc = tls_svc.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(rama::tcp::TcpStream::new(sock)).await;
                });
            }
        });

        let metrics = ext_authz_test_metrics();
        let outliers = Arc::new(Outliers::new(OutlierConfig {
            consecutive_5xx: 1,
            ..OutlierConfig::default()
        }));
        let proxy = ProxyService::new(
            Default::default(),
            metrics,
            outliers,
            Upstream::new(Executor::default()),
        );
        let pool = Arc::new(minkgw_dataplane_core::pool::Pool::new([addr]));
        let btls = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![root_c.der().to_vec()]),
            hostname: Arc::from("backend.test"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });
        let block_p256 = Arc::new(
            CompiledTlsPolicy::compile_from_proto(&minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce_policy_digest: "enf-block-p256-int".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        );
        let allow_all = Arc::new(
            CompiledTlsPolicy::compile_from_proto(&minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce_policy_digest: "enf-allow-all".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        );

        let svc_name = "int-policy-svc";
        let (_, mut plan) = test_proxy_and_plan(addr, None, None, 2, vec![]);
        plan.service_name = Arc::from(svc_name);
        plan.pool = Some(Arc::clone(&pool));
        plan.backend_tls = Some(btls);
        plan.enforce_backend = block_p256.enforce_backend.clone();
        plan.backend_tls_policy_key = block_p256.backend_enforce_key();

        let ejections_before = proxy
            .metrics
            .upstream_ejections_total
            .with_label_values(&[svc_name])
            .get();
        let connect_errs_before = proxy
            .metrics
            .upstream_connect_errors_total
            .with_label_values(&[svc_name])
            .get();

        // 1. Blocked P-256 intermediate -> 502, exactly 1 TCP accept (no retry), no ejection.
        let req = Request::builder()
            .uri("http://backend.test/")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.forward(req, &plan, None, None).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            accepts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "typed TlsPolicyRejection must not trigger retries"
        );
        assert_eq!(
            proxy
                .metrics
                .upstream_ejections_total
                .with_label_values(&[svc_name])
                .get(),
            ejections_before,
            "typed TlsPolicyRejection must not eject endpoint"
        );
        assert_eq!(
            proxy
                .metrics
                .upstream_connect_errors_total
                .with_label_values(&[svc_name])
                .get(),
            connect_errs_before,
            "typed TlsPolicyRejection must not be counted as connect error"
        );

        // 2. Swap policy to allow P-256 -> next request immediately succeeds with 200 OK.
        plan.enforce_backend = allow_all.enforce_backend.clone();
        plan.backend_tls_policy_key = allow_all.backend_enforce_key();
        proxy.client.sync_policy_at(plan.backend_tls_policy_key, 0);
        let req2 = Request::builder()
            .uri("http://backend.test/")
            .body(Body::empty())
            .unwrap();
        let resp2 = proxy.forward(req2, &plan, None, None).await;
        assert_eq!(resp2.status(), StatusCode::OK);
    }
}
