//! The Rama request service: the core plans the request, this carries it
//! out with Rama's HTTP client.
//!
//! Rama 0.4 has its own HTTP types (headers, method, URI) rather than the
//! `http` crate's, so the core's header traits are implemented here on thin
//! newtypes and nothing is copied per request beyond what forwarding needs.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use log::{info, warn};
use rama::Service;
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::http::body::util::{BodyExt, Full};
use rama::http::header::{CONNECTION, CONTENT_LENGTH, HOST, UPGRADE, X_FORWARDED_FOR, X_REAL_IP};
use rama::http::io::upgrade::handle_upgrade;
use rama::http::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, StreamingBody,
    Version,
};
use rama::net::Protocol;
use rama::net::address::{Authority, Host};
use rama::net::client::{ConnectionError, ConnectionErrorDomain};
use rama::net::stream::SocketInfo;
use rama::net::uri::Uri;
use rama::tls::SecureTransport;
use rama::tls::client::{ServerVerifyMode, TlsClientAuth, TlsServerName, TlsServerVerify};
use rama::tls::rustls::client::RustlsServerCertVerifier;

use minkgw_dataplane_core::metrics::{ProxyMetrics, status_label};
use minkgw_dataplane_core::outlier::Outliers;
use minkgw_dataplane_core::plan::{
    Forward, HeaderSink, Plan, Reply, RequestFacts, apply_cors_response_headers, plan_request,
};
use minkgw_dataplane_core::router::{
    RequestHeaders, SnapshotSlot, access_log_enabled, should_retry_status,
};
use minkgw_dataplane_core::types::BackendProtocol;

use super::client::{Upstream, UpstreamTarget};
use super::tls::{client_auth_for, upstream_tls_for};

/// Request bodies up to this size are buffered when the route allows retries,
/// so a failed attempt can be replayed. Larger bodies stream and get one
/// attempt.
const RETRY_BUFFER_MAX: u64 = 64 * 1024;

/// Read view of Rama's header map for the core.
struct Headers<'a>(&'a HeaderMap);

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
struct HeadersMut<'a>(&'a mut HeaderMap);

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

pub struct ProxyService {
    snapshot: SnapshotSlot,
    metrics: Arc<ProxyMetrics>,
    outliers: Arc<Outliers>,
    client: Upstream,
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
        }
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

#[derive(Debug, PartialEq)]
enum AttemptError {
    /// Nothing reached the backend (dial, TLS handshake).
    Connect(String),
    /// The upstream closed or reset the TCP/HTTP connection before sending response headers.
    ConnectionReset(String),
    /// Our own deadline fired.
    Timeout,
    /// The exchange failed after the connection was up.
    Exchange(String),
    /// The request body grew past the route's limit while streaming.
    BodyTooLarge,
}

impl ProxyService {
    async fn handle(&self, req: Request) -> Response {
        let start = Instant::now();

        let socket = req
            .extensions()
            .get_ref::<SocketInfo>()
            .map(|s| (s.local_addr(), s.peer_addr()));
        let local_port = socket
            .and_then(|(local, _)| local)
            .map(|a| a.port)
            .unwrap_or(80);
        let peer_ip: Option<IpAddr> = socket.map(|(_, peer)| peer.ip_addr);
        let sni: Option<String> = req
            .extensions()
            .get_ref::<SecureTransport>()
            .and_then(|s| s.client_hello())
            .and_then(|h| h.ext_server_name())
            .map(|d| d.as_str().to_string());
        let socket_is_tls = req.extensions().contains::<SecureTransport>();

        // The Host value is a cheap handle on the request's own bytes; only an
        // HTTP/2 request without one copies the URI's host.
        let host_header: Option<HeaderValue> = req
            .headers()
            .get(HOST)
            .filter(|v| v.to_str().is_ok())
            .cloned();
        let uri_host: Option<String> = match host_header {
            Some(_) => None,
            None => req.uri().host().map(|h| h.to_string()),
        };
        let raw_host: &str = host_header
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .or(uri_host.as_deref())
            .unwrap_or("");
        let host = raw_host.split(':').next().unwrap_or(raw_host);

        let (plan, logged) = {
            let path: std::borrow::Cow<'_, str> = req
                .uri()
                .path()
                .map(|p| p.as_encoded_str())
                .unwrap_or(std::borrow::Cow::Borrowed("/"));
            let query: Option<std::borrow::Cow<'_, str>> =
                req.uri().query().map(|q| q.as_encoded_str());
            let target: std::borrow::Cow<'_, str> = match &query {
                Some(q) => std::borrow::Cow::Owned(format!("{path}?{q}")),
                None => std::borrow::Cow::Borrowed(&path),
            };
            let snap = self.snapshot.load();
            let facts = RequestFacts {
                host,
                path: &path,
                path_and_query: &target,
                query: query.as_deref(),
                method: req.method().as_str(),
                headers: &Headers(req.headers()),
                local_port,
                socket_is_tls,
                sni: sni.as_deref(),
                peer_ip,
            };
            match plan_request(&snap, facts, &self.metrics).await {
                Plan::Respond(reply) => {
                    let status = reply.status;
                    self.metrics
                        .request_total
                        .with_label_values(&["no_route", status_label(status).as_str(), "http"])
                        .inc();
                    self.metrics
                        .request_duration
                        .with_label_values(&["no_route", "http"])
                        .observe(start.elapsed().as_secs_f64());
                    access_log(
                        peer_ip,
                        req.method().as_str(),
                        &path,
                        "no_route",
                        status,
                        start,
                    );
                    return reply_response(reply);
                }
                Plan::Forward(plan) => {
                    let logged = access_log_enabled()
                        .then(|| (req.method().as_str().to_string(), path.into_owned()));
                    (plan, logged)
                }
            }
        };

        // HTTP/2 carries the authority in `:authority`, not a `Host` header;
        // the backend must still see the client's authority, not ours.
        let authority = if req.headers().contains_key(HOST) {
            None
        } else {
            req.uri().authority().map(|a| a.to_string())
        };

        let response = self.forward(req, &plan, peer_ip, authority).await;
        let status = response.status().as_u16();
        let host_label = plan.service_name.as_ref();
        plan.finish(status);
        plan.metrics.duration.observe(start.elapsed().as_secs_f64());
        if let Some((method, path)) = &logged {
            access_log(peer_ip, method, path, host_label, status, start);
        }
        response
    }

    async fn forward(
        &self,
        req: Request,
        plan: &Forward,
        peer_ip: Option<IpAddr>,
        authority: Option<String>,
    ) -> Response {
        let Some(pool) = plan.pool.as_ref() else {
            if plan.protocol == BackendProtocol::Grpc {
                return reply_response(Reply::grpc_unavailable());
            }
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        };

        // An HTTP/1 upgrade (WebSocket): once the backend answers 101 the two
        // upgraded byte streams are joined. The downstream half is only
        // available after the 101 has been written, so it is taken as a future
        // now and awaited in a spawned task.
        let is_upgrade = req.version() <= Version::HTTP_11
            && req
                .headers()
                .get(CONNECTION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                })
            && req.headers().contains_key(UPGRADE);
        let downstream_upgrade = is_upgrade.then(|| handle_upgrade(&req));

        let (parts, body) = req.into_parts();
        // Content-Length bodies were checked when planning; this bounds the
        // chunked and streamed ones as they flow to the backend.
        let body = if plan.max_request_body_bytes > 0 {
            body.limited(usize::try_from(plan.max_request_body_bytes).unwrap_or(usize::MAX))
        } else {
            body
        };
        let method = parts.method;
        let version = parts.version;
        let uri = parts.uri;
        let mut headers = parts.headers;
        if let Some(authority) = authority
            && !headers.contains_key(HOST)
            && let Ok(v) = HeaderValue::from_str(&authority)
        {
            headers.insert(HOST, v);
        }

        // Headers the backend sees: forwarded-for, host rewrite and the
        // route's mutations, applied once; retries reuse the result.
        if let Some(ip) = peer_ip
            && let Ok(ip_value) = HeaderValue::from_str(&ip_text(ip))
        {
            let xff = match headers.get(X_FORWARDED_FOR) {
                Some(existing) => {
                    let mut merged = existing.as_bytes().to_vec();
                    merged.extend_from_slice(b", ");
                    merged.extend_from_slice(ip_value.as_bytes());
                    HeaderValue::from_bytes(&merged).unwrap_or_else(|_| ip_value.clone())
                }
                None => ip_value.clone(),
            };
            headers.insert(X_FORWARDED_FOR, xff);
            headers.insert(X_REAL_IP, ip_value);
        }
        if let Some(new_host) = &plan.rewrite_hostname
            && let Ok(v) = HeaderValue::from_str(new_host)
        {
            headers.insert(HOST, v);
        }
        plan.request_headers.apply(&mut HeadersMut(&mut headers));
        plan.apply_trace(&mut HeadersMut(&mut headers));

        // Overall deadline for the entire request across body buffering and
        // retries (HTTPRoute `timeouts.request`).
        let overall_deadline = plan.request_timeout.map(|d| Instant::now() + d);

        // Bodies are buffered for replay only when the route retries and the
        // body is small; otherwise the body streams once and there is no retry.
        let mut streaming: Option<Body> = None;
        let mut buffered: Option<Bytes> = None;
        let small = StreamingBody::size_hint(&body)
            .exact()
            .is_some_and(|n| n <= RETRY_BUFFER_MAX);
        if plan.max_retries > 0 && small {
            let collect = body.collect();
            let collected = match overall_deadline {
                Some(dl) => {
                    match tokio::time::timeout_at(tokio::time::Instant::from_std(dl), collect).await
                    {
                        Ok(res) => res,
                        Err(_) => return status_response(StatusCode::GATEWAY_TIMEOUT),
                    }
                }
                None => collect.await,
            };
            match collected {
                Ok(collected) => buffered = Some(collected.to_bytes()),
                Err(_) => return status_response(StatusCode::BAD_REQUEST),
            }
        } else {
            streaming = Some(body);
        }
        let retrying = buffered.is_some();
        let mut retries_left = if retrying { plan.max_retries } else { 0 };
        let mut incoming = Incoming {
            method,
            version,
            uri,
        };

        let (mut response, response_deadline) = loop {
            let now = Instant::now();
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
            let Some(backend) = pool.select() else {
                if plan.protocol == BackendProtocol::Grpc {
                    return reply_response(Reply::grpc_unavailable());
                }
                return status_response(StatusCode::INTERNAL_SERVER_ERROR);
            };
            let body = match (&buffered, streaming.take()) {
                (Some(b), _) => Body::new(Full::new(b.clone())),
                (None, Some(b)) => b,
                (None, None) => return status_response(StatusCode::BAD_GATEWAY),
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
            let (upstream, target) =
                self.upstream_request(&incoming, attempt_uri, attempt_headers, plan, backend, body);
            match self.attempt(upstream, target, attempt_deadline).await {
                Ok(resp) => {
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
                Err(AttemptError::BodyTooLarge) => {
                    let mut resp = status_response(StatusCode::PAYLOAD_TOO_LARGE);
                    // The unread remainder of the body would otherwise be
                    // parsed as the next request on this connection.
                    resp.headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                    break (resp, None);
                }
            }
        };

        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(downstream) = downstream_upgrade
        {
            let upstream = handle_upgrade(&response);
            let service = plan.service_name.clone();
            tokio::spawn(async move {
                match tokio::join!(downstream, upstream) {
                    (Ok(mut down), Ok(mut up)) => {
                        if let Err(e) = tokio::io::copy_bidirectional(&mut down, &mut up).await {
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
            return response;
        }

        // Gateway API defines request and backendRequest timeouts through
        // receipt of the full backend response body, not just response headers.
        if let Some(dl) = response_deadline
            && !response.body().is_end_stream()
        {
            let remaining = dl.saturating_duration_since(Instant::now());
            response = response.map(|body| {
                Body::new(rama::http::layer::timeout::DeadlineBody::new(
                    remaining, body,
                ))
            });
        }

        let mut sink = HeadersMut(response.headers_mut());
        plan.response_headers.apply(&mut sink);
        if let Some((origin, cors, has_credentials)) = &plan.cors {
            apply_cors_response_headers(&mut sink, origin, cors, *has_credentials);
        }
        response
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
        result.map_err(|e| classify(&e))
    }

    /// The request one attempt sends and where it goes: same method and
    /// target, the backend as the dial target (and URI authority for HTTP/1,
    /// or the rewritten/`Host` authority for HTTP/2), the prepared headers,
    /// and the TLS parameters as request extensions (read only when dialling).
    fn upstream_request(
        &self,
        incoming: &Incoming,
        uri: Uri,
        mut headers: HeaderMap,
        plan: &Forward,
        backend: SocketAddr,
        body: Body,
    ) -> (Request, UpstreamTarget) {
        let use_tls = plan.backend_tls.is_some() || plan.upstream_tls;
        // The downstream URI with the target authority: path and query
        // pass through untouched, no string round-trip. A URL rewrite is the
        // one case that re-parses.
        let mut uri = match &plan.rewrite_path {
            Some(path) => {
                let rewritten = match uri.query() {
                    Some(q) => format!("http://{backend}{path}?{q}"),
                    None => format!("http://{backend}{path}"),
                };
                rewritten.parse().unwrap_or(uri)
            }
            None => uri,
        };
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
            let sni = plan
                .backend_tls
                .as_ref()
                .map(|b| b.hostname.as_ref())
                .unwrap_or(plan.upstream_sni.as_ref());
            if !sni.is_empty()
                && let Ok(host) = Host::try_from(sni)
            {
                ext.insert(TlsServerName(host));
            }
            match plan.backend_tls.as_deref() {
                Some(btls) => {
                    let view = upstream_tls_for(btls);
                    ext.insert(view.trust.clone());
                    if let Some(verifier) = &view.verifier {
                        ext.insert(RustlsServerCertVerifier(Arc::clone(verifier)));
                    }
                    tls_key ^= view.key;
                }
                None if !plan.upstream_verify => {
                    ext.insert(TlsServerVerify(ServerVerifyMode::Disable));
                    tls_key ^= 1;
                }
                None => {}
            }
            if let Some(identity) = plan.client_identity.as_ref() {
                if let Some(auth) = client_auth_for(identity).as_ref() {
                    ext.insert(TlsClientAuth(auth.clone()));
                }
                tls_key ^= (Arc::as_ptr(identity) as usize as u64).rotate_left(17);
            }
            // Plaintext and TLS never share a key even when nothing else differs.
            tls_key |= 1 << 63;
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

fn access_log(
    peer_ip: Option<IpAddr>,
    method: &str,
    path: &str,
    host: &str,
    status: u16,
    start: Instant,
) {
    if access_log_enabled() {
        info!(
            target: "minkgw_dataplane::access",
            "{} {} {} {} {} {:.3}s",
            peer_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
            method,
            path,
            host,
            status,
            start.elapsed().as_secs_f64()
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
        if let Some(ce) = e.downcast_ref::<ConnectionError>() {
            return match ce.domain() {
                ConnectionErrorDomain::Transport | ConnectionErrorDomain::Application => {
                    AttemptError::Connect(ce.to_string())
                }
                _ => AttemptError::Exchange(ce.to_string()),
            };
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
            resp.headers_mut().insert(n, v);
        }
    }
    if !reply.keepalive {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

fn status_response(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn test_metrics() -> Arc<ProxyMetrics> {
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
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout,
            request_timeout,
            has_timeout: request_timeout.is_some() || backend_request_timeout.is_some(),
            max_retries,
            retry_codes: Arc::new(retry_codes),
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: route_metrics,
            trace: None,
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
                total_weight,
                unresolved_filter,
                route_hostname_specificity: 0,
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
            total_weight: 1,
            unresolved_filter: false,
            route_hostname_specificity: 0,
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
            total_weight: 1,
            unresolved_filter: false,
            route_hostname_specificity: 0,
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
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout: None,
            request_timeout: None,
            has_timeout: false,
            max_retries: 100,
            retry_codes: Arc::new(Vec::new()),
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: Arc::clone(&route_metrics),
            trace: None,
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
                upstream_tls: false,
                upstream_sni: Arc::from(""),
                upstream_verify: false,
                protocol: BackendProtocol::Http,
                backend_request_timeout: None,
                request_timeout: None,
                has_timeout: false,
                max_retries: 100,
                retry_codes: Arc::new(Vec::new()),
                max_request_body_bytes: 1024 * 1024,
                request_headers: HeaderMutations::default(),
                response_headers: HeaderMutations::default(),
                rewrite_path: None,
                rewrite_hostname: None,
                cors: None,
                metrics: Arc::clone(&route_metrics),
                trace: None,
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
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout: None,
            request_timeout: None,
            has_timeout: false,
            max_retries: 100,
            retry_codes: Arc::new(Vec::new()),
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: Arc::clone(&route_metrics),
            trace: None,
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
            upstream_tls: false,
            upstream_sni: Arc::from(""),
            upstream_verify: false,
            protocol: BackendProtocol::Http,
            backend_request_timeout: None,
            request_timeout: None,
            has_timeout: false,
            max_retries: 100,
            retry_codes: Arc::new(Vec::new()),
            max_request_body_bytes: 1024 * 1024,
            request_headers: HeaderMutations::default(),
            response_headers: HeaderMutations::default(),
            rewrite_path: None,
            rewrite_hostname: None,
            cors: None,
            metrics: Arc::clone(&route_metrics),
            trace: None,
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
}
