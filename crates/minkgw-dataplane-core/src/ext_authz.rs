//! Envoy `ext_authz` v3 gRPC client for pre-routing (GEP-5224) and
//! post-routing (GEP-1494) `ExternalAuth` filters.
//!
//! Keeps gRPC request/response translation, channel caching, TLS policy
//! enforcement, fail-closed status mapping, Prometheus metrics, and W3C
//! `traceparent` propagation independent of the HTTP server stack.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderName, HeaderValue};
use hyper_util::rt::TokioIo;
use log::{debug, warn};
use minkgw_types::proto::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use minkgw_types::proto::envoy::config::core::v3::{
    Address, HeaderValue as EnvoyHeaderValue, HeaderValueOption, SocketAddress, address,
    socket_address,
};
use minkgw_types::proto::envoy::service::auth::v3::attribute_context::{
    HttpRequest, Peer, Request as AttrRequest, TlsSession,
};
use minkgw_types::proto::envoy::service::auth::v3::authorization_client::AuthorizationClient;
use minkgw_types::proto::envoy::service::auth::v3::check_response::HttpResponse;
use minkgw_types::proto::envoy::service::auth::v3::{
    AttributeContext, CheckRequest, CheckResponse, DeniedHttpResponse, OkHttpResponse,
};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};

use crate::clock;
use crate::metrics::ProxyMetrics;
use crate::outlier::{OutlierConfig, Outliers};
use crate::plan::{HeaderSink, Reply, is_proxy_owned_header};
use crate::router::{
    BackendTlsEntry, BackendTlsInfo, ClientIdentity, ProxySnapshot, RequestHeaders,
};

/// Default gRPC `ext_authz` timeout when `MINKGW_EXT_AUTHZ_TIMEOUT_MS` is unset.
const DEFAULT_EXT_AUTHZ_TIMEOUT_MS: u64 = 5000;
const CHANNEL_IDLE_TTL: Duration = Duration::from_secs(300);
const CHANNEL_PRUNE_THRESHOLD: usize = 64;
/// How often one check asks an authorization server at most.
const MAX_CALLS: usize = 3;

/// Evaluation phase for an `ExternalAuth` filter chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPhase {
    PreRouting,
    PostRouting,
}

impl AuthPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PreRouting => "pre_routing",
            Self::PostRouting => "post_routing",
        }
    }
}

/// Runtime representation of one compiled [`minkgw_types::ExternalAuthConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAuthFilter {
    pub protocol: Arc<str>,
    pub service_namespace: Arc<str>,
    pub service_name: Arc<str>,
    pub port: u16,
    /// Computed before filtering invalid header names so an empty configured
    /// list means "forward all headers", while a non-empty list containing
    /// only invalid header names forwards none.
    pub allow_all_request_headers: bool,
    pub allowed_request_headers: Vec<HeaderName>,
    pub forward_body_max_size: u32,
    pub fail_closed_invalid: bool,
}

/// Returns true when this dataplane build enforces the given `ExternalAuth`
/// wire protocol (Envoy `ext_authz` v3 `GRPC`; `HTTP` mode is not implemented).
pub fn is_supported_external_auth_protocol(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("GRPC")
}

/// Encode a DER X.509 certificate as URL-escaped PEM matching Envoy's
/// `attributes.source.certificate` contract. Returns an empty string for an
/// empty DER slice.
pub fn url_encode_cert_der_as_pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if der.is_empty() {
        return String::new();
    }

    let mut b64 = Vec::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(B64[((n >> 18) & 0x3f) as usize]);
        b64.push(B64[((n >> 12) & 0x3f) as usize]);
        b64.push(if chunk.len() > 1 {
            B64[((n >> 6) & 0x3f) as usize]
        } else {
            b'='
        });
        b64.push(if chunk.len() > 2 {
            B64[(n & 0x3f) as usize]
        } else {
            b'='
        });
    }

    let mut pem = Vec::with_capacity(b64.len() + b64.len() / 64 + 64);
    pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    for (idx, line) in b64.chunks(64).enumerate() {
        if idx > 0 {
            pem.push(b'\n');
        }
        pem.extend_from_slice(line);
    }
    pem.extend_from_slice(b"\n-----END CERTIFICATE-----\n");

    let mut escaped = String::with_capacity(pem.len() * 2);
    for &byte in &pem {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            escaped.push(byte as char);
        } else {
            escaped.push('%');
            escaped.push(HEX[(byte >> 4) as usize] as char);
            escaped.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    escaped
}

impl ExternalAuthFilter {
    pub fn from_proto(cfg: &minkgw_types::ExternalAuthConfig) -> Self {
        let allow_all_request_headers = cfg.allowed_request_headers.is_empty();
        let allowed_request_headers = cfg
            .allowed_request_headers
            .iter()
            .filter_map(|raw| {
                let lower = raw.trim().to_ascii_lowercase();
                match HeaderName::from_bytes(lower.as_bytes()) {
                    Ok(name) => Some(name),
                    Err(e) => {
                        warn!("ignoring invalid ExternalAuth allowedHeader {raw:?}: {e}");
                        None
                    }
                }
            })
            .collect();
        let port = u16::try_from(cfg.port).ok().filter(|&p| p > 0);
        let fail_closed_invalid = cfg.fail_closed_invalid
            || !is_supported_external_auth_protocol(&cfg.protocol)
            || cfg.service_name.is_empty()
            || port.is_none();

        Self {
            protocol: Arc::from(cfg.protocol.as_str()),
            service_namespace: Arc::from(cfg.service_namespace.as_str()),
            service_name: Arc::from(cfg.service_name.as_str()),
            port: port.unwrap_or(0),
            allow_all_request_headers,
            allowed_request_headers,
            forward_body_max_size: cfg.forward_body_max_size,
            fail_closed_invalid,
        }
    }
}

/// Envoy `HeaderValueOption.append_action` semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderAppendOp {
    AppendIfExistsOrAdd,
    AddIfAbsent,
    OverwriteIfExistsOrAdd,
    OverwriteIfExists,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderMutationOp {
    pub name: HeaderName,
    /// `None` if the authorization server sent no value that the gateway keeps.
    /// An overwrite then removes the header: what the client sent under that
    /// name must not pass for what the authorization server set.
    pub value: Option<HeaderValue>,
    pub action: HeaderAppendOp,
}

/// Apply ordered [`HeaderMutationOp`] operations onto any [`HeaderSink`].
pub fn apply_header_mutation_ops<H: HeaderSink>(ops: &[HeaderMutationOp], headers: &mut H) {
    for op in ops {
        match (op.action, &op.value) {
            (HeaderAppendOp::AppendIfExistsOrAdd, Some(value)) => {
                headers.append(op.name.clone(), value.clone());
            }
            (HeaderAppendOp::AddIfAbsent, Some(value)) => {
                if headers.get(&op.name).is_none() {
                    headers.insert(op.name.clone(), value.clone());
                }
            }
            (HeaderAppendOp::OverwriteIfExistsOrAdd, Some(value)) => {
                headers.insert(op.name.clone(), value.clone());
            }
            (HeaderAppendOp::OverwriteIfExists, Some(value)) => {
                if headers.get(&op.name).is_some() {
                    headers.insert(op.name.clone(), value.clone());
                }
            }
            (HeaderAppendOp::OverwriteIfExistsOrAdd | HeaderAppendOp::OverwriteIfExists, None) => {
                headers.remove(&op.name);
            }
            (HeaderAppendOp::AppendIfExistsOrAdd | HeaderAppendOp::AddIfAbsent, None) => {}
        }
    }
}

/// Upstream request header mutations returned on an allowed auth decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthRequestMutations {
    pub headers_to_remove: Vec<HeaderName>,
    pub headers: Vec<HeaderMutationOp>,
}

impl AuthRequestMutations {
    pub fn apply<H: HeaderSink>(&self, headers: &mut H) {
        for name in &self.headers_to_remove {
            headers.remove(name);
        }
        apply_header_mutation_ops(&self.headers, headers);
    }
}

/// Outcome of one `Authorization/Check` callout.
#[derive(Debug)]
pub enum AuthDecision {
    Allow {
        request_mutations: AuthRequestMutations,
        response_headers_to_add: Vec<HeaderMutationOp>,
    },
    Deny(Reply),
}

/// Request and connection attributes passed into [`ExtAuthzClient::check`].
pub struct AuthCheckInput<'a, H: RequestHeaders + ?Sized> {
    pub method: &'a str,
    pub path_and_query: &'a str,
    /// Original `Host` / `:authority` including port when present.
    pub host: &'a str,
    pub socket_is_tls: bool,
    pub protocol: &'a str,
    pub headers: &'a H,
    pub body: Option<&'a [u8]>,
    pub peer_addr: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub local_port: u16,
    pub sni: Option<&'a str>,
    pub client_cert: Option<&'a str>,
    pub traceparent: Option<&'a str>,
    /// The time of the check on the wall clock, sent as `request.time`.
    pub time: SystemTime,
}

/// Increment `minkgw_ext_authz_requests_total` when a request body exceeds
/// `forwardBody.maxSize` prior to issuing a gRPC callout.
pub fn record_body_too_large(metrics: &ProxyMetrics, phase: AuthPhase) {
    metrics
        .ext_authz_requests_total
        .with_label_values(&[phase.as_str(), "grpc", "body_too_large"])
        .inc();
}

struct CachedChannel {
    channel: Channel,
    last_used: tokio::time::Instant,
    is_tls: bool,
    policy_key: u64,
}

/// The authorization server of a filter, and how to call its endpoints.
struct AuthServer<'a> {
    filter: &'a ExternalAuthFilter,
    tls_info: Option<&'a BackendTlsInfo>,
    client_identity: Option<&'a ClientIdentity>,
    snap: &'a ProxySnapshot,
    tls_fingerprint: u64,
}

impl std::fmt::Display for AuthServer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let filter = self.filter;
        write!(
            f,
            "{}/{}:{}",
            filter.service_namespace, filter.service_name, filter.port
        )
    }
}

/// Why a call to an endpoint brought no decision.
#[derive(Debug)]
enum CallError {
    /// Our own TLS settings do not allow a connection to any endpoint.
    Config(String),
    /// The endpoint cannot be connected to.
    Connect(String),
    /// A connection that was already open broke.
    Broken(tonic::Status),
    /// The endpoint answered with an error.
    Status(tonic::Status),
    Timeout(&'static str),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(why) | Self::Connect(why) => write!(f, "no connection: {why}"),
            Self::Broken(status) => write!(f, "connection lost: {}", status.message()),
            Self::Status(status) => write!(f, "[{:?}] {}", status.code(), status.message()),
            Self::Timeout(during) => write!(f, "timeout during the {during}"),
        }
    }
}

impl CallError {
    /// Whether another endpoint, or a new connection, can do better.
    fn is_worth_another_call(&self) -> bool {
        match self {
            Self::Connect(_) | Self::Broken(_) => true,
            Self::Status(status) => status.code() == tonic::Code::Unavailable,
            Self::Config(_) | Self::Timeout(_) => false,
        }
    }
}

/// Whether an answer with `code` says that the server is broken. A client can
/// cause the other errors with its request, `ResourceExhausted` for example with
/// a body over the limit of the server.
fn is_server_fault(code: tonic::Code) -> bool {
    use tonic::Code::{DataLoss, Internal, Unavailable, Unimplemented, Unknown};
    matches!(
        code,
        Unknown | Unimplemented | Internal | Unavailable | DataLoss
    )
}

/// Persistent, TLS-aware gRPC client for Envoy `ext_authz` v3 `Authorization`.
pub struct ExtAuthzClient {
    channels: DashMap<(SocketAddr, u64), CachedChannel>,
    /// Takes failing endpoints of the authorization servers out of rotation.
    outliers: Outliers,
    default_timeout: Duration,
    active_policy_key: std::sync::atomic::AtomicU64,
    active_policy_generation: std::sync::atomic::AtomicU64,
    policy_transition_lock: std::sync::Mutex<()>,
}

impl Default for ExtAuthzClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtAuthzClient {
    pub fn new() -> Self {
        let timeout_ms = std::env::var("MINKGW_EXT_AUTHZ_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(DEFAULT_EXT_AUTHZ_TIMEOUT_MS);
        Self::with_timeout(Duration::from_millis(timeout_ms))
    }

    pub fn with_timeout(default_timeout: Duration) -> Self {
        Self {
            channels: DashMap::new(),
            outliers: Outliers::new(OutlierConfig::default()),
            default_timeout: default_timeout.max(Duration::from_millis(1)),
            active_policy_key: std::sync::atomic::AtomicU64::new(0),
            active_policy_generation: std::sync::atomic::AtomicU64::new(0),
            policy_transition_lock: std::sync::Mutex::new(()),
        }
    }

    /// Evict cached TLS gRPC channels established under a superseded backend
    /// TLS policy key (plaintext channels are unaffected), ignoring stale
    /// snapshots whose non-zero `generation` is older than the currently
    /// applied generation so in-flight requests cannot roll `active_policy_key`
    /// backwards or evict newer channels.
    #[inline]
    pub fn evict_superseded_policy_at(&self, policy_key: u64, generation: u64) {
        let cur_key = self
            .active_policy_key
            .load(std::sync::atomic::Ordering::Relaxed);
        let cur_gen = self
            .active_policy_generation
            .load(std::sync::atomic::Ordering::Relaxed);
        if cur_key == policy_key && (generation == 0 || cur_gen >= generation) {
            return;
        }
        if generation != 0 && cur_gen != 0 && generation < cur_gen {
            return;
        }
        let _guard = self
            .policy_transition_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur_key = self
            .active_policy_key
            .load(std::sync::atomic::Ordering::Relaxed);
        let cur_gen = self
            .active_policy_generation
            .load(std::sync::atomic::Ordering::Relaxed);
        if generation != 0 && cur_gen != 0 && generation < cur_gen {
            return;
        }
        if cur_key == policy_key {
            if generation > cur_gen {
                self.active_policy_generation
                    .store(generation, std::sync::atomic::Ordering::Release);
            }
            return;
        }
        self.active_policy_key
            .store(policy_key, std::sync::atomic::Ordering::Release);
        if generation != 0 && generation > cur_gen {
            self.active_policy_generation
                .store(generation, std::sync::atomic::Ordering::Release);
        }
        self.channels
            .retain(|_, v| !v.is_tls || v.policy_key == policy_key);
    }

    /// Use `channel`, which is already open, for the plaintext authorization
    /// server at `addr`. A call that fails on it drops it like any other.
    pub fn with_channel(self, addr: SocketAddr, channel: Channel) -> Self {
        let cached = CachedChannel {
            channel,
            last_used: tokio::time::Instant::now(),
            is_tls: false,
            policy_key: 0,
        };
        self.channels.insert((addr, 0), cached);
        self
    }

    pub async fn check<H: RequestHeaders + ?Sized>(
        &self,
        filter: &ExternalAuthFilter,
        phase: AuthPhase,
        input: &AuthCheckInput<'_, H>,
        snap: &ProxySnapshot,
        metrics: &ProxyMetrics,
    ) -> AuthDecision {
        self.check_with_deadline(filter, phase, input, snap, metrics, None)
            .await
    }

    pub async fn check_with_deadline<H: RequestHeaders + ?Sized>(
        &self,
        filter: &ExternalAuthFilter,
        phase: AuthPhase,
        input: &AuthCheckInput<'_, H>,
        snap: &ProxySnapshot,
        metrics: &ProxyMetrics,
        overall_deadline: Option<Instant>,
    ) -> AuthDecision {
        let start = Instant::now();
        let (decision_label, decision) = self
            .check_inner(filter, phase, input, snap, metrics, overall_deadline)
            .await;
        metrics
            .ext_authz_requests_total
            .with_label_values(&[phase.as_str(), "grpc", decision_label])
            .inc();
        metrics
            .ext_authz_duration_seconds
            .with_label_values(&[phase.as_str(), "grpc"])
            .observe(start.elapsed().as_secs_f64());
        decision
    }

    async fn check_inner<H: RequestHeaders + ?Sized>(
        &self,
        filter: &ExternalAuthFilter,
        phase: AuthPhase,
        input: &AuthCheckInput<'_, H>,
        snap: &ProxySnapshot,
        metrics: &ProxyMetrics,
        overall_deadline: Option<Instant>,
    ) -> (&'static str, AuthDecision) {
        if filter.fail_closed_invalid {
            warn!(
                "ext_authz filter fail_closed_invalid=true in phase {}; rejecting with 500",
                phase.as_str()
            );
            return ("error", AuthDecision::Deny(Reply::empty(500)));
        }

        let Some(pool) =
            snap.lookup_pool(&filter.service_namespace, &filter.service_name, filter.port)
        else {
            warn!(
                "ext_authz backend pool missing for {}/{}:{}; failing closed with 500",
                filter.service_namespace, filter.service_name, filter.port
            );
            return ("error", AuthDecision::Deny(Reply::empty(500)));
        };
        let Some(mut addr) = pool.select() else {
            warn!(
                "ext_authz backend {}/{}:{} has no ready endpoints; failing closed with 500",
                filter.service_namespace, filter.service_name, filter.port
            );
            return ("error", AuthDecision::Deny(Reply::empty(500)));
        };

        let tls_entry = if !filter.service_namespace.is_empty() {
            snap.lookup_backend_tls(&filter.service_namespace, &filter.service_name, filter.port)
        } else {
            snap.lookup_backend_tls_by_name(&filter.service_name, filter.port)
        };
        let tls_info = match tls_entry {
            Some(BackendTlsEntry::Valid(info)) => Some(Arc::clone(info)),
            Some(BackendTlsEntry::Invalid(reason)) => {
                warn!(
                    "BackendTLSPolicy for ext_authz backend {}/{}:{} is invalid ({reason}); failing closed with 502",
                    filter.service_namespace, filter.service_name, filter.port
                );
                return ("error", AuthDecision::Deny(Reply::empty(502)));
            }
            None => None,
        };
        let policy_key = snap.backend_tls_policy_key();
        self.evict_superseded_policy_at(policy_key, snap.policy_generation);

        if let Some(info) = tls_info.as_deref()
            && snap.backend_client_cert_blocked
        {
            crate::tls_compliance::record_controller_blocked_client_cert(
                &metrics.tls_compliance,
                Some(&filter.service_name),
                Some(filter.port),
                Some(info.hostname.as_ref()),
            );
            warn!(
                "Gateway backend client certificate is blocked by TLS crypto policy; failing closed with 502 for ext_authz backend {}/{}:{}",
                filter.service_namespace, filter.service_name, filter.port
            );
            return ("error", AuthDecision::Deny(Reply::empty(502)));
        }
        let client_identity = if tls_info.is_some() {
            snap.backend_client_cert.as_deref()
        } else {
            None
        };
        let enforce_digest = snap
            .tls_policy
            .as_deref()
            .filter(|p| p.enforce_backend.is_some())
            .map(|p| p.backend_enforce_digest());
        let audit_digest = snap
            .tls_policy
            .as_deref()
            .filter(|p| p.audit_backend.is_some())
            .map(|p| p.audit_digest.as_str());

        let now = clock::now();
        if let Some(dl) = overall_deadline
            && dl <= now
        {
            warn!(
                "ext_authz overall request deadline already expired before calling {}/{}:{}",
                filter.service_namespace, filter.service_name, filter.port
            );
            return ("timeout", AuthDecision::Deny(Reply::empty(504)));
        }
        let default_dl = now + self.default_timeout;
        // A deadline of the request can be too short for any endpoint, so only our
        // own limit counts against one.
        let own_limit = overall_deadline.is_none_or(|dl| dl >= default_dl);
        let deadline = overall_deadline.map_or(default_dl, |dl| dl.min(default_dl));
        let server = AuthServer {
            filter,
            tls_info: tls_info.as_deref(),
            client_identity,
            snap,
            tls_fingerprint: tls_fingerprint(
                tls_info.as_deref(),
                client_identity,
                enforce_digest,
                audit_digest,
                snap.backend_client_cert_blocked,
            ),
        };
        // A check only asks, so it can be sent again. A dial that takes half of
        // the time is given up if another endpoint can be asked instead.
        let several = pool.endpoints().len() > 1;
        let dial_limit = self.default_timeout / if several { 2 } else { 1 };
        let mut asked = Vec::new();
        loop {
            let error = match self
                .call(&server, addr, input, metrics, dial_limit, deadline)
                .await
            {
                Ok(response) => {
                    self.outliers.responded(&pool, &addr, 200);
                    return translate_check_response(response, phase);
                }
                Err(error) => error,
            };
            let ejected = match &error {
                CallError::Connect(_) => self.outliers.connect_failed(&pool, &addr),
                CallError::Status(status) => {
                    let failed = is_server_fault(status.code());
                    let status = if failed { 503 } else { 200 };
                    self.outliers.responded(&pool, &addr, status)
                }
                CallError::Timeout(_) if own_limit => self.outliers.responded(&pool, &addr, 504),
                // A new connection to the endpoint tells more.
                CallError::Broken(_) | CallError::Timeout(_) | CallError::Config(_) => None,
            };
            warn!("ext_authz check failed at {server} ({addr}): {error}");
            if let Some(time) = ejected {
                metrics
                    .upstream_ejections_total
                    .with_label_values(&[filter.service_name.as_ref()])
                    .inc();
                warn!("ejected {addr} from {server} for {time:?}");
            }
            asked.push(addr);
            if error.is_worth_another_call() && asked.len() < MAX_CALLS && clock::now() < deadline {
                // The endpoint of a broken connection may be fine on a new one.
                let same = matches!(error, CallError::Broken(_)).then_some(addr);
                if let Some(next) = pool.select_other(&asked).or(same) {
                    addr = next;
                    continue;
                }
            }
            return match error {
                CallError::Timeout(_) => ("timeout", AuthDecision::Deny(Reply::empty(504))),
                _ => ("error", AuthDecision::Deny(Reply::empty(502))),
            };
        }
    }

    /// Ask one endpoint of an authorization server. If that brings no answer,
    /// its connection is not used again.
    async fn call<H: RequestHeaders + ?Sized>(
        &self,
        server: &AuthServer<'_>,
        addr: SocketAddr,
        input: &AuthCheckInput<'_, H>,
        metrics: &ProxyMetrics,
        dial_limit: Duration,
        deadline: Instant,
    ) -> Result<CheckResponse, CallError> {
        let cache_key = (addr, server.tls_fingerprint);
        let policy_key = server.snap.backend_tls_policy_key();
        let result = match self.lookup_cached_channel(cache_key, policy_key) {
            Some(channel) => send_check(channel, server.filter, input, deadline).await,
            None => {
                let phase = server
                    .tls_info
                    .map(|_| crate::tls_compliance::TlsHandshakePhase::new());
                let dial = self.dial(server, addr, cache_key, policy_key, metrics, phase.clone());
                let limit = clock::now() + dial_limit;
                let end = tokio::time::Instant::from_std(limit.min(deadline));
                let channel = tokio::time::timeout_at(end, dial).await.map_err(|_| {
                    if let Some(phase) = phase {
                        phase.record_timeout_if_in_flight(&metrics.tls_compliance);
                    }
                    if limit < deadline {
                        CallError::Connect(format!("no answer within {dial_limit:?}"))
                    } else {
                        CallError::Timeout("connect")
                    }
                });
                match channel.flatten() {
                    Ok(channel) => send_check(channel, server.filter, input, deadline).await,
                    Err(error) => Err(error),
                }
            }
        };
        if result.is_err() {
            self.channels.remove(&cache_key);
        }
        result
    }

    fn lookup_cached_channel(
        &self,
        cache_key: (SocketAddr, u64),
        policy_key: u64,
    ) -> Option<Channel> {
        let now = tokio::time::Instant::now();
        if let Some(mut cached) = self.channels.get_mut(&cache_key) {
            if !cached.is_tls || cached.policy_key == policy_key {
                cached.last_used = now;
                return Some(cached.channel.clone());
            }
            drop(cached);
            self.channels.remove(&cache_key);
        }
        None
    }

    /// Open a channel to `addr` and keep it for later checks.
    async fn dial(
        &self,
        server: &AuthServer<'_>,
        addr: SocketAddr,
        cache_key: (SocketAddr, u64),
        policy_key: u64,
        metrics: &ProxyMetrics,
        tls_phase: Option<crate::tls_compliance::TlsHandshakePhase>,
    ) -> Result<Channel, CallError> {
        let &AuthServer {
            filter,
            tls_info,
            client_identity,
            snap,
            ..
        } = server;
        let policy = snap.tls_policy.as_deref();
        let enforce = policy.and_then(|p| p.enforce_backend.as_ref());
        let audit = policy.and_then(|p| p.audit_backend.as_ref());
        let recorder = Arc::clone(&metrics.tls_compliance);
        let backend_port = filter.port;
        let now = tokio::time::Instant::now();
        if self.channels.len() > CHANNEL_PRUNE_THRESHOLD {
            // Policy eviction is owned solely by `evict_superseded_policy_at`
            // under `policy_transition_lock`; keep cache pruning TTL-only so a
            // concurrent rotation cannot drop fresh channels of the new policy.
            self.channels
                .retain(|_, v| now.saturating_duration_since(v.last_used) <= CHANNEL_IDLE_TTL);
        }

        let is_tls = tls_info.is_some();
        let channel = match tls_info {
            Some(info) => {
                let cached_cfg =
                    match crate::tls::build_grpc_tls_client_config_for_policy_with_audit(
                        info,
                        client_identity,
                        enforce,
                        audit,
                        Some(&recorder),
                    ) {
                        Ok(cfg) => cfg,
                        Err(e) => {
                            crate::tls_compliance::record_backend_config_build_failure(
                                &recorder,
                                &e,
                                Some(&filter.service_name),
                                Some(backend_port),
                                Some(info.hostname.as_ref()),
                            );
                            return Err(CallError::Config(e.to_string()));
                        }
                    };
                let sni_str = info.hostname.to_string();
                let server_name = ServerName::try_from(sni_str.clone()).map_err(|e| {
                    let hostname = &info.hostname;
                    CallError::Config(format!(
                        "invalid BackendTLSPolicy hostname {hostname:?}: {e}"
                    ))
                })?;
                let enforce_owned = enforce.cloned();
                let audit_owned = audit.cloned();
                let enforce_epoch_owned = snap.backend_enforce_epoch.clone();
                let service_owned = filter.service_name.to_string();
                let client_id_info = client_identity.and_then(|id| id.cert_info.clone());
                let client_id_leaf_der =
                    client_identity.and_then(|id| id.cert_chain_der.first().cloned());
                // Use `http://` scheme so tonic's Connector does not reject the
                // absence of tonic's own TLS config; our custom connector wraps
                // the TCP socket directly in tokio_rustls::TlsConnector.
                let origin = format!("http://{}:{}", info.hostname, addr.port());
                let endpoint = Endpoint::from_shared(origin)
                    .or_else(|_| Endpoint::from_shared(format!("http://{addr}")))
                    .map_err(|e| {
                        CallError::Config(format!("invalid gRPC TLS endpoint URI: {e}"))
                    })?;
                endpoint
                    .connect_with_connector(tower::service_fn(
                        move |_uri: tonic::transport::Uri| {
                            let cached_cfg = cached_cfg.clone();
                            let server_name = server_name.clone();
                            let recorder = Arc::clone(&recorder);
                            let enforce_owned = enforce_owned.clone();
                            let audit_owned = audit_owned.clone();
                            let enforce_epoch_owned = enforce_epoch_owned.clone();
                            let service_owned = service_owned.clone();
                            let sni_owned = sni_str.clone();
                            let client_id_info = client_id_info.clone();
                            let client_id_leaf_der = client_id_leaf_der.clone();
                            let tls_phase = tls_phase.clone();
                            async move {
                                // Obtain a fresh per-dial `client_identity_withheld`
                                // flag for every connection attempt.
                                let (client_cfg, withheld) = cached_cfg.for_dial();
                                let connector = TlsConnector::from(client_cfg);
                                let tcp = TcpStream::connect(addr).await?;
                                if let Some(phase) = tls_phase.as_ref() {
                                    phase.enter_tls();
                                }
                                let connect_res = connector.connect(server_name, tcp).await;
                                if let Some(phase) = tls_phase.as_ref() {
                                    phase.exit_tls();
                                }
                                let tls_stream = match connect_res {
                                    Ok(s) => s,
                                    Err(e) => {
                                        let reason =
                                            crate::tls_compliance::attribute_backend_handshake_error(
                                                &e,
                                                enforce_owned.as_deref(),
                                            );
                                        recorder.record_handshake_failure(
                                            crate::tls_compliance::TlsDirection::Backend,
                                            reason,
                                        );
                                        return Err(e);
                                    }
                                };
                                if let Some(flag) = withheld
                                    && flag.load(std::sync::atomic::Ordering::Acquire)
                                {
                                    recorder.record_handshake_failure(
                                        crate::tls_compliance::TlsDirection::Backend,
                                        crate::tls_compliance::FailureReason::SignatureScheme,
                                    );
                                    drop(tls_stream);
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::PermissionDenied,
                                        "Gateway backend client identity withheld by TLS crypto policy",
                                    ));
                                }
                                let conn = tls_stream.get_ref().1;
                                let ver = conn.protocol_version();
                                let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
                                let cs = conn.negotiated_cipher_suite().map(|c| c.suite());
                                recorder.record_handshake_success_opt(
                                    crate::tls_compliance::TlsDirection::Backend,
                                    ver,
                                    kx,
                                    cs,
                                );
                                if let Some(audit_rs) = audit_owned.as_deref() {
                                    let ctx = crate::tls_compliance::BackendAuditContext {
                                        backend_service: Some(&service_owned),
                                        backend_port: Some(backend_port),
                                        sni: Some(&sni_owned),
                                        peer_ip: Some(addr.ip()),
                                        client_identity_info: client_id_info.as_ref(),
                                        client_identity_leaf_der: client_id_leaf_der.as_deref(),
                                    };
                                    crate::tls_compliance::audit_negotiated_backend_params(
                                        audit_rs,
                                        &recorder,
                                        ver,
                                        kx,
                                        cs,
                                        &ctx,
                                    );
                                }
                                let guard = enforce_epoch_owned
                                    .as_ref()
                                    .map(crate::tls_compliance::StalePolicyEpoch::acquire)
                                    .unwrap_or_else(|| {
                                        recorder.track_connection(
                                            crate::tls_compliance::TlsDirection::Backend,
                                        )
                                    });
                                let tracked =
                                    crate::tls_compliance::TrackedTlsStream::new(tls_stream, Some(guard));
                                Ok::<_, std::io::Error>(TokioIo::new(tracked))
                            }
                        },
                    ))
                    .await
                    .map_err(|e| connect_error("gRPC TLS", &e))?
            }
            None => Endpoint::from_shared(format!("http://{addr}"))
                .map_err(|e| CallError::Config(format!("invalid gRPC plaintext URI: {e}")))?
                .connect()
                .await
                .map_err(|e| connect_error("gRPC plaintext", &e))?,
        };

        // Do not cache a TLS channel whose policy key was superseded while the
        // dial was in flight; still return it for the caller's request. Take
        // `policy_transition_lock` (matching `evict_superseded_policy_at`'s lock
        // order: transition lock -> `self.channels`) so check and insert cannot
        // race past a concurrent eviction pass.
        if is_tls {
            let _guard = self
                .policy_transition_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if policy_key
                == self
                    .active_policy_key
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                self.channels.insert(
                    cache_key,
                    CachedChannel {
                        channel: channel.clone(),
                        last_used: tokio::time::Instant::now(),
                        is_tls,
                        policy_key,
                    },
                );
            }
        } else {
            self.channels.insert(
                cache_key,
                CachedChannel {
                    channel: channel.clone(),
                    last_used: tokio::time::Instant::now(),
                    is_tls,
                    policy_key,
                },
            );
        }
        Ok(channel)
    }
}

fn connect_error(kind: &str, error: &tonic::transport::Error) -> CallError {
    let mut why = format!("{kind} connect error: {error}");
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        why.push_str(&format!(": {cause}"));
        // Our own policy forbids the certificate that the server asked for.
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::PermissionDenied
        {
            return CallError::Config(why);
        }
        source = cause.source();
    }
    CallError::Connect(why)
}

async fn send_check<H: RequestHeaders + ?Sized>(
    channel: Channel,
    filter: &ExternalAuthFilter,
    input: &AuthCheckInput<'_, H>,
    deadline: Instant,
) -> Result<CheckResponse, CallError> {
    let remaining = deadline.saturating_duration_since(clock::now());
    if remaining.is_zero() {
        return Err(CallError::Timeout("connect"));
    }
    let mut request = tonic::Request::new(build_check_request(filter, input));
    request.set_timeout(remaining);
    if let Some(traceparent) = input.traceparent {
        match MetadataValue::try_from(traceparent) {
            Ok(value) => {
                request.metadata_mut().insert("traceparent", value);
            }
            Err(e) => {
                debug!("skipping invalid outgoing traceparent metadata {traceparent:?}: {e}");
            }
        }
    }
    let mut client = AuthorizationClient::new(channel);
    let end = tokio::time::Instant::from_std(deadline);
    let status = match tokio::time::timeout_at(end, client.check(request)).await {
        Ok(Ok(response)) => return Ok(response.into_inner()),
        Ok(Err(status)) => status,
        Err(_) => return Err(CallError::Timeout("check")),
    };
    let timed_out = status.code() == tonic::Code::DeadlineExceeded
        || (status.code() == tonic::Code::Cancelled
            && (status.message().eq_ignore_ascii_case("timeout expired")
                || clock::now() >= deadline));
    Err(if timed_out {
        CallError::Timeout("check")
    } else if std::error::Error::source(&status).is_some() {
        // Only a failure on our side has a cause.
        CallError::Broken(status)
    } else {
        CallError::Status(status)
    })
}

fn tls_fingerprint(
    tls: Option<&BackendTlsInfo>,
    client_id: Option<&ClientIdentity>,
    enforce_digest: Option<&str>,
    audit_digest: Option<&str>,
    client_cert_blocked: bool,
) -> u64 {
    let Some(info) = tls else {
        return 0;
    };
    let mut hasher = DefaultHasher::new();
    info.hostname.as_ref().hash(&mut hasher);
    info.ca_certs_der.hash(&mut hasher);
    info.subject_alt_names.hash(&mut hasher);
    if let Some(id) = client_id {
        true.hash(&mut hasher);
        id.cert_chain_der.hash(&mut hasher);
        id.key_der.hash(&mut hasher);
    } else {
        false.hash(&mut hasher);
    }
    enforce_digest.hash(&mut hasher);
    audit_digest.hash(&mut hasher);
    client_cert_blocked.hash(&mut hasher);
    hasher.finish() | (1u64 << 63)
}

fn socket_address_proto(addr: SocketAddr) -> Address {
    Address {
        address: Some(address::Address::SocketAddress(SocketAddress {
            protocol: socket_address::Protocol::Tcp as i32,
            address: addr.ip().to_string(),
            port_specifier: Some(socket_address::PortSpecifier::PortValue(u32::from(
                addr.port(),
            ))),
            resolver_name: String::new(),
            ipv4_compat: false,
            network_namespace_filepath: String::new(),
        })),
    }
}

fn build_check_request<H: RequestHeaders + ?Sized>(
    filter: &ExternalAuthFilter,
    input: &AuthCheckInput<'_, H>,
) -> CheckRequest {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    input.headers.for_each(&mut |raw_name, raw_value| {
        let lower = raw_name.to_ascii_lowercase();
        let allowed = if filter.allow_all_request_headers {
            true
        } else {
            filter
                .allowed_request_headers
                .iter()
                .any(|h| h.as_str() == lower)
        };
        if allowed {
            grouped
                .entry(lower)
                .or_default()
                .push(String::from_utf8_lossy(raw_value).into_owned());
        }
    });

    let headers = grouped
        .into_iter()
        .map(|(k, vals)| {
            let joined = if k == "cookie" {
                vals.join("; ")
            } else {
                vals.join(",")
            };
            (k, joined)
        })
        .collect();

    let (body, raw_body, size) = match input.body {
        Some(bytes) if filter.forward_body_max_size > 0 => (
            std::str::from_utf8(bytes).unwrap_or("").to_string(),
            bytes.to_vec(),
            i64::try_from(bytes.len()).unwrap_or(i64::MAX),
        ),
        _ => {
            let content_len = crate::router::header_str(input.headers, "content-length")
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(0);
            (String::new(), Vec::new(), content_len)
        }
    };

    let source = (input.peer_addr.is_some() || input.client_cert.is_some()).then(|| Peer {
        address: input.peer_addr.map(socket_address_proto),
        service: String::new(),
        labels: Default::default(),
        principal: String::new(),
        certificate: input.client_cert.unwrap_or("").to_string(),
    });

    let dest_addr = input
        .local_addr
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), input.local_port));

    CheckRequest {
        attributes: Some(AttributeContext {
            source,
            destination: Some(Peer {
                address: Some(socket_address_proto(dest_addr)),
                service: String::new(),
                labels: Default::default(),
                principal: String::new(),
                certificate: String::new(),
            }),
            request: Some(AttrRequest {
                time: Some(minkgw_types::prost_types::Timestamp::from(input.time)),
                http: Some(HttpRequest {
                    id: String::new(),
                    method: input.method.to_string(),
                    headers,
                    path: input.path_and_query.to_string(),
                    host: input.host.to_string(),
                    scheme: if input.socket_is_tls {
                        "https".to_string()
                    } else {
                        "http".to_string()
                    },
                    query: String::new(),
                    fragment: String::new(),
                    size,
                    protocol: input.protocol.to_string(),
                    body,
                    raw_body,
                    header_map: None,
                }),
            }),
            context_extensions: Default::default(),
            tls_session: input.sni.map(|sni| TlsSession {
                sni: sni.to_string(),
            }),
        }),
    }
}

fn translate_check_response(resp: CheckResponse, phase: AuthPhase) -> (&'static str, AuthDecision) {
    let status_code = resp.status.as_ref().map(|s| s.code);
    match (status_code, resp.http_response) {
        (Some(0), None) => (
            "allow",
            AuthDecision::Allow {
                request_mutations: AuthRequestMutations::default(),
                response_headers_to_add: Vec::new(),
            },
        ),
        (Some(0), Some(HttpResponse::OkResponse(ok))) => {
            ("allow", translate_ok_response(ok, phase))
        }
        (Some(0), Some(HttpResponse::DeniedResponse(_) | HttpResponse::ErrorResponse(_))) => {
            warn!(
                "ext_authz returned status OK with denied/error http_response in phase {}; failing closed with 502",
                phase.as_str()
            );
            ("error", AuthDecision::Deny(Reply::empty(502)))
        }
        (Some(_), Some(HttpResponse::DeniedResponse(denied)))
        | (None, Some(HttpResponse::DeniedResponse(denied))) => {
            let label = if status_code.is_some() {
                "deny"
            } else {
                "error"
            };
            (label, AuthDecision::Deny(denied_reply(denied, 403)))
        }
        (Some(_), Some(HttpResponse::ErrorResponse(err_resp)))
        | (None, Some(HttpResponse::ErrorResponse(err_resp))) => {
            ("error", AuthDecision::Deny(denied_reply(err_resp, 500)))
        }
        (Some(_), _) => ("deny", AuthDecision::Deny(Reply::empty(403))),
        (None, _) => {
            warn!(
                "ext_authz CheckResponse omitted status without http_response in phase {}; failing closed with 502",
                phase.as_str()
            );
            ("error", AuthDecision::Deny(Reply::empty(502)))
        }
    }
}

/// Parses a header name from an authorization server's reply, refusing the
/// ones that only the proxy sets ([`is_proxy_owned_header`]).
fn parse_header_name(raw: &str) -> Option<HeaderName> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if is_proxy_owned_header(&lower) {
        warn!(
            "ignoring ExternalAuth header {lower:?}: message framing and connection headers belong to the proxy"
        );
        return None;
    }
    HeaderName::from_bytes(lower.as_bytes()).ok()
}

fn parse_header_value(hv: &EnvoyHeaderValue, keep_empty: bool) -> Option<HeaderValue> {
    if !hv.value.is_empty() {
        HeaderValue::from_str(&hv.value).ok()
    } else if !hv.raw_value.is_empty() {
        HeaderValue::from_bytes(&hv.raw_value).ok()
    } else if keep_empty {
        Some(HeaderValue::from_static(""))
    } else {
        None
    }
}

#[allow(deprecated)]
fn resolve_append_action(opt: &HeaderValueOption) -> HeaderAppendOp {
    match HeaderAppendAction::try_from(opt.append_action) {
        Ok(HeaderAppendAction::AddIfAbsent) => HeaderAppendOp::AddIfAbsent,
        Ok(HeaderAppendAction::OverwriteIfExistsOrAdd) => HeaderAppendOp::OverwriteIfExistsOrAdd,
        Ok(HeaderAppendAction::OverwriteIfExists) => HeaderAppendOp::OverwriteIfExists,
        Ok(HeaderAppendAction::AppendIfExistsOrAdd) | Err(_) => match opt.append {
            Some(true) => HeaderAppendOp::AppendIfExistsOrAdd,
            Some(false) | None => HeaderAppendOp::OverwriteIfExistsOrAdd,
        },
    }
}

fn parse_header_mutation_ops(opts: &[HeaderValueOption]) -> Vec<HeaderMutationOp> {
    opts.iter()
        .filter_map(|opt| {
            let hv = opt.header.as_ref()?;
            header_mutation_op(opt, hv, parse_header_name(&hv.key)?)
        })
        .collect()
}

/// The change that `opt` makes to the header `name`, or `None` if it makes none.
fn header_mutation_op(
    opt: &HeaderValueOption,
    hv: &EnvoyHeaderValue,
    name: HeaderName,
) -> Option<HeaderMutationOp> {
    let value = parse_header_value(hv, opt.keep_empty_value);
    // The host is the one that the request was routed by. No request goes
    // without one.
    if value.is_none() && name == http::header::HOST {
        return None;
    }
    if value.is_none() && !(hv.value.is_empty() && hv.raw_value.is_empty()) {
        warn!("ExternalAuth sent a value for {name} that is not a valid header value");
    }
    Some(HeaderMutationOp {
        name,
        value,
        action: resolve_append_action(opt),
    })
}

fn is_authority_header_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.eq_ignore_ascii_case("host") || trimmed.eq_ignore_ascii_case(":authority")
}

fn parse_request_header_name(raw: &str, phase: AuthPhase) -> Option<HeaderName> {
    let trimmed = raw.trim();
    if phase == AuthPhase::PostRouting && trimmed.eq_ignore_ascii_case(":authority") {
        return Some(http::header::HOST);
    }
    parse_header_name(trimmed)
}

fn translate_ok_response(ok: OkHttpResponse, phase: AuthPhase) -> AuthDecision {
    let mut headers_to_remove = Vec::with_capacity(ok.headers_to_remove.len());
    for raw in &ok.headers_to_remove {
        if phase == AuthPhase::PreRouting && is_authority_header_name(raw) {
            warn!(
                "ignoring pre-routing ExternalAuth headers_to_remove for {raw:?} (GEP-5224 Listener Match Invariance)"
            );
            continue;
        }
        if let Some(name) = parse_request_header_name(raw, phase) {
            headers_to_remove.push(name);
        }
    }

    let mut headers = Vec::with_capacity(ok.headers.len());
    for opt in &ok.headers {
        let Some(hv) = opt.header.as_ref() else {
            continue;
        };
        if phase == AuthPhase::PreRouting && is_authority_header_name(&hv.key) {
            warn!(
                "ignoring pre-routing ExternalAuth header mutation for {:?} (GEP-5224 Listener Match Invariance)",
                hv.key
            );
            continue;
        }
        let Some(name) = parse_request_header_name(&hv.key, phase) else {
            continue;
        };
        headers.extend(header_mutation_op(opt, hv, name));
    }

    let response_headers_to_add = parse_header_mutation_ops(&ok.response_headers_to_add);
    AuthDecision::Allow {
        request_mutations: AuthRequestMutations {
            headers_to_remove,
            headers,
        },
        response_headers_to_add,
    }
}

/// Whether `status` can be sent as a denial. 1xx are interim responses, and
/// 101 and 426 must carry `Upgrade` (RFC 9110 §15.2.2, §15.5.22), which an
/// authorization server may not set ([`is_proxy_owned_header`]).
fn is_usable_denial_status(status: u16) -> bool {
    (200..=599).contains(&status) && status != 426
}

fn denied_reply(denied: DeniedHttpResponse, default_status: u16) -> Reply {
    let requested = denied.status.as_ref().map(|s| s.code);
    let status = requested
        .and_then(|code| u16::try_from(code).ok())
        .filter(|&code| is_usable_denial_status(code))
        .unwrap_or_else(|| {
            if let Some(code) = requested.filter(|c| (100..=599).contains(c)) {
                warn!(
                    "ExternalAuth denial status {code} cannot be sent without an Upgrade header or as a final response; replying {default_status}"
                );
            }
            default_status
        });

    let body = Bytes::from(denied.body);
    let mut headers = Vec::with_capacity(denied.headers.len() + 1);

    for opt in &denied.headers {
        let Some(hv) = opt.header.as_ref() else {
            continue;
        };
        let Some(name) = parse_header_name(&hv.key) else {
            continue;
        };
        let Some(value) = parse_header_value(hv, opt.keep_empty_value) else {
            continue;
        };
        headers.push((name, value));
    }

    let bodyless_status = status == 204 || status == 304;
    if !bodyless_status {
        headers.push((http::header::CONTENT_LENGTH, HeaderValue::from(body.len())));
    }

    Reply {
        status,
        headers,
        body,
        keepalive: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashbrown::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use minkgw_types::proto::envoy::service::auth::v3::authorization_server::{
        Authorization, AuthorizationServer,
    };
    use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
    use minkgw_types::proto::google::rpc::Status as RpcStatus;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use tokio_stream::wrappers::TcpListenerStream;

    struct TestHeaders(Vec<(String, Vec<u8>)>);

    impl RequestHeaders for TestHeaders {
        fn get(&self, name: &str) -> Option<&[u8]> {
            self.0
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_slice())
        }

        fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) {
            for (k, v) in &self.0 {
                f(k, v);
            }
        }
    }

    fn base_input(headers: &TestHeaders) -> AuthCheckInput<'_, TestHeaders> {
        AuthCheckInput {
            method: "POST",
            path_and_query: "/api/v1/items?limit=10",
            host: "api.example.com:8443",
            socket_is_tls: true,
            protocol: "HTTP/2",
            headers,
            body: None,
            peer_addr: Some("10.1.2.3:51234".parse().unwrap()),
            local_addr: Some("0.0.0.0:8443".parse().unwrap()),
            local_port: 8443,
            sni: Some("api.example.com"),
            client_cert: Some("CN=client.example.com"),
            traceparent: None,
            time: SystemTime::UNIX_EPOCH,
        }
    }

    fn snapshot_with_backend(
        ns: &str,
        name: &str,
        port: u16,
        addr: Option<SocketAddr>,
        tls_entry: Option<BackendTlsEntry>,
    ) -> ProxySnapshot {
        let mut namespaced_lbs = HashMap::new();
        if let Some(a) = addr {
            let pool = Arc::new(crate::pool::Pool::new(vec![a]));
            namespaced_lbs.insert((Arc::from(ns), Arc::from(name), port), pool);
        } else {
            let empty_pool = Arc::new(crate::pool::Pool::new(Vec::new()));
            namespaced_lbs.insert((Arc::from(ns), Arc::from(name), port), empty_pool);
        }
        let mut backend_tls = HashMap::new();
        if let Some(entry) = tls_entry {
            backend_tls.insert((Arc::from(ns), Arc::from(name), port), entry);
        }
        ProxySnapshot {
            listeners_by_port: HashMap::new(),
            any_port_listeners: Vec::new(),
            https_ports: Default::default(),
            lbs: HashMap::new(),
            namespaced_lbs,
            backend_tls,
            mirror_tls_configs: HashMap::new(),
            backend_client_cert: None,
            tls_policy: None,
            backend_client_cert_blocked: false,
            policy_generation: 0,
            backend_enforce_epoch: None,
            lb_signatures: HashMap::new(),
            namespaced_lb_signatures: HashMap::new(),
        }
    }

    type CheckFn = Arc<
        dyn Fn(
                tonic::Request<CheckRequest>,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<tonic::Response<CheckResponse>, tonic::Status>,
                        > + Send,
                >,
            > + Send
            + Sync,
    >;

    struct MockAuthServer {
        handler: CheckFn,
    }

    #[tonic::async_trait]
    impl Authorization for MockAuthServer {
        async fn check(
            &self,
            request: tonic::Request<CheckRequest>,
        ) -> Result<tonic::Response<CheckResponse>, tonic::Status> {
            (self.handler)(request).await
        }
    }

    async fn spawn_plaintext_auth_server(handler: CheckFn) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let svc = AuthorizationServer::new(MockAuthServer { handler });
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        addr
    }

    fn test_metrics() -> &'static ProxyMetrics {
        crate::metrics::shared_metrics()
    }

    fn auth_server<'a>(
        filter: &'a ExternalAuthFilter,
        tls_info: Option<&'a BackendTlsInfo>,
        snap: &'a ProxySnapshot,
    ) -> AuthServer<'a> {
        AuthServer {
            filter,
            tls_info,
            client_identity: None,
            snap,
            tls_fingerprint: 0,
        }
    }

    fn grpc_filter(ns: &str, name: &str, port: u16, allowed: &[&str]) -> ExternalAuthFilter {
        ExternalAuthFilter::from_proto(&minkgw_types::ExternalAuthConfig {
            protocol: "GRPC".to_string(),
            service_namespace: ns.to_string(),
            service_name: name.to_string(),
            port: u32::from(port),
            allowed_request_headers: allowed.iter().map(|s| s.to_string()).collect(),
            allowed_response_headers: Vec::new(),
            http_path_prefix: String::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        })
    }

    #[allow(deprecated)]
    fn hv_opt(
        key: &str,
        value: &str,
        raw_value: Vec<u8>,
        append_action: i32,
        append: Option<bool>,
        keep_empty_value: bool,
    ) -> HeaderValueOption {
        HeaderValueOption {
            header: Some(EnvoyHeaderValue {
                key: key.to_string(),
                value: value.to_string(),
                raw_value,
            }),
            append,
            append_action,
            keep_empty_value,
        }
    }

    #[tokio::test]
    async fn ok_response_applies_all_append_actions_removes_and_response_set_cookie() {
        let seen_attrs = Arc::new(Mutex::new(None::<CheckRequest>));
        let seen_bg = Arc::clone(&seen_attrs);
        let addr = spawn_plaintext_auth_server(Arc::new(move |req| {
            let seen_bg = Arc::clone(&seen_bg);
            Box::pin(async move {
                *seen_bg.lock().await = Some(req.into_inner());
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                        headers: vec![
                            // append_action = 0 + append = None -> Envoy defaults to OverwriteIfExistsOrAdd
                            hv_opt("x-team", "platform", Vec::new(), 0, None, false),
                            // append_action = 0 + append = Some(false) -> OverwriteIfExistsOrAdd
                            hv_opt("x-user", "alice", Vec::new(), 0, Some(false), false),
                            // append_action = 0 + append = Some(true) -> AppendIfExistsOrAdd
                            hv_opt("x-roles", "admin", Vec::new(), 0, Some(true), false),
                            // AddIfAbsent = 1 (x-existing already present -> no-op; x-new -> added)
                            hv_opt("x-existing", "override", Vec::new(), 1, None, false),
                            hv_opt("x-new", "fresh", Vec::new(), 1, None, false),
                            // OverwriteIfExists = 3 (present -> replaced; missing -> no-op)
                            hv_opt("x-replace-me", "after", Vec::new(), 3, None, false),
                            hv_opt("x-missing", "ignored", Vec::new(), 3, None, false),
                            // raw_value + keep_empty_value
                            hv_opt("x-raw", "", b"raw-bytes".to_vec(), 2, None, false),
                            hv_opt("x-empty", "", Vec::new(), 2, None, true),
                            hv_opt("x-drop-empty", "", Vec::new(), 2, None, false),
                        ],
                        headers_to_remove: vec!["x-spoofed".to_string()],
                        response_headers_to_add: vec![
                            hv_opt(
                                "set-cookie",
                                "sid=new1; HttpOnly",
                                Vec::new(),
                                0,
                                Some(true),
                                false,
                            ),
                            hv_opt(
                                "set-cookie",
                                "csrf=tok2; Path=/",
                                Vec::new(),
                                0,
                                Some(true),
                                false,
                            ),
                        ],
                        query_parameters_to_set: Vec::new(),
                        query_parameters_to_remove: Vec::new(),
                    })),
                }))
            })
        }))
        .await;

        let hdrs = TestHeaders(vec![
            ("x-team".to_string(), b"stale".to_vec()),
            ("x-user".to_string(), b"spoofed-user".to_vec()),
            ("x-roles".to_string(), b"reader".to_vec()),
            ("x-existing".to_string(), b"keep-me".to_vec()),
            ("x-replace-me".to_string(), b"before".to_vec()),
            ("x-spoofed".to_string(), b"secret".to_vec()),
        ]);
        let filter = grpc_filter("auth", "bridge", 9001, &[]);
        let snap = snapshot_with_backend("auth", "bridge", 9001, Some(addr), None);
        let client = ExtAuthzClient::new();
        let input = base_input(&hdrs);

        let AuthDecision::Allow {
            request_mutations,
            response_headers_to_add,
        } = client
            .check(
                &filter,
                AuthPhase::PostRouting,
                &input,
                &snap,
                test_metrics(),
            )
            .await
        else {
            panic!("expected Allow");
        };

        let mut upstream = http::HeaderMap::new();
        upstream.insert("x-team", HeaderValue::from_static("stale"));
        upstream.insert("x-user", HeaderValue::from_static("spoofed-user"));
        upstream.insert("x-roles", HeaderValue::from_static("reader"));
        upstream.insert("x-existing", HeaderValue::from_static("keep-me"));
        upstream.insert("x-replace-me", HeaderValue::from_static("before"));
        upstream.insert("x-spoofed", HeaderValue::from_static("secret"));
        request_mutations.apply(&mut upstream);

        let teams: Vec<&str> = upstream
            .get_all("x-team")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(teams, vec!["platform"]);
        assert_eq!(upstream.get("x-user").unwrap(), "alice");
        let roles: Vec<&str> = upstream
            .get_all("x-roles")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(roles, vec!["reader", "admin"]);
        assert_eq!(upstream.get("x-existing").unwrap(), "keep-me");
        assert_eq!(upstream.get("x-new").unwrap(), "fresh");
        assert_eq!(upstream.get("x-replace-me").unwrap(), "after");
        assert!(upstream.get("x-missing").is_none());
        assert_eq!(upstream.get("x-raw").unwrap(), "raw-bytes");
        assert_eq!(upstream.get("x-empty").unwrap(), "");
        assert!(upstream.get("x-drop-empty").is_none());
        assert!(upstream.get("x-spoofed").is_none());

        let mut resp = http::HeaderMap::new();
        apply_header_mutation_ops(&response_headers_to_add, &mut resp);
        let cookies: Vec<&str> = resp
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["sid=new1; HttpOnly", "csrf=tok2; Path=/"]);

        let req = seen_attrs.lock().await.clone().unwrap();
        let attrs = req.attributes.unwrap();
        assert!(attrs.request.as_ref().unwrap().time.is_some());
        let http_req = attrs.request.unwrap().http.unwrap();
        assert_eq!(http_req.method, "POST");
        assert_eq!(http_req.path, "/api/v1/items?limit=10");
        assert_eq!(http_req.host, "api.example.com:8443");
        assert_eq!(http_req.scheme, "https");
        assert_eq!(http_req.protocol, "HTTP/2");
        assert_eq!(attrs.tls_session.unwrap().sni, "api.example.com");
        assert_eq!(attrs.source.unwrap().certificate, "CN=client.example.com");
    }

    /// What the client sent must not pass for what the authorization server
    /// set, also when the server overwrites the header with nothing.
    #[test]
    fn an_overwrite_without_a_usable_value_removes_the_header() {
        const APPEND: i32 = HeaderAppendAction::AppendIfExistsOrAdd as i32;
        const ADD: i32 = HeaderAppendAction::AddIfAbsent as i32;
        const OVERWRITE_OR_ADD: i32 = HeaderAppendAction::OverwriteIfExistsOrAdd as i32;
        const OVERWRITE: i32 = HeaderAppendAction::OverwriteIfExists as i32;

        for phase in [AuthPhase::PreRouting, AuthPhase::PostRouting] {
            for (value, raw_value) in [("", vec![]), ("a\nb", vec![]), ("", b"a\0b".to_vec())] {
                for (action, append, want) in [
                    (OVERWRITE_OR_ADD, None, None),
                    (OVERWRITE, None, None),
                    // The deprecated `append`, and neither of the two.
                    (APPEND, Some(false), None),
                    (APPEND, None, None),
                    // These do not replace what the client sent.
                    (APPEND, Some(true), Some("admin")),
                    (ADD, None, Some("admin")),
                ] {
                    let opt = |key| hv_opt(key, value, raw_value.clone(), action, append, false);
                    let ok = OkHttpResponse {
                        headers: vec![opt("x-auth-groups"), opt("x-not-sent"), opt(":authority")],
                        response_headers_to_add: vec![opt("server")],
                        ..Default::default()
                    };
                    let AuthDecision::Allow {
                        request_mutations,
                        response_headers_to_add,
                    } = translate_ok_response(ok, phase)
                    else {
                        panic!("expected Allow");
                    };
                    let case = format!("{phase:?}, {value:?}, {raw_value:?}, {action}, {append:?}");

                    let mut request = http::HeaderMap::new();
                    request.insert("host", HeaderValue::from_static("app.example.com"));
                    request.append("x-auth-groups", HeaderValue::from_static("admin"));
                    request.append("x-auth-groups", HeaderValue::from_static("root"));
                    request_mutations.apply(&mut request);
                    let groups = request.get("x-auth-groups").map(|v| v.to_str().unwrap());
                    assert_eq!(groups, want, "{case}");
                    assert!(!request.contains_key("x-not-sent"), "{case}");
                    assert_eq!(request["host"], "app.example.com", "{case}");

                    let mut response = http::HeaderMap::new();
                    response.insert("server", HeaderValue::from_static("admin"));
                    apply_header_mutation_ops(&response_headers_to_add, &mut response);
                    let server = response.get("server").map(|v| v.to_str().unwrap());
                    assert_eq!(server, want, "{case}");
                }
            }
        }
    }

    /// A later value for the same header still counts.
    #[test]
    fn an_append_after_an_empty_overwrite_sets_only_its_own_value() {
        let ok = OkHttpResponse {
            headers: vec![
                hv_opt("x-auth-groups", "", Vec::new(), 2, None, false),
                hv_opt("x-auth-groups", "users", Vec::new(), 0, Some(true), false),
            ],
            ..Default::default()
        };
        let AuthDecision::Allow {
            request_mutations, ..
        } = translate_ok_response(ok, AuthPhase::PostRouting)
        else {
            panic!("expected Allow");
        };
        let mut request = http::HeaderMap::new();
        request.insert("x-auth-groups", HeaderValue::from_static("admin"));
        request_mutations.apply(&mut request);
        let groups: Vec<_> = request.get_all("x-auth-groups").iter().collect();
        assert_eq!(groups, ["users"]);
    }

    #[tokio::test]
    async fn denied_response_preserves_status_multi_set_cookie_grpc_status_and_defaults_403() {
        let addr_custom = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: tonic::Code::Unauthenticated as i32,
                        message: "login required".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 302 }),
                        headers: vec![
                            hv_opt(
                                "Location",
                                "https://idp.example.com/auth",
                                Vec::new(),
                                0,
                                None,
                                false,
                            ),
                            hv_opt(
                                "Set-Cookie",
                                "state=abc; HttpOnly",
                                Vec::new(),
                                0,
                                None,
                                false,
                            ),
                            hv_opt(
                                "Set-Cookie",
                                "nonce=xyz; HttpOnly",
                                Vec::new(),
                                0,
                                None,
                                false,
                            ),
                            hv_opt(
                                "WWW-Authenticate",
                                "Bearer realm=\"example\"",
                                Vec::new(),
                                0,
                                None,
                                false,
                            ),
                            hv_opt("grpc-status", "16", Vec::new(), 0, None, false),
                        ],
                        body: "redirecting".to_string(),
                    })),
                }))
            })
        }))
        .await;

        let hdrs = TestHeaders(Vec::new());
        let input = base_input(&hdrs);
        let filter = grpc_filter("auth", "bridge", 9001, &[]);
        let snap = snapshot_with_backend("auth", "bridge", 9001, Some(addr_custom), None);
        let client = ExtAuthzClient::new();

        let AuthDecision::Deny(reply) = client
            .check(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap,
                test_metrics(),
            )
            .await
        else {
            panic!("expected Deny");
        };
        assert_eq!(reply.status, 302);
        assert_eq!(reply.body, Bytes::from_static(b"redirecting"));
        let cookies: Vec<&str> = reply
            .headers
            .iter()
            .filter(|(k, _)| k == http::header::SET_COOKIE)
            .map(|(_, v)| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["state=abc; HttpOnly", "nonce=xyz; HttpOnly"]);
        assert!(
            reply
                .headers
                .iter()
                .any(|(k, v)| k == "location" && v == "https://idp.example.com/auth")
        );
        assert!(
            reply
                .headers
                .iter()
                .any(|(k, v)| k == "grpc-status" && v == "16")
        );

        // Omitted HttpStatus -> default 403
        let addr_default = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: tonic::Code::PermissionDenied as i32,
                        message: "forbidden".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: None,
                        headers: Vec::new(),
                        body: "nope".to_string(),
                    })),
                }))
            })
        }))
        .await;
        let snap2 = snapshot_with_backend("auth", "bridge", 9001, Some(addr_default), None);
        let AuthDecision::Deny(reply2) = client
            .check(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap2,
                test_metrics(),
            )
            .await
        else {
            panic!("expected Deny");
        };
        assert_eq!(reply2.status, 403);
        assert_eq!(reply2.body, Bytes::from_static(b"nope"));
    }

    #[tokio::test]
    async fn allowed_headers_empty_vs_subset_vs_all_invalid_and_cookie_joining() {
        let recorded: Arc<Mutex<Vec<std::collections::HashMap<String, String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let rec_bg = Arc::clone(&recorded);
        let addr = spawn_plaintext_auth_server(Arc::new(move |req| {
            let rec_bg = Arc::clone(&rec_bg);
            Box::pin(async move {
                let hdrs = req
                    .into_inner()
                    .attributes
                    .unwrap()
                    .request
                    .unwrap()
                    .http
                    .unwrap()
                    .headers;
                rec_bg.lock().await.push(hdrs);
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: None,
                }))
            })
        }))
        .await;

        let hdrs = TestHeaders(vec![
            ("Cookie".to_string(), b"a=1".to_vec()),
            ("cookie".to_string(), b"b=2".to_vec()),
            ("X-Multi".to_string(), b"v1".to_vec()),
            ("x-multi".to_string(), b"v2".to_vec()),
            ("Authorization".to_string(), b"Bearer tok".to_vec()),
        ]);
        let input = base_input(&hdrs);
        let snap = snapshot_with_backend("auth", "bridge", 9001, Some(addr), None);
        let client = ExtAuthzClient::new();

        // 1. Empty allowlist -> forward all headers; cookie joined with "; ", others with ",".
        let f_all = grpc_filter("auth", "bridge", 9001, &[]);
        assert!(matches!(
            client
                .check(&f_all, AuthPhase::PreRouting, &input, &snap, test_metrics())
                .await,
            AuthDecision::Allow { .. }
        ));

        // 2. Specific subset -> only listed headers.
        let f_sub = grpc_filter("auth", "bridge", 9001, &["Authorization"]);
        assert!(matches!(
            client
                .check(&f_sub, AuthPhase::PreRouting, &input, &snap, test_metrics())
                .await,
            AuthDecision::Allow { .. }
        ));

        // 3. Non-empty allowlist where every entry is invalid -> forwards ZERO headers (not all!).
        let f_bad = grpc_filter("auth", "bridge", 9001, &["invalid header name"]);
        assert!(!f_bad.allow_all_request_headers);
        assert!(matches!(
            client
                .check(&f_bad, AuthPhase::PreRouting, &input, &snap, test_metrics())
                .await,
            AuthDecision::Allow { .. }
        ));

        let guard = recorded.lock().await;
        assert_eq!(guard[0].get("cookie").map(String::as_str), Some("a=1; b=2"));
        assert_eq!(guard[0].get("x-multi").map(String::as_str), Some("v1,v2"));
        assert_eq!(
            guard[0].get("authorization").map(String::as_str),
            Some("Bearer tok")
        );

        assert_eq!(guard[1].len(), 1);
        assert_eq!(
            guard[1].get("authorization").map(String::as_str),
            Some("Bearer tok")
        );

        assert!(
            guard[2].is_empty(),
            "all-invalid non-empty allowlist must forward no headers"
        );
    }

    #[tokio::test]
    async fn forward_body_binary_populates_raw_body_only_and_utf8_populates_both() {
        type RecordedBody = (String, Vec<u8>, i64);
        let recorded: Arc<Mutex<Vec<RecordedBody>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_bg = Arc::clone(&recorded);
        let addr = spawn_plaintext_auth_server(Arc::new(move |req| {
            let rec_bg = Arc::clone(&rec_bg);
            Box::pin(async move {
                let http = req
                    .into_inner()
                    .attributes
                    .unwrap()
                    .request
                    .unwrap()
                    .http
                    .unwrap();
                rec_bg
                    .lock()
                    .await
                    .push((http.body, http.raw_body, http.size));
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: None,
                }))
            })
        }))
        .await;

        let hdrs = TestHeaders(Vec::new());
        let snap = snapshot_with_backend("auth", "bridge", 9001, Some(addr), None);
        let client = ExtAuthzClient::new();
        let filter = ExternalAuthFilter::from_proto(&minkgw_types::ExternalAuthConfig {
            protocol: "GRPC".to_string(),
            service_namespace: "auth".to_string(),
            service_name: "bridge".to_string(),
            port: 9001,
            forward_body_max_size: 1024,
            ..Default::default()
        });

        let binary = [0xffu8, 0x00, 0xfe, 0x42];
        let mut input = base_input(&hdrs);
        input.body = Some(&binary);
        assert!(matches!(
            client
                .check(
                    &filter,
                    AuthPhase::PreRouting,
                    &input,
                    &snap,
                    test_metrics()
                )
                .await,
            AuthDecision::Allow { .. }
        ));

        let utf8 = b"hello world";
        input.body = Some(utf8);
        assert!(matches!(
            client
                .check(
                    &filter,
                    AuthPhase::PreRouting,
                    &input,
                    &snap,
                    test_metrics()
                )
                .await,
            AuthDecision::Allow { .. }
        ));

        let guard = recorded.lock().await;
        assert_eq!(guard[0].0, "");
        assert_eq!(guard[0].1, binary);
        assert_eq!(guard[0].2, 4);
        assert_eq!(guard[1].0, "hello world");
        assert_eq!(guard[1].1, utf8);
        assert_eq!(guard[1].2, 11);
    }

    #[tokio::test]
    async fn pre_routing_strips_host_and_authority_while_post_routing_permits_host() {
        let addr = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                        headers: vec![
                            hv_opt("Host", "evil.example.com", Vec::new(), 2, None, false),
                            hv_opt(
                                ":authority",
                                "evil2.example.com",
                                Vec::new(),
                                2,
                                None,
                                false,
                            ),
                            hv_opt("x-auth-user", "bob", Vec::new(), 2, None, false),
                        ],
                        headers_to_remove: vec![
                            "host".to_string(),
                            ":authority".to_string(),
                            "x-spoof".to_string(),
                        ],
                        response_headers_to_add: Vec::new(),
                        query_parameters_to_set: Vec::new(),
                        query_parameters_to_remove: Vec::new(),
                    })),
                }))
            })
        }))
        .await;

        let hdrs = TestHeaders(Vec::new());
        let input = base_input(&hdrs);
        let filter = grpc_filter("auth", "bridge", 9001, &[]);
        let snap = snapshot_with_backend("auth", "bridge", 9001, Some(addr), None);
        let client = ExtAuthzClient::new();

        let AuthDecision::Allow {
            request_mutations: pre_muts,
            ..
        } = client
            .check(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap,
                test_metrics(),
            )
            .await
        else {
            panic!("expected Allow");
        };
        assert_eq!(
            pre_muts.headers_to_remove,
            vec![HeaderName::from_static("x-spoof")]
        );
        assert_eq!(pre_muts.headers.len(), 1);
        assert_eq!(pre_muts.headers[0].name, "x-auth-user");

        let AuthDecision::Allow {
            request_mutations: post_muts,
            ..
        } = client
            .check(
                &filter,
                AuthPhase::PostRouting,
                &input,
                &snap,
                test_metrics(),
            )
            .await
        else {
            panic!("expected Allow");
        };
        assert!(
            post_muts
                .headers
                .iter()
                .any(|op| op.name == http::header::HOST
                    && op.value.as_ref().is_some_and(|v| v == "evil.example.com"))
        );
        assert!(
            post_muts
                .headers
                .iter()
                .any(|op| op.name == http::header::HOST
                    && op.value.as_ref().is_some_and(|v| v == "evil2.example.com"))
        );
        assert_eq!(
            post_muts
                .headers_to_remove
                .iter()
                .filter(|h| **h == http::header::HOST)
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn fail_closed_outcomes_and_channel_eviction() {
        let client = ExtAuthzClient::with_timeout(Duration::from_millis(80));
        let hdrs = TestHeaders(Vec::new());
        let input = base_input(&hdrs);

        // 1. fail_closed_invalid -> 500
        let invalid_filter = ExternalAuthFilter::from_proto(&minkgw_types::ExternalAuthConfig {
            fail_closed_invalid: true,
            ..Default::default()
        });
        let snap_empty = snapshot_with_backend("auth", "bridge", 9001, None, None);
        assert!(matches!(
            client.check(&invalid_filter, AuthPhase::PreRouting, &input, &snap_empty, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 500
        ));

        // 2. Empty endpoint pool -> 500
        let valid_filter = grpc_filter("auth", "bridge", 9001, &[]);
        assert!(matches!(
            client.check(&valid_filter, AuthPhase::PreRouting, &input, &snap_empty, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 500
        ));

        // 3. BackendTlsEntry::Invalid -> 502 (must NEVER dial plaintext server!)
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let addr_plain = spawn_plaintext_auth_server(Arc::new(move |_| {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: None,
                }))
            })
        }))
        .await;
        let snap_invalid_tls = snapshot_with_backend(
            "auth",
            "bridge",
            9001,
            Some(addr_plain),
            Some(BackendTlsEntry::Invalid(Arc::from("missing CA"))),
        );
        assert!(matches!(
            client.check(&valid_filter, AuthPhase::PreRouting, &input, &snap_invalid_tls, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 502
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 4. Slow server exceeding timeout -> 504 + evicts cached channel
        let addr_slow = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: 0,
                        message: String::new(),
                        details: Vec::new(),
                    }),
                    http_response: None,
                }))
            })
        }))
        .await;
        let snap_slow = snapshot_with_backend("auth", "bridge", 9001, Some(addr_slow), None);
        assert!(matches!(
            client.check(&valid_filter, AuthPhase::PreRouting, &input, &snap_slow, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 504
        ));
        assert!(!client.channels.contains_key(&(addr_slow, 0)));

        // 5. Unreachable server -> 502 + evicts cached channel
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let snap_closed = snapshot_with_backend("auth", "bridge", 9001, Some(closed_addr), None);
        assert!(matches!(
            client.check(&valid_filter, AuthPhase::PreRouting, &input, &snap_closed, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 502
        ));
        assert!(!client.channels.contains_key(&(closed_addr, 0)));
    }

    #[tokio::test]
    async fn tls_callout_verifies_ca_and_sni_and_propagation_sends_traceparent() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Generate CA + leaf cert for bridge.auth.local
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["bridge.auth.local".to_string()]).unwrap();
        leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

        // Also generate an untrusted CA to verify mismatch fails closed with 502.
        let mut other_ca_params = rcgen::CertificateParams::default();
        other_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let other_ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let other_ca_cert = other_ca_params.self_signed(&other_ca_key).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let seen_tp = Arc::new(Mutex::new(None::<String>));
        let seen_tp_bg = Arc::clone(&seen_tp);
        let svc = AuthorizationServer::new(MockAuthServer {
            handler: Arc::new(move |req| {
                let seen_tp_bg = Arc::clone(&seen_tp_bg);
                Box::pin(async move {
                    *seen_tp_bg.lock().await = req
                        .metadata()
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    Ok(tonic::Response::new(CheckResponse {
                        status: Some(RpcStatus {
                            code: 0,
                            message: String::new(),
                            details: Vec::new(),
                        }),
                        http_response: None,
                    }))
                })
            }),
        });
        tokio::spawn(async move {
            let tls_cfg = tonic::transport::ServerTlsConfig::new().identity(
                tonic::transport::Identity::from_pem(leaf_cert.pem(), leaf_key.serialize_pem()),
            );
            let _ = tonic::transport::Server::builder()
                .tls_config(tls_cfg)
                .unwrap()
                .add_service(svc)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        let client = ExtAuthzClient::new();
        let filter = grpc_filter("auth", "bridge", 9001, &[]);
        let hdrs = TestHeaders(Vec::new());
        let mut input = base_input(&hdrs);
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        input.traceparent = Some(tp);

        // 1. Valid CA + matching SNI -> Allow + traceparent metadata forwarded.
        let valid_tls = BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("bridge.auth.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        }));
        let snap_ok = snapshot_with_backend("auth", "bridge", 9001, Some(addr), Some(valid_tls));
        assert!(matches!(
            client
                .check(
                    &filter,
                    AuthPhase::PreRouting,
                    &input,
                    &snap_ok,
                    test_metrics()
                )
                .await,
            AuthDecision::Allow { .. }
        ));
        assert_eq!(seen_tp.lock().await.as_deref(), Some(tp));

        // 2. SNI hostname mismatch -> 502 fail closed.
        let bad_sni = BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("wrong.auth.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        }));
        let snap_bad_sni = snapshot_with_backend("auth", "bridge", 9001, Some(addr), Some(bad_sni));
        assert!(matches!(
            client.check(&filter, AuthPhase::PreRouting, &input, &snap_bad_sni, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 502
        ));

        // 3. Untrusted CA -> 502 fail closed.
        let bad_ca = BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![other_ca_cert.der().to_vec()]),
            hostname: Arc::from("bridge.auth.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        }));
        let snap_bad_ca = snapshot_with_backend("auth", "bridge", 9001, Some(addr), Some(bad_ca));
        assert!(matches!(
            client.check(&filter, AuthPhase::PreRouting, &input, &snap_bad_ca, test_metrics()).await,
            AuthDecision::Deny(r) if r.status == 502
        ));
    }

    #[tokio::test]
    async fn bare_denial_falls_back_to_403_and_error_response_increments_error_metric() {
        let m = test_metrics();
        let client = ExtAuthzClient::new();
        let hdrs = TestHeaders(Vec::new());
        let input = base_input(&hdrs);
        let filter = grpc_filter("auth", "bridge", 9001, &[]);

        // 1. Bare UNAUTHENTICATED without http_response -> 403 fallback + decision="deny"
        let addr_bare = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: tonic::Code::Unauthenticated as i32,
                        message: "missing token".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: None,
                }))
            })
        }))
        .await;
        let snap_bare = snapshot_with_backend("auth", "bridge", 9001, Some(addr_bare), None);
        let deny_before = m
            .ext_authz_requests_total
            .with_label_values(&["post_routing", "grpc", "deny"])
            .get();
        let AuthDecision::Deny(reply_bare) = client
            .check(&filter, AuthPhase::PostRouting, &input, &snap_bare, m)
            .await
        else {
            panic!("expected Deny");
        };
        assert_eq!(reply_bare.status, 403);
        assert_eq!(
            m.ext_authz_requests_total
                .with_label_values(&["post_routing", "grpc", "deny"])
                .get(),
            deny_before + 1
        );

        // 2. Explicit DeniedHttpResponse 401 with WWW-Authenticate -> 401 + challenge preserved + decision="deny"
        let addr_401 = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: tonic::Code::Unauthenticated as i32,
                        message: "invalid token".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 401 }),
                        headers: vec![hv_opt(
                            "WWW-Authenticate",
                            "Bearer realm=\"example\"",
                            Vec::new(),
                            0,
                            None,
                            false,
                        )],
                        body: "unauthorized".to_string(),
                    })),
                }))
            })
        }))
        .await;
        let snap_401 = snapshot_with_backend("auth", "bridge", 9001, Some(addr_401), None);
        let AuthDecision::Deny(reply_401) = client
            .check(&filter, AuthPhase::PostRouting, &input, &snap_401, m)
            .await
        else {
            panic!("expected Deny");
        };
        assert_eq!(reply_401.status, 401);
        assert!(reply_401.headers.iter().any(|(k, v)| {
            k == http::header::WWW_AUTHENTICATE && v == "Bearer realm=\"example\""
        }));

        // 3. Top-level INTERNAL + ErrorResponse (503) -> preserves 503 reply AND increments decision="error" (not "deny")
        let addr_err = spawn_plaintext_auth_server(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: tonic::Code::Internal as i32,
                        message: "idp upstream down".to_string(),
                        details: Vec::new(),
                    }),
                    http_response: Some(HttpResponse::ErrorResponse(DeniedHttpResponse {
                        status: Some(HttpStatus { code: 503 }),
                        headers: vec![hv_opt("x-err", "bridge-down", Vec::new(), 0, None, false)],
                        body: "auth backend unavailable".to_string(),
                    })),
                }))
            })
        }))
        .await;
        let snap_err = snapshot_with_backend("auth", "bridge", 9001, Some(addr_err), None);
        let deny_before_err = m
            .ext_authz_requests_total
            .with_label_values(&["post_routing", "grpc", "deny"])
            .get();
        let error_before = m
            .ext_authz_requests_total
            .with_label_values(&["post_routing", "grpc", "error"])
            .get();
        let AuthDecision::Deny(reply_err) = client
            .check(&filter, AuthPhase::PostRouting, &input, &snap_err, m)
            .await
        else {
            panic!("expected Deny");
        };
        assert_eq!(reply_err.status, 503);
        assert_eq!(
            reply_err.body,
            Bytes::from_static(b"auth backend unavailable")
        );
        assert!(
            reply_err
                .headers
                .iter()
                .any(|(k, v)| k == "x-err" && v == "bridge-down")
        );
        assert_eq!(
            m.ext_authz_requests_total
                .with_label_values(&["post_routing", "grpc", "error"])
                .get(),
            error_before + 1
        );
        assert_eq!(
            m.ext_authz_requests_total
                .with_label_values(&["post_routing", "grpc", "deny"])
                .get(),
            deny_before_err
        );
    }

    #[test]
    fn url_encode_cert_der_as_pem_encodes_pem_and_percent_escapes() {
        assert_eq!(url_encode_cert_der_as_pem(&[]), "");

        // Bytes chosen to exercise '+', '/', '=', spaces, and newlines.
        let encoded = url_encode_cert_der_as_pem(b"\xfb\xef\xff?");
        assert!(encoded.starts_with("-----BEGIN%20CERTIFICATE-----%0A"));
        assert!(encoded.ends_with("%0A-----END%20CERTIFICATE-----%0A"));
        assert!(encoded.contains("%2B"));
        assert!(encoded.contains("%2F"));
        assert!(encoded.contains("%3D"));

        // Verify a real self-signed certificate wraps cleanly at 64 chars and only
        // retains RFC 3986 unreserved + %XX sequences.
        let (pem, _) = crate::tls::generate_self_signed_cert().unwrap();
        use rustls_pki_types::pem::PemObject;
        let der = rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        let cert_escaped = url_encode_cert_der_as_pem(&der);
        assert!(cert_escaped.starts_with("-----BEGIN%20CERTIFICATE-----%0A"));
        assert!(!cert_escaped.contains('\n'));
        assert!(!cert_escaped.contains(' '));
        assert!(!cert_escaped.contains('+'));
        assert!(!cert_escaped.contains('/'));
        assert!(!cert_escaped.contains('='));
    }

    /// Every header that frames an HTTP message or controls the connection,
    /// in the casing an authorization server might send it.
    const FORBIDDEN_IN_MIXED_CASE: [&str; 11] = [
        "Content-Length",
        "transfer-encoding",
        "TE",
        "connection",
        "keep-alive",
        "upgrade",
        "proxy-connection",
        "trailer",
        "http2-settings",
        "Expect",
        "content-length",
    ];

    #[test]
    fn ok_response_drops_framing_and_connection_headers_in_both_phases() {
        let with_allowed = |allowed: &str| -> Vec<HeaderValueOption> {
            FORBIDDEN_IN_MIXED_CASE
                .iter()
                .map(|name| hv_opt(name, "0", Vec::new(), 2, None, false))
                .chain([hv_opt(allowed, "ok", Vec::new(), 2, None, false)])
                .collect()
        };
        for phase in [AuthPhase::PreRouting, AuthPhase::PostRouting] {
            let ok = OkHttpResponse {
                headers: with_allowed("x-auth-user"),
                headers_to_remove: FORBIDDEN_IN_MIXED_CASE
                    .iter()
                    .map(|name| name.to_string())
                    .chain(["x-spoof".to_string()])
                    .collect(),
                response_headers_to_add: with_allowed("x-auth-trace"),
                ..Default::default()
            };
            let AuthDecision::Allow {
                request_mutations,
                response_headers_to_add,
            } = translate_ok_response(ok, phase)
            else {
                panic!("expected Allow for {phase:?}");
            };
            let names = |ops: &[HeaderMutationOp]| -> Vec<HeaderName> {
                ops.iter().map(|op| op.name.clone()).collect()
            };
            assert_eq!(
                names(&request_mutations.headers),
                vec![HeaderName::from_static("x-auth-user")],
                "{phase:?}"
            );
            assert_eq!(
                request_mutations.headers_to_remove,
                vec![HeaderName::from_static("x-spoof")],
                "{phase:?}"
            );
            assert_eq!(
                names(&response_headers_to_add),
                vec![HeaderName::from_static("x-auth-trace")],
                "{phase:?}"
            );
        }
    }

    #[test]
    fn denied_reply_falls_back_when_its_status_needs_a_refused_upgrade_header() {
        let denied = |status: u16| DeniedHttpResponse {
            status: Some(HttpStatus {
                code: i32::from(status),
            }),
            headers: vec![
                hv_opt("upgrade", "TLS/1.3", Vec::new(), 2, None, false),
                hv_opt("connection", "upgrade", Vec::new(), 2, None, false),
                hv_opt("x-reason", "upgrade", Vec::new(), 2, None, false),
            ],
            body: String::new(),
        };

        // 426 and 101 must carry Upgrade (RFC 9110 15.5.22, 15.2.2), which an
        // authorization server may not set; other 1xx are never final.
        for status in [426, 101, 100, 103] {
            for default_status in [403, 500] {
                let reply = denied_reply(denied(status), default_status);
                assert_eq!(reply.status, default_status, "status {status}");
                assert!(
                    reply
                        .headers
                        .iter()
                        .all(|(n, _)| n != http::header::UPGRADE),
                    "status {status}"
                );
                assert!(
                    reply
                        .headers
                        .iter()
                        .any(|(n, v)| n == http::header::CONTENT_LENGTH && v == "0"),
                    "status {status} must frame its body"
                );
            }
        }

        for status in [200, 302, 401, 403, 429, 503] {
            assert_eq!(denied_reply(denied(status), 403).status, status);
        }
        let no_content = denied_reply(denied(204), 403);
        assert_eq!(no_content.status, 204);
        assert!(
            no_content
                .headers
                .iter()
                .all(|(n, _)| n != http::header::CONTENT_LENGTH)
        );
    }

    #[test]
    fn denied_reply_frames_its_own_body_and_drops_auth_framing_headers() {
        let denied = |status: u16, body: &str| DeniedHttpResponse {
            status: Some(HttpStatus {
                code: i32::from(status),
            }),
            headers: FORBIDDEN_IN_MIXED_CASE
                .iter()
                .map(|name| hv_opt(name, "0", Vec::new(), 2, None, false))
                .chain([hv_opt("x-reason", "expired", Vec::new(), 2, None, false)])
                .collect(),
            body: body.to_string(),
        };
        let names = |reply: &Reply| -> Vec<HeaderName> {
            reply.headers.iter().map(|(n, _)| n.clone()).collect()
        };

        let reply = denied_reply(denied(401, "denied"), 403);
        assert_eq!(reply.status, 401);
        assert_eq!(
            names(&reply),
            vec![
                HeaderName::from_static("x-reason"),
                http::header::CONTENT_LENGTH
            ]
        );
        assert_eq!(reply.headers[1].1, "6");

        let empty = denied_reply(denied(403, ""), 403);
        assert_eq!(empty.headers[1].1, "0");

        let not_modified = denied_reply(denied(304, ""), 403);
        assert_eq!(
            names(&not_modified),
            vec![HeaderName::from_static("x-reason")]
        );
    }

    /// An authorization server with a gRPC status, and how often it was asked.
    async fn answering(code: tonic::Code, allow: bool) -> (SocketAddr, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let addr = spawn_plaintext_auth_server(Arc::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if code != tonic::Code::Ok {
                    return Err(tonic::Status::new(code, "of the server"));
                }
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus {
                        code: if allow { 0 } else { 7 },
                        ..RpcStatus::default()
                    }),
                    ..CheckResponse::default()
                }))
            })
        }))
        .await;
        (addr, calls)
    }

    fn snapshot_with_pool(addrs: &[SocketAddr]) -> (ProxySnapshot, Arc<crate::pool::Pool>) {
        let mut snap = snapshot_with_backend("ns", "authz", 9001, None, None);
        let pool = Arc::new(crate::pool::Pool::new(addrs.to_vec()));
        let key = (Arc::from("ns"), Arc::from("authz"), 9001);
        snap.namespaced_lbs.insert(key, Arc::clone(&pool));
        (snap, pool)
    }

    /// The status of each denied check, `None` for an allowed one.
    async fn checks(client: &ExtAuthzClient, snap: &ProxySnapshot, n: usize) -> Vec<Option<u16>> {
        let mut outcomes = Vec::new();
        for _ in 0..n {
            let (outcome, _) = timed_check(client, snap, SystemTime::UNIX_EPOCH, None).await;
            outcomes.push(outcome);
        }
        outcomes
    }

    /// An address that refuses connections while the socket is held.
    fn refusing() -> (SocketAddr, tokio::net::TcpSocket) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        (socket.local_addr().unwrap(), socket)
    }

    #[tokio::test]
    async fn a_check_asks_another_endpoint_if_one_cannot_be_reached() {
        let (allows, calls) = answering(tonic::Code::Ok, true).await;
        let (refuses, _held) = refusing();
        let silent = crate::connect::tests::Unreachable::start();
        for broken in [refuses, silent.addr] {
            calls.store(0, Ordering::SeqCst);
            let client = ExtAuthzClient::with_timeout(Duration::from_millis(400));
            let (snap, pool) = snapshot_with_pool(&[broken, allows]);
            assert_eq!(checks(&client, &snap, 4).await, [None; 4]);
            assert_eq!(calls.load(Ordering::SeqCst), 4);
            assert!(!pool.ready(&broken), "later checks do not try it");
            assert!(pool.ready(&allows));
        }

        // Nobody else can be asked.
        let client = ExtAuthzClient::with_timeout(Duration::from_millis(400));
        let (snap, _) = snapshot_with_pool(&[refuses]);
        assert_eq!(checks(&client, &snap, 1).await, [Some(502)]);
        let (snap, _) = snapshot_with_pool(&[silent.addr]);
        assert_eq!(checks(&client, &snap, 1).await, [Some(504)]);
    }

    #[tokio::test]
    async fn only_a_check_without_an_answer_is_repeated() {
        for (code, allow, own, asked) in [
            (tonic::Code::Unavailable, true, None, 1),
            // The answers of the server stand, also those that are errors.
            (tonic::Code::Internal, true, Some(502), 0),
            (tonic::Code::Ok, false, Some(403), 0),
        ] {
            let (first, first_calls) = answering(code, allow).await;
            let (second, second_calls) = answering(tonic::Code::Ok, true).await;
            let client = ExtAuthzClient::with_timeout(Duration::from_secs(5));
            let (snap, pool) = snapshot_with_pool(&[first, second]);
            // The pool sorts its endpoints by address, and the ports are random.
            while pool.select() != Some(second) {}
            assert_eq!(checks(&client, &snap, 1).await, [own], "{code:?}");
            assert_eq!(first_calls.load(Ordering::SeqCst), 1);
            assert_eq!(second_calls.load(Ordering::SeqCst), asked, "{code:?}");
        }
    }

    /// Other checks use the pool while one waits for its answer, so the endpoint
    /// whose turn it is can be the one that has just failed.
    #[tokio::test]
    async fn a_check_is_repeated_only_at_an_endpoint_that_it_has_not_asked() {
        let in_use: Arc<std::sync::OnceLock<Arc<crate::pool::Pool>>> = Arc::default();
        let others = Arc::clone(&in_use);
        let fails = spawn_plaintext_auth_server(Arc::new(move |_| {
            others.get().unwrap().select();
            Box::pin(async { Err(tonic::Status::unavailable("busy")) })
        }))
        .await;
        let (allows, _) = answering(tonic::Code::Ok, true).await;
        let client = ExtAuthzClient::with_timeout(Duration::from_secs(5));
        let (snap, pool) = snapshot_with_pool(&[fails, allows]);
        while pool.select() != Some(allows) {}
        in_use.set(Arc::clone(&pool)).unwrap();
        assert_eq!(checks(&client, &snap, 1).await, [None]);

        let (first, first_calls) = answering(tonic::Code::Unavailable, true).await;
        let (second, second_calls) = answering(tonic::Code::Unavailable, true).await;
        let (snap, _) = snapshot_with_pool(&[first, second]);
        assert_eq!(checks(&client, &snap, 1).await, [Some(502)]);
        assert_eq!(first_calls.load(Ordering::SeqCst), 1);
        assert_eq!(second_calls.load(Ordering::SeqCst), 1);
    }

    /// An endpoint that accepts connections and gives no usable answer leaves
    /// the rotation after five in a row, unless the request had less time than
    /// a check may take.
    #[tokio::test]
    async fn an_endpoint_that_keeps_failing_is_taken_out_of_rotation() {
        let hangs = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hangs = hangs.local_addr().map(|addr| (addr, hangs)).unwrap();
        let (fails, _) = answering(tonic::Code::Internal, true).await;
        let (allows, _) = answering(tonic::Code::Ok, true).await;
        for (bad, status) in [(hangs.0, 504), (fails, 502)] {
            let client = ExtAuthzClient::with_timeout(Duration::from_millis(100));
            let (snap, pool) = snapshot_with_pool(&[bad, allows]);
            let outcomes = checks(&client, &snap, 14).await;
            let failed = outcomes.iter().filter(|o| **o == Some(status)).count();
            assert_eq!(failed, 5, "{outcomes:?}");
            assert_eq!(outcomes[10..], [None; 4]);
            assert!(!pool.ready(&bad));
        }

        // A client can cause these errors, and must not be able to eject a server.
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::Unauthenticated,
            tonic::Code::PermissionDenied,
            tonic::Code::NotFound,
            tonic::Code::ResourceExhausted,
        ] {
            let (refuses, _) = answering(code, true).await;
            let client = ExtAuthzClient::with_timeout(Duration::from_secs(5));
            let (snap, pool) = snapshot_with_pool(&[refuses, allows]);
            checks(&client, &snap, 14).await;
            assert!(pool.ready(&refuses), "{code:?}");
        }

        let client = ExtAuthzClient::with_timeout(Duration::from_secs(5));
        let (snap, pool) = snapshot_with_pool(&[hangs.0, allows]);
        for _ in 0..12 {
            let deadline = Some(clock::now() + Duration::from_millis(20));
            timed_check(&client, &snap, SystemTime::UNIX_EPOCH, deadline).await;
        }
        assert!(pool.ready(&hangs.0));
    }

    /// The connection of an earlier check says nothing about an endpoint that
    /// has restarted since.
    #[tokio::test]
    async fn a_check_on_a_lost_connection_is_sent_again_on_a_new_one() {
        let client = ExtAuthzClient::with_timeout(Duration::from_secs(5));
        let (addr, calls) = answering(tonic::Code::Ok, true).await;
        let (near, far) = tokio::io::duplex(1 << 16);
        drop(far);
        let mut near = Some(near);
        let lost = Endpoint::from_static("http://auth").connect_with_connector_lazy(
            tower::service_fn(move |_: tonic::transport::Uri| {
                let near = near.take().map(TokioIo::new);
                let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
                std::future::ready(near.ok_or_else(refused))
            }),
        );
        let client = client.with_channel(addr, lost);
        let (snap, pool) = snapshot_with_pool(&[addr]);
        assert_eq!(checks(&client, &snap, 2).await, [None; 2]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(pool.ready(&addr));
    }

    /// A client with an open channel to an in-process server, so that no real
    /// socket moves the paused clock. The server answers after `delays`, in turn.
    async fn scripted_auth(
        default_timeout: Duration,
        delays: &'static [u64],
    ) -> (ExtAuthzClient, ProxySnapshot, Arc<Mutex<Vec<CheckRequest>>>) {
        let seen: Arc<Mutex<Vec<CheckRequest>>> = Arc::default();
        let log = Arc::clone(&seen);
        let handler: CheckFn = Arc::new(move |request| {
            let log = Arc::clone(&log);
            Box::pin(async move {
                let delay = {
                    let mut log = log.lock().await;
                    log.push(request.into_inner());
                    delays[log.len() - 1]
                };
                tokio::time::sleep(Duration::from_millis(delay)).await;
                Ok(tonic::Response::new(CheckResponse {
                    status: Some(RpcStatus::default()),
                    ..CheckResponse::default()
                }))
            })
        });
        let (near, far) = tokio::io::duplex(1 << 16);
        let svc = AuthorizationServer::new(MockAuthServer { handler });
        tokio::spawn(async move {
            let connections = tokio_stream::iter([Ok::<_, std::io::Error>(far)]);
            let connections = tokio_stream::StreamExt::chain(
                connections,
                tokio_stream::pending::<Result<_, std::io::Error>>(),
            );
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(connections)
                .await;
        });
        let mut near = Some(near);
        let channel = Endpoint::from_static("http://auth")
            .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
                let near = near.take().map(TokioIo::new);
                let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
                std::future::ready(near.ok_or_else(refused))
            }))
            .await
            .unwrap();
        let addr: SocketAddr = "10.0.0.1:9001".parse().unwrap();
        let client = ExtAuthzClient::with_timeout(default_timeout).with_channel(addr, channel);
        let snap = snapshot_with_backend("ns", "authz", 9001, Some(addr), None);
        (client, snap, seen)
    }

    /// The check's outcome and how long it took, in milliseconds.
    async fn timed_check(
        client: &ExtAuthzClient,
        snap: &ProxySnapshot,
        time: SystemTime,
        deadline: Option<Instant>,
    ) -> (Option<u16>, u128) {
        let headers = TestHeaders(Vec::new());
        let input = AuthCheckInput {
            time,
            ..base_input(&headers)
        };
        let filter = grpc_filter("ns", "authz", 9001, &[]);
        let start = tokio::time::Instant::now();
        let phase = AuthPhase::PostRouting;
        let decision = client
            .check_with_deadline(&filter, phase, &input, snap, test_metrics(), deadline)
            .await;
        let denied = match decision {
            AuthDecision::Allow { .. } => None,
            AuthDecision::Deny(reply) => Some(reply.status),
        };
        (denied, start.elapsed().as_millis())
    }

    #[tokio::test(start_paused = true)]
    async fn auth_calls_share_the_request_deadline_and_carry_the_request_time() {
        const EPOCH: Duration = Duration::from_secs(1_700_000_000);
        let ms = Duration::from_millis;
        // Two calls that fit, one that ends with the request's budget, and one
        // after it.
        let (client, snap, seen) = scripted_auth(ms(500), &[120, 79, 60_000]).await;
        let start = tokio::time::Instant::now();
        tokio::time::advance(ms(3_250)).await;
        let deadline = Some(clock::now() + ms(250));
        let mut outcomes = Vec::new();
        for _ in 0..4 {
            let time = SystemTime::UNIX_EPOCH + EPOCH + start.elapsed();
            outcomes.push(timed_check(&client, &snap, time, deadline).await);
        }
        assert_eq!(
            outcomes,
            [(None, 120), (None, 79), (Some(504), 51), (Some(504), 0)]
        );
        let seen = seen.lock().await;
        let times: Vec<_> = seen
            .iter()
            .map(|check| {
                let request = check.attributes.as_ref().unwrap().request.as_ref();
                let time = request.unwrap().time.unwrap();
                (
                    time.seconds - EPOCH.as_secs() as i64,
                    time.nanos / 1_000_000,
                )
            })
            .collect();
        assert_eq!(times, [(3, 250), (3, 370), (3, 449)]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_auth_call_without_a_request_deadline_has_the_default_one() {
        let limit = Duration::from_millis(500);
        let later = clock::now() + Duration::from_secs(60);
        for deadline in [None, Some(later)] {
            let (client, snap, _) = scripted_auth(limit, &[499, 501]).await;
            let time = SystemTime::UNIX_EPOCH;
            let in_time = timed_check(&client, &snap, time, deadline).await;
            assert_eq!(in_time, (None, 499));
            let late = timed_check(&client, &snap, time, deadline).await;
            assert_eq!(late, (Some(504), 500));
            assert!(client.channels.is_empty(), "the stalled channel is dropped");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn channels_are_pruned_by_their_age_on_the_tokio_clock() {
        let client = ExtAuthzClient::with_timeout(Duration::from_millis(500));
        let add = |port: usize| {
            let addr = SocketAddr::from(([10, 0, 0, 1], port as u16));
            let cached = CachedChannel {
                channel: Endpoint::from_static("http://auth").connect_lazy(),
                last_used: tokio::time::Instant::now(),
                is_tls: false,
                policy_key: 0,
            };
            client.channels.insert((addr, 0), cached);
        };
        (0..CHANNEL_PRUNE_THRESHOLD).for_each(add);
        tokio::time::advance(Duration::from_secs(1)).await;
        add(CHANNEL_PRUNE_THRESHOLD);
        // A socket that is bound but does not listen refuses connections.
        let refusing = tokio::net::TcpSocket::new_v4().unwrap();
        refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = refusing.local_addr().unwrap();
        let (test_metrics, _reg) = ProxyMetrics::isolated();
        let filter = grpc_filter("auth", "auth", addr.port(), &[]);
        let snap = ProxySnapshot::default();
        let server = auth_server(&filter, None, &snap);
        let connect = || client.dial(&server, addr, (addr, 0), 0, &test_metrics, None);

        tokio::time::advance(CHANNEL_IDLE_TTL - Duration::from_secs(1)).await;
        assert!(connect().await.is_err());
        assert_eq!(client.channels.len(), CHANNEL_PRUNE_THRESHOLD + 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(connect().await.is_err());
        assert_eq!(client.channels.len(), 1);
    }

    #[tokio::test]
    async fn ext_authz_enforces_p256_cert_blocked_withheld_and_evicts_superseded_channels() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
        };
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        use tokio::io::AsyncReadExt;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let issue = |alg: &'static rcgen::SignatureAlgorithm, cn: &str, client_auth: bool| {
            let mut ca_p = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_p.distinguished_name.push(DnType::CommonName, "ca");
            let ca_k = KeyPair::generate_for(alg).unwrap();
            let ca_c = ca_p.self_signed(&ca_k).unwrap();
            let mut lf_p = CertificateParams::new(vec![cn.to_string()]).unwrap();
            lf_p.distinguished_name.push(DnType::CommonName, cn);
            lf_p.extended_key_usages = vec![if client_auth {
                ExtendedKeyUsagePurpose::ClientAuth
            } else {
                ExtendedKeyUsagePurpose::ServerAuth
            }];
            let lf_k = KeyPair::generate_for(alg).unwrap();
            let lf_c = lf_p.signed_by(&lf_k, &Issuer::new(ca_p, &ca_k)).unwrap();
            (
                ca_c.der().to_vec(),
                lf_c.der().to_vec(),
                PrivateKeyDer::from_pem_slice(lf_k.serialize_pem().as_bytes())
                    .unwrap()
                    .secret_der()
                    .to_vec(),
                lf_k.serialize_pem(),
            )
        };

        let (p256_ca, _p256_cert, _p256_key, _p256_pem) =
            issue(&PKCS_ECDSA_P256_SHA256, "auth.test", false);
        let (p384_ca, p384_cert, _p384_key, p384_pem) =
            issue(&PKCS_ECDSA_P384_SHA384, "auth.test", false);
        let (cli_ca, cli_cert, cli_key, _cli_pem) = issue(&PKCS_ED25519, "gw-client", true);

        let btls_p256 = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![p256_ca]),
            hostname: Arc::from("auth.test"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });
        let btls_p384 = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![p384_ca]),
            hostname: Arc::from("auth.test"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });

        // 1. tls_fingerprint distinguishes enforce_digest, audit_digest, and cert_blocked.
        let fp_none = tls_fingerprint(Some(&btls_p384), None, None, None, false);
        let fp_enf_a = tls_fingerprint(Some(&btls_p384), None, Some("enf-a"), None, false);
        let fp_enf_b = tls_fingerprint(Some(&btls_p384), None, Some("enf-b"), None, false);
        let fp_aud_a = tls_fingerprint(Some(&btls_p384), None, Some("enf-a"), Some("aud-a"), false);
        let fp_blocked = tls_fingerprint(Some(&btls_p384), None, Some("enf-a"), None, true);
        assert_ne!(fp_none, fp_enf_a);
        assert_ne!(fp_enf_a, fp_enf_b);
        assert_ne!(fp_enf_a, fp_aud_a);
        assert_ne!(fp_enf_a, fp_blocked);

        // 2. evict_superseded_policy drops stale TLS channels while preserving plaintext.
        let client = ExtAuthzClient::with_timeout(Duration::from_millis(500));
        let ch = Endpoint::from_static("http://auth").connect_lazy();
        client.channels.insert(
            ("10.0.0.1:50051".parse().unwrap(), 0),
            CachedChannel {
                channel: ch.clone(),
                last_used: tokio::time::Instant::now(),
                is_tls: false,
                policy_key: 0,
            },
        );
        client.channels.insert(
            ("10.0.0.1:50052".parse().unwrap(), fp_enf_a),
            CachedChannel {
                channel: ch,
                last_used: tokio::time::Instant::now(),
                is_tls: true,
                policy_key: 11,
            },
        );
        client.evict_superseded_policy_at(22, 0);
        assert_eq!(client.channels.len(), 1);
        assert!(
            client
                .channels
                .contains_key(&("10.0.0.1:50051".parse().unwrap(), 0))
        );

        // 3. cert_blocked fails closed with 502 BEFORE dialing (0 TCP accepts).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let accept_task = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let make_filter = |ns: &str, name: &str, port: u16| ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from(ns),
            service_name: Arc::from(name),
            port,
            allow_all_request_headers: false,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        };
        let filter = make_filter("ns", "auth", addr.port());
        let metrics = test_metrics();
        let headers = TestHeaders(Vec::new());
        let input = base_input(&headers);
        let mut snap = snapshot_with_backend(
            "ns",
            "auth",
            addr.port(),
            Some(addr),
            Some(BackendTlsEntry::Valid(Arc::clone(&btls_p384))),
        );
        snap.backend_client_cert_blocked = true;
        match client
            .check(&filter, AuthPhase::PreRouting, &input, &snap, metrics)
            .await
        {
            AuthDecision::Deny(reply) => assert_eq!(reply.status, 502),
            other => panic!("expected 502 Deny for cert_blocked, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 0);
        accept_task.abort();

        // 4. P-256 ext_authz CA fails closed with 502 under enforce (block P-256).
        let block_p256 = Arc::new(
            crate::tls_policy::CompiledTlsPolicy::compile_from_proto(
                &minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "ns".into(),
                    gateway_name: "gw".into(),
                    enforce_policy_digest: "enf-p256".into(),
                    enforce: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: "TLS1_2".into(),
                        blocked_key_algorithms: vec!["P-256".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut snap_p256 = snapshot_with_backend(
            "ns",
            "auth",
            addr.port(),
            Some(addr),
            Some(BackendTlsEntry::Valid(btls_p256)),
        );
        snap_p256.tls_policy = Some(block_p256);
        match client
            .check(&filter, AuthPhase::PreRouting, &input, &snap_p256, metrics)
            .await
        {
            AuthDecision::Deny(reply) => assert_eq!(reply.status, 502),
            other => panic!("expected 502 Deny for P-256 ext_authz CA, got {other:?}"),
        }

        // 5. client_identity_withheld fails closed with 502 on BOTH dial 1 and dial 2
        // against an optional-client-auth TLS 1.2 gRPC server with 0 bytes received.
        let mut cli_roots = rustls::RootCertStore::empty();
        cli_roots.add(CertificateDer::from(cli_ca)).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(cli_roots),
            crate::tls::crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let mut srv_cfg =
            rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![CertificateDer::from(p384_cert)],
                    PrivateKeyDer::from_pem_slice(p384_pem.as_bytes()).unwrap(),
                )
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        srv_cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = listener.local_addr().unwrap();
        let received_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let received_srv = Arc::clone(&received_bytes);
        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (sock, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acceptor.accept(sock).await {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = tls.read(&mut buf).await {
                        received_srv.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
        });

        let p384_sig_only = Arc::new(
            crate::tls_policy::CompiledTlsPolicy::compile_from_proto(
                &minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "ns".into(),
                    gateway_name: "gw".into(),
                    enforce_policy_digest: "enf-p384-sig".into(),
                    enforce: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: "TLS1_2".into(),
                        signature_algorithms: vec!["ecdsa_secp384r1_sha384".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let filter_tls = make_filter("ns", "auth", tls_addr.port());
        let mut snap_withheld = snapshot_with_backend(
            "ns",
            "auth",
            tls_addr.port(),
            Some(tls_addr),
            Some(BackendTlsEntry::Valid(btls_p384)),
        );
        snap_withheld.backend_client_cert =
            Some(Arc::new(ClientIdentity::new(vec![cli_cert], cli_key)));
        snap_withheld.tls_policy = Some(p384_sig_only);

        let client2 = ExtAuthzClient::with_timeout(Duration::from_millis(2000));
        for dial in 1..=2 {
            match client2
                .check(
                    &filter_tls,
                    AuthPhase::PreRouting,
                    &input,
                    &snap_withheld,
                    metrics,
                )
                .await
            {
                AuthDecision::Deny(reply) => {
                    assert_eq!(reply.status, 502, "dial {dial}: must fail closed with 502")
                }
                other => panic!("dial {dial}: expected 502 Deny, got {other:?}"),
            }
        }
        srv_task.await.unwrap();
        assert_eq!(
            received_bytes.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "zero gRPC bytes may reach ext_authz server when client_identity_withheld fires on dial 1 or dial 2"
        );
    }

    #[tokio::test]
    async fn stale_snapshot_does_not_rollback_policy_or_insert_stale_tls_channel() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, PKCS_ECDSA_P384_SHA384,
        };
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        use std::sync::atomic::Ordering;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Mint a compliant P-384 CA + server cert for "auth.test".
        let mut ca_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_p.distinguished_name.push(DnType::CommonName, "ca");
        let ca_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let ca_c = ca_p.self_signed(&ca_k).unwrap();
        let mut lf_p = CertificateParams::new(vec!["auth.test".to_string()]).unwrap();
        lf_p.distinguished_name
            .push(DnType::CommonName, "auth.test");
        lf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let lf_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let lf_c = lf_p.signed_by(&lf_k, &Issuer::new(ca_p, &ca_k)).unwrap();

        let btls = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_c.der().to_vec()]),
            hostname: Arc::from("auth.test"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });
        let compile = |digest: &str, blocked: &[&str]| {
            Arc::new(
                crate::tls_policy::CompiledTlsPolicy::compile_from_proto(
                    &minkgw_types::GatewayTlsCryptoPolicy {
                        gateway_namespace: "ns".into(),
                        gateway_name: "gw".into(),
                        enforce_policy_digest: digest.into(),
                        enforce: Some(minkgw_types::TlsCryptoRuleSet {
                            min_tls_version: "TLS1_2".into(),
                            blocked_key_algorithms: blocked.iter().map(|s| s.to_string()).collect(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )
                .unwrap(),
            )
        };
        let pol_a = compile("enf-a", &[]);
        let pol_b = compile("enf-b", &["P-256"]);

        // (a) Stale snapshot (gen 1 < gen 2) must NOT roll back active_policy_key
        //     and must NOT evict policy-B's cached TLS channel.
        let client = ExtAuthzClient::with_timeout(Duration::from_millis(500));
        let mut snap_a = snapshot_with_backend(
            "ns",
            "auth",
            50051,
            Some("127.0.0.1:50051".parse().unwrap()),
            Some(BackendTlsEntry::Valid(Arc::clone(&btls))),
        );
        snap_a.tls_policy = Some(Arc::clone(&pol_a));
        snap_a.policy_generation = 1;
        let key_a = snap_a.backend_tls_policy_key();

        let mut snap_b = snapshot_with_backend(
            "ns",
            "auth",
            50051,
            Some("127.0.0.1:50051".parse().unwrap()),
            Some(BackendTlsEntry::Valid(Arc::clone(&btls))),
        );
        snap_b.tls_policy = Some(Arc::clone(&pol_b));
        snap_b.policy_generation = 2;
        let key_b = snap_b.backend_tls_policy_key();

        client.evict_superseded_policy_at(key_a, snap_a.policy_generation);
        client.evict_superseded_policy_at(key_b, snap_b.policy_generation);
        let cache_b = (
            "127.0.0.1:50051".parse().unwrap(),
            tls_fingerprint(Some(&btls), None, Some("enf-b"), None, false),
        );
        client.channels.insert(
            cache_b,
            CachedChannel {
                channel: Endpoint::from_static("http://auth").connect_lazy(),
                last_used: tokio::time::Instant::now(),
                is_tls: true,
                policy_key: key_b,
            },
        );
        // Directly invoke stale eviction AND check_with_deadline on stale snap_a.
        client.evict_superseded_policy_at(key_a, snap_a.policy_generation);
        assert_eq!(client.active_policy_key.load(Ordering::Acquire), key_b);
        assert_eq!(client.active_policy_generation.load(Ordering::Acquire), 2);
        assert!(client.channels.contains_key(&cache_b));

        let filter = ExternalAuthFilter {
            protocol: Arc::from("GRPC"),
            service_namespace: Arc::from("ns"),
            service_name: Arc::from("auth"),
            port: 50051,
            allow_all_request_headers: false,
            allowed_request_headers: Vec::new(),
            forward_body_max_size: 0,
            fail_closed_invalid: false,
        };
        let headers = TestHeaders(Vec::new());
        let input = base_input(&headers);
        let _ = client
            .check(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap_a,
                test_metrics(),
            )
            .await;
        assert_eq!(client.active_policy_key.load(Ordering::Acquire), key_b);
        assert!(client.channels.contains_key(&cache_b));

        // (b) A TLS dial started under policy A finishing after A -> B must NOT
        //     be inserted into `client.channels`.
        let mut srv_cfg =
            rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(lf_c.der().to_vec())],
                    PrivateKeyDer::from_pem_slice(lf_k.serialize_pem().as_bytes()).unwrap(),
                )
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = listener.local_addr().unwrap();
        let accepted = Arc::new(tokio::sync::Notify::new());
        let accepted_srv = Arc::clone(&accepted);
        let proceed = Arc::new(tokio::sync::Notify::new());
        let proceed_srv = Arc::clone(&proceed);
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            accepted_srv.notify_one();
            proceed_srv.notified().await;
            let tls_stream = acceptor.accept(sock).await.expect("TLS accept succeeds");
            // Keep the TLS/H2 session open until the client finishes setup.
            shutdown_srv.notified().await;
            drop(tls_stream);
        });

        let race_client = Arc::new(ExtAuthzClient::with_timeout(Duration::from_secs(5)));
        race_client.evict_superseded_policy_at(key_a, 1);
        let cache_a = (
            tls_addr,
            tls_fingerprint(Some(&btls), None, Some("enf-a"), None, false),
        );
        let dial_client = Arc::clone(&race_client);
        let dial_btls = Arc::clone(&btls);
        let dial_snap = ProxySnapshot {
            tls_policy: Some(Arc::clone(&pol_a)),
            ..ProxySnapshot::default()
        };
        let (dial_metrics, _dial_reg) = ProxyMetrics::isolated();
        let dial_task = tokio::spawn(async move {
            let filter = grpc_filter("auth", "auth", tls_addr.port(), &[]);
            let server = auth_server(&filter, Some(&dial_btls), &dial_snap);
            let dial = dial_client.dial(&server, tls_addr, cache_a, key_a, &dial_metrics, None);
            dial.await
        });

        accepted.notified().await;
        // Rotate A -> B while A's TLS handshake is blocked mid-flight.
        race_client.evict_superseded_policy_at(key_b, 2);
        proceed.notify_one();
        let dial_res = dial_task.await.unwrap();
        assert!(
            dial_res.is_ok(),
            "mid-flight policy-A dial must succeed to exercise insertion guard: {dial_res:?}"
        );
        shutdown.notify_one();
        let _ = srv_task.await;
        assert!(
            !race_client.channels.contains_key(&cache_a),
            "stale policy-A dial finishing after A -> B must not insert into self.channels"
        );
    }

    #[tokio::test]
    async fn channel_prune_is_ttl_only_and_preserves_fresh_rotated_channels() {
        let client = ExtAuthzClient::with_timeout(Duration::from_secs(1));
        let key_a = 111u64;
        let key_b = 222u64;
        client.evict_superseded_policy_at(key_b, 2);

        let now = tokio::time::Instant::now();
        let count = CHANNEL_PRUNE_THRESHOLD + 1;
        for i in 0..count {
            let addr: SocketAddr = format!("10.0.1.{}:50051", i + 1).parse().unwrap();
            client.channels.insert(
                (addr, key_b),
                CachedChannel {
                    channel: Endpoint::from_static("http://auth").connect_lazy(),
                    last_used: now,
                    is_tls: true,
                    policy_key: key_b,
                },
            );
        }
        // Also add one fresh TLS channel tagged with a third policy key to prove
        // pruning is strictly TTL-only (reintroducing a policy predicate would drop it).
        let key_c = 333u64;
        let fresh_other_policy_key = ("10.0.3.1:50051".parse().unwrap(), key_c);
        client.channels.insert(
            fresh_other_policy_key,
            CachedChannel {
                channel: Endpoint::from_static("http://auth").connect_lazy(),
                last_used: now,
                is_tls: true,
                policy_key: key_c,
            },
        );
        // Add one expired channel to prove pruning actually runs.
        let expired_key = ("10.0.2.1:50051".parse().unwrap(), key_b);
        client.channels.insert(
            expired_key,
            CachedChannel {
                channel: Endpoint::from_static("http://auth").connect_lazy(),
                last_used: now - CHANNEL_IDLE_TTL - Duration::from_secs(1),
                is_tls: true,
                policy_key: key_b,
            },
        );
        assert_eq!(client.channels.len(), count + 2);

        // Bind and immediately drop a local listener so the miss fails fast
        // without blocking after running the prune.
        let closed_addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let (test_metrics, _reg) = ProxyMetrics::isolated();
        let filter = grpc_filter("auth", "auth", closed_addr.port(), &[]);
        let snap = ProxySnapshot::default();
        let server = auth_server(&filter, None, &snap);
        let cache_key = (closed_addr, key_a);
        let dial = client.dial(&server, closed_addr, cache_key, key_a, &test_metrics, None);
        assert!(dial.await.is_err());

        assert!(
            !client.channels.contains_key(&expired_key),
            "expired channel must be pruned"
        );
        assert!(
            client.channels.contains_key(&fresh_other_policy_key),
            "fresh policy-C TLS channel must survive a TTL-only prune"
        );
        assert_eq!(
            client.channels.len(),
            count + 1,
            "all {count} fresh policy-B channels plus the fresh policy-C channel must survive a stale policy-A cache miss"
        );
    }

    #[tokio::test]
    async fn ext_authz_tls_timeout_counts_only_in_flight_tls_handshake() {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let valid_tls = BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("auth.timeout.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        }));
        let filter = grpc_filter("auth", "bridge", 9001, &[]);
        let hdrs = TestHeaders(Vec::new());
        let input = base_input(&hdrs);
        let (metrics, _reg) = ProxyMetrics::isolated();
        let client = ExtAuthzClient::new();

        // 1. Stalled TCP connect (drops SYNs) hitting 200ms deadline -> backend/timeout == 0.
        let unreachable = crate::connect::tests::Unreachable::start();
        let snap_unreach = snapshot_with_backend(
            "auth",
            "bridge",
            9001,
            Some(unreachable.addr),
            Some(valid_tls.clone()),
        );
        let decision = client
            .check_with_deadline(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap_unreach,
                &metrics,
                Some(clock::now() + Duration::from_millis(200)),
            )
            .await;
        assert!(matches!(decision, AuthDecision::Deny(r) if r.status == 504));
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            0,
            "stalled ext_authz TCP connect must NOT increment backend TLS timeout failure"
        );

        // 2. Silent TLS peer accepting TCP and never answering ServerHello -> backend/timeout == 1.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = listener.local_addr().unwrap();
        let _silent = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                sockets.push(sock);
            }
        });
        let snap_silent =
            snapshot_with_backend("auth", "bridge", 9001, Some(silent_addr), Some(valid_tls));
        let decision2 = client
            .check_with_deadline(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap_silent,
                &metrics,
                Some(clock::now() + Duration::from_millis(200)),
            )
            .await;
        assert!(matches!(decision2, AuthDecision::Deny(r) if r.status == 504));
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            1,
            "silent ext_authz TLS peer must increment backend TLS timeout failure exactly once"
        );

        // 3. Successful TLS (ALPN h2) followed by stalled HTTP/2 setup -> backend/timeout stays 1.
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["auth.timeout.local".to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let mut srv_cfg =
            rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls::pki_types::CertificateDer::from(
                        leaf_cert.der().to_vec(),
                    )],
                    rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
                )
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let h2_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let _h2_stall = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = h2_listener.accept().await {
                if let Ok(tls) = h2_acceptor.accept(sock).await {
                    held.push(tls);
                }
            }
        });
        let h2_tls = BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("auth.timeout.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        }));
        let snap_h2 = snapshot_with_backend("auth", "bridge", 9001, Some(h2_addr), Some(h2_tls));
        let decision3 = client
            .check_with_deadline(
                &filter,
                AuthPhase::PreRouting,
                &input,
                &snap_h2,
                &metrics,
                Some(clock::now() + Duration::from_millis(200)),
            )
            .await;
        assert!(matches!(decision3, AuthDecision::Deny(r) if r.status == 504));
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            1,
            "stalled HTTP/2 setup after successful TLS handshake must NOT increment backend TLS timeout failure"
        );
    }
}
