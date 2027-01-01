//! The upstream HTTP client: our own connector over Rama's TCP and TLS
//! connectors and its HTTP/1 and HTTP/2 client connections.
//!
//! One request does exactly this: take the [`UpstreamTarget`] the proxy
//! resolved, take an idle connection for that target from the target's shard
//! (or dial and handshake one), send, and return the connection when the
//! response body has been consumed. There is no adapter chain, no
//! per-request extension and no global pool lock. A connection
//! verified under one BackendTLSPolicy never serves another because the TLS
//! fingerprint is part of the shard key, and the HTTP version is pinned per
//! target (TLS ALPN included) so an HTTP/1 route never lands on an h2
//! connection.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use dashmap::DashMap;
use log::debug;
use prometheus::{IntCounter, IntCounterVec, Opts};
use rama::bytes::Buf;
use rama::error::BoxError;
use rama::extensions::{Extensions, ExtensionsRef};
use rama::http::body::{Frame, GuardedBody, SizeHint};
use rama::http::core::client::conn::{http1, http2};
use rama::http::io::upgrade::OnUpgrade;
use rama::http::layer::version_adapter::adapt_request_version;
use rama::http::{Body, Request, Response, StreamingBody, Version};
use rama::net::Protocol;
use rama::net::address::HostWithPort;
use rama::net::client::{
    ConnectRequest, ConnectionError, ConnectionErrorKind, ConnectorService,
    EstablishedClientConnection,
};
use rama::rt::Executor;
use rama::tcp::TcpStream;
use rama::tcp::client::TcpStreamConnector;
use rama::tcp::client::service::TcpConnector;
use rama::tls::rustls::client::client_root_certs;
use rama::tls::rustls::dep::tokio_rustls::TlsConnector;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

#[cfg(all(test, not(coverage)))]
use super::dp_model::Mutation;
use minkgw_dataplane_core::connect::ConnectLimit;
use minkgw_dataplane_core::h2::{UPSTREAM_H2_CONNECTION_WINDOW, UPSTREAM_H2_STREAM_WINDOW};
use minkgw_dataplane_core::router::{BackendTlsInfo, ClientIdentity, SnapshotSlot};
use minkgw_dataplane_core::tls::CachedBackendTlsConfig;
use minkgw_dataplane_core::tls_policy::{CompiledRuleSet, extract_tls_policy_rejection};

#[cfg(all(test, not(coverage)))]
pub(super) use tests::BudgetProbe;

/// Idle HTTP/1 upstream connections kept per pod across all targets. At 64 KiB of read buffer each this is 64 MiB
/// worst case, and a full budget evicts the oldest idle connection rather
/// than dropping a live one.
const MAX_IDLE_TOTAL: usize = 1024;
/// Idle HTTP/1 connections kept per target.
const MAX_IDLE_PER_TARGET: usize = 256;
/// How often a returning connection may make room for itself: once more after
/// another worker took the first place. Then it is dropped.
const MAX_EVICTIONS_PER_RETURN: usize = 2;
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// hyper grows the HTTP/1 read buffer to 400 KiB per connection; 64 KiB is
/// plenty for a response head and keeps 256 idle connections at 16 MiB.
/// 128 and 256 KiB were measured 2026-10-06: +3 % and +6 % on 1 MiB bodies
/// for about +95 and +200 MiB per pod, because an idle connection keeps the
/// buffer it grew while carrying a large body.
const H1_CLIENT_MAX_BUF: usize = 64 * 1024;
/// Streams a gRPC or h2c backend may have in flight on one connection.
const H2_MAX_CONCURRENT_STREAMS: u32 = 200;
const H2_KEEPALIVE: Duration = Duration::from_secs(30);
/// Multiplexed connections per HTTP/2 target. One connection serialises
/// every stream through one socket and one driver task; a small set spreads
/// the load the way a pool of HTTP/1 connections does.
const H2_CONNS_PER_TARGET: usize = 32;
/// How long an HTTP/2 target keeps its connections without a request. This is
/// what closes them once no config names the target any more. Longer than for
/// HTTP/1 because every request dials until the target's set is full again.
const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// How often idle connections nobody asks for any more are evicted, so a
/// target that stopped receiving traffic does not hold the pod's idle budget.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Where a request goes and under what identity, set by the proxy service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UpstreamTarget {
    pub addr: SocketAddr,
    pub tls: bool,
    /// Fingerprint of the TLS verification parameters and client identity;
    /// zero for plaintext.
    pub tls_key: u64,
    /// The backend speaks HTTP/2 (gRPC, h2c): one multiplexed connection.
    pub h2: bool,
}

/// Dials upstreams with TCP_NODELAY. Rama's
/// default connector leaves Nagle on, which stalls request/response bodies
/// written in two segments behind delayed ACKs.
#[derive(Debug, Clone, Default)]
struct NoDelayConnector;

impl TcpStreamConnector for NoDelayConnector {
    type Error = std::io::Error;

    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream.into())
    }
}

/// How often the policy watcher checks for a rotated `backend_tls_policy_key`
/// so superseded idle HTTP/2 and HTTP/1 connections close promptly (< 1s)
/// even when no new requests arrive.
const POLICY_CHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Bound on cached per-target [`CachedBackendTlsConfig`] entries.
const TLS_CONFIG_CACHE_LIMIT: usize = 256;

/// Error returned when a backend TLS dial fails due to crypto policy
/// (`cert_blocked`, blocked SPKI, invalid SNI, or `client_identity_withheld`).
#[derive(Debug, Clone)]
pub struct TlsPolicyError(pub String);

impl std::fmt::Display for TlsPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsPolicyError {}

/// Verification mode for an outbound TLS dial in [`Upstream`].
#[derive(Debug, Clone)]
pub enum UpstreamTlsMode {
    BackendPolicy(Arc<BackendTlsInfo>),
    Unverified,
    DefaultRoots,
}

/// Per-request TLS dial specification inserted into `req.extensions()` when
/// `target.tls` is `true` and read only when establishing a new connection.
#[derive(Debug, Clone)]
pub struct UpstreamTlsRequest {
    pub server_name: String,
    pub mode: UpstreamTlsMode,
    pub client_identity: Option<Arc<ClientIdentity>>,
    pub enforce: Option<Arc<CompiledRuleSet>>,
    pub audit: Option<Arc<CompiledRuleSet>>,
    pub enforce_epoch: Option<Arc<minkgw_dataplane_core::tls_compliance::StalePolicyEpoch>>,
    pub policy_key: u64,
    pub backend_service: Option<Arc<str>>,
    pub backend_port: Option<u16>,
}

impl rama::extensions::Extension for UpstreamTlsRequest {}

/// Wraps a `tokio_rustls::client::TlsStream` with Rama's `ExtensionsRef` and an
/// optional backend `StalePolicyGuard` held for the exact socket lifetime.
struct UpstreamTlsIo<S>(
    S,
    Extensions,
    #[allow(dead_code)] Option<minkgw_dataplane_core::tls_compliance::StalePolicyGuard>,
);

impl<S> ExtensionsRef for UpstreamTlsIo<S> {
    fn extensions(&self) -> &Extensions {
        &self.1
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UpstreamTlsIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UpstreamTlsIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

enum Sender {
    H1(tokio::sync::Mutex<http1::SendRequest<Body>>),
    H2(http2::SendRequest<Body>),
}

/// One established upstream connection.
struct Conn {
    sender: Sender,
    version: Version,
    /// Set by the connection driver when the connection ends and by a send
    /// that failed; a broken connection is never handed out again.
    broken: Arc<AtomicBool>,
    exchange: Arc<Exchange>,
    /// Backend TLS policy key under which this connection was established
    /// (`0` for plaintext or when no enforce policy / cert_blocked applies).
    policy_key: u64,
}

/// Which bodies of an HTTP/1 connection's current exchange have been carried
/// to their end. Until both have, another request must not get the connection.
#[derive(Default)]
struct Exchange {
    request: AtomicBool,
    response: AtomicBool,
}

impl Exchange {
    fn begin(&self) {
        self.request.store(false, Ordering::Release);
        self.response.store(false, Ordering::Release);
    }

    fn complete(&self) -> bool {
        self.request.load(Ordering::Acquire) && self.response.load(Ordering::Acquire)
    }
}

impl Conn {
    /// Marked broken, or closed by the peer (an upstream `Connection: close`
    /// lands here before the driver task has observed the end).
    fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
            || match &self.sender {
                Sender::H1(sender) => sender.try_lock().is_ok_and(|s| s.is_closed()),
                Sender::H2(sender) => sender.is_closed(),
            }
    }

    /// Whether an HTTP/1 connection can take a request now. It cannot while its
    /// driver is still busy with the last exchange.
    fn ready(&self) -> bool {
        match &self.sender {
            Sender::H1(sender) => sender.try_lock().is_ok_and(|s| s.is_ready()),
            Sender::H2(_) => false,
        }
    }

    fn mark_broken(&self) {
        self.broken.store(true, Ordering::Relaxed);
    }
}

fn count(events: &IntCounterVec, name: &str) {
    events.with_label_values(&[name]).inc();
}

struct Idle {
    conn: Arc<Conn>,
    since: Instant,
}

/// Idle HTTP/1 connections, one shard per target.
struct Pool {
    shards: DashMap<UpstreamTarget, VecDeque<Idle>>,
    /// Places taken in the pod's budget, see [`Pool::reserve`].
    idle_total: AtomicUsize,
    /// Shared active backend TLS policy key so `Pool::put` drops late returns
    /// of superseded TLS connections instead of re-pooling them.
    active_policy_key: Arc<AtomicU64>,
    /// `proxy_upstream_pool_events_total{event}`: every decision the pool
    /// takes, so connection churn is visible on :9090 instead of in `ss`.
    events: IntCounterVec,
    /// The per-request events, resolved once.
    reuse: IntCounter,
    returned: IntCounter,
    h2_reuse: IntCounter,
}

impl Pool {
    fn new(active_policy_key: Arc<AtomicU64>) -> Self {
        let events = IntCounterVec::new(
            Opts::new(
                "proxy_upstream_pool_events_total",
                "Upstream connection pool decisions by event",
            ),
            &["event"],
        )
        .expect("static metric definition");
        // A second Upstream in one process (tests) shares the registry; the
        // counters still work unregistered.
        let _ = prometheus::register(Box::new(events.clone()));
        Self {
            shards: DashMap::new(),
            idle_total: AtomicUsize::new(0),
            active_policy_key,
            reuse: events.with_label_values(&["reuse"]),
            returned: events.with_label_values(&["returned"]),
            h2_reuse: events.with_label_values(&["h2_reuse"]),
            events,
        }
    }

    fn event(&self, name: &str) {
        count(&self.events, name);
    }

    /// A healthy, unexpired idle connection for `target` that can take a
    /// request without waiting, if any.
    #[cfg(test)]
    fn take(&self, target: &UpstreamTarget) -> Option<Arc<Conn>> {
        self.take_with_policy(target, 0)
    }

    /// A healthy, unexpired idle connection for `target` matching
    /// `expected_policy_key` (for TLS targets) that can take a request without
    /// waiting, if any.
    fn take_with_policy(
        &self,
        target: &UpstreamTarget,
        expected_policy_key: u64,
    ) -> Option<Arc<Conn>> {
        let Some(mut shard) = self.shards.get_mut(target) else {
            self.event("miss_no_shard");
            return None;
        };
        while let Some(idle) = shard.pop_front() {
            self.idle_total.fetch_sub(1, Ordering::Relaxed);
            if target.tls && idle.conn.policy_key != expected_policy_key {
                self.event("policy_retired");
            } else if idle.since.elapsed() >= IDLE_TIMEOUT {
                self.event("idle_expired");
            } else if idle.conn.broken() {
                self.event("idle_broken");
            } else if !idle.conn.ready() {
                self.event("idle_not_ready");
            } else {
                self.reuse.inc();
                return Some(idle.conn);
            }
        }
        self.event("miss_empty");
        None
    }

    /// Drop idle TLS connections established under a superseded policy key.
    fn evict_superseded_policy(&self, active_policy_key: u64) -> usize {
        let mut evicted = 0;
        self.shards.retain(|target, shard| {
            if target.tls {
                let before = shard.len();
                shard.retain(|idle| idle.conn.policy_key == active_policy_key);
                evicted += before - shard.len();
            }
            !shard.is_empty()
        });
        if evicted > 0 {
            self.idle_total.fetch_sub(evicted, Ordering::Relaxed);
            self.events
                .with_label_values(&["policy_retired"])
                .inc_by(evicted as u64);
        }
        evicted
    }

    /// Drop idle connections older than `max_age` from every shard and
    /// forget empty shards. `take` only evicts from the shard it is asked
    /// for, so without this a target that stopped receiving traffic would
    /// keep its expired connections counted against the pod's budget.
    fn evict_idle_older_than(&self, max_age: Duration) -> usize {
        let mut evicted = 0;
        self.shards.retain(|_, shard| {
            let before = shard.len();
            shard.retain(|idle| idle.since.elapsed() < max_age);
            evicted += before - shard.len();
            !shard.is_empty()
        });
        if evicted > 0 {
            self.idle_total.fetch_sub(evicted, Ordering::Relaxed);
            self.events
                .with_label_values(&["idle_expired"])
                .inc_by(evicted as u64);
        }
        evicted
    }

    /// Drop the idle connection that has waited longest, whichever target
    /// it belongs to. Runs only when the pod's budget is full, so a
    /// connection that just finished a request displaces a stale one.
    fn evict_oldest(&self) -> bool {
        let oldest = self
            .shards
            .iter()
            .filter_map(|shard| shard.front().map(|idle| (idle.since, *shard.key())))
            .min_by_key(|(since, _)| *since)
            .map(|(_, key)| key);
        let Some(key) = oldest else { return false };
        let Some(mut shard) = self.shards.get_mut(&key) else {
            return false;
        };
        if shard.pop_front().is_none() {
            return false;
        }
        self.idle_total.fetch_sub(1, Ordering::Relaxed);
        self.event("evicted_oldest");
        true
    }

    /// Take one place in the pod's budget, unless it is full. Places are taken
    /// before a connection is inserted and given back after it is removed, so
    /// the idle connections never exceed the budget.
    fn reserve(&self) -> bool {
        #[cfg(all(test, not(coverage)))]
        if Mutation::ReserveAfterInsert.is_active() {
            return self.idle_total.load(Ordering::Relaxed) < MAX_IDLE_TOTAL;
        }
        self.idle_total
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |total| {
                (total < MAX_IDLE_TOTAL).then_some(total + 1)
            })
            .is_ok()
    }

    /// Whether `target` has all the unexpired idle connections it may keep.
    fn target_full(&self, target: &UpstreamTarget) -> bool {
        self.shards.get(target).is_some_and(|shard| {
            shard.len() >= MAX_IDLE_PER_TARGET
                && shard
                    .front()
                    .is_some_and(|oldest| oldest.since.elapsed() < IDLE_TIMEOUT)
        })
    }

    /// Return a connection; when the pod's budget is full the oldest idle
    /// connection makes room, and a full target drops it.
    fn put(&self, target: UpstreamTarget, conn: Arc<Conn>) {
        if target.tls && conn.policy_key != self.active_policy_key.load(Ordering::Acquire) {
            self.event("return_dropped_policy_retired");
            return;
        }
        let mut evictions = 0;
        while !self.reserve() {
            // Nobody else's connection should go for one that is dropped below.
            if self.target_full(&target) {
                self.event("return_dropped_target_full");
                return;
            }
            if evictions == MAX_EVICTIONS_PER_RETURN
                || (self.evict_idle_older_than(IDLE_TIMEOUT) == 0 && !self.evict_oldest())
            {
                self.event("return_dropped_pod_full");
                return;
            }
            evictions += 1;
            // Another worker may take the freed place first, hence the loop.
            #[cfg(all(test, not(coverage)))]
            {
                minkgw_model_check::race::checkpoint("evicted");
                if Mutation::KeepEvictedPlace.is_active() {
                    self.idle_total.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                if Mutation::EvictOnce.is_active() {
                    if self.reserve() {
                        break;
                    }
                    return;
                }
            }
        }
        #[cfg(all(test, not(coverage)))]
        {
            minkgw_model_check::race::checkpoint("admitted");
            if Mutation::ReserveAfterInsert.is_active() {
                self.idle_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut shard = self.shards.entry(target).or_default();
        if target.tls && conn.policy_key != self.active_policy_key.load(Ordering::Acquire) {
            drop(shard);
            self.idle_total.fetch_sub(1, Ordering::Relaxed);
            self.event("return_dropped_policy_retired");
            return;
        }
        if shard.len() >= MAX_IDLE_PER_TARGET {
            drop(shard);
            #[cfg(all(test, not(coverage)))]
            if Mutation::LeakRejectedPlace.is_active() {
                return;
            }
            self.idle_total.fetch_sub(1, Ordering::Relaxed);
            self.event("return_dropped_target_full");
            return;
        }
        shard.push_back(Idle {
            conn,
            since: Instant::now(),
        });
        drop(shard);
        self.returned.inc();
    }
}

/// Whether a request failed only because its HTTP/2 stream was reset, by the
/// backend or because the upload failed. The connection and its other streams
/// go on.
fn only_stream_reset(e: &rama::http::core::Error) -> bool {
    std::error::Error::source(e)
        .and_then(|cause| cause.downcast_ref::<rama::http::core::h2::Error>())
        .is_some_and(rama::http::core::h2::Error::is_reset)
}

/// A connection on loan for one request. Returns to the pool on drop, which
/// the response body's guard delays until the body has been consumed. If the
/// body was abandoned, or the request's is still being sent, the connection is
/// not reused.
struct Lease {
    conn: Arc<Conn>,
    target: UpstreamTarget,
    pool: Arc<Pool>,
    /// Set once an HTTP/1 response has arrived that is not an upgrade.
    reusable: AtomicBool,
}

impl Lease {
    /// Send `req` over the leased connection. The response's body holds the
    /// lease from then on.
    async fn send(self, mut req: Request) -> Result<Response, BoxError> {
        let conn = &self.conn;
        adapt_request_version(&mut req, conn.version)?;

        let sent = match &conn.sender {
            Sender::H1(sender) => {
                let req = if req.body().is_end_stream() {
                    conn.exchange.request.store(true, Ordering::Release);
                    req
                } else {
                    req.map(|body| {
                        Body::new(TrackedBody::new(body, &conn.exchange, |e| &e.request))
                    })
                };
                let mut sender = sender.lock().await;
                match sender.ready().await {
                    Ok(()) => sender.send_request(req).await,
                    Err(e) => Err(e),
                }
            }
            Sender::H2(sender) => {
                let mut sender = sender.clone();
                match sender.ready().await {
                    Ok(()) => sender.send_request(req).await,
                    Err(e) => Err(e),
                }
            }
        };
        let resp = match sent {
            Ok(resp) => resp,
            Err(e) => {
                if !only_stream_reset(&e) {
                    conn.mark_broken();
                }
                self.pool.event("send_failed");
                return Err(e.into());
            }
        };
        // An upgraded HTTP/1 connection belongs to the two byte streams now.
        if matches!(conn.sender, Sender::H1(_)) && !resp.extensions().contains::<OnUpgrade>() {
            self.reusable.store(true, Ordering::Relaxed);
        }
        Ok(resp.map(|body| {
            let body = TrackedBody::new(body, &self.conn.exchange, |e| &e.response);
            Body::new(GuardedBody::new(body, self))
        }))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.reusable.load(Ordering::Relaxed) {
            self.pool.event("return_skipped_not_reusable");
        } else if !self.conn.exchange.complete() {
            self.pool.event("return_skipped_incomplete");
        } else if self.conn.broken() {
            self.pool.event("return_skipped_broken");
        } else {
            self.pool.put(self.target, Arc::clone(&self.conn));
        }
    }
}

/// Marks one body of an [`Exchange`] as complete once `inner` has ended. An
/// HTTP/1 connection may drop a body right after its last frame, without
/// polling it for the end.
struct TrackedBody<B> {
    inner: B,
    /// What is left of a body of known length. After that many bytes the client
    /// has sent the whole request, also if `inner` does not report its end yet:
    /// over HTTP/2 that may take another frame.
    remaining: Option<u64>,
    exchange: Arc<Exchange>,
    half: fn(&Exchange) -> &AtomicBool,
}

impl<B: StreamingBody> TrackedBody<B> {
    fn new(inner: B, exchange: &Arc<Exchange>, half: fn(&Exchange) -> &AtomicBool) -> Self {
        let tracked = Self {
            remaining: inner.size_hint().exact(),
            inner,
            exchange: Arc::clone(exchange),
            half,
        };
        if tracked.ended() {
            tracked.complete();
        }
        tracked
    }

    fn ended(&self) -> bool {
        self.remaining == Some(0) || self.inner.is_end_stream()
    }

    fn complete(&self) {
        (self.half)(&self.exchange).store(true, Ordering::Release);
    }
}

impl<B: StreamingBody + Unpin> StreamingBody for TrackedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        let complete = match &polled {
            Poll::Ready(None) => true,
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(left), Some(data)) = (&mut self.remaining, frame.data_ref()) {
                    *left = left.saturating_sub(data.remaining() as u64);
                }
                frame.is_trailers() || self.ended()
            }
            Poll::Ready(Some(Err(_))) | Poll::Pending => false,
        };
        if complete {
            self.complete();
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

/// Complete the HTTP handshake over `io` and spawn the driver of the
/// connection. `events` counts how it ends.
async fn handshake<S>(
    io: S,
    h2: bool,
    exec: &Executor,
    events: &IntCounterVec,
    policy_key: u64,
) -> Result<Arc<Conn>, BoxError>
where
    S: AsyncRead + AsyncWrite + ExtensionsRef + Send + Unpin + 'static,
{
    let broken = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&broken);
    let events = events.clone();
    let (sender, version) = if h2 {
        let mut builder = http2::Builder::new(exec.clone());
        builder.set_initial_stream_window_size(UPSTREAM_H2_STREAM_WINDOW);
        builder.set_initial_connection_window_size(UPSTREAM_H2_CONNECTION_WINDOW);
        builder.set_max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
        builder.set_keep_alive_interval(H2_KEEPALIVE);
        let (sender, conn) = builder.handshake(io).await?;
        exec.spawn_task(async move {
            match conn.await {
                Ok(()) => count(&events, "h2_conn_ended"),
                Err(e) => {
                    debug!("upstream h2 connection ended: {e}");
                    count(&events, "h2_conn_error");
                }
            }
            flag.store(true, Ordering::Relaxed);
        });
        (Sender::H2(sender), Version::HTTP_2)
    } else {
        let mut builder = http1::Builder::new();
        builder.try_set_max_buf_size(H1_CLIENT_MAX_BUF)?;
        let (sender, conn) = builder.handshake(io).await?;
        let conn = conn.with_upgrades();
        exec.spawn_task(async move {
            match conn.await {
                Ok(()) => count(&events, "h1_conn_ended"),
                Err(e) => {
                    debug!("upstream h1 connection ended: {e}");
                    count(&events, "h1_conn_error");
                }
            }
            flag.store(true, Ordering::Relaxed);
        });
        let sender = Sender::H1(tokio::sync::Mutex::new(sender));
        (sender, Version::HTTP_11)
    };
    Ok(Arc::new(Conn {
        sender,
        version,
        broken,
        exchange: Arc::default(),
        policy_key,
    }))
}

/// The multiplexed connections of one HTTP/2 target.
struct H2Set {
    conns: Vec<Arc<Conn>>,
    /// Whether a request has asked for the target since the last sweep. A flag,
    /// so that requests need not read the clock.
    asked: AtomicBool,
    /// The last sweep that found `asked` set, or the creation of the set.
    idle_since: Instant,
    /// Policy key under which connections in this set were established.
    policy_key: u64,
}

impl H2Set {
    fn new(policy_key: u64) -> Self {
        Self {
            conns: Vec::new(),
            asked: AtomicBool::new(false),
            idle_since: Instant::now(),
            policy_key,
        }
    }

    fn mark_asked(&self) {
        if !self.asked.load(Ordering::Relaxed) {
            self.asked.store(true, Ordering::Relaxed);
        }
    }
}

type H2Sets = DashMap<UpstreamTarget, H2Set>;

/// Drop broken connections, and those of targets without a request for
/// [`H2_IDLE_TIMEOUT`] unless a stream uses them. Forget empty sets. The driver
/// closes a connection when its last sender is gone.
#[cfg(test)]
fn evict_unused_h2(sets: &H2Sets, events: &IntCounterVec) {
    evict_unused_h2_with_policy(sets, events, 0);
}

fn evict_unused_h2_with_policy(sets: &H2Sets, events: &IntCounterVec, active_policy_key: u64) {
    sets.retain(|target, set| {
        set.conns.retain(|conn| !conn.broken());
        if target.tls && set.policy_key != active_policy_key {
            let before = set.conns.len();
            set.conns.retain(|conn| Arc::strong_count(conn) > 1);
            events
                .with_label_values(&["h2_policy_retired"])
                .inc_by((before - set.conns.len()) as u64);
        } else if std::mem::take(set.asked.get_mut()) {
            set.idle_since = Instant::now();
        } else if set.idle_since.elapsed() >= H2_IDLE_TIMEOUT {
            let before = set.conns.len();
            // Every stream's lease holds the connection too. No new lease can
            // appear: `sets` locks this one.
            set.conns.retain(|conn| Arc::strong_count(conn) > 1);
            events
                .with_label_values(&["h2_idle_expired"])
                .inc_by((before - set.conns.len()) as u64);
        }
        !set.conns.is_empty()
    });
}

/// Immediately retire idle TLS HTTP/2 connections whose policy key does not
/// match `active_policy_key`, while keeping any connection with an active
/// `Lease`/`GuardedBody` (`Arc::strong_count(conn) > 1`) alive. Returns `true`
/// if any superseded connection is still held open by an active stream.
fn retire_superseded_h2(sets: &H2Sets, events: &IntCounterVec, active_policy_key: u64) -> bool {
    let mut still_draining = false;
    sets.retain(|target, set| {
        set.conns.retain(|conn| !conn.broken());
        if target.tls && set.policy_key != active_policy_key {
            let before = set.conns.len();
            set.conns.retain(|conn| Arc::strong_count(conn) > 1);
            let removed = before - set.conns.len();
            if removed > 0 {
                events
                    .with_label_values(&["h2_policy_retired"])
                    .inc_by(removed as u64);
            }
            if !set.conns.is_empty() {
                still_draining = true;
            }
        }
        !set.conns.is_empty()
    });
    still_draining
}

type TcpDialer = TcpConnector<NoDelayConnector>;

pub struct Upstream {
    tcp: TcpDialer,
    tls_configs: Arc<DashMap<(u64, bool), CachedBackendTlsConfig>>,
    active_policy_key: Arc<AtomicU64>,
    active_policy_generation: Arc<AtomicU64>,
    policy_transition_lock: Arc<std::sync::Mutex<()>>,
    has_superseded_h2: Arc<AtomicBool>,
    #[cfg(test)]
    sync_policy_scans: AtomicUsize,
    connect_limit: ConnectLimit,
    exec: Executor,
    pool: Arc<Pool>,
    /// Multiplexed HTTP/2 connections per target, used round-robin. A full
    /// set is only read; it is written when it fills or loses a connection.
    h2: Arc<H2Sets>,
    h2_next: AtomicUsize,
    compliance: Option<Arc<minkgw_dataplane_core::tls_compliance::TlsComplianceRecorder>>,
}

impl Upstream {
    #[cfg(test)]
    pub fn new(exec: Executor) -> Self {
        Self::new_inner(exec, None, None)
    }

    /// Build an `Upstream` that watches `snapshot` for backend TLS policy
    /// key changes and promptly retires superseded idle HTTP/2 and HTTP/1
    /// connections without waiting for `H2_IDLE_TIMEOUT`.
    #[cfg(test)]
    pub fn new_with_snapshot(exec: Executor, snapshot: SnapshotSlot) -> Self {
        Self::new_inner(exec, Some(snapshot), None)
    }

    /// Build an `Upstream` with optional `snapshot` policy watching and
    /// optional MIP-0002 compliance telemetry recording.
    pub fn new_with_snapshot_and_compliance(
        exec: Executor,
        snapshot: SnapshotSlot,
        compliance: Option<Arc<minkgw_dataplane_core::tls_compliance::TlsComplianceRecorder>>,
    ) -> Self {
        Self::new_inner(exec, Some(snapshot), compliance)
    }

    fn new_inner(
        exec: Executor,
        snapshot: Option<SnapshotSlot>,
        compliance: Option<Arc<minkgw_dataplane_core::tls_compliance::TlsComplianceRecorder>>,
    ) -> Self {
        let tcp = TcpConnector::new().with_connector(NoDelayConnector);
        let (initial_policy_key, initial_policy_gen) = snapshot.as_ref().map_or((0, 0), |s| {
            let snap = s.load();
            (snap.backend_tls_policy_key(), snap.policy_generation)
        });
        let tls_configs = Arc::new(DashMap::new());
        let active_policy_key = Arc::new(AtomicU64::new(initial_policy_key));
        let active_policy_generation = Arc::new(AtomicU64::new(initial_policy_gen));
        let policy_transition_lock = Arc::new(std::sync::Mutex::new(()));
        let has_superseded_h2 = Arc::new(AtomicBool::new(false));
        let pool = Arc::new(Pool::new(Arc::clone(&active_policy_key)));
        let h2 = Arc::new(H2Sets::new());
        {
            let (sweeper, h2_sets, policy_key) = (
                Arc::clone(&pool),
                Arc::clone(&h2),
                Arc::clone(&active_policy_key),
            );
            exec.spawn_task(async move {
                let mut tick = tokio::time::interval(SWEEP_INTERVAL);
                loop {
                    tick.tick().await;
                    sweeper.evict_idle_older_than(IDLE_TIMEOUT);
                    evict_unused_h2_with_policy(
                        &h2_sets,
                        &sweeper.events,
                        policy_key.load(Ordering::Relaxed),
                    );
                }
            });
        }
        if let Some(slot) = snapshot {
            let pool = Arc::clone(&pool);
            let h2_sets = Arc::clone(&h2);
            let tls_configs = Arc::clone(&tls_configs);
            let active_key = Arc::clone(&active_policy_key);
            let active_gen = Arc::clone(&active_policy_generation);
            let transition_lock = Arc::clone(&policy_transition_lock);
            let draining = Arc::clone(&has_superseded_h2);
            exec.spawn_task(async move {
                let mut tick = tokio::time::interval(POLICY_CHECK_INTERVAL);
                loop {
                    tick.tick().await;
                    let s = slot.load();
                    let key = s.backend_tls_policy_key();
                    let pol_gen = s.policy_generation;
                    let prev = active_key.load(Ordering::Relaxed);
                    let prev_gen = active_gen.load(Ordering::Relaxed);
                    if (key != prev && !(pol_gen != 0 && prev_gen != 0 && pol_gen < prev_gen))
                        || draining.load(Ordering::Relaxed)
                    {
                        retire_policy_state(
                            key,
                            pol_gen,
                            &active_key,
                            &active_gen,
                            &transition_lock,
                            &draining,
                            &pool,
                            &h2_sets,
                            &tls_configs,
                        );
                    }
                }
            });
        }
        Self {
            tcp,
            tls_configs,
            active_policy_key,
            active_policy_generation,
            policy_transition_lock,
            has_superseded_h2,
            #[cfg(test)]
            sync_policy_scans: AtomicUsize::new(0),
            connect_limit: ConnectLimit::from_env(),
            exec,
            pool,
            h2,
            h2_next: AtomicUsize::new(0),
            compliance,
        }
    }

    /// Synchronize the active backend TLS policy key on the request path,
    /// ignoring stale snapshots whose non-zero `generation` is older than the
    /// currently applied generation so in-flight requests cannot roll
    /// `active_policy_key` backwards. Single relaxed load when unchanged;
    /// immediately retires superseded idle HTTP/1 and HTTP/2 connections when
    /// rotated. Follow-up draining scans for in-flight superseded HTTP/2
    /// streams are handled solely by the background policy watcher.
    #[inline]
    pub fn sync_policy_at(&self, policy_key: u64, generation: u64) {
        let cur_key = self.active_policy_key.load(Ordering::Relaxed);
        let cur_gen = self.active_policy_generation.load(Ordering::Relaxed);
        if cur_key == policy_key && (generation == 0 || cur_gen >= generation) {
            return;
        }
        if generation != 0 && cur_gen != 0 && generation < cur_gen {
            return;
        }
        let changed = retire_policy_state(
            policy_key,
            generation,
            &self.active_policy_key,
            &self.active_policy_generation,
            &self.policy_transition_lock,
            &self.has_superseded_h2,
            &self.pool,
            &self.h2,
            &self.tls_configs,
        );
        #[cfg(test)]
        if changed {
            self.sync_policy_scans.fetch_add(1, Ordering::Relaxed);
        }
        #[cfg(not(test))]
        let _ = changed;
    }

    fn resolve_tls_config(
        &self,
        target: UpstreamTarget,
        tls_req: &UpstreamTlsRequest,
    ) -> Result<(ServerName<'static>, CachedBackendTlsConfig), BoxError> {
        let server_name = if tls_req.server_name.is_empty() {
            ServerName::from(target.addr.ip())
        } else {
            ServerName::try_from(tls_req.server_name.clone()).map_err(|e| {
                Box::new(TlsPolicyError(format!(
                    "invalid TLS server name '{}': {e}",
                    tls_req.server_name
                ))) as BoxError
            })?
        };
        let cache_key = (target.tls_key, target.h2);
        if let Some(existing) = self.tls_configs.get(&cache_key) {
            return Ok((server_name, existing.value().clone()));
        }
        let alpn = if target.h2 {
            vec![b"h2".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let enforce = tls_req.enforce.as_ref();
        let audit = tls_req.audit.as_ref();
        let recorder = self.compliance.as_ref();
        let client_id = tls_req.client_identity.as_deref();
        let built = match &tls_req.mode {
            UpstreamTlsMode::BackendPolicy(info) => {
                minkgw_dataplane_core::tls::build_backend_tls_client_config_for_policy_with_audit(
                    info, client_id, enforce, audit, recorder,
                )
                .map(|cfg| cfg.with_alpn(alpn))
            }
            UpstreamTlsMode::Unverified => {
                minkgw_dataplane_core::tls::build_unverified_backend_tls_client_config_with_audit(
                    client_id, enforce, audit, recorder, alpn,
                )
            }
            UpstreamTlsMode::DefaultRoots => {
                let roots = client_root_certs();
                minkgw_dataplane_core::tls::build_verified_roots_backend_tls_client_config_with_audit(
                    &roots, client_id, enforce, audit, recorder, alpn,
                )
            }
        }
        .map_err(|e| {
            if let Some(rec) = self.compliance.as_ref() {
                minkgw_dataplane_core::tls_compliance::record_backend_config_build_failure(
                    rec,
                    &e,
                    tls_req.backend_service.as_deref(),
                    tls_req.backend_port,
                    (!tls_req.server_name.is_empty()).then_some(tls_req.server_name.as_str()),
                );
            }
            Box::new(TlsPolicyError(e.to_string())) as BoxError
        })?;
        if self.tls_configs.len() >= TLS_CONFIG_CACHE_LIMIT {
            self.tls_configs.clear();
        }
        self.tls_configs.insert(cache_key, built.clone());
        Ok((server_name, built))
    }

    /// Dial `target` and complete the handshake for the target's protocol, all
    /// within the [`ConnectLimit`].
    async fn connect(
        &self,
        req: &Request,
        target: UpstreamTarget,
        policy_key: u64,
    ) -> Result<Arc<Conn>, BoxError> {
        let extensions = req.extensions().fork();
        let (tls_spec, tls_req_meta) = if target.tls {
            let tls_req = extensions
                .get_ref::<UpstreamTlsRequest>()
                .cloned()
                .ok_or_else(|| {
                    Box::new(TlsPolicyError(
                        "missing UpstreamTlsRequest for TLS upstream target".to_string(),
                    )) as BoxError
                })?;
            // Resolve and enforce policy (`cert_blocked`, SPKI, invalid SNI)
            // BEFORE dialing TCP.
            let spec = self.resolve_tls_config(target, &tls_req)?;
            (Some(spec), Some(tls_req))
        } else {
            (None, None)
        };
        let is_tls = tls_spec.is_some();
        let enforce_for_err = tls_req_meta.as_ref().and_then(|r| r.enforce.clone());
        let tls_phase = is_tls.then(minkgw_dataplane_core::tls_compliance::TlsHandshakePhase::new);
        let tls_phase_dial = tls_phase.clone();
        let compliance = self.compliance.clone();

        let connect_req =
            ConnectRequest::new_with_extensions(HostWithPort::from(target.addr), extensions)
                .with_application_protocol(if target.tls {
                    Protocol::HTTPS
                } else {
                    Protocol::HTTP
                });
        self.pool.event("dial");
        let dial = async {
            let EstablishedClientConnection { conn: tcp, .. } =
                self.tcp.connect(connect_req).await?;
            match tls_spec {
                Some((server_name, cached)) => {
                    let (client_cfg, withheld) = cached.for_dial();
                    let connector = TlsConnector::from(client_cfg);
                    if let Some(phase) = tls_phase_dial.as_ref() {
                        phase.enter_tls();
                    }
                    let connect_res = connector.connect(server_name, tcp).await;
                    if let Some(phase) = tls_phase_dial.as_ref() {
                        phase.exit_tls();
                    }
                    let tls_stream = match connect_res {
                        Ok(s) => s,
                        Err(e) => {
                            if let Some(rec) = compliance.as_ref() {
                                let reason =
                                    minkgw_dataplane_core::tls_compliance::attribute_backend_handshake_error(
                                        &e,
                                        tls_req_meta
                                            .as_ref()
                                            .and_then(|r| r.enforce.as_deref()),
                                    );
                                rec.record_handshake_failure(
                                    minkgw_dataplane_core::tls_compliance::TlsDirection::Backend,
                                    reason,
                                );
                            }
                            return if let Some(reason) = extract_tls_policy_rejection(&e) {
                                Err(Box::new(TlsPolicyError(reason)) as BoxError)
                            } else {
                                Err(ConnectionError::application(e, ConnectionErrorKind::Other)
                                    .into())
                            };
                        }
                    };
                    if let Some(flag) = withheld
                        && flag.load(Ordering::Acquire)
                    {
                        if let Some(rec) = compliance.as_ref() {
                            rec.record_handshake_failure(
                                minkgw_dataplane_core::tls_compliance::TlsDirection::Backend,
                                minkgw_dataplane_core::tls_compliance::FailureReason::SignatureScheme,
                            );
                        }
                        drop(tls_stream);
                        return Err(Box::new(TlsPolicyError(
                            "Gateway backend client identity withheld by TLS crypto policy; refusing connection before sending request bytes".to_string(),
                        )) as BoxError);
                    }
                    let stale_guard = compliance.as_ref().map(|rec| {
                        let conn = tls_stream.get_ref().1;
                        let ver = conn.protocol_version();
                        let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
                        let cs = conn.negotiated_cipher_suite().map(|c| c.suite());
                        rec.record_handshake_success_opt(
                            minkgw_dataplane_core::tls_compliance::TlsDirection::Backend,
                            ver,
                            kx,
                            cs,
                        );
                        if let Some(req_meta) = tls_req_meta.as_ref()
                            && let Some(audit) = req_meta.audit.as_deref()
                        {
                            let client_info = req_meta
                                .client_identity
                                .as_deref()
                                .and_then(|id| id.cert_info.as_ref());
                            let client_der = req_meta
                                .client_identity
                                .as_deref()
                                .and_then(|id| id.cert_chain_der.first().map(Vec::as_slice));
                            let ctx = minkgw_dataplane_core::tls_compliance::BackendAuditContext {
                                backend_service: req_meta.backend_service.as_deref(),
                                backend_port: req_meta.backend_port,
                                sni: (!req_meta.server_name.is_empty())
                                    .then_some(req_meta.server_name.as_str()),
                                peer_ip: Some(target.addr.ip()),
                                client_identity_info: client_info,
                                client_identity_leaf_der: client_der,
                            };
                            minkgw_dataplane_core::tls_compliance::audit_negotiated_backend_params(
                                audit, rec, ver, kx, cs, &ctx,
                            );
                        }
                        tls_req_meta
                            .as_ref()
                            .and_then(|r| r.enforce_epoch.as_ref())
                            .map(minkgw_dataplane_core::tls_compliance::StalePolicyEpoch::acquire)
                            .unwrap_or_else(|| {
                                rec.track_connection(
                                    minkgw_dataplane_core::tls_compliance::TlsDirection::Backend,
                                )
                            })
                    });
                    let io = UpstreamTlsIo(tls_stream, Extensions::new(), stale_guard);
                    handshake(io, target.h2, &self.exec, &self.pool.events, policy_key).await
                }
                None => handshake(tcp, target.h2, &self.exec, &self.pool.events, policy_key).await,
            }
        };
        let res = self.connect_limit.run(target.addr, dial).await;
        if let Err(ref e) = res
            && let Some(phase) = tls_phase.as_ref()
            && let Some(rec) = self.compliance.as_ref()
            && minkgw_dataplane_core::tls_compliance::attribute_backend_handshake_error(
                e.as_ref(),
                enforce_for_err.as_deref(),
            ) == minkgw_dataplane_core::tls_compliance::FailureReason::Timeout
        {
            phase.record_timeout_if_in_flight(rec);
        }
        res
    }

    /// The next connection of `target`'s full HTTP/2 set. None while the set
    /// is filling, or when the pick was broken: the set drops its broken
    /// connections and the caller dials a replacement.
    fn h2_pick(&self, target: &UpstreamTarget) -> Option<Arc<Conn>> {
        let conn = {
            let set = self.h2.get(target)?;
            set.mark_asked();
            let conns = &set.conns;
            if conns.len() < H2_CONNS_PER_TARGET {
                return None;
            }
            Arc::clone(&conns[self.h2_next.fetch_add(1, Ordering::Relaxed) % conns.len()])
        };
        if conn.broken() {
            if let Some(mut set) = self.h2.get_mut(target) {
                set.conns.retain(|c| !c.broken());
            }
            return None;
        }
        Some(conn)
    }

    fn h2_add(&self, target: UpstreamTarget, conn: &Arc<Conn>) {
        use dashmap::mapref::entry::Entry;
        match self.h2.entry(target) {
            Entry::Occupied(mut occupied) => {
                if target.tls && conn.policy_key != self.active_policy_key.load(Ordering::Acquire) {
                    drop(occupied);
                    self.pool.event("h2_insert_dropped_policy_retired");
                    return;
                }
                let set = occupied.get_mut();
                set.mark_asked();
                if set.conns.len() < H2_CONNS_PER_TARGET {
                    set.conns.push(Arc::clone(conn));
                }
            }
            Entry::Vacant(vacant) => {
                if target.tls && conn.policy_key != self.active_policy_key.load(Ordering::Acquire) {
                    drop(vacant);
                    self.pool.event("h2_insert_dropped_policy_retired");
                    return;
                }
                let mut set = H2Set::new(conn.policy_key);
                set.mark_asked();
                set.conns.push(Arc::clone(conn));
                vacant.insert(set);
            }
        }
    }

    /// A connection for `req`, from the pool or a new one. Connecting is boxed:
    /// its future is several times larger than the rest of a request, and most
    /// requests reuse a connection.
    async fn lease(&self, req: &Request, target: UpstreamTarget) -> Result<Lease, BoxError> {
        let pool = Arc::clone(&self.pool);
        let policy_key = if target.tls {
            req.extensions()
                .get_ref::<UpstreamTlsRequest>()
                .map_or(self.active_policy_key.load(Ordering::Relaxed), |r| {
                    r.policy_key
                })
        } else {
            0
        };
        if target.h2 {
            // Fill the target's set first, then rotate through it.
            let conn = match self.h2_pick(&target) {
                Some(c) => {
                    self.pool.h2_reuse.inc();
                    c
                }
                None => {
                    let c = Box::pin(self.connect(req, target, policy_key)).await?;
                    self.h2_add(target, &c);
                    c
                }
            };
            // Shared, never returned to the HTTP/1 idle list.
            return Ok(Lease {
                conn,
                target,
                pool,
                reusable: AtomicBool::new(false),
            });
        }
        let conn = match self.pool.take_with_policy(&target, policy_key) {
            Some(c) => c,
            None => Box::pin(self.connect(req, target, policy_key)).await?,
        };
        conn.exchange.begin();
        Ok(Lease {
            conn,
            target,
            pool,
            reusable: AtomicBool::new(false),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn retire_policy_state(
    new_key: u64,
    new_gen: u64,
    active_key: &AtomicU64,
    active_gen: &AtomicU64,
    transition_lock: &std::sync::Mutex<()>,
    draining: &AtomicBool,
    pool: &Pool,
    h2: &H2Sets,
    tls_configs: &DashMap<(u64, bool), CachedBackendTlsConfig>,
) -> bool {
    let _guard = transition_lock.lock().unwrap_or_else(|e| e.into_inner());
    let cur_key = active_key.load(Ordering::Relaxed);
    let cur_gen = active_gen.load(Ordering::Relaxed);
    if new_gen != 0 && cur_gen != 0 && new_gen < cur_gen {
        return false;
    }
    let key_changed = cur_key != new_key;
    if key_changed {
        active_key.store(new_key, Ordering::Release);
        if new_gen != 0 && new_gen > cur_gen {
            active_gen.store(new_gen, Ordering::Release);
        }
        tls_configs.clear();
        pool.evict_superseded_policy(new_key);
    } else if new_gen > cur_gen {
        active_gen.store(new_gen, Ordering::Release);
    }
    let effective_key = if key_changed { new_key } else { cur_key };
    if key_changed || draining.load(Ordering::Relaxed) {
        let still_draining = retire_superseded_h2(h2, &pool.events, effective_key);
        draining.store(still_draining, Ordering::Release);
    }
    key_changed
}

impl Upstream {
    /// Send `req` to `target` and return its response; the connection goes
    /// back to the pool once the response body has been consumed.
    pub async fn send(&self, req: Request, target: UpstreamTarget) -> Result<Response, BoxError> {
        self.lease(&req, target).await?.send(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::bytes::Bytes;
    use rama::extensions::Extensions;
    use rama::http::HeaderMap;
    use rama::http::core::h2;
    #[cfg(not(coverage))]
    use std::collections::BTreeMap;
    use std::sync::LazyLock;
    use tokio::io::{DuplexStream, ReadBuf};
    use tokio::sync::mpsc::UnboundedReceiver;

    #[cfg(not(coverage))]
    mod dp_model;

    /// A duplex stream with extensions: what the handshakes need from IO.
    struct TestIo(DuplexStream, Extensions);

    impl ExtensionsRef for TestIo {
        fn extensions(&self) -> &Extensions {
            &self.1
        }
    }
    impl AsyncRead for TestIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for TestIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    fn target(port: u16, tls_key: u64, h2: bool) -> UpstreamTarget {
        UpstreamTarget {
            addr: format!("10.0.0.1:{port}").parse().unwrap(),
            tls: tls_key != 0,
            tls_key,
            h2,
        }
    }

    impl Upstream {
        pub(in super::super) fn with_connect_limit(self, connect_limit: ConnectLimit) -> Self {
            Self {
                connect_limit,
                ..self
            }
        }

        /// Put an open HTTP/1 connection over `io` into the pool, so that a
        /// request to `addr` needs no socket.
        pub(in super::super) async fn add_idle(&self, addr: SocketAddr, io: DuplexStream) {
            self.pool.put(plain(addr), h1_conn(io).await);
        }
    }

    /// An HTTP/1 connection whose peer never answers: enough for the pool.
    async fn conn() -> Arc<Conn> {
        let (a, b) = tokio::io::duplex(4096);
        // Keep the peer open and drive the connection so it counts as live.
        tokio::spawn(async move {
            let _peer = b;
            std::future::pending::<()>().await
        });
        h1_conn(a).await
    }

    /// The production handshake and driver over `io`, ready for a request.
    async fn h1_conn(io: DuplexStream) -> Arc<Conn> {
        static EVENTS: LazyLock<IntCounterVec> = LazyLock::new(|| Pool::new(Arc::default()).events);
        let io = TestIo(io, Extensions::new());
        let conn = handshake(io, false, &Executor::default(), &EVENTS, 0)
            .await
            .unwrap();
        let Sender::H1(sender) = &conn.sender else {
            unreachable!("an HTTP/1 handshake")
        };
        sender.lock().await.ready().await.unwrap();
        finish(&conn);
        conn
    }

    /// Mark both bodies of the connection's exchange as complete.
    fn finish(conn: &Conn) {
        conn.exchange.request.store(true, Ordering::Release);
        conn.exchange.response.store(true, Ordering::Release);
    }

    /// What a pool holds and has decided, also once its client is in use.
    pub(in super::super) struct PoolProbe(Arc<Pool>);

    impl PoolProbe {
        /// The idle connections. The budget must agree.
        pub(in super::super) fn idle(&self) -> usize {
            assert_within_budget(&self.0);
            self.0.idle_total.load(Ordering::Relaxed)
        }

        pub(in super::super) fn events(&self, name: &str) -> u64 {
            self.0.events.with_label_values(&[name]).get()
        }
    }

    impl Upstream {
        pub(in super::super) fn pool_probe(&self) -> PoolProbe {
            PoolProbe(Arc::clone(&self.pool))
        }
    }

    /// An HTTP/1 pool for the model of the idle budget. All its idle
    /// connections are one, since nothing is sent over them.
    #[cfg(not(coverage))]
    #[derive(Clone)]
    pub(in super::super) struct BudgetProbe {
        pool: Arc<Pool>,
        conn: Arc<Conn>,
        started: Instant,
    }

    #[cfg(not(coverage))]
    impl BudgetProbe {
        pub(in super::super) const BUDGET: usize = MAX_IDLE_TOTAL;
        pub(in super::super) const PER_TARGET: usize = MAX_IDLE_PER_TARGET;
        pub(in super::super) const EVICTIONS: usize = MAX_EVICTIONS_PER_RETURN;

        /// Full targets from port 9000 on, but for `free` places of the last.
        /// Targets with a lower port have waited longer, and the first
        /// `expired` connections of port 9000 too long.
        pub(in super::super) async fn filled(free: usize, expired: usize) -> Self {
            let pool = Pool::new(Arc::default());
            let (conn, started) = (conn().await, Instant::now());
            let targets = Self::BUDGET / Self::PER_TARGET;
            for n in 0..targets {
                let missing = if n + 1 == targets { free } else { 0 };
                let idle = (0..Self::PER_TARGET - missing).map(|i| Idle {
                    conn: Arc::clone(&conn),
                    since: if n == 0 && i < expired {
                        started - IDLE_TIMEOUT * 2
                    } else {
                        started - Duration::from_secs((targets - n) as u64)
                    },
                });
                pool.shards
                    .insert(target(9000 + n as u16, 0, false), idle.collect());
            }
            pool.idle_total
                .store(Self::BUDGET - free, Ordering::Relaxed);
            Self {
                pool: Arc::new(pool),
                conn,
                started,
            }
        }

        pub(in super::super) fn put(&self, port: u16) {
            let conn = Arc::clone(&self.conn);
            self.pool.put(target(port, 0, false), conn);
        }

        pub(in super::super) fn take(&self, port: u16) -> bool {
            self.pool.take(&target(port, 0, false)).is_some()
        }

        pub(in super::super) fn sweep(&self) {
            self.pool.evict_idle_older_than(IDLE_TIMEOUT);
        }

        /// The places taken in the budget.
        pub(in super::super) fn reserved(&self) -> usize {
            self.pool.idle_total.load(Ordering::Relaxed)
        }

        /// The idle connections of each target by port: those that have expired,
        /// the other ones from the start, and those returned since.
        pub(in super::super) fn idle(&self) -> BTreeMap<u16, [usize; 3]> {
            let count = |shard: &VecDeque<Idle>| {
                let mut counts = [0; 3];
                for idle in shard {
                    let age = self.started - idle.since;
                    let kind = match age {
                        Duration::ZERO => 2,
                        age if age < IDLE_TIMEOUT => 1,
                        _ => 0,
                    };
                    counts[kind] += 1;
                }
                counts
            };
            let shards = self.pool.shards.iter();
            shards
                .map(|shard| (shard.key().addr.port(), count(&shard)))
                .collect()
        }
    }

    #[tokio::test]
    async fn pool_keys_on_target_tls_identity_and_protocol() {
        let pool = Pool::new(Arc::default());
        let a = target(8080, 0, false);
        let b = target(8080, 7, false);
        let c = target(8080, 0, true);
        pool.put(a, conn().await);
        assert!(
            pool.take(&b).is_none(),
            "another TLS policy never gets this connection"
        );
        assert!(
            pool.take(&c).is_none(),
            "another protocol never gets this connection"
        );
        assert!(pool.take(&a).is_some());
        assert!(pool.take(&a).is_none(), "taken");
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn pool_discards_broken_connections_and_caps_each_target() {
        let pool = Pool::new(Arc::default());
        let a = target(8080, 0, false);
        let broken = conn().await;
        broken.mark_broken();
        pool.put(a, broken);
        assert!(
            pool.take(&a).is_none(),
            "a broken connection is discarded on take"
        );
        for _ in 0..(MAX_IDLE_PER_TARGET + 5) {
            pool.put(a, conn().await);
        }
        assert_eq!(pool.shards.get(&a).unwrap().len(), MAX_IDLE_PER_TARGET);
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_PER_TARGET);
    }

    #[tokio::test]
    async fn expired_idle_connections_of_a_quiet_target_free_the_pod_budget() {
        let pool = Pool::new(Arc::default());
        let quiet = target(8080, 0, false);
        let busy = target(8081, 0, false);
        for _ in 0..3 {
            pool.put(quiet, conn().await);
        }
        assert_eq!(
            pool.evict_idle_older_than(IDLE_TIMEOUT),
            0,
            "fresh connections stay"
        );
        assert_eq!(
            pool.evict_idle_older_than(Duration::ZERO),
            3,
            "expired ones go, whoever asks"
        );
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 0);
        assert!(
            !pool.shards.contains_key(&quiet),
            "empty shards are forgotten"
        );
        // A pod-full return evicts expired idle connections before giving up.
        let quiet_targets: Vec<_> = (0..MAX_IDLE_TOTAL / MAX_IDLE_PER_TARGET)
            .map(|i| target(9000 + i as u16, 0, false))
            .collect();
        for t in &quiet_targets {
            for _ in 0..MAX_IDLE_PER_TARGET {
                pool.put(*t, conn().await);
            }
        }
        assert_eq!(
            pool.idle_total.load(Ordering::Relaxed),
            MAX_IDLE_TOTAL,
            "pod budget is full"
        );
        pool.shards
            .iter_mut()
            .for_each(|mut shard| shard.iter_mut().for_each(|i| i.since -= IDLE_TIMEOUT * 2));
        pool.put(busy, conn().await);
        assert_eq!(
            pool.shards.get(&busy).unwrap().len(),
            1,
            "the live connection is kept"
        );
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 1);
    }

    /// The age of an idle connection follows Tokio's clock, like the sweeper.
    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_expires_on_the_tokio_clock() {
        let pool = Pool::new(Arc::default());
        let a = target(8080, 0, false);
        let ms = Duration::from_millis(1);
        for sweeps in [false, true] {
            pool.put(a, conn().await);
            tokio::time::advance(IDLE_TIMEOUT - ms).await;
            assert_eq!(pool.evict_idle_older_than(IDLE_TIMEOUT), 0);
            let still_good = pool.take(&a).expect("one millisecond is left");
            pool.put(a, still_good);
            tokio::time::advance(IDLE_TIMEOUT).await;
            if sweeps {
                assert_eq!(pool.evict_idle_older_than(IDLE_TIMEOUT), 1);
            }
            assert!(pool.take(&a).is_none(), "expired");
            assert_eq!(pool.idle_total.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn a_full_pod_budget_evicts_the_oldest_idle_connection_not_the_returning_one() {
        let pool = Pool::new(Arc::default());
        let targets: Vec<_> = (0..MAX_IDLE_TOTAL / MAX_IDLE_PER_TARGET)
            .map(|i| target(9000 + i as u16, 0, false))
            .collect();
        for t in &targets {
            for _ in 0..MAX_IDLE_PER_TARGET {
                pool.put(*t, conn().await);
            }
        }
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL);
        // Make one specific connection the oldest without expiring anything.
        pool.shards
            .get_mut(&targets[1])
            .unwrap()
            .front_mut()
            .unwrap()
            .since -= Duration::from_secs(1);
        let newcomer = target(8081, 0, false);
        pool.put(newcomer, conn().await);
        assert_eq!(
            pool.idle_total.load(Ordering::Relaxed),
            MAX_IDLE_TOTAL,
            "budget holds"
        );
        assert_eq!(
            pool.shards.get(&newcomer).unwrap().len(),
            1,
            "the returning connection is kept"
        );
        assert_eq!(
            pool.shards.get(&targets[1]).unwrap().len(),
            MAX_IDLE_PER_TARGET - 1,
            "the oldest one left"
        );
    }

    /// The budget counts exactly the idle connections and is never exceeded.
    fn assert_within_budget(pool: &Pool) {
        let idle: usize = pool.shards.iter().map(|shard| shard.len()).sum();
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), idle);
        assert!(idle <= MAX_IDLE_TOTAL, "{idle} idle connections");
    }

    /// `idle` connections spread over full targets, the last with the rest.
    async fn filled(idle: usize) -> Pool {
        let pool = Pool::new(Arc::default());
        for i in 0..idle {
            let port = 9000 + (i / MAX_IDLE_PER_TARGET) as u16;
            pool.put(target(port, 0, false), conn().await);
        }
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), idle);
        pool
    }

    /// Every way out of the pool gives its place in the budget back.
    #[tokio::test]
    async fn the_idle_budget_follows_every_removal_and_rejection() {
        let pool = filled(MAX_IDLE_PER_TARGET + 2).await;
        let (full, other) = (target(9000, 0, false), target(9001, 0, false));
        pool.put(full, conn().await);
        assert_within_budget(&pool);
        assert!(pool.take(&other).is_some());
        assert_within_budget(&pool);
        assert!(pool.evict_oldest());
        assert_within_budget(&pool);
        assert_eq!(
            pool.idle_total.load(Ordering::Relaxed),
            MAX_IDLE_PER_TARGET,
            "one was rejected, one taken and one evicted"
        );
        pool.evict_idle_older_than(Duration::ZERO);
        assert_within_budget(&pool);
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 0);
    }

    #[cfg(not(coverage))]
    mod races {
        use super::*;
        use minkgw_model_check::race::gate;

        fn runtime() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        }

        /// Two workers both pass the budget check with one place left.
        #[test]
        fn two_returns_cannot_share_the_last_place() {
            let runtime = runtime();
            let pool = runtime.block_on(filled(MAX_IDLE_TOTAL - 1));
            std::thread::scope(|s| {
                let workers = [8081, 8082].map(|port| {
                    let conn = runtime.block_on(conn());
                    let (gate, held) = gate("admitted");
                    let (runtime, pool) = (runtime.handle(), &pool);
                    let worker = s.spawn(move || {
                        let _entered = runtime.enter();
                        gate.install();
                        pool.put(target(port, 0, false), conn);
                    });
                    (worker, held)
                });
                workers.iter().for_each(|(_, held)| held.wait());
                for (worker, held) in workers {
                    held.release();
                    worker.join().unwrap();
                }
            });
            assert_within_budget(&pool);
            assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL);
        }

        /// Worker A evicts a connection to make room, and B takes that place
        /// before A does.
        fn return_during_eviction(pool: &Pool, runtime: &tokio::runtime::Runtime) {
            let [first, second] = [(); 2].map(|()| runtime.block_on(conn()));
            let [a, b] = [8081, 8082].map(|port| target(port, 0, false));
            let (gate, held) = gate("evicted");
            std::thread::scope(|s| {
                let handle = runtime.handle();
                let worker = s.spawn(move || {
                    let _entered = handle.enter();
                    gate.install();
                    pool.put(a, first);
                });
                held.wait();
                assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL - 1);
                {
                    let _entered = handle.enter();
                    pool.put(b, second);
                }
                held.release();
                worker.join().unwrap();
            });
            assert_within_budget(pool);
            for target in [a, b] {
                assert_eq!(pool.shards.get(&target).map(|s| s.len()), Some(1));
            }
        }

        /// Other workers take both places that A frees. A gives up instead of
        /// evicting ever more connections.
        #[test]
        fn a_return_that_keeps_losing_its_place_is_dropped() {
            let runtime = runtime();
            let pool = runtime.block_on(filled(MAX_IDLE_TOTAL));
            let returning = runtime.block_on(conn());
            let rivals = [8082, 8083].map(|port| (port, runtime.block_on(conn())));
            let (gates, held): (Vec<_>, Vec<_>) = rivals.iter().map(|_| gate("evicted")).unzip();
            std::thread::scope(|s| {
                let (handle, pool) = (runtime.handle(), &pool);
                s.spawn(move || {
                    let _entered = handle.enter();
                    gates.into_iter().for_each(|gate| gate.install());
                    pool.put(target(8081, 0, false), returning);
                });
                for (held, (port, conn)) in held.into_iter().zip(rivals) {
                    held.wait();
                    let _entered = handle.enter();
                    pool.put(target(port, 0, false), conn);
                    held.release();
                }
            });
            assert_within_budget(&pool);
            assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL);
            let idle = [8081, 8082, 8083]
                .map(|port| pool.shards.get(&target(port, 0, false)).map(|s| s.len()));
            assert_eq!(idle, [None, Some(1), Some(1)]);
        }

        #[test]
        fn a_place_freed_by_the_sweep_can_be_taken_by_another_worker() {
            let runtime = runtime();
            let pool = runtime.block_on(filled(MAX_IDLE_TOTAL));
            pool.shards
                .get_mut(&target(9000, 0, false))
                .unwrap()
                .front_mut()
                .unwrap()
                .since -= IDLE_TIMEOUT * 2;
            return_during_eviction(&pool, &runtime);
        }

        #[test]
        fn a_place_freed_by_the_oldest_can_be_taken_by_another_worker() {
            let runtime = runtime();
            let pool = runtime.block_on(filled(MAX_IDLE_TOTAL));
            return_during_eviction(&pool, &runtime);
        }
    }

    #[tokio::test]
    async fn a_lease_returns_its_connection_only_when_reusable_and_healthy() {
        let pool = Arc::new(Pool::new(Arc::default()));
        let a = target(8080, 0, false);
        drop(Lease {
            conn: conn().await,
            target: a,
            pool: Arc::clone(&pool),
            reusable: AtomicBool::new(true),
        });
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 1);
        drop(Lease {
            conn: conn().await,
            target: a,
            pool: Arc::clone(&pool),
            reusable: AtomicBool::new(false),
        });
        assert_eq!(
            pool.idle_total.load(Ordering::Relaxed),
            1,
            "an upgraded connection is not pooled"
        );
        let broken = conn().await;
        broken.mark_broken();
        drop(Lease {
            conn: broken,
            target: a,
            pool: Arc::clone(&pool),
            reusable: AtomicBool::new(true),
        });
        assert_eq!(
            pool.idle_total.load(Ordering::Relaxed),
            1,
            "a broken connection is not pooled"
        );
        let halves: [fn(&Exchange) -> &AtomicBool; 2] = [|e| &e.request, |e| &e.response];
        for unfinished in halves {
            let abandoned = conn().await;
            unfinished(&abandoned.exchange).store(false, Ordering::Relaxed);
            drop(Lease {
                conn: abandoned,
                target: a,
                pool: Arc::clone(&pool),
                reusable: AtomicBool::new(true),
            });
            assert_eq!(
                pool.idle_total.load(Ordering::Relaxed),
                1,
                "a connection with an unfinished body is not pooled"
            );
        }
    }

    /// A return that its full target rejects must not cost another target a
    /// connection, but one that replaces an expired connection is kept.
    #[tokio::test]
    async fn a_return_to_a_full_target_evicts_nobody_else() {
        let pool = filled(MAX_IDLE_TOTAL).await;
        let (oldest, full) = (target(9000, 0, false), target(9001, 0, false));
        let sizes = || [oldest, full].map(|t| pool.shards.get(&t).unwrap().len());
        pool.put(full, conn().await);
        assert_eq!(sizes(), [MAX_IDLE_PER_TARGET; 2]);
        assert_within_budget(&pool);
        let events = |name| pool.events.with_label_values(&[name]).get();
        assert_eq!(events("evicted_oldest"), 0);
        assert_eq!(events("return_dropped_target_full"), 1);

        pool.shards
            .get_mut(&full)
            .unwrap()
            .front_mut()
            .unwrap()
            .since -= IDLE_TIMEOUT;
        let returned = events("returned");
        pool.put(full, conn().await);
        assert_eq!(sizes(), [MAX_IDLE_PER_TARGET; 2]);
        assert_within_budget(&pool);
        assert_eq!(events("returned"), returned + 1);
    }

    /// A pooled connection that is in use, or whose driver has not finished
    /// the last exchange, is skipped without waiting for it.
    #[tokio::test]
    async fn checkout_skips_connections_that_cannot_take_a_request() {
        let pool = Pool::new(Arc::default());
        let a = target(8080, 0, false);
        let (locked, busy, good) = (conn().await, conn().await, conn().await);
        let (Sender::H1(in_use), Sender::H1(sender)) = (&locked.sender, &busy.sender) else {
            unreachable!()
        };
        let _held = in_use.lock().await;
        // The peer never answers, so this exchange stays open.
        let _exchange = sender
            .lock()
            .await
            .send_request(get("10.0.0.1:8080".parse().unwrap()));
        for conn in [&locked, &busy, &good, &busy] {
            pool.put(a, Arc::clone(conn));
        }
        let taken = pool.take(&a).expect("one can take a request");
        assert!(Arc::ptr_eq(&taken, &good));
        assert_within_budget(&pool);
        assert!(pool.take(&a).is_none());
        assert_within_budget(&pool);
        let events = |name| pool.events.with_label_values(&[name]).get();
        assert_eq!(events("idle_not_ready"), 3);
        assert_eq!(events("reuse"), 1);
    }

    /// One poll of a scripted body.
    enum Step {
        Data(&'static str),
        Trailers,
        Error,
        Pending,
        End,
    }

    /// Yields its steps and never reports `is_end_stream`, like a body whose
    /// end arrives separately.
    struct Scripted {
        steps: VecDeque<Step>,
        hint: SizeHint,
    }

    impl Scripted {
        fn new(steps: impl IntoIterator<Item = Step>, hint: SizeHint) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                hint,
            }
        }
    }

    impl StreamingBody for Scripted {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            Poll::Ready(match self.steps.pop_front() {
                Some(Step::Data(data)) => {
                    Some(Ok(Frame::data(Bytes::from_static(data.as_bytes()))))
                }
                Some(Step::Trailers) => Some(Ok(Frame::trailers(HeaderMap::new()))),
                Some(Step::Error) => Some(Err(std::io::ErrorKind::ConnectionReset.into())),
                Some(Step::Pending) => return Poll::Pending,
                Some(Step::End) => None,
                None => panic!("polled after the script"),
            })
        }

        fn size_hint(&self) -> SizeHint {
            self.hint
        }
    }

    #[test]
    fn a_tracked_body_is_complete_with_its_last_frame() {
        use Step::{Data, End, Error, Pending, Trailers};
        let mut up_to_five = SizeHint::new();
        up_to_five.set_upper(5);
        let five = SizeHint::with_exact(5);
        for (name, steps, hint, complete_after) in [
            (
                "polled to its end",
                vec![Data("hello"), Pending, End],
                SizeHint::new(),
                Some(3),
            ),
            (
                "trailers",
                vec![Data("hello"), Trailers],
                SizeHint::new(),
                Some(2),
            ),
            ("known length", vec![Data("he"), Data("llo")], five, Some(2)),
            // A limit is no length: the body may go on.
            ("limited", vec![Data("hello"), Pending], up_to_five, None),
            ("error", vec![Data("he"), Error], five, None),
            ("empty", vec![], SizeHint::with_exact(0), Some(0)),
        ] {
            let exchange = Arc::new(Exchange::default());
            let polls = steps.len();
            let mut body = TrackedBody::new(Scripted::new(steps, hint), &exchange, |e| &e.request);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            for polled in 0..=polls {
                let complete = exchange.request.load(Ordering::Relaxed);
                let expected = complete_after.is_some_and(|after| polled >= after);
                assert_eq!(complete, expected, "{name} after {polled} polls");
                if polled < polls {
                    let _ = Pin::new(&mut body).poll_frame(&mut cx);
                }
            }
            assert!(!exchange.response.load(Ordering::Relaxed), "{name}");
        }
    }

    /// Read from `io` until `end` has arrived.
    async fn read_until(io: &mut (impl AsyncRead + Unpin), end: &str) -> String {
        use tokio::io::AsyncReadExt;
        let mut raw = Vec::new();
        while !raw.ends_with(end.as_bytes()) {
            raw.push(io.read_u8().await.expect("the request goes on"));
        }
        String::from_utf8(raw).unwrap()
    }

    /// The lease lasts as long as the response body and ends once, and only a
    /// complete exchange returns the connection.
    #[tokio::test]
    async fn the_response_body_decides_when_and_whether_its_connection_returns() {
        use rama::http::body::util::BodyExt;
        use tokio::io::AsyncWriteExt;
        const HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhe";
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Then {
            End,
            Error,
            Drop,
        }
        let addr = "10.0.0.1:8080".parse().unwrap();
        for (then, event) in [
            (Then::End, "returned"),
            (Then::Error, "return_skipped_incomplete"),
            (Then::Drop, "return_skipped_incomplete"),
        ] {
            let upstream = Upstream::new(Executor::default());
            let (near, mut peer) = tokio::io::duplex(4096);
            upstream.add_idle(addr, near).await;
            let pool = upstream.pool_probe();
            let released = || {
                let names = [
                    "returned",
                    "return_skipped_incomplete",
                    "return_skipped_broken",
                ];
                names.map(|name| pool.events(name)).iter().sum::<u64>() - 1
            };
            // Known length, but its end comes later, as over HTTP/2.
            let upload = Scripted::new([Step::Data("hello")], SizeHint::with_exact(5));
            let mut request = get(addr).map(|_| Body::new(upload));
            *request.method_mut() = rama::http::Method::POST;
            let (sent, ()) = tokio::join!(upstream.send(request, plain(addr)), async {
                read_until(&mut peer, "\r\n\r\nhello").await;
                peer.write_all(HEAD.as_bytes()).await.unwrap();
            });
            let mut body = sent.unwrap().into_body();
            assert_eq!(
                body.frame().await.unwrap().unwrap().into_data().unwrap(),
                "he"
            );
            assert_eq!((pool.idle(), released()), (0, 0), "{then:?}: body pending");
            let before = pool.events(event);
            match then {
                Then::End => {
                    peer.write_all(b"llo").await.unwrap();
                    assert_eq!(body.collect().await.unwrap().to_bytes(), "llo");
                }
                Then::Error => {
                    drop(peer);
                    assert!(body.frame().await.unwrap().is_err());
                    drop(body);
                }
                Then::Drop => drop(body),
            }
            assert_eq!(released(), 1, "{then:?}");
            assert_eq!(pool.events(event), before + 1, "{then:?}");
            assert_eq!(pool.idle(), usize::from(then == Then::End), "{then:?}");
        }
    }

    /// The byte streams own the connection after an upgrade.
    #[tokio::test]
    async fn an_upgraded_connection_does_not_return() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = "10.0.0.1:8080".parse().unwrap();
        let upstream = Upstream::new(Executor::default());
        let (near, mut peer) = tokio::io::duplex(4096);
        upstream.add_idle(addr, near).await;
        let mut request = get(addr);
        let headers = request.headers_mut();
        headers.insert("connection", "upgrade".parse().unwrap());
        headers.insert("upgrade", "echo".parse().unwrap());
        let (sent, ()) = tokio::join!(upstream.send(request, plain(addr)), async {
            read_until(&mut peer, "\r\n\r\n").await;
            let answer = "HTTP/1.1 101 X\r\nconnection: upgrade\r\nupgrade: echo\r\n\r\n";
            peer.write_all(answer.as_bytes()).await.unwrap();
        });
        let response = sent.unwrap();
        let upgrade = rama::http::io::upgrade::handle_upgrade(&response);
        drop(response);
        let pool = upstream.pool_probe();
        assert_eq!(pool.idle(), 0);
        assert_eq!(pool.events("return_skipped_not_reusable"), 1);
        let mut stream = upgrade.await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = [0; 4];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    }

    /// §5.2 "HTTP/1 abandonment and the next exchange": the request that
    /// follows at once, before any other task runs, gets its own connection.
    #[tokio::test]
    async fn an_abandoned_exchange_does_not_reach_the_next_request() {
        use rama::http::body::util::BodyExt;
        use tokio::io::AsyncWriteExt;
        for answered in [false, true] {
            let case = async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let (seen, mut requests) = tokio::sync::mpsc::unbounded_channel();
                let backend = tokio::spawn(async move {
                    let (mut first, _) = listener.accept().await.unwrap();
                    seen.send(read_until(&mut first, "\r\n\r\n").await).unwrap();
                    if answered {
                        let part = b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nfirst";
                        first.write_all(part).await.unwrap();
                    }
                    let (mut second, _) = listener.accept().await.unwrap();
                    seen.send(read_until(&mut second, "\r\n\r\n").await)
                        .unwrap();
                    let whole = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nsecond";
                    second.write_all(whole).await.unwrap();
                    // The abandoned connection closes without another request.
                    let mut rest = Vec::new();
                    let _ = tokio::io::AsyncReadExt::read_to_end(&mut first, &mut rest).await;
                    assert!(rest.is_empty(), "{rest:?}");
                    second
                });
                let upstream = Upstream::new(Executor::default());
                let request = |path: &str| {
                    let mut request = get(addr);
                    *request.uri_mut() = format!("http://{addr}{path}").parse().unwrap();
                    request
                };
                let pool = upstream.pool_probe();
                if answered {
                    let response = upstream.send(request("/1"), plain(addr)).await.unwrap();
                    let mut body = response.into_body();
                    // The part may arrive in several frames.
                    let mut part = Vec::new();
                    while part.len() < 5 {
                        let frame = body.frame().await.unwrap().unwrap();
                        part.extend_from_slice(&frame.into_data().unwrap());
                    }
                    assert_eq!(part, b"first");
                    assert!(requests.recv().await.unwrap().starts_with("GET /1 "));
                    drop(body);
                } else {
                    tokio::select! {
                        _ = upstream.send(request("/1"), plain(addr)) => panic!("no answer was sent"),
                        seen = requests.recv() => assert!(seen.unwrap().starts_with("GET /1 ")),
                    }
                }
                assert_eq!(pool.idle(), 0);
                assert!(pool.0.shards.is_empty(), "no entry for the abandoned one");

                let response = upstream.send(request("/2"), plain(addr)).await.unwrap();
                assert_eq!(response.status(), 200);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "second"
                );
                assert_eq!(pool.events("dial"), 2);
                // Ends only once the abandoned connection has closed.
                let _second = backend.await.unwrap();
                assert!(requests.recv().await.unwrap().starts_with("GET /2 "));
                assert!(requests.recv().await.is_none(), "one follow-up request");
                assert_eq!(pool.idle(), 1);
            };
            let limit = tokio::time::timeout(Duration::from_secs(10), case);
            limit
                .await
                .unwrap_or_else(|_| panic!("answered: {answered}: no end in time"));
        }
    }

    /// A plaintext HTTP/1 server that answers every request with a 1 KiB
    /// body on the same connection and counts the connections it accepted.
    async fn echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            buf.drain(..end + 4);
                            let mut resp =
                                b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n".to_vec();
                            resp.extend(std::iter::repeat_n(b'x', 1024));
                            if sock.write_all(&resp).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    fn get(addr: SocketAddr) -> Request {
        Request::builder()
            .uri(format!("http://{addr}/"))
            .body(Body::empty())
            .unwrap()
    }

    fn plain(addr: SocketAddr) -> UpstreamTarget {
        UpstreamTarget {
            addr,
            tls: false,
            tls_key: 0,
            h2: false,
        }
    }

    #[tokio::test]
    async fn sequential_requests_to_one_target_reuse_the_connection() {
        use rama::http::body::util::BodyExt;
        let (addr, accepted) = echo_server().await;
        let upstream = Upstream::new(Executor::default());
        for _ in 0..5 {
            let resp = upstream.send(get(addr), plain(addr)).await.unwrap();
            assert_eq!(resp.status(), 200);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.len(), 1024);
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "five sequential requests must ride one connection"
        );
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 1);
    }

    /// The real shape: a Rama HTTP/1 server forwards through `Upstream`
    /// and a keep-alive client sends requests back to back. The upstream
    /// connection must be back in the pool before the next request lands.
    #[tokio::test]
    async fn back_to_back_proxied_requests_reuse_the_upstream_connection() {
        use rama::Service;
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (addr, accepted) = echo_server().await;
        let upstream = Arc::new(Upstream::new(Executor::default()));
        let forward = {
            let upstream = Arc::clone(&upstream);
            service_fn(move |req: Request| {
                let upstream = Arc::clone(&upstream);
                async move {
                    Ok::<_, std::convert::Infallible>(match upstream.send(req, plain(addr)).await {
                        Ok(resp) => resp,
                        Err(e) => Response::builder()
                            .status(502)
                            .body(Body::from(e.to_string()))
                            .unwrap(),
                    })
                }
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let server = HttpServer::auto(Executor::default()).service(forward);
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let server = server.clone();
                tokio::spawn(async move {
                    let _ = server.serve(rama::tcp::TcpStream::new(sock)).await;
                });
            }
        });

        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let mut buf = vec![0u8; 8192];
        for _ in 0..8 {
            client
                .write_all(b"GET /echo HTTP/1.1\r\nhost: bench\r\n\r\n")
                .await
                .unwrap();
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") || got.len() < head_len(&got) + 1024 {
                let n = client.read(&mut buf).await.unwrap();
                assert!(n > 0, "proxy closed the connection");
                got.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "eight back-to-back requests must ride one upstream connection"
        );
    }

    fn head_len(bytes: &[u8]) -> usize {
        bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap_or(usize::MAX / 2)
    }

    /// A request the scripted HTTP/2 peer has seen, and the way to answer it.
    type Seen = (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>);

    /// An HTTP/2 connection made by the production handshake, and the requests
    /// its peer sees. The channel closes when the connection has ended.
    async fn h2_conn(events: &IntCounterVec) -> (Arc<Conn>, UnboundedReceiver<Seen>) {
        let (near, far) = tokio::io::duplex(1 << 16);
        let [near, far] = [near, far].map(|io| TestIo(io, Extensions::new()));
        let exec = Executor::default();
        let (conn, peer) = tokio::join!(
            handshake(near, true, &exec, events, 0),
            h2::server::handshake(far)
        );
        let mut peer = peer.unwrap();
        let (seen, requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(Ok(request)) = peer.accept().await {
                if seen.send(request).is_err() {
                    break;
                }
            }
        });
        (conn.unwrap(), requests)
    }

    fn h2_lease(upstream: &Upstream, conn: &Arc<Conn>) -> Lease {
        Lease {
            conn: Arc::clone(conn),
            target: target(8443, 0, true),
            pool: Arc::clone(&upstream.pool),
            reusable: AtomicBool::new(false),
        }
    }

    fn h2_request(path: &str, body: Body) -> Request {
        Request::builder()
            .method("POST")
            .uri(format!("http://10.0.0.1:8443{path}"))
            .version(Version::HTTP_2)
            .body(body)
            .unwrap()
    }

    /// Never ends, like the upload of a client that has paused.
    fn paused_upload() -> Body {
        Body::new(Scripted::new(
            std::iter::once(Step::Data("part")).chain((0..64).map(|_| Step::Pending)),
            SizeHint::new(),
        ))
    }

    async fn soon<F: Future>(what: &str, event: F) -> F::Output {
        let limit = tokio::time::timeout(Duration::from_secs(10), event);
        limit.await.unwrap_or_else(|_| panic!("{what} in time"))
    }

    /// How an HTTP/2 exchange ends.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ends {
        Complete,
        CancelledBeforeHeaders,
        CancelledDuringUpload,
        CancelledDuringDownload,
        ResetByPeer,
        UploadFailed,
    }

    impl Ends {
        const EARLY: [Self; 5] = [
            Self::CancelledBeforeHeaders,
            Self::CancelledDuringUpload,
            Self::CancelledDuringDownload,
            Self::ResetByPeer,
            Self::UploadFailed,
        ];
    }

    /// A request that the peer has seen and not answered.
    struct Open {
        ends: Ends,
        sent: tokio::task::JoinHandle<Result<Response, BoxError>>,
        upload: h2::RecvStream,
        reply: h2::server::SendResponse<Bytes>,
        /// Lets the upload fail.
        fail: tokio::sync::oneshot::Sender<()>,
    }

    impl Open {
        async fn end(mut self) {
            use rama::http::body::util::BodyExt;
            let ends = self.ends;
            let ok = Response::builder().status(200).body(()).unwrap();
            let mut reason = h2::Reason::CANCEL;
            match ends {
                Ends::Complete => {
                    let id = u32::from(self.reply.stream_id());
                    let mut stream = self.reply.send_response(ok, false).unwrap();
                    stream.send_data("whole ".into(), false).unwrap();
                    stream.send_data(id.to_string().into(), true).unwrap();
                    let whole = soon("the head", self.sent).await.unwrap().unwrap();
                    let body = soon("the body", whole.into_body().collect()).await;
                    assert_eq!(body.unwrap().to_bytes(), format!("whole {id}"));
                    return;
                }
                Ends::CancelledBeforeHeaders | Ends::CancelledDuringUpload => {
                    if ends == Ends::CancelledDuringUpload {
                        let part = soon("the upload", self.upload.data()).await;
                        assert_eq!(part.unwrap().unwrap(), "part");
                        assert!(!self.upload.is_end_stream(), "the upload goes on");
                    }
                    self.sent.abort();
                    assert!(self.sent.await.unwrap_err().is_cancelled());
                }
                Ends::CancelledDuringDownload => {
                    let mut stream = self.reply.send_response(ok, false).unwrap();
                    stream.send_data("part".into(), false).unwrap();
                    let head = soon("the head", self.sent).await.unwrap().unwrap();
                    let mut body = head.into_body();
                    let part = body.frame().await.unwrap().unwrap();
                    assert_eq!(part.into_data().unwrap(), "part");
                    drop(body);
                    let reset = std::future::poll_fn(|cx| stream.poll_reset(cx));
                    assert_eq!(soon("the reset", reset).await.unwrap(), reason);
                    return;
                }
                Ends::ResetByPeer => {
                    self.reply.send_reset(h2::Reason::INTERNAL_ERROR);
                    assert!(soon("the error", self.sent).await.unwrap().is_err());
                    return;
                }
                Ends::UploadFailed => {
                    self.fail.send(()).unwrap();
                    assert!(soon("the error", self.sent).await.unwrap().is_err());
                    reason = h2::Reason::INTERNAL_ERROR;
                }
            }
            let reset = std::future::poll_fn(|cx| self.reply.poll_reset(cx));
            assert_eq!(soon("the reset", reset).await.unwrap(), reason, "{ends:?}");
        }
    }

    /// Requests with the given ends share one connection and end in `order`,
    /// after the peer has seen them all. However one ends, the peer sees only
    /// its stream reset, the others keep theirs, and the connection serves
    /// another request.
    async fn replay_h2(ends: Vec<Ends>, order: Vec<usize>) {
        let upstream = Upstream::new(Executor::default());
        let (conn, mut requests) = h2_conn(&upstream.pool.events).await;
        let mut open = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for (nth, &ends) in ends.iter().enumerate() {
            let (fail, failure) = tokio::sync::oneshot::channel::<()>();
            let body = match ends {
                Ends::CancelledDuringUpload => paused_upload(),
                Ends::UploadFailed => Body::from_stream(rama::futures::stream::once(async move {
                    let _ = failure.await;
                    Err::<Bytes, _>(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
                })),
                _ => Body::empty(),
            };
            let path = format!("/{nth}");
            let sent = tokio::spawn(h2_lease(&upstream, &conn).send(h2_request(&path, body)));
            let (seen, reply) = soon("a request", requests.recv()).await.unwrap();
            assert_eq!(seen.uri().path_or_root().as_ref(), path);
            assert!(ids.insert(reply.stream_id()));
            open.push(Some(Open {
                ends,
                sent,
                upload: seen.into_body(),
                reply,
                fail,
            }));
        }
        for nth in order {
            open[nth].take().unwrap().end().await;
        }

        assert!(!conn.broken(), "the connection stays in use");
        let next =
            tokio::spawn(h2_lease(&upstream, &conn).send(h2_request("/next", Body::empty())));
        let (_, mut reply) = soon("the next request", requests.recv()).await.unwrap();
        let ok = Response::builder().status(200).body(()).unwrap();
        reply.send_response(ok, true).unwrap();
        let response = soon("the next response", next).await.unwrap().unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(upstream.pool_probe().events("dial"), 0);
    }

    /// §5.2 "HTTP/2 cancellation on a shared connection".
    #[tokio::test]
    async fn one_stream_that_ends_early_leaves_its_connection_and_sibling_alone() {
        for ends in Ends::EARLY {
            println!("the first request: {ends:?}");
            replay_h2(vec![ends, Ends::Complete], vec![0, 1]).await;
        }
    }

    /// A connection that has failed is not handed out again.
    #[tokio::test]
    async fn an_h2_connection_that_closes_during_a_request_is_broken() {
        let upstream = Upstream::new(Executor::default());
        let (conn, mut requests) = h2_conn(&upstream.pool.events).await;
        let sent = tokio::spawn(h2_lease(&upstream, &conn).send(h2_request("/", Body::empty())));
        let seen = soon("the request", requests.recv()).await.unwrap();
        // The next request ends the peer, which drops the connection.
        drop(requests);
        let _next = tokio::spawn(h2_lease(&upstream, &conn).send(h2_request("/", Body::empty())));
        assert!(soon("the error", sent).await.unwrap().is_err());
        assert!(conn.broken());
        drop(seen);
    }

    /// Connections nobody asks for are closed, also if no config names their
    /// target any more, but never under a stream.
    #[tokio::test(start_paused = true)]
    async fn unused_h2_connections_close_once_their_streams_have_ended() {
        let upstream = Upstream::new(Executor::default());
        let t = target(8443, 7, true);
        let (idle, mut idle_peer) = h2_conn(&upstream.pool.events).await;
        let (busy, mut busy_peer) = h2_conn(&upstream.pool.events).await;
        upstream.h2_add(t, &idle);
        upstream.h2_add(t, &busy);
        let stream = tokio::spawn(h2_lease(&upstream, &busy).send(h2_request("/", Body::empty())));
        let (_, mut reply) = busy_peer.recv().await.unwrap();
        drop((idle, busy));
        let held = || upstream.h2.get(&t).map_or(0, |set| set.conns.len());

        let almost = H2_IDLE_TIMEOUT - Duration::from_secs(1);
        tokio::time::sleep(almost).await;
        assert!(upstream.h2_pick(&t).is_none(), "a filling set dials");
        tokio::time::sleep(almost).await;
        assert_eq!(held(), 2, "a request restarts the timeout");
        tokio::time::sleep(SWEEP_INTERVAL * 3).await;
        assert_eq!(held(), 1);
        assert!(idle_peer.recv().await.is_none(), "closed");
        assert_eq!(upstream.pool_probe().events("h2_idle_expired"), 1);

        let ok = Response::builder().status(200).body(()).unwrap();
        reply.send_response(ok, true).unwrap();
        assert_eq!(stream.await.unwrap().unwrap().status(), 200);
        tokio::time::sleep(SWEEP_INTERVAL * 2).await;
        assert!(busy_peer.recv().await.is_none(), "closed after its stream");
        assert!(upstream.h2.is_empty(), "the target is forgotten");
    }

    /// A backend that went away leaves nothing behind, without a request.
    #[tokio::test(start_paused = true)]
    async fn the_entry_of_a_target_goes_with_its_last_h2_connection() {
        let upstream = Upstream::new(Executor::default());
        let t = target(8443, 0, true);
        let (near, far) = tokio::io::duplex(4096);
        let near = TestIo(near, Extensions::new());
        let events = &upstream.pool.events;
        let conn = handshake(near, true, &upstream.exec, events, 0).await;
        upstream.h2_add(t, &conn.unwrap());
        drop(far);
        tokio::time::sleep(SWEEP_INTERVAL * 2).await;
        assert!(upstream.h2.is_empty());
    }

    #[tokio::test]
    async fn a_full_h2_set_rotates_and_replaces_a_broken_connection() {
        let upstream = Upstream::new(Executor::default());
        let t = target(8443, 0, true);
        let mut conns = Vec::new();
        for _ in 0..H2_CONNS_PER_TARGET {
            assert!(
                upstream.h2_pick(&t).is_none(),
                "a filling set asks for a dial"
            );
            let c = conn().await;
            upstream.h2_add(t, &c);
            conns.push(c);
        }
        let first = upstream.h2_pick(&t).expect("a full set serves");
        let second = upstream.h2_pick(&t).expect("a full set serves");
        assert!(
            !Arc::ptr_eq(&first, &second),
            "round-robin, not one hot connection"
        );
        conns[3].mark_broken();
        // Within one rotation the broken connection comes up, is not handed
        // out, and leaves the set.
        for _ in 0..H2_CONNS_PER_TARGET {
            match upstream.h2_pick(&t) {
                Some(c) => assert!(
                    !Arc::ptr_eq(&c, &conns[3]),
                    "the broken connection is never handed out"
                ),
                None => break,
            }
        }
        assert_eq!(
            upstream.h2.get(&t).unwrap().conns.len(),
            H2_CONNS_PER_TARGET - 1,
            "the broken connection left the set"
        );
        assert!(
            upstream.h2_pick(&t).is_none(),
            "a short set dials until it is full again"
        );
        upstream.h2_add(t, &conn().await);
        assert!(upstream.h2_pick(&t).is_some());
        assert_eq!(
            upstream.h2.get(&t).unwrap().conns.len(),
            H2_CONNS_PER_TARGET
        );
    }

    #[tokio::test]
    async fn the_cached_pool_counters_are_the_labelled_series() {
        let pool = Pool::new(Arc::default());
        let a = target(8080, 0, false);
        let (reuse, returned) = (
            pool.events.with_label_values(&["reuse"]).get(),
            pool.events.with_label_values(&["returned"]).get(),
        );
        pool.put(a, conn().await);
        assert!(pool.take(&a).is_some());
        assert_eq!(
            pool.events.with_label_values(&["returned"]).get(),
            returned + 1
        );
        assert_eq!(pool.events.with_label_values(&["reuse"]).get(), reuse + 1);
    }

    fn ca_signed_server_cert(dns_name: &str) -> (Vec<u8>, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("{dns_name} CA"));
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().to_vec();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf = CertificateParams::new(vec![dns_name.to_string()]).unwrap();
        leaf.distinguished_name
            .push(DnType::CommonName, dns_name.to_string());
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        (ca_der, leaf_cert.pem(), leaf_key.serialize_pem())
    }

    /// Verifies the dataplane's HTTP/2 (gRPC) + TLS origination path against
    /// BackendTLSPolicy trust anchors, SNI hostname, ALPN `h2`, and SAN checks.
    #[tokio::test]
    async fn h2_backend_tls_policy_validates_ca_hostname_and_san() {
        use minkgw_dataplane_core::router::BackendTlsInfo;
        use minkgw_dataplane_core::stack::StackCache;
        use minkgw_dataplane_core::tls::{
            SniCertResolver, build_https_tls_config, load_certified_key_from_pem,
        };
        use rama::Service;
        use rama::http::server::HttpServer;
        use rama::service::service_fn;
        use rama::tls::ApplicationProtocol;
        use rama::tls::client::NegotiatedTlsParameters;
        use rama::tls::rustls::server::{
            DynamicConfigProvider, RustlsServerConfigExt, TlsAcceptorService,
        };
        use rama::tls::server::TlsServerConfig;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        struct FixedServerConfig(Arc<rustls::ServerConfig>);
        impl DynamicConfigProvider for FixedServerConfig {
            async fn get_config(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Result<Arc<rustls::ServerConfig>, BoxError> {
                Ok(Arc::clone(&self.0))
            }
        }

        let (trusted_ca_der, cert_pem, key_pem) = ca_signed_server_cert("grpc.example.com");
        let (untrusted_ca_der, _, _) = ca_signed_server_cert("other.example.com");

        let certified_key = load_certified_key_from_pem(&cert_pem, &key_pem).unwrap();
        let mut server_tls = build_https_tls_config(Arc::new(SniCertResolver::new(
            Arc::new(certified_key),
            Default::default(),
        )))
        .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let server_tls = Arc::new(server_tls);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let negotiated_alpns: Arc<std::sync::Mutex<Vec<Option<ApplicationProtocol>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let negotiated_alpns_srv = Arc::clone(&negotiated_alpns);

        let grpc_backend =
            HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                let negotiated_alpns_srv = Arc::clone(&negotiated_alpns_srv);
                async move {
                    assert_eq!(
                        req.version(),
                        Version::HTTP_2,
                        "gRPC backend must receive HTTP/2"
                    );
                    let alpn = req
                        .extensions()
                        .get_ref::<NegotiatedTlsParameters>()
                        .and_then(|p| p.application_layer_protocol.clone());
                    negotiated_alpns_srv.lock().unwrap().push(alpn);
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .body(Body::empty())
                            .unwrap(),
                    )
                }
            }));
        let tls_service = TlsAcceptorService::new(
            TlsServerConfig::new().with_dynamic_config(Arc::new(FixedServerConfig(server_tls))),
            grpc_backend,
            false,
        );
        let (ended, mut closed) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let svc = tls_service.clone();
                let ended = ended.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(rama::tcp::TcpStream::new(sock)).await;
                    let _ = ended.send(());
                });
            }
        });

        let upstream = Upstream::new(Executor::default());
        let send_grpc = |ca_der: Vec<u8>, hostname: &str, sans: Vec<(String, String)>| {
            let upstream = &upstream;
            let hostname = hostname.to_string();
            async move {
                let btls = Arc::new(BackendTlsInfo {
                    ca_certs_der: Arc::new(vec![ca_der]),
                    hostname: Arc::from(hostname.as_str()),
                    subject_alt_names: Arc::new(sans),
                    stack: StackCache::default(),
                });
                let key = crate::rama::tls::backend_tls_key(&btls);
                let req = Request::builder()
                    .method("POST")
                    .uri(format!("https://{addr}/grpc.testing.TestService/UnaryCall"))
                    .version(Version::HTTP_2)
                    .header("content-type", "application/grpc")
                    .body(Body::empty())
                    .unwrap();
                req.extensions().insert(UpstreamTlsRequest {
                    server_name: hostname,
                    mode: UpstreamTlsMode::BackendPolicy(btls),
                    client_identity: None,
                    enforce: None,
                    audit: None,
                    enforce_epoch: None,
                    policy_key: 0,
                    backend_service: None,
                    backend_port: None,
                });
                let target = UpstreamTarget {
                    addr,
                    tls: true,
                    tls_key: key | (1 << 63),
                    h2: true,
                };
                upstream.send(req, target).await
            }
        };

        // 1. Valid CA + matching hostname succeeds over HTTP/2 + TLS with ALPN h2.
        let resp = send_grpc(trusted_ca_der.clone(), "grpc.example.com", vec![])
            .await
            .expect("valid CA and matching hostname must succeed over H2+TLS");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.version(), Version::HTTP_2);
        drop(resp);
        {
            let seen = negotiated_alpns.lock().unwrap();
            assert_eq!(
                seen.as_slice(),
                &[Some(ApplicationProtocol::HTTP_2)],
                "TLS handshake must negotiate ALPN h2 on the server"
            );
        }

        // 2. Mismatched hostname fails TLS verification.
        assert!(
            send_grpc(trusted_ca_der.clone(), "wrong.example.com", vec![])
                .await
                .is_err(),
            "mismatched hostname must fail TLS handshake"
        );

        // 3. Untrusted CA fails TLS verification.
        assert!(
            send_grpc(untrusted_ca_der, "grpc.example.com", vec![])
                .await
                .is_err(),
            "untrusted CA must fail TLS handshake"
        );

        // 4. Matching SAN succeeds (also negotiating ALPN h2); non-matching required SAN fails verification.
        let resp = send_grpc(
            trusted_ca_der.clone(),
            "grpc.example.com",
            vec![("Hostname".to_string(), "grpc.example.com".to_string())],
        )
        .await
        .expect("matching SAN must succeed");
        assert_eq!(resp.status(), 200);
        drop(resp);
        {
            let seen = negotiated_alpns.lock().unwrap();
            assert_eq!(
                seen.as_slice(),
                &[
                    Some(ApplicationProtocol::HTTP_2),
                    Some(ApplicationProtocol::HTTP_2)
                ],
                "both successful handshakes must negotiate ALPN h2 on the server"
            );
        }

        assert!(
            send_grpc(
                trusted_ca_der,
                "grpc.example.com",
                vec![("Hostname".to_string(), "other-san.example.com".to_string())],
            )
            .await
            .is_err(),
            "non-matching required SAN must fail TLS verification"
        );

        // 5. The two verified connections close once they have been unused.
        for _ in 0..3 {
            soon("a refused connection closes", closed.recv()).await;
        }
        assert!(closed.try_recv().is_err(), "two are open");
        // The sweeper may have run since the requests, but cannot from here on:
        // nothing below awaits until both sweeps are done.
        upstream.h2.iter_mut().for_each(|mut set| {
            set.mark_asked();
            set.idle_since -= H2_IDLE_TIMEOUT;
        });
        evict_unused_h2(&upstream.h2, &upstream.pool.events);
        assert!(!upstream.h2.is_empty(), "asked for since the last sweep");
        upstream
            .h2
            .iter_mut()
            .for_each(|mut set| set.idle_since -= H2_IDLE_TIMEOUT);
        evict_unused_h2(&upstream.h2, &upstream.pool.events);
        for _ in 0..2 {
            soon("an unused connection closes", closed.recv()).await;
        }
        assert!(upstream.h2.is_empty());
    }

    #[tokio::test]
    async fn upstream_h2_and_h1_retire_superseded_policy_conns_promptly_while_active_stream_completes()
     {
        use minkgw_dataplane_core::router::ProxySnapshot;
        use minkgw_dataplane_core::stack::StackCache;
        use minkgw_dataplane_core::tls::{
            SniCertResolver, build_https_tls_config, load_certified_key_from_pem,
        };
        use minkgw_dataplane_core::tls_policy::CompiledTlsPolicy;
        use rama::Service;
        use rama::http::body::util::BodyExt;
        use rama::http::server::HttpServer;
        use rama::service::service_fn;
        use rama::tls::rustls::server::{
            DynamicConfigProvider, RustlsServerConfigExt, TlsAcceptorService,
        };
        use rama::tls::server::TlsServerConfig;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        struct FixedServerConfig(Arc<rustls::ServerConfig>);
        impl DynamicConfigProvider for FixedServerConfig {
            async fn get_config(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Result<Arc<rustls::ServerConfig>, BoxError> {
                Ok(Arc::clone(&self.0))
            }
        }

        let (ca_der, cert_pem, key_pem) = ca_signed_server_cert("retire.example.com");
        let ck = load_certified_key_from_pem(&cert_pem, &key_pem).unwrap();
        let server_tls = Arc::new(
            build_https_tls_config(Arc::new(SniCertResolver::new(
                Arc::new(ck),
                Default::default(),
            )))
            .unwrap(),
        );

        let release_stream = Arc::new(tokio::sync::Notify::new());
        let release_h1 = Arc::new(tokio::sync::Notify::new());
        let release_srv = Arc::clone(&release_stream);
        let release_h1_srv = Arc::clone(&release_h1);
        let svc = HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
            let release_srv = Arc::clone(&release_srv);
            let release_h1_srv = Arc::clone(&release_h1_srv);
            async move {
                let path = req
                    .uri()
                    .path()
                    .map(|p| p.as_encoded_str())
                    .unwrap_or(std::borrow::Cow::Borrowed(""));
                if path == "/hold" || path == "/hold-h1" {
                    let notify = if path == "/hold" {
                        release_srv
                    } else {
                        release_h1_srv
                    };
                    let payload = if path == "/hold" {
                        Bytes::from_static(b"active-ok")
                    } else {
                        Bytes::from_static(b"active-h1")
                    };
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
                    tokio::spawn(async move {
                        notify.notified().await;
                        let _ = tx.send(Ok(payload)).await;
                    });
                    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
                    return Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .body(Body::from_stream(stream))
                            .unwrap(),
                    );
                }
                Ok(Response::builder()
                    .status(200)
                    .body(Body::from("idle-ok"))
                    .unwrap())
            }
        }));
        let tls_service = TlsAcceptorService::new(
            TlsServerConfig::new().with_dynamic_config(Arc::new(FixedServerConfig(server_tls))),
            svc,
            false,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (ended, mut closed) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let svc = tls_service.clone();
                let ended = ended.clone();
                tokio::spawn(async move {
                    let _ = svc.serve(rama::tcp::TcpStream::new(sock)).await;
                    let _ = ended.send(());
                });
            }
        });

        let compile_pol = |digest: &str, blocked: &[&str]| {
            Arc::new(
                CompiledTlsPolicy::compile_from_proto(&minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "ns".into(),
                    gateway_name: "gw".into(),
                    enforce_policy_digest: digest.into(),
                    enforce: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: "TLS1_2".into(),
                        blocked_key_algorithms: blocked.iter().map(|s| s.to_string()).collect(),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .unwrap(),
            )
        };
        let pol_a = compile_pol("enf-a", &[]);
        let pol_b = compile_pol("enf-b", &["P-256"]);

        let snap_a = ProxySnapshot {
            tls_policy: Some(Arc::clone(&pol_a)),
            ..Default::default()
        };
        let policy_key_a = snap_a.backend_tls_policy_key();
        let snap_b = ProxySnapshot {
            tls_policy: Some(pol_b),
            ..Default::default()
        };
        let policy_key_b = snap_b.backend_tls_policy_key();
        let slot: SnapshotSlot = SnapshotSlot::default();
        slot.store(Arc::new(snap_a));
        let upstream = Upstream::new_with_snapshot(Executor::default(), Arc::clone(&slot));
        let btls = Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_der]),
            hostname: Arc::from("retire.example.com"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: StackCache::default(),
        });

        let make_req = |path: &str, h2: bool, tls_key_salt: u64| {
            let req = Request::builder()
                .method("GET")
                .uri(format!("https://{addr}{path}"))
                .version(if h2 {
                    Version::HTTP_2
                } else {
                    Version::HTTP_11
                })
                .body(Body::empty())
                .unwrap();
            req.extensions().insert(UpstreamTlsRequest {
                server_name: "retire.example.com".to_string(),
                mode: UpstreamTlsMode::BackendPolicy(Arc::clone(&btls)),
                client_identity: None,
                enforce: pol_a.enforce_backend.clone(),
                audit: None,
                enforce_epoch: None,
                policy_key: policy_key_a,
                backend_service: None,
                backend_port: None,
            });
            let target = UpstreamTarget {
                addr,
                tls: true,
                tls_key: (policy_key_a ^ tls_key_salt) | (1 << 63),
                h2,
            };
            (req, target)
        };

        // 1. Open an idle H2 conn (salt 1), an active H2 stream (salt 2), an idle H1 conn (salt 3),
        //    and a held HTTP/1 response body (salt 4).
        let (r, t_idle_h2) = make_req("/idle", true, 1);
        let resp = upstream.send(r, t_idle_h2).await.unwrap();
        assert_eq!(resp.status(), 200);
        let _ = resp.collect().await.unwrap();

        let (r, t_active_h2) = make_req("/hold", true, 2);
        let active_resp = upstream.send(r, t_active_h2).await.unwrap();
        assert_eq!(active_resp.status(), 200);

        let (r, t_idle_h1) = make_req("/idle", false, 3);
        let resp = upstream.send(r, t_idle_h1).await.unwrap();
        assert_eq!(resp.status(), 200);
        let _ = resp.collect().await.unwrap();
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 1);

        let (r, t_held_h1) = make_req("/hold-h1", false, 4);
        let held_h1_resp = upstream.send(r, t_held_h1).await.unwrap();
        assert_eq!(held_h1_resp.status(), 200);

        // 2. Swap snapshot to policy B with NO new requests.
        slot.store(Arc::new(snap_b));

        // 3. Both idle connections (H2 and H1) must close promptly (< 1s, NOT 300s).
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(1), closed.recv())
                .await
                .expect("superseded idle connection must close promptly (< 1s)")
                .expect("channel open");
        }
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 0);
        assert!(
            upstream.h2.contains_key(&t_active_h2),
            "active H2 stream connection must remain alive during swap"
        );
        assert!(
            !upstream.h2.contains_key(&t_idle_h2),
            "idle H2 connection must be retired promptly"
        );

        // 4. While the superseded H2 stream is still draining, repeated sync_policy calls
        //    with the active key must NOT scan the pool/h2 maps.
        let scans_before = upstream.sync_policy_scans.load(Ordering::Relaxed);
        for _ in 0..10 {
            upstream.sync_policy_at(policy_key_b, 0);
        }
        assert_eq!(
            upstream.sync_policy_scans.load(Ordering::Relaxed),
            scans_before,
            "sync_policy must not rescan while superseded H2 stream drains"
        );

        // 5. Release and collect the held H1 response body (Lease::drop -> Pool::put):
        //    the superseded H1 connection must be dropped rather than re-pooled.
        let retired_before = upstream
            .pool
            .events
            .with_label_values(&["return_dropped_policy_retired"])
            .get();
        release_h1.notify_one();
        let h1_bytes = held_h1_resp.collect().await.unwrap().to_bytes();
        assert_eq!(h1_bytes.as_ref(), b"active-h1");
        tokio::time::timeout(Duration::from_secs(1), closed.recv())
            .await
            .expect("late-returned superseded H1 connection must close promptly (< 1s)")
            .expect("channel open");
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 0);
        assert_eq!(
            upstream
                .pool
                .events
                .with_label_values(&["return_dropped_policy_retired"])
                .get(),
            retired_before + 1
        );

        // 6. Complete the active H2 stream cleanly, then confirm its connection retires promptly.
        release_stream.notify_one();
        let bytes = active_resp.collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), b"active-ok");
        tokio::time::timeout(Duration::from_secs(1), closed.recv())
            .await
            .expect("drained superseded H2 connection must close promptly (< 1s)")
            .expect("channel open");
        assert!(upstream.h2.is_empty());
    }

    #[tokio::test]
    async fn upstream_unified_tls_enforces_cert_blocked_unverified_p256_and_withheld_dial1_dial2() {
        use minkgw_dataplane_core::tls_policy::CompiledTlsPolicy;
        use rama::http::body::util::BodyExt;
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
        };
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

        let (_p256_ca, p256_cert, _p256_key, p256_pem) =
            issue(&PKCS_ECDSA_P256_SHA256, "backend.test", false);
        let (_p384_ca, p384_cert, _p384_key, p384_pem) =
            issue(&PKCS_ECDSA_P384_SHA384, "backend.test", false);
        let (cli_ca, cli_cert, cli_key, _cli_pem) = issue(&PKCS_ED25519, "gw-client", true);

        let upstream = Upstream::new(Executor::default());

        // 1. cert_blocked fails closed with TlsPolicyError before dialing (0 TCP accepts).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let accept_task = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
            }
        });
        let req = Request::builder()
            .uri(format!("https://{addr}/"))
            .body(Body::empty())
            .unwrap();
        let (_p256_cli_ca, p256_cli_cert, p256_cli_key, _p256_cli_pem) =
            issue(&PKCS_ECDSA_P256_SHA256, "gw-client-p256", true);
        let p256_cli_id = Arc::new(minkgw_dataplane_core::router::ClientIdentity::new(
            vec![p256_cli_cert],
            p256_cli_key,
        ));
        let block_p256 = Arc::new(
            CompiledTlsPolicy::compile_from_proto(&minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce_policy_digest: "enf-p256".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        );
        req.extensions().insert(UpstreamTlsRequest {
            server_name: "backend.test".into(),
            mode: UpstreamTlsMode::Unverified,
            client_identity: Some(p256_cli_id),
            enforce: block_p256.enforce_backend.clone(),
            audit: None,
            enforce_epoch: None,
            policy_key: 99,
            backend_service: None,
            backend_port: None,
        });
        let err = upstream
            .send(
                req,
                UpstreamTarget {
                    addr,
                    tls: true,
                    tls_key: 99 | (1 << 63),
                    h2: false,
                },
            )
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<TlsPolicyError>().is_some());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
        accept_task.abort();

        // 2. Unverified mode: positive control (no policy) returns 200 "ok", then
        //    block-P-256 enforce rejects with TlsPolicyError and sends 0 HTTP bytes.
        let block_p256 = Arc::new(
            CompiledTlsPolicy::compile_from_proto(&minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce_policy_digest: "enf-p256".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        );
        let mut p256_srv = rustls::ServerConfig::builder_with_provider(
            minkgw_dataplane_core::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(p256_cert)],
            PrivateKeyDer::from_pem_slice(p256_pem.as_bytes()).unwrap(),
        )
        .unwrap();
        p256_srv.alpn_protocols = vec![b"http/1.1".to_vec()];
        let p256_acc = rama::tls::rustls::dep::tokio_rustls::TlsAcceptor::from(Arc::new(p256_srv));
        let p256_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p256_addr = p256_listener.local_addr().unwrap();
        let http_bytes = Arc::new(AtomicUsize::new(0));
        let http_bytes_srv = Arc::clone(&http_bytes);
        let p256_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = p256_listener.accept().await else {
                    break;
                };
                let acc = p256_acc.clone();
                let http_bytes_srv = Arc::clone(&http_bytes_srv);
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(s).await {
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = tls.read(&mut buf).await
                            && n > 0
                        {
                            http_bytes_srv.fetch_add(n, Ordering::SeqCst);
                            let _ = tls
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                            let _ = tls.shutdown().await;
                        }
                    }
                });
            }
        });

        // 2a. Positive control without enforce policy succeeds with 200 "ok".
        let req_ok = Request::builder()
            .uri(format!("https://{p256_addr}/"))
            .body(Body::empty())
            .unwrap();
        req_ok.extensions().insert(UpstreamTlsRequest {
            server_name: "backend.test".into(),
            mode: UpstreamTlsMode::Unverified,
            client_identity: None,
            enforce: None,
            audit: None,
            enforce_epoch: None,
            policy_key: 0,
            backend_service: None,
            backend_port: None,
        });
        let resp_ok = upstream
            .send(
                req_ok,
                UpstreamTarget {
                    addr: p256_addr,
                    tls: true,
                    tls_key: 99_000 | (1 << 63),
                    h2: false,
                },
            )
            .await
            .expect("no-policy unverified P-256 request must succeed");
        assert_eq!(resp_ok.status(), 200);
        let body_ok = resp_ok.collect().await.unwrap().to_bytes();
        assert_eq!(body_ok.as_ref(), b"ok");
        assert!(http_bytes.load(Ordering::SeqCst) > 0);

        // 2b. Reset counter and enforce block-P-256 on the P-256 leaf:
        //     ClientHello omits ECDSA_NISTP256_SHA256 so the server aborts with
        //     a fatal HandshakeFailure alert (NOT EOF) before sending any cert.
        http_bytes.store(0, Ordering::SeqCst);
        let req_enf = Request::builder()
            .uri(format!("https://{p256_addr}/"))
            .body(Body::empty())
            .unwrap();
        req_enf.extensions().insert(UpstreamTlsRequest {
            server_name: "backend.test".into(),
            mode: UpstreamTlsMode::Unverified,
            client_identity: None,
            enforce: block_p256.enforce_backend.clone(),
            audit: None,
            enforce_epoch: None,
            policy_key: block_p256.backend_enforce_key(),
            backend_service: None,
            backend_port: None,
        });
        let err = upstream
            .send(
                req_enf,
                UpstreamTarget {
                    addr: p256_addr,
                    tls: true,
                    tls_key: 100 | (1 << 63),
                    h2: false,
                },
            )
            .await
            .expect_err("unverified upstream under enforce must reject P-256 server cert");
        assert!(
            err.to_string().contains("HandshakeFailure"),
            "expected fatal HandshakeFailure alert (not EOF) for P-256 leaf, got: {err}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            http_bytes.load(Ordering::SeqCst),
            0,
            "zero HTTP bytes may reach P-256 backend under enforce"
        );
        p256_task.abort();

        // 2c. P-384 leaf signed by a blocked P-256 intermediate under Unverified mode:
        //     handshake reaches PolicyServerCertVerifier::with_no_chain_check and
        //     must return typed TlsPolicyError with 0 HTTP bytes.
        let mut root_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_p.distinguished_name.push(DnType::CommonName, "r-p384");
        let root_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let _root_c = root_p.self_signed(&root_k).unwrap();
        let root_issuer = Issuer::new(root_p, &root_k);
        let mut int_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        int_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        int_p.distinguished_name.push(DnType::CommonName, "i-p256");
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
        let mut chain_srv = rustls::ServerConfig::builder_with_provider(
            minkgw_dataplane_core::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(leaf_c.der().to_vec()),
                CertificateDer::from(int_c.der().to_vec()),
            ],
            PrivateKeyDer::from_pem_slice(leaf_k.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
        chain_srv.alpn_protocols = vec![b"http/1.1".to_vec()];
        let chain_acc =
            rama::tls::rustls::dep::tokio_rustls::TlsAcceptor::from(Arc::new(chain_srv));
        let chain_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chain_addr = chain_listener.local_addr().unwrap();
        let chain_http_bytes = Arc::new(AtomicUsize::new(0));
        let chain_http_srv = Arc::clone(&chain_http_bytes);
        let chain_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = chain_listener.accept().await else {
                    break;
                };
                let acc = chain_acc.clone();
                let chain_http_srv = Arc::clone(&chain_http_srv);
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(s).await {
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = tls.read(&mut buf).await
                            && n > 0
                        {
                            chain_http_srv.fetch_add(n, Ordering::SeqCst);
                            let _ = tls
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                            let _ = tls.shutdown().await;
                        }
                    }
                });
            }
        });
        let req_chain = Request::builder()
            .uri(format!("https://{chain_addr}/"))
            .body(Body::empty())
            .unwrap();
        req_chain.extensions().insert(UpstreamTlsRequest {
            server_name: "backend.test".into(),
            mode: UpstreamTlsMode::Unverified,
            client_identity: None,
            enforce: block_p256.enforce_backend.clone(),
            audit: None,
            enforce_epoch: None,
            policy_key: block_p256.backend_enforce_key(),
            backend_service: None,
            backend_port: None,
        });
        let chain_err = upstream
            .send(
                req_chain,
                UpstreamTarget {
                    addr: chain_addr,
                    tls: true,
                    tls_key: 100_001 | (1 << 63),
                    h2: false,
                },
            )
            .await
            .expect_err("unverified upstream must reject P-256 intermediate");
        assert!(
            chain_err.downcast_ref::<TlsPolicyError>().is_some(),
            "expected typed TlsPolicyError for blocked P-256 intermediate under Unverified, got: {chain_err}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            chain_http_bytes.load(Ordering::SeqCst),
            0,
            "zero HTTP bytes may reach backend with blocked P-256 intermediate"
        );
        chain_task.abort();

        // 3. client_identity_withheld fails closed on BOTH dial 1 and dial 2
        // against an optional-client-auth TLS 1.2 backend with 0 HTTP bytes sent.
        let mut cli_roots = rustls::RootCertStore::empty();
        cli_roots.add(CertificateDer::from(cli_ca)).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(cli_roots),
            minkgw_dataplane_core::tls::crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(
            minkgw_dataplane_core::tls::crypto_provider(),
        )
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(p384_cert)],
            PrivateKeyDer::from_pem_slice(p384_pem.as_bytes()).unwrap(),
        )
        .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        srv_cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
        let acc = rama::tls::rustls::dep::tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_addr = listener.local_addr().unwrap();
        let bytes_received = Arc::new(AtomicUsize::new(0));
        let bytes_srv = Arc::clone(&bytes_received);
        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (s, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acc.accept(s).await {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = tls.read(&mut buf).await {
                        bytes_srv.fetch_add(n, Ordering::SeqCst);
                    }
                }
            }
        });
        let p384_sig_only = Arc::new(
            CompiledTlsPolicy::compile_from_proto(&minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce_policy_digest: "enf-p384-sig".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    signature_algorithms: vec!["ecdsa_secp384r1_sha384".into()],
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        );
        let identity = Arc::new(ClientIdentity::new(vec![cli_cert], cli_key));
        for dial in 1..=2 {
            let req = Request::builder()
                .uri(format!("https://{w_addr}/secret"))
                .body(Body::empty())
                .unwrap();
            req.extensions().insert(UpstreamTlsRequest {
                server_name: "backend.test".into(),
                mode: UpstreamTlsMode::Unverified,
                client_identity: Some(Arc::clone(&identity)),
                enforce: p384_sig_only.enforce_backend.clone(),
                audit: None,
                enforce_epoch: None,
                policy_key: p384_sig_only.backend_enforce_key(),
                backend_service: None,
                backend_port: None,
            });
            let err = upstream
                .send(
                    req,
                    UpstreamTarget {
                        addr: w_addr,
                        tls: true,
                        tls_key: 101 | (1 << 63),
                        h2: false,
                    },
                )
                .await
                .unwrap_err();
            assert!(
                err.downcast_ref::<TlsPolicyError>().is_some(),
                "dial {dial}: must fail closed with TlsPolicyError"
            );
        }
        srv_task.await.unwrap();
        assert_eq!(
            bytes_received.load(Ordering::SeqCst),
            0,
            "zero HTTP bytes may reach backend when client_identity_withheld fires on dial 1 or dial 2"
        );
    }

    #[tokio::test]
    async fn stale_sync_policy_at_and_stale_h2_add_are_ignored() {
        let upstream = Upstream::new(Executor::default());
        let (key_a, key_b) = (101_u64, 202_u64);
        upstream.sync_policy_at(key_a, 1);
        upstream.sync_policy_at(key_b, 2);
        let scans_after_b = upstream.sync_policy_scans.load(Ordering::Relaxed);

        let (near, _far) = tokio::io::duplex(4096);
        let near = TestIo(near, Extensions::new());
        let conn_b = handshake(near, true, &upstream.exec, &upstream.pool.events, key_b)
            .await
            .unwrap();
        let t_b = UpstreamTarget {
            addr: "127.0.0.1:8443".parse().unwrap(),
            tls: true,
            tls_key: key_b | (1 << 63),
            h2: true,
        };
        upstream.h2_add(t_b, &conn_b);
        assert!(upstream.h2.contains_key(&t_b));

        let t_h1_b = UpstreamTarget {
            addr: "127.0.0.1:8444".parse().unwrap(),
            tls: true,
            tls_key: key_b | (1 << 63),
            h2: false,
        };
        let (near_h1, _far_h1) = tokio::io::duplex(4096);
        let conn_h1_b = handshake(
            TestIo(near_h1, Extensions::new()),
            false,
            &upstream.exec,
            &upstream.pool.events,
            key_b,
        )
        .await
        .unwrap();
        upstream.pool.put(t_h1_b, conn_h1_b);
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 1);

        // Stale snapshot (gen 1 < gen 2) must NOT roll active_policy_key back,
        // must NOT increment sync_policy_scans, and must NOT evict key_b conns.
        upstream.sync_policy_at(key_a, 1);
        assert_eq!(upstream.active_policy_key.load(Ordering::Acquire), key_b);
        assert_eq!(upstream.active_policy_generation.load(Ordering::Acquire), 2);
        assert_eq!(
            upstream.sync_policy_scans.load(Ordering::Relaxed),
            scans_after_b
        );
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 1);
        assert!(upstream.h2.contains_key(&t_b));

        // Stale h2_add (both Vacant and Occupied) must be dropped without inserting.
        let (near_a, _far_a) = tokio::io::duplex(4096);
        let conn_a = handshake(
            TestIo(near_a, Extensions::new()),
            true,
            &upstream.exec,
            &upstream.pool.events,
            key_a,
        )
        .await
        .unwrap();
        let t_a_vacant = UpstreamTarget {
            addr: "127.0.0.1:9443".parse().unwrap(),
            tls: true,
            tls_key: key_a | (1 << 63),
            h2: true,
        };
        let dropped_before = upstream
            .pool
            .events
            .with_label_values(&["h2_insert_dropped_policy_retired"])
            .get();
        upstream.h2_add(t_a_vacant, &conn_a);
        assert!(!upstream.h2.contains_key(&t_a_vacant));
        upstream.h2_add(t_b, &conn_a);
        assert_eq!(upstream.h2.get(&t_b).unwrap().conns.len(), 1);
        assert_eq!(
            upstream
                .pool
                .events
                .with_label_values(&["h2_insert_dropped_policy_retired"])
                .get(),
            dropped_before + 2
        );
    }
}
