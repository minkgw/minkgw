//! L4 proxy for TLS passthrough (SNI peeking), TCP proxying and the listener
//! manager that binds every Gateway listener port (TCP and UDP).
//!
//! Runs as a separate async task alongside the HTTP proxy.
//! Reads L4Config from an ArcSwap slot populated by config_receiver.
//! TLS passthrough uses SNI extraction from the ClientHello.
//! TCP proxy does raw bidirectional byte copying; UDP is in `udp_proxy`.

use hashbrown::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use log::{info, warn};

use crate::choice::Positions;
use crate::connect::ConnectLimit;
#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::drain::Drain;
use crate::listener_manager::{ListenerManager, SocketBinder};
use crate::router::ServiceLbMap;
use crate::share::{Place, Places};

/// Places for connections, which all ports share. An HTTP or HTTPS connection
/// needs one until the network stack has taken it.
const MAX_L4_CONNECTIONS: usize = 10_000;

/// Pause after a failed accept that is not the fault of one connection. At the
/// limit of open files the waiting connection stays in the queue, so the next
/// accept would fail at once, and the loop would take a CPU and fill the log.
pub(crate) const ACCEPT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

/// Default idle timeout for an L4 session. A session is closed only when
/// *neither* direction has carried bytes for this long, so long-lived protocols
/// (MQTT on 8883, database connections over TCPRoute) stay up as long as they
/// exchange keepalives. Override with `L4_IDLE_TIMEOUT_SECS`.
const DEFAULT_L4_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// How long to wait for a complete TLS ClientHello before giving up on SNI
/// extraction. Large ClientHellos (post-quantum key shares are ~1.7 KB) routinely
/// arrive split across TCP segments; a single `peek()` sees only the first one.
const CLIENT_HELLO_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Initial and maximum sleep durations between re-peeks when a fragmented
/// ClientHello has not received additional bytes yet. Tokio's timer wheel has
/// 1 ms granularity, so starting at 1 ms and doubling up to 5 ms avoids a full
/// 5 ms penalty on back-to-back TCP segments while bounding work on stalled
/// peers.
const CLIENT_HELLO_PEEK_MIN_BACKOFF: std::time::Duration = std::time::Duration::from_millis(1);
const CLIENT_HELLO_PEEK_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_millis(5);

fn next_peek_backoff(current: std::time::Duration) -> std::time::Duration {
    current.saturating_mul(2).min(CLIENT_HELLO_PEEK_MAX_BACKOFF)
}

/// Upper bound on the ClientHello bytes we are willing to peek: a single
/// maximum-size TLS plaintext record (5-byte record header + 16 KB fragment,
/// RFC 8446 §5.1).
const CLIENT_HELLO_PEEK_BUF: usize = 16 * 1024 + 5;

/// Per-direction copy buffer for proxied L4 sessions.
const L4_COPY_BUF: usize = 16 * 1024;

/// Idle timeout for L4 sessions, read once from `L4_IDLE_TIMEOUT_SECS`.
fn l4_idle_timeout() -> std::time::Duration {
    static IDLE: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *IDLE.get_or_init(|| {
        std::env::var("L4_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|secs| *secs > 0)
            .map(std::time::Duration::from_secs)
            .unwrap_or(DEFAULT_L4_IDLE_TIMEOUT)
    })
}

/// Longer idle timeouts count as this one, so that deadlines cannot overflow.
const MAX_L4_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10 * 365 * 86_400);

/// The idle deadline that both directions of a session share, on Tokio's clock.
pub(crate) struct IdleDeadline {
    idle: std::time::Duration,
    start: tokio::time::Instant,
    /// When bytes last moved in either direction, in milliseconds since `start`.
    last_activity: std::sync::atomic::AtomicU64,
}

impl IdleDeadline {
    pub(crate) fn new(idle: std::time::Duration) -> Self {
        Self {
            idle: idle.min(MAX_L4_IDLE_TIMEOUT),
            start: tokio::time::Instant::now(),
            last_activity: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let now = tokio::time::Instant::now().saturating_duration_since(self.start);
        self.last_activity
            .store(now.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> tokio::time::Instant {
        let last = self
            .last_activity
            .load(std::sync::atomic::Ordering::Relaxed);
        self.start + std::time::Duration::from_millis(last) + self.idle
    }

    /// Run `op` until the session has been idle for too long. `timer` may still
    /// be set to an older deadline: it moves only when it fires, not with every
    /// read and write.
    pub(crate) async fn bound<T>(
        &self,
        mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
        op: impl Future<Output = std::io::Result<T>>,
    ) -> std::io::Result<T> {
        use std::task::Poll;

        let timed_out = || {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "session idle timeout",
            )))
        };
        let mut op = std::pin::pin!(op);
        let mut waited = false;
        std::future::poll_fn(|cx| {
            // This task may wake late. An operation that has become ready after
            // the deadline must not restart the session.
            if waited && tokio::time::Instant::now() >= self.get() {
                return timed_out();
            }
            waited = true;
            if let Poll::Ready(done) = op.as_mut().poll(cx) {
                return Poll::Ready(done);
            }
            while timer.as_mut().poll(cx).is_ready() {
                let deadline = self.get();
                #[cfg(all(test, not(coverage)))]
                let deadline = match Mutation::active() {
                    Some(Mutation::TrustStaleTimer) => timer.deadline(),
                    Some(Mutation::RestartIdleTimer) if deadline > timer.deadline() => {
                        tokio::time::Instant::now() + self.idle
                    }
                    _ => deadline,
                };
                if tokio::time::Instant::now() >= deadline {
                    return timed_out();
                }
                timer.as_mut().reset(deadline);
            }
            #[cfg(all(test, not(coverage)))]
            crate::dp_model::record_idle_deadlines(self.get(), timer.deadline());
            Poll::Pending
        })
        .await
    }
}

/// Copy one direction of a proxied session. Returns when the reader hits EOF
/// and the writer has been shut down, or with `TimedOut` when neither direction
/// has carried bytes for the idle timeout, whatever this one is waiting for.
async fn pump<R, W>(reader: &mut R, writer: &mut W, deadline: &IdleDeadline) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut timer = std::pin::pin!(tokio::time::sleep_until(deadline.get()));
    let mut buf = vec![0u8; L4_COPY_BUF];
    let mut total: u64 = 0;
    loop {
        let n = deadline
            .bound(timer.as_mut(), reader.read(&mut buf))
            .await?;
        if n == 0 {
            break;
        }
        deadline.touch();
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let written = deadline.bound(timer.as_mut(), writer.write(rest)).await?;
            if written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            #[cfg(all(test, not(coverage)))]
            if written < rest.len() {
                match Mutation::active() {
                    Some(Mutation::ResendWrittenPrefix) => continue,
                    Some(Mutation::IgnorePartialWrites) => {
                        rest = &rest[written..];
                        continue;
                    }
                    _ => {}
                }
            }
            deadline.touch();
            rest = &rest[written..];
        }
        // A TLS stream accepts bytes that it cannot send yet. Only a flush
        // sends them once the peer reads again.
        #[cfg(all(test, not(coverage)))]
        if Mutation::SkipFlush.is_active() {
            continue;
        }
        deadline.bound(timer.as_mut(), writer.flush()).await?;
        total += n as u64;
    }
    #[cfg(all(test, not(coverage)))]
    match Mutation::active() {
        Some(Mutation::UnboundedShutdown) => {
            let _ = writer.shutdown().await;
            return Ok(total);
        }
        Some(Mutation::FreshShutdownBudget) => deadline.touch(),
        _ => {}
    }
    match deadline.bound(timer.as_mut(), writer.shutdown()).await {
        #[cfg(all(test, not(coverage)))]
        Err(_) if Mutation::SwallowShutdownTimeout.is_active() => Ok(total),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Err(e),
        // The peer may be gone already; all its bytes were written.
        _ => Ok(total),
    }
}

/// Bidirectional copy between two streams that ends when both directions have
/// been idle for `idle`, when either side closes (the other side's write half is
/// shut down and drained like `tokio::io::copy_bidirectional`), or on I/O error.
pub async fn copy_bidirectional_idle<A, B>(
    a: A,
    b: B,
    idle: std::time::Duration,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = IdleDeadline::new(idle);
    let (mut ra, mut wa) = tokio::io::split(a);
    let (mut rb, mut wb) = tokio::io::split(b);
    tokio::try_join!(
        pump(&mut ra, &mut wb, &deadline),
        pump(&mut rb, &mut wa, &deadline),
    )
}

/// Proxy a client stream to an upstream until EOF or idle timeout. Idle
/// timeouts are a normal end of session, not an error.
async fn proxy_streams<A, B>(client: A, upstream: B) -> Result<(), Box<dyn std::error::Error>>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    end_session(copy_bidirectional_idle(client, upstream, l4_idle_timeout()).await)
}

/// Tell a normal end of a session from a proxy error.
fn end_session(ended: std::io::Result<(u64, u64)>) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::ErrorKind;
    match ended {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::TimedOut => {
            log::debug!(
                "L4 session closed after {}s idle",
                l4_idle_timeout().as_secs()
            );
            Ok(())
        }
        // A peer hanging up mid-stream (client closes after the handshake,
        // backend resets) is a normal end of session, not a proxy error.
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::NotConnected
            ) =>
        {
            log::debug!("L4 session ended by peer: {e}");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Result of inspecting the bytes peeked from a new connection.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientHelloPeek {
    /// A full ClientHello was parsed; carries the lowercased SNI if present.
    Complete(Option<String>),
    /// Looks like TLS so far, but the ClientHello has not fully arrived.
    Incomplete,
    /// Not a TLS ClientHello.
    NotTls,
}

/// Classify a prefix of a connection as a (possibly partial) TLS ClientHello.
pub fn classify_client_hello(buf: &[u8]) -> ClientHelloPeek {
    match classify_client_hello_with_summary(buf, false) {
        ClientHelloPeekWithSummary::Complete(sni, _) => ClientHelloPeek::Complete(sni),
        ClientHelloPeekWithSummary::Incomplete => ClientHelloPeek::Incomplete,
        ClientHelloPeekWithSummary::NotTls => ClientHelloPeek::NotTls,
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread has parsed the start of a connection.
    static CLIENT_HELLO_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn classify_client_hello_with_summary(
    buf: &[u8],
    capture_summary: bool,
) -> ClientHelloPeekWithSummary {
    #[cfg(test)]
    CLIENT_HELLO_PARSES.set(CLIENT_HELLO_PARSES.get() + 1);
    let mut acceptor = rustls::server::Acceptor::default();
    let mut rd = buf;
    while !rd.is_empty() {
        // rustls's DeframerVecBuffer caps each read_tls() call at 4096 bytes,
        // so drain the full peeked slice rather than stopping after one call.
        match acceptor.read_tls(&mut rd) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return ClientHelloPeekWithSummary::NotTls,
        }
        match acceptor.accept() {
            Ok(None) => continue,
            Ok(Some(accepted)) => {
                let ch = accepted.client_hello();
                let sni = ch.server_name().map(|s| s.to_ascii_lowercase());
                let summary =
                    capture_summary.then(|| crate::tls_compliance::classify_client_hello(&ch));
                return ClientHelloPeekWithSummary::Complete(sni, summary);
            }
            Err(_) => return ClientHelloPeekWithSummary::NotTls,
        }
    }
    ClientHelloPeekWithSummary::Incomplete
}

/// Peek the ClientHello from a fresh connection without consuming it, waiting
/// (up to `CLIENT_HELLO_DEADLINE`) for TCP segmentation to deliver all of it.
///
/// Returns `TimedOut` if the peer sends no bytes before the deadline, or
/// `ClientHelloPeek::Incomplete` if partial bytes arrived without completing
/// the ClientHello before the deadline.
///
/// `TcpStream::readable()` fires immediately while any bytes are queued, so
/// re-peeks back off exponentially from `1 ms` to `5 ms` while no new bytes
/// arrive. The bytes are parsed again only if there are new ones, and from the
/// third look on at most once per `1 ms`: a parse takes a part of a millisecond
/// if the client splits its ClientHello into many small records.
pub async fn peek_client_hello(stream: &tokio::net::TcpStream) -> std::io::Result<ClientHelloPeek> {
    peek_client_hello_within(stream, CLIENT_HELLO_DEADLINE).await
}

enum ClientHelloPeekWithSummary {
    Complete(
        Option<String>,
        Option<crate::tls_compliance::ClientHelloSummary>,
    ),
    Incomplete,
    NotTls,
}

async fn peek_client_hello_with_summary(
    stream: &tokio::net::TcpStream,
    capture_summary: bool,
) -> std::io::Result<ClientHelloPeekWithSummary> {
    peek_client_hello_within_with_summary(stream, CLIENT_HELLO_DEADLINE, capture_summary).await
}

async fn peek_client_hello_within(
    stream: &tokio::net::TcpStream,
    budget: std::time::Duration,
) -> std::io::Result<ClientHelloPeek> {
    match peek_client_hello_within_with_summary(stream, budget, false).await? {
        ClientHelloPeekWithSummary::Complete(sni, _) => Ok(ClientHelloPeek::Complete(sni)),
        ClientHelloPeekWithSummary::Incomplete => Ok(ClientHelloPeek::Incomplete),
        ClientHelloPeekWithSummary::NotTls => Ok(ClientHelloPeek::NotTls),
    }
}

async fn peek_client_hello_within_with_summary(
    stream: &tokio::net::TcpStream,
    budget: std::time::Duration,
    capture_summary: bool,
) -> std::io::Result<ClientHelloPeekWithSummary> {
    let mut buf = vec![0u8; CLIENT_HELLO_PEEK_BUF];
    let deadline = tokio::time::Instant::now() + budget;
    let mut last_n = 0usize;
    let mut backoff = CLIENT_HELLO_PEEK_MIN_BACKOFF;
    loop {
        let n = match tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await {
            Ok(res) => res?,
            Err(_) if last_n > 0 => return Ok(ClientHelloPeekWithSummary::Incomplete),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for ClientHello",
                ));
            }
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before ClientHello",
            ));
        }
        let peeked = if n == last_n {
            ClientHelloPeekWithSummary::Incomplete
        } else {
            classify_client_hello_with_summary(&buf[..n], capture_summary)
        };
        match peeked {
            ClientHelloPeekWithSummary::Incomplete if n < buf.len() => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Ok(ClientHelloPeekWithSummary::Incomplete);
                }
                if last_n == 0 {
                    tokio::task::yield_now().await;
                } else {
                    if n != last_n {
                        backoff = CLIENT_HELLO_PEEK_MIN_BACKOFF;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    tokio::time::sleep(backoff.min(remaining)).await;
                    backoff = next_peek_backoff(backoff);
                }
                last_n = n;
            }
            ClientHelloPeekWithSummary::Complete(sni, summary) => {
                return Ok(ClientHelloPeekWithSummary::Complete(sni, summary));
            }
            ClientHelloPeekWithSummary::Incomplete => {
                return Ok(ClientHelloPeekWithSummary::Incomplete);
            }
            ClientHelloPeekWithSummary::NotTls => return Ok(ClientHelloPeekWithSummary::NotTls),
        }
    }
}

/// Shared L4 configuration slot, updated atomically from gRPC config stream.
pub type L4ConfigSlot = Arc<ArcSwap<L4Config>>;

/// L4 routing configuration for TLS passthrough and TCP proxy.
#[derive(Debug, Clone, Default)]
pub struct L4Config {
    /// Per-listener TLS passthrough routing. Each entry is a listener with its
    /// hostname restriction and its own set of route hostnames → backends.
    /// The SNI mux finds the most specific matching listener first, then looks
    /// up the route within that listener's scope.
    pub tls_listeners: Vec<TlsPassthroughListener>,
    /// Listener port -> weighted TCP backends (TCPRoute).
    pub tcp_proxy: HashMap<u16, Arc<L4RouteTarget>>,
    /// UDP listener port -> weighted UDP backends (UDPRoute).
    pub udp_proxy: HashMap<u16, Arc<L4RouteTarget>>,
    /// Ports with at least one HTTP (plaintext) Gateway listener. Connections
    /// are handed to the network stack's HTTP service as-is.
    pub http_ports: std::collections::BTreeSet<u16>,
    /// Ports with at least one HTTPS Gateway listener. Connections go through
    /// the SNI decision (TLS passthrough / TLSRoute terminate / HTTPS hand-off).
    pub https_ports: std::collections::BTreeSet<u16>,
    /// Port -> hostnames of its HTTPS Gateway listeners. A TLS listener of the
    /// port gets only the names that none of them claims more specifically.
    pub https_hostnames: HashMap<u16, Vec<String>>,
    /// Ports with at least one TLS (TLSRoute) Gateway listener, bound even
    /// before any TLSRoute attaches so the listener is reachable the moment the
    /// Gateway is programmed (SNI decision; no matching route => drop).
    pub tls_ports: std::collections::BTreeSet<u16>,
    /// Ports with at least one TCP Gateway listener, bound even before a
    /// TCPRoute attaches (connections are dropped until one does).
    pub tcp_ports: std::collections::BTreeSet<u16>,
    /// Ports with at least one UDP Gateway listener, bound even before a
    /// UDPRoute attaches (datagrams are dropped until one does).
    pub udp_ports: std::collections::BTreeSet<u16>,
    /// Per-`(namespace, service, port)` `BackendTLSPolicy` state (re-encryption
    /// on `TLSRoute` Terminate listeners).
    pub backend_tls: HashMap<crate::router::NamespacedBackendKey, crate::router::BackendTlsEntry>,
    /// Per-`(namespace, service, port)` endpoint pools so identically named
    /// Services in different namespaces stay isolated on L4 TLS routes.
    pub namespaced_lbs: HashMap<crate::router::NamespacedBackendKey, Arc<crate::pool::Pool>>,
    /// Optional Gateway backend client certificate (`spec.tls.backend.clientCertificateRef`).
    pub client_identity: Option<Arc<crate::router::ClientIdentity>>,
    /// True when `GatewayBackendTls.cert_blocked == true` for this Gateway;
    /// outbound `TLSRoute` `Terminate` TLS dials fail closed.
    pub client_cert_blocked: bool,
    /// Optional compiled per-Gateway TLS crypto policy (used for `TLSRoute`
    /// `Terminate` upstream TLS re-encryption).
    pub tls_policy: Option<Arc<crate::tls_policy::CompiledTlsPolicy>>,
    /// Frontend enforce-policy epoch bound to this `L4Config` snapshot.
    pub frontend_enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    /// Backend enforce-policy epoch bound to this `L4Config` snapshot.
    pub backend_enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    /// Cached upstream TLS client configurations built lazily from `backend_tls`
    /// + `client_identity` + `tls_policy` for this config snapshot.
    pub(crate) tls_client_configs: Arc<
        dashmap::DashMap<crate::router::NamespacedBackendKey, crate::tls::CachedBackendTlsConfig>,
    >,
}

impl L4Config {
    /// Return a cached or freshly constructed `rustls::ClientConfig` (plus an
    /// optional per-dial `client_identity_withheld` flag when backend `enforce`
    /// and a client identity are both active) for a valid `BackendTLSPolicy`
    /// targeting `(namespace, service, port)`.
    pub(crate) fn backend_tls_client_config_with_recorder(
        &self,
        namespace: &str,
        service: &str,
        port: u16,
        info: &crate::router::BackendTlsInfo,
        recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
    ) -> Result<
        (
            Arc<rustls::ClientConfig>,
            Option<Arc<std::sync::atomic::AtomicBool>>,
        ),
        crate::tls::BackendTlsConfigError,
    > {
        if self.client_cert_blocked {
            return Err(
                crate::tls::BackendTlsConfigError::ClientCertBlockedByPolicy {
                    blocked_alg: None,
                    message: format!(
                        "Gateway backend client certificate is blocked by TLS crypto policy; refusing upstream TLS connection to {namespace}/{service}:{port}"
                    ),
                },
            );
        }
        let key: crate::router::NamespacedBackendKey =
            (Arc::from(namespace), Arc::from(service), port);
        if let Some(existing) = self.tls_client_configs.get(&key) {
            return Ok(existing.value().for_dial());
        }
        let enforce = self
            .tls_policy
            .as_deref()
            .and_then(|p| p.enforce_backend.as_ref());
        let audit = self
            .tls_policy
            .as_deref()
            .and_then(|p| p.audit_backend.as_ref());
        let built = crate::tls::build_backend_tls_client_config_for_policy_with_audit(
            info,
            self.client_identity.as_deref(),
            enforce,
            audit,
            recorder,
        )?;
        let dial = built.for_dial();
        self.tls_client_configs.insert(key, built);
        Ok(dial)
    }
}

/// One backendRef of a TLSRoute, TCPRoute or UDPRoute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L4Backend {
    pub namespace: String,
    pub service: String,
    pub port: u16,
    pub weight: u32,
}

/// The Gateway listener that a TLSRoute, TCPRoute or UDPRoute is attached to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L4Listener {
    pub gateway_namespace: String,
    pub gateway_name: String,
    pub name: String,
}

/// The backends programmed for one TCP or UDP listener port, or for the
/// hostnames of a TLSRoute, selected per connection (TCP, TLS) or per client
/// session (UDP) by weighted round robin. Backends with weight 0 never receive
/// traffic.
///
/// A new config keeps the target, and with it the position of the rotation,
/// while the listener, its port and the list of backends stay the same.
#[derive(Debug)]
pub struct L4RouteTarget {
    pub listener: L4Listener,
    pub backends: Vec<L4Backend>,
    total_weight: u64,
    /// How far apart in the list of weights two connections in a row are.
    stride: u64,
    counter: std::sync::atomic::AtomicU64,
}

impl L4RouteTarget {
    pub fn new(listener: L4Listener, backends: Vec<L4Backend>) -> Self {
        let total_weight = backends.iter().map(|b| b.weight as u64).sum();
        Self {
            listener,
            backends,
            total_weight,
            stride: rotation_stride(total_weight),
            counter: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// One backend that gets everything.
    #[cfg(test)]
    pub(crate) fn to(namespace: &str, service: &str, port: u16) -> Arc<Self> {
        let backend = L4Backend {
            namespace: namespace.into(),
            service: service.into(),
            port,
            weight: 1,
        };
        Arc::new(Self::new(Default::default(), vec![backend]))
    }

    /// Weighted round-robin choice. Deterministic: over `total_weight`
    /// consecutive connections each backend is chosen exactly `weight` times,
    /// which keeps the conformance suite's ±5% tolerance trivially. The choices
    /// of a backend are spread over the rotation, so that each has about its
    /// share after a few connections too.
    pub fn select(&self) -> Option<&L4Backend> {
        self.select_at(&mut &self.counter)
    }

    /// [`Self::select`] with the position from `positions`. Only a list with a
    /// non-zero total draws one.
    fn select_at(&self, positions: &mut impl Positions) -> Option<&L4Backend> {
        if self.total_weight == 0 {
            #[cfg(all(test, not(coverage)))]
            match Mutation::active() {
                Some(Mutation::ForwardZeroTotal) => return self.backends.first(),
                Some(Mutation::ZeroTotalDrawsPosition) => _ = positions.position(),
                _ => {}
            }
            return None;
        }
        let n = u128::from(positions.position()) * u128::from(self.stride);
        let n = (n % u128::from(self.total_weight)) as u64;
        let mut cumulative = 0u64;
        self.backends.iter().find(|b| {
            cumulative += b.weight as u64;
            let within = n < cumulative;
            #[cfg(all(test, not(coverage)))]
            let within = within || (Mutation::InclusiveInterval.is_active() && n == cumulative);
            within
        })
    }

    /// The next position of the rotation, for the model's state key.
    #[cfg(all(test, not(coverage)))]
    pub(crate) fn position(&self) -> u64 {
        self.counter.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// A stride that visits all places of a rotation of `total` before it comes to
/// one again, and spreads the first ones evenly: the golden section of `total`,
/// or the next number without a common divisor.
fn rotation_stride(total: u64) -> u64 {
    fn divisor(a: u64, b: u64) -> u64 {
        if b == 0 { a } else { divisor(b, a % b) }
    }
    // 2^64 divided by the golden ratio.
    const GOLDEN: u128 = 0x9E37_79B9_7F4A_7C15;
    let section = ((u128::from(total) * GOLDEN) >> 64) as u64;
    (section.max(1)..total)
        .find(|stride| divisor(total, *stride) == 1)
        .unwrap_or(1)
}

/// TLS mode for a TLS listener.
#[derive(Debug, Clone, PartialEq)]
pub enum TlsMode {
    Passthrough,
    Terminate,
}

/// Canonical equality key for reusing a prebuilt `TLSRoute` `Terminate`
/// `Arc<rustls::ServerConfig>` across endpoint-only config updates.
#[derive(PartialEq, Eq)]
pub(crate) struct TerminateConfigKey {
    pub cert_pem: String,
    pub key_pem: String,
    pub policy: Option<Arc<crate::tls_policy::CompiledTlsPolicy>>,
    pub has_recorder: bool,
}

impl Drop for TerminateConfigKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key_pem.zeroize();
        self.cert_pem.zeroize();
    }
}

impl std::fmt::Debug for TerminateConfigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminateConfigKey")
            .field("has_policy", &self.policy.is_some())
            .finish_non_exhaustive()
    }
}

/// A TLS listener with its hostname restriction and routes.
/// Handles both Passthrough and Terminate modes.
#[derive(Debug, Clone)]
pub struct TlsPassthroughListener {
    /// Listener hostname restriction (empty = match all).
    pub hostname: String,
    /// Route hostnames → backends within this listener's scope.
    /// These are effective hostnames (intersection of route and listener hostnames).
    pub routes: HashMap<String, Arc<L4RouteTarget>>,
    /// TLS mode: Passthrough (forward encrypted) or Terminate (decrypt then proxy).
    pub tls_mode: TlsMode,
    /// For Terminate mode: the TLS certificate for termination.
    pub cert: Option<Arc<rustls::sign::CertifiedKey>>,
    /// Prebuilt `rustls::ServerConfig` for `Terminate` mode (or a deny-all
    /// `ServerConfig` emitting `access_denied` when `cert_blocked == true`).
    pub terminate_server_config: Option<Arc<rustls::ServerConfig>>,
    /// Explicit deny-all tombstone when the controller marked this `Terminate`
    /// listener's certificate as blocked (`tls_cert_blocked`) or dataplane
    /// classification rejected it under `enforce`. Distinct from a malformed
    /// or missing certificate (`cert == None && !cert_blocked`).
    pub cert_blocked: bool,
    /// Pre-classified SPKI info for `cert` (zero-ASN.1-parse frontend audit).
    pub cert_info: Option<crate::tls_policy::CertKeyInfo>,
    /// Compiled TLS crypto policy governing this listener (for frontend audit/reject).
    pub policy: Option<Arc<crate::tls_policy::CompiledTlsPolicy>>,
    /// Equality key of `terminate_server_config` for reuse across endpoint-only
    /// config updates.
    pub(crate) terminate_config_key: Option<Arc<TerminateConfigKey>>,
    /// Gateway listener port (used to determine which port to bind).
    pub listener_port: u16,
}

/// Extract SNI (server_name) from a TLS ClientHello message.
///
/// Uses rustls Acceptor to parse the ClientHello and extract the SNI extension.
/// Returns None if the data is not a valid TLS ClientHello or lacks an SNI extension.
#[cfg(test)]
pub fn peek_sni(buf: &[u8]) -> Option<String> {
    match classify_client_hello(buf) {
        ClientHelloPeek::Complete(sni) => sni,
        ClientHelloPeek::Incomplete | ClientHelloPeek::NotTls => None,
    }
}

/// SNI multiplexer routing decision.
#[derive(Debug)]
pub enum MuxDecision {
    /// Forward the connection as-is to the backend (TLS passthrough).
    Passthrough {
        namespace: String,
        service: String,
        port: u16,
    },
    /// Forward the connection to the network stack's HTTPS listener (TLS termination for HTTPS/HTTPRoutes).
    Terminate,
    /// TLS Terminate mode for TLSRoute: decrypt TLS at the proxy and proxy to backend
    /// (originating upstream TLS when a `BackendTLSPolicy` targets the backend).
    TlsTerminate {
        namespace: String,
        service: String,
        port: u16,
        cert: Arc<rustls::sign::CertifiedKey>,
        server_config: Option<Arc<rustls::ServerConfig>>,
        cert_info: Option<crate::tls_policy::CertKeyInfo>,
        policy: Option<Arc<crate::tls_policy::CompiledTlsPolicy>>,
    },
    /// Reject the connection (drop it). Used when SNI matches a TLS Passthrough listener
    /// hostname but no passthrough route exists for it, when no backend of the route
    /// has a weight, or when a Terminate listener's
    /// certificate is blocked or unusable.
    Reject,
}

/// Determine the SNI mux routing decision for a given L4Config and optional SNI hostname.
///
/// Uses per-listener scoped routing:
/// 1. Find the most specific TLS Passthrough listener whose hostname matches the SNI
/// 2. Within that listener's routes, find a matching route (exact then wildcard)
/// 3. If route found → Passthrough to the next of its backends
/// 4. If listener matches but no route → Reject (connection dropped)
/// 5. If no listener matches → Terminate (forward to the network stack for HTTPS)
#[cfg(test)]
pub fn sni_mux_decision(cfg: &L4Config, sni: Option<&str>) -> MuxDecision {
    let https_hostnames = cfg.https_hostnames.values().flatten();
    sni_mux_decision_over(cfg.tls_listeners.iter(), https_hostnames, sni)
}

fn sni_mux_decision_over<'a>(
    listeners: impl IntoIterator<Item = &'a TlsPassthroughListener>,
    https_hostnames: impl IntoIterator<Item = &'a String>,
    sni: Option<&str>,
) -> MuxDecision {
    // `a.example.com.` names the same host as `a.example.com`.
    let hostname = match sni.map(|h| h.strip_suffix('.').unwrap_or(h)) {
        Some(h) if !h.is_empty() => h,
        _ => return MuxDecision::Terminate,
    };

    // Find the most specific matching listener.
    // Specificity: exact > *.subdomain > *.tld > empty (match-all).
    // More dots in a wildcard = more specific. A more specific HTTPS listener
    // keeps the name from it.
    let specificity = |listener_hostname: &str| {
        let (matches, specificity) = listener_matches_sni(listener_hostname, hostname);
        matches.then_some(specificity)
    };
    let best_listener = find_best_matching_listener(hostname, listeners).filter(|tls| {
        let tls = specificity(&tls.hostname);
        #[cfg(all(test, not(coverage)))]
        let tls = tls.filter(|_| !Mutation::HttpsListenersFirst.is_active());
        !https_hostnames.into_iter().any(|h| specificity(h) > tls)
    });

    match best_listener {
        Some(listener) => {
            // Listener matched — look up route within this listener's scope
            let route = lookup_route_in_listener(hostname, &listener.routes);
            if let Some(target) = route.and_then(|route| route.select()) {
                match listener.tls_mode {
                    TlsMode::Passthrough => MuxDecision::Passthrough {
                        namespace: target.namespace.clone(),
                        service: target.service.clone(),
                        port: target.port,
                    },
                    TlsMode::Terminate => {
                        if listener.cert_blocked {
                            MuxDecision::Reject
                        } else if let Some(ref cert) = listener.cert {
                            MuxDecision::TlsTerminate {
                                namespace: target.namespace.clone(),
                                service: target.service.clone(),
                                port: target.port,
                                cert: cert.clone(),
                                server_config: listener.terminate_server_config.clone(),
                                cert_info: listener.cert_info.clone(),
                                policy: listener.policy.clone(),
                            }
                        } else {
                            // Terminate mode but no cert — reject
                            MuxDecision::Reject
                        }
                    }
                }
            } else {
                // Listener matched but no route with a backend exists → reject
                MuxDecision::Reject
            }
        }
        None => {
            // No TLS listener gets the name → forward to the network stack for HTTPS
            MuxDecision::Terminate
        }
    }
}

/// Find the most specific TLS Passthrough listener matching the given SNI hostname.
/// Returns None if no listener matches.
fn find_best_matching_listener<'a>(
    sni: &str,
    listeners: impl IntoIterator<Item = &'a TlsPassthroughListener>,
) -> Option<&'a TlsPassthroughListener> {
    let mut best: Option<&TlsPassthroughListener> = None;
    let mut best_specificity: usize = 0; // higher = more specific

    for listener in listeners {
        let (matches, specificity) = listener_matches_sni(&listener.hostname, sni);
        if matches && specificity >= best_specificity {
            // Prefer more specific (higher specificity), or first match at same level
            if specificity > best_specificity || best.is_none() {
                best = Some(listener);
                best_specificity = specificity;
            }
        }
    }
    best
}

/// Check if a listener hostname matches an SNI, and return specificity score.
/// Empty hostname = match all (specificity 1).
/// Wildcard = match subdomains (specificity = number of dots + 2).
/// Exact = highest (specificity = 1000).
fn listener_matches_sni(listener_hostname: &str, sni: &str) -> (bool, usize) {
    if listener_hostname.is_empty() {
        // Empty = match all
        return (true, 1);
    }
    if listener_hostname.starts_with("*.") {
        let suffix = &listener_hostname[1..]; // ".example.com"
        if sni.ends_with(suffix) && sni.len() > suffix.len() {
            // Gateway API allows multi-level subdomain matching for routing
            // (e.g., *.example.com matches foo.bar.example.com).
            // Note: RFC 6125 single-label restriction applies to cert selection
            // in tls.rs, not to hostname routing here.
            let specificity = suffix.matches('.').count() + 2;
            return (true, specificity);
        }
        return (false, 0);
    }
    // Exact match
    if sni.eq_ignore_ascii_case(listener_hostname) {
        return (true, 1000);
    }
    (false, 0)
}

/// Look up a route within a listener's route map. Tries exact match first,
/// then wildcard matching (*.suffix).
fn lookup_route_in_listener<'a>(
    sni: &str,
    routes: &'a HashMap<String, Arc<L4RouteTarget>>,
) -> Option<&'a L4RouteTarget> {
    // Exact match first
    if let Some(backend) = routes.get(sni) {
        return Some(backend);
    }
    // Wildcard match
    let mut search = sni;
    while let Some(dot) = search.find('.') {
        let wildcard = format!("*.{}", &search[dot + 1..]);
        if let Some(backend) = routes.get(&wildcard) {
            return Some(backend);
        }
        search = &search[dot + 1..];
    }
    None
}

/// Resolve a backend address from the ServiceLbMap.
///
/// Returns the backend address as "ip:port" or None if no endpoints found.
pub fn resolve_backend(lbs: &ServiceLbMap, service: &str, port: u16) -> Option<String> {
    let guard = lbs.load();
    let key = (Arc::from(service), port);
    Some(guard.get(&key)?.select()?.to_string())
}

/// Resolve a backend address using full `(namespace, service, port)` identity
/// in `cfg`. A qualified backend without endpoints there has none. `lbs`, which
/// ignores namespaces, serves only backends without a namespace in a config
/// without backend groups. Compiled configs have neither.
pub fn resolve_namespaced_backend(
    cfg: &L4Config,
    lbs: &ServiceLbMap,
    namespace: &str,
    service: &str,
    port: u16,
) -> Option<String> {
    let unqualified = namespace.is_empty();
    #[cfg(all(test, not(coverage)))]
    let unqualified = unqualified || Mutation::QualifiedNameOnlyFallback.is_active();
    if unqualified && cfg.namespaced_lbs.is_empty() {
        return resolve_backend(lbs, service, port);
    }
    let key = (Arc::from(namespace), Arc::from(service), port);
    Some(cfg.namespaced_lbs.get(&key)?.select()?.to_string())
}

/// Choose the backend of a new TCP connection or UDP session and one of its
/// endpoints. `target` must come from `cfg`. An error is final: the traffic of
/// a backend without endpoints does not move to the others.
pub(crate) fn select_upstream<'a>(
    cfg: &L4Config,
    lbs: &ServiceLbMap,
    target: &'a L4RouteTarget,
    protocol: &str,
    port: u16,
) -> Result<(&'a L4Backend, String), String> {
    let backend = target
        .select()
        .ok_or_else(|| format!("{protocol} route on port {port} has no backend with weight > 0"))?;
    let addr = resolve_upstream(cfg, lbs, backend).ok_or_else(|| {
        format!(
            "no endpoints for {protocol} backend {}/{}:{}",
            backend.namespace, backend.service, backend.port
        )
    })?;
    Ok((backend, addr))
}

/// One of the endpoints that `backend` has in `cfg`. Each call takes a position
/// of the endpoint rotation.
pub(crate) fn resolve_upstream(
    cfg: &L4Config,
    lbs: &ServiceLbMap,
    backend: &L4Backend,
) -> Option<String> {
    #[cfg(all(test, not(coverage)))]
    if Mutation::L4IgnoresNamespace.is_active() {
        return resolve_backend(lbs, &backend.service, backend.port);
    }
    resolve_namespaced_backend(cfg, lbs, &backend.namespace, &backend.service, backend.port)
}

/// Sender half of a hand-off channel into one of the network stack's services. The
/// listener manager pushes accepted connections here as non-blocking
/// `std::net::TcpStream`s; the stack accepts them on its own runtime and speaks
/// HTTP (or runs the TLS handshake) on the original socket. No loopback hop, so
/// the peer address the stack sees is the real client and the local port is the
/// real listener port.
pub type Handoff = tokio::sync::mpsc::Sender<std::net::TcpStream>;

/// The two network-stack entry points every dynamically bound listener port feeds.
#[derive(Clone)]
pub struct Handoffs {
    /// Plaintext HTTP service (HTTP listeners).
    pub http: Handoff,
    /// TLS-terminating HTTPS service (HTTPS listeners, after the SNI decision).
    pub https: Handoff,
}

/// Optional compliance telemetry context for a `TLSRoute` `Terminate` session.
struct TerminateTelemetry {
    recorder: Arc<crate::tls_compliance::TlsComplianceRecorder>,
    listener_port: u16,
    peer_ip: Option<std::net::IpAddr>,
    backend_peer_ip: Option<std::net::IpAddr>,
    sni: Option<String>,
    client_hello: Option<crate::tls_compliance::ClientHelloSummary>,
    cert_info: Option<crate::tls_policy::CertKeyInfo>,
    frontend_enforce: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    frontend_audit: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    signing_key_audited: bool,
    frontend_enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    backend_service: String,
    backend_port: u16,
    backend_sni: Option<String>,
    backend_enforce: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    backend_audit: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    backend_enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    client_identity: Option<Arc<crate::router::ClientIdentity>>,
}

fn record_terminate_frontend_audit(
    tel: &TerminateTelemetry,
    protocol_version: Option<rustls::ProtocolVersion>,
    kx_group: Option<rustls::NamedGroup>,
    signing_callback_ran: bool,
) {
    let Some(audit) = tel.frontend_audit.as_deref() else {
        return;
    };
    let tls_ver_label = protocol_version.map(crate::tls_compliance::protocol_version_label);
    let kx_label = kx_group.map(crate::tls_compliance::kx_group_label);
    let mut emitted_tls_version = false;

    if let Some(summary) = tel.client_hello.as_ref() {
        let mut summary = summary.clone();
        if let Some(ver) = protocol_version {
            summary.offers_tls13 = ver == rustls::ProtocolVersion::TLSv1_3;
        }
        let listener_key_alg = tel.cert_info.as_ref().map(|info| &info.leaf);
        for (reason, alg) in
            crate::tls_compliance::evaluate_client_hello_audit(&summary, audit, listener_key_alg)
        {
            if signing_callback_ran
                && reason == crate::tls_compliance::ViolationReason::SignatureScheme
            {
                // `PolicySigningKey::choose_scheme` owns signature_scheme auditing
                // on full handshakes; avoid double-counting here.
                continue;
            }
            if reason == crate::tls_compliance::ViolationReason::TlsVersion {
                emitted_tls_version = true;
            }
            let mut ev = crate::tls_compliance::ComplianceEvent::new(
                crate::tls_compliance::TlsDirection::Frontend,
                crate::tls_compliance::ComplianceAction::Audited,
                reason,
                alg,
            );
            ev.listener_port = Some(tel.listener_port);
            ev.sni = tel.sni.clone();
            ev.peer_ip = tel.peer_ip;
            ev.tls_version = tls_ver_label;
            ev.kx_group = kx_label;
            tel.recorder.record_violation(&ev);
        }
    }

    if !emitted_tls_version
        && protocol_version
            .is_some_and(|v| !audit.protocol_versions.iter().any(|pv| pv.version == v))
    {
        let ver_label = tls_ver_label.unwrap_or("TLSv1.2");
        let mut ev = crate::tls_compliance::ComplianceEvent::new(
            crate::tls_compliance::TlsDirection::Frontend,
            crate::tls_compliance::ComplianceAction::Audited,
            crate::tls_compliance::ViolationReason::TlsVersion,
            ver_label,
        );
        ev.listener_port = Some(tel.listener_port);
        ev.sni = tel.sni.clone();
        ev.peer_ip = tel.peer_ip;
        ev.tls_version = tls_ver_label;
        ev.kx_group = kx_label;
        tel.recorder.record_violation(&ev);
    }

    if let Some(info) = tel.cert_info.as_ref() {
        if audit.blocks_key(&info.leaf).is_some() {
            let mut ev = crate::tls_compliance::ComplianceEvent::new(
                crate::tls_compliance::TlsDirection::Frontend,
                crate::tls_compliance::ComplianceAction::Audited,
                crate::tls_compliance::ViolationReason::ServerCertKey,
                crate::tls_compliance::algorithm_label(&info.leaf),
            );
            ev.listener_port = Some(tel.listener_port);
            ev.sni = tel.sni.clone();
            ev.peer_ip = tel.peer_ip;
            ev.tls_version = tls_ver_label;
            ev.kx_group = kx_label;
            tel.recorder.record_violation(&ev);
        }
        for inter in &info.intermediates {
            if audit.blocks_key(inter).is_some() {
                let mut ev = crate::tls_compliance::ComplianceEvent::new(
                    crate::tls_compliance::TlsDirection::Frontend,
                    crate::tls_compliance::ComplianceAction::Audited,
                    crate::tls_compliance::ViolationReason::ServerCertKey,
                    crate::tls_compliance::algorithm_label(inter),
                );
                ev.listener_port = Some(tel.listener_port);
                ev.sni = tel.sni.clone();
                ev.peer_ip = tel.peer_ip;
                ev.tls_version = tls_ver_label;
                ev.kx_group = kx_label;
                tel.recorder.record_violation(&ev);
            }
        }
    }
}

/// Perform TLS termination on a raw TCP stream and proxy to a backend,
/// optionally re-encrypting the upstream leg according to a `BackendTLSPolicy`.
async fn handle_tls_terminate(
    stream: tokio::net::TcpStream,
    server_config: Arc<rustls::ServerConfig>,
    backend_addr: &str,
    backend_tls: Option<(
        String,
        Arc<rustls::ClientConfig>,
        Option<Arc<std::sync::atomic::AtomicBool>>,
    )>,
    telemetry: Option<TerminateTelemetry>,
) -> Result<(), Box<dyn std::error::Error>> {
    let limit = ConnectLimit::from_env();
    let connect = tokio::net::TcpStream::connect(backend_addr);
    end_session(
        terminate_tls_with_telemetry(
            stream,
            server_config,
            backend_addr,
            limit,
            connect,
            backend_tls,
            telemetry,
        )
        .await?,
    )
}

/// [`handle_tls_terminate`] over any transport. `connect` runs once the client
/// has completed its handshake. Errors before the first copied byte are the
/// outer ones; the inner result is how the session ended.
#[cfg(test)]
async fn terminate_tls<C, U>(
    stream: C,
    server_config: Arc<rustls::ServerConfig>,
    backend_addr: &str,
    limit: ConnectLimit,
    connect: impl std::future::Future<Output = std::io::Result<U>>,
    backend_tls: Option<(
        String,
        Arc<rustls::ClientConfig>,
        Option<Arc<std::sync::atomic::AtomicBool>>,
    )>,
) -> Result<std::io::Result<(u64, u64)>, Box<dyn std::error::Error>>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    terminate_tls_with_telemetry(
        stream,
        server_config,
        backend_addr,
        limit,
        connect,
        backend_tls,
        None,
    )
    .await
}

async fn terminate_tls_with_telemetry<C, U>(
    stream: C,
    server_config: Arc<rustls::ServerConfig>,
    backend_addr: &str,
    limit: ConnectLimit,
    connect: impl std::future::Future<Output = std::io::Result<U>>,
    backend_tls: Option<(
        String,
        Arc<rustls::ClientConfig>,
        Option<Arc<std::sync::atomic::AtomicBool>>,
    )>,
    telemetry: Option<TerminateTelemetry>,
) -> Result<std::io::Result<(u64, u64)>, Box<dyn std::error::Error>>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    let upstream_tls_params = match backend_tls {
        Some((hostname, client_config, withheld)) => {
            let server_name = rustls_pki_types::ServerName::try_from(hostname.clone())
                .map_err(|e| format!("invalid BackendTLSPolicy hostname '{}': {}", hostname, e))?;
            Some((server_name, TlsConnector::from(client_config), withheld))
        }
        None => None,
    };

    let acceptor = TlsAcceptor::from(server_config);
    let tls_stream = match crate::tls::limit_handshake("client", acceptor.accept(stream)).await {
        Ok(s) => s,
        Err(e) => {
            if let Some(tel) = telemetry.as_ref() {
                let reason = crate::tls_compliance::attribute_frontend_handshake_error(
                    &e,
                    tel.client_hello.as_ref(),
                    tel.frontend_enforce.as_deref(),
                    false,
                );
                tel.recorder.record_handshake_failure(
                    crate::tls_compliance::TlsDirection::Frontend,
                    reason,
                );
                if tel.frontend_enforce.is_some()
                    && let Some((vreason, alg)) =
                        crate::tls_compliance::frontend_policy_rejection_violation(
                            &e,
                            reason,
                            tel.client_hello.as_ref(),
                            tel.frontend_enforce.as_deref(),
                        )
                {
                    let mut ev = crate::tls_compliance::ComplianceEvent::new(
                        crate::tls_compliance::TlsDirection::Frontend,
                        crate::tls_compliance::ComplianceAction::Rejected,
                        vreason,
                        alg,
                    );
                    ev.listener_port = Some(tel.listener_port);
                    ev.sni = tel.sni.clone();
                    ev.peer_ip = tel.peer_ip;
                    tel.recorder.record_violation(&ev);
                }
            }
            return Err(e.into());
        }
    };

    let _frontend_stale = telemetry.as_ref().map(|tel| {
        let conn = tls_stream.get_ref().1;
        let ver = conn.protocol_version();
        let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
        let cs = conn.negotiated_cipher_suite().map(|c| c.suite());
        let signing_callback_ran = tel.signing_key_audited
            && matches!(
                conn.handshake_kind(),
                Some(
                    rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest
                )
            );
        tel.recorder.record_handshake_success_opt(
            crate::tls_compliance::TlsDirection::Frontend,
            ver,
            kx,
            cs,
        );
        record_terminate_frontend_audit(tel, ver, kx, signing_callback_ran);
        tel.frontend_enforce_epoch
            .as_ref()
            .map(crate::tls_compliance::StalePolicyEpoch::acquire)
            .unwrap_or_else(|| {
                tel.recorder
                    .track_connection(crate::tls_compliance::TlsDirection::Frontend)
            })
    });

    let idle = l4_idle_timeout();
    Ok(match upstream_tls_params {
        Some((server_name, connector, withheld)) => {
            let tls_phase = crate::tls_compliance::TlsHandshakePhase::new();
            let tls_phase_dial = tls_phase.clone();
            let dial = async {
                let tcp = connect.await?;
                tls_phase_dial.enter_tls();
                let connect_res = connector.connect(server_name, tcp).await;
                tls_phase_dial.exit_tls();
                match connect_res {
                    Ok(s) => Ok(s),
                    Err(e) => {
                        if let Some(tel) = telemetry.as_ref() {
                            let reason = crate::tls_compliance::attribute_backend_handshake_error(
                                &e,
                                tel.backend_enforce.as_deref(),
                            );
                            tel.recorder.record_handshake_failure(
                                crate::tls_compliance::TlsDirection::Backend,
                                reason,
                            );
                        }
                        Err(e)
                    }
                }
            };
            let upstream_tls = match limit.run(backend_addr, dial).await {
                Ok(s) => s,
                Err(e) => {
                    if let Some(tel) = telemetry.as_ref()
                        && crate::tls_compliance::attribute_backend_handshake_error(
                            &e,
                            tel.backend_enforce.as_deref(),
                        ) == crate::tls_compliance::FailureReason::Timeout
                    {
                        tls_phase.record_timeout_if_in_flight(&tel.recorder);
                    }
                    return Err(e.into());
                }
            };
            if let Some(flag) = withheld
                && flag.load(std::sync::atomic::Ordering::Acquire)
            {
                if let Some(tel) = telemetry.as_ref() {
                    tel.recorder.record_handshake_failure(
                        crate::tls_compliance::TlsDirection::Backend,
                        crate::tls_compliance::FailureReason::SignatureScheme,
                    );
                }
                return Err(format!(
                    "outbound TLS connection to {backend_addr} aborted: client identity withheld by TLS crypto policy"
                )
                .into());
            }
            let _backend_stale = telemetry.as_ref().map(|tel| {
                let conn = upstream_tls.get_ref().1;
                let ver = conn.protocol_version();
                let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
                let cs = conn.negotiated_cipher_suite().map(|c| c.suite());
                tel.recorder.record_handshake_success_opt(
                    crate::tls_compliance::TlsDirection::Backend,
                    ver,
                    kx,
                    cs,
                );
                if let Some(audit) = tel.backend_audit.as_deref() {
                    let ctx = crate::tls_compliance::BackendAuditContext {
                        backend_service: Some(&tel.backend_service),
                        backend_port: Some(tel.backend_port),
                        sni: tel.backend_sni.as_deref(),
                        peer_ip: tel.backend_peer_ip.or_else(|| {
                            backend_addr
                                .parse::<std::net::SocketAddr>()
                                .ok()
                                .map(|sa| sa.ip())
                        }),
                        client_identity_info: tel
                            .client_identity
                            .as_deref()
                            .and_then(|id| id.cert_info.as_ref()),
                        client_identity_leaf_der: tel
                            .client_identity
                            .as_deref()
                            .and_then(|id| id.cert_chain_der.first().map(Vec::as_slice)),
                    };
                    crate::tls_compliance::audit_negotiated_backend_params(
                        audit,
                        &tel.recorder,
                        ver,
                        kx,
                        cs,
                        &ctx,
                    );
                }
                tel.backend_enforce_epoch
                    .as_ref()
                    .map(crate::tls_compliance::StalePolicyEpoch::acquire)
                    .unwrap_or_else(|| {
                        tel.recorder
                            .track_connection(crate::tls_compliance::TlsDirection::Backend)
                    })
            });
            copy_bidirectional_idle(tls_stream, upstream_tls, idle).await
        }
        None => {
            let upstream_tcp = limit.run(backend_addr, connect).await?;
            copy_bidirectional_idle(tls_stream, upstream_tcp, idle).await
        }
    })
}

async fn connect_upstream(addr: &str) -> std::io::Result<tokio::net::TcpStream> {
    let connect = tokio::net::TcpStream::connect(addr);
    ConnectLimit::from_env().run(addr, connect).await
}

/// Hand an accepted connection to one of the network stack's services without a loopback
/// hop. Any bytes already peeked are still in the kernel receive buffer (peek
/// does not consume), so the stack sees the stream from its first byte, and the
/// socket's peer/local addresses are the real ones. The stream is converted to
/// the std type because the listener manager and the stack run on different
/// Tokio runtimes.
pub async fn hand_off_to_stack(
    stream: tokio::net::TcpStream,
    target: &Handoff,
) -> std::io::Result<()> {
    let std_stream = stream.into_std()?;
    target.send(std_stream).await.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "network stack is not accepting handed-off connections",
        )
    })
}

/// Whether the listener manager may bind `port`: never port zero or the ports
/// the network stack itself binds (health, metrics), even if a Gateway asks.
fn is_bindable(port: u16) -> bool {
    port != 0 && !minkgw_types::is_reserved_port(port)
}

/// TCP ports the listener manager should be bound to for a given config: every
/// stream listener port the controller has programmed - HTTP, HTTPS, TLS and
/// TCP alike. Nothing is bound until the first config arrives, which matches
/// readiness (`/readyz` needs a config). UDP ports are [`desired_udp_ports`].
pub fn desired_l4_ports(cfg: &L4Config) -> std::collections::BTreeSet<u16> {
    let mut desired: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    desired.extend(cfg.tcp_proxy.keys().copied());
    desired.extend(cfg.http_ports.iter().copied());
    desired.extend(cfg.https_ports.iter().copied());
    desired.extend(cfg.tls_ports.iter().copied());
    desired.extend(cfg.tcp_ports.iter().copied());
    desired.extend(
        cfg.tls_listeners
            .iter()
            .map(|l| l.listener_port)
            .filter(|p| *p > 0),
    );
    desired.retain(|p| is_bindable(*p));
    desired
}

/// UDP ports the listener manager should be bound to: every UDP listener port,
/// with or without a UDPRoute yet. A UDP port may coincide with a TCP port;
/// the two sockets are independent.
pub fn desired_udp_ports(cfg: &L4Config) -> std::collections::BTreeSet<u16> {
    let mut desired: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    desired.extend(cfg.udp_proxy.keys().copied());
    desired.extend(cfg.udp_ports.iter().copied());
    desired.retain(|p| is_bindable(*p));
    desired
}

/// Accept loop for one listener port. Runs until the drain starts or it is
/// aborted; the connections it accepted go on and hold the drain.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_loop(
    listener: tokio::net::TcpListener,
    port: u16,
    places: Arc<Places>,
    l4_config: L4ConfigSlot,
    lbs: ServiceLbMap,
    handoffs: Handoffs,
    drain: Drain,
    recorder: Option<Arc<crate::tls_compliance::TlsComplianceRecorder>>,
) {
    let _hold = drain.hold();
    let serve = |stream, peer| {
        let peer = crate::listen::canonical(peer);
        let place = match places.take(port) {
            Ok(place) => place,
            Err(held) => {
                warn!(
                    "L4 proxy: connection limit reached on port {port}, which has {held} \
                     connections; dropping connection from {peer}"
                );
                return;
            }
        };

        let cfg = l4_config.clone();
        let lb = lbs.clone();
        let handoffs = handoffs.clone();
        let recorder = recorder.clone();
        let hold = drain.hold();
        tokio::spawn(async move {
            let _hold = hold;
            let connection =
                handle_l4_connection(stream, peer, port, &cfg, &lb, &handoffs, recorder.as_ref());
            serve_connection(place, peer, port, connection).await;
        });
    };
    accept_until_drained(port, &drain, || listener.accept(), serve).await;
}

/// Pass every connection that `accept` returns to `serve`, until the drain
/// starts.
pub(crate) async fn accept_until_drained<S, F>(
    port: u16,
    drain: &Drain,
    accept: impl Fn() -> F,
    serve: impl Fn(S, std::net::SocketAddr),
) where
    F: std::future::Future<Output = std::io::Result<(S, std::net::SocketAddr)>>,
{
    let mut draining = std::pin::pin!(drain.started());
    loop {
        let accepted = tokio::select! {
            biased;
            () = &mut draining => return,
            accepted = accept() => accepted,
        };
        match accepted {
            #[cfg(all(test, not(coverage)))]
            Ok(_) if Mutation::DropAccepted.is_active() => {}
            Ok((stream, peer)) => serve(stream, peer),
            Err(e) => {
                warn!("L4 proxy: accept error on port {}: {}", port, e);
                let pause = !is_connection_error(&e);
                #[cfg(all(test, not(coverage)))]
                let pause = match Mutation::active() {
                    Some(Mutation::RetryAcceptAtOnce) => false,
                    Some(Mutation::PauseAfterEveryAcceptError) => true,
                    _ => pause,
                };
                if pause {
                    #[cfg(all(test, not(coverage)))]
                    if Mutation::PauseOutlivesDrain.is_active() {
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    }
                    tokio::select! {
                        biased;
                        () = &mut draining => return,
                        () = tokio::time::sleep(ACCEPT_RETRY_DELAY) => {}
                    }
                }
            }
        }
    }
}

/// Whether `accept` failed because of the connection that it took from the
/// queue. The next one can be accepted at once.
fn is_connection_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionRefused | ConnectionReset
    )
}

/// Run one connection, which counts against the limit until it has ended.
async fn serve_connection(
    _place: Place,
    peer: std::net::SocketAddr,
    port: u16,
    connection: impl std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
) {
    if let Err(e) = connection.await {
        warn!("L4 proxy: connection from {peer} on port {port} failed: {e}");
    }
}

/// The dataplane's listener manager.
pub async fn run_l4_proxy(
    l4_config: L4ConfigSlot,
    lbs: ServiceLbMap,
    handoffs: Handoffs,
    drain: Drain,
) {
    run_l4_proxy_with_recorder(l4_config, lbs, handoffs, drain, None).await;
}

/// [`run_l4_proxy`] with an optional [`crate::tls_compliance::TlsComplianceRecorder`]
/// attached to `TLSRoute` `Terminate` connections.
pub async fn run_l4_proxy_with_recorder(
    l4_config: L4ConfigSlot,
    lbs: ServiceLbMap,
    handoffs: Handoffs,
    drain: Drain,
    recorder: Option<Arc<crate::tls_compliance::TlsComplianceRecorder>>,
) {
    let hold = drain.hold();
    let mut manager = ListenerManager::new();
    let mut binder = SocketBinder {
        places: Places::new(MAX_L4_CONNECTIONS),
        l4_config: l4_config.clone(),
        lbs,
        handoffs,
        drain: drain.clone(),
        recorder,
    };
    let passes = async {
        loop {
            manager.tick(&l4_config, &mut binder).await;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    };
    tokio::select! {
        // Checked before every pass, so none runs after the start of the drain.
        biased;
        () = drain.started() => {}
        () = passes => {}
    }
    info!("L4 proxy: drain started, no longer accepting connections and UDP clients");
    drop(hold);
    drain.finished().await;
}

/// Handle a single L4 connection.
///
/// Peeks the first bytes to detect TLS ClientHello, then routes accordingly.
async fn handle_l4_connection(
    stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    port: u16,
    l4_config: &L4ConfigSlot,
    lbs: &ServiceLbMap,
    handoffs: &Handoffs,
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = l4_config.load();

    match port_role(&cfg, port) {
        PortRole::Tcp => {
            let Some(target) = cfg.tcp_proxy.get(&port) else {
                log::debug!(
                    "L4 proxy: TCP listener on port {port} has no TCPRoute yet; dropping {peer}"
                );
                drop(stream);
                return Ok(());
            };
            let (backend, addr) = select_upstream(&cfg, lbs, target, "TCP", port)?;
            info!(
                "L4 proxy: TCP connection from {} -> {} ({}/{})",
                peer, addr, backend.namespace, backend.service
            );
            let upstream = connect_upstream(&addr).await?;
            proxy_streams(stream, upstream).await?;
            Ok(())
        }
        PortRole::Http => {
            log::debug!("L4 proxy: HTTP {} on port {} -> HTTP stack", peer, port);
            hand_off_to_stack(stream, &handoffs.http).await?;
            Ok(())
        }
        PortRole::Tls => {
            let capture_summary = recorder.is_some();
            let (sni, client_hello) =
                match peek_client_hello_with_summary(&stream, capture_summary).await? {
                    ClientHelloPeekWithSummary::Complete(sni, summary) => (sni, summary),
                    ClientHelloPeekWithSummary::Incomplete => {
                        log::debug!(
                            "L4 proxy: ClientHello from {} incomplete after deadline",
                            peer
                        );
                        (None, None)
                    }
                    ClientHelloPeekWithSummary::NotTls => (None, None),
                };
            match sni_mux_decision_for_port(&cfg, sni.as_deref(), port) {
                MuxDecision::Passthrough {
                    namespace,
                    service,
                    port: backend_port,
                } => {
                    let addr =
                        resolve_namespaced_backend(&cfg, lbs, &namespace, &service, backend_port)
                            .ok_or_else(|| {
                            format!(
                                "no endpoints for TLS backend {}/{}:{} (SNI={:?})",
                                namespace, service, backend_port, sni
                            )
                        })?;
                    info!("L4 proxy: TLS passthrough {:?} {} -> {}", sni, peer, addr);
                    let upstream = connect_upstream(&addr).await?;
                    proxy_streams(stream, upstream).await?;
                }
                MuxDecision::TlsTerminate {
                    namespace,
                    service,
                    port: backend_port,
                    cert: _,
                    server_config,
                    cert_info,
                    policy,
                } => {
                    let Some(server_config) = server_config else {
                        warn!(
                            "L4 proxy: TLS terminate {:?} {} on port {} has no prebuilt ServerConfig; rejecting",
                            sni, peer, port
                        );
                        return Err(format!(
                            "TLSRoute Terminate listener on port {port} has no prebuilt ServerConfig"
                        )
                        .into());
                    };
                    let mut backend_sni: Option<String> = None;
                    let backend_tls = match crate::router::lookup_backend_tls_entry(
                        &cfg.backend_tls,
                        &namespace,
                        &service,
                        backend_port,
                    ) {
                        None => None,
                        Some(crate::router::BackendTlsEntry::Invalid(reason)) => {
                            warn!(
                                "L4 proxy: BackendTLSPolicy for {}/{}:{} is invalid ({}); rejecting connection without plaintext fallback",
                                namespace, service, backend_port, reason
                            );
                            return Err(format!(
                                "invalid BackendTLSPolicy for {}/{}:{}: {}",
                                namespace, service, backend_port, reason
                            )
                            .into());
                        }
                        Some(crate::router::BackendTlsEntry::Valid(info)) => {
                            backend_sni = Some(info.hostname.to_string());
                            let (client_config, withheld) = match cfg
                                .backend_tls_client_config_with_recorder(
                                    &namespace,
                                    &service,
                                    backend_port,
                                    info,
                                    recorder,
                                ) {
                                Ok(pair) => pair,
                                Err(e) => {
                                    if let Some(rec) = recorder {
                                        crate::tls_compliance::record_backend_config_build_failure(
                                            rec,
                                            &e,
                                            Some(&service),
                                            Some(backend_port),
                                            Some(info.hostname.as_ref()),
                                        );
                                    }
                                    return Err(format!(
                                        "failed to build BackendTLSPolicy client config for {}/{}:{}: {}",
                                        namespace, service, backend_port, e
                                    )
                                    .into());
                                }
                            };
                            Some((info.hostname.to_string(), client_config, withheld))
                        }
                    };
                    let addr =
                        resolve_namespaced_backend(&cfg, lbs, &namespace, &service, backend_port)
                            .ok_or_else(|| {
                            format!(
                                "no endpoints for TLS terminate backend {}/{}:{} (SNI={:?})",
                                namespace, service, backend_port, sni
                            )
                        })?;
                    info!(
                        "L4 proxy: TLS terminate {:?} {} -> {} (re-encrypt={})",
                        sni,
                        peer,
                        addr,
                        backend_tls.is_some()
                    );
                    let backend_peer_ip =
                        addr.parse::<std::net::SocketAddr>().ok().map(|sa| sa.ip());
                    let telemetry = recorder.map(|rec| TerminateTelemetry {
                        recorder: Arc::clone(rec),
                        listener_port: port,
                        peer_ip: Some(peer.ip()),
                        backend_peer_ip,
                        sni: sni.clone(),
                        client_hello,
                        cert_info,
                        frontend_enforce: policy
                            .as_deref()
                            .and_then(|p| p.enforce_frontend.clone()),
                        frontend_audit: policy.as_deref().and_then(|p| p.audit_frontend.clone()),
                        signing_key_audited: policy
                            .as_deref()
                            .is_some_and(|p| p.audit_frontend.is_some()),
                        frontend_enforce_epoch: cfg.frontend_enforce_epoch.clone(),
                        backend_service: service.clone(),
                        backend_port,
                        backend_sni,
                        backend_enforce: cfg
                            .tls_policy
                            .as_deref()
                            .and_then(|p| p.enforce_backend.clone()),
                        backend_audit: cfg
                            .tls_policy
                            .as_deref()
                            .and_then(|p| p.audit_backend.clone()),
                        backend_enforce_epoch: cfg.backend_enforce_epoch.clone(),
                        client_identity: cfg.client_identity.clone(),
                    });
                    handle_tls_terminate(stream, server_config, &addr, backend_tls, telemetry)
                        .await?;
                }
                MuxDecision::Terminate => {
                    if cfg.https_ports.contains(&port) {
                        log::debug!(
                            "L4 proxy: HTTPS {:?} {} on port {} -> HTTPS stack",
                            sni.as_deref().unwrap_or("<no SNI>"),
                            peer,
                            port
                        );
                        hand_off_to_stack(stream, &handoffs.https).await?;
                    } else {
                        warn!(
                            "L4 proxy: no TLS listener claims SNI {:?} from {} on port {} and the port has no HTTPS listener; dropping",
                            sni.as_deref().unwrap_or("<no SNI>"),
                            peer,
                            port
                        );
                        drop(stream);
                    }
                }
                MuxDecision::Reject => {
                    if let Some((deny_cfg, has_policy_enforce)) =
                        blocked_terminate_server_config(&cfg, sni.as_deref(), port)
                    {
                        warn!(
                            "L4 proxy: denying {:?} {} on port {} (access_denied: TLSRoute Terminate certificate is blocked)",
                            sni.as_deref().unwrap_or("<no SNI>"),
                            peer,
                            port
                        );
                        if let Some(rec) = recorder {
                            rec.record_handshake_failure(
                                crate::tls_compliance::TlsDirection::Frontend,
                                crate::tls_compliance::FailureReason::ServerCertKey,
                            );
                            if has_policy_enforce {
                                let mut ev = crate::tls_compliance::ComplianceEvent::new(
                                    crate::tls_compliance::TlsDirection::Frontend,
                                    crate::tls_compliance::ComplianceAction::Rejected,
                                    crate::tls_compliance::ViolationReason::ServerCertKey,
                                    "other",
                                );
                                ev.listener_port = Some(port);
                                ev.sni = sni.clone();
                                ev.peer_ip = Some(peer.ip());
                                rec.record_violation(&ev);
                            }
                        }
                        let acceptor = tokio_rustls::TlsAcceptor::from(deny_cfg);
                        let _ =
                            crate::tls::limit_handshake("client", acceptor.accept(stream)).await;
                    } else {
                        warn!(
                            "L4 proxy: reject {:?} {} on port {} (matches TLS listener but no route with a backend)",
                            sni.as_deref().unwrap_or("<no SNI>"),
                            peer,
                            port
                        );
                        drop(stream);
                    }
                }
            }
            Ok(())
        }
    }
}

/// What a bound port is for, decided from the current config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRole {
    /// A TCPRoute owns the port: raw proxying.
    Tcp,
    /// Only HTTP listeners on the port: straight to the HTTP stack, no peeking.
    Http,
    /// HTTPS and/or TLS listeners (possibly alongside HTTP, which the
    /// Gateway API forbids but we tolerate by peeking): SNI decision.
    Tls,
}

pub fn port_role(cfg: &L4Config, port: u16) -> PortRole {
    if cfg.tcp_proxy.contains_key(&port) || cfg.tcp_ports.contains(&port) {
        return PortRole::Tcp;
    }
    let has_tls_listener = cfg
        .tls_listeners
        .iter()
        .any(|l| l.listener_port == port || l.listener_port == 0);
    if cfg.https_ports.contains(&port) || cfg.tls_ports.contains(&port) || has_tls_listener {
        return PortRole::Tls;
    }
    if cfg.http_ports.contains(&port) {
        return PortRole::Http;
    }
    // A bound port whose listener just went away (the release is a config
    // change behind): treat as TLS so the connection is dropped with a clear
    // log line rather than handed to the stack.
    PortRole::Tls
}

/// `sni_mux_decision` restricted to the TLS listeners bound on `port`
/// (listeners without a recorded port are legacy and match any port).
pub fn sni_mux_decision_for_port(cfg: &L4Config, sni: Option<&str>, port: u16) -> MuxDecision {
    let on_port = cfg
        .tls_listeners
        .iter()
        .filter(|l| l.listener_port == port || l.listener_port == 0);
    let https_hostnames = cfg.https_hostnames.get(&port).into_iter().flatten();
    #[cfg(all(test, not(coverage)))]
    let https_hostnames: Vec<_> = match Mutation::active() {
        Some(Mutation::TlsListenersFirst) => Vec::new(),
        Some(Mutation::OtherPortsTakeNames) => cfg.https_hostnames.values().flatten().collect(),
        _ => https_hostnames.collect(),
    };
    sni_mux_decision_over(on_port, https_hostnames, sni)
}

/// If `sni` on `port` matches a `TLSRoute` `Terminate` listener whose
/// certificate is explicitly blocked (`cert_blocked == true`), return its
/// prebuilt deny-all `ServerConfig` and whether frontend `enforce` is active.
fn blocked_terminate_server_config(
    cfg: &L4Config,
    sni: Option<&str>,
    port: u16,
) -> Option<(Arc<rustls::ServerConfig>, bool)> {
    let hostname = sni
        .map(|h| h.strip_suffix('.').unwrap_or(h))
        .filter(|h| !h.is_empty())?;
    let on_port = cfg
        .tls_listeners
        .iter()
        .filter(|l| l.listener_port == port || l.listener_port == 0);
    let best = find_best_matching_listener(hostname, on_port)?;
    if best.tls_mode == TlsMode::Terminate && best.cert_blocked {
        lookup_route_in_listener(hostname, &best.routes)?;
        let has_enforce = best
            .policy
            .as_deref()
            .is_some_and(|p| p.enforce_frontend.is_some());
        return best
            .terminate_server_config
            .clone()
            .map(|c| (c, has_enforce));
    }
    None
}

#[cfg(test)]
#[path = "l4_idle_tests.rs"]
pub(crate) mod idle_tests;

#[cfg(test)]
#[path = "l4_selection_tests.rs"]
pub(crate) mod selection_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hand_off_keeps_peeked_bytes_and_peer_addr() {
        use tokio::io::AsyncWriteExt;

        // The mux peeks the ClientHello, then hands the socket to the stack. The
        // peeked bytes must still be in the socket and the peer must be the
        // real client, or HTTPS would lose client IPs and handshakes.
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let (accepted, _) = front.accept().await.unwrap();
        client.write_all(b"\x16\x03\x01hello").await.unwrap();

        // Peek like the mux does (does not consume).
        let mut peek = [0u8; 8];
        let n = accepted.peek(&mut peek).await.unwrap();
        assert_eq!(&peek[..n], b"\x16\x03\x01hello");

        let (tx, mut rx) = tokio::sync::mpsc::channel::<std::net::TcpStream>(1);
        hand_off_to_stack(accepted, &tx).await.unwrap();
        let handed = rx
            .recv()
            .await
            .expect("stream delivered to the HTTPS service");
        assert_eq!(handed.peer_addr().unwrap(), client_addr);
        let mut handed = tokio::net::TcpStream::from_std(handed).unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::io::AsyncReadExt::read(&mut handed, &mut buf)
            .await
            .unwrap();
        assert_eq!(
            &buf[..n],
            b"\x16\x03\x01hello",
            "peeked bytes must survive the hand-off"
        );
    }

    #[test]
    fn desired_ports_include_http_and_https_listeners_and_skip_reserved() {
        let mut cfg = L4Config::default();
        cfg.http_ports
            .extend([80, 8080, 9090 /* metrics: reserved */]);
        cfg.https_ports.extend([443, 8443]);
        cfg.tcp_proxy.insert(
            9300,
            Arc::new(L4RouteTarget::new(Default::default(), vec![])),
        );
        let ports = desired_l4_ports(&cfg);
        assert_eq!(
            ports.into_iter().collect::<Vec<_>>(),
            vec![80, 443, 8080, 8443, 9300],
            "80/443 are ordinary listener ports now; 9090 stays reserved"
        );
    }

    #[test]
    fn tls_and_tcp_listener_ports_bind_before_any_route_attaches() {
        // TLSRouteMixedTermination: Gateway listeners on :8883 exist before the
        // TLSRoutes are accepted; the port must already be bound.
        let mut cfg = L4Config::default();
        cfg.tls_ports.insert(8883);
        cfg.tcp_ports.insert(9300);
        let ports: Vec<u16> = desired_l4_ports(&cfg).into_iter().collect();
        assert_eq!(ports, vec![8883, 9300]);
        assert_eq!(port_role(&cfg, 8883), PortRole::Tls);
        assert_eq!(port_role(&cfg, 9300), PortRole::Tcp);
    }

    #[test]
    fn port_role_follows_listener_protocols() {
        let mut cfg = L4Config::default();
        cfg.http_ports.insert(80);
        cfg.https_ports.insert(443);
        cfg.tcp_proxy.insert(
            9300,
            Arc::new(L4RouteTarget::new(Default::default(), vec![])),
        );
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".into(),
            routes: HashMap::new(),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8443,
        });
        assert_eq!(port_role(&cfg, 80), PortRole::Http);
        assert_eq!(port_role(&cfg, 443), PortRole::Tls);
        assert_eq!(port_role(&cfg, 8443), PortRole::Tls);
        assert_eq!(port_role(&cfg, 9300), PortRole::Tcp);
        // A port that is both HTTP and HTTPS (spec-invalid) is peeked, not blindly plaintext.
        cfg.https_ports.insert(80);
        assert_eq!(port_role(&cfg, 80), PortRole::Tls);
        // Unknown static port: TLS path, so a later passthrough listener works.
        assert_eq!(port_role(&cfg, 8883), PortRole::Tls);
    }

    #[test]
    fn sni_decision_is_scoped_to_the_listener_port() {
        let mut cfg = L4Config::default();
        let mut routes = HashMap::new();
        routes.insert(
            "abc.example.com".to_string(),
            L4RouteTarget::to("", "tls-backend", 443),
        );
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".into(),
            routes,
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8443,
        });
        cfg.https_ports.insert(443);
        // On the passthrough listener's port the SNI routes to the backend...
        assert!(matches!(
            sni_mux_decision_for_port(&cfg, Some("abc.example.com"), 8443),
            MuxDecision::Passthrough { .. }
        ));
        // ...but on :443, which has no TLS listener, the same SNI is plain HTTPS.
        assert!(matches!(
            sni_mux_decision_for_port(&cfg, Some("abc.example.com"), 443),
            MuxDecision::Terminate
        ));
    }

    #[tokio::test]
    async fn http_port_connection_is_handed_to_the_http_stack_untouched() {
        use tokio::io::AsyncWriteExt;
        let mut cfg = L4Config::default();
        cfg.http_ports.insert(8080);
        let slot: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(cfg));
        let lbs: ServiceLbMap = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let (http_tx, mut http_rx) = tokio::sync::mpsc::channel::<std::net::TcpStream>(1);
        let (https_tx, mut https_rx) = tokio::sync::mpsc::channel::<std::net::TcpStream>(1);
        let handoffs = Handoffs {
            http: http_tx,
            https: https_tx,
        };

        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (accepted, peer) = front.accept().await.unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();

        handle_l4_connection(accepted, peer, 8080, &slot, &lbs, &handoffs, None)
            .await
            .unwrap();
        let handed = http_rx
            .try_recv()
            .expect("HTTP port goes to the HTTP service");
        assert!(https_rx.try_recv().is_err());
        let mut handed = tokio::net::TcpStream::from_std(handed).unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::io::AsyncReadExt::read(&mut handed, &mut buf)
            .await
            .unwrap();
        assert_eq!(
            &buf[..n],
            b"GET / HTTP/1.1\r\n",
            "no bytes consumed before hand-off"
        );
    }

    #[tokio::test]
    async fn hand_off_reports_closed_https_service() {
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = front.accept().await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel::<std::net::TcpStream>(1);
        drop(rx);
        let err = hand_off_to_stack(accepted, &tx)
            .await
            .expect_err("closed receiver must error");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    /// Construct a minimal TLS ClientHello with SNI and supported_versions extensions.
    ///
    /// Includes supported_versions extension (required for rustls to accept the ClientHello)
    /// and the SNI extension with the given hostname.
    pub(super) fn build_client_hello(hostname: &str) -> Vec<u8> {
        let host_bytes = hostname.as_bytes();
        let host_len = host_bytes.len();

        // SNI extension
        let sni_list_len = 1 + 2 + host_len;
        let sni_ext_data_len = 2 + sni_list_len;
        let sni_ext_total = 2 + 2 + sni_ext_data_len;

        // supported_versions extension (type 0x002b)
        // Data: 1 byte (list length) + 2 bytes (TLS 1.3 = 0x0304) + 2 bytes (TLS 1.2 = 0x0303)
        let sv_ext_data_len = 1 + 4; // list_len(1) + 2 versions(4)
        let sv_ext_total = 2 + 2 + sv_ext_data_len;

        // signature_algorithms extension (type 0x000d) - required by rustls
        // 2 bytes list len + 2 bytes (rsa_pss_rsae_sha256 = 0x0804)
        let sa_ext_data_len = 2 + 2;
        let sa_ext_total = 2 + 2 + sa_ext_data_len;

        // supported_groups extension (type 0x000a) - required by rustls
        // 2 bytes list len + 2 bytes (x25519 = 0x001d)
        let sg_ext_data_len = 2 + 2;
        let sg_ext_total = 2 + 2 + sg_ext_data_len;

        let extensions_len = sni_ext_total + sv_ext_total + sa_ext_total + sg_ext_total;

        let client_hello_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions_len;

        let handshake_len = 1 + 3 + client_hello_body_len;
        let record_len = handshake_len;

        let mut buf = Vec::with_capacity(5 + record_len);

        // TLS record header
        buf.push(0x16); // ContentType: Handshake
        buf.push(0x03);
        buf.push(0x01); // Version: TLS 1.0 (record layer)
        buf.push((record_len >> 8) as u8);
        buf.push((record_len & 0xFF) as u8);

        // Handshake header
        buf.push(0x01); // HandshakeType: ClientHello
        buf.push(((client_hello_body_len >> 16) & 0xFF) as u8);
        buf.push(((client_hello_body_len >> 8) & 0xFF) as u8);
        buf.push((client_hello_body_len & 0xFF) as u8);

        // ClientVersion: TLS 1.2
        buf.push(0x03);
        buf.push(0x03);

        // Random: 32 zero bytes
        buf.extend_from_slice(&[0u8; 32]);

        // Session ID: length 0
        buf.push(0x00);

        // Cipher Suites: length 2, TLS_AES_128_GCM_SHA256 (0x1301)
        buf.push(0x00);
        buf.push(0x02);
        buf.push(0x13);
        buf.push(0x01);

        // Compression Methods: length 1, null
        buf.push(0x01);
        buf.push(0x00);

        // Extensions length
        buf.push((extensions_len >> 8) as u8);
        buf.push((extensions_len & 0xFF) as u8);

        // SNI Extension (type 0x0000)
        buf.push(0x00);
        buf.push(0x00);
        buf.push((sni_ext_data_len >> 8) as u8);
        buf.push((sni_ext_data_len & 0xFF) as u8);
        buf.push((sni_list_len >> 8) as u8);
        buf.push((sni_list_len & 0xFF) as u8);
        buf.push(0x00); // host_name type
        buf.push((host_len >> 8) as u8);
        buf.push((host_len & 0xFF) as u8);
        buf.extend_from_slice(host_bytes);

        // supported_versions extension (type 0x002b)
        buf.push(0x00);
        buf.push(0x2b);
        buf.push((sv_ext_data_len >> 8) as u8);
        buf.push((sv_ext_data_len & 0xFF) as u8);
        buf.push(0x04); // list length: 4 bytes (2 versions)
        buf.push(0x03);
        buf.push(0x04); // TLS 1.3
        buf.push(0x03);
        buf.push(0x03); // TLS 1.2

        // signature_algorithms extension (type 0x000d)
        buf.push(0x00);
        buf.push(0x0d);
        buf.push((sa_ext_data_len >> 8) as u8);
        buf.push((sa_ext_data_len & 0xFF) as u8);
        buf.push(0x00);
        buf.push(0x02); // list length: 2 bytes
        buf.push(0x08);
        buf.push(0x04); // rsa_pss_rsae_sha256

        // supported_groups extension (type 0x000a)
        buf.push(0x00);
        buf.push(0x0a);
        buf.push((sg_ext_data_len >> 8) as u8);
        buf.push((sg_ext_data_len & 0xFF) as u8);
        buf.push(0x00);
        buf.push(0x02); // list length: 2 bytes
        buf.push(0x00);
        buf.push(0x1d); // x25519

        buf
    }

    #[test]
    fn test_peek_sni_extracts_hostname() {
        let hello = build_client_hello("example.com");
        let sni = peek_sni(&hello);
        assert_eq!(sni, Some("example.com".to_string()));
    }

    #[test]
    fn test_peek_sni_extracts_subdomain() {
        let hello = build_client_hello("api.secure.example.com");
        let sni = peek_sni(&hello);
        assert_eq!(sni, Some("api.secure.example.com".to_string()));
    }

    #[test]
    fn test_peek_sni_returns_none_for_non_tls() {
        let garbage = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let sni = peek_sni(garbage);
        assert_eq!(sni, None);
    }

    #[test]
    fn test_peek_sni_returns_none_for_empty() {
        let sni = peek_sni(&[]);
        assert_eq!(sni, None);
    }

    #[test]
    fn test_l4_config_tls_passthrough_lookup() {
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".to_string(),
            routes: HashMap::from([
                (
                    "secure.example.com".to_string(),
                    L4RouteTarget::to("default", "backend-svc.default", 443),
                ),
                (
                    "api.example.com".to_string(),
                    L4RouteTarget::to("default", "api-svc.default", 8443),
                ),
            ]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });

        let routes = &cfg.tls_listeners[0].routes;
        assert_eq!(
            routes["secure.example.com"].backends,
            L4RouteTarget::to("default", "backend-svc.default", 443).backends
        );
        assert_eq!(
            routes["api.example.com"].backends,
            L4RouteTarget::to("default", "api-svc.default", 8443).backends
        );
        assert!(!routes.contains_key("unknown.example.com"));
    }

    fn tcp_target(backends: &[(&str, u16, u32)]) -> Arc<L4RouteTarget> {
        Arc::new(L4RouteTarget::new(
            L4Listener::default(),
            backends
                .iter()
                .map(|(s, p, w)| L4Backend {
                    namespace: String::new(),
                    service: (*s).to_string(),
                    port: *p,
                    weight: *w,
                })
                .collect(),
        ))
    }

    #[test]
    fn test_l4_config_tcp_proxy_lookup() {
        let mut cfg = L4Config::default();
        cfg.tcp_proxy
            .insert(5432, tcp_target(&[("pg-svc.default", 5432, 1)]));
        cfg.tcp_proxy
            .insert(6379, tcp_target(&[("redis-svc.default", 6379, 1)]));

        let pg = cfg.tcp_proxy.get(&5432).unwrap().select().unwrap();
        assert_eq!((pg.service.as_str(), pg.port), ("pg-svc.default", 5432));
        let redis = cfg.tcp_proxy.get(&6379).unwrap().select().unwrap();
        assert_eq!(
            (redis.service.as_str(), redis.port),
            ("redis-svc.default", 6379)
        );
        assert!(cfg.tcp_proxy.get(&3306).is_none());
    }

    #[test]
    fn test_tcp_target_weighted_round_robin_matches_weights_and_skips_zero() {
        // tcproute-weighted-routing: 70 / 30 / 0 over 500 connections
        let target = tcp_target(&[("v1", 3000, 70), ("v2", 3000, 30), ("v3", 3000, 0)]);
        let mut counts = std::collections::HashMap::new();
        for _ in 0..500 {
            let b = target.select().unwrap();
            *counts.entry(b.service.clone()).or_insert(0u32) += 1;
        }
        assert_eq!(counts.get("v1"), Some(&350));
        assert_eq!(counts.get("v2"), Some(&150));
        assert_eq!(counts.get("v3"), None, "weight 0 must never be selected");
    }

    /// A dataplane may get only a few connections before it is replaced, so the
    /// backends must have about their share after any number of them.
    #[test]
    fn l4_backends_have_their_share_long_before_the_rotation_ends() {
        for weights in [
            &[1, 1][..],
            &[100, 100],
            &[500_000, 500_001],
            &[999_983, 1_000_000],
            &[1_000_000, 0, 1_000_000, 1_000_000],
            &[70, 30],
            &[1, 99],
            &[1, 999_999],
            &[u32::MAX, u32::MAX],
        ] {
            let names = ["a", "b", "c", "d"];
            let list: Vec<_> = names
                .iter()
                .zip(weights)
                .map(|(n, w)| (*n, 1, *w))
                .collect();
            let target = tcp_target(&list);
            let total: f64 = weights.iter().map(|w| f64::from(*w)).sum();
            let mut counts = [0u32; 4];
            for connections in 1..=20_000 {
                let selected = target.select().unwrap();
                counts[names.iter().position(|n| *n == selected.service).unwrap()] += 1;
                for (count, weight) in counts.iter().zip(weights) {
                    let share = f64::from(connections) * f64::from(*weight) / total;
                    assert!(
                        (f64::from(*count) - share).abs() < 5.0,
                        "{weights:?}: {counts:?} after {connections}"
                    );
                    assert!(*weight > 0 || *count == 0);
                }
            }
        }
    }

    #[test]
    fn test_tcp_target_invalid_backend_keeps_its_share_without_an_address() {
        let target = tcp_target(&[("", 0, 80), ("ok", 3000, 20)]);
        let pool = |addr: &str| Arc::new(crate::pool::Pool::new([addr.parse().unwrap()]));
        let lbs: ServiceLbMap = Arc::new(ArcSwap::from_pointee(HashMap::from([(
            (Arc::from("ok"), 3000),
            pool("10.0.0.1:3000"),
        )])));
        let rejected = (0..100)
            .map(|_| target.select().unwrap())
            .filter(|b| resolve_backend(&lbs, &b.service, b.port).is_none())
            .count();
        assert_eq!(rejected, 80);
    }

    #[test]
    fn test_tcp_target_all_zero_weights_selects_nothing() {
        let target = tcp_target(&[("v1", 3000, 0)]);
        assert!(target.select().is_none());
        assert!(tcp_target(&[]).select().is_none());
    }

    #[test]
    fn l4_backends_own_the_positions_of_their_interval() {
        use crate::choice::Script;
        for (weights, rotation) in [
            (&[1, 1][..], &["0", "1"][..]),
            (&[0, 1], &["1"]),
            (&[2, 0, 1], &["0", "0", "2"]),
            (&[4, 2], &["0", "1", "1", "0", "0", "0"]),
        ] {
            let backends = weights.iter().enumerate();
            let names: Vec<_> = backends.map(|(n, w)| (n.to_string(), *w)).collect();
            let list: Vec<_> = names.iter().map(|(n, w)| (n.as_str(), 1, *w)).collect();
            let target = tcp_target(&list);
            // The positions around each boundary, twice around and at the wrap.
            let total = rotation.len() as u64;
            for position in (0..2 * total).chain([u64::MAX]) {
                let mut script = Script::new(&[position], &[]);
                let selected = target.select_at(&mut script).unwrap();
                let expected = rotation[(position % total) as usize];
                assert_eq!(selected.service, expected, "{weights:?} at {position}");
                script.assert_used_up();
            }
        }
        // A script without positions: nothing may be drawn.
        for weights in [&[("z", 1, 0)][..], &[("y", 1, 0), ("z", 1, 0)], &[]] {
            let mut nothing = Script::new(&[], &[]);
            assert_eq!(tcp_target(weights).select_at(&mut nothing), None);
        }
    }

    #[test]
    fn only_unqualified_backends_are_looked_up_by_name() {
        let pool = || Arc::new(crate::pool::Pool::new(["10.0.0.1:1".parse().unwrap()]));
        let by_name = HashMap::from([((Arc::from("db"), 1), pool())]);
        let lbs: ServiceLbMap = Arc::new(ArcSwap::from_pointee(by_name));
        let mut cfg = L4Config::default();
        let found = Some("10.0.0.1:1".to_string());
        assert_eq!(resolve_namespaced_backend(&cfg, &lbs, "a", "db", 1), None);
        assert_eq!(resolve_namespaced_backend(&cfg, &lbs, "", "db", 1), found);
        let key = (Arc::from("b"), Arc::from("db"), 1);
        cfg.namespaced_lbs.insert(key, pool());
        assert_eq!(resolve_namespaced_backend(&cfg, &lbs, "", "db", 1), None);
        assert_eq!(resolve_namespaced_backend(&cfg, &lbs, "a", "db", 1), None);
        assert_eq!(resolve_namespaced_backend(&cfg, &lbs, "b", "db", 1), found);
    }

    #[test]
    fn test_desired_l4_ports_follows_config_and_skips_reserved() {
        let mut cfg = L4Config::default();
        cfg.tcp_proxy.insert(9300, tcp_target(&[("a", 3000, 1)]));
        cfg.tcp_proxy.insert(80, tcp_target(&[("b", 3000, 1)])); // a TCPRoute may own :80 now
        cfg.tcp_proxy.insert(9090, tcp_target(&[("c", 3000, 1)])); // metrics port: reserved, skipped
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: String::new(),
            routes: HashMap::new(),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8443,
        });
        let ports: Vec<u16> = desired_l4_ports(&cfg).into_iter().collect();
        assert_eq!(ports, vec![80, 8443, 9300]);
        // Empty config binds nothing: every port comes from a Gateway listener.
        assert!(desired_l4_ports(&L4Config::default()).is_empty());
    }

    /// The raw filters are the dataplane's own guard, whatever the controller
    /// sends: every source of a desired port is filtered, for both transports.
    #[test]
    fn reserved_ports_are_filtered_from_every_source_on_both_transports() {
        for port in [8081, 9090] {
            for wanted in [port, 8000] {
                let mut sources: Vec<L4Config> = Vec::new();
                let mut source = |fill: &dyn Fn(&mut L4Config)| {
                    let mut cfg = L4Config::default();
                    fill(&mut cfg);
                    sources.push(cfg);
                };
                source(&|c| {
                    c.tcp_proxy.insert(wanted, tcp_target(&[("a", 3000, 1)]));
                });
                source(&|c| {
                    c.http_ports.insert(wanted);
                });
                source(&|c| {
                    c.https_ports.insert(wanted);
                });
                source(&|c| {
                    c.tls_ports.insert(wanted);
                });
                source(&|c| {
                    c.tcp_ports.insert(wanted);
                });
                source(&|c| {
                    c.tls_listeners.push(TlsPassthroughListener {
                        hostname: String::new(),
                        routes: HashMap::new(),
                        tls_mode: TlsMode::Passthrough,
                        cert: None,
                        terminate_server_config: None,
                        cert_blocked: false,
                        cert_info: None,
                        policy: None,
                        terminate_config_key: None,
                        listener_port: wanted,
                    })
                });
                let expected: Vec<u16> = (wanted == 8000).then_some(8000).into_iter().collect();
                for (i, cfg) in sources.iter().enumerate() {
                    let ports: Vec<u16> = desired_l4_ports(cfg).into_iter().collect();
                    assert_eq!(ports, expected, "TCP source {i}, port {wanted}");
                    assert!(desired_udp_ports(cfg).is_empty());
                }

                let mut sources = [L4Config::default(), L4Config::default()];
                sources[0].udp_ports.insert(wanted);
                sources[1]
                    .udp_proxy
                    .insert(wanted, tcp_target(&[("a", 3000, 1)]));
                for (i, cfg) in sources.iter().enumerate() {
                    let ports: Vec<u16> = desired_udp_ports(cfg).into_iter().collect();
                    assert_eq!(ports, expected, "UDP source {i}, port {wanted}");
                    assert!(desired_l4_ports(cfg).is_empty());
                }
            }
        }
    }

    #[test]
    fn test_l4_config_default_is_empty() {
        let cfg = L4Config::default();
        assert!(cfg.tls_listeners.is_empty());
        assert!(cfg.tcp_proxy.is_empty());
        assert!(cfg.udp_proxy.is_empty());
        assert!(desired_udp_ports(&cfg).is_empty());
    }

    #[test]
    fn udp_ports_are_bound_separately_from_tcp_ports() {
        // udproute-simple: a UDP listener on 5300 with (and before) a UDPRoute;
        // a TCP listener on the same number is a different socket.
        let mut cfg = L4Config::default();
        cfg.udp_ports.insert(5300);
        cfg.udp_ports.insert(0);
        cfg.udp_proxy
            .insert(5301, tcp_target(&[("udp-echo", 8080, 1)]));
        cfg.tcp_ports.insert(5300);
        assert_eq!(
            desired_udp_ports(&cfg).into_iter().collect::<Vec<_>>(),
            vec![5300, 5301]
        );
        assert_eq!(
            desired_l4_ports(&cfg).into_iter().collect::<Vec<_>>(),
            vec![5300],
            "UDP ports are not TCP ports"
        );
    }

    // --- SNI multiplexer decision tests ---

    #[test]
    fn test_sni_mux_passthrough_decision() {
        // Given an L4Config with a TLS passthrough entry for "abc.example.com",
        // the mux_decision function should return Passthrough for that SNI,
        // and Terminate for unknown or missing SNI.
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".to_string(),
            routes: HashMap::from([(
                "abc.example.com".to_string(),
                L4RouteTarget::to("", "backend-svc.default", 8443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });

        // SNI matches passthrough route -> Passthrough
        let hello = build_client_hello("abc.example.com");
        let sni = peek_sni(&hello);
        let decision = sni_mux_decision(&cfg, sni.as_deref());
        assert!(
            matches!(decision, MuxDecision::Passthrough { .. }),
            "expected Passthrough for abc.example.com, got {:?}",
            decision
        );
        if let MuxDecision::Passthrough { service, port, .. } = &decision {
            assert_eq!(service, "backend-svc.default");
            assert_eq!(*port, 8443);
        }

        // SNI does NOT match any passthrough route -> Terminate
        let hello2 = build_client_hello("unknown.com");
        let sni2 = peek_sni(&hello2);
        let decision2 = sni_mux_decision(&cfg, sni2.as_deref());
        assert!(
            matches!(decision2, MuxDecision::Terminate),
            "expected Terminate for unknown.com, got {:?}",
            decision2
        );

        // No SNI (non-TLS data) -> Terminate
        let decision3 = sni_mux_decision(&cfg, None);
        assert!(
            matches!(decision3, MuxDecision::Terminate),
            "expected Terminate for no SNI, got {:?}",
            decision3
        );
    }

    #[test]
    fn test_sni_mux_wildcard_passthrough() {
        // Wildcard matching: *.example.com in the config should match
        // foo.example.com, bar.example.com, etc. via SNI.
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".to_string(),
            routes: HashMap::from([(
                "*.example.com".to_string(),
                L4RouteTarget::to("", "wildcard-backend", 443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "exact.other.com".to_string(),
            routes: HashMap::from([(
                "exact.other.com".to_string(),
                L4RouteTarget::to("", "exact-backend", 443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });

        // Wildcard matches subdomain
        let decision = sni_mux_decision(&cfg, Some("foo.example.com"));
        assert!(
            matches!(decision, MuxDecision::Passthrough { .. }),
            "foo.example.com should match *.example.com"
        );
        if let MuxDecision::Passthrough { service, .. } = &decision {
            assert_eq!(service, "wildcard-backend");
        }

        // Gateway API: multi-level subdomain DOES match wildcard for routing
        let decision = sni_mux_decision(&cfg, Some("bar.baz.example.com"));
        assert!(
            matches!(decision, MuxDecision::Passthrough { .. }),
            "bar.baz.example.com should match *.example.com for routing"
        );

        // Exact match still works
        let decision = sni_mux_decision(&cfg, Some("exact.other.com"));
        assert!(matches!(decision, MuxDecision::Passthrough { .. }));
        if let MuxDecision::Passthrough { service, .. } = &decision {
            assert_eq!(service, "exact-backend");
        }

        // Non-matching domain → Terminate
        let decision = sni_mux_decision(&cfg, Some("foo.different.com"));
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "foo.different.com should not match"
        );

        // Apex domain does NOT match wildcard (*.example.com doesn't match example.com)
        let decision = sni_mux_decision(&cfg, Some("example.com"));
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "example.com should not match *.example.com"
        );
    }

    /// `app.example.com.` names the same host as `app.example.com`.
    #[test]
    fn trailing_dot_in_sni_does_not_change_the_mux_decision() {
        let listener = |hostname: &str, route: &str, service: &str| TlsPassthroughListener {
            hostname: hostname.to_string(),
            routes: [(
                route.to_string(),
                L4RouteTarget::to("default", service, 443),
            )]
            .into_iter()
            .collect(),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 443,
        };
        let cfg = L4Config {
            tls_listeners: vec![
                listener("app.example.com", "app.example.com", "exact"),
                listener("*.example.com", "*.example.com", "wildcard"),
                listener("strict.test", "elsewhere.test", "unreachable"),
            ],
            ..L4Config::default()
        };
        let decide = |sni: &str| match sni_mux_decision_for_port(&cfg, Some(sni), 443) {
            MuxDecision::Passthrough { service, .. } => service,
            other => format!("{other:?}"),
        };
        for (sni, expected) in [
            ("app.example.com", "exact"),
            ("a.b.example.com", "wildcard"),
            ("strict.test", "Reject"),
            ("other.test", "Terminate"),
        ] {
            assert_eq!(decide(sni), expected, "{sni}");
            assert_eq!(decide(&format!("{sni}.")), expected, "{sni}.");
        }
    }

    #[test]
    fn test_peek_sni_preserves_stream() {
        // Verify that peek_sni is non-destructive: calling it twice on the
        // same buffer yields the same result (simulates TCP peek semantics).
        let hello = build_client_hello("preserve.example.com");
        let sni1 = peek_sni(&hello);
        let sni2 = peek_sni(&hello);
        assert_eq!(sni1, sni2);
        assert_eq!(sni1, Some("preserve.example.com".to_string()));
    }

    #[test]
    fn test_sni_mux_decision_empty_config() {
        // With no passthrough routes, every SNI should be terminated.
        let cfg = L4Config::default();
        let decision = sni_mux_decision(&cfg, Some("anything.com"));
        assert!(matches!(decision, MuxDecision::Terminate));
    }

    #[test]
    fn test_sni_mux_decision_multiple_routes() {
        // Multiple passthrough routes: each matches only its own hostname.
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".to_string(),
            routes: HashMap::from([
                (
                    "a.example.com".to_string(),
                    L4RouteTarget::to("", "svc-a.default", 443),
                ),
                (
                    "b.example.com".to_string(),
                    L4RouteTarget::to("", "svc-b.default", 8443),
                ),
            ]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });

        if let MuxDecision::Passthrough { service, port, .. } =
            sni_mux_decision(&cfg, Some("a.example.com"))
        {
            assert_eq!(service, "svc-a.default");
            assert_eq!(port, 443);
        } else {
            panic!("expected Passthrough for a.example.com");
        }

        if let MuxDecision::Passthrough { service, port, .. } =
            sni_mux_decision(&cfg, Some("b.example.com"))
        {
            assert_eq!(service, "svc-b.default");
            assert_eq!(port, 8443);
        } else {
            panic!("expected Passthrough for b.example.com");
        }

        // c.example.com matches the *.example.com listener but has no route → Reject
        assert!(matches!(
            sni_mux_decision(&cfg, Some("c.example.com")),
            MuxDecision::Reject
        ));
    }

    #[test]
    fn test_sni_mux_reject_when_listener_matches_but_no_route() {
        // If the SNI matches a TLS Passthrough listener hostname but there is no
        // passthrough route for it, the connection should be rejected (not forwarded
        // to the stack for HTTPS termination).
        let mut cfg = L4Config::default();
        // A listener with wildcard hostname that has only one route
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".to_string(),
            routes: HashMap::from([(
                "app.example.com".to_string(),
                L4RouteTarget::to("", "app-svc.default", 443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });

        // SNI "other.example.com" matches listener *.example.com but has no route → Reject
        let decision = sni_mux_decision(&cfg, Some("other.example.com"));
        assert!(
            matches!(decision, MuxDecision::Reject),
            "expected Reject for SNI matching listener but not route, got {:?}",
            decision
        );

        // SNI "app.example.com" matches a route → Passthrough (not Reject)
        let decision = sni_mux_decision(&cfg, Some("app.example.com"));
        assert!(
            matches!(decision, MuxDecision::Passthrough { .. }),
            "expected Passthrough for app.example.com, got {:?}",
            decision
        );
    }

    #[test]
    fn test_sni_mux_terminate_when_no_listener_match() {
        // If the SNI does not match any TLS Passthrough listener hostname,
        // it should be forwarded to the stack for HTTPS termination.
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.example.com".to_string(),
            routes: HashMap::from([(
                "app.example.com".to_string(),
                L4RouteTarget::to("", "app-svc.default", 443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });

        // SNI "something.other.com" does NOT match listener *.example.com → Terminate
        let decision = sni_mux_decision(&cfg, Some("something.other.com"));
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "expected Terminate for SNI not matching any listener, got {:?}",
            decision
        );

        // No SNI at all → Terminate
        let decision = sni_mux_decision(&cfg, None);
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "expected Terminate for no SNI, got {:?}",
            decision
        );
    }

    #[test]
    fn test_sni_mux_tls_terminate_decision() {
        // A TLS Terminate mode listener should return TlsTerminate (not Passthrough).
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = crate::tls::generate_self_signed_cert().unwrap();
        let ck = crate::tls::load_certified_key_from_pem(&cert.0, &cert.1).unwrap();

        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.terminate.com".to_string(),
            routes: HashMap::from([(
                "app.terminate.com".to_string(),
                L4RouteTarget::to("", "terminate-backend", 9443),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::new(ck.clone())),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(Arc::new(ck), None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8443,
        });

        // SNI matches terminate listener → TlsTerminate
        let decision = sni_mux_decision(&cfg, Some("app.terminate.com"));
        assert!(
            matches!(decision, MuxDecision::TlsTerminate { .. }),
            "expected TlsTerminate, got {:?}",
            decision
        );
        if let MuxDecision::TlsTerminate { service, port, .. } = &decision {
            assert_eq!(service, "terminate-backend");
            assert_eq!(*port, 9443);
        }

        // SNI matches terminate listener but no route → Reject
        let decision = sni_mux_decision(&cfg, Some("other.terminate.com"));
        assert!(
            matches!(decision, MuxDecision::Reject),
            "expected Reject for no route in terminate listener, got {:?}",
            decision
        );

        // Non-matching SNI → Terminate (forward to the HTTPS stack)
        let decision = sni_mux_decision(&cfg, Some("something.else.com"));
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "expected Terminate for non-matching SNI, got {:?}",
            decision
        );
    }

    #[test]
    fn test_sni_mux_terminate_no_cert_rejects() {
        // Terminate mode without a cert should reject.
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.nocert.com".to_string(),
            routes: HashMap::from([(
                "app.nocert.com".to_string(),
                L4RouteTarget::to("", "backend", 443),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: None, // No cert
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8443,
        });

        let decision = sni_mux_decision(&cfg, Some("app.nocert.com"));
        assert!(
            matches!(decision, MuxDecision::Reject),
            "expected Reject for terminate without cert, got {:?}",
            decision
        );
    }

    #[test]
    fn test_sni_mux_mixed_passthrough_and_terminate() {
        // Mixed mode: one passthrough listener, one terminate listener.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = crate::tls::generate_self_signed_cert().unwrap();
        let ck = crate::tls::load_certified_key_from_pem(&cert.0, &cert.1).unwrap();

        let mut cfg = L4Config::default();
        // Passthrough listener
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.passthrough.com".to_string(),
            routes: HashMap::from([(
                "app.passthrough.com".to_string(),
                L4RouteTarget::to("", "pt-backend", 443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 443,
        });
        // Terminate listener
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "*.terminate.com".to_string(),
            routes: HashMap::from([(
                "app.terminate.com".to_string(),
                L4RouteTarget::to("", "term-backend", 9443),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::new(ck.clone())),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(Arc::new(ck), None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8443,
        });

        // Passthrough SNI
        let decision = sni_mux_decision(&cfg, Some("app.passthrough.com"));
        assert!(matches!(decision, MuxDecision::Passthrough { .. }));

        // Terminate SNI
        let decision = sni_mux_decision(&cfg, Some("app.terminate.com"));
        assert!(matches!(decision, MuxDecision::TlsTerminate { .. }));

        // Unknown SNI → Terminate (forward to the HTTPS stack)
        let decision = sni_mux_decision(&cfg, Some("unknown.other.com"));
        assert!(matches!(decision, MuxDecision::Terminate));
    }

    // --- Mixed mode per-listener scoping tests (conformance: TLSRouteMixedTerminationSameNamespace) ---

    #[test]
    fn test_mixed_mode_same_port_correct_listener_selection() {
        // Conformance: TLSRouteMixedTerminationSameNamespace
        // Two listeners on same port 8883:
        //   tls-terminate: hostname=tls.example.com, mode=Terminate → tcp-backend:3000
        //   tls-passthrough: hostname=abc.example.com, mode=Passthrough → tcp-backend:8443
        // SNI abc.example.com should match Passthrough listener (exact), NOT Terminate.
        // SNI tls.example.com should match Terminate listener (exact).
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = crate::tls::generate_self_signed_cert().unwrap();
        let ck = crate::tls::load_certified_key_from_pem(&cert.0, &cert.1).unwrap();

        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "tls.example.com".to_string(),
            routes: HashMap::from([(
                "tls.example.com".to_string(),
                L4RouteTarget::to("", "tcp-backend", 3000),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::new(ck.clone())),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(Arc::new(ck), None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8883,
        });
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "abc.example.com".to_string(),
            routes: HashMap::from([(
                "abc.example.com".to_string(),
                L4RouteTarget::to("", "tcp-backend", 8443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8883,
        });

        // abc.example.com → Passthrough (NOT Terminate)
        let decision = sni_mux_decision(&cfg, Some("abc.example.com"));
        match &decision {
            MuxDecision::Passthrough { service, port, .. } => {
                assert_eq!(service, "tcp-backend");
                assert_eq!(*port, 8443);
            }
            other => panic!("abc.example.com should be Passthrough, got {:?}", other),
        }

        // tls.example.com → TlsTerminate
        let decision = sni_mux_decision(&cfg, Some("tls.example.com"));
        assert!(
            matches!(decision, MuxDecision::TlsTerminate { .. }),
            "tls.example.com should be TlsTerminate, got {:?}",
            decision
        );

        // non.matching.com → Reject (matches no listener)
        let decision = sni_mux_decision(&cfg, Some("non.matching.com"));
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "non.matching.com should be Terminate (forward to the HTTPS stack), got {:?}",
            decision
        );
    }

    #[test]
    fn test_find_best_listener_exact_over_wildcard() {
        // Exact hostname match should win over wildcard.
        let listeners = vec![
            TlsPassthroughListener {
                hostname: "*.example.com".to_string(),
                routes: HashMap::new(),
                tls_mode: TlsMode::Passthrough,
                cert: None,
                terminate_server_config: None,
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 443,
            },
            TlsPassthroughListener {
                hostname: "specific.example.com".to_string(),
                routes: HashMap::new(),
                tls_mode: TlsMode::Terminate,
                cert: None,
                terminate_server_config: None,
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 443,
            },
        ];

        let best = find_best_matching_listener("specific.example.com", &listeners);
        assert!(best.is_some());
        assert_eq!(best.unwrap().hostname, "specific.example.com");
        assert!(matches!(best.unwrap().tls_mode, TlsMode::Terminate));
    }

    #[test]
    fn test_find_best_listener_more_specific_wildcard_wins() {
        // *.example.com (more specific) should win over *.com (less specific).
        let listeners = vec![
            TlsPassthroughListener {
                hostname: "*.com".to_string(),
                routes: HashMap::new(),
                tls_mode: TlsMode::Passthrough,
                cert: None,
                terminate_server_config: None,
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 443,
            },
            TlsPassthroughListener {
                hostname: "*.example.com".to_string(),
                routes: HashMap::new(),
                tls_mode: TlsMode::Terminate,
                cert: None,
                terminate_server_config: None,
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 443,
            },
        ];

        let best = find_best_matching_listener("foo.example.com", &listeners);
        assert!(best.is_some());
        assert_eq!(best.unwrap().hostname, "*.example.com");
    }

    #[test]
    fn test_find_best_listener_empty_hostname_is_least_specific() {
        // Empty hostname (match-all) should be least specific.
        let listeners = vec![
            TlsPassthroughListener {
                hostname: "".to_string(),
                routes: HashMap::new(),
                tls_mode: TlsMode::Passthrough,
                cert: None,
                terminate_server_config: None,
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 443,
            },
            TlsPassthroughListener {
                hostname: "*.example.com".to_string(),
                routes: HashMap::new(),
                tls_mode: TlsMode::Terminate,
                cert: None,
                terminate_server_config: None,
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 443,
            },
        ];

        let best = find_best_matching_listener("foo.example.com", &listeners);
        assert!(best.is_some());
        assert_eq!(best.unwrap().hostname, "*.example.com");

        // non-matching.org only matches empty listener
        let best = find_best_matching_listener("non-matching.org", &listeners);
        assert!(best.is_some());
        assert_eq!(best.unwrap().hostname, "");
    }

    #[test]
    fn test_lookup_route_in_listener_exact_and_wildcard() {
        let routes = HashMap::from([
            (
                "exact.example.com".to_string(),
                L4RouteTarget::to("", "svc-exact", 443),
            ),
            (
                "*.example.com".to_string(),
                L4RouteTarget::to("", "svc-wildcard", 443),
            ),
        ]);

        // Exact match wins
        let r = lookup_route_in_listener("exact.example.com", &routes);
        assert!(r.is_some());
        assert_eq!(r.unwrap().backends[0].service, "svc-exact");

        // Wildcard match
        let r = lookup_route_in_listener("other.example.com", &routes);
        assert!(r.is_some());
        assert_eq!(r.unwrap().backends[0].service, "svc-wildcard");

        // No match
        let r = lookup_route_in_listener("other.different.com", &routes);
        assert!(r.is_none());
    }

    // --- Conformance: TLSRouteMixedTerminationSameNamespace — L4 proxy decision ---

    /// Create L4Config matching the conformance scenario with 2 listeners on
    /// port 8883 (Terminate tls.example.com and Passthrough abc.example.com).
    /// Verify sni_mux_decision produces the correct routing for each SNI.
    #[test]
    fn test_l4_mixed_mode_sni_routing_conformance() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = crate::tls::generate_self_signed_cert().unwrap();
        let ck = crate::tls::load_certified_key_from_pem(&cert.0, &cert.1).unwrap();

        let mut cfg = L4Config::default();

        // Terminate listener for tls.example.com → tcp-backend:3000
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "tls.example.com".to_string(),
            routes: HashMap::from([(
                "tls.example.com".to_string(),
                L4RouteTarget::to("", "tcp-backend", 3000),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::new(ck.clone())),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(Arc::new(ck), None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8883,
        });

        // Passthrough listener for abc.example.com → tcp-backend:8443
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "abc.example.com".to_string(),
            routes: HashMap::from([(
                "abc.example.com".to_string(),
                L4RouteTarget::to("", "tcp-backend", 8443),
            )]),
            tls_mode: TlsMode::Passthrough,
            cert: None,
            terminate_server_config: None,
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 8883,
        });

        // abc.example.com → Passthrough to tcp-backend:8443
        let decision = sni_mux_decision(&cfg, Some("abc.example.com"));
        match &decision {
            MuxDecision::Passthrough { service, port, .. } => {
                assert_eq!(service, "tcp-backend", "abc.example.com service mismatch");
                assert_eq!(*port, 8443, "abc.example.com port mismatch");
            }
            other => panic!("abc.example.com should be Passthrough, got {:?}", other),
        }

        // tls.example.com → TlsTerminate to tcp-backend:3000
        let decision = sni_mux_decision(&cfg, Some("tls.example.com"));
        match &decision {
            MuxDecision::TlsTerminate { service, port, .. } => {
                assert_eq!(service, "tcp-backend", "tls.example.com service mismatch");
                assert_eq!(*port, 3000, "tls.example.com port mismatch");
            }
            other => panic!("tls.example.com should be TlsTerminate, got {:?}", other),
        }

        // non.matching.com → Terminate (forward to the HTTPS stack, no TLS listener matches)
        let decision = sni_mux_decision(&cfg, Some("non.matching.com"));
        assert!(
            matches!(decision, MuxDecision::Terminate),
            "non.matching.com should be Terminate (forward to the HTTPS stack), got {:?}",
            decision
        );
    }

    // --- Segmented ClientHello handling (B1) ---

    #[test]
    fn classify_full_client_hello_is_complete_with_lowercased_sni() {
        let hello = build_client_hello("Foo.Example.COM");
        assert_eq!(
            classify_client_hello(&hello),
            ClientHelloPeek::Complete(Some("foo.example.com".to_string()))
        );
    }

    #[test]
    fn classify_truncated_client_hello_is_incomplete_at_every_cut() {
        let hello = build_client_hello("foo.example.com");
        // Every proper prefix must be reported as Incomplete, never as
        // Complete(None) (which would silently misroute to the HTTPS handler).
        for cut in 1..hello.len() {
            assert_eq!(
                classify_client_hello(&hello[..cut]),
                ClientHelloPeek::Incomplete,
                "prefix of {cut} bytes"
            );
        }
    }

    #[test]
    fn classify_non_tls_bytes_is_not_tls() {
        assert_eq!(
            classify_client_hello(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            ClientHelloPeek::NotTls
        );
    }

    #[tokio::test]
    async fn peek_client_hello_waits_for_second_tcp_segment() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = build_client_hello("split.example.com");
        let (head, tail) = hello.split_at(hello.len() / 2);
        let (head, tail) = (head.to_vec(), tail.to_vec());

        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.set_nodelay(true).unwrap();
            c.write_all(&head).await.unwrap();
            c.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            c.write_all(&tail).await.unwrap();
            c.flush().await.unwrap();
            // Keep the socket open until the server has peeked.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });

        let (server, _) = listener.accept().await.unwrap();
        let result = peek_client_hello(&server).await.unwrap();
        assert_eq!(
            result,
            ClientHelloPeek::Complete(Some("split.example.com".to_string()))
        );
        // Nothing was consumed: the full hello is still readable.
        let mut buf = vec![0u8; hello.len()];
        let n = server.peek(&mut buf).await.unwrap();
        assert_eq!(n, hello.len());
        client.await.unwrap();
    }

    #[tokio::test]
    async fn peek_client_hello_reports_not_tls_immediately() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(b"PING\r\n").await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let (server, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            peek_client_hello(&server).await.unwrap(),
            ClientHelloPeek::NotTls
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        client.await.unwrap();
    }

    fn build_x25519mlkem768_client_hello(hostname: &str) -> Vec<u8> {
        build_x25519mlkem768_client_hello_with(
            hostname,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            None,
        )
    }

    fn build_x25519mlkem768_client_hello_with(
        hostname: &str,
        alpn_protocols: Vec<Vec<u8>>,
        max_fragment_size: Option<usize>,
    ) -> Vec<u8> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
        ];
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        cfg.alpn_protocols = alpn_protocols;
        cfg.max_fragment_size = max_fragment_size;
        let name = rustls_pki_types::ServerName::try_from(hostname.to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
        let mut out = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut out).unwrap();
        }
        out
    }

    /// Construct a valid TLS ClientHello carrying a 1,216-byte X25519MLKEM768
    /// key_share and a `padding` extension BEFORE `server_name`, so any
    /// prefix truncation before the full ClientHello arrives misses the SNI.
    fn build_large_client_hello(hostname: &str, padding_len: usize) -> Vec<u8> {
        let host_bytes = hostname.as_bytes();
        let host_len = host_bytes.len();

        // key_share extension (type 0x0033): X25519MLKEM768 (0x11ec) with 1,216-byte share
        const X25519MLKEM768_SHARE_LEN: usize = 1216;
        let ks_entry_len = 2 + 2 + X25519MLKEM768_SHARE_LEN;
        let ks_ext_data_len = 2 + ks_entry_len;
        let ks_ext_total = 4 + ks_ext_data_len;

        // padding extension (type 0x0015)
        let pad_ext_total = 4 + padding_len;

        // SNI extension (type 0x0000) placed AFTER key_share + padding
        let sni_list_len = 1 + 2 + host_len;
        let sni_ext_data_len = 2 + sni_list_len;
        let sni_ext_total = 4 + sni_ext_data_len;

        // supported_versions extension (type 0x002b)
        let sv_ext_data_len = 1 + 4;
        let sv_ext_total = 4 + sv_ext_data_len;

        // signature_algorithms extension (type 0x000d)
        let sa_ext_data_len = 2 + 2;
        let sa_ext_total = 4 + sa_ext_data_len;

        // supported_groups extension (type 0x000a): X25519MLKEM768 + x25519
        let sg_ext_data_len = 2 + 4;
        let sg_ext_total = 4 + sg_ext_data_len;

        let extensions_len = ks_ext_total
            + pad_ext_total
            + sni_ext_total
            + sv_ext_total
            + sa_ext_total
            + sg_ext_total;

        let client_hello_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions_len;
        let handshake_len = 1 + 3 + client_hello_body_len;
        let record_len = handshake_len;
        assert!(record_len <= 16 * 1024, "single TLS record limit exceeded");

        let mut buf = Vec::with_capacity(5 + record_len);

        // TLS record header
        buf.push(0x16); // ContentType: Handshake
        buf.push(0x03);
        buf.push(0x01); // Version: TLS 1.0
        buf.extend_from_slice(&(record_len as u16).to_be_bytes());

        // Handshake header
        buf.push(0x01); // HandshakeType: ClientHello
        buf.push(((client_hello_body_len >> 16) & 0xFF) as u8);
        buf.extend_from_slice(&(client_hello_body_len as u16).to_be_bytes());

        // ClientVersion: TLS 1.2
        buf.extend_from_slice(&[0x03, 0x03]);
        // Random
        buf.extend_from_slice(&[0u8; 32]);
        // Session ID: length 0
        buf.push(0x00);
        // Cipher Suites: TLS_AES_128_GCM_SHA256 (0x1301)
        buf.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // Compression Methods: null
        buf.extend_from_slice(&[0x01, 0x00]);
        // Extensions length
        buf.extend_from_slice(&(extensions_len as u16).to_be_bytes());

        // key_share (0x0033)
        buf.extend_from_slice(&[0x00, 0x33]);
        buf.extend_from_slice(&(ks_ext_data_len as u16).to_be_bytes());
        buf.extend_from_slice(&(ks_entry_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0x11, 0xec]); // X25519MLKEM768
        buf.extend_from_slice(&(X25519MLKEM768_SHARE_LEN as u16).to_be_bytes());
        buf.resize(buf.len() + X25519MLKEM768_SHARE_LEN, 0x42);

        // padding (0x0015)
        buf.extend_from_slice(&[0x00, 0x15]);
        buf.extend_from_slice(&(padding_len as u16).to_be_bytes());
        buf.resize(buf.len() + padding_len, 0x00);

        // server_name (0x0000)
        buf.extend_from_slice(&[0x00, 0x00]);
        buf.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
        buf.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        buf.push(0x00); // host_name
        buf.extend_from_slice(&(host_len as u16).to_be_bytes());
        buf.extend_from_slice(host_bytes);

        // supported_versions (0x002b)
        buf.extend_from_slice(&[0x00, 0x2b]);
        buf.extend_from_slice(&(sv_ext_data_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0x04, 0x03, 0x04, 0x03, 0x03]);

        // signature_algorithms (0x000d)
        buf.extend_from_slice(&[0x00, 0x0d]);
        buf.extend_from_slice(&(sa_ext_data_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x02, 0x08, 0x04]);

        // supported_groups (0x000a)
        buf.extend_from_slice(&[0x00, 0x0a]);
        buf.extend_from_slice(&(sg_ext_data_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x04, 0x11, 0xec, 0x00, 0x1d]);

        buf
    }

    fn split_into_tls_records(single_record: &[u8], max_fragment: usize) -> Vec<u8> {
        assert!(single_record.len() > 5);
        let header_prefix = &single_record[..3];
        let payload = &single_record[5..];
        let mut out = Vec::with_capacity(single_record.len() + 32);
        for chunk in payload.chunks(max_fragment) {
            out.extend_from_slice(header_prefix);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[tokio::test]
    async fn classify_and_peek_real_x25519mlkem768_client_hello_across_tcp_segments() {
        use tokio::io::AsyncWriteExt;

        let hello = build_x25519mlkem768_client_hello("PQ.Example.COM");
        assert!(
            hello.len() > 1460,
            "real X25519MLKEM768 ClientHello should exceed one 1460-byte TCP segment (got {})",
            hello.len()
        );
        assert_eq!(
            classify_client_hello(&hello),
            ClientHelloPeek::Complete(Some("pq.example.com".to_string()))
        );
        for cut in [5, 100, 1448, hello.len() - 1] {
            assert_eq!(
                classify_client_hello(&hello[..cut]),
                ClientHelloPeek::Incomplete,
                "cut at {cut} bytes"
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (head, tail) = hello.split_at(1448);
        let (head, tail) = (head.to_vec(), tail.to_vec());
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.set_nodelay(true).unwrap();
            c.write_all(&head).await.unwrap();
            c.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            c.write_all(&tail).await.unwrap();
            c.flush().await.unwrap();
            let _ = done_rx.await;
        });

        let (server, _) = listener.accept().await.unwrap();
        let result = peek_client_hello(&server).await.unwrap();
        assert_eq!(
            result,
            ClientHelloPeek::Complete(Some("pq.example.com".to_string()))
        );
        let mut buf = vec![0u8; hello.len()];
        let n = server.peek(&mut buf).await.unwrap();
        assert_eq!(n, hello.len());
        let _ = done_tx.send(());
        client.await.unwrap();
    }

    #[tokio::test]
    async fn classify_and_peek_client_hello_over_4096_bytes() {
        use tokio::io::AsyncWriteExt;

        let hello = build_large_client_hello("Large-PQ.Example.COM", 4096);
        assert!(
            hello.len() > 4096 && hello.len() < CLIENT_HELLO_PEEK_BUF,
            "unexpected ClientHello length {}",
            hello.len()
        );
        assert_eq!(
            classify_client_hello(&hello),
            ClientHelloPeek::Complete(Some("large-pq.example.com".to_string()))
        );
        for cut in [1448, 4095, 4096, 4097, hello.len() - 1] {
            assert_eq!(
                classify_client_hello(&hello[..cut]),
                ClientHelloPeek::Incomplete,
                "cut at {cut} bytes"
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let segments: Vec<Vec<u8>> = hello.chunks(1448).map(|c| c.to_vec()).collect();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.set_nodelay(true).unwrap();
            for (idx, seg) in segments.iter().enumerate() {
                if idx > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                c.write_all(seg).await.unwrap();
                c.flush().await.unwrap();
            }
            let _ = done_rx.await;
        });

        let (server, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let result = peek_client_hello(&server).await.unwrap();
        assert_eq!(
            result,
            ClientHelloPeek::Complete(Some("large-pq.example.com".to_string()))
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "peek should complete promptly without hitting the 5s deadline"
        );
        let mut buf = vec![0u8; hello.len()];
        let n = server.peek(&mut buf).await.unwrap();
        assert_eq!(n, hello.len());
        let _ = done_tx.send(());
        client.await.unwrap();
    }

    #[tokio::test]
    async fn classify_and_peek_max_single_record_client_hello() {
        use tokio::io::AsyncWriteExt;

        let base = build_large_client_hello("max-record.example.com", 0);
        let padding_len = CLIENT_HELLO_PEEK_BUF - base.len();
        let hello = build_large_client_hello("max-record.example.com", padding_len);
        assert_eq!(hello.len(), CLIENT_HELLO_PEEK_BUF);

        assert_eq!(
            classify_client_hello(&hello),
            ClientHelloPeek::Complete(Some("max-record.example.com".to_string()))
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let segments: Vec<Vec<u8>> = hello.chunks(4096).map(|c| c.to_vec()).collect();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.set_nodelay(true).unwrap();
            for (idx, seg) in segments.iter().enumerate() {
                if idx > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                c.write_all(seg).await.unwrap();
                c.flush().await.unwrap();
            }
            let _ = done_rx.await;
        });

        let (server, _) = listener.accept().await.unwrap();
        let result = peek_client_hello(&server).await.unwrap();
        assert_eq!(
            result,
            ClientHelloPeek::Complete(Some("max-record.example.com".to_string()))
        );
        let mut buf = vec![0u8; CLIENT_HELLO_PEEK_BUF];
        let n = server.peek(&mut buf).await.unwrap();
        assert_eq!(n, CLIENT_HELLO_PEEK_BUF);
        let _ = done_tx.send(());
        client.await.unwrap();
    }

    #[test]
    fn classify_fragmented_multi_record_client_hello_over_4096_bytes() {
        let hello = build_large_client_hello("fragmented.example.com", 4096);
        let fragmented = split_into_tls_records(&hello, 2048);
        assert!(fragmented.len() > 4096);

        assert_eq!(
            classify_client_hello(&fragmented),
            ClientHelloPeek::Complete(Some("fragmented.example.com".to_string()))
        );

        let one_record_len = 5 + 2048;
        let two_records_len = 2 * one_record_len;
        assert!(two_records_len > 4096);
        assert_eq!(
            classify_client_hello(&fragmented[..one_record_len]),
            ClientHelloPeek::Incomplete
        );
        assert_eq!(
            classify_client_hello(&fragmented[..two_records_len]),
            ClientHelloPeek::Incomplete
        );
    }

    #[test]
    fn classify_non_tls_over_4096_bytes_is_not_tls() {
        let mut buf = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
        buf.resize(6144, b'a');
        assert_eq!(classify_client_hello(&buf), ClientHelloPeek::NotTls);
    }

    #[tokio::test]
    async fn peek_client_hello_times_out_for_silent_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let client = tokio::spawn(async move {
            let _c = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = done_rx.await;
        });

        let (server, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peek_client_hello_within(&server, std::time::Duration::from_millis(80)),
        )
        .await
        .expect("peek_client_hello_within must honor its deadline instead of hanging")
        .expect_err("silent peer must time out instead of blocking indefinitely");
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(elapsed >= std::time::Duration::from_millis(70));
        assert!(elapsed < std::time::Duration::from_secs(1));
        let _ = done_tx.send(());
        client.await.unwrap();
    }

    #[tokio::test]
    async fn peek_client_hello_returns_incomplete_for_stalled_partial_client_hello() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = build_client_hello("stalled.example.com");
        let head = hello[..16].to_vec();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.set_nodelay(true).unwrap();
            c.write_all(&head).await.unwrap();
            c.flush().await.unwrap();
            let _ = done_rx.await;
        });

        let (server, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peek_client_hello_within(&server, std::time::Duration::from_millis(80)),
        )
        .await
        .expect("peek_client_hello_within must honor its deadline for stalled partial input")
        .unwrap();
        assert_eq!(result, ClientHelloPeek::Incomplete);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let _ = done_tx.send(());
        client.await.unwrap();
    }

    #[tokio::test]
    async fn classify_and_peek_real_rustls_multi_record_x25519mlkem768_over_4096_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let alpn_protocols = (0..20)
            .map(|i| format!("proto-{i:02}-{}", "x".repeat(210)).into_bytes())
            .collect();
        let hello = build_x25519mlkem768_client_hello_with(
            "Multi-PQ.Example.COM",
            alpn_protocols,
            Some(1024),
        );
        assert!(
            hello.len() > 4096 && hello.len() < CLIENT_HELLO_PEEK_BUF,
            "unexpected multi-record rustls ClientHello length {}",
            hello.len()
        );

        let mut offset = 0usize;
        let mut record_count = 0usize;
        let mut first_record_end = 0usize;
        while offset < hello.len() {
            assert_eq!(hello[offset], 0x16);
            let frag_len = u16::from_be_bytes([hello[offset + 3], hello[offset + 4]]) as usize;
            offset += 5 + frag_len;
            record_count += 1;
            if record_count == 1 {
                first_record_end = offset;
            }
        }
        assert_eq!(offset, hello.len());
        assert!(
            record_count >= 4,
            "expected multi-record framing from max_fragment_size, got {record_count} records"
        );

        assert_eq!(
            classify_client_hello(&hello),
            ClientHelloPeek::Complete(Some("multi-pq.example.com".to_string()))
        );
        match classify_client_hello_with_summary(&hello, true) {
            ClientHelloPeekWithSummary::Complete(sni, Some(summary)) => {
                assert_eq!(sni.as_deref(), Some("multi-pq.example.com"));
                assert!(
                    summary
                        .named_groups
                        .contains(&rustls::NamedGroup::X25519MLKEM768),
                    "expected X25519MLKEM768 in summary.named_groups: {:?}",
                    summary.named_groups
                );
                assert!(
                    !summary.cipher_suites.is_empty(),
                    "expected non-empty summary.cipher_suites"
                );
                assert!(summary.offers_tls13, "expected offers_tls13 == true");
            }
            other => panic!(
                "expected Complete with summary for multi-record >4096B ClientHello, got {:?}",
                match other {
                    ClientHelloPeekWithSummary::Complete(_, None) => "Complete(_, None)",
                    ClientHelloPeekWithSummary::Complete(_, Some(_)) => "Complete(_, Some(_))",
                    ClientHelloPeekWithSummary::Incomplete => "Incomplete",
                    ClientHelloPeekWithSummary::NotTls => "NotTls",
                }
            ),
        }
        assert_eq!(
            classify_client_hello(&hello[..first_record_end]),
            ClientHelloPeek::Incomplete
        );
        assert_eq!(
            classify_client_hello(&hello[..4096]),
            ClientHelloPeek::Incomplete
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let segments: Vec<Vec<u8>> = hello.chunks(1448).map(|c| c.to_vec()).collect();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.set_nodelay(true).unwrap();
            for (idx, seg) in segments.iter().enumerate() {
                if idx > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                c.write_all(seg).await.unwrap();
                c.flush().await.unwrap();
            }
            let _ = done_rx.await;
        });

        let (mut server, _) = listener.accept().await.unwrap();
        match peek_client_hello_with_summary(&server, true).await.unwrap() {
            ClientHelloPeekWithSummary::Complete(sni, Some(summary)) => {
                assert_eq!(sni.as_deref(), Some("multi-pq.example.com"));
                assert!(
                    summary
                        .named_groups
                        .contains(&rustls::NamedGroup::X25519MLKEM768),
                    "expected X25519MLKEM768 in peeked summary.named_groups: {:?}",
                    summary.named_groups
                );
                assert!(
                    !summary.cipher_suites.is_empty(),
                    "expected non-empty peeked summary.cipher_suites"
                );
                assert!(summary.offers_tls13, "expected peeked offers_tls13 == true");
            }
            _ => panic!("expected peek_client_hello_with_summary Complete(_, Some(_))"),
        }
        let result = peek_client_hello(&server).await.unwrap();
        assert_eq!(
            result,
            ClientHelloPeek::Complete(Some("multi-pq.example.com".to_string()))
        );
        let mut got = vec![0u8; hello.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, hello);
        let _ = done_tx.send(());
        client.await.unwrap();
    }

    #[tokio::test]
    async fn terminate_tls_with_telemetry_records_policy_rejection_and_skips_timeout() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

        let (ca_pem, cert_pem, key_pem) =
            crate::tls::port_config_tests::ca_signed_pair("term.reject.local", false);
        let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let ck = Arc::new(rustls::sign::CertifiedKey::new(
            certs,
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap(),
        ));
        let enforce = Arc::new(
            crate::tls_policy::CompiledRuleSet::compile(&minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                ..Default::default()
            })
            .unwrap(),
        );
        let server_cfg = crate::tls::build_tls_terminate_server_config_with_audit(
            ck,
            Some(&enforce),
            None,
            None,
        )
        .unwrap();

        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();

        // 1. P-256-only client rejected under enforce blocking P-256 increments
        //    both handshake failure and rejected policy violation counters once.
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let mut p256_provider = (*crate::tls::crypto_provider()).clone();
        p256_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
        let cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(p256_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let summary = crate::tls_compliance::ClientHelloSummary::from_offered(
            Some("term.reject.local".to_string()),
            Some(&[rustls::NamedGroup::secp256r1]),
            &[rustls::SignatureScheme::ECDSA_NISTP384_SHA384],
            &[rustls::CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
        let tel_reject = TerminateTelemetry {
            recorder: Arc::clone(&metrics.tls_compliance),
            listener_port: 8443,
            peer_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            backend_peer_ip: None,
            sni: Some("term.reject.local".to_string()),
            client_hello: Some(summary),
            cert_info: None,
            frontend_enforce: Some(Arc::clone(&enforce)),
            frontend_audit: None,
            signing_key_audited: false,
            frontend_enforce_epoch: None,
            backend_service: "svc".to_string(),
            backend_port: 8080,
            backend_sni: None,
            backend_enforce: None,
            backend_audit: None,
            backend_enforce_epoch: None,
            client_identity: None,
        };
        let srv_cfg_task = Arc::clone(&server_cfg);
        let srv_task = tokio::spawn(async move {
            terminate_tls_with_telemetry(
                srv_io,
                srv_cfg_task,
                "127.0.0.1:1",
                ConnectLimit::from_env(),
                async { Err::<tokio::io::DuplexStream, _>(std::io::Error::other("unused")) },
                None,
                Some(tel_reject),
            )
            .await
            .is_err()
        });
        let name = ServerName::try_from("term.reject.local".to_string()).unwrap();
        let cli_res = tokio_rustls::TlsConnector::from(cli_cfg)
            .connect(name, cli_io)
            .await;
        assert!(cli_res.is_err());
        assert!(srv_task.await.unwrap());

        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["frontend", "kx_group"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&["frontend", "rejected", "kx_group", "secp256r1"])
                .get(),
            1
        );

        // 2. Plain timeout under the same enforce policy records failure="timeout"
        //    and ZERO policy violations.
        tokio::time::pause();
        let (srv_timeout_io, _silent_cli_io) = tokio::io::duplex(1024);
        let tel_timeout = TerminateTelemetry {
            recorder: Arc::clone(&metrics.tls_compliance),
            listener_port: 8443,
            peer_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            backend_peer_ip: None,
            sni: Some("term.reject.local".to_string()),
            client_hello: None,
            cert_info: None,
            frontend_enforce: Some(enforce),
            frontend_audit: None,
            signing_key_audited: false,
            frontend_enforce_epoch: None,
            backend_service: "svc".to_string(),
            backend_port: 8080,
            backend_sni: None,
            backend_enforce: None,
            backend_audit: None,
            backend_enforce_epoch: None,
            client_identity: None,
        };
        let timeout_res = terminate_tls_with_telemetry(
            srv_timeout_io,
            server_cfg,
            "127.0.0.1:1",
            ConnectLimit::from_env(),
            async { Err::<tokio::io::DuplexStream, _>(std::io::Error::other("unused")) },
            None,
            Some(tel_timeout),
        )
        .await;
        assert!(timeout_res.is_err());
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["frontend", "timeout"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&["frontend", "rejected", "kx_group", "secp256r1"])
                .get(),
            1,
            "plain timeout must not increment policy violations"
        );
        assert_eq!(metrics.tls_compliance.take_recorded_events().len(), 1);
    }

    #[tokio::test]
    async fn terminate_tls_with_telemetry_skips_tcp_connection_refused() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio::io::AsyncWriteExt;

        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
        let (ca_pem, cert_pem, key_pem) =
            crate::tls::port_config_tests::ca_signed_pair("term.refused.local", false);
        let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let front_cfg = {
            let mut cfg =
                rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let backend_cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
        let tel = TerminateTelemetry {
            recorder: Arc::clone(&metrics.tls_compliance),
            listener_port: 8443,
            peer_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            backend_peer_ip: None,
            sni: Some("term.refused.local".to_string()),
            client_hello: None,
            cert_info: None,
            frontend_enforce: None,
            frontend_audit: None,
            signing_key_audited: false,
            frontend_enforce_epoch: None,
            backend_service: "svc".to_string(),
            backend_port: 8443,
            backend_sni: Some("backend.local".to_string()),
            backend_enforce: None,
            backend_audit: None,
            backend_enforce_epoch: None,
            client_identity: None,
        };
        let srv_task = tokio::spawn(async move {
            terminate_tls_with_telemetry(
                srv_io,
                front_cfg,
                "127.0.0.1:1",
                ConnectLimit::from_env(),
                async {
                    Err::<tokio::io::DuplexStream, _>(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "connection refused",
                    ))
                },
                Some(("backend.local".to_string(), backend_cli_cfg, None)),
                Some(tel),
            )
            .await
            .is_err()
        });
        let name = ServerName::try_from("term.refused.local".to_string()).unwrap();
        let mut cli_tls = tokio_rustls::TlsConnector::from(cli_cfg)
            .connect(name, cli_io)
            .await
            .unwrap();
        let _ = cli_tls.shutdown().await;
        assert!(srv_task.await.unwrap());
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["backend", "other"])
                .get(),
            0,
            "TCP ConnectionRefused must not increment backend TLS handshake failures"
        );
    }

    #[tokio::test]
    async fn terminate_tls_with_telemetry_timeout_counts_only_in_flight_tls_handshake() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
        let (ca_pem, cert_pem, key_pem) =
            crate::tls::port_config_tests::ca_signed_pair("term.timeout.local", false);
        let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let front_cfg = {
            let mut cfg =
                rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let backend_cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let make_tel = || TerminateTelemetry {
            recorder: Arc::clone(&metrics.tls_compliance),
            listener_port: 8443,
            peer_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            backend_peer_ip: None,
            sni: Some("term.timeout.local".to_string()),
            client_hello: None,
            cert_info: None,
            frontend_enforce: None,
            frontend_audit: None,
            signing_key_audited: false,
            frontend_enforce_epoch: None,
            backend_service: "svc".to_string(),
            backend_port: 8443,
            backend_sni: Some("backend.local".to_string()),
            backend_enforce: None,
            backend_audit: None,
            backend_enforce_epoch: None,
            client_identity: None,
        };

        tokio::time::pause();
        let name = ServerName::try_from("term.timeout.local".to_string()).unwrap();

        // 1. Stalled TCP connect hitting ConnectLimit -> backend/timeout == 0.
        let (srv_io1, cli_io1) = tokio::io::duplex(64 * 1024);
        let front_cfg1 = Arc::clone(&front_cfg);
        let backend_cfg1 = Arc::clone(&backend_cli_cfg);
        let tel1 = make_tel();
        let t1 = tokio::spawn(async move {
            terminate_tls_with_telemetry(
                srv_io1,
                front_cfg1,
                "127.0.0.1:1",
                ConnectLimit::from_secs(1),
                std::future::pending::<std::io::Result<tokio::io::DuplexStream>>(),
                Some(("backend.local".to_string(), backend_cfg1, None)),
                Some(tel1),
            )
            .await
            .is_err()
        });
        let _cli1 = tokio_rustls::TlsConnector::from(Arc::clone(&cli_cfg))
            .connect(name.clone(), cli_io1)
            .await
            .unwrap();
        assert!(t1.await.unwrap());
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            0,
            "stalled TCP connect must NOT increment backend TLS timeout failure"
        );

        // 2. Silent TLS peer hitting ConnectLimit -> backend/timeout == 1.
        let (srv_io2, cli_io2) = tokio::io::duplex(64 * 1024);
        let (_be_srv_io, be_cli_io) = tokio::io::duplex(64 * 1024);
        let tel2 = make_tel();
        let t2 = tokio::spawn(async move {
            terminate_tls_with_telemetry(
                srv_io2,
                front_cfg,
                "127.0.0.1:1",
                ConnectLimit::from_secs(1),
                async move { Ok::<_, std::io::Error>(be_cli_io) },
                Some(("backend.local".to_string(), backend_cli_cfg, None)),
                Some(tel2),
            )
            .await
            .is_err()
        });
        let _cli2 = tokio_rustls::TlsConnector::from(cli_cfg)
            .connect(name, cli_io2)
            .await
            .unwrap();
        assert!(t2.await.unwrap());
        assert_eq!(
            metrics
                .tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            1,
            "silent TLS peer must increment backend TLS timeout failure exactly once"
        );
    }

    #[test]
    fn peek_backoff_doubles_from_1ms_to_5ms_cap() {
        use std::time::Duration;
        let b1 = CLIENT_HELLO_PEEK_MIN_BACKOFF;
        let b2 = next_peek_backoff(b1);
        let b3 = next_peek_backoff(b2);
        let b4 = next_peek_backoff(b3);
        let b5 = next_peek_backoff(b4);
        assert_eq!(b1, Duration::from_millis(1));
        assert_eq!(b2, Duration::from_millis(2));
        assert_eq!(b3, Duration::from_millis(4));
        assert_eq!(b4, Duration::from_millis(5));
        assert_eq!(b5, Duration::from_millis(5));
    }

    // --- Idle-aware bidirectional copy (B2) ---

    #[tokio::test(start_paused = true)]
    async fn copy_bidirectional_idle_times_out_only_when_both_directions_idle() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, client_far) = tokio::io::duplex(1024);
        let (upstream, upstream_far) = tokio::io::duplex(1024);
        let idle = std::time::Duration::from_millis(100);
        let proxy = tokio::spawn(copy_bidirectional_idle(client, upstream, idle));

        // Traffic in one direction every 40 ms for 400 ms keeps the whole
        // session alive even though the other direction is silent.
        let (mut cf_r, mut cf_w) = tokio::io::split(client_far);
        let (mut uf_r, _uf_w) = tokio::io::split(upstream_far);
        for i in 0..10u8 {
            cf_w.write_all(&[i]).await.unwrap();
            let mut b = [0u8; 1];
            uf_r.read_exact(&mut b).await.unwrap();
            assert_eq!(b[0], i);
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        assert!(
            !proxy.is_finished(),
            "session must survive 400ms of one-way traffic"
        );

        // Now go silent on both sides: the session closes with TimedOut.
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), proxy)
            .await
            .expect("proxy must end after idle timeout")
            .unwrap();
        let err = result.expect_err("idle session must end with an error");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        let _ = cf_r.read(&mut [0u8; 1]).await;
    }

    #[tokio::test]
    async fn copy_bidirectional_idle_propagates_eof_and_returns_byte_counts() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, client_far) = tokio::io::duplex(1024);
        let (upstream, upstream_far) = tokio::io::duplex(1024);
        let proxy = tokio::spawn(copy_bidirectional_idle(
            client,
            upstream,
            std::time::Duration::from_secs(5),
        ));
        let (mut cf_r, mut cf_w) = tokio::io::split(client_far);
        let (mut uf_r, mut uf_w) = tokio::io::split(upstream_far);

        cf_w.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        uf_r.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        uf_w.write_all(b"world!!").await.unwrap();
        let mut b = [0u8; 7];
        cf_r.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"world!!");

        // Client closes its write side; upstream must see EOF, and once the
        // upstream closes too the proxy finishes with both byte counts.
        cf_w.shutdown().await.unwrap();
        let mut rest = Vec::new();
        uf_r.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        uf_w.shutdown().await.unwrap();
        let (a_to_b, b_to_a) = tokio::time::timeout(std::time::Duration::from_secs(2), proxy)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((a_to_b, b_to_a), (5, 7));
    }

    // --- TLSRoute Terminate + BackendTLSPolicy re-encryption tests ---

    /// Mint a CA and leaf cert signed by that CA for the given DNS names (and optional URI SANs).
    /// Returns `(ca_der, ca_pem, leaf_cert_pem, leaf_key_pem)`.
    pub(super) fn mint_ca_and_leaf(
        dns_names: &[&str],
        uri_sans: &[&str],
    ) -> (Vec<u8>, String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, SanType,
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("{} CA", dns_names[0]));
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().to_vec();
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf = CertificateParams::new(
            dns_names
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        for uri in uri_sans {
            leaf.subject_alt_names
                .push(SanType::URI((*uri).to_string().try_into().unwrap()));
        }
        leaf.distinguished_name
            .push(DnType::CommonName, dns_names[0].to_string());
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        (ca_der, ca_pem, leaf_cert.pem(), leaf_key.serialize_pem())
    }

    /// Spawn a backend TLS server that replies with `reply` to any connected TLS client.
    async fn spawn_tls_backend(
        cert_pem: &str,
        key_pem: &str,
        reply: &'static [u8],
    ) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ck = Arc::new(crate::tls::load_certified_key_from_pem(cert_pem, key_pem).unwrap());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(crate::tls::SingleCertResolver(ck)));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(sock).await {
                        let mut req = [0u8; 64];
                        if let Ok(n) = tls.read(&mut req).await
                            && n > 0
                        {
                            let _ = tls.write_all(reply).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                });
            }
        });
        addr
    }

    /// Dial a TLS server at `addr` with `sni` trusting `ca_der`, send `ping`, and read full response.
    async fn tls_roundtrip(
        addr: std::net::SocketAddr,
        sni: &str,
        ca_der: &[u8],
        ping: &[u8],
    ) -> Result<Vec<u8>, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(ca_der.to_vec()))
            .unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let name = rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let mut tls = connector
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        tls.write_all(ping).await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Spawn a single-accept L4 listener running `handle_l4_connection` on an ephemeral port.
    async fn spawn_l4_front(
        cfg: L4Config,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<Result<(), String>>,
    ) {
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let mut cfg = cfg;
        for l in &mut cfg.tls_listeners {
            l.listener_port = front_addr.port();
        }
        cfg.tls_ports.insert(front_addr.port());
        let slot: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(cfg));
        let lbs: ServiceLbMap = Arc::new(ArcSwap::from_pointee(HashMap::new()));
        let (http_tx, _http_rx) = tokio::sync::mpsc::channel(1);
        let (https_tx, _https_rx) = tokio::sync::mpsc::channel(1);
        let handoffs = Handoffs {
            http: http_tx,
            https: https_tx,
        };

        let task = tokio::spawn(async move {
            let (sock, peer) = front.accept().await.map_err(|e| e.to_string())?;
            handle_l4_connection(sock, peer, front_addr.port(), &slot, &lbs, &handoffs, None)
                .await
                .map_err(|e| e.to_string())
        });
        (front_addr, task)
    }

    /// Every kind of L4 connection gives up after the default limit when its
    /// backend does not answer the connect.
    #[tokio::test(start_paused = true)]
    async fn an_unreachable_backend_ends_every_kind_of_l4_connection() {
        use tokio::io::AsyncWriteExt;

        const NAME: &str = "stuck.example.com";
        let backend = crate::connect::tests::Unreachable::start();
        let (ca, _, cert, key) = mint_ca_and_leaf(&[NAME], &[]);
        let cert = Arc::new(crate::tls::load_certified_key_from_pem(&cert, &key).unwrap());
        for mode in [None, Some(TlsMode::Passthrough), Some(TlsMode::Terminate)] {
            let case = format!("{mode:?}");
            let terminate = matches!(mode, Some(TlsMode::Terminate));
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = front.local_addr().unwrap();
            let mut cfg = L4Config::default();
            cfg.namespaced_lbs.insert(
                (Arc::from("default"), Arc::from("svc"), 8080),
                Arc::new(crate::pool::Pool::new([backend.addr])),
            );
            match mode {
                Some(tls_mode) => {
                    let target = L4RouteTarget::to("default", "svc", 8080);
                    cfg.tls_ports.insert(addr.port());
                    cfg.tls_listeners.push(TlsPassthroughListener {
                        hostname: NAME.into(),
                        routes: HashMap::from([(NAME.into(), target)]),
                        tls_mode,
                        cert: terminate.then(|| Arc::clone(&cert)),
                        terminate_server_config: (terminate.then(|| Arc::clone(&cert)))
                            .as_ref()
                            .map(|c| {
                                crate::tls::build_tls_terminate_server_config(Arc::clone(c), None)
                                    .unwrap()
                            }),
                        cert_blocked: false,
                        cert_info: None,
                        policy: None,
                        terminate_config_key: None,
                        listener_port: addr.port(),
                    });
                }
                None => {
                    let target = L4Backend {
                        namespace: "default".into(),
                        service: "svc".into(),
                        port: 8080,
                        weight: 1,
                    };
                    let target = L4RouteTarget::new(Default::default(), vec![target]);
                    cfg.tcp_proxy.insert(addr.port(), Arc::new(target));
                }
            }
            let slot: L4ConfigSlot = Arc::new(ArcSwap::from_pointee(cfg));
            let handoffs = Handoffs {
                http: tokio::sync::mpsc::channel(1).0,
                https: tokio::sync::mpsc::channel(1).0,
            };
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(&build_client_hello(NAME)).await.unwrap();
            let (mut accepted, mut peer) = front.accept().await.unwrap();
            if terminate {
                // This one needs a client that completes its handshake.
                drop(client);
                tokio::spawn({
                    let ca = ca.clone();
                    async move { tls_roundtrip(addr, NAME, &ca, b"ping").await }
                });
                (accepted, peer) = front.accept().await.unwrap();
            }
            let start = tokio::time::Instant::now();
            let lbs = ServiceLbMap::default();
            let served =
                handle_l4_connection(accepted, peer, addr.port(), &slot, &lbs, &handoffs, None);
            let error = served.await.unwrap_err().to_string();
            assert_eq!(start.elapsed().as_secs(), 10, "{case}");
            assert!(error.contains(&backend.addr.to_string()), "{case}: {error}");
        }
    }

    #[tokio::test]
    async fn tls_terminate_absent_policy_proxies_plaintext_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Plaintext TCP backend (no BackendTLSPolicy).
        let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = backend_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello-plain");
            sock.write_all(b"plain-reply").await.unwrap();
            let _ = sock.shutdown().await;
        });

        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) = mint_ca_and_leaf(&["plain.example.com"], &[]);
        let gw_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&gw_cert_pem, &gw_key_pem).unwrap());

        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "plain.example.com".into(),
            routes: HashMap::from([(
                "plain.example.com".into(),
                L4RouteTarget::to("default", "svc", 8080),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::clone(&gw_ck)),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(gw_ck, None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });
        cfg.namespaced_lbs.insert(
            (Arc::from("default"), Arc::from("svc"), 8080),
            Arc::new(crate::pool::Pool::new([backend_addr])),
        );

        let (front_addr, task) = spawn_l4_front(cfg).await;
        let reply = tls_roundtrip(front_addr, "plain.example.com", &gw_ca_der, b"hello-plain")
            .await
            .expect("absent policy should proxy plaintext TCP");
        assert_eq!(reply, b"plain-reply");
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn tls_terminate_valid_policy_reencrypts_and_enforces_ca_hostname_and_san() {
        use crate::router::{BackendTlsEntry, BackendTlsInfo};
        use crate::stack::StackCache;

        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) = mint_ca_and_leaf(&["edge.example.com"], &[]);
        let gw_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&gw_cert_pem, &gw_key_pem).unwrap());

        let (be_ca_der, _, be_cert_pem, be_key_pem) = mint_ca_and_leaf(
            &["backend.internal"],
            &["spiffe://cluster.local/ns/app/sa/backend"],
        );
        let (other_ca_der, _, _, _) = mint_ca_and_leaf(&["untrusted.internal"], &[]);
        let be_addr = spawn_tls_backend(&be_cert_pem, &be_key_pem, b"reencrypted-ok").await;

        let make_cfg = |ca_der: Vec<u8>, hostname: &str, sans: Vec<(String, String)>| {
            let mut cfg = L4Config::default();
            cfg.tls_listeners.push(TlsPassthroughListener {
                hostname: "edge.example.com".into(),
                routes: HashMap::from([(
                    "edge.example.com".into(),
                    L4RouteTarget::to("app", "backend", 8443),
                )]),
                tls_mode: TlsMode::Terminate,
                cert: Some(Arc::clone(&gw_ck)),
                terminate_server_config: (Some(Arc::clone(&gw_ck))).as_ref().map(|c| {
                    crate::tls::build_tls_terminate_server_config(Arc::clone(c), None).unwrap()
                }),
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 0,
            });
            cfg.namespaced_lbs.insert(
                (Arc::from("app"), Arc::from("backend"), 8443),
                Arc::new(crate::pool::Pool::new([be_addr])),
            );
            cfg.backend_tls.insert(
                (Arc::from("app"), Arc::from("backend"), 8443),
                BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
                    ca_certs_der: Arc::new(vec![ca_der]),
                    hostname: Arc::from(hostname),
                    subject_alt_names: Arc::new(sans),
                    stack: StackCache::default(),
                })),
            );
            cfg
        };

        // 1. Valid CA + matching hostname + matching URI SAN succeeds.
        let (front_addr, task) = spawn_l4_front(make_cfg(
            be_ca_der.clone(),
            "backend.internal",
            vec![(
                "URI".into(),
                "spiffe://cluster.local/ns/app/sa/backend".into(),
            )],
        ))
        .await;
        let reply = tls_roundtrip(front_addr, "edge.example.com", &gw_ca_der, b"ping")
            .await
            .expect("valid re-encryption must succeed");
        assert_eq!(reply, b"reencrypted-ok");
        task.await.unwrap().unwrap();

        // 2. Mismatched hostname fails upstream TLS handshake.
        let (front_addr, task) =
            spawn_l4_front(make_cfg(be_ca_der.clone(), "wrong-host.internal", vec![])).await;
        let client_res = tls_roundtrip(front_addr, "edge.example.com", &gw_ca_der, b"ping").await;
        assert!(
            task.await.unwrap().is_err(),
            "mismatched BackendTLSPolicy hostname must fail upstream TLS handshake"
        );
        assert!(
            client_res.map(|b| b.is_empty()).unwrap_or(true),
            "client must not receive backend bytes on hostname mismatch"
        );

        // 3. Untrusted CA fails upstream TLS handshake.
        let (front_addr, task) =
            spawn_l4_front(make_cfg(other_ca_der, "backend.internal", vec![])).await;
        let client_res = tls_roundtrip(front_addr, "edge.example.com", &gw_ca_der, b"ping").await;
        assert!(
            task.await.unwrap().is_err(),
            "untrusted CA must fail upstream TLS handshake"
        );
        assert!(client_res.map(|b| b.is_empty()).unwrap_or(true));

        // 4. Mismatched required SAN fails upstream TLS handshake.
        let (front_addr, task) = spawn_l4_front(make_cfg(
            be_ca_der,
            "backend.internal",
            vec![(
                "URI".into(),
                "spiffe://cluster.local/ns/app/sa/wrong".into(),
            )],
        ))
        .await;
        let client_res = tls_roundtrip(front_addr, "edge.example.com", &gw_ca_der, b"ping").await;
        assert!(
            task.await.unwrap().is_err(),
            "non-matching required SAN must fail upstream TLS handshake"
        );
        assert!(client_res.map(|b| b.is_empty()).unwrap_or(true));
    }

    #[tokio::test]
    async fn tls_terminate_invalid_policy_fails_closed_without_dialing_plaintext_backend() {
        use crate::router::BackendTlsEntry;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Plaintext backend that counts accepted connections: MUST stay 0!
        let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&backend_hits);
        tokio::spawn(async move {
            loop {
                let Ok((_sock, _)) = backend_listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) = mint_ca_and_leaf(&["badca.example.com"], &[]);
        let gw_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&gw_cert_pem, &gw_key_pem).unwrap());

        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "badca.example.com".into(),
            routes: HashMap::from([(
                "badca.example.com".into(),
                L4RouteTarget::to("app", "svc", 8443),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::clone(&gw_ck)),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(gw_ck, None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });
        cfg.namespaced_lbs.insert(
            (Arc::from("app"), Arc::from("svc"), 8443),
            Arc::new(crate::pool::Pool::new([backend_addr])),
        );
        cfg.backend_tls.insert(
            (Arc::from("app"), Arc::from("svc"), 8443),
            BackendTlsEntry::Invalid(Arc::from("CA ConfigMap deleted")),
        );

        let (front_addr, task) = spawn_l4_front(cfg).await;
        let client_res =
            tls_roundtrip(front_addr, "badca.example.com", &gw_ca_der, b"secret").await;
        assert!(
            client_res.is_err(),
            "client connection must fail when BackendTLSPolicy is invalid"
        );
        assert!(
            task.await.unwrap().is_err(),
            "L4 handler must reject invalid BackendTLSPolicy"
        );
        assert_eq!(
            backend_hits.load(Ordering::SeqCst),
            0,
            "invalid BackendTLSPolicy must never dial the backend in plaintext"
        );
    }

    #[tokio::test]
    async fn tls_terminate_isolates_same_named_services_across_two_namespaces() {
        use crate::config_receiver::build_l4_config_from_proto;
        use minkgw_types::{
            BackendEndpoint, BackendGroup, BackendTlsConfig, CompiledConfig, TlsPassthroughRoute,
        };

        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) =
            mint_ca_and_leaf(&["a.example.com", "b.example.com"], &[]);

        // Two distinct TLS backends behind same-named Services: ns-a/backend:8443 and ns-b/backend:8443.
        let (_, ca_a_pem, cert_a_pem, key_a_pem) = mint_ca_and_leaf(&["svc-a.internal"], &[]);
        let (_, ca_b_pem, cert_b_pem, key_b_pem) = mint_ca_and_leaf(&["svc-b.internal"], &[]);
        let addr_a = spawn_tls_backend(&cert_a_pem, &key_a_pem, b"from-ns-a").await;
        let addr_b = spawn_tls_backend(&cert_b_pem, &key_b_pem, b"from-ns-b").await;

        let compiled = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            tls_passthrough_routes: vec![
                TlsPassthroughRoute {
                    sni_hostnames: vec!["a.example.com".into()],
                    backend_namespace: "ns-a".into(),
                    backend_service: "backend".into(),
                    backend_port: 8443,
                    listener_name: "tls-term".into(),
                    listener_hostname: "*.example.com".into(),
                    tls_mode: "Terminate".into(),
                    cert_pem: gw_cert_pem.clone(),
                    key_pem: gw_key_pem.clone(),
                    listener_port: 8443,
                    gateway_namespace: "gw-ns".into(),
                    gateway_name: "gw".into(),
                    route_hostnames: vec![],
                    tls_cert_blocked: false,
                    backends: vec![],
                },
                TlsPassthroughRoute {
                    sni_hostnames: vec!["b.example.com".into()],
                    backend_namespace: "ns-b".into(),
                    backend_service: "backend".into(),
                    backend_port: 8443,
                    listener_name: "tls-term".into(),
                    listener_hostname: "*.example.com".into(),
                    tls_mode: "Terminate".into(),
                    cert_pem: gw_cert_pem,
                    key_pem: gw_key_pem,
                    listener_port: 8443,
                    gateway_namespace: "gw-ns".into(),
                    gateway_name: "gw".into(),
                    route_hostnames: vec![],
                    tls_cert_blocked: false,
                    backends: vec![],
                },
            ],
            backends: vec![
                BackendGroup {
                    service_namespace: "ns-a".into(),
                    service_name: "backend".into(),
                    port: 8443,
                    endpoints: vec![BackendEndpoint {
                        address: addr_a.ip().to_string(),
                        port: addr_a.port() as u32,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: ca_a_pem,
                        hostname: "svc-a.internal".into(),
                        subject_alt_names: vec![],
                        invalid: false,
                    }),
                    service_exists: true,
                },
                BackendGroup {
                    service_namespace: "ns-b".into(),
                    service_name: "backend".into(),
                    port: 8443,
                    endpoints: vec![BackendEndpoint {
                        address: addr_b.ip().to_string(),
                        port: addr_b.port() as u32,
                    }],
                    backend_tls: Some(BackendTlsConfig {
                        ca_cert_pem: ca_b_pem,
                        hostname: "svc-b.internal".into(),
                        subject_alt_names: vec![],
                        invalid: false,
                    }),
                    service_exists: true,
                },
            ],
            ..Default::default()
        };

        let cfg = build_l4_config_from_proto(&compiled).unwrap();

        // Route A hits ns-a/backend:8443 verified against CA-A + svc-a.internal.
        let (front_a, task_a) = spawn_l4_front(cfg.clone()).await;
        let reply_a = tls_roundtrip(front_a, "a.example.com", &gw_ca_der, b"hi-a")
            .await
            .expect("a.example.com must verify against ns-a/backend CA and reach addr_a");
        assert_eq!(reply_a, b"from-ns-a");
        task_a.await.unwrap().unwrap();

        // Route B hits ns-b/backend:8443 verified against CA-B + svc-b.internal.
        let (front_b, task_b) = spawn_l4_front(cfg).await;
        let reply_b = tls_roundtrip(front_b, "b.example.com", &gw_ca_der, b"hi-b")
            .await
            .expect("b.example.com must verify against ns-b/backend CA and reach addr_b");
        assert_eq!(reply_b, b"from-ns-b");
        task_b.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn tls_terminate_negotiates_x25519mlkem768_end_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = backend_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello-pq");
            sock.write_all(b"pq-ok").await.unwrap();
            let _ = sock.shutdown().await;
        });

        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) =
            mint_ca_and_leaf(&["pq-term.example.com"], &[]);
        let gw_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&gw_cert_pem, &gw_key_pem).unwrap());

        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "pq-term.example.com".into(),
            routes: HashMap::from([(
                "pq-term.example.com".into(),
                L4RouteTarget::to("default", "svc", 8443),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::clone(&gw_ck)),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(gw_ck, None).unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });
        cfg.namespaced_lbs.insert(
            (Arc::from("default"), Arc::from("svc"), 8443),
            Arc::new(crate::pool::Pool::new([backend_addr])),
        );

        let (front_addr, task) = spawn_l4_front(cfg).await;

        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(gw_ca_der))
            .unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(front_addr).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("pq-term.example.com").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        tls.write_all(b"hello-pq").await.unwrap();
        tls.flush().await.unwrap();
        let mut reply = Vec::new();
        tls.read_to_end(&mut reply).await.unwrap();
        drop(tls);
        assert_eq!(reply, b"pq-ok");
        task.await.unwrap().unwrap();
    }

    // -----------------------------------------------------------------------
    // MIP-0002 Phase 2 (PR 2b) TLSRoute Terminate & upstream enforce tests
    // -----------------------------------------------------------------------

    fn mint_typed_ca_and_leaf(
        cn: &str,
        ca_alg: &'static rcgen::SignatureAlgorithm,
        leaf_alg: &'static rcgen::SignatureAlgorithm,
        client_auth: bool,
    ) -> (Vec<u8>, String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("{cn} CA"));
        let ca_key = KeyPair::generate_for(ca_alg).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().to_vec();
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf = CertificateParams::new(vec![cn.to_string()]).unwrap();
        leaf.distinguished_name
            .push(DnType::CommonName, cn.to_string());
        leaf.extended_key_usages = vec![if client_auth {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let leaf_key = KeyPair::generate_for(leaf_alg).unwrap();
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        (ca_der, ca_pem, leaf_cert.pem(), leaf_key.serialize_pem())
    }

    fn policy_proto(
        ns: &str,
        name: &str,
        enforce: Option<minkgw_types::TlsCryptoRuleSet>,
        audit: Option<minkgw_types::TlsCryptoRuleSet>,
        enforce_digest: &str,
        audit_digest: &str,
    ) -> minkgw_types::GatewayTlsCryptoPolicy {
        minkgw_types::GatewayTlsCryptoPolicy {
            gateway_namespace: ns.to_string(),
            gateway_name: name.to_string(),
            enforce,
            audit,
            enforce_policy_digest: enforce_digest.to_string(),
            audit_policy_digest: audit_digest.to_string(),
        }
    }

    #[test]
    fn tls_route_terminate_reuses_server_config_on_endpoint_update_and_rebuilds_on_policy_change() {
        use crate::config_receiver::build_l4_config_from_proto_with_reuse;
        use minkgw_types::{BackendEndpoint, BackendGroup, CompiledConfig, TlsPassthroughRoute};

        let (_, _, cert_pem, key_pem) = mint_typed_ca_and_leaf(
            "term.example.com",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
        );
        let make_compiled =
            |endpoint: &str, policies: Vec<minkgw_types::GatewayTlsCryptoPolicy>| CompiledConfig {
                tls_passthrough_routes: vec![TlsPassthroughRoute {
                    sni_hostnames: vec!["term.example.com".into()],
                    backend_namespace: "app".into(),
                    backend_service: "svc".into(),
                    backend_port: 8443,
                    listener_name: "tls-term".into(),
                    listener_hostname: "term.example.com".into(),
                    tls_mode: "Terminate".into(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    listener_port: 8443,
                    gateway_namespace: "infra".into(),
                    gateway_name: "gw".into(),
                    ..Default::default()
                }],
                backends: vec![BackendGroup {
                    service_namespace: "app".into(),
                    service_name: "svc".into(),
                    port: 8443,
                    endpoints: vec![BackendEndpoint {
                        address: endpoint.into(),
                        port: 8443,
                    }],
                    ..Default::default()
                }],
                gateway_tls_crypto_policies: policies,
                ..Default::default()
            };

        let cfg1 = build_l4_config_from_proto_with_reuse(
            &make_compiled("10.0.0.1", vec![]),
            HashMap::new(),
            &L4Config::default(),
        )
        .unwrap();
        let sc1 = cfg1.tls_listeners[0]
            .terminate_server_config
            .clone()
            .expect("prebuilt ServerConfig");

        // Endpoint-only update keeps exact Arc<ServerConfig>
        let cfg2 = build_l4_config_from_proto_with_reuse(
            &make_compiled("10.0.0.2", vec![]),
            HashMap::new(),
            &cfg1,
        )
        .unwrap();
        let sc2 = cfg2.tls_listeners[0]
            .terminate_server_config
            .clone()
            .expect("prebuilt ServerConfig");
        assert!(
            Arc::ptr_eq(&sc1, &sc2),
            "endpoint-only update must reuse prebuilt TLSRoute Terminate ServerConfig"
        );

        // Policy change rebuilds with fresh session_storage and ticketer
        let enf = policy_proto(
            "infra",
            "gw",
            Some(minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".into(),
                blocked_key_algorithms: vec!["P-256".into()],
                ..Default::default()
            }),
            None,
            "enf1",
            "none",
        );
        let cfg3 = build_l4_config_from_proto_with_reuse(
            &make_compiled("10.0.0.2", vec![enf.clone()]),
            HashMap::new(),
            &cfg2,
        )
        .unwrap();
        let sc3 = cfg3.tls_listeners[0]
            .terminate_server_config
            .clone()
            .expect("rebuilt ServerConfig");
        assert!(!Arc::ptr_eq(&sc2, &sc3));
        assert!(!Arc::ptr_eq(&sc2.session_storage, &sc3.session_storage));
        assert!(!Arc::ptr_eq(&sc2.ticketer, &sc3.ticketer));

        // Unchanged policy reuses sc3
        let cfg4 = build_l4_config_from_proto_with_reuse(
            &make_compiled("10.0.0.3", vec![enf]),
            HashMap::new(),
            &cfg3,
        )
        .unwrap();
        let sc4 = cfg4.tls_listeners[0]
            .terminate_server_config
            .clone()
            .expect("reused ServerConfig");
        assert!(Arc::ptr_eq(&sc3, &sc4));
    }

    #[tokio::test]
    async fn tls_route_terminate_cert_blocked_tombstone_vs_malformed_and_access_denied_alert() {
        use crate::config_receiver::build_l4_config_from_proto;
        use minkgw_types::{CompiledConfig, TlsPassthroughRoute};

        let (ca_der, _, cert_pem, key_pem) = mint_typed_ca_and_leaf(
            "blocked.example.com",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
        );
        let blocked_route = TlsPassthroughRoute {
            sni_hostnames: vec!["blocked.example.com".into()],
            backend_namespace: "app".into(),
            backend_service: "svc".into(),
            backend_port: 8443,
            listener_name: "tls-term".into(),
            listener_hostname: "blocked.example.com".into(),
            tls_mode: "Terminate".into(),
            tls_cert_blocked: true,
            listener_port: 0,
            ..Default::default()
        };
        let healthy_route = TlsPassthroughRoute {
            tls_cert_blocked: false,
            cert_pem,
            key_pem,
            ..blocked_route.clone()
        };
        let malformed_route = TlsPassthroughRoute {
            tls_cert_blocked: false,
            cert_pem: "not a cert".into(),
            key_pem: "not a key".into(),
            ..blocked_route.clone()
        };

        // Malformed cert: cert_blocked == false, cert == None, terminate_server_config == None
        let malformed_cfg = build_l4_config_from_proto(&CompiledConfig {
            tls_passthrough_routes: vec![malformed_route],
            ..Default::default()
        })
        .unwrap();
        let ml = &malformed_cfg.tls_listeners[0];
        assert!(!ml.cert_blocked);
        assert!(ml.cert.is_none());
        assert!(ml.terminate_server_config.is_none());

        // Two blocked routes sharing one Terminate listener retain both routes
        // and build a single deny-all tombstone ServerConfig.
        let blocked_route_2 = TlsPassthroughRoute {
            sni_hostnames: vec!["other.blocked.example.com".into()],
            backend_service: "svc-2".into(),
            ..blocked_route.clone()
        };
        let multi_blocked = build_l4_config_from_proto(&CompiledConfig {
            tls_passthrough_routes: vec![blocked_route.clone(), blocked_route_2],
            ..Default::default()
        })
        .unwrap();
        let mbl = &multi_blocked.tls_listeners[0];
        assert!(mbl.cert_blocked);
        assert!(mbl.cert.is_none());
        assert!(mbl.terminate_server_config.is_some());
        assert_eq!(mbl.routes.len(), 2);
        assert_eq!(mbl.routes["blocked.example.com"].backends[0].service, "svc");
        assert_eq!(
            mbl.routes["other.blocked.example.com"].backends[0].service,
            "svc-2"
        );

        // Blocked tombstone wins in BOTH orders against a healthy route on the same listener
        for routes in [
            vec![blocked_route.clone(), healthy_route.clone()],
            vec![healthy_route, blocked_route],
        ] {
            let blocked_cfg = build_l4_config_from_proto(&CompiledConfig {
                tls_passthrough_routes: routes,
                ..Default::default()
            })
            .unwrap();
            let bl = &blocked_cfg.tls_listeners[0];
            assert!(bl.cert_blocked, "tombstone flag must be set");
            assert!(bl.cert.is_none());
            assert!(
                bl.terminate_server_config.is_some(),
                "deny-all ServerConfig"
            );
            assert!(matches!(
                sni_mux_decision(&blocked_cfg, Some("blocked.example.com")),
                MuxDecision::Reject
            ));

            // Real TLS client receives fatal AccessDenied alert
            let (front_addr, task) = spawn_l4_front(blocked_cfg).await;
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls_pki_types::CertificateDer::from(ca_der.clone()))
                .unwrap();
            let client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let tcp = tokio::net::TcpStream::connect(front_addr).await.unwrap();
            let name = rustls_pki_types::ServerName::try_from("blocked.example.com").unwrap();
            let err = tokio_rustls::TlsConnector::from(client_cfg)
                .connect(name, tcp)
                .await
                .unwrap_err();
            let rustls_err = err
                .into_inner()
                .and_then(|e| e.downcast::<rustls::Error>().ok())
                .map(|b| *b)
                .expect("expected rustls::Error");
            assert!(
                matches!(
                    rustls_err,
                    rustls::Error::AlertReceived(rustls::AlertDescription::AccessDenied)
                ),
                "expected AccessDenied alert, got {rustls_err:?}"
            );
            let _ = task.await;
        }
    }

    #[test]
    fn tls_route_terminate_dataplane_detected_p256_cert_installs_blocked_tombstone() {
        use crate::config_receiver::build_l4_config_from_proto;
        use minkgw_types::{CompiledConfig, TlsPassthroughRoute};

        let (_, _, p256_cert, p256_key) = mint_typed_ca_and_leaf(
            "p256.example.com",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            false,
        );
        let cfg = build_l4_config_from_proto(&CompiledConfig {
            tls_passthrough_routes: vec![TlsPassthroughRoute {
                sni_hostnames: vec!["p256.example.com".into()],
                backend_namespace: "app".into(),
                backend_service: "svc".into(),
                backend_port: 8443,
                listener_name: "tls-term".into(),
                listener_hostname: "p256.example.com".into(),
                tls_mode: "Terminate".into(),
                cert_pem: p256_cert,
                key_pem: p256_key,
                listener_port: 8443,
                gateway_namespace: "infra".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            }],
            gateway_tls_crypto_policies: vec![policy_proto(
                "infra",
                "gw",
                Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                None,
                "enf1",
                "none",
            )],
            ..Default::default()
        })
        .unwrap();
        let l = &cfg.tls_listeners[0];
        assert!(l.cert_blocked);
        assert!(l.cert.is_none());
        assert!(l.terminate_server_config.is_some());
        assert!(matches!(
            sni_mux_decision_for_port(&cfg, Some("p256.example.com"), 8443),
            MuxDecision::Reject
        ));
    }

    #[tokio::test]
    async fn tls_route_terminate_upstream_enforce_and_client_cert_blocked_fail_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) = mint_typed_ca_and_leaf(
            "edge.example.com",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
        );
        let gw_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&gw_cert_pem, &gw_key_pem).unwrap());
        let (p256_be_ca_der, _, p256_be_cert_pem, p256_be_key_pem) = mint_typed_ca_and_leaf(
            "backend.internal",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            false,
        );
        let (p384_be_ca_der, _, p384_be_cert_pem, p384_be_key_pem) = mint_typed_ca_and_leaf(
            "backend.internal",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
        );
        let p256_be_addr = spawn_tls_backend(&p256_be_cert_pem, &p256_be_key_pem, b"bad").await;
        let p384_be_addr = spawn_tls_backend(&p384_be_cert_pem, &p384_be_key_pem, b"ok").await;

        let policy = Arc::new(
            crate::tls_policy::CompiledTlsPolicy::compile_from_proto(&policy_proto(
                "infra",
                "gw",
                Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                None,
                "enf1",
                "none",
            ))
            .unwrap(),
        );
        let make_cfg = |be_ca: Vec<u8>,
                        be_addr: std::net::SocketAddr,
                        client_cert_blocked: bool| {
            let mut cfg = L4Config::default();
            cfg.tls_listeners.push(TlsPassthroughListener {
                hostname: "edge.example.com".into(),
                routes: HashMap::from([(
                    "edge.example.com".into(),
                    L4RouteTarget::to("app", "backend", 8443),
                )]),
                tls_mode: TlsMode::Terminate,
                cert: Some(Arc::clone(&gw_ck)),
                terminate_server_config: Some(
                    crate::tls::build_tls_terminate_server_config(
                        Arc::clone(&gw_ck),
                        policy.enforce_frontend.as_deref(),
                    )
                    .unwrap(),
                ),
                cert_blocked: false,
                cert_info: None,
                policy: None,
                terminate_config_key: None,
                listener_port: 0,
            });
            cfg.backend_tls.insert(
                (Arc::from("app"), Arc::from("backend"), 8443),
                crate::router::BackendTlsEntry::Valid(Arc::new(crate::router::BackendTlsInfo {
                    ca_certs_der: Arc::new(vec![be_ca]),
                    hostname: Arc::from("backend.internal"),
                    subject_alt_names: Arc::new(Vec::new()),
                    stack: Default::default(),
                })),
            );
            cfg.namespaced_lbs.insert(
                (Arc::from("app"), Arc::from("backend"), 8443),
                Arc::new(crate::pool::Pool::new([be_addr])),
            );
            cfg.tls_policy = Some(Arc::clone(&policy));
            cfg.client_cert_blocked = client_cert_blocked;
            cfg
        };

        let dial_front = |cfg: L4Config| {
            let gw_ca = gw_ca_der.clone();
            async move {
                let (front_addr, task) = spawn_l4_front(cfg).await;
                let mut roots = rustls::RootCertStore::empty();
                roots
                    .add(rustls_pki_types::CertificateDer::from(gw_ca))
                    .unwrap();
                let client_cfg = Arc::new(
                    rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                );
                let tcp = tokio::net::TcpStream::connect(front_addr).await.unwrap();
                let name = rustls_pki_types::ServerName::try_from("edge.example.com").unwrap();
                let mut buf = Vec::new();
                if let Ok(mut tls) = tokio_rustls::TlsConnector::from(client_cfg)
                    .connect(name, tcp)
                    .await
                {
                    let _ = tls.write_all(b"ping").await;
                    let _ = tls.flush().await;
                    let _ = tls.read_to_end(&mut buf).await;
                }
                let res = task.await.unwrap();
                (res, buf)
            }
        };

        // 1. P-256 backend fails closed under enforce
        let (res, buf) = dial_front(make_cfg(p256_be_ca_der, p256_be_addr, false)).await;
        assert!(res.is_err(), "P-256 backend must fail closed");
        assert!(buf.is_empty());

        // 2. GatewayBackendTls.cert_blocked fails closed even with compliant P-384 backend
        let (res, buf) = dial_front(make_cfg(p384_be_ca_der.clone(), p384_be_addr, true)).await;
        assert!(res.is_err(), "client_cert_blocked must fail closed");
        assert!(buf.is_empty());

        // 3. Compliant P-384 backend succeeds
        let (res, buf) = dial_front(make_cfg(p384_be_ca_der, p384_be_addr, false)).await;
        assert!(res.is_ok(), "compliant P-384 backend must succeed: {res:?}");
        assert_eq!(buf, b"ok");
    }

    #[tokio::test]
    async fn tls_route_terminate_upstream_client_identity_withheld_fails_closed_tls12_dial1_and_dial2()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug)]
        struct NarrowSchemeOptionalClientAuth {
            inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
            schemes: Vec<rustls::SignatureScheme>,
        }
        impl rustls::server::danger::ClientCertVerifier for NarrowSchemeOptionalClientAuth {
            fn offer_client_auth(&self) -> bool {
                true
            }
            fn client_auth_mandatory(&self) -> bool {
                false
            }
            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                self.inner.root_hint_subjects()
            }
            fn verify_client_cert(
                &self,
                end_entity: &rustls_pki_types::CertificateDer<'_>,
                intermediates: &[rustls_pki_types::CertificateDer<'_>],
                now: rustls_pki_types::UnixTime,
            ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
                self.inner
                    .verify_client_cert(end_entity, intermediates, now)
            }
            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &rustls_pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                self.inner.verify_tls12_signature(message, cert, dss)
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &rustls_pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                self.inner.verify_tls13_signature(message, cert, dss)
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.schemes.clone()
            }
        }

        // Backend: TLS 1.2 optional client auth offering only P-256 scheme (plus RSA_PSS_SHA256)
        let (be_ca_der, _, be_cert_pem, be_key_pem) = mint_typed_ca_and_leaf(
            "mtls.internal",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
        );
        let (_, client_ca_pem, client_cert_pem, client_key_pem) = mint_typed_ca_and_leaf(
            "gw-client",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            true,
        );
        let be_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&be_cert_pem, &be_key_pem).unwrap());
        let mut client_roots = rustls::RootCertStore::empty();
        use rustls_pki_types::pem::PemObject;
        for c in rustls_pki_types::CertificateDer::pem_slice_iter(client_ca_pem.as_bytes()) {
            client_roots.add(c.unwrap()).unwrap();
        }
        let inner_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            crate::tls::crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let narrow = Arc::new(NarrowSchemeOptionalClientAuth {
            inner: inner_verifier,
            schemes: vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ],
        });
        let be_server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_client_cert_verifier(narrow)
                .with_cert_resolver(Arc::new(crate::tls::SingleCertResolver(be_ck))),
        );
        let be_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let be_addr = be_listener.local_addr().unwrap();
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let bytes_read_srv = Arc::clone(&bytes_read);
        let be_acceptor = tokio_rustls::TlsAcceptor::from(be_server_cfg);
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = be_listener.accept().await else {
                    break;
                };
                let acceptor = be_acceptor.clone();
                let counter = Arc::clone(&bytes_read_srv);
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(sock).await {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = tls.read(&mut buf).await {
                            counter.fetch_add(n, Ordering::SeqCst);
                        }
                        let _ = tls.write_all(b"should-never-reach").await;
                    }
                });
            }
        });

        let policy = Arc::new(
            crate::tls_policy::CompiledTlsPolicy::compile_from_proto(&policy_proto(
                "infra",
                "gw",
                Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                None,
                "enf-mtls",
                "none",
            ))
            .unwrap(),
        );
        let client_id = Arc::new(
            crate::config_receiver::parse_client_cert_key(&client_cert_pem, &client_key_pem)
                .unwrap(),
        );
        let (gw_ca_der, _, gw_cert_pem, gw_key_pem) = mint_typed_ca_and_leaf(
            "mtls-edge.example.com",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
        );
        let gw_ck =
            Arc::new(crate::tls::load_certified_key_from_pem(&gw_cert_pem, &gw_key_pem).unwrap());
        let mut cfg = L4Config::default();
        cfg.tls_listeners.push(TlsPassthroughListener {
            hostname: "mtls-edge.example.com".into(),
            routes: HashMap::from([(
                "mtls-edge.example.com".into(),
                L4RouteTarget::to("app", "mtls", 8443),
            )]),
            tls_mode: TlsMode::Terminate,
            cert: Some(Arc::clone(&gw_ck)),
            terminate_server_config: Some(
                crate::tls::build_tls_terminate_server_config(
                    gw_ck,
                    policy.enforce_frontend.as_deref(),
                )
                .unwrap(),
            ),
            cert_blocked: false,
            cert_info: None,
            policy: None,
            terminate_config_key: None,
            listener_port: 0,
        });
        cfg.backend_tls.insert(
            (Arc::from("app"), Arc::from("mtls"), 8443),
            crate::router::BackendTlsEntry::Valid(Arc::new(crate::router::BackendTlsInfo {
                ca_certs_der: Arc::new(vec![be_ca_der]),
                hostname: Arc::from("mtls.internal"),
                subject_alt_names: Arc::new(Vec::new()),
                stack: Default::default(),
            })),
        );
        cfg.namespaced_lbs.insert(
            (Arc::from("app"), Arc::from("mtls"), 8443),
            Arc::new(crate::pool::Pool::new([be_addr])),
        );
        cfg.client_identity = Some(client_id);
        cfg.tls_policy = Some(policy);

        // Two sequential dials against the SAME L4Config (TLS 1.2 session resumption disabled):
        // BOTH dial 1 and dial 2 must fail closed with ZERO request bytes sent to the backend.
        for dial in 1..=2 {
            let (front_addr, task) = spawn_l4_front(cfg.clone()).await;
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls_pki_types::CertificateDer::from(gw_ca_der.clone()))
                .unwrap();
            let client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let tcp = tokio::net::TcpStream::connect(front_addr).await.unwrap();
            let name = rustls_pki_types::ServerName::try_from("mtls-edge.example.com").unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(client_cfg)
                .connect(name, tcp)
                .await
                .unwrap();
            let _ = tls.write_all(b"secret").await;
            let _ = tls.flush().await;
            let mut reply = Vec::new();
            let _ = tls.read_to_end(&mut reply).await;
            let err = task.await.unwrap().expect_err(&format!(
                "dial {dial} must fail closed when client identity is withheld"
            ));
            assert!(
                err.to_string().contains("client identity withheld"),
                "dial {dial}: unexpected error {err}"
            );
            assert!(reply.is_empty(), "dial {dial}: backend must not reply");
        }
        assert_eq!(
            bytes_read.load(Ordering::SeqCst),
            0,
            "zero application bytes may reach backend when client identity is withheld"
        );
    }

    #[tokio::test]
    async fn tls_route_terminate_rsassa_pss_3072_intermediate_and_unclassifiable_intermediate() {
        use crate::config_receiver::build_l4_config_from_proto;
        use crate::tls::port_config_tests::{
            p256_leaf_with_rsassa_pss_3072_intermediate, p256_leaf_with_unclassifiable_intermediate,
        };
        use minkgw_types::{CompiledConfig, TlsPassthroughRoute};
        use rustls_pki_types::pem::PemObject;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let run_case = |cn: &str,
                        root_ca: &str,
                        chain_pem: &str,
                        key_pem: &str,
                        policies: Vec<minkgw_types::GatewayTlsCryptoPolicy>,
                        expect_ok: bool,
                        label: &str| {
            let root_ca = root_ca.to_string();
            let chain_pem = chain_pem.to_string();
            let key_pem = key_pem.to_string();
            let cn = cn.to_string();
            let label = label.to_string();
            async move {
                let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let backend_addr = backend_listener.local_addr().unwrap();
                let be_task = tokio::spawn(async move {
                    if expect_ok {
                        let (mut sock, _) = backend_listener.accept().await.unwrap();
                        let mut buf = [0u8; 4];
                        sock.read_exact(&mut buf).await.unwrap();
                        sock.write_all(b"ok").await.unwrap();
                        let _ = sock.shutdown().await;
                    }
                });

                let mut cfg = build_l4_config_from_proto(&CompiledConfig {
                    tls_passthrough_routes: vec![TlsPassthroughRoute {
                        sni_hostnames: vec![cn.clone()],
                        backend_namespace: "app".into(),
                        backend_service: "svc".into(),
                        backend_port: 8443,
                        listener_name: "tls-term".into(),
                        listener_hostname: cn.clone(),
                        tls_mode: "Terminate".into(),
                        cert_pem: chain_pem,
                        key_pem,
                        listener_port: 0,
                        gateway_namespace: "infra".into(),
                        gateway_name: "gw".into(),
                        ..Default::default()
                    }],
                    gateway_tls_crypto_policies: policies,
                    ..Default::default()
                })
                .unwrap();
                cfg.namespaced_lbs.insert(
                    (Arc::from("app"), Arc::from("svc"), 8443),
                    Arc::new(crate::pool::Pool::new([backend_addr])),
                );
                let (front_addr, front_task) = spawn_l4_front(cfg).await;

                let mut roots = rustls::RootCertStore::empty();
                for c in rustls_pki_types::CertificateDer::pem_slice_iter(root_ca.as_bytes()) {
                    roots.add(c.unwrap()).unwrap();
                }
                let client_cfg = Arc::new(
                    rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                );
                let tcp = tokio::net::TcpStream::connect(front_addr).await.unwrap();
                let name = rustls_pki_types::ServerName::try_from(cn).unwrap();
                let handshake = tokio_rustls::TlsConnector::from(client_cfg)
                    .connect(name, tcp)
                    .await;
                if expect_ok {
                    let mut tls = handshake.unwrap_or_else(|e| panic!("{label}: {e}"));
                    tls.write_all(b"ping").await.unwrap();
                    tls.flush().await.unwrap();
                    let mut reply = Vec::new();
                    tls.read_to_end(&mut reply).await.unwrap();
                    drop(tls);
                    assert_eq!(reply, b"ok", "{label}");
                    front_task.await.unwrap().unwrap();
                } else {
                    assert!(handshake.is_err(), "{label}: expected handshake denial");
                    drop(handshake);
                    let _ = front_task.await;
                }
                be_task.abort();
            }
        };

        // 1. RSASSA-PSS 3072 intermediate
        let (pss_ca, pss_chain, pss_key) =
            p256_leaf_with_rsassa_pss_3072_intermediate("pss.example.com");
        run_case(
            "pss.example.com",
            &pss_ca,
            &pss_chain,
            &pss_key,
            vec![],
            true,
            "RSASSA-PSS 3072 no policy",
        )
        .await;
        run_case(
            "pss.example.com",
            &pss_ca,
            &pss_chain,
            &pss_key,
            vec![policy_proto(
                "infra",
                "gw",
                Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    min_rsa_bits: 3072,
                    ..Default::default()
                }),
                None,
                "rsa3072",
                "none",
            )],
            true,
            "RSASSA-PSS 3072 min_rsa_bits 3072",
        )
        .await;
        run_case(
            "pss.example.com",
            &pss_ca,
            &pss_chain,
            &pss_key,
            vec![policy_proto(
                "infra",
                "gw",
                Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    min_rsa_bits: 4096,
                    ..Default::default()
                }),
                None,
                "rsa4096",
                "none",
            )],
            false,
            "RSASSA-PSS 3072 min_rsa_bits 4096",
        )
        .await;

        // 2. Unclassifiable trailing-byte intermediate
        let (bad_ca, bad_chain, bad_key) =
            p256_leaf_with_unclassifiable_intermediate("unclass.example.com");
        run_case(
            "unclass.example.com",
            &bad_ca,
            &bad_chain,
            &bad_key,
            vec![],
            true,
            "unclassifiable intermediate no policy",
        )
        .await;
        run_case(
            "unclass.example.com",
            &bad_ca,
            &bad_chain,
            &bad_key,
            vec![policy_proto(
                "infra",
                "gw",
                Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: "TLS1_2".into(),
                    ..Default::default()
                }),
                None,
                "perm",
                "none",
            )],
            false,
            "unclassifiable intermediate permissive enforce",
        )
        .await;
    }
}
