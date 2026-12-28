//! `RequestMirror`: copies of a request for backends whose answers are ignored.
//!
//! [`select_mirrors`] decides which mirrors a request gets, at the point where
//! policy allows them: in the planner, or after post-routing auth. The stack
//! then hands over the body, either whole ([`mirror_buffered`]) or while it
//! streams to the primary ([`mirror_stream`]). Each mirror runs in a task of
//! its own and never delays the primary. A mirror that falls too far behind is
//! cancelled, and every mirror that is not sent completely is counted.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use log::warn;
use prometheus::IntCounterVec;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::choice::{Choices, WorkerChoices};
use crate::connect::ConnectLimit;
#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::metrics::ProxyMetrics;
use crate::router::{BackendTlsEntry, MirrorTarget, ProxySnapshot, RequestHeaders};

/// Mirrors in flight per pod. Beyond that they are skipped.
const MAX_MIRRORS: usize = 128;
/// Of these, mirrors whose body still streams from the client. Slow uploads can
/// hold no more, so requests with a complete body are always mirrored.
const MAX_STREAMING_MIRRORS: usize = MAX_MIRRORS / 2;
static SLOTS: LazyLock<Slots> = LazyLock::new(|| Slots::new(MAX_MIRRORS, MAX_STREAMING_MIRRORS));

struct Slots {
    all: Arc<Semaphore>,
    streaming: Arc<Semaphore>,
}

/// Held by a running mirror.
pub(crate) struct Slot {
    _any: OwnedSemaphorePermit,
    _streaming: Option<OwnedSemaphorePermit>,
}

impl Slots {
    fn new(all: usize, streaming: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(all)),
            streaming: Arc::new(Semaphore::new(streaming)),
        }
    }

    fn take(&self, streaming: bool) -> Option<Slot> {
        let take = |slots: &Arc<Semaphore>| Arc::clone(slots).try_acquire_owned().ok();
        let of_streaming = if streaming {
            Some(take(&self.streaming)?)
        } else {
            None
        };
        Some(Slot {
            _any: take(&self.all)?,
            _streaming: of_streaming,
        })
    }
}

/// Bound on connecting (with TLS and the request head), on writing each part
/// of the body, on waiting for the client's next part, and on waiting for the
/// response. A shorter [`ConnectLimit`] bounds connecting further.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// How far a mirror may fall behind a streamed body. It has to cover what the
/// primary takes while the mirror still connects.
const MAX_QUEUED_BYTES: usize = 1024 * 1024;
/// Charged per queued part for its allocations and its place in the queue, so
/// tiny parts cannot grow the queue unchecked.
const PART_OVERHEAD: usize = 128;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) connect: ConnectLimit,
    pub(crate) step: Duration,
    pub(crate) queued_bytes: usize,
}

/// Why a mirror was not sent completely.
pub(crate) enum Failure {
    /// The BackendTLSPolicy of the target is invalid.
    InvalidTls(String),
    NoEndpoint,
    /// [`MAX_MIRRORS`] or [`MAX_STREAMING_MIRRORS`] are in flight.
    Busy,
    Connect(io::Error),
    Write(io::Error),
    Timeout,
    /// The client sent no part of the body for too long.
    Idle,
    /// The target closed the connection before it had the whole body.
    Closed,
    /// The target fell behind by more than [`MAX_QUEUED_BYTES`].
    Overflow,
    /// The request body ended early: the client, or the primary, gave up.
    Aborted,
}

impl Failure {
    fn connect(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Connect(error),
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::InvalidTls(_) => "invalid_tls",
            Self::NoEndpoint => "no_endpoint",
            Self::Busy => "busy",
            Self::Connect(_) => "connect",
            Self::Write(_) => "write",
            Self::Timeout => "timeout",
            Self::Idle => "idle",
            Self::Closed => "closed",
            Self::Overflow => "overflow",
            Self::Aborted => "aborted",
        }
    }

    fn record(&self, service: &str, failures: &IntCounterVec) {
        #[cfg(all(test, not(coverage)))]
        if Mutation::HideMirrorFailure.is_active() {
            return;
        }
        failures.with_label_values(&[service, self.reason()]).inc();
        warn!("mirror request to {service} not completed: {self}");
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTls(why) => write!(f, "invalid BackendTLSPolicy ({why})"),
            Self::NoEndpoint => write!(f, "no ready endpoint"),
            Self::Busy => write!(f, "too many mirrors in flight"),
            Self::Connect(e) => write!(f, "connect failed: {e}"),
            Self::Write(e) => write!(f, "write failed: {e}"),
            Self::Timeout => write!(f, "timed out"),
            Self::Idle => write!(f, "the client stopped sending the request body"),
            Self::Closed => write!(f, "closed by the target before the end of the body"),
            Self::Overflow => write!(f, "too far behind the primary"),
            Self::Aborted => write!(f, "the request body ended early"),
        }
    }
}

/// Counts the failure of one running mirror. The feed and the task can both
/// notice one: aborting the task does not stop a poll that is already running
/// on another worker. Only the first is counted.
struct Report {
    service: Arc<str>,
    failures: IntCounterVec,
    reported: AtomicBool,
}

impl Report {
    fn record(&self, why: &Failure) {
        if !self.reported.swap(true, Ordering::Relaxed) {
            why.record(&self.service, &self.failures);
        }
    }
}

#[derive(Clone)]
struct MirrorTlsTelemetry {
    backend_port: u16,
    sni: String,
    enforce: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    audit: Option<Arc<crate::tls_policy::CompiledRuleSet>>,
    enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    client_identity: Option<Arc<crate::router::ClientIdentity>>,
}

/// A selected mirror, ready to be sent once the body is available.
pub struct Mirror {
    pub(crate) service: Arc<str>,
    addr: SocketAddr,
    tls: Option<(ServerName<'static>, crate::tls::CachedBackendTlsConfig)>,
    tls_telemetry: Option<MirrorTlsTelemetry>,
    /// The request line and headers, without framing.
    head: Vec<u8>,
    /// The client sent `Content-Length`, which an empty body then repeats.
    has_length: bool,
    /// The client's `Trailer` header.
    trailer: Option<Vec<u8>>,
    pub(crate) limits: Limits,
}

impl Mirror {
    /// The endpoint that gets the copy.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    Length(u64),
    Chunked,
}

/// Sample `mirrors` and resolve the chosen ones against `snap`. Nothing is
/// sent yet. A target that cannot be used is skipped and counted.
pub fn select_mirrors<H: RequestHeaders + ?Sized>(
    mirrors: &[MirrorTarget],
    method: &str,
    path_and_query: &str,
    host: &str,
    headers: &H,
    snap: &ProxySnapshot,
    metrics: &ProxyMetrics,
) -> Vec<Mirror> {
    let choices = &mut WorkerChoices;
    select_mirrors_with_choices(
        mirrors,
        method,
        path_and_query,
        host,
        headers,
        snap,
        metrics,
        choices,
    )
}

/// [`select_mirrors`] with the rolls of `choices`, one for each mirror that is
/// sampled partially.
#[allow(clippy::too_many_arguments)]
pub fn select_mirrors_with_choices<H: RequestHeaders + ?Sized>(
    mirrors: &[MirrorTarget],
    method: &str,
    path_and_query: &str,
    host: &str,
    headers: &H,
    snap: &ProxySnapshot,
    metrics: &ProxyMetrics,
    choices: &mut impl Choices,
) -> Vec<Mirror> {
    mirrors
        .iter()
        .filter(|target| target.should_mirror(choices))
        .filter_map(|target| {
            let (addr, tls, tls_telemetry) = resolve(target, snap, Some(&metrics.tls_compliance))
                .map_err(|why| why.record(&target.service_name, &metrics.mirror_failures_total))
                .ok()?;
            Some(Mirror {
                service: Arc::clone(&target.service_name),
                addr,
                tls,
                tls_telemetry,
                head: request_head(method, path_and_query, host, headers),
                has_length: headers.contains("content-length"),
                trailer: headers.get("trailer").map(<[u8]>::to_vec),
                limits: Limits {
                    connect: ConnectLimit::from_env(),
                    step: STEP_TIMEOUT,
                    queued_bytes: MAX_QUEUED_BYTES,
                },
            })
        })
        .collect()
}

type Destination = (
    SocketAddr,
    Option<(ServerName<'static>, crate::tls::CachedBackendTlsConfig)>,
    Option<MirrorTlsTelemetry>,
);

fn resolve(
    target: &MirrorTarget,
    snap: &ProxySnapshot,
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
) -> Result<Destination, Failure> {
    let (namespace, service, port) = (
        target.service_namespace.as_ref(),
        &target.service_name,
        target.port,
    );
    let policy = if namespace.is_empty() {
        snap.lookup_backend_tls_by_name(service, port)
    } else {
        snap.lookup_backend_tls(namespace, service, port)
    };
    let policy = match policy {
        Some(BackendTlsEntry::Valid(info)) => Some(info),
        Some(BackendTlsEntry::Invalid(reason)) => {
            return Err(Failure::InvalidTls(reason.to_string()));
        }
        None => None,
    };
    let addr = snap
        .lookup_pool(namespace, service, port)
        .and_then(|pool| pool.select())
        .ok_or(Failure::NoEndpoint)?;
    let Some(info) = policy else {
        return Ok((addr, None, None));
    };
    if snap.backend_client_cert_blocked {
        if let Some(rec) = recorder {
            crate::tls_compliance::record_controller_blocked_client_cert(
                rec,
                Some(service.as_ref()),
                Some(port),
                Some(info.hostname.as_ref()),
            );
        }
        return Err(Failure::InvalidTls(
            "Gateway backend client certificate is blocked by TLS crypto policy".to_string(),
        ));
    }
    let enforce = snap
        .tls_policy
        .as_deref()
        .and_then(|p| p.enforce_backend.as_ref());
    let audit = snap
        .tls_policy
        .as_deref()
        .and_then(|p| p.audit_backend.as_ref());
    // `apply_config` prebuilds the client config (or caches a prebuild error
    // under `enforce`) once per snapshot. Only hand-made snapshots in tests
    // lack an entry.
    let config = match snap.lookup_mirror_tls_config(namespace, service, port) {
        Some(Ok(cached)) => cached,
        Some(Err(err)) => {
            if let Some(rec) = recorder {
                crate::tls_compliance::record_backend_config_build_failure(
                    rec,
                    &err,
                    Some(service.as_ref()),
                    Some(port),
                    Some(info.hostname.as_ref()),
                );
            }
            return Err(Failure::InvalidTls(err.to_string()));
        }
        None => crate::tls::build_mirror_tls_client_config_for_policy_with_audit(
            info,
            snap.backend_client_cert.as_deref(),
            enforce,
            audit,
            recorder,
        )
        .map_err(|e| {
            if let Some(rec) = recorder {
                crate::tls_compliance::record_backend_config_build_failure(
                    rec,
                    &e,
                    Some(service.as_ref()),
                    Some(port),
                    Some(info.hostname.as_ref()),
                );
            }
            Failure::InvalidTls(e.to_string())
        })?,
    };
    let name = ServerName::try_from(info.hostname.to_string())
        .map_err(|e| Failure::InvalidTls(format!("hostname '{}': {e}", info.hostname)))?;
    let tel = MirrorTlsTelemetry {
        backend_port: port,
        sni: info.hostname.to_string(),
        enforce: enforce.cloned(),
        audit: audit.cloned(),
        enforce_epoch: snap.backend_enforce_epoch.clone(),
        client_identity: snap.backend_client_cert.clone(),
    };
    Ok((addr, Some((name, config)), Some(tel)))
}

/// `name: value`, without the line breaks that could start another field.
fn push_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    push_clean(out, name.as_bytes());
    out.extend_from_slice(b": ");
    push_clean(out, value);
    out.extend_from_slice(b"\r\n");
}

fn push_clean(out: &mut Vec<u8>, text: &[u8]) {
    out.extend(text.iter().filter(|b| !matches!(b, b'\r' | b'\n')));
}

fn request_head<H: RequestHeaders + ?Sized>(
    method: &str,
    path_and_query: &str,
    host: &str,
    headers: &H,
) -> Vec<u8> {
    let mut head = Vec::with_capacity(512);
    push_clean(&mut head, method.as_bytes());
    head.push(b' ');
    push_clean(&mut head, path_and_query.as_bytes());
    head.extend_from_slice(b" HTTP/1.1\r\n");
    push_field(&mut head, "Host", host.as_bytes());
    headers.for_each(&mut |name, value| {
        // The mirror frames the body itself.
        let forwarded = name != "content-length"
            && (name.starts_with("content-")
                || name.starts_with("x-")
                || name == "accept"
                || name == "user-agent");
        if forwarded {
            push_field(&mut head, name, value);
        }
    });
    head
}

/// Whether `name` (in lower case) may be sent as a trailer. RFC 9110 §6.5.1
/// excludes fields for framing, routing, authentication and the content's
/// format. The HTTP/1 client of the primary drops the same ones.
pub fn is_permitted_trailer(name: &str) -> bool {
    !matches!(
        name,
        "authorization"
            | "cache-control"
            | "content-encoding"
            | "content-length"
            | "content-range"
            | "content-type"
            | "host"
            | "max-forwards"
            | "set-cookie"
            | "te"
            | "trailer"
            | "transfer-encoding"
    )
}

fn trailer_section(trailers: Option<&dyn RequestHeaders>) -> Vec<u8> {
    let mut section = Vec::new();
    if let Some(trailers) = trailers {
        trailers.for_each(&mut |name, value| {
            if is_permitted_trailer(name) {
                push_field(&mut section, name, value);
            }
        });
    }
    section
}

/// Send `mirrors` a request whose whole body is known.
pub fn mirror_buffered(
    mirrors: &[Mirror],
    body: &Bytes,
    trailers: Option<&dyn RequestHeaders>,
    metrics: &ProxyMetrics,
) {
    for mirror in mirrors {
        let framing = match trailers {
            Some(_) => Framing::Chunked,
            None => Framing::Length(body.len() as u64),
        };
        if let Some(target) = mirror.dispatch(framing, false, metrics) {
            // The bytes are shared with the primary's attempts, so they do not
            // count against the queue.
            if !body.is_empty() {
                let _ = target.queue.send(Part::Data(body.clone(), None));
            }
            target.end(trailers);
        }
    }
}

/// Start sending `mirrors` a body that streams to the primary. `length` is its
/// size if the client declared it. The caller feeds the parts.
pub fn mirror_stream(
    mirrors: &[Mirror],
    length: Option<u64>,
    metrics: &ProxyMetrics,
) -> MirrorFeed {
    let targets = mirrors
        .iter()
        .filter_map(|mirror| {
            let framing = match length {
                // Only chunked framing can carry the announced trailers.
                Some(n) if mirror.trailer.is_none() => Framing::Length(n),
                _ => Framing::Chunked,
            };
            mirror.dispatch(framing, true, metrics)
        })
        .collect();
    MirrorFeed { targets }
}

/// Copies a streaming request body to its mirrors. No call waits for a mirror.
/// Dropping the feed before [`Self::end`] cancels them, so that no mirror takes
/// a truncated body for a complete one.
#[derive(Default)]
pub struct MirrorFeed {
    pub(crate) targets: Vec<Target>,
}

impl MirrorFeed {
    /// The primary received `chunk`.
    pub fn data(&mut self, chunk: &Bytes) {
        if chunk.is_empty() || self.targets.is_empty() {
            return;
        }
        // The chunk is a slice of the connection's read buffer, and a queued
        // slice would keep all of that alive. Queue what is charged for.
        let part = Bytes::copy_from_slice(chunk);
        #[cfg(all(test, not(coverage)))]
        let part = if Mutation::QueueReadBuffer.is_active() {
            chunk.clone()
        } else {
            part
        };
        self.targets.retain(|target| target.push(&part));
    }

    /// The body is complete.
    pub fn end(&mut self, trailers: Option<&dyn RequestHeaders>) {
        for target in self.targets.drain(..) {
            target.end(trailers);
        }
    }
}

enum Part {
    /// A piece of the body, and its share of the queue.
    Data(Bytes, Option<OwnedSemaphorePermit>),
    /// The end of the body, with the encoded trailers.
    End(Vec<u8>),
}

/// The sending side of one running mirror.
pub(crate) struct Target {
    queue: mpsc::UnboundedSender<Part>,
    /// Bytes the queue still has room for.
    pub(crate) room: Arc<Semaphore>,
    pub(crate) task: JoinHandle<()>,
    report: Arc<Report>,
}

impl Target {
    /// Queue `chunk`. Returns false once the mirror has ended.
    fn push(&self, chunk: &Bytes) -> bool {
        #[cfg(all(test, not(coverage)))]
        if Mutation::MirrorHeadersOnly.is_active() {
            return true;
        }
        if self.queue.is_closed() {
            return false;
        }
        let cost = u32::try_from(chunk.len() + PART_OVERHEAD).unwrap_or(u32::MAX);
        let room = match Arc::clone(&self.room).try_acquire_many_owned(cost) {
            Ok(room) => Some(room),
            #[cfg(all(test, not(coverage)))]
            Err(_) if Mutation::SkipOverflowingPart.is_active() => return true,
            #[cfg(all(test, not(coverage)))]
            Err(_) if Mutation::UnboundedMirrorQueue.is_active() => None,
            Err(_) => {
                self.task.abort();
                self.report.record(&Failure::Overflow);
                return false;
            }
        };
        self.queue.send(Part::Data(chunk.clone(), room)).is_ok()
    }

    /// Fails only if the mirror has already ended and been counted.
    fn end(&self, trailers: Option<&dyn RequestHeaders>) {
        let _ = self.queue.send(Part::End(trailer_section(trailers)));
    }
}

struct MirrorTlsTimeoutGuard {
    recorder: Arc<crate::tls_compliance::TlsComplianceRecorder>,
    phase: crate::tls_compliance::TlsHandshakePhase,
}

impl Mirror {
    fn dispatch(
        &self,
        framing: Framing,
        streaming: bool,
        metrics: &ProxyMetrics,
    ) -> Option<Target> {
        let failures = &metrics.mirror_failures_total;
        let Some(slot) = SLOTS.take(streaming) else {
            Failure::Busy.record(&self.service, failures);
            return None;
        };
        let (addr, limit) = (self.addr, self.limits.connect);
        let tcp = async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            Ok(tcp)
        };
        Some(match self.tls.clone() {
            Some((name, cached)) => {
                let (client_cfg, withheld) = cached.for_dial();
                let connector = TlsConnector::from(client_cfg);
                let recorder = Arc::clone(&metrics.tls_compliance);
                let service = Arc::clone(&self.service);
                let tel = self.tls_telemetry.clone();
                let tls_phase = crate::tls_compliance::TlsHandshakePhase::new();
                let tls_phase_inner = tls_phase.clone();
                let tls_phase_connect = tls_phase.clone();
                let recorder_outer = Arc::clone(&recorder);
                let recorder_step = Arc::clone(&recorder);
                let enforce_timeout = tel.as_ref().and_then(|t| t.enforce.clone());
                let tls = async move {
                    let tcp = tcp.await?;
                    tls_phase_inner.enter_tls();
                    let connect_res = connector.connect(name, tcp).await;
                    tls_phase_inner.exit_tls();
                    let stream = match connect_res {
                        Ok(s) => s,
                        Err(e) => {
                            let reason = crate::tls_compliance::attribute_backend_handshake_error(
                                &e,
                                tel.as_ref().and_then(|t| t.enforce.as_deref()),
                            );
                            recorder.record_handshake_failure(
                                crate::tls_compliance::TlsDirection::Backend,
                                reason,
                            );
                            return Err(e);
                        }
                    };
                    if let Some(flag) = withheld
                        && flag.load(Ordering::Acquire)
                    {
                        recorder.record_handshake_failure(
                            crate::tls_compliance::TlsDirection::Backend,
                            crate::tls_compliance::FailureReason::SignatureScheme,
                        );
                        drop(stream);
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Gateway backend client identity withheld by TLS crypto policy",
                        ));
                    }
                    let conn = stream.get_ref().1;
                    let ver = conn.protocol_version();
                    let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
                    let cs = conn.negotiated_cipher_suite().map(|c| c.suite());
                    recorder.record_handshake_success_opt(
                        crate::tls_compliance::TlsDirection::Backend,
                        ver,
                        kx,
                        cs,
                    );
                    if let Some(t) = tel.as_ref()
                        && let Some(audit) = t.audit.as_deref()
                    {
                        let ctx = crate::tls_compliance::BackendAuditContext {
                            backend_service: Some(service.as_ref()),
                            backend_port: Some(t.backend_port),
                            sni: Some(&t.sni),
                            peer_ip: Some(addr.ip()),
                            client_identity_info: t
                                .client_identity
                                .as_deref()
                                .and_then(|id| id.cert_info.as_ref()),
                            client_identity_leaf_der: t
                                .client_identity
                                .as_deref()
                                .and_then(|id| id.cert_chain_der.first().map(Vec::as_slice)),
                        };
                        crate::tls_compliance::audit_negotiated_backend_params(
                            audit, &recorder, ver, kx, cs, &ctx,
                        );
                    }
                    let guard = tel
                        .as_ref()
                        .and_then(|t| t.enforce_epoch.as_ref())
                        .map(crate::tls_compliance::StalePolicyEpoch::acquire)
                        .unwrap_or_else(|| {
                            recorder.track_connection(crate::tls_compliance::TlsDirection::Backend)
                        });
                    Ok(crate::tls_compliance::TrackedTlsStream::new(
                        stream,
                        Some(guard),
                    ))
                };
                let connect = async move {
                    let res = limit.run(addr, tls).await;
                    if let Err(ref e) = res
                        && crate::tls_compliance::attribute_backend_handshake_error(
                            e,
                            enforce_timeout.as_deref(),
                        ) == crate::tls_compliance::FailureReason::Timeout
                    {
                        tls_phase_connect.record_timeout_if_in_flight(&recorder_outer);
                    }
                    res
                };
                self.start_inner(
                    framing,
                    connect,
                    slot,
                    failures,
                    Some(MirrorTlsTimeoutGuard {
                        recorder: recorder_step,
                        phase: tls_phase,
                    }),
                )
            }
            None => self.start(framing, limit.run(addr, tcp), slot, failures),
        })
    }

    /// Run the mirror over the stream that `connect` yields, holding `slot`.
    pub(crate) fn start<S>(
        &self,
        framing: Framing,
        connect: impl Future<Output = io::Result<S>> + Send + 'static,
        slot: impl Send + 'static,
        failures: &IntCounterVec,
    ) -> Target
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        self.start_inner(framing, connect, slot, failures, None)
    }

    fn start_inner<S>(
        &self,
        framing: Framing,
        connect: impl Future<Output = io::Result<S>> + Send + 'static,
        slot: impl Send + 'static,
        failures: &IntCounterVec,
        tls_timeout: Option<MirrorTlsTimeoutGuard>,
    ) -> Target
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let head = self.framed_head(framing);
        let (queue, parts) = mpsc::unbounded_channel();
        let report = Arc::new(Report {
            service: Arc::clone(&self.service),
            failures: failures.clone(),
            reported: AtomicBool::new(false),
        });
        let task_report = Arc::clone(&report);
        let step = self.limits.step;
        let task = tokio::spawn(async move {
            let _slot = slot;
            if let Err(why) = send(connect, &head, framing, parts, step).await {
                if matches!(why, Failure::Timeout)
                    && let Some(guard) = tls_timeout
                {
                    guard.phase.record_timeout_if_in_flight(&guard.recorder);
                }
                task_report.record(&why);
            }
        });
        Target {
            queue,
            room: Arc::new(Semaphore::new(self.limits.queued_bytes)),
            task,
            report,
        }
    }

    fn framed_head(&self, framing: Framing) -> Vec<u8> {
        let mut head = self.head.clone();
        match framing {
            Framing::Length(0) if !self.has_length => {}
            Framing::Length(n) => push_field(&mut head, "Content-Length", n.to_string().as_bytes()),
            Framing::Chunked => {
                push_field(&mut head, "Transfer-Encoding", b"chunked");
                if let Some(names) = &self.trailer {
                    push_field(&mut head, "Trailer", names);
                }
            }
        }
        head.extend_from_slice(b"Connection: close\r\n\r\n");
        head
    }
}

/// Bound one step of a mirror.
async fn within<T>(
    limit: Duration,
    step: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    #[cfg(all(test, not(coverage)))]
    if Mutation::MirrorWaitsForever.is_active() {
        return step.await;
    }
    tokio::time::timeout(limit, step)
        .await
        .unwrap_or(Err(Failure::Timeout))
}

/// Connect and send the whole request.
async fn send<S: AsyncRead + AsyncWrite>(
    connect: impl Future<Output = io::Result<S>>,
    head: &[u8],
    framing: Framing,
    parts: mpsc::UnboundedReceiver<Part>,
    step: Duration,
) -> Result<(), Failure> {
    let (mut reader, mut writer) = within(step, async {
        let (reader, mut writer) = tokio::io::split(connect.await.map_err(Failure::connect)?);
        writer.write_all(head).await.map_err(Failure::Write)?;
        writer.flush().await.map_err(Failure::Write)?;
        Ok((reader, BufWriter::new(writer)))
    })
    .await?;

    // Closing a socket with an unread response resets it, and the reset
    // discards whatever the target has not received yet. So read the response
    // throughout, and after a body wait for its end.
    let mut discarded = tokio::io::sink();
    let discard = tokio::io::copy(&mut reader, &mut discarded);
    tokio::pin!(discard);
    {
        let body = send_body(&mut writer, framing, parts, step);
        tokio::pin!(body);
        tokio::select! {
            biased;
            sent = &mut body => sent?,
            // A target that is gone takes no more of the body.
            closed = &mut discard => {
                #[cfg(all(test, not(coverage)))]
                if Mutation::MirrorOutlivesTarget.is_active() {
                    return body.await;
                }
                return Err(closed.map_or_else(Failure::Write, |_| Failure::Closed));
            }
        }
    }
    if framing != Framing::Length(0) {
        let _ = tokio::time::timeout(step, discard).await;
    }
    let _ = tokio::time::timeout(step, writer.shutdown()).await;
    Ok(())
}

/// The next part of the body, or None if it ended early.
async fn next_part(
    parts: &mut mpsc::UnboundedReceiver<Part>,
    limit: Duration,
) -> Result<Option<Part>, Failure> {
    #[cfg(all(test, not(coverage)))]
    if Mutation::MirrorWaitsForIdleClient.is_active() {
        return Ok(parts.recv().await);
    }
    tokio::time::timeout(limit, parts.recv())
        .await
        .map_err(|_| Failure::Idle)
}

async fn send_body<W: AsyncWrite + Unpin>(
    writer: &mut W,
    framing: Framing,
    mut parts: mpsc::UnboundedReceiver<Part>,
    step: Duration,
) -> Result<(), Failure> {
    let mut left = match framing {
        Framing::Length(n) => Some(n),
        Framing::Chunked => None,
    };
    // A body of known length is complete with its last byte. The primary may
    // stop reading there, before the end is announced.
    while left != Some(0) {
        match next_part(&mut parts, step).await? {
            Some(Part::Data(bytes, _room)) => {
                if let Some(n) = &mut left {
                    *n = n.checked_sub(bytes.len() as u64).ok_or(Failure::Aborted)?;
                }
                let chunked = left.is_none();
                let write = async {
                    if chunked {
                        let size = format!("{:x}\r\n", bytes.len());
                        writer.write_all(size.as_bytes()).await?;
                    }
                    writer.write_all(&bytes).await?;
                    if chunked {
                        writer.write_all(b"\r\n").await?;
                    }
                    writer.flush().await
                };
                within(step, async { write.await.map_err(Failure::Write) }).await?;
            }
            Some(Part::End(trailers)) if left.is_none() => {
                return within(step, async {
                    write_end(writer, &trailers).await.map_err(Failure::Write)
                })
                .await;
            }
            #[cfg(all(test, not(coverage)))]
            None if Mutation::EndAbortedMirror.is_active() => {
                return write_end(writer, b"").await.map_err(Failure::Write);
            }
            Some(Part::End(_)) | None => return Err(Failure::Aborted),
        }
    }
    Ok(())
}

async fn write_end<W: AsyncWrite + Unpin>(writer: &mut W, trailers: &[u8]) -> io::Result<()> {
    #[cfg(all(test, not(coverage)))]
    let trailers = if Mutation::DropMirrorTrailers.is_active() {
        b""
    } else {
        trailers
    };
    writer.write_all(b"0\r\n").await?;
    writer.write_all(trailers).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;
    use crate::metrics::shared_metrics;

    /// A mirror to `addr` with short limits.
    fn mirror_to(addr: SocketAddr) -> Mirror {
        Mirror {
            service: Arc::from("mirror-unit"),
            addr,
            tls: None,
            tls_telemetry: None,
            head: b"POST / HTTP/1.1\r\n".to_vec(),
            has_length: false,
            trailer: None,
            limits: Limits {
                connect: ConnectLimit::from_secs(0),
                step: Duration::from_millis(100),
                queued_bytes: MAX_QUEUED_BYTES,
            },
        }
    }

    fn failures(reason: &str) -> u64 {
        let total = &shared_metrics().mirror_failures_total;
        total.with_label_values(&["mirror-unit", reason]).get()
    }

    /// The HTTP/1 server hands out slices of its read buffer. A queued slice
    /// would keep the whole buffer alive, however small it is.
    #[tokio::test]
    async fn a_queued_part_does_not_keep_the_read_buffer_alive() {
        let hung = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirrors = [mirror_to(hung.local_addr().unwrap())];
        let mut feed = mirror_stream(&mirrors, None, shared_metrics());
        let chunk = Bytes::from(vec![b'x'; 8192]).slice(..1);
        feed.data(&chunk);
        assert_eq!(feed.targets.len(), 1);
        assert!(chunk.is_unique(), "the queue holds the read buffer");
    }

    /// A target whose write blocks its worker until it is told to fail.
    struct HeldWrite {
        entered: std::sync::mpsc::Sender<()>,
        fail: std::sync::mpsc::Receiver<()>,
    }

    impl AsyncRead for HeldWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for HeldWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.entered.send(()).unwrap();
            let _ = self.fail.recv();
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Aborting a task does not stop a poll that is running on another worker,
    /// so the task can still fail after the feed has cancelled it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_overflow_during_a_failing_write_is_counted_once() {
        let opts = prometheus::Opts::new("failures", "test");
        let failures = IntCounterVec::new(opts, &["service", "reason"]).unwrap();
        let (entered, writing) = std::sync::mpsc::channel();
        let (release, fail) = std::sync::mpsc::channel();
        let mut mirror = mirror_to(([127, 0, 0, 1], 1).into());
        mirror.limits.queued_bytes = 0;
        let connect = async { Ok(HeldWrite { entered, fail }) };
        let target = mirror.start(Framing::Chunked, connect, (), &failures);
        writing.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!target.push(&Bytes::from_static(b"x")), "overflows");
        release.send(()).unwrap();
        let _ = target.task.await;
        let count = |reason| failures.with_label_values(&["mirror-unit", reason]).get();
        assert_eq!((count("overflow"), count("write")), (1, 0));
    }

    #[test]
    fn streaming_mirrors_leave_slots_for_complete_requests() {
        let slots = Slots::new(4, 2);
        let streaming: Vec<_> = (0..3).map(|_| slots.take(true)).collect();
        assert_eq!(streaming.iter().flatten().count(), 2);
        let complete: Vec<_> = (0..3).map(|_| slots.take(false)).collect();
        assert_eq!(complete.iter().flatten().count(), 2);
        // Every permit of an ended mirror comes back.
        drop((streaming, complete));
        assert!(slots.take(true).is_some() && slots.take(false).is_some());
        assert_eq!(slots.all.available_permits(), 4);
        assert_eq!(slots.streaming.available_permits(), 2);
    }

    /// The connect limit applies if it is shorter than that of a step.
    #[tokio::test(start_paused = true)]
    async fn an_unreachable_target_ends_its_mirror_at_the_shorter_limit() {
        let target = crate::connect::tests::Unreachable::start();
        for (connect, step, seconds) in [(2, 5, 2), (10, 5, 5), (0, 5, 5)] {
            let mut mirror = mirror_to(target.addr);
            mirror.service = Arc::from("mirror-unreachable");
            mirror.limits.connect = ConnectLimit::from_secs(connect);
            mirror.limits.step = Duration::from_secs(step);
            let total = &shared_metrics().mirror_failures_total;
            let timeouts = total.with_label_values(&["mirror-unreachable", "timeout"]);
            let before = timeouts.get();
            let start = tokio::time::Instant::now();
            let mut feed = mirror_stream(&[mirror], Some(0), shared_metrics());
            feed.targets.remove(0).task.await.unwrap();
            assert_eq!(start.elapsed().as_secs(), seconds, "limit {connect}");
            assert_eq!(timeouts.get(), before + 1, "limit {connect}");
        }
    }

    /// An open target and a client that pauses its upload for ever.
    #[tokio::test]
    async fn an_idle_upload_ends_its_mirror() {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirrors = [mirror_to(target.local_addr().unwrap())];
        let before = failures("idle");
        let mut feed = mirror_stream(&mirrors, None, shared_metrics());
        let _connection = target.accept().await.unwrap();
        let task = feed.targets.remove(0);
        let ended = tokio::time::timeout(Duration::from_secs(5), task.task).await;
        ended.expect("the mirror ends").unwrap();
        assert_eq!(failures("idle"), before + 1);
    }

    #[tokio::test]
    async fn mirror_enforces_p256_cert_blocked_and_withheld_dial1_and_dial2() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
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

        let (p256_ca, p256_cert, _p256_key, p256_key_pem) =
            issue(&PKCS_ECDSA_P256_SHA256, "shadow.test", false);
        let (p384_ca, p384_cert, _p384_key, p384_key_pem) =
            issue(&PKCS_ECDSA_P384_SHA384, "shadow.test", false);
        let (cli_ca, cli_cert, cli_key, _cli_key_pem) =
            issue(&rcgen::PKCS_ED25519, "gw-client", true);

        struct EmptyHeaders;
        impl RequestHeaders for EmptyHeaders {
            fn get(&self, _name: &str) -> Option<&[u8]> {
                None
            }
            fn for_each(&self, _f: &mut dyn FnMut(&str, &[u8])) {}
        }

        let metrics = shared_metrics();
        let make_target = || MirrorTarget {
            service_namespace: Arc::from("ns"),
            service_name: Arc::from("shadow-policy"),
            port: 8443,
            numerator: 1,
            denominator: 1,
        };
        let hdrs = EmptyHeaders;
        let fail_count = |reason| {
            metrics
                .mirror_failures_total
                .with_label_values(&["shadow-policy", reason])
                .get()
        };

        // 1. cert_blocked fails closed BEFORE dialing (0 TCP accepts).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let srv_handle = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
            }
        });
        let btls_p384 = Arc::new(crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(vec![p384_ca.clone()]),
            hostname: Arc::from("shadow.test"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });
        let mut snap = ProxySnapshot::default();
        snap.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            Arc::new(crate::pool::Pool::new([addr])),
        );
        snap.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            BackendTlsEntry::Valid(Arc::clone(&btls_p384)),
        );
        snap.backend_client_cert_blocked = true;
        let before_invalid = fail_count("invalid_tls");
        let chosen = select_mirrors(
            &[make_target()],
            "GET",
            "/x",
            "shadow.test",
            &hdrs,
            &snap,
            metrics,
        );
        assert!(
            chosen.is_empty(),
            "cert_blocked mirror must fail closed before dialing"
        );
        assert_eq!(fail_count("invalid_tls"), before_invalid + 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
        srv_handle.abort();

        // 2. P-256 mirror backend is rejected under enforce (block P-256).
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
        let mut snap_p256 = ProxySnapshot::default();
        snap_p256.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            Arc::new(crate::pool::Pool::new([addr])),
        );
        snap_p256.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            BackendTlsEntry::Valid(Arc::new(crate::router::BackendTlsInfo {
                ca_certs_der: Arc::new(vec![p256_ca]),
                hostname: Arc::from("shadow.test"),
                subject_alt_names: Arc::new(Vec::new()),
                stack: Default::default(),
            })),
        );
        snap_p256.tls_policy = Some(block_p256);
        let before_invalid = fail_count("invalid_tls");
        assert!(
            select_mirrors(
                &[make_target()],
                "GET",
                "/x",
                "shadow.test",
                &hdrs,
                &snap_p256,
                metrics
            )
            .is_empty(),
            "P-256 mirror CA must fail closed under enforce"
        );
        assert_eq!(fail_count("invalid_tls"), before_invalid + 1);
        let _ = (p256_cert, p256_key_pem);

        // 3. client_identity_withheld drops connection on dial 1 AND dial 2 before writing any bytes.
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
                    PrivateKeyDer::from_pem_slice(p384_key_pem.as_bytes()).unwrap(),
                )
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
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
                        received_srv.fetch_add(n, Ordering::SeqCst);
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
        let cached_mirror = crate::tls::build_mirror_tls_client_config_for_policy(
            &btls_p384,
            Some(&crate::router::ClientIdentity::new(vec![cli_cert], cli_key)),
            p384_sig_only.enforce_backend.as_ref(),
        )
        .unwrap();
        let mut snap_withheld = ProxySnapshot::default();
        snap_withheld.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            Arc::new(crate::pool::Pool::new([tls_addr])),
        );
        snap_withheld.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            BackendTlsEntry::Valid(btls_p384),
        );
        snap_withheld.mirror_tls_configs.insert(
            (Arc::from("ns"), Arc::from("shadow-policy"), 8443),
            Ok(cached_mirror),
        );
        snap_withheld.tls_policy = Some(p384_sig_only);

        let before_connect = fail_count("connect");
        for dial in 1..=2 {
            let mirrors = select_mirrors(
                &[make_target()],
                "POST",
                "/shadow",
                "shadow.test",
                &hdrs,
                &snap_withheld,
                metrics,
            );
            assert_eq!(mirrors.len(), 1, "dial {dial}: mirror selected");
            let mut feed = mirror_stream(&mirrors, Some(4), metrics);
            feed.data(&Bytes::from_static(b"body"));
            feed.end(None);
            for target in feed.targets {
                target.task.await.unwrap();
            }
        }
        srv_task.await.unwrap();
        assert_eq!(
            received_bytes.load(Ordering::SeqCst),
            0,
            "zero request bytes may reach mirror backend when client_identity_withheld fires on dial 1 or dial 2"
        );
        assert_eq!(
            fail_count("connect"),
            before_connect + 2,
            "both dial 1 and dial 2 must record mirror connect failure"
        );
    }

    #[tokio::test]
    async fn mirror_records_trust_anchor_rejection_and_handshake_timeout() {
        let make_ca_and_leaf = |cn: &str, alg: &'static rcgen::SignatureAlgorithm| {
            let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_key = rcgen::KeyPair::generate_for(alg).unwrap();
            let ca = ca_params.self_signed(&ca_key).unwrap();
            let issuer = rcgen::Issuer::new(ca_params, &ca_key);
            let mut leaf_params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
            leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let leaf_key = rcgen::KeyPair::generate_for(alg).unwrap();
            let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
            (
                ca.der().to_vec(),
                leaf.der().to_vec(),
                leaf_key.serialize_pem(),
            )
        };
        let (p256_ca, _p256_leaf, _p256_key) =
            make_ca_and_leaf("shadow.test", &rcgen::PKCS_ECDSA_P256_SHA256);
        let (p384_ca, _p384_leaf, _p384_key) =
            make_ca_and_leaf("shadow.test", &rcgen::PKCS_ECDSA_P384_SHA384);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _silent = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                sockets.push(sock);
            }
        });

        struct EmptyHeaders;
        impl RequestHeaders for EmptyHeaders {
            fn get(&self, _name: &str) -> Option<&[u8]> {
                None
            }
            fn for_each(&self, _f: &mut dyn FnMut(&str, &[u8])) {}
        }

        let make_target = || MirrorTarget {
            service_namespace: Arc::from("ns"),
            service_name: Arc::from("shadow-tel"),
            port: 8443,
            numerator: 1,
            denominator: 1,
        };
        let hdrs = EmptyHeaders;

        // 1. Blocked P-256 mirror CA under enforce records trust_anchor_key failure + violation.
        let (m1_val, _r1) = ProxyMetrics::isolated();
        let m1 = &m1_val;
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
        let mut snap_p256 = ProxySnapshot::default();
        snap_p256.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Arc::new(crate::pool::Pool::new([addr])),
        );
        snap_p256.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            BackendTlsEntry::Valid(Arc::new(crate::router::BackendTlsInfo {
                ca_certs_der: Arc::new(vec![p256_ca]),
                hostname: Arc::from("shadow.test"),
                subject_alt_names: Arc::new(Vec::new()),
                stack: Default::default(),
            })),
        );
        snap_p256.tls_policy = Some(block_p256);
        assert!(
            select_mirrors(
                &[make_target()],
                "GET",
                "/x",
                "shadow.test",
                &hdrs,
                &snap_p256,
                m1
            )
            .is_empty()
        );
        assert_eq!(
            m1.tls_handshake_failures_total
                .with_label_values(&["backend", "trust_anchor_key"])
                .get(),
            1
        );
        assert_eq!(
            m1.tls_policy_violations_total
                .with_label_values(&["backend", "rejected", "trust_anchor_key", "p256"])
                .get(),
            1
        );
        // Also cover cached `Some(Err(_))` branch.
        snap_p256.mirror_tls_configs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Err(
                crate::tls::BackendTlsConfigError::AllTrustAnchorsBlockedByPolicy {
                    blocked_alg: Some(minkgw_types::spki::CertKeyAlgorithm::P256),
                    message: "all CAs blocked".to_string(),
                },
            ),
        );
        assert!(
            select_mirrors(
                &[make_target()],
                "GET",
                "/x",
                "shadow.test",
                &hdrs,
                &snap_p256,
                m1
            )
            .is_empty()
        );
        assert_eq!(
            m1.tls_handshake_failures_total
                .with_label_values(&["backend", "trust_anchor_key"])
                .get(),
            2
        );
        assert_eq!(
            m1.tls_policy_violations_total
                .with_label_values(&["backend", "rejected", "trust_anchor_key", "p256"])
                .get(),
            2
        );

        // Unusable CA bundle with enforce active records `other`, NOT `trust_anchor_key`,
        // on both uncached fallback and cached `Some(Err(_))` paths.
        let (m_bad_val, _r_bad) = ProxyMetrics::isolated();
        let m_bad = &m_bad_val;
        let mut snap_bad = ProxySnapshot::default();
        snap_bad.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Arc::new(crate::pool::Pool::new([addr])),
        );
        snap_bad.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            BackendTlsEntry::Valid(Arc::new(crate::router::BackendTlsInfo {
                ca_certs_der: Arc::new(vec![b"not-a-der-cert".to_vec()]),
                hostname: Arc::from("shadow.test"),
                subject_alt_names: Arc::new(Vec::new()),
                stack: Default::default(),
            })),
        );
        snap_bad.tls_policy = snap_p256.tls_policy.clone();
        assert!(
            select_mirrors(
                &[make_target()],
                "GET",
                "/x",
                "shadow.test",
                &hdrs,
                &snap_bad,
                m_bad
            )
            .is_empty()
        );
        snap_bad.mirror_tls_configs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Err(crate::tls::BackendTlsConfigError::UnusableTrustAnchors(
                "no usable CA trust anchors".to_string(),
            )),
        );
        assert!(
            select_mirrors(
                &[make_target()],
                "GET",
                "/x",
                "shadow.test",
                &hdrs,
                &snap_bad,
                m_bad
            )
            .is_empty()
        );
        assert_eq!(
            m_bad
                .tls_handshake_failures_total
                .with_label_values(&["backend", "other"])
                .get(),
            2
        );
        assert_eq!(
            m_bad
                .tls_handshake_failures_total
                .with_label_values(&["backend", "trust_anchor_key"])
                .get(),
            0
        );
        assert_eq!(
            m_bad
                .tls_policy_violations_total
                .with_label_values(&["backend", "rejected", "trust_anchor_key", "p256"])
                .get(),
            0
        );

        // 2. Silent TLS backend with ConnectLimit::from_secs(1) records backend timeout failure.
        let (m2_val, _r2) = ProxyMetrics::isolated();
        let m2 = &m2_val;
        let btls_p384 = Arc::new(crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(vec![p384_ca]),
            hostname: Arc::from("shadow.test"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        });
        let cached_mirror =
            crate::tls::build_mirror_tls_client_config_for_policy(&btls_p384, None, None).unwrap();
        let mut snap_timeout = ProxySnapshot::default();
        snap_timeout.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Arc::new(crate::pool::Pool::new([addr])),
        );
        snap_timeout.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            BackendTlsEntry::Valid(Arc::clone(&btls_p384)),
        );
        snap_timeout.mirror_tls_configs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Ok(cached_mirror.clone()),
        );
        let mut mirrors = select_mirrors(
            &[make_target()],
            "GET",
            "/x",
            "shadow.test",
            &hdrs,
            &snap_timeout,
            m2,
        );
        assert_eq!(mirrors.len(), 1);
        mirrors[0].limits.connect = ConnectLimit::from_secs(1);
        let feed = mirror_stream(&mirrors, Some(0), m2);
        for target in feed.targets {
            target.end(None);
            target.task.await.unwrap();
        }
        assert_eq!(
            m2.tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            1,
            "silent mirror backend must record backend handshake timeout failure"
        );

        // 3. Production timeout ordering: step (200ms) fires before ConnectLimit (10s).
        mirrors[0].limits.connect = ConnectLimit::from_secs(10);
        mirrors[0].limits.step = Duration::from_millis(200);
        let feed_step = mirror_stream(&mirrors, Some(0), m2);
        for target in feed_step.targets {
            target.end(None);
            target.task.await.unwrap();
        }
        assert_eq!(
            m2.tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            2,
            "STEP_TIMEOUT cancelling an in-flight mirror TLS handshake must record backend timeout failure"
        );

        // 4. Stalled TCP connect (drops SYNs) must NOT increment backend TLS timeout failure.
        let unreachable = crate::connect::tests::Unreachable::start();
        let mut snap_unreach = ProxySnapshot::default();
        snap_unreach.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Arc::new(crate::pool::Pool::new([unreachable.addr])),
        );
        snap_unreach.backend_tls.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            BackendTlsEntry::Valid(btls_p384),
        );
        snap_unreach.mirror_tls_configs.insert(
            (Arc::from("ns"), Arc::from("shadow-tel"), 8443),
            Ok(cached_mirror),
        );
        let mut unreach_mirrors = select_mirrors(
            &[make_target()],
            "GET",
            "/x",
            "shadow.test",
            &hdrs,
            &snap_unreach,
            m2,
        );
        unreach_mirrors[0].limits.connect = ConnectLimit::from_secs(1);
        let feed_unreach = mirror_stream(&unreach_mirrors, Some(0), m2);
        for target in feed_unreach.targets {
            target.end(None);
            target.task.await.unwrap();
        }
        assert_eq!(
            m2.tls_handshake_failures_total
                .with_label_values(&["backend", "timeout"])
                .get(),
            2,
            "stalled TCP connect must NOT increment mirror backend TLS timeout failure"
        );
    }
}
