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

/// A selected mirror, ready to be sent once the body is available.
pub struct Mirror {
    pub(crate) service: Arc<str>,
    addr: SocketAddr,
    tls: Option<(ServerName<'static>, TlsConnector)>,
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
            let (addr, tls) = resolve(target, snap)
                .map_err(|why| why.record(&target.service_name, &metrics.mirror_failures_total))
                .ok()?;
            Some(Mirror {
                service: Arc::clone(&target.service_name),
                addr,
                tls,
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

type Destination = (SocketAddr, Option<(ServerName<'static>, TlsConnector)>);

fn resolve(target: &MirrorTarget, snap: &ProxySnapshot) -> Result<Destination, Failure> {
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
        return Ok((addr, None));
    };
    // `apply_config` prebuilds the client config once per snapshot. Only
    // hand-made snapshots in tests lack it.
    let config = match snap.lookup_mirror_tls_config(namespace, service, port) {
        Some(cached) => cached,
        None => {
            crate::tls::build_mirror_tls_client_config(info, snap.backend_client_cert.as_deref())
                .map_err(|e| Failure::InvalidTls(e.to_string()))?
        }
    };
    let name = ServerName::try_from(info.hostname.to_string())
        .map_err(|e| Failure::InvalidTls(format!("hostname '{}': {e}", info.hostname)))?;
    Ok((addr, Some((name, TlsConnector::from(config)))))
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
            Some((name, connector)) => {
                let tls = async move { connector.connect(name, tcp.await?).await };
                self.start(framing, limit.run(addr, tls), slot, failures)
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
}
