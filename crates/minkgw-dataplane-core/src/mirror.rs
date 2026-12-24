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

#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::metrics::ProxyMetrics;
use crate::router::{BackendTlsEntry, MirrorTarget, ProxySnapshot, RequestHeaders};

/// Mirrors in flight per pod. Beyond that they are skipped.
const MAX_MIRRORS: usize = 128;
static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_MIRRORS)));

/// Bound on connecting (with TLS and the request head), on writing each part
/// of the body, and on waiting for the response. Waiting for the client's next
/// part is bounded by the primary request instead.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// How far a mirror may fall behind a streamed body. It has to cover what the
/// primary takes while the mirror still connects.
const MAX_QUEUED_BYTES: usize = 1024 * 1024;
/// Charged per queued part, so tiny parts cannot grow the queue unchecked.
const PART_OVERHEAD: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) step: Duration,
    pub(crate) queued_bytes: usize,
}

/// Why a mirror was not sent completely.
pub(crate) enum Failure {
    /// The BackendTLSPolicy of the target is invalid.
    InvalidTls(String),
    NoEndpoint,
    /// [`MAX_MIRRORS`] are in flight.
    Busy,
    Connect(io::Error),
    Write(io::Error),
    Timeout,
    /// The target fell behind by more than [`MAX_QUEUED_BYTES`].
    Overflow,
    /// The request body ended early: the client, or the primary, gave up.
    Aborted,
}

impl Failure {
    fn reason(&self) -> &'static str {
        match self {
            Self::InvalidTls(_) => "invalid_tls",
            Self::NoEndpoint => "no_endpoint",
            Self::Busy => "busy",
            Self::Connect(_) => "connect",
            Self::Write(_) => "write",
            Self::Timeout => "timeout",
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
            Self::Busy => write!(f, "{MAX_MIRRORS} mirrors in flight"),
            Self::Connect(e) => write!(f, "connect failed: {e}"),
            Self::Write(e) => write!(f, "write failed: {e}"),
            Self::Timeout => write!(f, "timed out"),
            Self::Overflow => write!(f, "too far behind the primary"),
            Self::Aborted => write!(f, "the request body ended early"),
        }
    }
}

/// A selected mirror, ready to be sent once the body is available.
pub struct Mirror {
    service: Arc<str>,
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
    mirrors
        .iter()
        .filter(|target| target.should_mirror())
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

fn trailer_section(trailers: Option<&dyn RequestHeaders>) -> Vec<u8> {
    let mut section = Vec::new();
    if let Some(trailers) = trailers {
        trailers.for_each(&mut |name, value| {
            // RFC 9110 §6.5.1: these would change how the message is read.
            if !matches!(
                name,
                "content-length" | "transfer-encoding" | "host" | "trailer"
            ) {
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
        if let Some(target) = mirror.dispatch(framing, metrics) {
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
            mirror.dispatch(framing, metrics)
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
        if !chunk.is_empty() {
            self.targets.retain(|target| target.push(chunk));
        }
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
    service: Arc<str>,
    queue: mpsc::UnboundedSender<Part>,
    /// Bytes the queue still has room for.
    pub(crate) room: Arc<Semaphore>,
    pub(crate) task: JoinHandle<()>,
    failures: IntCounterVec,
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
                Failure::Overflow.record(&self.service, &self.failures);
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
    fn dispatch(&self, framing: Framing, metrics: &ProxyMetrics) -> Option<Target> {
        let failures = &metrics.mirror_failures_total;
        let Ok(slot) = Arc::clone(&SLOTS).try_acquire_owned() else {
            Failure::Busy.record(&self.service, failures);
            return None;
        };
        let addr = self.addr;
        let tcp = async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            Ok(tcp)
        };
        Some(match self.tls.clone() {
            Some((name, connector)) => {
                let tls = async move { connector.connect(name, tcp.await?).await };
                self.start(framing, tls, slot, failures)
            }
            None => self.start(framing, tcp, slot, failures),
        })
    }

    /// Run the mirror over the stream that `connect` yields, holding `slot`.
    pub(crate) fn start<S>(
        &self,
        framing: Framing,
        connect: impl Future<Output = io::Result<S>> + Send + 'static,
        slot: OwnedSemaphorePermit,
        failures: &IntCounterVec,
    ) -> Target
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let head = self.framed_head(framing);
        let (queue, parts) = mpsc::unbounded_channel();
        let (service, counted) = (Arc::clone(&self.service), failures.clone());
        let step = self.limits.step;
        let task = tokio::spawn(async move {
            let _slot = slot;
            if let Err(why) = send(connect, &head, framing, parts, step).await {
                why.record(&service, &counted);
            }
        });
        Target {
            service: Arc::clone(&self.service),
            queue,
            room: Arc::new(Semaphore::new(self.limits.queued_bytes)),
            task,
            failures: failures.clone(),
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
        let (reader, mut writer) = tokio::io::split(connect.await.map_err(Failure::Connect)?);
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
    let answered = {
        let body = send_body(&mut writer, framing, parts, step);
        tokio::pin!(body);
        tokio::select! {
            biased;
            sent = &mut body => {
                sent?;
                false
            }
            _ = &mut discard => {
                body.await?;
                true
            }
        }
    };
    if !answered && framing != Framing::Length(0) {
        let _ = tokio::time::timeout(step, discard).await;
    }
    let _ = tokio::time::timeout(step, writer.shutdown()).await;
    Ok(())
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
        match parts.recv().await {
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
