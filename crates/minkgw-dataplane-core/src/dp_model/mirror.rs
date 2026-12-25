//! The mirror world: the production [`MirrorFeed`] and mirror task, between a
//! scripted client and a scripted mirror target.
//!
//! The primary drives the feed, so every client part is one synchronous call:
//! a stalled target cannot hold it up. The target decides when the connection
//! opens and how many bytes it accepts. The paused clock moves only in
//! [`MirrorStep::Expire`], by one full step limit.
//!
//! After each event the harness decodes what the target has received and
//! compares it with what the client has sent (MIP-0004 §4.3).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use prometheus::{IntCounterVec, Opts};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;

use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::mirror::{Framing, Limits, MirrorFeed, select_mirrors};
use crate::pool::Pool;
use crate::router::{MirrorTarget, ProxySnapshot, RequestHeaders};

const STEP: Duration = Duration::from_secs(5);
/// What a queued part costs beyond its bytes, restated from the design.
const OVERHEAD: usize = 128;
const REASONS: [&str; 7] = [
    "connect", "write", "timeout", "idle", "closed", "overflow", "aborted",
];
/// The size of the buffer the client's parts are slices of.
const READ_BUFFER: usize = 8192;

#[derive(Clone, Debug)]
pub(super) struct Mirroring {
    pub(super) name: &'static str,
    /// The body, as the client sends it.
    pub(super) parts: Vec<&'static str>,
    /// The client declared the length of the body.
    pub(super) sized: bool,
    pub(super) trailer: Option<(&'static str, &'static str)>,
    /// How many of the longest parts the queue has room for.
    pub(super) queued_parts: usize,
    /// How many bytes the target accepts at a time.
    pub(super) window: usize,
    pub(super) max_states: usize,
}

impl Mirroring {
    fn queued_bytes(&self) -> usize {
        let longest = self.parts.iter().map(|p| p.len()).max().unwrap_or(0);
        self.queued_parts * (longest + OVERHEAD)
    }

    fn body(&self, parts: usize) -> String {
        self.parts[..parts].concat()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum MirrorStep {
    /// The primary receives the next part of the body.
    Part,
    /// The body ends, with its trailers.
    End,
    /// The client disconnects, or the primary stops reading.
    Abort,
    Accept,
    Refuse,
    /// The target reads, which opens the window again.
    Read,
    Reset,
    /// The target finishes its response and closes.
    Respond,
    /// The limit of whatever the mirror is waiting for passes.
    Expire,
}

impl fmt::Display for MirrorStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Client {
    Sending,
    Ended,
    Aborted,
}

/// The target's end of the connection.
#[derive(Debug, Default)]
struct Wire {
    accepted: Option<bool>,
    window: usize,
    received: Vec<u8>,
    reset: bool,
    responded: bool,
    wakers: Vec<Waker>,
}

type SharedWire = Arc<Mutex<Wire>>;

fn lock(wire: &SharedWire) -> MutexGuard<'_, Wire> {
    wire.lock().expect("no holder panics")
}

struct Socket(SharedWire);

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut wire = lock(&self.0);
        if wire.reset {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if wire.responded {
            return Poll::Ready(Ok(()));
        }
        wire.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = lock(&self.0);
        if wire.reset {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if wire.window == 0 {
            wire.wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(wire.window);
        wire.window -= n;
        wire.received.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What a server makes of the bytes so far.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Decoded {
    head: bool,
    body: String,
    /// Parts that arrived with their framing.
    parts: usize,
    /// The trailers, once the message is complete.
    complete: Option<Vec<String>>,
}

fn decode(scenario: &Mirroring, raw: &[u8]) -> Decoded {
    let raw = std::str::from_utf8(raw).expect("the model sends text");
    let mut out = Decoded::default();
    let Some((head, mut rest)) = raw.split_once("\r\n\r\n") else {
        return out;
    };
    out.head = true;
    let head = head.to_ascii_lowercase();
    let length = head
        .split("\r\n")
        .find_map(|line| line.strip_prefix("content-length: "));
    if let Some(length) = length {
        assert!(!head.contains("transfer-encoding"), "ambiguous framing");
        out.body = rest.into();
        out.parts = (0..=scenario.parts.len())
            .rfind(|&n| scenario.body(n).len() <= rest.len())
            .unwrap_or(0);
        let whole = length.parse() == Ok(rest.len());
        out.complete = whole.then(Vec::new);
        return out;
    }
    assert!(head.contains("transfer-encoding: chunked"), "no framing");
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size, 16).expect("a chunk size");
        if size == 0 {
            // The trailer section ends with an empty line.
            let section = format!("\r\n{after}");
            if let Some((trailers, _)) = section.split_once("\r\n\r\n") {
                let lines = trailers.split("\r\n").filter(|line| !line.is_empty());
                out.complete = Some(lines.map(Into::into).collect());
            }
            break;
        }
        out.body.push_str(&after[..size.min(after.len())]);
        let Some(next) = after.get(size..).and_then(|r| r.strip_prefix("\r\n")) else {
            break;
        };
        out.parts += 1;
        rest = next;
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct MirrorKey {
    sent: usize,
    client: Client,
    accepted: Option<bool>,
    window: usize,
    received: usize,
    decoded: Decoded,
    reset: bool,
    responded: bool,
    pub(super) finished: bool,
    /// The mirror still counts against the pod's limit.
    holds_slot: bool,
    room: usize,
    pub(super) failure: Option<&'static str>,
    violated: bool,
}

impl MirrorKey {
    /// The target has everything the client has sent so far.
    fn waits_for_client(&self) -> bool {
        let caught_up = self.decoded.head && self.decoded.parts == self.sent;
        caught_up && self.client == Client::Sending
    }

    pub(super) fn is_delivered(&self) -> bool {
        self.finished && self.decoded.complete.is_some()
    }
}

impl fmt::Display for MirrorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "client {:?} after {} parts, target got {:?} (complete {:?}), finished {}, failure {:?}",
            self.client,
            self.sent,
            self.decoded.body,
            self.decoded.complete,
            self.finished,
            self.failure
        )
    }
}

pub(super) struct MirrorHarness {
    scenario: Mirroring,
    feed: Option<MirrorFeed>,
    room: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    failures: IntCounterVec,
    wire: SharedWire,
    sent: usize,
    client: Client,
    violated: bool,
    runtime: tokio::runtime::Runtime,
}

impl MirrorHarness {
    fn new(scenario: &Mirroring) -> Result<Self, Inconclusive> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(format!("no runtime: {e}")))?;
        // One counter per fixture, so replays do not see each other's failures.
        let failures = IntCounterVec::new(Opts::new("failures", "test"), &["service", "reason"])
            .map_err(|e| Inconclusive(e.to_string()))?;
        let addr = ([10, 0, 0, 1], 80).into();
        let target = MirrorTarget {
            service_namespace: Arc::from("ns"),
            service_name: Arc::from("m"),
            port: 80,
            numerator: 1,
            denominator: 1,
        };
        let mut snap = ProxySnapshot::default();
        snap.namespaced_lbs.insert(
            (Arc::from("ns"), Arc::from("m"), 80),
            Arc::new(Pool::new([addr])),
        );
        let metrics = crate::metrics::shared_metrics();
        let headers = HeaderMap::new();
        let mut mirror = select_mirrors(&[target], "PUT", "/", "h", &headers, &snap, metrics)
            .pop()
            .ok_or_else(|| Inconclusive("no mirror selected".into()))?;
        mirror.limits = Limits {
            connect: mirror.limits.connect,
            step: STEP,
            queued_bytes: scenario.queued_bytes(),
        };
        let framing = if scenario.sized {
            Framing::Length(scenario.body(scenario.parts.len()).len() as u64)
        } else {
            Framing::Chunked
        };
        let wire = SharedWire::default();
        let connecting = wire.clone();
        let connect = std::future::poll_fn(move |cx| {
            let mut wire = lock(&connecting);
            match wire.accepted {
                Some(true) => Poll::Ready(Ok(Socket(connecting.clone()))),
                Some(false) => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
                None => {
                    wire.wakers.push(cx.waker().clone());
                    Poll::Pending
                }
            }
        });
        let slots = Arc::new(Semaphore::new(1));
        let slot = Arc::clone(&slots)
            .try_acquire_owned()
            .map_err(|e| Inconclusive(e.to_string()))?;
        let target = {
            let _guard = runtime.enter();
            mirror.start(framing, connect, slot, &failures)
        };
        let harness = Self {
            scenario: scenario.clone(),
            room: Arc::clone(&target.room),
            feed: Some(MirrorFeed {
                targets: vec![target],
            }),
            slots,
            failures,
            wire,
            sent: 0,
            client: Client::Sending,
            violated: false,
            runtime,
        };
        harness.settle();
        Ok(harness)
    }

    /// Let the mirror run until it waits again. Yielding keeps the runtime
    /// busy, so the paused clock does not move by itself.
    fn settle(&self) {
        for waker in std::mem::take(&mut lock(&self.wire).wakers) {
            waker.wake();
        }
        self.runtime.block_on(async {
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
        });
    }

    fn failure_counts(&self) -> impl Iterator<Item = (&'static str, u64)> {
        REASONS
            .into_iter()
            .map(|reason| {
                (
                    reason,
                    self.failures.with_label_values(&["m", reason]).get(),
                )
            })
            .filter(|&(_, count)| count > 0)
    }

    fn key(&self) -> MirrorKey {
        let wire = lock(&self.wire);
        // The task owns the slot and the wire's other handle.
        let holds_slot = self.slots.available_permits() == 0;
        MirrorKey {
            sent: self.sent,
            client: self.client,
            accepted: wire.accepted,
            window: wire.window,
            received: wire.received.len(),
            decoded: decode(&self.scenario, &wire.received),
            reset: wire.reset,
            responded: wire.responded,
            finished: Arc::strong_count(&self.wire) == 1,
            holds_slot,
            room: self.room.available_permits(),
            failure: self.failure_counts().next().map(|(reason, _)| reason),
            violated: self.violated,
        }
    }

    fn apply(&mut self, step: MirrorStep) -> Effects {
        let before = self.key();
        let mut buffer = None;
        match step {
            MirrorStep::Part => {
                let text = self.scenario.parts[self.sent].as_bytes();
                let mut read = vec![0; READ_BUFFER];
                read[..text.len()].copy_from_slice(text);
                let part = Bytes::from(read).slice(..text.len());
                self.sent += 1;
                if let Some(feed) = &mut self.feed {
                    feed.data(&part);
                }
                buffer = Some(part);
            }
            MirrorStep::End => {
                let mut trailers = HeaderMap::new();
                if let Some((name, value)) = self.scenario.trailer {
                    trailers.insert(name, http::HeaderValue::from_static(value));
                }
                if let Some(mut feed) = self.feed.take() {
                    feed.end(Some(&trailers as &dyn RequestHeaders));
                }
                self.client = Client::Ended;
            }
            MirrorStep::Abort => {
                self.feed = None;
                self.client = Client::Aborted;
            }
            MirrorStep::Accept => lock(&self.wire).accepted = Some(true),
            MirrorStep::Refuse => lock(&self.wire).accepted = Some(false),
            MirrorStep::Read => lock(&self.wire).window = self.scenario.window,
            MirrorStep::Reset => lock(&self.wire).reset = true,
            MirrorStep::Respond => lock(&self.wire).responded = true,
            MirrorStep::Expire => self.runtime.block_on(tokio::time::advance(STEP)),
        }
        // Before the mirror runs, while the part is still queued.
        let retained = buffer.is_some_and(|part| !part.is_unique());
        self.settle();
        let mut effects = Effects::default();
        if retained {
            effects.violate("the queue keeps the read buffer".into());
            self.violated = true;
        }
        if let Some(violation) = self.violation(step, &before) {
            effects.violate(violation);
            self.violated = true;
        }
        effects
    }

    /// The rules of §4.3, checked after each step.
    fn violation(&self, step: MirrorStep, before: &MirrorKey) -> Option<String> {
        let now = self.key();
        let got = &now.decoded;
        if !self.scenario.body(self.sent).starts_with(&got.body) {
            return Some(format!("the target got {:?}", got.body));
        }
        if let Some(trailers) = &got.complete {
            let whole = self.scenario.body(self.scenario.parts.len());
            if got.body != whole {
                return Some(format!("{:?} passes for the whole body", got.body));
            }
            // The last byte completes a body of known length.
            if self.client != Client::Ended && !self.scenario.sized {
                return Some("an unfinished body passes for complete".into());
            }
            let promised = self.scenario.trailer.map(|(n, v)| format!("{n}: {v}"));
            if !self.scenario.sized && !trailers.iter().eq(promised.iter()) {
                return Some(format!("trailers {trailers:?}"));
            }
        }

        if now.finished == now.holds_slot {
            return Some(format!(
                "finished {}, holds a slot {}",
                now.finished, now.holds_slot
            ));
        }
        let failures: u64 = self.failure_counts().map(|(_, count)| count).sum();
        let incomplete = u64::from(now.finished && got.complete.is_none());
        if failures != incomplete {
            return Some(format!(
                "{failures} failures counted instead of {incomplete}"
            ));
        }

        let cost = |parts: &[&str]| parts.iter().map(|p| p.len() + OVERHEAD).sum::<usize>();
        let limit = self.scenario.queued_bytes();
        let queued = cost(&self.scenario.parts[got.parts.min(self.sent)..self.sent]);
        if !now.finished && queued > limit {
            return Some(format!("{queued} bytes queued, over {limit}"));
        }
        if now.responded && got.head && !now.finished {
            return Some("the mirror outlives its target".into());
        }
        // A new failure has the cause that this step supplied.
        if now.failure == before.failure {
            return None;
        }
        let justified = match now.failure {
            Some("connect") => step == MirrorStep::Refuse,
            Some("write") => step == MirrorStep::Reset || now.reset,
            Some("timeout") => step == MirrorStep::Expire && !before.waits_for_client(),
            Some("idle") => step == MirrorStep::Expire && before.waits_for_client(),
            Some("closed") => now.responded,
            Some("overflow") => step == MirrorStep::Part && queued > limit,
            Some("aborted") => self.client == Client::Aborted,
            _ => false,
        };
        (!justified).then(|| format!("cancelled with {:?} without cause", now.failure))
    }
}

impl World for Mirroring {
    type Harness = MirrorHarness;
    type Key = MirrorKey;
    type Step = MirrorStep;
    type Effects = Effects;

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
            "parts={} sized={} trailer={} queue={} window={}",
            self.parts.len(),
            self.sized,
            self.trailer.is_some(),
            self.queued_bytes(),
            self.window
        )
    }

    fn start(&self) -> Result<MirrorHarness, Inconclusive> {
        MirrorHarness::new(self)
    }

    fn key(harness: &MirrorHarness) -> MirrorKey {
        harness.key()
    }

    fn apply(harness: &mut MirrorHarness, step: &MirrorStep) -> Result<Effects, Inconclusive> {
        Ok(harness.apply(*step))
    }

    fn enabled(
        &self,
        _prefix: &[MirrorStep],
        key: &MirrorKey,
    ) -> Result<Vec<MirrorStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let mut steps = Vec::new();
        // The client does not know what became of the mirror.
        if key.client == Client::Sending {
            steps.push(if key.sent < self.parts.len() {
                MirrorStep::Part
            } else {
                MirrorStep::End
            });
            steps.push(MirrorStep::Abort);
        }
        if key.finished {
            return Ok(steps);
        }
        steps.push(MirrorStep::Expire);
        match key.accepted {
            None => steps.extend([MirrorStep::Accept, MirrorStep::Refuse]),
            Some(_) => {
                if key.window == 0 {
                    steps.push(MirrorStep::Read);
                }
                steps.push(MirrorStep::Reset);
                if !key.responded {
                    steps.push(MirrorStep::Respond);
                }
            }
        }
        Ok(steps)
    }

    fn is_system(step: &MirrorStep) -> bool {
        *step == MirrorStep::Expire
    }

    fn is_timer(step: &MirrorStep) -> bool {
        Self::is_system(step)
    }

    /// The mirror has ended, whatever the client and the target do.
    fn is_good(key: &MirrorKey) -> bool {
        key.finished
    }
}
