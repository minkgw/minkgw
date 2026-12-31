//! The accept world: the production [`accept_until_drained`] over a scripted
//! listening socket whose process can run out of files (MIP-0004 §4.7).
//!
//! The paused clock moves only in [`AcceptStep::Tick`], by half of the pause
//! after a failed accept. The harness keeps its own account of when the loop
//! last failed for want of a file.
//!
//! [`accept_until_drained`]: crate::l4_proxy::accept_until_drained

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::time::Instant;

use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::drain::Drain;
use crate::l4_proxy::{ACCEPT_RETRY_DELAY, accept_until_drained};

const PAUSE_TICKS: u32 = 2;
const EMFILE: i32 = 24;

#[derive(Clone, Copy, Debug)]
pub(super) struct Accepting {
    pub(super) name: &'static str,
    pub(super) connections: usize,
    /// How often files run out or become free again.
    pub(super) changes: usize,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum AcceptStep {
    /// A client connects.
    Connect,
    /// A client connects and closes the connection before it is accepted.
    ConnectAndReset,
    /// The process has no file left.
    RunOut,
    /// It has files again.
    Free,
    Drain,
    Tick,
}

impl fmt::Display for AcceptStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A connection in the queue, by the number of its client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Waiting {
    client: usize,
    reset: bool,
}

/// The listening socket as the kernel and tokio present it.
#[derive(Default)]
struct Socket {
    queue: VecDeque<Waiting>,
    no_files: bool,
    /// Tokio asks the kernel only after an event, and until the queue was empty.
    ready: bool,
    /// The instants at which an accept failed for want of a file.
    failures: Vec<Instant>,
    waker: Option<Waker>,
}

impl Socket {
    /// The kernel reserves the file first. At the limit an accept fails even
    /// if nobody waits.
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(usize, Peer)>> {
        let now = Instant::now();
        // A loop that asks again and again would never yield.
        let spins = self.failures.iter().rev().take_while(|at| **at == now);
        if self.ready && spins.count() < 2 {
            if self.no_files {
                self.failures.push(now);
                return Poll::Ready(Err(io::Error::from_raw_os_error(EMFILE)));
            }
            if let Some(Waiting { client, reset }) = self.queue.pop_front() {
                return Poll::Ready(if reset {
                    Err(io::ErrorKind::ConnectionAborted.into())
                } else {
                    Ok((client, ([127, 0, 0, 1], 9).into()))
                });
            }
            self.ready = false;
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

type Peer = std::net::SocketAddr;

pub(super) struct AcceptHarness {
    socket: Arc<Mutex<Socket>>,
    served: Arc<Mutex<Vec<usize>>>,
    /// The clients that must be served, in this order.
    expected: Vec<usize>,
    clients: usize,
    changes: usize,
    drain: Drain,
    task: tokio::task::JoinHandle<()>,
    now: Instant,
    violated: bool,
    runtime: tokio::runtime::Runtime,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct AcceptKey {
    queue: Vec<Waiting>,
    no_files: bool,
    ready: bool,
    clients: usize,
    changes: usize,
    /// How long the loop must still leave the socket alone.
    pause: Duration,
    draining: bool,
    ended: bool,
    violated: bool,
}

impl fmt::Display for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of {} clients wait, no files: {}, pause: {:?}, draining: {}, ended: {}",
            self.queue.len(),
            self.clients,
            self.no_files,
            self.pause,
            self.draining,
            self.ended
        )
    }
}

impl AcceptKey {
    pub(super) fn is_paused(&self) -> bool {
        !self.pause.is_zero()
    }

    pub(super) fn ended_in_a_pause(&self) -> bool {
        self.ended && self.is_paused()
    }
}

impl AcceptHarness {
    fn new() -> Result<Self, Inconclusive> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(format!("no runtime: {e}")))?;
        let (socket, served) = (Arc::<Mutex<Socket>>::default(), Arc::default());
        let drain = Drain::default();
        let task = runtime.spawn({
            let (socket, served, drain) = (Arc::clone(&socket), Arc::clone(&served), drain.clone());
            async move {
                let accept = || poll_fn(|cx| socket.lock().unwrap().poll_accept(cx));
                let serve = |client, _| {
                    let served: &Mutex<Vec<usize>> = &served;
                    served.lock().unwrap().push(client);
                };
                accept_until_drained(443, &drain, accept, serve).await;
            }
        });
        let harness = Self {
            socket,
            served,
            expected: Vec::new(),
            clients: 0,
            changes: 0,
            drain,
            task,
            now: runtime.block_on(async { Instant::now() }),
            violated: false,
            runtime,
        };
        harness.settle()?;
        Ok(harness)
    }

    fn socket(&self) -> MutexGuard<'_, Socket> {
        self.socket.lock().expect("no holder panics")
    }

    /// Let the loop run until it waits. Yielding keeps the runtime busy, so the
    /// paused clock does not move by itself.
    fn settle(&self) -> Result<(), Inconclusive> {
        let now = self.runtime.block_on(async {
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            Instant::now()
        });
        if now == self.now {
            Ok(())
        } else {
            Err(Inconclusive("the clock moved by itself".into()))
        }
    }

    /// The rest of the pause that the last failure calls for.
    fn pause(&self) -> Duration {
        let last = self.socket().failures.last().copied();
        last.map_or(Duration::ZERO, |at| {
            (at + ACCEPT_RETRY_DELAY).saturating_duration_since(self.now)
        })
    }

    fn key(&self) -> AcceptKey {
        let pause = self.pause();
        let socket = self.socket();
        AcceptKey {
            queue: socket.queue.iter().copied().collect(),
            no_files: socket.no_files,
            ready: socket.ready,
            clients: self.clients,
            changes: self.changes,
            pause,
            draining: self.drain.is_started(),
            ended: self.task.is_finished(),
            violated: self.violated,
        }
    }

    fn connect(&mut self, reset: bool) {
        let client = self.clients;
        self.clients += 1;
        let mut socket = self.socket();
        socket.queue.push_back(Waiting { client, reset });
        socket.ready = true;
        let waker = socket.waker.take();
        drop(socket);
        if let Some(waker) = waker {
            waker.wake();
        }
        if !reset {
            self.expected.push(client);
        }
    }

    fn apply(&mut self, step: AcceptStep) -> Result<Effects, Inconclusive> {
        match step {
            AcceptStep::Connect => self.connect(false),
            AcceptStep::ConnectAndReset => self.connect(true),
            AcceptStep::RunOut | AcceptStep::Free => {
                self.changes += 1;
                self.socket().no_files = step == AcceptStep::RunOut;
            }
            AcceptStep::Drain => self.drain.start(),
            AcceptStep::Tick => {
                let tick = ACCEPT_RETRY_DELAY / PAUSE_TICKS;
                self.runtime.block_on(tokio::time::advance(tick));
                self.now += tick;
            }
        }
        self.settle()?;
        let mut effects = Effects::default();
        if let Some(violation) = self.violation() {
            effects.violate(violation);
            self.violated = true;
        }
        Ok(effects)
    }

    /// The rules of §4.7, checked after each step.
    fn violation(&self) -> Option<String> {
        let key = self.key();
        if key.ended != key.draining {
            return Some(format!("draining: {}, ended: {}", key.draining, key.ended));
        }
        let served = self.served.lock().expect("no holder panics");
        let socket = self.socket();
        // Everyone is served or still waits, and nobody is overtaken.
        let waiting = socket.queue.iter().filter(|w| !w.reset).map(|w| w.client);
        let waiting: Vec<_> = waiting.collect();
        if [&served[..], &waiting].concat() != self.expected {
            let of = &self.expected;
            return Some(format!("served {served:?} of {of:?}, {waiting:?} wait"));
        }
        if let [.., before, last] = socket.failures[..]
            && last - before < ACCEPT_RETRY_DELAY
        {
            return Some(format!("asked again after {:?}", last - before));
        }
        let waits = socket.queue.len();
        let can_accept = !key.ended && !key.no_files && !key.is_paused();
        (can_accept && waits > 0).then(|| format!("{waits} wait, although files are free"))
    }
}

impl World for Accepting {
    type Harness = AcceptHarness;
    type Key = AcceptKey;
    type Step = AcceptStep;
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
            "connections={} changes={} pause_ticks={PAUSE_TICKS}",
            self.connections, self.changes
        )
    }

    fn start(&self) -> Result<AcceptHarness, Inconclusive> {
        AcceptHarness::new()
    }

    fn key(harness: &AcceptHarness) -> AcceptKey {
        harness.key()
    }

    fn apply(harness: &mut AcceptHarness, step: &AcceptStep) -> Result<Effects, Inconclusive> {
        harness.apply(*step)
    }

    fn enabled(
        &self,
        _prefix: &[AcceptStep],
        key: &AcceptKey,
    ) -> Result<Vec<AcceptStep>, Inconclusive> {
        if key.violated || key.ended {
            return Ok(Vec::new());
        }
        let mut steps = vec![AcceptStep::Tick, AcceptStep::Drain];
        if key.clients < self.connections {
            steps.extend([AcceptStep::Connect, AcceptStep::ConnectAndReset]);
        }
        if key.changes < self.changes {
            steps.push(if key.no_files {
                AcceptStep::Free
            } else {
                AcceptStep::RunOut
            });
        }
        Ok(steps)
    }

    fn is_system(step: &AcceptStep) -> bool {
        *step == AcceptStep::Tick
    }

    fn is_timer(step: &AcceptStep) -> bool {
        Self::is_system(step)
    }

    /// Without events, every client is served if there are files.
    fn is_good(key: &AcceptKey) -> bool {
        key.ended || key.no_files || key.queue.is_empty()
    }
}
