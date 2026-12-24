//! The L4 session world: the production [`copy_bidirectional_idle`] between two
//! scripted peers (MIP-0004 §4.4).
//!
//! The paused clock moves only in [`IdleStep::Tick`], by a third of the idle
//! timeout. After each event the harness compares the session with its own
//! account of when bytes last moved.
//!
//! [`copy_bidirectional_idle`]: crate::l4_proxy::copy_bidirectional_idle

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::l4_proxy::copy_bidirectional_idle;
use crate::l4_proxy::idle_tests::{Peer, Wire};

const TICK: Duration = Duration::from_secs(10);
const IDLE_TICKS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum End {
    Client,
    Backend,
}

impl End {
    fn other(self) -> Self {
        match self {
            Self::Client => Self::Backend,
            Self::Backend => Self::Client,
        }
    }
}

const ENDS: [End; 2] = [End::Client, End::Backend];

#[derive(Clone, Debug)]
pub(super) struct Idling {
    pub(super) name: &'static str,
    /// What the client and the backend send, part by part.
    pub(super) parts: [Vec<&'static str>; 2],
    /// How many bytes an end accepts each time it reads.
    pub(super) window: usize,
    /// The proxy's stream to the client buffers writes, like a TLS stream.
    pub(super) client_buffers: bool,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum IdleStep {
    /// This end sends its next part.
    Send(End),
    /// This end sends nothing more.
    Close(End),
    /// This end reads, which opens its window again.
    Read(End),
    /// This end lets the pending shutdown complete.
    Finish(End),
    Tick,
}

impl fmt::Display for IdleStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct EndKey {
    sent: usize,
    closed: bool,
    unread: usize,
    eof_read: bool,
    window: usize,
    buffered: usize,
    received: String,
    /// Bytes the other end has sent that this one has not received.
    owed: usize,
    shutting_down: bool,
    shut: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct IdleKey {
    ends: [EndKey; 2],
    /// Ticks since bytes last moved.
    age: u8,
    /// How far off the session's own deadline and its timers are. A timer does
    /// not move with each activity, so it may fire before the deadline.
    timers: [Duration; 2],
    pub(super) ended: Option<Result<(u64, u64), io::ErrorKind>>,
    violated: bool,
}

impl IdleKey {
    /// A session that ended while an end had not let its shutdown complete.
    pub(super) fn is_stalled_shutdown(&self) -> bool {
        self.ended == Some(Err(io::ErrorKind::TimedOut))
            && self.ends.iter().any(|end| end.shutting_down)
    }

    pub(super) fn is_stalled_write(&self) -> bool {
        self.ended == Some(Err(io::ErrorKind::TimedOut))
            && self.ends.iter().any(|end| end.window == 0 && end.owed > 0)
            && self.ends.iter().all(|end| !end.shutting_down)
    }
}

impl fmt::Display for IdleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [client, backend] = &self.ends;
        write!(
            f,
            "client got {:?} (shut {}), backend got {:?} (shut {}), idle for {} ticks, ended {:?}",
            client.received, client.shut, backend.received, backend.shut, self.age, self.ended
        )
    }
}

type Outcome = Arc<Mutex<Option<io::Result<(u64, u64)>>>>;

pub(super) struct IdleHarness {
    scenario: Idling,
    peers: [Peer; 2],
    sent: [usize; 2],
    /// All bytes that the proxy has read or written.
    moved: usize,
    age: u8,
    now: Instant,
    outcome: Outcome,
    violated: bool,
    runtime: tokio::runtime::Runtime,
}

impl IdleHarness {
    fn new(scenario: &Idling) -> Result<Self, Inconclusive> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(format!("no runtime: {e}")))?;
        let peers = ENDS.map(|end| {
            Peer::new(Wire {
                buffers: scenario.client_buffers && end == End::Client,
                ..Wire::default()
            })
        });
        let outcome = Outcome::default();
        let [client, backend] = [peers[0].proxy_end(), peers[1].proxy_end()];
        let ended = Arc::clone(&outcome);
        runtime.spawn(async move {
            let idle = TICK * u32::from(IDLE_TICKS);
            let result = copy_bidirectional_idle(client, backend, idle).await;
            *ended.lock().expect("no holder panics") = Some(result);
        });
        let now = runtime.block_on(async { Instant::now() });
        let harness = Self {
            scenario: scenario.clone(),
            peers,
            sent: [0; 2],
            moved: 0,
            age: 0,
            now,
            outcome,
            violated: false,
            runtime,
        };
        harness.settle()?;
        Ok(harness)
    }

    /// Let the session run until it waits. Yielding keeps the runtime busy, so
    /// the paused clock does not move by itself. Four yields are an empirical
    /// budget, not a proven bound: with one, the scenarios have the same graphs.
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

    fn sent_by(&self, end: End) -> String {
        self.scenario.parts[end as usize][..self.sent[end as usize]].concat()
    }

    fn moved(&self) -> usize {
        ENDS.map(|end| {
            let wire = self.peers[end as usize].wire();
            let read = self.sent_by(end).len() - wire.inbox.len();
            read + wire.received.len() + wire.buffered.len()
        })
        .iter()
        .sum()
    }

    fn key(&self) -> IdleKey {
        let ended = self.outcome.lock().expect("no holder panics");
        IdleKey {
            ends: ENDS.map(|end| {
                let wire = self.peers[end as usize].wire();
                EndKey {
                    sent: self.sent[end as usize],
                    closed: wire.eof,
                    unread: wire.inbox.len(),
                    eof_read: wire.eof_read,
                    window: wire.window,
                    buffered: wire.buffered.len(),
                    owed: self
                        .sent_by(end.other())
                        .len()
                        .saturating_sub(wire.received.len()),
                    received: String::from_utf8_lossy(&wire.received).into_owned(),
                    shutting_down: wire.shutting_down,
                    shut: wire.shut,
                }
            }),
            age: self.age,
            timers: if ended.is_some() {
                [Duration::ZERO; 2]
            } else {
                super::idle_deadlines().map(|at| at.saturating_duration_since(self.now))
            },
            ended: ended
                .as_ref()
                .map(|result| result.as_ref().copied().map_err(io::Error::kind)),
            violated: self.violated,
        }
    }

    fn apply(&mut self, step: IdleStep) -> Result<Effects, Inconclusive> {
        match step {
            IdleStep::Send(end) => {
                let part = self.scenario.parts[end as usize][self.sent[end as usize]];
                self.sent[end as usize] += 1;
                self.peers[end as usize].update(|wire| wire.inbox.extend(part.as_bytes()));
            }
            IdleStep::Close(end) => self.peers[end as usize].update(|wire| wire.eof = true),
            IdleStep::Read(end) => {
                let window = self.scenario.window;
                self.peers[end as usize].update(|wire| wire.window = window);
            }
            IdleStep::Finish(end) => self.peers[end as usize].update(|wire| wire.finishes = true),
            IdleStep::Tick => {
                self.runtime.block_on(tokio::time::advance(TICK));
                self.now += TICK;
                self.age += 1;
            }
        }
        self.settle()?;
        let moved = self.moved();
        if moved != self.moved {
            self.moved = moved;
            self.age = 0;
        }
        let mut effects = Effects::default();
        if let Some(violation) = self.violation() {
            effects.violate(violation);
            self.violated = true;
        }
        Ok(effects)
    }

    /// The rules of §4.4, checked after each step.
    fn violation(&self) -> Option<String> {
        let now = self.key();
        for end in ENDS {
            let got = &now.ends[end as usize];
            let sent = self.sent_by(end.other());
            if !sent.starts_with(&got.received) {
                return Some(format!("{end:?} got {:?} of {sent:?}", got.received));
            }
            if now.ended.is_none() && got.window > 0 && got.received != sent {
                return Some(format!(
                    "{end:?} reads, but got only {:?} of {sent:?}",
                    got.received
                ));
            }
        }
        let complete = now.ends.iter().all(|end| end.shut);
        let [from_client, from_backend] = ENDS.map(|end| self.sent_by(end).len() as u64);
        match &now.ended {
            None if complete => Some("open after both ends are shut".into()),
            None if now.age >= IDLE_TICKS => Some(format!("open after {} idle ticks", now.age)),
            None => None,
            Some(Ok(counts)) if complete && *counts == (from_client, from_backend) => None,
            Some(Ok(counts)) => Some(format!("a clean end after {counts:?} bytes")),
            Some(Err(io::ErrorKind::TimedOut)) if now.age >= IDLE_TICKS => self
                .peers
                .iter()
                .any(|peer| !peer.is_released())
                .then(|| "a connection outlives its session".into()),
            Some(Err(io::ErrorKind::TimedOut)) => {
                Some(format!("closed after {} idle ticks", now.age))
            }
            Some(Err(e)) => Some(format!("failed with {e}")),
        }
    }
}

impl World for Idling {
    type Harness = IdleHarness;
    type Key = IdleKey;
    type Step = IdleStep;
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
            "parts={}+{} window={} buffers={} idle_ticks={IDLE_TICKS}",
            self.parts[0].len(),
            self.parts[1].len(),
            self.window,
            self.client_buffers
        )
    }

    fn start(&self) -> Result<IdleHarness, Inconclusive> {
        IdleHarness::new(self)
    }

    fn key(harness: &IdleHarness) -> IdleKey {
        harness.key()
    }

    fn apply(harness: &mut IdleHarness, step: &IdleStep) -> Result<Effects, Inconclusive> {
        harness.apply(*step)
    }

    fn enabled(&self, _prefix: &[IdleStep], key: &IdleKey) -> Result<Vec<IdleStep>, Inconclusive> {
        if key.violated || key.ended.is_some() {
            return Ok(Vec::new());
        }
        let mut steps = vec![IdleStep::Tick];
        for end in ENDS {
            let state = &key.ends[end as usize];
            if !state.closed {
                if state.sent < self.parts[end as usize].len() {
                    steps.push(IdleStep::Send(end));
                }
                steps.push(IdleStep::Close(end));
            }
            if state.window == 0 {
                steps.push(IdleStep::Read(end));
            }
            if state.shutting_down {
                steps.push(IdleStep::Finish(end));
            }
        }
        Ok(steps)
    }

    fn is_system(step: &IdleStep) -> bool {
        *step == IdleStep::Tick
    }

    fn is_timer(step: &IdleStep) -> bool {
        Self::is_system(step)
    }

    /// Without events, every session ends.
    fn is_good(key: &IdleKey) -> bool {
        key.ended.is_some()
    }
}
