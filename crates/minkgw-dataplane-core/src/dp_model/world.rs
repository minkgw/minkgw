//! The listener world: scripted sockets, the bounded events and the search.
//!
//! A state is identified by its [`Key`] and reproduced by replaying its events
//! against a fresh [`Harness`], so nothing in the manager has to be cloneable.
//! Every replay is compared with the key it should reach.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use arc_swap::ArcSwap;
use minkgw_model_check::{CheckEdge, CheckGraph, CheckNode, EdgeRef};

use super::ManagerState;
use crate::l4_proxy::L4ConfigSlot;
use crate::listener_manager::tests::{Socket, config};
use crate::listener_manager::{ListenerBinder, ListenerManager, ListenerTask, Transport};

pub(super) type Sockets = BTreeSet<Socket>;

/// How many of each environment event may still happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Budget {
    pub(super) publish: u8,
    pub(super) fail: u8,
    pub(super) die: u8,
}

/// Ticks for which a socket stays in use after its task ends.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ReleaseDelay {
    pub(super) tcp: u8,
    pub(super) udp: u8,
}

impl ReleaseDelay {
    pub(super) fn both(ticks: u8) -> Self {
        Self {
            tcp: ticks,
            udp: ticks,
        }
    }

    fn of(self, (transport, _): Socket) -> u8 {
        match transport {
            Transport::Tcp => self.tcp,
            Transport::Udp => self.udp,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Scenario {
    pub(super) name: &'static str,
    /// A publication wants any subset of these.
    pub(super) sockets: Vec<Socket>,
    /// Events before the initial state. They spend no budget.
    pub(super) setup: Vec<Step>,
    pub(super) budget: Budget,
    pub(super) release_delay: ReleaseDelay,
    /// A search that needs more states is inconclusive.
    pub(super) max_states: usize,
}

/// One event. Everything but a tick without failures is the environment's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Step {
    /// Publish a new config wanting exactly these sockets.
    Publish(Sockets),
    /// The task serving this socket ends by itself.
    Die(Socket),
    /// One manager tick, in which the first bind of each of these free sockets
    /// fails.
    Tick { failing: Sockets },
}

impl Step {
    pub(super) fn publish(sockets: &[Socket]) -> Self {
        Self::Publish(sockets.iter().copied().collect())
    }

    pub(super) const fn tick() -> Self {
        Self::Tick {
            failing: Sockets::new(),
        }
    }

    pub(super) fn is_system(&self) -> bool {
        matches!(self, Self::Tick { failing } if failing.is_empty())
    }
}

pub(super) fn show<'a>(sockets: impl IntoIterator<Item = &'a Socket>) -> String {
    let names: Vec<String> = sockets
        .into_iter()
        .map(|(transport, port)| match transport {
            Transport::Tcp => format!("tcp:{port}"),
            Transport::Udp => format!("udp:{port}"),
        })
        .collect();
    format!("{{{}}}", names.join(", "))
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Publish(wanted) => write!(f, "publish {}", show(wanted)),
            Self::Die(socket) => write!(f, "task ends {}", show([socket])),
            Self::Tick { failing } if failing.is_empty() => write!(f, "tick"),
            Self::Tick { failing } => write!(f, "tick, bind fails {}", show(failing)),
        }
    }
}

/// What one event did to the sockets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Effects {
    pub(super) bound: Sockets,
    /// Binds refused because the previous socket was not released yet.
    pub(super) in_use: Sockets,
    /// Binds the environment made fail.
    pub(super) injected: Sockets,
    pub(super) aborted: Sockets,
    /// Old sockets the OS released at the end of the tick.
    pub(super) released: Sockets,
    /// Wanted sockets a tick left unbound although nothing prevented the bind.
    pub(super) missed: Sockets,
    /// The first step the manager must never take.
    pub(super) violation: Option<String>,
}

impl Effects {
    /// Whether the manager bound, tried to bind or aborted anything, none of
    /// which may repeat for ever at rest.
    pub(super) fn touches_sockets(&self) -> bool {
        [&self.bound, &self.in_use, &self.injected, &self.aborted]
            .iter()
            .any(|sockets| !sockets.is_empty())
    }

    fn violate(&mut self, violation: String) {
        self.violation.get_or_insert(violation);
    }
}

/// The modelled OS side: which sockets exist, whoever tracks them.
#[derive(Default)]
struct Os {
    /// The task that owns each live socket.
    live: BTreeMap<Socket, u32>,
    /// Ticks until the OS releases the socket of an ended task.
    held: BTreeMap<Socket, u8>,
    next_task: u32,
    release_delay: ReleaseDelay,
    /// The scenario's own expectation, never derived from the config.
    wanted: Sockets,
    failing: Sockets,
    effects: Effects,
}

impl Os {
    fn end_task(&mut self, socket: Socket) {
        self.live.remove(&socket);
        let ticks = self.release_delay.of(socket);
        if ticks > 0 {
            self.held.insert(socket, ticks);
        }
    }

    fn bind(&mut self, socket: Socket) -> Option<u32> {
        if !self.wanted.contains(&socket) {
            self.effects
                .violate(format!("bind of unwanted {}", show([&socket])));
        }
        if self.live.contains_key(&socket) {
            self.effects
                .violate(format!("second bind of live {}", show([&socket])));
            return None;
        }
        if self.held.contains_key(&socket) {
            self.effects.in_use.insert(socket);
            return None;
        }
        if self.failing.remove(&socket) {
            self.effects.injected.insert(socket);
            return None;
        }
        self.next_task += 1;
        self.live.insert(socket, self.next_task);
        self.effects.bound.insert(socket);
        Some(self.next_task)
    }

    fn live(&self) -> Sockets {
        self.live.keys().copied().collect()
    }
}

#[derive(Clone, Default)]
struct SharedOs(Arc<Mutex<Os>>);

impl SharedOs {
    fn lock(&self) -> MutexGuard<'_, Os> {
        self.0.lock().expect("the model is single-threaded")
    }
}

struct ModelTask {
    os: SharedOs,
    socket: Socket,
    id: u32,
}

impl ListenerTask for ModelTask {
    fn is_finished(&self) -> bool {
        self.os.lock().live.get(&self.socket) != Some(&self.id)
    }

    fn abort(&self) {
        if self.is_finished() {
            return;
        }
        let mut os = self.os.lock();
        if os.wanted.contains(&self.socket) {
            os.effects
                .violate(format!("abort of wanted {}", show([&self.socket])));
        }
        os.effects.aborted.insert(self.socket);
        os.end_task(self.socket);
    }
}

impl ListenerBinder for SharedOs {
    type Task = ModelTask;

    async fn bind(&mut self, transport: Transport, port: u16) -> std::io::Result<ModelTask> {
        let socket = (transport, port);
        let id = self
            .lock()
            .bind(socket)
            .ok_or(std::io::ErrorKind::AddrInUse)?;
        Ok(ModelTask {
            os: self.clone(),
            socket,
            id,
        })
    }
}

/// Everything that can influence what happens next. The published config is a
/// function of `wanted`; its identity is part of [`ManagerState::applied`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Key {
    pub(super) wanted: Sockets,
    pub(super) manager: ManagerState,
    pub(super) live: Sockets,
    pub(super) held: BTreeMap<Socket, u8>,
    pub(super) budget: Budget,
}

impl Key {
    /// The wanted sockets are live and no old one is awaiting release.
    pub(super) fn is_good(&self) -> bool {
        self.live == self.wanted && self.held.is_empty()
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected live {}, observed live {}, awaiting release {}",
            show(&self.wanted),
            show(&self.live),
            show(self.held.keys())
        )
    }
}

/// The search ended without covering its declared bounds.
#[derive(Debug)]
pub(super) struct Inconclusive(String);

impl fmt::Display for Inconclusive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "INCONCLUSIVE: {}", self.0)
    }
}

pub(super) struct Harness {
    slot: L4ConfigSlot,
    manager: ListenerManager<ModelTask>,
    os: SharedOs,
    budget: Budget,
}

impl Harness {
    pub(super) fn new(scenario: &Scenario) -> Result<Self, Inconclusive> {
        let os = SharedOs::default();
        os.lock().release_delay = scenario.release_delay;
        let mut harness = Self {
            slot: Arc::new(ArcSwap::from_pointee(config([]))),
            manager: ListenerManager::new(),
            os,
            budget: scenario.budget,
        };
        for step in &scenario.setup {
            harness.apply(step)?;
        }
        harness.budget = scenario.budget;
        Ok(harness)
    }

    /// A fresh harness taken through `steps`, which must end in `expected`.
    pub(super) fn replay(
        scenario: &Scenario,
        steps: &[Step],
        expected: &Key,
    ) -> Result<Self, Inconclusive> {
        let mut harness = Self::new(scenario)?;
        for step in steps {
            harness.apply(step)?;
        }
        let observed = harness.key();
        if observed != *expected {
            return Err(Inconclusive(format!(
                "divergent replay of {steps:?}: expected {expected:?}, observed {observed:?}"
            )));
        }
        Ok(harness)
    }

    pub(super) fn key(&self) -> Key {
        let os = self.os.lock();
        let (wanted, live, held) = (os.wanted.clone(), os.live(), os.held.clone());
        // The manager asks the tasks, which lock the OS themselves.
        drop(os);
        Key {
            wanted,
            manager: self.manager.model_state(&self.slot),
            live,
            held,
            budget: self.budget,
        }
    }

    pub(super) fn apply(&mut self, step: &Step) -> Result<Effects, Inconclusive> {
        self.os.lock().effects = Effects::default();
        match step {
            Step::Publish(wanted) => {
                self.budget.publish = self.budget.publish.saturating_sub(1);
                self.slot.store(Arc::new(config(wanted)));
                self.os.lock().wanted = wanted.clone();
            }
            Step::Die(socket) => {
                self.budget.die = self.budget.die.saturating_sub(1);
                self.os.lock().end_task(*socket);
            }
            Step::Tick { failing } => {
                let spent = u8::try_from(failing.len()).unwrap_or(u8::MAX);
                self.budget.fail = self.budget.fail.saturating_sub(spent);
                self.tick(failing)?;
            }
        }
        Ok(std::mem::take(&mut self.os.lock().effects))
    }

    fn tick(&mut self, failing: &Sockets) -> Result<(), Inconclusive> {
        let held_before = {
            let mut os = self.os.lock();
            os.failing = failing.clone();
            os.held.clone()
        };
        let poll = pin!(self.manager.tick(&self.slot, &mut self.os))
            .poll(&mut Context::from_waker(Waker::noop()));
        if poll != Poll::Ready(()) {
            return Err(Inconclusive("a tick suspended on a scripted bind".into()));
        }

        let mut guard = self.os.lock();
        let os = &mut *guard;
        if !os.failing.is_empty() {
            return Err(Inconclusive(format!(
                "divergent replay: no bind of {} to fail",
                show(&os.failing)
            )));
        }
        os.effects.missed = os
            .wanted
            .iter()
            .filter(|s| {
                !os.live.contains_key(*s)
                    && !os.held.contains_key(*s)
                    && !os.effects.injected.contains(*s)
            })
            .copied()
            .collect();
        for (socket, ticks) in held_before {
            if ticks > 1 {
                os.held.insert(socket, ticks - 1);
            } else {
                os.held.remove(&socket);
                os.effects.released.insert(socket);
            }
        }
        Ok(())
    }
}

/// Every non-empty subset of `items` with at most `max` members, and the empty
/// one, in a fixed order.
fn subsets(items: impl IntoIterator<Item = Socket>, max: usize) -> Vec<Sockets> {
    let mut out = vec![Sockets::new()];
    for item in items {
        for i in 0..out.len() {
            if out[i].len() < max {
                let mut larger = out[i].clone();
                larger.insert(item);
                out.push(larger);
            }
        }
    }
    out
}

pub(super) struct Transition {
    pub(super) step: Step,
    pub(super) effects: Effects,
    pub(super) to: Key,
}

/// Run every event enabled in the state that `prefix` reaches.
pub(super) fn successors(
    scenario: &Scenario,
    prefix: &[Step],
    key: &Key,
) -> Result<Vec<Transition>, Inconclusive> {
    let run = |step: Step| -> Result<Transition, Inconclusive> {
        let mut harness = Harness::replay(scenario, prefix, key)?;
        let effects = harness.apply(&step)?;
        let to = harness.key();
        Ok(Transition { step, effects, to })
    };
    let tick = run(Step::tick())?;

    let mut steps = Vec::new();
    if key.budget.publish > 0 {
        let wanted = subsets(scenario.sockets.iter().copied(), scenario.sockets.len());
        steps.extend(wanted.into_iter().map(Step::Publish));
    }
    if key.budget.die > 0 {
        steps.extend(key.live.iter().copied().map(Step::Die));
    }
    // An external failure needs a bind that would succeed without it.
    let failures = subsets(
        tick.effects.bound.iter().copied(),
        usize::from(key.budget.fail),
    );
    steps.extend(
        failures
            .into_iter()
            .filter(|failing| !failing.is_empty())
            .map(|failing| Step::Tick { failing }),
    );

    let mut out = steps.into_iter().map(run).collect::<Result<Vec<_>, _>>()?;
    out.push(tick);
    Ok(out)
}

/// The complete reachable graph. Node `n` is in the state `keys[n]`, and
/// `steps[n][i]` is the event of its edge `i`.
pub(super) struct Exploration {
    pub(super) graph: CheckGraph<Effects>,
    pub(super) keys: Vec<Key>,
    pub(super) steps: Vec<Vec<Step>>,
}

impl Exploration {
    pub(super) fn edge_count(&self) -> usize {
        self.steps.iter().map(Vec::len).sum()
    }

    /// Every edge, with its source and target.
    pub(super) fn edges(&self) -> impl Iterator<Item = (&Key, &Step, &Effects, &Key)> {
        self.graph
            .nodes
            .iter()
            .enumerate()
            .flat_map(move |(n, node)| {
                node.edges
                    .iter()
                    .zip(&self.steps[n])
                    .map(move |(e, step)| (&self.keys[n], step, &e.effect, &self.keys[e.to]))
            })
    }

    pub(super) fn steps_of(&self, edges: &[EdgeRef]) -> Vec<Step> {
        edges
            .iter()
            .map(|&(node, index)| self.steps[node][index].clone())
            .collect()
    }
}

/// Breadth-first search of the whole scenario, without reductions. Effects are
/// recorded on every edge, including those that lead to a known state.
pub(super) fn explore(scenario: &Scenario) -> Result<Exploration, Inconclusive> {
    let initial = Harness::new(scenario)?.key();
    let mut ids = HashMap::from([(initial.clone(), 0)]);
    let mut out = Exploration {
        graph: CheckGraph { nodes: Vec::new() },
        keys: vec![initial],
        steps: Vec::new(),
    };
    let mut prefixes: Vec<Vec<Step>> = vec![Vec::new()];
    let mut current = 0;
    while current < out.keys.len() {
        // Each node is expanded once, so its prefix is not needed again.
        let prefix = std::mem::take(&mut prefixes[current]);
        let mut node = CheckNode::default();
        let mut steps = Vec::new();
        for Transition { step, effects, to } in successors(scenario, &prefix, &out.keys[current])? {
            let next = out.keys.len();
            let to = match ids.entry(to) {
                Entry::Occupied(known) => *known.get(),
                Entry::Vacant(new) => {
                    if next >= scenario.max_states {
                        return Err(Inconclusive(format!(
                            "{} needs more than {} states",
                            scenario.name, scenario.max_states
                        )));
                    }
                    out.keys.push(new.key().clone());
                    prefixes.push(prefix.iter().chain([&step]).cloned().collect());
                    *new.insert(next)
                }
            };
            node.edges.push(CheckEdge {
                is_system: step.is_system(),
                is_timer: matches!(step, Step::Tick { .. }),
                effect: effects,
                label: step.to_string(),
                to,
            });
            steps.push(step);
        }
        out.graph.nodes.push(node);
        out.steps.push(steps);
        current += 1;
    }
    Ok(out)
}
