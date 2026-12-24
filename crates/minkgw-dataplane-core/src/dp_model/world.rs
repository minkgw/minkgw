//! The listener world: scripted sockets and the bounded events.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use arc_swap::ArcSwap;

use super::ManagerState;
use super::explore::{Inconclusive, World, replay};
use super::startup::ReceiverEvent;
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
    /// What the config receiver and the startup gate did.
    pub(super) receiver: Vec<ReceiverEvent>,
    /// The first thing the dataplane must never do.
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

    pub(super) fn violate(&mut self, violation: String) {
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
    pub(super) listeners: ListenersKey,
    pub(super) budget: Budget,
}

impl ListenersKey {
    /// The wanted sockets are live and no old one is awaiting release.
    pub(super) fn is_good(&self) -> bool {
        self.live == self.wanted && self.held.is_empty()
    }
}

impl fmt::Display for ListenersKey {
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

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.listeners.fmt(f)
    }
}

/// The production manager over the modelled OS, on one config slot.
pub(super) struct Listeners {
    manager: ListenerManager<ModelTask>,
    os: SharedOs,
}

/// The listener part of a state key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct ListenersKey {
    pub(super) wanted: Sockets,
    pub(super) manager: ManagerState,
    pub(super) live: Sockets,
    pub(super) held: BTreeMap<Socket, u8>,
}

impl Listeners {
    pub(super) fn new(release_delay: ReleaseDelay) -> Self {
        let os = SharedOs::default();
        os.lock().release_delay = release_delay;
        Self {
            manager: ListenerManager::new(),
            os,
        }
    }

    pub(super) fn key(&self, slot: &L4ConfigSlot) -> ListenersKey {
        let os = self.os.lock();
        let (wanted, live, held) = (os.wanted.clone(), os.live(), os.held.clone());
        // The manager asks the tasks, which lock the OS themselves.
        drop(os);
        ListenersKey {
            wanted,
            manager: self.manager.model_state(slot),
            live,
            held,
        }
    }

    /// The sockets the scenario expects from now on.
    pub(super) fn want(&mut self, wanted: Sockets) {
        self.os.lock().wanted = wanted;
    }

    pub(super) fn end_task(&mut self, socket: Socket) {
        self.os.lock().end_task(socket);
    }

    pub(super) fn take_effects(&mut self) -> Effects {
        std::mem::take(&mut self.os.lock().effects)
    }

    /// One manager tick, in which the first bind of each of `failing` fails.
    pub(super) fn tick(
        &mut self,
        slot: &L4ConfigSlot,
        failing: &Sockets,
    ) -> Result<(), Inconclusive> {
        let held_before = {
            let mut os = self.os.lock();
            os.failing = failing.clone();
            os.held.clone()
        };
        let poll = pin!(self.manager.tick(slot, &mut self.os))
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

pub(super) struct Harness {
    slot: L4ConfigSlot,
    listeners: Listeners,
    budget: Budget,
}

impl World for Scenario {
    type Harness = Harness;
    type Key = Key;
    type Step = Step;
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
        let sockets = self.sockets.len();
        format!(
            "sockets={sockets} {:?} {:?}",
            self.budget, self.release_delay
        )
    }

    fn start(&self) -> Result<Harness, Inconclusive> {
        let mut harness = Harness {
            slot: Arc::new(ArcSwap::from_pointee(config([]))),
            listeners: Listeners::new(self.release_delay),
            budget: self.budget,
        };
        for step in &self.setup {
            harness.apply(step)?;
        }
        harness.budget = self.budget;
        Ok(harness)
    }

    fn key(harness: &Harness) -> Key {
        harness.key()
    }

    fn apply(harness: &mut Harness, step: &Step) -> Result<Effects, Inconclusive> {
        harness.apply(step)
    }

    fn enabled(&self, prefix: &[Step], key: &Key) -> Result<Vec<Step>, Inconclusive> {
        let mut steps = Vec::new();
        if key.budget.publish > 0 {
            let wanted = subsets(self.sockets.iter().copied(), self.sockets.len());
            steps.extend(wanted.into_iter().map(Step::Publish));
        }
        if key.budget.die > 0 {
            steps.extend(key.listeners.live.iter().copied().map(Step::Die));
        }
        steps.extend(
            tick_choices(self, prefix, key, Step::tick(), key.budget.fail)?
                .into_iter()
                .map(|failing| Step::Tick { failing }),
        );
        Ok(steps)
    }

    fn is_system(step: &Step) -> bool {
        step.is_system()
    }

    fn is_timer(step: &Step) -> bool {
        matches!(step, Step::Tick { .. })
    }

    fn is_good(key: &Key) -> bool {
        key.listeners.is_good()
    }
}

/// The sets of binds that may fail in the tick `tick`, ending with none. An
/// external failure needs a bind that would succeed without it.
pub(super) fn tick_choices<W: World<Effects = Effects>>(
    world: &W,
    prefix: &[W::Step],
    key: &W::Key,
    tick: W::Step,
    max_failures: u8,
) -> Result<Vec<Sockets>, Inconclusive> {
    let bound = if max_failures == 0 {
        Sockets::new()
    } else {
        W::apply(&mut replay(world, prefix, key)?, &tick)?.bound
    };
    let mut choices = subsets(bound, usize::from(max_failures));
    choices.rotate_left(1);
    Ok(choices)
}

impl Harness {
    pub(super) fn key(&self) -> Key {
        Key {
            listeners: self.listeners.key(&self.slot),
            budget: self.budget,
        }
    }

    pub(super) fn apply(&mut self, step: &Step) -> Result<Effects, Inconclusive> {
        self.listeners.take_effects();
        match step {
            Step::Publish(wanted) => {
                self.budget.publish = self.budget.publish.saturating_sub(1);
                self.slot.store(Arc::new(config(wanted)));
                self.listeners.want(wanted.clone());
            }
            Step::Die(socket) => {
                self.budget.die = self.budget.die.saturating_sub(1);
                self.listeners.end_task(*socket);
            }
            Step::Tick { failing } => {
                let spent = u8::try_from(failing.len()).unwrap_or(u8::MAX);
                self.budget.fail = self.budget.fail.saturating_sub(spent);
                self.listeners.tick(&self.slot, failing)?;
            }
        }
        Ok(self.listeners.take_effects())
    }
}

/// Every non-empty subset of `items` with at most `max` members, and the empty
/// one, in a fixed order.
pub(super) fn subsets(items: impl IntoIterator<Item = Socket>, max: usize) -> Vec<Sockets> {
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
