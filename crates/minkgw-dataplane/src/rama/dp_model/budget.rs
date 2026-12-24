//! The idle budget world: workers that return connections to the HTTP/1 pool,
//! in every order of their steps, while others are taken or swept (MIP-0004
//! §5.1).
//!
//! Each worker is an OS thread in the production `Pool::put` that stops after
//! it has reserved a place and after it has evicted a connection. One step runs
//! one worker to its next stop. The clock stands still, so the scenario decides
//! which connections have expired.

use std::collections::BTreeMap;
use std::fmt;

use minkgw_model_check::race::{Progress, Stepped};
use minkgw_model_check::search::{Inconclusive, World};
use tokio::runtime::{Builder, Runtime};

use super::super::client::BudgetProbe;
use super::{Mutation, Seen};

const EVICTED: &str = "evicted";
const ADMITTED: &str = "admitted";

#[derive(Clone, Debug)]
pub(super) struct Returning {
    pub(super) name: &'static str,
    /// Places left in the budget, all of them of the target on port 9003.
    pub(super) free: usize,
    /// Expired connections of the target on port 9000.
    pub(super) expired: usize,
    /// The ports to which connections return, and from which they are taken.
    pub(super) ports: &'static [u16],
    pub(super) workers: usize,
    pub(super) returns: usize,
    pub(super) takes: usize,
    pub(super) sweeps: usize,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum BudgetStep {
    /// A worker returns a connection to the target on this port.
    Return(u16),
    /// This one of the busy workers goes on to its next checkpoint.
    Go(usize),
    /// A request takes an idle connection.
    Take(u16),
    /// The expired connections are dropped.
    Sweep,
}

impl fmt::Display for BudgetStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// How far a worker has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Stage {
    port: u16,
    evictions: usize,
    pub(super) admitted: bool,
}

pub(super) struct BudgetHarness {
    // First, so that the workers end before their runtime does.
    busy: Vec<(Stage, Stepped<()>)>,
    probe: BudgetProbe,
    returns: usize,
    takes: usize,
    sweeps: usize,
    violated: bool,
    runtime: Runtime,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct BudgetKey {
    reserved: usize,
    /// By port: expired, from the start, and returned since.
    pub(super) idle: BTreeMap<u16, [usize; 3]>,
    pub(super) busy: Vec<Stage>,
    returns: usize,
    takes: usize,
    sweeps: usize,
    violated: bool,
}

impl fmt::Display for BudgetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} places taken, idle {:?}, busy {:?}",
            self.reserved, self.idle, self.busy
        )
    }
}

impl BudgetHarness {
    fn begin(&mut self, port: u16) -> Result<String, String> {
        self.returns += 1;
        let mut stops = vec![EVICTED; BudgetProbe::EVICTIONS];
        stops.push(ADMITTED);
        let handle = self.runtime.handle().clone();
        let mutation = Mutation::active();
        let probe = self.probe.clone();
        let worker = Stepped::new(stops, move || {
            // The pool reads the paused clock.
            let _entered = handle.enter();
            match mutation {
                Some(mutation) => mutation.during(|| probe.put(port)),
                None => probe.put(port),
            }
        });
        let stage = Stage {
            port,
            evictions: 0,
            admitted: false,
        };
        self.busy.push((stage, worker));
        self.go(self.busy.len() - 1)
    }

    fn go(&mut self, index: usize) -> Result<String, String> {
        // A return decides in its last step, during which nothing else runs.
        let (reserved, idle) = (self.probe.reserved(), self.idle_at(index));
        let (stage, worker) = &mut self.busy[index];
        let port = stage.port;
        match worker.step() {
            Progress::At(EVICTED) => {
                stage.evictions += 1;
                return Ok(format!("{port} evicted"));
            }
            Progress::At(_) => {
                stage.admitted = true;
                return Ok(format!("{port} admitted"));
            }
            Progress::Done(()) => {}
        }
        let inserted = self.idle_at(index) > idle;
        let (stage, _) = self.busy.remove(index);
        let full = idle == BudgetProbe::PER_TARGET;
        let lost = reserved == BudgetProbe::BUDGET && stage.evictions == BudgetProbe::EVICTIONS;
        let fits = !full && (stage.admitted || !lost);
        if inserted != fits {
            return Err(format!("{port} was inserted: {inserted}, but fits: {fits}"));
        }
        let end = match (inserted, full) {
            (true, _) => "returned",
            (false, true) => "rejected",
            (false, false) => "crowded-out",
        };
        Ok(format!("{port} {end}"))
    }

    /// The idle connections of the target to which this worker returns one.
    fn idle_at(&self, index: usize) -> usize {
        let port = self.busy[index].0.port;
        self.probe.idle().get(&port).map_or(0, |n| n.iter().sum())
    }

    /// The places cover the idle connections, and nobody else but the workers
    /// that hold one.
    fn check(&self) -> Result<(), String> {
        let shards = self.probe.idle();
        let idle: usize = shards.values().flatten().sum();
        let reserved = self.probe.reserved();
        let holding = self.busy.iter().filter(|(stage, _)| stage.admitted).count();
        if idle > BudgetProbe::BUDGET || reserved > BudgetProbe::BUDGET {
            return Err(format!("{idle} idle connections with {reserved} places"));
        }
        if !(idle..=idle + holding).contains(&reserved) {
            return Err(format!(
                "{reserved} places for {idle} idle connections and {holding} workers"
            ));
        }
        let mut sizes = shards.values().map(|n| n.iter().sum::<usize>());
        if sizes.any(|size| size > BudgetProbe::PER_TARGET) {
            return Err(format!("a target has too many: {shards:?}"));
        }
        Ok(())
    }
}

impl World for Returning {
    type Harness = BudgetHarness;
    type Key = BudgetKey;
    type Step = BudgetStep;
    type Effects = Seen;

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
            "free={} expired={} ports={:?} workers={} returns={} takes={} sweeps={}",
            self.free,
            self.expired,
            self.ports,
            self.workers,
            self.returns,
            self.takes,
            self.sweeps
        )
    }

    fn start(&self) -> Result<BudgetHarness, Inconclusive> {
        let runtime = Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(e.to_string()))?;
        Ok(BudgetHarness {
            busy: Vec::new(),
            probe: runtime.block_on(BudgetProbe::filled(self.free, self.expired)),
            returns: 0,
            takes: 0,
            sweeps: 0,
            violated: false,
            runtime,
        })
    }

    fn key(harness: &BudgetHarness) -> BudgetKey {
        BudgetKey {
            reserved: harness.probe.reserved(),
            idle: harness.probe.idle(),
            busy: harness.busy.iter().map(|(stage, _)| *stage).collect(),
            returns: harness.returns,
            takes: harness.takes,
            sweeps: harness.sweeps,
            violated: harness.violated,
        }
    }

    fn apply(harness: &mut BudgetHarness, step: &BudgetStep) -> Result<Seen, Inconclusive> {
        let done = match *step {
            BudgetStep::Return(port) => harness.begin(port),
            BudgetStep::Go(index) => harness.go(index),
            BudgetStep::Take(port) => {
                harness.takes += 1;
                let _entered = harness.runtime.enter();
                let taken = harness.probe.take(port);
                Ok(format!("{port} {}", if taken { "taken" } else { "missed" }))
            }
            BudgetStep::Sweep => {
                harness.sweeps += 1;
                let _entered = harness.runtime.enter();
                harness.probe.sweep();
                Ok("pool swept".to_string())
            }
        };
        let mut seen = Seen::default();
        match done {
            Ok(event) => {
                seen.events.push(event);
                seen.violation = harness.check().err();
            }
            Err(violation) => seen.violation = Some(violation),
        }
        harness.violated = seen.violation.is_some();
        Ok(seen)
    }

    fn enabled(
        &self,
        _prefix: &[BudgetStep],
        key: &BudgetKey,
    ) -> Result<Vec<BudgetStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let ports = || self.ports.iter().copied();
        let returns = ports()
            .filter(|_| key.busy.len() < self.workers && key.returns < self.returns)
            .map(BudgetStep::Return);
        let takes = ports()
            .filter(|_| key.takes < self.takes)
            .map(BudgetStep::Take);
        let sweep = (key.sweeps < self.sweeps).then_some(BudgetStep::Sweep);
        Ok(returns
            .chain((0..key.busy.len()).map(BudgetStep::Go))
            .chain(takes)
            .chain(sweep)
            .collect())
    }

    fn is_system(step: &BudgetStep) -> bool {
        matches!(step, BudgetStep::Go(_))
    }

    fn is_timer(_step: &BudgetStep) -> bool {
        false
    }

    fn is_good(key: &BudgetKey) -> bool {
        key.busy.is_empty()
    }
}
