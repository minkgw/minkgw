//! The ejection world: workers that report failures of endpoints and select
//! others, in every order of their steps (MIP-0004 §5.1).
//!
//! Each worker is an OS thread in the production [`Outliers`] or [`Pool`] that
//! stops at the checkpoints between a check and the update that relies on it.
//! One step runs one worker to its next checkpoint, moves the paused clock, or
//! runs the timers that are due. A timer that is late is thus an order as well.
//! After each step the harness compares the pools with its own account of the
//! ejections.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use minkgw_model_check::race::{Progress, Stepped};
use tokio::runtime::{Builder, Runtime};
use tokio::time::Instant;

use super::Mutation;
use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::outlier::{OutlierConfig, Outliers};
use crate::pool::Pool;

/// The length of the first ejection. Later ones last twice as long.
const TICK: Duration = Duration::from_secs(10);
const LONGEST: u32 = 2;

#[derive(Clone, Debug)]
pub(super) struct Ejecting {
    pub(super) name: &'static str,
    /// The endpoints of each pool. A number stands for the same address in all.
    pub(super) pools: &'static [&'static [u8]],
    /// Operations that may be under way at once.
    pub(super) workers: usize,
    pub(super) failures: usize,
    pub(super) selections: usize,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum EjectStep {
    /// A worker saw a connect to this endpoint of this pool fail.
    Fail(usize, u8),
    /// A worker selects an endpoint of this pool.
    Select(usize),
    /// This one of the busy workers goes on to its next checkpoint.
    Go(usize),
    /// Time passes, but no timer runs yet.
    Tick,
    /// The timers that are due run.
    Timers,
}

impl fmt::Display for EjectStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Ejected(Option<Duration>),
    Selected(Option<SocketAddr>),
}

struct Busy {
    operation: EjectStep,
    /// Where a selection started its scan, and how many stops followed.
    start: usize,
    stops: usize,
    worker: Stepped<Outcome>,
}

/// An ejection whose timer has not run.
#[derive(Clone, Copy, Debug)]
struct Ejection {
    pool: usize,
    endpoint: u8,
    until: Instant,
}

pub(super) struct EjectHarness {
    // First, so that the workers end before their runtime does.
    busy: Vec<Busy>,
    pools: Vec<Arc<Pool>>,
    outliers: Arc<Outliers>,
    failures: usize,
    selections: usize,
    ejections: Vec<Ejection>,
    /// How many outages each endpoint had, and when the last one ends.
    outages: BTreeMap<u8, (u32, Instant)>,
    violated: bool,
    runtime: Runtime,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    position: usize,
    /// Readiness and remaining ejection of each endpoint. One that is not ready
    /// and has nothing left waits for its timer.
    endpoints: Vec<(bool, Option<Duration>)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct EjectKey {
    pools: Vec<PoolKey>,
    /// Outages and the rest of the current one, by address.
    outages: Vec<(u32, Duration)>,
    /// Pool, endpoint and remaining time of each timer.
    timers: Vec<(usize, u8, Duration)>,
    busy: Vec<(EjectStep, usize, usize)>,
    failures: usize,
    selections: usize,
    violated: bool,
}

impl EjectKey {
    /// A worker is between its check and its ejection.
    pub(super) fn ejecting(&self) -> usize {
        let ejecting = |(op, ..): &&(EjectStep, usize, usize)| matches!(op, EjectStep::Fail(..));
        self.busy.iter().filter(ejecting).count()
    }

    /// A selection found no ready endpoint in its whole scan.
    pub(super) fn scanned_in_vain(&self) -> bool {
        self.busy.iter().any(|&(op, _, stops)| match op {
            EjectStep::Select(pool) => stops == self.pools[pool].endpoints.len(),
            _ => false,
        })
    }

    /// A later ejection has replaced one whose timer has not run.
    pub(super) fn has_stale_timer(&self) -> bool {
        let timers = &self.timers;
        timers.iter().enumerate().any(|(i, a)| {
            let same = |b: &(usize, u8, Duration)| (a.0, a.1) == (b.0, b.1);
            timers[i + 1..].iter().any(same)
        })
    }
}

impl fmt::Display for EjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ready: Vec<Vec<bool>> = self
            .pools
            .iter()
            .map(|pool| pool.endpoints.iter().map(|(ready, _)| *ready).collect())
            .collect();
        write!(
            f,
            "ready {ready:?}, busy {:?}, timers {:?}",
            self.busy, self.timers
        )
    }
}

fn addr(endpoint: u8) -> SocketAddr {
    ([10, 0, 0, endpoint], 80).into()
}

impl EjectHarness {
    fn begin(&mut self, operation: EjectStep) -> Result<(), String> {
        let handle = self.runtime.handle().clone();
        let mutation = Mutation::active();
        let (EjectStep::Fail(pool, _) | EjectStep::Select(pool)) = operation else {
            unreachable!("{operation} is no operation");
        };
        let pool = Arc::clone(&self.pools[pool]);
        let start = pool.position();
        let worker = match operation {
            EjectStep::Fail(_, endpoint) => {
                self.failures += 1;
                let outliers = Arc::clone(&self.outliers);
                Stepped::new(vec!["eject"], move || {
                    let _entered = handle.enter();
                    let _fault = mutation.map(Mutation::activate);
                    Outcome::Ejected(outliers.connect_failed(&pool, &addr(endpoint)))
                })
            }
            _ => {
                self.selections += 1;
                // The second scan runs with the lock held, and must not stop.
                Stepped::new(vec!["skipped"; pool.endpoints().len()], move || {
                    let _fault = mutation.map(Mutation::activate);
                    Outcome::Selected(pool.select())
                })
            }
        };
        self.busy.push(Busy {
            operation,
            start,
            stops: 0,
            worker,
        });
        self.go(self.busy.len() - 1)
    }

    /// Whether the operation of a worker may eject its endpoint now.
    fn may_eject(&self, index: usize) -> bool {
        // The pool reads the paused clock.
        let _entered = self.runtime.enter();
        match self.busy[index].operation {
            EjectStep::Fail(pool, endpoint) => {
                let pool = &self.pools[pool];
                let others = pool.endpoints().iter().filter(|e| e.addr != addr(endpoint));
                let lasts = pool.ejected_for(&addr(endpoint)).is_some();
                !lasts && others.into_iter().any(|e| e.ready())
            }
            _ => false,
        }
    }

    fn go(&mut self, index: usize) -> Result<(), String> {
        // An operation decides in its last step, during which nothing else runs.
        let allowed = self.may_eject(index);
        let outcome = match self.busy[index].worker.step() {
            Progress::At(_) => {
                self.busy[index].stops += 1;
                return Ok(());
            }
            Progress::Done(outcome) => outcome,
        };
        match (self.busy.remove(index).operation, outcome) {
            (EjectStep::Fail(pool, endpoint), Outcome::Ejected(ejected)) => {
                if ejected.is_some() != allowed {
                    return Err(format!("{ejected:?}, but ejection allowed: {allowed}"));
                }
                if let Some(duration) = ejected {
                    self.eject(pool, endpoint, duration)?;
                }
            }
            (EjectStep::Select(pool), Outcome::Selected(selected)) => {
                if !selected.is_some_and(|addr| self.pools[pool].ready(&addr)) {
                    return Err(format!("selected {selected:?}"));
                }
            }
            (operation, outcome) => unreachable!("{operation} ended with {outcome:?}"),
        }
        Ok(())
    }

    /// Account for an ejection. The n-th outage of an address lasts n ticks, up
    /// to the cap, and other pools that eject it meanwhile do not add to it.
    fn eject(&mut self, pool: usize, endpoint: u8, duration: Duration) -> Result<(), String> {
        let now = self.now();
        let (count, end) = self.outages.entry(endpoint).or_insert((0, now));
        let new = *end <= now;
        *count += u32::from(new);
        let expected = TICK * (*count).min(LONGEST);
        if new {
            *end = now + expected;
        }
        self.ejections.push(Ejection {
            pool,
            endpoint,
            until: now + duration,
        });
        if duration != expected {
            return Err(format!("out for {duration:?} instead of {expected:?}"));
        }
        Ok(())
    }

    fn now(&self) -> Instant {
        let _entered = self.runtime.enter();
        Instant::now()
    }

    /// Move the clock without running a task.
    fn tick(&self) {
        let _entered = self.runtime.enter();
        // The first poll moves the clock, then the future yields to the tasks.
        let advance = pin!(tokio::time::advance(TICK));
        assert!(
            advance
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }

    fn run_timers(&mut self) {
        // Always ready to run, so the paused clock does not move by itself.
        self.runtime.block_on(async {
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        });
        let now = self.now();
        self.ejections.retain(|e| e.until > now);
    }

    /// Compare every endpoint with the account. One whose timer is late may be
    /// in either state.
    fn check(&self) -> Result<(), String> {
        let now = self.now();
        for (n, pool) in self.pools.iter().enumerate() {
            if pool.ready_count() == 0 {
                return Err(format!("pool {n} has no ready endpoint"));
            }
            for endpoint in pool.endpoints() {
                let own = |e: &&Ejection| e.pool == n && addr(e.endpoint) == endpoint.addr;
                let end = self.ejections.iter().filter(own).map(|e| e.until).max();
                let ready = endpoint.ready();
                if end.map_or(!ready, |end| end > now && ready) {
                    let left = end.map(|end| end - now);
                    return Err(format!(
                        "{} in pool {n} is ready: {ready}, with {left:?} left",
                        endpoint.addr
                    ));
                }
            }
        }
        Ok(())
    }
}

impl World for Ejecting {
    type Harness = EjectHarness;
    type Key = EjectKey;
    type Step = EjectStep;
    type Effects = Effects;

    fn name(&self) -> &'static str {
        self.name
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn bounds(&self) -> String {
        format!(
            "pools={:?} workers={} failures={} selections={}",
            self.pools, self.workers, self.failures, self.selections
        )
    }

    fn start(&self) -> Result<EjectHarness, Inconclusive> {
        let runtime = Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .map_err(|e| Inconclusive(e.to_string()))?;
        let pools = self.pools.iter();
        let outliers = Outliers::new(OutlierConfig {
            base_ejection: TICK,
            max_ejection: TICK * LONGEST,
            ..Default::default()
        });
        Ok(EjectHarness {
            busy: Vec::new(),
            pools: pools
                .map(|pool| Arc::new(Pool::new(pool.iter().copied().map(addr))))
                .collect(),
            outliers: Arc::new(outliers),
            failures: 0,
            selections: 0,
            ejections: Vec::new(),
            outages: BTreeMap::new(),
            violated: false,
            runtime,
        })
    }

    fn key(harness: &EjectHarness) -> EjectKey {
        let _entered = harness.runtime.enter();
        let now = Instant::now();
        let mut addrs: Vec<_> = harness
            .pools
            .iter()
            .flat_map(|pool| pool.endpoints().iter().map(|e| e.addr))
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        let pools = harness.pools.iter().map(|pool| PoolKey {
            position: pool.position(),
            endpoints: pool
                .endpoints()
                .iter()
                .map(|e| (e.ready(), pool.ejected_for(&e.addr)))
                .collect(),
        });
        let mut timers: Vec<_> = harness
            .ejections
            .iter()
            .map(|e| (e.pool, e.endpoint, e.until - now))
            .collect();
        timers.sort_unstable();
        EjectKey {
            pools: pools.collect(),
            outages: addrs.iter().map(|a| harness.outliers.outage(a)).collect(),
            timers,
            busy: harness
                .busy
                .iter()
                .map(|b| match b.operation {
                    EjectStep::Select(_) => (b.operation, b.start, b.stops),
                    // Its ejection does not depend on the rotation.
                    _ => (b.operation, 0, b.stops),
                })
                .collect(),
            failures: harness.failures,
            selections: harness.selections,
            violated: harness.violated,
        }
    }

    fn apply(harness: &mut EjectHarness, step: &EjectStep) -> Result<Effects, Inconclusive> {
        let done = match *step {
            EjectStep::Fail(..) | EjectStep::Select(_) => harness.begin(*step),
            EjectStep::Go(index) => harness.go(index),
            EjectStep::Tick => {
                harness.tick();
                Ok(())
            }
            EjectStep::Timers => {
                harness.run_timers();
                Ok(())
            }
        };
        let mut effects = Effects::default();
        if let Err(violation) = done.and_then(|()| harness.check()) {
            effects.violate(violation);
            harness.violated = true;
        }
        Ok(effects)
    }

    fn enabled(
        &self,
        _prefix: &[EjectStep],
        key: &EjectKey,
    ) -> Result<Vec<EjectStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let idle = key.busy.len() < self.workers;
        let pools = || self.pools.iter().enumerate();
        let failures = pools()
            .filter(|_| idle && key.failures < self.failures)
            .flat_map(|(n, pool)| pool.iter().map(move |&e| EjectStep::Fail(n, e)));
        let selections = pools()
            .filter(|_| idle && key.selections < self.selections)
            .map(|(n, _)| EjectStep::Select(n));
        let due = |(.., left): &(usize, u8, Duration)| left.is_zero();
        let tick = (!key.timers.iter().all(due)).then_some(EjectStep::Tick);
        let timers = key.timers.iter().any(due).then_some(EjectStep::Timers);
        Ok(failures
            .chain(selections)
            .chain((0..key.busy.len()).map(EjectStep::Go))
            .chain(tick)
            .chain(timers)
            .collect())
    }

    fn is_system(step: &EjectStep) -> bool {
        !matches!(step, EjectStep::Fail(..) | EjectStep::Select(_))
    }

    fn is_timer(step: &EjectStep) -> bool {
        matches!(step, EjectStep::Tick | EjectStep::Timers)
    }

    /// Nobody is busy, and every endpoint is back.
    fn is_good(key: &EjectKey) -> bool {
        let endpoints = key.pools.iter().flat_map(|pool| &pool.endpoints);
        key.busy.is_empty() && endpoints.into_iter().all(|(ready, _)| *ready)
    }
}
