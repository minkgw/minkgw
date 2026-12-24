//! The ejection world: workers that report failures of endpoints and select
//! others, in every order of their steps (MIP-0004 §5.1).
//!
//! Each worker is an OS thread in the production [`Outliers`] or [`Pool`] that
//! stops at the checkpoints between a check and the update that relies on it.
//! One step runs one worker to its next checkpoint, moves the paused clock, or
//! lets one timer that is due readmit its endpoint. [`held_timer`] holds each
//! timer until then, so late timers and every order of them are covered. After
//! each step the harness compares the pools with its own account of the
//! ejections.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use minkgw_model_check::race::{Progress, Stepped};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep, timeout};

use super::Mutation;
use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::outlier::{OutlierConfig, Outliers};
use crate::pool::Pool;

/// The length of the first ejection. Later ones last twice as long.
const TICK: Duration = Duration::from_secs(10);
const LONGEST: u32 = 2;
/// How long to wait for a report. Shorter than a tick, so that the paused clock
/// reaches this limit before it reaches any other timer.
const REPORT_TIMEOUT: Duration = Duration::from_secs(1);

/// A timer by the allocation of the pool, the address and the end of its ejection.
type TimerId = (usize, SocketAddr, Instant);

#[derive(Debug)]
enum TimerEvent {
    /// The runtime knows when to wake it.
    Registered,
    /// It has woken up, and readmits its endpoint once this is used.
    Due(oneshot::Sender<()>),
    /// It has called `readmit`.
    Done,
}

thread_local! {
    /// The model whose runtime this thread is driving.
    static TIMERS: RefCell<Option<UnboundedSender<(TimerId, TimerEvent)>>> =
        const { RefCell::new(None) };
}

/// Tell the model, if there is one.
fn report(id: TimerId, event: TimerEvent) -> bool {
    TIMERS.with_borrow(|model| {
        let sent = model.as_ref().map(|model| model.send((id, event)));
        sent.is_some_and(|sent| sent.is_ok())
    })
}

/// The timer of an ejection. In a model it reports that it is registered, and
/// once it is due it waits until the model lets it go on.
pub(crate) async fn held_timer(id: TimerId, timer: Sleep) {
    let mut timer = pin!(timer);
    let due = poll_fn(|cx| Poll::Ready(timer.as_mut().poll(cx).is_ready())).await;
    report(id, TimerEvent::Registered);
    if !due {
        timer.await;
    }
    let (release, released) = oneshot::channel();
    if report(id, TimerEvent::Due(release)) {
        let _ = released.await;
    }
}

/// Called when the timer has readmitted its endpoint.
pub(crate) fn timer_done(id: TimerId) {
    if !Mutation::LoseTimerDone.is_active() {
        report(id, TimerEvent::Done);
    }
}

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
    /// Time passes. Timers become due, but readmit nothing yet.
    Tick,
    /// A due timer of this pool and endpoint goes on. The last field counts its
    /// waiting timers from the oldest ejection on.
    Readmit(usize, u8, usize),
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

/// Why a step did not go as expected.
enum Failed {
    /// Production code did something that it must not do.
    Violation(String),
    Inconclusive(Inconclusive),
}

impl From<String> for Failed {
    fn from(violation: String) -> Self {
        Self::Violation(violation)
    }
}

impl From<Inconclusive> for Failed {
    fn from(inconclusive: Inconclusive) -> Self {
        Self::Inconclusive(inconclusive)
    }
}

struct Busy {
    operation: EjectStep,
    /// Where a selection started its scan, and how many stops followed.
    start: usize,
    stops: usize,
    worker: Stepped<Outcome>,
}

/// The pool, the endpoint and the end of an ejection.
type Ejection = (usize, u8, Instant);

pub(super) struct EjectHarness {
    // First, so that the workers end before their runtime does.
    busy: Vec<Busy>,
    pools: Vec<Arc<Pool>>,
    outliers: Arc<Outliers>,
    failures: usize,
    selections: usize,
    /// The timers that have not readmitted yet, with the release of a due one.
    timers: BTreeMap<Ejection, Option<oneshot::Sender<()>>>,
    events: UnboundedReceiver<(TimerId, TimerEvent)>,
    reporter: UnboundedSender<(TimerId, TimerEvent)>,
    /// The ends of the ejections that no timer has lifted.
    out: BTreeMap<(usize, u8), Instant>,
    /// How many outages each endpoint had, and when the last one ends.
    outages: BTreeMap<u8, (u32, Instant)>,
    violated: bool,
    runtime: Runtime,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    position: usize,
    /// Each endpoint with its readiness and remaining ejection. One that is not ready
    /// and has nothing left waits for its timer.
    endpoints: Vec<(u8, bool, Option<Duration>)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct EjectKey {
    pools: Vec<PoolKey>,
    /// Outages and the rest of the current one, by address.
    outages: Vec<(u32, Duration)>,
    /// Pool, endpoint and remaining time of each timer, older ones first.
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

    /// The ready endpoints of a pool.
    pub(super) fn ready(&self, pool: usize) -> Vec<u8> {
        let endpoints = self.pools[pool].endpoints.iter();
        let ready = endpoints.filter(|(_, ready, _)| *ready);
        ready.map(|(endpoint, ..)| *endpoint).collect()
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
        let ready: Vec<_> = (0..self.pools.len()).map(|n| self.ready(n)).collect();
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

fn number(addr: SocketAddr) -> u8 {
    match addr.ip() {
        IpAddr::V4(ip) => ip.octets()[3],
        IpAddr::V6(_) => unreachable!("the model has no IPv6 endpoints"),
    }
}

impl EjectHarness {
    fn begin(&mut self, operation: EjectStep) -> Result<(), Failed> {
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

    fn go(&mut self, index: usize) -> Result<(), Failed> {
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
                    return Err(format!("{ejected:?}, but ejection allowed: {allowed}").into());
                }
                if let Some(duration) = ejected {
                    self.eject(pool, endpoint, duration)?;
                }
            }
            (EjectStep::Select(pool), Outcome::Selected(selected)) => {
                if !selected.is_some_and(|addr| self.pools[pool].ready(&addr)) {
                    return Err(format!("selected {selected:?}").into());
                }
            }
            (operation, outcome) => unreachable!("{operation} ended with {outcome:?}"),
        }
        Ok(())
    }

    /// Account for an ejection. The n-th outage of an address lasts n ticks, up
    /// to the cap, and other pools that eject it meanwhile do not add to it.
    fn eject(&mut self, pool: usize, endpoint: u8, duration: Duration) -> Result<(), Failed> {
        let now = self.now();
        let (count, end) = self.outages.entry(endpoint).or_insert((0, now));
        let new = *end <= now;
        *count += u32::from(new);
        let expected = TICK * (*count).min(LONGEST);
        if new {
            *end = now + expected;
        }
        let until = now + duration;
        self.out.insert((pool, endpoint), until);
        self.timers.insert((pool, endpoint, until), None);
        // Before time can pass.
        let (id, event) = self.next_event()?;
        assert_eq!(id, self.id((pool, endpoint, until)));
        assert!(matches!(event, TimerEvent::Registered), "{event:?}");
        if duration != expected {
            return Err(format!("out for {duration:?} instead of {expected:?}").into());
        }
        Ok(())
    }

    fn now(&self) -> Instant {
        let _entered = self.runtime.enter();
        Instant::now()
    }

    fn id(&self, (pool, endpoint, until): Ejection) -> TimerId {
        (Arc::as_ptr(&self.pools[pool]).addr(), addr(endpoint), until)
    }

    /// Run the timers until one reports. The one that will is ready to run, so
    /// the paused clock does not move by itself unless the report is lost.
    fn next_event(&mut self) -> Result<(TimerId, TimerEvent), Inconclusive> {
        let before = self.now();
        TIMERS.set(Some(self.reporter.clone()));
        let events = &mut self.events;
        let event = self
            .runtime
            .block_on(async { timeout(REPORT_TIMEOUT, events.recv()).await });
        TIMERS.set(None);
        let event = event
            .map_err(|_| Inconclusive(format!("no timer reported within {REPORT_TIMEOUT:?}")))?;
        assert_eq!(self.now(), before, "waited for a timer that is not due");
        Ok(event.expect("the harness has a sender"))
    }

    /// Move the clock, and wait until every timer that is due is held.
    fn tick(&mut self) -> Result<(), Inconclusive> {
        {
            let _entered = self.runtime.enter();
            // The first poll moves the clock, then the future yields to the tasks.
            let advance = pin!(tokio::time::advance(TICK));
            let polled = advance.poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
        }
        let now = self.now();
        let due = |(timer, held): (&Ejection, &Option<_>)| timer.2 <= now && held.is_none();
        while self.timers.iter().any(due) {
            let (id, event) = self.next_event()?;
            let TimerEvent::Due(release) = event else {
                panic!("{event:?} of {id:?} during a tick");
            };
            let mut timers = self.timers.keys().copied();
            let timer = timers.find(|timer| self.id(*timer) == id);
            self.timers
                .insert(timer.expect("a known timer"), Some(release));
        }
        Ok(())
    }

    fn readmit(&mut self, pool: usize, endpoint: u8, nth: usize) -> Result<(), Inconclusive> {
        let mut timers = self.timers.keys().copied();
        let own = |timer: &Ejection| (timer.0, timer.1) == (pool, endpoint);
        let timer = timers.by_ref().filter(own).nth(nth).expect("a timer");
        let release = self.timers.remove(&timer).flatten().expect("it is held");
        release.send(()).expect("it waits");
        let (id, event) = self.next_event()?;
        assert_eq!(id, self.id(timer));
        assert!(matches!(event, TimerEvent::Done), "{event:?}");
        // A later ejection stays.
        if self.out.get(&(pool, endpoint)) == Some(&timer.2) {
            self.out.remove(&(pool, endpoint));
        }
        Ok(())
    }

    /// Compare every endpoint with the account.
    fn check(&self) -> Result<(), String> {
        let now = self.now();
        for (n, pool) in self.pools.iter().enumerate() {
            if pool.ready_count() == 0 {
                return Err(format!("pool {n} has no ready endpoint"));
            }
            let out = self.out.iter().filter(|((pool, _), _)| *pool == n);
            let out: BTreeMap<_, _> = out.map(|((_, e), end)| (addr(*e), *end - now)).collect();
            for endpoint in pool.endpoints() {
                let (ready, left) = (endpoint.ready(), out.get(&endpoint.addr));
                if ready == left.is_some() {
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
        let (reporter, events) = unbounded_channel();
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
            timers: BTreeMap::new(),
            events,
            reporter,
            out: BTreeMap::new(),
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
                .map(|e| (number(e.addr), e.ready(), pool.ejected_for(&e.addr)))
                .collect(),
        });
        let timers = harness.timers.keys();
        EjectKey {
            pools: pools.collect(),
            outages: addrs.iter().map(|a| harness.outliers.outage(a)).collect(),
            timers: timers.map(|&(pool, e, end)| (pool, e, end - now)).collect(),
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
            EjectStep::Tick => harness.tick().map_err(Failed::from),
            EjectStep::Readmit(pool, endpoint, nth) => {
                harness.readmit(pool, endpoint, nth).map_err(Failed::from)
            }
        };
        let mut effects = Effects::default();
        match done.and_then(|()| Ok(harness.check()?)) {
            Ok(()) => {}
            Err(Failed::Violation(violation)) => {
                effects.violate(violation);
                harness.violated = true;
            }
            Err(Failed::Inconclusive(inconclusive)) => return Err(inconclusive),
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
        let timers = key
            .timers
            .iter()
            .enumerate()
            .filter(|(_, timer)| due(timer));
        let readmissions = timers.map(|(i, &(pool, endpoint, _))| {
            let same = |t: &&(usize, u8, Duration)| (t.0, t.1) == (pool, endpoint);
            let older = key.timers[..i].iter().filter(same).count();
            EjectStep::Readmit(pool, endpoint, older)
        });
        Ok(failures
            .chain(selections)
            .chain((0..key.busy.len()).map(EjectStep::Go))
            .chain(tick)
            .chain(readmissions)
            .collect())
    }

    fn is_system(step: &EjectStep) -> bool {
        !matches!(step, EjectStep::Fail(..) | EjectStep::Select(_))
    }

    fn is_timer(step: &EjectStep) -> bool {
        matches!(step, EjectStep::Tick | EjectStep::Readmit(..))
    }

    /// Nobody is busy, and every endpoint is back.
    fn is_good(key: &EjectKey) -> bool {
        let endpoints = key.pools.iter().flat_map(|pool| &pool.endpoints);
        key.busy.is_empty() && endpoints.into_iter().all(|(_, ready, _)| *ready)
    }
}
