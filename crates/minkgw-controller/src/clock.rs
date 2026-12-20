//! Injectable monotonic clock for deterministic deadline and grace-window tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::Future;
use std::ops::Add;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

/// A monotonic timestamp measured relative to a clock's origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MonotonicInstant(Duration);

impl MonotonicInstant {
    pub const ZERO: Self = Self(Duration::ZERO);

    pub fn from_duration(elapsed: Duration) -> Self {
        Self(elapsed)
    }

    pub fn as_duration(self) -> Duration {
        self.0
    }

    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }

    pub fn saturating_add(self, duration: Duration) -> Self {
        Self(self.0.saturating_add(duration))
    }

    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

impl Add<Duration> for MonotonicInstant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self::Output {
        self.saturating_add(rhs)
    }
}

/// Boxed sleep future returned by [`MonotonicClock::sleep`] and [`MonotonicClock::sleep_until`].
pub type SleepFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Error returned when [`timeout`] or [`timeout_at`] expires before the inner future completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elapsed;

/// Monotonic clock abstraction shared by `ConfigStore` grace tracking, the
/// compilation loop, leader election, and ordered shutdown.
pub trait MonotonicClock: Send + Sync + Debug {
    fn now(&self) -> MonotonicInstant;
    fn sleep(&self, duration: Duration) -> SleepFuture {
        self.sleep_until(self.now().saturating_add(duration))
    }
    fn sleep_until(&self, deadline: MonotonicInstant) -> SleepFuture;
}

/// Await `fut` until `deadline` on `clock`. Returns `Err(Elapsed)` immediately
/// if `clock.now() >= deadline` or when the deadline fires first.
pub async fn timeout_at<T, F>(
    clock: &dyn MonotonicClock,
    deadline: MonotonicInstant,
    fut: F,
) -> Result<T, Elapsed>
where
    F: Future<Output = T>,
{
    if clock.now() >= deadline {
        return Err(Elapsed);
    }
    tokio::select! {
        biased;
        _ = clock.sleep_until(deadline) => Err(Elapsed),
        res = fut => Ok(res),
    }
}

/// Await `fut` for at most `duration` on `clock`.
pub async fn timeout<T, F>(
    clock: &dyn MonotonicClock,
    duration: Duration,
    fut: F,
) -> Result<T, Elapsed>
where
    F: Future<Output = T>,
{
    let deadline = clock.now().saturating_add(duration);
    timeout_at(clock, deadline, fut).await
}

/// Production clock backed by `tokio::time`.
#[derive(Debug)]
pub struct TokioClock {
    origin: tokio::time::Instant,
}

impl TokioClock {
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for TokioClock {
    fn now(&self) -> MonotonicInstant {
        MonotonicInstant(tokio::time::Instant::now().saturating_duration_since(self.origin))
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        Box::pin(tokio::time::sleep(duration))
    }

    fn sleep_until(&self, deadline: MonotonicInstant) -> SleepFuture {
        match self.origin.checked_add(deadline.as_duration()) {
            Some(target) => Box::pin(tokio::time::sleep_until(target)),
            None => self.sleep(deadline.saturating_duration_since(self.now())),
        }
    }
}

#[derive(Debug)]
struct TestClockState {
    now: MonotonicInstant,
    next_id: u64,
    deadlines: BTreeMap<u64, MonotonicInstant>,
}

struct SleepGuard {
    state: Arc<Mutex<TestClockState>>,
    id: u64,
}

impl Drop for SleepGuard {
    fn drop(&mut self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.deadlines.remove(&self.id);
    }
}

/// Deterministic, manually advanced monotonic clock for unit tests and model
/// checking. Tracks live sleeper deadlines and removes them on drop.
#[derive(Debug)]
pub struct TestClock {
    state: Arc<Mutex<TestClockState>>,
    tx: watch::Sender<MonotonicInstant>,
}

impl TestClock {
    pub fn new() -> Self {
        Self::at(MonotonicInstant::ZERO)
    }

    pub fn at(initial: MonotonicInstant) -> Self {
        let (tx, _rx) = watch::channel(initial);
        Self {
            state: Arc::new(Mutex::new(TestClockState {
                now: initial,
                next_id: 1,
                deadlines: BTreeMap::new(),
            })),
            tx,
        }
    }

    /// Advance the clock by `delta`, waking every sleeper whose deadline is reached.
    pub fn advance(&self, delta: Duration) -> MonotonicInstant {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next = guard.now.saturating_add(delta);
        guard.now = next;
        let _ = self.tx.send_replace(next);
        next
    }

    /// Earliest registered sleeper deadline strictly after `self.now()`.
    pub fn next_deadline(&self) -> Option<MonotonicInstant> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = guard.now;
        guard.deadlines.values().copied().filter(|&d| d > now).min()
    }

    /// Distinct registered sleeper deadlines currently pending.
    pub fn active_deadlines(&self) -> BTreeSet<MonotonicInstant> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.deadlines.values().copied().collect()
    }
}

impl Default for TestClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for TestClock {
    fn now(&self) -> MonotonicInstant {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).now
    }

    fn sleep_until(&self, deadline: MonotonicInstant) -> SleepFuture {
        let (already_due, id) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.now >= deadline {
                (true, 0)
            } else {
                let id = guard.next_id;
                guard.next_id = guard.next_id.wrapping_add(1).max(1);
                guard.deadlines.insert(id, deadline);
                (false, id)
            }
        };
        if already_due {
            return Box::pin(async {});
        }
        let guard = SleepGuard {
            state: Arc::clone(&self.state),
            id,
        };
        let mut rx = self.tx.subscribe();
        Box::pin(async move {
            let _guard = guard;
            loop {
                if *rx.borrow_and_update() >= deadline {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn monotonic_instant_arithmetic() {
        let start = MonotonicInstant::ZERO;
        let t1 = start + Duration::from_secs(5);
        assert_eq!(t1.as_duration(), Duration::from_secs(5));
        assert_eq!(
            t1.checked_add(Duration::from_secs(2)),
            Some(t1 + Duration::from_secs(2))
        );
        assert_eq!(t1.saturating_duration_since(start), Duration::from_secs(5));
        assert_eq!(start.saturating_duration_since(t1), Duration::ZERO);
        assert_eq!(
            MonotonicInstant::from_duration(Duration::MAX).checked_add(Duration::from_secs(1)),
            None
        );
        assert_eq!(
            MonotonicInstant::from_duration(Duration::MAX).saturating_add(Duration::from_secs(1)),
            MonotonicInstant::from_duration(Duration::MAX)
        );
    }

    #[tokio::test]
    async fn test_clock_zero_sleep_and_multi_waiter_wake() {
        let clock = Arc::new(TestClock::default());
        assert_eq!(clock.now(), MonotonicInstant::ZERO);

        // Zero-duration sleep resolves immediately.
        clock.sleep(Duration::ZERO).await;

        let mut short = std::pin::pin!(clock.sleep(Duration::from_millis(10)));
        let mut long_a = std::pin::pin!(clock.sleep(Duration::from_millis(50)));
        let mut long_b = std::pin::pin!(clock.sleep(Duration::from_millis(50)));

        assert!(futures::poll!(&mut short).is_pending());
        assert!(futures::poll!(&mut long_a).is_pending());
        assert!(futures::poll!(&mut long_b).is_pending());

        assert_eq!(
            clock.advance(Duration::from_millis(9)),
            MonotonicInstant::from_duration(Duration::from_millis(9))
        );
        assert!(futures::poll!(&mut short).is_pending());
        assert!(futures::poll!(&mut long_a).is_pending());
        assert!(futures::poll!(&mut long_b).is_pending());

        clock.advance(Duration::from_millis(1));
        assert!(futures::poll!(&mut short).is_ready());
        assert!(futures::poll!(&mut long_a).is_pending());
        assert!(futures::poll!(&mut long_b).is_pending());

        clock.advance(Duration::from_millis(40));
        assert!(futures::poll!(&mut long_a).is_ready());
        assert!(futures::poll!(&mut long_b).is_ready());
    }

    #[tokio::test]
    async fn test_clock_at_starts_at_initial_instant() {
        let clock = TestClock::at(MonotonicInstant::from_duration(Duration::from_secs(100)));
        assert_eq!(clock.now().as_duration(), Duration::from_secs(100));
        let mut sleeper = std::pin::pin!(clock.sleep(Duration::from_secs(5)));
        assert!(futures::poll!(&mut sleeper).is_pending());
        clock.advance(Duration::from_secs(5));
        assert!(futures::poll!(&mut sleeper).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn tokio_clock_advances_monotonically_with_runtime() {
        let clock = TokioClock::default();
        let t0 = clock.now();
        clock.sleep(Duration::from_millis(25)).await;
        let t1 = clock.now();
        assert!(t1.saturating_duration_since(t0) >= Duration::from_millis(25));
        clock.sleep_until(t1 + Duration::from_millis(15)).await;
        assert!(clock.now().saturating_duration_since(t1) >= Duration::from_millis(15));
    }

    #[tokio::test]
    async fn test_clock_tracks_deadlines_and_cleans_up_on_drop() {
        let clock = TestClock::new();
        assert_eq!(clock.next_deadline(), None);
        assert!(clock.active_deadlines().is_empty());

        let d_late = MonotonicInstant::from_duration(Duration::from_secs(10));
        let d_early = MonotonicInstant::from_duration(Duration::from_secs(3));
        let mut f_late = Box::pin(clock.sleep_until(d_late));
        let f_early = Box::pin(clock.sleep_until(d_early));
        assert!(futures::poll!(&mut f_late).is_pending());
        assert_eq!(clock.next_deadline(), Some(d_early));
        assert_eq!(clock.active_deadlines(), BTreeSet::from([d_early, d_late]));

        drop(f_early);
        assert_eq!(clock.next_deadline(), Some(d_late));
        assert_eq!(clock.active_deadlines(), BTreeSet::from([d_late]));

        clock.advance(Duration::from_secs(10));
        assert!(futures::poll!(&mut f_late).is_ready());
        drop(f_late);
        assert!(clock.active_deadlines().is_empty());
        assert_eq!(clock.next_deadline(), None);
    }

    #[tokio::test]
    async fn clock_timeout_and_timeout_at_behave_deterministically() {
        let clock = TestClock::new();
        let ok = timeout(&clock, Duration::from_secs(5), async { 42 }).await;
        assert_eq!(ok, Ok(42));

        let expired_now = timeout_at(&clock, MonotonicInstant::ZERO, async { 7 }).await;
        assert_eq!(expired_now, Err(Elapsed));

        let mut pending = std::pin::pin!(timeout(
            &clock,
            Duration::from_secs(4),
            std::future::pending::<()>()
        ));
        assert!(futures::poll!(&mut pending).is_pending());
        assert_eq!(
            clock.next_deadline(),
            Some(MonotonicInstant::from_duration(Duration::from_secs(4)))
        );
        clock.advance(Duration::from_secs(3));
        assert!(futures::poll!(&mut pending).is_pending());
        clock.advance(Duration::from_secs(1));
        assert_eq!(
            futures::poll!(&mut pending),
            std::task::Poll::Ready(Err(Elapsed))
        );
        assert!(clock.active_deadlines().is_empty());
    }
}
