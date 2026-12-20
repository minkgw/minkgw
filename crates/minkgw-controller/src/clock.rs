//! Injectable monotonic clock for deterministic deadline and grace-window tests.

use std::fmt::Debug;
use std::future::Future;
use std::ops::Add;
use std::pin::Pin;
use std::sync::Mutex;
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

/// Boxed sleep future returned by [`MonotonicClock::sleep`].
pub type SleepFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Monotonic clock abstraction shared by `ConfigStore` grace tracking and the
/// compilation loop.
pub trait MonotonicClock: Send + Sync + Debug {
    fn now(&self) -> MonotonicInstant;
    fn sleep(&self, duration: Duration) -> SleepFuture;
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
}

/// Deterministic, manually advanced monotonic clock for unit tests and model
/// checking.
#[derive(Debug)]
pub struct TestClock {
    now: Mutex<MonotonicInstant>,
    tx: watch::Sender<MonotonicInstant>,
}

impl TestClock {
    pub fn new() -> Self {
        Self::at(MonotonicInstant::ZERO)
    }

    pub fn at(initial: MonotonicInstant) -> Self {
        let (tx, _rx) = watch::channel(initial);
        Self {
            now: Mutex::new(initial),
            tx,
        }
    }

    /// Advance the clock by `delta`, waking every sleeper whose deadline is reached.
    pub fn advance(&self, delta: Duration) -> MonotonicInstant {
        let mut guard = self.now.lock().unwrap_or_else(|e| e.into_inner());
        let next = guard.saturating_add(delta);
        *guard = next;
        let _ = self.tx.send_replace(next);
        next
    }
}

impl Default for TestClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for TestClock {
    fn now(&self) -> MonotonicInstant {
        *self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        let deadline = self.now().saturating_add(duration);
        let mut rx = self.tx.subscribe();
        Box::pin(async move {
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
    }
}
