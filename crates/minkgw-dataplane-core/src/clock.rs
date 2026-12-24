//! The two clocks of the data plane.
//!
//! Deadlines and ages that Tokio timers act on are read from Tokio's monotonic
//! clock, so that a decision and the timer that leads to it agree, also while a
//! test has paused time. The wall clock is only for timestamps that leave the
//! process.

use std::time::{Instant, SystemTime};

/// The current time on Tokio's clock.
pub fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

pub fn wall_now() -> SystemTime {
    #[cfg(all(test, not(coverage)))]
    if let Some(now) = crate::dp_model::wall_now() {
        return now;
    }
    SystemTime::now()
}
