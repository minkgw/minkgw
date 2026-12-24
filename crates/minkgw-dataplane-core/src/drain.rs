//! The drain of the sessions that the network stack does not serve itself:
//! TCP, TLSRoute and UDP.
//!
//! These run on the listener manager's thread. The stack starts the drain and
//! waits for [`Drain::finished`] within its own shutdown limit. Every task that
//! must end first owns a [`Hold`], taken before the task is spawned by one that
//! has a hold itself, so the count cannot reach zero in between.

use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

/// Signals the start of the drain and counts what still has to end.
#[derive(Clone, Debug, Default)]
pub struct Drain {
    signal: CancellationToken,
    holds: TaskTracker,
}

/// Keeps [`Drain::finished`] waiting until it is dropped.
pub(crate) type Hold = TaskTrackerToken;

impl Drain {
    /// Stop taking new connections and UDP peers. Sessions go on.
    pub fn start(&self) {
        self.signal.cancel();
        self.holds.close();
    }

    pub(crate) fn is_started(&self) -> bool {
        self.signal.is_cancelled()
    }

    /// Wait for the start of the drain.
    pub(crate) async fn started(&self) {
        self.signal.cancelled().await;
    }

    /// Wait until the drain has started and nothing holds it any more.
    pub async fn finished(&self) {
        self.holds.wait().await;
    }

    pub(crate) fn hold(&self) -> Hold {
        self.holds.token()
    }
}
