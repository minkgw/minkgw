//! Bounded model check of the dataplane's listener manager (MIP-0004 §2, §3).
//!
//! [`world`] drives the production [`ListenerManager::tick`] with scripted
//! sockets and explores every order of a bounded set of events. [`verdict`]
//! then checks that, from every reachable state, the listeners settle on the
//! wanted sockets once the events stop. [`scenarios`] holds the named worlds.
//!
//! [`ListenerManager::tick`]: crate::listener_manager::ListenerManager::tick

mod scenarios;
mod verdict;
mod world;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use crate::listener_manager::tests::Socket;

/// How the config the manager last applied relates to the published one. The
/// manager compares allocations, so an equal config in a new `Arc` is `Stale`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AppliedConfig {
    Never,
    Current,
    Stale,
}

/// The listener manager's part of a state key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ManagerState {
    pub(crate) applied: AppliedConfig,
    pub(crate) retry: bool,
    /// Tracked handles, and whether each one's task has finished.
    pub(crate) handles: BTreeMap<Socket, bool>,
    /// Sockets whose bind failure is already logged.
    pub(crate) warned: BTreeSet<Socket>,
}

/// A deliberate fault in the listener manager, which the model must detect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mutation {
    /// Decide whether to skip a pass without looking at the retry flag, as
    /// before the fix for §2.
    IgnoreRetry,
    /// Let the TCP half of a pass overwrite a failed UDP bind.
    ForgetUdpFailure,
    /// Release every tracked port in a pass, wanted or not.
    AbortWanted,
    /// Retry failed ports from the remembered warnings, wanted or not.
    RetryRemovedPorts,
    /// Bind every wanted port in a pass, even if its listener is alive.
    RebindLive,
    /// Skip one tick before each retry.
    DeferRetry,
}

thread_local! {
    static ACTIVE: Cell<Option<Mutation>> = const { Cell::new(None) };
}

impl Mutation {
    pub(crate) fn is_active(self) -> bool {
        ACTIVE.get() == Some(self)
    }

    /// Run `f` with this fault active on the current thread.
    fn during<T>(self, f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE.set(None);
            }
        }
        ACTIVE.set(Some(self));
        let _reset = Reset;
        f()
    }
}
