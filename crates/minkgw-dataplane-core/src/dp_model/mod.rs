//! Bounded model check of the dataplane's listener manager, config receiver,
//! startup gate, request mirrors, L4 sessions, selection inputs, L4 selection,
//! TLS names, accepts and ejections (MIP-0004 §2 to §4.1, §4.3 to §4.7 and §5.1).
//!
//! [`explore`] searches every order of a bounded set of events. [`world`]
//! drives the production [`ListenerManager::tick`] with scripted sockets.
//! [`startup`] adds the production [`receive_configs`] loop over a scripted
//! controller, and the production [`StartupGate`]. [`mirror`] runs mirrors
//! between a scripted client and target. [`idle`] runs an L4 session between two
//! scripted peers. [`selection`] plans requests with scripted choices.
//! [`l4_selection`] chooses TCP and UDP backends while configs change.
//! [`tls_names`] asks for names while HTTPS and TLS listeners come and go.
//! [`accept`] runs an accept loop that runs out of files.
//! [`ejection`] ejects endpoints from several worker threads. [`verdict`]
//! then checks that, from every reachable state, the
//! dataplane settles in a good one once the events stop. [`scenarios`],
//! [`startup_scenarios`], [`mirror_scenarios`], [`idle_scenarios`],
//! [`selection_scenarios`], [`l4_selection_scenarios`], [`tls_names_scenarios`],
//! [`accept_scenarios`] and [`ejection_scenarios`] hold the named worlds.
//!
//! [`ListenerManager::tick`]: crate::listener_manager::ListenerManager::tick
//! [`receive_configs`]: crate::config_receiver::receive_configs
//! [`StartupGate`]: crate::bootstrap::StartupGate

mod accept;
mod accept_scenarios;
mod ejection;
mod ejection_scenarios;
mod explore;
mod idle;
mod idle_scenarios;
mod l4_selection;
mod l4_selection_scenarios;
mod mirror;
mod mirror_scenarios;
mod run;
mod scenarios;
mod selection;
mod selection_scenarios;
mod startup;
mod startup_scenarios;
mod tls_names;
mod tls_names_scenarios;
mod verdict;
mod world;

pub(crate) use ejection::{held_timer, timer_done};

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use tokio::time::Instant;

use crate::config_receiver::AppliedConfig as Identity;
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

/// A deliberate fault in production code, which the model must detect.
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
    /// Keep the claimed and live identity when a config is refused.
    KeepIdentityOnRefusal,
    /// Do not track an installed config with unsupported auth as live.
    ForgetLiveIdentity,
    /// Track such a config by its fingerprint, but not by its version.
    ForgetLiveVersion,
    /// Report and advertise a config with unsupported auth.
    ClaimUnsupportedAuth,
    /// Count a heartbeat as the first config.
    HeartbeatConfigures,
    /// Report a config whose install failed.
    ClaimFailedInstall,
    /// Open the startup gate before the report is finished.
    ConfigureBeforeReport,
    /// Wait for the answer to a report without a limit.
    WaitForReport,
    /// Never send a failed report again.
    ReportOnce,
    /// Do not report again after a reconnect.
    SilentAfterReconnect,
    /// Keep retrying the report of a config that may no longer be claimed.
    RetryWithdrawnReport,
    /// Do not reset the reconnect backoff when a stream ends cleanly.
    KeepBackoffAfterCleanEnd,
    /// Restart the grace period with each failed reconnect.
    RestartGrace,
    /// Check the startup deadline before the first config.
    GateChecksDeadlineFirst,
    /// Never give up on the first config.
    GateNeverExpires,
    /// Select mirrors although route auth has not allowed the request yet.
    MirrorBeforeAuth,
    /// Announce a body to the mirror without sending it, as before §4.3.
    MirrorHeadersOnly,
    /// Leave out the parts a full queue has no room for.
    SkipOverflowingPart,
    /// Queue without a limit.
    UnboundedMirrorQueue,
    /// Queue slices that keep the connection's read buffer alive.
    QueueReadBuffer,
    /// Let a stalled mirror hold its slot for ever.
    MirrorWaitsForever,
    /// Let a client that pauses its upload hold a mirror's slot for ever.
    MirrorWaitsForIdleClient,
    /// Wait for the rest of the body although the target has closed.
    MirrorOutlivesTarget,
    /// End the mirrored body normally although the client gave up.
    EndAbortedMirror,
    DropMirrorTrailers,
    /// Do not count mirrors that failed.
    HideMirrorFailure,
    /// Close an L4 session when the timer of one direction fires, without
    /// looking at the activity of the other.
    TrustStaleTimer,
    /// Give a direction a whole new idle timeout whenever its timer fires too
    /// early, as before §4.4.
    RestartIdleTimer,
    /// Write a chunk from its start again after a partial write.
    ResendWrittenPrefix,
    /// Count a write as activity only once the whole chunk is written.
    IgnorePartialWrites,
    /// Leave bytes in a TLS stream that could not send them, as before §4.4.
    SkipFlush,
    /// Wait for the shutdown after EOF without a limit, as before §4.4.
    UnboundedShutdown,
    /// Count the start of a shutdown as activity.
    FreshShutdownBudget,
    /// Report a shutdown that timed out as a clean end.
    SwallowShutdownTimeout,
    /// Send the requests of a route whose weights are all zero to its first
    /// backend, as before §4.4.
    ForwardZeroTotal,
    /// Send them to the route's ordinary backend, as if it had no weights.
    ZeroTotalUsesRoute,
    /// Take a position of the rotation for them.
    ZeroTotalDrawsPosition,
    /// Answer them without asking the route's authorization server.
    ZeroTotalSkipsAuth,
    /// Restart the rotation of a TCP or UDP target with each config, as before
    /// §4.5.
    RestartL4Rotation,
    /// Keep the target of another listener that has the same port and backends.
    KeepOtherListenersRotation,
    /// Keep a target whose backends have changed.
    KeepChangedBackends,
    /// Let a UDP listener take over the target of an equal TCP listener.
    ShareTcpRotation,
    /// Look up TCP and UDP backends without their namespace, as before §4.5.
    L4IgnoresNamespace,
    /// Look up a qualified backend by its name if the config has no groups.
    QualifiedNameOnlyFallback,
    /// Give each weighted backend the first position of the next one.
    InclusiveInterval,
    /// Give a TLS listener every name that it matches, as before §4.6.
    TlsListenersFirst,
    /// Give an HTTPS listener every name that it matches.
    HttpsListenersFirst,
    /// Let the HTTPS listeners of other ports take names too.
    OtherPortsTakeNames,
    /// Accept again at once when no more files can be opened, as before §4.7.
    RetryAcceptAtOnce,
    /// Pause also when the client of one connection has closed it.
    PauseAfterEveryAcceptError,
    /// Finish the pause although the drain has started.
    PauseOutlivesDrain,
    /// Take a connection from the queue and serve nobody.
    DropAccepted,
    /// Roll for mirrors that get all requests, or none.
    RollForCertainMirror,
    /// Eject without checking again, under the lock, that another endpoint is
    /// ready, as before §5.1.
    EjectUnchecked,
    /// Let the timer of an ejection lift a later one, as before §5.1.
    StaleTimerReadmits,
    /// Give up a selection whose scan found no ready endpoint.
    SelectWithoutRescan,
    /// Count each pool's ejection during one outage as an outage of its own.
    CountEveryEjection,
    /// Do not tell the model that a timer has readmitted its endpoint. A fault
    /// of the harness, which must end the search as inconclusive.
    LoseTimerDone,
}

thread_local! {
    static ACTIVE: Cell<Option<Mutation>> = const { Cell::new(None) };
    static WALL_NOW: Cell<Option<SystemTime>> = const { Cell::new(None) };
    static BACKOFF: Cell<u64> = const { Cell::new(0) };
    static IDENTITY: RefCell<Identity> = RefCell::default();
    static IDLE_DEADLINES: Cell<Option<[Instant; 2]>> = const { Cell::new(None) };
}

/// The scripted wall clock, if a model runs on this thread.
pub(crate) fn wall_now() -> Option<SystemTime> {
    WALL_NOW.get()
}

/// Called by the receiver before each connection with the delay after a failed
/// one, for the model's state key.
pub(crate) fn record_backoff(ms: u64) {
    BACKOFF.set(ms);
}

/// Called by the receiver after each config, for the model's state key.
pub(crate) fn record_identity(applied: &Identity) {
    IDENTITY.with_borrow_mut(|identity| identity.clone_from(applied));
}

/// Called by an L4 session when it starts to wait, with its deadline and its
/// timer, for the model's state key.
pub(crate) fn record_idle_deadlines(deadline: Instant, timer: Instant) {
    IDLE_DEADLINES.set(Some([deadline, timer]));
}

fn idle_deadlines() -> [Instant; 2] {
    IDLE_DEADLINES.get().expect("a session has started")
}

impl Mutation {
    pub(crate) fn active() -> Option<Self> {
        ACTIVE.get()
    }

    pub(crate) fn is_active(self) -> bool {
        Self::active() == Some(self)
    }

    /// Activates the current thread's fault on the thread that calls the result.
    fn inherit() -> impl Fn() + Sync {
        let active = Self::active();
        move || ACTIVE.set(active)
    }

    /// Run `f` with this fault active on the current thread.
    fn during<T>(self, f: impl FnOnce() -> T) -> T {
        let _active = self.activate();
        f()
    }

    /// Keep this fault active on the current thread until the guard is dropped.
    pub(crate) fn activate(self) -> Active {
        ACTIVE.set(Some(self));
        Active
    }
}

pub(crate) struct Active;

impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.set(None);
    }
}
