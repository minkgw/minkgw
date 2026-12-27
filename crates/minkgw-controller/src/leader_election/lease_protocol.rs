use std::time::Duration;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, PostParams};
use tokio_util::sync::CancellationToken;

use crate::clock::{MonotonicClock, MonotonicInstant, timeout, timeout_at};
use crate::reconcilers::controller_name;
use crate::status::api_code;

use super::installs::CONTROLLER_NAME_ANNOTATION;
use super::{
    FIELD_MANAGER, LEASE_DURATION_SECONDS, LeaderElector, RELEASE_LEASE_TIMEOUT,
    RENEW_DEADLINE_SECS, RETRY_PERIOD_SECS,
};

/// Timing parameters for Lease acquisition, renewal deadline fencing, and retries.
#[derive(Debug, Clone, Copy)]
pub struct LeaseTiming {
    pub lease_duration_secs: i32,
    pub renew_deadline: Duration,
    pub retry_period: Duration,
}

impl Default for LeaseTiming {
    fn default() -> Self {
        Self {
            lease_duration_secs: LEASE_DURATION_SECONDS,
            renew_deadline: Duration::from_secs(RENEW_DEADLINE_SECS),
            retry_period: Duration::from_secs(RETRY_PERIOD_SECS),
        }
    }
}

pub(super) fn now_micro_time() -> MicroTime {
    MicroTime(Timestamp::now())
}

/// Local monotonic observation of another holder's Lease record (`client-go` style).
/// Never compares remote `renewTime` against local wall-clock `Timestamp::now()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseObservation {
    pub holder_identity: String,
    pub renew_time: Option<Timestamp>,
    pub lease_transitions: i32,
    pub observed_at: MonotonicInstant,
}

impl LeaseObservation {
    pub fn can_take_over(
        observation: &mut Option<Self>,
        holder: &str,
        renew_time: Option<Timestamp>,
        transitions: i32,
        lease_duration_secs: i32,
        now: MonotonicInstant,
    ) -> bool {
        if holder.is_empty() {
            *observation = None;
            return true;
        }

        if let Some(prev) = observation.as_ref()
            && prev.holder_identity == holder
            && prev.renew_time == renew_time
            && prev.lease_transitions == transitions
        {
            let duration = Duration::from_secs(lease_duration_secs.max(0) as u64);
            return now.saturating_duration_since(prev.observed_at) >= duration;
        }

        *observation = Some(Self {
            holder_identity: holder.to_string(),
            renew_time,
            lease_transitions: transitions,
            observed_at: now,
        });
        false
    }
}

fn lease_post_params() -> PostParams {
    PostParams {
        field_manager: Some(FIELD_MANAGER.to_string()),
        ..Default::default()
    }
}

fn lease_holder(lease: &Lease) -> &str {
    lease
        .spec
        .as_ref()
        .and_then(|s| s.holder_identity.as_deref())
        .unwrap_or("")
}

fn controller_name_annotation() -> (String, String) {
    (
        CONTROLLER_NAME_ANNOTATION.to_string(),
        controller_name().to_string(),
    )
}

fn stamp_lease<'a>(
    lease: &'a mut Lease,
    lease_name: &str,
    identity: &str,
    duration_secs: i32,
    now_ts: MicroTime,
) -> &'a mut LeaseSpec {
    lease.metadata.name = Some(lease_name.to_string());
    lease
        .metadata
        .annotations
        .get_or_insert_default()
        .extend([controller_name_annotation()]);
    let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
    spec.holder_identity = Some(identity.to_string());
    spec.renew_time = Some(now_ts);
    spec.lease_duration_seconds = Some(duration_secs);
    spec
}

async fn get_lease_opt(
    leases: &Api<Lease>,
    lease_name: &str,
) -> Result<Option<Lease>, kube::Error> {
    match leases.get(lease_name).await {
        Ok(lease) => Ok(Some(lease)),
        Err(e) if api_code(&e) == Some(404) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn get_if_held(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
) -> Result<Option<Lease>, kube::Error> {
    Ok(get_lease_opt(leases, lease_name)
        .await?
        .filter(|lease| lease_holder(lease) == identity))
}

async fn replace_cas(
    leases: &Api<Lease>,
    lease_name: &str,
    updated: &Lease,
) -> Result<bool, kube::Error> {
    match leases
        .replace(lease_name, &lease_post_params(), updated)
        .await
    {
        Ok(_) => Ok(true),
        Err(e) if matches!(api_code(&e), Some(404 | 409)) => Ok(false),
        Err(e) => Err(e),
    }
}

struct AcquireCtx<'a> {
    leases: &'a Api<Lease>,
    lease_name: &'a str,
    identity: &'a str,
    timing: LeaseTiming,
    clock: &'a dyn MonotonicClock,
    wall_origin: Option<Timestamp>,
    #[cfg(all(test, not(coverage)))]
    observation_mirror: Option<&'a std::sync::Mutex<Option<LeaseObservation>>>,
}

impl AcquireCtx<'_> {
    fn sync_observation(&self, observation: &Option<LeaseObservation>) {
        #[cfg(all(test, not(coverage)))]
        if let Some(mirror) = self.observation_mirror {
            *mirror.lock().unwrap_or_else(|e| e.into_inner()) = observation.clone();
        }
        #[cfg(not(all(test, not(coverage))))]
        let _ = observation;
    }
}

/// Attempt to acquire (or reclaim) the Lease using optimistic `resourceVersion` CAS.
#[cfg(test)]
pub(super) async fn try_acquire(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
    observation: &mut Option<LeaseObservation>,
    timing: LeaseTiming,
    clock: &dyn MonotonicClock,
    wall_origin: Option<Timestamp>,
) -> Result<bool, kube::Error> {
    try_acquire_inner(
        AcquireCtx {
            leases,
            lease_name,
            identity,
            timing,
            clock,
            wall_origin,
            #[cfg(all(test, not(coverage)))]
            observation_mirror: None,
        },
        observation,
    )
    .await
}

async fn try_acquire_inner(
    ctx: AcquireCtx<'_>,
    observation: &mut Option<LeaseObservation>,
) -> Result<bool, kube::Error> {
    let AcquireCtx {
        leases,
        lease_name,
        identity,
        timing,
        clock,
        wall_origin,
        ..
    } = ctx;
    let wall_now = |clock: &dyn MonotonicClock| match wall_origin {
        Some(origin) => MicroTime(origin + clock.now().as_duration()),
        None => now_micro_time(),
    };
    match get_lease_opt(leases, lease_name).await? {
        Some(existing) => {
            let holder = lease_holder(&existing);
            let spec = existing.spec.as_ref();
            let renew_time = spec.and_then(|s| s.renew_time.as_ref()).map(|t| t.0);
            let transitions = spec.and_then(|s| s.lease_transitions).unwrap_or(0);
            let duration_secs = spec
                .and_then(|s| s.lease_duration_seconds)
                .unwrap_or(timing.lease_duration_secs);

            if holder == identity {
                let mut updated = existing;
                let now_ts = wall_now(clock);
                let spec = stamp_lease(
                    &mut updated,
                    lease_name,
                    identity,
                    timing.lease_duration_secs,
                    now_ts.clone(),
                );
                spec.acquire_time.get_or_insert(now_ts);
                spec.lease_transitions.get_or_insert(0);
                return replace_cas(leases, lease_name, &updated).await;
            }

            #[cfg(all(test, not(coverage)))]
            let wall_takeover = if crate::esr_model::mutations::compare_wall_clock_for_takeover() {
                let duration = Duration::from_secs(duration_secs.max(0) as u64);
                let can = holder.is_empty()
                    || renew_time.is_some_and(|rt| wall_now(clock).0 >= rt + duration);
                Some(can)
            } else {
                None
            };
            #[cfg(not(all(test, not(coverage))))]
            let wall_takeover: Option<bool> = None;

            let can_take = match wall_takeover {
                Some(can) => can,
                None => {
                    let can = LeaseObservation::can_take_over(
                        observation,
                        holder,
                        renew_time,
                        transitions,
                        duration_secs,
                        clock.now(),
                    );
                    ctx.sync_observation(observation);
                    can
                }
            };
            if !can_take {
                return Ok(false);
            }

            let mut updated = existing;
            let now_ts = wall_now(clock);
            let spec = stamp_lease(
                &mut updated,
                lease_name,
                identity,
                timing.lease_duration_secs,
                now_ts.clone(),
            );
            spec.acquire_time = Some(now_ts);
            spec.lease_transitions = Some(transitions + 1);

            let won = replace_cas(leases, lease_name, &updated).await?;
            if won {
                *observation = None;
                ctx.sync_observation(observation);
            }
            Ok(won)
        }
        None => {
            let now = wall_now(clock);
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(lease_name.to_string()),
                    annotations: Some([controller_name_annotation()].into()),
                    ..Default::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(identity.to_string()),
                    acquire_time: Some(now.clone()),
                    renew_time: Some(now),
                    lease_duration_seconds: Some(timing.lease_duration_secs),
                    lease_transitions: Some(0),
                    ..Default::default()
                }),
            };
            match leases.create(&lease_post_params(), &lease).await {
                Ok(_) => {
                    *observation = None;
                    ctx.sync_observation(observation);
                    Ok(true)
                }
                Err(e) if api_code(&e) == Some(409) => Ok(false),
                Err(e) => Err(e),
            }
        }
    }
}

/// Renew an actively held Lease using optimistic `resourceVersion` CAS.
/// Returns `Ok(false)` immediately if the Lease vanished, another holder owns it,
/// or `replace()` hits `409 Conflict`. Caller must bound the entire call with
/// `crate::clock::timeout_at(clock, deadline, ...)`.
pub(super) async fn try_renew(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
    timing: LeaseTiming,
    now_ts: MicroTime,
) -> Result<bool, kube::Error> {
    let Some(mut updated) = get_if_held(leases, lease_name, identity).await? else {
        return Ok(false);
    };
    stamp_lease(
        &mut updated,
        lease_name,
        identity,
        timing.lease_duration_secs,
        now_ts,
    );
    replace_cas(leases, lease_name, &updated).await
}

/// Read-only ownership check used during voluntary shutdown so the outgoing
/// leader never extends the Lease via `PUT` while draining, yet fences
/// immediately if the Lease is deleted or acquired by another holder.
async fn check_lease_ownership(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
) -> Result<bool, kube::Error> {
    Ok(get_if_held(leases, lease_name, identity).await?.is_some())
}

enum FenceReason {
    DeadlineExceeded,
    DeadlineReachedBeforeAttempt,
    Lost,
    AttemptTimedOut { read_only: bool },
}

async fn renew_until_lost(
    elector: &LeaderElector,
    leases: &Api<Lease>,
    acquired_at: MonotonicInstant,
    stop_renewing: &CancellationToken,
    shutdown: &CancellationToken,
) -> Option<FenceReason> {
    let mut last_renewed_ok = acquired_at;
    let mut last_ok_probe = acquired_at;
    let mut last_was_error = false;
    let timing = elector.timing;
    let clock = elector.clock.as_ref();

    loop {
        if shutdown.is_cancelled() {
            return None;
        }
        let deadline = last_renewed_ok + timing.renew_deadline;
        let now = clock.now();
        if now >= deadline {
            return Some(FenceReason::DeadlineExceeded);
        }

        let next_attempt = if last_was_error {
            (now + timing.retry_period).min(deadline)
        } else {
            (last_ok_probe + timing.retry_period).min(deadline)
        };

        if next_attempt > now {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return None,
                _ = clock.sleep_until(next_attempt) => {}
            }
        }
        if shutdown.is_cancelled() {
            return None;
        }

        let attempt_started = clock.now();
        if attempt_started >= deadline {
            return Some(FenceReason::DeadlineReachedBeforeAttempt);
        }

        let read_only = stop_renewing.is_cancelled();
        let kind = if read_only {
            "ownership probe"
        } else {
            "renewal"
        };
        let res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return None,
            res = timeout_at(
                clock,
                deadline,
                async {
                    if read_only {
                        check_lease_ownership(
                            leases,
                            &elector.config.lease_name,
                            &elector.config.identity,
                        )
                        .await
                    } else {
                        try_renew(
                            leases,
                            &elector.config.lease_name,
                            &elector.config.identity,
                            timing,
                            elector.now_micro_time(),
                        )
                        .await
                    }
                },
            ) => res,
        };

        match res {
            Ok(Ok(true)) => {
                #[cfg(all(test, not(coverage)))]
                let anchor = if crate::esr_model::mutations::anchor_lease_at_response_time() {
                    clock.now()
                } else {
                    attempt_started
                };
                #[cfg(not(all(test, not(coverage))))]
                let anchor = attempt_started;

                last_ok_probe = anchor;
                if !read_only {
                    last_renewed_ok = anchor;
                }
                last_was_error = false;
                log::debug!(
                    "leader election: {} lease {}/{}",
                    if read_only {
                        "verified ownership of"
                    } else {
                        "renewed"
                    },
                    elector.config.namespace,
                    elector.config.lease_name
                );
            }
            Ok(Ok(false)) => return Some(FenceReason::Lost),
            Ok(Err(e)) => {
                last_was_error = true;
                elector.metrics.inc_renew_errors();
                log::warn!(
                    "leader election: transient {} error for {}/{}: {}; retrying before deadline",
                    kind,
                    elector.config.namespace,
                    elector.config.lease_name,
                    e
                );
            }
            Err(_elapsed) => {
                elector.metrics.inc_renew_errors();
                return Some(FenceReason::AttemptTimedOut { read_only });
            }
        }
    }
}

pub(super) enum AcquireOutcome {
    Acquired(MonotonicInstant),
    HeldByOther,
    Error(kube::Error),
    TimedOut,
    Cancelled,
}

pub(super) async fn try_acquire_attempt(
    elector: &LeaderElector,
    leases: &Api<Lease>,
    observation: &mut Option<LeaseObservation>,
    shutdown: &CancellationToken,
) -> AcquireOutcome {
    let attempt_started = elector.clock.now();
    let res = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return AcquireOutcome::Cancelled,
        res = timeout(
            elector.clock.as_ref(),
            elector.timing.renew_deadline,
            try_acquire_inner(
                AcquireCtx {
                    leases,
                    lease_name: &elector.config.lease_name,
                    identity: &elector.config.identity,
                    timing: elector.timing,
                    clock: elector.clock.as_ref(),
                    wall_origin: elector.wall_origin,
                    #[cfg(all(test, not(coverage)))]
                    observation_mirror: Some(&elector.last_observation),
                },
                observation,
            ),
        ) => res,
    };

    match res {
        Ok(Ok(true)) => {
            #[cfg(all(test, not(coverage)))]
            let acquired_at = if crate::esr_model::mutations::anchor_lease_at_response_time() {
                elector.clock.now()
            } else {
                attempt_started
            };
            #[cfg(not(all(test, not(coverage))))]
            let acquired_at = attempt_started;
            AcquireOutcome::Acquired(acquired_at)
        }
        Ok(Ok(false)) => AcquireOutcome::HeldByOther,
        Ok(Err(e)) => AcquireOutcome::Error(e),
        Err(_elapsed) => AcquireOutcome::TimedOut,
    }
}

pub(super) fn spawn_renewal(
    elector: &LeaderElector,
    acquired_at: MonotonicInstant,
    stop_renewing: CancellationToken,
    shutdown: CancellationToken,
) -> (
    tokio::sync::watch::Receiver<bool>,
    tokio::task::JoinHandle<()>,
) {
    let (leader_tx, leader_rx) = tokio::sync::watch::channel(true);
    let elector = elector.clone();

    let handle = tokio::spawn(async move {
        let leases: Api<Lease> = Api::namespaced(elector.client.clone(), &elector.config.namespace);
        if let Some(reason) =
            renew_until_lost(&elector, &leases, acquired_at, &stop_renewing, &shutdown).await
        {
            match reason {
                FenceReason::DeadlineExceeded => log::error!(
                    "leader election: renewal deadline ({:?}) exceeded for {}/{}, fencing",
                    elector.timing.renew_deadline,
                    elector.config.namespace,
                    elector.config.lease_name
                ),
                FenceReason::DeadlineReachedBeforeAttempt => log::error!(
                    "leader election: renewal deadline ({:?}) reached before attempt for {}/{}, fencing",
                    elector.timing.renew_deadline,
                    elector.config.namespace,
                    elector.config.lease_name
                ),
                FenceReason::Lost => log::error!(
                    "leader election: lost lease {}/{} (held by another instance or CAS conflict), fencing",
                    elector.config.namespace,
                    elector.config.lease_name
                ),
                FenceReason::AttemptTimedOut { read_only } => log::error!(
                    "leader election: {} attempt timed out at {:?} deadline for {}/{}, fencing",
                    if read_only {
                        "ownership probe"
                    } else {
                        "renewal"
                    },
                    elector.timing.renew_deadline,
                    elector.config.namespace,
                    elector.config.lease_name
                ),
            }
            elector.metrics.set_is_leader(false);
            let _ = leader_tx.send(false);
        }
    });

    (leader_rx, handle)
}

pub(super) async fn release(elector: &LeaderElector) {
    let leases: Api<Lease> = Api::namespaced(elector.client.clone(), &elector.config.namespace);
    let release_fut = async {
        let mut released = match get_if_held(
            &leases,
            &elector.config.lease_name,
            &elector.config.identity,
        )
        .await
        {
            Ok(Some(existing)) => existing,
            Ok(None) => return,
            Err(e) => {
                log::warn!("leader election: could not read lease before release: {e}");
                return;
            }
        };
        stamp_lease(
            &mut released,
            &elector.config.lease_name,
            "",
            1,
            elector.now_micro_time(),
        );
        match replace_cas(&leases, &elector.config.lease_name, &released).await {
            Ok(true) => log::info!(
                "leader election: released lease {}/{}",
                elector.config.namespace,
                elector.config.lease_name
            ),
            Ok(false) => log::debug!(
                "leader election: lease {}/{} changed before release completed",
                elector.config.namespace,
                elector.config.lease_name
            ),
            Err(e) => log::warn!("leader election: failed to release lease: {e}"),
        }
    };

    if timeout(elector.clock.as_ref(), RELEASE_LEASE_TIMEOUT, release_fut)
        .await
        .is_err()
    {
        log::warn!(
            "leader election: timed out releasing lease {}/{}",
            elector.config.namespace,
            elector.config.lease_name
        );
    }
}
