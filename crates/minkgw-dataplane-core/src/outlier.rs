//! Passive outlier ejection.
//!
//! Round robin on its own keeps sending a share of requests to an endpoint
//! that refuses connections until Kubernetes takes it out of the EndpointSlice,
//! which for a pod that is up but broken (or blackholed) can be never. This
//! module watches what requests actually experience and takes a failing
//! endpoint out of rotation for a while: a connect failure ejects at once
//! (there is no ambiguity in a refused connection), a run of 5xx responses
//! ejects after [`OutlierConfig::consecutive_5xx`] in a row. Each further
//! ejection of the same endpoint lasts longer, up to a cap, and the count
//! decays once it has behaved for the cap's length. The last ready endpoint of
//! a pool is never ejected: a slow answer beats none.
//!
//! An ejection belongs to one [`Pool`], which also holds its end, so selection
//! stays a single `ready()` check per candidate. A pool rebuilt because its
//! endpoints changed starts with everything enabled, and an endpoint that is
//! still failing is ejected again on its next failure there. The same holds for
//! an endpoint that several Services share. Only the failure history is kept
//! per address: the run of 5xx responses and the number of outages.

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use std::net::SocketAddr;
use tokio::time::Instant;

#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::pool::Pool;

/// When an endpoint is ejected and for how long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlierConfig {
    /// 5xx responses in a row that eject an endpoint. A connect failure always
    /// ejects on the first occurrence.
    pub consecutive_5xx: u32,
    /// First ejection lasts this long; the n-th lasts n times as long.
    pub base_ejection: Duration,
    /// Longest a single ejection lasts; also how long an endpoint must behave
    /// before its ejection count resets.
    pub max_ejection: Duration,
}

impl Default for OutlierConfig {
    fn default() -> Self {
        Self {
            consecutive_5xx: 5,
            base_ejection: Duration::from_secs(10),
            max_ejection: Duration::from_secs(300),
        }
    }
}

#[derive(Debug)]
struct EndpointRecord {
    consecutive_5xx: u32,
    ejections: u32,
    /// End of the ejection that started the current outage. Another pool that
    /// ejects the endpoint before then does not raise `ejections`.
    outage_until: Option<Instant>,
    /// End of the latest ejection in any pool.
    ejected_until: Option<Instant>,
    last_seen: Instant,
}

impl Default for EndpointRecord {
    fn default() -> Self {
        Self {
            consecutive_5xx: 0,
            ejections: 0,
            outage_until: None,
            ejected_until: None,
            last_seen: Instant::now(),
        }
    }
}

/// Records kept before stale endpoints (not seen for an hour) are dropped.
const PRUNE_ABOVE: usize = 4096;
const STALE_AFTER: Duration = Duration::from_secs(3600);

/// Failure history by address, for every pool the data plane talks to.
pub struct Outliers {
    config: OutlierConfig,
    endpoints: DashMap<SocketAddr, EndpointRecord>,
}

impl Outliers {
    pub fn new(config: OutlierConfig) -> Self {
        Self {
            config,
            endpoints: DashMap::new(),
        }
    }

    /// A connect to `addr` failed. Ejects it unless it is the pool's last
    /// ready endpoint or already out; returns how long it is out for.
    pub fn connect_failed(&self, lb: &Arc<Pool>, addr: &SocketAddr) -> Option<Duration> {
        self.eject(lb, addr)
    }

    /// `addr` answered `status`. A 5xx counts towards ejection; anything else
    /// clears the run and, after a long enough quiet spell, the ejection count.
    pub fn responded(&self, lb: &Arc<Pool>, addr: &SocketAddr, status: u16) -> Option<Duration> {
        let now = Instant::now();
        let eject = {
            let mut rec = self.endpoints.entry(*addr).or_default();
            rec.last_seen = now;
            if status >= 500 {
                rec.consecutive_5xx += 1;
                rec.consecutive_5xx >= self.config.consecutive_5xx
            } else {
                rec.consecutive_5xx = 0;
                if rec.ejections > 0
                    && rec.ejected_until.is_some_and(|until| {
                        now.saturating_duration_since(until) >= self.config.max_ejection
                    })
                {
                    rec.ejections = 0;
                    rec.outage_until = None;
                    rec.ejected_until = None;
                }
                false
            }
        };
        if eject { self.eject(lb, addr) } else { None }
    }

    fn eject(&self, lb: &Arc<Pool>, addr: &SocketAddr) -> Option<Duration> {
        // Cheap answer for the common refusal: an endpoint without a peer.
        if !lb.can_eject(addr) {
            return None;
        }
        #[cfg(all(test, not(coverage)))]
        minkgw_model_check::race::checkpoint("eject");
        let (duration, until) = lb.eject(addr, |now| self.record_ejection(addr, now))?;
        let lb = Arc::clone(lb);
        let addr = *addr;
        tokio::spawn(async move {
            let timer = tokio::time::sleep_until(until);
            #[cfg(all(test, not(coverage)))]
            let timer = crate::dp_model::held_timer((Arc::as_ptr(&lb).addr(), addr, until), timer);
            timer.await;
            lb.readmit(&addr, until);
            #[cfg(all(test, not(coverage)))]
            crate::dp_model::timer_done((Arc::as_ptr(&lb).addr(), addr, until));
        });
        self.prune(Instant::now());
        Some(duration)
    }

    /// Count an ejection of `addr` that starts `now`; returns how long it
    /// lasts. Pools that eject the same endpoint during one outage each have
    /// their own ejection, but the outage counts once.
    fn record_ejection(&self, addr: &SocketAddr, now: Instant) -> Duration {
        let mut rec = self.endpoints.entry(*addr).or_default();
        let new_outage = rec.outage_until.is_none_or(|until| until <= now);
        #[cfg(all(test, not(coverage)))]
        let new_outage = new_outage || Mutation::CountEveryEjection.is_active();
        if new_outage {
            rec.ejections += 1;
        }
        let duration = self
            .config
            .base_ejection
            .saturating_mul(rec.ejections)
            .min(self.config.max_ejection);
        if new_outage {
            rec.outage_until = Some(now + duration);
        }
        rec.ejected_until = Some(now + duration);
        rec.consecutive_5xx = 0;
        rec.last_seen = now;
        duration
    }

    /// The outages of `addr` and what is left of the current one, for the
    /// model's state key.
    #[cfg(all(test, not(coverage)))]
    pub(crate) fn outage(&self, addr: &SocketAddr) -> (u32, Duration) {
        self.endpoints.get(addr).map_or_else(Default::default, |r| {
            let left = r.outage_until.map(|end| end - Instant::now());
            (r.ejections, left.unwrap_or_default())
        })
    }

    fn prune(&self, now: Instant) {
        if self.endpoints.len() > PRUNE_ABOVE {
            self.endpoints
                .retain(|_, rec| now.saturating_duration_since(rec.last_seen) < STALE_AFTER);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(addrs: &[&str]) -> Arc<Pool> {
        Arc::new(Pool::new(addrs.iter().map(|a| a.parse().unwrap())))
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ready(lb: &Pool, addr: &str) -> bool {
        lb.ready(&addr.parse().unwrap())
    }

    fn quick() -> Outliers {
        Outliers::new(OutlierConfig {
            consecutive_5xx: 3,
            base_ejection: Duration::from_millis(50),
            max_ejection: Duration::from_millis(120),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_failure_ejects_at_once_and_the_endpoint_comes_back() {
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        let bad = addr("10.0.0.1:80");
        let out = outliers.connect_failed(&lb, &bad).expect("ejected");
        assert_eq!(out, Duration::from_millis(50));
        assert!(!ready(&lb, "10.0.0.1:80"));
        assert!(ready(&lb, "10.0.0.2:80"));
        // Selection never lands on it while it is out.
        for _ in 0..20 {
            assert_eq!(lb.select().unwrap(), addr("10.0.0.2:80"));
        }
        // Already out: a second failure does not stack another ejection.
        assert!(outliers.connect_failed(&lb, &bad).is_none());
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert!(
            ready(&lb, "10.0.0.1:80"),
            "re-enabled when the ejection ends"
        );
        assert!(lb.ejected_for(&bad).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_ejections_grow_to_the_cap_and_decay_after_good_behaviour() {
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        let bad = addr("10.0.0.1:80");
        assert_eq!(
            outliers.connect_failed(&lb, &bad),
            Some(Duration::from_millis(50))
        );
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert_eq!(
            outliers.connect_failed(&lb, &bad),
            Some(Duration::from_millis(100))
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            outliers.connect_failed(&lb, &bad),
            Some(Duration::from_millis(120)),
            "capped"
        );
        // Quiet for longer than the cap after the ejection ended: the count resets.
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert!(outliers.responded(&lb, &bad, 200).is_none());
        assert_eq!(
            outliers.connect_failed(&lb, &bad),
            Some(Duration::from_millis(50))
        );
    }

    /// The record and the timer that ends the ejection use the same clock.
    #[tokio::test(start_paused = true)]
    async fn an_ejection_ends_exactly_when_its_record_says() {
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        let bad = addr("10.0.0.1:80");
        let ms = Duration::from_millis;
        assert_eq!(outliers.connect_failed(&lb, &bad), Some(ms(50)));
        tokio::time::sleep(ms(49)).await;
        assert_eq!(lb.ejected_for(&bad), Some(ms(1)));
        assert!(!ready(&lb, "10.0.0.1:80"));
        assert!(outliers.connect_failed(&lb, &bad).is_none());
        tokio::time::sleep(ms(1)).await;
        // The timer of the ejection is due at the same instant.
        tokio::task::yield_now().await;
        assert_eq!(lb.ejected_for(&bad), None);
        assert!(ready(&lb, "10.0.0.1:80"));
        assert_eq!(outliers.connect_failed(&lb, &bad), Some(ms(100)));
        // The count resets once the endpoint has behaved for the cap, 120 ms.
        tokio::time::sleep(ms(100 + 119)).await;
        assert!(outliers.responded(&lb, &bad, 200).is_none());
        assert_eq!(outliers.connect_failed(&lb, &bad), Some(ms(120)));
        tokio::time::sleep(ms(120 + 120)).await;
        assert!(outliers.responded(&lb, &bad, 200).is_none());
        assert_eq!(outliers.connect_failed(&lb, &bad), Some(ms(50)));
    }

    #[tokio::test]
    async fn the_last_ready_endpoint_is_never_ejected() {
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        assert!(outliers.connect_failed(&lb, &addr("10.0.0.1:80")).is_some());
        assert!(outliers.connect_failed(&lb, &addr("10.0.0.2:80")).is_none());
        assert!(ready(&lb, "10.0.0.2:80"));
        assert!(lb.select().is_some());
        // A pool of one is never touched at all.
        let single = pool(&["10.0.0.9:80"]);
        assert!(
            outliers
                .connect_failed(&single, &addr("10.0.0.9:80"))
                .is_none()
        );
        assert!(ready(&single, "10.0.0.9:80"));
    }

    #[tokio::test]
    async fn five_xx_eject_only_in_a_run_and_a_success_clears_it() {
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        let flaky = addr("10.0.0.1:80");
        assert!(outliers.responded(&lb, &flaky, 503).is_none());
        assert!(outliers.responded(&lb, &flaky, 500).is_none());
        assert!(
            outliers.responded(&lb, &flaky, 204).is_none(),
            "a success ends the run"
        );
        assert!(outliers.responded(&lb, &flaky, 502).is_none());
        assert!(outliers.responded(&lb, &flaky, 502).is_none());
        assert!(ready(&lb, "10.0.0.1:80"));
        assert!(
            outliers.responded(&lb, &flaky, 502).is_some(),
            "third in a row"
        );
        assert!(!ready(&lb, "10.0.0.1:80"));
        // 4xx are the client's problem, not the endpoint's.
        let other = addr("10.0.0.2:80");
        for _ in 0..10 {
            assert!(outliers.responded(&lb, &other, 404).is_none());
        }
        assert!(ready(&lb, "10.0.0.2:80"));
    }

    #[tokio::test]
    async fn an_address_not_in_the_pool_is_ignored() {
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        assert!(outliers.connect_failed(&lb, &addr("10.9.9.9:80")).is_none());
        assert!(ready(&lb, "10.0.0.1:80") && ready(&lb, "10.0.0.2:80"));
    }

    /// A failure can be recorded after an ejection has ended but before its
    /// timer has run. It starts an ejection of its own, which the old timer
    /// must leave alone.
    #[tokio::test(start_paused = true)]
    async fn a_late_timer_does_not_lift_the_next_ejection() {
        let ms = Duration::from_millis;
        for endpoints in [
            &["10.0.0.1:80", "10.0.0.2:80"][..],
            &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"],
        ] {
            let lb = pool(endpoints);
            let outliers = quick();
            let bad = addr("10.0.0.1:80");
            assert_eq!(outliers.connect_failed(&lb, &bad), Some(ms(50)));
            tokio::time::sleep(ms(50)).await;
            assert!(!lb.ready(&bad), "the timer has not run yet");
            assert_eq!(outliers.connect_failed(&lb, &bad), Some(ms(100)));
            tokio::time::sleep(ms(99)).await;
            assert!(!lb.ready(&bad), "the second ejection lasts its full time");
            tokio::time::sleep(ms(2)).await;
            assert!(lb.ready(&bad));
        }
    }

    fn group(service: &str, endpoints: &[&str]) -> minkgw_types::BackendGroup {
        minkgw_types::BackendGroup {
            service_name: service.into(),
            service_namespace: "default".into(),
            port: 80,
            endpoints: endpoints
                .iter()
                .map(|address| minkgw_types::BackendEndpoint {
                    address: address.to_string(),
                    port: 80,
                })
                .collect(),
            ..Default::default()
        }
    }

    /// The addresses that one full round of selection can return.
    fn selected(lb: &Pool) -> Vec<SocketAddr> {
        let mut picks: Vec<_> = lb.endpoints().iter().filter_map(|_| lb.select()).collect();
        picks.sort_unstable();
        picks.dedup();
        picks
    }

    /// Fail `bad` in `p`, then 20 ms later in `q`, and check that each pool
    /// takes it back at the end of its own ejection.
    async fn eject_in_both(outliers: &Outliers, p: &Arc<Pool>, q: &Arc<Pool>, bad: SocketAddr) {
        let ms = Duration::from_millis;
        let all = |lb: &Pool| lb.endpoints().iter().map(|e| e.addr).collect::<Vec<_>>();
        let others = |lb: &Pool| {
            let mut addrs = all(lb);
            addrs.retain(|a| *a != bad);
            addrs
        };
        assert!(!Arc::ptr_eq(p, q));
        assert_eq!(outliers.connect_failed(p, &bad), Some(ms(50)));
        assert_eq!(selected(p), others(p));
        assert_eq!(selected(q), all(q), "still eligible in the other pool");

        tokio::time::sleep(ms(20)).await;
        assert_eq!(
            outliers.connect_failed(q, &bad),
            Some(ms(50)),
            "its own failure ejects it there; one outage does not count twice"
        );
        assert_eq!(selected(q), others(q));

        tokio::time::sleep(ms(31)).await;
        assert_eq!(selected(p), all(p), "the first ejection has ended");
        assert_eq!(selected(q), others(q), "the second one has not");

        tokio::time::sleep(ms(18)).await;
        assert!(!q.ready(&bad));
        tokio::time::sleep(ms(2)).await;
        assert_eq!(selected(q), all(q));
    }

    /// A pool that replaces another after an endpoint change starts with every
    /// endpoint enabled, so a failure there has to eject again.
    #[tokio::test(start_paused = true)]
    async fn an_endpoint_ejected_before_a_reload_can_be_ejected_after_it() {
        use crate::config_receiver::build_namespaced_lb_map_from_proto_with_reuse as build;
        let outliers = quick();
        let bad = addr("10.0.0.1:80");
        let two = [group("web", &["10.0.0.1", "10.0.0.2"])];
        let three = [group("web", &["10.0.0.1", "10.0.0.2", "10.0.0.3"])];
        let (first, sigs) = build(&two, &Default::default(), &Default::default());
        let (same, _) = build(&two, &first, &sigs);
        let (changed, _) = build(&three, &first, &sigs);
        let [p, reused, q] = [&first, &same, &changed].map(|m| m.values().next().unwrap());
        eject_in_both(&outliers, p, q, bad).await;

        outliers.connect_failed(p, &bad).expect("ejected again");
        assert!(!reused.ready(&bad), "an unchanged pool keeps its ejection");
    }

    #[tokio::test(start_paused = true)]
    async fn an_endpoint_shared_by_two_services_is_ejected_in_each() {
        let outliers = quick();
        let p = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let q = pool(&["10.0.0.1:80", "10.0.0.3:80"]);
        eject_in_both(&outliers, &p, &q, addr("10.0.0.1:80")).await;
    }

    /// Two workers see two ready endpoints, then each ejects its own.
    #[cfg(not(coverage))]
    #[test]
    fn two_workers_cannot_eject_the_last_two_endpoints() {
        use minkgw_model_check::race::gate;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let lb = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let outliers = quick();
        // The runtime is not driven, so no endpoint comes back meanwhile.
        let out = std::thread::scope(|s| {
            let workers = ["10.0.0.1:80", "10.0.0.2:80"].map(|bad| {
                let (gate, held) = gate("eject");
                let (runtime, outliers, lb) = (runtime.handle(), &outliers, &lb);
                let worker = s.spawn(move || {
                    let _entered = runtime.enter();
                    gate.install();
                    outliers.connect_failed(lb, &addr(bad))
                });
                (worker, held)
            });
            workers.iter().for_each(|(_, held)| held.wait());
            workers.map(|(worker, held)| {
                held.release();
                worker.join().unwrap()
            })
        });
        assert_eq!(lb.ready_count(), 1, "one endpoint stays: {out:?}");
        assert!(lb.select().is_some());
        assert_eq!(out.iter().flatten().count(), 1, "one ejection: {out:?}");
    }
}
