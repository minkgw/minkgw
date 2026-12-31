//! Per-(service, port) endpoint pools: round-robin selection over the
//! endpoints that are enabled (passive outlier ejection, see [`crate::outlier`]).
//!
//! Selection is one atomic increment plus at most one pass over the pool, and
//! never allocates.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::metrics::{ProxyMetrics, RouteMetrics};
use crate::plan::protocol_label;
use crate::types::BackendProtocol;

/// One backend address with its readiness state.
#[derive(Debug)]
pub struct Endpoint {
    pub addr: SocketAddr,
    /// Passive enable flag (outlier ejection). Starts enabled.
    enabled: AtomicBool,
}

impl Endpoint {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            enabled: AtomicBool::new(true),
        }
    }

    #[inline]
    pub fn ready(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }
}

/// Round-robin pool over the endpoints of one Service port.
#[derive(Debug)]
pub struct Pool {
    /// Sorted by address, duplicates removed, so two pools built from the same
    /// endpoint set iterate in the same order.
    endpoints: Vec<Endpoint>,
    next: AtomicUsize,
    /// Current ejections with their ends. Every change of an enable flag
    /// happens under this lock; selection takes it only if it finds no ready
    /// endpoint without it.
    ejections: Mutex<Vec<(SocketAddr, Instant)>>,
    /// Request metrics of the requests sent here, one per backend protocol,
    /// resolved by the first request.
    metrics: [OnceLock<Arc<RouteMetrics>>; 4],
}

impl Pool {
    /// A pool over `addrs` (order and duplicates do not matter).
    pub fn new(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        let mut addrs: Vec<SocketAddr> = addrs.into_iter().collect();
        addrs.sort_unstable();
        addrs.dedup();
        Self {
            endpoints: addrs.into_iter().map(Endpoint::new).collect(),
            next: AtomicUsize::new(0),
            ejections: Mutex::default(),
            metrics: Default::default(),
        }
    }

    /// The request metrics for `service` over `protocol`, resolved once per pool.
    pub fn route_metrics(
        &self,
        metrics: &ProxyMetrics,
        service: &Arc<str>,
        protocol: BackendProtocol,
    ) -> Arc<RouteMetrics> {
        let slot = match protocol {
            BackendProtocol::Http => 0,
            BackendProtocol::Grpc => 1,
            BackendProtocol::H2c => 2,
            BackendProtocol::WebSocket => 3,
        };
        Arc::clone(self.metrics[slot].get_or_init(|| {
            Arc::new(RouteMetrics::new(
                metrics,
                service,
                protocol_label(protocol),
            ))
        }))
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Next ready endpoint in round-robin order, or None when none is ready.
    pub fn select(&self) -> Option<SocketAddr> {
        let n = self.endpoints.len();
        if n == 0 {
            return None;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        self.first_ready(start).or_else(|| {
            #[cfg(all(test, not(coverage)))]
            if Mutation::SelectWithoutRescan.is_active() {
                return None;
            }
            // The ready endpoint can change during the scan. Under the lock the
            // flags stand still, and at least one endpoint is ready.
            let _still = self.lock_ejections();
            self.first_ready(start)
        })
    }

    /// A ready endpoint that is not in `tried`. It does not take a turn, so the
    /// ones after it get their share.
    pub fn select_other(&self, tried: &[SocketAddr]) -> Option<SocketAddr> {
        let start = self.next.load(Ordering::Relaxed);
        let n = self.endpoints.len();
        (0..n)
            .map(|i| &self.endpoints[start.wrapping_add(i) % n])
            .find(|ep| ep.ready() && !tried.contains(&ep.addr))
            .map(|ep| ep.addr)
    }

    fn first_ready(&self, start: usize) -> Option<SocketAddr> {
        let n = self.endpoints.len();
        (0..n)
            .map(|i| &self.endpoints[(start + i) % n])
            .find(|ep| {
                let ready = ep.ready();
                #[cfg(all(test, not(coverage)))]
                if !ready {
                    minkgw_model_check::race::checkpoint("skipped");
                }
                ready
            })
            .map(|ep| ep.addr)
    }

    fn endpoint(&self, addr: &SocketAddr) -> Option<&Endpoint> {
        self.endpoints.iter().find(|ep| ep.addr == *addr)
    }

    /// True when `addr` is in the pool and ready. An address that is not in
    /// the pool is not ready.
    pub fn ready(&self, addr: &SocketAddr) -> bool {
        self.endpoint(addr).is_some_and(Endpoint::ready)
    }

    pub fn ready_count(&self) -> usize {
        self.endpoints.iter().filter(|ep| ep.ready()).count()
    }

    pub fn contains(&self, addr: &SocketAddr) -> bool {
        self.endpoint(addr).is_some()
    }

    /// True when `addr` is in the pool and another endpoint is ready: the last
    /// ready endpoint stays, because a failing answer is still better than "no
    /// ready endpoints".
    pub(crate) fn can_eject(&self, addr: &SocketAddr) -> bool {
        self.contains(addr)
            && self
                .endpoints
                .iter()
                .any(|ep| ep.addr != *addr && ep.ready())
    }

    /// Disable `addr`, unless it is already ejected or [`Self::can_eject`]
    /// forbids it. The check and the update are one step, so concurrent
    /// ejections cannot empty the pool. `duration` gets the start of the
    /// ejection and says how long it lasts. Returns that and the end, at which
    /// the caller has to [`readmit`](Self::readmit) the endpoint.
    pub(crate) fn eject(
        &self,
        addr: &SocketAddr,
        duration: impl FnOnce(Instant) -> Duration,
    ) -> Option<(Duration, Instant)> {
        let endpoint = self.endpoint(addr)?;
        let mut ejections = self.lock_ejections();
        let now = Instant::now();
        let current = ejections.iter().position(|(ejected, _)| ejected == addr);
        if current.is_some_and(|i| ejections[i].1 > now) {
            return None;
        }
        let allowed = self.can_eject(addr);
        #[cfg(all(test, not(coverage)))]
        let allowed = allowed || Mutation::EjectUnchecked.is_active();
        if !allowed {
            return None;
        }
        let duration = duration(now);
        let until = now + duration;
        match current {
            // It has ended, but its timer has not run yet.
            Some(i) => ejections[i].1 = until,
            None => ejections.push((*addr, until)),
        }
        endpoint.enabled.store(false, Ordering::Relaxed);
        Some((duration, until))
    }

    /// End the ejection of `addr` that lasts `until`. Does nothing if a later
    /// one has replaced it.
    pub(crate) fn readmit(&self, addr: &SocketAddr, until: Instant) {
        let mut ejections = self.lock_ejections();
        let ended = |e: &(SocketAddr, Instant)| {
            #[cfg(all(test, not(coverage)))]
            if Mutation::StaleTimerReadmits.is_active() {
                return e.0 == *addr;
            }
            *e == (*addr, until)
        };
        if let Some(i) = ejections.iter().position(ended) {
            ejections.swap_remove(i);
            if let Some(endpoint) = self.endpoint(addr) {
                endpoint.enabled.store(true, Ordering::Relaxed);
            }
        }
    }

    fn lock_ejections(&self) -> MutexGuard<'_, Vec<(SocketAddr, Instant)>> {
        self.ejections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The endpoint at which the next selection starts, for the model's state key.
    #[cfg(all(test, not(coverage)))]
    pub(crate) fn position(&self) -> usize {
        self.next.load(Ordering::Relaxed) % self.endpoints.len()
    }

    /// Remaining ejection time for `addr`, if it is currently out.
    #[cfg(test)]
    pub(crate) fn ejected_for(&self, addr: &SocketAddr) -> Option<Duration> {
        let ejections = self.lock_ejections();
        let (_, until) = ejections.iter().find(|(ejected, _)| ejected == addr)?;
        until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
    }

    /// Set the enable flag of `addr`. Returns false when it is not in the pool.
    #[cfg(test)]
    fn set_enabled(&self, addr: &SocketAddr, enabled: bool) -> bool {
        self.endpoint(addr)
            .inspect(|ep| ep.enabled.store(enabled, Ordering::Relaxed))
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn pool(addrs: &[&str]) -> Pool {
        Pool::new(addrs.iter().map(|a| addr(a)))
    }

    #[test]
    fn round_robin_cycles_over_a_sorted_deduplicated_set() {
        let p = pool(&["10.0.0.2:80", "10.0.0.1:80", "10.0.0.2:80"]);
        assert_eq!(p.endpoints().len(), 2);
        let picks: Vec<_> = (0..4).map(|_| p.select().unwrap()).collect();
        assert_eq!(
            picks,
            vec![
                addr("10.0.0.1:80"),
                addr("10.0.0.2:80"),
                addr("10.0.0.1:80"),
                addr("10.0.0.2:80")
            ]
        );
    }

    #[test]
    fn selection_skips_disabled_endpoints() {
        let p = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        assert!(p.set_enabled(&addr("10.0.0.2:80"), false));
        for _ in 0..6 {
            assert_eq!(p.select(), Some(addr("10.0.0.1:80")));
        }
        assert_eq!(p.ready_count(), 1);
        assert!(!p.ready(&addr("10.0.0.2:80")));
        assert!(p.set_enabled(&addr("10.0.0.2:80"), true));
        assert!(p.ready(&addr("10.0.0.2:80")));
    }

    #[test]
    fn another_endpoint_is_a_ready_one_that_was_not_tried() {
        let p = pool(&["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]);
        let [a, b, c] = ["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"].map(addr);
        assert_eq!(p.select(), Some(a));
        assert_eq!(p.select_other(&[a]), Some(b));
        assert_eq!(p.select_other(&[b]), Some(c));
        p.set_enabled(&b, false);
        assert_eq!(p.select_other(&[a]), Some(c));
        assert_eq!(p.select_other(&[a, c]), None);
        p.set_enabled(&b, true);
        assert_eq!(p.select(), Some(b), "it took no turn");
    }

    #[test]
    fn nothing_ready_selects_none_and_empty_pools_select_none() {
        let p = pool(&["10.0.0.1:80"]);
        p.set_enabled(&addr("10.0.0.1:80"), false);
        assert_eq!(p.select(), None);
        assert!(pool(&[]).select().is_none());
        assert!(pool(&[]).is_empty());
    }

    #[test]
    fn unknown_addresses_are_not_ready_and_cannot_be_toggled() {
        let p = pool(&["10.0.0.1:80"]);
        assert!(!p.ready(&addr("10.9.9.9:80")));
        assert!(!p.set_enabled(&addr("10.9.9.9:80"), false));
        assert!(!p.contains(&addr("10.9.9.9:80")));
        assert!(p.contains(&addr("10.0.0.1:80")));
    }

    /// The selector sees A ejected. Before it looks at B, A comes back and B
    /// is ejected, so its scan finds nothing although one was always ready.
    #[cfg(not(coverage))]
    #[test]
    fn a_selection_survives_an_ejection_that_moves_during_its_scan() {
        use minkgw_model_check::race::gate;
        let p = pool(&["10.0.0.1:80", "10.0.0.2:80"]);
        let [a, b] = ["10.0.0.1:80", "10.0.0.2:80"].map(addr);
        let minute = |_| Duration::from_secs(60);
        let (_, until) = p.eject(&a, minute).unwrap();
        let (gate, held) = gate("skipped");
        let picked = std::thread::scope(|s| {
            let selector = s.spawn(|| {
                gate.install();
                p.select()
            });
            held.wait();
            p.readmit(&a, until);
            assert!(p.eject(&b, minute).is_some());
            held.release();
            selector.join().unwrap()
        });
        assert_eq!(picked, Some(a));
        assert_eq!(p.next.load(Ordering::Relaxed), 1, "one position is used");
    }
}
