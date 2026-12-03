//! Per-(service, port) endpoint pools: round-robin selection over the
//! endpoints that are enabled (passive outlier ejection, see [`crate::outlier`]).
//!
//! Selection is one atomic increment plus at most one pass over the pool, and
//! never allocates.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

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
        (0..n)
            .map(|i| &self.endpoints[(start + i) % n])
            .find(|ep| ep.ready())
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

    /// Passive enable flag for `addr`. Returns false when `addr` is not in
    /// the pool.
    pub fn set_enabled(&self, addr: &SocketAddr, enabled: bool) -> bool {
        match self.endpoint(addr) {
            Some(ep) => {
                ep.enabled.store(enabled, Ordering::Relaxed);
                true
            }
            None => false,
        }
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
}
