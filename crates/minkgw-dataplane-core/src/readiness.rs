//! Liveness and readiness state shared between the config receiver (which
//! sets it) and whichever network stack serves the health port (which reads it).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

use crate::clock::wall_now;

/// Default stale-config grace period when disconnected from the controller (`0` = unbounded).
pub const DEFAULT_STALE_CONFIG_GRACE_SECS: u64 = 0;

/// Parse `MINKGW_STALE_CONFIG_GRACE_SECS` (`0` = unbounded; missing/invalid falls back to `0`).
pub fn parse_stale_config_grace_secs(raw: Option<&str>) -> u64 {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_STALE_CONFIG_GRACE_SECS,
        Some(v) => match v.parse::<u64>() {
            Ok(secs) => secs,
            Err(e) => {
                log::warn!(
                    "invalid MINKGW_STALE_CONFIG_GRACE_SECS={v:?} ({e}); falling back to {DEFAULT_STALE_CONFIG_GRACE_SECS}"
                );
                DEFAULT_STALE_CONFIG_GRACE_SECS
            }
        },
    }
}

#[derive(Debug)]
pub struct Readiness {
    /// The controller stream is up.
    pub grpc_connected: AtomicBool,
    /// At least one config has been applied.
    pub config_received: AtomicBool,
    /// Unix seconds of the last applied config (telemetry only).
    pub last_config_time: AtomicU64,
    /// Unix seconds when the gRPC stream disconnected (`0` while connected).
    pub disconnected_since: AtomicU64,
    /// SIGTERM received: report not ready so the Service stops sending new
    /// connections while the ones in flight finish.
    pub draining: AtomicBool,
    stale_config_grace_secs: u64,
    origin: Instant,
    /// Monotonic milliseconds since `origin` (`+ 1`) when disconnected (`0` while connected).
    disconnected_since_ms: AtomicU64,
}

impl Default for Readiness {
    fn default() -> Self {
        Self::new(DEFAULT_STALE_CONFIG_GRACE_SECS)
    }
}

impl Readiness {
    /// Create readiness state with a configured stale-config grace duration in seconds
    /// (`0` = keep serving indefinitely after receiving at least one config).
    pub fn new(stale_config_grace_secs: u64) -> Self {
        Self {
            grpc_connected: AtomicBool::new(false),
            config_received: AtomicBool::new(false),
            last_config_time: AtomicU64::new(0),
            disconnected_since: AtomicU64::new(0),
            draining: AtomicBool::new(false),
            stale_config_grace_secs,
            origin: Instant::now(),
            disconnected_since_ms: AtomicU64::new(0),
        }
    }

    /// Construct from `MINKGW_STALE_CONFIG_GRACE_SECS` (defaults to `0`).
    pub fn from_env() -> Self {
        let raw = std::env::var("MINKGW_STALE_CONFIG_GRACE_SECS").ok();
        Self::new(parse_stale_config_grace_secs(raw.as_deref()))
    }

    pub fn stale_config_grace_secs(&self) -> u64 {
        self.stale_config_grace_secs
    }

    fn mono_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    /// Mark a config as applied now, with the stream considered connected.
    pub fn mark_configured(&self) {
        self.mark_configured_at(wall_now());
    }

    pub fn mark_configured_at(&self, now: SystemTime) {
        self.record_config_time(now);
        self.mark_connected();
        self.config_received.store(true, Ordering::Release);
    }

    /// Remember when the controller last sent a config, and return that time in
    /// Unix seconds.
    pub(crate) fn record_config_time(&self, now: SystemTime) -> u64 {
        let now = unix_secs(now);
        self.last_config_time.store(now, Ordering::Release);
        now
    }

    /// Mark the controller gRPC stream connected and reset disconnect duration tracking.
    pub fn mark_connected(&self) {
        self.grpc_connected.store(true, Ordering::Release);
        self.disconnected_since_ms.store(0, Ordering::Release);
        self.disconnected_since.store(0, Ordering::Release);
    }

    /// Record disconnection from the controller gRPC stream without overwriting an existing
    /// disconnect timestamp across consecutive reconnect backoff failures.
    pub fn mark_disconnected(&self) {
        self.mark_disconnected_at(self.mono_ms(), unix_secs(wall_now()));
    }

    pub fn mark_disconnected_at(&self, now_ms: u64, now_unix: u64) {
        #[cfg(all(test, not(coverage)))]
        if crate::dp_model::Mutation::RestartGrace.is_active() {
            self.disconnected_since_ms.store(0, Ordering::Release);
        }
        if self
            .disconnected_since_ms
            .compare_exchange(0, now_ms.max(1), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.disconnected_since.store(now_unix, Ordering::Release);
        }
        self.grpc_connected.store(false, Ordering::Release);
    }

    /// Elapsed seconds spent disconnected from the controller (`0.0` while connected).
    pub fn disconnected_duration_secs(&self) -> f64 {
        self.disconnected_duration_secs_at(self.mono_ms())
    }

    pub(crate) fn disconnected_duration_secs_at(&self, now_ms: u64) -> f64 {
        if self.grpc_connected.load(Ordering::Acquire) {
            return 0.0;
        }
        let since_ms = self.disconnected_since_ms.load(Ordering::Acquire);
        if since_ms == 0 {
            return 0.0;
        }
        now_ms.saturating_sub(since_ms) as f64 / 1000.0
    }

    /// Stop reporting ready; the pod is shutting down.
    pub fn start_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Readiness logic:
    /// - Not ready once draining (`SIGTERM` received)
    /// - Not ready if config has NEVER been received (cold start)
    /// - Ready if config has been received AND stream is connected
    /// - When disconnected and `stale_config_grace_secs == 0` (default): remain Ready
    /// - When disconnected and `stale_config_grace_secs > 0`: remain Ready while elapsed
    ///   monotonic time since `disconnected_since` is strictly less than the configured grace
    pub fn is_ready(&self) -> bool {
        self.is_ready_at(self.mono_ms())
    }

    pub(crate) fn is_ready_at(&self, now_ms: u64) -> bool {
        if self.draining.load(Ordering::Acquire) || !self.config_received.load(Ordering::Acquire) {
            return false;
        }
        if self.grpc_connected.load(Ordering::Acquire) {
            return true;
        }
        if self.stale_config_grace_secs == 0 {
            return true;
        }
        let since_ms = self.disconnected_since_ms.load(Ordering::Acquire);
        if since_ms == 0 {
            return false;
        }
        let grace_ms = self.stale_config_grace_secs.saturating_mul(1000);
        now_ms.saturating_sub(since_ms) < grace_ms
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_parse_stale_config_grace_secs() {
        assert_eq!(parse_stale_config_grace_secs(None), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("")), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("   ")), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("0")), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("300")), 300);
        assert_eq!(parse_stale_config_grace_secs(Some(" 45 ")), 45);
        assert_eq!(parse_stale_config_grace_secs(Some("-1")), 0);
        assert_eq!(parse_stale_config_grace_secs(Some("abc")), 0);
    }

    #[test]
    fn test_cold_start_not_ready_even_with_unbounded_grace() {
        let r = Readiness::default();
        assert!(!r.is_ready());
        r.mark_connected();
        assert!(
            !r.is_ready(),
            "cold start stays NotReady even when connected"
        );
        r.mark_disconnected();
        assert!(!r.is_ready(), "cold start stays NotReady when disconnected");
    }

    #[test]
    fn test_connected_and_configured_ready() {
        let r = Readiness::default();
        r.mark_configured();
        assert!(r.is_ready());
        assert_eq!(r.disconnected_since.load(Ordering::Acquire), 0);
        assert_eq!(r.disconnected_duration_secs(), 0.0);
    }

    #[test]
    fn test_idle_over_120s_then_disconnect_unbounded_grace_stays_ready() {
        let r = Readiness::default();
        assert_eq!(r.stale_config_grace_secs(), 0);
        // The last config was received 1 hour ago (> 120s idle).
        r.mark_configured_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000 - 3600));

        r.mark_disconnected_at(1_000, 1_700_000_000);
        assert_eq!(r.disconnected_since.load(Ordering::Acquire), 1_700_000_000);
        assert!(
            r.is_ready_at(1_000),
            "default grace=0 stays Ready immediately on disconnect"
        );
        assert!(
            r.is_ready_at(1_000 + 86_400_000),
            "default grace=0 stays Ready 24h after disconnect despite idle routes"
        );
    }

    #[test]
    fn test_idle_over_120s_finite_grace_measured_from_disconnect_time() {
        let r = Readiness::new(60);
        // Last config happened long ago (>120s); finite grace is anchored to disconnect,
        // not last_config_time.
        r.mark_configured_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000 - 3600));
        assert_eq!(r.last_config_time.load(Ordering::Acquire), 1_699_996_400);

        r.mark_disconnected_at(5_000, 1_700_000_000);
        assert!(r.is_ready_at(5_000));
        assert!(r.is_ready_at(5_000 + 59_999));
        assert!(
            !r.is_ready_at(5_000 + 60_000),
            "finite grace must expire at exactly 60s from disconnect"
        );
    }

    #[test]
    fn test_repeated_mark_disconnected_preserves_original_timestamp() {
        let r = Readiness::new(60);
        r.mark_configured();
        r.mark_disconnected_at(10_000, 1_700_000_000);
        r.mark_disconnected_at(40_000, 1_700_000_030);
        assert_eq!(
            r.disconnected_since.load(Ordering::Acquire),
            1_700_000_000,
            "retries must not advance disconnected_since"
        );
        assert!(r.is_ready_at(69_999));
        assert!(!r.is_ready_at(70_000));
        assert_eq!(r.disconnected_duration_secs_at(45_000), 35.0);
    }

    #[test]
    fn test_reconnect_cycle_resets_disconnect_state_and_restores_readiness() {
        let r = Readiness::new(30);
        r.mark_configured();

        // Disconnect 1: let finite grace expire.
        r.mark_disconnected_at(1_000, 1_700_000_000);
        assert!(!r.is_ready_at(31_000));
        assert_eq!(r.disconnected_duration_secs_at(31_000), 30.0);

        // Reconnect: 0 -> 1 reset clears disconnect timestamp and restores readiness.
        r.mark_connected();
        assert_eq!(r.disconnected_since.load(Ordering::Acquire), 0);
        assert_eq!(r.disconnected_duration_secs_at(32_000), 0.0);
        assert!(r.is_ready_at(32_000));

        // Disconnect 2: starts a fresh grace window.
        r.mark_disconnected_at(40_000, 1_700_000_039);
        assert_eq!(r.disconnected_since.load(Ordering::Acquire), 1_700_000_039);
        assert!(r.is_ready_at(69_999));
        assert!(!r.is_ready_at(70_000));
    }

    #[test]
    fn test_sigterm_draining_immediately_not_ready() {
        let r = Readiness::default();
        r.mark_configured();
        assert!(r.is_ready());
        r.start_draining();
        assert!(!r.is_ready());
        r.mark_disconnected_at(1_000, 1_700_000_000);
        assert!(!r.is_ready());
    }
}
