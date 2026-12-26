use std::fmt;
use std::sync::Arc;

use prometheus::{
    Gauge, Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry,
    register_gauge_with_registry, register_histogram_vec_with_registry,
    register_int_counter_vec_with_registry, register_int_gauge_vec_with_registry,
    register_int_gauge_with_registry,
};

pub struct ProxyMetrics {
    pub request_total: IntCounterVec,
    pub request_duration: HistogramVec,
    pub routes_loaded: IntGauge,
    pub endpoints_loaded: IntGaugeVec,
    pub watcher_errors_total: IntCounterVec,
    pub tls_cert_expiry_seconds: Gauge,
    pub upstream_connect_errors_total: IntCounterVec,
    pub upstream_ejections_total: IntCounterVec,
    /// Mirrored requests that were not sent completely, by reason.
    pub mirror_failures_total: IntCounterVec,
    pub config_last_update_timestamp: Gauge,
    pub grpc_stream_connected: Gauge,
    pub grpc_disconnected_seconds: Gauge,
    pub ext_authz_requests_total: IntCounterVec,
    pub ext_authz_duration_seconds: HistogramVec,
    // MIP-0002 §4.1 dataplane TLS compliance metrics (bounded labels only).
    pub tls_policy_applied_info: IntGaugeVec,
    pub tls_handshakes_total: IntCounterVec,
    pub tls_negotiated_cipher_suites_total: IntCounterVec,
    pub tls_handshake_failures_total: IntCounterVec,
    pub tls_policy_violations_total: IntCounterVec,
    pub tls_noncompliant_certs: IntGaugeVec,
    pub tls_connections_stale_policy: IntGaugeVec,
    pub tls_compliance: Arc<crate::tls_compliance::TlsComplianceRecorder>,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    /// Register metrics into the process-global default Prometheus registry (`:9090/metrics`).
    pub fn new() -> Self {
        Self::register_in(prometheus::default_registry())
    }

    /// Register metrics into a fresh private Prometheus registry so concurrent
    /// unit and replay tests stay isolated.
    pub fn isolated() -> (Self, Registry) {
        let registry = Registry::new();
        let metrics = Self::register_in(&registry);
        (metrics, registry)
    }

    fn register_in(registry: &Registry) -> Self {
        let tls_policy_applied_info = register_int_gauge_vec_with_registry!(
            "minkgw_tls_policy_applied_info",
            "Set to 1 for the pod's currently installed (enforce_digest, audit_digest) pair",
            &["enforce_digest", "audit_digest"],
            registry
        )
        .expect("minkgw_tls_policy_applied_info metric registration failed (duplicate?)");
        let tls_handshakes_total = register_int_counter_vec_with_registry!(
            "minkgw_tls_handshakes_total",
            "Total successful dataplane TLS handshakes by direction, protocol_version, and kx_group",
            &["direction", "protocol_version", "kx_group"],
            registry
        )
        .expect("minkgw_tls_handshakes_total metric registration failed (duplicate?)");
        let tls_negotiated_cipher_suites_total = register_int_counter_vec_with_registry!(
            "minkgw_tls_negotiated_cipher_suites_total",
            "Total successful dataplane TLS negotiations by direction and IANA cipher_suite",
            &["direction", "cipher_suite"],
            registry
        )
        .expect(
            "minkgw_tls_negotiated_cipher_suites_total metric registration failed (duplicate?)",
        );
        let tls_handshake_failures_total = register_int_counter_vec_with_registry!(
            "minkgw_tls_handshake_failures_total",
            "Total failed dataplane TLS handshakes by direction and reason",
            &["direction", "reason"],
            registry
        )
        .expect("minkgw_tls_handshake_failures_total metric registration failed (duplicate?)");
        let tls_policy_violations_total = register_int_counter_vec_with_registry!(
            "minkgw_tls_policy_violations_total",
            "Total TLS crypto policy violations by direction, action, reason, and algorithm",
            &["direction", "action", "reason", "algorithm"],
            registry
        )
        .expect("minkgw_tls_policy_violations_total metric registration failed (duplicate?)");
        let tls_noncompliant_certs = register_int_gauge_vec_with_registry!(
            "minkgw_tls_noncompliant_certs",
            "Number of non-compliant certificates or trust anchors loaded in the dataplane by role and algorithm",
            &["role", "algorithm"],
            registry
        )
        .expect("minkgw_tls_noncompliant_certs metric registration failed (duplicate?)");
        let tls_connections_stale_policy = register_int_gauge_vec_with_registry!(
            "minkgw_tls_connections_stale_policy",
            "Live TLS connections accepted or dialed under an earlier enforce policy epoch (monotonic across policy swaps, including rollbacks)",
            &["direction"],
            registry
        )
        .expect("minkgw_tls_connections_stale_policy metric registration failed (duplicate?)");

        let stale_frontend = tls_connections_stale_policy.with_label_values(&["frontend"]);
        let stale_backend = tls_connections_stale_policy.with_label_values(&["backend"]);
        let handles = TlsMetricsHandles {
            policy_applied_info: tls_policy_applied_info.clone(),
            handshakes_total: tls_handshakes_total.clone(),
            negotiated_cipher_suites_total: tls_negotiated_cipher_suites_total.clone(),
            handshake_failures_total: tls_handshake_failures_total.clone(),
            policy_violations_total: tls_policy_violations_total.clone(),
            noncompliant_certs: tls_noncompliant_certs.clone(),
            connections_stale_policy: tls_connections_stale_policy.clone(),
            stale_frontend,
            stale_backend,
        };
        let tls_compliance = Arc::new(crate::tls_compliance::TlsComplianceRecorder::from_handles(
            handles,
        ));

        Self {
            request_total: register_int_counter_vec_with_registry!(
                "proxy_requests_total",
                "Total proxied requests",
                &["host", "status", "protocol"],
                registry
            )
            .expect("proxy_requests_total metric registration failed (duplicate?)"),
            request_duration: register_histogram_vec_with_registry!(
                "proxy_request_duration_seconds",
                "Request duration in seconds",
                &["host", "protocol"],
                // Buckets tuned for proxy latency: 1ms to 30s
                vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 30.0],
                registry
            )
            .expect("proxy_request_duration_seconds metric registration failed (duplicate?)"),
            routes_loaded: register_int_gauge_with_registry!(
                "proxy_routes_loaded",
                "Number of routes currently loaded",
                registry
            )
            .expect("proxy_routes_loaded metric registration failed (duplicate?)"),
            endpoints_loaded: register_int_gauge_vec_with_registry!(
                "proxy_endpoints_loaded",
                "Number of endpoints loaded per service",
                &["service"],
                registry
            )
            .expect("proxy_endpoints_loaded metric registration failed (duplicate?)"),
            watcher_errors_total: register_int_counter_vec_with_registry!(
                "proxy_watcher_errors_total",
                "Total watcher errors by watcher type",
                &["watcher"],
                registry
            )
            .expect("proxy_watcher_errors_total metric registration failed (duplicate?)"),
            tls_cert_expiry_seconds: register_gauge_with_registry!(
                "proxy_tls_cert_expiry_seconds",
                "TLS certificate expiry as unix timestamp",
                registry
            )
            .expect("proxy_tls_cert_expiry_seconds metric registration failed (duplicate?)"),
            upstream_connect_errors_total: register_int_counter_vec_with_registry!(
                "proxy_upstream_connect_errors_total",
                "Total upstream connection failures by service",
                &["service"],
                registry
            )
            .expect("proxy_upstream_connect_errors_total metric registration failed (duplicate?)"),
            upstream_ejections_total: register_int_counter_vec_with_registry!(
                "proxy_upstream_ejections_total",
                "Endpoints taken out of rotation after failures (passive outlier ejection), by service",
                &["service"],
                registry
            )
            .expect("proxy_upstream_ejections_total metric registration failed (duplicate?)"),
            mirror_failures_total: register_int_counter_vec_with_registry!(
                "proxy_mirror_failures_total",
                "Mirrored requests not sent completely, by mirror service and reason",
                &["service", "reason"],
                registry
            )
            .expect("proxy_mirror_failures_total metric registration failed (duplicate?)"),
            config_last_update_timestamp: register_gauge_with_registry!(
                "config_last_update_timestamp",
                "Unix timestamp of the last config update received from controller",
                registry
            )
            .expect("config_last_update_timestamp metric registration failed (duplicate?)"),
            grpc_stream_connected: register_gauge_with_registry!(
                "grpc_stream_connected",
                "Whether the gRPC config stream to the controller is connected (1) or not (0)",
                registry
            )
            .expect("grpc_stream_connected metric registration failed (duplicate?)"),
            grpc_disconnected_seconds: register_gauge_with_registry!(
                "proxy_grpc_disconnected_seconds",
                "Seconds since the gRPC config stream disconnected from the controller (0 when connected)",
                registry
            )
            .expect("proxy_grpc_disconnected_seconds metric registration failed (duplicate?)"),
            ext_authz_requests_total: register_int_counter_vec_with_registry!(
                "minkgw_ext_authz_requests_total",
                "Total ext_authz authorization checks by phase, protocol, and decision",
                &["phase", "protocol", "decision"],
                registry
            )
            .expect("minkgw_ext_authz_requests_total metric registration failed (duplicate?)"),
            ext_authz_duration_seconds: register_histogram_vec_with_registry!(
                "minkgw_ext_authz_duration_seconds",
                "ext_authz authorization check duration in seconds by phase and protocol",
                &["phase", "protocol"],
                vec![
                    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0
                ],
                registry
            )
            .expect("minkgw_ext_authz_duration_seconds metric registration failed (duplicate?)"),
            tls_policy_applied_info,
            tls_handshakes_total,
            tls_negotiated_cipher_suites_total,
            tls_handshake_failures_total,
            tls_policy_violations_total,
            tls_noncompliant_certs,
            tls_connections_stale_policy,
            tls_compliance,
        }
    }
}

/// Pre-resolved Prometheus handles for MIP-0002 dataplane TLS compliance metrics.
#[derive(Clone)]
pub struct TlsMetricsHandles {
    pub policy_applied_info: IntGaugeVec,
    pub handshakes_total: IntCounterVec,
    pub negotiated_cipher_suites_total: IntCounterVec,
    pub handshake_failures_total: IntCounterVec,
    pub policy_violations_total: IntCounterVec,
    pub noncompliant_certs: IntGaugeVec,
    pub connections_stale_policy: IntGaugeVec,
    pub stale_frontend: IntGauge,
    pub stale_backend: IntGauge,
}

impl TlsMetricsHandles {
    /// Build handles backed by `metrics`, pre-resolving stale-connection gauges
    /// for both `frontend` and `backend` directions.
    pub fn from_metrics(metrics: &ProxyMetrics) -> Self {
        Self {
            policy_applied_info: metrics.tls_policy_applied_info.clone(),
            handshakes_total: metrics.tls_handshakes_total.clone(),
            negotiated_cipher_suites_total: metrics.tls_negotiated_cipher_suites_total.clone(),
            handshake_failures_total: metrics.tls_handshake_failures_total.clone(),
            policy_violations_total: metrics.tls_policy_violations_total.clone(),
            noncompliant_certs: metrics.tls_noncompliant_certs.clone(),
            connections_stale_policy: metrics.tls_connections_stale_policy.clone(),
            stale_frontend: metrics
                .tls_connections_stale_policy
                .with_label_values(&["frontend"]),
            stale_backend: metrics
                .tls_connections_stale_policy
                .with_label_values(&["backend"]),
        }
    }

    /// Resolve a `minkgw_tls_connections_stale_policy` gauge handle for `direction`.
    pub fn stale_gauge(&self, direction: &str) -> IntGauge {
        match direction {
            "frontend" => self.stale_frontend.clone(),
            "backend" => self.stale_backend.clone(),
            other => self.connections_stale_policy.with_label_values(&[other]),
        }
    }

    /// Resolve a `minkgw_tls_handshakes_total` counter handle.
    pub fn handshake_counter(
        &self,
        direction: &str,
        protocol_version: &str,
        kx_group: &str,
    ) -> IntCounter {
        self.handshakes_total
            .with_label_values(&[direction, protocol_version, kx_group])
    }

    /// Resolve a `minkgw_tls_negotiated_cipher_suites_total` counter handle.
    pub fn cipher_suite_counter(&self, direction: &str, cipher_suite: &str) -> IntCounter {
        self.negotiated_cipher_suites_total
            .with_label_values(&[direction, cipher_suite])
    }

    /// Resolve a `minkgw_tls_handshake_failures_total` counter handle.
    pub fn failure_counter(&self, direction: &str, reason: &str) -> IntCounter {
        self.handshake_failures_total
            .with_label_values(&[direction, reason])
    }

    /// Resolve a `minkgw_tls_policy_violations_total` counter handle.
    pub fn violation_counter(
        &self,
        direction: &str,
        action: &str,
        reason: &str,
        algorithm: &str,
    ) -> IntCounter {
        self.policy_violations_total
            .with_label_values(&[direction, action, reason, algorithm])
    }
}

impl fmt::Debug for TlsMetricsHandles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsMetricsHandles")
            .field("stale_frontend", &self.stale_frontend.get())
            .field("stale_backend", &self.stale_backend.get())
            .finish()
    }
}
/// The request metrics of one (service, protocol), resolved once instead of
/// per request: `with_label_values` hashes its labels under a lock, a
/// resolved handle is one atomic add.
pub struct RouteMetrics {
    pub duration: Histogram,
    /// `proxy_requests_total` for 200, the status nearly every request ends with.
    ok: IntCounter,
    total: IntCounterVec,
    service: Arc<str>,
    protocol: &'static str,
}

impl RouteMetrics {
    pub fn new(metrics: &ProxyMetrics, service: &Arc<str>, protocol: &'static str) -> Self {
        Self {
            duration: metrics
                .request_duration
                .with_label_values(&[service.as_ref(), protocol]),
            ok: metrics
                .request_total
                .with_label_values(&[service.as_ref(), "200", protocol]),
            total: metrics.request_total.clone(),
            service: Arc::clone(service),
            protocol,
        }
    }

    /// Count one request that ended with `status`.
    pub fn count(&self, status: u16) {
        if status == 200 {
            self.ok.inc();
        } else {
            self.total
                .with_label_values(&[
                    self.service.as_ref(),
                    status_label(status).as_str(),
                    self.protocol,
                ])
                .inc();
        }
    }
}

impl std::fmt::Debug for RouteMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteMetrics")
            .field("service", &self.service)
            .field("protocol", &self.protocol)
            .finish()
    }
}

/// Status code as a metrics label without a heap allocation.
pub fn status_label(status: u16) -> arrayvec::ArrayString<4> {
    let mut buf = arrayvec::ArrayString::<4>::new();
    let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("{status}"));
    buf
}

/// The one `ProxyMetrics` a test binary may register: Prometheus refuses a
/// second registration of the same names in one process.
#[cfg(test)]
pub(crate) fn shared_metrics() -> &'static ProxyMetrics {
    static METRICS: std::sync::OnceLock<ProxyMetrics> = std::sync::OnceLock::new();
    METRICS.get_or_init(ProxyMetrics::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_metrics_count_into_the_same_series_as_the_label_lookup() {
        let m = shared_metrics();
        let svc: Arc<str> = Arc::from("route-metrics-svc");
        let rm = RouteMetrics::new(m, &svc, "h2c");
        let get = |status: &str| {
            m.request_total
                .with_label_values(&["route-metrics-svc", status, "h2c"])
                .get()
        };
        let (ok, err) = (get("200"), get("503"));
        rm.count(200);
        rm.count(200);
        rm.count(503);
        assert_eq!(
            get("200"),
            ok + 2,
            "the cached 200 handle is the 200 series"
        );
        assert_eq!(
            get("503"),
            err + 1,
            "other statuses still land under their own label"
        );
        assert_eq!(get("404"), 0, "and nowhere else");
        rm.duration.observe(0.002);
        assert_eq!(
            m.request_duration
                .with_label_values(&["route-metrics-svc", "h2c"])
                .get_sample_count(),
            1
        );
    }

    #[test]
    fn test_metrics_registration() {
        // Verify ProxyMetrics::new() doesn't panic and all 8 fields are accessible
        let m = shared_metrics();
        // Values may be non-zero if other tests run first (shared OnceLock instance)
        assert!(m.routes_loaded.get() >= 0);
        assert!(m.tls_cert_expiry_seconds.get() >= 0.0);
        assert!(m.grpc_disconnected_seconds.get() >= 0.0);
    }

    #[test]
    fn test_routes_loaded_gauge() {
        let m = shared_metrics();
        m.routes_loaded.set(5);
        // Can't assert exact value due to test ordering, but verify it's accessible
        assert!(m.routes_loaded.get() >= 0);
    }

    #[test]
    fn test_endpoints_loaded_per_service() {
        let m = shared_metrics();
        m.endpoints_loaded.with_label_values(&["test-svc"]).set(3);
        let val = m.endpoints_loaded.with_label_values(&["test-svc"]).get();
        assert_eq!(val, 3);
    }

    #[test]
    fn test_watcher_errors_counter() {
        let m = shared_metrics();
        let before = m
            .watcher_errors_total
            .with_label_values(&["test-watcher"])
            .get();
        m.watcher_errors_total
            .with_label_values(&["test-watcher"])
            .inc();
        let after = m
            .watcher_errors_total
            .with_label_values(&["test-watcher"])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test]
    fn test_upstream_connect_errors_counter() {
        let m = shared_metrics();
        let before = m
            .upstream_connect_errors_total
            .with_label_values(&["test-svc"])
            .get();
        m.upstream_connect_errors_total
            .with_label_values(&["test-svc"])
            .inc();
        let after = m
            .upstream_connect_errors_total
            .with_label_values(&["test-svc"])
            .get();
        assert_eq!(after, before + 1);
    }

    #[test]
    fn test_ext_authz_metrics() {
        let m = shared_metrics();
        let before = m
            .ext_authz_requests_total
            .with_label_values(&["pre_routing", "grpc", "allow"])
            .get();
        m.ext_authz_requests_total
            .with_label_values(&["pre_routing", "grpc", "allow"])
            .inc();
        assert_eq!(
            m.ext_authz_requests_total
                .with_label_values(&["pre_routing", "grpc", "allow"])
                .get(),
            before + 1
        );
        let hist_before = m
            .ext_authz_duration_seconds
            .with_label_values(&["pre_routing", "grpc"])
            .get_sample_count();
        m.ext_authz_duration_seconds
            .with_label_values(&["pre_routing", "grpc"])
            .observe(0.002);
        assert_eq!(
            m.ext_authz_duration_seconds
                .with_label_values(&["pre_routing", "grpc"])
                .get_sample_count(),
            hist_before + 1
        );
    }

    #[test]
    fn test_isolated_metrics_and_tls_metric_names() {
        let (m1, r1) = ProxyMetrics::isolated();
        let (m2, r2) = ProxyMetrics::isolated();

        let h1 = TlsMetricsHandles::from_metrics(&m1);
        let h2 = TlsMetricsHandles::from_metrics(&m2);

        h1.handshake_counter("frontend", "TLSv1.3", "X25519").inc();
        h1.cipher_suite_counter("frontend", "TLS_AES_256_GCM_SHA384")
            .inc();
        h1.failure_counter("backend", "timeout").inc();
        h1.violation_counter("frontend", "audited", "kx_group", "secp256r1")
            .inc();
        m1.tls_policy_applied_info
            .with_label_values(&["default", "none"])
            .set(1);
        m1.tls_noncompliant_certs
            .with_label_values(&["listener", "p256"])
            .set(2);
        h1.stale_gauge("frontend").inc();

        assert_eq!(
            h2.handshake_counter("frontend", "TLSv1.3", "X25519").get(),
            0
        );
        assert_eq!(h2.stale_gauge("frontend").get(), 0);

        let names1: Vec<String> = r1
            .gather()
            .into_iter()
            .map(|mf| mf.name().to_string())
            .collect();
        for expected in [
            "minkgw_tls_policy_applied_info",
            "minkgw_tls_handshakes_total",
            "minkgw_tls_negotiated_cipher_suites_total",
            "minkgw_tls_handshake_failures_total",
            "minkgw_tls_policy_violations_total",
            "minkgw_tls_noncompliant_certs",
            "minkgw_tls_connections_stale_policy",
        ] {
            assert!(
                names1.iter().any(|n| n == expected),
                "missing metric {expected} in {names1:?}"
            );
        }
        assert!(
            r2.gather()
                .iter()
                .any(|mf| mf.name() == "minkgw_tls_connections_stale_policy")
        );
    }
}
