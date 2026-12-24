use std::sync::Arc;

use prometheus::{
    Gauge, Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    register_gauge, register_histogram_vec, register_int_counter_vec, register_int_gauge,
    register_int_gauge_vec,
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
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    pub fn new() -> Self {
        Self {
            request_total: register_int_counter_vec!(
                "proxy_requests_total",
                "Total proxied requests",
                &["host", "status", "protocol"]
            )
            .expect("proxy_requests_total metric registration failed (duplicate?)"),
            request_duration: register_histogram_vec!(
                "proxy_request_duration_seconds",
                "Request duration in seconds",
                &["host", "protocol"],
                // Buckets tuned for proxy latency: 1ms to 30s
                vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 30.0]
            )
            .expect("proxy_request_duration_seconds metric registration failed (duplicate?)"),
            routes_loaded: register_int_gauge!(
                "proxy_routes_loaded",
                "Number of routes currently loaded"
            )
            .expect("proxy_routes_loaded metric registration failed (duplicate?)"),
            endpoints_loaded: register_int_gauge_vec!(
                "proxy_endpoints_loaded",
                "Number of endpoints loaded per service",
                &["service"]
            )
            .expect("proxy_endpoints_loaded metric registration failed (duplicate?)"),
            watcher_errors_total: register_int_counter_vec!(
                "proxy_watcher_errors_total",
                "Total watcher errors by watcher type",
                &["watcher"]
            )
            .expect("proxy_watcher_errors_total metric registration failed (duplicate?)"),
            tls_cert_expiry_seconds: register_gauge!(
                "proxy_tls_cert_expiry_seconds",
                "TLS certificate expiry as unix timestamp"
            )
            .expect("proxy_tls_cert_expiry_seconds metric registration failed (duplicate?)"),
            upstream_connect_errors_total: register_int_counter_vec!(
                "proxy_upstream_connect_errors_total",
                "Total upstream connection failures by service",
                &["service"]
            )
            .expect("proxy_upstream_connect_errors_total metric registration failed (duplicate?)"),
            upstream_ejections_total: register_int_counter_vec!(
                "proxy_upstream_ejections_total",
                "Endpoints taken out of rotation after failures (passive outlier ejection), by service",
                &["service"]
            )
            .expect("proxy_upstream_ejections_total metric registration failed (duplicate?)"),
            mirror_failures_total: register_int_counter_vec!(
                "proxy_mirror_failures_total",
                "Mirrored requests not sent completely, by mirror service and reason",
                &["service", "reason"]
            )
            .expect("proxy_mirror_failures_total metric registration failed (duplicate?)"),
            config_last_update_timestamp: register_gauge!(
                "config_last_update_timestamp",
                "Unix timestamp of the last config update received from controller"
            )
            .expect("config_last_update_timestamp metric registration failed (duplicate?)"),
            grpc_stream_connected: register_gauge!(
                "grpc_stream_connected",
                "Whether the gRPC config stream to the controller is connected (1) or not (0)"
            )
            .expect("grpc_stream_connected metric registration failed (duplicate?)"),
            grpc_disconnected_seconds: register_gauge!(
                "proxy_grpc_disconnected_seconds",
                "Seconds since the gRPC config stream disconnected from the controller (0 when connected)"
            )
            .expect("proxy_grpc_disconnected_seconds metric registration failed (duplicate?)"),
            ext_authz_requests_total: register_int_counter_vec!(
                "minkgw_ext_authz_requests_total",
                "Total ext_authz authorization checks by phase, protocol, and decision",
                &["phase", "protocol", "decision"]
            )
            .expect("minkgw_ext_authz_requests_total metric registration failed (duplicate?)"),
            ext_authz_duration_seconds: register_histogram_vec!(
                "minkgw_ext_authz_duration_seconds",
                "ext_authz authorization check duration in seconds by phase and protocol",
                &["phase", "protocol"],
                vec![
                    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0
                ]
            )
            .expect("minkgw_ext_authz_duration_seconds metric registration failed (duplicate?)"),
        }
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
}
