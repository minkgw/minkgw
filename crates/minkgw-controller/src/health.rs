use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Lightweight, runtime-agnostic cancellation signal shared across the main
/// Tokio runtime, the dedicated compilation thread, and the gRPC runtime.
#[derive(Clone, Debug)]
pub struct ShutdownToken {
    tx: Arc<watch::Sender<bool>>,
}

impl Default for ShutdownToken {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownToken {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    pub fn cancel(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.subscribe();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|&v| v).await;
    }
}

/// Two-mode shutdown signal for active leader tasks (reconcilers and promotion):
///
/// - `cancel_graceful()` (voluntary shutdown): stops watches and new work while
///   allowing already in-flight Kubernetes writes to drain to completion.
/// - `cancel_forceful()` (involuntary lease loss or post-timeout escalation):
///   cancels both graceful and forceful signals so tasks abort immediately.
#[derive(Clone, Debug, Default)]
pub struct LeaderShutdown {
    graceful: ShutdownToken,
    forceful: ShutdownToken,
}

impl LeaderShutdown {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel_graceful(&self) {
        self.graceful.cancel();
    }

    pub fn cancel_forceful(&self) {
        self.graceful.cancel();
        self.forceful.cancel();
    }

    pub fn is_graceful_cancelled(&self) -> bool {
        self.graceful.is_cancelled()
    }

    pub fn is_forceful_cancelled(&self) -> bool {
        self.forceful.is_cancelled()
    }

    pub fn graceful_token(&self) -> ShutdownToken {
        self.graceful.clone()
    }

    pub fn forceful_token(&self) -> ShutdownToken {
        self.forceful.clone()
    }

    pub async fn graceful_cancelled(&self) {
        self.graceful.cancelled().await;
    }

    pub async fn forceful_cancelled(&self) {
        self.forceful.cancelled().await;
    }
}

/// Shared probe state reported by `:8082/healthz` and `:8082/readyz`.
///
/// - Before Lease acquisition (`acquired_lease == false`), standby pods report
///   ready (`200 OK`) as soon as `standby_ready` preflight checks succeed (API
///   connectivity + readable gRPC TLS material when enabled).
/// - After Lease acquisition (`acquired_lease == true`), readiness flips back to
///   `503` until `active_leader` becomes `true` (initial informer sync + first
///   `CompiledConfig` `version > 0` + gRPC bind).
/// - Once `shutting_down` is set, `/readyz` returns `503` immediately.
#[derive(Debug, Default)]
pub struct ControllerHealth {
    pub standby_ready: AtomicBool,
    pub acquired_lease: AtomicBool,
    pub active_leader: AtomicBool,
    pub shutting_down: AtomicBool,
}

impl ControllerHealth {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_standby_ready(&self, ready: bool) {
        self.standby_ready.store(ready, Ordering::Release);
    }

    pub fn mark_lease_acquired(&self) {
        self.acquired_lease.store(true, Ordering::Release);
    }

    pub fn set_active_leader(&self, ready: bool) {
        let effective = ready && !self.shutting_down.load(Ordering::Acquire);
        self.active_leader.store(effective, Ordering::Release);
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.active_leader.store(false, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        if self.acquired_lease.load(Ordering::Acquire) {
            self.active_leader.load(Ordering::Acquire)
        } else {
            self.standby_ready.load(Ordering::Acquire)
        }
    }
}

/// Optional paths to controller gRPC TLS/mTLS files (`GRPC_TLS_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsPaths {
    pub cert: String,
    pub key: String,
    pub ca: Option<String>,
}

impl GrpcTlsPaths {
    pub fn from_env() -> Result<Option<Self>, String> {
        let read_opt = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let cert = read_opt("GRPC_TLS_CERT");
        let key = read_opt("GRPC_TLS_KEY");
        let ca = read_opt("GRPC_TLS_CA");

        match (cert, key) {
            (None, None) => Ok(None),
            (Some(cert), Some(key)) => Ok(Some(Self { cert, key, ca })),
            (Some(_), None) | (None, Some(_)) => {
                Err("both GRPC_TLS_CERT and GRPC_TLS_KEY must be set together".to_string())
            }
        }
    }

    pub fn validate_readable(&self) -> Result<(), String> {
        check_readable_non_empty("GRPC_TLS_CERT", &self.cert)?;
        check_readable_non_empty("GRPC_TLS_KEY", &self.key)?;
        if let Some(ca_path) = self.ca.as_deref() {
            check_readable_non_empty("GRPC_TLS_CA", ca_path)?;
        }
        Ok(())
    }
}

fn check_readable_non_empty(label: &str, path: &str) -> Result<(), String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {label} at {path}: {e}"))?;
    if contents.trim().is_empty() {
        return Err(format!("{label} at {path} is empty"));
    }
    Ok(())
}

/// Verify configured gRPC TLS files exist and are non-empty before standby
/// readiness or Lease acquisition.
pub fn preflight_grpc_tls(paths: Option<&GrpcTlsPaths>) -> Result<(), String> {
    match paths {
        Some(tls) => tls.validate_readable(),
        None => Ok(()),
    }
}

/// Concatenate reconcile and leader-election Prometheus metrics for `:8082/metrics`.
pub fn render_metrics_body() -> String {
    let mut out = crate::registry::STATS.render();
    out.push_str(&crate::leader_election::LEADER_METRICS.render());
    out
}

/// Build an HTTP/1.1 response for `/healthz`, `/readyz`, `/metrics`, or 404.
pub fn format_health_response(
    req: &str,
    health: &ControllerHealth,
    metrics_body: impl FnOnce() -> String,
) -> String {
    let path = req.lines().next().and_then(|line| {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("GET"), Some(target)) => Some(target.split('?').next().unwrap_or(target)),
            _ => None,
        }
    });

    match path {
        Some("/healthz") => {
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok".to_string()
        }
        Some("/readyz") => {
            if health.is_ready() {
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok".to_string()
            } else {
                "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 9\r\n\r\nnot ready"
                    .to_string()
            }
        }
        Some("/metrics") => {
            let body = metrics_body();
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
        }
        _ => "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_string(),
    }
}

/// Bind and run the HTTP health and Prometheus metrics listener before Lease
/// acquisition so standby pods stay alive and report accurate `/readyz`.
pub async fn spawn_health_server(
    addr: &str,
    health: Arc<ControllerHealth>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    log::info!("controller health endpoint listening on {}", local_addr);

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let health = Arc::clone(&health);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                        let response = format_health_response(req, &health, render_metrics_body);
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
                Err(e) => {
                    log::warn!("controller health endpoint accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    });

    Ok((local_addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "minkgw-health-test-{}-{}-{}",
                prefix,
                std::process::id(),
                id
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status_line = head.lines().next().unwrap().to_string();
        (status_line, body.to_string())
    }

    #[test]
    fn controller_health_state_machine_transitions() {
        let health = ControllerHealth::new();
        assert!(!health.is_ready(), "cold start must be unready");

        health.set_standby_ready(true);
        assert!(health.is_ready(), "standby preflight ready -> 200");

        health.set_standby_ready(false);
        assert!(!health.is_ready(), "lost standby preflight -> 503");

        health.set_standby_ready(true);
        health.mark_lease_acquired();
        assert!(
            !health.is_ready(),
            "after Lease acquisition, /readyz must wait for active leader sync + gRPC bind"
        );

        health.set_active_leader(true);
        assert!(health.is_ready(), "active promoted leader -> 200");

        health.begin_shutdown();
        assert!(!health.is_ready(), "shutting down -> 503");

        // Late active_leader=true cannot override shutting_down
        health.set_active_leader(true);
        assert!(!health.is_ready());
    }

    #[test]
    fn grpc_tls_paths_preflight_validation() {
        let dir = TempDirGuard::new("tls");
        let cert = dir.path.join("tls.crt");
        let key = dir.path.join("tls.key");
        let ca = dir.path.join("ca.crt");

        assert!(preflight_grpc_tls(None).is_ok());

        // Missing files fail
        let paths = GrpcTlsPaths {
            cert: cert.to_string_lossy().into_owned(),
            key: key.to_string_lossy().into_owned(),
            ca: Some(ca.to_string_lossy().into_owned()),
        };
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CERT")
        );

        // Empty cert fails
        std::fs::write(&cert, "   \n").unwrap();
        std::fs::write(&key, "KEY").unwrap();
        std::fs::write(&ca, "CA").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("empty")
        );

        // Missing CA fails
        std::fs::write(&cert, "CERT").unwrap();
        std::fs::remove_file(&ca).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CA")
        );

        // Valid cert + key + ca succeeds
        std::fs::write(&ca, "CA").unwrap();
        assert!(preflight_grpc_tls(Some(&paths)).is_ok());
    }

    #[tokio::test]
    async fn health_server_serves_standby_active_shutdown_probes_and_metrics() {
        let health = Arc::new(ControllerHealth::new());
        let (addr, server_handle) = spawn_health_server("127.0.0.1:0", Arc::clone(&health))
            .await
            .unwrap();

        // Cold start: /healthz=200, /readyz=503
        assert_eq!(
            http_get(addr, "/healthz").await,
            ("HTTP/1.1 200 OK".into(), "ok".into())
        );
        assert_eq!(
            http_get(addr, "/readyz").await,
            (
                "HTTP/1.1 503 Service Unavailable".into(),
                "not ready".into()
            )
        );
        assert_eq!(
            http_get(addr, "/unknown").await,
            ("HTTP/1.1 404 Not Found".into(), String::new())
        );

        // Standby ready: /readyz=200
        health.set_standby_ready(true);
        assert_eq!(
            http_get(addr, "/readyz").await,
            ("HTTP/1.1 200 OK".into(), "ok".into())
        );

        // Lease acquired, warming up: /readyz=503, /healthz stays 200
        health.mark_lease_acquired();
        assert_eq!(
            http_get(addr, "/readyz").await,
            (
                "HTTP/1.1 503 Service Unavailable".into(),
                "not ready".into()
            )
        );
        assert_eq!(
            http_get(addr, "/healthz").await,
            ("HTTP/1.1 200 OK".into(), "ok".into())
        );

        // Promoted active leader: /readyz=200
        health.set_active_leader(true);
        assert_eq!(
            http_get(addr, "/readyz").await,
            ("HTTP/1.1 200 OK".into(), "ok".into())
        );

        // Metrics endpoint exposes all 4 controller leader metrics
        let (metrics_status, metrics_body) = http_get(addr, "/metrics").await;
        assert_eq!(metrics_status, "HTTP/1.1 200 OK");
        for metric_name in [
            "minkgw_controller_is_leader",
            "minkgw_controller_lease_transitions_total",
            "minkgw_controller_lease_renew_errors_total",
            "minkgw_controller_leader_label_sync_errors_total",
        ] {
            assert!(
                metrics_body.contains(metric_name),
                "expected metric {metric_name} in /metrics:\n{metrics_body}"
            );
        }

        // Shutdown: /readyz=503
        health.begin_shutdown();
        assert_eq!(
            http_get(addr, "/readyz").await,
            (
                "HTTP/1.1 503 Service Unavailable".into(),
                "not ready".into()
            )
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn leader_shutdown_separates_graceful_and_forceful_cancellation() {
        let shutdown = LeaderShutdown::new();
        assert!(!shutdown.is_graceful_cancelled());
        assert!(!shutdown.is_forceful_cancelled());
        assert!(!shutdown.graceful_token().is_cancelled());
        assert!(!shutdown.forceful_token().is_cancelled());

        shutdown.cancel_graceful();
        assert!(shutdown.is_graceful_cancelled());
        assert!(shutdown.graceful_token().is_cancelled());
        assert!(!shutdown.is_forceful_cancelled());
        assert!(!shutdown.forceful_token().is_cancelled());

        let escalated = LeaderShutdown::new();
        escalated.cancel_forceful();
        assert!(escalated.is_graceful_cancelled());
        assert!(escalated.is_forceful_cancelled());
        assert!(escalated.graceful_token().is_cancelled());
        assert!(escalated.forceful_token().is_cancelled());
    }
}
