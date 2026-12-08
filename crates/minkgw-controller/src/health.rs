use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

const MAX_HEALTH_CONNS: usize = 64;
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEALTH_REQ_BYTES: usize = 8192;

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
///   connectivity + valid gRPC TLS material when enabled).
/// - After Lease acquisition (`acquired_lease == true`), readiness flips back to
///   `503` until `active_leader` becomes `true` (initial informer sync + first
///   `CompiledConfig` `version > 0` + gRPC bind + leader pod label sync when
///   configured).
/// - Once `shutting_down` is set, `/readyz` returns `503` immediately.
#[derive(Debug, Default)]
pub struct ControllerHealth {
    standby_ready: AtomicBool,
    acquired_lease: AtomicBool,
    active_leader: AtomicBool,
    shutting_down: AtomicBool,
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

/// Pre-validated controller gRPC TLS configuration built once during preflight
/// and passed directly to the gRPC server without re-reading files from disk.
#[derive(Clone, Debug)]
pub struct ValidatedGrpcTls {
    pub tls_config: tonic::transport::ServerTlsConfig,
    pub mtls_enabled: bool,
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

    pub fn load_validated(&self) -> Result<ValidatedGrpcTls, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let cert = read_non_empty("GRPC_TLS_CERT", &self.cert)?;
        let key = read_non_empty("GRPC_TLS_KEY", &self.key)?;

        let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(cert.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse GRPC_TLS_CERT PEM at {}: {e}", self.cert))?;
        if certs.is_empty() {
            return Err(format!(
                "GRPC_TLS_CERT at {} contains no valid certificates",
                self.cert
            ));
        }

        let parsed_key = rustls_pemfile::private_key(&mut std::io::Cursor::new(key.as_bytes()))
            .map_err(|e| format!("failed to parse GRPC_TLS_KEY PEM at {}: {e}", self.key))?;
        if parsed_key.is_none() {
            return Err(format!(
                "GRPC_TLS_KEY at {} contains no valid private key",
                self.key
            ));
        }

        let identity = tonic::transport::Identity::from_pem(&cert, &key);
        let mut tls_config = tonic::transport::ServerTlsConfig::new().identity(identity);
        let mut mtls_enabled = false;

        if let Some(ca_path) = self.ca.as_deref() {
            let ca_cert = read_non_empty("GRPC_TLS_CA", ca_path)?;
            let ca_certs = rustls_pemfile::certs(&mut std::io::Cursor::new(ca_cert.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("failed to parse GRPC_TLS_CA PEM at {ca_path}: {e}"))?;
            if ca_certs.is_empty() {
                return Err(format!(
                    "GRPC_TLS_CA at {ca_path} contains no valid certificates"
                ));
            }
            tls_config =
                tls_config.client_ca_root(tonic::transport::Certificate::from_pem(ca_cert));
            mtls_enabled = true;
        }

        // Build the tonic/rustls acceptor eagerly to catch mismatched cert/key
        // pairs and invalid roots before reporting standby readiness or taking the Lease.
        tonic::transport::Server::builder()
            .tls_config(tls_config.clone())
            .map_err(|e| format!("invalid gRPC TLS configuration: {e}"))?;

        Ok(ValidatedGrpcTls {
            tls_config,
            mtls_enabled,
        })
    }
}

fn read_non_empty(label: &str, path: &str) -> Result<String, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {label} at {path}: {e}"))?;
    if contents.trim().is_empty() {
        return Err(format!("{label} at {path} is empty"));
    }
    Ok(contents)
}

/// Validate and construct gRPC TLS configuration from configured PEM files
/// before standby readiness or Lease acquisition.
pub fn preflight_grpc_tls(
    paths: Option<&GrpcTlsPaths>,
) -> Result<Option<ValidatedGrpcTls>, String> {
    match paths {
        Some(tls) => tls.load_validated().map(Some),
        None => Ok(None),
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
    let request_target = req.lines().next().and_then(|line| {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some(method @ ("GET" | "HEAD")), Some(target)) => {
                Some((method == "HEAD", target.split('?').next().unwrap_or(target)))
            }
            _ => None,
        }
    });

    match request_target {
        Some((is_head, "/healthz")) => {
            let body = if is_head { "" } else { "ok" };
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{body}")
        }
        Some((is_head, "/readyz")) => {
            if health.is_ready() {
                let body = if is_head { "" } else { "ok" };
                format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{body}")
            } else {
                let body = if is_head { "" } else { "not ready" };
                format!(
                    "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 9\r\n\r\n{body}"
                )
            }
        }
        Some((is_head, "/metrics")) => {
            let body = metrics_body();
            let content_len = body.len();
            let resp_body = if is_head { "" } else { body.as_str() };
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {content_len}\r\n\r\n{resp_body}"
            )
        }
        _ => "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_string(),
    }
}

async fn read_http_request_head(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let remaining = MAX_HEALTH_REQ_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Bind and run the HTTP health and Prometheus metrics listener before Lease
/// acquisition so standby pods stay alive and report accurate `/readyz`.
pub async fn spawn_health_server(
    addr: &str,
    health: Arc<ControllerHealth>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    spawn_health_server_with_limits(addr, health, MAX_HEALTH_CONNS, HEALTH_IO_TIMEOUT).await
}

/// Configurable version of [`spawn_health_server`] enforcing explicit concurrency
/// and per-connection I/O bounds.
pub async fn spawn_health_server_with_limits(
    addr: &str,
    health: Arc<ControllerHealth>,
    max_conns: usize,
    io_timeout: Duration,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    log::info!("controller health endpoint listening on {}", local_addr);
    let semaphore = Arc::new(Semaphore::new(max_conns.max(1)));

    let handle = tokio::spawn(async move {
        loop {
            let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                break;
            };
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let health = Arc::clone(&health);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(io_timeout, async {
                            let req = read_http_request_head(&mut stream)
                                .await
                                .unwrap_or_default();
                            let response =
                                format_health_response(&req, &health, render_metrics_body);
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        })
                        .await;
                    });
                }
                Err(e) => {
                    drop(permit);
                    log::warn!("controller health endpoint accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    Ok((local_addr, handle))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::reconcilers::gateway::tests::{TEST_CERT_PEM, TEST_KEY_PEM};
    use std::path::PathBuf;

    /// Distinct ECDSA P-256 PKCS#8 private key that does NOT match `TEST_CERT_PEM`.
    pub(crate) const MISMATCHED_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHH+S3VP487JmG3H3
0u6+YTasa+gFUvncdoQQ1CDSMyihRANCAAQ/sa7T1kS2UCObOQ7VZMViLMc0xW19
y03/D7taJRgPzBnE/7uQIJckktB7oXAc2ZRjoifAFrlrr07q5gK0l2L9
-----END PRIVATE KEY-----
";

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

    async fn http_request(addr: SocketAddr, raw_req: &str) -> (String, String, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status_line = head.lines().next().unwrap().to_string();
        (status_line, head.to_string(), body.to_string())
    }

    async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (status, _head, body) = http_request(addr, &req).await;
        (status, body)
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

        assert!(preflight_grpc_tls(None).unwrap().is_none());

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
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        std::fs::write(&ca, TEST_CERT_PEM).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("empty")
        );

        // Garbage cert PEM fails
        std::fs::write(&cert, "not a certificate").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CERT")
        );

        // Garbage key PEM fails
        std::fs::write(&cert, TEST_CERT_PEM).unwrap();
        std::fs::write(&key, "not a private key").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_KEY")
        );

        // Cryptographically mismatched cert/key pair fails tonic acceptor validation
        std::fs::write(&key, MISMATCHED_KEY_PEM).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("invalid gRPC TLS configuration")
        );

        // Missing or garbage CA fails
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        std::fs::remove_file(&ca).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CA")
        );
        std::fs::write(&ca, "not a ca cert").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CA")
        );

        // Valid cert + matching key without CA succeeds with mTLS disabled
        let paths_no_ca = GrpcTlsPaths {
            cert: paths.cert.clone(),
            key: paths.key.clone(),
            ca: None,
        };
        let tls_no_ca = preflight_grpc_tls(Some(&paths_no_ca))
            .unwrap()
            .expect("TLS config must be built");
        assert!(!tls_no_ca.mtls_enabled);

        // Valid cert + matching key + valid CA succeeds with mTLS enabled
        std::fs::write(&ca, TEST_CERT_PEM).unwrap();
        let tls_mtls = preflight_grpc_tls(Some(&paths))
            .unwrap()
            .expect("mTLS config must be built");
        assert!(tls_mtls.mtls_enabled);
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
    async fn health_server_supports_head_and_split_tcp_reads() {
        let health = Arc::new(ControllerHealth::new());
        let (addr, server_handle) = spawn_health_server("127.0.0.1:0", Arc::clone(&health))
            .await
            .unwrap();

        let (status, head, body) = http_request(
            addr,
            "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(head.contains("Content-Length: 2"));
        assert!(body.is_empty());

        let (status, head, body) = http_request(
            addr,
            "HEAD /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, "HTTP/1.1 503 Service Unavailable");
        assert!(head.contains("Content-Length: 9"));
        assert!(body.is_empty());

        health.set_standby_ready(true);
        let (status, head, body) = http_request(
            addr,
            "HEAD /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(head.contains("Content-Length: 2"));
        assert!(body.is_empty());

        let (status, head, body) = http_request(
            addr,
            "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        let len_line = head
            .lines()
            .find(|l| l.starts_with("Content-Length: "))
            .expect("HEAD /metrics must include Content-Length");
        let content_len: usize = len_line["Content-Length: ".len()..].parse().unwrap();
        assert!(content_len > 0);
        assert!(body.is_empty());

        // Split the request across multiple TCP writes separated by a delay.
        let mut split_stream = TcpStream::connect(addr).await.unwrap();
        split_stream.write_all(b"GET /hea").await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        split_stream
            .write_all(b"lthz HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        split_stream
            .write_all(b"Connection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        split_stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.ends_with("\r\n\r\nok"));

        server_handle.abort();
    }

    #[tokio::test]
    async fn health_server_caps_connections_and_times_out_idle_clients() {
        let health = Arc::new(ControllerHealth::new());
        let (addr, server_handle) = spawn_health_server_with_limits(
            "127.0.0.1:0",
            Arc::clone(&health),
            2,
            Duration::from_millis(120),
        )
        .await
        .unwrap();

        let mut idle1 = TcpStream::connect(addr).await.unwrap();
        let mut idle2 = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // With 2 active idle connections saturating max_conns=2, the 3rd request
        // proceeds once an idle client times out without blocking the server.
        let started = tokio::time::Instant::now();
        let resp = tokio::time::timeout(Duration::from_secs(2), http_get(addr, "/healthz"))
            .await
            .expect("3rd client must succeed after idle clients time out");
        assert_eq!(resp, ("HTTP/1.1 200 OK".into(), "ok".into()));
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "expected 3rd client to wait for 120ms idle permit release, elapsed={:?}",
            started.elapsed()
        );

        let mut buf = [0u8; 32];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), idle1.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), idle2.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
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
