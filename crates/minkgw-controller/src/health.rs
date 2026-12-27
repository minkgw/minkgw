use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_HEALTH_CONNS: usize = 64;
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEALTH_REQ_BYTES: usize = 8192;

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

/// Concatenate reconcile and leader-election Prometheus metrics for `:8082/metrics`.
pub fn render_metrics_body() -> String {
    let mut out = crate::registry::STATS.render();
    out.push_str(&crate::leader_election::LEADER_METRICS.render());
    out.push_str(&crate::tls_policy::TLS_POLICY_METRICS.render());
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

/// Run the HTTP health and Prometheus metrics endpoint on `listener` before Lease
/// acquisition so standby pods stay alive and report accurate `/readyz`.
pub async fn spawn_health_server(
    listener: TcpListener,
    health: Arc<ControllerHealth>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    spawn_health_server_with_limits(listener, health, MAX_HEALTH_CONNS, HEALTH_IO_TIMEOUT).await
}

/// Configurable version of [`spawn_health_server`] enforcing explicit concurrency
/// and per-connection I/O bounds.
pub async fn spawn_health_server_with_limits(
    listener: TcpListener,
    health: Arc<ControllerHealth>,
    max_conns: usize,
    io_timeout: Duration,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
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
mod tests {
    use super::*;
    use crate::test_support::{http_get, http_request, local_listener};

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

    #[tokio::test]
    async fn health_server_serves_standby_active_shutdown_probes_and_metrics() {
        let health = Arc::new(ControllerHealth::new());
        let (addr, server_handle) =
            spawn_health_server(local_listener().await, Arc::clone(&health))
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
        let (addr, server_handle) =
            spawn_health_server(local_listener().await, Arc::clone(&health))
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
            local_listener().await,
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
}
