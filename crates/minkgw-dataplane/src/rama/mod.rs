//! The Rama network stack: turns a [`Bootstrap`] into a running proxy on one
//! multi-thread tokio runtime.

#[cfg(test)]
mod bad_body_tests;
mod client;
#[cfg(test)]
mod connect_timeout_tests;
#[cfg(test)]
mod deadline_tests;
#[cfg(all(test, not(coverage)))]
mod dp_model;
#[cfg(test)]
mod drain_tests;
#[cfg(test)]
mod ext_authz_tests;
mod first_request;
#[cfg(test)]
mod forwarded_request_tests;
#[cfg(test)]
mod frontend_tls_tests;
#[cfg(test)]
mod grant_tests;
mod health;
#[cfg(test)]
mod http_upgrade_tests;
#[cfg(test)]
mod legacy_leaf_tests;
#[cfg(test)]
mod memory_tests;
#[cfg(test)]
mod mixed_version_tests;
mod proxy;
#[cfg(test)]
mod reload_tests;
#[cfg(test)]
mod request_effects_tests;
#[cfg(test)]
mod reuse_tests;
mod serve;
mod tls;
#[cfg(test)]
mod tls_compliance_tests;
#[cfg(test)]
mod upgrade_tests;

use std::sync::Arc;
use std::time::Duration;

use log::{error, info};
use rama::graceful::ShutdownGuard;
use rama::http::core::server::conn::auto::Builder as AutoBuilder;
use rama::http::server::HttpServer;
use rama::http::server::service::HttpService;
use rama::rt::Executor;
use rama::tcp::server::TcpListener;

use minkgw_dataplane_core::bootstrap::{Bootstrap, fatal};
use minkgw_dataplane_core::drain::Drain;
use minkgw_dataplane_core::h2::{H2_CONNECTION_WINDOW, H2_STREAM_WINDOW};
use minkgw_dataplane_core::readiness::Readiness;
use minkgw_dataplane_core::runtime::worker_threads;
use minkgw_dataplane_core::stop::StopSignal;

use self::first_request::{FirstRequestDeadline, RequestArrivals};
use self::health::{HealthService, MetricsService};
use self::proxy::ProxyService;
use self::tls::PortTlsAcceptor;

/// Bounds on HTTP/2 SETTINGS advertised to clients: h2c on a public port must
/// never run with unbounded defaults (memory-exhaustion vector).
const H2_MAX_CONCURRENT_STREAMS: u32 = 100;
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// Larger frames than the 16 KiB default for large-body responses.
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const H1_MAX_BUF_SIZE: usize = 64 * 1024;

/// Serve on Rama until `stop` is requested, then drain and exit.
pub fn run(boot: Bootstrap, stop: StopSignal) -> ! {
    let threads = worker_threads();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .unwrap_or_else(|e| fatal(&format!("rama: failed to build the tokio runtime: {e}")));
    info!("rama: {threads} worker threads");

    let exit_code = runtime.block_on(async move {
        // SIGTERM/SIGINT: stop accepting, let requests and sessions in flight
        // finish, then exit. Everything the drain waits for holds the shutdown
        // guard; the upstream client, health, metrics and this scope run
        // without one or the drain would never complete.
        let shutdown = rama::graceful::Shutdown::new(stop.requested());
        let plain = Executor::default();
        let (readiness, metrics) = (boot.readiness.clone(), boot.metrics.clone());
        let upgrade_idle = parse_websocket_idle_timeout(
            std::env::var("MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS")
                .ok()
                .as_deref(),
        );
        serve_gateway(boot, shutdown.guard(), upgrade_idle);
        info!("rama: HTTP and HTTPS proxies accepting connections handed off by the listener manager");

        // Health and metrics on their own ports, bound here like every stack.
        // They answer until the process exits; readiness flips to false the
        // moment the drain starts so the Service stops sending new connections.
        let health_svc = HealthService(readiness.clone());
        let metrics_svc = MetricsService {
            readiness,
            metrics,
        };
        for (port, what) in [(8081, "health"), (9090, "metrics")] {
            let listener = minkgw_dataplane_core::listen::tcp(port)
                .unwrap_or_else(|e| fatal(&format!("rama: bind {what} on port {port}: {e}")));
            let listener = TcpListener::from_tokio_tcp_listener(listener, plain.clone());
            match what {
                "health" => {
                    let svc = HttpServer::auto(plain.clone()).service(health_svc.clone());
                    plain.spawn_task(listener.serve(svc));
                }
                _ => {
                    let svc = HttpServer::auto(plain.clone()).service(metrics_svc.clone());
                    plain.spawn_task(listener.serve(svc));
                }
            }
            info!("rama: {what} on port {port}");
        }
        // The pod's terminationGracePeriodSeconds must exceed this.
        let drain = parse_drain_seconds(std::env::var("MINKGW_DRAIN_SECONDS").ok().as_deref());
        match shutdown.shutdown_with_limit(Duration::from_secs(drain)).await {
            Ok(elapsed) => {
                info!("rama: drained in {elapsed:?}, exiting");
                0
            }
            Err(e) => {
                error!("rama: drain did not finish within {drain}s ({e}); exiting with requests or sessions open");
                1
            }
        }
    });
    std::process::exit(exit_code)
}

/// The HTTP server of a Gateway's listeners, over the service that answers
/// its requests.
type GatewayHttp<S> = FirstRequestDeadline<HttpService<AutoBuilder, RequestArrivals<S>>>;

/// The server for the connections of HTTP listeners and, after their TLS
/// handshake, of HTTPS listeners: HTTP/1.1 and HTTP/2 (prior knowledge or
/// ALPN) with the windows every stack advertises. A connection must send its
/// first request within [`first_request::FIRST_REQUEST_TIMEOUT`].
fn gateway_http<S: Clone>(exec: Executor, requests: S) -> GatewayHttp<S> {
    let mut server = HttpServer::auto(exec);
    let h2 = server.h2_mut();
    h2.set_initial_stream_window_size(H2_STREAM_WINDOW);
    h2.set_initial_connection_window_size(H2_CONNECTION_WINDOW);
    h2.set_max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
    h2.set_max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    h2.set_max_frame_size(H2_MAX_FRAME_SIZE);
    h2.set_adaptive_window(true);
    // hyper grows the HTTP/1 read buffer to 400 KiB per connection under
    // load; 64 KiB keeps 256 connections at 16 MiB instead of 100.
    if let Err(e) = server.http1_mut().try_set_max_buf_size(H1_MAX_BUF_SIZE) {
        fatal(&format!("rama: http1 max_buf_size: {e}"));
    }
    FirstRequestDeadline::new(server.service(RequestArrivals::new(requests)))
}

/// Serve the connections that the listener manager hands off, until `guard` is
/// cancelled. Its clones are held by the accept loops, the HTTP connections, the
/// connections upgraded from them, and [`drain_listeners`] for TCP, TLSRoute and
/// UDP sessions. An upgraded connection without traffic for `upgrade_idle` is
/// closed.
fn serve_gateway(boot: Bootstrap, guard: ShutdownGuard, upgrade_idle: Option<Duration>) {
    let exec = Executor::graceful(guard.clone());
    let upstream = client::Upstream::new_with_snapshot_and_compliance(
        Executor::default(),
        boot.snapshot.clone(),
        Some(Arc::clone(&boot.metrics.tls_compliance)),
    );
    let proxy = ProxyService::new(boot.snapshot, boot.metrics, boot.outliers, upstream);
    let proxy = Arc::new(proxy.with_upgrades(exec.clone(), upgrade_idle));
    let http = gateway_http(exec.clone(), proxy.clone());
    let https = PortTlsAcceptor::new(boot.tls, gateway_http(exec.clone(), proxy));
    exec.spawn_task(serve::handoff_loop(
        boot.http_handoff,
        http,
        exec.clone(),
        guard.clone(),
    ));
    exec.spawn_task(serve::handoff_loop(
        boot.https_handoff,
        https,
        exec.clone(),
        guard.clone(),
    ));
    tokio::spawn(drain_listeners(guard, boot.readiness, boot.drain));
}

/// Once `guard` is cancelled, report the pod as not ready, stop the listener
/// manager and hold the guard until its sessions have ended.
async fn drain_listeners(guard: ShutdownGuard, readiness: Arc<Readiness>, drain: Drain) {
    guard.cancelled().await;
    readiness.start_draining();
    drain.start();
    drain.finished().await;
}

/// Seconds to wait for requests and sessions in flight after SIGTERM. Override with
/// `MINKGW_DRAIN_SECONDS`.
const DRAIN_SECONDS: u64 = 25;

pub(crate) fn parse_drain_seconds(raw: Option<&str>) -> u64 {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DRAIN_SECONDS,
        Some(v) => match v.parse::<u64>() {
            Ok(secs) => secs,
            Err(e) => {
                log::warn!(
                    "invalid MINKGW_DRAIN_SECONDS={v:?} ({e}); falling back to {DRAIN_SECONDS}"
                );
                DRAIN_SECONDS
            }
        },
    }
}

/// Seconds without traffic after which a WebSocket is closed. Override with
/// `MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS`; `0` turns the timeout off.
const WEBSOCKET_IDLE_TIMEOUT_SECONDS: u64 = 3600;

fn parse_websocket_idle_timeout(raw: Option<&str>) -> Option<Duration> {
    let secs = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => WEBSOCKET_IDLE_TIMEOUT_SECONDS,
        Some(v) => v.parse().unwrap_or_else(|e| {
            log::warn!(
                "invalid MINKGW_WEBSOCKET_IDLE_TIMEOUT_SECONDS={v:?} ({e}); falling back to {WEBSOCKET_IDLE_TIMEOUT_SECONDS}"
            );
            WEBSOCKET_IDLE_TIMEOUT_SECONDS
        }),
    };
    (secs > 0).then(|| Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_drain_seconds_accepts_zero_and_falls_back_on_invalid() {
        assert_eq!(parse_drain_seconds(None), DRAIN_SECONDS);
        assert_eq!(parse_drain_seconds(Some("")), DRAIN_SECONDS);
        assert_eq!(parse_drain_seconds(Some("   ")), DRAIN_SECONDS);
        assert_eq!(parse_drain_seconds(Some("0")), 0);
        assert_eq!(parse_drain_seconds(Some("10")), 10);
        assert_eq!(parse_drain_seconds(Some(" 45 ")), 45);
        assert_eq!(parse_drain_seconds(Some("-1")), DRAIN_SECONDS);
        assert_eq!(parse_drain_seconds(Some("invalid")), DRAIN_SECONDS);
    }

    #[test]
    fn parse_websocket_idle_timeout_is_off_at_zero_and_falls_back_on_invalid() {
        let hour = Some(Duration::from_secs(3600));
        for raw in [None, Some(""), Some("  "), Some("-1"), Some("1h")] {
            assert_eq!(parse_websocket_idle_timeout(raw), hour, "{raw:?}");
        }
        assert_eq!(parse_websocket_idle_timeout(Some("0")), None);
        assert_eq!(
            parse_websocket_idle_timeout(Some(" 90 ")),
            Some(Duration::from_secs(90))
        );
    }
}
