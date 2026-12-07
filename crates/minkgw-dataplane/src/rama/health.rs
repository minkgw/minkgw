//! `/healthz`, `/readyz` and `/metrics` on Rama.

use std::convert::Infallible;
use std::sync::Arc;

use rama::Service;
use rama::http::{Body, Request, Response, StatusCode};

use minkgw_dataplane_core::metrics::ProxyMetrics;
use minkgw_dataplane_core::readiness::Readiness;

#[derive(Clone)]
pub struct HealthService(pub Arc<Readiness>);

impl Service<Request> for HealthService {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        let path = req
            .uri()
            .path()
            .map(|p| p.as_encoded_str().into_owned())
            .unwrap_or_default();
        let (status, body) = match path.as_str() {
            "/healthz" => (StatusCode::OK, "ok"),
            "/readyz" => {
                if self.0.is_ready() {
                    (StatusCode::OK, "ready")
                } else {
                    (StatusCode::SERVICE_UNAVAILABLE, "not ready")
                }
            }
            _ => (StatusCode::NOT_FOUND, "not found"),
        };
        Ok(text(status, body.to_string()))
    }
}

#[derive(Clone)]
pub struct MetricsService {
    pub readiness: Arc<Readiness>,
    pub metrics: Arc<ProxyMetrics>,
}

impl Service<Request> for MetricsService {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, _req: Request) -> Result<Self::Output, Self::Error> {
        self.metrics
            .grpc_disconnected_seconds
            .set(self.readiness.disconnected_duration_secs());
        let encoder = prometheus::TextEncoder::new();
        Ok(match encoder.encode_to_string(&prometheus::gather()) {
            Ok(body) => {
                let mut resp = text(StatusCode::OK, body);
                resp.headers_mut().insert(
                    "content-type",
                    rama::http::HeaderValue::from_static("text/plain; version=0.0.4"),
                );
                resp
            }
            Err(e) => text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("metrics encoding failed: {e}"),
            ),
        })
    }
}

fn text(status: StatusCode, body: String) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn metrics_scrape_refreshes_disconnected_seconds_and_readyz_tracks_isolation() {
        let metrics = crate::rama::proxy::ext_authz_test_metrics();
        let readiness = Arc::new(Readiness::default());
        readiness.mark_configured();
        let health = HealthService(Arc::clone(&readiness));
        let svc = MetricsService {
            readiness: Arc::clone(&readiness),
            metrics: Arc::clone(&metrics),
        };

        // Disconnect and wait slightly so elapsed disconnected duration is strictly positive.
        readiness.mark_disconnected();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let ready_resp = health
            .serve(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);

        let metrics_resp = svc
            .serve(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let disconnected_val = metrics.grpc_disconnected_seconds.get();
        assert!(
            disconnected_val >= 0.02,
            "expected positive proxy_grpc_disconnected_seconds on /metrics scrape, got {disconnected_val}"
        );
        use rama::http::body::util::BodyExt;
        let bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.contains("proxy_grpc_disconnected_seconds "));

        // Reconnect resets proxy_grpc_disconnected_seconds back to 0 on next scrape.
        readiness.mark_connected();
        let _ = svc
            .serve(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics.grpc_disconnected_seconds.get(), 0.0);

        // SIGTERM draining makes /readyz return 503 immediately.
        readiness.start_draining();
        let draining_resp = health
            .serve(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(draining_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
