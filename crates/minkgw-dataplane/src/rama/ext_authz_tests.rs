//! Integration tests for Envoy `ext_authz` v3 through `ProxyService::handle` and
//! the Rama TLS/HTTP2 stack against in-process mock `AuthorizationServer` instances.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;

use minkgw_dataplane_core::config_receiver::{
    has_unsupported_external_auth, is_schema_compatible, is_schema_compatible_for_major,
};
use minkgw_dataplane_core::ext_authz::{
    ExtAuthzClient, ExternalAuthFilter, url_encode_cert_der_as_pem,
};
use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::router::{
    BackendTlsEntry, BackendTlsInfo, HeaderMatchEntry, HeaderMatchType, HostRoutes, ListenerBucket,
    PathRoute, ProxySnapshot, SnapshotSlot,
};
use minkgw_dataplane_core::types::{BackendProtocol, PathMatchType};
use minkgw_types::proto::envoy::config::core::v3::{
    HeaderValue as EnvoyHeaderValue, HeaderValueOption, header_value_option::HeaderAppendAction,
};
use minkgw_types::proto::envoy::service::auth::v3::{
    CheckRequest, CheckResponse, DeniedHttpResponse, OkHttpResponse,
    authorization_server::{Authorization, AuthorizationServer},
    check_response::HttpResponse,
};
use minkgw_types::proto::envoy::r#type::v3::HttpStatus;
use minkgw_types::proto::google::rpc::Status as RpcStatus;
use minkgw_types::{CompiledConfig, ExternalAuthConfig, Listener, RouteConfig};

use rama::Service;
use rama::extensions::ExtensionsRef;
use rama::http::body::util::BodyExt;
use rama::http::server::HttpServer;
use rama::http::{Body, HeaderMap, HeaderValue, Request, Response, StatusCode, Version};
use rama::net::address::{Domain, SocketAddress};
use rama::rt::Executor;
use rama::service::service_fn;
use rama::tcp::TcpStream;
use rama::tls::client::{ClientHello, ClientHelloExtension};
use rama::tls::{ProtocolVersion, SecureTransport};

use super::client::Upstream;
use super::frontend_tls_tests::{accepted_on_443, tls_table_443};
use super::proxy::{ProxyService, ext_authz_test_metrics};
use super::tls::PortTlsAcceptor;

pub(super) type AuthFuture = Pin<
    Box<
        dyn std::future::Future<Output = Result<tonic::Response<CheckResponse>, tonic::Status>>
            + Send,
    >,
>;
pub(super) type AuthHandler = Arc<dyn Fn(tonic::Request<CheckRequest>) -> AuthFuture + Send + Sync>;

struct MockAuthorization {
    hits: Arc<AtomicUsize>,
    handler: AuthHandler,
}

#[tonic::async_trait]
impl Authorization for MockAuthorization {
    async fn check(
        &self,
        request: tonic::Request<CheckRequest>,
    ) -> Result<tonic::Response<CheckResponse>, tonic::Status> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        (self.handler)(request).await
    }
}

pub(super) async fn spawn_auth_grpc(handler: AuthHandler) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = AuthorizationServer::new(MockAuthorization {
        hits: Arc::clone(&hits),
        handler,
    });
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (addr, hits)
}

/// A channel to an in-memory authorization server, so that no socket is needed.
#[cfg(not(coverage))]
pub(super) async fn auth_in_memory(handler: AuthHandler) -> tonic::transport::Channel {
    let (near, far) = tokio::io::duplex(1 << 16);
    let svc = AuthorizationServer::new(MockAuthorization {
        hits: Arc::default(),
        handler,
    });
    tokio::spawn(async move {
        let connection = tokio_stream::once(Ok::<_, std::io::Error>(far));
        let connections = tokio_stream::StreamExt::chain(connection, tokio_stream::pending());
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(connections)
            .await;
    });
    let mut near = Some(near);
    tonic::transport::Endpoint::from_static("http://auth")
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            let near = near.take().map(hyper_util::rt::TokioIo::new);
            let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
            std::future::ready(near.ok_or_else(refused))
        }))
        .await
        .unwrap()
}

async fn spawn_auth_tls_grpc(
    cert_pem: String,
    key_pem: String,
    handler: AuthHandler,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = AuthorizationServer::new(MockAuthorization {
        hits: Arc::clone(&hits),
        handler,
    });
    let tls_cfg = tonic::transport::ServerTlsConfig::new()
        .identity(tonic::transport::Identity::from_pem(cert_pem, key_pem));
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .tls_config(tls_cfg)
            .unwrap()
            .add_service(svc)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (addr, hits)
}

#[derive(Debug, Clone)]
struct CapturedUpstream {
    headers: HeaderMap,
    body: Vec<u8>,
    trailers: HeaderMap,
}

async fn spawn_upstream_backend() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<tokio::sync::Mutex<Vec<CapturedUpstream>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    tokio::spawn(async move {
        let server =
            HttpServer::auto(Executor::default()).service(service_fn(move |req: Request| {
                let hits = Arc::clone(&hits_bg);
                let captured = Arc::clone(&captured_bg);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let headers = req.headers().clone();
                    let collected = req.into_body().collect().await.unwrap();
                    let trailers = collected.trailers().cloned().unwrap_or_default();
                    let body = collected.to_bytes().to_vec();
                    captured.lock().await.push(CapturedUpstream {
                        headers,
                        body,
                        trailers,
                    });
                    Ok::<_, std::convert::Infallible>(Response::new(Body::from("upstream-ok")))
                }
            }));
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let svc = server.clone();
            tokio::spawn(async move {
                let _ = svc.serve(TcpStream::new(stream)).await;
            });
        }
    });
    (addr, hits, captured)
}

#[allow(deprecated)]
pub(super) fn envoy_hv(key: &str, value: &str, append: Option<bool>) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(EnvoyHeaderValue {
            key: key.to_string(),
            value: value.to_string(),
            raw_value: Vec::new(),
        }),
        append,
        append_action: 0,
        keep_empty_value: false,
    }
}

#[allow(deprecated)]
fn envoy_hv_action(key: &str, value: &str, action: HeaderAppendAction) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(EnvoyHeaderValue {
            key: key.to_string(),
            value: value.to_string(),
            raw_value: Vec::new(),
        }),
        append: None,
        append_action: action as i32,
        keep_empty_value: false,
    }
}

pub(super) fn ok_response(ok: OkHttpResponse) -> CheckResponse {
    CheckResponse {
        status: Some(RpcStatus {
            code: 0,
            message: String::new(),
            details: Vec::new(),
        }),
        http_response: Some(HttpResponse::OkResponse(ok)),
    }
}

pub(super) fn denied_response(
    rpc_code: i32,
    http_status: u16,
    headers: Vec<HeaderValueOption>,
    body: &str,
) -> CheckResponse {
    CheckResponse {
        status: Some(RpcStatus {
            code: rpc_code,
            message: "denied".to_string(),
            details: Vec::new(),
        }),
        http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
            status: Some(HttpStatus {
                code: i32::from(http_status),
            }),
            headers,
            body: body.to_string(),
        })),
    }
}

pub(super) fn base_route(ns: &str, svc: &str, port: u16) -> PathRoute {
    PathRoute {
        path: Arc::from("/"),
        match_type: PathMatchType::Prefix,
        service_namespace: Arc::from(ns),
        service_name: Arc::from(svc),
        port,
        max_retries: 0,
        upstream_tls: false,
        upstream_sni: Arc::from(""),
        upstream_verify: false,
        protocol: BackendProtocol::Http,
        request_headers_add: Arc::new(Vec::new()),
        request_headers_set: Arc::new(Vec::new()),
        request_headers_remove: Arc::new(Vec::new()),
        response_headers_add: Arc::new(Vec::new()),
        response_headers_set: Arc::new(Vec::new()),
        response_headers_remove: Arc::new(Vec::new()),
        header_matches: Vec::new(),
        method_match: None,
        query_param_matches: Vec::new(),
        redirect: None,
        url_rewrite: None,
        listener_name: Arc::from("default"),
        mirror_backends: Vec::new(),
        weighted_backends: Vec::new(),
        request_timeout: None,
        backend_request_timeout: None,
        cors: None,
        retry_codes: Arc::new(Vec::new()),
        retry_backoff: Duration::ZERO,
        total_weight: 0,
        unresolved_filter: false,
        route_hostname_specificity: 0,
        external_auth_filters: Arc::new(Vec::new()),
    }
}

pub(super) fn grpc_filter(
    ns: &str,
    name: &str,
    port: u16,
    forward_body_max_size: u32,
) -> ExternalAuthFilter {
    ExternalAuthFilter {
        protocol: Arc::from("GRPC"),
        service_namespace: Arc::from(ns),
        service_name: Arc::from(name),
        port,
        allow_all_request_headers: true,
        allowed_request_headers: Vec::new(),
        forward_body_max_size,
        fail_closed_invalid: false,
    }
}

pub(super) fn proxy_with_snapshot(snap: ProxySnapshot) -> ProxyService {
    proxy_with_client(snap, Upstream::new(Executor::default()))
}

pub(super) fn proxy_with_client(snap: ProxySnapshot, client: Upstream) -> ProxyService {
    let slot = SnapshotSlot::default();
    slot.store(Arc::new(snap));
    ProxyService::new(
        slot,
        ext_authz_test_metrics(),
        Arc::new(Outliers::new(OutlierConfig::default())),
        client,
    )
}

#[tokio::test]
async fn scenario_01_oidc_browser_redirect() {
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async {
            Ok(tonic::Response::new(denied_response(
                16,
                302,
                vec![
                    envoy_hv("location", "https://auth.example.com/login?rd=%2Fapp", None),
                    envoy_hv("set-cookie", "oidc_state=abc; Path=/; HttpOnly", None),
                    envoy_hv("set-cookie", "oidc_nonce=xyz; Path=/; Secure", None),
                ],
                "redirecting to login",
            )))
        })
    }))
    .await;
    let (backend_addr, backend_hits, _) = spawn_upstream_backend().await;

    let bucket = ListenerBucket {
        listener_hostname: Arc::from("app.example.com"),
        exact: [(
            "app.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "web-app", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("auth", "oidc-bridge", 9001, 0)]),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(80, vec![bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("oidc-bridge"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("web-app"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );

    let proxy = proxy_with_snapshot(snap);
    let req = Request::builder()
        .method("GET")
        .version(Version::HTTP_11)
        .uri("http://app.example.com/dashboard")
        .header("host", "app.example.com")
        .body(Body::empty())
        .unwrap();
    let resp = proxy.handle(req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("https://auth.example.com/login?rd=%2Fapp")
    );
    let cookies: Vec<&str> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(
        cookies,
        vec![
            "oidc_state=abc; Path=/; HttpOnly",
            "oidc_nonce=xyz; Path=/; Secure",
        ]
    );
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scenario_02_oidc_silent_refresh_on_200_ok() {
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async {
            Ok(tonic::Response::new(ok_response(OkHttpResponse {
                headers: vec![
                    envoy_hv("x-auth-user", "alice@example.com", None),
                    envoy_hv("x-auth-groups", "admins,sre", None),
                ],
                headers_to_remove: vec!["x-spoofed-user".to_string(), "cookie".to_string()],
                response_headers_to_add: vec![
                    envoy_hv(
                        "set-cookie",
                        "session=rotated-1; Path=/; HttpOnly",
                        Some(true),
                    ),
                    envoy_hv(
                        "set-cookie",
                        "csrf=rotated-2; Path=/; SameSite=Lax",
                        Some(true),
                    ),
                ],
                query_parameters_to_set: Vec::new(),
                query_parameters_to_remove: Vec::new(),
            })))
        })
    }))
    .await;
    let (backend_addr, backend_hits, captured) = spawn_upstream_backend().await;

    let bucket = ListenerBucket {
        listener_hostname: Arc::from("app.example.com"),
        exact: [(
            "app.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "web-app", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("auth", "oidc-bridge", 9001, 0)]),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(80, vec![bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("oidc-bridge"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("web-app"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );

    let proxy = proxy_with_snapshot(snap);
    let req = Request::builder()
        .method("GET")
        .version(Version::HTTP_11)
        .uri("http://app.example.com/profile")
        .header("host", "app.example.com")
        .header("cookie", "session=old-token")
        .header("x-spoofed-user", "mallory")
        .body(Body::empty())
        .unwrap();
    let resp = proxy.handle(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookies: Vec<&str> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(
        cookies,
        vec![
            "session=rotated-1; Path=/; HttpOnly",
            "csrf=rotated-2; Path=/; SameSite=Lax",
        ]
    );
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1);
    let up = &captured.lock().await[0];
    assert_eq!(
        up.headers.get("x-auth-user").and_then(|v| v.to_str().ok()),
        Some("alice@example.com")
    );
    assert_eq!(
        up.headers
            .get("x-auth-groups")
            .and_then(|v| v.to_str().ok()),
        Some("admins,sre")
    );
    assert!(up.headers.get("x-spoofed-user").is_none());
    assert!(up.headers.get("cookie").is_none());
}

#[tokio::test]
async fn scenario_03_wif_api_http_and_grpc() {
    use minkgw_types::proto::envoy::service::auth::v3::authorization_client::AuthorizationClient;

    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|req| {
        Box::pin(async move {
            let headers = req
                .into_inner()
                .attributes
                .and_then(|a| a.request)
                .and_then(|r| r.http)
                .map(|h| h.headers)
                .unwrap_or_default();
            let authz = headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            let is_grpc = headers
                .get("content-type")
                .is_some_and(|ct| ct.starts_with("application/grpc"));
            if authz == "Bearer valid-wif-jwt" {
                Ok(tonic::Response::new(ok_response(OkHttpResponse {
                    headers: vec![envoy_hv(
                        "x-wif-subject",
                        "spiffe://cluster/sa/worker",
                        None,
                    )],
                    ..Default::default()
                })))
            } else if authz == "Bearer forbidden-jwt" {
                if is_grpc {
                    Ok(tonic::Response::new(denied_response(
                        7,
                        200,
                        vec![
                            envoy_hv("content-type", "application/grpc", None),
                            envoy_hv("grpc-status", "7", None),
                            envoy_hv("grpc-message", "forbidden", None),
                        ],
                        "",
                    )))
                } else {
                    Ok(tonic::Response::new(denied_response(
                        7,
                        403,
                        Vec::new(),
                        "forbidden",
                    )))
                }
            } else if is_grpc {
                Ok(tonic::Response::new(denied_response(
                    16,
                    200,
                    vec![
                        envoy_hv("content-type", "application/grpc", None),
                        envoy_hv("grpc-status", "16", None),
                        envoy_hv("grpc-message", "unauthenticated", None),
                    ],
                    "",
                )))
            } else {
                Ok(tonic::Response::new(denied_response(
                    16,
                    401,
                    vec![envoy_hv("www-authenticate", "Bearer realm=\"wif\"", None)],
                    "unauthorized",
                )))
            }
        })
    }))
    .await;
    let (http_backend_addr, http_backend_hits, http_captured) = spawn_upstream_backend().await;

    let grpc_seen_subjects = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let grpc_seen_bg = Arc::clone(&grpc_seen_subjects);
    let (grpc_backend_addr, grpc_backend_hits) = spawn_auth_grpc(Arc::new(move |req| {
        let seen = Arc::clone(&grpc_seen_bg);
        Box::pin(async move {
            let subj = req
                .metadata()
                .get("x-wif-subject")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            seen.lock().await.push(subj);
            Ok(tonic::Response::new(ok_response(OkHttpResponse::default())))
        })
    }))
    .await;

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let wif_filter = Arc::new(vec![grpc_filter("auth", "wif-bridge", 9001, 0)]);
    let make_bucket = || {
        let mut grpc_route = base_route("api", "wif-grpc-svc", grpc_backend_addr.port());
        grpc_route.path = Arc::from("/envoy.service.auth.v3.Authorization");
        grpc_route.protocol = BackendProtocol::Grpc;
        grpc_route.external_auth_filters = Arc::clone(&wif_filter);

        let mut http_route = base_route("api", "wif-svc", http_backend_addr.port());
        http_route.external_auth_filters = Arc::clone(&wif_filter);

        ListenerBucket {
            listener_hostname: Arc::from("api.example.com"),
            exact: [(
                "api.example.com".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![grpc_route, http_route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(Vec::new()),
        }
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(80, vec![make_bucket()]);
    snap.listeners_by_port
        .insert(proxy_addr.port(), vec![make_bucket()]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("wif-bridge"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("api"),
            Arc::from("wif-svc"),
            http_backend_addr.port(),
        ),
        Arc::new(Pool::new([http_backend_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("api"),
            Arc::from("wif-grpc-svc"),
            grpc_backend_addr.port(),
        ),
        Arc::new(Pool::new([grpc_backend_addr])),
    );
    let proxy = Arc::new(proxy_with_snapshot(snap));

    let http_server = HttpServer::auto(Executor::default()).service(Arc::clone(&proxy));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = proxy_listener.accept().await else {
                break;
            };
            let svc = http_server.clone();
            tokio::spawn(async move {
                let _ = svc.serve(TcpStream::new(stream)).await;
            });
        }
    });

    // HTTP unauthenticated -> 401 + WWW-Authenticate
    let req_http_unauth = Request::builder()
        .method("GET")
        .version(Version::HTTP_11)
        .uri("http://api.example.com/v1/jobs")
        .header("host", "api.example.com")
        .body(Body::empty())
        .unwrap();
    let resp_401 = proxy.handle(req_http_unauth).await;
    assert_eq!(resp_401.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_401
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"wif\"")
    );

    // Direct proxy response preserves both content-type: application/grpc and grpc-status
    let req_grpc_unauth = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("http://api.example.com/envoy.service.auth.v3.Authorization/Check")
        .header("content-type", "application/grpc")
        .body(Body::empty())
        .unwrap();
    let resp_grpc_16 = proxy.handle(req_grpc_unauth).await;
    assert_eq!(resp_grpc_16.status(), StatusCode::OK);
    assert_eq!(
        resp_grpc_16
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc")
    );
    assert_eq!(
        resp_grpc_16
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("16")
    );

    // Valid HTTP Bearer -> 200 forwarded with x-wif-subject
    let req_valid = Request::builder()
        .method("GET")
        .version(Version::HTTP_11)
        .uri("http://api.example.com/v1/jobs")
        .header("host", "api.example.com")
        .header("authorization", "Bearer valid-wif-jwt")
        .body(Body::empty())
        .unwrap();
    let resp_ok = proxy.handle(req_valid).await;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_eq!(http_backend_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        http_captured.lock().await[0]
            .headers
            .get("x-wif-subject")
            .and_then(|v| v.to_str().ok()),
        Some("spiffe://cluster/sa/worker")
    );

    // Real downstream HTTP/2 tonic gRPC client over loopback
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{proxy_addr}"))
        .unwrap()
        .origin(http::Uri::from_static("http://api.example.com"))
        .connect()
        .await
        .unwrap();
    let mut grpc_client = AuthorizationClient::new(channel);

    // 1. Unauthenticated gRPC -> Unauthenticated (code 16)
    let err_unauth = grpc_client
        .check(tonic::Request::new(CheckRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(err_unauth.code(), tonic::Code::Unauthenticated);
    assert_eq!(err_unauth.message(), "unauthenticated");

    // 2. Forbidden gRPC Bearer -> PermissionDenied (code 7)
    let mut req_forbid = tonic::Request::new(CheckRequest::default());
    req_forbid
        .metadata_mut()
        .insert("authorization", "Bearer forbidden-jwt".parse().unwrap());
    let err_forbid = grpc_client.check(req_forbid).await.unwrap_err();
    assert_eq!(err_forbid.code(), tonic::Code::PermissionDenied);
    assert_eq!(err_forbid.message(), "forbidden");

    // 3. Valid gRPC Bearer -> Allowed and forwarded with x-wif-subject to upstream gRPC backend
    let mut req_grpc_ok = tonic::Request::new(CheckRequest::default());
    req_grpc_ok
        .metadata_mut()
        .insert("authorization", "Bearer valid-wif-jwt".parse().unwrap());
    grpc_client
        .check(req_grpc_ok)
        .await
        .expect("valid WIF Bearer must succeed over loopback HTTP/2 gRPC");

    assert_eq!(auth_hits.load(Ordering::SeqCst), 6);
    assert_eq!(grpc_backend_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        grpc_seen_subjects.lock().await.as_slice(),
        &["spiffe://cluster/sa/worker".to_string()]
    );
}

#[tokio::test]
async fn scenario_04_pre_routing_identity_based_routing() {
    let (auth_addr, _) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async {
            Ok(tonic::Response::new(ok_response(OkHttpResponse {
                headers: vec![envoy_hv("x-tenant", "beta", None)],
                ..Default::default()
            })))
        })
    }))
    .await;
    let (alpha_addr, alpha_hits, _) = spawn_upstream_backend().await;
    let (beta_addr, beta_hits, _) = spawn_upstream_backend().await;

    let mut beta_route = base_route("apps", "beta-svc", beta_addr.port());
    beta_route.header_matches = vec![HeaderMatchEntry {
        name: http::HeaderName::from_static("x-tenant"),
        value: "beta".to_string(),
        match_type: HeaderMatchType::Exact,
    }];
    let alpha_route = base_route("apps", "alpha-svc", alpha_addr.port());

    let bucket = ListenerBucket {
        listener_hostname: Arc::from("tenants.example.com"),
        exact: [(
            "tenants.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![beta_route, alpha_route],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("auth", "tenant-bridge", 9001, 0)]),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(80, vec![bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("tenant-bridge"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("apps"), Arc::from("alpha-svc"), alpha_addr.port()),
        Arc::new(Pool::new([alpha_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("apps"), Arc::from("beta-svc"), beta_addr.port()),
        Arc::new(Pool::new([beta_addr])),
    );

    let proxy = proxy_with_snapshot(snap);
    let req = Request::builder()
        .method("GET")
        .version(Version::HTTP_11)
        .uri("http://tenants.example.com/resource")
        .header("host", "tenants.example.com")
        .body(Body::empty())
        .unwrap();
    let resp = proxy.handle(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(beta_hits.load(Ordering::SeqCst), 1);
    assert_eq!(alpha_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scenario_05_sni_421_bypass_prevention() {
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async { Ok(tonic::Response::new(ok_response(OkHttpResponse::default()))) })
    }))
    .await;
    let (backend_addr, backend_hits, _) = spawn_upstream_backend().await;

    let auth_bucket = ListenerBucket {
        listener_hostname: Arc::from("auth.example.com"),
        exact: [(
            "auth.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "auth-svc", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(Vec::new()),
    };
    let protected_bucket = ListenerBucket {
        listener_hostname: Arc::from("api.example.com"),
        exact: [(
            "api.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "api-svc", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("auth", "bridge", 9001, 0)]),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port
        .insert(443, vec![auth_bucket, protected_bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("bridge"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("auth-svc"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("api-svc"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );

    let proxy = proxy_with_snapshot(snap);
    let req = Request::builder()
        .method("GET")
        .version(Version::HTTP_2)
        .uri("https://api.example.com/secret")
        .body(Body::empty())
        .unwrap();
    let ch = ClientHello::new(
        ProtocolVersion::TLSv1_3,
        Vec::new(),
        Vec::new(),
        vec![ClientHelloExtension::ServerName(Some(Domain::from_static(
            "auth.example.com",
        )))],
    );
    req.extensions()
        .insert(SecureTransport::with_client_hello(ch));
    req.extensions().insert(rama::net::stream::SocketInfo::new(
        Some(SocketAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443)),
        SocketAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321),
    ));

    let resp = proxy.handle(req).await;
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(auth_hits.load(Ordering::SeqCst), 0);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scenario_06_listener_match_invariance() {
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async {
            Ok(tonic::Response::new(ok_response(OkHttpResponse {
                headers: vec![
                    envoy_hv("host", "other.example.com", None),
                    envoy_hv(":authority", "other.example.com", None),
                    envoy_hv("x-pre-ok", "yes", None),
                ],
                headers_to_remove: vec!["host".to_string()],
                ..Default::default()
            })))
        })
    }))
    .await;
    let (app_addr, app_hits, app_captured) = spawn_upstream_backend().await;
    let (other_addr, other_hits, _) = spawn_upstream_backend().await;

    let app_bucket = ListenerBucket {
        listener_hostname: Arc::from("app.example.com"),
        exact: [(
            "app.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "app-svc", app_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("auth", "bridge", 9001, 0)]),
    };
    let other_bucket = ListenerBucket {
        listener_hostname: Arc::from("other.example.com"),
        exact: [(
            "other.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "other-svc", other_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(Vec::new()),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port
        .insert(80, vec![app_bucket, other_bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("bridge"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("default"), Arc::from("app-svc"), app_addr.port()),
        Arc::new(Pool::new([app_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("other-svc"),
            other_addr.port(),
        ),
        Arc::new(Pool::new([other_addr])),
    );

    let proxy = proxy_with_snapshot(snap);
    let req = Request::builder()
        .method("GET")
        .version(Version::HTTP_11)
        .uri("http://app.example.com/item")
        .header("host", "app.example.com")
        .body(Body::empty())
        .unwrap();
    let resp = proxy.handle(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(app_hits.load(Ordering::SeqCst), 1);
    assert_eq!(other_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        app_captured.lock().await[0]
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok()),
        Some("app.example.com")
    );
    assert_eq!(
        app_captured.lock().await[0]
            .headers
            .get("x-pre-ok")
            .and_then(|v| v.to_str().ok()),
        Some("yes")
    );
}

#[tokio::test]
async fn scenario_07_fail_closed_guarantees() {
    let (backend_addr, backend_hits, _) = spawn_upstream_backend().await;

    // 1. Unreachable bridge port -> 502 Bad Gateway
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    // 2. Slow bridge exceeding short client timeout -> 504 Gateway Timeout
    let (slow_addr, _) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(350)).await;
            Ok(tonic::Response::new(ok_response(OkHttpResponse::default())))
        })
    }))
    .await;

    let run_with_filter =
        |filter: ExternalAuthFilter, pool_addr: Option<SocketAddr>, client: ExtAuthzClient| {
            let mut snap = ProxySnapshot::default();
            let bucket = ListenerBucket {
                listener_hostname: Arc::from("app.example.com"),
                exact: [(
                    "app.example.com".to_string(),
                    HostRoutes {
                        exact_map: std::iter::empty().collect(),
                        rules: vec![base_route("default", "app-svc", backend_addr.port())],
                        catch_all: None,
                    },
                )]
                .into_iter()
                .collect(),
                domain_wildcards: std::iter::empty().collect(),
                catch_all: None,
                external_auth_filters: Arc::new(vec![filter.clone()]),
            };
            snap.listeners_by_port.insert(80, vec![bucket]);
            snap.namespaced_lbs.insert(
                (
                    Arc::from("default"),
                    Arc::from("app-svc"),
                    backend_addr.port(),
                ),
                Arc::new(Pool::new([backend_addr])),
            );
            if let Some(addr) = pool_addr {
                snap.namespaced_lbs.insert(
                    (filter.service_namespace, filter.service_name, filter.port),
                    Arc::new(Pool::new([addr])),
                );
            }
            let slot = SnapshotSlot::default();
            slot.store(Arc::new(snap));
            ProxyService::new(
                slot,
                ext_authz_test_metrics(),
                Arc::new(Outliers::new(OutlierConfig::default())),
                Upstream::new(Executor::default()),
            )
            .with_ext_authz(Arc::new(client))
        };

    let make_req = || {
        Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://app.example.com/safe")
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap()
    };

    // Unreachable -> 502
    let p_unreach = run_with_filter(
        grpc_filter("auth", "unreachable", 9001, 0),
        Some(closed_addr),
        ExtAuthzClient::new(),
    );
    assert_eq!(
        p_unreach.handle(make_req()).await.status(),
        StatusCode::BAD_GATEWAY
    );

    // Slow -> 504
    let p_slow = run_with_filter(
        grpc_filter("auth", "slow", 9001, 0),
        Some(slow_addr),
        ExtAuthzClient::with_timeout(Duration::from_millis(80)),
    );
    assert_eq!(
        p_slow.handle(make_req()).await.status(),
        StatusCode::GATEWAY_TIMEOUT
    );

    // Missing endpoints -> 500
    let p_missing = run_with_filter(
        grpc_filter("auth", "missing-ep", 9001, 0),
        None,
        ExtAuthzClient::new(),
    );
    assert_eq!(
        p_missing.handle(make_req()).await.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // Fail-closed sentinel -> 500
    let mut sentinel = grpc_filter("", "", 0, 0);
    sentinel.fail_closed_invalid = true;
    let p_sentinel = run_with_filter(sentinel, None, ExtAuthzClient::new());
    assert_eq!(
        p_sentinel.handle(make_req()).await.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scenario_08_forward_body_cap_replay_and_h2_trailers() {
    let seen_raw_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_raw_bg = Arc::clone(&seen_raw_bodies);
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(move |req| {
        let seen = Arc::clone(&seen_raw_bg);
        Box::pin(async move {
            let raw = req
                .into_inner()
                .attributes
                .and_then(|a| a.request)
                .and_then(|r| r.http)
                .map(|h| h.raw_body)
                .unwrap_or_default();
            seen.lock().await.push(raw);
            Ok(tonic::Response::new(ok_response(OkHttpResponse::default())))
        })
    }))
    .await;
    let (backend_addr, backend_hits, captured) = spawn_upstream_backend().await;

    let mut route = base_route("default", "upload-svc", backend_addr.port());
    route.protocol = BackendProtocol::H2c;
    route.external_auth_filters = Arc::new(vec![grpc_filter("auth", "inspector", 9001, 16)]);

    let bucket = ListenerBucket {
        listener_hostname: Arc::from("upload.example.com"),
        exact: [(
            "upload.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![route],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(Vec::new()),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(80, vec![bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("inspector"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("upload-svc"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );
    let proxy = proxy_with_snapshot(snap);

    // 1. Body <= maxSize (11 <= 16) with HTTP/2 trailers forwarded to auth AND replayed to upstream.
    let mut trailers = HeaderMap::new();
    trailers.insert("x-checksum", HeaderValue::from_static("sha256=cafe"));
    let req_ok = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("http://upload.example.com/ingest")
        .body(Body::from("small-chunk").with_trailer_headers(trailers))
        .unwrap();
    let resp_ok = proxy.handle(req_ok).await;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_eq!(seen_raw_bodies.lock().await[0], b"small-chunk");
    {
        let up = &captured.lock().await[0];
        assert_eq!(up.body, b"small-chunk");
        assert_eq!(
            up.trailers.get("x-checksum").and_then(|v| v.to_str().ok()),
            Some("sha256=cafe")
        );
    }

    // 2. Body > maxSize with Content-Length (21 > 16) rejected before buffering.
    let req_big = Request::builder()
        .method("POST")
        .version(Version::HTTP_11)
        .uri("http://upload.example.com/ingest")
        .header("host", "upload.example.com")
        .header("content-length", "21")
        .body(Body::from("012345678901234567890"))
        .unwrap();
    let resp_big = proxy.handle(req_big).await;
    assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Unknown-length streamed body (> 16 across two chunks, no Content-Length) rejected during collection.
    let streamed = Body::from_stream(tokio_stream::iter([
        Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"0123456789")),
        Ok(bytes::Bytes::from_static(b"01234567890")),
    ]));
    let req_stream_big = Request::builder()
        .method("POST")
        .version(Version::HTTP_11)
        .uri("http://upload.example.com/ingest")
        .header("host", "upload.example.com")
        .body(streamed)
        .unwrap();
    let resp_stream_big = proxy.handle(req_stream_big).await;
    assert_eq!(resp_stream_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scenario_09_namespaced_backend_disambiguation() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["bridge-a.auth.local".to_string()]).unwrap();
    leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    // ns-a speaks verified TLS; ns-b uses plaintext — proves policy lookup is namespaced too.
    let (auth_a_addr, hits_a) = spawn_auth_tls_grpc(
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
        Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(ok_response(OkHttpResponse {
                    headers: vec![envoy_hv("x-auth-ns", "ns-a", None)],
                    ..Default::default()
                })))
            })
        }),
    )
    .await;
    let (auth_b_addr, hits_b) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async {
            Ok(tonic::Response::new(ok_response(OkHttpResponse {
                headers: vec![envoy_hv("x-auth-ns", "ns-b", None)],
                ..Default::default()
            })))
        })
    }))
    .await;
    let (backend_addr, _, captured) = spawn_upstream_backend().await;

    let bucket_a = ListenerBucket {
        listener_hostname: Arc::from("a.example.com"),
        exact: [(
            "a.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "app", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("ns-a", "identity-bridge", 9001, 0)]),
    };
    let bucket_b = ListenerBucket {
        listener_hostname: Arc::from("b.example.com"),
        exact: [(
            "b.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "app", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter("ns-b", "identity-bridge", 9001, 0)]),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(80, vec![bucket_a, bucket_b]);
    snap.namespaced_lbs.insert(
        (Arc::from("ns-a"), Arc::from("identity-bridge"), 9001),
        Arc::new(Pool::new([auth_a_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("ns-b"), Arc::from("identity-bridge"), 9001),
        Arc::new(Pool::new([auth_b_addr])),
    );
    snap.backend_tls.insert(
        (Arc::from("ns-a"), Arc::from("identity-bridge"), 9001),
        BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("bridge-a.auth.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        })),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("default"), Arc::from("app"), backend_addr.port()),
        Arc::new(Pool::new([backend_addr])),
    );

    let proxy = proxy_with_snapshot(snap);
    for (host, expected_ns) in [("a.example.com", "ns-a"), ("b.example.com", "ns-b")] {
        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri(format!("http://{host}/whoami"))
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let up = captured.lock().await.last().unwrap().clone();
        assert_eq!(
            up.headers.get("x-auth-ns").and_then(|v| v.to_str().ok()),
            Some(expected_ns)
        );
    }
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scenario_10_backend_tls_policy_three_state_matrix() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["bridge.auth.local".to_string()]).unwrap();
    leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    let (plain_addr, plain_hits) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async { Ok(tonic::Response::new(ok_response(OkHttpResponse::default()))) })
    }))
    .await;
    let (tls_addr, tls_hits) = spawn_auth_tls_grpc(
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
        Arc::new(|_| {
            Box::pin(async { Ok(tonic::Response::new(ok_response(OkHttpResponse::default()))) })
        }),
    )
    .await;
    let (backend_addr, backend_hits, _) = spawn_upstream_backend().await;

    let make_host = |host: &str, ns: &str, name: &str, port: u16| ListenerBucket {
        listener_hostname: Arc::from(host),
        exact: [(
            host.to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![base_route("default", "app", backend_addr.port())],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: Arc::new(vec![grpc_filter(ns, name, port, 0)]),
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(
        80,
        vec![
            make_host("plain.example.com", "auth-plain", "bridge", 9001),
            make_host("tls-ok.example.com", "auth-tls", "bridge", 9001),
            make_host("tls-mismatch.example.com", "auth-mismatch", "bridge", 9001),
            make_host("tls-invalid.example.com", "auth-invalid", "bridge", 9001),
        ],
    );
    snap.namespaced_lbs.insert(
        (Arc::from("default"), Arc::from("app"), backend_addr.port()),
        Arc::new(Pool::new([backend_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("auth-plain"), Arc::from("bridge"), 9001),
        Arc::new(Pool::new([plain_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("auth-tls"), Arc::from("bridge"), 9001),
        Arc::new(Pool::new([tls_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("auth-mismatch"), Arc::from("bridge"), 9001),
        Arc::new(Pool::new([tls_addr])),
    );
    // Point invalid-policy service to a listening plaintext address to prove it NEVER falls back to plaintext.
    snap.namespaced_lbs.insert(
        (Arc::from("auth-invalid"), Arc::from("bridge"), 9001),
        Arc::new(Pool::new([plain_addr])),
    );

    snap.backend_tls.insert(
        (Arc::from("auth-tls"), Arc::from("bridge"), 9001),
        BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("bridge.auth.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        })),
    );
    snap.backend_tls.insert(
        (Arc::from("auth-mismatch"), Arc::from("bridge"), 9001),
        BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
            ca_certs_der: Arc::new(vec![ca_cert.der().to_vec()]),
            hostname: Arc::from("wrong.auth.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        })),
    );
    snap.backend_tls.insert(
        (Arc::from("auth-invalid"), Arc::from("bridge"), 9001),
        BackendTlsEntry::Invalid(Arc::from("unparseable CA bundle")),
    );

    let proxy = proxy_with_snapshot(snap);
    let call_host = |host: &str| {
        let req = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri(format!("http://{host}/check"))
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        proxy.handle(req)
    };

    // State 1: Absent BackendTLSPolicy -> plaintext callout succeeds.
    assert_eq!(
        call_host("plain.example.com").await.status(),
        StatusCode::OK
    );
    assert_eq!(plain_hits.load(Ordering::SeqCst), 1);

    // State 2a: Valid BackendTLSPolicy -> TLS callout succeeds.
    assert_eq!(
        call_host("tls-ok.example.com").await.status(),
        StatusCode::OK
    );
    assert_eq!(tls_hits.load(Ordering::SeqCst), 1);

    // State 2b: SAN/hostname mismatch -> fails closed with 502.
    assert_eq!(
        call_host("tls-mismatch.example.com").await.status(),
        StatusCode::BAD_GATEWAY
    );

    // State 3: Invalid BackendTLSPolicy -> fails closed 502 without dialing plaintext.
    assert_eq!(
        call_host("tls-invalid.example.com").await.status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(plain_hits.load(Ordering::SeqCst), 1);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 2);
}

#[test]
fn scenario_11_multi_version_schema_compatibility() {
    // 1.0.0 and TLS-only 2.0.0 dataplanes reject 3.0.0 configs carrying ExternalAuth.
    assert!(!is_schema_compatible_for_major("3.0.0", "1"));
    assert!(!is_schema_compatible_for_major("3.0.0", "2"));
    // 3.0.0 dataplane rejects 4.0.0 configs carrying MIP-0002 TLS crypto policies.
    assert!(!is_schema_compatible_for_major("4.0.0", "3"));
    // 4.0.0 dataplane rejects 5.0.0 configs, whose empty client CA lists it drops.
    assert!(!is_schema_compatible_for_major("5.0.0", "4"));
    // 5.0.0 dataplane rejects pre-5.0.0 and accepts 5.0.0+.
    assert!(!is_schema_compatible("1.0.0"));
    assert!(!is_schema_compatible("2.0.0"));
    assert!(!is_schema_compatible("3.0.0"));
    assert!(!is_schema_compatible("4.0.0"));
    assert!(is_schema_compatible("5.0.0"));

    // Unsupported HTTP-mode filters flag both listener and route checks, while gRPC passes.
    let grpc_cfg = CompiledConfig {
        listeners: vec![Listener {
            external_auth_filters: vec![ExternalAuthConfig {
                protocol: "GRPC".to_string(),
                service_namespace: "auth".to_string(),
                service_name: "bridge".to_string(),
                port: 9001,
                ..Default::default()
            }],
            ..Default::default()
        }],
        routes: vec![RouteConfig {
            external_auth_filters: vec![ExternalAuthConfig {
                protocol: "GRPC".to_string(),
                service_namespace: "auth".to_string(),
                service_name: "bridge".to_string(),
                port: 9001,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(!has_unsupported_external_auth(&grpc_cfg));

    let mut http_listener_cfg = grpc_cfg.clone();
    http_listener_cfg.listeners[0].external_auth_filters[0].protocol = "HTTP".to_string();
    assert!(has_unsupported_external_auth(&http_listener_cfg));

    let mut http_route_cfg = grpc_cfg;
    http_route_cfg.routes[0].external_auth_filters[0].protocol = "HTTP".to_string();
    assert!(has_unsupported_external_auth(&http_route_cfg));
}

#[tokio::test]
async fn scenario_12_combined_pre_and_post_routing_with_mtls_and_header_actions() {
    use minkgw_dataplane_core::tls::crypto_provider;
    use rustls::RootCertStore;
    use rustls::pki_types::PrivateKeyDer;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Server cert for localhost
    let srv_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&srv_key)
        .unwrap();
    let srv_root = {
        let mut store = RootCertStore::empty();
        store.add(srv_cert.der().clone()).unwrap();
        store
    };

    // Client CA & leaf cert for mTLS
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.clone().self_signed(&ca_kp).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_kp);

    let mut client_params =
        rcgen::CertificateParams::new(vec!["client.example.com".to_string()]).unwrap();
    client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let client_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client_cert = client_params.signed_by(&client_kp, &ca_issuer).unwrap();
    let client_cert_der = client_cert.der().clone();
    let client_key_der = PrivateKeyDer::Pkcs8(client_kp.serialize_der().into());
    let expected_encoded_cert = url_encode_cert_der_as_pem(client_cert_der.as_ref());

    let pre_certs = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let pre_certs_bg = Arc::clone(&pre_certs);
    let (pre_addr, _) = spawn_auth_grpc(Arc::new(move |req| {
        let seen = Arc::clone(&pre_certs_bg);
        Box::pin(async move {
            let cert = req
                .into_inner()
                .attributes
                .and_then(|a| a.source)
                .map(|s| s.certificate)
                .unwrap_or_default();
            seen.lock().await.push(cert);
            Ok(tonic::Response::new(ok_response(OkHttpResponse {
                headers: vec![envoy_hv("x-pre-verified", "1", None)],
                response_headers_to_add: vec![
                    envoy_hv("set-cookie", "pre=refreshed; Path=/", Some(true)),
                    envoy_hv_action("location", "/fallback", HeaderAppendAction::AddIfAbsent),
                    envoy_hv_action(
                        "x-stage",
                        "pre-updated",
                        HeaderAppendAction::OverwriteIfExists,
                    ),
                ],
                ..Default::default()
            })))
        })
    }))
    .await;

    let post_deny = Arc::new(AtomicBool::new(false));
    let post_deny_bg = Arc::clone(&post_deny);
    let post_certs = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let post_certs_bg = Arc::clone(&post_certs);
    let (post_addr, _) = spawn_auth_grpc(Arc::new(move |req| {
        let deny = post_deny_bg.load(Ordering::SeqCst);
        let seen = Arc::clone(&post_certs_bg);
        Box::pin(async move {
            let inner = req.into_inner();
            let cert = inner
                .attributes
                .as_ref()
                .and_then(|a| a.source.as_ref())
                .map(|s| s.certificate.clone())
                .unwrap_or_default();
            seen.lock().await.push(cert);
            let x_pre = inner
                .attributes
                .and_then(|a| a.request)
                .and_then(|r| r.http)
                .and_then(|h| h.headers.get("x-pre-verified").cloned());
            assert_eq!(x_pre.as_deref(), Some("1"));

            if deny {
                Ok(tonic::Response::new(denied_response(
                    7,
                    302,
                    vec![
                        envoy_hv("location", "/post-login", None),
                        envoy_hv("x-stage", "post-deny", None),
                        envoy_hv("set-cookie", "deny=1; Path=/", None),
                    ],
                    "post-denied",
                )))
            } else {
                Ok(tonic::Response::new(ok_response(OkHttpResponse {
                    headers: vec![envoy_hv("x-post-verified", "1", None)],
                    response_headers_to_add: vec![envoy_hv(
                        "set-cookie",
                        "post=ok; Path=/",
                        Some(true),
                    )],
                    ..Default::default()
                })))
            }
        })
    }))
    .await;

    let (backend_addr, backend_hits, captured) = spawn_upstream_backend().await;

    let make_bucket = || {
        let mut route = base_route("default", "svc-app", backend_addr.port());
        route.external_auth_filters = Arc::new(vec![grpc_filter("auth", "post-bridge", 9002, 0)]);
        ListenerBucket {
            listener_hostname: Arc::from("localhost"),
            exact: [(
                "localhost".to_string(),
                HostRoutes {
                    exact_map: std::iter::empty().collect(),
                    rules: vec![route],
                    catch_all: None,
                },
            )]
            .into_iter()
            .collect(),
            domain_wildcards: std::iter::empty().collect(),
            catch_all: None,
            external_auth_filters: Arc::new(vec![grpc_filter("auth", "pre-bridge", 9001, 0)]),
        }
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(443, vec![make_bucket()]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("pre-bridge"), 9001),
        Arc::new(Pool::new([pre_addr])),
    );
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("post-bridge"), 9002),
        Arc::new(Pool::new([post_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("svc-app"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );

    let tls_table = tls_table_443(
        (&srv_cert.pem(), &srv_key.serialize_pem()),
        Some(&ca_cert.pem()),
    );
    let slot = SnapshotSlot::default();
    slot.store(Arc::new(snap));
    let proxy = Arc::new(ProxyService::new(
        slot,
        ext_authz_test_metrics(),
        Arc::new(Outliers::new(OutlierConfig::default())),
        Upstream::new(Executor::default()),
    ));
    let http = HttpServer::auto(Executor::default()).service(proxy);
    let acceptor = Arc::new(PortTlsAcceptor::new(tls_table, http));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let svc = Arc::clone(&acceptor);
            tokio::spawn(async move {
                let _ = svc.serve(accepted_on_443(stream)).await;
            });
        }
    });

    let send_mtls_get = || {
        let srv_root = srv_root.clone();
        let client_cert_der = client_cert_der.clone();
        let client_key_der = client_key_der.clone_key();
        async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let client_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(srv_root)
                .with_client_auth_cert(vec![client_cert_der], client_key_der)
                .unwrap();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let tcp = tokio::net::TcpStream::connect(mtls_addr).await.unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(server_name, tcp).await.unwrap();
            tls.write_all(
                b"GET /combined HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
            let mut raw = Vec::new();
            let _ = tls.read_to_end(&mut raw).await;
            String::from_utf8_lossy(&raw).into_owned()
        }
    };

    // 1. Both pre-routing and post-routing allow -> both receive verified mTLS client cert and refresh cookies.
    let resp_allow = send_mtls_get().await;
    assert!(
        resp_allow.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK on mTLS combined allow, got:\n{resp_allow}"
    );
    let resp_allow_lower = resp_allow.to_ascii_lowercase();
    assert!(resp_allow_lower.contains("set-cookie: pre=refreshed; path=/"));
    assert!(resp_allow_lower.contains("set-cookie: post=ok; path=/"));
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        captured.lock().await[0]
            .headers
            .get("x-post-verified")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // 2. Post-routing denies with 302 -> pre-routing headers still respect ADD_IF_ABSENT / OVERWRITE_IF_EXISTS / APPEND.
    post_deny.store(true, Ordering::SeqCst);
    let resp_deny = send_mtls_get().await;
    assert!(
        resp_deny.starts_with("HTTP/1.1 302 Found"),
        "expected 302 Found on post-routing deny, got:\n{resp_deny}"
    );
    let resp_deny_lower = resp_deny.to_ascii_lowercase();
    assert!(resp_deny_lower.contains("location: /post-login"));
    assert!(!resp_deny_lower.contains("location: /fallback"));
    assert!(resp_deny_lower.contains("x-stage: pre-updated"));
    assert!(resp_deny_lower.contains("set-cookie: deny=1; path=/"));
    assert!(resp_deny_lower.contains("set-cookie: pre=refreshed; path=/"));
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

    assert_eq!(pre_certs.lock().await[0], expected_encoded_cert);
    assert_eq!(post_certs.lock().await[0], expected_encoded_cert);
}

/// A backend that records every byte the proxy writes on each connection. It
/// reads the request head and the body its `content-length` declares (none
/// without one), answers 200 with `connection: close`, then reads on until the
/// proxy closes the connection, so bytes sent beyond the declared body are
/// captured too. Each connection's bytes arrive on the returned channel.
pub(super) async fn spawn_raw_backend()
-> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let head_end = loop {
                    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = tx.send(raw);
                            return;
                        }
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                };
                let declared = String::from_utf8_lossy(&raw[..head_end])
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(n, _)| n.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while raw.len() < head_end + declared {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = stream.read_to_end(&mut raw).await;
                let _ = tx.send(raw);
            });
        }
    });
    (addr, rx)
}

/// A snapshot with one listener on `listener_port` for `app.example.com`,
/// routing everything to `backend_addr` behind one gRPC ExternalAuth filter
/// on `auth_addr`: a pre-routing (listener) filter when `pre_routing`, else a
/// post-routing (route rule) filter.
pub(super) fn auth_route_snapshot(
    listener_port: u16,
    pre_routing: bool,
    auth_addr: SocketAddr,
    backend_addr: SocketAddr,
) -> ProxySnapshot {
    let filters = Arc::new(vec![grpc_filter("auth", "authz", 9001, 0)]);
    let mut route = base_route("default", "web-app", backend_addr.port());
    if !pre_routing {
        route.external_auth_filters = Arc::clone(&filters);
    }
    let bucket = ListenerBucket {
        listener_hostname: Arc::from("app.example.com"),
        exact: [(
            "app.example.com".to_string(),
            HostRoutes {
                exact_map: std::iter::empty().collect(),
                rules: vec![route],
                catch_all: None,
            },
        )]
        .into_iter()
        .collect(),
        domain_wildcards: std::iter::empty().collect(),
        catch_all: None,
        external_auth_filters: if pre_routing {
            filters
        } else {
            Arc::new(Vec::new())
        },
    };

    let mut snap = ProxySnapshot::default();
    snap.listeners_by_port.insert(listener_port, vec![bucket]);
    snap.namespaced_lbs.insert(
        (Arc::from("auth"), Arc::from("authz"), 9001),
        Arc::new(Pool::new([auth_addr])),
    );
    snap.namespaced_lbs.insert(
        (
            Arc::from("default"),
            Arc::from("web-app"),
            backend_addr.port(),
        ),
        Arc::new(Pool::new([backend_addr])),
    );

    snap
}

/// Sends `POST /` with an 11-byte body through an ExternalAuth filter whose
/// server allows with `ok`, and returns the raw bytes the backend received.
async fn raw_upstream_bytes_after_auth(pre_routing: bool, ok: OkHttpResponse) -> Vec<u8> {
    raw_upstream_bytes_after_auth_of(pre_routing, ok, &[]).await
}

/// Like [`raw_upstream_bytes_after_auth`], for a request that also carries
/// `client_headers`.
async fn raw_upstream_bytes_after_auth_of(
    pre_routing: bool,
    ok: OkHttpResponse,
    client_headers: &[(&str, &str)],
) -> Vec<u8> {
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(move |_| {
        let ok = ok.clone();
        Box::pin(async move { Ok(tonic::Response::new(ok_response(ok))) })
    }))
    .await;
    let (backend_addr, mut captured) = spawn_raw_backend().await;

    let proxy = proxy_with_snapshot(auth_route_snapshot(
        80,
        pre_routing,
        auth_addr,
        backend_addr,
    ));
    let req = client_headers
        .iter()
        .fold(
            Request::builder()
                .method("POST")
                .version(Version::HTTP_11)
                .uri("http://app.example.com/submit")
                .header("host", "app.example.com")
                .header("content-length", "11"),
            |req, (name, value)| req.header(*name, *value),
        )
        .body(Body::from("hello world"))
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(10), proxy.handle(req))
        .await
        .expect("proxy did not answer within 10s");
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(resp.status(), StatusCode::OK);
    // Read the response to its end first: until then the proxy may hold the
    // backend connection open, and the backend only reports at EOF.
    let body = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
        .await
        .expect("proxy response body did not finish within 5s")
        .expect("proxy response body failed")
        .to_bytes();
    assert_eq!(body.as_ref(), b"ok");

    let raw = tokio::time::timeout(Duration::from_secs(5), captured.recv())
        .await
        .expect("backend connection did not finish within 5s")
        .expect("backend task ended without capturing a connection");
    assert!(
        captured.try_recv().is_err(),
        "expected exactly one backend connection"
    );
    raw
}

/// A user without groups: the authorization server overwrites the client's
/// `X-Auth-Groups` with an empty value. The backend must not see the client's.
#[tokio::test]
async fn an_empty_identity_header_from_the_auth_server_replaces_the_clients() {
    for pre_routing in [true, false] {
        let ok = OkHttpResponse {
            headers: vec![
                envoy_hv("x-auth-user", "alice", Some(false)),
                envoy_hv("x-auth-groups", "", Some(false)),
            ],
            ..Default::default()
        };
        let raw = raw_upstream_bytes_after_auth_of(
            pre_routing,
            ok,
            &[("x-auth-user", "root"), ("x-auth-groups", "admin")],
        )
        .await;
        let raw = String::from_utf8(raw).unwrap().to_ascii_lowercase();
        assert!(raw.contains("x-auth-user: alice\r\n"), "{raw}");
        assert!(!raw.contains("root"), "{raw}");
        assert!(!raw.contains("admin"), "{raw}");
    }
}

/// `Connection` names the client's own hop-by-hop headers. It must not reach
/// what the authorization server set afterwards: a client could otherwise have
/// the identity header or the exchanged credential removed from a request
/// that was allowed because of it.
#[tokio::test]
async fn scenario_16_client_connection_header_cannot_remove_headers_the_auth_server_set() {
    for pre_routing in [true, false] {
        let ok = OkHttpResponse {
            headers: vec![
                envoy_hv("x-auth-user", "alice", Some(false)),
                envoy_hv("authorization", "Bearer exchanged", Some(false)),
            ],
            ..Default::default()
        };
        let raw = raw_upstream_bytes_after_auth_of(
            pre_routing,
            ok,
            &[
                ("connection", "X-Auth-User, authorization, x-client-hop"),
                ("x-auth-user", "mallory"),
                ("x-client-hop", "1"),
            ],
        )
        .await;
        let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        let head = head.split("\r\n\r\n").next().unwrap_or_default();
        // Whole lines, wherever in the head they are.
        let has_line = |line: &str| head.split("\r\n").any(|l| l == line);

        assert!(
            has_line("x-auth-user: alice"),
            "pre_routing={pre_routing}: the identity header is missing: {head}"
        );
        assert!(
            has_line("authorization: bearer exchanged"),
            "pre_routing={pre_routing}: the exchanged credential is missing: {head}"
        );
        // The client's own headers that it named are still dropped.
        assert!(!head.contains("mallory") && !head.contains("x-client-hop"));
        assert!(!head.split("\r\n").any(|l| l.starts_with("connection:")));
    }
}

/// Host names are case-insensitive, and `a.example.com.` is `a.example.com`. A
/// spelling that missed the exact host route would reach the less specific
/// route next to it, which does not have its ExternalAuth filter.
#[tokio::test]
async fn scenario_17_no_spelling_of_the_host_gets_around_the_auth_of_its_route() {
    let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|_| {
        Box::pin(async { Ok(tonic::Response::new(denied_response(7, 403, vec![], ""))) })
    }))
    .await;
    let (backend_addr, backend_hits, _) = spawn_upstream_backend().await;
    let mut snap = auth_route_snapshot(80, false, auth_addr, backend_addr);
    let open = || HostRoutes {
        exact_map: std::iter::empty().collect(),
        rules: vec![base_route("default", "web-app", backend_addr.port())],
        catch_all: None,
    };
    let bucket = &mut snap.listeners_by_port.get_mut(&80).unwrap()[0];
    bucket.listener_hostname = Arc::from("");
    bucket
        .domain_wildcards
        .insert(".example.com".to_string(), open());
    bucket.catch_all = Some(open());
    let proxy = proxy_with_snapshot(snap);
    let status_of = async |hosts: &[&str]| {
        let req = hosts
            .iter()
            .fold(
                Request::builder().version(Version::HTTP_11).uri("/"),
                |req, host| req.header("host", *host),
            )
            .body(Body::empty())
            .unwrap();
        proxy.handle(req).await.status()
    };
    let status = async |host: &str| status_of(&[host]).await;

    let spellings = [
        "app.example.com",
        "APP.example.com",
        "App.Example.Com",
        "app.example.com.",
        "APP.EXAMPLE.COM.:80",
    ];
    for host in spellings {
        assert_eq!(status(host).await, StatusCode::FORBIDDEN, "{host}");
    }
    assert_eq!(auth_hits.load(Ordering::SeqCst), spellings.len());
    // The backend could take the host that routing and auth did not look at.
    for hosts in [
        &["other.example.com", "app.example.com"][..],
        &["app.example.com", "app.example.com"],
        &["app.example.com/"],
        // Another name than the route's to a URI parser, but the route's to a
        // backend that stops at the first colon or strips every trailing dot.
        &["app.example.com:x@other.example.com"],
        &["app.example.com.."],
        &["user@app.example.com"],
        &["app.example.com:abc"],
        &["[::1]x"],
        &["a[b]"],
        &["[@]"],
        &["."],
        &[":80"],
    ] {
        assert_eq!(status_of(hosts).await, StatusCode::BAD_REQUEST, "{hosts:?}");
    }
    assert_eq!(auth_hits.load(Ordering::SeqCst), spellings.len());
    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

    // Other names still have the open routes, in any spelling.
    for host in ["other.example.com", "Other.EXAMPLE.com", "example.org"] {
        assert_eq!(status(host).await, StatusCode::OK, "{host}");
    }
}

/// The route of `/admin` has an `ExternalAuth` filter and the one of `/` has
/// not. No spelling of the path gets a request to the backend without the first,
/// and the authorization server is asked about the path that the backend gets.
#[tokio::test]
async fn scenario_19_no_spelling_of_the_path_gets_around_the_auth_of_its_route() {
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let (auth_addr, _) = spawn_auth_grpc(Arc::new(move |request| {
        let attributes = request.into_inner().attributes.unwrap();
        let http = attributes.request.unwrap().http.unwrap();
        log.lock().unwrap().push(http.path);
        Box::pin(async { Ok(tonic::Response::new(denied_response(7, 403, vec![], ""))) })
    }))
    .await;
    let (backend_addr, mut captured) = spawn_raw_backend().await;
    let mut snap = auth_route_snapshot(80, false, auth_addr, backend_addr);
    let bucket = &mut snap.listeners_by_port.get_mut(&80).unwrap()[0];
    let rules = &mut bucket.exact.get_mut("app.example.com").unwrap().rules;
    rules[0].path = Arc::from("/admin");
    rules.push(base_route("default", "web-app", backend_addr.port()));
    let proxy = proxy_with_snapshot(snap);
    let status = async |target: &str| {
        let req = Request::builder()
            .version(Version::HTTP_11)
            .uri(target)
            .header("host", "app.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = proxy.handle(req).await;
        let status = resp.status();
        resp.into_body().collect().await.unwrap();
        status
    };

    for (target, path) in [
        ("/admin/users", "/admin/users"),
        ("/%61dmin/users?a=%61", "/admin/users?a=%61"),
        ("/%61%64%6D%69%6e", "/admin"),
        ("/./admin/users", "/admin/users"),
        ("/public/../admin/users", "/admin/users"),
        ("/public/%2e%2E/admin/users", "/admin/users"),
        ("//admin/users", "//admin/users"),
        ("/public/..//admin/users", "//admin/users"),
        // An empty segment can be part of the key of an object.
        ("/admin/a//b/./c", "/admin/a//b/c"),
    ] {
        assert_eq!(status(target).await, StatusCode::FORBIDDEN, "{target}");
        assert_eq!(
            asked.lock().unwrap().pop().as_deref(),
            Some(path),
            "{target}"
        );
    }
    for target in [
        "/public/..%2Fadmin",
        "/public%2f..%2fadmin/users",
        "/public/..%5cadmin",
        "/%2Fadmin",
        // It is `/admin/public` to a backend that resolves the dots first.
        "/admin%2f%2f..%2fpublic",
    ] {
        assert_eq!(status(target).await, StatusCode::BAD_REQUEST, "{target}");
    }
    assert!(asked.lock().unwrap().is_empty());
    assert!(captured.try_recv().is_err(), "the backend got a request");

    // Other paths still have the open route.
    for (target, sent) in [
        ("/", "/"),
        (
            "/%7Euser/a%20b%2fc//d;e?x=/../y&z=%61",
            "/~user/a%20b%2fc//d;e?x=/../y&z=%61",
        ),
        ("/admin/../public?q", "/public?q"),
        ("/objects/a//b/./c", "/objects/a//b/c"),
    ] {
        assert_eq!(status(target).await, StatusCode::OK, "{target}");
        let raw = tokio::time::timeout(Duration::from_secs(5), captured.recv()).await;
        let raw = String::from_utf8(raw.unwrap().unwrap()).unwrap();
        assert_eq!(raw.split(' ').nth(1), Some(sent), "{target}");
    }
}

#[tokio::test]
async fn scenario_13_auth_server_cannot_rewrite_upstream_request_framing() {
    let allow = |headers: Vec<HeaderValueOption>, headers_to_remove: Vec<&str>| OkHttpResponse {
        headers: [vec![envoy_hv("x-auth-user", "alice", None)], headers].concat(),
        headers_to_remove: headers_to_remove.into_iter().map(String::from).collect(),
        ..Default::default()
    };
    let cases = [
        (
            "content-length: 0 overwrite",
            allow(vec![envoy_hv("Content-Length", "0", Some(false))], vec![]),
        ),
        (
            "transfer-encoding: chunked append",
            allow(
                vec![envoy_hv("transfer-encoding", "chunked", Some(true))],
                vec![],
            ),
        ),
        (
            "connection upgrade injection",
            allow(
                vec![
                    envoy_hv("connection", "upgrade", None),
                    envoy_hv("upgrade", "websocket", None),
                ],
                vec![],
            ),
        ),
        (
            "control header injection",
            allow(
                vec![
                    envoy_hv("te", "trailers", None),
                    envoy_hv("keep-alive", "timeout=600", None),
                    envoy_hv("proxy-connection", "keep-alive", None),
                    envoy_hv("trailer", "x-smuggled", None),
                    envoy_hv("http2-settings", "AAMAAABkAAQAAP__", None),
                    envoy_hv("expect", "100-continue", None),
                ],
                vec![],
            ),
        ),
        (
            "content-length removal",
            allow(vec![], vec!["content-length"]),
        ),
    ];

    for pre_routing in [true, false] {
        for (case, ok) in &cases {
            let raw = raw_upstream_bytes_after_auth(pre_routing, ok.clone()).await;
            let ctx = format!(
                "case {case:?} (pre_routing={pre_routing}); upstream bytes:\n{}",
                String::from_utf8_lossy(&raw)
            );
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or_else(|| panic!("no request head end; {ctx}"));
            let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
            let body = &raw[split + 4..];
            let header_lines: Vec<&str> = head.lines().skip(1).collect();
            let values = |name: &str| -> Vec<&str> {
                header_lines
                    .iter()
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(n, _)| n.trim() == name)
                    .map(|(_, v)| v.trim())
                    .collect()
            };

            assert_eq!(values("content-length"), vec!["11"], "{ctx}");
            assert_eq!(body, b"hello world", "{ctx}");
            assert_eq!(values("x-auth-user"), vec!["alice"], "{ctx}");
            for forbidden in [
                "transfer-encoding",
                "upgrade",
                "te",
                "keep-alive",
                "proxy-connection",
                "trailer",
                "http2-settings",
                "expect",
            ] {
                assert!(
                    values(forbidden).is_empty(),
                    "{forbidden} reached upstream; {ctx}"
                );
            }
            assert!(
                values("connection").iter().all(|v| !v.contains("upgrade")),
                "connection: upgrade reached upstream; {ctx}"
            );
        }
    }
}

/// Reads from `stream` into `raw` until it holds at least `len` bytes.
/// Returns false if the peer closed the connection first.
async fn read_at_least(stream: &mut tokio::net::TcpStream, raw: &mut Vec<u8>, len: usize) -> bool {
    use tokio::io::AsyncReadExt;

    let mut buf = [0u8; 4096];
    while raw.len() < len {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    true
}

/// Reads from `stream` into `raw` until `raw[from..]` holds a CRLF, and
/// returns the index just past it. None if the peer closed first.
async fn read_line_end(
    stream: &mut tokio::net::TcpStream,
    raw: &mut Vec<u8>,
    from: usize,
) -> Option<usize> {
    loop {
        if let Some(i) = raw[from..].windows(2).position(|w| w == b"\r\n") {
            return Some(from + i + 2);
        }
        let want = raw.len() + 1;
        if !read_at_least(stream, raw, want).await {
            return None;
        }
    }
}

/// A keep-alive HTTP/1.1 backend that parses requests back to back on each
/// connection the way an origin server does: by `transfer-encoding: chunked`
/// or `content-length`, and no body without either. It logs each request line
/// as `METHOD PATH` when it parses it, and answers with the path as the body.
/// A request smuggled inside another request's body would therefore appear as
/// an extra log entry and answer. The log holds one list per connection.
async fn spawn_request_log_backend() -> (SocketAddr, Arc<std::sync::Mutex<Vec<Vec<String>>>>) {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Arc<std::sync::Mutex<Vec<Vec<String>>>> = Arc::default();
    let log_out = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let conn = {
                let mut log = log.lock().unwrap();
                log.push(Vec::new());
                log.len() - 1
            };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                loop {
                    let head_end = loop {
                        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let want = raw.len() + 1;
                        if !read_at_least(&mut stream, &mut raw, want).await {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    let mut lines = head.split("\r\n");
                    let mut request_line = lines.next().unwrap_or("").split(' ');
                    let method = request_line.next().unwrap_or("").to_string();
                    let path = request_line.next().unwrap_or("").to_string();
                    let header = |name: &str| {
                        head.split("\r\n")
                            .skip(1)
                            .filter_map(|l| l.split_once(':'))
                            .find(|(n, _)| n.trim().eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.trim().to_ascii_lowercase())
                    };
                    log.lock().unwrap()[conn].push(format!("{method} {path}"));

                    let mut pos = head_end;
                    if header("transfer-encoding").is_some_and(|te| te.ends_with("chunked")) {
                        loop {
                            let Some(line_end) = read_line_end(&mut stream, &mut raw, pos).await
                            else {
                                return;
                            };
                            let size_text = String::from_utf8_lossy(&raw[pos..line_end - 2]);
                            let size_text = size_text.split(';').next().unwrap_or("").trim();
                            let Ok(size) = usize::from_str_radix(size_text, 16) else {
                                return;
                            };
                            pos = line_end;
                            if size == 0 {
                                // Trailer fields, then the empty line.
                                loop {
                                    let Some(end) = read_line_end(&mut stream, &mut raw, pos).await
                                    else {
                                        return;
                                    };
                                    let empty = end == pos + 2;
                                    pos = end;
                                    if empty {
                                        break;
                                    }
                                }
                                break;
                            }
                            if !read_at_least(&mut stream, &mut raw, pos + size + 2).await {
                                return;
                            }
                            pos += size + 2;
                        }
                    } else {
                        let len = header("content-length")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        if !read_at_least(&mut stream, &mut raw, pos + len).await {
                            return;
                        }
                        pos += len;
                    }
                    raw.drain(..pos);

                    let reply = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{path}",
                        path.len()
                    );
                    if stream.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, log_out)
}

/// A request smuggled inside another request's body must never reach the
/// backend as a request of its own, whatever framing headers the
/// authorization server's allow reply sets or removes, and the pooled backend
/// connection must serve the next request normally.
///
/// The authorization server rewrites the framing of `POST /submit` only;
/// `GET /next` follows on the same pooled connection with a plain allow. The
/// dataplane's HTTP/1 client writes the framing its outgoing headers declare
/// (it trims a body to a declared `content-length` and chunk-encodes under
/// `transfer-encoding: chunked`), so this held before 0.7.1 as well: the
/// headers truncated or re-encoded the forwarded body but did not
/// desynchronize the connection. 0.7.1 drops the headers, so the body also
/// arrives intact; that part is covered by
/// `scenario_13_auth_server_cannot_rewrite_upstream_request_framing`.
#[tokio::test]
async fn scenario_14_auth_framing_headers_cannot_smuggle_a_request_to_the_backend() {
    const SMUGGLED: &str =
        "GET /smuggled HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: 0\r\n\r\n";
    let allow = |headers: Vec<HeaderValueOption>, headers_to_remove: Vec<&str>| OkHttpResponse {
        headers,
        headers_to_remove: headers_to_remove.into_iter().map(String::from).collect(),
        ..Default::default()
    };
    let cases = [
        (
            "content-length: 0",
            allow(vec![envoy_hv("content-length", "0", Some(false))], vec![]),
        ),
        (
            "content-length shorter than the body",
            allow(vec![envoy_hv("content-length", "10", Some(false))], vec![]),
        ),
        (
            "transfer-encoding: chunked",
            allow(
                vec![envoy_hv("transfer-encoding", "chunked", Some(false))],
                vec![],
            ),
        ),
        (
            "transfer-encoding: chunked with content-length: 0",
            allow(
                vec![
                    envoy_hv("transfer-encoding", "chunked", Some(false)),
                    envoy_hv("content-length", "0", Some(false)),
                ],
                vec![],
            ),
        ),
        (
            "content-length removed",
            allow(vec![], vec!["content-length"]),
        ),
    ];

    for pre_routing in [true, false] {
        for (case, ok) in &cases {
            let ctx = format!("case {case:?} (pre_routing={pre_routing})");
            let ok = ok.clone();
            let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(move |req| {
                let path = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .map(|h| h.path)
                    .unwrap_or_default();
                let ok = if path == "/submit" {
                    ok.clone()
                } else {
                    OkHttpResponse::default()
                };
                Box::pin(async move { Ok(tonic::Response::new(ok_response(ok))) })
            }))
            .await;
            let (backend_addr, log) = spawn_request_log_backend().await;
            let proxy = proxy_with_snapshot(auth_route_snapshot(
                80,
                pre_routing,
                auth_addr,
                backend_addr,
            ));

            let mut answers = Vec::new();
            for (method, path, body) in [("POST", "/submit", SMUGGLED), ("GET", "/next", "")] {
                let mut req = Request::builder()
                    .method(method)
                    .version(Version::HTTP_11)
                    .uri(format!("http://app.example.com{path}"))
                    .header("host", "app.example.com");
                if !body.is_empty() {
                    req = req.header("content-length", body.len());
                }
                let req = req.body(Body::from(body)).unwrap();
                let resp = tokio::time::timeout(Duration::from_secs(10), proxy.handle(req))
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "proxy did not answer {path} within 10s; {ctx}; backend log per connection: {:?}",
                            log.lock().unwrap()
                        )
                    });
                let status = resp.status();
                let body = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
                    .await
                    .unwrap_or_else(|_| panic!("{path} body did not finish within 5s; {ctx}"))
                    .unwrap_or_else(|e| panic!("{path} body failed: {e}; {ctx}"))
                    .to_bytes();
                answers.push((status, String::from_utf8_lossy(&body).into_owned()));
            }
            assert_eq!(auth_hits.load(Ordering::SeqCst), 2, "{ctx}");

            let log = log.lock().unwrap().clone();
            let ctx = format!("{ctx}; backend log per connection: {log:?}");
            assert_eq!(
                answers,
                vec![
                    (StatusCode::OK, "/submit".to_string()),
                    (StatusCode::OK, "/next".to_string()),
                ],
                "{ctx}"
            );
            assert_eq!(
                log.concat(),
                vec!["POST /submit".to_string(), "GET /next".to_string()],
                "{ctx}"
            );
            // Both requests rode one pooled connection, so a desync would
            // have shown up on it.
            assert_eq!(log.len(), 1, "{ctx}");
        }
    }
}

/// A backend for the upgrade test. It answers a request that carries an
/// `upgrade` header with `101 Switching Protocols` and then treats the
/// connection as a raw tunnel: it logs every chunk it reads as
/// `tunnel: <bytes>` and echoes it back prefixed with `tunnel:`. Any other
/// request is logged as `METHOD PATH` and answered with its path, keep-alive.
pub(super) async fn spawn_upgrade_backend() -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let log_out = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                loop {
                    let head_end = loop {
                        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let want = raw.len() + 1;
                        if !read_at_least(&mut stream, &mut raw, want).await {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    raw.drain(..head_end);
                    let path = head.split(' ').nth(1).unwrap_or("").to_string();
                    let method = head.split(' ').next().unwrap_or("").to_string();
                    let upgrade = head
                        .split("\r\n")
                        .skip(1)
                        .filter_map(|l| l.split_once(':'))
                        .any(|(n, _)| n.trim().eq_ignore_ascii_case("upgrade"));
                    if !upgrade {
                        log.lock().unwrap().push(format!("{method} {path}"));
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{path}",
                            path.len()
                        );
                        if stream.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    log.lock()
                        .unwrap()
                        .push(format!("{method} {path} (upgrade)"));
                    if stream
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n",
                        )
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    let mut pending = std::mem::take(&mut raw);
                    loop {
                        if !pending.is_empty() {
                            log.lock()
                                .unwrap()
                                .push(format!("tunnel: {}", String::from_utf8_lossy(&pending)));
                            let mut echo = b"tunnel:".to_vec();
                            echo.extend_from_slice(&pending);
                            if stream.write_all(&echo).await.is_err() {
                                return;
                            }
                            pending.clear();
                        }
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&buf[..n]),
                        }
                    }
                }
            });
        }
    });
    (addr, log_out)
}

/// An authorization server's allow reply must not turn a plain request into
/// an upgrade. Before 0.7.1, `connection: upgrade` plus `upgrade` in the
/// allow reply made the dataplane forward an upgrade: the backend switched
/// protocols and the client got a `101` it never asked for, after which its
/// connection was unusable. No tunnel formed, because the dataplane's HTTP/1
/// server only lets a connection upgrade when the client's own request
/// carries `upgrade`. The authorization server denies `/admin`, and `/admin`
/// must never reach the backend on that connection.
#[tokio::test]
async fn scenario_15_auth_upgrade_headers_cannot_upgrade_a_plain_request() {
    use rama::net::stream::SocketInfo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for pre_routing in [true, false] {
        let (auth_addr, auth_hits) = spawn_auth_grpc(Arc::new(|req| {
            Box::pin(async move {
                let path = req
                    .into_inner()
                    .attributes
                    .and_then(|a| a.request)
                    .and_then(|r| r.http)
                    .map(|h| h.path)
                    .unwrap_or_default();
                if path == "/admin" {
                    return Ok(tonic::Response::new(denied_response(7, 403, vec![], "")));
                }
                Ok(tonic::Response::new(ok_response(OkHttpResponse {
                    headers: vec![
                        envoy_hv("connection", "upgrade", Some(false)),
                        envoy_hv("upgrade", "websocket", Some(false)),
                    ],
                    ..Default::default()
                })))
            })
        }))
        .await;
        let (backend_addr, log) = spawn_upgrade_backend().await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy = proxy_with_snapshot(auth_route_snapshot(
            proxy_addr.port(),
            pre_routing,
            auth_addr,
            backend_addr,
        ));
        tokio::spawn(async move {
            let server = HttpServer::auto(Executor::default()).service(Arc::new(proxy));
            while let Ok((sock, peer)) = listener.accept().await {
                // The listener port selects the listener bucket, as in
                // `serve::handoff_loop`.
                let stream = TcpStream::new(sock);
                stream
                    .extensions()
                    .insert(SocketInfo::new(Some(proxy_addr.into()), peer.into()));
                let server = server.clone();
                tokio::spawn(async move {
                    let _ = server.serve(stream).await;
                });
            }
        });

        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let read_answer = async |client: &mut tokio::net::TcpStream| {
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&got[..i]).to_ascii_lowercase();
                    let len = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(n, _)| n.trim() == "content-length")
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if got.len() >= i + 4 + len {
                        return String::from_utf8_lossy(&got).into_owned();
                    }
                }
                match tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
                    _ => return String::from_utf8_lossy(&got).into_owned(),
                }
            }
        };

        client
            .write_all(b"GET /chat HTTP/1.1\r\nhost: app.example.com\r\n\r\n")
            .await
            .unwrap();
        let first = read_answer(&mut client).await;
        client
            .write_all(b"GET /admin HTTP/1.1\r\nhost: app.example.com\r\n\r\n")
            .await
            .unwrap();
        let second = read_answer(&mut client).await;

        let log = log.lock().unwrap().clone();
        let ctx = format!(
            "pre_routing={pre_routing}; first answer:\n{first}\nsecond answer:\n{second}\nbackend log: {log:?}"
        );
        assert!(first.starts_with("HTTP/1.1 200 OK"), "{ctx}");
        assert!(second.starts_with("HTTP/1.1 403 Forbidden"), "{ctx}");
        assert_eq!(log, vec!["GET /chat".to_string()], "{ctx}");
        assert_eq!(auth_hits.load(Ordering::SeqCst), 2, "{ctx}");
    }
}

/// `response_headers_to_add` applies to an accepted upgrade as to any other
/// response, from a listener's filter and from a route's. Up to `0.8.2` it was
/// skipped on a `101`: an authorization server could not replace the
/// `Set-Cookie` of a backend there, and a refreshed session cookie was lost.
/// It still cannot change the headers that perform the upgrade.
#[tokio::test]
async fn scenario_18_auth_response_headers_apply_to_an_accepted_upgrade() {
    use rama::net::stream::SocketInfo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Reads from `stream` until what came ends with `end`.
    async fn read_until(stream: &mut tokio::net::TcpStream, end: &str) -> String {
        let mut got = Vec::new();
        while !got.ends_with(end.as_bytes()) {
            let read = stream.read_buf(&mut got);
            let n = tokio::time::timeout(Duration::from_secs(10), read)
                .await
                .unwrap_or_else(|_| panic!("no {end:?} within 10s"))
                .unwrap();
            assert_ne!(n, 0, "closed after {:?}", String::from_utf8_lossy(&got));
        }
        String::from_utf8(got).unwrap()
    }

    // A backend that names the cookie in `Connection` would have a proxy in front
    // of the gateway drop the new one.
    let cases = [true, false].map(|pre| ["upgrade", "upgrade, set-cookie"].map(|c| (pre, c)));
    for (pre_routing, connection) in cases.into_iter().flatten() {
        let (auth_addr, _) = spawn_auth_grpc(Arc::new(|_| {
            Box::pin(async {
                Ok(tonic::Response::new(ok_response(OkHttpResponse {
                    response_headers_to_add: vec![
                        envoy_hv_action(
                            "set-cookie",
                            "session=new",
                            HeaderAppendAction::OverwriteIfExistsOrAdd,
                        ),
                        envoy_hv("connection", "close", Some(false)),
                        envoy_hv("upgrade", "h2c", Some(false)),
                        envoy_hv("sec-websocket-accept", "forged", Some(false)),
                        envoy_hv("sec-websocket-protocol", "other", Some(true)),
                    ],
                    ..Default::default()
                })))
            })
        }))
        .await;

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            read_until(&mut stream, "\r\n\r\n").await;
            let answer = format!(
                "HTTP/1.1 101 X\r\nconnection: {connection}\r\nupgrade: websocket\r\n\
                 sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
                 set-cookie: a=1\r\nset-cookie: b=2\r\n\r\n"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
            read_until(&mut stream, "ping").await;
            stream.write_all(b"pong").await.unwrap();
            let _ = stream.read(&mut [0]).await;
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy = proxy_with_snapshot(auth_route_snapshot(
            proxy_addr.port(),
            pre_routing,
            auth_addr,
            backend_addr,
        ));
        tokio::spawn(async move {
            let (sock, peer) = listener.accept().await.unwrap();
            let stream = TcpStream::new(sock);
            stream
                .extensions()
                .insert(SocketInfo::new(Some(proxy_addr.into()), peer.into()));
            let server = HttpServer::auto(Executor::default()).service(Arc::new(proxy));
            let _ = server.serve(stream).await;
        });

        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                b"GET /chat HTTP/1.1\r\nhost: app.example.com\r\n\
                  connection: upgrade\r\nupgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let head = read_until(&mut client, "\r\n\r\n").await;
        let ctx = format!("pre_routing={pre_routing}, connection={connection}; {head}");
        assert!(head.starts_with("HTTP/1.1 101 "), "{ctx}");
        let mut got: Vec<_> = head
            .lines()
            .skip(1)
            .filter(|line| !line.is_empty() && !line.starts_with("date:"))
            .map(str::to_ascii_lowercase)
            .collect();
        got.sort_unstable();
        assert_eq!(
            got,
            [
                "connection: upgrade",
                "sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=",
                "set-cookie: session=new",
                "upgrade: websocket",
            ],
            "{ctx}"
        );

        client.write_all(b"ping").await.unwrap();
        assert_eq!(read_until(&mut client, "pong").await, "pong", "{ctx}");
    }
}
