pub mod proto {
    pub mod minkgw {
        pub mod config {
            pub mod v1 {
                tonic::include_proto!("minkgw.config.v1");
            }
        }
    }

    /// OTLP (vendored opentelemetry-proto), for exporting traces.
    pub mod opentelemetry {
        pub mod proto {
            pub mod common {
                pub mod v1 {
                    tonic::include_proto!("opentelemetry.proto.common.v1");
                }
            }
            pub mod resource {
                pub mod v1 {
                    tonic::include_proto!("opentelemetry.proto.resource.v1");
                }
            }
            pub mod trace {
                pub mod v1 {
                    tonic::include_proto!("opentelemetry.proto.trace.v1");
                }
            }
            pub mod collector {
                pub mod trace {
                    pub mod v1 {
                        tonic::include_proto!("opentelemetry.proto.collector.trace.v1");
                    }
                }
            }
        }
    }

    /// Google RPC status (vendored for Envoy `ext_authz` v3 CheckResponse).
    pub mod google {
        pub mod rpc {
            tonic::include_proto!("google.rpc");
        }
    }

    /// Envoy `ext_authz` v3 (vendored minimal subset).
    pub mod envoy {
        pub mod config {
            pub mod core {
                pub mod v3 {
                    tonic::include_proto!("envoy.config.core.v3");
                }
            }
        }
        pub mod r#type {
            pub mod v3 {
                tonic::include_proto!("envoy.r#type.v3");
            }
        }
        pub mod service {
            pub mod auth {
                pub mod v3 {
                    tonic::include_proto!("envoy.service.auth.v3");
                }
            }
        }
    }
}

pub use prost_types;

// Re-export for convenience
pub use proto::minkgw::config::v1::*;

/// Current controller <-> dataplane config stream schema version.
///
/// Major version 3 adds fail-closed `ExternalAuthConfig` on `Listener` (GEP-5224)
/// and `RouteConfig` (GEP-1494) on top of major version 2's `BackendTlsConfig.invalid`
/// and namespaced backend identity, so `1.x` and `2.x` dataplanes must reject `3.0.0`
/// snapshots and `3.0.0` controllers must reject `1.x` and `2.x` dataplanes.
pub const SCHEMA_VERSION: &str = "3.0.0";
pub const SCHEMA_MAJOR: &str = "3";

/// Hostname specificity score used by `GatewayRouteHostnameIntersectionPrecedence`
/// across the controller and dataplane:
/// exact hostname > more-specific wildcard (`*.a.b`) > less-specific wildcard (`*.b`) > empty/`*`.
pub fn route_hostname_specificity(hostname: &str) -> u32 {
    if hostname.is_empty() || hostname == "*" {
        1
    } else if let Some(suffix) = hostname.strip_prefix("*.") {
        1000 + suffix.len() as u32
    } else {
        10_000 + hostname.len() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn schema_version_is_3_0_0() {
        assert_eq!(SCHEMA_VERSION, "3.0.0");
        assert_eq!(SCHEMA_MAJOR, "3");
    }

    #[test]
    fn external_auth_config_round_trips_on_listener_and_route_config() {
        let auth = ExternalAuthConfig {
            protocol: "GRPC".to_string(),
            service_name: "identity-bridge".to_string(),
            port: 9001,
            allowed_request_headers: vec!["cookie".to_string(), "authorization".to_string()],
            allowed_response_headers: vec![],
            http_path_prefix: String::new(),
            forward_body_max_size: 4096,
            fail_closed_invalid: false,
            service_namespace: "auth-system".to_string(),
        };
        let cfg = CompiledConfig {
            schema_version: SCHEMA_VERSION.to_string(),
            listeners: vec![Listener {
                name: "apps".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                external_auth_filters: vec![auth.clone()],
                ..Default::default()
            }],
            routes: vec![RouteConfig {
                host: "app.example.com".to_string(),
                service_name: "app".to_string(),
                port: 8080,
                external_auth_filters: vec![auth],
                ..Default::default()
            }],
            ..Default::default()
        };

        let encoded = cfg.encode_to_vec();
        let decoded = CompiledConfig::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded.listeners.len(), 1);
        assert_eq!(decoded.listeners[0].external_auth_filters.len(), 1);
        assert_eq!(
            decoded.listeners[0].external_auth_filters[0].service_namespace,
            "auth-system"
        );
        assert_eq!(decoded.routes.len(), 1);
        assert_eq!(decoded.routes[0].external_auth_filters.len(), 1);
        assert_eq!(
            decoded.routes[0].external_auth_filters[0].forward_body_max_size,
            4096
        );
    }

    #[test]
    fn envoy_ext_authz_v3_check_request_and_responses_round_trip() {
        use proto::envoy::config::core::v3::header_value_option::HeaderAppendAction;
        use proto::envoy::config::core::v3::{
            Address, HeaderValue, HeaderValueOption, SocketAddress, address, socket_address,
        };
        use proto::envoy::service::auth::v3::attribute_context::{
            HttpRequest, Peer, Request, TlsSession,
        };
        use proto::envoy::service::auth::v3::check_response::HttpResponse;
        use proto::envoy::service::auth::v3::{
            AttributeContext, CheckRequest, CheckResponse, DeniedHttpResponse, OkHttpResponse,
        };
        use proto::envoy::r#type::v3::{HttpStatus, StatusCode};
        use proto::google::rpc::Status;

        let req = CheckRequest {
            attributes: Some(AttributeContext {
                source: Some(Peer {
                    address: Some(Address {
                        address: Some(address::Address::SocketAddress(SocketAddress {
                            protocol: socket_address::Protocol::Tcp as i32,
                            address: "10.0.0.5".to_string(),
                            port_specifier: Some(socket_address::PortSpecifier::PortValue(43210)),
                            ..Default::default()
                        })),
                    }),
                    ..Default::default()
                }),
                request: Some(Request {
                    time: Some(prost_types::Timestamp {
                        seconds: 1_700_000_000,
                        nanos: 123,
                    }),
                    http: Some(HttpRequest {
                        method: "POST".to_string(),
                        path: "/api?x=1".to_string(),
                        host: "app.example.com".to_string(),
                        scheme: "https".to_string(),
                        protocol: "HTTP/2".to_string(),
                        raw_body: b"hello".to_vec(),
                        ..Default::default()
                    }),
                }),
                tls_session: Some(TlsSession {
                    sni: "app.example.com".to_string(),
                }),
                ..Default::default()
            }),
        };
        let decoded_req = CheckRequest::decode(req.encode_to_vec().as_slice()).unwrap();
        let attrs = decoded_req.attributes.unwrap();
        assert_eq!(attrs.tls_session.unwrap().sni, "app.example.com");
        assert_eq!(attrs.request.unwrap().http.unwrap().raw_body, b"hello");

        let ok_resp = CheckResponse {
            status: Some(Status {
                code: 0,
                ..Default::default()
            }),
            http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
                headers: vec![HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-auth-user".to_string(),
                        value: "alice".to_string(),
                        ..Default::default()
                    }),
                    append_action: HeaderAppendAction::OverwriteIfExistsOrAdd as i32,
                    ..Default::default()
                }],
                headers_to_remove: vec!["cookie".to_string()],
                response_headers_to_add: vec![HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "set-cookie".to_string(),
                        value: "sid=fresh; Path=/".to_string(),
                        ..Default::default()
                    }),
                    append_action: HeaderAppendAction::AppendIfExistsOrAdd as i32,
                    ..Default::default()
                }],
                ..Default::default()
            })),
        };
        let decoded_ok = CheckResponse::decode(ok_resp.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_ok.status.unwrap().code, 0);
        match decoded_ok.http_response.unwrap() {
            HttpResponse::OkResponse(ok) => {
                assert_eq!(ok.headers_to_remove, vec!["cookie"]);
                assert_eq!(ok.response_headers_to_add.len(), 1);
            }
            other => panic!("expected OkResponse, got {other:?}"),
        }

        let denied_resp = CheckResponse {
            status: Some(Status {
                code: 7,
                message: "permission denied".to_string(),
                ..Default::default()
            }),
            http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                status: Some(HttpStatus {
                    code: StatusCode::Found as i32,
                }),
                headers: vec![
                    HeaderValueOption {
                        header: Some(HeaderValue {
                            key: "location".to_string(),
                            value: "https://auth.example.com/login".to_string(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    HeaderValueOption {
                        header: Some(HeaderValue {
                            key: "set-cookie".to_string(),
                            value: "csrf=abc; HttpOnly".to_string(),
                            ..Default::default()
                        }),
                        append_action: HeaderAppendAction::AppendIfExistsOrAdd as i32,
                        ..Default::default()
                    },
                    HeaderValueOption {
                        header: Some(HeaderValue {
                            key: "set-cookie".to_string(),
                            value: "state=xyz; HttpOnly".to_string(),
                            ..Default::default()
                        }),
                        append_action: HeaderAppendAction::AppendIfExistsOrAdd as i32,
                        ..Default::default()
                    },
                ],
                body: "redirecting".to_string(),
            })),
        };
        let decoded_denied = CheckResponse::decode(denied_resp.encode_to_vec().as_slice()).unwrap();
        match decoded_denied.http_response.unwrap() {
            HttpResponse::DeniedResponse(d) => {
                assert_eq!(d.status.unwrap().code, StatusCode::Found as i32);
                assert_eq!(d.headers.len(), 3);
                assert_eq!(d.body, "redirecting");
            }
            other => panic!("expected DeniedResponse, got {other:?}"),
        }
    }
}
