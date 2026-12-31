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

pub mod server_pair;
pub use server_pair::load_server_pair;

pub mod spki;
pub use spki::{
    CaBundleAudit, CertKeyAlgorithm, audit_ca_bundle_pem, first_blocked_cert_in_pem,
    inspect_der_certificate_spki, inspect_pem_certificates, inspect_spki_der, rule_set_blocks_key,
};

pub mod tls_policy_schema;
pub use tls_policy_schema::*;

/// Current controller <-> dataplane config stream schema version.
///
/// Both sides refuse a peer with another major version, because each major
/// carries fail-closed content that an older data plane would drop or misread:
/// - 3: `ExternalAuthConfig`.
/// - 4: `GatewayTlsCryptoPolicy`, blocked certificate markers and policy digests.
/// - 5: `ClientValidation` without any CA, which rejects every client under
///   `AllowValidOnly` and which 4.x data planes read as "no client validation";
///   and `Listener.tls_cert_blocked` on HTTPS listeners, which denies the
///   listener's hostname and for which 4.x data planes refuse the whole config.
pub const SCHEMA_VERSION: &str = "5.0.0";
pub const SCHEMA_MAJOR: &str = "5";

/// Port of the dataplane's health and readiness endpoints.
pub const HEALTH_PORT: u16 = 8081;
/// Port of the dataplane's Prometheus metrics endpoint.
pub const METRICS_PORT: u16 = 9090;

/// Whether the dataplane keeps `port` for its own endpoints, so that no Gateway
/// listener may use it. The rule covers TCP and UDP alike.
pub const fn is_reserved_port(port: u16) -> bool {
    matches!(port, HEALTH_PORT | METRICS_PORT)
}

/// The regular expression for a whole gRPC service or method name that `pattern`
/// from a GRPCRoute matches. The controller checks it, and data planes use it.
pub fn whole_name_pattern(pattern: &str) -> String {
    format!("^(?:{pattern})$")
}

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
    fn schema_version_is_5_0_0() {
        assert_eq!(SCHEMA_VERSION, "5.0.0");
        assert_eq!(SCHEMA_MAJOR, "5");
    }

    #[test]
    fn tls_crypto_policy_and_blocked_markers_round_trip() {
        let enforce = TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            blocked_key_algorithms: vec!["P-256".to_string()],
            min_rsa_bits: 3072,
            kx_groups: vec!["X25519MLKEM768".to_string(), "X25519".to_string()],
            signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
            cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
            exempt_frontend: false,
            exempt_backend: true,
        };
        let audit = TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            blocked_key_algorithms: vec!["P-256".to_string(), "RSA".to_string()],
            min_rsa_bits: 0,
            kx_groups: vec![],
            signature_algorithms: vec![],
            cipher_suites: vec![],
            exempt_frontend: false,
            exempt_backend: false,
        };
        let policy = GatewayTlsCryptoPolicy {
            gateway_namespace: "infra".to_string(),
            gateway_name: "edge".to_string(),
            enforce: Some(enforce.clone()),
            audit: Some(audit.clone()),
            enforce_policy_digest: "0123456789abcdef".to_string(),
            audit_policy_digest: "fedcba9876543210".to_string(),
        };
        let cfg = CompiledConfig {
            schema_version: SCHEMA_VERSION.to_string(),
            listeners: vec![Listener {
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                tls_cert_blocked: true,
                ..Default::default()
            }],
            tls_passthrough_routes: vec![TlsPassthroughRoute {
                listener_name: "tls-term".to_string(),
                tls_mode: "Terminate".to_string(),
                tls_cert_blocked: true,
                ..Default::default()
            }],
            gateway_backend_tls: vec![GatewayBackendTls {
                gateway_namespace: "infra".to_string(),
                gateway_name: "edge".to_string(),
                cert_blocked: true,
                ..Default::default()
            }],
            gateway_tls_crypto_policies: vec![policy],
            ..Default::default()
        };

        let decoded = CompiledConfig::decode(cfg.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.gateway_tls_crypto_policies.len(), 1);
        let dp = &decoded.gateway_tls_crypto_policies[0];
        assert_eq!(dp.enforce.as_ref().unwrap(), &enforce);
        assert_eq!(dp.audit.as_ref().unwrap(), &audit);
        assert_eq!(dp.enforce_policy_digest, "0123456789abcdef");
        assert_eq!(dp.audit_policy_digest, "fedcba9876543210");
        assert!(decoded.listeners[0].tls_cert_blocked);
        assert!(decoded.tls_passthrough_routes[0].tls_cert_blocked);
        assert!(decoded.gateway_backend_tls[0].cert_blocked);

        let req = ConfigRequest {
            node_id: "dp-1".to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            last_applied_enforce_digest: "0123456789abcdef".to_string(),
            last_applied_audit_digest: "fedcba9876543210".to_string(),
            ..Default::default()
        };
        let decoded_req = ConfigRequest::decode(req.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_req.last_applied_enforce_digest, "0123456789abcdef");
        assert_eq!(decoded_req.last_applied_audit_digest, "fedcba9876543210");

        let report = AppliedReport {
            node_id: "dp-1".to_string(),
            fingerprint: 42,
            version: 1,
            gateway_namespace: "infra".to_string(),
            gateway_name: "edge".to_string(),
            applied_enforce_digest: "0123456789abcdef".to_string(),
            applied_audit_digest: "fedcba9876543210".to_string(),
        };
        let decoded_report = AppliedReport::decode(report.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_report.applied_enforce_digest, "0123456789abcdef");
        assert_eq!(decoded_report.applied_audit_digest, "fedcba9876543210");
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

    #[test]
    #[allow(deprecated)]
    fn envoy_ext_authz_v3_decodes_upstream_wire_fixtures() {
        use proto::envoy::config::core::v3::address::Address as AddrOneof;
        use proto::envoy::config::core::v3::header_value_option::HeaderAppendAction;
        use proto::envoy::config::core::v3::socket_address::PortSpecifier;
        use proto::envoy::service::auth::v3::check_response::HttpResponse;
        use proto::envoy::service::auth::v3::{CheckRequest, CheckResponse};
        use proto::envoy::r#type::v3::StatusCode;

        // Wire-format bytes constructed directly from the field numbers of
        // envoyproxy/data-plane-api@a132ef48594d0b5242d5c0edb13e3c6ba7f42e2f (not generated
        // via prost's encoder), so accidental field renumbering fails decoding.
        #[rustfmt::skip]
        const CHECK_REQ: &[u8] = &[
            0x0a, 0x82, 0x01, 0x0a, 0x12, 0x0a, 0x10, 0x0a, 0x0e, 0x12, 0x08, 0x31, 0x30, 0x2e,
            0x30, 0x2e, 0x30, 0x2e, 0x35, 0x18, 0xca, 0xd1, 0x02, 0x22, 0x59, 0x0a, 0x08, 0x08,
            0x80, 0xe2, 0xcf, 0xaa, 0x06, 0x10, 0x7b, 0x12, 0x4d, 0x12, 0x04, 0x50, 0x4f, 0x53,
            0x54, 0x1a, 0x1b, 0x0a, 0x0d, 0x61, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x7a, 0x61,
            0x74, 0x69, 0x6f, 0x6e, 0x12, 0x0a, 0x42, 0x65, 0x61, 0x72, 0x65, 0x72, 0x20, 0x74,
            0x6f, 0x6b, 0x22, 0x04, 0x2f, 0x61, 0x70, 0x69, 0x2a, 0x0f, 0x61, 0x70, 0x70, 0x2e,
            0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x32, 0x05, 0x68,
            0x74, 0x74, 0x70, 0x73, 0x52, 0x06, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x32, 0x62, 0x02,
            0x68, 0x69, 0x62, 0x11, 0x0a, 0x0f, 0x61, 0x70, 0x70, 0x2e, 0x65, 0x78, 0x61, 0x6d,
            0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        ];
        #[rustfmt::skip]
        const OK_RESP: &[u8] = &[
            0x0a, 0x00, 0x1a, 0x41, 0x12, 0x18, 0x0a, 0x14, 0x0a, 0x0b, 0x78, 0x2d, 0x61, 0x75,
            0x74, 0x68, 0x2d, 0x75, 0x73, 0x65, 0x72, 0x12, 0x05, 0x61, 0x6c, 0x69, 0x63, 0x65,
            0x18, 0x02, 0x2a, 0x06, 0x63, 0x6f, 0x6f, 0x6b, 0x69, 0x65, 0x32, 0x1d, 0x0a, 0x17,
            0x0a, 0x0a, 0x73, 0x65, 0x74, 0x2d, 0x63, 0x6f, 0x6f, 0x6b, 0x69, 0x65, 0x12, 0x09,
            0x73, 0x69, 0x64, 0x3d, 0x66, 0x72, 0x65, 0x73, 0x68, 0x12, 0x02, 0x08, 0x01,
        ];
        #[rustfmt::skip]
        const DENIED_RESP: &[u8] = &[
            0x0a, 0x0a, 0x08, 0x07, 0x12, 0x06, 0x64, 0x65, 0x6e, 0x69, 0x65, 0x64, 0x12, 0x54,
            0x0a, 0x03, 0x08, 0xae, 0x02, 0x12, 0x2c, 0x0a, 0x2a, 0x0a, 0x08, 0x6c, 0x6f, 0x63,
            0x61, 0x74, 0x69, 0x6f, 0x6e, 0x12, 0x1e, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f,
            0x2f, 0x61, 0x75, 0x74, 0x68, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
            0x63, 0x6f, 0x6d, 0x2f, 0x6c, 0x6f, 0x67, 0x69, 0x6e, 0x12, 0x18, 0x0a, 0x14, 0x0a,
            0x0a, 0x73, 0x65, 0x74, 0x2d, 0x63, 0x6f, 0x6f, 0x6b, 0x69, 0x65, 0x12, 0x06, 0x63,
            0x73, 0x72, 0x66, 0x3d, 0x31, 0x18, 0x00, 0x1a, 0x05, 0x6c, 0x6f, 0x67, 0x69, 0x6e,
        ];

        let req = CheckRequest::decode(CHECK_REQ).unwrap();
        let attrs = req.attributes.unwrap();
        match attrs.source.unwrap().address.unwrap().address.unwrap() {
            AddrOneof::SocketAddress(sa) => {
                assert_eq!(sa.address, "10.0.0.5");
                assert_eq!(sa.port_specifier, Some(PortSpecifier::PortValue(43210)));
            }
            other => panic!("expected SocketAddress, got {other:?}"),
        }
        let req_meta = attrs.request.unwrap();
        let ts = req_meta.time.unwrap();
        assert_eq!(ts.seconds, 1_700_000_000);
        assert_eq!(ts.nanos, 123);
        let http = req_meta.http.unwrap();
        assert_eq!(http.method, "POST");
        assert_eq!(
            http.headers.get("authorization").map(String::as_str),
            Some("Bearer tok")
        );
        assert_eq!(http.path, "/api");
        assert_eq!(http.host, "app.example.com");
        assert_eq!(http.scheme, "https");
        assert_eq!(http.protocol, "HTTP/2");
        assert_eq!(http.raw_body, b"hi");
        assert_eq!(attrs.tls_session.unwrap().sni, "app.example.com");

        let ok = CheckResponse::decode(OK_RESP).unwrap();
        assert_eq!(ok.status.unwrap().code, 0);
        match ok.http_response.unwrap() {
            HttpResponse::OkResponse(r) => {
                assert_eq!(r.headers.len(), 1);
                assert_eq!(
                    r.headers[0].append_action,
                    HeaderAppendAction::OverwriteIfExistsOrAdd as i32
                );
                assert_eq!(r.headers[0].header.as_ref().unwrap().key, "x-auth-user");
                assert_eq!(r.headers[0].header.as_ref().unwrap().value, "alice");
                assert_eq!(r.headers_to_remove, vec!["cookie"]);
                assert_eq!(r.response_headers_to_add.len(), 1);
                assert_eq!(r.response_headers_to_add[0].append, Some(true));
                assert_eq!(
                    r.response_headers_to_add[0].header.as_ref().unwrap().key,
                    "set-cookie"
                );
                assert_eq!(
                    r.response_headers_to_add[0].header.as_ref().unwrap().value,
                    "sid=fresh"
                );
            }
            other => panic!("expected OkResponse, got {other:?}"),
        }

        let denied = CheckResponse::decode(DENIED_RESP).unwrap();
        let st = denied.status.unwrap();
        assert_eq!(st.code, 7);
        assert_eq!(st.message, "denied");
        match denied.http_response.unwrap() {
            HttpResponse::DeniedResponse(d) => {
                assert_eq!(d.status.unwrap().code, StatusCode::Found as i32);
                assert_eq!(d.headers.len(), 2);
                assert_eq!(d.headers[0].header.as_ref().unwrap().key, "location");
                assert_eq!(
                    d.headers[0].header.as_ref().unwrap().value,
                    "https://auth.example.com/login"
                );
                assert_eq!(d.headers[1].header.as_ref().unwrap().key, "set-cookie");
                assert_eq!(d.headers[1].header.as_ref().unwrap().value, "csrf=1");
                assert_eq!(
                    d.headers[1].append_action,
                    HeaderAppendAction::AppendIfExistsOrAdd as i32
                );
                assert_eq!(d.body, "login");
            }
            other => panic!("expected DeniedResponse, got {other:?}"),
        }
    }
}
