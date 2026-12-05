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
}

// Re-export for convenience
pub use proto::minkgw::config::v1::*;

/// Current controller <-> dataplane config stream schema version.
///
/// Major version 2 adds security-critical `BackendTlsConfig.invalid` and
/// namespaced backend identity (`BackendGroup.service_namespace`,
/// `RouteConfig.service_namespace`, `WeightedBackend.service_namespace`,
/// `MirrorBackend.service_namespace`, `TlsPassthroughRoute.backend_namespace`),
/// so `1.x` dataplanes must reject `2.0.0` snapshots and `2.0.0` controllers
/// must reject `1.x` dataplanes.
pub const SCHEMA_VERSION: &str = "2.0.0";
pub const SCHEMA_MAJOR: &str = "2";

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
