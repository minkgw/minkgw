use serde::{Deserialize, Serialize};

/// Equivalent of crd::PathMatchType for the data plane (no kube dependency).
///
/// `RegularExpression` wraps a pre-compiled `regex::Regex` for linear-time
/// matching. The Regex is compiled once at config-build time, not per-request.
#[derive(Clone)]
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Default)]
pub enum PathMatchType {
    Exact,
    #[default]
    Prefix,
    RegularExpression(regex::Regex),
    /// The service and the method in the path of a gRPC call, each on its own.
    /// `None` is any name.
    GrpcNames {
        service: Option<regex::Regex>,
        method: Option<regex::Regex>,
    },
}

impl PartialEq for PathMatchType {
    fn eq(&self, other: &Self) -> bool {
        let text = |name: &Option<regex::Regex>| name.as_ref().map(|re| re.as_str().to_owned());
        match (self, other) {
            (Self::Exact, Self::Exact) => true,
            (Self::Prefix, Self::Prefix) => true,
            (Self::RegularExpression(a), Self::RegularExpression(b)) => a.as_str() == b.as_str(),
            (
                Self::GrpcNames { service, method },
                Self::GrpcNames {
                    service: other_service,
                    method: other_method,
                },
            ) => text(service) == text(other_service) && text(method) == text(other_method),
            _ => false,
        }
    }
}
impl Eq for PathMatchType {}

impl std::fmt::Debug for PathMatchType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exact => write!(f, "Exact"),
            Self::Prefix => write!(f, "Prefix"),
            Self::RegularExpression(re) => write!(f, "RegularExpression({})", re.as_str()),
            Self::GrpcNames { service, method } => {
                write!(f, "GrpcNames({service:?}, {method:?})")
            }
        }
    }
}

impl serde::Serialize for PathMatchType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Exact => serializer.serialize_str("Exact"),
            Self::Prefix => serializer.serialize_str("Prefix"),
            Self::RegularExpression(re) => {
                serializer.serialize_str(&format!("RegularExpression({})", re.as_str()))
            }
            names @ Self::GrpcNames { .. } => serializer.serialize_str(&format!("{names:?}")),
        }
    }
}

impl<'de> serde::Deserialize<'de> for PathMatchType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "Exact" => Ok(Self::Exact),
            "Prefix" => Ok(Self::Prefix),
            _ => Ok(Self::Prefix), // default
        }
    }
}

#[cfg(test)]
/// Equivalent of crd::PathRule for the data plane.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathRule {
    pub path: String,
    #[serde(default)]
    pub r#type: PathMatchType,
}

/// Backend protocol for upstream connections.
///
/// `HTTP` (default) uses HTTP/1.1. `GRPC` forces HTTP/2 with appropriate
/// stream concurrency and keepalive settings for gRPC backends.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[derive(Default)]
pub enum BackendProtocol {
    #[default]
    Http,
    Grpc,
    /// HTTP/2 cleartext (h2c) — used when Service has appProtocol: kubernetes.io/h2c
    H2c,
    /// WebSocket — used when Service has appProtocol: kubernetes.io/ws
    WebSocket,
}

#[cfg(test)]
pub fn default_true() -> bool {
    true
}

#[cfg(test)]
/// Equivalent of crd::UpstreamTls for the data plane.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamTls {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub verify_cert: bool,
    #[serde(default)]
    pub sni: Option<String>,
}

#[cfg(test)]
/// Equivalent of crd::HeaderMutation for the data plane.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderMutation {
    #[serde(default)]
    pub add: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub remove: Vec<String>,
    #[serde(default)]
    pub set: std::collections::BTreeMap<String, String>,
}

#[cfg(test)]
/// Equivalent of crd::ProxyRouteSpec for the data plane (used in test code).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRouteSpec {
    pub host: String,
    #[serde(default)]
    pub paths: Option<Vec<PathRule>>,
    pub service_name: String,
    pub port: u16,
    #[serde(default)]
    pub retries: Option<u32>,
    #[serde(default)]
    pub tls: Option<UpstreamTls>,
    /// Backend protocol. Defaults to HTTP (HTTP/1.1 upstream).
    /// Set to GRPC for gRPC backends (forces HTTP/2 with stream multiplexing).
    #[serde(default)]
    pub protocol: BackendProtocol,
    #[serde(default)]
    pub request_headers: Option<HeaderMutation>,
    #[serde(default)]
    pub response_headers: Option<HeaderMutation>,
}
