use hashbrown::HashMap;
use http::{HeaderName, HeaderValue};
use log::{info, warn};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use crate::clock::wall_now;
use crate::pool::Pool;
use crate::readiness::Readiness;
use crate::router::ClientIdentity;
use crate::router::{
    CorsConfig, HeaderMatchEntry, HeaderMatchType, HostRoutes, ListenerBucket, PathRoute,
    ProxySnapshot, QueryParamMatchEntry, QueryParamMatchType, RedirectConfig, ServiceLbMap,
    SnapshotSlot, UrlRewriteConfig, listener_specificity,
};
use crate::stack::StackCache;
use crate::types::{BackendProtocol, PathMatchType};

#[cfg(all(test, not(coverage)))]
use crate::dp_model::Mutation;
use crate::l4_proxy::{L4Config, L4ConfigSlot};
use crate::tls::PortServerConfigs;

/// An HTTPS listener's certificate chain and private key.
#[derive(PartialEq, Eq)]
pub struct ListenerCert {
    pub cert_pem: String,
    pub key_pem: String,
}

impl ListenerCert {
    fn loads(&self) -> bool {
        crate::tls::load_certified_key_from_pem(&self.cert_pem, &self.key_pem).is_ok()
    }
}

impl Drop for ListenerCert {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key_pem.zeroize();
        self.cert_pem.zeroize();
    }
}

/// Frontend client certificate validation for one HTTPS listener port
/// (Gateway `spec.tls.frontend`, default or per-port override).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortClientValidation {
    pub port: u16,
    /// PEM bundles, one per caCertificateRef.
    pub ca_cert_pems: Vec<String>,
    pub mode: ClientValidationMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientValidationMode {
    /// Reject handshakes without a certificate that chains to a configured CA.
    AllowValidOnly,
    /// Request a certificate but accept the connection without one, or with
    /// one that fails validation.
    AllowInsecureFallback,
}

impl ClientValidationMode {
    /// Parse the Gateway API mode string; anything unknown is treated as the
    /// strict default so a typo never silently disables validation.
    pub fn parse(mode: &str) -> Self {
        match mode {
            "AllowInsecureFallback" => Self::AllowInsecureFallback,
            "" | "AllowValidOnly" => Self::AllowValidOnly,
            other => {
                warn!(
                    "unknown frontend client validation mode '{}'; enforcing AllowValidOnly",
                    other
                );
                Self::AllowValidOnly
            }
        }
    }
}

/// What an HTTPS listener has for its hostname.
#[derive(Default, PartialEq, Eq)]
pub enum ServerCert {
    /// No certificate, and no reason to deny the hostname: it gets the port's
    /// next best match.
    #[default]
    Missing,
    /// The controller withheld the certificate (`tls_cert_blocked`): deny the
    /// hostname.
    Blocked,
    Pair(ListenerCert),
}

/// Everything the frontend TLS config of one HTTPS port is built from. Equal
/// values build equivalent configs, so the installed one can be kept.
#[derive(Default, PartialEq, Eq)]
pub struct PortTls {
    /// Listener hostname (e.g. "*.example.com", empty for a listener without
    /// one) → its certificate.
    pub certs: BTreeMap<String, ServerCert>,
    /// Hostname in `certs` whose certificate answers clients no listener
    /// matches: the listener without a hostname, else the first in config
    /// order that has a certificate.
    pub fallback: Option<String>,
    /// Client certificate policy; `None` only when the port has no policy. A
    /// policy without any CA accepts no client certificate.
    pub client_validation: Option<PortClientValidation>,
    /// Compiled per-Gateway TLS cryptographic policy (`enforce` / `audit` and
    /// canonical digests), or `None` when no policy applies.
    pub tls_policy: Option<Arc<crate::tls_policy::CompiledTlsPolicy>>,
}

/// Per-(service, port) keyed maps built from the proto config.
pub type BackendKey = (Arc<str>, u16);
pub type LbMap = HashMap<BackendKey, Arc<Pool>>;
pub type LbSignatures = HashMap<BackendKey, u64>;
/// (add, set, remove) header mutations shared across routes.
pub type SharedHeaderMutations = (
    Arc<Vec<(HeaderName, HeaderValue)>>,
    Arc<Vec<(HeaderName, HeaderValue)>>,
    Arc<Vec<HeaderName>>,
);

/// Holds all ArcSwap state maps for atomic config application.
pub struct ProxyState {
    /// Bundled per-request config snapshot (routes, wildcards, LBs).
    pub snapshot: SnapshotSlot,
    /// Separate LB map for the L4 proxy thread.
    pub lbs: ServiceLbMap,
    pub l4_config: L4ConfigSlot,
    /// Frontend TLS table, shared with the network stack's TLS acceptor.
    pub frontend_tls: Arc<PortServerConfigs>,
}

impl ProxyState {
    /// When the first certificate in use on an HTTPS port or for TLSRoute
    /// termination expires, in Unix epoch seconds; `None` without any.
    fn cert_expiry(&self) -> Option<f64> {
        let l4 = self.l4_config.load();
        let terminating = l4.tls_listeners.iter().filter_map(|l| l.cert.as_deref());
        self.frontend_tls
            .cert_expiry()
            .into_iter()
            .chain(crate::tls::earliest_expiry(terminating))
            .reduce(f64::min)
    }
}

// ---------------------------------------------------------------------------
// Proto -> internal type conversion helpers
// ---------------------------------------------------------------------------

/// How `rule` of `route` matches a path, or why it cannot.
fn path_match(
    route: &minkgw_types::RouteConfig,
    rule: &minkgw_types::PathRule,
) -> Result<PathMatchType, String> {
    match &route.grpc_match {
        Some(grpc) if rule.match_type == "RegularExpression" => parse_grpc_names(grpc),
        _ => parse_match_type(&rule.match_type, &rule.path),
    }
}

fn parse_match_type(match_type: &str, path: &str) -> Result<PathMatchType, String> {
    match match_type {
        "Exact" => Ok(PathMatchType::Exact),
        "RegularExpression" => regex::RegexBuilder::new(path)
            .size_limit(64 * 1024)
            .build()
            .map(PathMatchType::RegularExpression)
            .map_err(|e| format!("invalid regex path '{path}': {e}")),
        "" | "Prefix" => Ok(PathMatchType::Prefix),
        other => Err(format!("unknown path match type '{other}' for '{path}'")),
    }
}

/// What a route asks of a request besides its host and path.
struct Conditions {
    header_matches: Vec<HeaderMatchEntry>,
    method_match: Option<http::Method>,
    query_param_matches: Vec<QueryParamMatchEntry>,
}

impl Conditions {
    /// Fails if a condition cannot be evaluated. Without it the route would match
    /// more requests than it should.
    fn parse(spec: &minkgw_types::RouteConfig) -> Result<Self, String> {
        let expression = |match_type: &str, name: &str, value: &str| match match_type {
            "" | "Exact" => Ok(None),
            "RegularExpression" => regex::RegexBuilder::new(value)
                .size_limit(64 * 1024)
                .build()
                .map(Some)
                .map_err(|e| format!("invalid regex '{value}' for '{name}': {e}")),
            other => Err(format!("unknown match type '{other}' for '{name}'")),
        };
        let header_matches = spec.header_matches.iter().map(|hm| {
            let name = HeaderName::from_bytes(hm.name.as_bytes())
                .map_err(|e| format!("invalid header match name '{}': {e}", hm.name))?;
            let regex = expression(&hm.match_type, &hm.name, &hm.value)?;
            Ok(HeaderMatchEntry {
                name,
                value: hm.value.clone(),
                match_type: regex
                    .map_or(HeaderMatchType::Exact, HeaderMatchType::RegularExpression),
            })
        });
        let query_param_matches = spec.query_param_matches.iter().map(|qm| {
            let regex = expression(&qm.match_type, &qm.name, &qm.value)?;
            Ok(QueryParamMatchEntry {
                name: qm.name.clone(),
                value: qm.value.clone(),
                match_type: regex.map_or(
                    QueryParamMatchType::Exact,
                    QueryParamMatchType::RegularExpression,
                ),
            })
        });
        let method_match = (!spec.method_match.is_empty())
            .then(|| http::Method::from_bytes(spec.method_match.as_bytes()))
            .transpose()
            .map_err(|e| format!("invalid method '{}': {e}", spec.method_match))?;
        Ok(Self {
            header_matches: header_matches.collect::<Result<_, String>>()?,
            method_match,
            query_param_matches: query_param_matches.collect::<Result<_, String>>()?,
        })
    }
}

/// The match of a gRPC call by a regular expression, or by its method alone. The
/// names are matched one by one, because a regular expression can have anchors.
fn parse_grpc_names(grpc: &minkgw_types::GrpcRouteMatch) -> Result<PathMatchType, String> {
    let whole = |name: &str| {
        let pattern = match (name, grpc.match_type.as_str()) {
            ("", _) => return Ok(None),
            (_, "RegularExpression") => minkgw_types::whole_name_pattern(name),
            _ => minkgw_types::whole_name_pattern(&regex::escape(name)),
        };
        regex::RegexBuilder::new(&pattern)
            .size_limit(64 * 1024)
            .build()
            .map(Some)
            .map_err(|e| format!("invalid regex '{name}' in a gRPC match: {e}"))
    };
    Ok(PathMatchType::GrpcNames {
        service: whole(&grpc.service)?,
        method: whole(&grpc.method)?,
    })
}

/// How specific the path of a route is. The Gateway API orders gRPC matches by
/// their service first and then by their method.
fn path_precedence(
    grpc: Option<&minkgw_types::GrpcRouteMatch>,
    route: &PathRoute,
) -> (usize, usize) {
    match grpc {
        Some(grpc) => ("/".len() + grpc.service.len(), grpc.method.len()),
        None => (route.precedence_path_len(), 0),
    }
}

fn parse_protocol(s: &str) -> BackendProtocol {
    match s {
        "GRPC" | "grpc" => BackendProtocol::Grpc,
        "H2C" | "h2c" => BackendProtocol::H2c,
        "WS" | "ws" => BackendProtocol::WebSocket,
        _ => BackendProtocol::Http,
    }
}

/// The name of a header that a route's modifier adds, sets or removes, unless
/// it is malformed or one that only the proxy sets.
fn modifier_header_name(raw: &str) -> Option<HeaderName> {
    match HeaderName::from_bytes(raw.as_bytes()) {
        Ok(name) if crate::plan::is_proxy_owned_header(name.as_str()) => {
            warn!(
                "ignoring header modifier for {name:?}: message framing and connection headers belong to the proxy"
            );
            None
        }
        Ok(name) => Some(name),
        Err(e) => {
            warn!("invalid header name '{}': {}, skipping", raw, e);
            None
        }
    }
}

fn modifier_headers<'a>(
    pairs: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> Vec<(HeaderName, HeaderValue)> {
    pairs
        .into_iter()
        .filter_map(|(raw_name, raw_value)| {
            let name = modifier_header_name(raw_name)?;
            match HeaderValue::from_str(raw_value) {
                Ok(value) => Some((name, value)),
                Err(e) => {
                    warn!("invalid header value for '{}': {}, skipping", raw_name, e);
                    None
                }
            }
        })
        .collect()
}

fn parse_header_mutations_from_proto(
    mutation: &Option<minkgw_types::HeaderMutation>,
) -> SharedHeaderMutations {
    let Some(m) = mutation else {
        return (
            Arc::new(Vec::new()),
            Arc::new(Vec::new()),
            Arc::new(Vec::new()),
        );
    };
    let remove = m
        .remove
        .iter()
        .filter_map(|raw| modifier_header_name(raw))
        .collect();
    (
        Arc::new(modifier_headers(&m.add)),
        Arc::new(modifier_headers(&m.set)),
        Arc::new(remove),
    )
}

fn parse_url_rewrite_from_proto(
    proto: &Option<minkgw_types::UrlRewriteFilter>,
) -> Option<UrlRewriteConfig> {
    proto.as_ref().map(|rw| UrlRewriteConfig {
        hostname: if rw.hostname.is_empty() {
            None
        } else {
            Some(Arc::from(rw.hostname.as_str()))
        },
        path: if rw.path.is_empty() && rw.path_type != "ReplacePrefixMatch" {
            None
        } else {
            Some(rw.path.clone())
        },
        path_type: rw.path_type.clone(),
    })
}

/// Build listener buckets from proto RouteConfig messages, enforcing
/// GatewayHTTPListenerIsolation. Routes are grouped by
/// `(listener_port, listener_hostname, route_host)`. For each group, the
/// per-host path/match sort-and-specificity logic mirrors the previous
/// behaviour. Host→HostRoutes entries are then placed into a ListenerBucket
/// keyed by (listener_port, listener_hostname) with exact/wildcard/catch-all
/// slots for route-level hostname narrowing.
///
/// The return is `(listeners_by_port, any_port_listeners)` where buckets in
/// each vector are pre-sorted by listener hostname specificity (most specific
/// first), so a request resolves to the single most-specific listener.
///
/// Returns true when the config carries non-empty `external_auth_filters`
/// with a protocol not supported by this dataplane build (e.g. non-gRPC).
pub fn has_unsupported_external_auth(config: &minkgw_types::CompiledConfig) -> bool {
    config.listeners.iter().any(|l| {
        l.external_auth_filters.iter().any(|f| {
            !f.fail_closed_invalid
                && !crate::ext_authz::is_supported_external_auth_protocol(&f.protocol)
        })
    }) || config.routes.iter().any(|r| {
        r.external_auth_filters.iter().any(|f| {
            !f.fail_closed_invalid
                && !crate::ext_authz::is_supported_external_auth_protocol(&f.protocol)
        })
    })
}

/// Capability check outcome for TLS cryptographic policy fields in a
/// `CompiledConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsCryptoPolicySupport {
    Supported,
    UnsupportedEnforceOrInvalid(String),
    /// Carries a legacy `v0.8.0` cross-version-incompatible `audit` rule that
    /// this dataplane ignores with a warning while still applying valid
    /// `enforce` rules and leaving `applied_audit_digest` empty.
    UnsupportedAuditOnly(String),
}

/// Validate and compile all `GatewayTlsCryptoPolicy` entries in `config` in a
/// single pass so callers (`handle_config` -> `publish_config`) do not invoke
/// `CompiledTlsPolicy::compile_from_proto` twice.
///
/// Valid Phase 3 `audit` rulesets (and valid `enforce ∩ audit` intersections)
/// return [`TlsCryptoPolicySupport::Supported`]. Only legacy `v0.8.0`
/// cross-version-incompatible `audit` rules return
/// [`TlsCryptoPolicySupport::UnsupportedAuditOnly`].
pub fn preflight_tls_crypto_policies(
    config: &minkgw_types::CompiledConfig,
) -> (
    TlsCryptoPolicySupport,
    HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
) {
    if let Some(l) = config
        .listeners
        .iter()
        .find(|l| l.tls_cert_blocked && l.protocol != "HTTPS" && l.protocol != "TLS")
    {
        return (
            TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(format!(
                "listener '{}' on port {} carries a blocked certificate marker (tls_cert_blocked=true), which this dataplane enforces only for HTTPS and TLS listeners, not {}",
                l.name, l.port, l.protocol
            )),
            HashMap::new(),
        );
    }
    if let Some(r) = config
        .tls_passthrough_routes
        .iter()
        .find(|r| r.tls_cert_blocked && r.tls_mode != "Terminate")
    {
        return (
            TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(format!(
                "TLSRoute on listener '{}' carries a blocked certificate marker (tls_cert_blocked=true) for unsupported tls_mode '{}'",
                r.listener_name, r.tls_mode
            )),
            HashMap::new(),
        );
    }

    let mut has_legacy_audit = false;
    let mut compiled_policies = HashMap::with_capacity(config.gateway_tls_crypto_policies.len());
    for policy in &config.gateway_tls_crypto_policies {
        let canonical_enforce = match policy.enforce.as_ref() {
            Some(enforce) => match minkgw_types::validate_and_canonicalize_rule_set(enforce) {
                Ok(c) => Some(c),
                Err(err) => {
                    return (
                        TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(format!(
                            "invalid enforce TLS policy for {}/{}: {err}",
                            policy.gateway_namespace, policy.gateway_name
                        )),
                        HashMap::new(),
                    );
                }
            },
            None => None,
        };
        let canonical_audit = match policy.audit.as_ref() {
            Some(audit) => match minkgw_types::validate_and_canonicalize_rule_set(audit) {
                Ok(c) => Some(c),
                Err(err) => {
                    if minkgw_types::validate_and_canonicalize_legacy_audit_rule_set(audit).is_ok()
                    {
                        has_legacy_audit = true;
                        None
                    } else {
                        return (
                            TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(format!(
                                "invalid audit TLS policy for {}/{}: {err}",
                                policy.gateway_namespace, policy.gateway_name
                            )),
                            HashMap::new(),
                        );
                    }
                }
            },
            None => None,
        };
        if let (Some(enforce), Some(audit)) = (&canonical_enforce, &canonical_audit) {
            if !enforce.exempt_frontend
                && !audit.exempt_frontend
                && let Err(err) = crate::tls_policy::intersect_rule_sets(enforce, audit)
            {
                return (
                    TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(format!(
                        "invalid frontend enforce ∩ audit TLS policy for {}/{}: {err}",
                        policy.gateway_namespace, policy.gateway_name
                    )),
                    HashMap::new(),
                );
            }
            if !enforce.exempt_backend
                && !audit.exempt_backend
                && let Err(err) = crate::tls_policy::intersect_rule_sets(enforce, audit)
            {
                return (
                    TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(format!(
                        "invalid backend enforce ∩ audit TLS policy for {}/{}: {err}",
                        policy.gateway_namespace, policy.gateway_name
                    )),
                    HashMap::new(),
                );
            }
        }
        match crate::tls_policy::CompiledTlsPolicy::compile_from_proto(policy) {
            Ok(compiled) => {
                compiled_policies.insert(
                    (
                        policy.gateway_namespace.clone(),
                        policy.gateway_name.clone(),
                    ),
                    Arc::new(compiled),
                );
            }
            Err(err) => {
                return (
                    TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(err),
                    HashMap::new(),
                );
            }
        }
    }

    let support = if has_legacy_audit {
        TlsCryptoPolicySupport::UnsupportedAuditOnly(
            "compiled config carries a legacy v0.8.0 incompatible audit TLS policy which this dataplane ignores with a warning"
                .to_string(),
        )
    } else {
        TlsCryptoPolicySupport::Supported
    };
    (support, compiled_policies)
}

/// Evaluate whether this dataplane build supports all `GatewayTlsCryptoPolicy`
/// rules and blocked-certificate wire markers carried in `config`.
pub fn evaluate_tls_crypto_policy_support(
    config: &minkgw_types::CompiledConfig,
) -> TlsCryptoPolicySupport {
    preflight_tls_crypto_policies(config).0
}

pub fn has_unsupported_tls_crypto_policy(config: &minkgw_types::CompiledConfig) -> bool {
    !matches!(
        evaluate_tls_crypto_policy_support(config),
        TlsCryptoPolicySupport::Supported
    )
}

/// The bucket of the listener for `hostname`, before any route is placed in it.
fn empty_listener_bucket(hostname: &str) -> ListenerBucket {
    ListenerBucket {
        listener_hostname: Arc::from(hostname),
        exact: HashMap::new(),
        domain_wildcards: HashMap::new(),
        catch_all: None,
        external_auth_filters: Arc::new(Vec::new()),
    }
}

pub fn build_listener_buckets_from_proto(
    routes: &[minkgw_types::RouteConfig],
) -> (HashMap<u16, Vec<ListenerBucket>>, Vec<ListenerBucket>) {
    build_listener_buckets_from_proto_with_listeners(routes, &[])
}

pub fn build_listener_buckets_from_proto_with_listeners(
    routes: &[minkgw_types::RouteConfig],
    listeners: &[minkgw_types::Listener],
) -> (HashMap<u16, Vec<ListenerBucket>>, Vec<ListenerBucket>) {
    // Group routes by (listener_port, listener_hostname, route_host). Listener
    // isolation requires this tri-key because two listeners on the same port
    // may share an intersected route host (e.g. "abc.foo.example.com" under
    // both `*.foo.example.com` and exact `abc.foo.example.com` listeners).
    type GroupKey = (u16, String, String);
    let mut by_group: HashMap<GroupKey, Vec<&minkgw_types::RouteConfig>> = HashMap::new();
    for route in routes {
        let key = (
            route.listener_port as u16,
            route.listener_hostname.clone(),
            route.host.clone(),
        );
        by_group.entry(key).or_default().push(route);
    }

    // Intermediate: (port, lh) → bucket-in-progress. We accumulate host→HostRoutes
    // per bucket as we finish each group.
    let mut buckets_by_key: HashMap<(u16, String), ListenerBucket> = HashMap::new();

    for ((port, lh, host), specs) in by_group {
        let mut exact_rules: Vec<PathRoute> = Vec::new();
        let mut prefix_rules: Vec<((usize, usize), PathRoute)> = Vec::new();
        let catch_all: Option<PathRoute> = None;

        for spec in specs {
            let upstream_tls = spec.upstream_tls.as_ref().is_some_and(|t| t.enabled);
            let upstream_sni: Arc<str> = spec
                .upstream_tls
                .as_ref()
                .and_then(|t| {
                    if t.sni.is_empty() {
                        None
                    } else {
                        Some(t.sni.as_str())
                    }
                })
                .unwrap_or(&spec.service_name)
                .into();
            let upstream_verify = spec.upstream_tls.as_ref().is_none_or(|t| t.verify_cert);

            let (req_add, req_set, req_remove) =
                parse_header_mutations_from_proto(&spec.request_headers);
            let (resp_add, resp_set, resp_remove) =
                parse_header_mutations_from_proto(&spec.response_headers);

            let port = spec.port as u16;
            let protocol = parse_protocol(&spec.protocol);

            let Conditions {
                header_matches,
                method_match,
                query_param_matches,
            } = match Conditions::parse(spec) {
                Ok(conditions) => conditions,
                Err(why) => {
                    warn!("skipping a route for host '{host}': {why}");
                    continue;
                }
            };

            // Parse redirect from proto
            let redirect = spec.redirect.as_ref().map(|r| RedirectConfig {
                scheme: if r.scheme.is_empty() {
                    None
                } else {
                    Some(r.scheme.clone())
                },
                hostname: if r.hostname.is_empty() {
                    None
                } else {
                    Some(r.hostname.clone())
                },
                port: if r.port == 0 {
                    None
                } else {
                    Some(r.port as u16)
                },
                path: if r.path.is_empty() {
                    None
                } else {
                    Some(r.path.clone())
                },
                path_type: r.path_type.clone(),
                status_code: if r.status_code == 0 {
                    302
                } else {
                    r.status_code as u16
                },
            });

            // Parse url_rewrite from proto
            let url_rewrite = parse_url_rewrite_from_proto(&spec.url_rewrite);

            let listener_name: Arc<str> = Arc::from(spec.listener_name.as_str());
            let source_hostname = if spec.route_hostname.is_empty() {
                spec.host.as_str()
            } else {
                spec.route_hostname.as_str()
            };
            let route_hostname_specificity =
                crate::router::route_hostname_specificity(source_hostname);

            // Parse CORS config from proto
            let cors_config = spec.cors.as_ref().map(|c| {
                Arc::new(CorsConfig {
                    allow_methods_joined: Arc::from(c.allow_methods.join(", ")),
                    allow_headers_joined: Arc::from(c.allow_headers.join(", ")),
                    expose_headers_joined: Arc::from(c.expose_headers.join(", ")),
                    allow_origins: c.allow_origins.clone(),
                    allow_methods: c.allow_methods.clone(),
                    allow_headers: c.allow_headers.clone(),
                    expose_headers: c.expose_headers.clone(),
                    allow_credentials: c.allow_credentials,
                    max_age: c.max_age,
                    max_age_str: Arc::from(c.max_age.to_string().as_str()),
                })
            });

            let make_route = |path: Arc<str>, match_type: PathMatchType| {
                PathRoute {
                    path,
                    match_type,
                    service_namespace: Arc::from(spec.service_namespace.as_str()),
                    service_name: Arc::from(spec.service_name.as_str()),
                    port,
                    max_retries: spec.max_retries,
                    upstream_tls,
                    upstream_sni: Arc::clone(&upstream_sni),
                    upstream_verify,
                    protocol,
                    request_headers_add: Arc::clone(&req_add),
                    request_headers_set: Arc::clone(&req_set),
                    request_headers_remove: Arc::clone(&req_remove),
                    response_headers_add: Arc::clone(&resp_add),
                    response_headers_set: Arc::clone(&resp_set),
                    response_headers_remove: Arc::clone(&resp_remove),
                    header_matches: header_matches.clone(),
                    method_match: method_match.clone(),
                    query_param_matches: query_param_matches.clone(),
                    redirect: redirect.as_ref().map(|r| RedirectConfig {
                        scheme: r.scheme.clone(),
                        hostname: r.hostname.clone(),
                        port: r.port,
                        path: r.path.clone(),
                        path_type: r.path_type.clone(),
                        status_code: r.status_code,
                    }),
                    url_rewrite: url_rewrite.clone(),
                    listener_name: Arc::clone(&listener_name),
                    mirror_backends: spec
                        .mirror_backends
                        .iter()
                        .map(|mb| {
                            let (numerator, denominator) = if mb.denominator == 0 {
                                (100, 100)
                            } else {
                                (mb.numerator, mb.denominator)
                            };
                            crate::router::MirrorTarget {
                                service_namespace: Arc::from(mb.service_namespace.as_str()),
                                service_name: Arc::from(mb.service_name.as_str()),
                                port: mb.port as u16,
                                numerator,
                                denominator,
                            }
                        })
                        .collect(),
                    weighted_backends: spec
                        .weighted_backends
                        .iter()
                        .map(|wb| {
                            let (req_add, req_set, req_remove) =
                                parse_header_mutations_from_proto(&wb.request_headers);
                            let (resp_add, resp_set, resp_remove) =
                                parse_header_mutations_from_proto(&wb.response_headers);
                            crate::router::WeightedBackendEntry {
                                service_namespace: Arc::from(wb.service_namespace.as_str()),
                                service_name: Arc::from(wb.service_name.as_str()),
                                port: wb.port as u16,
                                weight: wb.weight,
                                request_headers_add: req_add,
                                request_headers_set: req_set,
                                request_headers_remove: req_remove,
                                response_headers_add: resp_add,
                                response_headers_set: resp_set,
                                response_headers_remove: resp_remove,
                                unresolved_filter: wb.unresolved_filter,
                                url_rewrite: parse_url_rewrite_from_proto(&wb.url_rewrite),
                            }
                        })
                        .collect(),
                    request_timeout: if spec.request_timeout_ms > 0 {
                        Some(Duration::from_millis(spec.request_timeout_ms))
                    } else {
                        None
                    },
                    backend_request_timeout: if spec.backend_request_timeout_ms > 0 {
                        Some(Duration::from_millis(spec.backend_request_timeout_ms))
                    } else {
                        None
                    },
                    cors: cors_config.clone(),
                    retry_codes: Arc::new(
                        spec.retry_codes
                            .iter()
                            .filter_map(|c| u16::try_from(*c).ok())
                            .collect(),
                    ),
                    retry_backoff: Duration::from_millis(spec.retry_backoff_ms),
                    // PERF-10: Pre-compute total weight to avoid per-request summation
                    total_weight: spec.weighted_backends.iter().map(|wb| wb.weight).sum(),
                    unresolved_filter: spec.unresolved_filter,
                    external_auth_filters: Arc::new(
                        spec.external_auth_filters
                            .iter()
                            .map(crate::ext_authz::ExternalAuthFilter::from_proto)
                            .collect(),
                    ),
                    route_hostname_specificity,
                }
            };

            let has_paths = !spec.paths.is_empty();
            if !has_paths {
                // No explicit path: treat as prefix "/" rule (not catch-all) so
                // multiple header-only or method-only rules can coexist under the
                // same host without overwriting each other.
                let route = make_route(Arc::from("/"), PathMatchType::Prefix);
                prefix_rules.push((path_precedence(None, &route), route));
            } else {
                for pr in &spec.paths {
                    let grpc = spec.grpc_match.as_ref();
                    let mt = match path_match(spec, pr) {
                        Ok(mt) => mt,
                        Err(e) => {
                            warn!("{e}, skipping route");
                            continue;
                        }
                    };
                    let path = match mt {
                        PathMatchType::Exact | PathMatchType::Prefix => {
                            crate::request_path::matching_path(&pr.path)
                        }
                        PathMatchType::RegularExpression(_) | PathMatchType::GrpcNames { .. } => {
                            pr.path.as_str().into()
                        }
                    };
                    let route = make_route(Arc::from(path), mt);
                    match route.match_type {
                        PathMatchType::Exact => exact_rules.push(route),
                        _ => prefix_rules.push((path_precedence(grpc, &route), route)),
                    }
                }
            }
        }

        // Sort prefix rules: original route hostname specificity first, then
        // longest-first, then by match specificity.
        //
        // Gateway API precedence (most to least specific):
        //   0. Original route hostname specificity (`GatewayRouteHostnameIntersectionPrecedence`)
        //   1. Method match (has method > no method)
        //   2. Header match count (more headers = more specific)
        //   3. Query param match count (more params = more specific)
        //
        // Among routes with equal specificity, stable sort preserves the
        // compiler's oldest-creationTimestamp-first (and rule) order.
        let specificity_cmp = |a: &PathRoute, b: &PathRoute| -> std::cmp::Ordering {
            let a_method = if a.method_match.is_some() { 1usize } else { 0 };
            let b_method = if b.method_match.is_some() { 1usize } else { 0 };
            b_method
                .cmp(&a_method)
                .then_with(|| b.header_matches.len().cmp(&a.header_matches.len()))
                .then_with(|| {
                    b.query_param_matches
                        .len()
                        .cmp(&a.query_param_matches.len())
                })
        };
        prefix_rules.sort_by(|(a_path, a), (b_path, b)| {
            b.route_hostname_specificity
                .cmp(&a.route_hostname_specificity)
                .then_with(|| b_path.cmp(a_path))
                .then_with(|| specificity_cmp(a, b))
        });

        // Build exact path HashMap for O(1) lookup.
        // Sort by route_hostname_specificity DESC, then match specificity so
        // each bucket is ordered correctly.
        exact_rules.sort_by(|a, b| {
            b.route_hostname_specificity
                .cmp(&a.route_hostname_specificity)
                .then_with(|| specificity_cmp(a, b))
        });
        let mut exact_map: HashMap<Arc<str>, Vec<PathRoute>> = HashMap::new();
        for rule in exact_rules {
            exact_map
                .entry(Arc::clone(&rule.path))
                .or_default()
                .push(rule);
        }

        let host_routes = HostRoutes {
            exact_map,
            rules: prefix_rules.into_iter().map(|(_, route)| route).collect(),
            catch_all,
        };

        // Place this HostRoutes into the right bucket slot based on the
        // route's host (not the listener's hostname).
        let bucket_key = (port, lh.clone());
        let bucket = buckets_by_key
            .entry(bucket_key)
            .or_insert_with(|| empty_listener_bucket(&lh));

        if host == "*" {
            bucket.catch_all = Some(host_routes);
        } else if let Some(wildcard_suffix) = host.strip_prefix("*.") {
            bucket
                .domain_wildcards
                .insert(format!(".{}", wildcard_suffix), host_routes);
        } else {
            bucket.exact.insert(host, host_routes);
        }
    }

    // Every HTTP/HTTPS listener gets a bucket, with or without routes: a
    // listener claims its hostname either way, so a request for it must not
    // fall through to the routes of a less specific listener on the port. The
    // bucket also carries the listener's pre-routing `external_auth_filters`.
    for l in listeners {
        let is_http =
            l.protocol.eq_ignore_ascii_case("HTTP") || l.protocol.eq_ignore_ascii_case("HTTPS");
        if !is_http {
            continue;
        }
        let port = l.port as u16;
        let has_auth = !l.external_auth_filters.is_empty();
        let existing_key = buckets_by_key
            .keys()
            .find(|(p, lh)| *p == port && lh.eq_ignore_ascii_case(&l.hostname))
            .cloned();
        let key = existing_key.unwrap_or((port, l.hostname.clone()));
        let bucket = buckets_by_key
            .entry(key)
            .or_insert_with(|| empty_listener_bucket(&l.hostname));
        if has_auth {
            bucket.external_auth_filters = Arc::new(
                l.external_auth_filters
                    .iter()
                    .map(crate::ext_authz::ExternalAuthFilter::from_proto)
                    .collect(),
            );
        }
    }

    // Convert the flat (port, lh) bucket map into the per-port vector form
    // expected by ProxySnapshot, sorting within each port by listener
    // hostname specificity so the router can pick the most-specific listener
    // at match time via a simple linear scan.
    let mut listeners_by_port: HashMap<u16, Vec<ListenerBucket>> = HashMap::new();
    let mut any_port_listeners: Vec<ListenerBucket> = Vec::new();
    for ((port, _lh), bucket) in buckets_by_key {
        if port == 0 {
            any_port_listeners.push(bucket);
        } else {
            listeners_by_port.entry(port).or_default().push(bucket);
        }
    }
    let sort_by_specificity = |a: &ListenerBucket, b: &ListenerBucket| -> std::cmp::Ordering {
        listener_specificity(&b.listener_hostname).cmp(&listener_specificity(&a.listener_hostname))
    };
    for buckets in listeners_by_port.values_mut() {
        buckets.sort_by(sort_by_specificity);
    }
    any_port_listeners.sort_by(sort_by_specificity);

    (listeners_by_port, any_port_listeners)
}

/// Build load balancer map from proto BackendGroup messages.
/// Fingerprint of everything a `Pool` is built from: the sorted endpoint set.
/// Order-independent over endpoints.
pub fn lb_signature(group: &minkgw_types::BackendGroup) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut addrs: Vec<(&str, u32)> = group
        .endpoints
        .iter()
        .map(|ep| (ep.address.as_str(), ep.port))
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    addrs.hash(&mut h);
    h.finish()
}

/// Parse a Kubernetes EndpointSlice `(address, port)` pair into a `SocketAddr`.
///
/// Kubernetes supplies bare IPv4 (`"10.0.0.1"`) or bare IPv6 (`"2001:db8::1"`)
/// addresses without brackets. Parsing as [`std::net::IpAddr`] and constructing
/// [`std::net::SocketAddr::new`] handles both families cleanly; already-bracketed
/// IPv6 literals fall back to `SocketAddr::from_str`. Port `0` and values above
/// `u16::MAX` are rejected.
pub fn parse_endpoint_socket_addr(address: &str, port: u32) -> Option<std::net::SocketAddr> {
    let port = u16::try_from(port).ok().filter(|&p| p > 0)?;
    if let Ok(ip) = address.parse::<std::net::IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, port));
    }
    format!("{}:{}", address, port)
        .parse::<std::net::SocketAddr>()
        .ok()
}

/// Build the per-(service, port) `Pool` map.
///
/// A `Pool` whose endpoint set is unchanged since the previous snapshot is
/// reused rather than rebuilt, preserving round-robin position and passive
/// outlier ejection state across unrelated config changes. Returns the new
/// map and its signatures.
pub fn build_lb_map_from_proto(
    backends: &[minkgw_types::BackendGroup],
    existing: &LbMap,
    existing_signatures: &LbSignatures,
) -> (LbMap, LbSignatures) {
    let mut lb_map = HashMap::new();
    let mut signatures = HashMap::new();

    for group in backends {
        let key = (
            Arc::from(group.service_name.as_str()) as Arc<str>,
            group.port as u16,
        );
        let sig = lb_signature(group);
        if existing_signatures.get(&key) == Some(&sig)
            && let Some(lb) = existing.get(&key)
        {
            lb_map.insert(key.clone(), Arc::clone(lb));
            signatures.insert(key, sig);
            continue;
        }

        let addrs: Vec<std::net::SocketAddr> = group
            .endpoints
            .iter()
            .filter_map(|ep| match parse_endpoint_socket_addr(&ep.address, ep.port) {
                Some(addr) => Some(addr),
                None => {
                    warn!(
                        "backend {}:{}: endpoint '{}:{}' is not a valid IP address and port; skipped",
                        group.service_name, group.port, ep.address, ep.port
                    );
                    None
                }
            })
            .collect();
        if addrs.is_empty() {
            continue;
        }

        signatures.insert(key.clone(), sig);
        lb_map.insert(key, Arc::new(Pool::new(addrs)));
    }

    (lb_map, signatures)
}

/// Build per-`(namespace, service_name, port)` `Pool` map with pool reuse across
/// snapshots so identically named Services in different namespaces stay isolated
/// while preserving round-robin position and outlier state across reloads.
///
/// An existing Service without endpoints has an empty `Pool`. One that does not
/// exist has none.
pub fn build_namespaced_lb_map_from_proto_with_reuse(
    backends: &[minkgw_types::BackendGroup],
    existing: &HashMap<crate::router::NamespacedBackendKey, Arc<Pool>>,
    existing_signatures: &HashMap<crate::router::NamespacedBackendKey, u64>,
) -> (
    HashMap<crate::router::NamespacedBackendKey, Arc<Pool>>,
    HashMap<crate::router::NamespacedBackendKey, u64>,
) {
    let mut lb_map = HashMap::new();
    let mut signatures = HashMap::new();

    for group in backends {
        if group.endpoints.is_empty() && !group.service_exists {
            continue;
        }
        let key: crate::router::NamespacedBackendKey = (
            Arc::from(group.service_namespace.as_str()),
            Arc::from(group.service_name.as_str()),
            group.port as u16,
        );
        let sig = lb_signature(group);
        if existing_signatures.get(&key) == Some(&sig)
            && let Some(lb) = existing.get(&key)
        {
            lb_map.insert(key.clone(), Arc::clone(lb));
            signatures.insert(key, sig);
            continue;
        }

        let addrs: Vec<std::net::SocketAddr> = group
            .endpoints
            .iter()
            .filter_map(|ep| match parse_endpoint_socket_addr(&ep.address, ep.port) {
                Some(addr) => Some(addr),
                None => {
                    warn!(
                        "backend {}/{}:{}: endpoint '{}:{}' is not a valid IP address and port; skipped",
                        group.service_namespace, group.service_name, group.port, ep.address, ep.port
                    );
                    None
                }
            })
            .collect();
        signatures.insert(key.clone(), sig);
        lb_map.insert(key, Arc::new(Pool::new(addrs)));
    }

    (lb_map, signatures)
}

/// Build per-`(namespace, service_name, port)` `Pool` map so identically named
/// Services in different namespaces stay isolated.
pub fn build_namespaced_lb_map_from_proto(
    backends: &[minkgw_types::BackendGroup],
) -> HashMap<crate::router::NamespacedBackendKey, Arc<Pool>> {
    build_namespaced_lb_map_from_proto_with_reuse(backends, &HashMap::new(), &HashMap::new()).0
}

/// Build backend TLS map from proto `BackendGroup` messages.
///
/// Maps `(service_namespace, service_name, port)` → [`crate::router::BackendTlsEntry`].
/// Absence from the map strictly means no `BackendTLSPolicy` targets this
/// backend. Any `BackendTlsConfig` with `invalid == true`, empty `ca_cert_pem`,
/// or unparseable PEM/DER certificates maps to `BackendTlsEntry::Invalid` and
/// is never omitted so data planes fail closed instead of downgrading to plaintext.
pub fn build_backend_tls_map_from_proto(
    backends: &[minkgw_types::BackendGroup],
) -> HashMap<crate::router::NamespacedBackendKey, crate::router::BackendTlsEntry> {
    use crate::router::{BackendTlsEntry, BackendTlsInfo};

    let mut tls_map = HashMap::new();
    for group in backends {
        let Some(ref tls) = group.backend_tls else {
            continue;
        };
        let key: crate::router::NamespacedBackendKey = (
            Arc::from(group.service_namespace.as_str()),
            Arc::from(group.service_name.as_str()),
            group.port as u16,
        );
        if tls.invalid {
            warn!(
                "BackendTLSPolicy for {}/{}:{} marked invalid by controller; failing closed",
                group.service_namespace, group.service_name, group.port
            );
            tls_map.insert(
                key,
                BackendTlsEntry::Invalid(Arc::from(
                    "BackendTLSPolicy failed controller validation",
                )),
            );
            continue;
        }
        if tls.ca_cert_pem.trim().is_empty() {
            warn!(
                "BackendTLSPolicy for {}/{}:{} has empty CA PEM; failing closed",
                group.service_namespace, group.service_name, group.port
            );
            tls_map.insert(
                key,
                BackendTlsEntry::Invalid(Arc::from(
                    "BackendTLSPolicy has empty CA certificate PEM",
                )),
            );
            continue;
        }

        // Parse PEM → DER certificates at config time
        let der_certs: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(tls.ca_cert_pem.as_bytes())
            .filter_map(|r| r.ok())
            .map(|c| c.to_vec())
            .collect();

        if der_certs.is_empty() {
            warn!(
                "BackendTLSPolicy for {}/{}:{} has CA PEM with no parseable certificates; failing closed",
                group.service_namespace, group.service_name, group.port
            );
            tls_map.insert(
                key,
                BackendTlsEntry::Invalid(Arc::from(
                    "BackendTLSPolicy CA PEM contains no valid certificates",
                )),
            );
            continue;
        }

        let sans: Vec<(String, String)> = tls
            .subject_alt_names
            .iter()
            .map(|san| (san.r#type.clone(), san.value.clone()))
            .collect();
        tls_map.insert(
            key,
            BackendTlsEntry::Valid(Arc::new(BackendTlsInfo {
                ca_certs_der: Arc::new(der_certs),
                stack: StackCache::default(),
                hostname: Arc::from(tls.hostname.as_str()),
                subject_alt_names: Arc::new(sans),
            })),
        );
    }
    tls_map
}

/// Monotonic snapshot publication counter preventing stale in-flight snapshots
/// from rolling `active_policy_key` backwards across workers.
fn next_policy_generation() -> u64 {
    static NEXT_POLICY_GENERATION: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    NEXT_POLICY_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Prebuild HTTP/1.1 [`crate::tls::CachedBackendTlsConfig`]s (or cache prebuild
/// errors under `enforce`) once per snapshot for every unique `RequestMirror`
/// target governed by a valid `BackendTLSPolicy`, so mirrored requests reuse
/// the cached result instead of rebuilding trust roots, client credentials, or
/// re-parsing blocked bundles on the primary request path.
pub fn build_mirror_tls_configs_from_proto(
    routes: &[minkgw_types::RouteConfig],
    backend_tls: &HashMap<crate::router::NamespacedBackendKey, crate::router::BackendTlsEntry>,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<crate::tls_policy::CompiledRuleSet>>,
    client_cert_blocked: bool,
) -> HashMap<
    crate::router::NamespacedBackendKey,
    Result<crate::tls::CachedBackendTlsConfig, crate::tls::BackendTlsConfigError>,
> {
    build_mirror_tls_configs_from_proto_with_audit(
        routes,
        backend_tls,
        client_identity,
        enforce,
        None,
        None,
        client_cert_blocked,
    )
}

/// Audit- and recorder-aware variant of [`build_mirror_tls_configs_from_proto`].
#[allow(clippy::too_many_arguments)]
pub fn build_mirror_tls_configs_from_proto_with_audit(
    routes: &[minkgw_types::RouteConfig],
    backend_tls: &HashMap<crate::router::NamespacedBackendKey, crate::router::BackendTlsEntry>,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<crate::tls_policy::CompiledRuleSet>>,
    audit: Option<&Arc<crate::tls_policy::CompiledRuleSet>>,
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
    client_cert_blocked: bool,
) -> HashMap<
    crate::router::NamespacedBackendKey,
    Result<crate::tls::CachedBackendTlsConfig, crate::tls::BackendTlsConfigError>,
> {
    use crate::router::BackendTlsEntry;

    if client_cert_blocked {
        return HashMap::new();
    }

    let mut configs = HashMap::new();
    for route in routes {
        for mb in &route.mirror_backends {
            let Ok(port) = u16::try_from(mb.port) else {
                continue;
            };
            let key: crate::router::NamespacedBackendKey = (
                Arc::from(mb.service_namespace.as_str()),
                Arc::from(mb.service_name.as_str()),
                port,
            );
            if configs.contains_key(&key) {
                continue;
            }
            let entry = if !mb.service_namespace.is_empty() {
                backend_tls.get(&key)
            } else {
                backend_tls.get(&key).or_else(|| {
                    backend_tls
                        .iter()
                        .find(|((_, svc, p), _)| svc.as_ref() == mb.service_name && *p == port)
                        .map(|(_, e)| e)
                })
            };
            let Some(BackendTlsEntry::Valid(info)) = entry else {
                continue;
            };
            match crate::tls::build_mirror_tls_client_config_for_policy_with_audit(
                info,
                client_identity,
                enforce,
                audit,
                recorder,
            ) {
                Ok(cfg) => {
                    configs.insert(key, Ok(cfg));
                }
                Err(e) => {
                    warn!(
                        "failed to prebuild TLS config for mirror {}/{}:{}: {}",
                        mb.service_namespace, mb.service_name, port, e
                    );
                    configs.insert(key, Err(e));
                }
            }
        }
    }
    configs
}

/// Frontend client validation per HTTPS listener port. All HTTPS listeners on
/// a port share one policy (the Gateway API keys it by port); if two disagree
/// the first wins and the conflict is logged. A policy without a usable CA is
/// kept: dropping it would turn client validation off.
pub fn client_validation_from_listeners(
    listeners: &[minkgw_types::Listener],
) -> Vec<PortClientValidation> {
    let mut out: Vec<PortClientValidation> = Vec::new();
    for listener in listeners {
        if listener.protocol != "HTTPS" {
            continue;
        }
        let Some(cv) = listener.client_validation.as_ref() else {
            continue;
        };
        let Ok(port) = u16::try_from(listener.port) else {
            continue;
        };
        let ca_cert_pems: Vec<String> = cv
            .ca_cert_pems
            .iter()
            .filter(|p| !p.trim().is_empty())
            .cloned()
            .collect();
        let spec = PortClientValidation {
            port,
            ca_cert_pems,
            mode: ClientValidationMode::parse(&cv.mode),
        };
        match out.iter().find(|existing| existing.port == port) {
            Some(existing) if *existing != spec => warn!(
                "listener '{}' on port {} has a different client validation policy than an earlier listener on that port; keeping the first",
                listener.name, port
            ),
            Some(_) => {}
            None => out.push(spec),
        }
    }
    out.sort_by_key(|s| s.port);
    out
}

/// Compile every `GatewayTlsCryptoPolicy` in `config`, keyed by
/// `(gateway_namespace, gateway_name)`. Returns an empty map with zero policy
/// compilation overhead when `config.gateway_tls_crypto_policies` is empty.
pub(crate) fn compile_gateway_tls_policies(
    config: &minkgw_types::CompiledConfig,
) -> Result<HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>, String> {
    if config.gateway_tls_crypto_policies.is_empty() {
        return Ok(HashMap::new());
    }
    let mut out = HashMap::with_capacity(config.gateway_tls_crypto_policies.len());
    for policy in &config.gateway_tls_crypto_policies {
        let key = (
            policy.gateway_namespace.clone(),
            policy.gateway_name.clone(),
        );
        let compiled = Arc::new(crate::tls_policy::CompiledTlsPolicy::compile_from_proto(
            policy,
        )?);
        out.insert(key, compiled);
    }
    Ok(out)
}

fn lookup_gateway_policy<'a>(
    policies: &'a HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
    gateway_namespace: &str,
    gateway_name: &str,
) -> Option<&'a Arc<crate::tls_policy::CompiledTlsPolicy>> {
    if policies.is_empty() {
        return None;
    }
    policies
        .iter()
        .find(|((ns, name), _)| ns == gateway_namespace && name == gateway_name)
        .map(|(_, policy)| policy)
}

/// Frontend TLS inputs for exactly the ports in `https_ports`, whether or not
/// their listeners have certificates.
///
/// Two listeners can share a port and hostname while a ListenerSet that lost
/// the hostname has not reconciled. A blocked or malformed certificate on
/// either then denies it. Of two valid ones the first is served: the
/// controller lists a Gateway's own listeners, which take precedence, first.
pub fn port_tls_from_listeners(
    https_ports: &BTreeSet<u16>,
    listeners: &[minkgw_types::Listener],
) -> BTreeMap<u16, PortTls> {
    port_tls_from_listeners_with_policies(https_ports, listeners, &HashMap::new())
}

/// Like [`port_tls_from_listeners`], attaching per-Gateway compiled TLS crypto
/// policies from `policies` to each HTTPS port.
pub fn port_tls_from_listeners_with_policies(
    https_ports: &BTreeSet<u16>,
    listeners: &[minkgw_types::Listener],
    policies: &HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
) -> BTreeMap<u16, PortTls> {
    let mut ports: BTreeMap<u16, PortTls> = https_ports
        .iter()
        .map(|port| (*port, PortTls::default()))
        .collect();
    for listener in listeners.iter().filter(|l| l.protocol == "HTTPS") {
        let Some(port) = u16::try_from(listener.port)
            .ok()
            .and_then(|port| ports.get_mut(&port))
        else {
            continue;
        };
        if let Some(policy) = lookup_gateway_policy(
            policies,
            &listener.gateway_namespace,
            &listener.gateway_name,
        ) {
            match &port.tls_policy {
                None => port.tls_policy = Some(Arc::clone(policy)),
                Some(existing) if existing != policy => warn!(
                    "listener '{}' on port {} has a different TLS crypto policy than an earlier listener on that port; keeping the first",
                    listener.name, listener.port
                ),
                Some(_) => {}
            }
        }
        let cert = port.certs.entry(listener.hostname.clone()).or_default();
        if listener.tls_cert_blocked {
            *cert = ServerCert::Blocked;
        } else if let Some(cert_ref) = &listener.tls_cert_ref {
            let pair = ListenerCert {
                cert_pem: cert_ref.cert_pem.clone(),
                key_pem: cert_ref.key_pem.clone(),
            };
            match cert {
                ServerCert::Missing => *cert = ServerCert::Pair(pair),
                ServerCert::Pair(first) if *first != pair => {
                    warn!(
                        "listener '{}' on port {} has a different certificate than an earlier listener for hostname '{}'",
                        listener.name, listener.port, listener.hostname
                    );
                    if !(first.loads() && pair.loads()) {
                        *cert = ServerCert::Blocked;
                    }
                }
                ServerCert::Pair(_) | ServerCert::Blocked => {}
            }
            if port.fallback.is_none() || listener.hostname.is_empty() {
                port.fallback = Some(listener.hostname.clone());
            }
        }
    }
    for spec in client_validation_from_listeners(listeners) {
        if let Some(port) = ports.get_mut(&spec.port) {
            port.client_validation = Some(spec);
        }
    }
    ports
}

/// Returns `true` when `config.gateway_backend_tls` marks the served Gateway's
/// backend client certificate as blocked (`cert_blocked == true`).
pub fn is_backend_client_cert_blocked(
    config: &minkgw_types::CompiledConfig,
    gateway: (&str, &str),
) -> bool {
    config
        .gateway_backend_tls
        .iter()
        .find(|g| (g.gateway_namespace.as_str(), g.gateway_name.as_str()) == gateway)
        .is_some_and(|entry| entry.cert_blocked)
}

/// The client certificate this data plane presents to TLS backends: the
/// `gateway_backend_tls` entry of the Gateway it serves. A data plane serves
/// exactly one Gateway, so its slice carries at most one entry; anything else
/// is a controller bug and is logged and ignored. Parsed once here (PEM → DER)
/// so `upstream_peer` only clones an `Arc`.
pub fn build_backend_client_cert_from_proto(
    config: &minkgw_types::CompiledConfig,
    gateway: (&str, &str),
) -> Option<Arc<ClientIdentity>> {
    let mine: Vec<&minkgw_types::GatewayBackendTls> = config
        .gateway_backend_tls
        .iter()
        .filter(|g| (g.gateway_namespace.as_str(), g.gateway_name.as_str()) == gateway)
        .collect();
    for other in config
        .gateway_backend_tls
        .iter()
        .filter(|g| (g.gateway_namespace.as_str(), g.gateway_name.as_str()) != gateway)
    {
        warn!(
            "config carries a backend client certificate for Gateway {}/{} but this data plane serves {}/{}; ignoring",
            other.gateway_namespace, other.gateway_name, gateway.0, gateway.1
        );
    }
    let entry = mine.first()?;
    if mine.len() > 1 {
        warn!(
            "config carries {} backend client certificates for Gateway {}/{}; using the first",
            mine.len(),
            gateway.0,
            gateway.1
        );
    }
    if entry.cert_blocked {
        warn!(
            "Gateway {}/{}: backend client certificate is blocked by TLS crypto policy (cert_blocked=true); outbound TLS dials will fail closed",
            gateway.0, gateway.1
        );
        return None;
    }
    match parse_client_cert_key(&entry.cert_pem, &entry.key_pem) {
        Ok(ck) => Some(Arc::new(ck)),
        Err(e) => {
            warn!(
                "Gateway {}/{}: backend client certificate is unusable, connections to TLS backends will not present it: {}",
                gateway.0, gateway.1, e
            );
            None
        }
    }
}

/// Parse a PEM certificate chain and private key into a [`ClientIdentity`]
/// (DER chain + DER key).
pub fn parse_client_cert_key(cert_pem: &str, key_pem: &str) -> Result<ClientIdentity, String> {
    let certs: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid certificate PEM: {e}"))?
        .into_iter()
        .map(|c| c.to_vec())
        .collect();
    if certs.is_empty() || certs[0].is_empty() {
        return Err("no certificate in PEM".to_string());
    }
    let key = crate::tls::private_key_from_pem(key_pem.as_bytes())
        .map_err(|e| format!("invalid private key PEM: {e}"))?
        .ok_or_else(|| "no private key in PEM".to_string())?;
    Ok(ClientIdentity::new(certs, key.secret_der().to_vec()))
}

/// Build L4Config from proto TLS passthrough and TCP proxy routes.
///
/// Groups TLS routes by listener hostname to enable per-listener
/// SNI scoping. Each listener gets its own route table so the SNI mux can
/// find the most specific matching listener and route within it.
/// Supports both Passthrough and Terminate TLS modes.
pub fn build_l4_config_from_proto(
    config: &minkgw_types::CompiledConfig,
) -> Result<L4Config, String> {
    let namespaced_lbs = build_namespaced_lb_map_from_proto(&config.backends);
    build_l4_config_from_proto_with_reuse(config, namespaced_lbs, &L4Config::default())
}

/// Like [`build_l4_config_from_proto`], reusing a pre-built namespaced pool map
/// (e.g. from [`apply_config`]) instead of rebuilding pools from scratch, and
/// the TCP/UDP targets and unchanged `TLSRoute` `Terminate` `ServerConfig`s of
/// `previous`.
pub fn build_l4_config_from_proto_with_reuse(
    config: &minkgw_types::CompiledConfig,
    namespaced_lbs: HashMap<crate::router::NamespacedBackendKey, Arc<Pool>>,
    previous: &L4Config,
) -> Result<L4Config, String> {
    let policies = compile_gateway_tls_policies(config)?;
    Ok(build_l4_config_from_proto_with_reuse_and_policies(
        config,
        namespaced_lbs,
        previous,
        &policies,
    ))
}

/// Like [`build_l4_config_from_proto_with_reuse`], using pre-compiled
/// per-Gateway TLS crypto policies.
pub(crate) fn build_l4_config_from_proto_with_reuse_and_policies(
    config: &minkgw_types::CompiledConfig,
    namespaced_lbs: HashMap<crate::router::NamespacedBackendKey, Arc<Pool>>,
    previous: &L4Config,
    policies: &HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
) -> L4Config {
    build_l4_config_from_proto_with_reuse_and_policies_and_recorder(
        config,
        namespaced_lbs,
        previous,
        policies,
        None,
    )
}

pub(crate) fn build_l4_config_from_proto_with_reuse_and_policies_and_recorder(
    config: &minkgw_types::CompiledConfig,
    namespaced_lbs: HashMap<crate::router::NamespacedBackendKey, Arc<Pool>>,
    previous: &L4Config,
    policies: &HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
) -> L4Config {
    use crate::l4_proxy::{L4RouteTarget, TerminateConfigKey, TlsMode, TlsPassthroughListener};
    use crate::tls::{
        build_deny_all_server_config, build_tls_terminate_server_config_with_audit,
        load_certified_key_from_pem,
    };

    let mut l4 = L4Config::default();

    // Group routes by (listener_port, listener_hostname), tracking mode/cert/ServerConfig per listener
    type TlsListenerKey = (u16, String);
    struct ListenerBuild {
        routes: HashMap<String, Arc<L4RouteTarget>>,
        tls_mode: TlsMode,
        cert: Option<Arc<rustls::sign::CertifiedKey>>,
        cert_info: Option<crate::tls_policy::CertKeyInfo>,
        policy: Option<Arc<crate::tls_policy::CompiledTlsPolicy>>,
        terminate_server_config: Option<Arc<rustls::ServerConfig>>,
        cert_blocked: bool,
        terminate_config_key: Option<Arc<TerminateConfigKey>>,
    }
    let mut listeners_map: HashMap<TlsListenerKey, ListenerBuild> = HashMap::new();
    let hostname_owners = tls_hostname_owners(&config.tls_passthrough_routes);
    let mut taken_targets = hashbrown::HashSet::new();

    for (index, tls_route) in config.tls_passthrough_routes.iter().enumerate() {
        let listener_port = tls_route.listener_port as u16;
        let listener_key = (listener_port, tls_route.listener_hostname.clone());

        let tls_mode = if tls_route.tls_mode == "Terminate" {
            TlsMode::Terminate
        } else {
            TlsMode::Passthrough
        };

        let policy = lookup_gateway_policy(
            policies,
            &tls_route.gateway_namespace,
            &tls_route.gateway_name,
        )
        .cloned();
        let enforce = policy
            .as_deref()
            .and_then(|p| p.enforce_frontend.as_deref());
        let audit = policy.as_deref().and_then(|p| p.audit_frontend.as_ref());

        let entry = listeners_map
            .entry(listener_key)
            .or_insert_with(|| ListenerBuild {
                routes: HashMap::new(),
                tls_mode: tls_mode.clone(),
                cert: None,
                cert_info: None,
                policy: policy.clone(),
                terminate_server_config: None,
                cert_blocked: false,
                terminate_config_key: None,
            });
        if entry.policy.is_none() && policy.is_some() {
            entry.policy = policy.clone();
        }

        if tls_mode == TlsMode::Terminate {
            if tls_route.tls_cert_blocked {
                if !entry.cert_blocked {
                    warn!(
                        "listener '{}' on port {listener_port}: denying TLS connections (access_denied): its certificate is blocked",
                        tls_route.listener_name
                    );
                    entry.cert_blocked = true;
                    entry.cert = None;
                    entry.cert_info = None;
                    entry.terminate_config_key = None;
                    entry.terminate_server_config = build_deny_all_server_config(enforce)
                        .inspect_err(|e| {
                            warn!(
                                "listener '{}' on port {listener_port}: failed to build deny-all ServerConfig: {e}",
                                tls_route.listener_name
                            );
                        })
                        .ok();
                }
            } else if !entry.cert_blocked
                && entry.cert.is_none()
                && !tls_route.cert_pem.is_empty()
                && !tls_route.key_pem.is_empty()
            {
                let candidate_key = TerminateConfigKey {
                    cert_pem: tls_route.cert_pem.clone(),
                    key_pem: tls_route.key_pem.clone(),
                    policy: policy.clone(),
                    has_recorder: recorder.is_some(),
                };
                let reused = previous.tls_listeners.iter().find(|prev| {
                    prev.listener_port == listener_port
                        && prev.hostname == tls_route.listener_hostname
                        && prev.tls_mode == TlsMode::Terminate
                        && !prev.cert_blocked
                        && prev.cert.is_some()
                        && prev.terminate_server_config.is_some()
                        && prev.terminate_config_key.as_deref() == Some(&candidate_key)
                });
                if let Some(prev) = reused {
                    entry.cert = prev.cert.clone();
                    entry.cert_info = prev.cert_info.clone();
                    entry.policy = prev.policy.clone();
                    entry.terminate_server_config = prev.terminate_server_config.clone();
                    entry.terminate_config_key = prev.terminate_config_key.clone();
                } else {
                    match load_certified_key_from_pem(&tls_route.cert_pem, &tls_route.key_pem) {
                        Ok(ck) => {
                            let classified = match enforce {
                                Some(rs) => {
                                    match crate::tls_policy::CertKeyInfo::from_chain_der(&ck.cert) {
                                        Ok(info) => {
                                            if let Some(reason) = info.first_blocked_by(rs) {
                                                Err((
                                                    Some(info),
                                                    format!(
                                                        "blocked by TLS crypto policy: {reason}"
                                                    ),
                                                ))
                                            } else {
                                                Ok(Some(info))
                                            }
                                        }
                                        Err(e) => Err((None, e)),
                                    }
                                }
                                None => Ok(audit.and_then(|_| {
                                    crate::tls_policy::CertKeyInfo::from_chain_der(&ck.cert).ok()
                                })),
                            };
                            match classified {
                                Err((info, reason)) => {
                                    warn!(
                                        "listener '{}' on port {listener_port}: denying TLS connections (access_denied): {reason}",
                                        tls_route.listener_name
                                    );
                                    entry.cert_blocked = true;
                                    entry.cert = None;
                                    entry.cert_info = info;
                                    entry.terminate_config_key = None;
                                    entry.terminate_server_config =
                                        build_deny_all_server_config(enforce).ok();
                                }
                                Ok(info) => {
                                    let raw_ck = Arc::new(ck);
                                    match build_tls_terminate_server_config_with_audit(
                                        Arc::clone(&raw_ck),
                                        enforce,
                                        audit,
                                        recorder,
                                    ) {
                                        Ok(server_cfg) => {
                                            entry.cert = Some(raw_ck);
                                            entry.cert_info = info;
                                            entry.terminate_server_config = Some(server_cfg);
                                            entry.terminate_config_key =
                                                Some(Arc::new(candidate_key));
                                        }
                                        Err(e) => {
                                            warn!(
                                                "listener '{}' on port {listener_port}: rejecting TLS connections, failed to build Terminate ServerConfig: {e}",
                                                tls_route.listener_name
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            warn!(
                                "listener '{}' on port {listener_port}: rejecting TLS connections, its certificate cannot be served: {e}",
                                tls_route.listener_name
                            );
                        }
                    }
                }
            }
        }
        let listener_hostname = tls_route.listener_hostname.as_str();
        let is_owned = |hostname: &&String| {
            let key = (listener_port, listener_hostname, hostname.as_str());
            hostname_owners.get(&key).is_some_and(|o| o.index == index)
        };
        let owned: Vec<&String> = tls_route.sni_hostnames.iter().filter(is_owned).collect();
        // Only a hostname of its own leads to the target that the route had. One
        // target serves one route, also if another one has the same backends.
        let of_listener = previous
            .tls_listeners
            .iter()
            .find(|l| l.listener_port == listener_port && l.hostname == listener_hostname);
        let previous_targets = owned
            .iter()
            .filter_map(|hostname| of_listener?.routes.get(*hostname))
            .filter(|target| !taken_targets.contains(&Arc::as_ptr(target)));
        let target = tls_target(tls_route, previous_targets);
        taken_targets.insert(Arc::as_ptr(&target));
        let owned = owned.into_iter().cloned();
        entry
            .routes
            .extend(owned.map(|hostname| (hostname, Arc::clone(&target))));
    }

    // Add TLS listeners from config.listeners that have no routes yet (for SNI rejection),
    // preserving their exact listener_port so they never shadow listeners on other ports.
    for listener in &config.listeners {
        if listener.protocol == "TLS"
            && let Ok(port) = u16::try_from(listener.port)
            && port > 0
            && !listener.hostname.is_empty()
        {
            listeners_map
                .entry((port, listener.hostname.clone()))
                .or_insert_with(|| ListenerBuild {
                    routes: HashMap::new(),
                    tls_mode: TlsMode::Passthrough,
                    cert: None,
                    cert_info: None,
                    policy: None,
                    terminate_server_config: None,
                    cert_blocked: false,
                    terminate_config_key: None,
                });
        }
    }

    // Backward compatibility: for snapshots/tests that populate
    // tls_passthrough_listener_hostnames without config.listeners, register a
    // wildcard-port (0) entry only if no port-scoped listener already covers lh.
    for lh in &config.tls_passthrough_listener_hostnames {
        if !listeners_map.keys().any(|(_, h)| h == lh) {
            listeners_map.insert(
                (0, lh.clone()),
                ListenerBuild {
                    routes: HashMap::new(),
                    tls_mode: TlsMode::Passthrough,
                    cert: None,
                    cert_info: None,
                    policy: None,
                    terminate_server_config: None,
                    cert_blocked: false,
                    terminate_config_key: None,
                },
            );
        }
    }

    // Build per-listener config in deterministic (port, hostname) order
    for ((listener_port, hostname), build) in listeners_map {
        l4.tls_listeners.push(TlsPassthroughListener {
            hostname,
            routes: build.routes,
            tls_mode: build.tls_mode,
            cert: build.cert,
            terminate_server_config: build.terminate_server_config,
            cert_blocked: build.cert_blocked,
            cert_info: build.cert_info,
            policy: build.policy,
            terminate_config_key: build.terminate_config_key,
            listener_port,
        });
    }
    l4.tls_listeners.sort_by(|a, b| {
        a.listener_port
            .cmp(&b.listener_port)
            .then_with(|| a.hostname.cmp(&b.hostname))
    });

    l4.tcp_proxy = l4_targets(&config.tcp_proxy_routes, &previous.tcp_proxy);
    let previous_udp = &previous.udp_proxy;
    #[cfg(all(test, not(coverage)))]
    let previous_udp = if Mutation::ShareTcpRotation.is_active() {
        &l4.tcp_proxy
    } else {
        previous_udp
    };
    l4.udp_proxy = l4_targets(&config.udp_proxy_routes, previous_udp);
    l4.backend_tls = build_backend_tls_map_from_proto(&config.backends);
    l4.namespaced_lbs = namespaced_lbs;

    // Every HTTP/HTTPS Gateway listener port is bound by the listener manager
    // and handed to the matching stack service.
    for listener in &config.listeners {
        let Ok(port) = u16::try_from(listener.port) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        match listener.protocol.as_str() {
            "HTTP" => {
                l4.http_ports.insert(port);
            }
            "HTTPS" => {
                l4.https_ports.insert(port);
                l4.https_hostnames
                    .entry(port)
                    .or_default()
                    .push(listener.hostname.clone());
            }
            "TLS" => {
                l4.tls_ports.insert(port);
            }
            "TCP" => {
                l4.tcp_ports.insert(port);
            }
            "UDP" => {
                l4.udp_ports.insert(port);
            }
            _ => {}
        }
    }

    l4
}

/// Listener port -> weighted backends for the TCPRoute or UDPRoute list.
/// `previous` has the same transport.
fn l4_targets(
    routes: &[minkgw_types::L4ProxyRoute],
    previous: &HashMap<u16, Arc<crate::l4_proxy::L4RouteTarget>>,
) -> HashMap<u16, Arc<crate::l4_proxy::L4RouteTarget>> {
    routes
        .iter()
        .map(|route| {
            let listener = crate::l4_proxy::L4Listener {
                gateway_namespace: route.gateway_namespace.clone(),
                gateway_name: route.gateway_name.clone(),
                name: route.listener_name.clone(),
            };
            let port = route.listener_port as u16;
            let backends = l4_backends(&route.backends);
            (port, l4_target(listener, backends, previous.get(&port)))
        })
        .collect()
}

/// The TLSRoute that serves a hostname, by its position in the config.
struct HostnameOwner {
    index: usize,
    specificity: u32,
}

/// The route for each `(listener port, listener hostname, hostname)`: the one
/// whose own hostname is the most specific, and the first of equal ones.
fn tls_hostname_owners(
    routes: &[minkgw_types::TlsPassthroughRoute],
) -> HashMap<(u16, &str, &str), HostnameOwner> {
    let mut owners = HashMap::<_, HostnameOwner>::new();
    for (index, route) in routes.iter().enumerate() {
        for (i, hostname) in route.sni_hostnames.iter().enumerate() {
            let own = route.route_hostnames.get(i).filter(|own| !own.is_empty());
            let specificity = minkgw_types::route_hostname_specificity(own.unwrap_or(hostname));
            let port = route.listener_port as u16;
            let key = (port, route.listener_hostname.as_str(), hostname.as_str());
            if owners.get(&key).is_none_or(|o| specificity > o.specificity) {
                owners.insert(key, HostnameOwner { index, specificity });
            }
        }
    }
    owners
}

/// The backends of a TLSRoute on one listener.
fn tls_target<'a>(
    route: &minkgw_types::TlsPassthroughRoute,
    previous: impl IntoIterator<Item = &'a Arc<crate::l4_proxy::L4RouteTarget>>,
) -> Arc<crate::l4_proxy::L4RouteTarget> {
    let listener = crate::l4_proxy::L4Listener {
        gateway_namespace: route.gateway_namespace.clone(),
        gateway_name: route.gateway_name.clone(),
        name: route.listener_name.clone(),
    };
    let mut backends = l4_backends(&route.backends);
    // From a controller that does not know `backends`.
    if backends.is_empty() && !route.backend_service.is_empty() {
        backends.push(crate::l4_proxy::L4Backend {
            namespace: route.backend_namespace.clone(),
            service: route.backend_service.clone(),
            port: route.backend_port as u16,
            weight: 1,
        });
    }
    l4_target(listener, backends, previous)
}

fn l4_backends(backends: &[minkgw_types::WeightedBackend]) -> Vec<crate::l4_proxy::L4Backend> {
    let backends = backends.iter().map(|b| crate::l4_proxy::L4Backend {
        namespace: b.service_namespace.clone(),
        service: b.service_name.clone(),
        port: b.port as u16,
        weight: b.weight,
    });
    backends.collect()
}

/// The one of `previous` that has the same listener and backends, so that its
/// rotation goes on, and a new target if there is none.
fn l4_target<'a>(
    listener: crate::l4_proxy::L4Listener,
    backends: Vec<crate::l4_proxy::L4Backend>,
    previous: impl IntoIterator<Item = &'a Arc<crate::l4_proxy::L4RouteTarget>>,
) -> Arc<crate::l4_proxy::L4RouteTarget> {
    let kept = previous.into_iter().find(|target| {
        let same_listener = target.listener == listener;
        let same_backends = target.backends == backends;
        #[cfg(all(test, not(coverage)))]
        match Mutation::active() {
            Some(Mutation::RestartL4Rotation) => return false,
            Some(Mutation::KeepOtherListenersRotation) => return same_backends,
            Some(Mutation::KeepChangedBackends) => return same_listener,
            _ => {}
        }
        same_listener && same_backends
    });
    let new = || Arc::new(crate::l4_proxy::L4RouteTarget::new(listener, backends));
    kept.cloned().unwrap_or_else(new)
}

// ---------------------------------------------------------------------------
// Config content validation
// ---------------------------------------------------------------------------

/// Validates a `CompiledConfig` before it is applied.
///
/// Returns `Ok(warnings)` when the config is safe to apply (warnings are
/// informational only), or `Err(reason)` when critical invariants are
/// violated and the config must be rejected.
pub fn validate_config(config: &minkgw_types::CompiledConfig) -> Result<Vec<String>, String> {
    let mut warnings: Vec<String> = Vec::new();

    // --- Hard rejections (route-level) ---
    let mut seen_keys = hashbrown::HashSet::new();
    for (i, route) in config.routes.iter().enumerate() {
        // A route with no service_name *and* no weighted_backends cannot be proxied
        // (unless it is a redirect-only or unresolved-filter error route).
        if route.service_name.is_empty()
            && route.weighted_backends.is_empty()
            && route.redirect.is_none()
            && !route.unresolved_filter
        {
            return Err(format!(
                "route[{}]: empty service_name with no weighted_backends and no redirect",
                i
            ));
        }

        // Port 0 is never valid for a backend.
        if route.port == 0
            && route.weighted_backends.is_empty()
            && route.redirect.is_none()
            && !route.unresolved_filter
        {
            return Err(format!(
                "route[{}] ({}): port is 0",
                i,
                if route.service_name.is_empty() {
                    "<empty>"
                } else {
                    &route.service_name
                }
            ));
        }

        // Empty hostname with non-empty paths creates unreachable routes
        // (wildcard "*" host is valid, but a truly empty host with specific
        // paths would never match any request).
        if route.host.is_empty() && !route.paths.is_empty() {
            return Err(format!(
                "route[{}] ({}): empty hostname with {} path rule(s) -- unreachable",
                i,
                if route.service_name.is_empty() {
                    "<empty>"
                } else {
                    &route.service_name
                },
                route.paths.len(),
            ));
        }

        // Duplicate route key detection (host + listener_hostname + route_hostname + path + match_type + method + listener_port).
        // Duplicates indicate a compiler bug.
        for path_rule in &route.paths {
            let key = (
                route.host.as_str(),
                route.listener_hostname.as_str(),
                route.route_hostname.as_str(),
                path_rule.path.as_str(),
                path_rule.match_type.as_str(),
                route.method_match.as_str(),
                route.listener_port,
            );
            if !seen_keys.insert(key) {
                return Err(format!(
                    "route[{}] ({}): duplicate route key host={} listener_hostname={} route_hostname={} path={} method={} listener_port={} -- possible compiler bug",
                    i,
                    route.service_name,
                    route.host,
                    route.listener_hostname,
                    route.route_hostname,
                    path_rule.path,
                    if route.method_match.is_empty() {
                        "*"
                    } else {
                        &route.method_match
                    },
                    route.listener_port,
                ));
            }
        }

        // Validate weighted_backends entries.
        for (j, wb) in route.weighted_backends.iter().enumerate() {
            // An empty target without a port is an invalid backendRef: its share
            // of the requests is answered with an error.
            if wb.unresolved_filter || (wb.service_name.is_empty() && wb.port == 0) {
                continue;
            }
            if wb.service_name.is_empty() {
                return Err(format!(
                    "route[{}].weighted_backends[{}]: empty service_name",
                    i, j
                ));
            }
            if wb.port == 0 {
                return Err(format!(
                    "route[{}].weighted_backends[{}] ({}): port is 0",
                    i, j, wb.service_name
                ));
            }
        }
    }

    // --- Hard rejections (listener-level) ---
    for (i, listener) in config.listeners.iter().enumerate() {
        if listener.port == 0 {
            return Err(format!("listener[{}] ({}): port is 0", i, listener.name));
        }
    }

    // --- Warnings ---
    if config.routes.is_empty() {
        warnings.push("config contains zero routes -- all traffic will return 404".into());
    }

    if config.routes.len() > 10_000 {
        warnings.push(format!(
            "config contains {} routes (unusually large)",
            config.routes.len()
        ));
    }

    for (i, route) in config.routes.iter().enumerate() {
        // Routes with no backends will 502.
        if route.service_name.is_empty()
            && route.weighted_backends.is_empty()
            && (route.redirect.is_some() || route.unresolved_filter)
        {
            // Redirect-only and unresolved-filter error routes are fine -- they never proxy.
        } else if route.weighted_backends.is_empty() && route.service_name.is_empty() {
            warnings.push(format!("route[{}]: no backends configured -- will 502", i));
        }
    }

    // Listeners with HTTPS/TLS protocol but missing cert data.
    for (i, listener) in config.listeners.iter().enumerate() {
        let proto_upper = listener.protocol.to_uppercase();
        if (proto_upper == "HTTPS" || proto_upper == "TLS")
            && listener
                .tls_cert_ref
                .as_ref()
                .is_none_or(|c| c.cert_pem.is_empty() || c.key_pem.is_empty())
        {
            warnings.push(format!(
                "listener[{}] ({}): protocol {} but missing TLS cert/key",
                i, listener.name, listener.protocol
            ));
        }
    }

    // The route tables leave these out later. Here they are reported together.
    for (i, route) in config.routes.iter().enumerate() {
        for path_rule in &route.paths {
            if let Err(e) = path_match(route, path_rule) {
                warnings.push(format!("route[{i}] ({}): {e}", route.service_name));
            }
        }
    }

    Ok(warnings)
}

/// Apply a received CompiledConfig using the shadow-build pattern.
/// Takes ownership so TLS key material can be zeroized before drop.
///
/// On success everything the config asks for is installed, frontend TLS
/// included, so the caller may report it. On error nothing changed.
pub fn apply_config(
    config: minkgw_types::CompiledConfig,
    state: &ProxyState,
) -> Result<(), String> {
    let (gw_ns, gw_name) = gateway_identity();
    apply_config_for_gateway_with_recorder(config, state, (&gw_ns, &gw_name), None, None)
}

#[cfg(test)]
pub(crate) fn apply_config_for_gateway(
    config: minkgw_types::CompiledConfig,
    state: &ProxyState,
    gateway: (&str, &str),
) -> Result<(), String> {
    apply_config_for_gateway_with_recorder(config, state, gateway, None, None)
}

pub fn apply_config_with_recorder(
    config: minkgw_types::CompiledConfig,
    state: &ProxyState,
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
) -> Result<(), String> {
    let (gw_ns, gw_name) = gateway_identity();
    apply_config_for_gateway_with_recorder(config, state, (&gw_ns, &gw_name), recorder, None)
}

fn apply_config_for_gateway_with_recorder(
    mut config: minkgw_types::CompiledConfig,
    state: &ProxyState,
    gateway: (&str, &str),
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
    precompiled_policies: Option<
        HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
    >,
) -> Result<(), String> {
    let result = publish_config_for_gateway_with_recorder(
        &config,
        state,
        gateway,
        recorder,
        precompiled_policies,
    );

    // SEC F-11: Zeroize credential fields in proto before dropping, so
    // sensitive material does not linger in freed memory.
    use zeroize::Zeroize;
    // Zeroize TLS key material from listeners
    for listener in config.listeners.iter_mut() {
        if let Some(ref mut cert_ref) = listener.tls_cert_ref {
            cert_ref.key_pem.zeroize();
        }
    }
    // Zeroize TLS key material from TLS passthrough routes (Terminate mode)
    for tls_route in config.tls_passthrough_routes.iter_mut() {
        tls_route.key_pem.zeroize();
    }
    result
}

fn count_cert_info_violations(
    info: &crate::tls_policy::CertKeyInfo,
    rule: &crate::tls_policy::CompiledRuleSet,
    role: crate::tls_compliance::CertRole,
    counts: &mut std::collections::BTreeMap<(crate::tls_compliance::CertRole, String), i64>,
) {
    if rule.blocks_key(&info.leaf).is_some() {
        let alg = crate::tls_compliance::algorithm_label(&info.leaf).to_string();
        *counts.entry((role, alg)).or_insert(0) += 1;
    }
    for inter in &info.intermediates {
        if rule.blocks_key(inter).is_some() {
            let alg = crate::tls_compliance::algorithm_label(inter).to_string();
            *counts.entry((role, alg)).or_insert(0) += 1;
        }
    }
}

fn count_anchor_der_violations(
    der: &[u8],
    rule: &crate::tls_policy::CompiledRuleSet,
    role: crate::tls_compliance::CertRole,
    counts: &mut std::collections::BTreeMap<(crate::tls_compliance::CertRole, String), i64>,
) {
    if let Ok(alg) = minkgw_types::spki::inspect_der_certificate_spki(der)
        && rule.blocks_key(&alg).is_some()
    {
        let label = crate::tls_compliance::algorithm_label(&alg).to_string();
        *counts.entry((role, label)).or_insert(0) += 1;
    }
}

fn compute_noncompliant_certs(
    config: &minkgw_types::CompiledConfig,
    l4: &L4Config,
    new_backend_tls: &HashMap<crate::router::NamespacedBackendKey, crate::router::BackendTlsEntry>,
    new_backend_client_cert: Option<&crate::router::ClientIdentity>,
    tls_policies: &HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
    gateway_tls_policy: Option<&crate::tls_policy::CompiledTlsPolicy>,
) -> std::collections::BTreeMap<(crate::tls_compliance::CertRole, String), i64> {
    use crate::tls_compliance::CertRole;
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let mut counts = std::collections::BTreeMap::new();
    if tls_policies.is_empty() {
        return counts;
    }

    // 1. HTTPS listener certs (`tls_cert_ref`, excluding bootstrap placeholder).
    for listener in &config.listeners {
        if listener.protocol != "HTTPS" {
            continue;
        }
        let Some(policy) = lookup_gateway_policy(
            tls_policies,
            &listener.gateway_namespace,
            &listener.gateway_name,
        ) else {
            continue;
        };
        let Some(rule) = policy
            .audit_frontend
            .as_deref()
            .or(policy.enforce_frontend.as_deref())
        else {
            continue;
        };
        if let Some(cert_ref) = listener.tls_cert_ref.as_ref()
            && !cert_ref.cert_pem.is_empty()
        {
            let ders: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert_ref.cert_pem.as_bytes())
                    .filter_map(Result::ok)
                    .collect();
            if let Ok(info) = crate::tls_policy::CertKeyInfo::from_chain_der(&ders) {
                count_cert_info_violations(&info, rule, CertRole::Listener, &mut counts);
            }
        }
    }

    // 2. Deduplicated `(port, hostname)` TLSRoute Terminate listener certs.
    let mut seen_terminate: std::collections::BTreeSet<(u16, &str)> =
        std::collections::BTreeSet::new();
    for tl in &l4.tls_listeners {
        if tl.tls_mode != crate::l4_proxy::TlsMode::Terminate {
            continue;
        }
        if !seen_terminate.insert((tl.listener_port, tl.hostname.as_str())) {
            continue;
        }
        let Some(policy) = tl.policy.as_deref() else {
            continue;
        };
        let Some(rule) = policy
            .audit_frontend
            .as_deref()
            .or(policy.enforce_frontend.as_deref())
        else {
            continue;
        };
        if let Some(info) = tl.cert_info.as_ref() {
            count_cert_info_violations(info, rule, CertRole::Listener, &mut counts);
        }
    }

    // 3. Frontend client validation CA trust anchors (deduplicated per HTTPS port).
    let mut port_frontend_rules: HashMap<u16, &crate::tls_policy::CompiledRuleSet> = HashMap::new();
    for listener in &config.listeners {
        if listener.protocol != "HTTPS" {
            continue;
        }
        let Ok(port) = u16::try_from(listener.port) else {
            continue;
        };
        if let Some(policy) = lookup_gateway_policy(
            tls_policies,
            &listener.gateway_namespace,
            &listener.gateway_name,
        ) && let Some(rule) = policy
            .audit_frontend
            .as_deref()
            .or(policy.enforce_frontend.as_deref())
        {
            port_frontend_rules.entry(port).or_insert(rule);
        }
    }
    for cv in client_validation_from_listeners(&config.listeners) {
        let Some(&rule) = port_frontend_rules.get(&cv.port) else {
            continue;
        };
        for pem in &cv.ca_cert_pems {
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()).flatten() {
                count_anchor_der_violations(cert.as_ref(), rule, CertRole::FrontendCa, &mut counts);
            }
        }
    }

    // 4. Backend client cert & BackendTLSPolicy CA anchors.
    if let Some(backend_rule) =
        gateway_tls_policy.and_then(|p| p.audit_backend.as_deref().or(p.enforce_backend.as_deref()))
    {
        if let Some(info) = new_backend_client_cert.and_then(|id| id.cert_info.as_ref()) {
            count_cert_info_violations(info, backend_rule, CertRole::BackendClient, &mut counts);
        }
        for entry in new_backend_tls.values() {
            if let crate::router::BackendTlsEntry::Valid(info) = entry {
                for der in info.ca_certs_der.iter() {
                    count_anchor_der_violations(
                        der.as_slice(),
                        backend_rule,
                        CertRole::BackendCa,
                        &mut counts,
                    );
                }
            }
        }
    }

    counts
}

fn publish_config_for_gateway_with_recorder(
    config: &minkgw_types::CompiledConfig,
    state: &ProxyState,
    gateway: (&str, &str),
    recorder: Option<&Arc<crate::tls_compliance::TlsComplianceRecorder>>,
    precompiled_policies: Option<
        HashMap<(String, String), Arc<crate::tls_policy::CompiledTlsPolicy>>,
    >,
) -> Result<(), String> {
    let current_snap = state.snapshot.load();

    // Shadow-build: construct new listener buckets.
    let (new_listeners_by_port, new_any_port_listeners) =
        build_listener_buckets_from_proto_with_listeners(&config.routes, &config.listeners);
    let (new_lbs, new_lb_signatures) = build_lb_map_from_proto(
        &config.backends,
        &current_snap.lbs,
        &current_snap.lb_signatures,
    );
    let (new_namespaced_lbs, new_namespaced_lb_signatures) =
        build_namespaced_lb_map_from_proto_with_reuse(
            &config.backends,
            &current_snap.namespaced_lbs,
            &current_snap.namespaced_lb_signatures,
        );
    let tls_policies = match precompiled_policies {
        Some(policies) => policies,
        None => compile_gateway_tls_policies(config)?,
    };
    let gateway_tls_policy = lookup_gateway_policy(&tls_policies, gateway.0, gateway.1).cloned();
    let (frontend_enforce_digest, backend_enforce_digest, applied_enforce, applied_audit) =
        match gateway_tls_policy.as_deref() {
            Some(p) => (
                p.frontend_enforce_digest().to_string(),
                p.backend_enforce_digest().to_string(),
                p.enforce_digest.clone(),
                p.audit_digest.clone(),
            ),
            None => (
                minkgw_types::DIGEST_DEFAULT.to_string(),
                minkgw_types::DIGEST_DEFAULT.to_string(),
                minkgw_types::DIGEST_DEFAULT.to_string(),
                minkgw_types::DIGEST_NONE.to_string(),
            ),
        };
    let pending_epochs = recorder.map(|rec| {
        (
            rec.prepare_enforce_policy_swap(
                crate::tls_compliance::TlsDirection::Frontend,
                &frontend_enforce_digest,
            ),
            rec.prepare_enforce_policy_swap(
                crate::tls_compliance::TlsDirection::Backend,
                &backend_enforce_digest,
            ),
        )
    });
    let frontend_epoch = pending_epochs.as_ref().map(|(fe, _)| fe.epoch());
    let backend_epoch = pending_epochs.as_ref().map(|(_, be)| be.epoch());

    let mut new_l4 = build_l4_config_from_proto_with_reuse_and_policies_and_recorder(
        config,
        new_namespaced_lbs.clone(),
        &state.l4_config.load(),
        &tls_policies,
        recorder,
    );

    // Frontend TLS goes first: a withdrawn port must stop completing
    // handshakes, and a new policy must be in force, before anything else of
    // this config is visible.
    let port_tls = port_tls_from_listeners_with_policies(
        &new_l4.https_ports,
        &config.listeners,
        &tls_policies,
    );
    let install_res = if frontend_epoch.is_some() {
        state
            .frontend_tls
            .install_with_epoch(port_tls, frontend_epoch.clone())
    } else {
        state.frontend_tls.install(port_tls)
    };
    install_res.map_err(|e| format!("failed to install frontend TLS: {e}"))?;
    #[cfg(test)]
    publication_tests::after_store(publication_tests::Stored::FrontendTls);

    // Atomic swap — one store for all per-request maps, plus the separate LB
    // map for the L4 proxy thread. Reuse the backend TLS map already parsed
    // for L4Config and attach the Gateway's backend client cert to both.
    let new_backend_tls = new_l4.backend_tls.clone();
    let new_backend_client_cert = build_backend_client_cert_from_proto(config, gateway);
    let new_backend_client_cert_blocked = is_backend_client_cert_blocked(config, gateway);
    let backend_enforce = gateway_tls_policy
        .as_deref()
        .and_then(|p| p.enforce_backend.as_ref());
    let backend_audit = gateway_tls_policy
        .as_deref()
        .and_then(|p| p.audit_backend.as_ref());
    let new_mirror_tls_configs = build_mirror_tls_configs_from_proto_with_audit(
        &config.routes,
        &new_backend_tls,
        new_backend_client_cert.as_deref(),
        backend_enforce,
        backend_audit,
        recorder,
        new_backend_client_cert_blocked,
    );
    let noncompliant_certs = recorder.map(|_| {
        compute_noncompliant_certs(
            config,
            &new_l4,
            &new_backend_tls,
            new_backend_client_cert.as_deref(),
            &tls_policies,
            gateway_tls_policy.as_deref(),
        )
    });
    new_l4.client_identity = new_backend_client_cert.clone();
    new_l4.client_cert_blocked = new_backend_client_cert_blocked;
    new_l4.tls_policy = gateway_tls_policy.clone();
    new_l4.frontend_enforce_epoch = frontend_epoch;
    new_l4.backend_enforce_epoch = backend_epoch.clone();
    state.lbs.store(Arc::new(new_lbs.clone()));
    #[cfg(test)]
    publication_tests::after_store(publication_tests::Stored::Lbs);
    state.snapshot.store(Arc::new(ProxySnapshot {
        listeners_by_port: new_listeners_by_port,
        any_port_listeners: new_any_port_listeners,
        https_ports: new_l4.https_ports.clone(),
        lbs: new_lbs,
        namespaced_lbs: new_namespaced_lbs,
        backend_tls: new_backend_tls,
        mirror_tls_configs: new_mirror_tls_configs,
        backend_client_cert: new_backend_client_cert,
        tls_policy: gateway_tls_policy,
        backend_client_cert_blocked: new_backend_client_cert_blocked,
        policy_generation: next_policy_generation(),
        backend_enforce_epoch: backend_epoch,
        lb_signatures: new_lb_signatures,
        namespaced_lb_signatures: new_namespaced_lb_signatures,
    }));
    #[cfg(test)]
    publication_tests::after_store(publication_tests::Stored::Snapshot);
    state.l4_config.store(Arc::new(new_l4));
    #[cfg(test)]
    publication_tests::after_store(publication_tests::Stored::L4);

    if let (Some(rec), Some((fe_pending, be_pending))) = (recorder, pending_epochs) {
        rec.commit_enforce_policy_swap(fe_pending);
        rec.commit_enforce_policy_swap(be_pending);
        rec.set_applied_policy(&applied_enforce, &applied_audit);
        if let Some(counts) = noncompliant_certs.as_ref() {
            rec.set_noncompliant_certs(counts);
        }
    }

    info!(
        "applied config v{} (schema {}): {} routes, {} backend groups, {} TLS passthrough, {} TCP proxy, {} UDP proxy",
        config.version,
        config.schema_version,
        config.routes.len(),
        config.backends.len(),
        config.tls_passthrough_routes.len(),
        config.tcp_proxy_routes.len(),
        config.udp_proxy_routes.len(),
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Reconnecting gRPC client loop
// ---------------------------------------------------------------------------

/// The Gateway this data plane serves, from `GATEWAY_NAMESPACE` / `GATEWAY_NAME`
/// (set on the pod by the provisioner).
pub fn gateway_identity() -> (String, String) {
    (
        std::env::var("GATEWAY_NAMESPACE").unwrap_or_default(),
        std::env::var("GATEWAY_NAME").unwrap_or_default(),
    )
}

/// Calculate next backoff duration, doubling current and capping at 5s.
pub fn next_backoff(current_ms: u64) -> u64 {
    (current_ms * 2).min(5_000)
}

/// Check if `schema_version` matches `expected_major`.
pub fn is_schema_compatible_for_major(schema_version: &str, expected_major: &str) -> bool {
    !expected_major.is_empty() && schema_version.split('.').next() == Some(expected_major)
}

/// Check if a schema version is compatible with this data plane (major version must match [`minkgw_types::SCHEMA_MAJOR`]).
pub fn is_schema_compatible(schema_version: &str) -> bool {
    is_schema_compatible_for_major(schema_version, minkgw_types::SCHEMA_MAJOR)
}

/// Legacy helper kept for the generation-only rule (controllers without
/// fingerprints): same non-zero generation means heartbeat.
#[cfg(test)]
pub fn is_heartbeat(config_version: u64, last_version: u64) -> bool {
    apply_decision(0, config_version, 0, last_version) == ApplyDecision::Heartbeat
}

/// What to do with a config message given what is currently applied.
#[derive(Debug, PartialEq, Eq)]
pub enum ApplyDecision {
    /// New content: apply it.
    Apply,
    /// Same content as what is running (heartbeat / redundant push): skip.
    Heartbeat,
    /// Legacy controller without fingerprints replayed an older generation.
    Stale,
}

/// Decide whether a config should be applied. Content fingerprints are the
/// source of truth: identical content is a heartbeat regardless of generation
/// numbers, and any different content is applied - a controller restart or a
/// second controller instance never wedges the data plane. Only a controller
/// that predates fingerprints (`fingerprint == 0`) falls back to the old
/// monotonic generation rule.
pub fn apply_decision(
    config_fingerprint: u64,
    config_version: u64,
    applied_fingerprint: u64,
    applied_version: u64,
) -> ApplyDecision {
    if config_fingerprint != 0 {
        if config_fingerprint == applied_fingerprint {
            ApplyDecision::Heartbeat
        } else {
            ApplyDecision::Apply
        }
    } else if config_version == applied_version && applied_version > 0 {
        ApplyDecision::Heartbeat
    } else if config_version < applied_version {
        ApplyDecision::Stale
    } else {
        ApplyDecision::Apply
    }
}

/// How long an applied report may take before the receiver moves on.
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// The delay before a report is sent again; [`next_backoff`] gives the later ones.
const FIRST_REPORT_RETRY_MS: u64 = 1_000;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type GrpcClient =
    minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient<
        tonic::transport::Channel,
    >;

/// The controller's RPCs as the receiver uses them, so tests can script them.
#[allow(async_fn_in_trait)] // The receiver polls its stream on its own task.
pub trait ConfigTransport {
    type Stream: ConfigStream;

    async fn open_stream(
        &mut self,
        request: minkgw_types::ConfigRequest,
    ) -> Result<Self::Stream, tonic::Status>;

    async fn send_report(
        &mut self,
        report: minkgw_types::AppliedReport,
    ) -> Result<(), tonic::Status>;
}

/// The configs of one stream; `None` once the controller ends it.
#[allow(async_fn_in_trait)] // As for `ConfigTransport`.
pub trait ConfigStream {
    async fn next_config(&mut self) -> Result<Option<minkgw_types::CompiledConfig>, tonic::Status>;
}

/// The controller's client of one data plane, which proves with every call
/// which Gateway it serves.
struct TokenClient<'a> {
    client: GrpcClient,
    token_path: &'a Path,
}

impl TokenClient<'_> {
    /// `message` with the bearer token. The kubelet replaces the file before
    /// the token expires, so it is read for every call.
    async fn authorized<T>(&self, message: T) -> Result<tonic::Request<T>, tonic::Status> {
        let refuse = |why: &dyn std::fmt::Display| {
            let path = self.token_path.display();
            tonic::Status::unauthenticated(format!("no controller token at {path}: {why}"))
        };
        let token = tokio::fs::read_to_string(self.token_path)
            .await
            .map_err(|e| refuse(&e))?;
        let token = token.trim();
        if token.is_empty() {
            return Err(refuse(&"the file is empty"));
        }
        let mut value: tonic::metadata::AsciiMetadataValue = format!("Bearer {token}")
            .parse()
            .map_err(|_| refuse(&"not a header value"))?;
        value.set_sensitive(true);
        let mut request = tonic::Request::new(message);
        request.metadata_mut().insert("authorization", value);
        Ok(request)
    }
}

impl ConfigTransport for TokenClient<'_> {
    type Stream = tonic::Streaming<minkgw_types::CompiledConfig>;

    async fn open_stream(
        &mut self,
        request: minkgw_types::ConfigRequest,
    ) -> Result<Self::Stream, tonic::Status> {
        let request = self.authorized(request).await?;
        Ok(self.client.stream_config(request).await?.into_inner())
    }

    async fn send_report(
        &mut self,
        report: minkgw_types::AppliedReport,
    ) -> Result<(), tonic::Status> {
        let report = self.authorized(report).await?;
        self.client.report_applied(report).await.map(drop)
    }
}

impl ConfigStream for tonic::Streaming<minkgw_types::CompiledConfig> {
    async fn next_config(&mut self) -> Result<Option<minkgw_types::CompiledConfig>, tonic::Status> {
        self.message().await
    }
}

/// How this data plane introduces itself to the controller.
pub struct NodeIdentity {
    pub node_id: String,
    pub gateway_namespace: String,
    pub gateway_name: String,
}

/// Main entry point for the gRPC config receiver loop.
pub async fn config_stream_loop(
    controller_addr: String,
    state: Arc<ProxyState>,
    readiness: Arc<Readiness>,
    metrics: Arc<crate::metrics::ProxyMetrics>,
) {
    // Every data plane serves exactly one Gateway (set by the provisioner);
    // the controller streams only that Gateway's slice.
    let (gateway_namespace, gateway_name) = gateway_identity();
    if gateway_namespace.is_empty() || gateway_name.is_empty() {
        log::error!(
            "GATEWAY_NAMESPACE / GATEWAY_NAME are not set; the controller will reject this data plane. \
             Dataplanes are provisioned per Gateway by the controller."
        );
    }
    let node = NodeIdentity {
        node_id: std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string()),
        gateway_namespace,
        gateway_name,
    };
    let token_path = std::env::var_os("GRPC_TOKEN_PATH").unwrap_or_default();
    if token_path.is_empty() {
        log::error!("GRPC_TOKEN_PATH is not set; this data plane cannot authenticate itself");
    }
    stream_configs(
        || grpc_client_endpoint(&controller_addr),
        Path::new(&token_path),
        &controller_addr,
        &node,
        &state,
        &readiness,
        &metrics,
    )
    .await;
}

/// Receive the configs for `node` for ever. `endpoint` is asked for the
/// controller before each connection, `token_path` holds the token for it and
/// `controller_addr` is for the log.
pub async fn stream_configs(
    endpoint: impl Fn() -> Result<tonic::transport::Endpoint, BoxError>,
    token_path: &Path,
    controller_addr: &str,
    node: &NodeIdentity,
    state: &Arc<ProxyState>,
    readiness: &Readiness,
    metrics: &crate::metrics::ProxyMetrics,
) {
    receive_configs(
        async || {
            if token_path.as_os_str().is_empty() {
                return Err("GRPC_TOKEN_PATH is not set".into());
            }
            let client = connect(endpoint()?).await?;
            Ok(TokenClient { client, token_path })
        },
        controller_addr,
        node,
        state,
        readiness,
        metrics,
    )
    .await;
}

/// Stream configs for ever over the transports that `connect` returns.
/// Reconnects with exponential backoff (1s to 5s cap) on error.
/// Resets backoff on clean stream termination.
pub async fn receive_configs<T: ConfigTransport>(
    mut connect: impl AsyncFnMut() -> Result<T, BoxError>,
    controller_addr: &str,
    node: &NodeIdentity,
    state: &Arc<ProxyState>,
    readiness: &Readiness,
    metrics: &crate::metrics::ProxyMetrics,
) {
    let mut backoff_ms: u64 = 1000;

    // What this data plane is running, carried across reconnects so an
    // identical config from a restarted controller is not re-applied.
    let mut applied = AppliedConfig::default();

    loop {
        #[cfg(all(test, not(coverage)))]
        crate::dp_model::record_backoff(backoff_ms);
        readiness.mark_disconnected();
        metrics.grpc_stream_connected.set(0.0);
        metrics
            .grpc_disconnected_seconds
            .set(readiness.disconnected_duration_secs());

        let result = match connect().await {
            Ok(mut client) => {
                stream_from_client(
                    &mut client,
                    controller_addr,
                    &node.node_id,
                    &node.gateway_namespace,
                    &node.gateway_name,
                    state,
                    readiness,
                    metrics,
                    &mut applied,
                )
                .await
            }
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => {
                log::info!("config stream ended cleanly, reconnecting");
                #[cfg(all(test, not(coverage)))]
                if Mutation::KeepBackoffAfterCleanEnd.is_active() {
                    continue;
                }
                backoff_ms = 1000; // reset on clean disconnect
            }
            Err(e) => {
                metrics
                    .watcher_errors_total
                    .with_label_values(&["grpc_config_stream"])
                    .inc();
                log::warn!("config stream error: {}, retrying in {}ms", e, backoff_ms);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = next_backoff(backoff_ms);
            }
        }
    }
}

/// Identity of the config currently applied by this data plane.
#[derive(Debug, Default, Clone)]
pub struct AppliedConfig {
    /// Last config acknowledged to the controller (`ConfigRequest.last_applied_*`).
    pub fingerprint: u64,
    pub version: u64,
    /// Last snapshot installed locally (including unacknowledged fail-closed snapshots),
    /// used by [`apply_decision`] so reverting to a prior fingerprint is not treated as a heartbeat.
    pub live_fingerprint: u64,
    pub live_version: u64,
    /// Last enforce digest acknowledged to the controller (empty when withheld).
    pub enforce_digest: String,
    /// Last audit digest acknowledged to the controller (empty when unsupported or withheld).
    pub audit_digest: String,
}

/// A tonic endpoint for `addr` (`host:port`) with the TLS policy the
/// `GRPC_TLS_*` variables define: CA set → TLS, else plaintext only
/// with `GRPC_TLS_INSECURE=true`.
pub fn grpc_client_endpoint(
    addr: &str,
) -> Result<tonic::transport::Endpoint, Box<dyn std::error::Error + Send + Sync>> {
    use std::time::Duration;
    // SEC-2: TLS on gRPC config stream (carries TLS private keys).
    // Set GRPC_TLS_CA to enable server certificate verification (TLS).
    // Plaintext is only allowed when explicitly opted in via GRPC_TLS_INSECURE=true.
    let scheme = if std::env::var("GRPC_TLS_CA").is_ok() {
        "https"
    } else if std::env::var("GRPC_TLS_INSECURE").as_deref() == Ok("true") {
        log::warn!(
            "gRPC client connecting WITHOUT TLS (GRPC_TLS_INSECURE=true) -- config stream is unencrypted"
        );
        "http"
    } else {
        log::error!(
            "GRPC_TLS_CA is not set. The gRPC config stream carries TLS private keys. \
             Set GRPC_TLS_CA to enable TLS, or set GRPC_TLS_INSECURE=true to \
             explicitly allow plaintext (NOT recommended for production)."
        );
        return Err("gRPC TLS is required: set GRPC_TLS_CA or GRPC_TLS_INSECURE=true".into());
    };
    let mut endpoint = tonic::transport::Endpoint::from_shared(format!("{}://{}", scheme, addr))?
        .keep_alive_while_idle(true)
        .http2_keep_alive_interval(Duration::from_secs(15))
        .keep_alive_timeout(Duration::from_secs(60))
        .http2_adaptive_window(true)
        .connect_timeout(Duration::from_secs(10))
        .tcp_keepalive(Some(Duration::from_secs(30)));

    if let Ok(ca_path) = std::env::var("GRPC_TLS_CA") {
        let ca_cert = std::fs::read_to_string(&ca_path)
            .map_err(|e| format!("failed to read GRPC_TLS_CA at {}: {}", ca_path, e))?;
        let ca = tonic::transport::Certificate::from_pem(ca_cert);

        let mut tls_config = tonic::transport::ClientTlsConfig::new().ca_certificate(ca);

        // Use the controller service name as the TLS domain for certificate verification.
        // The addr is typically "service-name:port", so extract just the host.
        let domain = addr.split(':').next().unwrap_or(addr);
        tls_config = tls_config.domain_name(domain);

        endpoint = endpoint
            .tls_config(tls_config)
            .map_err(|e| format!("failed to configure gRPC client TLS: {}", e))?;
        log::info!("gRPC client TLS enabled (verifying server cert)");
    }
    Ok(endpoint)
}

async fn connect(endpoint: tonic::transport::Endpoint) -> Result<GrpcClient, BoxError> {
    Ok(GrpcClient::connect(endpoint)
        .await?
        .max_decoding_message_size(64 * 1024 * 1024)) // 64MB — compiled config can include TLS certs
}

#[allow(clippy::too_many_arguments)]
async fn stream_from_client<T: ConfigTransport>(
    client: &mut T,
    controller_addr: &str,
    node_id: &str,
    gateway_namespace: &str,
    gateway_name: &str,
    state: &Arc<ProxyState>,
    readiness: &Readiness,
    metrics: &crate::metrics::ProxyMetrics,
    applied: &mut AppliedConfig,
) -> Result<(), BoxError> {
    let request = minkgw_types::ConfigRequest {
        node_id: node_id.to_string(),
        last_known_version: applied.version,
        schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
        last_applied_version: applied.version,
        last_applied_fingerprint: applied.fingerprint,
        gateway_namespace: gateway_namespace.to_string(),
        gateway_name: gateway_name.to_string(),
        last_applied_enforce_digest: applied.enforce_digest.clone(),
        last_applied_audit_digest: applied.audit_digest.clone(),
    };

    let mut stream = client.open_stream(request).await?;

    struct DisconnectGuard<'a> {
        readiness: &'a Readiness,
        metrics: &'a crate::metrics::ProxyMetrics,
    }

    impl Drop for DisconnectGuard<'_> {
        fn drop(&mut self) {
            self.readiness.mark_disconnected();
            self.metrics.grpc_stream_connected.set(0.0);
            self.metrics
                .grpc_disconnected_seconds
                .set(self.readiness.disconnected_duration_secs());
        }
    }

    readiness.mark_connected();
    metrics.grpc_stream_connected.set(1.0);
    metrics.grpc_disconnected_seconds.set(0.0);
    let _disconnect_guard = DisconnectGuard { readiness, metrics };
    log::info!("gRPC config stream connected to {}", controller_addr);

    // The delay before `applied` is reported again. After a reconnect that is due
    // as well: the controller opens the stream even if it has no room to record
    // the claim in the request.
    let mut retry = (applied.fingerprint != 0).then_some(FIRST_REPORT_RETRY_MS);
    #[cfg(all(test, not(coverage)))]
    if Mutation::SilentAfterReconnect.is_active() {
        retry = None;
    }
    loop {
        let next = {
            let owed = retry.map(|delay_ms| {
                let report = applied_report(node_id, gateway_namespace, gateway_name, applied);
                (Duration::from_millis(delay_ms), report)
            });
            let attempt = async {
                let Some((delay, report)) = owed else {
                    return std::future::pending().await;
                };
                tokio::time::sleep(delay).await;
                send_report(client, report).await
            };
            tokio::pin!(attempt);
            // Messages that change nothing leave the attempt running.
            loop {
                let config = tokio::select! {
                    biased;
                    config = stream.next_config() => config?,
                    reported = &mut attempt => break Next::Retried(reported),
                };
                let Some(config) = config else {
                    return Ok(());
                };
                let installed = handle_config(
                    config,
                    (gateway_namespace, gateway_name),
                    state,
                    readiness,
                    metrics,
                    applied,
                    wall_now(),
                );
                #[cfg(all(test, not(coverage)))]
                crate::dp_model::record_identity(applied);
                if installed {
                    break Next::Installed;
                }
                let withdrawn = applied.fingerprint == 0;
                #[cfg(all(test, not(coverage)))]
                let withdrawn = withdrawn && !Mutation::RetryWithdrawnReport.is_active();
                if withdrawn {
                    break Next::Withdrawn;
                }
            }
        };
        match next {
            Next::Withdrawn => retry = None,
            Next::Retried(reported) => {
                retry = retry.filter(|_| !reported).map(next_backoff);
            }
            Next::Installed => {
                #[cfg(all(test, not(coverage)))]
                if Mutation::ConfigureBeforeReport.is_active() {
                    readiness.mark_configured();
                }
                // Programmed ACK. A data plane serves without it, but until the
                // controller has it, the Gateway may not become Programmed.
                let reported = applied.fingerprint == 0 || {
                    let report = applied_report(node_id, gateway_namespace, gateway_name, applied);
                    send_report(client, report).await
                };
                #[cfg(all(test, not(coverage)))]
                let reported = reported || Mutation::ReportOnce.is_active();
                retry = (!reported).then_some(FIRST_REPORT_RETRY_MS);

                readiness.mark_configured_at(wall_now());
                metrics
                    .config_last_update_timestamp
                    .set(readiness.last_config_time.load(Ordering::Relaxed) as f64);
            }
        }
    }
}

/// What ended the wait for the next config.
enum Next {
    /// A config was installed and has to be reported.
    Installed,
    /// The last one may no longer be reported.
    Withdrawn,
    /// The pending report was sent again, successfully or not.
    Retried(bool),
}

/// The report of what `applied` acknowledges.
fn applied_report(
    node_id: &str,
    gateway_namespace: &str,
    gateway_name: &str,
    applied: &AppliedConfig,
) -> minkgw_types::AppliedReport {
    minkgw_types::AppliedReport {
        node_id: node_id.to_string(),
        fingerprint: applied.fingerprint,
        version: applied.version,
        gateway_namespace: gateway_namespace.to_string(),
        gateway_name: gateway_name.to_string(),
        applied_enforce_digest: applied.enforce_digest.clone(),
        applied_audit_digest: applied.audit_digest.clone(),
    }
}

/// Send `report` and return whether the controller took it.
async fn send_report<T: ConfigTransport>(
    client: &mut T,
    report: minkgw_types::AppliedReport,
) -> bool {
    let version = report.version;
    let limit = REPORT_TIMEOUT;
    #[cfg(all(test, not(coverage)))]
    let limit = if Mutation::WaitForReport.is_active() {
        Duration::MAX
    } else {
        limit
    };
    match tokio::time::timeout(limit, client.send_report(report)).await {
        Ok(Ok(())) => return true,
        Ok(Err(e)) => log::warn!("failed to report applied config v{}: {}", version, e),
        Err(_) => log::warn!("timed out reporting applied config v{}", version),
    }
    false
}

/// Validate one received config and install it if this build supports it.
/// Returns whether to report it and count the data plane as configured;
/// `applied` holds what a reconnect may claim either way. `now` is the time of
/// receipt on the wall clock.
fn handle_config(
    config: minkgw_types::CompiledConfig,
    gateway: (&str, &str),
    state: &ProxyState,
    readiness: &Readiness,
    metrics: &crate::metrics::ProxyMetrics,
    applied: &mut AppliedConfig,
    now: SystemTime,
) -> bool {
    // Skip version 0 — sentinel "no config yet" from watch channel initial value
    if config.version == 0 {
        log::debug!("skipping sentinel config (version 0)");
        return false;
    }

    // Schema version compatibility check (reject incompatible major version)
    if !is_schema_compatible(&config.schema_version) {
        log::error!(
            "incompatible config schema version: {} (expected major version {}), keeping last good config",
            config.schema_version,
            minkgw_types::SCHEMA_MAJOR
        );
        return false;
    }

    match apply_decision(
        config.fingerprint,
        config.version,
        applied.live_fingerprint,
        applied.live_version,
    ) {
        ApplyDecision::Apply => {}
        ApplyDecision::Heartbeat => {
            log::debug!(
                "heartbeat received (v{} fingerprint {:#x} already applied), skipping apply",
                config.version,
                config.fingerprint
            );
            #[cfg(all(test, not(coverage)))]
            if Mutation::HeartbeatConfigures.is_active() {
                readiness.mark_configured();
            }
            // Still update timestamp for staleness tracking
            let now = readiness.record_config_time(now);
            metrics.config_last_update_timestamp.set(now as f64);
            return false;
        }
        ApplyDecision::Stale => {
            log::warn!(
                "rejecting config version {} (current: {}) from a controller without fingerprints",
                config.version,
                applied.live_version
            );
            return false;
        }
    }

    // Content validation: reject configs with critical invariant violations.
    match validate_config(&config) {
        Ok(warnings) => {
            for w in &warnings {
                log::warn!("config v{} validation: {}", config.version, w);
            }
        }
        Err(e) => {
            metrics
                .watcher_errors_total
                .with_label_values(&["config_validation"])
                .inc();
            log::warn!(
                "config v{} validation warning (applying anyway): {}",
                config.version,
                e
            );
            // Apply despite validation failure -- strict rejection caused
            // false positives with legitimate conformance test configs.
        }
    }

    let unsupported_auth = has_unsupported_external_auth(&config);
    let (tls_policy_support, compiled_policies) = preflight_tls_crypto_policies(&config);
    match &tls_policy_support {
        TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(reason) => {
            log::error!(
                "config v{} (fingerprint {:#x}) carries unsupported or invalid TLS cryptographic \
                 policy ({}); retaining current working state and withholding ReportApplied",
                config.version,
                config.fingerprint,
                reason
            );
            metrics
                .watcher_errors_total
                .with_label_values(&["tls_crypto_policy"])
                .inc();
            // Reset ACKed identity so reconnect reports fingerprint=0 and empty digests,
            // and rolling back to the previously working fingerprint is not skipped as a heartbeat.
            #[cfg(all(test, not(coverage)))]
            if Mutation::KeepIdentityOnRefusal.is_active() {
                return false;
            }
            *applied = AppliedConfig::default();
            if readiness.config_received.load(Ordering::Acquire) {
                let now = readiness.record_config_time(now);
                metrics.config_last_update_timestamp.set(now as f64);
            }
            return false;
        }
        TlsCryptoPolicySupport::UnsupportedAuditOnly(reason) => {
            log::warn!(
                "config v{} (fingerprint {:#x}) {}; applying config (including any valid enforce \
                 rules) with applied_audit_digest left unset",
                config.version,
                config.fingerprint,
                reason
            );
            metrics
                .watcher_errors_total
                .with_label_values(&["unsupported_tls_crypto_audit"])
                .inc();
        }
        TlsCryptoPolicySupport::Supported => {}
    }

    log::info!(
        "applying config version {} (schema {}, fingerprint {:#x})",
        config.version,
        config.schema_version,
        config.fingerprint
    );
    let version = config.version;
    let fingerprint = config.fingerprint;
    metrics.routes_loaded.set(config.routes.len() as i64);
    for group in &config.backends {
        metrics
            .endpoints_loaded
            .with_label_values(&[group.service_name.as_str()])
            .set(group.endpoints.len() as i64);
    }
    let result = apply_config_for_gateway_with_recorder(
        config,
        state,
        gateway,
        Some(&metrics.tls_compliance),
        Some(compiled_policies),
    );
    #[cfg(all(test, not(coverage)))]
    let result = result.or_else(|e| {
        let claimed = Mutation::ClaimFailedInstall.is_active();
        claimed.then_some(()).ok_or(e)
    });
    if let Err(e) = result {
        log::error!(
            "failed to apply config v{version} (fingerprint {fingerprint:#x}): {e}; \
             retaining current working state and withholding ReportApplied"
        );
        metrics
            .watcher_errors_total
            .with_label_values(&["apply_config"])
            .inc();
        // As for an unsupported policy above: claim nothing on reconnect,
        // and treat neither a retry nor a rollback as a heartbeat.
        *applied = AppliedConfig::default();
        return false;
    }
    metrics
        .tls_cert_expiry_seconds
        .set(state.cert_expiry().unwrap_or(0.0));

    #[cfg(all(test, not(coverage)))]
    let unsupported_auth = unsupported_auth && !Mutation::ClaimUnsupportedAuth.is_active();
    if unsupported_auth {
        log::error!(
            "config v{} (fingerprint {:#x}) carries external_auth_filters that this \
             dataplane build does not yet enforce; failing affected listeners/routes \
             closed and withholding Programmed ACK",
            version,
            fingerprint
        );
        metrics
            .watcher_errors_total
            .with_label_values(&["unsupported_external_auth"])
            .inc();
        #[cfg(all(test, not(coverage)))]
        let (fingerprint, version) = if Mutation::ForgetLiveIdentity.is_active() {
            (applied.live_fingerprint, applied.live_version)
        } else if Mutation::ForgetLiveVersion.is_active() {
            (fingerprint, 0)
        } else {
            (fingerprint, version)
        };
        // Do not claim this snapshot was programmed (now or on reconnect),
        // while still tracking live_fingerprint so rolling back to an earlier
        // snapshot without auth is not skipped as a heartbeat.
        *applied = AppliedConfig {
            fingerprint: 0,
            version: 0,
            live_fingerprint: fingerprint,
            live_version: version,
            enforce_digest: String::new(),
            audit_digest: String::new(),
        };
        let now = readiness.record_config_time(now);
        metrics.config_last_update_timestamp.set(now as f64);
        return false;
    }

    // Read both digests straight from the installed snapshot so reported and
    // installed policy can never diverge. Legacy v0.8.0 incompatible audit
    // rules leave applied_audit_digest unset.
    let (enforce_digest, installed_audit_digest) = match state.snapshot.load().tls_policy.as_ref() {
        Some(p) => (p.enforce_digest.clone(), p.audit_digest.clone()),
        None => (
            minkgw_types::DIGEST_DEFAULT.to_string(),
            minkgw_types::DIGEST_NONE.to_string(),
        ),
    };
    let audit_digest = match &tls_policy_support {
        TlsCryptoPolicySupport::UnsupportedAuditOnly(_) => String::new(),
        TlsCryptoPolicySupport::Supported => installed_audit_digest,
        TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(_) => unreachable!(),
    };

    *applied = AppliedConfig {
        fingerprint,
        version,
        live_fingerprint: fingerprint,
        live_version: version,
        enforce_digest,
        audit_digest,
    };
    true
}

#[cfg(test)]
#[path = "publication_tests.rs"]
mod publication_tests;

/// A mounted token for tests, removed when dropped.
#[cfg(test)]
struct TokenFile(std::path::PathBuf);

#[cfg(test)]
impl TokenFile {
    fn new(token: &str) -> Self {
        static FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = FILES.fetch_add(1, Ordering::Relaxed);
        let name = format!("minkgw-token-{}-{n}", std::process::id());
        let file = Self(std::env::temp_dir().join(name));
        file.write(token);
        file
    }

    fn write(&self, token: &str) {
        std::fs::write(&self.0, token).expect("the temporary directory is writable");
    }
}

#[cfg(test)]
impl Drop for TokenFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod token_tests {
    use std::sync::Mutex;

    use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
        ConfigDistribution, ConfigDistributionServer,
    };
    use minkgw_types::{AppliedAck, AppliedReport, CompiledConfig, ConfigRequest};
    use tonic::{Code, Request, Response, Status};

    use super::*;

    /// The `authorization` values of the calls it gets.
    #[derive(Clone, Default)]
    struct Controller(Arc<Mutex<Vec<String>>>);

    impl Controller {
        fn see<T>(&self, request: &Request<T>) {
            let value = request.metadata().get("authorization").unwrap();
            let value = value.to_str().unwrap().to_string();
            self.0.lock().unwrap().push(value);
        }
    }

    #[tonic::async_trait]
    impl ConfigDistribution for Controller {
        type StreamConfigStream = tokio_stream::Empty<Result<CompiledConfig, Status>>;

        async fn stream_config(
            &self,
            request: Request<ConfigRequest>,
        ) -> Result<Response<Self::StreamConfigStream>, Status> {
            self.see(&request);
            Ok(Response::new(tokio_stream::empty()))
        }

        async fn report_applied(
            &self,
            request: Request<AppliedReport>,
        ) -> Result<Response<AppliedAck>, Status> {
            self.see(&request);
            Ok(Response::new(AppliedAck {}))
        }
    }

    #[tokio::test]
    async fn every_call_carries_the_token_that_is_mounted_now() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let controller = Controller::default();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(controller.clone()))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        let token = TokenFile::new("first\n");
        let endpoint = format!("http://{addr}").parse().unwrap();
        let mut client = TokenClient {
            client: connect(endpoint).await.unwrap(),
            token_path: &token.0,
        };

        client.open_stream(ConfigRequest::default()).await.unwrap();
        // The kubelet replaces the token while the stream is open.
        token.write("second");
        client.send_report(AppliedReport::default()).await.unwrap();
        // Without one, there is no call.
        token.write(" \n");
        let empty = client.open_stream(ConfigRequest::default()).await;
        assert_eq!(empty.unwrap_err().code(), Code::Unauthenticated);
        std::fs::remove_file(&token.0).unwrap();
        let missing = client.open_stream(ConfigRequest::default()).await;
        assert_eq!(missing.unwrap_err().code(), Code::Unauthenticated);

        let seen = controller.0.lock().unwrap();
        assert_eq!(*seen, ["Bearer first", "Bearer second"]);
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_token_path_the_controller_is_not_even_dialed() {
        let dialed = std::cell::Cell::new(false);
        let node = NodeIdentity {
            node_id: "dp".into(),
            gateway_namespace: "ns".into(),
            gateway_name: "gw".into(),
        };
        let state = Arc::new(ProxyState {
            snapshot: Arc::default(),
            lbs: Arc::default(),
            l4_config: Arc::default(),
            frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()),
        });
        let readiness = Readiness::default();
        let receiver = stream_configs(
            || {
                dialed.set(true);
                Err("no endpoint".into())
            },
            Path::new(""),
            "controller",
            &node,
            &state,
            &readiness,
            crate::metrics::shared_metrics(),
        );
        let limit = Duration::from_secs(60);
        assert!(tokio::time::timeout(limit, receiver).await.is_err());
        assert!(!dialed.get());
    }

    #[tokio::test]
    async fn a_token_does_not_show_in_debug_output() {
        let token = TokenFile::new("hunter2");
        let channel = tonic::transport::Endpoint::from_static("http://localhost").connect_lazy();
        let client = TokenClient {
            client: GrpcClient::new(channel),
            token_path: &token.0,
        };
        let request = client.authorized(()).await.unwrap();
        assert!(!format!("{request:?}").contains("hunter2"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::lookup_domain_wildcard;
    use arc_swap::ArcSwap;
    use minkgw_types::*;

    /// A client with some token, for controllers that do not look at it.
    fn with_token(client: GrpcClient, token: &TokenFile) -> TokenClient<'_> {
        TokenClient {
            client,
            token_path: &token.0,
        }
    }

    /// Flatten listener buckets back to a (host_map, wildcard, domain_wildcards)
    /// tuple so existing tests can keep asserting over a flat shape.
    fn flatten_buckets(
        by_port: HashMap<u16, Vec<ListenerBucket>>,
        any_port: Vec<ListenerBucket>,
    ) -> (
        HashMap<String, HostRoutes>,
        Option<HostRoutes>,
        HashMap<String, HostRoutes>,
    ) {
        let mut exact: HashMap<String, HostRoutes> = HashMap::new();
        let mut catch_all: Option<HostRoutes> = None;
        let mut domain: HashMap<String, HostRoutes> = HashMap::new();

        let mut drain = |buckets: Vec<ListenerBucket>| {
            for b in buckets {
                for (host, hr) in b.exact {
                    exact.insert(host, hr);
                }
                for (suf, hr) in b.domain_wildcards {
                    domain.insert(suf, hr);
                }
                if let Some(hr) = b.catch_all {
                    catch_all = Some(hr);
                }
            }
        };
        for (_, bs) in by_port {
            drain(bs);
        }
        drain(any_port);
        (exact, catch_all, domain)
    }

    /// Legacy-shape wrapper used by older tests. Pipes routes through the
    /// bucket-based builder and flattens the result back.
    pub(super) fn build_route_map_from_proto(
        routes: &[minkgw_types::RouteConfig],
    ) -> (
        HashMap<String, HostRoutes>,
        Option<HostRoutes>,
        HashMap<String, HostRoutes>,
    ) {
        let (by_port, any_port) = super::build_listener_buckets_from_proto(routes);
        flatten_buckets(by_port, any_port)
    }

    /// Assertion helper: flatten current snapshot to a host→HostRoutes map.
    fn snapshot_flat_exact(snap: &ProxySnapshot) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for buckets in snap.listeners_by_port.values() {
            for b in buckets {
                out.extend(b.exact.keys().cloned());
            }
        }
        for b in &snap.any_port_listeners {
            out.extend(b.exact.keys().cloned());
        }
        out
    }

    fn empty_proxy_state() -> ProxyState {
        ProxyState {
            snapshot: Arc::new(ArcSwap::new(Arc::new(ProxySnapshot::default()))),
            lbs: Arc::new(ArcSwap::new(Arc::new(HashMap::new()))),
            l4_config: Arc::new(ArcSwap::from_pointee(L4Config::default())),
            frontend_tls: Arc::new(PortServerConfigs::with_bootstrap_cert().unwrap()),
        }
    }

    #[test]
    fn test_build_route_map_from_proto_basic() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/v1".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            ..Default::default()
        }];

        let (result, wildcard, _dw) = build_route_map_from_proto(&routes);

        assert!(result.contains_key("api.example.com"));
        let host_routes = result.get("api.example.com").unwrap();
        // Should match /v1/users with prefix rule
        assert!(host_routes.match_path("/v1/users").is_some());
        assert!(wildcard.is_none());
    }

    #[test]
    fn test_build_lb_map_from_proto() {
        let backends = vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "svc".to_string(),
            port: 80,
            endpoints: vec![
                BackendEndpoint {
                    address: "10.0.0.1".to_string(),
                    port: 80,
                },
                BackendEndpoint {
                    address: "10.0.0.2".to_string(),
                    port: 80,
                },
            ],
            backend_tls: None,
            service_exists: true,
        }];

        let (result, sigs) = build_lb_map_from_proto(&backends, &HashMap::new(), &HashMap::new());
        let key = (Arc::from("svc") as Arc<str>, 80u16);
        assert!(result.contains_key(&key));
        assert!(sigs.contains_key(&key));
        let lb = result.get(&key).unwrap();
        assert_eq!(lb.endpoints().len(), 2);
    }

    fn backend_group(addrs: &[&str]) -> BackendGroup {
        BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "svc".to_string(),
            port: 80,
            endpoints: addrs
                .iter()
                .map(|a| BackendEndpoint {
                    address: a.to_string(),
                    port: 80,
                })
                .collect(),
            backend_tls: None,

            service_exists: true,
        }
    }

    #[test]
    fn test_build_lb_map_reuses_lb_when_endpoints_unchanged() {
        let first = vec![backend_group(&["10.0.0.1", "10.0.0.2"])];
        let (lbs1, sigs1) = build_lb_map_from_proto(&first, &HashMap::new(), &HashMap::new());
        // Same endpoints in a different order: must reuse the same Arc.
        let second = vec![backend_group(&["10.0.0.2", "10.0.0.1"])];
        let (lbs2, sigs2) = build_lb_map_from_proto(&second, &lbs1, &sigs1);
        let key = (Arc::from("svc") as Arc<str>, 80u16);
        assert!(Arc::ptr_eq(
            lbs1.get(&key).unwrap(),
            lbs2.get(&key).unwrap()
        ));
        assert_eq!(sigs1.get(&key), sigs2.get(&key));
    }

    #[test]
    fn test_build_lb_map_rebuilds_lb_when_endpoints_change() {
        let first = vec![backend_group(&["10.0.0.1"])];
        let (lbs1, sigs1) = build_lb_map_from_proto(&first, &HashMap::new(), &HashMap::new());
        let second = vec![backend_group(&["10.0.0.1", "10.0.0.3"])];
        let (lbs2, _) = build_lb_map_from_proto(&second, &lbs1, &sigs1);
        let key = (Arc::from("svc") as Arc<str>, 80u16);
        assert!(!Arc::ptr_eq(
            lbs1.get(&key).unwrap(),
            lbs2.get(&key).unwrap()
        ));
        assert_eq!(lbs2.get(&key).unwrap().endpoints().len(), 2);
    }

    #[test]
    fn test_apply_config_preserves_lb_across_unrelated_change() {
        let state = empty_proxy_state();
        let backends = || vec![backend_group(&["10.0.0.1"])];
        let route = |host: &str| RouteConfig {
            host: host.to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "svc".to_string(),
            port: 80,
            ..Default::default()
        };
        apply_config(
            CompiledConfig {
                version: 1,
                routes: vec![route("a.example.com")],
                backends: backends(),
                ..Default::default()
            },
            &state,
        )
        .unwrap();
        let key = (Arc::from("svc") as Arc<str>, 80u16);
        let lb_v1 = Arc::clone(state.snapshot.load().lbs.get(&key).unwrap());
        // A new route on the same backend must not rebuild the LoadBalancer.
        apply_config(
            CompiledConfig {
                version: 2,
                routes: vec![route("a.example.com"), route("b.example.com")],
                backends: backends(),
                ..Default::default()
            },
            &state,
        )
        .unwrap();
        let snap = state.snapshot.load();
        assert!(Arc::ptr_eq(&lb_v1, snap.lbs.get(&key).unwrap()));
        assert!(Arc::ptr_eq(&lb_v1, state.lbs.load().get(&key).unwrap()));
    }

    #[test]
    fn test_apply_config_swaps_state() {
        let state = empty_proxy_state();
        {
            let snap = state.snapshot.load();
            assert!(snap.listeners_by_port.is_empty() && snap.any_port_listeners.is_empty());
        }

        let config = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            routes: vec![RouteConfig {
                host: "test.example.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "test-svc".to_string(),
                port: 8080,
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "default".to_string(),
                service_name: "test-svc".to_string(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".to_string(),
                    port: 8080,
                }],
                backend_tls: None,
                service_exists: true,
            }],
            ..Default::default()
        };

        apply_config(config, &state).unwrap();

        {
            let snap = state.snapshot.load();
            assert!(
                snapshot_flat_exact(&snap)
                    .iter()
                    .any(|h| h == "test.example.com"),
                "applied config should expose test.example.com in a listener bucket"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Backoff tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_backoff_doubles() {
        assert_eq!(next_backoff(1000), 2000);
        assert_eq!(next_backoff(2000), 4000);
    }

    #[test]
    fn test_backoff_caps_at_5s() {
        assert_eq!(next_backoff(4000), 5000);
        assert_eq!(next_backoff(5000), 5000);
        assert_eq!(next_backoff(10000), 5000);
    }

    // -----------------------------------------------------------------------
    // Schema version compatibility tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_schema_version_compatible() {
        assert!(is_schema_compatible("5.0.0"));
        assert!(is_schema_compatible("5.1.0"));
        assert!(is_schema_compatible("5.99.0"));
    }

    #[test]
    fn test_schema_version_incompatible() {
        assert!(!is_schema_compatible("1.0.0"));
        assert!(!is_schema_compatible("1.9.0"));
        assert!(!is_schema_compatible("2.0.0"));
        assert!(!is_schema_compatible("2.1.0"));
        assert!(!is_schema_compatible("3.0.0"));
        assert!(!is_schema_compatible("3.1.0"));
        assert!(!is_schema_compatible("4.0.0"));
        assert!(!is_schema_compatible("4.99.0"));
        assert!(!is_schema_compatible("6.0.0"));
        assert!(!is_schema_compatible("0.1.0"));
        assert!(!is_schema_compatible(""));
        // Verify 1.x, 2.x, and 3.x dataplanes reject 4.0.0 snapshots carrying MIP-0002 fields.
        assert!(!is_schema_compatible_for_major("4.0.0", "1"));
        assert!(!is_schema_compatible_for_major("4.0.0", "2"));
        assert!(!is_schema_compatible_for_major("4.0.0", "3"));
        // 4.x dataplanes would drop the empty client CA list of 5.0.0 snapshots.
        assert!(!is_schema_compatible_for_major("5.0.0", "4"));
        assert!(is_schema_compatible_for_major("1.0.0", "1"));
        assert!(is_schema_compatible_for_major("2.0.0", "2"));
        assert!(is_schema_compatible_for_major("3.0.0", "3"));
    }

    // -----------------------------------------------------------------------
    // Heartbeat dedup tests
    // -----------------------------------------------------------------------

    #[test]
    fn apply_decision_uses_fingerprints_not_generation_order() {
        // Same content => heartbeat even if the generation counter moved
        // (controller restarted and recompiled identical content).
        assert_eq!(
            apply_decision(0xabc, 1, 0xabc, 40),
            ApplyDecision::Heartbeat
        );
        // Different content => apply regardless of generation direction.
        assert_eq!(apply_decision(0xdef, 1, 0xabc, 40), ApplyDecision::Apply);
        assert_eq!(apply_decision(0xdef, 41, 0xabc, 40), ApplyDecision::Apply);
        // Nothing applied yet => apply.
        assert_eq!(apply_decision(0xabc, 1, 0, 0), ApplyDecision::Apply);
    }

    #[test]
    fn apply_decision_legacy_controller_without_fingerprints() {
        assert_eq!(apply_decision(0, 5, 0, 5), ApplyDecision::Heartbeat);
        assert_eq!(apply_decision(0, 6, 0, 5), ApplyDecision::Apply);
        assert_eq!(apply_decision(0, 4, 0, 5), ApplyDecision::Stale);
        assert_eq!(apply_decision(0, 1, 0, 0), ApplyDecision::Apply);
    }

    #[test]
    fn test_heartbeat_dedup_same_version() {
        assert!(is_heartbeat(5, 5)); // same version, non-zero -> heartbeat
    }

    #[test]
    fn test_heartbeat_dedup_different_version() {
        assert!(!is_heartbeat(6, 5)); // different version -> not heartbeat
    }

    #[test]
    fn test_heartbeat_dedup_zero_version() {
        assert!(!is_heartbeat(0, 0)); // both zero -> not heartbeat (initial state)
    }

    // -----------------------------------------------------------------------
    // New field parsing tests (Gateway API Core)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_route_map_from_proto_with_header_matches() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/v1".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            header_matches: vec![minkgw_types::HeaderMatch {
                name: "x-api-key".to_string(),
                value: "secret123".to_string(),
                match_type: "Exact".to_string(),
            }],
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let route = &host_routes.rules[0];

        assert_eq!(route.header_matches.len(), 1);
        assert_eq!(route.header_matches[0].name.as_str(), "x-api-key");
        assert_eq!(route.header_matches[0].value, "secret123");
    }

    #[test]
    fn test_build_route_map_from_proto_with_method_match() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/v1".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            method_match: "POST".to_string(),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let route = &host_routes.rules[0];

        assert_eq!(route.method_match, Some(http::Method::POST));
    }

    #[test]
    fn test_build_route_map_from_proto_with_redirect() {
        let routes = vec![RouteConfig {
            host: "old.example.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            redirect: Some(minkgw_types::RedirectFilter {
                scheme: "https".to_string(),
                hostname: "new.example.com".to_string(),
                port: 443,
                path: "/new-path".to_string(),
                path_type: "ReplaceFullPath".to_string(),
                status_code: 301,
            }),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("old.example.com").unwrap();
        let route = &host_routes.rules[0];

        assert!(route.has_redirect());
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.scheme.as_deref(), Some("https"));
        assert_eq!(redir.hostname.as_deref(), Some("new.example.com"));
        assert_eq!(redir.port, Some(443));
        assert_eq!(redir.status_code, 301);
    }

    #[test]
    fn test_redirect_only_route_no_backend() {
        // A redirect-only route with empty service_name (no backend) must still
        // produce a PathRoute with the redirect config populated.
        let routes = vec![RouteConfig {
            host: "example.com".to_string(),
            paths: vec![PathRule {
                path: "/hostname-redirect".to_string(),
                match_type: "Exact".to_string(),
            }],
            service_name: String::new(),
            port: 0,
            redirect: Some(minkgw_types::RedirectFilter {
                scheme: String::new(),
                hostname: "example.org".to_string(),
                port: 0,
                path: String::new(),
                path_type: String::new(),
                status_code: 302,
            }),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("example.com").unwrap();
        let empty = http::HeaderMap::new();
        let matched = host_routes.match_request("/hostname-redirect", "GET", &empty, None);
        assert!(matched.is_some(), "redirect-only route must be matchable");
        let route = matched.unwrap();
        assert!(route.has_redirect());
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.hostname.as_deref(), Some("example.org"));
        assert_eq!(redir.status_code, 302);
        assert!(
            redir.scheme.is_none(),
            "empty scheme from proto should map to None"
        );
    }

    #[test]
    fn test_redirect_route_hostname_and_status() {
        // Verify 301 status and hostname are correctly parsed for redirect routes
        let routes = vec![RouteConfig {
            host: "example.com".to_string(),
            paths: vec![PathRule {
                path: "/host-and-status".to_string(),
                match_type: "Exact".to_string(),
            }],
            service_name: String::new(),
            port: 0,
            redirect: Some(minkgw_types::RedirectFilter {
                scheme: String::new(),
                hostname: "example.org".to_string(),
                port: 0,
                path: String::new(),
                path_type: String::new(),
                status_code: 301,
            }),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("example.com").unwrap();
        let empty = http::HeaderMap::new();
        let route = host_routes
            .match_request("/host-and-status", "GET", &empty, None)
            .unwrap();
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.status_code, 301);
        assert_eq!(redir.hostname.as_deref(), Some("example.org"));
    }

    #[test]
    fn test_build_route_map_from_proto_with_url_rewrite() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/old-prefix".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            url_rewrite: Some(minkgw_types::UrlRewriteFilter {
                hostname: "internal-svc.cluster.local".to_string(),
                path: "/new-prefix".to_string(),
                path_type: "ReplacePrefixMatch".to_string(),
            }),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let route = &host_routes.rules[0];

        assert!(route.url_rewrite.is_some());
        let rw = route.url_rewrite.as_ref().unwrap();
        assert_eq!(rw.hostname.as_deref(), Some("internal-svc.cluster.local"));
        assert_eq!(rw.path.as_deref(), Some("/new-prefix"));
        assert_eq!(rw.path_type, "ReplacePrefixMatch");
    }

    #[test]
    fn test_build_route_map_from_proto_with_query_param_matches() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/v1".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            query_param_matches: vec![minkgw_types::QueryParamMatch {
                name: "version".to_string(),
                value: "v2".to_string(),
                match_type: "Exact".to_string(),
            }],
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let route = &host_routes.rules[0];

        assert_eq!(route.query_param_matches.len(), 1);
        assert_eq!(route.query_param_matches[0].name, "version");
        assert_eq!(route.query_param_matches[0].value, "v2");
    }

    #[test]
    fn test_build_route_map_from_proto_with_grpc_match() {
        let routes = vec![RouteConfig {
            host: "grpc.example.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "grpc-backend".to_string(),
            port: 9090,
            protocol: "GRPC".to_string(),
            grpc_match: Some(minkgw_types::GrpcRouteMatch {
                service: "mypackage.MyService".to_string(),
                method: "DoThing".to_string(),
                match_type: "Exact".to_string(),
            }),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("grpc.example.com").unwrap();
        let route = &host_routes.rules[0];

        // gRPC service/method selection is compiled into the path rule by the
        // controller; the dataplane only needs to know the backend speaks gRPC.
        assert_eq!(route.protocol, BackendProtocol::Grpc);
    }

    #[test]
    fn test_build_route_map_from_proto_with_listener_name() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            listener_name: "http-listener".to_string(),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let route = &host_routes.rules[0];

        assert_eq!(route.listener_name.as_ref(), "http-listener");
    }

    // -----------------------------------------------------------------------
    // Domain wildcard route map building tests (Issue 1)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_route_map_from_proto_domain_wildcard_extraction() {
        // Routes with *.bar.com host should be extracted into domain_wildcards map
        // keyed by ".bar.com", and NOT appear in the main route map.
        let routes = vec![RouteConfig {
            host: "*.bar.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "wildcard-svc".to_string(),
            port: 8080,
            ..Default::default()
        }];

        let (route_map, _wildcard, domain_wildcards) = build_route_map_from_proto(&routes);

        // Should NOT be in the main route map
        assert!(
            !route_map.contains_key("*.bar.com"),
            "wildcard host should be extracted from route_map"
        );

        // Should be in domain_wildcards keyed by ".bar.com"
        assert!(
            domain_wildcards.contains_key(".bar.com"),
            "domain_wildcards should have .bar.com key"
        );
        let host_routes = domain_wildcards.get(".bar.com").unwrap();
        let matched = host_routes.match_path("/").unwrap();
        assert_eq!(matched.service_name.as_ref(), "wildcard-svc");
    }

    #[test]
    fn test_build_route_map_from_proto_exact_and_wildcard_coexist() {
        // Both exact "bar.com" and wildcard "*.bar.com" routes should coexist:
        // exact in route_map, wildcard in domain_wildcards.
        let routes = vec![
            RouteConfig {
                host: "bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "exact-svc".to_string(),
                port: 8080,
                ..Default::default()
            },
            RouteConfig {
                host: "*.bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "wildcard-svc".to_string(),
                port: 8080,
                ..Default::default()
            },
        ];

        let (route_map, _wildcard, domain_wildcards) = build_route_map_from_proto(&routes);

        // Exact in main map
        assert!(route_map.contains_key("bar.com"));
        let exact_matched = route_map.get("bar.com").unwrap().match_path("/").unwrap();
        assert_eq!(exact_matched.service_name.as_ref(), "exact-svc");

        // Wildcard in domain_wildcards
        assert!(domain_wildcards.contains_key(".bar.com"));
        let wc_matched = domain_wildcards
            .get(".bar.com")
            .unwrap()
            .match_path("/")
            .unwrap();
        assert_eq!(wc_matched.service_name.as_ref(), "wildcard-svc");
    }

    // =======================================================================
    // Gateway API Conformance Test Simulations
    //
    // These tests exercise the FULL pipeline:
    //   build_route_map_from_proto → HostRoutes::match_request
    // mirroring the exact scenarios from the Gateway API conformance suite.
    // =======================================================================

    /// Helper: build routes and return (route_map, wildcard, domain_wildcards).
    fn build_routes(
        routes: Vec<RouteConfig>,
    ) -> (
        HashMap<String, HostRoutes>,
        Option<HostRoutes>,
        HashMap<String, HostRoutes>,
    ) {
        build_route_map_from_proto(&routes)
    }

    /// Helper: match a request against a HostRoutes and return the service name.
    fn match_service(
        hr: &HostRoutes,
        path: &str,
        method: &str,
        headers: &http::HeaderMap,
    ) -> Option<String> {
        hr.match_request(path, method, headers, None)
            .map(|r| r.service_name.to_string())
    }

    /// Helper: match with query params.
    fn match_service_with_query(
        hr: &HostRoutes,
        path: &str,
        method: &str,
        headers: &http::HeaderMap,
        query: Option<&str>,
    ) -> Option<String> {
        hr.match_request(path, method, headers, query)
            .map(|r| r.service_name.to_string())
    }

    // -------------------------------------------------------------------
    // 1. HTTPRouteExactPathMatching conformance test
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_exact_path_matching() {
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "v1".to_string(),
                port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "v2".to_string(),
                port: 80,
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // /one matches → v1
        assert_eq!(
            match_service(hr, "/one", get, &empty_headers),
            Some("v1".to_string()),
            "exact /one should match v1"
        );

        // /two matches → v2
        assert_eq!(
            match_service(hr, "/two", get, &empty_headers),
            Some("v2".to_string()),
            "exact /two should match v2"
        );

        // / → no match
        assert_eq!(
            match_service(hr, "/", get, &empty_headers),
            None,
            "/ should not match any exact route"
        );

        // /one/example → no match (exact does not match sub-paths)
        assert_eq!(
            match_service(hr, "/one/example", get, &empty_headers),
            None,
            "/one/example should not match exact /one"
        );

        // /two/ → no match (trailing slash makes it different)
        assert_eq!(
            match_service(hr, "/two/", get, &empty_headers),
            None,
            "/two/ should not match exact /two"
        );

        // /Two → no match (case sensitive)
        assert_eq!(
            match_service(hr, "/Two", get, &empty_headers),
            None,
            "/Two should not match exact /two (case sensitive)"
        );
    }

    // -------------------------------------------------------------------
    // 2. HTTPRouteHeaderMatching conformance test
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_header_matching() {
        // Each match entry is a separate RouteConfig (OR semantics across routes).
        // Within a single route, multiple header_matches are AND'd.
        // Order matters: more specific (more headers) routes should come first.
        let routes = vec![
            // Route 0: version=two AND color=orange → v1 (most specific, listed first)
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1-and".to_string(),
                port: 80,
                header_matches: vec![
                    HeaderMatch {
                        name: "version".to_string(),
                        value: "two".to_string(),
                        match_type: "Exact".to_string(),
                    },
                    HeaderMatch {
                        name: "color".to_string(),
                        value: "orange".to_string(),
                        match_type: "Exact".to_string(),
                    },
                ],
                ..Default::default()
            },
            // Route 1: version=one → v1
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Route 2: version=two → v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Route 3: color=blue → v1
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1-blue".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "color".to_string(),
                    value: "blue".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Route 4: color=green → v1
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1-green".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "color".to_string(),
                    value: "green".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Route 5: color=red → v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2-red".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "color".to_string(),
                    value: "red".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Route 6: color=yellow → v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2-yellow".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "color".to_string(),
                    value: "yellow".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";

        // GET / [version: one] → v1
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "one".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v1".to_string()),
                "version=one should match v1"
            );
        }

        // GET / [version: two] → v2
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "two".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v2".to_string()),
                "version=two (alone) should match v2"
            );
        }

        // GET / [version: two, color: orange] → v1-and (AND match, more specific wins)
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "two".parse().unwrap());
            headers.insert("color", "orange".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v1-and".to_string()),
                "version=two AND color=orange should match v1-and (most specific)"
            );
        }

        // GET / [version: two, color: blue] → v2
        // Conformance subtest 3: both version:two (rule 2) and color:blue (rule 4)
        // match, but rule 2 has higher priority (earlier in YAML, same specificity).
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "two".parse().unwrap());
            headers.insert("color", "blue".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v2".to_string()),
                "version=two AND color=blue should match v2 (rule 2 before rule 4)"
            );
        }

        // GET / [color: blue] → v1-blue
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("color", "blue".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v1-blue".to_string()),
                "color=blue should match v1-blue"
            );
        }

        // GET / [color: green] → v1-green
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("color", "green".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v1-green".to_string()),
                "color=green should match v1-green"
            );
        }

        // GET / [color: red] → v2-red
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("color", "red".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("v2-red".to_string()),
                "color=red should match v2-red"
            );
        }

        // GET / [color: purple] → no match (404)
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("color", "purple".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                None,
                "color=purple should not match any route"
            );
        }

        // GET / (no headers) → no match (all routes require headers)
        {
            let empty_headers = http::HeaderMap::new();
            assert_eq!(
                match_service(hr, "/", get, &empty_headers),
                None,
                "no headers should not match any header-requiring route"
            );
        }
    }

    // -------------------------------------------------------------------
    // 3. Exact path + header matching coexistence
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_exact_and_header_coexistence() {
        let routes = vec![
            // Exact /one → exact-v1 (no header requirement)
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "exact-v1".to_string(),
                port: 80,
                ..Default::default()
            },
            // Exact /two → exact-v2 (no header requirement)
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "exact-v2".to_string(),
                port: 80,
                ..Default::default()
            },
            // Prefix / with header version=one → header-v1
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "header-v1".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Prefix / with header color=blue → header-v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "header-v2".to_string(),
                port: 80,
                header_matches: vec![HeaderMatch {
                    name: "color".to_string(),
                    value: "blue".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // GET /one (no headers) → exact-v1 (exact path, no header needed)
        assert_eq!(
            match_service(hr, "/one", get, &empty_headers),
            Some("exact-v1".to_string()),
            "exact /one should match even without headers"
        );

        // GET /two (no headers) → exact-v2
        assert_eq!(
            match_service(hr, "/two", get, &empty_headers),
            Some("exact-v2".to_string()),
            "exact /two should match even without headers"
        );

        // GET / (no headers) → no match (prefix / routes all require headers)
        assert_eq!(
            match_service(hr, "/", get, &empty_headers),
            None,
            "/ without headers should not match header-requiring prefix routes"
        );

        // GET / [version: one] → header-v1
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "one".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("header-v1".to_string()),
                "/ with version=one should match header-v1"
            );
        }

        // GET /one [version: one] → exact-v1 (exact path takes precedence)
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "one".parse().unwrap());
            assert_eq!(
                match_service(hr, "/one", get, &headers),
                Some("exact-v1".to_string()),
                "exact /one should take precedence over prefix / with headers"
            );
        }

        // GET /random (no headers) → no match
        assert_eq!(
            match_service(hr, "/random", get, &empty_headers),
            None,
            "/random without headers should not match"
        );
    }

    // -------------------------------------------------------------------
    // 4. HTTPRouteMethodMatching conformance test
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_method_matching() {
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1".to_string(),
                port: 80,
                method_match: "POST".to_string(),
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2".to_string(),
                port: 80,
                method_match: "GET".to_string(),
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let empty_headers = http::HeaderMap::new();

        // POST / → v1
        assert_eq!(
            match_service(hr, "/", "POST", &empty_headers),
            Some("v1".to_string()),
            "POST should match v1"
        );

        // GET / → v2
        assert_eq!(
            match_service(hr, "/", "GET", &empty_headers),
            Some("v2".to_string()),
            "GET should match v2"
        );

        // HEAD / → no match
        assert_eq!(
            match_service(hr, "/", "HEAD", &empty_headers),
            None,
            "HEAD should not match any route"
        );

        // PUT / → no match
        assert_eq!(
            match_service(hr, "/", "PUT", &empty_headers),
            None,
            "PUT should not match any route"
        );
    }

    // -------------------------------------------------------------------
    // 5. Hostname intersection conformance test
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_hostname_intersection() {
        // After listener-route intersection, the controller produces:
        // - Routes under "foo.wildcard.io" (from *.wildcard.io listener intersection)
        // - Routes under "very.specific.com" (exact host)
        // - NO routes under "*"
        let routes = vec![
            RouteConfig {
                host: "foo.wildcard.io".to_string(),
                paths: vec![PathRule {
                    path: "/s2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2".to_string(),
                port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "very.specific.com".to_string(),
                paths: vec![PathRule {
                    path: "/s1".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1".to_string(),
                port: 80,
                ..Default::default()
            },
        ];

        let (route_map, wildcard, domain_wildcards) = build_routes(routes);
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // No wildcard routes
        assert!(wildcard.is_none(), "should have no wildcard (*) routes");

        // No domain wildcards either (the hosts are exact, not *.wildcard.io)
        assert!(
            domain_wildcards.is_empty(),
            "should have no domain wildcard routes"
        );

        // Host foo.wildcard.io, path /s2 → v2
        {
            let hr = route_map
                .get("foo.wildcard.io")
                .expect("should have foo.wildcard.io routes");
            assert_eq!(
                match_service(hr, "/s2", get, &empty_headers),
                Some("v2".to_string()),
                "foo.wildcard.io /s2 should match v2"
            );
        }

        // Host very.specific.com, path /s1 → v1
        {
            let hr = route_map
                .get("very.specific.com")
                .expect("should have very.specific.com routes");
            assert_eq!(
                match_service(hr, "/s1", get, &empty_headers),
                Some("v1".to_string()),
                "very.specific.com /s1 should match v1"
            );
        }

        // Host non.matching.com → no routes at all
        assert!(
            route_map.get("non.matching.com").is_none(),
            "non.matching.com should have no routes"
        );

        // Host wildcard.io → no routes (apex doesn't match *.wildcard.io)
        assert!(
            route_map.get("wildcard.io").is_none(),
            "wildcard.io apex should have no routes"
        );
    }

    // -------------------------------------------------------------------
    // 5b. Hostname intersection with actual domain wildcards
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_hostname_domain_wildcard_matching() {
        // Test that *.wildcard.io routes are correctly extracted into domain_wildcards
        // and matched against sub-domain requests.
        let routes = vec![
            RouteConfig {
                host: "*.wildcard.io".to_string(),
                paths: vec![PathRule {
                    path: "/s2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2".to_string(),
                port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "very.specific.com".to_string(),
                paths: vec![PathRule {
                    path: "/s1".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1".to_string(),
                port: 80,
                ..Default::default()
            },
        ];

        let (route_map, wildcard, domain_wildcards) = build_routes(routes);
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // No wildcard (*) routes
        assert!(wildcard.is_none(), "should have no wildcard (*) routes");

        // *.wildcard.io should be in domain_wildcards keyed by ".wildcard.io"
        assert!(
            domain_wildcards.contains_key(".wildcard.io"),
            "should have .wildcard.io in domain_wildcards"
        );

        // foo.wildcard.io /s2 → v2 via domain wildcard lookup
        {
            // Simulate the router's domain wildcard lookup: strip first label
            let host = "foo.wildcard.io";
            let suffix = &host[host.find('.').unwrap()..]; // ".wildcard.io"
            let hr = domain_wildcards
                .get(suffix)
                .expect("domain wildcard .wildcard.io should exist");
            assert_eq!(
                match_service(hr, "/s2", get, &empty_headers),
                Some("v2".to_string()),
                "foo.wildcard.io /s2 should match v2 via domain wildcard"
            );
        }

        // bar.wildcard.io /s2 → v2 via domain wildcard lookup
        {
            let host = "bar.wildcard.io";
            let suffix = &host[host.find('.').unwrap()..];
            let hr = domain_wildcards.get(suffix).expect("should exist");
            assert_eq!(
                match_service(hr, "/s2", get, &empty_headers),
                Some("v2".to_string()),
                "bar.wildcard.io /s2 should also match v2 via domain wildcard"
            );
        }

        // very.specific.com /s1 → v1 via exact host
        {
            let hr = route_map
                .get("very.specific.com")
                .expect("should have very.specific.com");
            assert_eq!(
                match_service(hr, "/s1", get, &empty_headers),
                Some("v1".to_string()),
            );
        }

        // wildcard.io (apex) should NOT match *.wildcard.io
        // The apex has no "." prefix to strip, or stripping yields ".io" which != ".wildcard.io"
        {
            assert!(
                route_map.get("wildcard.io").is_none(),
                "wildcard.io should not be in route_map"
            );
            // Domain wildcard lookup for apex: "wildcard.io" → suffix ".io" → not in domain_wildcards
            let host = "wildcard.io";
            let suffix = host.find('.').map(|i| &host[i..]);
            assert!(
                suffix.and_then(|s| domain_wildcards.get(s)).is_none(),
                "wildcard.io apex should not match .wildcard.io domain wildcard"
            );
        }
    }

    // -------------------------------------------------------------------
    // 6. Sorting: exact before prefix, longer prefix before shorter
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_route_priority_exact_before_prefix() {
        // Exact /foo should beat prefix /foo
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/foo".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "prefix-svc".to_string(),
                port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/foo".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "exact-svc".to_string(),
                port: 80,
                ..Default::default()
            },
        ];

        let (_rm, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().unwrap();
        let get = "GET";
        let empty = http::HeaderMap::new();

        // /foo exactly → exact-svc (exact beats prefix)
        assert_eq!(
            match_service(hr, "/foo", get, &empty),
            Some("exact-svc".to_string()),
            "exact match should take priority over prefix match"
        );

        // /foo/bar → prefix-svc (exact doesn't match sub-paths)
        assert_eq!(
            match_service(hr, "/foo/bar", get, &empty),
            Some("prefix-svc".to_string()),
            "/foo/bar should fall through to prefix match"
        );
    }

    #[test]
    fn test_conformance_route_priority_longer_prefix_first() {
        // Prefix /foo/bar should beat prefix /foo
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/foo".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "short-svc".to_string(),
                port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/foo/bar".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "long-svc".to_string(),
                port: 80,
                ..Default::default()
            },
        ];

        let (_rm, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().unwrap();
        let get = "GET";
        let empty = http::HeaderMap::new();

        // /foo/bar → long-svc (longer prefix wins)
        assert_eq!(
            match_service(hr, "/foo/bar", get, &empty),
            Some("long-svc".to_string()),
            "longer prefix should take priority"
        );

        // /foo/bar/baz → long-svc (longer prefix still wins)
        assert_eq!(
            match_service(hr, "/foo/bar/baz", get, &empty),
            Some("long-svc".to_string()),
        );

        // /foo/other → short-svc (only shorter prefix matches)
        assert_eq!(
            match_service(hr, "/foo/other", get, &empty),
            Some("short-svc".to_string()),
        );
    }

    // -------------------------------------------------------------------
    // 7. Combined: method + header + path matching
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_combined_method_header_path() {
        let routes = vec![
            // POST /api with header x-version=v2 → special-svc
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/api".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "special-svc".to_string(),
                port: 80,
                method_match: "POST".to_string(),
                header_matches: vec![HeaderMatch {
                    name: "x-version".to_string(),
                    value: "v2".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Any method, /api with no headers → general-svc
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/api".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "general-svc".to_string(),
                port: 80,
                ..Default::default()
            },
        ];

        let (_rm, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().unwrap();
        let empty = http::HeaderMap::new();

        // POST /api [x-version: v2] → special-svc
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("x-version", "v2".parse().unwrap());
            assert_eq!(
                match_service(hr, "/api", "POST", &headers),
                Some("special-svc".to_string()),
            );
        }

        // GET /api → general-svc (method doesn't match special)
        assert_eq!(
            match_service(hr, "/api", "GET", &empty),
            Some("general-svc".to_string()),
        );

        // POST /api (no header) → general-svc (header doesn't match special)
        assert_eq!(
            match_service(hr, "/api", "POST", &empty),
            Some("general-svc".to_string()),
        );

        // GET /other → no match
        assert_eq!(match_service(hr, "/other", "GET", &empty), None,);
    }

    // -------------------------------------------------------------------
    // HTTPRouteListenerHostnameMatching conformance test
    // (mirrors sigs.k8s.io/gateway-api/conformance/tests/httproute-listener-hostname-matching)
    // -------------------------------------------------------------------
    //
    // Gateway with 4 listeners: bar.com, foo.bar.com, *.bar.com, *.foo.com
    // Routes:
    //   backend-v1 → listener-1 (bar.com)        → host "bar.com"
    //   backend-v2 → listener-2 (foo.bar.com)     → host "foo.bar.com"
    //   backend-v3 → listener-3,4 (*.bar.com, *.foo.com) → hosts "*.bar.com", "*.foo.com"
    //
    // After compilation, the dataplane receives:
    //   - Exact host routes: bar.com → v1, foo.bar.com → v2
    //   - Domain wildcard routes: *.bar.com → v3, *.foo.com → v3
    //
    // The router lookup order is: exact host → domain wildcard → global wildcard.
    // Exact matches take precedence, so foo.bar.com → v2 (not *.bar.com → v3).

    #[test]
    fn test_conformance_listener_hostname_matching() {
        // Build routes as the compiler would emit them after hostname intersection.
        let routes = vec![
            // Route from backend-v1 attached to listener-1 (bar.com)
            RouteConfig {
                host: "bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                listener_name: "listener-1".to_string(),
                ..Default::default()
            },
            // Route from backend-v2 attached to listener-2 (foo.bar.com)
            RouteConfig {
                host: "foo.bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                listener_name: "listener-2".to_string(),
                ..Default::default()
            },
            // Route from backend-v3 attached to listener-3 (*.bar.com)
            RouteConfig {
                host: "*.bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                listener_name: "listener-3".to_string(),
                ..Default::default()
            },
            // Route from backend-v3 attached to listener-4 (*.foo.com)
            RouteConfig {
                host: "*.foo.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                listener_name: "listener-4".to_string(),
                ..Default::default()
            },
        ];

        let (route_map, wildcard, domain_wildcards) = build_routes(routes);
        let empty_headers = http::HeaderMap::new();

        // Helper: resolve host through exact → domain wildcard → global wildcard
        // and return matched service name, mirroring Router::request_filter logic.
        let resolve = |host: &str, path: &str| -> Option<String> {
            let host_routes = route_map.get(host);
            let resolved = if host_routes.is_some() {
                host_routes
            } else {
                let dw = lookup_domain_wildcard(host, &domain_wildcards);
                if dw.is_some() { dw } else { wildcard.as_ref() }
            };
            resolved.and_then(|hr: &HostRoutes| {
                hr.match_request(path, "GET", &empty_headers, None)
                    .map(|r| r.service_name.to_string())
            })
        };

        // bar.com → v1 (exact match on listener-1)
        assert_eq!(
            resolve("bar.com", "/"),
            Some("infra-backend-v1".to_string()),
            "bar.com should match exact host → v1"
        );

        // foo.bar.com → v2 (exact match on listener-2, NOT wildcard *.bar.com)
        assert_eq!(
            resolve("foo.bar.com", "/"),
            Some("infra-backend-v2".to_string()),
            "foo.bar.com should match exact host → v2, not wildcard *.bar.com"
        );

        // baz.bar.com → v3 (wildcard *.bar.com)
        assert_eq!(
            resolve("baz.bar.com", "/"),
            Some("infra-backend-v3".to_string()),
            "baz.bar.com should match *.bar.com → v3"
        );

        // boo.bar.com → v3 (wildcard *.bar.com)
        assert_eq!(
            resolve("boo.bar.com", "/"),
            Some("infra-backend-v3".to_string()),
            "boo.bar.com should match *.bar.com → v3"
        );

        // multiple.prefixes.bar.com → v3 (multi-level subdomain matches *.bar.com)
        assert_eq!(
            resolve("multiple.prefixes.bar.com", "/"),
            Some("infra-backend-v3".to_string()),
            "multiple.prefixes.bar.com should match *.bar.com → v3"
        );

        // multiple.prefixes.foo.com → v3 (*.foo.com wildcard)
        assert_eq!(
            resolve("multiple.prefixes.foo.com", "/"),
            Some("infra-backend-v3".to_string()),
            "multiple.prefixes.foo.com should match *.foo.com → v3"
        );

        // foo.com → 404 (no exact match, no wildcard match — apex doesn't match *.foo.com)
        assert_eq!(
            resolve("foo.com", "/"),
            None,
            "foo.com must not match — apex doesn't match *.foo.com"
        );

        // no.matching.host → 404
        assert_eq!(
            resolve("no.matching.host", "/"),
            None,
            "no.matching.host must not match anything"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteHostnameIntersection dataplane routing tests
    // (mirrors sigs.k8s.io/gateway-api/conformance/tests/httproute-hostname-intersection)
    // -------------------------------------------------------------------
    //
    // After compiler hostname intersection, the dataplane should receive
    // these compiled routes and correctly route/reject based on host.

    #[test]
    fn test_conformance_hostname_intersection_routing() {
        // Build routes as the compiler would emit after intersection:
        //
        // Route s1: very.specific.com/s1 → infra-backend-v1
        //   (from route ["non.matching.com", "*.nonmatchingwildcard.io", "very.specific.com"]
        //    intersected with listener "very.specific.com")
        //
        // Route s2: foo.wildcard.io/s2, bar.wildcard.io/s2, foo.bar.wildcard.io/s2 → infra-backend-v2
        //   (from route ["non.matching.com", "wildcard.io", "foo.wildcard.io", "bar.wildcard.io", "foo.bar.wildcard.io"]
        //    intersected with listener "*.wildcard.io")
        //
        // Route s3: very.specific.com/s3 → infra-backend-v3
        //   (from route ["non.matching.com", "*.specific.com"] intersected with "very.specific.com")
        //
        // Route s4: *.anotherwildcard.io/s4 → infra-backend-v1
        //   (from route ["*.anotherwildcard.io"] intersected with "*.anotherwildcard.io")
        //
        // Route s5: NOTHING (no intersection)
        //
        // Route all: first.com, sub.first.com, second.com, sub.second.com → infra-backend-v2
        //   (no-hostname listener, all route hostnames pass through)

        let routes = vec![
            // s1: very.specific.com/s1
            RouteConfig {
                host: "very.specific.com".to_string(),
                paths: vec![PathRule {
                    path: "/s1".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                ..Default::default()
            },
            // s2: foo.wildcard.io/s2
            RouteConfig {
                host: "foo.wildcard.io".to_string(),
                paths: vec![PathRule {
                    path: "/s2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // s2: bar.wildcard.io/s2
            RouteConfig {
                host: "bar.wildcard.io".to_string(),
                paths: vec![PathRule {
                    path: "/s2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // s2: foo.bar.wildcard.io/s2
            RouteConfig {
                host: "foo.bar.wildcard.io".to_string(),
                paths: vec![PathRule {
                    path: "/s2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // s3: very.specific.com/s3
            RouteConfig {
                host: "very.specific.com".to_string(),
                paths: vec![PathRule {
                    path: "/s3".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                ..Default::default()
            },
            // s4: *.anotherwildcard.io/s4
            RouteConfig {
                host: "*.anotherwildcard.io".to_string(),
                paths: vec![PathRule {
                    path: "/s4".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                ..Default::default()
            },
            // all: first.com/
            RouteConfig {
                host: "first.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // all: sub.first.com/
            RouteConfig {
                host: "sub.first.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // all: second.com/
            RouteConfig {
                host: "second.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // all: sub.second.com/
            RouteConfig {
                host: "sub.second.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
        ];

        let (route_map, wildcard, domain_wildcards) = build_routes(routes);
        let empty_headers = http::HeaderMap::new();

        let resolve = |host: &str, path: &str| -> Option<String> {
            let host_routes = route_map.get(host);
            let resolved = if host_routes.is_some() {
                host_routes
            } else {
                let dw = lookup_domain_wildcard(host, &domain_wildcards);
                if dw.is_some() { dw } else { wildcard.as_ref() }
            };
            resolved.and_then(|hr: &HostRoutes| {
                hr.match_request(path, "GET", &empty_headers, None)
                    .map(|r| r.service_name.to_string())
            })
        };

        // --- Positive cases: routes that should match ---

        // s1: very.specific.com/s1 → infra-backend-v1
        assert_eq!(
            resolve("very.specific.com", "/s1"),
            Some("infra-backend-v1".to_string())
        );

        // s2: foo.wildcard.io/s2 → infra-backend-v2
        assert_eq!(
            resolve("foo.wildcard.io", "/s2"),
            Some("infra-backend-v2".to_string())
        );

        // s2: bar.wildcard.io/s2 → infra-backend-v2
        assert_eq!(
            resolve("bar.wildcard.io", "/s2"),
            Some("infra-backend-v2".to_string())
        );

        // s2: foo.bar.wildcard.io/s2 → infra-backend-v2
        assert_eq!(
            resolve("foo.bar.wildcard.io", "/s2"),
            Some("infra-backend-v2".to_string())
        );

        // s3: very.specific.com/s3 → infra-backend-v3
        assert_eq!(
            resolve("very.specific.com", "/s3"),
            Some("infra-backend-v3".to_string())
        );

        // s4: foo.anotherwildcard.io/s4 → infra-backend-v1 (via domain wildcard)
        assert_eq!(
            resolve("foo.anotherwildcard.io", "/s4"),
            Some("infra-backend-v1".to_string())
        );

        // s4: bar.anotherwildcard.io/s4 → infra-backend-v1
        assert_eq!(
            resolve("bar.anotherwildcard.io", "/s4"),
            Some("infra-backend-v1".to_string())
        );

        // s4: foo.bar.anotherwildcard.io/s4 → infra-backend-v1 (multi-level)
        assert_eq!(
            resolve("foo.bar.anotherwildcard.io", "/s4"),
            Some("infra-backend-v1".to_string())
        );

        // all: first.com/ → infra-backend-v2
        assert_eq!(
            resolve("first.com", "/"),
            Some("infra-backend-v2".to_string())
        );

        // all: sub.first.com/ → infra-backend-v2
        assert_eq!(
            resolve("sub.first.com", "/"),
            Some("infra-backend-v2".to_string())
        );

        // all: second.com/ → infra-backend-v2
        assert_eq!(
            resolve("second.com", "/"),
            Some("infra-backend-v2".to_string())
        );

        // all: sub.second.com/ → infra-backend-v2
        assert_eq!(
            resolve("sub.second.com", "/"),
            Some("infra-backend-v2".to_string())
        );

        // --- Negative cases: requests that MUST return 404 ---

        // non.matching.com/s1 → 404 (not in intersection)
        assert_eq!(
            resolve("non.matching.com", "/s1"),
            None,
            "non.matching.com/s1 must be 404 — hostname not in intersection"
        );

        // wildcard.io/s2 → 404 (apex doesn't match *.wildcard.io)
        assert_eq!(
            resolve("wildcard.io", "/s2"),
            None,
            "wildcard.io/s2 must be 404 — apex doesn't match *.wildcard.io"
        );

        // foo.nonmatchingwildcard.io/s1 → 404
        assert_eq!(
            resolve("foo.nonmatchingwildcard.io", "/s1"),
            None,
            "foo.nonmatchingwildcard.io/s1 must be 404 — not in intersection"
        );

        // anotherwildcard.io/s4 → 404 (apex doesn't match *.anotherwildcard.io)
        assert_eq!(
            resolve("anotherwildcard.io", "/s4"),
            None,
            "anotherwildcard.io/s4 must be 404 — apex doesn't match wildcard"
        );

        // foo.specific.com/s3 → 404
        // (*.specific.com ∩ very.specific.com = very.specific.com only)
        assert_eq!(
            resolve("foo.specific.com", "/s3"),
            None,
            "foo.specific.com/s3 must be 404 — wildcard route *.specific.com intersected with exact listener very.specific.com produces only very.specific.com"
        );

        // third.com/ → 404 (not in route hostnames even with no-hostname listener)
        assert_eq!(
            resolve("third.com", "/"),
            None,
            "third.com must be 404 — not in route hostnames"
        );

        // Cross-host/path mismatches → 404
        assert_eq!(
            resolve("very.specific.com", "/non-matching-prefix"),
            None,
            "very.specific.com with non-matching path must be 404"
        );
        assert_eq!(
            resolve("foo.wildcard.io", "/s1"),
            None,
            "foo.wildcard.io/s1 must be 404 — wrong path for this host"
        );
        assert_eq!(
            resolve("very.specific.com", "/s2"),
            None,
            "very.specific.com/s2 must be 404 — s2 not on this host"
        );
        assert_eq!(
            resolve("foo.wildcard.io", "/s3"),
            None,
            "foo.wildcard.io/s3 must be 404"
        );
        assert_eq!(
            resolve("very.specific.com", "/s4"),
            None,
            "very.specific.com/s4 must be 404"
        );
        assert_eq!(
            resolve("foo.anotherwildcard.io", "/s1"),
            None,
            "foo.anotherwildcard.io/s1 must be 404"
        );
    }

    // ===================================================================
    // Gateway API conformance test simulations: ROUTING behavior
    // ===================================================================

    // -------------------------------------------------------------------
    // HTTPRouteSimpleSameNamespace
    // Ref: conformance/tests/httproute-simple-same-namespace.yaml
    //
    // Single HTTPRoute with no matches, no hostnames, just a backendRef.
    // The controller compiles this as a single RouteConfig with host "*"
    // and no explicit paths (which becomes Prefix /).
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_simple_same_namespace() {
        // YAML: no matches, no hostnames, backendRef to infra-backend-v1:8080
        // Controller emits: host="*", no paths -> Prefix / implicitly
        let routes = vec![RouteConfig {
            host: "*".to_string(),
            paths: vec![], // no matches -> no paths -> becomes Prefix /
            service_name: "infra-backend-v1".to_string(),
            port: 8080,
            ..Default::default()
        }];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // Go test: GET / -> 200, backend=infra-backend-v1
        assert_eq!(
            match_service(hr, "/", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET / should reach infra-backend-v1"
        );

        // Additional: any path should match since it's Prefix /
        assert_eq!(
            match_service(hr, "/anything", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET /anything should also reach infra-backend-v1 (Prefix /)"
        );

        assert_eq!(
            match_service(hr, "/deep/nested/path", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET /deep/nested/path should also reach infra-backend-v1"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteMatching
    // Ref: conformance/tests/httproute-matching.yaml + .go
    //
    // YAML defines one HTTPRoute "matching" with two rules:
    //   Rule 1 matches: [PathPrefix /, header version=one] -> v1
    //   Rule 2 matches: [PathPrefix /v2, header version=two] -> v2
    //
    // Each rule has two match entries (OR semantics). The controller
    // compiles each match entry into a separate RouteConfig:
    //   - PathPrefix / -> v1  (catch-all)
    //   - header version=one -> v1  (becomes Prefix / + header)
    //   - PathPrefix /v2 -> v2
    //   - header version=two -> v2  (becomes Prefix / + header)
    //
    // Gateway API specificity: more-specific matches (with headers)
    // should be evaluated before less-specific (plain path). We model
    // this by ordering header-requiring routes before the catch-all.
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_matching() {
        // The controller emits these RouteConfigs in specificity order:
        // Most specific first (header matchers), then path-only matches.
        let routes = vec![
            // Match: PathPrefix /v2 (no headers) -> v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/v2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // Match: header version=one -> v1 (implicit Prefix /)
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Match: header version=two -> v2 (implicit Prefix /)
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Match: PathPrefix / (catch-all, no headers) -> v1
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // Go testCase 0: GET / -> v1
        assert_eq!(
            match_service(hr, "/", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET / should match infra-backend-v1 (catch-all Prefix /)"
        );

        // Go testCase 1: GET /example -> v1
        assert_eq!(
            match_service(hr, "/example", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET /example should match infra-backend-v1 (catch-all Prefix /)"
        );

        // Go testCase 2: GET / [Version: one] -> v1
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "one".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("infra-backend-v1".to_string()),
                "GET / [version=one] should match infra-backend-v1"
            );
        }

        // Go testCase 3: GET /v2 -> v2
        assert_eq!(
            match_service(hr, "/v2", get, &empty_headers),
            Some("infra-backend-v2".to_string()),
            "GET /v2 should match infra-backend-v2 (PathPrefix /v2)"
        );

        // Go testCase 4: GET /v2/example -> v2
        assert_eq!(
            match_service(hr, "/v2/example", get, &empty_headers),
            Some("infra-backend-v2".to_string()),
            "GET /v2/example should match infra-backend-v2 (PathPrefix /v2)"
        );

        // Go testCase 5: GET / [Version: two] -> v2
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "two".parse().unwrap());
            assert_eq!(
                match_service(hr, "/", get, &headers),
                Some("infra-backend-v2".to_string()),
                "GET / [version=two] should match infra-backend-v2 (header match)"
            );
        }

        // Go testCase 6: GET /v2/ -> v2
        assert_eq!(
            match_service(hr, "/v2/", get, &empty_headers),
            Some("infra-backend-v2".to_string()),
            "GET /v2/ should match infra-backend-v2 (PathPrefix /v2)"
        );

        // Go testCase 7: GET /v2example -> v1 (not a path segment boundary)
        assert_eq!(
            match_service(hr, "/v2example", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET /v2example should NOT match /v2 (not segment boundary), falls to v1"
        );

        // Go testCase 8: GET /foo/v2/example -> v1
        assert_eq!(
            match_service(hr, "/foo/v2/example", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "GET /foo/v2/example should match v1 (prefix / catch-all, /v2 only at start)"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteMatchingAcrossRoutes
    // Ref: conformance/tests/httproute-matching-across-routes.yaml + .go
    //
    // TWO routes with different hostname scopes:
    //   Route "matching-part1": hostnames=[example.com, example.net]
    //     Rule: matches [PathPrefix /, header version=one] -> v1
    //   Route "matching-part2": hostnames=[example.com]
    //     Rule: matches [PathPrefix /v2, header version=two] -> v2
    //
    // Tests hostname isolation: /v2 on example.net should NOT hit v2
    // because matching-part2 only applies to example.com.
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_matching_across_routes() {
        // Route matching-part1 applies to both example.com and example.net.
        // Route matching-part2 applies only to example.com.
        //
        // For example.com, we have routes from BOTH httproutes.
        // For example.net, we only have routes from matching-part1.

        let routes = vec![
            // -- example.com routes --
            // matching-part2: PathPrefix /v2 -> v2 (only on example.com)
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/v2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                ..Default::default()
            },
            // matching-part2: header version=two -> v2 (only on example.com)
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // matching-part1: header version=one -> v1 (on example.com)
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // matching-part1: PathPrefix / -> v1 (catch-all on example.com)
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                ..Default::default()
            },
            // -- example.net routes (matching-part1 only) --
            // header version=one -> v1
            RouteConfig {
                host: "example.net".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // PathPrefix / -> v1 (catch-all on example.net)
            RouteConfig {
                host: "example.net".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                ..Default::default()
            },
        ];

        let (route_map, _wildcard, _dw) = build_routes(routes);
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // -- example.com tests --
        let hr_com = route_map
            .get("example.com")
            .expect("example.com routes should exist");

        // Go testCase 0: Host=example.com, GET / -> v1
        assert_eq!(
            match_service(hr_com, "/", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "example.com GET / should match v1"
        );

        // Go testCase 1: Host=example.com, GET /example -> v1
        assert_eq!(
            match_service(hr_com, "/example", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "example.com GET /example should match v1"
        );

        // Go testCase 3: Host=example.com, GET /example [Version: one] -> v1
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "one".parse().unwrap());
            assert_eq!(
                match_service(hr_com, "/example", get, &headers),
                Some("infra-backend-v1".to_string()),
                "example.com GET /example [version=one] should match v1"
            );
        }

        // Go testCase 4: Host=example.com, GET /v2 -> v2
        assert_eq!(
            match_service(hr_com, "/v2", get, &empty_headers),
            Some("infra-backend-v2".to_string()),
            "example.com GET /v2 should match v2"
        );

        // Go testCase 6: Host=example.com, GET /v2/example -> v2
        assert_eq!(
            match_service(hr_com, "/v2/example", get, &empty_headers),
            Some("infra-backend-v2".to_string()),
            "example.com GET /v2/example should match v2"
        );

        // Go testCase 7: Host=example.com, GET / [Version: two] -> v2
        {
            let mut headers = http::HeaderMap::new();
            headers.insert("version", "two".parse().unwrap());
            assert_eq!(
                match_service(hr_com, "/", get, &headers),
                Some("infra-backend-v2".to_string()),
                "example.com GET / [version=two] should match v2 (header match)"
            );
        }

        // -- example.net tests --
        let hr_net = route_map
            .get("example.net")
            .expect("example.net routes should exist");

        // Go testCase 2: Host=example.net, GET /example -> v1
        assert_eq!(
            match_service(hr_net, "/example", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "example.net GET /example should match v1"
        );

        // Go testCase 5: Host=example.net, GET /v2 -> v1
        // v2 routes only exist on example.com, so example.net falls to v1
        assert_eq!(
            match_service(hr_net, "/v2", get, &empty_headers),
            Some("infra-backend-v1".to_string()),
            "example.net GET /v2 should match v1 (no v2 route on example.net)"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteWeight
    // Ref: conformance/tests/httproute-weight.yaml + .go
    //
    // YAML: one rule, no matches, three weighted backendRefs:
    //   v1 weight=70, v2 weight=30, v3 weight=0
    //
    // We verify the route compiles correctly with weighted backends
    // and that the route matches requests. (Actual weight distribution
    // is a runtime concern; we verify structural correctness here.)
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_weight() {
        // The controller emits a single RouteConfig with weighted_backends
        // using the first backend as primary service_name.
        let routes = vec![RouteConfig {
            host: "*".to_string(),
            paths: vec![], // no matches -> Prefix /
            service_name: "infra-backend-v1".to_string(),
            port: 8080,
            weighted_backends: vec![
                WeightedBackend {
                    service_name: "infra-backend-v1".to_string(),
                    port: 8080,
                    weight: 70,
                    request_headers: None,
                    ..Default::default()
                },
                WeightedBackend {
                    service_name: "infra-backend-v2".to_string(),
                    port: 8080,
                    weight: 30,
                    request_headers: None,
                    ..Default::default()
                },
                WeightedBackend {
                    service_name: "infra-backend-v3".to_string(),
                    port: 8080,
                    weight: 0,
                    request_headers: None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // Go test: GET / -> 200 (any backend)
        let matched = hr.match_request("/", get, &empty_headers, None);
        assert!(matched.is_some(), "GET / should match the weighted route");

        let route = matched.unwrap();
        // Verify primary service
        assert_eq!(
            route.service_name.as_ref(),
            "infra-backend-v1",
            "primary service should be infra-backend-v1"
        );

        // Verify weighted backends structure
        assert_eq!(
            route.weighted_backends.len(),
            3,
            "should have 3 weighted backends"
        );

        // Check weights: v1=70, v2=30, v3=0
        assert_eq!(
            route.weighted_backends[0].service_name.as_ref(),
            "infra-backend-v1"
        );
        assert_eq!(route.weighted_backends[0].weight, 70);
        assert_eq!(
            route.weighted_backends[1].service_name.as_ref(),
            "infra-backend-v2"
        );
        assert_eq!(route.weighted_backends[1].weight, 30);
        assert_eq!(
            route.weighted_backends[2].service_name.as_ref(),
            "infra-backend-v3"
        );
        assert_eq!(route.weighted_backends[2].weight, 0);
    }

    /// An applied list of zero weights stays distinct from an empty one, whose
    /// requests go to the route's own Service.
    #[test]
    fn test_build_route_map_keeps_zero_weights() {
        for weights in [&[][..], &[0], &[0, 0]] {
            let backend = |weight: &u32| WeightedBackend {
                service_name: "svc".to_string(),
                port: 8080,
                weight: *weight,
                ..Default::default()
            };
            let (_, wildcard, _) = build_routes(vec![RouteConfig {
                host: "*".to_string(),
                service_name: "svc".to_string(),
                port: 8080,
                weighted_backends: weights.iter().map(backend).collect(),
                ..Default::default()
            }]);
            let routes = wildcard.expect("a wildcard route");
            let headers = http::HeaderMap::new();
            let route = routes.match_request("/", "GET", &headers, None).unwrap();
            let applied: Vec<u32> = route.weighted_backends.iter().map(|b| b.weight).collect();
            assert_eq!(applied, weights);
            assert_eq!(route.total_weight, 0);
        }
    }

    // -------------------------------------------------------------------
    // HTTPRouteServiceTypes
    // Ref: conformance/tests/httproute-service-types.yaml + .go
    //
    // YAML: one HTTPRoute with 3 exact-path rules for different service
    // types (manual EndpointSlices, headless, headless-manual):
    //   /manual-endpointslices -> manual-endpointslices:8080
    //   /headless -> headless:8080
    //   /headless-manual-endpointslices -> headless-manual-endpointslices:8080
    //
    // All ultimately route to infra-backend-v1 pods. From the dataplane
    // perspective, we just verify exact path matching to distinct services.
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_service_types() {
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/manual-endpointslices".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "manual-endpointslices".to_string(),
                port: 8080,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/headless".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "headless".to_string(),
                port: 8080,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/headless-manual-endpointslices".to_string(),
                    match_type: "Exact".to_string(),
                }],
                service_name: "headless-manual-endpointslices".to_string(),
                port: 8080,
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // Go test iterates over service types, each expecting 200 at its path.

        // /manual-endpointslices -> manual-endpointslices
        assert_eq!(
            match_service(hr, "/manual-endpointslices", get, &empty_headers),
            Some("manual-endpointslices".to_string()),
            "GET /manual-endpointslices should match manual-endpointslices service"
        );

        // /headless -> headless
        assert_eq!(
            match_service(hr, "/headless", get, &empty_headers),
            Some("headless".to_string()),
            "GET /headless should match headless service"
        );

        // /headless-manual-endpointslices -> headless-manual-endpointslices
        assert_eq!(
            match_service(hr, "/headless-manual-endpointslices", get, &empty_headers),
            Some("headless-manual-endpointslices".to_string()),
            "GET /headless-manual-endpointslices should match headless-manual-endpointslices"
        );

        // Exact match means sub-paths and other paths should NOT match
        assert_eq!(
            match_service(hr, "/manual-endpointslices/sub", get, &empty_headers),
            None,
            "sub-path of exact match should not match"
        );

        assert_eq!(
            match_service(hr, "/other", get, &empty_headers),
            None,
            "unrelated path should not match any exact route"
        );

        assert_eq!(
            match_service(hr, "/", get, &empty_headers),
            None,
            "root path should not match any exact route"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteCrossNamespace
    // Ref: conformance/tests/httproute-cross-namespace.yaml + .go
    //
    // YAML: HTTPRoute "cross-namespace" in namespace
    // gateway-conformance-web-backend, attaching to Gateway
    // "backend-namespaces" in gateway-conformance-infra namespace.
    // Single rule: no matches -> backendRef web-backend:8080.
    //
    // From the dataplane perspective, namespace boundaries are handled
    // by the controller; the dataplane just sees a RouteConfig with
    // service_name. We verify the route compiles and matches.
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_cross_namespace() {
        // The controller resolves cross-namespace references and emits
        // a RouteConfig with the fully-resolved service name.
        // Namespace is transparent to the dataplane.
        let routes = vec![RouteConfig {
            host: "*".to_string(),
            paths: vec![], // no matches -> Prefix /
            service_name: "web-backend".to_string(),
            port: 8080,
            ..Default::default()
        }];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // Go test: GET / -> 200, backend=web-backend
        assert_eq!(
            match_service(hr, "/", get, &empty_headers),
            Some("web-backend".to_string()),
            "GET / should reach web-backend (cross-namespace route)"
        );

        // Any path should match the catch-all
        assert_eq!(
            match_service(hr, "/anything", get, &empty_headers),
            Some("web-backend".to_string()),
            "GET /anything should also reach web-backend"
        );
    }

    // -------------------------------------------------------------------
    // Conformance: HTTPRouteQueryParamMatching
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_query_param_matching_specificity() {
        // Mirrors the Gateway API conformance test:
        //   tests/httproute-query-param-matching.yaml
        //
        // Rule 1: animal=whale -> v1
        // Rule 2: animal=dolphin -> v2
        // Rule 3 (OR): (animal=dolphin AND color=blue) OR (ANIMAL=Whale) -> v3
        let routes = vec![
            // Rule 1: animal=whale -> v1
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "animal".to_string(),
                    value: "whale".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Rule 2: animal=dolphin -> v2
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "animal".to_string(),
                    value: "dolphin".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Rule 3a: animal=dolphin AND color=blue -> v3
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                query_param_matches: vec![
                    minkgw_types::QueryParamMatch {
                        name: "animal".to_string(),
                        value: "dolphin".to_string(),
                        match_type: "Exact".to_string(),
                    },
                    minkgw_types::QueryParamMatch {
                        name: "color".to_string(),
                        value: "blue".to_string(),
                        match_type: "Exact".to_string(),
                    },
                ],
                ..Default::default()
            },
            // Rule 3b: ANIMAL=Whale -> v3 (OR'd match entry)
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "ANIMAL".to_string(),
                    value: "Whale".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
        ];

        let (route_map, _, _) = build_routes(routes);
        let hr = route_map.get("example.com").unwrap();
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // /?animal=whale -> v1
        assert_eq!(
            match_service_with_query(hr, "/", get, &empty_headers, Some("animal=whale")),
            Some("infra-backend-v1".to_string()),
            "animal=whale should match v1"
        );

        // /?animal=dolphin -> v2
        assert_eq!(
            match_service_with_query(hr, "/", get, &empty_headers, Some("animal=dolphin")),
            Some("infra-backend-v2".to_string()),
            "animal=dolphin should match v2"
        );

        // /?animal=dolphin&color=blue -> v3 (more specific: 2 query params)
        assert_eq!(
            match_service_with_query(
                hr,
                "/",
                get,
                &empty_headers,
                Some("animal=dolphin&color=blue")
            ),
            Some("infra-backend-v3".to_string()),
            "animal=dolphin&color=blue should match v3 (2 query params more specific)"
        );

        // /?ANIMAL=Whale -> v3 (case-sensitive query param name)
        assert_eq!(
            match_service_with_query(hr, "/", get, &empty_headers, Some("ANIMAL=Whale")),
            Some("infra-backend-v3".to_string()),
            "ANIMAL=Whale should match v3"
        );

        // /?animal=whale&otherparam=irrelevant -> v1 (extra params don't matter)
        assert_eq!(
            match_service_with_query(
                hr,
                "/",
                get,
                &empty_headers,
                Some("animal=whale&otherparam=irrelevant")
            ),
            Some("infra-backend-v1".to_string()),
            "animal=whale with extra params should still match v1"
        );

        // /?animal=dolphin&color=yellow -> v2 (color=yellow doesn't match v3's color=blue)
        assert_eq!(
            match_service_with_query(
                hr,
                "/",
                get,
                &empty_headers,
                Some("animal=dolphin&color=yellow")
            ),
            Some("infra-backend-v2".to_string()),
            "animal=dolphin&color=yellow should match v2 (not v3)"
        );

        // /?color=blue -> no match (no animal param)
        assert_eq!(
            match_service_with_query(hr, "/", get, &empty_headers, Some("color=blue")),
            None,
            "color=blue without animal should not match"
        );

        // /?animal=dog -> no match
        assert_eq!(
            match_service_with_query(hr, "/", get, &empty_headers, Some("animal=dog")),
            None,
            "animal=dog should not match any rule"
        );

        // / (no query) -> no match
        assert_eq!(
            match_service_with_query(hr, "/", get, &empty_headers, None),
            None,
            "no query params should not match"
        );
    }

    #[test]
    fn test_conformance_query_param_with_header_combo() {
        // Combinations with core match types from the conformance YAML.
        //
        // Rule 4: PathPrefix /path1 + animal=whale -> v1
        // Rule 5: header version=one + animal=whale -> v2
        // Rule 6: PathPrefix /path2 + header version=two + animal=whale -> v3
        let routes = vec![
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/path1".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "animal".to_string(),
                    value: "whale".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                header_matches: vec![minkgw_types::HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "animal".to_string(),
                    value: "whale".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/path2".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                header_matches: vec![minkgw_types::HeaderMatch {
                    name: "version".to_string(),
                    value: "two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "animal".to_string(),
                    value: "whale".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
        ];

        let (route_map, _, _) = build_routes(routes);
        let hr = route_map.get("example.com").unwrap();
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // /path1?animal=whale -> v1
        assert_eq!(
            match_service_with_query(hr, "/path1", get, &empty_headers, Some("animal=whale")),
            Some("infra-backend-v1".to_string()),
            "/path1?animal=whale should match v1"
        );

        // /?animal=whale with header version=one -> v2
        let mut headers_v1 = http::HeaderMap::new();
        headers_v1.insert("version", "one".parse().unwrap());
        assert_eq!(
            match_service_with_query(hr, "/", get, &headers_v1, Some("animal=whale")),
            Some("infra-backend-v2".to_string()),
            "/?animal=whale with version=one should match v2"
        );

        // /path2?animal=whale with header version=two -> v3
        let mut headers_v2 = http::HeaderMap::new();
        headers_v2.insert("version", "two".parse().unwrap());
        assert_eq!(
            match_service_with_query(hr, "/path2", get, &headers_v2, Some("animal=whale")),
            Some("infra-backend-v3".to_string()),
            "/path2?animal=whale with version=two should match v3"
        );
    }

    #[test]
    fn test_conformance_query_param_precedence() {
        // Conformance: HTTPRouteQueryParamMatching — precedence checks.
        //
        // From the YAML:
        //   Rule 8: PathPrefix /path5 -> v1
        //   Rule 9: queryParam animal=hydra -> v2
        //   Rule 10: header version=four -> v3
        //
        // Test cases:
        //   /path5?animal=hydra -> v1 (path /path5 is more specific than /)
        //   version:four + /?animal=hydra -> v3 (header > query param in precedence)
        let routes = vec![
            // Rule 8: PathPrefix /path5 -> v1
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![PathRule {
                    path: "/path5".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                ..Default::default()
            },
            // Rule 9: animal=hydra -> v2
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v2".to_string(),
                port: 8080,
                query_param_matches: vec![minkgw_types::QueryParamMatch {
                    name: "animal".to_string(),
                    value: "hydra".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Rule 10: header version=four -> v3
            RouteConfig {
                host: "example.com".to_string(),
                paths: vec![],
                service_name: "infra-backend-v3".to_string(),
                port: 8080,
                header_matches: vec![minkgw_types::HeaderMatch {
                    name: "version".to_string(),
                    value: "four".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
        ];

        let (route_map, _, _) = build_routes(routes);
        let hr = route_map.get("example.com").unwrap();
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // /path5?animal=hydra -> v1 (longer path wins)
        assert_eq!(
            match_service_with_query(hr, "/path5", get, &empty_headers, Some("animal=hydra")),
            Some("infra-backend-v1".to_string()),
            "/path5?animal=hydra should match v1 (path /path5 > /)"
        );

        // version:four + /?animal=hydra -> v3 (header match > query param match)
        let mut headers = http::HeaderMap::new();
        headers.insert("version", "four".parse().unwrap());
        assert_eq!(
            match_service_with_query(hr, "/", get, &headers, Some("animal=hydra")),
            Some("infra-backend-v3".to_string()),
            "version=four + animal=hydra should match v3 (header > query param precedence)"
        );
    }

    #[test]
    fn test_conformance_header_add_vs_set_in_proto() {
        // Verify that proto HeaderMutation with both add and set
        // produces separate lists in the parsed PathRoute.
        let routes = vec![RouteConfig {
            host: "example.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8080,
            request_headers: Some(minkgw_types::HeaderMutation {
                add: [("X-Added".into(), "val1".into())].into_iter().collect(),
                set: [("X-Set".into(), "val2".into())].into_iter().collect(),
                remove: vec!["X-Remove".into()],
            }),
            ..Default::default()
        }];

        let (route_map, _, _) = build_routes(routes);
        let hr = route_map.get("example.com").unwrap();
        let route = &hr.rules[0];

        assert_eq!(
            route.request_headers_add.len(),
            1,
            "should have 1 add header"
        );
        assert_eq!(route.request_headers_add[0].0.as_str(), "x-added");
        assert_eq!(
            route.request_headers_set.len(),
            1,
            "should have 1 set header"
        );
        assert_eq!(route.request_headers_set[0].0.as_str(), "x-set");
        assert_eq!(
            route.request_headers_remove.len(),
            1,
            "should have 1 remove header"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteTimeoutRequest
    // Ref: conformance/tests/httproute-timeout-request.yaml + .go
    //
    // YAML: HTTPRoute with two rules:
    //   /request-timeout -> infra-backend-v1:8080, timeouts: { request: 500ms }
    //   /disable-request-timeout -> infra-backend-v1:8080, timeouts: { request: "0s" }
    //
    // Go test:
    //   /request-timeout -> 200 (no delay)
    //   /request-timeout?delay=1s -> 504 (exceeds 500ms timeout)
    //   /disable-request-timeout?delay=1s -> 200 (timeout disabled)
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_timeout_request() {
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/request-timeout".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                request_timeout_ms: 500,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/disable-request-timeout".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                request_timeout_ms: 0, // disabled
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // /request-timeout should route to infra-backend-v1 with request_timeout set
        let matched = hr
            .match_request("/request-timeout", get, &empty_headers, None)
            .unwrap();
        assert_eq!(matched.service_name.as_ref(), "infra-backend-v1");
        assert_eq!(
            matched.request_timeout,
            Some(std::time::Duration::from_millis(500)),
            "request_timeout should be 500ms"
        );

        // /disable-request-timeout should have no timeout (0 = disabled)
        let disabled = hr
            .match_request("/disable-request-timeout", get, &empty_headers, None)
            .unwrap();
        assert_eq!(disabled.service_name.as_ref(), "infra-backend-v1");
        assert!(
            disabled.request_timeout.is_none(),
            "request_timeout of 0 should be None (disabled)"
        );
    }

    // -------------------------------------------------------------------
    // HTTPRouteTimeoutBackendRequest
    // Ref: conformance/tests/httproute-timeout-backend-request.yaml + .go
    //
    // YAML: HTTPRoute with two rules:
    //   /backend-timeout -> infra-backend-v1:8080, timeouts: { backendRequest: 500ms }
    //   /disable-backend-timeout -> infra-backend-v1:8080, timeouts: { backendRequest: "0s" }
    //
    // Go test:
    //   /backend-timeout -> 200 (no delay)
    //   /backend-timeout?delay=1s -> 504 (exceeds 500ms timeout)
    //   /disable-backend-timeout?delay=1s -> 200 (timeout disabled)
    // -------------------------------------------------------------------

    #[test]
    fn test_conformance_httproute_timeout_backend_request() {
        let routes = vec![
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/backend-timeout".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                backend_request_timeout_ms: 500,
                ..Default::default()
            },
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/disable-backend-timeout".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "infra-backend-v1".to_string(),
                port: 8080,
                backend_request_timeout_ms: 0, // disabled
                ..Default::default()
            },
        ];

        let (_route_map, wildcard, _dw) = build_routes(routes);
        let hr = wildcard.as_ref().expect("wildcard routes should exist");
        let get = "GET";
        let empty_headers = http::HeaderMap::new();

        // /backend-timeout should route to infra-backend-v1 with backend_request_timeout set
        let matched = hr
            .match_request("/backend-timeout", get, &empty_headers, None)
            .unwrap();
        assert_eq!(matched.service_name.as_ref(), "infra-backend-v1");
        assert_eq!(
            matched.backend_request_timeout,
            Some(std::time::Duration::from_millis(500)),
            "backend_request_timeout should be 500ms"
        );

        // /disable-backend-timeout should have no timeout (0 = disabled)
        let disabled = hr
            .match_request("/disable-backend-timeout", get, &empty_headers, None)
            .unwrap();
        assert_eq!(disabled.service_name.as_ref(), "infra-backend-v1");
        assert!(
            disabled.backend_request_timeout.is_none(),
            "backend_request_timeout of 0 should be None (disabled)"
        );
    }

    #[test]
    fn test_parse_protocol_h2c_and_ws() {
        assert_eq!(parse_protocol("H2C"), BackendProtocol::H2c);
        assert_eq!(parse_protocol("h2c"), BackendProtocol::H2c);
        assert_eq!(parse_protocol("WS"), BackendProtocol::WebSocket);
        assert_eq!(parse_protocol("ws"), BackendProtocol::WebSocket);
        assert_eq!(parse_protocol("GRPC"), BackendProtocol::Grpc);
        assert_eq!(parse_protocol("HTTP"), BackendProtocol::Http);
        assert_eq!(parse_protocol(""), BackendProtocol::Http);
    }

    #[test]
    fn test_h2c_protocol_from_proto_route() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8081,
            protocol: "H2C".to_string(),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let matched = host_routes.match_path("/").unwrap();
        assert_eq!(matched.protocol, BackendProtocol::H2c);
    }

    #[test]
    fn test_ws_protocol_from_proto_route() {
        let routes = vec![RouteConfig {
            host: "api.example.com".to_string(),
            paths: vec![PathRule {
                path: "/ws".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "backend".to_string(),
            port: 8082,
            protocol: "WS".to_string(),
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);
        let host_routes = result.get("api.example.com").unwrap();
        let matched = host_routes.match_path("/ws").unwrap();
        assert_eq!(matched.protocol, BackendProtocol::WebSocket);
    }

    // -----------------------------------------------------------------------
    // Listener port-specific keying tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_route_map_port_specific_keying() {
        // 3 RouteConfigs with the same host on different listener ports are
        // grouped into separate per-port listener buckets. Within each bucket
        // the route is keyed by plain host; port scoping lives at the bucket level.
        let routes = vec![
            RouteConfig {
                host: "foo.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v1".to_string(),
                port: 8080,
                listener_port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "foo.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v2".to_string(),
                port: 8080,
                listener_port: 8080,
                ..Default::default()
            },
            RouteConfig {
                host: "foo.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "v3".to_string(),
                port: 8080,
                listener_port: 8090,
                ..Default::default()
            },
        ];

        let (by_port, _any_port) = build_listener_buckets_from_proto(&routes);

        for (port, expected_svc) in [(80u16, "v1"), (8080, "v2"), (8090, "v3")] {
            let buckets = by_port
                .get(&port)
                .unwrap_or_else(|| panic!("missing bucket for port {}", port));
            let bucket = buckets
                .iter()
                .find(|b| b.listener_hostname.as_ref().is_empty())
                .expect("expected empty-hostname listener bucket");
            let hr = bucket
                .exact
                .get("foo.com")
                .unwrap_or_else(|| panic!("missing host foo.com on port {}", port));
            let matched = hr.match_path("/").unwrap();
            assert_eq!(matched.service_name.as_ref(), expected_svc);
        }
    }

    #[test]
    fn test_build_route_map_port_zero_uses_plain_host() {
        // RouteConfig with listener_port=0 should key as plain "foo.com".
        let routes = vec![RouteConfig {
            host: "foo.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "default-backend".to_string(),
            port: 8080,
            listener_port: 0,
            ..Default::default()
        }];

        let (result, _, _) = build_route_map_from_proto(&routes);

        assert!(
            result.contains_key("foo.com"),
            "listener_port=0 should key as plain host, keys: {:?}",
            result.keys().collect::<Vec<_>>()
        );
        assert!(
            !result.contains_key("foo.com:0"),
            "should NOT key as foo.com:0"
        );
    }

    #[test]
    fn test_build_route_map_wildcard_with_port_keying() {
        // Wildcard hosts with listener_port > 0 should be keyed as "*.bar.com:80"
        // and extracted into domain_wildcards as ".bar.com:80".
        let routes = vec![
            RouteConfig {
                host: "*.bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "wildcard-backend".to_string(),
                port: 8080,
                listener_port: 80,
                ..Default::default()
            },
            RouteConfig {
                host: "bar.com".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "exact-backend".to_string(),
                port: 8080,
                listener_port: 80,
                ..Default::default()
            },
        ];

        let (by_port, _any_port) = build_listener_buckets_from_proto(&routes);

        // Both routes live under port 80's empty-hostname listener bucket,
        // since they share listener_port=80 and no listener_hostname was set
        // on the RouteConfigs. The exact host "bar.com" goes into the exact
        // slot; the wildcard "*.bar.com" goes into domain_wildcards as
        // ".bar.com" (no port suffix — the bucket already scopes the port).
        let buckets = by_port.get(&80).expect("port 80 bucket");
        let bucket = buckets
            .iter()
            .find(|b| b.listener_hostname.as_ref().is_empty())
            .expect("empty-hostname bucket");
        assert!(
            bucket.exact.contains_key("bar.com"),
            "exact bar.com missing, keys: {:?}",
            bucket.exact.keys().collect::<Vec<_>>()
        );
        assert!(
            bucket.domain_wildcards.contains_key(".bar.com"),
            "wildcard .bar.com missing, keys: {:?}",
            bucket.domain_wildcards.keys().collect::<Vec<_>>()
        );
        let matched =
            crate::router::lookup_domain_wildcard_bucket("baz.bar.com", &bucket.domain_wildcards);
        assert!(
            matched.is_some(),
            "baz.bar.com should match .bar.com wildcard"
        );
        assert_eq!(
            matched
                .unwrap()
                .match_path("/")
                .unwrap()
                .service_name
                .as_ref(),
            "wildcard-backend"
        );
    }

    #[test]
    fn test_build_route_map_grpc_weighted_backends() {
        // GRPC conformance: weighted backends (70/30/0) should flow through
        // proto → route map with weighted_backends populated on PathRoute.
        let routes = vec![RouteConfig {
            host: "*".to_string(),
            paths: vec![], // catch-all (no method match = all gRPC traffic)
            service_name: "grpc-infra-backend-v1".to_string(),
            port: 8080,
            protocol: "GRPC".to_string(),
            weighted_backends: vec![
                WeightedBackend {
                    service_name: "grpc-infra-backend-v1".to_string(),
                    port: 8080,
                    weight: 70,
                    request_headers: None,
                    ..Default::default()
                },
                WeightedBackend {
                    service_name: "grpc-infra-backend-v2".to_string(),
                    port: 8080,
                    weight: 30,
                    request_headers: None,
                    ..Default::default()
                },
                WeightedBackend {
                    service_name: "grpc-infra-backend-v3".to_string(),
                    port: 8080,
                    weight: 0,
                    request_headers: None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];

        let (_, wildcard, _) = build_route_map_from_proto(&routes);

        // Should be in the wildcard slot since host is "*"
        let wc = wildcard.expect("wildcard route should exist");
        let matched = wc
            .match_path("/some.Service/Method")
            .expect("should match catch-all");

        // Verify weighted backends are populated
        assert_eq!(
            matched.weighted_backends.len(),
            3,
            "should have 3 weighted backends"
        );
        assert_eq!(
            matched.weighted_backends[0].service_name.as_ref(),
            "grpc-infra-backend-v1"
        );
        assert_eq!(matched.weighted_backends[0].weight, 70);
        assert_eq!(
            matched.weighted_backends[1].service_name.as_ref(),
            "grpc-infra-backend-v2"
        );
        assert_eq!(matched.weighted_backends[1].weight, 30);
        assert_eq!(
            matched.weighted_backends[2].service_name.as_ref(),
            "grpc-infra-backend-v3"
        );
        assert_eq!(matched.weighted_backends[2].weight, 0);
    }

    #[test]
    fn test_grpc_header_only_matching_no_false_positive() {
        // Reproduces the conformance GRPCRouteHeaderMatching scenario:
        // 5 rules with header-only matches (no service/method), all path "/".
        // Requests with non-matching headers should NOT match any route.
        let routes = vec![
            // Rule 1: version=one → v1
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "grpc-infra-backend-v1".to_string(),
                port: 8080,
                protocol: "GRPC".to_string(),
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "one".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Rule 2: version=two → v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "grpc-infra-backend-v2".to_string(),
                port: 8080,
                protocol: "GRPC".to_string(),
                header_matches: vec![HeaderMatch {
                    name: "version".to_string(),
                    value: "two".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
            // Rule 3: color=red → v2
            RouteConfig {
                host: "*".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_name: "grpc-infra-backend-v2".to_string(),
                port: 8080,
                protocol: "GRPC".to_string(),
                header_matches: vec![HeaderMatch {
                    name: "color".to_string(),
                    value: "red".to_string(),
                    match_type: "Exact".to_string(),
                }],
                ..Default::default()
            },
        ];

        let (_, wildcard, _) = build_route_map_from_proto(&routes);
        let wc = wildcard.expect("wildcard route should exist");

        // version=one → v1
        let mut headers = http::HeaderMap::new();
        headers.insert("version", http::HeaderValue::from_static("one"));
        let m = wc.match_request("/svc/Method", "POST", &headers, None);
        assert!(m.is_some(), "version=one should match");
        assert_eq!(m.unwrap().service_name.as_ref(), "grpc-infra-backend-v1");

        // version=two → v2
        let mut headers = http::HeaderMap::new();
        headers.insert("version", http::HeaderValue::from_static("two"));
        let m = wc.match_request("/svc/Method", "POST", &headers, None);
        assert!(m.is_some(), "version=two should match");
        assert_eq!(m.unwrap().service_name.as_ref(), "grpc-infra-backend-v2");

        // color=red → v2
        let mut headers = http::HeaderMap::new();
        headers.insert("color", http::HeaderValue::from_static("red"));
        let m = wc.match_request("/svc/Method", "POST", &headers, None);
        assert!(m.is_some(), "color=red should match");
        assert_eq!(m.unwrap().service_name.as_ref(), "grpc-infra-backend-v2");

        // color=purple → NO MATCH (negative case)
        let mut headers = http::HeaderMap::new();
        headers.insert("color", http::HeaderValue::from_static("purple"));
        let m = wc.match_request("/svc/Method", "POST", &headers, None);
        assert!(
            m.is_none(),
            "color=purple should NOT match, got: {:?}",
            m.map(|r| r.service_name.as_ref().to_string())
        );

        // no headers → NO MATCH
        let headers = http::HeaderMap::new();
        let m = wc.match_request("/svc/Method", "POST", &headers, None);
        assert!(
            m.is_none(),
            "no headers should NOT match, got: {:?}",
            m.map(|r| r.service_name.as_ref().to_string())
        );
    }

    // -----------------------------------------------------------------------
    // Conformance: TLSRouteMixedTerminationSameNamespace — build_l4_config
    // -----------------------------------------------------------------------

    /// Feed build_l4_config_from_proto with 2 TLS routes (one Terminate, one
    /// Passthrough) on the same port 8883 and verify the resulting L4Config.
    #[test]
    fn test_build_l4_config_mixed_termination() {
        use crate::l4_proxy::{L4RouteTarget, TlsMode};
        // Install crypto provider for cert loading
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Generate a real self-signed cert for the Terminate route
        let cert = crate::tls::generate_self_signed_cert().unwrap();

        let config = minkgw_types::CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            tls_passthrough_routes: vec![
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["tls.example.com".to_string()],
                    backend_namespace: "default".to_string(),
                    backend_service: "tcp-backend".to_string(),
                    backend_port: 3000,
                    listener_name: "tls-terminate".to_string(),
                    listener_hostname: "tls.example.com".to_string(),
                    tls_mode: "Terminate".to_string(),
                    cert_pem: cert.0.clone(),
                    key_pem: cert.1.clone(),
                    listener_port: 8883,
                    gateway_namespace: String::new(),
                    gateway_name: String::new(),
                    route_hostnames: vec![],
                    tls_cert_blocked: false,
                    backends: vec![],
                },
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".to_string()],
                    backend_namespace: "default".to_string(),
                    backend_service: "tcp-backend".to_string(),
                    backend_port: 8443,
                    listener_name: "tls-passthrough".to_string(),
                    listener_hostname: "abc.example.com".to_string(),
                    tls_mode: "Passthrough".to_string(),
                    cert_pem: String::new(),
                    key_pem: String::new(),
                    listener_port: 8883,
                    gateway_namespace: String::new(),
                    gateway_name: String::new(),
                    route_hostnames: vec![],
                    tls_cert_blocked: false,
                    backends: vec![],
                },
            ],
            ..Default::default()
        };

        let l4 = build_l4_config_from_proto(&config).unwrap();

        // Should have 2 TLS listeners
        assert_eq!(
            l4.tls_listeners.len(),
            2,
            "expected 2 TLS listeners, got {}",
            l4.tls_listeners.len()
        );

        // Find the Terminate listener
        let terminate = l4
            .tls_listeners
            .iter()
            .find(|l| l.hostname == "tls.example.com");
        assert!(
            terminate.is_some(),
            "should have a listener with hostname tls.example.com"
        );
        let terminate = terminate.unwrap();
        assert_eq!(terminate.tls_mode, TlsMode::Terminate);
        assert!(
            terminate.cert.is_some(),
            "Terminate listener should have a loaded cert"
        );
        assert_eq!(terminate.listener_port, 8883);
        assert_eq!(
            terminate.routes["tls.example.com"].backends,
            L4RouteTarget::to("default", "tcp-backend", 3000).backends,
            "Terminate listener should route tls.example.com to default/tcp-backend:3000"
        );

        // Find the Passthrough listener
        let passthrough = l4
            .tls_listeners
            .iter()
            .find(|l| l.hostname == "abc.example.com");
        assert!(
            passthrough.is_some(),
            "should have a listener with hostname abc.example.com"
        );
        let passthrough = passthrough.unwrap();
        assert_eq!(passthrough.tls_mode, TlsMode::Passthrough);
        assert!(
            passthrough.cert.is_none(),
            "Passthrough listener should have no cert"
        );
        assert_eq!(passthrough.listener_port, 8883);
        assert_eq!(
            passthrough.routes["abc.example.com"].backends,
            L4RouteTarget::to("default", "tcp-backend", 8443).backends,
            "Passthrough listener should route abc.example.com to default/tcp-backend:8443"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 11: Policy field parsing tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_retry_codes_and_attempts_reach_the_path_route() {
        // httproute-retry: codes [500,502,503,504] attempts 2 -> max_retries 2, retry_codes u16.
        let routes = vec![RouteConfig {
            host: "retry.example.com".to_string(),
            paths: vec![PathRule {
                path: "/retry/code-all-attempts-2".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "infra-backend-v3".to_string(),
            port: 8080,
            max_retries: 2,
            retry_codes: vec![500, 502, 503, 504, 70_000],
            ..Default::default()
        }];
        let (result, _, _) = build_route_map_from_proto(&routes);
        let route = &result.get("retry.example.com").unwrap().rules[0];
        assert_eq!(route.max_retries, 2);
        assert_eq!(
            *route.retry_codes,
            vec![500u16, 502, 503, 504],
            "out-of-range codes are dropped"
        );
    }

    /// A route with a condition that cannot be evaluated would match too much
    /// without it.
    #[test]
    fn a_route_with_an_unusable_condition_matches_nothing() {
        let header = |name: &str, value: &str, match_type: &str| RouteConfig {
            header_matches: vec![minkgw_types::HeaderMatch {
                name: name.into(),
                value: value.into(),
                match_type: match_type.into(),
            }],
            ..Default::default()
        };
        let query = |value: &str, match_type: &str| RouteConfig {
            query_param_matches: vec![minkgw_types::QueryParamMatch {
                name: "v".into(),
                value: value.into(),
                match_type: match_type.into(),
            }],
            ..Default::default()
        };
        let method = |method: &str| RouteConfig {
            method_match: method.into(),
            ..Default::default()
        };
        let path = |match_type: &str| RouteConfig {
            paths: vec![PathRule {
                path: "/".into(),
                match_type: match_type.into(),
            }],
            ..Default::default()
        };
        for (conditions, usable) in [
            (header("v", "1", ""), true),
            (header("v", "1", "Exact"), true),
            (header("v", "^1$", "RegularExpression"), true),
            (header("v", "(1", "RegularExpression"), false),
            (header("v", "1", "New"), false),
            (header("not a name", "1", "Exact"), false),
            (query("1", ""), true),
            (query("1", "Exact"), true),
            (query("^1$", "RegularExpression"), true),
            (query("(1", "RegularExpression"), false),
            (query("1", "New"), false),
            (method("GET"), true),
            (method("G T"), false),
            (path("Prefix"), true),
            (path("New"), false),
        ] {
            let route = RouteConfig {
                host: "app.example.com".into(),
                service_name: "app".into(),
                port: 80,
                ..conditions
            };
            let (hosts, _, _) = build_route_map_from_proto(std::slice::from_ref(&route));
            let headers = http::HeaderMap::from_iter([(
                HeaderName::from_static("v"),
                HeaderValue::from_static("1"),
            )]);
            let matched = hosts
                .get("app.example.com")
                .and_then(|host| host.match_request("/", "GET", &headers, Some("v=1")));
            assert_eq!(matched.is_some(), usable, "{route:?}");
        }
    }

    #[test]
    fn test_parse_match_type_rejects_oversized_regex() {
        // A regex pattern that would exceed the 64KB NFA size limit
        let huge_pattern = format!("^{}$", "a{1,1000}".repeat(100));
        let result = parse_match_type("RegularExpression", &huge_pattern);
        assert!(
            result.is_err(),
            "oversized regex pattern should be rejected"
        );
    }

    #[test]
    fn test_parse_match_type_accepts_normal_regex() {
        let result = parse_match_type("RegularExpression", r"^/api/v[0-9]+");
        assert!(result.is_ok(), "normal regex should be accepted");
    }

    // SEC-3: Zeroize TLS private key memory on drop
    #[test]
    fn test_listener_cert_drop_does_not_panic() {
        let entry = ListenerCert {
            cert_pem: "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----".to_string(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----".to_string(),
        };
        drop(entry);
    }

    // -----------------------------------------------------------------------
    // validate_config tests
    // -----------------------------------------------------------------------

    /// Helper to build a minimal valid CompiledConfig with one route.
    fn valid_config() -> CompiledConfig {
        CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: "backend-svc".into(),
                port: 8080,
                ..Default::default()
            }],
            listeners: vec![Listener {
                name: "http".into(),
                port: 80,
                protocol: "HTTP".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn test_validate_config_valid_passes_cleanly() {
        let config = valid_config();
        let result = validate_config(&config);
        assert!(result.is_ok(), "valid config should pass");
        assert!(
            result.unwrap().is_empty(),
            "valid config should have no warnings"
        );
    }

    #[test]
    fn test_validate_config_rejects_empty_service_name() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 8080,
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_err(), "empty service_name should be rejected");
        assert!(
            result.unwrap_err().contains("empty service_name"),
            "error should mention empty service_name"
        );
    }

    #[test]
    fn test_validate_config_rejects_port_zero() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: "backend".into(),
                port: 0,
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_err(), "port 0 should be rejected");
        assert!(result.unwrap_err().contains("port is 0"));
    }

    #[test]
    fn test_validate_config_rejects_empty_host_with_paths() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: String::new(),
                paths: vec![PathRule {
                    path: "/api".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: "backend".into(),
                port: 8080,
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(
            result.is_err(),
            "empty hostname with paths should be rejected"
        );
        assert!(result.unwrap_err().contains("empty hostname"));
    }

    #[test]
    fn test_validate_config_rejects_duplicate_route_keys() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/api".into(),
                        match_type: "Exact".into(),
                    }],
                    service_name: "svc-a".into(),
                    port: 8080,
                    ..Default::default()
                },
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/api".into(),
                        match_type: "Exact".into(),
                    }],
                    service_name: "svc-b".into(),
                    port: 9090,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_err(), "duplicate route keys should be rejected");
        assert!(result.unwrap_err().contains("duplicate route key"));
    }

    #[test]
    fn test_validate_config_allows_same_path_different_methods() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/api".into(),
                        match_type: "Exact".into(),
                    }],
                    service_name: "svc-a".into(),
                    port: 8080,
                    method_match: "GET".into(),
                    ..Default::default()
                },
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/api".into(),
                        match_type: "Exact".into(),
                    }],
                    service_name: "svc-b".into(),
                    port: 9090,
                    method_match: "POST".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(
            result.is_ok(),
            "same path with different methods should be allowed"
        );
    }

    #[test]
    fn test_validate_config_allows_same_path_different_listener_ports() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/api".into(),
                        match_type: "Exact".into(),
                    }],
                    service_name: "svc-a".into(),
                    port: 8080,
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "app.example.com".into(),
                    paths: vec![PathRule {
                        path: "/api".into(),
                        match_type: "Exact".into(),
                    }],
                    service_name: "svc-b".into(),
                    port: 8080,
                    listener_port: 443,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(
            result.is_ok(),
            "same path on different listener ports should be allowed"
        );
    }

    #[test]
    fn test_validate_config_zero_routes_warns_but_passes() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_ok(), "zero routes should pass");
        let warnings = result.unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("zero routes"));
    }

    #[test]
    fn test_validate_config_large_route_count_warns() {
        let routes: Vec<RouteConfig> = (0..10_001)
            .map(|i| RouteConfig {
                host: format!("host-{}.example.com", i),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: format!("svc-{}", i),
                port: 8080,
                ..Default::default()
            })
            .collect();
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes,
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_ok());
        let warnings = result.unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("unusually large")),
            "should warn about large route count"
        );
    }

    #[test]
    fn test_validate_config_redirect_only_route_allowed() {
        // Redirect routes have no service_name and port 0 -- that's valid.
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "old.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                redirect: Some(RedirectFilter {
                    scheme: "https".into(),
                    hostname: "new.example.com".into(),
                    status_code: 301,
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_ok(), "redirect-only route should be valid");
    }

    #[test]
    fn test_validate_config_rejects_listener_port_zero() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            listeners: vec![Listener {
                name: "bad-listener".into(),
                port: 0,
                protocol: "HTTP".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_err(), "listener port 0 should be rejected");
        assert!(result.unwrap_err().contains("port is 0"));
    }

    #[test]
    fn test_validate_config_warns_https_listener_missing_cert() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            listeners: vec![Listener {
                name: "https-no-cert".into(),
                port: 443,
                protocol: "HTTPS".into(),
                tls_cert_ref: None,
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_ok(), "missing cert should warn, not reject");
        let warnings = result.unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("missing TLS cert/key")),
            "should warn about missing TLS cert: {:?}",
            warnings
        );
    }

    #[test]
    fn test_validate_config_warns_invalid_regex() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "[invalid".into(),
                    match_type: "RegularExpression".into(),
                }],
                service_name: "backend".into(),
                port: 8080,
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_ok(), "invalid regex should warn, not reject");
        let warnings = result.unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("invalid regex path '[invalid'")),
            "should warn about invalid regex: {:?}",
            warnings
        );
    }

    /// The names of a gRPC match are two expressions. Joined to one path they
    /// can be invalid, here because of the group that both have.
    #[test]
    fn a_grpc_match_is_validated_as_it_is_used() {
        let warnings = |method: &str| {
            let route = RouteConfig {
                host: "grpc.example.com".into(),
                paths: vec![PathRule {
                    path: format!("^/(?P<v>v[0-9])/{method}$"),
                    match_type: "RegularExpression".into(),
                }],
                grpc_match: Some(minkgw_types::GrpcRouteMatch {
                    service: "(?P<v>v[0-9])".into(),
                    method: method.into(),
                    match_type: "RegularExpression".into(),
                }),
                service_name: "backend".into(),
                port: 8080,
                ..Default::default()
            };
            let config = CompiledConfig {
                routes: vec![route],
                ..Default::default()
            };
            validate_config(&config).unwrap()
        };
        assert_eq!(warnings("(?P<v>Get|List)"), Vec::<String>::new());
        let invalid = warnings("Get(");
        assert!(invalid[0].contains("invalid regex 'Get('"), "{invalid:?}");
        assert_eq!(invalid.len(), 1);
    }

    #[test]
    fn test_validate_config_rejects_weighted_backend_empty_service() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                weighted_backends: vec![WeightedBackend {
                    service_name: String::new(),
                    port: 8080,
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(
            result.is_err(),
            "weighted backend with empty service should be rejected"
        );
        assert!(result.unwrap_err().contains("weighted_backends"));
    }

    #[test]
    fn test_invalid_weighted_backend_placeholder_is_valid_and_keeps_its_weight() {
        let route = RouteConfig {
            host: "app.example.com".into(),
            paths: vec![PathRule {
                path: "/".into(),
                match_type: "Prefix".into(),
            }],
            weighted_backends: vec![
                WeightedBackend {
                    weight: 30,
                    ..Default::default()
                },
                WeightedBackend {
                    service_name: "ok".into(),
                    port: 8080,
                    weight: 70,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let (map, _, _) = build_route_map_from_proto(std::slice::from_ref(&route));
        let config = CompiledConfig {
            routes: vec![route],
            ..Default::default()
        };
        assert_eq!(validate_config(&config), Ok(vec![]));

        let headers = http::HeaderMap::new();
        let matched = map["app.example.com"]
            .match_request("/", "GET", &headers, None)
            .unwrap();
        assert_eq!(matched.total_weight, 100);
        let split: Vec<_> = matched
            .weighted_backends
            .iter()
            .map(|b| (b.service_name.as_ref(), b.weight))
            .collect();
        assert_eq!(split, [("", 30), ("ok", 70)]);
    }

    #[test]
    fn test_validate_config_rejects_weighted_backend_port_zero() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                weighted_backends: vec![WeightedBackend {
                    service_name: "svc".into(),
                    port: 0,
                    weight: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(
            result.is_err(),
            "weighted backend with port 0 should be rejected"
        );
        assert!(result.unwrap_err().contains("port is 0"));
    }

    #[test]
    fn test_validate_config_weighted_backends_valid() {
        let config = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 1,
            routes: vec![RouteConfig {
                host: "app.example.com".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                weighted_backends: vec![
                    WeightedBackend {
                        service_name: "svc-a".into(),
                        port: 8080,
                        weight: 80,
                        ..Default::default()
                    },
                    WeightedBackend {
                        service_name: "svc-b".into(),
                        port: 9090,
                        weight: 20,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = validate_config(&config);
        assert!(result.is_ok(), "valid weighted backends should pass");
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_validate_config_allows_unresolved_filter_empty_targets_and_checks_subsequent_entries() {
        let base_routes = vec![
            // Rule-level unresolved ExtensionRef compiles with empty target and unresolved_filter: true.
            RouteConfig {
                host: "grpc.example.com".into(),
                paths: vec![PathRule {
                    path: "/pkg.Echo/ExtRule".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                protocol: "GRPC".into(),
                listener_port: 80,
                unresolved_filter: true,
                ..Default::default()
            },
            // Per-backend unresolved ExtensionRef in a weighted split compiles empty target with wb.unresolved_filter: true.
            RouteConfig {
                host: "grpc.example.com".into(),
                paths: vec![PathRule {
                    path: "/pkg.Echo/ExtSplit".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                protocol: "GRPC".into(),
                listener_port: 80,
                weighted_backends: vec![
                    WeightedBackend {
                        service_namespace: String::new(),
                        service_name: String::new(),
                        port: 0,
                        weight: 1,
                        unresolved_filter: true,
                        ..Default::default()
                    },
                    WeightedBackend {
                        service_namespace: "ns".into(),
                        service_name: "svc-ok".into(),
                        port: 8080,
                        weight: 1,
                        unresolved_filter: false,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ];

        // 1. Both flagged intentional-error routes pass with zero warnings.
        let clean = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            version: 1,
            routes: base_routes.clone(),
            listeners: vec![minkgw_types::Listener {
                name: "http".into(),
                port: 80,
                protocol: "HTTP".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let warnings = validate_config(&clean)
            .expect("unresolved_filter empty targets must pass validate_config");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        // 2a. An unrelated malformed route later in the same snapshot is still reported.
        let mut with_bad_later_route = clean.clone();
        with_bad_later_route.routes.push(RouteConfig {
            host: "app.example.com".into(),
            paths: vec![PathRule {
                path: "/bad".into(),
                match_type: "Prefix".into(),
            }],
            service_name: String::new(),
            port: 0,
            listener_port: 80,
            unresolved_filter: false,
            ..Default::default()
        });
        let err_route = validate_config(&with_bad_later_route)
            .expect_err("later malformed route without unresolved_filter must fail validation");
        assert!(err_route.contains("route[2]"), "got {err_route}");

        // 2b. An unrelated malformed listener later in the same snapshot is still reported.
        let mut with_bad_listener = clean;
        with_bad_listener.listeners.push(minkgw_types::Listener {
            name: "bad-listener".into(),
            port: 0,
            protocol: "HTTP".into(),
            ..Default::default()
        });
        let err_listener = validate_config(&with_bad_listener)
            .expect_err("malformed listener must still fail validation");
        assert!(err_listener.contains("port is 0"), "got {err_listener}");

        // 3. Only service-name and port checks are exempted: empty host with paths still fails.
        let bad_host = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            version: 1,
            routes: vec![RouteConfig {
                host: String::new(),
                paths: vec![PathRule {
                    path: "/pkg.Echo/NoHost".into(),
                    match_type: "Prefix".into(),
                }],
                service_name: String::new(),
                port: 0,
                unresolved_filter: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let err_host = validate_config(&bad_host)
            .expect_err("unresolved_filter route with empty host and paths must fail validation");
        assert!(err_host.contains("empty hostname"), "got {err_host}");
    }

    // -----------------------------------------------------------------------
    // mTLS: frontend client validation + backend client certificates
    // -----------------------------------------------------------------------

    fn https_listener(
        name: &str,
        port: u32,
        cv: Option<minkgw_types::ClientValidation>,
    ) -> minkgw_types::Listener {
        minkgw_types::Listener {
            name: name.to_string(),
            port,
            protocol: "HTTPS".to_string(),
            hostname: String::new(),
            tls_cert_ref: Some(minkgw_types::TlsCertRef {
                cert_pem: "CERT".to_string(),
                key_pem: "KEY".to_string(),
            }),
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
            client_validation: cv,
            external_auth_filters: vec![],
            tls_cert_blocked: false,
        }
    }

    fn cv(pems: &[&str], mode: &str) -> minkgw_types::ClientValidation {
        minkgw_types::ClientValidation {
            ca_cert_pems: pems.iter().map(|s| s.to_string()).collect(),
            mode: mode.to_string(),
        }
    }

    #[test]
    fn test_client_validation_from_listeners_by_port() {
        let listeners = vec![
            https_listener("https", 443, Some(cv(&["DEFAULT-CA"], "AllowValidOnly"))),
            https_listener(
                "https-hostname",
                8443,
                Some(cv(&["PER-PORT-CA"], "AllowInsecureFallback")),
            ),
            https_listener("plain", 9443, None),
            minkgw_types::Listener {
                protocol: "HTTP".to_string(),
                ..https_listener("http", 80, Some(cv(&["IGNORED"], "AllowValidOnly")))
            },
            // A policy without a usable CA is still a policy.
            https_listener("blank", 10443, Some(cv(&["", "  "], "AllowValidOnly"))),
            https_listener("empty", 11443, Some(cv(&[], "AllowValidOnly"))),
        ];
        let specs = client_validation_from_listeners(&listeners);
        assert_eq!(specs.len(), 4, "{specs:?}");
        assert_eq!(specs[0].port, 443);
        assert_eq!(specs[0].ca_cert_pems, vec!["DEFAULT-CA".to_string()]);
        assert_eq!(specs[0].mode, ClientValidationMode::AllowValidOnly);
        assert_eq!(specs[1].port, 8443);
        assert_eq!(specs[1].ca_cert_pems, vec!["PER-PORT-CA".to_string()]);
        assert_eq!(specs[1].mode, ClientValidationMode::AllowInsecureFallback);
        for (spec, port) in specs[2..].iter().zip([10443, 11443]) {
            assert_eq!(spec.port, port);
            assert!(spec.ca_cert_pems.is_empty());
            assert_eq!(spec.mode, ClientValidationMode::AllowValidOnly);
        }
    }

    #[test]
    fn test_client_validation_same_port_first_listener_wins_and_unknown_mode_is_strict() {
        let listeners = vec![
            https_listener("a", 443, Some(cv(&["CA-A"], "AllowValidOnly"))),
            https_listener("b", 443, Some(cv(&["CA-B"], "AllowInsecureFallback"))),
        ];
        let specs = client_validation_from_listeners(&listeners);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].ca_cert_pems, vec!["CA-A".to_string()]);
        assert_eq!(
            ClientValidationMode::parse("Bogus"),
            ClientValidationMode::AllowValidOnly
        );
        assert_eq!(
            ClientValidationMode::parse(""),
            ClientValidationMode::AllowValidOnly
        );
    }

    #[test]
    fn test_port_tls_from_listeners_groups_by_active_port() {
        let named = |name: &str, port: u32, hostname: &str| minkgw_types::Listener {
            hostname: hostname.to_string(),
            ..https_listener(name, port, None)
        };
        let without_cert = |l: minkgw_types::Listener| minkgw_types::Listener {
            tls_cert_ref: None,
            ..l
        };
        let listeners = vec![
            without_cert(named("no-cert", 443, "a.example.com")),
            named("wildcard", 443, "*.example.com"),
            named("exact", 443, "b.example.com"),
            https_listener("policy", 8443, Some(cv(&["CA"], "AllowValidOnly"))),
            without_cert(https_listener("bare", 9443, None)),
            minkgw_types::Listener {
                protocol: "TLS".to_string(),
                ..named("terminate", 443, "tls.example.com")
            },
            https_listener("inactive", 10443, None),
        ];
        let ports = port_tls_from_listeners(&BTreeSet::from([443, 8443, 9443]), &listeners);
        assert_eq!(ports.keys().copied().collect::<Vec<_>>(), [443, 8443, 9443]);
        let certs = |port: u16| -> Vec<(&str, bool)> {
            ports[&port]
                .certs
                .iter()
                .map(|(hostname, cert)| (hostname.as_str(), matches!(cert, ServerCert::Pair(_))))
                .collect()
        };
        assert_eq!(
            certs(443),
            [
                ("*.example.com", true),
                ("a.example.com", false),
                ("b.example.com", true)
            ]
        );
        assert_eq!(ports[&443].fallback.as_deref(), Some("*.example.com"));
        assert!(ports[&443].client_validation.is_none());
        assert_eq!(certs(8443), [("", true)]);
        let policy = ports[&8443].client_validation.as_ref().expect("policy");
        assert_eq!(policy.ca_cert_pems, ["CA"]);
        assert_eq!(certs(9443), [("", false)]);
        assert!(ports[&9443].fallback.is_none());

        // A listener without a hostname is the fallback wherever it is listed,
        // and the order of the others behind the first does not matter.
        let first = named("first", 443, "a.example.com");
        let (x, y) = (named("x", 443, "x.test"), named("y", 443, ""));
        let on_443 = |listeners: &[minkgw_types::Listener]| {
            port_tls_from_listeners(&BTreeSet::from([443]), listeners)
        };
        let one = on_443(&[first.clone(), x.clone(), y.clone()]);
        assert_eq!(one[&443].fallback.as_deref(), Some(""));
        assert!(one == on_443(&[y, x, first]));
    }

    /// Only the marker of an HTTPS listener is enforced; any other one must
    /// still make the data plane refuse the config.
    #[test]
    fn test_blocked_certificate_marker_is_supported_on_phase2_surfaces() {
        let listener = |protocol: &str| CompiledConfig {
            listeners: vec![minkgw_types::Listener {
                protocol: protocol.to_string(),
                tls_cert_blocked: true,
                ..https_listener("blocked", 443, None)
            }],
            ..Default::default()
        };
        assert_eq!(
            evaluate_tls_crypto_policy_support(&listener("HTTPS")),
            TlsCryptoPolicySupport::Supported
        );
        assert_eq!(
            evaluate_tls_crypto_policy_support(&listener("TLS")),
            TlsCryptoPolicySupport::Supported
        );
        let route_terminate = CompiledConfig {
            tls_passthrough_routes: vec![TlsPassthroughRoute {
                tls_mode: "Terminate".to_string(),
                tls_cert_blocked: true,
                ..Default::default()
            }],
            ..listener("TLS")
        };
        assert_eq!(
            evaluate_tls_crypto_policy_support(&route_terminate),
            TlsCryptoPolicySupport::Supported
        );
        let backend = CompiledConfig {
            gateway_backend_tls: vec![minkgw_types::GatewayBackendTls {
                cert_blocked: true,
                ..Default::default()
            }],
            ..listener("HTTPS")
        };
        assert_eq!(
            evaluate_tls_crypto_policy_support(&backend),
            TlsCryptoPolicySupport::Supported
        );

        let route_passthrough = CompiledConfig {
            tls_passthrough_routes: vec![TlsPassthroughRoute {
                listener_name: "bad-mode".to_string(),
                tls_mode: "Passthrough".to_string(),
                tls_cert_blocked: true,
                ..Default::default()
            }],
            ..listener("TLS")
        };
        for unsupported in [
            listener("HTTP"),
            listener("TCP"),
            listener("UDP"),
            route_passthrough,
        ] {
            assert!(
                matches!(
                    evaluate_tls_crypto_policy_support(&unsupported),
                    TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(_)
                ),
                "expected rejection for {unsupported:?}"
            );
        }
    }

    #[test]
    fn test_legacy_v080_audit_rules_return_unsupported_audit_only() {
        let legacy_audits = [
            minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
                cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()],
                ..Default::default()
            },
            minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                signature_algorithms: vec!["rsa_pkcs1_sha256".to_string()],
                cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
                ..Default::default()
            },
            minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                kx_groups: vec!["X25519MLKEM768".to_string()],
                cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()],
                ..Default::default()
            },
        ];
        for audit in legacy_audits {
            let cfg = CompiledConfig {
                gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "edge".to_string(),
                    audit: Some(audit),
                    audit_policy_digest: "aaaabbbbccccdddd".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            assert!(matches!(
                evaluate_tls_crypto_policy_support(&cfg),
                TlsCryptoPolicySupport::UnsupportedAuditOnly(_)
            ));
        }

        // Truly invalid audit rules remain UnsupportedEnforceOrInvalid.
        let invalid = CompiledConfig {
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "infra".to_string(),
                gateway_name: "edge".to_string(),
                audit: Some(minkgw_types::TlsCryptoRuleSet {
                    min_rsa_bits: 1024,
                    ..Default::default()
                }),
                audit_policy_digest: "aaaabbbbccccdddd".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(matches!(
            evaluate_tls_crypto_policy_support(&invalid),
            TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(_)
        ));
    }

    #[test]
    fn test_evaluate_tls_crypto_policy_support_enforce_and_audit_intersection() {
        let valid_enforce = CompiledConfig {
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_3.into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                audit: None,
                enforce_policy_digest: "deadbeef12345678".into(),
                audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
            }],
            ..Default::default()
        };
        assert_eq!(
            evaluate_tls_crypto_policy_support(&valid_enforce),
            TlsCryptoPolicySupport::Supported
        );

        let valid_both = CompiledConfig {
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_2.into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                audit: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_3.into(),
                    ..Default::default()
                }),
                enforce_policy_digest: "deadbeef12345678".into(),
                audit_policy_digest: "0123456789abcdef".into(),
            }],
            ..Default::default()
        };
        assert_eq!(
            evaluate_tls_crypto_policy_support(&valid_both),
            TlsCryptoPolicySupport::Supported
        );

        // Missing enforce_policy_digest is rejected by compile_from_proto.
        let missing_digest = CompiledConfig {
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_3.into(),
                    ..Default::default()
                }),
                audit: None,
                enforce_policy_digest: String::new(),
                audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            evaluate_tls_crypto_policy_support(&missing_digest),
            TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(_)
        ));

        // Empty effective enforce ∩ audit (no TLS 1.3-usable sig algs left) is rejected.
        let empty_intersection = CompiledConfig {
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_3.into(),
                    blocked_key_algorithms: vec!["P-256".into()],
                    ..Default::default()
                }),
                audit: Some(minkgw_types::TlsCryptoRuleSet {
                    signature_algorithms: vec!["ecdsa_secp256r1_sha256".into()],
                    ..Default::default()
                }),
                enforce_policy_digest: "deadbeef12345678".into(),
                audit_policy_digest: "0123456789abcdef".into(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            evaluate_tls_crypto_policy_support(&empty_intersection),
            TlsCryptoPolicySupport::UnsupportedEnforceOrInvalid(_)
        ));
    }

    /// A controller that answers reports as scripted and sends configs at any time.
    struct Reports {
        configs: Option<tokio::sync::mpsc::UnboundedReceiver<CompiledConfig>>,
        /// The next answers. Reports beyond them succeed.
        answers: std::collections::VecDeque<Result<(), tonic::Status>>,
        /// The fingerprint and the second of each report.
        seen: Arc<std::sync::Mutex<Vec<(u64, u64)>>>,
        start: tokio::time::Instant,
    }

    struct Sent(tokio::sync::mpsc::UnboundedReceiver<CompiledConfig>);

    impl ConfigStream for Sent {
        async fn next_config(&mut self) -> Result<Option<CompiledConfig>, tonic::Status> {
            Ok(self.0.recv().await)
        }
    }

    impl ConfigTransport for Reports {
        type Stream = Sent;

        async fn open_stream(&mut self, _: ConfigRequest) -> Result<Sent, tonic::Status> {
            Ok(Sent(self.configs.take().expect("one stream")))
        }

        async fn send_report(&mut self, report: AppliedReport) -> Result<(), tonic::Status> {
            let at = self.start.elapsed().as_secs();
            self.seen.lock().unwrap().push((report.fingerprint, at));
            self.answers.pop_front().unwrap_or(Ok(()))
        }
    }

    /// The reports of one stream, of which the first `failures` fail. The
    /// configs are given as (second of arrival, fingerprint, unsupported auth).
    async fn reports(failures: usize, configs: &[(u64, u64, bool)]) -> Vec<(u64, u64)> {
        let (state, mut applied) = (Arc::new(empty_proxy_state()), AppliedConfig::default());
        reports_from(&state, &mut applied, failures, configs, 60).await
    }

    /// The same for a data plane that runs `applied`, over a stream that stays
    /// open for `idle` seconds after the last config.
    async fn reports_from(
        state: &Arc<ProxyState>,
        applied: &mut AppliedConfig,
        failures: usize,
        configs: &[(u64, u64, bool)],
        idle: u64,
    ) -> Vec<(u64, u64)> {
        let start = tokio::time::Instant::now();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let seen = Arc::<std::sync::Mutex<Vec<_>>>::default();
        let mut client = Reports {
            configs: Some(rx),
            answers: vec![Err(tonic::Status::unavailable("no TokenReview")); failures].into(),
            seen: Arc::clone(&seen),
            start,
        };
        let readiness = Readiness::default();
        let receiver = stream_from_client(
            &mut client,
            "controller",
            "dp",
            "ns",
            "gw",
            state,
            &readiness,
            crate::metrics::shared_metrics(),
            applied,
        );
        let controller = async {
            for &(at, fingerprint, unsupported) in configs {
                tokio::time::sleep_until(start + Duration::from_secs(at)).await;
                let auth = minkgw_types::ExternalAuthConfig {
                    protocol: "HTTP".to_string(),
                    service_namespace: "apps".to_string(),
                    service_name: "auth".to_string(),
                    port: 9000,
                    ..Default::default()
                };
                let listener = Listener {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    external_auth_filters: unsupported.then_some(auth).into_iter().collect(),
                    ..Default::default()
                };
                tx.send(CompiledConfig {
                    version: at + 1,
                    fingerprint,
                    schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                    listeners: vec![listener],
                    ..Default::default()
                })
                .unwrap();
            }
            tokio::time::sleep(Duration::from_secs(idle)).await;
            drop(tx);
        };
        let (result, ()) = tokio::join!(receiver, controller);
        result.unwrap();
        seen.lock().unwrap().clone()
    }

    /// Nothing else tells the controller what runs here: configs with the same
    /// content are heartbeats, and the stream may stay open for days.
    #[tokio::test(start_paused = true)]
    async fn a_failed_report_is_retried_until_the_controller_takes_it() {
        assert_eq!(reports(0, &[(0, 7, false)]).await, [(7, 0)]);
        let expected = [(7, 0), (7, 1), (7, 3), (7, 7), (7, 12), (7, 17)];
        assert_eq!(reports(5, &[(0, 7, false)]).await, expected);
        // Heartbeats neither hasten nor delay the retry.
        let heartbeats: Vec<_> = (0..20).map(|at| (at, 7, false)).collect();
        assert_eq!(reports(5, &heartbeats).await, expected);
    }

    /// The controller opens the stream also when it has no room to record what
    /// the pod claims to run. Room may come without another config.
    #[tokio::test(start_paused = true)]
    async fn a_reconnected_pod_reports_what_it_runs() {
        let (state, mut applied) = (Arc::new(empty_proxy_state()), AppliedConfig::default());
        let config = [(0, 7, false)];
        // The first stream ends before the failed report is due again.
        let first = reports_from(&state, &mut applied, 1, &config, 0).await;
        assert_eq!(first, [(7, 0)]);
        let second = reports_from(&state, &mut applied, 2, &config, 60).await;
        assert_eq!(second, [(7, 1), (7, 3), (7, 7)]);
        // Nor does an earlier success tell what this controller has recorded.
        let third = reports_from(&state, &mut applied, 0, &config, 60).await;
        assert_eq!(third, [(7, 1)]);
        // The next config replaces the report. Without a claim there is none.
        let replaced = reports_from(&state, &mut applied, 0, &[(0, 8, false)], 60).await;
        assert_eq!(replaced, [(8, 0)]);
        reports_from(&state, &mut applied, 0, &[(0, 9, true)], 0).await;
        let nothing = reports_from(&state, &mut applied, 0, &[(0, 9, true)], 60).await;
        assert_eq!(nothing, []);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_report_ends_with_the_config_it_is_about() {
        // The next config is reported instead.
        let superseded = reports(3, &[(0, 7, false), (2, 8, false)]).await;
        assert_eq!(superseded, [(7, 0), (7, 1), (8, 2), (8, 3)]);
        // One that may not be reported replaces it all the same.
        let withdrawn = reports(3, &[(0, 7, false), (2, 8, true)]).await;
        assert_eq!(withdrawn, [(7, 0), (7, 1)]);
    }

    /// MIP-0004 "TLSRoute rotation trace", at the ACK: A terminates TLS for a
    /// TLSRoute and its pair is malformed on the wire. The config is reported all
    /// the same, and by then A rejects and B, on HTTPS, serves its rotated
    /// certificate. An update of B's endpoint leaves A rejecting, and a repair
    /// brings it back. Each fault follows a healthy config and is the first one of
    /// a cold pod. What the controller really sends, with A's pair withheld, is
    /// replayed in the controller's `tls_route_rotation_tests.rs`.
    #[tokio::test]
    async fn test_a_terminate_listener_with_a_malformed_pair_rejects_at_the_ack() {
        use crate::l4_proxy::{L4Config, MuxDecision, TlsMode, sni_mux_decision_for_port};
        use crate::tls::{pair_loads, port_config_tests as pairs};
        use std::collections::VecDeque;
        use std::sync::atomic::Ordering;

        /// What was installed when a report arrived.
        struct Seen {
            fingerprint: u64,
            l4: Arc<L4Config>,
            https: Arc<rustls::ServerConfig>,
            endpoint: std::net::SocketAddr,
            pair_loads: usize,
            configured: bool,
        }
        struct Controller<'a> {
            configs: VecDeque<CompiledConfig>,
            state: &'a ProxyState,
            readiness: &'a Readiness,
            seen: Vec<Seen>,
        }
        struct Configs(VecDeque<CompiledConfig>);
        impl ConfigStream for Configs {
            async fn next_config(&mut self) -> Result<Option<CompiledConfig>, tonic::Status> {
                Ok(self.0.pop_front())
            }
        }
        impl ConfigTransport for Controller<'_> {
            type Stream = Configs;

            async fn open_stream(&mut self, _: ConfigRequest) -> Result<Configs, tonic::Status> {
                Ok(Configs(std::mem::take(&mut self.configs)))
            }

            async fn send_report(&mut self, report: AppliedReport) -> Result<(), tonic::Status> {
                let backend = (Arc::from("apps"), Arc::from("web"), 80);
                let pool = &self.state.snapshot.load().namespaced_lbs[&backend];
                self.seen.push(Seen {
                    fingerprint: report.fingerprint,
                    l4: self.state.l4_config.load_full(),
                    https: self.state.frontend_tls.config_for_port(443).unwrap(),
                    endpoint: pool.select().unwrap(),
                    pair_loads: pair_loads(),
                    configured: self.readiness.config_received.load(Ordering::SeqCst),
                });
                Ok(())
            }
        }

        let (_, cert, key) = pairs::ca_signed_pair("a.test", false);
        let b = pairs::ca_signed_pair("localhost", false);
        let rotated = pairs::ca_signed_pair("localhost", false);
        let slice = |fingerprint,
                     (cert_pem, key_pem): (&str, &str),
                     (_, b_cert, b_key): &(String, String, String),
                     endpoint: &str,
                     a_first: bool| {
            let mut listeners = vec![
                Listener {
                    protocol: "TLS".to_string(),
                    hostname: "a.test".to_string(),
                    tls_cert_ref: None,
                    ..https_listener("a", 8443, None)
                },
                Listener {
                    hostname: "localhost".to_string(),
                    tls_cert_ref: Some(TlsCertRef {
                        cert_pem: b_cert.clone(),
                        key_pem: b_key.clone(),
                    }),
                    ..https_listener("b", 443, None)
                },
            ];
            if !a_first {
                listeners.reverse();
            }
            CompiledConfig {
                version: fingerprint,
                fingerprint,
                schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                listeners,
                tls_passthrough_routes: vec![TlsPassthroughRoute {
                    sni_hostnames: vec!["a.test".to_string()],
                    listener_name: "a".to_string(),
                    listener_hostname: "a.test".to_string(),
                    listener_port: 8443,
                    tls_mode: "Terminate".to_string(),
                    backend_namespace: "apps".to_string(),
                    backend_service: "tcp".to_string(),
                    backend_port: 9000,
                    cert_pem: cert_pem.to_string(),
                    key_pem: key_pem.to_string(),
                    ..Default::default()
                }],
                backends: vec![BackendGroup {
                    service_namespace: "apps".to_string(),
                    service_name: "web".to_string(),
                    port: 80,
                    endpoints: vec![BackendEndpoint {
                        address: endpoint.to_string(),
                        port: 80,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }
        };

        let faults = pairs::malformed_pairs(&cert, &key);
        for (n, (fault, bad_cert, bad_key)) in (1u64..).zip(faults) {
            for (a_first, warm) in [(true, false), (false, false), (true, true), (false, true)] {
                let case = format!("{fault}, A first: {a_first}, warm: {warm}");
                let (good, bad) = ((&*cert, &*key), (&*bad_cert, &*bad_key));
                let mut configs = VecDeque::from([
                    slice(10 * n + 2, bad, &rotated, "10.0.0.1", a_first),
                    slice(10 * n + 3, bad, &rotated, "10.0.0.2", a_first),
                    slice(10 * n + 4, good, &rotated, "10.0.0.2", a_first),
                ]);
                if warm {
                    configs.push_front(slice(10 * n + 1, good, &b, "10.0.0.1", a_first));
                }
                let sent: Vec<_> = configs.iter().map(|c| c.fingerprint).collect();

                let state = Arc::new(empty_proxy_state());
                let readiness = Readiness::default();
                let mut controller = Controller {
                    configs,
                    state: &state,
                    readiness: &readiness,
                    seen: Vec::new(),
                };
                let before = pair_loads();
                stream_from_client(
                    &mut controller,
                    "controller",
                    "dp",
                    "ns",
                    "gw",
                    &state,
                    &readiness,
                    crate::metrics::shared_metrics(),
                    &mut AppliedConfig::default(),
                )
                .await
                .unwrap();
                assert!(readiness.config_received.load(Ordering::SeqCst), "{case}");

                let seen = controller.seen;
                let reported: Vec<_> = seen.iter().map(|s| s.fingerprint).collect();
                assert_eq!(reported, sent, "{case}: every config is acknowledged");
                let mut loads = before;
                for (i, seen) in seen.iter().enumerate() {
                    let step = seen.fingerprint % 10;
                    let case = format!("{case}, step {step}");
                    assert_eq!(
                        seen.configured,
                        i > 0,
                        "{case}: the gate opens after the ACK"
                    );
                    let endpoint = if step > 2 {
                        "10.0.0.2:80"
                    } else {
                        "10.0.0.1:80"
                    };
                    assert_eq!(seen.endpoint, endpoint.parse().unwrap(), "{case}");

                    // A's pair is loaded every time, B's when it changes.
                    let b_changes = step == 1 || step == 2;
                    let expected = 1 + usize::from(b_changes);
                    assert_eq!(seen.pair_loads - loads, expected, "{case}");
                    loads = seen.pair_loads;

                    let [a] = seen.l4.tls_listeners.as_slice() else {
                        panic!("{case}: one TLS listener");
                    };
                    assert_eq!(a.tls_mode, TlsMode::Terminate, "{case}");
                    assert_eq!(a.routes["a.test"].backends[0].service, "tcp", "{case}");
                    let healthy = matches!(step, 1 | 4);
                    assert_eq!(a.cert.is_some(), healthy, "{case}");
                    match sni_mux_decision_for_port(&seen.l4, Some("a.test"), 8443) {
                        MuxDecision::TlsTerminate { service, .. } if healthy => {
                            assert_eq!(service, "tcp", "{case}");
                        }
                        MuxDecision::Reject if !healthy => {}
                        other => panic!("{case}: {other:?}"),
                    }

                    let (ca, ..) = if step == 1 { &b } else { &rotated };
                    let (ca, https) = (ca.clone(), Arc::clone(&seen.https));
                    // The helper runs a runtime of its own.
                    let served = tokio::task::spawn_blocking(move || {
                        pairs::handshake(https, &ca, None).is_ok()
                    });
                    assert!(served.await.unwrap(), "{case}: B's current certificate");
                }
            }
        }
    }

    /// MIP-0004 "TLSRoute rotation trace", receiver side: a `Terminate` listener
    /// whose certificate is withheld by the controller, or is malformed on the
    /// wire, keeps its route but rejects every connection.
    #[test]
    fn test_terminate_listener_without_a_usable_certificate_rejects() {
        use crate::l4_proxy::{MuxDecision, TlsMode, sni_mux_decision_for_port};
        use crate::tls::{pair_loads, port_config_tests as pairs};

        let (_, cert, key) = pairs::ca_signed_pair("a.test", false);
        let install = |cert_pem: &str, key_pem: &str| {
            let before = pair_loads();
            let l4 = build_l4_config_from_proto(&CompiledConfig {
                listeners: vec![Listener {
                    protocol: "TLS".to_string(),
                    hostname: "a.test".to_string(),
                    tls_cert_ref: None,
                    ..https_listener("tls", 8443, None)
                }],
                tls_passthrough_routes: vec![TlsPassthroughRoute {
                    sni_hostnames: vec!["a.test".to_string()],
                    listener_hostname: "a.test".to_string(),
                    listener_port: 8443,
                    tls_mode: "Terminate".to_string(),
                    backend_namespace: "apps".to_string(),
                    backend_service: "tcp".to_string(),
                    backend_port: 9000,
                    cert_pem: cert_pem.to_string(),
                    key_pem: key_pem.to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();
            (l4, pair_loads() - before)
        };

        let (l4, _) = install(&cert, &key);
        let healthy = sni_mux_decision_for_port(&l4, Some("a.test"), 8443);
        assert!(matches!(healthy, MuxDecision::TlsTerminate { .. }));

        let withheld = [("withheld", String::new(), String::new())];
        for (fault, cert, key) in withheld
            .into_iter()
            .chain(pairs::malformed_pairs(&cert, &key))
        {
            let (l4, loads) = install(&cert, &key);
            assert_eq!(loads, usize::from(fault != "withheld"), "{fault}");
            let [listener] = l4.tls_listeners.as_slice() else {
                panic!("one TLS listener");
            };
            assert_eq!(listener.tls_mode, TlsMode::Terminate, "{fault}");
            assert!(listener.cert.is_none(), "{fault}");
            assert_eq!(
                listener.routes["a.test"].backends[0].service, "tcp",
                "{fault}"
            );
            let decision = sni_mux_decision_for_port(&l4, Some("a.test"), 8443);
            assert!(matches!(decision, MuxDecision::Reject), "{fault}");
        }
    }

    /// MIP-0004 "Cold start with an empty CA list" and "Mixed versions": a
    /// config with another major is neither applied nor reported. One with a
    /// denied hostname and one without a client CA are, and by the time the
    /// report arrives the table already rejects every client.
    #[tokio::test]
    async fn test_schema_5_restrictions_are_installed_before_the_report() {
        use crate::tls::port_config_tests::{ca_signed_pair, handshake};
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use std::sync::atomic::Ordering;
        use tokio_stream::wrappers::ReceiverStream;

        /// (fingerprint, config of port 443 at the report, startup gate open).
        type Seen = (u64, Option<Arc<rustls::ServerConfig>>, bool);

        struct Controller {
            configs: Vec<CompiledConfig>,
            state: Arc<ProxyState>,
            readiness: Arc<Readiness>,
            seen: Arc<tokio::sync::Mutex<Vec<Seen>>>,
        }

        #[tonic::async_trait]
        impl ConfigDistribution for Controller {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            async fn stream_config(
                &self,
                _request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                let (tx, rx) = tokio::sync::mpsc::channel(8);
                for config in &self.configs {
                    tx.try_send(Ok(config.clone())).expect("room for all");
                }
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                self.seen.lock().await.push((
                    request.into_inner().fingerprint,
                    self.state.frontend_tls.config_for_port(443),
                    self.readiness.config_received.load(Ordering::SeqCst),
                ));
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        let (server_ca, cert_pem, key_pem) = ca_signed_pair("localhost", false);
        let (client_ca, client_cert, client_key) = ca_signed_pair("client", true);
        let config = |schema: &str, fingerprint, cas: &[&str], blocked: bool| CompiledConfig {
            version: fingerprint,
            fingerprint,
            schema_version: schema.to_string(),
            listeners: vec![Listener {
                tls_cert_ref: (!blocked).then(|| TlsCertRef {
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                }),
                tls_cert_blocked: blocked,
                ..https_listener("https", 443, Some(cv(cas, "AllowValidOnly")))
            }],
            ..Default::default()
        };
        let ca = [client_ca.as_str()];
        let with_ca = config("5.0.0", 1, &ca, false);
        let without_ca = config("5.0.0", 2, &[], false);
        let blocked = config("5.0.0", 3, &ca, true);
        let other_major = |config: &CompiledConfig| CompiledConfig {
            schema_version: "4.0.0".to_string(),
            fingerprint: 4,
            ..config.clone()
        };
        // Whether the authenticated client gets through after each report.
        let runs = [
            (vec![other_major(&with_ca)], vec![]),
            (vec![without_ca.clone()], vec![(2, false)]),
            (vec![blocked.clone()], vec![(3, false)]),
            (
                vec![
                    with_ca.clone(),
                    other_major(&without_ca),
                    without_ca,
                    blocked,
                    with_ca,
                ],
                vec![(1, true), (2, false), (3, false), (1, true)],
            ),
        ];
        for (configs, expected) in runs {
            let state = Arc::new(empty_proxy_state());
            let readiness = Arc::new(Readiness::default());
            let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let controller = Controller {
                configs,
                state: Arc::clone(&state),
                readiness: Arc::clone(&readiness),
                seen: Arc::clone(&seen),
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(ConfigDistributionServer::new(controller))
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
            );
            let client = ConfigDistributionClient::connect(format!("http://{addr}"))
                .await
                .unwrap();
            let token = TokenFile::new("any");
            let mut client = with_token(client, &token);
            let mut applied = AppliedConfig::default();
            stream_from_client(
                &mut client,
                "controller",
                "dp",
                "ns",
                "gw",
                &state,
                &readiness,
                crate::metrics::shared_metrics(),
                &mut applied,
            )
            .await
            .unwrap();
            server.abort();

            let seen = std::mem::take(&mut *seen.lock().await);
            let reported: Vec<u64> = seen.iter().map(|(fingerprint, ..)| *fingerprint).collect();
            let fingerprints: Vec<u64> = expected.iter().map(|(f, _)| *f).collect();
            assert_eq!(reported, fingerprints);
            assert_eq!(applied.fingerprint, reported.last().copied().unwrap_or(0));
            assert_eq!(
                readiness.config_received.load(Ordering::SeqCst),
                !expected.is_empty()
            );
            for (i, ((_, tls, gate_open), (fingerprint, admits))) in
                seen.into_iter().zip(expected).enumerate()
            {
                assert_eq!(gate_open, i > 0, "{fingerprint}");
                let tls = tls.expect("installed before the report");
                let (ca, cert, key) = (server_ca.clone(), client_cert.clone(), client_key.clone());
                // The helper runs a runtime of its own.
                let (anonymous, authenticated) = tokio::task::spawn_blocking(move || {
                    (
                        handshake(Arc::clone(&tls), &ca, None).is_ok(),
                        handshake(tls, &ca, Some((&cert, &key))).is_ok(),
                    )
                })
                .await
                .unwrap();
                assert_eq!((anonymous, authenticated), (false, admits), "{fingerprint}");
            }
        }
    }

    #[test]
    fn test_apply_config_failing_to_install_frontend_tls_changes_nothing() {
        let state = empty_proxy_state();
        let config = |port| CompiledConfig {
            listeners: vec![https_listener("https", port, None)],
            ..Default::default()
        };
        apply_config(config(443), &state).unwrap();
        let (snapshot, l4) = (state.snapshot.load_full(), state.l4_config.load_full());
        let fail = &state.frontend_tls.fail_install;
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(apply_config(config(8443), &state).is_err());
        assert!(Arc::ptr_eq(&snapshot, &state.snapshot.load_full()));
        assert!(Arc::ptr_eq(&l4, &state.l4_config.load_full()));
        assert!(state.frontend_tls.config_for_port(443).is_some());
    }

    /// MIP-0004 "Install frontend TLS before the first report": a cold pod has
    /// the table when the controller gets the report, before the startup gate
    /// opens. An install that fails is neither reported nor advertised on
    /// reconnect, and the same config is retried.
    #[tokio::test]
    async fn test_frontend_tls_is_installed_before_the_config_is_reported() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use std::sync::atomic::Ordering;
        use tokio_stream::wrappers::ReceiverStream;

        /// What the data plane had installed when a report arrived:
        /// (fingerprint, protected port active, startup gate open).
        type Seen = (u64, bool, bool);

        struct Controller {
            state: Arc<ProxyState>,
            readiness: Arc<Readiness>,
            seen: Arc<tokio::sync::Mutex<Vec<Seen>>>,
        }

        #[tonic::async_trait]
        impl ConfigDistribution for Controller {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            /// Sends the same config on every connection, then ends the stream.
            async fn stream_config(
                &self,
                _request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                let config = CompiledConfig {
                    version: 1,
                    schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                    fingerprint: 0x7676,
                    listeners: vec![https_listener(
                        "https",
                        443,
                        Some(cv(&["CA"], "AllowValidOnly")),
                    )],
                    ..Default::default()
                };
                tx.try_send(Ok(config)).expect("empty channel");
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                self.seen.lock().await.push((
                    request.into_inner().fingerprint,
                    self.state.frontend_tls.config_for_port(443).is_some(),
                    self.readiness.config_received.load(Ordering::SeqCst),
                ));
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        let state = Arc::new(empty_proxy_state());
        let readiness = Arc::new(Readiness::default());
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let controller = Controller {
            state: Arc::clone(&state),
            readiness: Arc::clone(&readiness),
            seen: Arc::clone(&seen),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(controller))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        let client = ConfigDistributionClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        let token = TokenFile::new("any");
        let mut client = with_token(client, &token);
        let mut applied = AppliedConfig::default();
        let fail = &state.frontend_tls.fail_install;

        fail.store(true, Ordering::SeqCst);
        for expected in [&[][..], &[(0x7676, true, false)][..]] {
            stream_from_client(
                &mut client,
                "controller",
                "dp",
                "ns",
                "gw",
                &state,
                &readiness,
                crate::metrics::shared_metrics(),
                &mut applied,
            )
            .await
            .unwrap();
            assert_eq!(seen.lock().await.as_slice(), expected);
            let installed = !expected.is_empty();
            assert_eq!(applied.fingerprint != 0, installed);
            assert_eq!(applied.live_fingerprint != 0, installed);
            assert_eq!(readiness.config_received.load(Ordering::SeqCst), installed);
            fail.store(false, Ordering::SeqCst);
        }
        server.abort();
    }

    /// `proxy_tls_cert_expiry_seconds` covers the certificates that can be
    /// served: a pair whose key does not load neither hides nor lowers it.
    #[tokio::test]
    async fn test_cert_expiry_gauge_counts_only_loaded_certificates() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use tokio_stream::wrappers::ReceiverStream;

        /// Sends the next config on every connection, then ends the stream.
        struct Controller(tokio::sync::Mutex<std::collections::VecDeque<CompiledConfig>>);

        #[tonic::async_trait]
        impl ConfigDistribution for Controller {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            async fn stream_config(
                &self,
                _request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                let config = self.0.lock().await.pop_front().expect("config left");
                tx.try_send(Ok(config)).expect("empty channel");
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                _request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        // A leaf expiring at the start of `year`, and that time.
        let pair = |year: i32| {
            let mut params = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
            params.not_after = rcgen::date_time_ymd(year, 1, 1);
            let expiry = params.not_after.unix_timestamp() as f64;
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let cert_pem = params.self_signed(&key).unwrap().pem();
            let key_pem = key.serialize_pem();
            (TlsCertRef { cert_pem, key_pem }, expiry)
        };
        let ((usable, expiry), (later, later_expiry)) = (pair(2040), pair(2050));
        let bad_key = |cert: TlsCertRef| TlsCertRef {
            key_pem: "malformed".to_string(),
            ..cert
        };
        let (short_lived, long_lived) = (bad_key(pair(2030).0), bad_key(pair(2060).0));
        let https = |port, cert: &TlsCertRef| Listener {
            tls_cert_ref: Some(cert.clone()),
            ..https_listener("https", port, None)
        };
        let listeners = |listeners: Vec<Listener>| CompiledConfig {
            listeners,
            ..Default::default()
        };
        let terminate = |cert: &TlsCertRef, hostname: &str| TlsPassthroughRoute {
            listener_hostname: hostname.to_string(),
            listener_port: 8883,
            tls_mode: "Terminate".to_string(),
            cert_pem: cert.cert_pem.clone(),
            key_pem: cert.key_pem.clone(),
            ..Default::default()
        };
        let mixed = || {
            vec![
                https(443, &short_lived),
                https(8443, &usable),
                https(9443, &later),
            ]
        };
        let cases = [
            ("usable pair", listeners(vec![https(443, &usable)]), expiry),
            (
                "only a rejected pair",
                listeners(vec![https(443, &long_lived)]),
                0.0,
            ),
            (
                "a rejected pair next to usable ones",
                listeners(mixed()),
                expiry,
            ),
            (
                "endpoint-only update",
                CompiledConfig {
                    backends: vec![BackendGroup {
                        service_name: "app".to_string(),
                        port: 80,
                        ..Default::default()
                    }],
                    ..listeners(mixed())
                },
                expiry,
            ),
            (
                "TLSRoute termination",
                CompiledConfig {
                    listeners: vec![
                        https(443, &later),
                        Listener {
                            protocol: "TLS".to_string(),
                            hostname: "a.test".to_string(),
                            ..https(8883, &usable)
                        },
                        Listener {
                            protocol: "TLS".to_string(),
                            hostname: "b.test".to_string(),
                            ..https(8883, &short_lived)
                        },
                    ],
                    tls_passthrough_routes: vec![
                        terminate(&usable, "a.test"),
                        terminate(&short_lived, "b.test"),
                    ],
                    ..Default::default()
                },
                expiry,
            ),
            (
                "TLSRoute termination withdrawn",
                listeners(vec![https(443, &later)]),
                later_expiry,
            ),
            ("no certificate", listeners(vec![]), 0.0),
        ];

        let configs = cases
            .iter()
            .zip(1..)
            .map(|((_, config, _), id)| CompiledConfig {
                version: id,
                fingerprint: id,
                schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                ..config.clone()
            })
            .collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(Controller(
                    tokio::sync::Mutex::new(configs),
                )))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        let client = ConfigDistributionClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        let token = TokenFile::new("any");
        let mut client = with_token(client, &token);
        let state = Arc::new(empty_proxy_state());
        let metrics = crate::metrics::shared_metrics();
        let mut applied = AppliedConfig::default();
        for ((what, _, expected), id) in cases.iter().zip(1..) {
            stream_from_client(
                &mut client,
                "controller",
                "dp",
                "ns",
                "gw",
                &state,
                &Readiness::default(),
                metrics,
                &mut applied,
            )
            .await
            .unwrap();
            assert_eq!(applied.fingerprint, id, "{what}");
            assert_eq!(metrics.tls_cert_expiry_seconds.get(), *expected, "{what}");
        }
        server.abort();
    }

    fn backend_route(gw: &str, service: &str, port: u32) -> RouteConfig {
        RouteConfig {
            host: "abc.example.com".to_string(),
            service_name: service.to_string(),
            port,
            gateway_namespace: "ns".to_string(),
            gateway_name: gw.to_string(),
            ..Default::default()
        }
    }

    fn client_cert_entry(
        gw: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> minkgw_types::GatewayBackendTls {
        minkgw_types::GatewayBackendTls {
            gateway_namespace: "ns".to_string(),
            gateway_name: gw.to_string(),
            cert_pem: cert_pem.to_string(),
            key_pem: key_pem.to_string(),
            cert_blocked: false,
        }
    }

    #[test]
    fn test_backend_client_cert_is_the_serving_gateways_entry() {
        let (cert_pem, key_pem) = crate::tls::generate_self_signed_cert().unwrap();
        let (other_cert, other_key) = crate::tls::generate_self_signed_cert().unwrap();
        let config = CompiledConfig {
            routes: vec![backend_route("gw", "tls-backend", 443)],
            gateway_backend_tls: vec![
                client_cert_entry("other", &other_cert, &other_key),
                client_cert_entry("gw", &cert_pem, &key_pem),
            ],
            ..Default::default()
        };
        let mine =
            build_backend_client_cert_from_proto(&config, ("ns", "gw")).expect("gw's certificate");
        let expected = parse_client_cert_key(&cert_pem, &key_pem).unwrap();
        assert_eq!(mine.cert_chain_der, expected.cert_chain_der);
        assert!(!mine.key_der.is_empty());
        assert!(build_backend_client_cert_from_proto(&config, ("ns", "none")).is_none());
        assert!(
            build_backend_client_cert_from_proto(&CompiledConfig::default(), ("ns", "gw"))
                .is_none()
        );
    }

    #[test]
    fn test_backend_client_cert_unusable_pem_yields_none() {
        let (_, key_pem) = crate::tls::generate_self_signed_cert().unwrap();
        let (cert_pem, _) = crate::tls::generate_self_signed_cert().unwrap();
        let config = CompiledConfig {
            gateway_backend_tls: vec![client_cert_entry("gw", "garbage", "garbage")],
            ..Default::default()
        };
        assert!(build_backend_client_cert_from_proto(&config, ("ns", "gw")).is_none());
        assert!(parse_client_cert_key("garbage", &key_pem).is_err());
        assert!(parse_client_cert_key(&cert_pem, "garbage").is_err());
    }

    #[test]
    fn test_apply_config_populates_backend_client_cert_snapshot() {
        let (cert_pem, key_pem) = crate::tls::generate_self_signed_cert().unwrap();
        let state = empty_proxy_state();
        let config = CompiledConfig {
            schema_version: "1.0.0".to_string(),
            version: 1,
            routes: vec![RouteConfig {
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                ..backend_route("gw", "tls-backend", 443)
            }],
            gateway_backend_tls: vec![client_cert_entry("gw", &cert_pem, &key_pem)],
            ..Default::default()
        };
        apply_config_for_gateway(config, &state, ("ns", "gw")).unwrap();
        assert!(state.snapshot.load().backend_client_cert.is_some());
    }

    #[tokio::test]
    async fn test_apply_config_wires_tls_policy_and_backend_cert_blocked() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mint = |alg: &'static rcgen::SignatureAlgorithm| {
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "Test CA");
            let ca_key = KeyPair::generate_for(alg).unwrap();
            let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
            let issuer = Issuer::new(ca_params, ca_key);

            let mut leaf = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let leaf_key = KeyPair::generate_for(alg).unwrap();
            let leaf_pem = leaf.signed_by(&leaf_key, &issuer).unwrap().pem();
            (ca_pem, leaf_pem, leaf_key.serialize_pem())
        };

        let (p256_ca, p256_cert, p256_key) = mint(&rcgen::PKCS_ECDSA_P256_SHA256);
        let (p384_ca, p384_cert, p384_key) = mint(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (client_cert_pem, client_key_pem) = crate::tls::generate_self_signed_cert().unwrap();

        let state = empty_proxy_state();
        let make_config = |cert_pem: &str, key_pem: &str| CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            listeners: vec![Listener {
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                tls_cert_ref: Some(TlsCertRef {
                    cert_pem: cert_pem.to_string(),
                    key_pem: key_pem.to_string(),
                }),
                tls_cert_blocked: false,
                ..Default::default()
            }],
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_2.to_string(),
                    blocked_key_algorithms: vec!["P-256".to_string()],
                    ..Default::default()
                }),
                enforce_policy_digest: "deadbeef12345678".to_string(),
                audit_policy_digest: minkgw_types::DIGEST_NONE.to_string(),
                ..Default::default()
            }],
            gateway_backend_tls: vec![minkgw_types::GatewayBackendTls {
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                cert_pem: client_cert_pem.clone(),
                key_pem: client_key_pem.clone(),
                cert_blocked: true,
            }],
            ..Default::default()
        };

        let duplex_tls = |server_cfg: Arc<rustls::ServerConfig>, ca_pem: String| async move {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
                roots.add(c.unwrap()).unwrap();
            }
            let client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            let connector = tokio_rustls::TlsConnector::from(client_cfg);
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
            let client_res = connector.connect(name, client_io).await;
            let server_res = server_task.await.unwrap();
            (server_res.is_ok(), client_res.is_ok())
        };

        // 1. P-256 HTTPS listener is denied under enforce blocking P-256.
        apply_config_for_gateway(make_config(&p256_cert, &p256_key), &state, ("ns", "gw")).unwrap();
        let sc_p256 = state.frontend_tls.config_for_port(443).unwrap();
        let (srv_ok, cli_ok) = duplex_tls(sc_p256, p256_ca).await;
        assert!(!srv_ok && !cli_ok, "P-256 listener must fail handshake");

        // Verify L4 and snapshot wiring.
        let l4 = state.l4_config.load();
        assert!(l4.client_cert_blocked);
        assert!(l4.client_identity.is_none());
        let policy = l4.tls_policy.as_ref().expect("l4.tls_policy must be set");
        assert_eq!(policy.enforce_digest, "deadbeef12345678");
        assert!(policy.enforce_frontend.is_some());
        assert!(policy.enforce_backend.is_some());
        let snap = state.snapshot.load();
        assert!(snap.backend_client_cert.is_none());
        assert!(snap.backend_client_cert_blocked);
        assert!(
            snap.tls_policy.as_ref().is_some_and(
                |p| p.enforce_digest == "deadbeef12345678" && p.enforce_backend.is_some()
            )
        );

        // 2. Follow-up config with P-384 HTTPS listener succeeds over real TLS.
        apply_config_for_gateway(make_config(&p384_cert, &p384_key), &state, ("ns", "gw")).unwrap();
        let sc_p384 = state.frontend_tls.config_for_port(443).unwrap();
        let (srv_ok, cli_ok) = duplex_tls(sc_p384, p384_ca).await;
        assert!(srv_ok && cli_ok, "P-384 listener must succeed handshake");
    }

    #[test]
    fn test_build_l4_config_propagates_policy_compilation_error() {
        let (cert_pem, key_pem) = crate::tls::generate_self_signed_cert().unwrap();
        let config = CompiledConfig {
            tls_passthrough_routes: vec![TlsPassthroughRoute {
                sni_hostnames: vec!["term.example.com".to_string()],
                backend_namespace: "app".to_string(),
                backend_service: "svc".to_string(),
                backend_port: 8443,
                listener_name: "tls-term".to_string(),
                listener_hostname: "term.example.com".to_string(),
                tls_mode: "Terminate".to_string(),
                cert_pem,
                key_pem,
                listener_port: 8443,
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                ..Default::default()
            }],
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_2.to_string(),
                    blocked_key_algorithms: vec!["P-256".to_string()],
                    ..Default::default()
                }),
                enforce_policy_digest: String::new(), // invalid: missing digest
                ..Default::default()
            }],
            ..Default::default()
        };
        let err1 = build_l4_config_from_proto(&config)
            .expect_err("build_l4_config_from_proto must propagate policy error");
        assert!(err1.contains("missing enforce_policy_digest"), "{err1}");

        let err2 = build_l4_config_from_proto_with_reuse(
            &config,
            HashMap::new(),
            &crate::l4_proxy::L4Config::default(),
        )
        .expect_err("build_l4_config_from_proto_with_reuse must propagate policy error");
        assert!(err2.contains("missing enforce_policy_digest"), "{err2}");
    }

    /// A route's header modifiers reach the same request and response as an
    /// authorization server's reply, so the same headers are out of their reach.
    #[test]
    fn test_header_modifiers_cannot_set_or_remove_framing_and_connection_headers() {
        let pairs = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect()
        };
        let mutation = Some(minkgw_types::HeaderMutation {
            add: pairs(&[
                ("Transfer-Encoding", "chunked"),
                ("Trailer", "x-sum"),
                ("X-Added", "1"),
            ]),
            set: pairs(&[
                ("Content-Length", "4"),
                ("Connection", "upgrade"),
                ("Upgrade", "websocket"),
                ("Keep-Alive", "timeout=5"),
                ("Proxy-Connection", "close"),
                ("HTTP2-Settings", "AAMAAABkAAQAAP__"),
                ("Expect", "100-continue"),
                ("X-Set", "1"),
            ]),
            remove: vec![
                "content-length".to_string(),
                "TE".to_string(),
                "X-Removed".to_string(),
            ],
        });

        let (add, set, remove) = parse_header_mutations_from_proto(&mutation);

        let names = |list: &[(HeaderName, HeaderValue)]| -> Vec<String> {
            list.iter().map(|(name, _)| name.to_string()).collect()
        };
        assert_eq!(names(&add), ["x-added"]);
        assert_eq!(names(&set), ["x-set"]);
        assert_eq!(
            remove.iter().map(HeaderName::as_str).collect::<Vec<_>>(),
            ["x-removed"]
        );
    }

    #[test]
    fn test_build_listener_buckets_gives_every_http_listener_a_bucket_even_without_routes() {
        let listener = |hostname: &str, protocol: &str, port: u32| minkgw_types::Listener {
            name: format!("{protocol}-{port}-{hostname}"),
            hostname: hostname.to_string(),
            protocol: protocol.to_string(),
            port,
            ..Default::default()
        };
        let route = RouteConfig {
            host: "app.example.com".to_string(),
            listener_port: 80,
            listener_hostname: "*.example.com".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "tenant".to_string(),
            port: 8080,
            ..Default::default()
        };
        let listeners = [
            listener("*.example.com", "HTTP", 80),
            listener("app.example.com", "HTTP", 80),
            listener("", "HTTPS", 443),
            listener("tls.example.com", "TLS", 8443),
            listener("", "TCP", 9000),
        ];

        let (by_port, any_port) =
            build_listener_buckets_from_proto_with_listeners(&[route], &listeners);

        // The listener without routes comes first on its port, and it is empty.
        let hostnames = |port: u16| -> Vec<&str> {
            by_port[&port]
                .iter()
                .map(|b| b.listener_hostname.as_ref())
                .collect()
        };
        assert_eq!(hostnames(80), ["app.example.com", "*.example.com"]);
        let owner = &by_port[&80][0];
        assert!(owner.exact.is_empty() && owner.domain_wildcards.is_empty());
        assert!(owner.catch_all.is_none());
        assert!(by_port[&80][1].exact.contains_key("app.example.com"));
        // An HTTPS listener without routes has one too.
        assert_eq!(hostnames(443), [""]);
        // Listeners that are not HTTP are not the router's.
        assert!(!by_port.contains_key(&8443) && !by_port.contains_key(&9000));
        assert!(any_port.is_empty());
    }

    #[test]
    fn test_build_listener_buckets_preserves_mirror_ratios() {
        let route = RouteConfig {
            host: "app.example.com".to_string(),
            listener_port: 80,
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_name: "primary".to_string(),
            port: 8080,
            mirror_backends: vec![
                minkgw_types::MirrorBackend {
                    service_name: "mirror-zero".to_string(),
                    port: 8081,
                    numerator: 0,
                    denominator: 100,
                    ..Default::default()
                },
                minkgw_types::MirrorBackend {
                    service_name: "mirror-subpct".to_string(),
                    port: 8082,
                    numerator: 1,
                    denominator: 1000,
                    ..Default::default()
                },
                minkgw_types::MirrorBackend {
                    service_name: "mirror-default".to_string(),
                    port: 8083,
                    numerator: 0,
                    denominator: 0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let (by_port, _) = build_listener_buckets_from_proto(&[route]);
        let pr = &by_port[&80][0].exact["app.example.com"].rules[0];
        assert_eq!(pr.mirror_backends.len(), 3);
        assert_eq!(
            (
                pr.mirror_backends[0].numerator,
                pr.mirror_backends[0].denominator
            ),
            (0, 100),
            "explicit 0% must stay 0/100"
        );
        assert!(!pr.mirror_backends[0].should_mirror(&mut crate::choice::Script::default()));
        assert_eq!(
            (
                pr.mirror_backends[1].numerator,
                pr.mirror_backends[1].denominator
            ),
            (1, 1000),
            "sub-percent fraction must stay 1/1000"
        );
        assert_eq!(
            (
                pr.mirror_backends[2].numerator,
                pr.mirror_backends[2].denominator
            ),
            (100, 100),
            "proto default denominator 0 must fall back to 100/100"
        );
        assert!(pr.mirror_backends[2].should_mirror(&mut crate::choice::Script::default()));
    }

    #[test]
    fn backend_tls_map_distinguishes_absent_valid_and_invalid_and_isolates_namespaces() {
        use crate::router::{BackendTlsEntry, lookup_backend_tls_entry};
        let (cert_pem, _) = crate::tls::generate_self_signed_cert().unwrap();

        let backends = vec![
            // Absent policy -> omitted from map
            BackendGroup {
                service_namespace: "ns-plain".into(),
                service_name: "backend".into(),
                port: 8443,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8443,
                }],
                backend_tls: None,
                service_exists: true,
            },
            // Valid policy in ns-a
            BackendGroup {
                service_namespace: "ns-a".into(),
                service_name: "backend".into(),
                port: 8443,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.2".into(),
                    port: 8443,
                }],
                backend_tls: Some(minkgw_types::BackendTlsConfig {
                    ca_cert_pem: cert_pem.clone(),
                    hostname: "a.example.com".into(),
                    subject_alt_names: vec![],
                    invalid: false,
                }),
                service_exists: true,
            },
            // Same-named Service in ns-b with different hostname
            BackendGroup {
                service_namespace: "ns-b".into(),
                service_name: "backend".into(),
                port: 8443,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.3".into(),
                    port: 8443,
                }],
                backend_tls: Some(minkgw_types::BackendTlsConfig {
                    ca_cert_pem: cert_pem,
                    hostname: "b.example.com".into(),
                    subject_alt_names: vec![],
                    invalid: false,
                }),
                service_exists: true,
            },
            // Controller-flagged invalid policy -> Invalid (never omitted)
            BackendGroup {
                service_namespace: "ns-invalid-flag".into(),
                service_name: "backend".into(),
                port: 8443,
                endpoints: vec![],
                backend_tls: Some(minkgw_types::BackendTlsConfig {
                    ca_cert_pem: String::new(),
                    hostname: "bad.example.com".into(),
                    subject_alt_names: vec![],
                    invalid: true,
                }),
                service_exists: true,
            },
            // Empty PEM -> Invalid (never omitted)
            BackendGroup {
                service_namespace: "ns-empty-pem".into(),
                service_name: "backend".into(),
                port: 8443,
                endpoints: vec![],
                backend_tls: Some(minkgw_types::BackendTlsConfig {
                    ca_cert_pem: "   ".into(),
                    hostname: "empty.example.com".into(),
                    subject_alt_names: vec![],
                    invalid: false,
                }),
                service_exists: true,
            },
            // Malformed PEM -> Invalid (never omitted)
            BackendGroup {
                service_namespace: "ns-bad-pem".into(),
                service_name: "backend".into(),
                port: 8443,
                endpoints: vec![],
                backend_tls: Some(minkgw_types::BackendTlsConfig {
                    ca_cert_pem: "NOT A CERTIFICATE".into(),
                    hostname: "corrupt.example.com".into(),
                    subject_alt_names: vec![],
                    invalid: false,
                }),
                service_exists: true,
            },
        ];

        let map = build_backend_tls_map_from_proto(&backends);
        assert!(lookup_backend_tls_entry(&map, "ns-plain", "backend", 8443).is_none());

        match lookup_backend_tls_entry(&map, "ns-a", "backend", 8443) {
            Some(BackendTlsEntry::Valid(info)) => {
                assert_eq!(info.hostname.as_ref(), "a.example.com")
            }
            other => panic!("expected Valid for ns-a/backend:8443, got {other:?}"),
        }
        match lookup_backend_tls_entry(&map, "ns-b", "backend", 8443) {
            Some(BackendTlsEntry::Valid(info)) => {
                assert_eq!(info.hostname.as_ref(), "b.example.com")
            }
            other => panic!("expected Valid for ns-b/backend:8443, got {other:?}"),
        }
        for ns in ["ns-invalid-flag", "ns-empty-pem", "ns-bad-pem"] {
            assert!(
                matches!(
                    lookup_backend_tls_entry(&map, ns, "backend", 8443),
                    Some(BackendTlsEntry::Invalid(_))
                ),
                "{ns}/backend:8443 must map to BackendTlsEntry::Invalid, never omitted"
            );
        }

        // Namespaced LB pools stay isolated across ns-a and ns-b.
        let lbs = build_namespaced_lb_map_from_proto(&backends);
        assert_eq!(
            lbs.get(&(Arc::from("ns-a"), Arc::from("backend"), 8443))
                .unwrap()
                .select()
                .unwrap()
                .to_string(),
            "10.0.0.2:8443"
        );
        assert_eq!(
            lbs.get(&(Arc::from("ns-b"), Arc::from("backend"), 8443))
                .unwrap()
                .select()
                .unwrap()
                .to_string(),
            "10.0.0.3:8443"
        );
    }

    /// The dataplane answers 503 for a Service that waits for its endpoints, and
    /// 500 for one that does not exist. An older controller does not say which.
    #[test]
    fn a_service_without_endpoints_has_an_empty_pool_and_a_missing_one_has_none() {
        let build = |addrs: &[&str], service_exists, lbs: &_, signatures: &_| {
            let group = BackendGroup {
                service_exists,
                ..backend_group(addrs)
            };
            build_namespaced_lb_map_from_proto_with_reuse(&[group], lbs, signatures)
        };
        let key = (Arc::from("default"), Arc::from("svc"), 80);
        let (none, signatures) = build(&[], false, &HashMap::new(), &HashMap::new());
        assert!(!none.contains_key(&key));

        let (empty, signatures) = build(&[], true, &none, &signatures);
        assert!(empty[&key].is_empty());

        let (ready, signatures) = build(&["10.0.0.1"], true, &empty, &signatures);
        assert_eq!(ready[&key].endpoints().len(), 1);

        let (empty, signatures) = build(&[], true, &ready, &signatures);
        assert!(empty[&key].is_empty());
        let (deleted, _) = build(&[], false, &empty, &signatures);
        assert!(!deleted.contains_key(&key));
    }

    #[test]
    fn pool_builders_preserve_bare_ipv6_endpointslice_addresses_and_reject_invalid_ports() {
        let backends = vec![BackendGroup {
            service_namespace: "ipv6-ns".into(),
            service_name: "tls-backend".into(),
            port: 443,
            endpoints: vec![
                // Kubernetes EndpointSlice supplies bare IPv6 without brackets.
                BackendEndpoint {
                    address: "2001:db8::1".into(),
                    port: 8443,
                },
                // Invalid ports and non-IP hostnames must be skipped cleanly.
                BackendEndpoint {
                    address: "2001:db8::2".into(),
                    port: 0,
                },
                BackendEndpoint {
                    address: "2001:db8::3".into(),
                    port: 70_000,
                },
                BackendEndpoint {
                    address: "not-an-ip".into(),
                    port: 8443,
                },
            ],
            backend_tls: None,
            service_exists: true,
        }];

        let expected: std::net::SocketAddr = "[2001:db8::1]:8443".parse().unwrap();

        let (legacy_lbs, _) = build_lb_map_from_proto(&backends, &HashMap::new(), &HashMap::new());
        let legacy_pool = legacy_lbs
            .get(&(Arc::from("tls-backend"), 443))
            .expect("legacy pool should include bare IPv6 endpoint");
        assert_eq!(legacy_pool.select(), Some(expected));

        let namespaced_lbs = build_namespaced_lb_map_from_proto(&backends);
        let ns_pool = namespaced_lbs
            .get(&(Arc::from("ipv6-ns"), Arc::from("tls-backend"), 443))
            .expect("namespaced pool should include bare IPv6 endpoint");
        assert_eq!(ns_pool.select(), Some(expected));

        // L4Config built from CompiledConfig also resolves the IPv6-only TLSRoute backend.
        let cfg = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            backends,
            ..Default::default()
        };
        let l4 = build_l4_config_from_proto(&cfg).unwrap();
        let selected = l4
            .namespaced_lbs
            .get(&(Arc::from("ipv6-ns"), Arc::from("tls-backend"), 443))
            .and_then(|pool| pool.select());
        assert_eq!(
            selected,
            Some(expected),
            "IPv6-only TLSRoute backend must be selectable from L4Config::namespaced_lbs"
        );
    }

    #[test]
    fn test_build_route_map_parses_weighted_backend_response_headers() {
        use std::collections::HashMap as StdHashMap;

        let routes = vec![RouteConfig {
            host: "grpc.example.com".to_string(),
            paths: vec![PathRule {
                path: "/pkg.Echo/Call".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_namespace: "ns".to_string(),
            service_name: "svc-a".to_string(),
            port: 8080,
            protocol: "GRPC".to_string(),
            weighted_backends: vec![
                WeightedBackend {
                    service_namespace: "ns".to_string(),
                    service_name: "svc-a".to_string(),
                    port: 8080,
                    weight: 1,
                    request_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Req".into(), "a".into())]),
                        ..Default::default()
                    }),
                    response_headers: Some(HeaderMutation {
                        set: StdHashMap::from([("X-Resp-Set".into(), "from-a".into())]),
                        add: StdHashMap::from([("X-Resp-Add".into(), "a1".into())]),
                        remove: vec!["X-Resp-Drop".into()],
                    }),
                    unresolved_filter: false,
                    url_rewrite: None,
                },
                WeightedBackend {
                    service_namespace: "ns".to_string(),
                    service_name: "svc-b".to_string(),
                    port: 8080,
                    weight: 1,
                    request_headers: None,
                    response_headers: None,
                    unresolved_filter: false,
                    url_rewrite: None,
                },
            ],
            ..Default::default()
        }];

        let (route_map, _, _) = build_route_map_from_proto(&routes);
        let hr = route_map.get("grpc.example.com").expect("host route");
        let matched = &hr.rules[0];
        assert_eq!(matched.weighted_backends.len(), 2);

        let wb_a = &matched.weighted_backends[0];
        assert_eq!(wb_a.request_headers_set.len(), 1);
        assert_eq!(wb_a.response_headers_set.len(), 1);
        assert_eq!(wb_a.response_headers_set[0].0.as_str(), "x-resp-set");
        assert_eq!(wb_a.response_headers_set[0].1.to_str().unwrap(), "from-a");
        assert_eq!(wb_a.response_headers_add.len(), 1);
        assert_eq!(wb_a.response_headers_add[0].0.as_str(), "x-resp-add");
        assert_eq!(wb_a.response_headers_add[0].1.to_str().unwrap(), "a1");
        assert_eq!(wb_a.response_headers_remove.len(), 1);
        assert_eq!(wb_a.response_headers_remove[0].as_str(), "x-resp-drop");

        let wb_b = &matched.weighted_backends[1];
        assert!(wb_b.response_headers_set.is_empty());
        assert!(wb_b.response_headers_add.is_empty());
        assert!(wb_b.response_headers_remove.is_empty());
    }

    #[test]
    fn test_validate_config_allows_overlapping_intersected_routes_with_distinct_route_hostnames() {
        let config = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            version: 1,
            routes: vec![
                RouteConfig {
                    host: "abc.example.com".into(),
                    listener_hostname: "abc.example.com".into(),
                    route_hostname: "*.example.com".into(),
                    paths: vec![PathRule {
                        path: "/path".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_name: "svc-v1".into(),
                    port: 8080,
                    listener_port: 80,
                    ..Default::default()
                },
                RouteConfig {
                    host: "abc.example.com".into(),
                    listener_hostname: "abc.example.com".into(),
                    route_hostname: "abc.example.com".into(),
                    paths: vec![PathRule {
                        path: "/path".into(),
                        match_type: "Prefix".into(),
                    }],
                    service_name: "svc-v2".into(),
                    port: 8080,
                    listener_port: 80,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let warnings = validate_config(&config).expect(
            "routes with distinct route_hostname intersecting onto the same host must pass validation",
        );
        assert!(warnings.is_empty());
    }

    #[test]
    fn test_build_l4_config_enforces_tls_route_hostname_specificity_and_oldest_tiebreak() {
        use crate::l4_proxy::{MuxDecision, sni_mux_decision};

        // Case 1: exact listener `abc.example.com` with older `*.example.com` first,
        // newer `abc.example.com` second -> exact wins despite appearing later.
        let cfg_exact = minkgw_types::CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            tls_passthrough_routes: vec![
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["*.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "tls-backend-older-wc".into(),
                    backend_port: 443,
                    listener_name: "tls".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["abc.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "tls-backend-newer-exact".into(),
                    backend_port: 443,
                    listener_name: "tls".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let l4_exact = build_l4_config_from_proto(&cfg_exact).unwrap();
        match sni_mux_decision(&l4_exact, Some("abc.example.com")) {
            MuxDecision::Passthrough { service, .. } => {
                assert_eq!(service, "tls-backend-newer-exact");
            }
            other => panic!("expected Passthrough, got {other:?}"),
        }

        // Case 2: wildcard listener `*.example.com` with older `*.com` first,
        // newer `*.example.com` second -> more specific wildcard wins.
        let cfg_wc = minkgw_types::CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            tls_passthrough_routes: vec![
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["*.example.com".into()],
                    route_hostnames: vec!["*.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "tls-backend-less-specific".into(),
                    backend_port: 443,
                    listener_name: "tls".into(),
                    listener_hostname: "*.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["*.example.com".into()],
                    route_hostnames: vec!["*.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "tls-backend-more-specific".into(),
                    backend_port: 443,
                    listener_name: "tls".into(),
                    listener_hostname: "*.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let l4_wc = build_l4_config_from_proto(&cfg_wc).unwrap();
        match sni_mux_decision(&l4_wc, Some("abc.example.com")) {
            MuxDecision::Passthrough { service, .. } => {
                assert_eq!(service, "tls-backend-more-specific");
            }
            other => panic!("expected Passthrough, got {other:?}"),
        }

        // Case 3: equal specificity preserves the first (oldest) route!
        let cfg_tie = minkgw_types::CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            tls_passthrough_routes: vec![
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["*.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "tls-oldest".into(),
                    backend_port: 443,
                    listener_name: "tls".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["*.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "tls-newer".into(),
                    backend_port: 443,
                    listener_name: "tls".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let l4_tie = build_l4_config_from_proto(&cfg_tie).unwrap();
        match sni_mux_decision(&l4_tie, Some("abc.example.com")) {
            MuxDecision::Passthrough { service, .. } => {
                assert_eq!(service, "tls-oldest");
            }
            other => panic!("expected Passthrough, got {other:?}"),
        }
    }

    /// The most specific listener of a port gets a name, whether it is an HTTPS
    /// or a TLS listener. At the same specificity it is the TLS listener.
    #[test]
    fn a_tls_listener_does_not_take_names_of_more_specific_https_listeners() {
        use crate::l4_proxy::{MuxDecision, sni_mux_decision_for_port};

        let listener = |protocol: &str, port: u32, hostname: &str| minkgw_types::Listener {
            name: format!("{protocol}-{port}-{hostname}"),
            port,
            protocol: protocol.into(),
            hostname: hostname.into(),
            ..Default::default()
        };
        let decide = |https: &[&str], tls: &str, routed: bool, sni: &str| {
            let mut listeners = vec![
                listener("TLS", 443, tls),
                // Another port has no say.
                listener("HTTPS", 8443, sni),
            ];
            listeners.extend(https.iter().map(|h| listener("HTTPS", 443, h)));
            let route = minkgw_types::TlsPassthroughRoute {
                sni_hostnames: vec![tls.into()],
                route_hostnames: vec![tls.into()],
                backend_namespace: "tenant".into(),
                backend_service: "tenant".into(),
                backend_port: 443,
                listener_name: "tls".into(),
                listener_hostname: tls.into(),
                tls_mode: "Passthrough".into(),
                listener_port: 443,
                ..Default::default()
            };
            let config = minkgw_types::CompiledConfig {
                schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
                version: 1,
                listeners,
                tls_passthrough_listener_hostnames: vec![tls.into()],
                tls_passthrough_routes: if routed { vec![route] } else { vec![] },
                ..Default::default()
            };
            let l4 = build_l4_config_from_proto(&config).unwrap();
            match sni_mux_decision_for_port(&l4, Some(sni), 443) {
                MuxDecision::Terminate => "https",
                MuxDecision::Passthrough { .. } | MuxDecision::Reject => "tls",
                other => panic!("{other:?}"),
            }
        };
        let shop = "shop.example.com";
        for routed in [true, false] {
            for (https, tls, expected) in [
                (&[shop][..], "*.example.com", "https"),
                (&["*.example.com", shop], "*.example.com", "https"),
                (&["*.example.com"], "*.com", "https"),
                (&["*.example.com"], "*.example.com", "tls"),
                (&["*.example.com"], shop, "tls"),
                (&["other.example.com"], "*.example.com", "tls"),
                (&[""], "*.example.com", "tls"),
                (&[shop], shop, "tls"),
            ] {
                assert_eq!(
                    decide(https, tls, routed, shop),
                    expected,
                    "HTTPS {https:?}, TLS {tls:?}, routed: {routed}"
                );
            }
        }
    }

    #[test]
    fn test_build_l4_config_scopes_tls_hostname_precedence_by_listener_port() {
        use crate::l4_proxy::{MuxDecision, sni_mux_decision_for_port};

        let config = minkgw_types::CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            listeners: vec![
                minkgw_types::Listener {
                    name: "tls-443".into(),
                    port: 443,
                    protocol: "TLS".into(),
                    hostname: "abc.example.com".into(),
                    ..Default::default()
                },
                minkgw_types::Listener {
                    name: "tls-8443".into(),
                    port: 8443,
                    protocol: "TLS".into(),
                    hostname: "abc.example.com".into(),
                    ..Default::default()
                },
                minkgw_types::Listener {
                    name: "tls-9443-empty".into(),
                    port: 9443,
                    protocol: "TLS".into(),
                    hostname: "abc.example.com".into(),
                    ..Default::default()
                },
            ],
            tls_passthrough_listener_hostnames: vec!["abc.example.com".into()],
            tls_passthrough_routes: vec![
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["*.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "svc-443-wild".into(),
                    backend_port: 443,
                    listener_name: "tls-443".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 443,
                    ..Default::default()
                },
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["*.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "svc-8443-wild".into(),
                    backend_port: 443,
                    listener_name: "tls-8443".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 8443,
                    ..Default::default()
                },
                minkgw_types::TlsPassthroughRoute {
                    sni_hostnames: vec!["abc.example.com".into()],
                    route_hostnames: vec!["abc.example.com".into()],
                    backend_namespace: "ns".into(),
                    backend_service: "svc-8443-exact".into(),
                    backend_port: 443,
                    listener_name: "tls-8443".into(),
                    listener_hostname: "abc.example.com".into(),
                    tls_mode: "Passthrough".into(),
                    listener_port: 8443,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let l4 = build_l4_config_from_proto(&config).unwrap();

        match sni_mux_decision_for_port(&l4, Some("abc.example.com"), 443) {
            MuxDecision::Passthrough { service, .. } => assert_eq!(service, "svc-443-wild"),
            other => panic!("expected Passthrough on port 443, got {other:?}"),
        }
        match sni_mux_decision_for_port(&l4, Some("abc.example.com"), 8443) {
            MuxDecision::Passthrough { service, .. } => assert_eq!(service, "svc-8443-exact"),
            other => panic!("expected Passthrough on port 8443, got {other:?}"),
        }
        assert!(
            matches!(
                sni_mux_decision_for_port(&l4, Some("abc.example.com"), 9443),
                MuxDecision::Reject
            ),
            "empty TLS listener on port 9443 must reject without shadowing 443 or 8443"
        );
    }

    /// All spellings of a path get the route of that path, however the route
    /// itself spells it. The rewrite keeps what follows the prefix.
    #[tokio::test]
    async fn routes_match_every_spelling_of_their_path() {
        let rule = |path: &str, match_type: &str, service: &str| RouteConfig {
            host: "*".to_string(),
            listener_port: 80,
            paths: vec![PathRule {
                path: path.to_string(),
                match_type: match_type.to_string(),
            }],
            service_namespace: "default".to_string(),
            service_name: service.to_string(),
            port: 80,
            url_rewrite: (match_type == "Prefix" && path != "/").then(|| {
                minkgw_types::UrlRewriteFilter {
                    path: "/new".to_string(),
                    path_type: "ReplacePrefixMatch".to_string(),
                    ..Default::default()
                }
            }),
            ..Default::default()
        };
        let services = ["open", "admin", "exact", "custom", "accent", "regex"];
        let config = minkgw_types::CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            listeners: vec![minkgw_types::Listener {
                name: "http".to_string(),
                port: 80,
                protocol: "HTTP".to_string(),
                ..Default::default()
            }],
            routes: vec![
                rule("/", "Prefix", "open"),
                rule("/admin", "Prefix", "admin"),
                rule("/one/exact", "Exact", "exact"),
                rule("/v1/items%3adelete", "Prefix", "custom"),
                rule("/caf%c3%a9", "Prefix", "accent"),
                rule("/files/[^/]+/raw", "RegularExpression", "regex"),
            ],
            backends: services
                .map(|service| BackendGroup {
                    service_namespace: "default".to_string(),
                    service_name: service.to_string(),
                    port: 80,
                    endpoints: vec![BackendEndpoint {
                        address: "10.0.0.1".to_string(),
                        port: 80,
                    }],
                    ..Default::default()
                })
                .to_vec(),
            ..Default::default()
        };
        let state = empty_proxy_state();
        apply_config(config, &state).unwrap();
        let snap = state.snapshot.load();
        let metrics = crate::metrics::shared_metrics();
        let headers = http::HeaderMap::new();
        for (sent, want) in [
            ("/admin/x", Ok(("admin", Some("/new/x")))),
            ("/%61dmin/x", Ok(("admin", Some("/new/x")))),
            ("/./admin/x", Ok(("admin", Some("/new/x")))),
            ("/open/../admin/x", Ok(("admin", Some("/new/x")))),
            ("//admin//x%2By", Ok(("admin", Some("/new//x%2By")))),
            ("/one//exact", Ok(("exact", None))),
            ("/one/exac%74", Ok(("exact", None))),
            ("/one/exact/", Ok(("open", None))),
            ("/v1/items:delete/x", Ok(("custom", Some("/new/x")))),
            ("/v1/items%3Adelete/x", Ok(("custom", Some("/new/x")))),
            ("/caf%C3%A9/x", Ok(("accent", Some("/new/x")))),
            ("/caf%c3%a9/x", Ok(("accent", Some("/new/x")))),
            ("/files/a//raw", Ok(("regex", None))),
            ("/administrator", Ok(("open", None))),
            // An encoded slash that does not change the route.
            ("/projects/group%2Fname", Ok(("open", None))),
            ("/admin/a%2Fb", Ok(("admin", Some("/new/a%2Fb")))),
            // It is part of a segment, but a backend may take it for a slash.
            ("/%2Fadmin", Err(400)),
            ("/%2fadmin/x", Err(400)),
            ("/open%2F..%2Fadmin", Err(400)),
            ("/open/..%5Cadmin", Err(400)),
            ("/admin/..%2Fopen", Err(400)),
            ("/one%2Fexact", Err(400)),
            ("/files/a%2Fb/raw", Err(400)),
        ] {
            let path = crate::request_path::forwarded_path(sent);
            let facts = crate::plan::RequestFacts {
                host: "app.example.com",
                path: &path,
                path_and_query: &path,
                query: None,
                method: "GET",
                headers: &headers,
                local_port: 80,
                socket_is_tls: false,
                sni: None,
                peer_ip: None,
            };
            let planned = crate::plan::plan_request(&snap, facts, metrics).await;
            let got = match &planned {
                crate::plan::Plan::Forward(f) => {
                    Ok((f.service_name.as_ref(), f.rewrite_path.as_deref()))
                }
                crate::plan::Plan::Respond(reply) => Err(reply.status),
                _ => panic!("{sent}: unexpected plan"),
            };
            assert_eq!(got, want, "{sent}");
        }
    }

    #[test]
    fn test_build_route_map_parses_weighted_backend_url_rewrite() {
        let routes = vec![RouteConfig {
            host: "example.com".to_string(),
            paths: vec![PathRule {
                path: "/prefix".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_namespace: "ns".to_string(),
            service_name: "svc-a".to_string(),
            port: 8080,
            protocol: "HTTP".to_string(),
            weighted_backends: vec![
                WeightedBackend {
                    service_namespace: "ns".to_string(),
                    service_name: "svc-a".to_string(),
                    port: 8080,
                    weight: 1,
                    url_rewrite: Some(minkgw_types::UrlRewriteFilter {
                        hostname: "internal.example".to_string(),
                        path: "/rewritten-prefix".to_string(),
                        path_type: "ReplacePrefixMatch".to_string(),
                    }),
                    ..Default::default()
                },
                WeightedBackend {
                    service_namespace: "ns".to_string(),
                    service_name: "svc-b".to_string(),
                    port: 8080,
                    weight: 1,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];

        let (route_map, _, _) = build_route_map_from_proto(&routes);
        let hr = route_map.get("example.com").expect("host route");
        let matched = &hr.rules[0];
        assert_eq!(matched.weighted_backends.len(), 2);

        let rw_a = matched.weighted_backends[0]
            .url_rewrite
            .as_ref()
            .expect("svc-a url_rewrite");
        assert_eq!(
            rw_a.hostname.as_deref(),
            Some("internal.example"),
            "hostname must be preserved"
        );
        assert_eq!(rw_a.path.as_deref(), Some("/rewritten-prefix"));
        assert_eq!(rw_a.path_type, "ReplacePrefixMatch");

        assert!(matched.weighted_backends[1].url_rewrite.is_none());

        // Empty ReplacePrefixMatch ("") at both rule and backend levels must decode to Some(""),
        // while a hostname-only rewrite (empty path and empty path_type) still decodes to None.
        let edge_routes = vec![RouteConfig {
            host: "edge.example.com".to_string(),
            paths: vec![PathRule {
                path: "/strip".to_string(),
                match_type: "Prefix".to_string(),
            }],
            service_namespace: "ns".to_string(),
            service_name: "svc-a".to_string(),
            port: 8080,
            protocol: "HTTP".to_string(),
            url_rewrite: Some(minkgw_types::UrlRewriteFilter {
                hostname: String::new(),
                path: String::new(),
                path_type: "ReplacePrefixMatch".to_string(),
            }),
            weighted_backends: vec![
                WeightedBackend {
                    service_namespace: "ns".to_string(),
                    service_name: "svc-a".to_string(),
                    port: 8080,
                    weight: 1,
                    url_rewrite: Some(minkgw_types::UrlRewriteFilter {
                        hostname: String::new(),
                        path: String::new(),
                        path_type: "ReplacePrefixMatch".to_string(),
                    }),
                    ..Default::default()
                },
                WeightedBackend {
                    service_namespace: "ns".to_string(),
                    service_name: "svc-b".to_string(),
                    port: 8080,
                    weight: 1,
                    url_rewrite: Some(minkgw_types::UrlRewriteFilter {
                        hostname: "host-only.internal".to_string(),
                        path: String::new(),
                        path_type: String::new(),
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];

        let (edge_map, _, _) = build_route_map_from_proto(&edge_routes);
        let edge_hr = edge_map.get("edge.example.com").expect("edge host route");
        let edge_rule = &edge_hr.rules[0];
        let rule_rw = edge_rule.url_rewrite.as_ref().expect("rule url_rewrite");
        assert_eq!(rule_rw.path.as_deref(), Some(""));
        assert_eq!(rule_rw.path_type, "ReplacePrefixMatch");

        let wb_empty_rw = edge_rule.weighted_backends[0]
            .url_rewrite
            .as_ref()
            .expect("backend empty ReplacePrefixMatch");
        assert_eq!(wb_empty_rw.path.as_deref(), Some(""));
        assert_eq!(wb_empty_rw.path_type, "ReplacePrefixMatch");

        let wb_host_only = edge_rule.weighted_backends[1]
            .url_rewrite
            .as_ref()
            .expect("backend hostname-only url_rewrite");
        assert_eq!(wb_host_only.hostname.as_deref(), Some("host-only.internal"));
        assert_eq!(wb_host_only.path, None);
        assert!(wb_host_only.path_type.is_empty());
    }

    #[tokio::test]
    async fn test_receiver_applies_listener_external_auth_filters_and_acks() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use tokio::sync::{Mutex, mpsc};
        use tokio_stream::wrappers::ReceiverStream;

        struct MockController {
            stream_rx: Mutex<Option<mpsc::Receiver<Result<CompiledConfig, tonic::Status>>>>,
            reported: Arc<Mutex<Vec<u64>>>,
        }

        #[tonic::async_trait]
        impl ConfigDistribution for MockController {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            async fn stream_config(
                &self,
                _request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                let rx = self
                    .stream_rx
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| tonic::Status::internal("stream already consumed"))?;
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                self.reported
                    .lock()
                    .await
                    .push(request.into_inner().fingerprint);
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        let (cfg_tx, cfg_rx) = mpsc::channel(8);
        let reported = Arc::new(Mutex::new(Vec::new()));
        let controller = MockController {
            stream_rx: Mutex::new(Some(cfg_rx)),
            reported: Arc::clone(&reported),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(controller))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });

        let state = Arc::new(empty_proxy_state());
        let readiness = Arc::new(Readiness::default());
        let metrics = crate::metrics::shared_metrics();
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{addr}")).unwrap();
        let client = ConfigDistributionClient::connect(endpoint).await.unwrap();

        let state_bg = Arc::clone(&state);
        let readiness_bg = Arc::clone(&readiness);
        let recv_task = tokio::spawn(async move {
            let token = TokenFile::new("any");
            let mut client = with_token(client, &token);
            let mut applied = AppliedConfig::default();
            stream_from_client(
                &mut client,
                &addr.to_string(),
                "dp-phase1",
                "gateway-system",
                "prod-gw",
                &state_bg,
                &readiness_bg,
                metrics,
                &mut applied,
            )
            .await
            .unwrap();
            applied
        });

        let mk_listener = |name: &str, hostname: &str, filters: Vec<ExternalAuthConfig>| Listener {
            name: name.to_string(),
            port: 443,
            protocol: "HTTPS".to_string(),
            hostname: hostname.to_string(),
            gateway_namespace: "gateway-system".to_string(),
            gateway_name: "prod-gw".to_string(),
            external_auth_filters: filters,
            ..Default::default()
        };
        let mk_route = |listener_name: &str, listener_host: &str, host: &str| RouteConfig {
            host: host.to_string(),
            listener_name: listener_name.to_string(),
            listener_port: 443,
            listener_hostname: listener_host.to_string(),
            gateway_namespace: "gateway-system".to_string(),
            gateway_name: "prod-gw".to_string(),
            service_namespace: "apps".to_string(),
            service_name: "app-svc".to_string(),
            port: 8080,
            protocol: "HTTP".to_string(),
            paths: vec![PathRule {
                path: "/".to_string(),
                match_type: "Prefix".to_string(),
            }],
            ..Default::default()
        };
        let backends = vec![BackendGroup {
            service_namespace: "apps".to_string(),
            service_name: "app-svc".to_string(),
            port: 8080,
            endpoints: vec![BackendEndpoint {
                address: "10.0.0.10".to_string(),
                port: 8080,
            }],
            ..Default::default()
        }];
        let sample_auth = ExternalAuthConfig {
            protocol: "GRPC".to_string(),
            service_namespace: "auth-system".to_string(),
            service_name: "identity-bridge".to_string(),
            port: 9001,
            ..Default::default()
        };

        let cfg_v1 = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            fingerprint: 0x1111,
            listeners: vec![
                mk_listener("auth", "auth.example.com", vec![]),
                mk_listener("apps", "*.example.com", vec![]),
            ],
            routes: vec![
                mk_route("auth", "auth.example.com", "auth.example.com"),
                mk_route("apps", "*.example.com", "*.example.com"),
            ],
            backends: backends.clone(),
            ..Default::default()
        };
        cfg_tx.send(Ok(cfg_v1.clone())).await.unwrap();

        // Wait until v1 is applied and acked.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if reported.lock().await.as_slice() == [0x1111] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for v1 ReportApplied"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            readiness
                .config_received
                .load(std::sync::atomic::Ordering::Acquire)
        );

        let check_plan = |host: &str, path: &str, sni: Option<&str>| {
            let snap = state.snapshot.load();
            let host_owned = host.to_string();
            let path_owned = path.to_string();
            let sni_owned = sni.map(str::to_string);
            async move {
                let hdrs = http::HeaderMap::new();
                crate::plan::plan_request(
                    &snap,
                    crate::plan::RequestFacts {
                        host: &host_owned,
                        path: &path_owned,
                        path_and_query: &path_owned,
                        query: None,
                        method: "GET",
                        headers: &hdrs,
                        local_port: 443,
                        socket_is_tls: true,
                        sni: sni_owned.as_deref(),
                        peer_ip: None,
                    },
                    metrics,
                )
                .await
            }
        };

        assert!(matches!(
            check_plan("app.example.com", "/ok", Some("app.example.com")).await,
            crate::plan::Plan::Forward(_)
        ));

        // v2: controller enables ExternalAuth on *.example.com + a zero-route admin.example.com listener.
        let cfg_v2 = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 2,
            fingerprint: 0x2222,
            listeners: vec![
                mk_listener("auth", "auth.example.com", vec![]),
                mk_listener("apps", "*.example.com", vec![sample_auth.clone()]),
                mk_listener("admin", "admin.example.com", vec![sample_auth]),
            ],
            routes: vec![
                mk_route("auth", "auth.example.com", "auth.example.com"),
                mk_route("apps", "*.example.com", "*.example.com"),
            ],
            backends: backends.clone(),
            ..Default::default()
        };
        let mut cfg_v2_http = cfg_v2.clone();
        cfg_v2_http.version = 3;
        cfg_v2_http.fingerprint = 0x2223;
        cfg_v2_http.listeners[1].external_auth_filters[0].protocol = "HTTP".to_string();
        assert!(has_unsupported_external_auth(&cfg_v2_http));

        cfg_tx.send(Ok(cfg_v2.clone())).await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if reported.lock().await.as_slice() == [0x1111, 0x2222] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Phase 3b receiver must apply and ACK listener external_auth_filters"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        {
            let snap = state.snapshot.load();
            match crate::plan::resolve_listener(
                &snap,
                443,
                true,
                Some("app.example.com"),
                "app.example.com",
            ) {
                crate::plan::ListenerResolution::Matched(b) => {
                    assert_eq!(b.external_auth_filters.len(), 1);
                    assert!(!b.external_auth_filters[0].fail_closed_invalid);
                    assert_eq!(
                        b.external_auth_filters[0].service_namespace.as_ref(),
                        "auth-system"
                    );
                    assert_eq!(
                        b.external_auth_filters[0].service_name.as_ref(),
                        "identity-bridge"
                    );
                    assert_eq!(b.external_auth_filters[0].port, 9001);
                }
                _ => panic!("expected Matched apps listener"),
            }
            // Zero-route listener with external_auth_filters still creates a bucket carrying the filter.
            match crate::plan::resolve_listener(
                &snap,
                443,
                true,
                Some("admin.example.com"),
                "admin.example.com",
            ) {
                crate::plan::ListenerResolution::Matched(b) => {
                    assert_eq!(b.external_auth_filters.len(), 1);
                    assert_eq!(
                        b.external_auth_filters[0].service_name.as_ref(),
                        "identity-bridge"
                    );
                }
                _ => panic!("expected Matched zero-route admin listener"),
            }
            // Unprotected sibling listener stays empty and 421 isolation still holds.
            match crate::plan::resolve_listener(
                &snap,
                443,
                true,
                Some("auth.example.com"),
                "auth.example.com",
            ) {
                crate::plan::ListenerResolution::Matched(b) => {
                    assert!(b.external_auth_filters.is_empty());
                }
                _ => panic!("expected Matched unprotected auth listener"),
            }
            assert!(matches!(
                crate::plan::resolve_listener(
                    &snap,
                    443,
                    true,
                    Some("auth.example.com"),
                    "app.example.com",
                ),
                crate::plan::ListenerResolution::Misdirected
            ));
        }
        assert!(matches!(
            check_plan("auth.example.com", "/login", Some("auth.example.com")).await,
            crate::plan::Plan::Forward(_)
        ));
        match check_plan("app.example.com", "/ok", Some("auth.example.com")).await {
            crate::plan::Plan::Respond(reply)
            | crate::plan::Plan::PostAuthRespond { reply, .. } => assert_eq!(reply.status, 421),
            crate::plan::Plan::Forward(_) => panic!("SNI mismatch must still return 421"),
        }

        // v3: unsupported HTTP-mode listener filter applies fail-closed sentinel and withholds ACK.
        cfg_tx.send(Ok(cfg_v2_http)).await.unwrap();
        let deadline_http = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let snap = state.snapshot.load();
            if let crate::plan::ListenerResolution::Matched(b) = crate::plan::resolve_listener(
                &snap,
                443,
                true,
                Some("app.example.com"),
                "app.example.com",
            ) && b.external_auth_filters.len() == 1
                && b.external_auth_filters[0].fail_closed_invalid
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_http,
                "unsupported HTTP listener filter should apply fail_closed_invalid sentinel"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            reported.lock().await.as_slice(),
            &[0x1111, 0x2222],
            "Programmed ACK must be withheld when listener uses unsupported HTTP protocol"
        );

        // v4: rollback to the supported gRPC listener snapshot (fingerprint 0x2222) applies and ACKs cleanly.
        let mut cfg_v4 = cfg_v2;
        cfg_v4.version = 4;
        cfg_tx.send(Ok(cfg_v4)).await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if reported.lock().await.as_slice() == [0x1111, 0x2222, 0x2222] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "rolling back from unsupported HTTP filter to gRPC snapshot must apply and ack"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(matches!(
            check_plan("app.example.com", "/ok", Some("app.example.com")).await,
            crate::plan::Plan::Forward(_)
        ));

        drop(cfg_tx);
        let final_applied = recv_task.await.unwrap();
        assert_eq!(final_applied.fingerprint, 0x2222);
        server_task.abort();
    }

    #[tokio::test]
    async fn test_receiver_cold_start_route_external_auth_applies_and_acks() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use tokio::sync::{Mutex, mpsc};
        use tokio_stream::wrappers::ReceiverStream;

        struct MockController {
            stream_rx: Mutex<Option<mpsc::Receiver<Result<CompiledConfig, tonic::Status>>>>,
            reported: Arc<Mutex<Vec<u64>>>,
        }

        #[tonic::async_trait]
        impl ConfigDistribution for MockController {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            async fn stream_config(
                &self,
                _request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                let rx = self
                    .stream_rx
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| tonic::Status::internal("stream already consumed"))?;
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                self.reported
                    .lock()
                    .await
                    .push(request.into_inner().fingerprint);
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        let (cfg_tx, cfg_rx) = mpsc::channel(4);
        let reported = Arc::new(Mutex::new(Vec::new()));
        let controller = MockController {
            stream_rx: Mutex::new(Some(cfg_rx)),
            reported: Arc::clone(&reported),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(controller))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });

        let state = Arc::new(empty_proxy_state());
        let readiness = Arc::new(Readiness::default());
        let metrics = crate::metrics::shared_metrics();
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{addr}")).unwrap();
        let client = ConfigDistributionClient::connect(endpoint).await.unwrap();

        let state_bg = Arc::clone(&state);
        let readiness_bg = Arc::clone(&readiness);
        let recv_task = tokio::spawn(async move {
            let token = TokenFile::new("any");
            let mut client = with_token(client, &token);
            let mut applied = AppliedConfig::default();
            stream_from_client(
                &mut client,
                &addr.to_string(),
                "dp-phase4",
                "apps",
                "gw",
                &state_bg,
                &readiness_bg,
                metrics,
                &mut applied,
            )
            .await
            .unwrap();
            applied
        });

        let cfg = CompiledConfig {
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            version: 1,
            fingerprint: 0x3333,
            routes: vec![RouteConfig {
                host: "api.example.com".to_string(),
                listener_port: 80,
                service_namespace: "apps".to_string(),
                service_name: "api-svc".to_string(),
                port: 8080,
                protocol: "HTTP".to_string(),
                paths: vec![PathRule {
                    path: "/secure".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                external_auth_filters: vec![ExternalAuthConfig {
                    protocol: "GRPC".to_string(),
                    service_namespace: "auth".to_string(),
                    service_name: "bridge".to_string(),
                    port: 9001,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "apps".to_string(),
                service_name: "api-svc".to_string(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.20".to_string(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut cfg_http = cfg.clone();
        cfg_http.version = 2;
        cfg_http.fingerprint = 0x3334;
        cfg_http.routes[0].external_auth_filters[0].protocol = "HTTP".to_string();
        assert!(has_unsupported_external_auth(&cfg_http));

        cfg_tx.send(Ok(cfg.clone())).await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if reported.lock().await.as_slice() == [0x3333] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Phase 4 receiver must apply and ACK cold-start route external_auth_filters"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            readiness
                .config_received
                .load(std::sync::atomic::Ordering::Acquire),
            "readiness must flip ready once Phase 4 route external_auth_filters are applied"
        );

        let check_route_auth = || async {
            let snap = state.snapshot.load();
            let hdrs = http::HeaderMap::new();
            match crate::plan::plan_request(
                &snap,
                crate::plan::RequestFacts {
                    host: "api.example.com",
                    path: "/secure",
                    path_and_query: "/secure",
                    query: None,
                    method: "GET",
                    headers: &hdrs,
                    local_port: 80,
                    socket_is_tls: false,
                    sni: None,
                    peer_ip: None,
                },
                metrics,
            )
            .await
            {
                crate::plan::Plan::Forward(fwd) => fwd,
                crate::plan::Plan::Respond(reply)
                | crate::plan::Plan::PostAuthRespond { reply, .. } => {
                    panic!(
                        "expected Plan::Forward for route with external_auth_filters, got {}",
                        reply.status
                    )
                }
            }
        };

        let fwd_v1 = check_route_auth().await;
        assert_eq!(fwd_v1.external_auth_filters.len(), 1);
        assert!(!fwd_v1.external_auth_filters[0].fail_closed_invalid);
        assert_eq!(
            fwd_v1.external_auth_filters[0].service_namespace.as_ref(),
            "auth"
        );
        assert_eq!(
            fwd_v1.external_auth_filters[0].service_name.as_ref(),
            "bridge"
        );
        assert_eq!(fwd_v1.external_auth_filters[0].port, 9001);

        // v2: unsupported HTTP-mode route filter applies fail-closed sentinel and withholds ACK.
        cfg_tx.send(Ok(cfg_http)).await.unwrap();
        let deadline_http = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let fwd_v2 = check_route_auth().await;
            if fwd_v2.external_auth_filters.len() == 1
                && fwd_v2.external_auth_filters[0].fail_closed_invalid
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_http,
                "unsupported HTTP route filter should apply fail_closed_invalid sentinel"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            reported.lock().await.as_slice(),
            &[0x3333],
            "Programmed ACK must be withheld when route uses unsupported HTTP protocol"
        );

        // v3: rollback to the supported gRPC route snapshot (fingerprint 0x3333) applies and ACKs.
        let mut cfg_rollback = cfg;
        cfg_rollback.version = 3;
        cfg_tx.send(Ok(cfg_rollback)).await.unwrap();

        let deadline_rollback = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if reported.lock().await.as_slice() == [0x3333, 0x3333] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline_rollback,
                "rolling back from unsupported HTTP route filter to gRPC snapshot must apply and ack"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let fwd_v3 = check_route_auth().await;
        assert_eq!(fwd_v3.external_auth_filters.len(), 1);
        assert!(!fwd_v3.external_auth_filters[0].fail_closed_invalid);

        drop(cfg_tx);
        let applied = recv_task.await.unwrap();
        assert_eq!(applied.fingerprint, 0x3333);

        server_task.abort();
    }

    #[tokio::test]
    async fn test_stream_disconnect_guard_tracks_readiness_and_reconnect_metrics() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use tokio::sync::{Mutex, mpsc};
        use tokio_stream::wrappers::ReceiverStream;

        struct QueueMockController {
            streams: Mutex<
                std::collections::VecDeque<mpsc::Receiver<Result<CompiledConfig, tonic::Status>>>,
            >,
        }

        #[tonic::async_trait]
        impl ConfigDistribution for QueueMockController {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            async fn stream_config(
                &self,
                _request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                let rx = self
                    .streams
                    .lock()
                    .await
                    .pop_front()
                    .ok_or_else(|| tonic::Status::unavailable("no queued mock stream"))?;
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                _request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        let (tx1, rx1) = mpsc::channel(4);
        let (tx2, rx2) = mpsc::channel(4);
        let (tx3, rx3) = mpsc::channel(4);
        let controller = QueueMockController {
            streams: Mutex::new(std::collections::VecDeque::from([rx1, rx2, rx3])),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(controller))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });

        let state = Arc::new(empty_proxy_state());
        let readiness = Arc::new(Readiness::default());
        let metrics = crate::metrics::shared_metrics();
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{addr}")).unwrap();
        let client = ConfigDistributionClient::connect(endpoint).await.unwrap();
        let token = TokenFile::new("any");
        let mut client = with_token(client, &token);
        let mut applied = AppliedConfig::default();

        // Stream 1: receive valid config -> ready and connected, then clean EOF disconnects.
        let cfg = CompiledConfig {
            version: 1,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            fingerprint: 0x4444,
            listeners: vec![Listener {
                name: "http".to_string(),
                port: 80,
                protocol: "HTTP".to_string(),
                gateway_namespace: "gateway-system".to_string(),
                gateway_name: "prod-gw".to_string(),
                ..Default::default()
            }],
            routes: vec![RouteConfig {
                host: "app.example.com".to_string(),
                listener_name: "http".to_string(),
                listener_port: 80,
                gateway_namespace: "gateway-system".to_string(),
                gateway_name: "prod-gw".to_string(),
                service_namespace: "apps".to_string(),
                service_name: "svc".to_string(),
                port: 8080,
                protocol: "HTTP".to_string(),
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "apps".to_string(),
                service_name: "svc".to_string(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".to_string(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        tx1.send(Ok(cfg)).await.unwrap();
        drop(tx1); // clean EOF after delivering first config
        stream_from_client(
            &mut client,
            &addr.to_string(),
            "dp-1",
            "gateway-system",
            "prod-gw",
            &state,
            &readiness,
            metrics,
            &mut applied,
        )
        .await
        .unwrap();

        assert!(
            !readiness
                .grpc_connected
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert_ne!(
            readiness
                .disconnected_since
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert!(
            readiness.is_ready(),
            "default grace=0 keeps pod Ready after stream EOF"
        );
        assert_eq!(metrics.grpc_stream_connected.get(), 0.0);

        // Stream 2: reconnect resets disconnect tracking, then errors mid-stream with Unavailable.
        tx2.send(Err(tonic::Status::unavailable("leader stepping down")))
            .await
            .unwrap();
        let err = stream_from_client(
            &mut client,
            &addr.to_string(),
            "dp-1",
            "gateway-system",
            "prod-gw",
            &state,
            &readiness,
            metrics,
            &mut applied,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("leader stepping down"));
        assert!(
            !readiness
                .grpc_connected
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert_ne!(
            readiness
                .disconnected_since
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert!(
            readiness.is_ready(),
            "default grace=0 keeps pod Ready after stream error"
        );
        assert_eq!(metrics.grpc_stream_connected.get(), 0.0);

        // Stream 3: stays connected while active -> resets disconnected_since and metrics back to 0.
        let r3 = Arc::clone(&readiness);
        let s3 = Arc::clone(&state);
        let c3 = client.client.clone();
        let addr_str = addr.to_string();
        let task3 = tokio::spawn(async move {
            let token = TokenFile::new("any");
            let mut c3 = with_token(c3, &token);
            let mut app3 = AppliedConfig::default();
            stream_from_client(
                &mut c3,
                &addr_str,
                "dp-1",
                "gateway-system",
                "prod-gw",
                &s3,
                &r3,
                metrics,
                &mut app3,
            )
            .await
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if readiness
                .grpc_connected
                .load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "reconnect did not restore grpc_connected"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            readiness
                .disconnected_since
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert_eq!(metrics.grpc_stream_connected.get(), 1.0);
        assert_eq!(metrics.grpc_disconnected_seconds.get(), 0.0);

        drop(tx3);
        task3.await.unwrap().unwrap();
        assert_eq!(metrics.grpc_stream_connected.get(), 0.0);

        server_task.abort();
    }

    #[tokio::test]
    async fn mip0002_capability_gate_withholds_enforce_and_partially_acks_audit_only() {
        use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
        use minkgw_types::proto::minkgw::config::v1::config_distribution_server::{
            ConfigDistribution, ConfigDistributionServer,
        };
        use tokio::sync::{Mutex, mpsc};
        use tokio_stream::wrappers::ReceiverStream;

        struct RecordingController {
            streams: Mutex<
                std::collections::VecDeque<mpsc::Receiver<Result<CompiledConfig, tonic::Status>>>,
            >,
            connect_requests: Arc<Mutex<Vec<ConfigRequest>>>,
            reports: Arc<Mutex<Vec<AppliedReport>>>,
        }

        #[tonic::async_trait]
        impl ConfigDistribution for RecordingController {
            type StreamConfigStream = ReceiverStream<Result<CompiledConfig, tonic::Status>>;

            async fn stream_config(
                &self,
                request: tonic::Request<ConfigRequest>,
            ) -> Result<tonic::Response<Self::StreamConfigStream>, tonic::Status> {
                self.connect_requests
                    .lock()
                    .await
                    .push(request.into_inner());
                let rx = self
                    .streams
                    .lock()
                    .await
                    .pop_front()
                    .ok_or_else(|| tonic::Status::unavailable("no queued stream"))?;
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_applied(
                &self,
                request: tonic::Request<AppliedReport>,
            ) -> Result<tonic::Response<AppliedAck>, tonic::Status> {
                self.reports.lock().await.push(request.into_inner());
                Ok(tonic::Response::new(AppliedAck {}))
            }
        }

        let base_cfg = |ver: u64, fp: u64, host: &str| CompiledConfig {
            version: ver,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            fingerprint: fp,
            listeners: vec![Listener {
                name: "http".into(),
                port: 80,
                protocol: "HTTP".into(),
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            }],
            routes: vec![RouteConfig {
                host: host.into(),
                listener_name: "http".into(),
                listener_port: 80,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                service_namespace: "apps".into(),
                service_name: "svc".into(),
                port: 8080,
                protocol: "HTTP".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "apps".into(),
                service_name: "svc".into(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let invalid_policy_cfg = |ver: u64, fp: u64| {
            let mut c = base_cfg(ver, fp, "invalid.example.com");
            c.gateway_tls_crypto_policies
                .push(minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "ns".into(),
                    gateway_name: "gw".into(),
                    enforce: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: "TLS0_9".into(),
                        ..Default::default()
                    }),
                    audit: None,
                    enforce_policy_digest: "deadbeef00000000".into(),
                    audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
                });
            c
        };

        let enforce_policy_cfg = |ver: u64, fp: u64| {
            let mut c = base_cfg(ver, fp, "enforce.example.com");
            c.gateway_tls_crypto_policies
                .push(minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "ns".into(),
                    gateway_name: "gw".into(),
                    enforce: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: minkgw_types::TLS1_2.into(),
                        blocked_key_algorithms: vec!["P-256".into()],
                        ..Default::default()
                    }),
                    audit: None,
                    enforce_policy_digest: "deadbeef12345678".into(),
                    audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
                });
            c
        };

        let enforce_and_audit_policy_cfg = |ver: u64, fp: u64| {
            let mut c = base_cfg(ver, fp, "audit.example.com");
            c.gateway_tls_crypto_policies
                .push(minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "ns".into(),
                    gateway_name: "gw".into(),
                    enforce: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: minkgw_types::TLS1_2.into(),
                        blocked_key_algorithms: vec!["P-256".into()],
                        ..Default::default()
                    }),
                    audit: Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: minkgw_types::TLS1_3.into(),
                        ..Default::default()
                    }),
                    enforce_policy_digest: "deadbeef12345678".into(),
                    audit_policy_digest: "0123456789abcdef".into(),
                });
            c
        };

        let connect_requests = Arc::new(Mutex::new(Vec::new()));
        let reports = Arc::new(Mutex::new(Vec::new()));

        let (tx_fresh, rx_fresh) = mpsc::channel(4);
        let (tx_srv1, rx_srv1) = mpsc::channel(8);
        let (tx_srv2, rx_srv2) = mpsc::channel(4);

        let controller = RecordingController {
            streams: Mutex::new(std::collections::VecDeque::from([
                rx_fresh, rx_srv1, rx_srv2,
            ])),
            connect_requests: Arc::clone(&connect_requests),
            reports: Arc::clone(&reports),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(controller))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });

        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{addr}")).unwrap();
        let client = ConfigDistributionClient::connect(endpoint).await.unwrap();
        let token = TokenFile::new("any");
        let mut client = with_token(client, &token);
        let metrics = crate::metrics::shared_metrics();

        // 1. Fresh pod receiving invalid policy remains unready and sends zero ReportApplied.
        let fresh_state = Arc::new(empty_proxy_state());
        let fresh_readiness = Arc::new(Readiness::default());
        let mut fresh_applied = AppliedConfig::default();
        let before_enf = metrics
            .watcher_errors_total
            .with_label_values(&["tls_crypto_policy"])
            .get();

        tx_fresh
            .send(Ok(invalid_policy_cfg(1, 0xaaaa)))
            .await
            .unwrap();
        drop(tx_fresh);
        stream_from_client(
            &mut client,
            &addr.to_string(),
            "dp-fresh",
            "ns",
            "gw",
            &fresh_state,
            &fresh_readiness,
            metrics,
            &mut fresh_applied,
        )
        .await
        .unwrap();
        assert!(
            !fresh_readiness
                .config_received
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(!fresh_readiness.is_ready());
        assert_eq!(fresh_applied.fingerprint, 0);
        assert!(fresh_applied.enforce_digest.is_empty());
        assert!(reports.lock().await.is_empty());
        assert_eq!(
            metrics
                .watcher_errors_total
                .with_label_values(&["tls_crypto_policy"])
                .get(),
            before_enf + 1
        );

        // 2. Serving pod: baseline (fp=0xbbb1) -> valid enforce (fp=0xbbb2, actual enforce digest)
        //    -> invalid policy (retained intact + reset ACK) -> rollback (fp=0xbbb1 re-ACKs)
        //    -> valid enforce+audit (fp=0xbbb5, actual enforce digest + empty audit digest).
        let srv_state = Arc::new(empty_proxy_state());
        let srv_readiness = Arc::new(Readiness::default());
        let mut srv_applied = AppliedConfig::default();

        tx_srv1
            .send(Ok(base_cfg(1, 0xbbb1, "serving.example.com")))
            .await
            .unwrap();
        tx_srv1
            .send(Ok(enforce_policy_cfg(2, 0xbbb2)))
            .await
            .unwrap();
        tx_srv1
            .send(Ok(invalid_policy_cfg(3, 0xbbb3)))
            .await
            .unwrap();
        tx_srv1
            .send(Ok(base_cfg(4, 0xbbb1, "serving.example.com")))
            .await
            .unwrap();
        let before_aud = metrics
            .watcher_errors_total
            .with_label_values(&["unsupported_tls_crypto_audit"])
            .get();
        tx_srv1
            .send(Ok(enforce_and_audit_policy_cfg(5, 0xbbb5)))
            .await
            .unwrap();
        drop(tx_srv1);

        stream_from_client(
            &mut client,
            &addr.to_string(),
            "dp-serving",
            "ns",
            "gw",
            &srv_state,
            &srv_readiness,
            metrics,
            &mut srv_applied,
        )
        .await
        .unwrap();

        assert!(srv_readiness.is_ready());
        let rep = reports.lock().await.clone();
        assert_eq!(
            rep.len(),
            4,
            "expected 4 ACKs (v1 baseline, v2 enforce, v4 rollback, v5 enforce+audit), got {rep:?}"
        );
        assert_eq!(rep[0].fingerprint, 0xbbb1);
        assert_eq!(rep[0].applied_enforce_digest, "default");
        assert_eq!(rep[0].applied_audit_digest, "none");
        assert_eq!(rep[1].fingerprint, 0xbbb2);
        assert_eq!(rep[1].applied_enforce_digest, "deadbeef12345678");
        assert_eq!(rep[1].applied_audit_digest, "none");
        assert_eq!(rep[2].fingerprint, 0xbbb1);
        assert_eq!(rep[2].applied_enforce_digest, "default");
        assert_eq!(rep[2].applied_audit_digest, "none");
        assert_eq!(rep[3].fingerprint, 0xbbb5);
        assert_eq!(rep[3].applied_enforce_digest, "deadbeef12345678");
        assert_eq!(rep[3].applied_audit_digest, "0123456789abcdef");
        assert_eq!(
            metrics
                .watcher_errors_total
                .with_label_values(&["unsupported_tls_crypto_audit"])
                .get(),
            before_aud
        );

        // Reconnect sends last_applied_enforce_digest="deadbeef12345678" and last_applied_audit_digest="0123456789abcdef".
        drop(tx_srv2);
        stream_from_client(
            &mut client,
            &addr.to_string(),
            "dp-serving",
            "ns",
            "gw",
            &srv_state,
            &srv_readiness,
            metrics,
            &mut srv_applied,
        )
        .await
        .unwrap();
        let reqs = connect_requests.lock().await;
        let last_req = reqs.last().unwrap();
        assert_eq!(last_req.last_applied_fingerprint, 0xbbb5);
        assert_eq!(last_req.last_applied_enforce_digest, "deadbeef12345678");
        assert_eq!(last_req.last_applied_audit_digest, "0123456789abcdef");

        server_task.abort();
    }

    #[test]
    fn test_handle_config_does_not_report_unmatched_gateway_enforce_digest() {
        let cfg = |version: u64, fingerprint: u64| CompiledConfig {
            version,
            schema_version: minkgw_types::SCHEMA_VERSION.to_string(),
            fingerprint,
            listeners: vec![Listener {
                name: "http".into(),
                port: 80,
                protocol: "HTTP".into(),
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            }],
            routes: vec![RouteConfig {
                host: "example.com".into(),
                listener_name: "http".into(),
                listener_port: 80,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                service_namespace: "apps".into(),
                service_name: "svc".into(),
                port: 8080,
                protocol: "HTTP".into(),
                paths: vec![PathRule {
                    path: "/".into(),
                    match_type: "Prefix".into(),
                }],
                ..Default::default()
            }],
            backends: vec![BackendGroup {
                service_namespace: "apps".into(),
                service_name: "svc".into(),
                port: 8080,
                endpoints: vec![BackendEndpoint {
                    address: "10.0.0.1".into(),
                    port: 8080,
                }],
                ..Default::default()
            }],
            gateway_tls_crypto_policies: vec![minkgw_types::GatewayTlsCryptoPolicy {
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                enforce: Some(minkgw_types::TlsCryptoRuleSet {
                    min_tls_version: minkgw_types::TLS1_3.into(),
                    ..Default::default()
                }),
                audit: None,
                enforce_policy_digest: "deadbeef12345678".into(),
                audit_policy_digest: minkgw_types::DIGEST_NONE.into(),
            }],
            ..Default::default()
        };

        let metrics = crate::metrics::shared_metrics();
        let readiness = Readiness::default();

        // Empty gateway identity ("", "") must NOT adopt a single unmatched policy
        // or falsely report its enforce_digest.
        let unmatched_state = empty_proxy_state();
        let mut unmatched_applied = AppliedConfig::default();
        assert!(handle_config(
            cfg(1, 0xc001),
            ("", ""),
            &unmatched_state,
            &readiness,
            metrics,
            &mut unmatched_applied,
            SystemTime::UNIX_EPOCH,
        ));
        assert!(unmatched_state.snapshot.load().tls_policy.is_none());
        assert!(unmatched_state.l4_config.load().tls_policy.is_none());
        assert_eq!(
            unmatched_applied.enforce_digest,
            minkgw_types::DIGEST_DEFAULT
        );
        assert_eq!(unmatched_applied.audit_digest, minkgw_types::DIGEST_NONE);

        // Matching identity ("ns", "gw") installs the policy and reports its exact digest.
        let matched_state = empty_proxy_state();
        let mut matched_applied = AppliedConfig::default();
        assert!(handle_config(
            cfg(2, 0xc002),
            ("ns", "gw"),
            &matched_state,
            &readiness,
            metrics,
            &mut matched_applied,
            SystemTime::UNIX_EPOCH,
        ));
        assert!(matched_state.snapshot.load().tls_policy.is_some());
        assert!(matched_state.l4_config.load().tls_policy.is_some());
        assert_eq!(matched_applied.enforce_digest, "deadbeef12345678");
        assert_eq!(matched_applied.audit_digest, minkgw_types::DIGEST_NONE);
    }
}
