//! HTTPRoute reconciler with Core + Extended matches and filters.
//!
//! Converts HTTPRoute resources into HTTPRouteState in ConfigStore.
//! Supports Core match types (path Prefix/Exact, headers Exact, method, query
//! params Exact), Extended match types (RegularExpression path/headers),
//! Core filter types (RequestHeaderModifier, ResponseHeaderModifier,
//! RequestRedirect, URLRewrite), and Extended filter types (RequestMirror).
//!
//! Also handles per-route timeouts (request + backendRequest) and weighted
//! backend refs.
//!
//! Uses shared `is_reference_allowed` from mod.rs for cross-namespace backend
//! ref checking. Does NOT re-define it locally.
//!
//! Uses CRD types from gateway_types.rs (kube-derived) for kube-rs Controller
//! compatibility.

use super::{
    ReconcileContext, ReconcileError, Unsupported, hostname_matches, is_reference_allowed,
    is_supported_regex,
};
use crate::gateway_types::{
    HTTPBackendRef, HTTPRoute, HTTPRouteFilterCRD, HTTPRouteMatchCRD, ParentReference,
};
use crate::route_budget::{ROUTE_TOO_LARGE, limit_rules, listener_hostname_pairs};
use crate::status;
use crate::store::{
    BackendRefState, ConfigStore, HTTPFilterState, HTTPRouteMatchState, HTTPRouteRuleState,
    HTTPRouteState, NamespacedName, ParentKind, ParentRefState, RouteKind, RouteRetryState,
};
use kube::api::Api;
use kube::runtime::controller::Action;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Reconciler functions
// ---------------------------------------------------------------------------

/// Validate parentRef bindings against Gateway listeners in the store.
///
/// For each parentRef, checks:
/// - Gateway exists in store
/// - sectionName matches a listener (if specified)
/// - Listener is accepted, and its protocol and `allowedRoutes.kinds` permit
///   `route_kind` (HTTPRoute or GRPCRoute)
/// - Route namespace is allowed by listener's allowedRoutes
/// - Route hostnames are compatible with listener hostname
pub(crate) fn bind_to_parents(
    route_kind: RouteKind,
    parent_refs: &[ParentReference],
    route_namespace: &str,
    route_ns_labels: Option<&std::collections::BTreeMap<String, String>>,
    route_hostnames: &[String],
    store: &ConfigStore,
) -> Vec<ParentRefState> {
    let mut results = Vec::new();

    for pref in parent_refs {
        let group = pref.group.as_deref().unwrap_or("gateway.networking.k8s.io");
        let kind = pref.kind.as_deref().unwrap_or("Gateway");
        if group != "gateway.networking.k8s.io" {
            continue;
        }
        if kind != "Gateway" && kind != "ListenerSet" {
            continue;
        }

        let parent_kind = if kind == "ListenerSet" {
            ParentKind::ListenerSet
        } else {
            ParentKind::Gateway
        };

        let parent_namespace = pref.namespace.as_deref().unwrap_or(route_namespace);
        let parent_name = &pref.name;
        let parent_key = NamespacedName {
            namespace: parent_namespace.to_string(),
            name: parent_name.to_string(),
        };

        // For ListenerSet parents: resolve via store.listener_sets. The
        // ListenerSet must be accepted (its parent Gateway must exist and
        // allow attachment) for routes to bind.
        let (gw_namespace, gw_name, gw_listeners, gw_ns_for_allowedroutes, parent_accepted_reject) =
            if parent_kind == ParentKind::ListenerSet {
                let ls = match store.listener_sets.get(&parent_key) {
                    Some(ls) => ls.clone(),
                    None => {
                        results.push(ParentRefState {
                            parent_kind,
                            gateway_namespace: parent_namespace.to_string(),
                            gateway_name: parent_name.to_string(),
                            section_name: pref.section_name.clone(),
                            port: pref.port,
                            accepted: false,
                            resolved_refs: false,
                            reject_reason: Some("NoMatchingParent".to_string()),
                        });
                        continue;
                    }
                };
                if !ls.accepted {
                    results.push(ParentRefState {
                        parent_kind,
                        gateway_namespace: parent_namespace.to_string(),
                        gateway_name: parent_name.to_string(),
                        section_name: pref.section_name.clone(),
                        port: pref.port,
                        accepted: false,
                        resolved_refs: true,
                        reject_reason: ls
                            .not_accepted_reason
                            .clone()
                            .or_else(|| Some("NotAllowed".to_string())),
                    });
                    continue;
                }
                // The ListenerSet's parent Gateway is the namespace owner for
                // allowedRoutes checks. Look it up for its namespace (in case
                // ls.parent_gateway's namespace differs from route namespace).
                let gw_namespace = ls.parent_gateway.namespace.clone();
                (
                    ls.namespace.clone(),
                    ls.name.clone(),
                    ls.listeners.clone(),
                    gw_namespace,
                    None::<String>,
                )
            } else {
                let gw = match store.gateways.get(&parent_key) {
                    Some(gw) => gw.clone(),
                    None => {
                        results.push(ParentRefState {
                            parent_kind,
                            gateway_namespace: parent_namespace.to_string(),
                            gateway_name: parent_name.to_string(),
                            section_name: pref.section_name.clone(),
                            port: pref.port,
                            accepted: false,
                            resolved_refs: false,
                            reject_reason: Some("NoMatchingParent".to_string()),
                        });
                        continue;
                    }
                };
                (
                    gw.namespace.clone(),
                    gw.name.clone(),
                    gw.listeners.clone(),
                    gw.namespace.clone(),
                    None,
                )
            };
        let _ = parent_accepted_reject;

        // Build a Gateway-shaped view so existing matching logic below applies.
        let gw = crate::store::GatewayState {
            name: gw_name.clone(),
            namespace: gw_namespace.clone(),
            listeners: gw_listeners,
            generation: 0,
            allowed_listener_namespaces_from: None,
            allowed_listener_selector: None,

            ..Default::default()
        };
        let _ = gw_ns_for_allowedroutes;

        // Determine which listeners to check based on sectionName and port
        let listeners_to_check: Vec<_> = if let Some(ref section) = pref.section_name {
            match gw.listeners.iter().find(|l| l.name == *section) {
                Some(l) => vec![l],
                None => {
                    // sectionName does not match any listener — per Gateway API
                    // conformance, this is NoMatchingParent (not NotAllowedByListeners)
                    results.push(ParentRefState {
                        parent_kind,
                        gateway_namespace: parent_namespace.to_string(),
                        gateway_name: parent_name.to_string(),
                        section_name: pref.section_name.clone(),
                        port: pref.port,
                        accepted: false,
                        resolved_refs: true,
                        reject_reason: Some("NoMatchingParent".to_string()),
                    });
                    continue;
                }
            }
        } else {
            gw.listeners.iter().collect()
        };

        // If parentRef specifies a port, check that at least one listener
        // matches it. If no listener has the requested port, reject with
        // NoMatchingParent before doing protocol/hostname/namespace checks.
        if let Some(requested_port) = pref.port
            && !listeners_to_check.iter().any(|l| l.port == requested_port)
        {
            results.push(ParentRefState {
                parent_kind,
                gateway_namespace: parent_namespace.to_string(),
                gateway_name: parent_name.to_string(),
                section_name: pref.section_name.clone(),
                port: pref.port,
                accepted: false,
                resolved_refs: true,
                reject_reason: Some("NoMatchingParent".to_string()),
            });
            continue;
        }

        let mut accepted = false;
        let mut has_kind_match = false;
        let mut has_hostname_match = false;
        for listener in &listeners_to_check {
            // Port filter: if parentRef specifies a port, skip non-matching listeners
            if let Some(requested_port) = pref.port
                && listener.port != requested_port
            {
                continue;
            }

            if !listener.admits_kind(route_kind) {
                continue;
            }
            has_kind_match = true;

            // Hostname compatibility
            if !hostnames_compatible(&listener.hostname, route_hostnames) {
                continue;
            }
            has_hostname_match = true;

            // It lost a conflict, for example, and serves no routes.
            if !listener.accepted {
                continue;
            }

            // AllowedRoutes namespace check
            if !namespace_allowed(
                &listener.allowed_routes,
                route_namespace,
                &gw.namespace,
                route_ns_labels,
            ) {
                continue;
            }

            accepted = true;
            break;
        }

        // Determine rejection reason for status
        let reject_reason = if !accepted {
            if has_kind_match && !has_hostname_match {
                "NoMatchingListenerHostname"
            } else {
                "NotAllowedByListeners"
            }
        } else {
            ""
        };
        results.push(ParentRefState {
            parent_kind,
            gateway_namespace: parent_namespace.to_string(),
            gateway_name: parent_name.to_string(),
            section_name: pref.section_name.clone(),
            port: pref.port,
            accepted,
            resolved_refs: true, // updated per-rule later
            reject_reason: if accepted {
                None
            } else {
                Some(reject_reason.to_string())
            },
        });
    }

    results
}

/// Check if route hostnames are compatible with a listener hostname.
pub(crate) fn hostnames_compatible(
    listener_hostname: &Option<String>,
    route_hostnames: &[String],
) -> bool {
    let listener_host = match listener_hostname {
        Some(h) => h,
        None => return true, // no restriction on listener
    };

    if route_hostnames.is_empty() {
        return true; // route matches any listener
    }

    for rh in route_hostnames {
        if hostname_matches(listener_host, rh) {
            return true;
        }
    }

    false
}

pub(crate) fn selector_has_constraints(
    selector: &k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector,
) -> bool {
    selector
        .match_labels
        .as_ref()
        .is_some_and(|m| !m.is_empty())
        || selector
            .match_expressions
            .as_ref()
            .is_some_and(|e| !e.is_empty())
}

/// Evaluate a Kubernetes `LabelSelector` (`matchLabels` and `matchExpressions`)
/// against a resource's cached label map.
///
/// `labels` is `None` on a namespace-cache miss (the Namespace reconciler has
/// not observed this namespace yet, or it was deleted). A cache miss defers
/// (rejects) any selector with label constraints so negative operators such as
/// `DoesNotExist` and `NotIn` never admit a route prematurely against a
/// fabricated empty map; an unconstrained empty `LabelSelector` matches all
/// namespaces regardless.
pub(crate) fn label_selector_matches(
    selector: &k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector,
    labels: Option<&std::collections::BTreeMap<String, String>>,
) -> bool {
    if !selector_has_constraints(selector) {
        return true;
    }
    let Some(labels) = labels else {
        return false;
    };
    if let Some(match_labels) = &selector.match_labels
        && !match_labels
            .iter()
            .all(|(k, v)| labels.get(k).is_some_and(|rv| rv == v))
    {
        return false;
    }
    if let Some(exprs) = &selector.match_expressions {
        for req in exprs {
            let values = req.values.as_deref().unwrap_or(&[]);
            let matched = match req.operator.as_str() {
                "In" => {
                    !values.is_empty()
                        && labels
                            .get(&req.key)
                            .is_some_and(|rv| values.iter().any(|v| v == rv))
                }
                "NotIn" => {
                    !values.is_empty()
                        && !labels
                            .get(&req.key)
                            .is_some_and(|rv| values.iter().any(|v| v == rv))
                }
                "Exists" => values.is_empty() && labels.contains_key(&req.key),
                "DoesNotExist" => values.is_empty() && !labels.contains_key(&req.key),
                _ => false,
            };
            if !matched {
                return false;
            }
        }
    }
    true
}

/// Check if route namespace is allowed by listener's allowedRoutes policy.
///
/// `route_ns_labels` is `Some(&map)` when the Namespace reconciler has cached
/// the route's namespace labels, or `None` on a cache miss (unknown namespace).
/// Under `Selector` mode, a cache miss rejects any constrained selector until
/// the Namespace reconciler populates the cache, while leaving `Same`/`All`
/// and empty selectors unaffected.
pub(crate) fn namespace_allowed(
    allowed: &crate::store::AllowedRoutesState,
    route_namespace: &str,
    gateway_namespace: &str,
    route_ns_labels: Option<&std::collections::BTreeMap<String, String>>,
) -> bool {
    match allowed.namespaces_from.as_str() {
        "Same" => route_namespace == gateway_namespace,
        "All" => true,
        "Selector" => match &allowed.namespace_selector {
            // No selector configured under Selector mode — reject (safe default).
            None => false,
            Some(selector) => label_selector_matches(selector, route_ns_labels),
        },
        _ => false,
    }
}

/// Convert the matches of a rule, and return whether some are left out because
/// the data plane cannot evaluate one of their conditions. Without the condition
/// they would match more requests than they should. A rule that has no matches in
/// its spec matches every request.
fn convert_matches(spec_matches: &[HTTPRouteMatchCRD]) -> (Vec<HTTPRouteMatchState>, bool) {
    if spec_matches.is_empty() {
        let every_request = HTTPRouteMatchState {
            path: Some(("/".to_string(), "Prefix".to_string())),
            headers: vec![],
            method: None,
            query_params: vec![],
        };
        return (vec![every_request], false);
    }
    let matches: Vec<_> = spec_matches.iter().filter_map(convert_match).collect();
    let some_left_out = matches.len() < spec_matches.len();
    (matches, some_left_out)
}

/// `None` if a condition has an unknown type or an unsupported expression.
fn convert_match(spec: &HTTPRouteMatchCRD) -> Option<HTTPRouteMatchState> {
    let value_match = |match_type: &Option<String>, name: &str, value: &str| {
        let match_type = match match_type.as_deref().unwrap_or("Exact") {
            "Exact" => "Exact",
            "RegularExpression" if is_supported_regex(value) => "RegularExpression",
            _ => return None,
        };
        Some((name.to_string(), value.to_string(), match_type.to_string()))
    };
    let path = match &spec.path {
        Some(path) => {
            let value = path.value.as_deref().unwrap_or("/");
            let match_type = match path.match_type.as_deref().unwrap_or("PathPrefix") {
                "PathPrefix" => "Prefix",
                "Exact" => "Exact",
                "RegularExpression" if is_supported_regex(value) => "RegularExpression",
                _ => return None,
            };
            Some((value.to_string(), match_type.to_string()))
        }
        None => None,
    };
    let headers = spec.headers.iter();
    let query_params = spec.query_params.iter();
    Some(HTTPRouteMatchState {
        path,
        headers: headers
            .map(|h| value_match(&h.match_type, &h.name, &h.value))
            .collect::<Option<_>>()?,
        method: spec.method.clone(),
        query_params: query_params
            .map(|q| value_match(&q.match_type, &q.name, &q.value))
            .collect::<Option<_>>()?,
    })
}

/// Parse a Gateway API duration (GEP-2257), such as `1m30s`, into milliseconds.
/// Returns `None` for anything else.
fn parse_gateway_duration(s: &str) -> Option<u64> {
    // `ms` goes before `m`, which it starts with.
    const UNITS: [(&str, u64); 4] = [("ms", 1), ("s", 1_000), ("m", 60_000), ("h", 3_600_000)];
    let mut rest = s.trim();
    let mut total = None;
    while !rest.is_empty() {
        let (number, unit) = rest.split_at(rest.find(|c: char| !c.is_ascii_digit())?);
        let (scale, after) = UNITS
            .iter()
            .find_map(|(name, scale)| Some((scale, unit.strip_prefix(name)?)))?;
        let part = number.parse::<u64>().ok()?.checked_mul(*scale)?;
        total = Some(total.unwrap_or(0u64).checked_add(part)?);
        rest = after;
    }
    total
}

/// Convert CRD-level filters to internal HTTPFilterState.
fn convert_filters(
    spec_filters: &[HTTPRouteFilterCRD],
    route_namespace: &str,
) -> Vec<HTTPFilterState> {
    let mut results = Vec::new();

    for f in spec_filters {
        match f {
            HTTPRouteFilterCRD::RequestHeaderModifier {
                request_header_modifier,
            } => {
                results.push(super::convert_request_header_modifier(
                    request_header_modifier,
                ));
            }
            HTTPRouteFilterCRD::ResponseHeaderModifier {
                response_header_modifier,
            } => {
                results.push(super::convert_response_header_modifier(
                    response_header_modifier,
                ));
            }
            HTTPRouteFilterCRD::RequestRedirect { request_redirect } => {
                let (path, path_type) = if let Some(ref pm) = request_redirect.path {
                    let p = pm
                        .replace_full_path
                        .clone()
                        .or_else(|| pm.replace_prefix_match.clone());
                    let pt = pm.modifier_type.clone();
                    (p, pt)
                } else {
                    (None, None)
                };
                results.push(HTTPFilterState::RequestRedirect {
                    scheme: request_redirect.scheme.clone(),
                    hostname: request_redirect.hostname.clone(),
                    port: request_redirect.port,
                    path,
                    path_type,
                    status_code: request_redirect.status_code.unwrap_or(302),
                });
            }
            HTTPRouteFilterCRD::URLRewrite { url_rewrite } => {
                let (path, path_type) = if let Some(ref pm) = url_rewrite.path {
                    let p = pm
                        .replace_full_path
                        .clone()
                        .or_else(|| pm.replace_prefix_match.clone());
                    let pt = pm.modifier_type.clone();
                    (p, pt)
                } else {
                    (None, None)
                };
                results.push(HTTPFilterState::URLRewrite {
                    hostname: url_rewrite.hostname.clone(),
                    path,
                    path_type,
                });
            }
            HTTPRouteFilterCRD::RequestMirror { request_mirror } => {
                let br = &request_mirror.backend_ref;
                // fraction takes precedence over percent per Gateway API spec.
                // Neither set defaults to 100% (100/100). Explicit percent: 0
                // or a zero-ratio fraction produces 0/D so no requests mirror.
                let (numerator, denominator) = if let Some(ref frac) = request_mirror.fraction {
                    let denom = frac.denominator.unwrap_or(100);
                    if denom > 0 {
                        (frac.numerator, denom)
                    } else {
                        (0, 1)
                    }
                } else if let Some(percent) = request_mirror.percent {
                    (percent, 100)
                } else {
                    (100, 100)
                };
                results.push(HTTPFilterState::RequestMirror {
                    backend: BackendRefState {
                        namespace: br
                            .namespace
                            .clone()
                            .unwrap_or_else(|| route_namespace.to_string()),
                        name: br.name.clone(),
                        port: br.port.unwrap_or(80),
                        weight: 1,
                        filters: vec![],
                    },
                    numerator,
                    denominator,
                });
            }
            HTTPRouteFilterCRD::CORS { cors } => {
                results.push(HTTPFilterState::CORS {
                    allow_origins: cors.allow_origins.clone(),
                    allow_methods: cors.allow_methods.clone(),
                    allow_headers: cors.allow_headers.clone(),
                    expose_headers: cors.expose_headers.clone(),
                    allow_credentials: cors.allow_credentials.unwrap_or(false),
                    max_age: cors.max_age,
                });
            }
            HTTPRouteFilterCRD::ExternalAuth { .. } => {
                // Validated and resolved by resolve_filters; any direct conversion
                // fallback (including per-backend filters) fails closed.
                results.push(HTTPFilterState::ExternalAuth(
                    crate::store::ExternalAuthFilterState::fail_closed_sentinel(),
                ));
            }
            HTTPRouteFilterCRD::ExtensionRef { extension_ref } => {
                log::warn!(
                    "unresolved HTTPRoute ExtensionRef filter ({extension_ref:?}); affected requests will receive an error"
                );
                results.push(HTTPFilterState::UnresolvedExtensionRef);
            }
            HTTPRouteFilterCRD::Unknown => {
                log::warn!(
                    "HTTPRoute filter of an unknown type; affected requests will receive an error"
                );
                results.push(HTTPFilterState::UnresolvedExtensionRef);
            }
        }
    }

    results
}

/// Whether a filter refers to an object of a kind that minkgw does not support,
/// which is every kind.
fn has_extension_ref(filters: &[HTTPRouteFilterCRD]) -> bool {
    filters
        .iter()
        .any(|f| matches!(f, HTTPRouteFilterCRD::ExtensionRef { .. }))
}

/// Resolve backend refs for a single rule. Cross-namespace refs are checked
/// against ReferenceGrants via `super::is_reference_allowed`.
///
/// A ref with an unsupported kind or without a grant is returned as
/// [`BackendRefState::invalid`], which keeps its weight.
///
/// Returns (backends, resolved, reject_reason) where resolved is false if any
/// ref is invalid, and reject_reason is the most specific Gateway API reason.
fn resolve_backend_refs(
    backend_refs: &[HTTPBackendRef],
    route_namespace: &str,
    store: &ConfigStore,
) -> (Vec<BackendRefState>, bool, &'static str) {
    let mut backends = Vec::new();
    let mut all_resolved = true;
    let mut reason = "ResolvedRefs";

    for bref in backend_refs {
        let weight = bref.weight.unwrap_or(1);
        // Validate group and kind: only core group ("" or unset) + Service kind supported
        let group = bref.group.as_deref().unwrap_or("");
        let kind = bref.kind.as_deref().unwrap_or("Service");
        if !group.is_empty() || kind != "Service" {
            all_resolved = false;
            reason = "InvalidKind";
            backends.push(BackendRefState::invalid(weight));
            continue;
        }

        let ns = bref.namespace.as_deref().unwrap_or(route_namespace);
        let port = bref.port.unwrap_or(0);

        // Cross-namespace reference check
        if ns != route_namespace
            && !is_reference_allowed(
                &store.reference_grants,
                route_namespace,
                "HTTPRoute",
                ns,
                "Service",
                Some(&bref.name),
            )
        {
            all_resolved = false;
            if reason == "ResolvedRefs" {
                reason = "RefNotPermitted";
            }
            backends.push(BackendRefState::invalid(weight));
            continue;
        }

        let svc_exists = store.service_exists(ns, &bref.name);
        if !svc_exists {
            all_resolved = false;
            if reason == "ResolvedRefs" {
                reason = "BackendNotFound";
            }
        }

        if has_extension_ref(&bref.filters) {
            all_resolved = false;
            if reason == "ResolvedRefs" {
                reason = "InvalidKind";
            }
        }
        let backend_filters = convert_filters(&bref.filters, route_namespace);
        backends.push(BackendRefState {
            namespace: ns.to_string(),
            name: bref.name.clone(),
            port,
            weight,
            filters: backend_filters,
        });
    }

    (backends, all_resolved, reason)
}

/// Convert rule-level filters while validating every `RequestMirror`
/// `backendRef` against kind, `ReferenceGrant`, and target `Service` existence.
///
/// Unpermitted, invalid-kind, or missing mirror backends are dropped from the
/// compiled filters and flip `resolved` to `false` with the corresponding
/// Gateway API `ResolvedRefs` reason (`InvalidKind`, `RefNotPermitted`, or
/// `BackendNotFound`). So does an `ExtensionRef`, but it stays in the filters
/// and compiles to an error for the requests. Returns any filter-level `Accepted=False` reason
/// (e.g. `UnsupportedValue`) separately so binding/acceptance and ref
/// resolution stay decoupled.
fn resolve_filters_with_accepted(
    filters: &[HTTPRouteFilterCRD],
    route_namespace: &str,
    store: &ConfigStore,
) -> (
    Vec<HTTPFilterState>,
    bool,
    &'static str,
    Option<&'static str>,
) {
    let mut results = Vec::new();
    let mut all_resolved = true;
    let mut reason = "ResolvedRefs";
    let mut accepted_err: Option<&'static str> = None;

    if has_extension_ref(filters) {
        all_resolved = false;
        reason = "InvalidKind";
    }
    for filter in filters {
        if matches!(filter, HTTPRouteFilterCRD::Unknown) && accepted_err.is_none() {
            accepted_err = Some("UnsupportedValue");
        }
        if let HTTPRouteFilterCRD::ExternalAuth { external_auth } = filter {
            let (state, err) = super::external_auth::validate_external_auth_filter(
                external_auth,
                route_namespace,
                "HTTPRoute",
                store,
            );
            // Always keep the filter (or fail-closed sentinel) in rule order.
            results.push(HTTPFilterState::ExternalAuth(state));
            match err {
                Some(super::external_auth::FilterConditionError::AcceptedFalse {
                    reason: acc_reason,
                    ..
                }) => {
                    if accepted_err.is_none() {
                        accepted_err = Some(acc_reason);
                    }
                }
                Some(super::external_auth::FilterConditionError::ResolvedRefsFalse {
                    reason: r,
                    ..
                }) => {
                    all_resolved = false;
                    if reason == "ResolvedRefs" {
                        reason = r;
                    }
                }
                None => {}
            }
            continue;
        }
        if let HTTPRouteFilterCRD::RequestMirror { request_mirror } = filter {
            let bref = &request_mirror.backend_ref;
            let group = bref.group.as_deref().unwrap_or("");
            let kind = bref.kind.as_deref().unwrap_or("Service");
            if !group.is_empty() || kind != "Service" {
                all_resolved = false;
                reason = "InvalidKind";
                continue;
            }

            let ns = bref.namespace.as_deref().unwrap_or(route_namespace);
            if ns != route_namespace
                && !is_reference_allowed(
                    &store.reference_grants,
                    route_namespace,
                    "HTTPRoute",
                    ns,
                    "Service",
                    Some(&bref.name),
                )
            {
                all_resolved = false;
                if reason == "ResolvedRefs" {
                    reason = "RefNotPermitted";
                }
                continue;
            }

            let svc_exists = store.service_exists(ns, &bref.name);
            if !svc_exists {
                all_resolved = false;
                if reason == "ResolvedRefs" {
                    reason = "BackendNotFound";
                }
                continue;
            }
        }
        results.extend(convert_filters(
            std::slice::from_ref(filter),
            route_namespace,
        ));
    }

    (results, all_resolved, reason, accepted_err)
}

#[cfg_attr(not(test), allow(dead_code))]
fn resolve_filters(
    filters: &[HTTPRouteFilterCRD],
    route_namespace: &str,
    store: &ConfigStore,
) -> (Vec<HTTPFilterState>, bool, &'static str) {
    let (results, all_resolved, reason, _accepted_err) =
        resolve_filters_with_accepted(filters, route_namespace, store);
    (results, all_resolved, reason)
}

/// Main HTTPRoute reconciler entry point.
///
/// Validates parentRef bindings, converts matches and filters, resolves backend
/// refs, writes HTTPRouteState into ConfigStore, and signals recompilation.
pub async fn reconcile_http_route(
    route: Arc<HTTPRoute>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let name = route
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = route
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;

    // Skip reconciliation for objects being deleted
    if route.metadata.deletion_timestamp.is_some() {
        log::info!(
            "HTTPRoute {}/{} is being deleted, cleaning up",
            namespace,
            name
        );
        let key = crate::store::NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        super::remove_route(&ctx.store, &ctx.store.http_routes, RouteKind::Http, &key);
        return Ok(Action::await_change());
    }

    let generation = route.metadata.generation.unwrap_or(0).max(1);

    let hostnames = route.spec.hostnames.clone();
    let store = &ctx.store;
    // Snapshot startup parent-sync state BEFORE looking up parents so a concurrent
    // Stage 2 completion cannot flip parents_synced to true mid-reconcile and
    // make a stale empty/partial parent list clear a newly loaded parent's status.
    let parents_synced = store.parents_synced();

    // Read route's namespace labels from the store cache (populated by the
    // Namespace reconciler). `None` means the Namespace reconciler hasn't seen
    // this namespace yet — Selector mode defers label-constrained selectors
    // until labels are cached. Changes trigger notify_change which requeues.
    let route_ns_labels = ctx.store.cached_namespace_labels(namespace);

    // Validate parentRef bindings
    let mut parent_refs = bind_to_parents(
        RouteKind::Http,
        &route.spec.parent_refs,
        namespace,
        route_ns_labels.as_ref(),
        &hostnames,
        store,
    );

    // Process rules
    let mut rules = Vec::new();
    let mut all_rules_resolved = true;
    let mut resolved_reason = "ResolvedRefs";
    let mut unsupported = Unsupported::default();
    let mut rule_accepted_err: Option<&'static str> = None;

    for (rule_idx, rule_spec) in route.spec.rules.iter().enumerate() {
        let (matches, some_left_out) = convert_matches(&rule_spec.matches);
        // Without any match, the rule would match every request.
        let drop_rule = some_left_out && matches.is_empty();
        let (mut filters, filters_resolved, filter_reason, filter_accepted_err) =
            resolve_filters_with_accepted(&rule_spec.filters, namespace, store);
        let mut this_rule_err = filter_accepted_err;
        if rule_spec
            .backend_refs
            .iter()
            .flat_map(|b| &b.filters)
            .any(|f| matches!(f, HTTPRouteFilterCRD::Unknown))
        {
            this_rule_err.get_or_insert("UnsupportedValue");
            filters.push(HTTPFilterState::UnresolvedExtensionRef);
        }
        if rule_spec.backend_refs.iter().any(|b| {
            b.filters
                .iter()
                .any(|f| matches!(f, HTTPRouteFilterCRD::ExternalAuth { .. }))
        }) {
            if this_rule_err.is_none() {
                this_rule_err = Some("UnsupportedValue");
            }
            filters.push(HTTPFilterState::ExternalAuth(
                crate::store::ExternalAuthFilterState::fail_closed_sentinel(),
            ));
        }
        if drop_rule {
            this_rule_err.get_or_insert("UnsupportedValue");
        }
        if let Some(reason) = this_rule_err {
            unsupported.rules.push(rule_idx);
            rule_accepted_err.get_or_insert(reason);
        } else if some_left_out {
            unsupported.matches.push(rule_idx);
        }
        let (backend_refs, rule_resolved, rule_reason) =
            resolve_backend_refs(&rule_spec.backend_refs, namespace, store);

        if !rule_resolved || !filters_resolved {
            all_rules_resolved = false;
            if resolved_reason == "ResolvedRefs" {
                resolved_reason = if !rule_resolved {
                    rule_reason
                } else {
                    filter_reason
                };
            }
        }

        // Parse timeouts from CRD
        let request_timeout_ms = rule_spec
            .timeouts
            .as_ref()
            .and_then(|t| t.request.as_deref())
            .and_then(parse_gateway_duration);
        let backend_request_timeout_ms = rule_spec
            .timeouts
            .as_ref()
            .and_then(|t| t.backend_request.as_deref())
            .and_then(parse_gateway_duration);

        // Rule-level retry: `attempts` defaults to one retry when only codes
        // are given (the spec leaves the default to the implementation).
        let retry = rule_spec.retry.as_ref().map(|r| RouteRetryState {
            codes: r.codes.clone(),
            attempts: r.attempts.unwrap_or(1),
            backoff_ms: r.backoff.as_deref().and_then(parse_gateway_duration),
        });

        if !drop_rule {
            rules.push(HTTPRouteRuleState {
                matches,
                filters,
                backend_refs,
                request_timeout_ms,
                backend_request_timeout_ms,
                retry,
            });
        }
    }

    let is_fully_invalid =
        !unsupported.rules.is_empty() && unsupported.rules.len() == route.spec.rules.len();
    let unsupported = unsupported.message();

    // Update resolved_refs on accepted parent refs based on backend resolution.
    // If no rule is supported, set Accepted=False/UnsupportedValue; when valid
    // sibling rules exist, keep Accepted=True and surface PartiallyInvalid.
    let pairs =
        listener_hostname_pairs(RouteKind::Http, &parent_refs, namespace, &hostnames, store);
    let too_large = limit_rules(&mut rules, pairs);
    for pref in &mut parent_refs {
        if pref.accepted {
            pref.resolved_refs = all_rules_resolved;
            if too_large || is_fully_invalid {
                pref.accepted = false;
                pref.reject_reason =
                    Some(rule_accepted_err.unwrap_or("UnsupportedValue").to_string());
            }
        }
    }

    if !super::any_parent_known(store, &parent_refs) {
        let key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        if super::remove_route(store, &store.http_routes, RouteKind::Http, &key) {
            log::info!(
                "HTTPRoute {}/{}: no parent of ours any more; dropped",
                namespace,
                name
            );
        }
        #[cfg(test)]
        super::run_before_route_status_patch_hook();
        let api: Api<HTTPRoute> = Api::namespaced(ctx.client.clone(), namespace);
        let status_write = match status::patch_route_parent_status(
            &api,
            "HTTPRoute",
            name,
            namespace,
            route.as_ref(),
            &[],
            parents_synced,
            |current| {
                current
                    .status
                    .as_ref()
                    .map(|s| s.parents.as_slice())
                    .unwrap_or_default()
            },
        )
        .await
        {
            Ok(write) => write,
            Err(e) => {
                log::warn!(
                    "failed to clear HTTPRoute status for {}/{}: {}; retrying",
                    namespace,
                    name,
                    e
                );
                return Err(e.into());
            }
        };
        if status_write.record(&ctx.store, route.as_ref()) {
            return Ok(Action::requeue(std::time::Duration::ZERO));
        }
        return Ok(Action::await_change());
    }

    // Build per-parentRef status entries before moving into store
    let mut desired_parents = Vec::new();

    for pref in parent_refs.iter().filter(|p| super::parent_known(store, p)) {
        let reject_reason = pref
            .reject_reason
            .as_deref()
            .unwrap_or("NotAllowedByListeners");
        let accepted_cond = status::build_condition(
            "Accepted",
            pref.accepted,
            if pref.accepted {
                "Accepted"
            } else {
                reject_reason
            },
            if pref.accepted {
                "Route accepted by parent Gateway"
            } else if reject_reason == "NoMatchingListenerHostname" {
                "Route hostname does not match any listener hostname"
            } else if too_large && reject_reason == "UnsupportedValue" {
                ROUTE_TOO_LARGE
            } else if reject_reason == "UnsupportedValue" {
                unsupported.as_deref().unwrap_or_default()
            } else {
                "Route not allowed by listener"
            },
            generation,
        );
        let resolved_cond = status::build_condition(
            "ResolvedRefs",
            pref.resolved_refs,
            if pref.resolved_refs {
                "ResolvedRefs"
            } else {
                resolved_reason
            },
            if pref.resolved_refs {
                "All backend references resolved"
            } else {
                match resolved_reason {
                    "InvalidKind" => {
                        "Backend ref or extensionRef filter has unsupported group or kind"
                    }
                    "RefNotPermitted" => {
                        "Cross-namespace backend ref not permitted by ReferenceGrant"
                    }
                    _ => "One or more backend references could not be resolved",
                }
            },
            generation,
        );
        let mut conds = vec![accepted_cond, resolved_cond];
        if let Some(unsupported) = unsupported.as_deref().filter(|_| pref.accepted) {
            conds.push(status::build_condition(
                "PartiallyInvalid",
                true,
                rule_accepted_err.unwrap_or("UnsupportedValue"),
                unsupported,
                generation,
            ));
        }

        desired_parents.push(status::DesiredParentStatus::from_parent_ref_state(
            pref, conds,
        ));
    }

    let route_state = HTTPRouteState {
        namespace: namespace.to_string(),
        hostnames,
        parent_refs,
        rules,
        generation,
        creation_timestamp: route.metadata.creation_timestamp.clone(),
    };

    let accepted_count = route_state
        .parent_refs
        .iter()
        .filter(|pr| pr.accepted)
        .count();
    let total_parents = route_state.parent_refs.len();
    let rules_count = route_state.rules.len();
    log::info!(
        "HTTPRoute {}/{}: gen={}, parents={}/{} accepted, rules={}, resolved={}",
        namespace,
        name,
        generation,
        accepted_count,
        total_parents,
        rules_count,
        resolved_reason
    );

    let key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    super::store_route(store, &store.http_routes, RouteKind::Http, key, route_state);

    // Write per-parentRef status conditions to Kubernetes with optimistic
    // resourceVersion concurrency so concurrent writes by other controllers are
    // re-read and preserved rather than overwritten.
    #[cfg(test)]
    super::run_before_route_status_patch_hook();
    let api: Api<HTTPRoute> = Api::namespaced(ctx.client.clone(), namespace);
    let status_write = match status::patch_route_parent_status(
        &api,
        "HTTPRoute",
        name,
        namespace,
        route.as_ref(),
        &desired_parents,
        parents_synced,
        |current| {
            current
                .status
                .as_ref()
                .map(|s| s.parents.as_slice())
                .unwrap_or_default()
        },
    )
    .await
    {
        Ok(write) => write,
        Err(e) => {
            log::warn!(
                "failed to write HTTPRoute status for {}/{}: {}; retrying",
                namespace,
                name,
                e
            );
            return Err(e.into());
        }
    };

    // Everything this status was derived from re-triggers the route through
    // the store's events (parents, Services, ReferenceGrants, Namespace labels);
    // see `triggers::routes_for`.
    if status_write.record(&ctx.store, route.as_ref()) {
        Ok(Action::requeue(std::time::Duration::ZERO))
    } else {
        Ok(Action::await_change())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::{
        HTTPBackendRef, HTTPHeaderCRD, HTTPHeaderFilterCRD, HTTPHeaderMatchCRD, HTTPPathMatchCRD,
        HTTPPathModifierCRD, HTTPQueryParamMatchCRD, HTTPRequestRedirectFilterCRD,
        HTTPRouteFilterCRD, HTTPRouteMatchCRD, HTTPRouteRule, HTTPURLRewriteFilterCRD,
        ParentReference,
    };
    use crate::store::{
        AllowedRoutesState, ConfigStore, GatewayState, ListenerState, ReferenceGrantFrom,
        ReferenceGrantState, ReferenceGrantTo, ServiceKey,
    };

    /// A kube::Client whose API server accepts every write: the status patch
    /// a reconcile ends with is answered with a minimal HTTPRoute, so the
    /// reconcile returns `Ok` and the tests can look at the store. (A failed
    /// status write is an `Err` that the registry requeues.)
    fn dummy_client() -> kube::Client {
        use kube::client::Body;
        let svc = tower::service_fn(|_req: http::Request<Body>| async {
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        br#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"r","namespace":"default"},"spec":{}}"#.to_vec(),
                    ))
                    .unwrap(),
            )
        });
        kube::Client::new(svc, "default")
    }

    fn make_gateway(
        name: &str,
        namespace: &str,
        listeners: Vec<ListenerState>,
    ) -> (NamespacedName, GatewayState) {
        let key = NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        };
        let state = GatewayState {
            name: name.to_string(),
            namespace: namespace.to_string(),
            listeners,
            generation: 1,
            allowed_listener_namespaces_from: None,
            allowed_listener_selector: None,

            ..Default::default()
        };
        (key, state)
    }

    fn make_listener(
        name: &str,
        port: u16,
        protocol: &str,
        hostname: Option<&str>,
        namespaces_from: &str,
    ) -> ListenerState {
        ListenerState {
            name: name.to_string(),
            port,
            protocol: protocol.to_string(),
            hostname: hostname.map(|s| s.to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: namespaces_from.to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        }
    }

    fn make_parent_ref(
        name: &str,
        namespace: Option<&str>,
        section: Option<&str>,
    ) -> ParentReference {
        ParentReference {
            group: None,
            kind: None,
            name: name.to_string(),
            namespace: namespace.map(|s| s.to_string()),
            section_name: section.map(|s| s.to_string()),
            port: None,
        }
    }

    fn make_parent_ref_with_port(
        name: &str,
        namespace: Option<&str>,
        section: Option<&str>,
        port: Option<u16>,
    ) -> ParentReference {
        ParentReference {
            group: None,
            kind: None,
            name: name.to_string(),
            namespace: namespace.map(|s| s.to_string()),
            section_name: section.map(|s| s.to_string()),
            port,
        }
    }

    // --- bind_to_parents tests ---

    #[test]
    fn test_httproute_bind_accepted_when_valid() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "my-gw",
            "default",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref("my-gw", None, None)];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(result[0].accepted);
        assert_eq!(result[0].gateway_name, "my-gw");
    }

    #[test]
    fn test_httproute_bind_rejected_namespace_not_allowed() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "my-gw",
            "infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref("my-gw", Some("infra"), None)];
        let result = bind_to_parents(RouteKind::Http, &refs, "app-ns", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "route from different namespace should be rejected with Same policy"
        );
    }

    #[test]
    fn test_httproute_bind_section_name_matches_listener() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "my-gw",
            "default",
            vec![
                make_listener("http", 80, "HTTP", None, "Same"),
                make_listener("https", 443, "HTTPS", None, "Same"),
            ],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref("my-gw", None, Some("https"))];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(result[0].accepted);
        assert_eq!(result[0].section_name, Some("https".to_string()));
    }

    #[test]
    fn test_httproute_bind_section_name_no_match() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "my-gw",
            "default",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref("my-gw", None, Some("nonexistent"))];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "sectionName not matching any listener should reject"
        );
    }

    #[test]
    fn test_httproute_bind_gateway_not_found() {
        let store = ConfigStore::new();

        let refs = vec![make_parent_ref("missing-gw", None, None)];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(!result[0].accepted);
    }

    #[test]
    fn test_httproute_bind_allowed_routes_all() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "my-gw",
            "infra",
            vec![make_listener("http", 80, "HTTP", None, "All")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref("my-gw", Some("infra"), None)];
        let result = bind_to_parents(RouteKind::Http, &refs, "other-ns", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(
            result[0].accepted,
            "allowedRoutes All should accept any namespace"
        );
    }

    #[test]
    fn test_httproute_bind_protocol_rejects_tcp() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "tcp-gw",
            "default",
            vec![make_listener("tcp", 9000, "TCP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref("tcp-gw", None, None)];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "TCP listener should not accept HTTPRoute"
        );
    }

    // --- convert_matches tests ---

    #[test]
    fn test_httproute_convert_matches_path_prefix() {
        let matches = vec![HTTPRouteMatchCRD {
            path: Some(HTTPPathMatchCRD {
                match_type: Some("PathPrefix".to_string()),
                value: Some("/api".to_string()),
            }),
            headers: vec![],
            method: None,
            query_params: vec![],
        }];

        let (result, has_invalid) = convert_matches(&matches);
        assert!(!has_invalid);
        assert_eq!(result.len(), 1);
        let (path_val, match_type) = result[0].path.as_ref().unwrap();
        assert_eq!(path_val, "/api");
        assert_eq!(match_type, "Prefix");
    }

    #[test]
    fn test_httproute_convert_matches_path_exact() {
        let matches = vec![HTTPRouteMatchCRD {
            path: Some(HTTPPathMatchCRD {
                match_type: Some("Exact".to_string()),
                value: Some("/api/v1/users".to_string()),
            }),
            headers: vec![],
            method: None,
            query_params: vec![],
        }];

        let (result, has_invalid) = convert_matches(&matches);
        assert!(!has_invalid);
        assert_eq!(result.len(), 1);
        let (path_val, match_type) = result[0].path.as_ref().unwrap();
        assert_eq!(path_val, "/api/v1/users");
        assert_eq!(match_type, "Exact");
    }

    #[test]
    fn test_httproute_convert_matches_header_exact() {
        let matches = vec![HTTPRouteMatchCRD {
            path: None,
            headers: vec![HTTPHeaderMatchCRD {
                name: "X-Custom".to_string(),
                value: "test-value".to_string(),
                match_type: Some("Exact".to_string()),
            }],
            method: None,
            query_params: vec![],
        }];

        let (result, has_invalid) = convert_matches(&matches);
        assert!(!has_invalid);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].headers.len(), 1);
        assert_eq!(result[0].headers[0].0, "X-Custom");
        assert_eq!(result[0].headers[0].1, "test-value");
    }

    #[test]
    fn test_httproute_convert_matches_method() {
        let matches = vec![HTTPRouteMatchCRD {
            path: None,
            headers: vec![],
            method: Some("POST".to_string()),
            query_params: vec![],
        }];

        let (result, _) = convert_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].method, Some("POST".to_string()));
    }

    #[test]
    fn test_httproute_convert_matches_query_params() {
        let matches = vec![HTTPRouteMatchCRD {
            path: None,
            headers: vec![],
            method: None,
            query_params: vec![HTTPQueryParamMatchCRD {
                name: "version".to_string(),
                value: "v2".to_string(),
                match_type: Some("Exact".to_string()),
            }],
        }];

        let (result, _) = convert_matches(&matches);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].query_params.len(), 1);
        assert_eq!(result[0].query_params[0].0, "version");
        assert_eq!(result[0].query_params[0].1, "v2");
    }

    // --- convert_filters tests ---

    #[test]
    fn test_httproute_convert_filters_request_header_modifier() {
        let filters = vec![HTTPRouteFilterCRD::RequestHeaderModifier {
            request_header_modifier: HTTPHeaderFilterCRD {
                add: vec![HTTPHeaderCRD {
                    name: "X-Added".to_string(),
                    value: "true".to_string(),
                }],
                set: vec![HTTPHeaderCRD {
                    name: "X-Set".to_string(),
                    value: "value".to_string(),
                }],
                remove: vec!["X-Remove".to_string()],
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::RequestHeaderModifier { add, set, remove } => {
                assert_eq!(add.len(), 1);
                assert_eq!(add[0].0, "X-Added");
                assert_eq!(set.len(), 1);
                assert_eq!(set[0].0, "X-Set");
                assert_eq!(remove.len(), 1);
                assert_eq!(remove[0], "X-Remove");
            }
            _ => panic!("expected RequestHeaderModifier"),
        }
    }

    #[test]
    fn test_httproute_convert_filters_response_header_modifier() {
        let filters = vec![HTTPRouteFilterCRD::ResponseHeaderModifier {
            response_header_modifier: HTTPHeaderFilterCRD {
                add: vec![HTTPHeaderCRD {
                    name: "X-Response".to_string(),
                    value: "added".to_string(),
                }],
                set: vec![],
                remove: vec![],
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::ResponseHeaderModifier { add, .. } => {
                assert_eq!(add.len(), 1);
                assert_eq!(add[0].0, "X-Response");
            }
            _ => panic!("expected ResponseHeaderModifier"),
        }
    }

    #[test]
    fn test_httproute_convert_filters_request_redirect() {
        let filters = vec![HTTPRouteFilterCRD::RequestRedirect {
            request_redirect: HTTPRequestRedirectFilterCRD {
                scheme: Some("https".to_string()),
                hostname: Some("example.com".to_string()),
                port: Some(443),
                path: Some(HTTPPathModifierCRD {
                    modifier_type: Some("ReplaceFullPath".to_string()),
                    replace_full_path: Some("/new-path".to_string()),
                    replace_prefix_match: None,
                }),
                status_code: Some(301),
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::RequestRedirect {
                scheme,
                hostname,
                port,
                path,
                path_type,
                status_code,
            } => {
                assert_eq!(scheme.as_deref(), Some("https"));
                assert_eq!(hostname.as_deref(), Some("example.com"));
                assert_eq!(*port, Some(443));
                assert_eq!(path.as_deref(), Some("/new-path"));
                assert_eq!(path_type.as_deref(), Some("ReplaceFullPath"));
                assert_eq!(*status_code, 301);
            }
            _ => panic!("expected RequestRedirect"),
        }
    }

    #[test]
    fn test_httproute_convert_filters_url_rewrite() {
        let filters = vec![HTTPRouteFilterCRD::URLRewrite {
            url_rewrite: HTTPURLRewriteFilterCRD {
                hostname: Some("internal.example.com".to_string()),
                path: Some(HTTPPathModifierCRD {
                    modifier_type: Some("ReplacePrefixMatch".to_string()),
                    replace_full_path: None,
                    replace_prefix_match: Some("/v2".to_string()),
                }),
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::URLRewrite {
                hostname,
                path,
                path_type,
            } => {
                assert_eq!(hostname.as_deref(), Some("internal.example.com"));
                assert_eq!(path.as_deref(), Some("/v2"));
                assert_eq!(path_type.as_deref(), Some("ReplacePrefixMatch"));
            }
            _ => panic!("expected URLRewrite"),
        }
    }

    // --- resolve_backend_refs tests ---

    #[test]
    fn test_httproute_resolve_same_namespace() {
        let store = ConfigStore::new();
        // Populate endpoints so the existence check passes
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "my-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );
        let refs = vec![HTTPBackendRef {
            name: "my-svc".to_string(),
            namespace: None,
            port: Some(8080),
            weight: Some(1),
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, all_resolved, _reason) = resolve_backend_refs(&refs, "default", &store);
        assert!(all_resolved);
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].name, "my-svc");
        assert_eq!(backends[0].namespace, "default");
        assert_eq!(backends[0].port, 8080);
    }

    #[test]
    fn test_httproute_resolve_cross_namespace_no_grant() {
        let store = ConfigStore::new();
        let refs = vec![HTTPBackendRef {
            name: "backend-svc".to_string(),
            namespace: Some("backend-ns".to_string()),
            port: Some(8080),
            weight: Some(1),
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, all_resolved, _reason) = resolve_backend_refs(&refs, "app-ns", &store);
        assert!(
            !all_resolved,
            "cross-namespace ref without grant should not be resolved"
        );
        assert_eq!(
            backends.len(),
            1,
            "an invalid ref keeps its share of traffic"
        );
        assert!(backends[0].name.is_empty());
    }

    #[test]
    fn test_httproute_resolve_invalid_backends_keep_their_weight() {
        let store = ConfigStore::new();
        let backend = |name: &str, weight: Option<u32>| HTTPBackendRef {
            name: name.to_string(),
            namespace: None,
            port: Some(8080),
            weight,
            group: None,
            kind: None,
            filters: vec![],
        };
        let refs = vec![
            HTTPBackendRef {
                kind: Some("NonExistent".to_string()),
                ..backend("unknown-kind", Some(30))
            },
            HTTPBackendRef {
                group: Some("example.com".to_string()),
                ..backend("unknown-group", None)
            },
            HTTPBackendRef {
                namespace: Some("other-ns".to_string()),
                ..backend("no-grant", Some(20))
            },
            backend("missing-svc", Some(50)),
        ];

        let (backends, all_resolved, reason) = resolve_backend_refs(&refs, "default", &store);
        assert!(!all_resolved);
        assert_eq!(reason, "InvalidKind");
        let stored: Vec<_> = backends
            .iter()
            .map(|b| (b.namespace.as_str(), b.name.as_str(), b.port, b.weight))
            .collect();
        assert_eq!(
            stored,
            [
                ("", "", 0, 30),
                ("", "", 0, 1),
                ("", "", 0, 20),
                // The Service may appear later: its endpoints then take the share.
                ("default", "missing-svc", 8080, 50),
            ]
        );
    }

    #[test]
    fn test_httproute_resolve_cross_namespace_with_grant() {
        let store = ConfigStore::new();
        // Populate endpoints so the existence check passes
        store.endpoints.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "backend-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );
        let grant_key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "allow-app".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "app-ns".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        );

        let refs = vec![HTTPBackendRef {
            name: "backend-svc".to_string(),
            namespace: Some("backend-ns".to_string()),
            port: Some(8080),
            weight: Some(1),
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, all_resolved, _reason) = resolve_backend_refs(&refs, "app-ns", &store);
        assert!(all_resolved);
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].namespace, "backend-ns");
    }

    // --- Full reconcile tests ---

    #[tokio::test]
    async fn test_httproute_reconcile_stores_state() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "my-gw",
            "default",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);
        // Populate endpoints so resolved_refs check passes
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "my-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("my-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(3),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    group: None,
                    kind: None,
                    name: "my-gw".to_string(),
                    namespace: None,
                    section_name: None,
                    port: None,
                }],
                hostnames: vec!["example.com".to_string()],
                rules: vec![HTTPRouteRule {
                    matches: vec![HTTPRouteMatchCRD {
                        path: Some(HTTPPathMatchCRD {
                            match_type: Some("PathPrefix".to_string()),
                            value: Some("/api".to_string()),
                        }),
                        headers: vec![HTTPHeaderMatchCRD {
                            name: "X-Version".to_string(),
                            value: "2".to_string(),
                            match_type: Some("Exact".to_string()),
                        }],
                        method: Some("GET".to_string()),
                        query_params: vec![HTTPQueryParamMatchCRD {
                            name: "format".to_string(),
                            value: "json".to_string(),
                            match_type: Some("Exact".to_string()),
                        }],
                    }],
                    filters: vec![HTTPRouteFilterCRD::RequestHeaderModifier {
                        request_header_modifier: HTTPHeaderFilterCRD {
                            add: vec![HTTPHeaderCRD {
                                name: "X-Added".to_string(),
                                value: "true".to_string(),
                            }],
                            set: vec![],
                            remove: vec![],
                        },
                    }],
                    backend_refs: vec![HTTPBackendRef {
                        name: "my-svc".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: Some(1),
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "default".to_string(),
            name: "my-route".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        assert_eq!(entry.generation, 3);
        assert_eq!(entry.hostnames, vec!["example.com".to_string()]);
        assert_eq!(entry.parent_refs.len(), 1);
        assert!(entry.parent_refs[0].accepted);
        assert!(entry.parent_refs[0].resolved_refs);
        assert_eq!(entry.rules.len(), 1);

        // Verify match conversion
        let rule = &entry.rules[0];
        assert_eq!(rule.matches.len(), 1);
        let m = &rule.matches[0];
        assert_eq!(m.path, Some(("/api".to_string(), "Prefix".to_string())));
        assert_eq!(
            m.headers,
            vec![(
                "X-Version".to_string(),
                "2".to_string(),
                "Exact".to_string()
            )]
        );
        assert_eq!(m.method, Some("GET".to_string()));
        assert_eq!(
            m.query_params,
            vec![(
                "format".to_string(),
                "json".to_string(),
                "Exact".to_string()
            )]
        );

        // Verify filter conversion
        assert_eq!(rule.filters.len(), 1);
        match &rule.filters[0] {
            HTTPFilterState::RequestHeaderModifier { add, .. } => {
                assert_eq!(add[0].0, "X-Added");
            }
            _ => panic!("expected RequestHeaderModifier"),
        }

        // Verify backend refs
        assert_eq!(rule.backend_refs.len(), 1);
        assert_eq!(rule.backend_refs[0].name, "my-svc");
        assert_eq!(rule.backend_refs[0].port, 8080);
    }

    #[tokio::test]
    async fn test_httproute_unresolvable_backend_sets_resolved_refs_false() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "my-gw",
            "default",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("bad-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    group: None,
                    kind: None,
                    name: "my-gw".to_string(),
                    namespace: None,
                    section_name: None,
                    port: None,
                }],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "cross-svc".to_string(),
                        namespace: Some("other-ns".to_string()),
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "default".to_string(),
            name: "bad-route".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        assert!(entry.parent_refs[0].accepted);
        assert!(
            !entry.parent_refs[0].resolved_refs,
            "unresolvable cross-namespace backend should set resolved_refs false"
        );
    }

    #[test]
    fn test_httproute_hostname_exact_match() {
        assert!(hostname_matches("example.com", "example.com"));
        assert!(!hostname_matches("example.com", "other.com"));
    }

    #[test]
    fn test_httproute_hostname_wildcard_listener() {
        assert!(hostname_matches("*.example.com", "foo.example.com"));
        assert!(!hostname_matches("*.example.com", "example.com"));
        // Multi-level subdomains match per Gateway API intersection semantics
        assert!(hostname_matches("*.example.com", "foo.bar.example.com"));
    }

    // --- Phase 8: RequestMirror filter tests ---

    #[test]
    fn test_httproute_convert_filter_request_mirror() {
        let filters = vec![HTTPRouteFilterCRD::RequestMirror {
            request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                backend_ref: HTTPBackendRef {
                    name: "mirror-svc".to_string(),
                    namespace: Some("mirror-ns".to_string()),
                    port: Some(9090),
                    weight: None,
                    group: None,
                    kind: None,
                    filters: vec![],
                },
                percent: None,
                fraction: None,
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::RequestMirror {
                backend,
                numerator,
                denominator,
            } => {
                assert_eq!(backend.namespace, "mirror-ns");
                assert_eq!(backend.name, "mirror-svc");
                assert_eq!(backend.port, 9090);
                assert_eq!((*numerator, *denominator), (100, 100)); // omitted = mirror all
            }
            _ => panic!("expected RequestMirror"),
        }
    }

    #[test]
    fn test_httproute_convert_filter_request_mirror_defaults() {
        // Test defaults: namespace defaults to route namespace, port defaults to 80
        let filters = vec![HTTPRouteFilterCRD::RequestMirror {
            request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                backend_ref: HTTPBackendRef {
                    name: "mirror-svc".to_string(),
                    namespace: None,
                    port: None,
                    weight: None,
                    group: None,
                    kind: None,
                    filters: vec![],
                },
                percent: None,
                fraction: None,
            },
        }];

        let result = convert_filters(&filters, "my-namespace");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::RequestMirror {
                backend,
                numerator,
                denominator,
            } => {
                assert_eq!(backend.namespace, "my-namespace");
                assert_eq!(backend.name, "mirror-svc");
                assert_eq!(backend.port, 80);
                assert_eq!((*numerator, *denominator), (100, 100));
            }
            _ => panic!("expected RequestMirror"),
        }
    }

    #[test]
    fn test_httproute_convert_filter_request_mirror_with_percent() {
        let filters = vec![HTTPRouteFilterCRD::RequestMirror {
            request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                backend_ref: HTTPBackendRef {
                    name: "mirror-svc".to_string(),
                    namespace: None,
                    port: Some(8080),
                    weight: None,
                    group: None,
                    kind: None,
                    filters: vec![],
                },
                percent: Some(20),
                fraction: None,
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::RequestMirror {
                numerator,
                denominator,
                ..
            } => {
                assert_eq!((*numerator, *denominator), (20, 100));
            }
            _ => panic!("expected RequestMirror"),
        }
    }

    #[test]
    fn test_httproute_convert_filter_request_mirror_with_fraction() {
        use crate::gateway_types::HTTPMirrorFraction;
        let filters = vec![HTTPRouteFilterCRD::RequestMirror {
            request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                backend_ref: HTTPBackendRef {
                    name: "mirror-svc".to_string(),
                    namespace: None,
                    port: Some(8080),
                    weight: None,
                    group: None,
                    kind: None,
                    filters: vec![],
                },
                percent: Some(99), // should be overridden by fraction
                fraction: Some(HTTPMirrorFraction {
                    numerator: 25,
                    denominator: Some(50),
                }),
            },
        }];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 1);
        match &result[0] {
            HTTPFilterState::RequestMirror {
                numerator,
                denominator,
                ..
            } => {
                assert_eq!((*numerator, *denominator), (25, 50));
            }
            _ => panic!("expected RequestMirror"),
        }
    }

    #[test]
    fn test_httproute_convert_filter_request_mirror_distinguishes_omitted_zero_and_subpercent() {
        use crate::gateway_types::HTTPMirrorFraction;
        let mirror_ref = || HTTPBackendRef {
            name: "mirror-svc".to_string(),
            namespace: None,
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        };

        let cases = [
            // Neither percent nor fraction => mirror 100% (100/100)
            (None, None, (100, 100)),
            // Explicit percent: 0 => mirror 0% (0/100)
            (Some(0), None, (0, 100)),
            // Explicit percent: 20 => mirror 20% (20/100)
            (Some(20), None, (20, 100)),
            // Sub-percent fraction: 1/1000 preserved without rounding to 0
            (
                None,
                Some(HTTPMirrorFraction {
                    numerator: 1,
                    denominator: Some(1000),
                }),
                (1, 1000),
            ),
            // Explicit 0/1000 fraction => mirror 0%
            (
                None,
                Some(HTTPMirrorFraction {
                    numerator: 0,
                    denominator: Some(1000),
                }),
                (0, 1000),
            ),
            // Fraction without denominator defaults denominator to 100
            (
                None,
                Some(HTTPMirrorFraction {
                    numerator: 7,
                    denominator: None,
                }),
                (7, 100),
            ),
            // Malformed zero denominator => mirror 0% (0/1)
            (
                None,
                Some(HTTPMirrorFraction {
                    numerator: 5,
                    denominator: Some(0),
                }),
                (0, 1),
            ),
        ];

        for (percent, fraction, expected) in cases {
            let filters = vec![HTTPRouteFilterCRD::RequestMirror {
                request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                    backend_ref: mirror_ref(),
                    percent,
                    fraction,
                },
            }];
            let result = convert_filters(&filters, "default");
            assert_eq!(result.len(), 1);
            match &result[0] {
                HTTPFilterState::RequestMirror {
                    numerator,
                    denominator,
                    ..
                } => {
                    assert_eq!((*numerator, *denominator), expected);
                }
                _ => panic!("expected RequestMirror"),
            }
        }
    }

    #[test]
    fn test_httproute_convert_filter_multiple_mirrors() {
        let filters = vec![
            HTTPRouteFilterCRD::RequestMirror {
                request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                    backend_ref: HTTPBackendRef {
                        name: "mirror-v2".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    },
                    percent: None,
                    fraction: None,
                },
            },
            HTTPRouteFilterCRD::RequestMirror {
                request_mirror: crate::gateway_types::HTTPRequestMirrorFilterCRD {
                    backend_ref: HTTPBackendRef {
                        name: "mirror-v3".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    },
                    percent: None,
                    fraction: None,
                },
            },
        ];

        let result = convert_filters(&filters, "default");
        assert_eq!(result.len(), 2);
        let mut mirror_names: Vec<&str> = result
            .iter()
            .filter_map(|f| match f {
                HTTPFilterState::RequestMirror {
                    backend,
                    numerator,
                    denominator,
                } => {
                    assert_eq!((*numerator, *denominator), (100, 100));
                    Some(backend.name.as_str())
                }
                _ => None,
            })
            .collect();
        mirror_names.sort();
        assert_eq!(mirror_names, vec!["mirror-v2", "mirror-v3"]);
    }

    // --- Phase 8: RegularExpression match tests ---

    #[test]
    fn test_httproute_convert_matches_regex_path() {
        let matches = vec![HTTPRouteMatchCRD {
            path: Some(HTTPPathMatchCRD {
                match_type: Some("RegularExpression".to_string()),
                value: Some("^/api/v[0-9]+".to_string()),
            }),
            headers: vec![],
            method: None,
            query_params: vec![],
        }];

        let (result, has_invalid) = convert_matches(&matches);
        assert!(!has_invalid, "valid regex should not flag as invalid");
        assert_eq!(result.len(), 1);
        let (path_val, match_type) = result[0].path.as_ref().unwrap();
        assert_eq!(path_val, "^/api/v[0-9]+");
        assert_eq!(match_type, "RegularExpression");
    }

    #[test]
    fn test_httproute_convert_matches_regex_header() {
        let matches = vec![HTTPRouteMatchCRD {
            path: None,
            headers: vec![HTTPHeaderMatchCRD {
                name: "X-Version".to_string(),
                value: "v[0-9]+".to_string(),
                match_type: Some("RegularExpression".to_string()),
            }],
            method: None,
            query_params: vec![],
        }];

        let (result, has_invalid) = convert_matches(&matches);
        assert!(
            !has_invalid,
            "valid regex header should not flag as invalid"
        );
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].headers.len(), 1);
        assert_eq!(result[0].headers[0].0, "X-Version");
        assert_eq!(result[0].headers[0].1, "v[0-9]+");
        assert_eq!(result[0].headers[0].2, "RegularExpression");
    }

    // --- Phase 8: Timeout tests ---

    #[test]
    fn test_parse_gateway_duration_seconds() {
        assert_eq!(parse_gateway_duration("10s"), Some(10_000));
        assert_eq!(parse_gateway_duration("1s"), Some(1_000));
        assert_eq!(parse_gateway_duration("0s"), Some(0));
    }

    #[test]
    fn test_parse_gateway_duration_milliseconds() {
        assert_eq!(parse_gateway_duration("500ms"), Some(500));
        assert_eq!(parse_gateway_duration("1ms"), Some(1));
    }

    #[test]
    fn test_parse_gateway_duration_minutes() {
        assert_eq!(parse_gateway_duration("1m"), Some(60_000));
        assert_eq!(parse_gateway_duration("5m"), Some(300_000));
    }

    #[test]
    fn test_parse_gateway_duration_hours() {
        assert_eq!(parse_gateway_duration("1h"), Some(3_600_000));
    }

    #[test]
    fn test_parse_gateway_duration_invalid() {
        assert_eq!(parse_gateway_duration("invalid"), None);
        assert_eq!(parse_gateway_duration(""), None);
        assert_eq!(parse_gateway_duration("10x"), None);
        for invalid in [
            "10",
            "1m30",
            "s",
            "1.5s",
            "-1s",
            "1m 30s",
            "99999999999999999999h",
        ] {
            assert_eq!(parse_gateway_duration(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn test_parse_gateway_duration_with_several_units() {
        for (duration, milliseconds) in [
            ("1m30s", 90_000),
            ("1s500ms", 1_500),
            ("1h2m3s4ms", 3_723_004),
            ("10s30m1h", 5_410_000),
            ("1m1ms", 60_001),
        ] {
            assert_eq!(
                parse_gateway_duration(duration),
                Some(milliseconds),
                "{duration}"
            );
        }
    }

    #[tokio::test]
    async fn test_httproute_reconcile_with_timeouts() {
        use crate::gateway_types::HTTPRouteTimeouts;
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "my-gw",
            "default",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("timeout-route".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    group: None,
                    kind: None,
                    name: "my-gw".to_string(),
                    namespace: None,
                    section_name: None,
                    port: None,
                }],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "svc".to_string(),
                        namespace: None,
                        port: Some(80),
                        weight: Some(1),
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: Some(HTTPRouteTimeouts {
                        request: Some("10s".to_string()),
                        backend_request: Some("5s".to_string()),
                    }),
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "default".to_string(),
            name: "timeout-route".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        let rule = &entry.rules[0];
        assert_eq!(rule.request_timeout_ms, Some(10_000));
        assert_eq!(rule.backend_request_timeout_ms, Some(5_000));
        assert!(rule.retry.is_none());
    }

    #[tokio::test]
    async fn test_httproute_rule_retry_is_stored_with_default_attempts() {
        // httproute-retry.yaml: codes [500] attempts 3; codes [500,502,503,504] attempts 2.
        use crate::gateway_types::{HTTPPathMatchCRD, HTTPRouteMatchCRD, HTTPRouteRetry};
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "default",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);
        let rule = |path: &str, retry: HTTPRouteRetry| HTTPRouteRule {
            matches: vec![HTTPRouteMatchCRD {
                path: Some(HTTPPathMatchCRD {
                    match_type: Some("PathPrefix".into()),
                    value: Some(path.into()),
                }),
                ..Default::default()
            }],
            backend_refs: vec![HTTPBackendRef {
                name: "infra-backend-v3".into(),
                port: Some(8080),
                ..Default::default()
            }],
            retry: Some(retry),
            ..Default::default()
        };
        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("retries".to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "same-namespace".to_string(),
                    ..Default::default()
                }],
                hostnames: vec![],
                rules: vec![
                    rule(
                        "/retry/code-500-attempts-3",
                        HTTPRouteRetry {
                            codes: vec![500],
                            attempts: Some(3),
                            backoff: None,
                        },
                    ),
                    rule(
                        "/retry/code-all-attempts-2",
                        HTTPRouteRetry {
                            codes: vec![500, 502, 503, 504],
                            attempts: Some(2),
                            backoff: None,
                        },
                    ),
                    rule(
                        "/retry/default-attempts",
                        HTTPRouteRetry {
                            codes: vec![503],
                            attempts: None,
                            backoff: Some("100ms".into()),
                        },
                    ),
                ],
            },
            status: None,
        });
        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });
        reconcile_http_route(route, ctx).await.unwrap();

        let stored = store
            .http_routes
            .get(&NamespacedName {
                namespace: "default".into(),
                name: "retries".into(),
            })
            .unwrap();
        assert_eq!(
            stored.rules[0].retry,
            Some(RouteRetryState {
                codes: vec![500],
                attempts: 3,
                backoff_ms: None,
            })
        );
        assert_eq!(
            stored.rules[1].retry,
            Some(RouteRetryState {
                codes: vec![500, 502, 503, 504],
                attempts: 2,
                backoff_ms: None,
            })
        );
        assert_eq!(
            stored.rules[2].retry,
            Some(RouteRetryState {
                codes: vec![503],
                attempts: 1,
                backoff_ms: Some(100),
            }),
            "attempts defaults to 1"
        );
    }

    // =========================================================================
    // Conformance-mirror tests: Gateway API controller status behavior
    // =========================================================================
    //
    // Each test below mirrors a specific Gateway API conformance test for
    // HTTPRoute status/validation behavior. The expected conditions (type,
    // status, reason) are taken directly from the upstream Go test files.

    // --- 1. HTTPRouteInvalidBackendRefUnknownKind ---
    // Conformance: route with backendRef group=unknownkind.example.com, kind=NonExistent
    // Expected: Accepted=True, ResolvedRefs=False with reason=InvalidKind

    #[test]
    fn test_conformance_invalid_backend_ref_unknown_kind_resolve() {
        let store = ConfigStore::new();
        // Add endpoints so same-ns Service would resolve (but the ref has wrong kind)
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-infra".to_string(),
                name: "infra-backend-v1".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let refs = vec![HTTPBackendRef {
            name: "infra-backend-v1".to_string(),
            namespace: None,
            port: Some(8080),
            weight: None,
            group: Some("unknownkind.example.com".to_string()),
            kind: Some("NonExistent".to_string()),
            filters: vec![],
        }];

        let (_backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(!resolved, "unknown kind should not resolve");
        assert_eq!(
            reason, "InvalidKind",
            "reason must be InvalidKind per conformance"
        );
    }

    #[tokio::test]
    async fn test_conformance_invalid_backend_ref_unknown_kind_full() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("invalid-backend-ref-unknown-kind".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "infra-backend-v1".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: None,
                        group: Some("unknownkind.example.com".to_string()),
                        kind: Some("NonExistent".to_string()),
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "invalid-backend-ref-unknown-kind".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        // Conformance: Route must be Accepted
        assert!(
            entry.parent_refs[0].accepted,
            "route should be accepted by parent Gateway"
        );
        // Conformance: ResolvedRefs=False, Reason=InvalidKind
        assert!(
            !entry.parent_refs[0].resolved_refs,
            "unknown kind backend should set resolved_refs = false"
        );
    }

    // --- 2. HTTPRouteInvalidNonExistentBackendRef ---
    // Conformance: route referencing Service "nonexistent" that doesn't exist
    // Expected: Accepted=True, ResolvedRefs=False, Reason=BackendNotFound

    #[test]
    fn test_conformance_invalid_nonexistent_backend_ref_resolve() {
        let store = ConfigStore::new();
        // Do NOT add any endpoints for "nonexistent"

        let refs = vec![HTTPBackendRef {
            name: "nonexistent".to_string(),
            namespace: Some("gateway-conformance-infra".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(!resolved, "nonexistent service should not resolve");
        assert_eq!(
            reason, "BackendNotFound",
            "reason must be BackendNotFound per conformance"
        );
        // The backend is still added to the list (with no endpoints)
        assert_eq!(backends.len(), 1, "backend ref should still be in list");
        assert_eq!(backends[0].name, "nonexistent");
    }

    // --- HTTPRouteServiceTypes ---
    // Conformance: services exist (in service_port_map) but may not have
    // endpoints yet. ResolvedRefs should be True because the Service exists.

    #[test]
    fn test_service_exists_in_port_map_resolves_refs() {
        let store = ConfigStore::new();
        // Service exists in service_port_map (Service reconciler ran) but has
        // no endpoints yet (EndpointSlice reconciler hasn't run or slices are
        // pending manual patching, as in the ServiceTypes conformance test).
        store.service_port_map.insert(
            ServiceKey {
                namespace: "gateway-conformance-infra".to_string(),
                name: "manual-endpointslices".to_string(),
                port: 8080,
            },
            3000,
        );

        let refs = vec![HTTPBackendRef {
            name: "manual-endpointslices".to_string(),
            namespace: Some("gateway-conformance-infra".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(
            resolved,
            "service in service_port_map should resolve even without endpoints"
        );
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].name, "manual-endpointslices");
    }

    #[test]
    fn test_headless_service_with_endpoints_resolves_refs() {
        let store = ConfigStore::new();
        // Headless service with endpoints (selector-based, auto-populated)
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-infra".to_string(),
                name: "headless".to_string(),
                port: 3000,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 3000,
            }],
        );

        let refs = vec![HTTPBackendRef {
            name: "headless".to_string(),
            namespace: Some("gateway-conformance-infra".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(resolved, "headless service with endpoints should resolve");
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(backends.len(), 1);
    }

    #[tokio::test]
    async fn test_conformance_invalid_nonexistent_backend_ref_full() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("invalid-nonexistent-backend-ref".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "nonexistent".to_string(),
                        namespace: Some("gateway-conformance-infra".to_string()),
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "invalid-nonexistent-backend-ref".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        assert!(entry.parent_refs[0].accepted, "route should be accepted");
        assert!(
            !entry.parent_refs[0].resolved_refs,
            "nonexistent backend should set resolved_refs = false"
        );
    }

    // --- 3. HTTPRouteInvalidCrossNamespaceBackendRef ---
    // Conformance: cross-namespace backend ref without ReferenceGrant
    // Expected: Accepted=True, ResolvedRefs=False, Reason=RefNotPermitted

    #[test]
    fn test_conformance_invalid_cross_namespace_backend_ref_resolve() {
        let store = ConfigStore::new();
        // No ReferenceGrant from gateway-conformance-infra -> gateway-conformance-web-backend

        let refs = vec![HTTPBackendRef {
            name: "web-backend".to_string(),
            namespace: Some("gateway-conformance-web-backend".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(
            !resolved,
            "cross-namespace without grant should not resolve"
        );
        assert_eq!(
            reason, "RefNotPermitted",
            "reason must be RefNotPermitted per conformance"
        );
        assert_eq!(
            backends.len(),
            1,
            "an invalid ref keeps its share of traffic"
        );
        assert!(backends[0].name.is_empty());
    }

    #[tokio::test]
    async fn test_conformance_invalid_cross_namespace_backend_ref_full() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("invalid-cross-namespace-backend-ref".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "web-backend".to_string(),
                        namespace: Some("gateway-conformance-web-backend".to_string()),
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "invalid-cross-namespace-backend-ref".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        assert!(entry.parent_refs[0].accepted, "route should be accepted");
        assert!(
            !entry.parent_refs[0].resolved_refs,
            "cross-namespace without grant should set resolved_refs = false"
        );
    }

    // --- 4. HTTPRouteInvalidCrossNamespaceParentRef ---
    // Conformance: route in gateway-conformance-web-backend, Gateway in
    // gateway-conformance-infra with listener allowedRoutes.namespaces.from=Same
    // Expected: Accepted=False, Reason=NotAllowedByListeners, ResolvedRefs=True

    #[test]
    fn test_conformance_invalid_cross_namespace_parent_ref_bind() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        // Route is in a DIFFERENT namespace than the Gateway
        let refs = vec![ParentReference {
            group: None,
            kind: None,
            name: "same-namespace".to_string(),
            namespace: Some("gateway-conformance-infra".to_string()),
            section_name: None,
            port: None,
        }];
        let result = bind_to_parents(
            RouteKind::Http,
            &refs,
            "gateway-conformance-web-backend",
            None,
            &[],
            &store,
        );

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "cross-namespace route should not be accepted when listener allows Same only"
        );
        assert_eq!(
            result[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners"),
            "reason must be NotAllowedByListeners per conformance"
        );
        // ResolvedRefs should be true (parent binding is separate from backend resolution)
        assert!(
            result[0].resolved_refs,
            "resolved_refs should be true initially (updated per-rule later)"
        );
    }

    // --- 5. HTTPRouteInvalidParentRefNotMatchingSectionName ---
    // Conformance: sectionName="http1" doesn't match any listener
    // Expected: Accepted=False, Reason=NoMatchingParent
    //
    // NOTE: Our current code returns "NotAllowedByListeners" for sectionName
    // mismatch. The conformance test expects "NoMatchingParent". This test
    // validates the conformance-correct behavior.

    #[test]
    fn test_conformance_invalid_parentref_not_matching_section_name() {
        let store = ConfigStore::new();
        // Gateway with listener named "http" (not "http1")
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![ParentReference {
            group: None,
            kind: None,
            name: "same-namespace".to_string(),
            namespace: Some("gateway-conformance-infra".to_string()),
            section_name: Some("http1".to_string()), // doesn't match "http"
            port: None,
        }];
        let result = bind_to_parents(
            RouteKind::Http,
            &refs,
            "gateway-conformance-infra",
            None,
            &[],
            &store,
        );

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "sectionName not matching any listener should not be accepted"
        );
        // Conformance expects NoMatchingParent for sectionName mismatch
        let reason = result[0].reject_reason.as_deref().unwrap_or("");
        assert_eq!(
            reason, "NoMatchingParent",
            "reason must be NoMatchingParent per conformance (got '{}')",
            reason
        );
    }

    // --- 6. HTTPRouteInvalidParentRefNotMatchingListenerPort ---
    // Conformance: parentRef with port=81, Gateway listener is port=80
    // Expected: Accepted=False, Reason=NoMatchingParent

    #[test]
    fn test_conformance_invalid_parentref_not_matching_listener_port() {
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        // parentRef specifies port=81, but listener is on port=80
        let refs = vec![make_parent_ref_with_port(
            "same-namespace",
            Some("gateway-conformance-infra"),
            None,
            Some(81),
        )];
        let result = bind_to_parents(
            RouteKind::Http,
            &refs,
            "gateway-conformance-infra",
            None,
            &[],
            &store,
        );

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "port 81 should not match listener on port 80"
        );
        let reason = result[0].reject_reason.as_deref().unwrap_or("");
        assert_eq!(
            reason, "NoMatchingParent",
            "reason must be NoMatchingParent per conformance (got '{}')",
            reason
        );
    }

    // --- 7. HTTPRouteDisallowedKind (regression coverage) ---
    // Conformance: Gateway with TLS listener only; HTTPRoute cannot bind
    // Expected: Accepted=False, Reason=NotAllowedByListeners, ResolvedRefs=True

    #[test]
    fn test_conformance_disallowed_kind_tls_listener() {
        let store = ConfigStore::new();
        // Gateway only has a TLS listener (protocol != HTTP/HTTPS)
        let (key, gw) = make_gateway(
            "tlsroutes-only",
            "gateway-conformance-infra",
            vec![make_listener("tls", 443, "TLS", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![ParentReference {
            group: None,
            kind: None,
            name: "tlsroutes-only".to_string(),
            namespace: Some("gateway-conformance-infra".to_string()),
            section_name: None,
            port: None,
        }];
        let result = bind_to_parents(
            RouteKind::Http,
            &refs,
            "gateway-conformance-infra",
            None,
            &[],
            &store,
        );

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "HTTPRoute should not bind to TLS-only listener"
        );
        assert_eq!(
            result[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners"),
            "reason must be NotAllowedByListeners per conformance"
        );
        assert!(
            result[0].resolved_refs,
            "resolved_refs should be true for a disallowed kind (refs not evaluated)"
        );
    }

    #[tokio::test]
    async fn test_conformance_disallowed_kind_full() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "tlsroutes-only",
            "gateway-conformance-infra",
            vec![make_listener("tls", 443, "TLS", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("disallowed-kind".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    group: None,
                    kind: None,
                    name: "tlsroutes-only".to_string(),
                    namespace: Some("gateway-conformance-infra".to_string()),
                    section_name: None,
                    port: None,
                }],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "infra-backend-v1".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "disallowed-kind".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");
        assert!(!entry.parent_refs[0].accepted, "should not be accepted");
        assert_eq!(
            entry.parent_refs[0].reject_reason.as_deref(),
            Some("NotAllowedByListeners"),
        );
    }

    // --- 8. HTTPRouteObservedGenerationBump (regression coverage) ---
    // Conformance: after updating a route, observedGeneration should match
    // the new generation.

    #[tokio::test]
    async fn test_conformance_observed_generation_bump() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-infra".to_string(),
                name: "infra-backend-v1".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        // First reconcile at generation 1
        let route_gen1 = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("observed-generation-bump".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "infra-backend-v1".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let _ = reconcile_http_route(route_gen1, ctx.clone()).await;

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "observed-generation-bump".to_string(),
        };
        {
            let entry = store.http_routes.get(&route_key).expect("route stored");
            assert_eq!(entry.generation, 1);
        }

        // Second reconcile at generation 2 (simulates spec update)
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-infra".to_string(),
                name: "infra-backend-v2".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.2".to_string(),
                port: 8080,
            }],
        );

        let route_gen2 = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("observed-generation-bump".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(2),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                hostnames: vec![],
                rules: vec![HTTPRouteRule {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![HTTPBackendRef {
                        name: "infra-backend-v2".to_string(),
                        namespace: None,
                        port: Some(8080),
                        weight: None,
                        group: None,
                        kind: None,
                        filters: vec![],
                    }],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });

        let _ = reconcile_http_route(route_gen2, ctx).await;

        let entry = store.http_routes.get(&route_key).expect("route stored");
        assert_eq!(
            entry.generation, 2,
            "generation should be bumped to 2 after update"
        );
        assert!(
            entry.parent_refs[0].accepted,
            "route should still be accepted"
        );
        assert!(
            entry.parent_refs[0].resolved_refs,
            "resolved refs should be true"
        );
    }

    // --- 9. HTTPRouteReferenceGrant ---
    // Conformance: cross-namespace backend WITH ReferenceGrant -> works.
    // After removing ReferenceGrant -> ResolvedRefs=False

    #[test]
    fn test_conformance_reference_grant_allows_cross_namespace() {
        let store = ConfigStore::new();
        // Add the ReferenceGrant
        let grant_key = NamespacedName {
            namespace: "gateway-conformance-web-backend".to_string(),
            name: "reference-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "gateway-conformance-web-backend".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "gateway-conformance-infra".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("web-backend".to_string()),
                }],
            },
        );
        // Add endpoints for the cross-namespace service
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-web-backend".to_string(),
                name: "web-backend".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let refs = vec![HTTPBackendRef {
            name: "web-backend".to_string(),
            namespace: Some("gateway-conformance-web-backend".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(resolved, "cross-namespace with grant should resolve");
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].namespace, "gateway-conformance-web-backend");
        assert_eq!(backends[0].name, "web-backend");
    }

    #[test]
    fn test_conformance_reference_grant_removed_fails() {
        let store = ConfigStore::new();
        // NO ReferenceGrant in store (simulates deletion)
        // Endpoints exist but grant is missing
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-web-backend".to_string(),
                name: "web-backend".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let refs = vec![HTTPBackendRef {
            name: "web-backend".to_string(),
            namespace: Some("gateway-conformance-web-backend".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (_backends, resolved, reason) =
            resolve_backend_refs(&refs, "gateway-conformance-infra", &store);
        assert!(
            !resolved,
            "after removing ReferenceGrant, cross-namespace should not resolve"
        );
        assert_eq!(
            reason, "RefNotPermitted",
            "reason should be RefNotPermitted without grant"
        );
    }

    #[tokio::test]
    async fn test_conformance_reference_grant_full_lifecycle() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        // Add ReferenceGrant and endpoints
        let grant_key = NamespacedName {
            namespace: "gateway-conformance-web-backend".to_string(),
            name: "reference-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key.clone(),
            ReferenceGrantState {
                namespace: "gateway-conformance-web-backend".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "gateway-conformance-infra".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("web-backend".to_string()),
                }],
            },
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-web-backend".to_string(),
                name: "web-backend".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let make_route = || {
            Arc::new(HTTPRoute {
                metadata: ObjectMeta {
                    name: Some("reference-grant".to_string()),
                    namespace: Some("gateway-conformance-infra".to_string()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: crate::gateway_types::HTTPRouteSpec {
                    parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                    hostnames: vec![],
                    rules: vec![HTTPRouteRule {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: vec![HTTPBackendRef {
                            name: "web-backend".to_string(),
                            namespace: Some("gateway-conformance-web-backend".to_string()),
                            port: Some(8080),
                            weight: None,
                            group: None,
                            kind: None,
                            filters: vec![],
                        }],
                        timeouts: None,
                        retry: None,
                    }],
                },
                status: None,
            })
        };

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        // Phase 1: With ReferenceGrant present, everything should resolve
        let _ = reconcile_http_route(make_route(), ctx.clone()).await;

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "reference-grant".to_string(),
        };
        {
            let entry = store.http_routes.get(&route_key).expect("route stored");
            assert!(entry.parent_refs[0].accepted, "should be accepted");
            assert!(
                entry.parent_refs[0].resolved_refs,
                "with ReferenceGrant, resolved_refs should be true"
            );
        }

        // Phase 2: Remove the ReferenceGrant, re-reconcile
        store.reference_grants.remove(&grant_key);

        let _ = reconcile_http_route(make_route(), ctx).await;

        {
            let entry = store.http_routes.get(&route_key).expect("route stored");
            assert!(entry.parent_refs[0].accepted, "should still be accepted");
            assert!(
                !entry.parent_refs[0].resolved_refs,
                "after removing ReferenceGrant, resolved_refs should be false"
            );
        }
    }

    // --- 10. HTTPRoutePartiallyInvalidViaInvalidReferenceGrant ---
    // Conformance: ReferenceGrant allows "app-backend-v1" but NOT "app-backend-v2"
    // Route has two rules: one referencing v2 (not granted), one referencing v1 (granted)
    // Expected: Accepted=True, ResolvedRefs=False, Reason=RefNotPermitted

    #[test]
    fn test_conformance_partially_invalid_reference_grant_resolve() {
        let store = ConfigStore::new();

        // ReferenceGrant only allows app-backend-v1, NOT app-backend-v2
        let grant_key = NamespacedName {
            namespace: "gateway-conformance-app-backend".to_string(),
            name: "invalid-reference-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "gateway-conformance-app-backend".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "gateway-conformance-infra".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("app-backend-v1".to_string()),
                }],
            },
        );

        // Add endpoints for both services
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-app-backend".to_string(),
                name: "app-backend-v1".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-app-backend".to_string(),
                name: "app-backend-v2".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.2".to_string(),
                port: 8080,
            }],
        );

        // Rule 1: references app-backend-v2 (NOT granted)
        let refs_v2 = vec![HTTPBackendRef {
            name: "app-backend-v2".to_string(),
            namespace: Some("gateway-conformance-app-backend".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];
        let (_backends_v2, resolved_v2, reason_v2) =
            resolve_backend_refs(&refs_v2, "gateway-conformance-infra", &store);
        assert!(
            !resolved_v2,
            "app-backend-v2 should not resolve (no grant for it)"
        );
        assert_eq!(reason_v2, "RefNotPermitted");

        // Rule 2: references app-backend-v1 (IS granted)
        let refs_v1 = vec![HTTPBackendRef {
            name: "app-backend-v1".to_string(),
            namespace: Some("gateway-conformance-app-backend".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];
        let (backends_v1, resolved_v1, reason_v1) =
            resolve_backend_refs(&refs_v1, "gateway-conformance-infra", &store);
        assert!(resolved_v1, "app-backend-v1 should resolve (grant exists)");
        assert_eq!(reason_v1, "ResolvedRefs");
        assert_eq!(backends_v1.len(), 1);
    }

    #[tokio::test]
    async fn test_conformance_partially_invalid_reference_grant_full() {
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        // ReferenceGrant only allows app-backend-v1
        let grant_key = NamespacedName {
            namespace: "gateway-conformance-app-backend".to_string(),
            name: "invalid-reference-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "gateway-conformance-app-backend".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "gateway-conformance-infra".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("app-backend-v1".to_string()),
                }],
            },
        );

        // Endpoints for both
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-app-backend".to_string(),
                name: "app-backend-v1".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "gateway-conformance-app-backend".to_string(),
                name: "app-backend-v2".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.2".to_string(),
                port: 8080,
            }],
        );

        let route = Arc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("invalid-reference-grant".to_string()),
                namespace: Some("gateway-conformance-infra".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![make_parent_ref("same-namespace", None, None)],
                hostnames: vec![],
                rules: vec![
                    // Rule 1: /v2 -> app-backend-v2 (NOT granted)
                    HTTPRouteRule {
                        matches: vec![HTTPRouteMatchCRD {
                            path: Some(HTTPPathMatchCRD {
                                match_type: Some("PathPrefix".to_string()),
                                value: Some("/v2".to_string()),
                            }),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![HTTPBackendRef {
                            name: "app-backend-v2".to_string(),
                            namespace: Some("gateway-conformance-app-backend".to_string()),
                            port: Some(8080),
                            weight: None,
                            group: None,
                            kind: None,
                            filters: vec![],
                        }],
                        timeouts: None,
                        retry: None,
                    },
                    // Rule 2: / -> app-backend-v1 (IS granted)
                    HTTPRouteRule {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: vec![HTTPBackendRef {
                            name: "app-backend-v1".to_string(),
                            namespace: Some("gateway-conformance-app-backend".to_string()),
                            port: Some(8080),
                            weight: None,
                            group: None,
                            kind: None,
                            filters: vec![],
                        }],
                        timeouts: None,
                        retry: None,
                    },
                ],
            },
            status: None,
        });

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });

        let result = reconcile_http_route(route, ctx).await;
        assert!(result.is_ok());

        let route_key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "invalid-reference-grant".to_string(),
        };
        let entry = store
            .http_routes
            .get(&route_key)
            .expect("route should be stored");

        // Route should be Accepted (parent binding is valid)
        assert!(entry.parent_refs[0].accepted, "route should be accepted");
        // ResolvedRefs should be False because rule 1 has an ungrant'd backend
        assert!(
            !entry.parent_refs[0].resolved_refs,
            "partially invalid route should have resolved_refs = false"
        );

        // Both rules should still be present in the state
        assert_eq!(entry.rules.len(), 2, "both rules should be stored");
    }

    // --- Additional edge case tests for completeness ---

    #[test]
    fn test_conformance_backend_ref_invalid_kind_keeps_placeholder() {
        // A backend with an invalid kind is stored as a placeholder without a target.
        let store = ConfigStore::new();
        let refs = vec![HTTPBackendRef {
            name: "some-backend".to_string(),
            namespace: None,
            port: Some(8080),
            weight: None,
            group: Some("custom.io".to_string()),
            kind: Some("CustomResource".to_string()),
            filters: vec![],
        }];

        let (backends, resolved, reason) = resolve_backend_refs(&refs, "default", &store);
        assert!(!resolved);
        assert_eq!(reason, "InvalidKind");
        assert_eq!(
            backends.len(),
            1,
            "an invalid ref keeps its share of traffic"
        );
        assert!(backends[0].name.is_empty());
    }

    #[test]
    fn test_conformance_mixed_valid_invalid_backend_refs() {
        // One valid backend + one invalid kind backend
        let store = ConfigStore::new();
        store.endpoints.insert(
            ServiceKey {
                namespace: "default".to_string(),
                name: "valid-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let refs = vec![
            HTTPBackendRef {
                name: "valid-svc".to_string(),
                namespace: None,
                port: Some(8080),
                weight: Some(1),
                group: None,
                kind: None,
                filters: vec![],
            },
            HTTPBackendRef {
                name: "invalid-backend".to_string(),
                namespace: None,
                port: Some(8080),
                weight: Some(1),
                group: Some("custom.io".to_string()),
                kind: Some("NotAService".to_string()),
                filters: vec![],
            },
        ];

        let (backends, resolved, reason) = resolve_backend_refs(&refs, "default", &store);
        assert!(!resolved, "having any invalid backend means not resolved");
        assert_eq!(reason, "InvalidKind");
        // The invalid backend keeps its half of the traffic.
        assert_eq!(backends.len(), 2);
        assert_eq!(backends[0].name, "valid-svc");
        assert_eq!(backends[1], BackendRefState::invalid(1));
    }

    #[test]
    fn test_conformance_reference_grant_with_specific_name_rejects_other() {
        // Grant allows "app-backend-v1" specifically; "app-backend-v2" should fail
        let store = ConfigStore::new();
        let grant_key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "specific-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "route-ns".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: Some("allowed-svc".to_string()),
                }],
            },
        );

        // Try to reference a different service name
        let refs = vec![HTTPBackendRef {
            name: "disallowed-svc".to_string(),
            namespace: Some("backend-ns".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (_backends, resolved, reason) = resolve_backend_refs(&refs, "route-ns", &store);
        assert!(!resolved);
        assert_eq!(
            reason, "RefNotPermitted",
            "grant for specific name should reject other names"
        );
    }

    #[test]
    fn test_conformance_reference_grant_wildcard_name_allows_any() {
        // Grant with name=None allows any Service in the target namespace
        let store = ConfigStore::new();
        let grant_key = NamespacedName {
            namespace: "backend-ns".to_string(),
            name: "wildcard-grant".to_string(),
        };
        store.reference_grants.insert(
            grant_key,
            ReferenceGrantState {
                namespace: "backend-ns".to_string(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "route-ns".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "".to_string(),
                    kind: "Service".to_string(),
                    name: None, // wildcard: any service name
                }],
            },
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "backend-ns".to_string(),
                name: "any-svc".to_string(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.1".to_string(),
                port: 8080,
            }],
        );

        let refs = vec![HTTPBackendRef {
            name: "any-svc".to_string(),
            namespace: Some("backend-ns".to_string()),
            port: Some(8080),
            weight: None,
            group: None,
            kind: None,
            filters: vec![],
        }];

        let (backends, resolved, reason) = resolve_backend_refs(&refs, "route-ns", &store);
        assert!(resolved, "wildcard grant should allow any service");
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(backends.len(), 1);
    }

    // --- Issue 1: InvalidParentRefNotMatchingListenerPort ---

    #[test]
    fn test_bind_to_parents_port_mismatch_rejected() {
        // Conformance: HTTPRouteInvalidParentRefNotMatchingListenerPort
        // parentRef specifies port=81 but Gateway listener is on port=80
        // Expected: Accepted=False, Reason=NoMatchingParent
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref_with_port(
            "same-namespace",
            Some("gateway-conformance-infra"),
            None,
            Some(81), // mismatched port
        )];
        let result = bind_to_parents(
            RouteKind::Http,
            &refs,
            "gateway-conformance-infra",
            None,
            &[],
            &store,
        );

        assert_eq!(result.len(), 1);
        assert!(
            !result[0].accepted,
            "parentRef with port=81 should not match listener on port=80"
        );
        assert_eq!(
            result[0].reject_reason.as_deref(),
            Some("NoMatchingParent"),
            "reason must be NoMatchingParent when port doesn't match any listener"
        );
        assert_eq!(result[0].port, Some(81));
    }

    #[test]
    fn test_bind_to_parents_port_match_accepted() {
        // parentRef specifies port=80 which matches the listener
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "same-namespace",
            "gateway-conformance-infra",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref_with_port(
            "same-namespace",
            Some("gateway-conformance-infra"),
            None,
            Some(80), // matching port
        )];
        let result = bind_to_parents(
            RouteKind::Http,
            &refs,
            "gateway-conformance-infra",
            None,
            &[],
            &store,
        );

        assert_eq!(result.len(), 1);
        assert!(
            result[0].accepted,
            "parentRef with port=80 should match listener on port=80"
        );
    }

    #[test]
    fn test_bind_to_parents_port_filters_to_specific_listener() {
        // Gateway has listeners on port 80 (HTTP) and 443 (HTTPS)
        // parentRef specifies port=443, should only bind to HTTPS listener
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "multi-port-gw",
            "default",
            vec![
                make_listener("http", 80, "HTTP", None, "Same"),
                make_listener("https", 443, "HTTPS", None, "Same"),
            ],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref_with_port(
            "multi-port-gw",
            None,
            None,
            Some(443),
        )];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(result[0].accepted);
        assert_eq!(result[0].port, Some(443));
    }

    #[test]
    fn test_bind_to_parents_no_port_matches_all_listeners() {
        // When no port is specified, route should match any compatible listener
        let store = ConfigStore::new();
        let (key, gw) = make_gateway(
            "multi-port-gw",
            "default",
            vec![
                make_listener("http", 80, "HTTP", None, "Same"),
                make_listener("tcp", 9000, "TCP", None, "Same"),
            ],
        );
        store.gateways.insert(key, gw);

        let refs = vec![make_parent_ref_with_port(
            "multi-port-gw",
            None,
            None,
            None, // no port filter
        )];
        let result = bind_to_parents(RouteKind::Http, &refs, "default", None, &[], &store);

        assert_eq!(result.len(), 1);
        assert!(
            result[0].accepted,
            "should match the HTTP listener (protocol match)"
        );
    }

    #[test]
    fn test_resolve_filters_enforces_mirror_reference_grant_and_backend_presence() {
        use crate::gateway_types::HTTPRequestMirrorFilterCRD;

        let store = ConfigStore::new();
        // Register the mirror Service in ns-mirror so only ReferenceGrant gates it.
        store.service_port_map.insert(
            ServiceKey {
                namespace: "ns-mirror".into(),
                name: "mirror-svc".into(),
                port: 8080,
            },
            8080,
        );

        let cross_ns_mirror = vec![HTTPRouteFilterCRD::RequestMirror {
            request_mirror: HTTPRequestMirrorFilterCRD {
                backend_ref: HTTPBackendRef {
                    name: "mirror-svc".into(),
                    namespace: Some("ns-mirror".into()),
                    port: Some(8080),
                    weight: None,
                    group: None,
                    kind: None,
                    filters: vec![],
                },
                percent: Some(100),
                fraction: None,
            },
        }];

        // Without ReferenceGrant: mirror is omitted and ResolvedRefs fails with RefNotPermitted.
        let (filters, resolved, reason) = resolve_filters(&cross_ns_mirror, "ns-app", &store);
        assert!(filters.is_empty(), "unpermitted mirror must be dropped");
        assert!(!resolved);
        assert_eq!(reason, "RefNotPermitted");

        // Add ReferenceGrant permitting ns-app HTTPRoute -> ns-mirror/mirror-svc.
        store.reference_grants.insert(
            NamespacedName {
                namespace: "ns-mirror".into(),
                name: "allow-app-mirror".into(),
            },
            ReferenceGrantState {
                namespace: "ns-mirror".into(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "HTTPRoute".into(),
                    namespace: "ns-app".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("mirror-svc".into()),
                }],
            },
        );

        let (filters, resolved, reason) = resolve_filters(&cross_ns_mirror, "ns-app", &store);
        assert_eq!(filters.len(), 1, "permitted mirror must be compiled");
        assert!(resolved);
        assert_eq!(reason, "ResolvedRefs");

        // Triggers must wake the HTTPRoute when a ReferenceGrant changes in ns-mirror.
        let route_crd = std::sync::Arc::new(HTTPRoute {
            metadata: kube::api::ObjectMeta {
                name: Some("rt".into()),
                namespace: Some("ns-app".into()),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![],
                hostnames: vec![],
                rules: vec![crate::gateway_types::HTTPRouteRule {
                    matches: vec![],
                    filters: cross_ns_mirror,
                    backend_refs: vec![],
                    timeouts: None,
                    retry: None,
                }],
            },
            status: None,
        });
        let woken = crate::triggers::routes_for(
            &crate::store::Event::ReferenceGrant {
                namespace: "ns-mirror".into(),
            },
            &[route_crd],
        );
        assert_eq!(
            woken.len(),
            1,
            "ReferenceGrant change in mirror namespace must trigger HTTPRoute"
        );
    }

    #[test]
    fn test_resolve_backend_refs_parses_url_rewrite_filters() {
        use crate::gateway_types::{HTTPPathModifierCRD, HTTPURLRewriteFilterCRD};

        let store = ConfigStore::new();
        store.service_port_map.insert(
            ServiceKey {
                namespace: "default".into(),
                name: "infra-backend-v1".into(),
                port: 8080,
            },
            8080,
        );

        let backend_refs = vec![
            HTTPBackendRef {
                name: "infra-backend-v1".into(),
                namespace: None,
                port: Some(8080),
                weight: Some(1),
                group: None,
                kind: None,
                filters: vec![HTTPRouteFilterCRD::URLRewrite {
                    url_rewrite: HTTPURLRewriteFilterCRD {
                        hostname: Some("backend.example.com".into()),
                        path: Some(HTTPPathModifierCRD {
                            modifier_type: Some("ReplaceFullPath".into()),
                            replace_full_path: Some("/rewritten-full".into()),
                            replace_prefix_match: None,
                        }),
                    },
                }],
            },
            HTTPBackendRef {
                name: "infra-backend-v1".into(),
                namespace: None,
                port: Some(8080),
                weight: Some(2),
                group: None,
                kind: None,
                filters: vec![HTTPRouteFilterCRD::URLRewrite {
                    url_rewrite: HTTPURLRewriteFilterCRD {
                        hostname: None,
                        path: Some(HTTPPathModifierCRD {
                            modifier_type: Some("ReplacePrefixMatch".into()),
                            replace_full_path: None,
                            replace_prefix_match: Some("/rewritten-prefix".into()),
                        }),
                    },
                }],
            },
        ];

        let (resolved_refs, resolved, reason) =
            resolve_backend_refs(&backend_refs, "default", &store);
        assert!(resolved);
        assert_eq!(reason, "ResolvedRefs");
        assert_eq!(resolved_refs.len(), 2);

        assert_eq!(
            resolved_refs[0].filters,
            vec![HTTPFilterState::URLRewrite {
                hostname: Some("backend.example.com".into()),
                path: Some("/rewritten-full".into()),
                path_type: Some("ReplaceFullPath".into()),
            }]
        );
        assert_eq!(
            resolved_refs[1].filters,
            vec![HTTPFilterState::URLRewrite {
                hostname: None,
                path: Some("/rewritten-prefix".into()),
                path_type: Some("ReplacePrefixMatch".into()),
            }]
        );
    }

    #[tokio::test]
    async fn test_httproute_external_auth_reconcile_and_sentinels() {
        use crate::gateway_types::{
            BackendObjectReference, HTTPExternalAuthFilter, HTTPRouteFilterCRD,
        };
        use crate::store::{ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo, RouteState};
        use kube::api::ObjectMeta;

        let store = Arc::new(ConfigStore::new());
        let (gw_key, gw) = make_gateway(
            "gw",
            "apps",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(gw_key, gw);
        store.service_port_map.insert(
            ServiceKey {
                namespace: "apps".into(),
                name: "app".into(),
                port: 8080,
            },
            8080,
        );

        let mk_ea = |proto: &str, ns: Option<&str>| HTTPExternalAuthFilter {
            protocol: proto.into(),
            backend_ref: BackendObjectReference {
                group: None,
                kind: Some("Service".into()),
                name: "auth-svc".into(),
                namespace: ns.map(str::to_string),
                port: Some(9001),
            },
            grpc: None,
            http: None,
            forward_body: None,
        };

        let mk_route = |name: &str,
                        parent_name: &str,
                        rule_filters: Vec<HTTPRouteFilterCRD>,
                        backend_filters: Vec<HTTPRouteFilterCRD>| {
            Arc::new(HTTPRoute {
                metadata: ObjectMeta {
                    name: Some(name.into()),
                    namespace: Some("apps".into()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: crate::gateway_types::HTTPRouteSpec {
                    parent_refs: vec![ParentReference {
                        group: None,
                        kind: None,
                        name: parent_name.into(),
                        namespace: None,
                        section_name: None,
                        port: None,
                    }],
                    hostnames: vec![],
                    rules: vec![HTTPRouteRule {
                        matches: vec![],
                        filters: rule_filters,
                        backend_refs: vec![HTTPBackendRef {
                            name: "app".into(),
                            namespace: None,
                            port: Some(8080),
                            weight: Some(1),
                            group: None,
                            kind: None,
                            filters: backend_filters,
                        }],
                        timeouts: None,
                        retry: None,
                    }],
                },
                status: None,
            })
        };

        // 1. Cross-ns without ReferenceGrant -> Accepted=True, ResolvedRefs=False/RefNotPermitted, sentinel kept!
        let cross_filter = vec![HTTPRouteFilterCRD::ExternalAuth {
            external_auth: mk_ea("GRPC", Some("auth")),
        }];
        let (filters_ng, resolved_ng, reason_ng, acc_ng) =
            resolve_filters_with_accepted(&cross_filter, "apps", &store);
        assert!(!resolved_ng);
        assert_eq!(reason_ng, "RefNotPermitted");
        assert!(acc_ng.is_none());
        assert!(matches!(
            filters_ng.first(),
            Some(HTTPFilterState::ExternalAuth(ea)) if ea.fail_closed_invalid
        ));

        let ctx = Arc::new(ReconcileContext {
            store: store.clone(),
            client: dummy_client(),
        });
        reconcile_http_route(
            mk_route("rt-ng", "gw", cross_filter.clone(), vec![]),
            ctx.clone(),
        )
        .await
        .unwrap();
        {
            let st_ng = store
                .http_routes
                .get(&NamespacedName {
                    namespace: "apps".into(),
                    name: "rt-ng".into(),
                })
                .unwrap();
            assert!(st_ng.parent_refs[0].accepted);
            assert!(!st_ng.parent_refs[0].resolved_refs);
        }

        // 2. Grant added without Service -> BackendNotFound, referenced_backend kept, valid_backend None
        store.reference_grants.insert(
            NamespacedName {
                namespace: "auth".into(),
                name: "allow-hr".into(),
            },
            ReferenceGrantState {
                namespace: "auth".into(),
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "HTTPRoute".into(),
                    namespace: "apps".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".into(),
                    name: Some("auth-svc".into()),
                }],
            },
        );
        let (filters_bnf, resolved_bnf, reason_bnf, _) =
            resolve_filters_with_accepted(&cross_filter, "apps", &store);
        assert!(!resolved_bnf);
        assert_eq!(reason_bnf, "BackendNotFound");
        match &filters_bnf[0] {
            HTTPFilterState::ExternalAuth(ea) => {
                assert!(ea.fail_closed_invalid);
                assert!(ea.valid_backend().is_none());
                assert_eq!(
                    ea.referenced_backend(),
                    Some(NamespacedName {
                        namespace: "auth".into(),
                        name: "auth-svc".into(),
                    })
                );
            }
            other => panic!("expected ExternalAuth, got {other:?}"),
        }

        // 3. Service added -> valid backend included in RouteState::backends()
        store.service_port_map.insert(
            ServiceKey {
                namespace: "auth".into(),
                name: "auth-svc".into(),
                port: 9001,
            },
            9001,
        );
        reconcile_http_route(mk_route("rt-ok", "gw", cross_filter, vec![]), ctx.clone())
            .await
            .unwrap();
        {
            let st_ok = store
                .http_routes
                .get(&NamespacedName {
                    namespace: "apps".into(),
                    name: "rt-ok".into(),
                })
                .unwrap();
            assert!(st_ok.parent_refs[0].accepted);
            assert!(st_ok.parent_refs[0].resolved_refs);
            assert!(st_ok.backends().contains(&NamespacedName {
                namespace: "auth".into(),
                name: "auth-svc".into(),
            }));
        }

        // 4. Unsupported HTTP protocol -> Accepted=False/UnsupportedValue while keeping ResolvedRefs=True
        let bad_proto = vec![HTTPRouteFilterCRD::ExternalAuth {
            external_auth: mk_ea("HTTP", None),
        }];
        let (_f_bp, resolved_bp, _reason_bp, acc_bp) =
            resolve_filters_with_accepted(&bad_proto, "apps", &store);
        assert!(resolved_bp);
        assert_eq!(acc_bp, Some("UnsupportedValue"));

        reconcile_http_route(
            mk_route("rt-bad", "gw", bad_proto.clone(), vec![]),
            ctx.clone(),
        )
        .await
        .unwrap();
        {
            let st_bad = store
                .http_routes
                .get(&NamespacedName {
                    namespace: "apps".into(),
                    name: "rt-bad".into(),
                })
                .unwrap();
            assert!(!st_bad.parent_refs[0].accepted);
            assert!(st_bad.parent_refs[0].resolved_refs);
            assert_eq!(
                st_bad.parent_refs[0].reject_reason.as_deref(),
                Some("UnsupportedValue")
            );
        }

        // 5. Binding failure reason (NoMatchingParent/NotAllowedByListeners) is NOT overwritten
        let (cross_gw_key, cross_gw) = make_gateway(
            "restrictive",
            "other",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(cross_gw_key, cross_gw);
        let mut unbound = mk_route("rt-unbound", "restrictive", bad_proto, vec![]);
        Arc::make_mut(&mut unbound).spec.parent_refs[0].namespace = Some("other".into());
        reconcile_http_route(unbound, ctx.clone()).await.unwrap();
        {
            let st_unbound = store
                .http_routes
                .get(&NamespacedName {
                    namespace: "apps".into(),
                    name: "rt-unbound".into(),
                })
                .unwrap();
            assert_eq!(
                st_unbound.parent_refs[0].reject_reason.as_deref(),
                Some("NotAllowedByListeners")
            );
        }

        // 6. Per-backend ExternalAuth filter in HTTPBackendRef.filters rejected fail-closed with UnsupportedValue
        reconcile_http_route(
            mk_route(
                "rt-per-backend",
                "gw",
                vec![],
                vec![HTTPRouteFilterCRD::ExternalAuth {
                    external_auth: mk_ea("GRPC", Some("auth")),
                }],
            ),
            ctx,
        )
        .await
        .unwrap();
        let st_pb = store
            .http_routes
            .get(&NamespacedName {
                namespace: "apps".into(),
                name: "rt-per-backend".into(),
            })
            .unwrap();
        assert!(!st_pb.parent_refs[0].accepted);
        assert_eq!(
            st_pb.parent_refs[0].reject_reason.as_deref(),
            Some("UnsupportedValue")
        );
        assert!(matches!(
            st_pb.rules[0].filters.last(),
            Some(HTTPFilterState::ExternalAuth(ea)) if ea.fail_closed_invalid
        ));
    }

    /// Gateway API: requests get an error if a filter of their rule cannot be
    /// resolved. The other rules, and the other backends of a rule, still work.
    #[tokio::test]
    async fn unsupported_filters_fail_closed_and_show_in_the_status() {
        use serde_json::json;

        let extension_ref = json!({
            "type": "ExtensionRef",
            "extensionRef": {"group": "example.com", "kind": "Auth", "name": "x"}
        });
        let unknown = json!({"type": "New", "new": {"field": 1}});
        for (filter, resolved, accepted) in [(extension_ref, false, true), (unknown, true, false)] {
            let store = Arc::new(ConfigStore::new());
            let listener = make_listener("http", 80, "HTTP", None, "Same");
            let (key, gateway) = make_gateway("gw", "apps", vec![listener]);
            store.gateways.insert(key, gateway);
            store.service_port_map.insert(
                crate::store::ServiceKey {
                    namespace: "apps".into(),
                    name: "app".into(),
                    port: 80,
                },
                80,
            );
            let ctx = Arc::new(ReconcileContext {
                store: store.clone(),
                client: dummy_client(),
            });
            let rule = |path: &str, filters: serde_json::Value, backends: serde_json::Value| {
                json!({
                    "matches": [{"path": {"type": "PathPrefix", "value": path}}],
                    "filters": filters,
                    "backendRefs": backends
                })
            };
            let app = json!({"name": "app", "port": 80});
            let filtered = json!({"name": "app", "port": 80, "filters": [filter]});
            let healthy = rule("/healthy", json!([]), json!([app]));
            let on_rule = rule("/rule", json!([filter]), json!([app]));
            let on_backend = rule("/backend", json!([]), json!([filtered, app]));
            for (name, rules) in [
                ("healthy", json!([healthy])),
                ("on-rule", json!([on_rule])),
                ("on-backend", json!([on_backend])),
                ("mixed", json!([healthy, on_rule, on_backend])),
            ] {
                let route = serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": name, "namespace": "apps"},
                    "spec": {
                        "parentRefs": [{"name": "gw"}],
                        "hostnames": [format!("{name}.example.com")],
                        "rules": rules
                    }
                }));
                reconcile_http_route(Arc::new(route.unwrap()), ctx.clone())
                    .await
                    .unwrap();
                let key = NamespacedName {
                    namespace: "apps".into(),
                    name: name.into(),
                };
                let parent = store.http_routes.get(&key).unwrap().parent_refs[0].clone();
                let healthy = name == "healthy";
                assert_eq!(parent.resolved_refs, healthy || resolved, "{name}");
                // One healthy rule is enough for the route to be accepted.
                let has_healthy_rule = healthy || name == "mixed";
                assert_eq!(parent.accepted, has_healthy_rule || accepted, "{name}");
            }

            let config = crate::compiler::compile_config(&store);
            let compiled = |path: &str| {
                let of_mixed = |r: &&minkgw_types::RouteConfig| r.host == "mixed.example.com";
                let mut routes = config.routes.iter().filter(of_mixed);
                routes.find(|r| r.paths[0].path == path).unwrap()
            };
            assert_eq!(compiled("/healthy").service_name, "app");
            assert!(!compiled("/healthy").unresolved_filter);
            assert_eq!(compiled("/rule").service_name, "");
            assert!(compiled("/rule").unresolved_filter);
            let backends = &compiled("/backend").weighted_backends;
            let unresolved: Vec<_> = backends.iter().map(|b| b.unresolved_filter).collect();
            if accepted {
                assert_eq!(unresolved, [true, false]);
            } else {
                assert!(compiled("/backend").unresolved_filter);
            }
            // A route that is not accepted keeps its paths from other routes.
            for name in ["on-rule", "on-backend"] {
                let host = format!("{name}.example.com");
                assert!(config.routes.iter().any(|r| r.host == host), "{name}");
            }
        }
    }

    #[tokio::test]
    async fn test_external_auth_partially_invalid_preserves_healthy_sibling_and_sets_condition() {
        use crate::gateway_types::{
            BackendObjectReference, HTTPAuthConfig, HTTPExternalAuthFilter,
        };
        use kube::api::ObjectMeta;
        use kube::client::Body;
        use std::sync::{Arc as StdArc, Mutex};

        let store = StdArc::new(ConfigStore::new());
        let (gw_key, gw) = make_gateway(
            "gw",
            "apps",
            vec![make_listener("http", 80, "HTTP", None, "Same")],
        );
        store.gateways.insert(gw_key, gw);
        store.service_port_map.insert(
            ServiceKey {
                namespace: "apps".into(),
                name: "app".into(),
                port: 8080,
            },
            8080,
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: "apps".into(),
                name: "app".into(),
                port: 8080,
            },
            vec![minkgw_types::BackendEndpoint {
                address: "10.0.0.10".into(),
                port: 8080,
            }],
        );

        let patched_statuses: StdArc<Mutex<Vec<serde_json::Value>>> =
            StdArc::new(Mutex::new(Vec::new()));
        let captured = StdArc::clone(&patched_statuses);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let captured = StdArc::clone(&captured);
            async move {
                let bytes = req.into_body().collect_bytes().await.unwrap();
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    captured.lock().unwrap().push(val);
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            br#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"r","namespace":"apps"},"spec":{}}"#.to_vec(),
                        ))
                        .unwrap(),
                )
            }
        });
        let client = kube::Client::new(svc, "apps");
        let ctx = StdArc::new(ReconcileContext {
            store: store.clone(),
            client,
        });

        let broken_rule = |path: &str| HTTPRouteRule {
            matches: vec![HTTPRouteMatchCRD {
                path: Some(HTTPPathMatchCRD {
                    match_type: Some("PathPrefix".into()),
                    value: Some(path.into()),
                }),
                headers: vec![],
                method: None,
                query_params: vec![],
            }],
            filters: vec![HTTPRouteFilterCRD::ExternalAuth {
                external_auth: HTTPExternalAuthFilter {
                    protocol: "HTTP".into(),
                    backend_ref: BackendObjectReference {
                        group: None,
                        kind: Some("Service".into()),
                        name: "auth-svc".into(),
                        namespace: None,
                        port: Some(9001),
                    },
                    grpc: None,
                    http: Some(HTTPAuthConfig {
                        path: Some("/check".into()),
                        allowed_headers: vec![],
                        allowed_response_headers: vec![],
                    }),
                    forward_body: None,
                },
            }],
            backend_refs: vec![HTTPBackendRef {
                name: "app".into(),
                namespace: None,
                port: Some(8080),
                weight: Some(1),
                group: None,
                kind: None,
                filters: vec![],
            }],
            timeouts: None,
            retry: None,
        };
        let valid_rule = |path: &str| HTTPRouteRule {
            matches: vec![HTTPRouteMatchCRD {
                path: Some(HTTPPathMatchCRD {
                    match_type: Some("PathPrefix".into()),
                    value: Some(path.into()),
                }),
                headers: vec![],
                method: None,
                query_params: vec![],
            }],
            filters: vec![],
            backend_refs: vec![HTTPBackendRef {
                name: "app".into(),
                namespace: None,
                port: Some(8080),
                weight: Some(1),
                group: None,
                kind: None,
                filters: vec![],
            }],
            timeouts: None,
            retry: None,
        };

        // 1. Mixed route: Rule 0 (/broken) invalid + Rule 1 (/sibling) valid ->
        //    Accepted=True, ResolvedRefs=True, PartiallyInvalid=True(UnsupportedValue),
        //    AND both /broken (fail_closed_invalid) and /sibling (normal forwarding) compile.
        let mixed = StdArc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("rt-mixed".into()),
                namespace: Some("apps".into()),
                generation: Some(7),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    group: None,
                    kind: None,
                    name: "gw".into(),
                    namespace: None,
                    section_name: None,
                    port: None,
                }],
                hostnames: vec!["mixed.example.com".into()],
                rules: vec![broken_rule("/broken"), valid_rule("/sibling")],
            },
            status: None,
        });
        reconcile_http_route(mixed, ctx.clone()).await.unwrap();

        {
            let patches = patched_statuses.lock().unwrap();
            let conds = patches[0]["status"]["parents"][0]["conditions"]
                .as_array()
                .expect("conditions array");
            let find_cond = |ty: &str| {
                conds
                    .iter()
                    .find(|c| c["type"].as_str() == Some(ty))
                    .cloned()
            };
            let acc = find_cond("Accepted").expect("Accepted");
            assert_eq!(acc["status"], "True");
            assert_eq!(acc["reason"], "Accepted");
            assert_eq!(acc["observedGeneration"], 7);

            let res = find_cond("ResolvedRefs").expect("ResolvedRefs");
            assert_eq!(res["status"], "True");

            let pi = find_cond("PartiallyInvalid").expect("PartiallyInvalid condition");
            assert_eq!(pi["status"], "True");
            assert_eq!(pi["reason"], "UnsupportedValue");
            assert_eq!(pi["observedGeneration"], 7);
            let msg = pi["message"].as_str().unwrap();
            assert!(
                msg.starts_with("Dropped Rule") && msg.contains('0'),
                "expected Gateway API 'Dropped Rule' message mentioning rule 0, got: {msg}"
            );
        }

        let cfg = crate::compiler::compile_config(&store);
        assert_eq!(
            cfg.routes.len(),
            2,
            "both /broken and /sibling must compile"
        );
        let broken_rc = cfg
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/broken")
            .expect("/broken compiled");
        assert!(broken_rc.external_auth_filters[0].fail_closed_invalid);
        let sibling_rc = cfg
            .routes
            .iter()
            .find(|r| r.paths[0].path == "/sibling")
            .expect("/sibling compiled");
        assert!(sibling_rc.external_auth_filters.is_empty());
        assert_eq!(sibling_rc.service_name, "app");
        assert_eq!(sibling_rc.port, 8080);

        // 2. Fully invalid route (all rules invalid): Accepted=False/UnsupportedValue, NO PartiallyInvalid.
        let fully_invalid = StdArc::new(HTTPRoute {
            metadata: ObjectMeta {
                name: Some("rt-all-bad".into()),
                namespace: Some("apps".into()),
                generation: Some(2),
                ..Default::default()
            },
            spec: crate::gateway_types::HTTPRouteSpec {
                parent_refs: vec![ParentReference {
                    group: None,
                    kind: None,
                    name: "gw".into(),
                    namespace: None,
                    section_name: None,
                    port: None,
                }],
                hostnames: vec!["allbad.example.com".into()],
                rules: vec![broken_rule("/only-broken")],
            },
            status: None,
        });
        reconcile_http_route(fully_invalid, ctx).await.unwrap();
        let patches = patched_statuses.lock().unwrap();
        let conds_bad = patches[1]["status"]["parents"][0]["conditions"]
            .as_array()
            .expect("conditions array");
        let acc_bad = conds_bad
            .iter()
            .find(|c| c["type"].as_str() == Some("Accepted"))
            .unwrap();
        assert_eq!(acc_bad["status"], "False");
        assert_eq!(acc_bad["reason"], "UnsupportedValue");
        assert!(
            conds_bad
                .iter()
                .all(|c| c["type"].as_str() != Some("PartiallyInvalid")),
            "fully invalid route must NOT emit PartiallyInvalid"
        );
    }

    #[tokio::test]
    async fn http_route_parent_swap_cleanup_no_write_and_cold_cache() {
        use std::sync::{Arc as StdArc, Mutex};

        let store = StdArc::new(ConfigStore::new());
        let (gw_a_key, gw_a) = make_gateway(
            "gw-a",
            "apps",
            vec![make_listener("http", 80, "HTTP", None, "All")],
        );
        let (gw_b_key, gw_b) = make_gateway(
            "gw-b",
            "apps",
            vec![make_listener("http", 80, "HTTP", None, "All")],
        );
        store.gateways.insert(gw_a_key.clone(), gw_a);

        let route_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt-swap", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "gw-a" }, { "name": "gw-b" }],
                "rules": []
            }
        });
        let server_obj = StdArc::new(Mutex::new(route_json));
        let patches = StdArc::new(Mutex::new(Vec::new()));
        let client = crate::test_support::recording_status_patch_client(
            StdArc::clone(&server_obj),
            StdArc::clone(&patches),
        );
        let ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client,
        });

        // 1. Reconcile with gw-a present -> patch 1 names gw-a.
        let r1: HTTPRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(StdArc::new(r1), ctx.clone())
            .await
            .unwrap();
        assert_eq!(patches.lock().unwrap().len(), 1);
        assert_eq!(
            patches.lock().unwrap()[0]["status"]["parents"][0]["parentRef"]["name"],
            "gw-a"
        );

        // Swap store to gw-b only; conditions are identical (#52), must patch again naming gw-b.
        store.gateways.remove(&gw_a_key);
        store.gateways.insert(gw_b_key.clone(), gw_b);
        let r2: HTTPRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(StdArc::new(r2), ctx.clone())
            .await
            .unwrap();
        assert_eq!(
            patches.lock().unwrap().len(),
            2,
            "second reconcile must rewrite status to name gw-b"
        );
        assert_eq!(
            patches.lock().unwrap()[1]["status"]["parents"][0]["parentRef"]["name"],
            "gw-b"
        );

        // 2. Delete gw-b with foreign entry present -> cleans up ours and preserves foreign verbatim.
        store.gateways.remove(&gw_b_key);
        {
            let mut guard = server_obj.lock().unwrap();
            let mut parents = guard["status"]["parents"].as_array().unwrap().clone();
            parents.insert(0, serde_json::json!({
                "parentRef": { "name": "foreign-gw", "namespace": "apps" },
                "controllerName": "foreign.example/ctrl",
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "foreign", "observedGeneration": 1, "lastTransitionTime": "2025-01-01T00:00:00Z"
                }]
            }));
            guard["status"]["parents"] = serde_json::Value::Array(parents);
        }
        let r3: HTTPRoute = serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(StdArc::new(r3), ctx.clone())
            .await
            .unwrap();
        assert_eq!(patches.lock().unwrap().len(), 3);
        let cleaned = patches.lock().unwrap()[2]["status"]["parents"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(cleaned.len(), 1);
        assert_eq!(cleaned[0]["controllerName"], "foreign.example/ctrl");
        assert_eq!(
            cleaned[0]["conditions"][0]["lastTransitionTime"],
            "2025-01-01T00:00:00Z"
        );

        // Sole own entry removed -> writes empty list [].
        let sole_obj = StdArc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt-sole", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-b" }], "rules": [] },
            "status": { "parents": [{
                "parentRef": { "name": "gw-b", "namespace": "apps" },
                "controllerName": crate::reconcilers::CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "ok", "observedGeneration": 1, "lastTransitionTime": "2025-01-02T00:00:00Z"
                }]
            }] }
        })));
        let sole_patches = StdArc::new(Mutex::new(Vec::new()));
        let sole_ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client: crate::test_support::recording_status_patch_client(
                StdArc::clone(&sole_obj),
                StdArc::clone(&sole_patches),
            ),
        });
        let r_sole: HTTPRoute = serde_json::from_value(sole_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(StdArc::new(r_sole), sole_ctx)
            .await
            .unwrap();
        assert_eq!(sole_patches.lock().unwrap().len(), 1);
        assert_eq!(
            sole_patches.lock().unwrap()[0]["status"]["parents"],
            serde_json::json!([])
        );

        // 3. Never reported on (none or foreign-only) -> ZERO API calls.
        let forbid_ctx = StdArc::new(ReconcileContext {
            store: StdArc::clone(&store),
            client: crate::test_support::forbid_api_client(),
        });
        let never_none: HTTPRoute = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt-never", "namespace": "apps", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "foreign-gw" }], "rules": [] }
        }))
        .unwrap();
        reconcile_http_route(StdArc::new(never_none), forbid_ctx.clone())
            .await
            .unwrap();
        let never_foreign: HTTPRoute =
            serde_json::from_value(server_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(StdArc::new(never_foreign), forbid_ctx)
            .await
            .unwrap();

        // 4. Cold-cache gate: !parents_synced holds cleanup (zero API calls), mark_parents_synced triggers cleanup.
        let cold_store = StdArc::new(ConfigStore::new());
        cold_store.enable_parent_sync_gate();
        let cold_obj = StdArc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "rt-cold", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }], "rules": [] },
            "status": { "parents": [{
                "parentRef": { "name": "gw-a", "namespace": "apps" },
                "controllerName": crate::reconcilers::CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "ok", "observedGeneration": 1, "lastTransitionTime": "2025-01-02T00:00:00Z"
                }]
            }] }
        })));
        let r_cold: HTTPRoute = serde_json::from_value(cold_obj.lock().unwrap().clone()).unwrap();
        let r_cold = StdArc::new(r_cold);
        reconcile_http_route(
            r_cold.clone(),
            StdArc::new(ReconcileContext {
                store: StdArc::clone(&cold_store),
                client: crate::test_support::forbid_api_client(),
            }),
        )
        .await
        .unwrap();
        cold_store.mark_parents_synced();
        let cold_patches = StdArc::new(Mutex::new(Vec::new()));
        reconcile_http_route(
            r_cold,
            StdArc::new(ReconcileContext {
                store: cold_store,
                client: crate::test_support::recording_status_patch_client(
                    StdArc::clone(&cold_obj),
                    StdArc::clone(&cold_patches),
                ),
            }),
        )
        .await
        .unwrap();
        assert_eq!(cold_patches.lock().unwrap().len(), 1);
        assert_eq!(
            cold_patches.lock().unwrap()[0]["status"]["parents"],
            serde_json::json!([])
        );
    }

    #[tokio::test]
    async fn http_route_mid_reconcile_parents_synced_race_preserves_live_parents() {
        use std::sync::{Arc as StdArc, Mutex};

        // 1. Empty-known-parents cleanup path (any_parent_known == false -> desired = &[]).
        let store = StdArc::new(ConfigStore::new());
        store.enable_parent_sync_gate();
        let (gw_a_key, gw_a) = make_gateway(
            "gw-a",
            "apps",
            vec![make_listener("http", 80, "HTTP", None, "All")],
        );
        let route_key = NamespacedName {
            namespace: "apps".into(),
            name: "http-race".into(),
        };
        let route_obj = StdArc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "http-race", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }], "rules": [] },
            "status": { "parents": [{
                "parentRef": { "name": "gw-a", "namespace": "apps" },
                "controllerName": crate::reconcilers::CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted", "status": "True", "reason": "Accepted",
                    "message": "ok", "observedGeneration": 1, "lastTransitionTime": "2025-01-02T00:00:00Z"
                }]
            }] }
        })));
        let r_race: HTTPRoute = serde_json::from_value(route_obj.lock().unwrap().clone()).unwrap();

        let hook_store = StdArc::clone(&store);
        let hook_gw_key = gw_a_key.clone();
        let hook_gw = gw_a.clone();
        let guard = crate::reconcilers::BeforeRouteStatusPatchGuard::install(move || {
            hook_store
                .gateways
                .insert(hook_gw_key.clone(), hook_gw.clone());
            hook_store.mark_parents_synced();
        });

        reconcile_http_route(
            StdArc::new(r_race.clone()),
            StdArc::new(ReconcileContext {
                store: StdArc::clone(&store),
                client: crate::test_support::forbid_api_client(),
            }),
        )
        .await
        .unwrap();
        drop(guard);
        assert!(store.parents_synced());
        assert!(store.gateways.contains_key(&gw_a_key));

        let patches = StdArc::new(Mutex::new(Vec::new()));
        reconcile_http_route(
            StdArc::new(r_race),
            StdArc::new(ReconcileContext {
                store: StdArc::clone(&store),
                client: crate::test_support::recording_status_patch_client(
                    StdArc::clone(&route_obj),
                    StdArc::clone(&patches),
                ),
            }),
        )
        .await
        .unwrap();
        let stored = store.http_routes.get(&route_key).unwrap();
        assert!(stored.parent_refs[0].accepted);
        assert_eq!(patches.lock().unwrap().len(), 1);
        assert_eq!(
            patches.lock().unwrap()[0]["status"]["parents"][0]["parentRef"]["name"],
            "gw-a"
        );

        // 2. Partial-parents path (gw-a loaded, gw-b loads concurrently before patch).
        let (gw_b_key, gw_b) = make_gateway(
            "gw-b",
            "apps",
            vec![make_listener("http", 80, "HTTP", None, "All")],
        );
        let prime_store = StdArc::new(ConfigStore::new());
        prime_store.gateways.insert(gw_a_key.clone(), gw_a.clone());
        prime_store.gateways.insert(gw_b_key.clone(), gw_b.clone());
        let partial_obj = StdArc::new(Mutex::new(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "http-partial-race", "namespace": "apps", "resourceVersion": "1", "generation": 1 },
            "spec": { "parentRefs": [{ "name": "gw-a" }, { "name": "gw-b" }], "rules": [] }
        })));
        let prime_patches = StdArc::new(Mutex::new(Vec::new()));
        let r_init: HTTPRoute =
            serde_json::from_value(partial_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(
            StdArc::new(r_init),
            StdArc::new(ReconcileContext {
                store: prime_store,
                client: crate::test_support::recording_status_patch_client(
                    StdArc::clone(&partial_obj),
                    prime_patches,
                ),
            }),
        )
        .await
        .unwrap();

        let partial_store = StdArc::new(ConfigStore::new());
        partial_store.enable_parent_sync_gate();
        partial_store.gateways.insert(gw_a_key, gw_a);
        let hook_store2 = StdArc::clone(&partial_store);
        let hook_gw_b_key = gw_b_key.clone();
        let guard2 = crate::reconcilers::BeforeRouteStatusPatchGuard::install(move || {
            hook_store2
                .gateways
                .insert(hook_gw_b_key.clone(), gw_b.clone());
            hook_store2.mark_parents_synced();
        });
        let r_partial: HTTPRoute =
            serde_json::from_value(partial_obj.lock().unwrap().clone()).unwrap();
        reconcile_http_route(
            StdArc::new(r_partial.clone()),
            StdArc::new(ReconcileContext {
                store: StdArc::clone(&partial_store),
                client: crate::test_support::forbid_api_client(),
            }),
        )
        .await
        .unwrap();
        drop(guard2);
        assert!(partial_store.parents_synced());
        assert!(partial_store.gateways.contains_key(&gw_b_key));

        // Next reconcile finds both gateways matching existing status -> zero API calls.
        reconcile_http_route(
            StdArc::new(r_partial),
            StdArc::new(ReconcileContext {
                store: partial_store,
                client: crate::test_support::forbid_api_client(),
            }),
        )
        .await
        .unwrap();
    }

    fn route_with_rules(rules: serde_json::Value) -> HTTPRoute {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "app", "namespace": "apps", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "sectionName": "http"}], "rules": rules}
        }))
        .unwrap()
    }

    /// The listeners of the data plane for port 80.
    fn data_plane(store: &ConfigStore) -> Vec<minkgw_dataplane_core::router::ListenerBucket> {
        use minkgw_dataplane_core::config_receiver::build_listener_buckets_from_proto_with_listeners;
        let config = crate::compiler::compile_config(store);
        let (mut buckets, _) =
            build_listener_buckets_from_proto_with_listeners(&config.routes, &config.listeners);
        buckets.remove(&80).unwrap_or_default()
    }

    /// A match with a condition that cannot be evaluated selects no request, and
    /// does not turn into one without the condition. The status names the rule.
    #[tokio::test]
    async fn unsupported_matches_select_nothing_and_show_in_the_status() {
        use serde_json::json;
        let regex = "RegularExpression";
        let rule = |matches: serde_json::Value| json!({"matches": matches, "backendRefs": [{"name": "app", "port": 80}]});
        let named = |kind: &str, value: &str| json!([{"type": kind, "name": "v", "value": value}]);
        let a = |mut conditions: serde_json::Value| {
            conditions["path"] = json!({"type": "PathPrefix", "value": "/a"});
            conditions
        };
        let good = rule(json!([{"path": {"type": "PathPrefix", "value": "/b"}}]));
        let v1 = a(json!({"queryParams": named("Exact", "1")}));
        let v_regex =
            a(json!({"headers": named(regex, "^1$"), "queryParams": named(regex, "^1$")}));

        let dropped = "Dropped Rule(s) [0]: a match or filter is not supported; requests for such a filter get an error";
        let some =
            "Dropped matches of Rule(s) [0]: their type or regular expression is not supported";
        let bad = [
            a(json!({"queryParams": named(regex, "(1")})),
            a(json!({"queryParams": named(regex, "^(?!2)")})),
            a(json!({"queryParams": named("Glob", "1")})),
            a(json!({"headers": named(regex, "(1")})),
            a(json!({"headers": named("Glob", "1")})),
            json!({"path": {"type": regex, "value": "^/(?!b)"}}),
            json!({"path": {"type": "Glob", "value": "/a"}}),
        ];
        // The matches of the first rule, the message of the status, whether the
        // route is accepted, and whether /a gets to the backend with v=1.
        let mut cases = vec![
            (json!([v1]), None, true, true),
            (json!([v_regex]), None, true, true),
            (json!([]), None, true, true),
        ];
        for bad in bad {
            cases.push((json!([bad]), Some(dropped), false, false));
            cases.push((json!([bad, v1]), Some(some), true, true));
        }
        for (matches, message, accepted, served) in cases {
            for with_good_rule in [false, true] {
                let (ctx, patches) = crate::route_budget::tests::setup();
                let mut rules = vec![rule(matches.clone())];
                rules.extend(with_good_rule.then(|| good.clone()));
                let route = route_with_rules(json!(rules));
                reconcile_http_route(Arc::new(route), ctx.clone())
                    .await
                    .unwrap();

                let patch = patches.lock().unwrap().pop().unwrap();
                let conditions = &patch["status"]["parents"][0]["conditions"];
                let condition = |kind: &str| {
                    let mut all = conditions.as_array().unwrap().iter();
                    let found = all.find(|c| c["type"] == kind)?;
                    let field = |name: &str| found[name].as_str().unwrap().to_string();
                    Some((field("status"), field("reason"), field("message")))
                };
                let accepted = accepted || with_good_rule;
                let not_supported = message.map(|m| {
                    let status = if accepted { "True" } else { "False" };
                    (
                        status.to_string(),
                        "UnsupportedValue".to_string(),
                        m.to_string(),
                    )
                });
                let shown = if accepted {
                    assert_eq!(condition("Accepted").unwrap().0, "True", "{matches}");
                    condition("PartiallyInvalid")
                } else {
                    assert_eq!(condition("PartiallyInvalid"), None, "{matches}");
                    condition("Accepted")
                };
                assert_eq!(shown, not_supported, "{matches}");

                let listeners = data_plane(&ctx.store);
                let gets = |path: &str, v: &str| {
                    let headers = http::HeaderMap::from_iter([(
                        http::HeaderName::from_static("v"),
                        http::HeaderValue::from_str(v).unwrap(),
                    )]);
                    let query = format!("v={v}");
                    let mut routes = listeners.iter().map(|l| {
                        l.match_request("example.com", path, "GET", &headers, Some(&query))
                    });
                    routes.any(|route| route.is_some())
                };
                assert_eq!(gets("/a", "1"), served, "{matches}");
                // Only a rule without matches is for every request.
                let every_request = matches == json!([]);
                assert_eq!(gets("/a", "2"), every_request, "{matches}");
                assert_eq!(
                    gets("/b", "2"),
                    every_request || with_good_rule,
                    "{matches}"
                );
                assert_eq!(gets("/c", "1"), every_request, "{matches}");
            }
        }
    }

    #[tokio::test]
    async fn timeouts_and_the_retry_backoff_reach_the_data_plane() {
        let route = route_with_rules(serde_json::json!([{
            "backendRefs": [{"name": "app", "port": 80}],
            "timeouts": {"request": "1m30s", "backendRequest": "1s500ms"},
            "retry": {"codes": [503], "attempts": 2, "backoff": "2s250ms"}
        }]));
        let (ctx, _) = crate::route_budget::tests::setup();
        reconcile_http_route(Arc::new(route), ctx.clone())
            .await
            .unwrap();
        let listeners = data_plane(&ctx.store);
        let headers = http::HeaderMap::new();
        let route = listeners[0]
            .match_request("example.com", "/", "GET", &headers, None)
            .unwrap();
        let ms = std::time::Duration::from_millis;
        assert_eq!(route.request_timeout, Some(ms(90_000)));
        assert_eq!(route.backend_request_timeout, Some(ms(1_500)));
        assert_eq!((route.max_retries, route.retry_backoff), (2, ms(2_250)));
    }
}
