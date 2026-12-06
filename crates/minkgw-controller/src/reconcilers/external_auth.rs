//! Validation and resolution for Gateway API `ExternalAuth` filters
//! (GEP-5224 listener filters and GEP-1494 HTTPRoute filters).

use crate::gateway_types::{HTTPExternalAuthFilter, Listener};
use crate::reconcilers::is_reference_allowed;
use crate::store::{ConfigStore, ExternalAuthFilterState};

/// Condition failure returned by [`validate_external_auth_filter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterConditionError {
    /// Reject the parent (`Listener` or `HTTPRoute` parent) with `Accepted=False`.
    AcceptedFalse {
        reason: &'static str,
        message: String,
    },
    /// Keep `Accepted` as otherwise determined, and set `ResolvedRefs=False`.
    ResolvedRefsFalse {
        reason: &'static str,
        message: String,
    },
}

/// Validates and resolves one `HTTPExternalAuthFilter` owned by `owner_kind`
/// (`"Gateway"`, `"ListenerSet"`, or `"HTTPRoute"`) in `owner_namespace`.
///
/// Always returns an [`ExternalAuthFilterState`]; invalid or unpermitted filters
/// return a fail-closed sentinel so compilation never drops an auth requirement.
pub fn validate_external_auth_filter(
    filter: &HTTPExternalAuthFilter,
    owner_namespace: &str,
    owner_kind: &str,
    store: &ConfigStore,
) -> (ExternalAuthFilterState, Option<FilterConditionError>) {
    if filter.protocol != "GRPC" {
        return (
            ExternalAuthFilterState::fail_closed_sentinel(),
            Some(FilterConditionError::AcceptedFalse {
                reason: "UnsupportedValue",
                message: format!(
                    "ExternalAuth protocol {:?} is not supported (only GRPC is supported)",
                    filter.protocol
                ),
            }),
        );
    }

    if filter.http.is_some() {
        return (
            ExternalAuthFilterState::fail_closed_sentinel(),
            Some(FilterConditionError::AcceptedFalse {
                reason: "UnsupportedValue",
                message: "ExternalAuth http configuration is not supported with protocol GRPC"
                    .to_string(),
            }),
        );
    }

    let forward_body_max_size = if let Some(fb) = &filter.forward_body {
        match fb.max_size {
            Some(max_size) if max_size < 0 => {
                return (
                    ExternalAuthFilterState::fail_closed_sentinel(),
                    Some(FilterConditionError::AcceptedFalse {
                        reason: "UnsupportedValue",
                        message: format!(
                            "ExternalAuth forwardBody.maxSize ({max_size}) must be non-negative"
                        ),
                    }),
                );
            }
            Some(max_size) => Some(max_size as u32),
            None => None,
        }
    } else {
        None
    };

    let group = filter.backend_ref.group.as_deref().unwrap_or("");
    let kind = filter.backend_ref.kind.as_deref().unwrap_or("Service");
    if !group.is_empty() || kind != "Service" {
        return (
            ExternalAuthFilterState::fail_closed_sentinel(),
            Some(FilterConditionError::ResolvedRefsFalse {
                reason: "InvalidKind",
                message: format!(
                    "ExternalAuth backendRef only supports core Service, got {group}/{kind}"
                ),
            }),
        );
    }

    let Some(port) = filter.backend_ref.port.filter(|p| *p > 0) else {
        return (
            ExternalAuthFilterState::fail_closed_sentinel(),
            Some(FilterConditionError::AcceptedFalse {
                reason: "UnsupportedValue",
                message: "ExternalAuth Service backendRef must specify a valid port (> 0)"
                    .to_string(),
            }),
        );
    };

    let target_ns = filter
        .backend_ref
        .namespace
        .as_deref()
        .unwrap_or(owner_namespace);

    // Check cross-namespace ReferenceGrant BEFORE Service existence so an
    // unpermitted caller cannot probe whether a Service exists in another namespace.
    if target_ns != owner_namespace
        && !is_reference_allowed(
            &store.reference_grants,
            owner_namespace,
            owner_kind,
            target_ns,
            "Service",
            Some(&filter.backend_ref.name),
        )
    {
        return (
            ExternalAuthFilterState::fail_closed_sentinel(),
            Some(FilterConditionError::ResolvedRefsFalse {
                reason: "RefNotPermitted",
                message: format!(
                    "cross-namespace ExternalAuth Service {target_ns}/{} is not permitted by any ReferenceGrant",
                    filter.backend_ref.name
                ),
            }),
        );
    }

    let service_key = crate::store::ServiceKey {
        namespace: target_ns.to_string(),
        name: filter.backend_ref.name.clone(),
        port,
    };
    if !store.service_port_map.contains_key(&service_key) {
        // Keep the target namespace/name/port on BackendNotFound so Service
        // creation/update events still trigger route re-reconciliation, while
        // keeping fail_closed_invalid = true.
        let mut sentinel = ExternalAuthFilterState::fail_closed_sentinel();
        sentinel.service_namespace = target_ns.to_string();
        sentinel.service_name = filter.backend_ref.name.clone();
        sentinel.port = port;
        return (
            sentinel,
            Some(FilterConditionError::ResolvedRefsFalse {
                reason: "BackendNotFound",
                message: format!(
                    "ExternalAuth backend Service {target_ns}/{}:{port} not found",
                    filter.backend_ref.name
                ),
            }),
        );
    }

    let allowed_request_headers = filter
        .grpc
        .as_ref()
        .map(|g| g.allowed_headers.clone())
        .unwrap_or_default();

    (
        ExternalAuthFilterState {
            protocol: filter.protocol.clone(),
            service_namespace: target_ns.to_string(),
            service_name: filter.backend_ref.name.clone(),
            port,
            allowed_request_headers,
            allowed_response_headers: Vec::new(),
            http_path_prefix: None,
            forward_body_max_size,
            fail_closed_invalid: false,
        },
        None,
    )
}

/// Validates and resolves all `listener.filters.requests` entries for a Gateway
/// or ListenerSet listener.
///
/// Returns `(external_auth_filters, accepted_error, resolved_refs_error)`.
#[allow(clippy::type_complexity)]
pub fn validate_listener_filters(
    listener: &Listener,
    owner_namespace: &str,
    owner_kind: &str,
    store: &ConfigStore,
) -> (
    Vec<ExternalAuthFilterState>,
    Option<(&'static str, String)>,
    Option<(&'static str, String)>,
) {
    let Some(filters) = listener.filters.as_ref() else {
        return (Vec::new(), None, None);
    };
    if filters.requests.is_empty() {
        return (Vec::new(), None, None);
    }

    if listener.protocol != "HTTP" && listener.protocol != "HTTPS" {
        return (
            Vec::new(),
            Some((
                "InvalidListenerFilter",
                format!(
                    "listener filters are not supported on {} listeners",
                    listener.protocol
                ),
            )),
            None,
        );
    }

    let mut out = Vec::with_capacity(filters.requests.len());
    let mut accepted_err: Option<(&'static str, String)> = None;
    let mut resolved_refs_err: Option<(&'static str, String)> = None;

    for req in &filters.requests {
        match req.filter_type.as_str() {
            "ExternalAuth" => {
                if let Some(ea) = &req.external_auth {
                    let (state, err) =
                        validate_external_auth_filter(ea, owner_namespace, owner_kind, store);
                    out.push(state);
                    match err {
                        Some(FilterConditionError::AcceptedFalse { reason, message })
                            if accepted_err.is_none() =>
                        {
                            accepted_err = Some((reason, message));
                        }
                        Some(FilterConditionError::ResolvedRefsFalse { reason, message })
                            if resolved_refs_err.is_none() =>
                        {
                            resolved_refs_err = Some((reason, message));
                        }
                        _ => {}
                    }
                } else {
                    out.push(ExternalAuthFilterState::fail_closed_sentinel());
                    if accepted_err.is_none() {
                        accepted_err = Some((
                            "UnsupportedValue",
                            "ExternalAuth listener filter is missing externalAuth configuration"
                                .to_string(),
                        ));
                    }
                }
            }
            "ExtensionRef" => {
                out.push(ExternalAuthFilterState::fail_closed_sentinel());
                if resolved_refs_err.is_none() {
                    resolved_refs_err = Some((
                        "InvalidListenerFilterRef",
                        "listener ExtensionRef filters are not supported".to_string(),
                    ));
                }
            }
            other => {
                out.push(ExternalAuthFilterState::fail_closed_sentinel());
                if accepted_err.is_none() {
                    accepted_err = Some((
                        "InvalidListenerFilter",
                        format!("unsupported listener filter type {other:?}"),
                    ));
                }
            }
        }
    }

    (out, accepted_err, resolved_refs_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::BackendObjectReference;
    use crate::store::{NamespacedName, ServiceKey};
    use minkgw_types::BackendEndpoint;

    fn mk_grpc_ea(ns: Option<&str>, name: &str, port: u16) -> HTTPExternalAuthFilter {
        HTTPExternalAuthFilter {
            protocol: "GRPC".to_string(),
            backend_ref: BackendObjectReference {
                group: None,
                kind: Some("Service".to_string()),
                name: name.to_string(),
                namespace: ns.map(str::to_string),
                port: Some(port),
            },
            grpc: None,
            http: None,
            forward_body: None,
        }
    }

    #[test]
    fn validate_external_auth_requires_declared_service_port() {
        let store = ConfigStore::new();
        // Service declares port 9001 mapped to target port 19001.
        store.service_port_map.insert(
            ServiceKey {
                namespace: "auth".to_string(),
                name: "identity-bridge".to_string(),
                port: 9001,
            },
            19001,
        );
        // EndpointSlice stores target port 19001 only (not a declared Service port).
        store.endpoints.insert(
            ServiceKey {
                namespace: "auth".to_string(),
                name: "identity-bridge".to_string(),
                port: 19001,
            },
            vec![BackendEndpoint {
                address: "10.0.0.50".to_string(),
                port: 19001,
            }],
        );

        // 1. Declared Service port 9001 -> valid even when zero endpoints exist on port 9001.
        let (ok_state, ok_err) = validate_external_auth_filter(
            &mk_grpc_ea(None, "identity-bridge", 9001),
            "auth",
            "HTTPRoute",
            &store,
        );
        assert!(ok_err.is_none(), "expected None, got {ok_err:?}");
        assert!(!ok_state.fail_closed_invalid);
        assert_eq!(ok_state.port, 9001);

        // 2. Declared Service port 9001 with zero EndpointSlice entries anywhere for the Service -> still valid.
        let store_no_eps = ConfigStore::new();
        store_no_eps.service_port_map.insert(
            ServiceKey {
                namespace: "auth".to_string(),
                name: "identity-bridge".to_string(),
                port: 9001,
            },
            19001,
        );
        let (zero_ep_state, zero_ep_err) = validate_external_auth_filter(
            &mk_grpc_ea(None, "identity-bridge", 9001),
            "auth",
            "Gateway",
            &store_no_eps,
        );
        assert!(zero_ep_err.is_none(), "expected None, got {zero_ep_err:?}");
        assert!(!zero_ep_state.fail_closed_invalid);

        // 3. Undeclared Service port 9002 -> BackendNotFound fail-closed sentinel.
        let (bad_port_state, bad_port_err) = validate_external_auth_filter(
            &mk_grpc_ea(None, "identity-bridge", 9002),
            "auth",
            "HTTPRoute",
            &store,
        );
        assert_eq!(
            bad_port_err,
            Some(FilterConditionError::ResolvedRefsFalse {
                reason: "BackendNotFound",
                message: "ExternalAuth backend Service auth/identity-bridge:9002 not found"
                    .to_string(),
            })
        );
        assert!(bad_port_state.fail_closed_invalid);
        assert!(bad_port_state.valid_backend().is_none());
        assert_eq!(
            bad_port_state.referenced_backend(),
            Some(NamespacedName {
                namespace: "auth".to_string(),
                name: "identity-bridge".to_string(),
            })
        );

        // 4. Target port 19001 present only in EndpointSlice -> must also fail with BackendNotFound.
        let (target_port_state, target_port_err) = validate_external_auth_filter(
            &mk_grpc_ea(None, "identity-bridge", 19001),
            "auth",
            "ListenerSet",
            &store,
        );
        assert!(matches!(
            target_port_err,
            Some(FilterConditionError::ResolvedRefsFalse {
                reason: "BackendNotFound",
                ..
            })
        ));
        assert!(target_port_state.fail_closed_invalid);
    }
}
