/// End-to-end pipeline conformance tests.
///
/// These tests exercise the FULL pipeline that requests traverse:
///   ConfigStore → compile_config → [simulated dataplane matching]
///
/// The inline matching helper replicates exactly what the dataplane does:
///   build_route_map_from_proto → HostRoutes::match_request
/// so bugs at ANY stage are caught.
///
/// Each test populates the ConfigStore with the same state the reconciler
/// would produce from Gateway API conformance test YAML, compiles it, then
/// verifies positive AND negative matching cases.
#[cfg(test)]
mod tests {
    use crate::compiler::compile_config;
    use crate::store::*;
    use minkgw_types::*;

    // -----------------------------------------------------------------------
    // Inline dataplane-equivalent matching helpers
    // -----------------------------------------------------------------------

    /// A matched route result from the simulated dataplane.
    #[derive(Debug)]
    struct MatchedRoute<'a> {
        route: &'a RouteConfig,
    }

    impl<'a> MatchedRoute<'a> {
        fn service_name(&self) -> &str {
            &self.route.service_name
        }

        fn has_redirect(&self) -> bool {
            self.route.redirect.is_some()
        }
    }

    /// Simulate what the dataplane does: group compiled routes by host (or host:port),
    /// sort by path specificity, then match against the request.
    ///
    /// This mirrors `build_route_map_from_proto` + `HostRoutes::match_request`.
    fn match_request<'a>(
        config: &'a CompiledConfig,
        host: &str,
        path: &str,
        method: &str,
        headers: &[(&str, &str)],
    ) -> Option<MatchedRoute<'a>> {
        match_request_on_port(config, host, path, method, headers, 0)
    }

    /// Like `match_request` but with a specific listener port.
    ///
    /// Enforces GatewayHTTPListenerIsolation: when multiple listeners on the
    /// same port have overlapping hostnames (e.g. "", "*.example.com",
    /// "*.foo.example.com", "abc.foo.example.com"), a request is first bound
    /// to the single most-specific listener matching its Host header, and only
    /// routes attached to THAT listener are eligible. No fallback across
    /// listener boundaries.
    fn match_request_on_port<'a>(
        config: &'a CompiledConfig,
        host: &str,
        path: &str,
        method: &str,
        headers: &[(&str, &str)],
        listener_port: u16,
    ) -> Option<MatchedRoute<'a>> {
        // Only consider routes whose listener_port matches the request port
        // (treating listener_port=0 as any-port for backward compatibility).
        let port_scoped: Vec<&RouteConfig> = config
            .routes
            .iter()
            .filter(|r| {
                listener_port == 0
                    || r.listener_port == 0
                    || r.listener_port == listener_port as u32
            })
            .collect();

        if port_scoped.is_empty() {
            return None;
        }

        // Distinct listener hostnames present in the config for this port: an
        // HTTP/HTTPS listener claims its hostname with or without routes.
        let routeless_listeners = config.listeners.iter().filter(|l| {
            listener_port != 0
                && l.port == u32::from(listener_port)
                && matches!(l.protocol.as_str(), "HTTP" | "HTTPS")
        });
        let mut listener_hostnames: Vec<&str> = port_scoped
            .iter()
            .map(|r| r.listener_hostname.as_str())
            .chain(routeless_listeners.map(|l| l.hostname.as_str()))
            .collect();
        listener_hostnames.sort();
        listener_hostnames.dedup();

        // Resolve the single most-specific listener for the request host.
        let chosen = select_most_specific_listener(host, &listener_hostnames);
        let chosen_lh = chosen?;

        // Scope candidates to the chosen listener.
        let listener_routes: Vec<&RouteConfig> = port_scoped
            .into_iter()
            .filter(|r| r.listener_hostname == chosen_lh)
            .collect();

        // Within the listener, group routes by effective host and try host
        // groups in specificity order: exact host -> longest-to-shortest domain
        // wildcard -> catch-all `"*"`. If a more-specific host group matches
        // the Host header but none of its rules match path/method/headers,
        // fall through to less-specific host groups in the same listener.
        let mut by_host: std::collections::HashMap<String, Vec<&RouteConfig>> =
            std::collections::HashMap::new();
        for route in listener_routes {
            by_host.entry(route.host.clone()).or_default().push(route);
        }

        let sort_candidates = |mut candidates: Vec<&'a RouteConfig>| -> Vec<&'a RouteConfig> {
            candidates.sort_by(|a, b| {
                let a_src = if a.route_hostname.is_empty() {
                    a.host.as_str()
                } else {
                    a.route_hostname.as_str()
                };
                let b_src = if b.route_hostname.is_empty() {
                    b.host.as_str()
                } else {
                    b.route_hostname.as_str()
                };
                let host_ord = minkgw_types::route_hostname_specificity(b_src)
                    .cmp(&minkgw_types::route_hostname_specificity(a_src));
                if host_ord != std::cmp::Ordering::Equal {
                    return host_ord;
                }

                let a_path = a.paths.first();
                let b_path = b.paths.first();
                let a_type = a_path.map(|p| p.match_type.as_str()).unwrap_or("");
                let b_type = b_path.map(|p| p.match_type.as_str()).unwrap_or("");
                let a_len = a_path.map(|p| p.path.len()).unwrap_or(0);
                let b_len = b_path.map(|p| p.path.len()).unwrap_or(0);

                // Exact before Prefix
                let type_ord = match (a_type, b_type) {
                    ("Exact", "Exact") => std::cmp::Ordering::Equal,
                    ("Exact", _) => std::cmp::Ordering::Less,
                    (_, "Exact") => std::cmp::Ordering::Greater,
                    _ => std::cmp::Ordering::Equal,
                };
                if type_ord != std::cmp::Ordering::Equal {
                    return type_ord;
                }
                // Longer paths first (more specific)
                let path_ord = b_len.cmp(&a_len);
                if path_ord != std::cmp::Ordering::Equal {
                    return path_ord;
                }
                // More header matches first (more specific, per Gateway API spec)
                b.header_matches.len().cmp(&a.header_matches.len())
            });
            candidates
        };

        let mut host_groups: Vec<Vec<&RouteConfig>> = Vec::new();
        if let Some(routes) = by_host.get(host) {
            host_groups.push(routes.clone());
        }
        let mut search = host;
        while let Some(dot) = search.find('.') {
            let suffix = &search[dot..]; // ".b.bar.com"
            let wildcard_key = format!("*.{}", &suffix[1..]);
            if let Some(routes) = by_host.get(&wildcard_key) {
                host_groups.push(routes.clone());
            }
            search = &search[dot + 1..];
        }
        if let Some(routes) = by_host.get("*") {
            host_groups.push(routes.clone());
        }

        for group in host_groups {
            for route in sort_candidates(group) {
                if route_matches(route, path, method, headers) {
                    return Some(MatchedRoute { route });
                }
            }
        }

        None
    }

    /// Listener isolation: pick the single most-specific listener hostname
    /// that claims the given request host. Returns None if no listener matches.
    ///
    /// Specificity ordering:
    ///   - Exact listener hostname: highest
    ///   - Wildcard listener hostname (`*.suffix`): middle, ranked by suffix length (longer = more specific)
    ///   - Empty listener hostname `""`: lowest (catch-all, matches any host)
    fn select_most_specific_listener(host: &str, listener_hostnames: &[&str]) -> Option<String> {
        let host_lc = host.to_ascii_lowercase();
        let mut best: Option<(u32, String)> = None;

        for lh in listener_hostnames {
            let lh_lc = lh.to_ascii_lowercase();
            let score = if lh_lc.is_empty() {
                // Catch-all listener: matches any host, lowest priority.
                Some(1u32)
            } else if let Some(suffix) = lh_lc.strip_prefix("*.") {
                // Wildcard listener: matches "<anything>.<suffix>".
                // Requires host has at least one more label before the suffix.
                let dot_suffix = format!(".{}", suffix);
                if host_lc.ends_with(&dot_suffix) && host_lc.len() > dot_suffix.len() {
                    // Priority: 1000 + suffix length (longer = more specific)
                    Some(1000 + suffix.len() as u32)
                } else {
                    None
                }
            } else if host_lc == lh_lc {
                // Exact match: highest priority.
                Some(10_000)
            } else {
                None
            };

            if let Some(s) = score
                && best.as_ref().is_none_or(|(b, _)| s > *b)
            {
                best = Some((s, lh.to_string()));
            }
        }

        best.map(|(_, lh)| lh)
    }

    /// Check if a single RouteConfig matches the given request.
    /// Mirrors HostRoutes::match_request logic.
    fn route_matches(
        route: &RouteConfig,
        request_path: &str,
        method: &str,
        headers: &[(&str, &str)],
    ) -> bool {
        // Path matching
        if route.paths.is_empty() {
            // No path rules = catch-all (matches any path), but only if
            // extra dimensions (headers, method) also match
        } else {
            let path_matched = route.paths.iter().any(|pr| match pr.match_type.as_str() {
                "Exact" => request_path == pr.path,
                "Prefix" if request_path.starts_with(&pr.path) => {
                    let plen = pr.path.len();
                    request_path.len() == plen
                        || request_path.as_bytes().get(plen) == Some(&b'/')
                        || pr.path.ends_with('/')
                }
                _ => false,
            });
            if !path_matched {
                return false;
            }
        }

        // Method matching (AND with path)
        if !route.method_match.is_empty() && route.method_match != method {
            return false;
        }

        // Header matching (AND: all header_matches must pass)
        for hm in &route.header_matches {
            let header_matched = headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case(&hm.name)
                    && match hm.match_type.as_str() {
                        "Exact" | "" => *value == hm.value,
                        _ => false,
                    }
            });
            if !header_matched {
                return false;
            }
        }

        true
    }

    // -----------------------------------------------------------------------
    // Test helpers (same pattern as compiler.rs tests)
    // -----------------------------------------------------------------------

    fn empty_store() -> ConfigStore {
        ConfigStore::new()
    }

    /// Add a gateway with an accepted HTTP listener and no hostname restriction.
    fn setup_gateway_no_hostname(store: &ConfigStore, ns: &str, name: &str) -> ParentRefState {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: name.to_string(),
                namespace: ns.to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],

                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: name.to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    /// Add a gateway with an accepted HTTP listener that has a specific hostname.
    fn setup_gateway_with_hostname(
        store: &ConfigStore,
        ns: &str,
        name: &str,
        hostname: &str,
    ) -> ParentRefState {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        store.gateways.insert(
            key,
            GatewayState {
                name: name.to_string(),
                namespace: ns.to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: Some(hostname.to_string()),
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],

                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: name.to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    /// Add a gateway with multiple HTTP listeners on the same port, each with
    /// its own hostname restriction. Used by listener-isolation tests.
    ///
    /// `listeners` is a slice of (listener_name, hostname) pairs. Use None for
    /// the empty-hostname listener.
    fn setup_gateway_with_multiple_listeners(
        store: &ConfigStore,
        ns: &str,
        name: &str,
        port: u16,
        listeners: &[(&str, Option<&str>)],
    ) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        let listener_states: Vec<ListenerState> = listeners
            .iter()
            .map(|(lname, lhost)| ListenerState {
                name: (*lname).to_string(),
                port,
                protocol: "HTTP".to_string(),
                hostname: lhost.map(|h| h.to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "All".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: vec![],
                tls_mode: None,
                external_auth_filters: vec![],

                tls_cert_blocked: false,
            })
            .collect();
        store.gateways.insert(
            key,
            GatewayState {
                name: name.to_string(),
                namespace: ns.to_string(),
                listeners: listener_states,
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
    }

    /// Build a ParentRefState targeting a specific listener by sectionName.
    fn parent_ref_section(ns: &str, gw: &str, section: &str) -> ParentRefState {
        ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: gw.to_string(),
            section_name: Some(section.to_string()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        }
    }

    /// Insert a minimal HTTPRoute with one Prefix match rule and one backend.
    #[allow(clippy::too_many_arguments)]
    fn insert_simple_http_route(
        store: &ConfigStore,
        ns: &str,
        name: &str,
        parent: ParentRefState,
        hostnames: &[&str],
        path_prefix: &str,
        backend: &str,
        backend_port: u16,
    ) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: hostnames.iter().map(|s| s.to_string()).collect(),
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some((path_prefix.to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: backend.to_string(),
                        port: backend_port,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
    }

    fn add_endpoints(store: &ConfigStore, ns: &str, svc: &str, port: u16, addrs: &[&str]) {
        let key = ServiceKey {
            namespace: ns.to_string(),
            name: svc.to_string(),
            port,
        };
        store.endpoints.insert(
            key,
            addrs
                .iter()
                .map(|a| BackendEndpoint {
                    address: a.to_string(),
                    port: port as u32,
                })
                .collect(),
        );
    }

    // -----------------------------------------------------------------------
    // TEST: Exact path matching with negative cases
    // -----------------------------------------------------------------------
    // Conformance scenario: HTTPRoute with exact paths /one and /two.
    // GET /one → v1, GET /two → v2, GET / → NO MATCH, GET /one/example → NO MATCH

    #[test]
    fn test_e2e_exact_path_matching_negative_cases() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        // HTTPRoute "exact-matching" with two rules:
        // Rule 1: Exact /one → infra-backend-v1
        // Rule 2: Exact /two → infra-backend-v2
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "exact-matching".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![], // no hostname restriction
                parent_refs: vec![parent],
                rules: vec![
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/one".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "infra-backend-v1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/two".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "infra-backend-v2".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(&store, "default", "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(&store, "default", "infra-backend-v2", 8080, &["10.0.0.2"]);

        let config = compile_config(&store);

        // Positive: GET /one → v1
        let m = match_request(&config, "*", "/one", "GET", &[]);
        assert!(m.is_some(), "GET /one should match");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v1");

        // Positive: GET /two → v2
        let m = match_request(&config, "*", "/two", "GET", &[]);
        assert!(m.is_some(), "GET /two should match");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v2");

        // NEGATIVE: GET / → NO MATCH (this is the one that kept failing in conformance!)
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(
            m.is_none(),
            "GET / should NOT match any exact-path route, but got: {:?}",
            m.map(|m| m.service_name().to_string())
        );

        // NEGATIVE: GET /one/example → NO MATCH (exact, not prefix)
        let m = match_request(&config, "*", "/one/example", "GET", &[]);
        assert!(m.is_none(), "GET /one/example should NOT match exact /one");

        // NEGATIVE: GET /Two → NO MATCH (case sensitive)
        let m = match_request(&config, "*", "/Two", "GET", &[]);
        assert!(m.is_none(), "GET /Two should NOT match exact /two");

        // NEGATIVE: GET /twoo → NO MATCH
        let m = match_request(&config, "*", "/twoo", "GET", &[]);
        assert!(m.is_none(), "GET /twoo should NOT match exact /two");
    }

    // -----------------------------------------------------------------------
    // TEST: Header matching with negative cases
    // -----------------------------------------------------------------------
    // Conformance scenario: HTTPRoute with header-only rules (no specific path).
    // Multiple match entries = OR semantics per Gateway API spec.

    #[test]
    fn test_e2e_header_matching_negative_cases() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        // HTTPRoute "header-matching" with rules that use header matches.
        // Rule 1: match header `version: one` → infra-backend-v1
        // Rule 2: match headers `version: two` AND `color: orange` → infra-backend-v2
        // Rule 3: match header `color: blue` → infra-backend-v3
        // Each rule has Prefix "/" path match (per Gateway API: path defaults to "/" Prefix).
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "header-matching".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    // Rule 1: version: one → v1
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![(
                                "version".to_string(),
                                "one".to_string(),
                                "Exact".to_string(),
                            )],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "infra-backend-v1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Rule 2: version: two AND color: orange → v2
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![
                                (
                                    "version".to_string(),
                                    "two".to_string(),
                                    "Exact".to_string(),
                                ),
                                (
                                    "color".to_string(),
                                    "orange".to_string(),
                                    "Exact".to_string(),
                                ),
                            ],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "infra-backend-v2".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Rule 3: color: blue → v3
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![(
                                "color".to_string(),
                                "blue".to_string(),
                                "Exact".to_string(),
                            )],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "infra-backend-v3".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(&store, "default", "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(&store, "default", "infra-backend-v2", 8080, &["10.0.0.2"]);
        add_endpoints(&store, "default", "infra-backend-v3", 8080, &["10.0.0.3"]);

        let config = compile_config(&store);

        // NEGATIVE: GET / with no headers → should match one of the prefix "/" routes
        // since they all have Prefix "/" AND header constraints.
        // With no matching headers, NONE should match.
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(
            m.is_none(),
            "GET / with no headers should NOT match any header-constrained route, got: {:?}",
            m.map(|m| m.service_name().to_string())
        );

        // NEGATIVE: GET / with color: purple → no rule matches this header value
        let m = match_request(&config, "*", "/", "GET", &[("color", "purple")]);
        assert!(m.is_none(), "GET / with color: purple should NOT match");

        // Positive: GET / with version: one → v1
        let m = match_request(&config, "*", "/", "GET", &[("version", "one")]);
        assert!(m.is_some(), "GET / with version: one should match");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v1");

        // Positive: GET / with version: two AND color: orange → v2
        let m = match_request(
            &config,
            "*",
            "/",
            "GET",
            &[("version", "two"), ("color", "orange")],
        );
        assert!(
            m.is_some(),
            "GET / with version:two + color:orange should match"
        );
        assert_eq!(m.unwrap().service_name(), "infra-backend-v2");

        // NEGATIVE: GET / with version: two alone → should NOT match v2 (needs both headers)
        // but should NOT match v1 either (wrong version value)
        let m = match_request(&config, "*", "/", "GET", &[("version", "two")]);
        assert!(
            m.is_none(),
            "GET / with only version: two should NOT match v2 (requires color: orange too)"
        );

        // Positive: GET / with color: blue → v3
        let m = match_request(&config, "*", "/", "GET", &[("color", "blue")]);
        assert!(m.is_some(), "GET / with color: blue should match");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");

        // Verify: version: one with extra headers still matches v1
        // (extra headers beyond what's required don't prevent matching)
        let m = match_request(
            &config,
            "*",
            "/",
            "GET",
            &[("version", "one"), ("extra", "stuff")],
        );
        assert!(
            m.is_some(),
            "version: one with extra headers should still match v1"
        );
        assert_eq!(m.unwrap().service_name(), "infra-backend-v1");
    }

    // -----------------------------------------------------------------------
    // TEST: Redirect-only route (no backendRefs)
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_redirect_only_route() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        // HTTPRoute with redirect filter and NO backend refs
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "redirect-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/old".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: Some("https".to_string()),
                        hostname: Some("new.example.com".to_string()),
                        port: Some(443),
                        path: None,
                        path_type: None,
                        status_code: 301,
                    }],
                    backend_refs: vec![], // No backends — redirect only
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Verify the route was compiled even without backends
        assert!(
            !config.routes.is_empty(),
            "redirect-only route should still compile (got 0 routes)"
        );

        // Verify redirect fields are present
        let route = &config.routes[0];
        assert!(
            route.redirect.is_some(),
            "route should have redirect filter"
        );
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.scheme, "https");
        assert_eq!(redir.hostname, "new.example.com");
        assert_eq!(redir.port, 443);
        assert_eq!(redir.status_code, 301);

        // Verify service_name is empty (no backend)
        assert!(
            route.service_name.is_empty(),
            "redirect-only route should have empty service_name"
        );

        // Positive: request matching works — /old matches
        let m = match_request(&config, "*", "/old", "GET", &[]);
        assert!(m.is_some(), "GET /old should match redirect route");
        assert!(
            m.unwrap().has_redirect(),
            "matched route should have redirect"
        );

        // Positive: /old/sub matches (prefix)
        let m = match_request(&config, "*", "/old/sub", "GET", &[]);
        assert!(
            m.is_some(),
            "GET /old/sub should match prefix redirect route"
        );

        // Negative: / does not match
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(m.is_none(), "GET / should NOT match /old prefix redirect");

        // Negative: /new does not match
        let m = match_request(&config, "*", "/new", "GET", &[]);
        assert!(
            m.is_none(),
            "GET /new should NOT match /old prefix redirect"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: 303 redirect status code (Extended feature)
    // -----------------------------------------------------------------------
    // Conformance: HTTPRoute303Redirect — requestRedirect with statusCode: 303.
    // The controller passes through the status code as-is.

    #[test]
    fn test_e2e_redirect_303_status_code() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "303-redirect".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/see-other".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: None,
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 303,
                    }],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "should compile 303 redirect route");
        let route = &config.routes[0];
        assert!(route.redirect.is_some(), "route should have redirect");
        let redir = route.redirect.as_ref().unwrap();
        assert_eq!(redir.status_code, 303, "status code should be 303");

        let m = match_request(&config, "*", "/see-other", "POST", &[]);
        assert!(m.is_some(), "POST /see-other should match");
        assert!(
            m.unwrap().has_redirect(),
            "matched route should be a redirect"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: 307 redirect status code (Extended feature)
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_redirect_307_status_code() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "307-redirect".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/temporary".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: None,
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 307,
                    }],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "should compile 307 redirect route");
        let redir = config.routes[0].redirect.as_ref().unwrap();
        assert_eq!(redir.status_code, 307, "status code should be 307");
    }

    // -----------------------------------------------------------------------
    // TEST: 308 redirect status code (Extended feature)
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_redirect_308_status_code() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "308-redirect".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/permanent".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::RequestRedirect {
                        scheme: None,
                        hostname: None,
                        port: None,
                        path: None,
                        path_type: None,
                        status_code: 308,
                    }],
                    backend_refs: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "should compile 308 redirect route");
        let redir = config.routes[0].redirect.as_ref().unwrap();
        assert_eq!(redir.status_code, 308, "status code should be 308");
    }

    // -----------------------------------------------------------------------
    // TEST: H2C backend protocol (Extended feature)
    // -----------------------------------------------------------------------
    // Conformance: HTTPRouteBackendProtocolH2C — Service with appProtocol: kubernetes.io/h2c
    // should cause the route's protocol to be set to "H2C".

    #[test]
    fn test_e2e_backend_protocol_h2c() {
        let store = empty_store();
        let parent =
            setup_gateway_no_hostname(&store, "gateway-conformance-infra", "same-namespace");

        // Service port 8081 has appProtocol: kubernetes.io/h2c
        let svc_key = ServiceKey {
            namespace: "gateway-conformance-infra".to_string(),
            name: "infra-backend-v1".to_string(),
            port: 8081,
        };
        store.service_port_map.insert(svc_key.clone(), 3001);
        store
            .service_app_protocols
            .insert(svc_key.clone(), "kubernetes.io/h2c".to_string());

        add_endpoints(
            &store,
            "gateway-conformance-infra",
            "infra-backend-v1",
            3001,
            &["10.0.0.1"],
        );

        let key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "backend-protocol-h2c".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "gateway-conformance-infra".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "gateway-conformance-infra".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8081,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "should compile h2c route");
        assert_eq!(
            config.routes[0].protocol, "H2C",
            "protocol should be H2C for appProtocol: kubernetes.io/h2c"
        );
        assert_eq!(config.routes[0].service_name, "infra-backend-v1");
    }

    // -----------------------------------------------------------------------
    // TEST: WebSocket backend protocol (Extended feature)
    // -----------------------------------------------------------------------
    // Conformance: HTTPRouteBackendProtocolWebSocket — Service with appProtocol: kubernetes.io/ws

    #[test]
    fn test_e2e_backend_protocol_websocket() {
        let store = empty_store();
        let parent =
            setup_gateway_no_hostname(&store, "gateway-conformance-infra", "same-namespace");

        // Service port 8082 has appProtocol: kubernetes.io/ws
        let svc_key = ServiceKey {
            namespace: "gateway-conformance-infra".to_string(),
            name: "infra-backend-v1".to_string(),
            port: 8082,
        };
        store.service_port_map.insert(svc_key.clone(), 3000);
        store
            .service_app_protocols
            .insert(svc_key.clone(), "kubernetes.io/ws".to_string());

        add_endpoints(
            &store,
            "gateway-conformance-infra",
            "infra-backend-v1",
            3000,
            &["10.0.0.1"],
        );

        let key = NamespacedName {
            namespace: "gateway-conformance-infra".to_string(),
            name: "backend-protocol-ws".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "gateway-conformance-infra".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "gateway-conformance-infra".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8082,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "should compile ws route");
        assert_eq!(
            config.routes[0].protocol, "WS",
            "protocol should be WS for appProtocol: kubernetes.io/ws"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: CORS filter compilation (Extended feature)
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_cors_filter_compiles() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        add_endpoints(&store, "default", "infra-backend-v1", 8080, &["10.0.0.1"]);

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "cors-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/cors-1".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::CORS {
                        allow_origins: vec![
                            "https://www.foo.com".to_string(),
                            "https://*.bar.com".to_string(),
                        ],
                        allow_methods: vec!["GET".to_string(), "OPTIONS".to_string()],
                        allow_headers: vec!["x-header-1".to_string(), "x-header-2".to_string()],
                        expose_headers: vec!["x-header-3".to_string(), "x-header-4".to_string()],
                        allow_credentials: true,
                        max_age: Some(3600),
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1, "should compile CORS route");
        let route = &config.routes[0];
        assert!(route.cors.is_some(), "route should have CORS config");
        let cors = route.cors.as_ref().unwrap();
        assert_eq!(
            cors.allow_origins,
            vec!["https://www.foo.com", "https://*.bar.com"]
        );
        assert_eq!(cors.allow_methods, vec!["GET", "OPTIONS"]);
        assert_eq!(cors.allow_headers, vec!["x-header-1", "x-header-2"]);
        assert_eq!(cors.expose_headers, vec!["x-header-3", "x-header-4"]);
        assert!(cors.allow_credentials);
        assert_eq!(cors.max_age, 3600);
    }

    #[test]
    fn test_e2e_cors_allow_credentials_behavior() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "same-namespace");

        add_endpoints(&store, "default", "infra-backend-v1", 8080, &["10.0.0.1"]);

        // Route 1: allowCredentials: false
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "cors-creds-false".to_string(),
        };
        store.http_routes.insert(
            key1,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent.clone()],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/cors-no-creds".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::CORS {
                        allow_origins: vec!["https://app.example".to_string()],
                        allow_methods: vec![],
                        allow_headers: vec![],
                        expose_headers: vec![],
                        allow_credentials: false,
                        max_age: None,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: allowCredentials: true
        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "cors-creds-true".to_string(),
        };
        store.http_routes.insert(
            key2,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/cors-creds".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![HTTPFilterState::CORS {
                        allow_origins: vec!["https://app.example".to_string()],
                        allow_methods: vec![],
                        allow_headers: vec![],
                        expose_headers: vec![],
                        allow_credentials: true,
                        max_age: None,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2, "should compile 2 CORS routes");

        // Check both have CORS configs
        for route in &config.routes {
            assert!(
                route.cors.is_some(),
                "route {} should have CORS config",
                route.service_name
            );
        }
    }

    // -----------------------------------------------------------------------
    // TEST: Hostname intersection — negative host matching
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_hostname_intersection_negative() {
        let store = empty_store();

        // Gateway with specific listener hostname: *.example.com
        let parent = setup_gateway_with_hostname(&store, "default", "wildcard-gw", "*.example.com");

        // HTTPRoute with hostnames that partially intersect
        // Route hostname: foo.example.com (intersects with *.example.com)
        // Route hostname: bar.other.com (does NOT intersect)
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "hostname-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["foo.example.com".to_string(), "bar.other.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "backend-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(&store, "default", "backend-svc", 8080, &["10.0.0.1"]);

        let config = compile_config(&store);

        // Verify only the intersecting hostname was compiled
        assert_eq!(
            config.routes.len(),
            1,
            "only the intersecting hostname should produce a route"
        );
        assert_eq!(
            config.routes[0].host, "foo.example.com",
            "compiled route host should be the intersection result"
        );

        // Positive: foo.example.com matches
        let m = match_request(&config, "foo.example.com", "/", "GET", &[]);
        assert!(m.is_some(), "foo.example.com should match");

        // NEGATIVE: bar.other.com → NO MATCH (hostname not in intersection)
        let m = match_request(&config, "bar.other.com", "/", "GET", &[]);
        assert!(
            m.is_none(),
            "bar.other.com should NOT match (not in listener intersection)"
        );

        // NEGATIVE: baz.example.com → NO MATCH (not the specific intersection)
        let m = match_request(&config, "baz.example.com", "/", "GET", &[]);
        assert!(
            m.is_none(),
            "baz.example.com should NOT match (exact host mismatch)"
        );

        // NEGATIVE: example.com → NO MATCH (wildcard *.example.com doesn't match bare domain)
        let m = match_request(&config, "example.com", "/", "GET", &[]);
        assert!(m.is_none(), "example.com should NOT match");
    }

    // -----------------------------------------------------------------------
    // TEST: Stale route cleanup — removing a route produces 0 routes
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_stale_route_cleanup() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "temp-route".to_string(),
        };
        store.http_routes.insert(
            key.clone(),
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/api".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // First compile: route should exist
        let config_v1 = compile_config(&store);
        assert_eq!(
            config_v1.routes.len(),
            1,
            "should have 1 route after insert"
        );
        let m = match_request(&config_v1, "*", "/api", "GET", &[]);
        assert!(m.is_some(), "/api should match in v1");

        // Remove the route from the store
        store.http_routes.remove(&key);

        // Second compile: route should be gone
        let config_v2 = compile_config(&store);
        assert_eq!(
            config_v2.routes.len(),
            0,
            "should have 0 routes after removal"
        );
        let m = match_request(&config_v2, "*", "/api", "GET", &[]);
        assert!(m.is_none(), "/api should NOT match after route removal");

        // Verify the configs are different (diff detection works)
        assert_ne!(
            config_v1.routes.len(),
            config_v2.routes.len(),
            "configs should differ after route removal"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: OR semantics — multiple match entries in a single rule
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_or_semantics_multiple_match_entries() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        // A single rule with TWO match entries (OR semantics per Gateway API spec).
        // Match entry 1: path=/alpha
        // Match entry 2: path=/beta
        // Both should route to the same backend.
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "or-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![
                        HTTPRouteMatchState {
                            path: Some(("/alpha".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                        HTTPRouteMatchState {
                            path: Some(("/beta".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        },
                    ],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "or-backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // OR semantics: each match entry produces its own RouteConfig
        assert_eq!(
            config.routes.len(),
            2,
            "two match entries should produce two RouteConfigs (OR semantics)"
        );

        // Positive: /alpha matches
        let m = match_request(&config, "*", "/alpha", "GET", &[]);
        assert!(m.is_some(), "/alpha should match (OR entry 1)");
        assert_eq!(m.unwrap().service_name(), "or-backend");

        // Positive: /beta matches
        let m = match_request(&config, "*", "/beta", "GET", &[]);
        assert!(m.is_some(), "/beta should match (OR entry 2)");
        assert_eq!(m.unwrap().service_name(), "or-backend");

        // Negative: /gamma does not match
        let m = match_request(&config, "*", "/gamma", "GET", &[]);
        assert!(m.is_none(), "/gamma should NOT match");
    }

    // -----------------------------------------------------------------------
    // TEST: Mixed exact + prefix path precedence
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_exact_takes_precedence_over_prefix() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "mixed-paths".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    // Rule 1: Prefix / → catch-all backend
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "catch-all".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Rule 2: Exact /specific → specific backend
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/specific".to_string(), "Exact".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "specific-backend".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Exact /specific should beat prefix /
        let m = match_request(&config, "*", "/specific", "GET", &[]);
        assert!(m.is_some(), "/specific should match");
        assert_eq!(
            m.unwrap().service_name(),
            "specific-backend",
            "exact /specific should take precedence over prefix /"
        );

        // /other should fall through to prefix /
        let m = match_request(&config, "*", "/other", "GET", &[]);
        assert!(m.is_some(), "/other should match prefix /");
        assert_eq!(m.unwrap().service_name(), "catch-all");

        // / itself should match prefix /
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(m.is_some(), "/ should match prefix /");
        assert_eq!(m.unwrap().service_name(), "catch-all");
    }

    // -----------------------------------------------------------------------
    // TEST: Longer prefix takes precedence over shorter prefix
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_longer_prefix_takes_precedence() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "prefix-precedence".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    // Prefix / → default
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "default-svc".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Prefix /api → api
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/api".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "api-svc".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // Prefix /api/v2 → api-v2
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/api/v2".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "api-v2-svc".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // /api/v2/users → api-v2-svc (longest prefix /api/v2)
        let m = match_request(&config, "*", "/api/v2/users", "GET", &[]);
        assert!(m.is_some(), "/api/v2/users should match");
        assert_eq!(m.unwrap().service_name(), "api-v2-svc");

        // /api/v1/users → api-svc (prefix /api)
        let m = match_request(&config, "*", "/api/v1/users", "GET", &[]);
        assert!(m.is_some(), "/api/v1/users should match");
        assert_eq!(m.unwrap().service_name(), "api-svc");

        // /other → default-svc (prefix /)
        let m = match_request(&config, "*", "/other", "GET", &[]);
        assert!(m.is_some(), "/other should match prefix /");
        assert_eq!(m.unwrap().service_name(), "default-svc");
    }

    // -----------------------------------------------------------------------
    // TEST: Method matching
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_method_matching() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "method-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    // GET / → get-backend
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: Some("GET".to_string()),
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "get-backend".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    // POST / → post-backend
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/".to_string(), "Prefix".to_string())),
                            headers: vec![],
                            method: Some("POST".to_string()),
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "post-backend".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // GET / → get-backend
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(m.is_some(), "GET / should match");
        assert_eq!(m.unwrap().service_name(), "get-backend");

        // POST / → post-backend
        let m = match_request(&config, "*", "/", "POST", &[]);
        assert!(m.is_some(), "POST / should match");
        assert_eq!(m.unwrap().service_name(), "post-backend");

        // DELETE / → no match (no rule for DELETE)
        let m = match_request(&config, "*", "/", "DELETE", &[]);
        assert!(m.is_none(), "DELETE / should NOT match");
    }

    // -----------------------------------------------------------------------
    // TEST: Gateway listener hostname isolation
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_listener_hostname_isolation() {
        let store = empty_store();

        // Gateway with TWO listeners on different hostnames
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "multi-host-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "multi-host-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "api".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("api.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "web".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("web.example.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        let parent = ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "default".to_string(),
            gateway_name: "multi-host-gw".to_string(),
            section_name: None, // binds to ALL listeners
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        // HTTPRoute with no hostnames → should get both listener hostnames
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "shared-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![], // no hostname restriction
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "shared-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Should produce routes for BOTH listener hostnames
        assert_eq!(
            config.routes.len(),
            2,
            "route should be duplicated for each listener hostname"
        );
        let hosts: Vec<&str> = config.routes.iter().map(|r| r.host.as_str()).collect();
        assert!(
            hosts.contains(&"api.example.com"),
            "should have api.example.com route"
        );
        assert!(
            hosts.contains(&"web.example.com"),
            "should have web.example.com route"
        );

        // Positive: api.example.com matches
        let m = match_request(&config, "api.example.com", "/", "GET", &[]);
        assert!(m.is_some(), "api.example.com should match");

        // Positive: web.example.com matches
        let m = match_request(&config, "web.example.com", "/", "GET", &[]);
        assert!(m.is_some(), "web.example.com should match");

        // NEGATIVE: other.example.com → no match
        let m = match_request(&config, "other.example.com", "/", "GET", &[]);
        assert!(m.is_none(), "other.example.com should NOT match");

        // NEGATIVE: wildcard * → no match (specific hostnames only)
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(
            m.is_none(),
            "wildcard should NOT match specific-host routes"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: Multiple routes across different hostnames — no cross-contamination
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_host_isolation_no_cross_contamination() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        // Route 1: host=api.example.com, path=/data
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "api-route".to_string(),
        };
        store.http_routes.insert(
            key1,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["api.example.com".to_string()],
                parent_refs: vec![parent.clone()],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/data".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "api-backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: host=web.example.com, path=/page
        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "web-route".to_string(),
        };
        store.http_routes.insert(
            key2,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["web.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/page".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "web-backend".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // api.example.com + /data → api-backend
        let m = match_request(&config, "api.example.com", "/data", "GET", &[]);
        assert!(m.is_some(), "api.example.com /data should match");
        assert_eq!(m.unwrap().service_name(), "api-backend");

        // web.example.com + /page → web-backend
        let m = match_request(&config, "web.example.com", "/page", "GET", &[]);
        assert!(m.is_some(), "web.example.com /page should match");
        assert_eq!(m.unwrap().service_name(), "web-backend");

        // CROSS: api.example.com + /page → NO MATCH (wrong host)
        let m = match_request(&config, "api.example.com", "/page", "GET", &[]);
        assert!(
            m.is_none(),
            "api.example.com /page should NOT match (belongs to web host)"
        );

        // CROSS: web.example.com + /data → NO MATCH (wrong host)
        let m = match_request(&config, "web.example.com", "/data", "GET", &[]);
        assert!(
            m.is_none(),
            "web.example.com /data should NOT match (belongs to api host)"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: Route with no path match (catch-all within host)
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_no_path_match_catches_all() {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "default", "gw");

        // Route with no match entries → should match everything
        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "catchall".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![], // no matches = match everything
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "catchall-svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 1);

        // Should match ANY path
        let m = match_request(&config, "*", "/", "GET", &[]);
        assert!(m.is_some(), "/ should match catch-all");
        assert_eq!(m.unwrap().service_name(), "catchall-svc");

        let m = match_request(&config, "*", "/anything/at/all", "POST", &[]);
        assert!(m.is_some(), "any path should match catch-all");
        assert_eq!(m.unwrap().service_name(), "catchall-svc");
    }

    // -----------------------------------------------------------------------
    // TEST: Unaccepted parent ref produces no routes
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_unaccepted_parent_ref_no_routes() {
        let store = empty_store();

        // Gateway exists but we'll create an unaccepted parent ref
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![ListenerState {
                    name: "http".to_string(),
                    port: 80,
                    protocol: "HTTP".to_string(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState {
                        namespaces_from: "Same".to_string(),
                        namespace_selector: None,
                        kinds: None,
                    },
                    tls_cert_refs: vec![],
                    tls_mode: None,
                    external_auth_filters: vec![],

                    tls_cert_blocked: false,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        let rejected_parent = ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: "default".to_string(),
            gateway_name: "gw".to_string(),
            section_name: None,
            port: None,
            accepted: false, // NOT accepted
            resolved_refs: true,
            reject_reason: Some("NotAllowed".to_string()),
        };

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "rejected-route".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![rejected_parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "svc".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Unaccepted parent ref → no listener hostname intersection → no routes
        assert_eq!(
            config.routes.len(),
            0,
            "unaccepted parent ref should produce 0 routes"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: HTTPRouteListenerPortMatching — full pipeline E2E
    // -----------------------------------------------------------------------
    // Gateway with 5 listeners on different port/hostname combos, 3 HTTPRoutes
    // binding to specific ports. Same hostname foo.com must route to different
    // backends depending on the listener port.

    #[test]
    fn test_listener_port_matching_e2e() {
        let store = empty_store();

        // Gateway "port-gw" with 5 listeners:
        //   listener-1: foo.com on port 80
        //   listener-2: bar.com on port 80
        //   listener-3: foo.com on port 8080
        //   listener-4: bar.com on port 8080
        //   listener-5: foo.com on port 8090
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "port-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "port-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "listener-1".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("foo.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-2".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-3".to_string(),
                        port: 8080,
                        protocol: "HTTP".to_string(),
                        hostname: Some("foo.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-4".to_string(),
                        port: 8080,
                        protocol: "HTTP".to_string(),
                        hostname: Some("bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-5".to_string(),
                        port: 8090,
                        protocol: "HTTP".to_string(),
                        hostname: Some("foo.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Route 1: bound to listener-1 (foo.com:80) → v1
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-v1".to_string(),
        };
        store.http_routes.insert(
            key1,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["foo.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "port-gw".to_string(),
                    section_name: Some("listener-1".to_string()),
                    port: Some(80),
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: bound to listener-3 + listener-4 (port 8080) → v2
        // Hostnames: foo.com, bar.com
        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-v2".to_string(),
        };
        store.http_routes.insert(
            key2,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["foo.com".to_string(), "bar.com".to_string()],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".to_string(),
                        gateway_name: "port-gw".to_string(),
                        section_name: Some("listener-3".to_string()),
                        port: Some(8080),
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".to_string(),
                        gateway_name: "port-gw".to_string(),
                        section_name: Some("listener-4".to_string()),
                        port: Some(8080),
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                ],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v2".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 3: bound to listener-5 (foo.com:8090) → v3
        let key3 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-v3".to_string(),
        };
        store.http_routes.insert(
            key3,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["foo.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "port-gw".to_string(),
                    section_name: Some("listener-5".to_string()),
                    port: Some(8090),
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v3".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(&store, "default", "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(&store, "default", "infra-backend-v2", 8080, &["10.0.0.2"]);
        add_endpoints(&store, "default", "infra-backend-v3", 8080, &["10.0.0.3"]);

        let config = compile_config(&store);

        // foo.com on port 80 → v1
        let m = match_request_on_port(&config, "foo.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "foo.com:80 should match v1");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v1");

        // foo.com on port 8080 → v2
        let m = match_request_on_port(&config, "foo.com", "/", "GET", &[], 8080);
        assert!(m.is_some(), "foo.com:8080 should match v2");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v2");

        // bar.com on port 8080 → v2
        let m = match_request_on_port(&config, "bar.com", "/", "GET", &[], 8080);
        assert!(m.is_some(), "bar.com:8080 should match v2");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v2");

        // foo.com on port 8090 → v3
        let m = match_request_on_port(&config, "foo.com", "/", "GET", &[], 8090);
        assert!(m.is_some(), "foo.com:8090 should match v3");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");

        // bar.com on port 8090 → None (no route binds bar.com to port 8090)
        let m = match_request_on_port(&config, "bar.com", "/", "GET", &[], 8090);
        assert!(
            m.is_none(),
            "bar.com:8090 should NOT match, but got: {:?}",
            m.map(|m| m.service_name().to_string())
        );
    }

    // -----------------------------------------------------------------------
    // TEST: HTTPRouteListenerHostnameMatching — wildcard domains with ports
    // -----------------------------------------------------------------------
    // Gateway with 4 listeners (all port 80): bar.com, foo.bar.com, *.bar.com, *.foo.com
    // 3 routes: v1→listener-1(bar.com), v2→listener-2(foo.bar.com), v3→listener-3+4(*.bar.com + *.foo.com)
    // Tests that wildcard domain matching works when listener_port is set.

    #[test]
    fn test_listener_hostname_wildcard_matching_e2e() {
        let store = empty_store();

        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "hostname-gw".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "hostname-gw".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "listener-1".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-2".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("foo.bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-3".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("*.bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-4".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("*.foo.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Route v1 → listener-1 (bar.com)
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-v1".to_string(),
        };
        store.http_routes.insert(
            key1,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: "hostname-gw".to_string(),
                    section_name: Some("listener-1".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route v3 → listener-3 (*.bar.com) + listener-4 (*.foo.com)
        let key3 = NamespacedName {
            namespace: "default".to_string(),
            name: "route-v3".to_string(),
        };
        store.http_routes.insert(
            key3,
            HTTPRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".to_string(),
                        gateway_name: "hostname-gw".to_string(),
                        section_name: Some("listener-3".to_string()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".to_string(),
                        gateway_name: "hostname-gw".to_string(),
                        section_name: Some("listener-4".to_string()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                ],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "infra-backend-v3".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(&store, "default", "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(&store, "default", "infra-backend-v3", 8080, &["10.0.0.3"]);

        let config = compile_config(&store);

        // bar.com on port 80 → v1 (exact match)
        let m = match_request_on_port(&config, "bar.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "bar.com:80 should match v1");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v1");

        // baz.bar.com on port 80 → v3 (wildcard *.bar.com)
        let m = match_request_on_port(&config, "baz.bar.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "baz.bar.com:80 should match v3 via *.bar.com");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");

        // boo.bar.com on port 80 → v3 (wildcard *.bar.com)
        let m = match_request_on_port(&config, "boo.bar.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "boo.bar.com:80 should match v3 via *.bar.com");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");

        // multiple.prefixes.bar.com on port 80 → v3 (wildcard *.bar.com)
        let m = match_request_on_port(&config, "multiple.prefixes.bar.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "multiple.prefixes.bar.com:80 should match v3");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");

        // sub.foo.com on port 80 → v3 (wildcard *.foo.com)
        let m = match_request_on_port(&config, "sub.foo.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "sub.foo.com:80 should match v3 via *.foo.com");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");

        // multiple.prefixes.foo.com on port 80 → v3 (wildcard *.foo.com)
        let m = match_request_on_port(&config, "multiple.prefixes.foo.com", "/", "GET", &[], 80);
        assert!(m.is_some(), "multiple.prefixes.foo.com:80 should match v3");
        assert_eq!(m.unwrap().service_name(), "infra-backend-v3");
    }

    // -----------------------------------------------------------------------
    // GRPC conformance E2E tests
    // -----------------------------------------------------------------------

    // Helper: set up a gateway and return a parent ref for GRPC routes
    fn setup_grpc_gateway_no_hostname(store: &ConfigStore, ns: &str, name: &str) -> ParentRefState {
        setup_gateway_no_hostname(store, ns, name)
    }

    // -----------------------------------------------------------------------
    // TEST: GRPCExactMethodMatching
    // -----------------------------------------------------------------------
    // Gateway: same-namespace (port 80, no hostname)
    // GRPCRoute: exact-matching with 2 rules:
    //   Rule 1: service=GrpcEcho method=Echo → v1
    //   Rule 2: service=GrpcEcho method=EchoTwo → v2
    // Expected: Echo→v1, EchoTwo→v2, EchoThree→no match

    #[test]
    fn test_grpc_exact_method_matching_e2e() {
        let store = empty_store();
        let parent = setup_grpc_gateway_no_hostname(&store, "default", "same-namespace");

        let svc = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "exact-matching".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    // Rule 1: Echo → v1
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some(svc.to_string()),
                            method: Some("Echo".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 2: EchoTwo → v2
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some(svc.to_string()),
                            method: Some("EchoTwo".to_string()),
                            match_type: "Exact".to_string(),
                            headers: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v2".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v1",
            8080,
            &["10.0.0.1"],
        );
        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v2",
            8080,
            &["10.0.0.2"],
        );

        let config = compile_config(&store);

        let echo_path = format!("/{}/Echo", svc);
        let echo_two_path = format!("/{}/EchoTwo", svc);
        let echo_three_path = format!("/{}/EchoThree", svc);

        // Positive: Echo → v1
        let m = match_request(&config, "*", &echo_path, "POST", &[]);
        assert!(m.is_some(), "gRPC Echo should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");

        // Positive: EchoTwo → v2
        let m = match_request(&config, "*", &echo_two_path, "POST", &[]);
        assert!(m.is_some(), "gRPC EchoTwo should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v2");

        // Negative: EchoThree → no match (no route for this method)
        let m = match_request(&config, "*", &echo_three_path, "POST", &[]);
        assert!(
            m.is_none(),
            "gRPC EchoThree should NOT match any route, got: {:?}",
            m.map(|m| m.service_name().to_string())
        );
    }

    // -----------------------------------------------------------------------
    // TEST: GRPCRouteHeaderMatching
    // -----------------------------------------------------------------------
    // GRPCRoute: grpc-header-matching with 5 rules using header (metadata) matching:
    //   Rule 1: header version=one → v1
    //   Rule 2: header version=two → v2
    //   Rule 3: headers version=two AND color=orange → v1 (more specific wins)
    //   Rule 4: TWO match entries: color=blue OR color=green → v1 (OR semantics)
    //   Rule 5: TWO match entries: color=red OR color=yellow → v2

    #[test]
    fn test_grpc_header_matching_e2e() {
        // Matches the EXACT conformance test YAML: header-only rules with NO
        // service/method match. All routes compile with path "/" (Prefix).
        let store = empty_store();
        let parent = setup_grpc_gateway_no_hostname(&store, "default", "same-namespace");

        // The conformance test sends requests to /service/Echo path, but the
        // GRPCRoute rules have NO method field — only headers. The service/method
        // path is irrelevant; routing is purely by headers.
        let request_path = "/gateway_api_conformance.echo_basic.grpcecho.GrpcEcho/Echo";

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-header-matching".to_string(),
        };
        store.grpc_routes.insert(
            key,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    // Rule 1: version=one → v1 (NO service/method)
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: None,
                            method: None,
                            match_type: "Exact".to_string(),
                            headers: vec![(
                                "version".to_string(),
                                "one".to_string(),
                                "Exact".to_string(),
                            )],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 2: version=two → v2
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: None,
                            method: None,
                            match_type: "Exact".to_string(),
                            headers: vec![(
                                "version".to_string(),
                                "two".to_string(),
                                "Exact".to_string(),
                            )],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v2".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 3: version=two AND color=orange → v1 (more headers = more specific)
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: None,
                            method: None,
                            match_type: "Exact".to_string(),
                            headers: vec![
                                (
                                    "version".to_string(),
                                    "two".to_string(),
                                    "Exact".to_string(),
                                ),
                                (
                                    "color".to_string(),
                                    "orange".to_string(),
                                    "Exact".to_string(),
                                ),
                            ],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 4: color=blue OR color=green → v1 (OR = 2 match entries)
                    GRPCRouteRuleState {
                        matches: vec![
                            GRPCRouteMatchState {
                                service: None,
                                method: None,
                                match_type: "Exact".to_string(),
                                headers: vec![(
                                    "color".to_string(),
                                    "blue".to_string(),
                                    "Exact".to_string(),
                                )],
                            },
                            GRPCRouteMatchState {
                                service: None,
                                method: None,
                                match_type: "Exact".to_string(),
                                headers: vec![(
                                    "color".to_string(),
                                    "green".to_string(),
                                    "Exact".to_string(),
                                )],
                            },
                        ],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v1".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    // Rule 5: color=red OR color=yellow → v2
                    GRPCRouteRuleState {
                        matches: vec![
                            GRPCRouteMatchState {
                                service: None,
                                method: None,
                                match_type: "Exact".to_string(),
                                headers: vec![(
                                    "color".to_string(),
                                    "red".to_string(),
                                    "Exact".to_string(),
                                )],
                            },
                            GRPCRouteMatchState {
                                service: None,
                                method: None,
                                match_type: "Exact".to_string(),
                                headers: vec![(
                                    "color".to_string(),
                                    "yellow".to_string(),
                                    "Exact".to_string(),
                                )],
                            },
                        ],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: "default".to_string(),
                            name: "grpc-infra-backend-v2".to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v1",
            8080,
            &["10.0.0.1"],
        );
        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v2",
            8080,
            &["10.0.0.2"],
        );

        let config = compile_config(&store);

        // Test case 1: version=one → v1
        let m = match_request(&config, "*", request_path, "POST", &[("version", "one")]);
        assert!(m.is_some(), "version=one should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");

        // Test case 2: version=two → v2
        let m = match_request(&config, "*", request_path, "POST", &[("version", "two")]);
        assert!(m.is_some(), "version=two should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v2");

        // Test case 3: version=two AND color=orange → v1 (Rule 3 more specific, wins over Rule 2)
        let m = match_request(
            &config,
            "*",
            request_path,
            "POST",
            &[("version", "two"), ("color", "orange")],
        );
        assert!(m.is_some(), "version=two + color=orange should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");

        // Test case 4: color=blue → v1 (Rule 4 first OR entry)
        let m = match_request(&config, "*", request_path, "POST", &[("color", "blue")]);
        assert!(m.is_some(), "color=blue should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");

        // Test case 5: color=green → v1 (Rule 4 second OR entry)
        let m = match_request(&config, "*", request_path, "POST", &[("color", "green")]);
        assert!(m.is_some(), "color=green should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");

        // Test case 6: color=red → v2 (Rule 5 first OR entry)
        let m = match_request(&config, "*", request_path, "POST", &[("color", "red")]);
        assert!(m.is_some(), "color=red should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v2");

        // Test case 7: color=yellow → v2 (Rule 5 second OR entry)
        let m = match_request(&config, "*", request_path, "POST", &[("color", "yellow")]);
        assert!(m.is_some(), "color=yellow should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v2");

        // Test case 8: no headers → no match (all rules require headers)
        let m = match_request(&config, "*", request_path, "POST", &[]);
        assert!(
            m.is_none(),
            "no headers should NOT match, got: {:?}",
            m.map(|m| m.service_name().to_string())
        );

        // Test case 9: version=three → no match
        let m = match_request(&config, "*", request_path, "POST", &[("version", "three")]);
        assert!(
            m.is_none(),
            "version=three should NOT match, got: {:?}",
            m.map(|m| m.service_name().to_string())
        );

        // Test case 10: color=purple → no match
        let m = match_request(&config, "*", request_path, "POST", &[("color", "purple")]);
        assert!(
            m.is_none(),
            "color=purple should NOT match, got: {:?}",
            m.map(|m| m.service_name().to_string())
        );

        // Test case 11: version=one with extra headers still matches v1
        let m = match_request(
            &config,
            "*",
            request_path,
            "POST",
            &[("version", "one"), ("extra", "stuff")],
        );
        assert!(m.is_some(), "version=one with extra headers should match");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");
    }

    // -----------------------------------------------------------------------
    // TEST: GRPCRouteListenerHostnameMatching
    // -----------------------------------------------------------------------
    // Creates its OWN Gateway with 4 listeners: bar.com, foo.bar.com, *.bar.com, *.foo.com
    // 3 GRPCRoutes bound to different listeners by sectionName
    // Expected: hostname-based routing (exact + wildcard)

    #[test]
    fn test_grpc_listener_hostname_matching_e2e() {
        let store = empty_store();

        let svc = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";
        let request_path = format!("/{}/Echo", svc);

        // Gateway with 4 listeners, all on port 80
        let gw_key = NamespacedName {
            namespace: "default".to_string(),
            name: "httproute-listener-hostname-matching".to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: "httproute-listener-hostname-matching".to_string(),
                namespace: "default".to_string(),
                listeners: vec![
                    ListenerState {
                        name: "listener-1".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-2".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("foo.bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-3".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("*.bar.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                    ListenerState {
                        name: "listener-4".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some("*.foo.com".to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    },
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        let gw_name = "httproute-listener-hostname-matching";

        // Route 1: bound to listener-1 (bar.com), hostname bar.com → v1
        let key1 = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route-bar".to_string(),
        };
        store.grpc_routes.insert(
            key1,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["bar.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: gw_name.to_string(),
                    section_name: Some("listener-1".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some(svc.to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-infra-backend-v1".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: bound to listener-2 (foo.bar.com) → v2
        let key2 = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route-foo-bar".to_string(),
        };
        store.grpc_routes.insert(
            key2,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec!["foo.bar.com".to_string()],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "default".to_string(),
                    gateway_name: gw_name.to_string(),
                    section_name: Some("listener-2".to_string()),
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some(svc.to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-infra-backend-v2".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 3: bound to listener-3 (*.bar.com) and listener-4 (*.foo.com) → v3
        let key3 = NamespacedName {
            namespace: "default".to_string(),
            name: "grpc-route-wildcard".to_string(),
        };
        store.grpc_routes.insert(
            key3,
            GRPCRouteState {
                namespace: "default".to_string(),
                hostnames: vec![],
                parent_refs: vec![
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".to_string(),
                        gateway_name: gw_name.to_string(),
                        section_name: Some("listener-3".to_string()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                    ParentRefState {
                        parent_kind: ParentKind::Gateway,
                        gateway_namespace: "default".to_string(),
                        gateway_name: gw_name.to_string(),
                        section_name: Some("listener-4".to_string()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    },
                ],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some(svc.to_string()),
                        method: None,
                        match_type: "Exact".to_string(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: "default".to_string(),
                        name: "grpc-infra-backend-v3".to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v1",
            8080,
            &["10.0.0.1"],
        );
        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v2",
            8080,
            &["10.0.0.2"],
        );
        add_endpoints(
            &store,
            "default",
            "grpc-infra-backend-v3",
            8080,
            &["10.0.0.3"],
        );

        let config = compile_config(&store);

        // bar.com on port 80 → v1 (exact match on listener-1)
        let m = match_request_on_port(&config, "bar.com", &request_path, "POST", &[], 80);
        assert!(m.is_some(), "bar.com:80 should match v1");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v1");

        // foo.bar.com on port 80 → v2 (exact match on listener-2)
        let m = match_request_on_port(&config, "foo.bar.com", &request_path, "POST", &[], 80);
        assert!(m.is_some(), "foo.bar.com:80 should match v2");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v2");

        // baz.bar.com on port 80 → v3 (wildcard *.bar.com from listener-3)
        let m = match_request_on_port(&config, "baz.bar.com", &request_path, "POST", &[], 80);
        assert!(m.is_some(), "baz.bar.com:80 should match v3 via *.bar.com");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v3");

        // sub.foo.com on port 80 → v3 (wildcard *.foo.com from listener-4)
        let m = match_request_on_port(&config, "sub.foo.com", &request_path, "POST", &[], 80);
        assert!(m.is_some(), "sub.foo.com:80 should match v3 via *.foo.com");
        assert_eq!(m.unwrap().service_name(), "grpc-infra-backend-v3");
    }

    // -----------------------------------------------------------------------
    // Policy E2E tests: verify policies flow through the full pipeline
    // ConfigStore → compile_config → compiled RouteConfig/BackendGroup fields
    // -----------------------------------------------------------------------

    /// Helper: create a simple HTTPRoute with one rule (Prefix /) targeting a single backend.
    fn add_simple_http_route(
        store: &ConfigStore,
        ns: &str,
        route_name: &str,
        parent: ParentRefState,
        backend_name: &str,
    ) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: route_name.to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/".to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: backend_name.to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
        add_endpoints(store, ns, backend_name, 8080, &["10.0.0.1"]);
    }

    /// Helper: create a PolicyTargetKey targeting a whole Service.
    fn service_target(ns: &str, name: &str) -> PolicyTargetKey {
        PolicyTargetKey {
            namespace: ns.to_string(),
            name: name.to_string(),
            section_name: None,
        }
    }

    /// Helper: create a PolicyTargetKey targeting a specific Service port (sectionName).
    fn service_target_with_section(ns: &str, name: &str, section: &str) -> PolicyTargetKey {
        PolicyTargetKey {
            namespace: ns.to_string(),
            name: name.to_string(),
            section_name: Some(section.to_string()),
        }
    }

    /// Helper: register a service port name mapping (used for BackendTLSPolicy sectionName resolution).
    fn add_service_port_name(store: &ConfigStore, ns: &str, svc: &str, port: u16, port_name: &str) {
        store.service_port_names.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: svc.to_string(),
                port,
            },
            port_name.to_string(),
        );
    }

    /// Helper: add an HTTPRoute rule with exact path match to a specific backend on a given port.
    #[allow(clippy::too_many_arguments)]
    fn add_http_route_with_exact_path_and_port(
        store: &ConfigStore,
        ns: &str,
        route_name: &str,
        parent: ParentRefState,
        hostname: &str,
        path: &str,
        backend_name: &str,
        backend_port: u16,
    ) {
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: route_name.to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec![hostname.to_string()],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some((path.to_string(), "Exact".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: backend_name.to_string(),
                        port: backend_port,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
        add_endpoints(store, ns, backend_name, backend_port, &["10.0.0.1"]);
    }

    // -----------------------------------------------------------------------
    // TEST: HTTPRoute rule-level retry
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_httproute_retry_rules_from_conformance_yaml() {
        // httproute-retry.yaml: two PathPrefix rules on same-namespace with
        // different codes/attempts; the compiled route carries each rule's own.
        let store = empty_store();
        let parent =
            setup_gateway_no_hostname(&store, "gateway-conformance-infra", "same-namespace");
        let rule = |prefix: &str, codes: Vec<u16>, attempts: u32| HTTPRouteRuleState {
            matches: vec![HTTPRouteMatchState {
                path: Some((prefix.to_string(), "Prefix".to_string())),
                headers: vec![],
                method: None,
                query_params: vec![],
            }],
            filters: vec![],
            backend_refs: vec![BackendRefState {
                namespace: "gateway-conformance-infra".to_string(),
                name: "infra-backend-v3".to_string(),
                port: 8080,
                weight: 1,
                filters: vec![],
            }],
            request_timeout_ms: None,
            backend_request_timeout_ms: None,
            retry: Some(crate::store::RouteRetryState {
                codes,
                attempts,
                backoff_ms: None,
            }),
        };
        store.http_routes.insert(
            NamespacedName {
                namespace: "gateway-conformance-infra".to_string(),
                name: "retries".to_string(),
            },
            HTTPRouteState {
                namespace: "gateway-conformance-infra".to_string(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    rule("/retry/code-500-attempts-3", vec![500], 3),
                    rule("/retry/code-all-attempts-2", vec![500, 502, 503, 504], 2),
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );
        add_endpoints(
            &store,
            "gateway-conformance-infra",
            "infra-backend-v3",
            8080,
            &["10.0.0.3"],
        );

        let config = compile_config(&store);
        let r1 = match_request(&config, "*", "/retry/code-500-attempts-3", "GET", &[])
            .expect("rule 1 matches")
            .route;
        assert_eq!(r1.max_retries, 3);
        assert_eq!(r1.retry_codes, vec![500]);
        let r2 = match_request(&config, "*", "/retry/code-all-attempts-2", "GET", &[])
            .expect("rule 2 matches")
            .route;
        assert_eq!(r2.max_retries, 2);
        assert_eq!(r2.retry_codes, vec![500, 502, 503, 504]);
        assert_eq!(config.routes.len(), 2);
    }

    // =======================================================================
    // BackendTLSPolicy conformance tests
    //
    // These tests mirror the 6 Gateway API conformance tests for BackendTLSPolicy.
    // They verify that the compiler correctly attaches TLS config to BackendGroups,
    // handles conflict resolution, and propagates SAN fields.
    //
    // What we test here (catches 99% of issues):
    //   - Compiler: policy attaches TLS config to correct BackendGroup
    //   - Compiler: sectionName scoping (specific port vs all ports)
    //   - Compiler: conflict resolution (oldest wins, sectionName scope)
    //   - Compiler: accepted=false → no TLS config
    //   - Compiler: SAN fields compile through
    //   - Pipeline: full store → compile → verify backend has TLS config
    //
    // What only the cluster can verify:
    //   - Actual TLS handshake success/failure
    //   - 5xx responses from failed TLS connections
    //   - ConfigMap reconciliation (K8s watch events)
    //   - Status condition observedGeneration bumps
    // =======================================================================

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — exact replica of backendtlspolicy.go + backendtlspolicy.yaml
    // "HTTP request sent to Service with valid BackendTLSPolicy should succeed"
    //
    // Setup from YAML:
    //   Gateway: same-namespace (port 80, HTTP, no hostname)
    //   HTTPRoute: backendtlspolicy, hostname abc.example.com, parentRef same-namespace
    //     Rule: exact /backendtlspolicy → backendtlspolicy-test:443
    //   Service: backendtlspolicy-test port 443 targetPort 8443, portName "btls"
    //   BackendTLSPolicy: normative-test, targets backendtlspolicy-test sectionName "btls"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_valid() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        // Service port mapping: 443 → 8443 (matching conformance YAML)
        store.service_port_map.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: "backendtlspolicy-test".to_string(),
                port: 443,
            },
            8443,
        );
        add_service_port_name(&store, ns, "backendtlspolicy-test", 443, "btls");

        // HTTPRoute → backendtlspolicy-test:443, exact path /backendtlspolicy
        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "backendtlspolicy",
            parent,
            "abc.example.com",
            "/backendtlspolicy",
            "backendtlspolicy-test",
            443,
        );

        // Valid BackendTLSPolicy targeting the service port
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "normative-test".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(
                    ns,
                    "backendtlspolicy-test",
                    "btls",
                )],
                refs_resolved: true,
                ca_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"
                    .to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Route should match on host abc.example.com (not wildcard)
        let m = match_request(&config, "abc.example.com", "/backendtlspolicy", "GET", &[]);
        assert!(
            m.is_some(),
            "request to abc.example.com /backendtlspolicy should match"
        );
        assert_eq!(m.unwrap().service_name(), "backendtlspolicy-test");

        // BackendGroup should have backend_tls config
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-test" && b.port == 443)
            .expect("backendtlspolicy-test:443 should be in backends");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("backend_tls should be set on backend with valid BackendTLSPolicy");
        assert_eq!(tls.hostname, "abc.example.com");
        assert!(
            !tls.ca_cert_pem.is_empty(),
            "CA cert PEM should be populated"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: Exact replica of backendtlspolicy-conflict-resolution.yaml
    // Full HTTPRoute with 4 rules, all backends on port 443
    // Verifies all 4 paths compile and route correctly
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_conflict_resolution_full_route() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        // Services with port 443 → targetPort 8443
        for svc in &[
            "backendtlspolicy-conflicted-without-section-name-test",
            "backendtlspolicy-conflicted-with-section-name-test",
            "backendtlspolicy-not-conflicted-test",
        ] {
            store.service_port_map.insert(
                ServiceKey {
                    namespace: ns.to_string(),
                    name: svc.to_string(),
                    port: 443,
                },
                8443,
            );
            add_endpoints(&store, ns, svc, 8443, &["10.0.0.1"]);
        }
        // not-conflicted-test also has port 8443
        store.service_port_map.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: "backendtlspolicy-not-conflicted-test".to_string(),
                port: 8443,
            },
            8443,
        );

        // HTTPRoute with 4 rules (exact match from conformance YAML)
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: "backendtlspolicy-conflict-resolution".to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec!["abc.example.com".to_string()],
                parent_refs: vec![parent],
                rules: vec![
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some((
                                "/backendtlspolicy-conflicted-without-section-name".to_string(),
                                "Exact".to_string(),
                            )),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.to_string(),
                            name: "backendtlspolicy-conflicted-without-section-name-test"
                                .to_string(),
                            port: 443,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some((
                                "/backendtlspolicy-conflicted-with-section-name".to_string(),
                                "Exact".to_string(),
                            )),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.to_string(),
                            name: "backendtlspolicy-conflicted-with-section-name-test".to_string(),
                            port: 443,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some((
                                "/backendtlspolicy-not-conflicted-with-section-name".to_string(),
                                "Exact".to_string(),
                            )),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.to_string(),
                            name: "backendtlspolicy-not-conflicted-test".to_string(),
                            port: 443,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some((
                                "/backendtlspolicy-not-conflicted-without-section-name".to_string(),
                                "Exact".to_string(),
                            )),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.to_string(),
                            name: "backendtlspolicy-not-conflicted-test".to_string(),
                            port: 8443,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // All 4 paths should route correctly on host abc.example.com
        let m1 = match_request(
            &config,
            "abc.example.com",
            "/backendtlspolicy-conflicted-without-section-name",
            "GET",
            &[],
        );
        assert!(
            m1.is_some(),
            "path /backendtlspolicy-conflicted-without-section-name should match"
        );
        assert_eq!(
            m1.unwrap().service_name(),
            "backendtlspolicy-conflicted-without-section-name-test"
        );

        let m2 = match_request(
            &config,
            "abc.example.com",
            "/backendtlspolicy-conflicted-with-section-name",
            "GET",
            &[],
        );
        assert!(
            m2.is_some(),
            "path /backendtlspolicy-conflicted-with-section-name should match"
        );
        assert_eq!(
            m2.unwrap().service_name(),
            "backendtlspolicy-conflicted-with-section-name-test"
        );

        let m3 = match_request(
            &config,
            "abc.example.com",
            "/backendtlspolicy-not-conflicted-with-section-name",
            "GET",
            &[],
        );
        assert!(
            m3.is_some(),
            "path /backendtlspolicy-not-conflicted-with-section-name should match"
        );
        assert_eq!(
            m3.unwrap().service_name(),
            "backendtlspolicy-not-conflicted-test"
        );

        let m4 = match_request(
            &config,
            "abc.example.com",
            "/backendtlspolicy-not-conflicted-without-section-name",
            "GET",
            &[],
        );
        assert!(
            m4.is_some(),
            "path /backendtlspolicy-not-conflicted-without-section-name should match"
        );
        assert_eq!(
            m4.unwrap().service_name(),
            "backendtlspolicy-not-conflicted-test"
        );

        // Verify route count — should be 4 routes (one per rule)
        let abc_routes: Vec<_> = config
            .routes
            .iter()
            .filter(|r| r.host == "abc.example.com")
            .collect();
        assert_eq!(
            abc_routes.len(),
            4,
            "should compile 4 routes for abc.example.com, got {}",
            abc_routes.len()
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — hostname mismatch policy still compiles
    // (the actual TLS failure happens at connection time, not compile time)
    // Mirrors: backendtlspolicy.go "BackendTLSPolicy with mismatched hostname"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_hostname_mismatch_compiles() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "backendtlspolicy",
            parent,
            "abc.example.org",
            "/backendtlspolicy-host-mismatch",
            "backendtlspolicy-host-mismatch-test",
            443,
        );
        add_service_port_name(
            &store,
            ns,
            "backendtlspolicy-host-mismatch-test",
            443,
            "btls",
        );

        // Policy with hostname that doesn't match the backend cert
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "host-mismatch".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(
                    ns,
                    "backendtlspolicy-host-mismatch-test",
                    "btls",
                )],
                refs_resolved: true,
                ca_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"
                    .to_string(),
                hostname: "mismatch.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Route should still match (mismatch is a runtime TLS error, not a compile error)
        let m = match_request(
            &config,
            "abc.example.org",
            "/backendtlspolicy-host-mismatch",
            "GET",
            &[],
        );
        assert!(
            m.is_some(),
            "route should match even with hostname mismatch policy"
        );

        // Backend should have the mismatched TLS config (proxy will fail at TLS handshake)
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-host-mismatch-test")
            .expect("backend should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("backend_tls should be set even for mismatch");
        assert_eq!(tls.hostname, "mismatch.example.com");
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — unaccepted policy NOT applied
    // Mirrors: backendtlspolicy-invalid-ca-certificate-ref.go
    // When controller marks policy as not accepted (bad cert ref), compiler
    // should NOT attach TLS config.
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — unaccepted policy + appProtocol HTTPS
    // Mirrors: backendtlspolicy-invalid-ca-certificate-ref.yaml
    //   Service has appProtocol: HTTPS. Policy is not accepted (bad CA ref).
    //   The route should compile with upstream_tls enabled (from appProtocol),
    //   so the proxy attempts TLS → fails → returns 5xx (not 400 from plain HTTP).
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_unaccepted_not_applied() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "backendtlspolicy-invalid",
            parent,
            "abc.example.com",
            "/backendtlspolicy-nonexistent-ca-certificate-ref",
            "backendtlspolicy-nonexistent-test",
            443,
        );

        // Service has appProtocol: HTTPS (matching conformance YAML)
        store.service_app_protocols.insert(
            ServiceKey {
                namespace: ns.to_string(),
                name: "backendtlspolicy-nonexistent-test".to_string(),
                port: 443,
            },
            "HTTPS".to_string(),
        );

        // Policy with accepted=false (controller rejected due to bad CA cert ref)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "nonexistent-ca".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target(ns, "backendtlspolicy-nonexistent-test")],
                refs_resolved: false,
                ca_cert_pem: String::new(),
                // no cert resolved
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
                // NOT accepted
            },
        );

        let config = compile_config(&store);

        // Route should still match (the HTTPRoute is valid)
        let m = match_request(
            &config,
            "abc.example.com",
            "/backendtlspolicy-nonexistent-ca-certificate-ref",
            "GET",
            &[],
        );
        assert!(m.is_some(), "route should match");
        let route = m.unwrap().route;

        // upstream_tls should be enabled (from appProtocol: HTTPS), even though
        // BackendTLSPolicy is not accepted. This ensures the proxy attempts TLS
        // and returns 502 (TLS failure) instead of 400 (plain HTTP to TLS backend).
        assert!(
            route.upstream_tls.is_some(),
            "route should have upstream_tls enabled from appProtocol: HTTPS"
        );
        assert!(
            route.upstream_tls.as_ref().unwrap().enabled,
            "upstream_tls should be enabled"
        );

        // Backend should carry an explicit invalid BackendTlsConfig marker so the
        // dataplane fails closed instead of downgrading to plaintext.
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-nonexistent-test")
            .expect("backend group should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("unaccepted BackendTLSPolicy should emit invalid backend_tls marker");
        assert!(
            tls.invalid,
            "unaccepted BackendTLSPolicy must set invalid=true"
        );
        assert!(
            tls.ca_cert_pem.is_empty(),
            "invalid BackendTLSPolicy must not carry CA PEM"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — invalid kind policy fails closed
    // Mirrors: backendtlspolicy-invalid-kind.go
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_invalid_kind_not_applied() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "backendtlspolicy-invalid-kind-test",
            parent,
            "abc.example.com",
            "/backendtlspolicy-invalid-kind",
            "backendtlspolicy-invalid-kind-test",
            443,
        );

        // Policy with accepted=false (controller rejected due to invalid CACertRef kind)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "invalid-kind".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target(ns, "backendtlspolicy-invalid-kind-test")],
                refs_resolved: false,
                ca_cert_pem: String::new(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
                // rejected by controller
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-invalid-kind-test")
            .expect("backend group should exist");
        let tls = backend.backend_tls.as_ref().expect(
            "rejected BackendTLSPolicy (invalid kind) should emit invalid backend_tls marker",
        );
        assert!(
            tls.invalid,
            "rejected BackendTLSPolicy must set invalid=true"
        );
        assert!(
            tls.ca_cert_pem.is_empty(),
            "invalid BackendTLSPolicy must not carry CA PEM"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy conflict resolution — two policies same target, oldest wins
    // Mirrors: backendtlspolicy-conflict-resolution.go
    //   "Conflicting BackendTLSPolicies targeting the same Service without a section name"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_conflict_oldest_wins() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        let svc = "backendtlspolicy-conflicted-without-section-name-test";
        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "backendtlspolicy-conflict-resolution",
            parent,
            "abc.example.com",
            "/backendtlspolicy-conflicted-without-section-name",
            svc,
            443,
        );

        // Policy 1: older (should win)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "conflicted-without-section-name-1".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target(ns, svc)],
                refs_resolved: true,
                ca_cert_pem: "-----BEGIN CERTIFICATE-----\nCA1\n-----END CERTIFICATE-----"
                    .to_string(),
                hostname: "other.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::from_second(1000).unwrap(),
                )),
            },
        );

        // Policy 2: newer (should lose — Conflicted)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "conflicted-without-section-name-2".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target(ns, svc)],
                refs_resolved: true,
                ca_cert_pem: "-----BEGIN CERTIFICATE-----\nCA2\n-----END CERTIFICATE-----"
                    .to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::from_second(2000).unwrap(),
                )),
                // controller hasn't marked it conflicted yet; compiler resolves conflict
            },
        );

        let config = compile_config(&store);

        // The oldest policy should win
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == svc)
            .expect("backend should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("winning policy should set backend_tls");
        assert_eq!(
            tls.hostname, "other.example.com",
            "oldest policy (hostname=other.example.com) should win conflict"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy conflict — same sectionName, oldest wins
    // Mirrors: backendtlspolicy-conflict-resolution.go
    //   "Conflicting BackendTLSPolicies targeting the same Service with the same section name"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_conflict_same_section_name() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        let svc = "backendtlspolicy-conflicted-with-section-name-test";
        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "conflict-section",
            parent,
            "abc.example.com",
            "/backendtlspolicy-conflicted-with-section-name",
            svc,
            443,
        );
        add_service_port_name(&store, ns, svc, 443, "https-1");

        // Policy 1 with sectionName: older (should win)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "conflicted-with-section-name-1".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(ns, svc, "https-1")],
                refs_resolved: true,
                ca_cert_pem: "CA1".to_string(),
                hostname: "other.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::from_second(1000).unwrap(),
                )),
            },
        );

        // Policy 2 with same sectionName: newer (should lose)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "conflicted-with-section-name-2".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(ns, svc, "https-1")],
                refs_resolved: true,
                ca_cert_pem: "CA2".to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::from_second(2000).unwrap(),
                )),
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == svc && b.port == 443)
            .expect("backend should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("winning policy should set backend_tls");
        assert_eq!(
            tls.hostname, "other.example.com",
            "oldest policy with same sectionName should win"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — sectionName + no sectionName = NO conflict
    // Mirrors: backendtlspolicy-conflict-resolution.go
    //   "BackendTLSPolicies targeting the same Service with and without a section name"
    //   Both should be accepted. sectionName policy applies to that port;
    //   no-sectionName policy applies to other ports.
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_section_vs_no_section_no_conflict() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        let svc = "backendtlspolicy-not-conflicted-test";

        // Route 1: /with-section → svc:443 (port name "https-1")
        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "not-conflicted-with",
            parent.clone(),
            "abc.example.com",
            "/backendtlspolicy-not-conflicted-with-section-name",
            svc,
            443,
        );
        add_service_port_name(&store, ns, svc, 443, "https-1");

        // Route 2: /without-section → svc:8443 (port name "https-2")
        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "not-conflicted-without",
            parent,
            "abc.example.com",
            "/backendtlspolicy-not-conflicted-without-section-name",
            svc,
            8443,
        );
        add_service_port_name(&store, ns, svc, 8443, "https-2");

        // Policy with sectionName "https-1" → targets port 443 specifically
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "not-conflicted-with-section-name".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(ns, svc, "https-1")],
                refs_resolved: true,
                ca_cert_pem: "CA-section".to_string(),
                hostname: "other.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Policy without sectionName → targets all ports (but sectionName policy takes precedence for port 443)
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "not-conflicted-without-section-name".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target(ns, svc)],
                refs_resolved: true,
                ca_cert_pem: "CA-all".to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        // Port 443: sectionName policy should win (more specific)
        let backend_443 = config
            .backends
            .iter()
            .find(|b| b.service_name == svc && b.port == 443)
            .expect("backend on port 443 should exist");
        let tls_443 = backend_443
            .backend_tls
            .as_ref()
            .expect("port 443 should have backend_tls from sectionName policy");
        assert_eq!(
            tls_443.hostname, "other.example.com",
            "sectionName policy should apply to port 443"
        );

        // Port 8443: no-sectionName policy should apply (only one that covers this port)
        let backend_8443 = config
            .backends
            .iter()
            .find(|b| b.service_name == svc && b.port == 8443)
            .expect("backend on port 8443 should exist");
        let tls_8443 = backend_8443
            .backend_tls
            .as_ref()
            .expect("port 8443 should have backend_tls from no-sectionName policy");
        assert_eq!(
            tls_8443.hostname, "abc.example.com",
            "no-sectionName policy should apply to port 8443"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy SAN validation — DNS SAN compiles through
    // Mirrors: backendtlspolicy-san.go "valid BackendTLSPolicy containing dns SAN"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_san_dns() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "san-dns-route",
            parent,
            "abc.example.com",
            "/backendtlspolicy-san-dns",
            "backendtlspolicy-san-dns-test",
            443,
        );
        add_service_port_name(&store, ns, "backendtlspolicy-san-dns-test", 443, "btls");

        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "san-dns".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(
                    ns,
                    "backendtlspolicy-san-dns-test",
                    "btls",
                )],
                refs_resolved: true,
                ca_cert_pem: "CA-PEM".to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![SubjectAltNameState {
                    san_type: "Hostname".to_string(),
                    value: "abc.example.com".to_string(),
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-san-dns-test")
            .expect("backend should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("backend_tls should be set");
        assert_eq!(tls.hostname, "abc.example.com");
        assert_eq!(tls.subject_alt_names.len(), 1);
        assert_eq!(tls.subject_alt_names[0].r#type, "Hostname");
        assert_eq!(tls.subject_alt_names[0].value, "abc.example.com");
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy SAN — URI SAN compiles through
    // Mirrors: backendtlspolicy-san.go "valid BackendTLSPolicy containing uri SAN"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_san_uri() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "san-uri-route",
            parent,
            "abc.example.com",
            "/backendtlspolicy-san-uri",
            "backendtlspolicy-san-uri-test",
            443,
        );
        add_service_port_name(&store, ns, "backendtlspolicy-san-uri-test", 443, "btls");

        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "san-uri".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(
                    ns,
                    "backendtlspolicy-san-uri-test",
                    "btls",
                )],
                refs_resolved: true,
                ca_cert_pem: "CA-PEM".to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![SubjectAltNameState {
                    san_type: "URI".to_string(),
                    value: "spiffe://abc.example.com/test-identity".to_string(),
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-san-uri-test")
            .expect("backend should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("backend_tls should be set");
        assert_eq!(tls.subject_alt_names.len(), 1);
        assert_eq!(tls.subject_alt_names[0].r#type, "URI");
        assert_eq!(
            tls.subject_alt_names[0].value,
            "spiffe://abc.example.com/test-identity"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy SAN — multiple SANs compile through
    // Mirrors: backendtlspolicy-san.go "valid BackendTLSPolicy containing multi SAN"
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_san_multiple() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "san-multi-route",
            parent,
            "abc.example.com",
            "/backendtlspolicy-multiple-sans",
            "backendtlspolicy-multiple-sans-test",
            443,
        );
        add_service_port_name(
            &store,
            ns,
            "backendtlspolicy-multiple-sans-test",
            443,
            "btls",
        );

        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "multiple-sans".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(
                    ns,
                    "backendtlspolicy-multiple-sans-test",
                    "btls",
                )],
                refs_resolved: true,
                ca_cert_pem: "CA-PEM".to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![
                    SubjectAltNameState {
                        san_type: "URI".to_string(),
                        value: "spiffe://abc.example.com/test-identity".to_string(),
                    },
                    SubjectAltNameState {
                        san_type: "Hostname".to_string(),
                        value: "abc.example.com".to_string(),
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backendtlspolicy-multiple-sans-test")
            .expect("backend should exist");
        let tls = backend
            .backend_tls
            .as_ref()
            .expect("backend_tls should be set");
        assert_eq!(
            tls.subject_alt_names.len(),
            2,
            "both SANs should compile through"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — policy targeting wrong service NOT applied
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_wrong_target() {
        let store = empty_store();
        let ns = "default";
        let parent = setup_gateway_no_hostname(&store, ns, "gw");
        add_simple_http_route(&store, ns, "my-route", parent, "backend-svc");

        // Policy targeting a DIFFERENT service
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "wrong-target".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target(ns, "other-service")],
                refs_resolved: true,
                ca_cert_pem: "CA".to_string(),
                hostname: "example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backend-svc");
        if let Some(backend) = backend {
            assert!(
                backend.backend_tls.is_none(),
                "policy targeting different service should not apply"
            );
        }
    }

    // -----------------------------------------------------------------------
    // TEST: BackendTLSPolicy — sectionName mismatch NOT applied to that port
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_backend_tls_policy_section_name_mismatch() {
        let store = empty_store();
        let ns = "default";
        let parent = setup_gateway_no_hostname(&store, ns, "gw");

        add_http_route_with_exact_path_and_port(
            &store,
            ns,
            "route",
            parent,
            "example.com",
            "/test",
            "backend-svc",
            443,
        );
        add_service_port_name(&store, ns, "backend-svc", 443, "https");

        // Policy targets sectionName "grpc" but service port 443 is named "https"
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "wrong-section".to_string(),
            },
            BackendTLSPolicyState {
                targets: vec![service_target_with_section(ns, "backend-svc", "grpc")],
                refs_resolved: true,
                ca_cert_pem: "CA".to_string(),
                hostname: "example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "backend-svc" && b.port == 443);
        if let Some(backend) = backend {
            assert!(
                backend.backend_tls.is_none(),
                "policy with non-matching sectionName should not apply to this port"
            );
        }
    }

    // -----------------------------------------------------------------------
    // TEST: Policy targeting wrong route should NOT apply
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // TEST: GatewayHTTPListenerIsolation — no route hostnames
    // -----------------------------------------------------------------------
    // Mirrors sigs.k8s.io/gateway-api conformance `GatewayHTTPListenerIsolation`
    // test 1 ("hostnames are configured only in listeners"). Gateway has 4
    // listeners on port 80:
    //   - empty-hostname (no hostname restriction; catch-all)
    //   - wildcard-example-com: "*.example.com"
    //   - wildcard-foo-example-com: "*.foo.example.com"
    //   - abc-foo-example-com: "abc.foo.example.com"
    // Four HTTPRoutes attach via sectionName, each with a unique path prefix
    // and no route-level hostnames. The 4×4 matrix of host×path must enforce
    // listener isolation: only the path belonging to the listener that claims
    // the request host returns 200; all others return 404.
    #[test]
    fn test_e2e_listener_isolation_no_route_hostnames() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let gw = "http-listener-isolation";

        setup_gateway_with_multiple_listeners(
            &store,
            ns,
            gw,
            80,
            &[
                ("empty-hostname", None),
                ("wildcard-example-com", Some("*.example.com")),
                ("wildcard-foo-example-com", Some("*.foo.example.com")),
                ("abc-foo-example-com", Some("abc.foo.example.com")),
            ],
        );

        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-empty-hostname",
            parent_ref_section(ns, gw, "empty-hostname"),
            &[],
            "/empty-hostname",
            "infra-backend-v1",
            8080,
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-wildcard-example-com",
            parent_ref_section(ns, gw, "wildcard-example-com"),
            &[],
            "/wildcard-example-com",
            "infra-backend-v1",
            8080,
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-wildcard-foo-example-com",
            parent_ref_section(ns, gw, "wildcard-foo-example-com"),
            &[],
            "/wildcard-foo-example-com",
            "infra-backend-v1",
            8080,
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-abc-foo-example-com",
            parent_ref_section(ns, gw, "abc-foo-example-com"),
            &[],
            "/abc-foo-example-com",
            "infra-backend-v1",
            8080,
        );

        add_endpoints(&store, ns, "infra-backend-v1", 8080, &["10.0.0.1"]);

        let config = compile_config(&store);

        // Expected: (request_host, request_path, should_match_backend)
        // Only the path owned by the listener that claims the host returns 200.
        let cases: &[(&str, &str, bool)] = &[
            // empty-hostname listener claims "bar.com"
            ("bar.com", "/empty-hostname", true),
            ("bar.com", "/wildcard-example-com", false),
            ("bar.com", "/wildcard-foo-example-com", false),
            ("bar.com", "/abc-foo-example-com", false),
            // *.example.com listener claims "bar.example.com"
            ("bar.example.com", "/empty-hostname", false),
            ("bar.example.com", "/wildcard-example-com", true),
            ("bar.example.com", "/wildcard-foo-example-com", false),
            ("bar.example.com", "/abc-foo-example-com", false),
            // *.foo.example.com listener claims "bar.foo.example.com"
            ("bar.foo.example.com", "/empty-hostname", false),
            ("bar.foo.example.com", "/wildcard-example-com", false),
            ("bar.foo.example.com", "/wildcard-foo-example-com", true),
            ("bar.foo.example.com", "/abc-foo-example-com", false),
            // abc.foo.example.com listener claims "abc.foo.example.com"
            ("abc.foo.example.com", "/empty-hostname", false),
            ("abc.foo.example.com", "/wildcard-example-com", false),
            ("abc.foo.example.com", "/wildcard-foo-example-com", false),
            ("abc.foo.example.com", "/abc-foo-example-com", true),
        ];

        for (h, p, should_match) in cases {
            let m = match_request_on_port(&config, h, p, "GET", &[], 80);
            if *should_match {
                assert!(m.is_some(), "host={} path={} should match a route", h, p);
                assert_eq!(
                    m.unwrap().service_name(),
                    "infra-backend-v1",
                    "host={} path={} matched wrong backend",
                    h,
                    p
                );
            } else {
                assert!(
                    m.is_none(),
                    "host={} path={} should NOT match (listener isolation)",
                    h,
                    p
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // TEST: GatewayHTTPListenerIsolation — a listener without routes
    // -----------------------------------------------------------------------
    // The isolation does not depend on the more specific listener having a
    // route: `app.example.com` belongs to its listener, so a route of the
    // wildcard listener that names it must not answer for it.
    #[test]
    fn test_e2e_listener_isolation_holds_for_a_listener_without_routes() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let gw = "http-listener-isolation";

        setup_gateway_with_multiple_listeners(
            &store,
            ns,
            gw,
            80,
            &[
                ("app-example-com", Some("app.example.com")),
                ("wildcard-example-com", Some("*.example.com")),
            ],
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-wildcard-example-com",
            parent_ref_section(ns, gw, "wildcard-example-com"),
            &["app.example.com", "other.example.com"],
            "/",
            "infra-backend-v1",
            8080,
        );
        add_endpoints(&store, ns, "infra-backend-v1", 8080, &["10.0.0.1"]);

        let config = compile_config(&store);

        let matched = |host: &str| {
            match_request_on_port(&config, host, "/", "GET", &[], 80)
                .map(|m| m.service_name().to_string())
        };
        assert_eq!(
            matched("other.example.com").as_deref(),
            Some("infra-backend-v1")
        );
        assert_eq!(matched("app.example.com"), None);
    }

    // -----------------------------------------------------------------------
    // TEST: GatewayHTTPListenerIsolation — with hostname intersection
    // -----------------------------------------------------------------------
    // Mirrors conformance test 2 ("intersecting hostnames"). Same listener
    // layout, but each route lists hostnames that intersect other listeners.
    // Listener isolation must still win: a request is bound to the single
    // most-specific listener, and only routes attached to THAT listener are
    // eligible — even if another listener's route has an intersected hostname
    // that would match.
    #[test]
    fn test_e2e_listener_isolation_with_hostname_intersection() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let gw = "http-listener-isolation-with-hostname-intersection";

        setup_gateway_with_multiple_listeners(
            &store,
            ns,
            gw,
            80,
            &[
                ("empty-hostname", None),
                ("wildcard-example-com", Some("*.example.com")),
                ("wildcard-foo-example-com", Some("*.foo.example.com")),
                ("abc-foo-example-com", Some("abc.foo.example.com")),
            ],
        );

        let common_hostnames = &[
            "bar.com",
            "*.example.com",
            "*.foo.example.com",
            "abc.foo.example.com",
        ];

        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-empty-hostname-with-hostname-intersection",
            parent_ref_section(ns, gw, "empty-hostname"),
            common_hostnames,
            "/empty-hostname",
            "infra-backend-v1",
            8080,
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-wildcard-example-com-with-hostname-intersection",
            parent_ref_section(ns, gw, "wildcard-example-com"),
            common_hostnames,
            "/wildcard-example-com",
            "infra-backend-v1",
            8080,
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-wildcard-foo-example-com-with-hostname-intersection",
            parent_ref_section(ns, gw, "wildcard-foo-example-com"),
            common_hostnames,
            "/wildcard-foo-example-com",
            "infra-backend-v1",
            8080,
        );
        insert_simple_http_route(
            &store,
            ns,
            "attaches-to-abc-foo-example-com-with-hostname-intersection",
            parent_ref_section(ns, gw, "abc-foo-example-com"),
            common_hostnames,
            "/abc-foo-example-com",
            "infra-backend-v1",
            8080,
        );

        add_endpoints(&store, ns, "infra-backend-v1", 8080, &["10.0.0.1"]);

        let config = compile_config(&store);

        // Same 4×4 matrix as the non-intersection case — listener isolation
        // must override intersected hostnames.
        let cases: &[(&str, &str, bool)] = &[
            ("bar.com", "/empty-hostname", true),
            ("bar.com", "/wildcard-example-com", false),
            ("bar.com", "/wildcard-foo-example-com", false),
            ("bar.com", "/abc-foo-example-com", false),
            ("bar.example.com", "/empty-hostname", false),
            ("bar.example.com", "/wildcard-example-com", true),
            ("bar.example.com", "/wildcard-foo-example-com", false),
            ("bar.example.com", "/abc-foo-example-com", false),
            ("bar.foo.example.com", "/empty-hostname", false),
            ("bar.foo.example.com", "/wildcard-example-com", false),
            ("bar.foo.example.com", "/wildcard-foo-example-com", true),
            ("bar.foo.example.com", "/abc-foo-example-com", false),
            ("abc.foo.example.com", "/empty-hostname", false),
            ("abc.foo.example.com", "/wildcard-example-com", false),
            ("abc.foo.example.com", "/wildcard-foo-example-com", false),
            ("abc.foo.example.com", "/abc-foo-example-com", true),
        ];

        for (h, p, should_match) in cases {
            let m = match_request_on_port(&config, h, p, "GET", &[], 80);
            if *should_match {
                assert!(m.is_some(), "host={} path={} should match a route", h, p);
                assert_eq!(
                    m.unwrap().service_name(),
                    "infra-backend-v1",
                    "host={} path={} matched wrong backend",
                    h,
                    p
                );
            } else {
                assert!(
                    m.is_none(),
                    "host={} path={} should NOT match (listener isolation)",
                    h,
                    p
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // TEST: listener isolation specificity helper
    // -----------------------------------------------------------------------
    #[test]
    fn test_select_most_specific_listener() {
        let listeners: &[&str] = &[
            "",
            "*.example.com",
            "*.foo.example.com",
            "abc.foo.example.com",
        ];

        assert_eq!(
            select_most_specific_listener("bar.com", listeners).as_deref(),
            Some(""),
            "bar.com → empty-hostname (catch-all)"
        );
        assert_eq!(
            select_most_specific_listener("bar.example.com", listeners).as_deref(),
            Some("*.example.com"),
            "bar.example.com → *.example.com"
        );
        assert_eq!(
            select_most_specific_listener("bar.foo.example.com", listeners).as_deref(),
            Some("*.foo.example.com"),
            "bar.foo.example.com → *.foo.example.com (longer suffix wins)"
        );
        assert_eq!(
            select_most_specific_listener("abc.foo.example.com", listeners).as_deref(),
            Some("abc.foo.example.com"),
            "abc.foo.example.com → exact (beats wildcards)"
        );
        // Apex name must not match *.example.com (wildcards require a label before the suffix).
        let without_catchall: &[&str] = &["*.example.com"];
        assert_eq!(
            select_most_specific_listener("example.com", without_catchall),
            None,
            "apex name must not match wildcard listener"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: ListenerSetHTTPRouting
    // -----------------------------------------------------------------------
    // Mirrors listenerset-http-routing.yaml/go. A Gateway with allowedListeners
    // and two ListenerSets. Each resource owns its own listeners. Routes
    // attach to each parent individually (Gateway, ListenerSet, or specific
    // listener via sectionName). Isolation: a request bound to a listener
    // only matches routes attached to that listener's owning resource.
    #[test]
    fn test_e2e_listener_set_http_routing() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let gw = "gateway-with-listener-sets-http-routing";

        // Parent Gateway with 2 listeners + allowedListeners.namespaces.from=All.
        let gw_key = NamespacedName {
            namespace: ns.to_string(),
            name: gw.to_string(),
        };
        store.gateways.insert(
            gw_key,
            GatewayState {
                name: gw.to_string(),
                namespace: ns.to_string(),
                listeners: vec![
                    make_http_listener("gateway-listener-1", 80, Some("gateway-listener-1.com")),
                    make_http_listener("gateway-listener-2", 80, Some("gateway-listener-2.com")),
                ],
                generation: 1,
                allowed_listener_namespaces_from: Some("All".to_string()),
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Two ListenerSets, each contributing 2 listeners.
        insert_listener_set(
            &store,
            ns,
            "listener-set-http-routing-1",
            ns,
            gw,
            &[
                (
                    "listener-set-http-routing-1-listener-1",
                    "listener-set-http-routing-1-listener-1.com",
                ),
                (
                    "listener-set-http-routing-1-listener-2",
                    "listener-set-http-routing-1-listener-2.com",
                ),
            ],
        );
        insert_listener_set(
            &store,
            ns,
            "listener-set-http-routing-2",
            ns,
            gw,
            &[
                (
                    "listener-set-http-routing-2-listener-1",
                    "listener-set-http-routing-2-listener-1.com",
                ),
                (
                    "listener-set-http-routing-2-listener-2",
                    "listener-set-http-routing-2-listener-2.com",
                ),
            ],
        );

        // Routes.
        let gw_parent = ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: gw.to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let gw_parent_section = |section: &str| ParentRefState {
            parent_kind: ParentKind::Gateway,
            gateway_namespace: ns.to_string(),
            gateway_name: gw.to_string(),
            section_name: Some(section.to_string()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let ls_parent = |name: &str| ParentRefState {
            parent_kind: ParentKind::ListenerSet,
            gateway_namespace: ns.to_string(),
            gateway_name: name.to_string(),
            section_name: None,
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };
        let ls_parent_section = |name: &str, section: &str| ParentRefState {
            parent_kind: ParentKind::ListenerSet,
            gateway_namespace: ns.to_string(),
            gateway_name: name.to_string(),
            section_name: Some(section.to_string()),
            port: None,
            accepted: true,
            resolved_refs: true,
            reject_reason: None,
        };

        // attaches-to-all-listeners → /route → infra-backend-v1
        insert_http_route_multi_parent(
            &store,
            ns,
            "attaches-to-all-listeners",
            vec![
                gw_parent.clone(),
                ls_parent("listener-set-http-routing-1"),
                ls_parent("listener-set-http-routing-2"),
            ],
            "/route",
            "infra-backend-v1",
        );
        // gateway-route → /gateway-route → infra-backend-v2 (Gateway only)
        insert_http_route_multi_parent(
            &store,
            ns,
            "gateway-route",
            vec![gw_parent.clone()],
            "/gateway-route",
            "infra-backend-v2",
        );
        // gateway-section-route → /gateway-section-route → infra-backend-v3
        insert_http_route_multi_parent(
            &store,
            ns,
            "gateway-section-route",
            vec![gw_parent_section("gateway-listener-1")],
            "/gateway-section-route",
            "infra-backend-v3",
        );
        // listener-set-1-route → /listener-set-http-routing-1-route → infra-backend-v2
        insert_http_route_multi_parent(
            &store,
            ns,
            "listener-set-http-routing-1-route",
            vec![ls_parent("listener-set-http-routing-1")],
            "/listener-set-http-routing-1-route",
            "infra-backend-v2",
        );
        // listener-set-1-section-route → /listener-set-http-routing-1-section-route → infra-backend-v3
        insert_http_route_multi_parent(
            &store,
            ns,
            "listener-set-http-routing-1-section-route",
            vec![ls_parent_section(
                "listener-set-http-routing-1",
                "listener-set-http-routing-1-listener-1",
            )],
            "/listener-set-http-routing-1-section-route",
            "infra-backend-v3",
        );
        // listener-set-2-route → /listener-set-http-routing-2-route → infra-backend-v2
        insert_http_route_multi_parent(
            &store,
            ns,
            "listener-set-http-routing-2-route",
            vec![ls_parent("listener-set-http-routing-2")],
            "/listener-set-http-routing-2-route",
            "infra-backend-v2",
        );

        add_endpoints(&store, ns, "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(&store, ns, "infra-backend-v2", 8080, &["10.0.0.2"]);
        add_endpoints(&store, ns, "infra-backend-v3", 8080, &["10.0.0.3"]);

        let config = compile_config(&store);

        // Expected matrix (host, path, expected_backend_or_none).
        let cases: &[(&str, &str, Option<&str>)] = &[
            // /route goes to infra-backend-v1 everywhere (attaches-to-all).
            ("gateway-listener-1.com", "/route", Some("infra-backend-v1")),
            ("gateway-listener-2.com", "/route", Some("infra-backend-v1")),
            (
                "listener-set-http-routing-1-listener-1.com",
                "/route",
                Some("infra-backend-v1"),
            ),
            (
                "listener-set-http-routing-1-listener-2.com",
                "/route",
                Some("infra-backend-v1"),
            ),
            (
                "listener-set-http-routing-2-listener-1.com",
                "/route",
                Some("infra-backend-v1"),
            ),
            (
                "listener-set-http-routing-2-listener-2.com",
                "/route",
                Some("infra-backend-v1"),
            ),
            // /gateway-route works only on gateway listeners.
            (
                "gateway-listener-1.com",
                "/gateway-route",
                Some("infra-backend-v2"),
            ),
            (
                "gateway-listener-2.com",
                "/gateway-route",
                Some("infra-backend-v2"),
            ),
            (
                "listener-set-http-routing-1-listener-1.com",
                "/gateway-route",
                None,
            ),
            (
                "listener-set-http-routing-1-listener-2.com",
                "/gateway-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-1.com",
                "/gateway-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-2.com",
                "/gateway-route",
                None,
            ),
            // /gateway-section-route only on gateway-listener-1.
            (
                "gateway-listener-1.com",
                "/gateway-section-route",
                Some("infra-backend-v3"),
            ),
            ("gateway-listener-2.com", "/gateway-section-route", None),
            (
                "listener-set-http-routing-1-listener-1.com",
                "/gateway-section-route",
                None,
            ),
            (
                "listener-set-http-routing-1-listener-2.com",
                "/gateway-section-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-1.com",
                "/gateway-section-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-2.com",
                "/gateway-section-route",
                None,
            ),
            // /listener-set-http-routing-1-route only on LS1 listeners.
            (
                "gateway-listener-1.com",
                "/listener-set-http-routing-1-route",
                None,
            ),
            (
                "gateway-listener-2.com",
                "/listener-set-http-routing-1-route",
                None,
            ),
            (
                "listener-set-http-routing-1-listener-1.com",
                "/listener-set-http-routing-1-route",
                Some("infra-backend-v2"),
            ),
            (
                "listener-set-http-routing-1-listener-2.com",
                "/listener-set-http-routing-1-route",
                Some("infra-backend-v2"),
            ),
            (
                "listener-set-http-routing-2-listener-1.com",
                "/listener-set-http-routing-1-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-2.com",
                "/listener-set-http-routing-1-route",
                None,
            ),
            // /listener-set-http-routing-1-section-route only on LS1-listener-1.
            (
                "gateway-listener-1.com",
                "/listener-set-http-routing-1-section-route",
                None,
            ),
            (
                "gateway-listener-2.com",
                "/listener-set-http-routing-1-section-route",
                None,
            ),
            (
                "listener-set-http-routing-1-listener-1.com",
                "/listener-set-http-routing-1-section-route",
                Some("infra-backend-v3"),
            ),
            (
                "listener-set-http-routing-1-listener-2.com",
                "/listener-set-http-routing-1-section-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-1.com",
                "/listener-set-http-routing-1-section-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-2.com",
                "/listener-set-http-routing-1-section-route",
                None,
            ),
            // /listener-set-http-routing-2-route only on LS2 listeners.
            (
                "gateway-listener-1.com",
                "/listener-set-http-routing-2-route",
                None,
            ),
            (
                "gateway-listener-2.com",
                "/listener-set-http-routing-2-route",
                None,
            ),
            (
                "listener-set-http-routing-1-listener-1.com",
                "/listener-set-http-routing-2-route",
                None,
            ),
            (
                "listener-set-http-routing-1-listener-2.com",
                "/listener-set-http-routing-2-route",
                None,
            ),
            (
                "listener-set-http-routing-2-listener-1.com",
                "/listener-set-http-routing-2-route",
                Some("infra-backend-v2"),
            ),
            (
                "listener-set-http-routing-2-listener-2.com",
                "/listener-set-http-routing-2-route",
                Some("infra-backend-v2"),
            ),
        ];

        for (h, p, expected) in cases {
            let m = match_request_on_port(&config, h, p, "GET", &[], 80);
            match expected {
                Some(backend) => {
                    assert!(
                        m.is_some(),
                        "host={} path={} should match backend {}",
                        h,
                        p,
                        backend
                    );
                    assert_eq!(
                        m.unwrap().service_name(),
                        *backend,
                        "host={} path={} wrong backend",
                        h,
                        p
                    );
                }
                None => {
                    assert!(m.is_none(), "host={} path={} should NOT match", h, p);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // TEST: ListenerSet rejected when Gateway does not allow attachment
    // -----------------------------------------------------------------------
    #[test]
    fn test_e2e_listener_set_not_allowed() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let gw = "no-allowed-listeners-gw";

        // Gateway WITHOUT allowedListeners → ListenerSets must be rejected.
        store.gateways.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: gw.to_string(),
            },
            GatewayState {
                name: gw.to_string(),
                namespace: ns.to_string(),
                listeners: vec![make_http_listener("gw-l", 80, Some("gw.example.com"))],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Insert the ListenerSet with accepted=false to simulate the
        // reconciler having rejected it due to the Gateway not permitting
        // attachment.
        store.listener_sets.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "ls-blocked".to_string(),
            },
            crate::store::ListenerSetState {
                name: "ls-blocked".to_string(),
                namespace: ns.to_string(),
                parent_gateway: NamespacedName {
                    namespace: ns.to_string(),
                    name: gw.to_string(),
                },
                listeners: vec![make_http_listener("l1", 80, Some("ls.example.com"))],
                accepted: false,
                generation: 1,
                not_accepted_reason: Some("NotAllowed".to_string()),
                creation_timestamp: 0,
            },
        );

        // Route attached to the ListenerSet should compile to NO routes
        // because the ListenerSet itself is not accepted.
        insert_http_route_multi_parent(
            &store,
            ns,
            "ls-route",
            vec![ParentRefState {
                parent_kind: ParentKind::ListenerSet,
                gateway_namespace: ns.to_string(),
                gateway_name: "ls-blocked".to_string(),
                section_name: None,
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }],
            "/blocked",
            "b1",
        );
        add_endpoints(&store, ns, "b1", 8080, &["10.0.0.1"]);

        let config = compile_config(&store);
        let m = match_request_on_port(&config, "ls.example.com", "/blocked", "GET", &[], 80);
        assert!(
            m.is_none(),
            "route via unaccepted ListenerSet must not match"
        );
    }

    /// ListenerSetAllowedRoutesNamespaces / "Cross-namespace ListenerSet"
    /// (Gateway API v1.6): a ListenerSet living in a different namespace than
    /// its Gateway, with `allowedRoutes.namespaces.from: Same`. "Same" is the
    /// ListenerSet's namespace: a route there is served, a route in the
    /// Gateway's namespace is not.
    #[test]
    fn test_e2e_listener_set_cross_namespace_same_means_listenerset_namespace() {
        let store = empty_store();
        let gw_ns = "gateway-conformance-infra";
        let ls_ns = "gateway-api-ls-cross-ns";
        let gw = "gateway-with-listener-sets-test-allowed-routes";
        let ls = "listenerset-test-allowed-routes-cross-ns";
        let host = "listener-set-listener-allowed-routes-cross-ns-same.com";

        store.gateways.insert(
            NamespacedName {
                namespace: gw_ns.into(),
                name: gw.into(),
            },
            GatewayState {
                name: gw.into(),
                namespace: gw_ns.into(),
                listeners: vec![make_http_listener(
                    "gateway-listener",
                    80,
                    Some("gateway-listener.com"),
                )],
                generation: 1,
                allowed_listener_namespaces_from: Some("All".into()),
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
        let mut same_listener = make_http_listener(
            "listener-set-listener-allowed-routes-cross-ns-same",
            80,
            Some(host),
        );
        same_listener.allowed_routes = AllowedRoutesState {
            namespaces_from: "Same".into(),
            namespace_selector: None,
            kinds: None,
        };
        store.listener_sets.insert(
            NamespacedName {
                namespace: ls_ns.into(),
                name: ls.into(),
            },
            crate::store::ListenerSetState {
                name: ls.into(),
                namespace: ls_ns.into(),
                parent_gateway: NamespacedName {
                    namespace: gw_ns.into(),
                    name: gw.into(),
                },
                listeners: vec![same_listener],
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
        let ls_parent = |accepted: bool| ParentRefState {
            parent_kind: ParentKind::ListenerSet,
            gateway_namespace: ls_ns.into(),
            gateway_name: ls.into(),
            section_name: None,
            port: None,
            accepted,
            resolved_refs: true,
            reject_reason: None,
        };
        // Route in the ListenerSet's namespace: allowed by "Same".
        insert_http_route_multi_parent(
            &store,
            ls_ns,
            "route-in-listenerset-namespace",
            vec![ls_parent(true)],
            "/route-in-listenerset-namespace",
            "infra-backend-v1",
        );
        add_endpoints(&store, ls_ns, "infra-backend-v1", 8080, &["10.0.0.1"]);
        // Route in the Gateway's namespace: the reconciler accepts against the
        // parent, but the compiler's per-listener filter must still exclude it.
        insert_http_route_multi_parent(
            &store,
            gw_ns,
            "route-in-gateway-namespace",
            vec![ls_parent(true)],
            "/route-in-gateway-namespace",
            "infra-backend-v2",
        );
        add_endpoints(&store, gw_ns, "infra-backend-v2", 8080, &["10.0.0.2"]);

        let config = compile_config(&store);
        let m = match_request_on_port(
            &config,
            host,
            "/route-in-listenerset-namespace",
            "GET",
            &[],
            80,
        )
        .expect("route in the ListenerSet namespace must be served");
        assert_eq!(m.route.service_name, "infra-backend-v1");
        assert!(
            match_request_on_port(&config, host, "/route-in-gateway-namespace", "GET", &[], 80)
                .is_none(),
            "route in the Gateway namespace must not be served by a Same-namespace ListenerSet listener"
        );
    }

    // -----------------------------------------------------------------------
    // HTTPRouteHTTPSListenerDetectMisdirectedRequests (GEP-1486)
    //
    // Full E2E pipeline test mirroring the upstream conformance YAML for
    // `same-namespace-with-https-listener`: a single Gateway on port 443 with
    // four HTTPS listeners (catch-all, exact second-example.org, wildcard
    // *.wildcard.org, exact fourth-example.wildcard.org) and four HTTPRoutes
    // attached to each listener by sectionName. The 14-case request matrix
    // encodes the expected (SNI, Host) → (200+backend | 421 | 404) behaviour.
    // -----------------------------------------------------------------------

    #[derive(Debug, PartialEq)]
    enum HttpsResult {
        Matched(String),
        Misdirected421,
        NotFound404,
    }

    /// Simulate the dataplane's HTTPS pipeline for a single request:
    ///   1. Determine the most-specific listener hostname matching the SNI.
    ///   2. Determine the most-specific listener hostname matching the Host.
    ///   3. If they differ → 421.
    ///   4. Otherwise run the normal per-listener route match; on no match → 404.
    fn simulate_https_request(
        config: &CompiledConfig,
        sni: Option<&str>,
        host: &str,
        path: &str,
        port: u16,
    ) -> HttpsResult {
        let port_scoped: Vec<&RouteConfig> = config
            .routes
            .iter()
            .filter(|r| r.listener_port == 0 || r.listener_port == port as u32)
            .collect();
        let mut listener_hostnames: Vec<&str> = port_scoped
            .iter()
            .map(|r| r.listener_hostname.as_str())
            .collect();
        listener_hostnames.sort();
        listener_hostnames.dedup();

        let host_listener = select_most_specific_listener(host, &listener_hostnames);
        if let Some(sni) = sni {
            let sni_listener = select_most_specific_listener(sni, &listener_hostnames);
            if let (Some(sl), Some(hl)) = (sni_listener.as_deref(), host_listener.as_deref()) {
                if sl != hl {
                    return HttpsResult::Misdirected421;
                }
            } else if sni_listener.is_some() && host_listener.is_none() {
                return HttpsResult::Misdirected421;
            }
        }

        match match_request_on_port(config, host, path, "GET", &[], port) {
            Some(m) => HttpsResult::Matched(m.service_name().to_string()),
            None => HttpsResult::NotFound404,
        }
    }

    /// Build the listener state matching the upstream YAML. All four listeners
    /// live on port 443, HTTPS protocol, with `tls-validity-checks-certificate`
    /// referenced (compile is agnostic to actual cert validity in this test).
    fn misdirected_gateway_listeners() -> Vec<ListenerState> {
        let cert_ref: Vec<(String, String)> = vec![(
            "gateway-conformance-infra".to_string(),
            "tls-validity-checks-certificate".to_string(),
        )];
        vec![
            ListenerState {
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: None,
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: cert_ref.clone(),
                tls_mode: Some("Terminate".to_string()),
                external_auth_filters: vec![],

                tls_cert_blocked: false,
            },
            ListenerState {
                name: "https-with-hostname".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: Some("second-example.org".to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: cert_ref.clone(),
                tls_mode: Some("Terminate".to_string()),
                external_auth_filters: vec![],

                tls_cert_blocked: false,
            },
            ListenerState {
                name: "https-with-wildcard-hostname".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: Some("*.wildcard.org".to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: cert_ref.clone(),
                tls_mode: Some("Terminate".to_string()),
                external_auth_filters: vec![],

                tls_cert_blocked: false,
            },
            ListenerState {
                name: "https-with-hostname-matching-wildcard".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: Some("fourth-example.wildcard.org".to_string()),
                accepted: true,
                conflicted: false,
                resolved_refs: true,
                allowed_routes: AllowedRoutesState {
                    namespaces_from: "Same".to_string(),
                    namespace_selector: None,
                    kinds: None,
                },
                tls_cert_refs: cert_ref,
                tls_mode: Some("Terminate".to_string()),
                external_auth_filters: vec![],

                tls_cert_blocked: false,
            },
        ]
    }

    #[test]
    fn test_e2e_misdirected_requests_matrix() {
        let ns = "gateway-conformance-infra";
        let store = empty_store();

        store.gateways.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "same-namespace-with-https-listener".to_string(),
            },
            GatewayState {
                name: "same-namespace-with-https-listener".to_string(),
                namespace: ns.to_string(),
                listeners: misdirected_gateway_listeners(),
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );

        // Route 1: explicit hostname=[example.org], attaches to "https" (catch-all).
        insert_simple_http_route(
            &store,
            ns,
            "https-listener-detect-misdirected-requests-test-1",
            parent_ref_section(ns, "same-namespace-with-https-listener", "https"),
            &["example.org"],
            "/detect-misdirected-requests",
            "infra-backend-v1",
            8080,
        );
        // Route 2: no hostnames, attaches to second-example.org listener.
        insert_simple_http_route(
            &store,
            ns,
            "https-listener-detect-misdirected-requests-test-2",
            parent_ref_section(
                ns,
                "same-namespace-with-https-listener",
                "https-with-hostname",
            ),
            &[],
            "/detect-misdirected-requests",
            "infra-backend-v2",
            8080,
        );
        // Route 3: no hostnames, attaches to *.wildcard.org listener.
        insert_simple_http_route(
            &store,
            ns,
            "https-listener-detect-misdirected-requests-test-3",
            parent_ref_section(
                ns,
                "same-namespace-with-https-listener",
                "https-with-wildcard-hostname",
            ),
            &[],
            "/detect-misdirected-requests",
            "infra-backend-v3",
            8080,
        );
        // Route 4: no hostnames, attaches to fourth-example.wildcard.org listener.
        // Upstream uses infra-backend-v1 as the backend because v4 doesn't exist.
        insert_simple_http_route(
            &store,
            ns,
            "https-listener-detect-misdirected-requests-test-4",
            parent_ref_section(
                ns,
                "same-namespace-with-https-listener",
                "https-with-hostname-matching-wildcard",
            ),
            &[],
            "/detect-misdirected-requests",
            "infra-backend-v1",
            8080,
        );

        add_endpoints(&store, ns, "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(&store, ns, "infra-backend-v2", 8080, &["10.0.0.2"]);
        add_endpoints(&store, ns, "infra-backend-v3", 8080, &["10.0.0.3"]);

        let config = compile_config(&store);

        let path = "/detect-misdirected-requests";
        type Case = (&'static str, &'static str, HttpsResult);
        let matched = |svc: &str| HttpsResult::Matched(svc.to_string());
        let cases: Vec<Case> = vec![
            // SNI=example.org → catch-all listener.
            ("example.org", "example.org", matched("infra-backend-v1")),
            (
                "example.org",
                "second-example.org",
                HttpsResult::Misdirected421,
            ),
            (
                "example.org",
                "unknown-example.org",
                HttpsResult::NotFound404,
            ),
            // SNI=second-example.org → exact listener.
            (
                "second-example.org",
                "second-example.org",
                matched("infra-backend-v2"),
            ),
            (
                "second-example.org",
                "example.org",
                HttpsResult::Misdirected421,
            ),
            (
                "second-example.org",
                "unknown-example.org",
                HttpsResult::Misdirected421,
            ),
            // SNI=third-example.wildcard.org → wildcard listener.
            (
                "third-example.wildcard.org",
                "third-example.wildcard.org",
                matched("infra-backend-v3"),
            ),
            (
                "third-example.wildcard.org",
                "fith-example.wildcard.org",
                matched("infra-backend-v3"),
            ),
            (
                "third-example.wildcard.org",
                "fourth-example.wildcard.org",
                HttpsResult::Misdirected421,
            ),
            (
                "third-example.wildcard.org",
                "second-example.org",
                HttpsResult::Misdirected421,
            ),
            (
                "third-example.wildcard.org",
                "unknown-example.org",
                HttpsResult::Misdirected421,
            ),
            // SNI=fourth-example.wildcard.org → exact listener.
            (
                "fourth-example.wildcard.org",
                "fourth-example.wildcard.org",
                matched("infra-backend-v1"),
            ),
            (
                "fourth-example.wildcard.org",
                "fith-example.wildcard.org",
                HttpsResult::Misdirected421,
            ),
            // SNI=unknown-example.org → catch-all listener (fallback).
            (
                "unknown-example.org",
                "example.org",
                matched("infra-backend-v1"),
            ),
            (
                "unknown-example.org",
                "unknown-example.org",
                HttpsResult::NotFound404,
            ),
        ];

        for (sni, host, expected) in &cases {
            let got = simulate_https_request(&config, Some(sni), host, path, 443);
            assert_eq!(
                got, *expected,
                "SNI={sni:?} Host={host:?} path={path} → expected {expected:?}, got {got:?}",
            );
        }
    }

    fn make_http_listener(
        name: &str,
        port: u16,
        hostname: Option<&str>,
    ) -> crate::store::ListenerState {
        crate::store::ListenerState {
            name: name.to_string(),
            port,
            protocol: "HTTP".to_string(),
            hostname: hostname.map(|s| s.to_string()),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: crate::store::AllowedRoutesState {
                namespaces_from: "All".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],
            tls_cert_blocked: false,
        }
    }

    fn insert_listener_set(
        store: &crate::store::ConfigStore,
        ns: &str,
        name: &str,
        parent_ns: &str,
        parent_name: &str,
        listeners: &[(&str, &str)],
    ) {
        let key = crate::store::NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        let listener_states: Vec<crate::store::ListenerState> = listeners
            .iter()
            .map(|(n, h)| make_http_listener(n, 80, Some(h)))
            .collect();
        store.listener_sets.insert(
            key,
            crate::store::ListenerSetState {
                name: name.to_string(),
                namespace: ns.to_string(),
                parent_gateway: crate::store::NamespacedName {
                    namespace: parent_ns.to_string(),
                    name: parent_name.to_string(),
                },
                listeners: listener_states,
                accepted: true,
                generation: 1,
                not_accepted_reason: None,
                creation_timestamp: 0,
            },
        );
    }

    fn insert_http_route_multi_parent(
        store: &crate::store::ConfigStore,
        ns: &str,
        name: &str,
        parent_refs: Vec<crate::store::ParentRefState>,
        path_prefix: &str,
        backend: &str,
    ) {
        use crate::store::*;
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: name.to_string(),
        };
        store.http_routes.insert(
            key,
            HTTPRouteState {
                namespace: ns.to_string(),
                hostnames: vec![],
                parent_refs,
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some((path_prefix.to_string(), "Prefix".to_string())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: backend.to_string(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );
    }

    /// Upstream has no test for it: a `TLSRoute` per parent, on a Gateway and two
    /// ListenerSets whose listeners share the port and the name. The SNI mux must
    /// send each hostname to the route of its own parent. The Gateway's
    /// `parentRef` does not reach the ListenerSets' listeners.
    #[test]
    fn conformance_listener_set_tls_routing() {
        use minkgw_dataplane_core::config_receiver::build_l4_config_from_proto;
        use minkgw_dataplane_core::l4_proxy::{MuxDecision, sni_mux_decision_for_port};

        let store = ConfigStore::new();
        let key = |name: &str| NamespacedName {
            namespace: "infra".to_string(),
            name: name.to_string(),
        };
        let listener = |hostname: &str| ListenerState {
            protocol: "TLS".to_string(),
            tls_mode: Some("Passthrough".to_string()),
            ..make_http_listener("tls", 443, Some(hostname))
        };
        store.gateways.insert(
            key("gw"),
            GatewayState {
                name: "gw".to_string(),
                namespace: "infra".to_string(),
                listeners: vec![listener("*.gw.com")],
                generation: 1,
                ..Default::default()
            },
        );
        for (name, hostname) in [("ls-1", "one.com"), ("ls-2", "two.com")] {
            insert_listener_set(&store, "infra", name, "infra", "gw", &[]);
            let mut set = store.listener_sets.get_mut(&key(name)).unwrap();
            set.listeners = vec![listener(hostname)];
        }
        for (name, kind, parent, hostname) in [
            ("on-gw", ParentKind::Gateway, "gw", "a.gw.com"),
            ("on-ls-1", ParentKind::ListenerSet, "ls-1", "one.com"),
            ("on-ls-2", ParentKind::ListenerSet, "ls-2", "two.com"),
        ] {
            store.tls_routes.insert(
                key(name),
                TLSRouteState {
                    namespace: "infra".to_string(),
                    hostnames: vec![hostname.to_string()],
                    parent_refs: vec![ParentRefState {
                        parent_kind: kind,
                        gateway_namespace: "infra".to_string(),
                        gateway_name: parent.to_string(),
                        section_name: Some("tls".to_string()),
                        port: None,
                        accepted: true,
                        resolved_refs: true,
                        reject_reason: None,
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: "infra".to_string(),
                        name: name.to_string(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    generation: 1,
                    creation_timestamp: None,
                    resolved_reason: "ResolvedRefs".to_string(),
                },
            );
        }
        let slice = crate::compiler::scope_config(&compile_config(&store), "infra", "gw");
        let l4 = build_l4_config_from_proto(&slice).unwrap();
        let backend = |sni: &str| match sni_mux_decision_for_port(&l4, Some(sni), 443) {
            MuxDecision::Passthrough { service, .. } => Some(service),
            // No route on the listener, or no TLS listener for the name.
            MuxDecision::Reject | MuxDecision::Terminate => None,
            other => panic!("{sni}: {other:?}"),
        };
        assert_eq!(backend("a.gw.com").as_deref(), Some("on-gw"));
        assert_eq!(backend("one.com").as_deref(), Some("on-ls-1"));
        assert_eq!(backend("two.com").as_deref(), Some("on-ls-2"));
        // On the Gateway's listener, but no route names it.
        assert_eq!(backend("b.gw.com"), None);
        assert_eq!(backend("three.com"), None);
    }

    /// Upstream has no test for it: a `GRPCRoute` per parent, reconciled and
    /// compiled for a Gateway and two ListenerSets that share a port. The second
    /// set also claims a hostname of the Gateway and one of the first set, and
    /// must get neither.
    #[test]
    fn conformance_listener_set_grpc_routing() {
        use crate::reconcilers::{gateway, grpc_route, listener_set};
        use serde_json::json;

        let store = ConfigStore::new();
        let key = |name: &str| NamespacedName {
            namespace: "infra".to_string(),
            name: name.to_string(),
        };
        store.gateway_classes.insert(
            "minkgw".to_string(),
            crate::store::GatewayClassState {
                accepted: true,
                ..Default::default()
            },
        );
        let listeners = |hostnames: &[&str]| -> serde_json::Value {
            hostnames
                .iter()
                .enumerate()
                .map(|(i, hostname)| {
                    json!({
                        "name": format!("grpc-{i}"), "port": 80, "protocol": "HTTP",
                        "hostname": hostname,
                    })
                })
                .collect()
        };
        let (gw, _, _) = gateway::evaluate_gateway(
            "gw",
            "infra",
            1,
            "minkgw",
            &serde_json::from_value::<Vec<_>>(listeners(&["gw.com"])).unwrap(),
            &crate::store::GatewayTlsState::default(),
            Some("Same".to_string()),
            None,
            &store,
        );
        store.gateways.insert(key("gw"), gw);
        for (name, hostnames) in [
            ("ls-1", &["one.com"][..]),
            ("ls-2", &["two.com", "gw.com", "one.com"]),
        ] {
            let set = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "ListenerSet",
                "metadata": { "name": name, "namespace": "infra", "generation": 1 },
                "spec": { "parentRef": { "name": "gw" }, "listeners": listeners(hostnames) },
            }))
            .unwrap();
            let (state, _, _) = listener_set::evaluate_listener_set(&set, &store, None);
            assert!(state.accepted, "{name}");
            store.listener_sets.insert(key(name), state);
        }
        // `on-ls-2` is the first by name, so its routes would win a tie.
        for (name, kind, parent) in [
            ("z-on-gw", "Gateway", "gw"),
            ("z-on-ls-1", "ListenerSet", "ls-1"),
            ("on-ls-2", "ListenerSet", "ls-2"),
        ] {
            let route = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GRPCRoute",
                "metadata": { "name": name, "namespace": "infra", "generation": 1 },
                "spec": {
                    "parentRefs": [{ "kind": kind, "name": parent }],
                    "rules": [{
                        "matches": [{ "method": { "service": "echo.Echo", "method": "Echo" } }],
                        "backendRefs": [{ "name": name, "port": 80 }],
                    }],
                },
            }))
            .unwrap();
            grpc_route::reconcile_grpc_route_inner(&route, &store).unwrap();
        }
        let slice = crate::compiler::scope_config(&compile_config(&store), "infra", "gw");
        let backend = |host: &str, path: &str| {
            match_request_on_port(&slice, host, path, "POST", &[], 80)
                .map(|m| m.service_name().to_string())
        };
        for (host, expected) in [
            ("gw.com", Some("z-on-gw")),
            ("one.com", Some("z-on-ls-1")),
            ("two.com", Some("on-ls-2")),
            ("three.com", None),
        ] {
            assert_eq!(backend(host, "/echo.Echo/Echo").as_deref(), expected);
            assert_eq!(backend(host, "/echo.Echo/Other"), None, "{host}");
        }
    }

    // -----------------------------------------------------------------------
    // mTLS: GatewayFrontendClientCertificateValidation(+InsecureFallback),
    // GatewayTLSBackendClientCertificate
    // -----------------------------------------------------------------------

    /// Listener state matching `gateway-with-clientcertificate-validation.yaml`
    /// (and the insecure-fallback variant): `https` on 443 with no hostname and
    /// `https-with-hostname` on 8443 for second-example.org, both serving
    /// `tls-validity-checks-certificate`.
    fn client_validation_gateway(store: &ConfigStore, ns: &str, name: &str) {
        let cert_ref = vec![(
            ns.to_string(),
            "tls-validity-checks-certificate".to_string(),
        )];
        let https = |lname: &str, port: u16, hostname: Option<&str>| ListenerState {
            name: lname.to_string(),
            port,
            protocol: "HTTPS".to_string(),
            hostname: hostname.map(str::to_string),
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState {
                namespaces_from: "Same".to_string(),
                namespace_selector: None,
                kinds: None,
            },
            tls_cert_refs: cert_ref.clone(),
            tls_mode: Some("Terminate".to_string()),
            external_auth_filters: vec![],

            tls_cert_blocked: false,
        };
        store.gateways.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: name.to_string(),
            },
            GatewayState {
                name: name.to_string(),
                namespace: ns.to_string(),
                listeners: vec![
                    https("https", 443, None),
                    https("https-with-hostname", 8443, Some("second-example.org")),
                ],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_selector: None,

                ..Default::default()
            },
        );
        for (cm, pem) in [
            ("tls-validity-checks-ca-certificate", "DEFAULT-CA"),
            ("tls-validity-checks-per-port-ca-certificate", "PER-PORT-CA"),
        ] {
            store.config_maps.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: cm.to_string(),
                },
                crate::store::SecretState::from_config_map(std::collections::HashMap::from([(
                    "ca.crt".to_string(),
                    pem.to_string(),
                )])),
            );
        }
        // Route 1: hostnames [example.org], no sectionName → both listeners are
        // candidates but only `https` (no hostname) intersects.
        insert_simple_http_route(
            store,
            ns,
            &format!("{name}-test"),
            ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: ns.to_string(),
                gateway_name: name.to_string(),
                section_name: None,
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            },
            &["example.org"],
            "/",
            "infra-backend-v1",
            8080,
        );
        // Route 2: no hostnames, sectionName https-with-hostname.
        insert_simple_http_route(
            store,
            ns,
            &format!("{name}-test-no-hostname"),
            parent_ref_section(ns, name, "https-with-hostname"),
            &[],
            "/",
            "infra-backend-v2",
            8080,
        );
        add_endpoints(store, ns, "infra-backend-v1", 8080, &["10.0.0.1"]);
        add_endpoints(store, ns, "infra-backend-v2", 8080, &["10.0.0.2"]);
    }

    fn client_validation_refs(
        ns: &str,
        cm: &str,
        mode: &str,
    ) -> crate::store::ClientValidationOutcome {
        crate::store::ClientValidationOutcome::Valid(crate::store::ClientValidationRefs {
            ca_config_maps: vec![NamespacedName {
                namespace: ns.to_string(),
                name: cm.to_string(),
            }],
            mode: mode.to_string(),
            ref_error: None,
        })
    }

    #[test]
    fn test_e2e_frontend_client_certificate_validation_default_and_per_port() {
        let ns = "gateway-conformance-infra";
        let gw = "client-validation-default";
        let store = empty_store();
        client_validation_gateway(&store, ns, gw);
        store.set_gateway_tls(
            &NamespacedName {
                namespace: ns.to_string(),
                name: gw.to_string(),
            },
            crate::store::GatewayTlsState {
                frontend_default: Some(client_validation_refs(
                    ns,
                    "tls-validity-checks-ca-certificate",
                    "AllowValidOnly",
                )),
                frontend_per_port: std::collections::BTreeMap::from([(
                    8443u16,
                    client_validation_refs(
                        ns,
                        "tls-validity-checks-per-port-ca-certificate",
                        "AllowValidOnly",
                    ),
                )]),
                backend_client_cert_ref: None,
                backend_client_cert_blocked: false,
            },
        );

        let config = compile_config(&store);

        // Listener 443 validates against the default CA, 8443 against the per-port CA.
        let l443 = config
            .listeners
            .iter()
            .find(|l| l.port == 443)
            .expect("443 listener");
        let cv = l443
            .client_validation
            .as_ref()
            .expect("443 asks for client certs");
        assert_eq!(cv.ca_cert_pems, vec!["DEFAULT-CA".to_string()]);
        assert_eq!(cv.mode, "AllowValidOnly");
        let l8443 = config
            .listeners
            .iter()
            .find(|l| l.port == 8443)
            .expect("8443 listener");
        let cv = l8443
            .client_validation
            .as_ref()
            .expect("8443 asks for client certs");
        assert_eq!(cv.ca_cert_pems, vec!["PER-PORT-CA".to_string()]);
        assert_eq!(cv.mode, "AllowValidOnly");

        // Routing is unchanged by mTLS: example.org:443 → v1, second-example.org:8443 → v2.
        let m =
            match_request_on_port(&config, "example.org", "/", "GET", &[], 443).expect("443 route");
        assert_eq!(m.service_name(), "infra-backend-v1");
        let m = match_request_on_port(&config, "second-example.org", "/", "GET", &[], 8443)
            .expect("8443 route");
        assert_eq!(m.service_name(), "infra-backend-v2");
        assert!(match_request_on_port(&config, "example.org", "/", "GET", &[], 8443).is_none());
    }

    #[test]
    fn test_e2e_frontend_client_certificate_validation_insecure_fallback_mode_reaches_dataplane() {
        let ns = "gateway-conformance-infra";
        let gw = "client-validation-insecure-fallback";
        let store = empty_store();
        client_validation_gateway(&store, ns, gw);
        store.set_gateway_tls(
            &NamespacedName {
                namespace: ns.to_string(),
                name: gw.to_string(),
            },
            crate::store::GatewayTlsState {
                frontend_default: Some(client_validation_refs(
                    ns,
                    "tls-validity-checks-ca-certificate",
                    "AllowInsecureFallback",
                )),
                frontend_per_port: std::collections::BTreeMap::from([(
                    8443u16,
                    client_validation_refs(
                        ns,
                        "tls-validity-checks-per-port-ca-certificate",
                        "AllowInsecureFallback",
                    ),
                )]),
                backend_client_cert_ref: None,
                backend_client_cert_blocked: false,
            },
        );
        let config = compile_config(&store);
        for port in [443u16, 8443] {
            let l = config
                .listeners
                .iter()
                .find(|l| l.port == u32::from(port))
                .unwrap();
            assert_eq!(
                l.client_validation.as_ref().unwrap().mode,
                "AllowInsecureFallback",
                "port {port}"
            );
        }
        // Per-Gateway slices keep the validation.
        let slice = crate::compiler::scope_config(&config, ns, gw);
        assert!(
            slice
                .listeners
                .iter()
                .all(|l| l.client_validation.is_some())
        );
    }

    /// `gateway-tls-backend-client-certificate.yaml`: HTTP listener, HTTPRoute to
    /// a TLS backend (Service port 443, BackendTLSPolicy) and a Gateway-level
    /// client certificate. The data plane must get both the CA to verify the
    /// backend and the client certificate to present, tagged with the Gateway.
    #[test]
    fn test_e2e_backend_client_certificate_compiled_with_backend_tls_policy() {
        let ns = "gateway-conformance-infra";
        let gw = "gateway-tls-backend-client-certificate";
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, ns, gw);
        insert_simple_http_route(
            &store,
            ns,
            gw,
            parent,
            &["abc.example.com"],
            "/",
            "tls-backend-with-client-cert-validation",
            443,
        );
        add_endpoints(
            &store,
            ns,
            "tls-backend-with-client-cert-validation",
            443,
            &["10.0.0.9"],
        );
        store.backend_tls_policies.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: format!("{gw}-test"),
            },
            crate::store::BackendTLSPolicyState {
                targets: vec![crate::store::PolicyTargetKey {
                    namespace: ns.to_string(),
                    name: "tls-backend-with-client-cert-validation".to_string(),
                    section_name: None,
                }],
                refs_resolved: true,
                ca_cert_pem: "BACKEND-CA".to_string(),
                hostname: "abc.example.com".to_string(),
                subject_alt_names: vec![],
                generation: 1,
                creation_timestamp: None,
            },
        );
        store.secrets.insert(
            NamespacedName {
                namespace: ns.to_string(),
                name: "tls-checks-client-certificate".to_string(),
            },
            crate::store::SecretState::from_secret(
                std::collections::HashMap::from([
                    ("tls.crt".to_string(), "CLIENT-CERT".to_string()),
                    ("tls.key".to_string(), "CLIENT-KEY".to_string()),
                ]),
                None,
            ),
        );
        store.set_gateway_tls(
            &NamespacedName {
                namespace: ns.to_string(),
                name: gw.to_string(),
            },
            crate::store::GatewayTlsState {
                backend_client_cert_ref: Some(NamespacedName {
                    namespace: ns.to_string(),
                    name: "tls-checks-client-certificate".to_string(),
                }),
                ..Default::default()
            },
        );

        let config = compile_config(&store);
        let route = match_request(&config, "abc.example.com", "/", "GET", &[]).expect("route");
        assert_eq!(
            route.service_name(),
            "tls-backend-with-client-cert-validation"
        );
        let rc = config
            .routes
            .iter()
            .find(|r| r.host == "abc.example.com")
            .unwrap();
        assert_eq!(
            (rc.gateway_namespace.as_str(), rc.gateway_name.as_str()),
            (ns, gw)
        );
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "tls-backend-with-client-cert-validation" && b.port == 443)
            .expect("backend group");
        assert_eq!(
            backend.backend_tls.as_ref().unwrap().ca_cert_pem,
            "BACKEND-CA"
        );
        assert_eq!(config.gateway_backend_tls.len(), 1);
        let cc = &config.gateway_backend_tls[0];
        assert_eq!(
            (cc.gateway_namespace.as_str(), cc.gateway_name.as_str()),
            (ns, gw)
        );
        assert_eq!(cc.cert_pem, "CLIENT-CERT");
        assert_eq!(cc.key_pem, "CLIENT-KEY");
    }

    // -----------------------------------------------------------------------
    // TEST: HTTPRouteRuleOrder (Gateway API v1.7.0)
    // Mirrors: httproute-rule-order.yaml
    //   1. Two rules with identical Exact path + headers (reordered) -> rule 0 wins.
    //   2. Rule 0 targets nonexistent Service, Rule 1 targets valid Service ->
    //      rule 0 wins with empty endpoints (-> HTTP 500), never falls through.
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_httproute_rule_order_identical_matches_and_invalid_first_rule() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        store.endpoints.insert(
            ServiceKey {
                namespace: ns.into(),
                name: "infra-backend-v1".into(),
                port: 8080,
            },
            vec![BackendEndpoint {
                address: "10.0.0.1".into(),
                port: 8080,
            }],
        );
        store.endpoints.insert(
            ServiceKey {
                namespace: ns.into(),
                name: "infra-backend-v2".into(),
                port: 8080,
            },
            vec![BackendEndpoint {
                address: "10.0.0.2".into(),
                port: 8080,
            }],
        );

        // Route 1: identical matches (headers in opposite order) -> first rule wins.
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "rule-order".into(),
            },
            HTTPRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![parent.clone()],
                rules: vec![
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/rule-order".into(), "Exact".into())),
                            headers: vec![
                                ("x-version".into(), "one".into(), "Exact".into()),
                                ("x-color".into(), "blue".into(), "Exact".into()),
                            ],
                            method: None,
                            query_params: vec![],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.into(),
                            name: "infra-backend-v1".into(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        filters: vec![],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/rule-order".into(), "Exact".into())),
                            headers: vec![
                                ("x-color".into(), "blue".into(), "Exact".into()),
                                ("x-version".into(), "one".into(), "Exact".into()),
                            ],
                            method: None,
                            query_params: vec![],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.into(),
                            name: "infra-backend-v2".into(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        filters: vec![],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        // Route 2: invalid first rule (nonexistent backend) followed by valid rule.
        store.http_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "rule-order-invalid-backend".into(),
            },
            HTTPRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/rule-order-invalid-backend".into(), "Exact".into())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.into(),
                            name: "nonexistent".into(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        filters: vec![],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                    HTTPRouteRuleState {
                        matches: vec![HTTPRouteMatchState {
                            path: Some(("/rule-order-invalid-backend".into(), "Exact".into())),
                            headers: vec![],
                            method: None,
                            query_params: vec![],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.into(),
                            name: "infra-backend-v2".into(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        filters: vec![],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);

        let matched = match_request(
            &config,
            "example.com",
            "/rule-order",
            "GET",
            &[("x-color", "blue"), ("x-version", "one")],
        )
        .expect("identical match route should match");
        assert_eq!(
            matched.service_name(),
            "infra-backend-v1",
            "first matching rule must take precedence over second identical rule"
        );

        let invalid = match_request(
            &config,
            "example.com",
            "/rule-order-invalid-backend",
            "GET",
            &[],
        )
        .expect("invalid first rule must match rather than being dropped");
        assert_eq!(
            invalid.service_name(),
            "nonexistent",
            "invalid first rule must win and must not fall through to second rule"
        );
        let bg = config
            .backends
            .iter()
            .find(|b| b.service_name == "nonexistent" && b.port == 8080)
            .expect("nonexistent backend group present");
        assert!(
            bg.endpoints.is_empty(),
            "nonexistent backend has no endpoints -> HTTP 500"
        );
    }

    // -----------------------------------------------------------------------
    // TEST: HTTPRouteRetry attempts=0 (Gateway API v1.7.0)
    // Mirrors: httproute-retry.yaml (/retry/code-all-attempts-0)
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_httproute_retry_zero_attempts_compiles_zero() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_gateway_no_hostname(&store, ns, "same-namespace");

        store.http_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "retries".into(),
            },
            HTTPRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![HTTPRouteMatchState {
                        path: Some(("/retry/code-all-attempts-0".into(), "Prefix".into())),
                        headers: vec![],
                        method: None,
                        query_params: vec![],
                    }],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.into(),
                        name: "infra-backend-v3".into(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                    filters: vec![],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: Some(RouteRetryState {
                        codes: vec![500, 502, 503, 504],
                        attempts: 0,
                        backoff_ms: None,
                    }),
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        let matched = match_request(
            &config,
            "example.com",
            "/retry/code-all-attempts-0",
            "GET",
            &[],
        )
        .expect("retry route should match");
        assert_eq!(
            matched.route.max_retries, 0,
            "attempts=0 must compile to max_retries=0"
        );
        assert_eq!(matched.route.retry_codes, vec![500, 502, 503, 504]);
    }

    // -----------------------------------------------------------------------
    // TEST: GRPCRouteMultipleGateways (Gateway API v1.7.0)
    // Shared GRPCRoute attaches to two Gateways; dedicated GRPCRoute attaches
    // to only one. scope_config isolates each Gateway cleanly.
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_grpcroute_multiple_gateways_scoping() {
        // Mirrors upstream Gateway API v1.7.0 `tests/grpcroute-multiple-gateways.yaml`:
        // - `multiple-gateways-shared-route` attaches to both `same-namespace` and
        //   `all-namespaces` and routes `GrpcEcho/Echo` -> `grpc-infra-backend-v1`.
        // - `same-namespace-dedicated-route` attaches only to `same-namespace` and
        //   routes `GrpcEcho/EchoTwo` -> `grpc-infra-backend-v2`.
        // - `all-namespaces-dedicated-route` attaches only to `all-namespaces` and
        //   routes `GrpcEcho/EchoTwo` -> `grpc-infra-backend-v3`.
        // All three routes omit `hostnames`, so both Gateways receive identical
        // authority + method requests and must resolve their own dedicated backend.
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let same_ns_parent = setup_gateway_no_hostname(&store, ns, "same-namespace");
        let all_ns_parent = setup_gateway_no_hostname(&store, ns, "all-namespaces");

        for (svc, ip) in [
            ("grpc-infra-backend-v1", "10.0.1.1"),
            ("grpc-infra-backend-v2", "10.0.1.2"),
            ("grpc-infra-backend-v3", "10.0.1.3"),
        ] {
            store.endpoints.insert(
                ServiceKey {
                    namespace: ns.into(),
                    name: svc.into(),
                    port: 8080,
                },
                vec![BackendEndpoint {
                    address: ip.into(),
                    port: 8080,
                }],
            );
        }

        let grpc_service = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";

        store.grpc_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "multiple-gateways-shared-route".into(),
            },
            GRPCRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![same_ns_parent.clone(), all_ns_parent.clone()],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some(grpc_service.into()),
                        method: Some("Echo".into()),
                        match_type: "Exact".into(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.into(),
                        name: "grpc-infra-backend-v1".into(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        store.grpc_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "same-namespace-dedicated-route".into(),
            },
            GRPCRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![same_ns_parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some(grpc_service.into()),
                        method: Some("EchoTwo".into()),
                        match_type: "Exact".into(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.into(),
                        name: "grpc-infra-backend-v2".into(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        store.grpc_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "all-namespaces-dedicated-route".into(),
            },
            GRPCRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![all_ns_parent],
                rules: vec![GRPCRouteRuleState {
                    matches: vec![GRPCRouteMatchState {
                        service: Some(grpc_service.into()),
                        method: Some("EchoTwo".into()),
                        match_type: "Exact".into(),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.into(),
                        name: "grpc-infra-backend-v3".into(),
                        port: 8080,
                        weight: 1,
                        filters: vec![],
                    }],
                }],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        let same_ns_gw = crate::compiler::scope_config(&config, ns, "same-namespace");
        let all_ns_gw = crate::compiler::scope_config(&config, ns, "all-namespaces");

        assert_eq!(same_ns_gw.routes.len(), 2);
        assert_eq!(all_ns_gw.routes.len(), 2);

        let authority = "echo.example.com";
        let echo_path = format!("/{grpc_service}/Echo");
        let echo_two_path = format!("/{grpc_service}/EchoTwo");

        // Gateway `same-namespace`: Echo -> v1, EchoTwo -> v2.
        let same_echo = match_request(&same_ns_gw, authority, &echo_path, "POST", &[])
            .expect("same-namespace should match shared Echo route");
        assert_eq!(same_echo.service_name(), "grpc-infra-backend-v1");

        let same_echo_two = match_request(&same_ns_gw, authority, &echo_two_path, "POST", &[])
            .expect("same-namespace should match its dedicated EchoTwo route");
        assert_eq!(same_echo_two.service_name(), "grpc-infra-backend-v2");

        // Gateway `all-namespaces`: Echo -> v1, EchoTwo -> v3 (same authority and path!).
        let all_echo = match_request(&all_ns_gw, authority, &echo_path, "POST", &[])
            .expect("all-namespaces should match shared Echo route");
        assert_eq!(all_echo.service_name(), "grpc-infra-backend-v1");

        let all_echo_two = match_request(&all_ns_gw, authority, &echo_two_path, "POST", &[])
            .expect("all-namespaces should match its dedicated EchoTwo route");
        assert_eq!(all_echo_two.service_name(), "grpc-infra-backend-v3");
    }

    // -----------------------------------------------------------------------
    // TEST: GRPCRouteRequestHeaderModifier (Gateway API v1.7.0 Extended)
    // -----------------------------------------------------------------------
    // Reproduces upstream `grpcroute-request-header-modifier.yaml` (set, add,
    // remove, and multi-operation rules) through the reconciler + compiler +
    // dataplane-matching pipeline.
    #[test]
    fn test_grpc_request_header_modifier_e2e() {
        let store = empty_store();
        let ns = "gateway-conformance-infra";
        let parent = setup_grpc_gateway_no_hostname(&store, ns, "same-namespace");
        let svc = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";

        store.grpc_routes.insert(
            NamespacedName {
                namespace: ns.into(),
                name: "grpc-request-header-modifier".into(),
            },
            GRPCRouteState {
                namespace: ns.into(),
                hostnames: vec![],
                parent_refs: vec![parent],
                rules: vec![
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some(svc.into()),
                            method: Some("Echo".into()),
                            match_type: "Exact".into(),
                            headers: vec![],
                        }],
                        filters: vec![HTTPFilterState::RequestHeaderModifier {
                            set: vec![("X-Header-Set".into(), "set-overwrites-values".into())],
                            add: vec![],
                            remove: vec![],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.into(),
                            name: "grpc-infra-backend-v1".into(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                    GRPCRouteRuleState {
                        matches: vec![GRPCRouteMatchState {
                            service: Some(svc.into()),
                            method: Some("EchoTwo".into()),
                            match_type: "Exact".into(),
                            headers: vec![],
                        }],
                        filters: vec![HTTPFilterState::RequestHeaderModifier {
                            set: vec![
                                ("X-Header-Set-1".into(), "header-set-1".into()),
                                ("X-Header-Set-2".into(), "header-set-2".into()),
                            ],
                            add: vec![
                                ("X-Header-Add-1".into(), "header-add-1".into()),
                                ("X-Header-Add-2".into(), "header-add-2".into()),
                            ],
                            remove: vec!["X-Header-Remove-1".into(), "X-Header-Remove-2".into()],
                        }],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.into(),
                            name: "grpc-infra-backend-v2".into(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    },
                ],
                generation: 1,
                creation_timestamp: None,
            },
        );

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 2);

        let echo_path = format!("/{svc}/Echo");
        let echo_two_path = format!("/{svc}/EchoTwo");

        let echo_match =
            match_request(&config, svc, &echo_path, "POST", &[]).expect("Echo route must match");
        assert_eq!(echo_match.service_name(), "grpc-infra-backend-v1");
        let echo_route = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == echo_path)
            .expect("Echo RouteConfig");
        assert_eq!(
            echo_route
                .request_headers
                .as_ref()
                .expect("Echo request_headers")
                .set
                .get("X-Header-Set")
                .map(String::as_str),
            Some("set-overwrites-values")
        );

        let echo_two_match = match_request(&config, svc, &echo_two_path, "POST", &[])
            .expect("EchoTwo route must match");
        assert_eq!(echo_two_match.service_name(), "grpc-infra-backend-v2");
        let echo_two_route = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == echo_two_path)
            .expect("EchoTwo RouteConfig");
        let req_h = echo_two_route
            .request_headers
            .as_ref()
            .expect("EchoTwo request_headers");
        assert_eq!(
            req_h.set.get("X-Header-Set-1").map(String::as_str),
            Some("header-set-1")
        );
        assert_eq!(
            req_h.set.get("X-Header-Set-2").map(String::as_str),
            Some("header-set-2")
        );
        assert_eq!(
            req_h.add.get("X-Header-Add-1").map(String::as_str),
            Some("header-add-1")
        );
        assert_eq!(
            req_h.add.get("X-Header-Add-2").map(String::as_str),
            Some("header-add-2")
        );
        assert_eq!(req_h.remove, vec!["X-Header-Remove-1", "X-Header-Remove-2"]);
    }

    #[test]
    fn test_grpc_unresolved_extension_ref_fails_closed_while_sibling_forwards() {
        use crate::gateway_types::{
            GRPCBackendRef, GRPCMethodMatch, GRPCRoute, GRPCRouteFilterCRD, GRPCRouteMatch,
            GRPCRouteRule, GRPCRouteSpec, HTTPHeaderCRD, HTTPHeaderFilterCRD, LocalObjectReference,
            ParentReference,
        };
        use crate::reconcilers::grpc_route::reconcile_grpc_route_inner;
        use kube::api::ObjectMeta;

        let store = empty_store();
        let ns = "gateway-conformance-infra";
        setup_grpc_gateway_no_hostname(&store, ns, "same-namespace");
        let svc = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";

        let route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-ext-ref-route".to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "same-namespace".to_string(),
                    ..Default::default()
                }],
                rules: vec![
                    // Rule 0: has unresolved ExtensionRef -> must compile fail-closed (empty target)
                    GRPCRouteRule {
                        matches: vec![GRPCRouteMatch {
                            method: Some(GRPCMethodMatch {
                                match_type: Some("Exact".to_string()),
                                service: Some(svc.to_string()),
                                method: Some("Echo".to_string()),
                            }),
                            headers: vec![],
                        }],
                        filters: vec![GRPCRouteFilterCRD {
                            filter_type: "ExtensionRef".to_string(),
                            extension_ref: Some(LocalObjectReference {
                                group: "example.com".to_string(),
                                kind: "CustomFilter".to_string(),
                                name: "missing-filter".to_string(),
                            }),
                            ..Default::default()
                        }],
                        backend_refs: vec![GRPCBackendRef {
                            name: "grpc-infra-backend-v1".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        }],
                    },
                    // Rule 1: sibling rule with valid RequestHeaderModifier -> must forward cleanly
                    GRPCRouteRule {
                        matches: vec![GRPCRouteMatch {
                            method: Some(GRPCMethodMatch {
                                match_type: Some("Exact".to_string()),
                                service: Some(svc.to_string()),
                                method: Some("EchoTwo".to_string()),
                            }),
                            headers: vec![],
                        }],
                        filters: vec![GRPCRouteFilterCRD {
                            filter_type: "RequestHeaderModifier".to_string(),
                            request_header_modifier: Some(HTTPHeaderFilterCRD {
                                set: vec![HTTPHeaderCRD {
                                    name: "X-Sibling-Ok".to_string(),
                                    value: "true".to_string(),
                                }],
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        backend_refs: vec![GRPCBackendRef {
                            name: "grpc-infra-backend-v2".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        }],
                    },
                    // Rule 2: equal-weight backends where backend 0 has unresolved ExtensionRef and backend 1 is clean
                    GRPCRouteRule {
                        matches: vec![GRPCRouteMatch {
                            method: Some(GRPCMethodMatch {
                                match_type: Some("Exact".to_string()),
                                service: Some(svc.to_string()),
                                method: Some("EchoThree".to_string()),
                            }),
                            headers: vec![],
                        }],
                        filters: vec![],
                        backend_refs: vec![
                            GRPCBackendRef {
                                name: "grpc-infra-backend-v1".to_string(),
                                port: Some(8080),
                                weight: Some(1),
                                filters: vec![GRPCRouteFilterCRD {
                                    filter_type: "ExtensionRef".to_string(),
                                    extension_ref: Some(LocalObjectReference {
                                        group: "example.com".to_string(),
                                        kind: "CustomFilter".to_string(),
                                        name: "missing-backend-filter".to_string(),
                                    }),
                                    ..Default::default()
                                }],
                                ..Default::default()
                            },
                            GRPCBackendRef {
                                name: "grpc-infra-backend-v2".to_string(),
                                port: Some(8080),
                                weight: Some(1),
                                ..Default::default()
                            },
                        ],
                    },
                ],
            },
            status: None,
        };

        let reason = reconcile_grpc_route_inner(&route, &store)
            .expect("reconcile should store route with ResolvedRefs=False")
            .resolved_reason;
        assert_eq!(reason, "InvalidKind");
        let stored = store
            .grpc_routes
            .get(&NamespacedName {
                namespace: ns.to_string(),
                name: "grpc-ext-ref-route".to_string(),
            })
            .expect("route stored");
        assert!(!stored.parent_refs[0].resolved_refs);

        let config = compile_config(&store);
        assert_eq!(config.routes.len(), 3);

        let echo_path = format!("/{svc}/Echo");
        let echo_two_path = format!("/{svc}/EchoTwo");
        let echo_three_path = format!("/{svc}/EchoThree");

        let broken_route = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == echo_path)
            .expect("broken Echo rule must compile to fail-closed RouteConfig");
        assert!(
            broken_route.service_name.is_empty() && broken_route.port == 0,
            "rule with unresolved ExtensionRef must have empty backend so dataplane returns error"
        );
        assert!(
            broken_route.unresolved_filter,
            "rule with unresolved ExtensionRef must be flagged unresolved_filter"
        );

        let healthy_match = match_request(&config, svc, &echo_two_path, "POST", &[])
            .expect("healthy sibling EchoTwo rule must still match");
        assert_eq!(healthy_match.service_name(), "grpc-infra-backend-v2");
        let healthy_route = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == echo_two_path)
            .expect("healthy RouteConfig");
        assert!(!healthy_route.unresolved_filter);
        assert_eq!(
            healthy_route
                .request_headers
                .as_ref()
                .expect("healthy request_headers")
                .set
                .get("X-Sibling-Ok")
                .map(String::as_str),
            Some("true")
        );

        let split_route = config
            .routes
            .iter()
            .find(|r| r.paths[0].path == echo_three_path)
            .expect("per-backend ExtensionRef split RouteConfig");
        assert!(
            !split_route.unresolved_filter,
            "rule-level unresolved_filter must stay false when only one weighted backend has ExtensionRef"
        );
        assert_eq!(split_route.weighted_backends.len(), 2);
        assert!(split_route.weighted_backends[0].service_name.is_empty());
        assert_eq!(split_route.weighted_backends[0].weight, 1);
        assert!(split_route.weighted_backends[0].unresolved_filter);
        assert_eq!(
            split_route.weighted_backends[1].service_name,
            "grpc-infra-backend-v2"
        );
        assert_eq!(split_route.weighted_backends[1].weight, 1);
        assert!(!split_route.weighted_backends[1].unresolved_filter);
    }

    #[test]
    fn test_grpc_route_invalid_backend_preserves_weight_through_reconcile_and_compile() {
        use crate::gateway_types::{
            GRPCBackendRef, GRPCMethodMatch, GRPCRoute, GRPCRouteMatch, GRPCRouteRule,
            GRPCRouteSpec, ParentReference,
        };
        use crate::reconcilers::grpc_route::reconcile_grpc_route_inner;
        use kube::api::ObjectMeta;

        let store = empty_store();
        let ns = "gateway-conformance-infra";
        setup_grpc_gateway_no_hostname(&store, ns, "same-namespace");
        let service = serde_json::from_value(serde_json::json!({
            "metadata": {"namespace": ns, "name": "grpc-infra-backend-v1", "uid": "svc-uid"},
            "spec": {"ports": [{"port": 8080}]}
        }))
        .unwrap();
        crate::reconcilers::service::reconcile_service_inner(&service, &store).unwrap();
        let svc = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";

        // Case 1: equal-weight core Service + unsupported API group Service
        let invalid_kind_route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-invalid-kind-split".to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "same-namespace".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRule {
                    matches: vec![GRPCRouteMatch {
                        method: Some(GRPCMethodMatch {
                            match_type: Some("Exact".to_string()),
                            service: Some(svc.to_string()),
                            method: Some("Echo".to_string()),
                        }),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![
                        GRPCBackendRef {
                            name: "grpc-infra-backend-v1".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        },
                        GRPCBackendRef {
                            group: Some("example.com".to_string()),
                            name: "unsupported-group-backend".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        },
                    ],
                }],
            },
            status: None,
        };

        let reason = reconcile_grpc_route_inner(&invalid_kind_route, &store)
            .expect("reconcile should store InvalidKind split route")
            .resolved_reason;
        assert_eq!(reason, "InvalidKind");
        let key = NamespacedName {
            namespace: ns.to_string(),
            name: "grpc-invalid-kind-split".to_string(),
        };
        let stored = store.grpc_routes.get(&key).expect("route stored");
        assert!(!stored.parent_refs[0].resolved_refs);
        drop(stored);

        let config = compile_config(&store);
        assert!(
            !config.backends.iter().any(|b| b.service_name.is_empty()),
            "invalid placeholder must not appear in compiled BackendGroups"
        );
        assert_eq!(config.routes.len(), 1);
        let route_cfg = &config.routes[0];
        assert_eq!(route_cfg.protocol, "GRPC");
        assert!(!route_cfg.unresolved_filter);
        assert_eq!(route_cfg.weighted_backends.len(), 2);
        assert_eq!(
            route_cfg
                .weighted_backends
                .iter()
                .map(|w| w.weight)
                .sum::<u32>(),
            2
        );
        assert_eq!(
            route_cfg.weighted_backends[0].service_name,
            "grpc-infra-backend-v1"
        );
        assert_eq!(route_cfg.weighted_backends[0].service_namespace, ns);
        assert_eq!(route_cfg.weighted_backends[0].port, 8080);
        assert_eq!(route_cfg.weighted_backends[0].weight, 1);
        assert!(!route_cfg.weighted_backends[0].unresolved_filter);
        assert!(route_cfg.weighted_backends[1].service_name.is_empty());
        assert!(route_cfg.weighted_backends[1].service_namespace.is_empty());
        assert_eq!(route_cfg.weighted_backends[1].port, 0);
        assert_eq!(route_cfg.weighted_backends[1].weight, 1);
        assert!(!route_cfg.weighted_backends[1].unresolved_filter);
        assert!(route_cfg.weighted_backends[1].request_headers.is_none());
        assert!(route_cfg.weighted_backends[1].response_headers.is_none());

        // Case 2: equal-weight same-ns Service + cross-ns Service without ReferenceGrant
        store.grpc_routes.remove(&key);
        let missing_grant_route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-missing-grant-split".to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "same-namespace".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRule {
                    matches: vec![GRPCRouteMatch {
                        method: Some(GRPCMethodMatch {
                            match_type: Some("Exact".to_string()),
                            service: Some(svc.to_string()),
                            method: Some("EchoTwo".to_string()),
                        }),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![
                        GRPCBackendRef {
                            name: "grpc-infra-backend-v1".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        },
                        GRPCBackendRef {
                            namespace: Some("other-ns".to_string()),
                            name: "ungranted-backend".to_string(),
                            port: Some(8080),
                            weight: Some(1),
                            ..Default::default()
                        },
                    ],
                }],
            },
            status: None,
        };

        let reason = reconcile_grpc_route_inner(&missing_grant_route, &store)
            .expect("reconcile should store RefNotPermitted split route")
            .resolved_reason;
        assert_eq!(reason, "RefNotPermitted");
        let missing_key = NamespacedName {
            namespace: ns.to_string(),
            name: "grpc-missing-grant-split".to_string(),
        };
        assert!(!store.grpc_routes.get(&missing_key).unwrap().parent_refs[0].resolved_refs);
        let config2 = compile_config(&store);
        assert_eq!(config2.routes.len(), 1);
        assert!(!config2.routes[0].unresolved_filter);
        assert_eq!(config2.routes[0].weighted_backends.len(), 2);
        assert_eq!(
            config2.routes[0]
                .weighted_backends
                .iter()
                .map(|w| w.weight)
                .sum::<u32>(),
            2
        );
        assert_eq!(
            config2.routes[0].weighted_backends[0].service_name,
            "grpc-infra-backend-v1"
        );
        assert!(!config2.routes[0].weighted_backends[0].unresolved_filter);
        assert!(
            config2.routes[0].weighted_backends[1]
                .service_name
                .is_empty()
        );
        assert_eq!(config2.routes[0].weighted_backends[1].weight, 1);
        assert!(!config2.routes[0].weighted_backends[1].unresolved_filter);

        // Case 3: single invalid backend compiles to empty target without unresolved_filter
        store.grpc_routes.remove(&missing_key);
        let single_invalid_route = GRPCRoute {
            metadata: ObjectMeta {
                name: Some("grpc-single-invalid".to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GRPCRouteSpec {
                hostnames: vec![],
                parent_refs: vec![ParentReference {
                    name: "same-namespace".to_string(),
                    ..Default::default()
                }],
                rules: vec![GRPCRouteRule {
                    matches: vec![GRPCRouteMatch {
                        method: Some(GRPCMethodMatch {
                            match_type: Some("Exact".to_string()),
                            service: Some(svc.to_string()),
                            method: Some("EchoThree".to_string()),
                        }),
                        headers: vec![],
                    }],
                    filters: vec![],
                    backend_refs: vec![GRPCBackendRef {
                        group: Some("example.com".to_string()),
                        name: "unsupported".to_string(),
                        port: Some(8080),
                        weight: Some(1),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        };
        let reason3 = reconcile_grpc_route_inner(&single_invalid_route, &store)
            .expect("reconcile single invalid backend succeeds")
            .resolved_reason;
        assert_eq!(reason3, "InvalidKind");
        let config3 = compile_config(&store);
        assert_eq!(config3.routes.len(), 1);
        assert!(config3.routes[0].service_name.is_empty());
        assert_eq!(config3.routes[0].port, 0);
        assert!(config3.routes[0].weighted_backends.is_empty());
        assert!(!config3.routes[0].unresolved_filter);
    }

    // -----------------------------------------------------------------------
    // TEST: GatewayRouteHostnameIntersectionPrecedence (HTTP, gRPC, TLS)
    // Mirrors:
    //   - httproute-multiple-routes-attachment-same-hostname-intersection.go
    //   - grpcroute-multiple-routes-attachment-same-hostname-intersection.go
    //   - tlsroute-multiple-routes-attachment-same-hostname-intersection.go
    // -----------------------------------------------------------------------

    #[test]
    fn test_e2e_httproute_multiple_routes_same_hostname_intersection_precedence() {
        let ns = "gateway-conformance-infra";
        let ts = |secs: i64| {
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(secs).unwrap(),
            ))
        };
        let make_gw = |store: &ConfigStore, name: &str, listener_host: &str| {
            store.gateways.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                },
                GatewayState {
                    name: name.to_string(),
                    namespace: ns.to_string(),
                    listeners: vec![ListenerState {
                        name: "listener".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some(listener_host.to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    }],
                    generation: 1,
                    allowed_listener_namespaces_from: None,
                    allowed_listener_selector: None,

                    ..Default::default()
                },
            );
            ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: ns.to_string(),
                gateway_name: name.to_string(),
                section_name: None,
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }
        };
        let make_route = |store: &ConfigStore,
                          name: &str,
                          parent: ParentRefState,
                          hostnames: Vec<&str>,
                          path: Option<&str>,
                          headers: Vec<(&str, &str)>,
                          backend: &str,
                          secs: i64| {
            store.http_routes.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                },
                HTTPRouteState {
                    namespace: ns.to_string(),
                    hostnames: hostnames.into_iter().map(String::from).collect(),
                    parent_refs: vec![parent],
                    rules: vec![HTTPRouteRuleState {
                        matches: if path.is_none() && headers.is_empty() {
                            vec![]
                        } else {
                            vec![HTTPRouteMatchState {
                                path: path.map(|p| (p.to_string(), "Prefix".to_string())),
                                headers: headers
                                    .into_iter()
                                    .map(|(k, v)| {
                                        (k.to_string(), v.to_string(), "Exact".to_string())
                                    })
                                    .collect(),
                                method: None,
                                query_params: vec![],
                            }]
                        },
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.to_string(),
                            name: backend.to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                        request_timeout_ms: None,
                        backend_request_timeout_ms: None,
                        retry: None,
                    }],
                    generation: 1,
                    creation_timestamp: ts(secs),
                },
            );
        };

        // Subtest 1: exact listener `abc.example.com`; newer `abc.example.com` beats older `*.example.com`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-1", "abc.example.com");
            // Insert newer route with alphabetically earlier name first to ensure age + specificity govern ordering.
            make_route(
                &store,
                "a-newer-exact",
                parent.clone(),
                vec!["abc.example.com"],
                None,
                vec![],
                "infra-backend-v2",
                2000,
            );
            make_route(
                &store,
                "z-older-wc",
                parent,
                vec!["*.example.com"],
                None,
                vec![],
                "infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched = match_request(&config, "abc.example.com", "/", "GET", &[]).unwrap();
            assert_eq!(matched.route.service_name, "infra-backend-v2");
        }

        // Subtest 2: exact listener `abc.example.com`; newer `abc.example.com` + shorter `/path` beats older `*.example.com` + `/path/prefix`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-2", "abc.example.com");
            make_route(
                &store,
                "newer-exact",
                parent.clone(),
                vec!["abc.example.com"],
                Some("/path"),
                vec![],
                "infra-backend-v2",
                2000,
            );
            make_route(
                &store,
                "older-wc",
                parent,
                vec!["*.example.com"],
                Some("/path/prefix"),
                vec![],
                "infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched = match_request(
                &config,
                "abc.example.com",
                "/path/prefix/longer",
                "GET",
                &[],
            )
            .unwrap();
            assert_eq!(matched.route.service_name, "infra-backend-v2");
        }

        // Subtest 3: exact listener `abc.example.com`; unmatched header on exact route falls through to older wildcard route
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-3", "abc.example.com");
            make_route(
                &store,
                "newer-exact",
                parent.clone(),
                vec!["abc.example.com"],
                Some("/path"),
                vec![("Header-A", "A")],
                "infra-backend-v2",
                2000,
            );
            make_route(
                &store,
                "older-wc",
                parent,
                vec!["*.example.com"],
                Some("/path/prefix"),
                vec![("Header-B", "B")],
                "infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched_both = match_request(
                &config,
                "abc.example.com",
                "/path/prefix/longer",
                "GET",
                &[("Header-A", "A"), ("Header-B", "B")],
            )
            .unwrap();
            assert_eq!(matched_both.route.service_name, "infra-backend-v2");

            let matched_b_only = match_request(
                &config,
                "abc.example.com",
                "/path/prefix/longer",
                "GET",
                &[("Header-B", "B")],
            )
            .unwrap();
            assert_eq!(matched_b_only.route.service_name, "infra-backend-v1");
        }

        // Subtest 4: wildcard listener `*.example.com`; newer `*.example.com` beats older `*.com`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-4", "*.example.com");
            make_route(
                &store,
                "newer-more-specific",
                parent.clone(),
                vec!["*.example.com"],
                None,
                vec![],
                "infra-backend-v2",
                2000,
            );
            make_route(
                &store,
                "older-less-specific",
                parent,
                vec!["*.com"],
                None,
                vec![],
                "infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched = match_request(&config, "abc.example.com", "/", "GET", &[]).unwrap();
            assert_eq!(matched.route.service_name, "infra-backend-v2");
        }

        // Subtest 5: wildcard listener `*.example.com`; newer `*.example.com` + shorter `/path` beats older `*.com` + `/path/prefix`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-5", "*.example.com");
            make_route(
                &store,
                "newer-more-specific",
                parent.clone(),
                vec!["*.example.com"],
                Some("/path"),
                vec![],
                "infra-backend-v2",
                2000,
            );
            make_route(
                &store,
                "older-less-specific",
                parent,
                vec!["*.com"],
                Some("/path/prefix"),
                vec![],
                "infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched = match_request(
                &config,
                "abc.example.com",
                "/path/prefix/longer",
                "GET",
                &[],
            )
            .unwrap();
            assert_eq!(matched.route.service_name, "infra-backend-v2");
        }

        // Subtest 6: wildcard listener `*.example.com`; unmatched header on `*.example.com` falls through to older `*.com`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-6", "*.example.com");
            make_route(
                &store,
                "newer-more-specific",
                parent.clone(),
                vec!["*.example.com"],
                Some("/path"),
                vec![("Header-A", "A")],
                "infra-backend-v2",
                2000,
            );
            make_route(
                &store,
                "older-less-specific",
                parent,
                vec!["*.com"],
                Some("/path/prefix"),
                vec![("Header-B", "B")],
                "infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched_both = match_request(
                &config,
                "abc.example.com",
                "/path/prefix/longer",
                "GET",
                &[("Header-A", "A"), ("Header-B", "B")],
            )
            .unwrap();
            assert_eq!(matched_both.route.service_name, "infra-backend-v2");

            let matched_b_only = match_request(
                &config,
                "abc.example.com",
                "/path/prefix/longer",
                "GET",
                &[("Header-B", "B")],
            )
            .unwrap();
            assert_eq!(matched_b_only.route.service_name, "infra-backend-v1");
        }
    }

    #[test]
    fn test_e2e_grpcroute_multiple_routes_same_hostname_intersection_precedence() {
        let ns = "gateway-conformance-infra";
        let ts = |secs: i64| {
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(secs).unwrap(),
            ))
        };
        let make_gw = |store: &ConfigStore, name: &str, listener_host: &str| {
            store.gateways.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                },
                GatewayState {
                    name: name.to_string(),
                    namespace: ns.to_string(),
                    listeners: vec![ListenerState {
                        name: "listener".to_string(),
                        port: 80,
                        protocol: "HTTP".to_string(),
                        hostname: Some(listener_host.to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: None,
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    }],
                    generation: 1,
                    allowed_listener_namespaces_from: None,
                    allowed_listener_selector: None,

                    ..Default::default()
                },
            );
            ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: ns.to_string(),
                gateway_name: name.to_string(),
                section_name: None,
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }
        };
        let make_grpc_route = |store: &ConfigStore,
                               name: &str,
                               parent: ParentRefState,
                               hostnames: Vec<&str>,
                               backend: &str,
                               secs: i64| {
            store.grpc_routes.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                },
                GRPCRouteState {
                    namespace: ns.to_string(),
                    hostnames: hostnames.into_iter().map(String::from).collect(),
                    parent_refs: vec![parent],
                    rules: vec![GRPCRouteRuleState {
                        matches: vec![],
                        filters: vec![],
                        backend_refs: vec![BackendRefState {
                            namespace: ns.to_string(),
                            name: backend.to_string(),
                            port: 8080,
                            weight: 1,
                            filters: vec![],
                        }],
                    }],
                    generation: 1,
                    creation_timestamp: ts(secs),
                },
            );
        };

        // Subtest 1: exact listener `abc.example.com`; newer `abc.example.com` beats older `*.example.com`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-grpc-exact", "abc.example.com");
            make_grpc_route(
                &store,
                "grpcroute-exact-newer",
                parent.clone(),
                vec!["abc.example.com"],
                "grpc-infra-backend-v2",
                2000,
            );
            make_grpc_route(
                &store,
                "grpcroute-wc-older",
                parent,
                vec!["*.example.com"],
                "grpc-infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched = match_request(&config, "abc.example.com", "/", "POST", &[]).unwrap();
            assert_eq!(matched.route.service_name, "grpc-infra-backend-v2");
        }

        // Subtest 2: wildcard listener `*.example.com`; newer `*.example.com` beats older `*.com`
        {
            let store = empty_store();
            let parent = make_gw(&store, "gw-grpc-wc", "*.example.com");
            make_grpc_route(
                &store,
                "grpcroute-more-specific-newer",
                parent.clone(),
                vec!["*.example.com"],
                "grpc-infra-backend-v2",
                2000,
            );
            make_grpc_route(
                &store,
                "grpcroute-less-specific-older",
                parent,
                vec!["*.com"],
                "grpc-infra-backend-v1",
                1000,
            );
            let config = compile_config(&store);
            let matched = match_request(&config, "abc.example.com", "/", "POST", &[]).unwrap();
            assert_eq!(matched.route.service_name, "grpc-infra-backend-v2");
        }
    }

    #[test]
    fn test_e2e_tlsroute_multiple_routes_same_hostname_intersection_precedence() {
        let ns = "gateway-conformance-infra";
        let ts = |secs: i64| {
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::from_second(secs).unwrap(),
            ))
        };
        let make_tls_gw = |store: &ConfigStore, name: &str, listener_host: &str| {
            store.gateways.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                },
                GatewayState {
                    name: name.to_string(),
                    namespace: ns.to_string(),
                    listeners: vec![ListenerState {
                        name: "tls".to_string(),
                        port: 443,
                        protocol: "TLS".to_string(),
                        hostname: Some(listener_host.to_string()),
                        accepted: true,
                        conflicted: false,
                        resolved_refs: true,
                        allowed_routes: AllowedRoutesState {
                            namespaces_from: "Same".to_string(),
                            namespace_selector: None,
                            kinds: None,
                        },
                        tls_cert_refs: vec![],
                        tls_mode: Some("Passthrough".to_string()),
                        external_auth_filters: vec![],

                        tls_cert_blocked: false,
                    }],
                    generation: 1,
                    allowed_listener_namespaces_from: None,
                    allowed_listener_selector: None,

                    ..Default::default()
                },
            );
            ParentRefState {
                parent_kind: ParentKind::Gateway,
                gateway_namespace: ns.to_string(),
                gateway_name: name.to_string(),
                section_name: None,
                port: None,
                accepted: true,
                resolved_refs: true,
                reject_reason: None,
            }
        };
        let make_tls_route = |store: &ConfigStore,
                              name: &str,
                              parent: ParentRefState,
                              hostnames: Vec<&str>,
                              backend: &str,
                              secs: i64| {
            store.tls_routes.insert(
                NamespacedName {
                    namespace: ns.to_string(),
                    name: name.to_string(),
                },
                crate::store::TLSRouteState {
                    namespace: ns.to_string(),
                    hostnames: hostnames.into_iter().map(String::from).collect(),
                    parent_refs: vec![parent],
                    backend_refs: vec![BackendRefState {
                        namespace: ns.to_string(),
                        name: backend.to_string(),
                        port: 443,
                        weight: 1,
                        filters: vec![],
                    }],
                    generation: 1,
                    creation_timestamp: ts(secs),
                    resolved_reason: "ResolvedRefs".to_string(),
                },
            );
        };

        // Subtest 1: exact listener `abc.example.com`; emit oldest-first + preserve original route_hostnames
        {
            let store = empty_store();
            let parent = make_tls_gw(&store, "gw-tls-exact", "abc.example.com");
            // Newer route has earlier name to prove creation_timestamp controls compiler emission order.
            make_tls_route(
                &store,
                "a-tlsroute-exact-newer",
                parent.clone(),
                vec!["abc.example.com"],
                "tls-backend-2",
                2000,
            );
            make_tls_route(
                &store,
                "z-tlsroute-wc-older",
                parent,
                vec!["*.example.com"],
                "tls-backend",
                1000,
            );
            let config = compile_config(&store);
            assert_eq!(config.tls_passthrough_routes.len(), 2);
            assert_eq!(
                config.tls_passthrough_routes[0].backend_service,
                "tls-backend"
            );
            assert_eq!(
                config.tls_passthrough_routes[0].sni_hostnames,
                vec!["abc.example.com"]
            );
            assert_eq!(
                config.tls_passthrough_routes[0].route_hostnames,
                vec!["*.example.com"]
            );
            assert_eq!(
                config.tls_passthrough_routes[1].backend_service,
                "tls-backend-2"
            );
            assert_eq!(
                config.tls_passthrough_routes[1].sni_hostnames,
                vec!["abc.example.com"]
            );
            assert_eq!(
                config.tls_passthrough_routes[1].route_hostnames,
                vec!["abc.example.com"]
            );
        }

        // Subtest 2: wildcard listener `*.example.com`; emit oldest-first + preserve `*.com` vs `*.example.com`
        {
            let store = empty_store();
            let parent = make_tls_gw(&store, "gw-tls-wc", "*.example.com");
            make_tls_route(
                &store,
                "a-tlsroute-more-specific-wc-newer",
                parent.clone(),
                vec!["*.example.com"],
                "tls-backend-2",
                2000,
            );
            make_tls_route(
                &store,
                "z-tlsroute-less-specific-wc-older",
                parent,
                vec!["*.com"],
                "tls-backend",
                1000,
            );
            let config = compile_config(&store);
            assert_eq!(config.tls_passthrough_routes.len(), 2);
            assert_eq!(
                config.tls_passthrough_routes[0].backend_service,
                "tls-backend"
            );
            assert_eq!(
                config.tls_passthrough_routes[0].sni_hostnames,
                vec!["*.example.com"]
            );
            assert_eq!(
                config.tls_passthrough_routes[0].route_hostnames,
                vec!["*.com"]
            );
            assert_eq!(
                config.tls_passthrough_routes[1].backend_service,
                "tls-backend-2"
            );
            assert_eq!(
                config.tls_passthrough_routes[1].sni_hostnames,
                vec!["*.example.com"]
            );
            assert_eq!(
                config.tls_passthrough_routes[1].route_hostnames,
                vec!["*.example.com"]
            );
        }
    }

    // =======================================================================
    // Service targetPort resolution. As kube-proxy does, the endpoints of a
    // Service port are the EndpointSlice ports that carry its name.
    // =======================================================================

    /// Reconcile Service `apps/app` with `ports`.
    fn apply_service(store: &ConfigStore, ports: serde_json::Value) {
        let svc = serde_json::from_value(serde_json::json!({
            "metadata": {"namespace": "apps", "name": "app"},
            "spec": {"ports": ports}
        }))
        .unwrap();
        crate::reconcilers::service::reconcile_service_inner(&svc, store).unwrap();
    }

    /// Reconcile an EndpointSlice of `apps/app` with one pod, ready or not.
    fn apply_slice(
        store: &ConfigStore,
        name: &str,
        ports: serde_json::Value,
        address: &str,
        ready: bool,
    ) {
        let slice = serde_json::from_value(serde_json::json!({
            "metadata": {
                "namespace": "apps", "name": name,
                "labels": {"kubernetes.io/service-name": "app"}
            },
            "addressType": "IPv4",
            "ports": ports,
            "endpoints": [{"addresses": [address], "conditions": {"ready": ready}}]
        }))
        .unwrap();
        crate::reconcilers::endpointslice::reconcile_endpointslice_inner(&slice, store).unwrap();
    }

    /// A store with an HTTPRoute to each of `ports` of `apps/app`.
    fn store_routing_to_app(ports: &[u16]) -> ConfigStore {
        let store = empty_store();
        let parent = setup_gateway_no_hostname(&store, "apps", "gw");
        for port in ports {
            add_http_route_with_exact_path_and_port(
                &store,
                "apps",
                &format!("route-{port}"),
                parent.clone(),
                "app.example.test",
                &format!("/{port}"),
                "app",
                *port,
            );
        }
        // The helper's own endpoints; the slices of the test are to give them.
        store.endpoints.clear();
        store
    }

    /// The `address:port` list the data plane dials for a port of `apps/app`.
    fn dialled(store: &ConfigStore, port: u16) -> Vec<String> {
        let config = compile_config(store);
        let backend = config
            .backends
            .iter()
            .find(|b| b.service_name == "app" && b.port == u32::from(port))
            .expect("the route's backend is compiled");
        backend
            .endpoints
            .iter()
            .map(|e| format!("{}:{}", e.address, e.port))
            .collect()
    }

    /// Portus#6: `port: 80, targetPort: http` (container port 9292) compiled to
    /// a backend without endpoints, so every request got an empty 500.
    #[test]
    fn test_e2e_named_target_port_dials_the_container_port() {
        use serde_json::json;
        let ports = json!([
            {"name": "http", "port": 80, "targetPort": "web"},
            {"name": "admin", "port": 81, "targetPort": "admin"}
        ]);
        let slice_ports = json!([{"name": "http", "port": 9292}, {"name": "admin", "port": 9393}]);
        for slice_first in [false, true] {
            let store = store_routing_to_app(&[80, 81]);
            if slice_first {
                apply_slice(&store, "app-1", slice_ports.clone(), "10.0.0.1", true);
                apply_service(&store, ports.clone());
            } else {
                apply_service(&store, ports.clone());
                apply_slice(&store, "app-1", slice_ports.clone(), "10.0.0.1", true);
            }
            assert_eq!(dialled(&store, 80), ["10.0.0.1:9292"], "{slice_first}");
            assert_eq!(dialled(&store, 81), ["10.0.0.1:9393"], "{slice_first}");
        }
    }

    #[test]
    fn test_e2e_named_target_port_of_an_unnamed_service_port() {
        use serde_json::json;
        // The API server returns the port name of such a slice as "" or not at all.
        for slice_port in [json!([{"port": 9292}]), json!([{"name": "", "port": 9292}])] {
            let store = store_routing_to_app(&[80]);
            apply_service(&store, json!([{"port": 80, "targetPort": "http"}]));
            apply_slice(&store, "app-1", slice_port, "10.0.0.1", true);
            assert_eq!(dialled(&store, 80), ["10.0.0.1:9292"]);
        }
    }

    /// A rollout that changes the container port behind a name: old and new
    /// pods are in separate slices, and each is dialled on its own port.
    #[test]
    fn test_e2e_named_target_port_differs_between_slices_during_a_rollout() {
        use serde_json::json;
        let store = store_routing_to_app(&[80]);
        apply_service(
            &store,
            json!([{"name": "http", "port": 80, "targetPort": "web"}]),
        );
        let old = json!([{"name": "http", "port": 9292}]);
        apply_slice(&store, "app-old", old.clone(), "10.0.0.1", true);
        let new = json!([{"name": "http", "port": 9393}]);
        apply_slice(&store, "app-new", new, "10.0.0.2", true);
        assert_eq!(dialled(&store, 80), ["10.0.0.1:9292", "10.0.0.2:9393"]);

        apply_slice(&store, "app-old", old, "10.0.0.1", false);
        assert_eq!(dialled(&store, 80), ["10.0.0.2:9393"]);
        store.evict_endpointslice("apps", "app-new");
        assert!(dialled(&store, 80).is_empty());
    }

    /// Pods without the named port leave it out of the slice. The Service port
    /// number must not then select another port's endpoints.
    #[test]
    fn test_e2e_unresolved_named_target_port_never_dials_another_port() {
        use serde_json::json;
        let store = store_routing_to_app(&[80, 81]);
        apply_service(
            &store,
            json!([
                {"name": "http", "port": 80, "targetPort": "missing"},
                {"name": "admin", "port": 81, "targetPort": 80}
            ]),
        );
        let slice_ports = json!([{"name": "admin", "port": 80}]);
        apply_slice(&store, "app-1", slice_ports, "10.0.0.1", true);
        assert!(dialled(&store, 80).is_empty());
        assert_eq!(dialled(&store, 81), ["10.0.0.1:80"]);
    }

    /// The names of two ports swap while the set of `address:port` stays the
    /// same: that must still wake the compiler.
    #[test]
    fn test_e2e_swapped_port_names_recompile() {
        use serde_json::json;
        let store = store_routing_to_app(&[80]);
        apply_service(
            &store,
            json!([{"name": "http", "port": 80, "targetPort": "web"}]),
        );
        let ports = json!([{"name": "http", "port": 9292}, {"name": "admin", "port": 9393}]);
        apply_slice(&store, "app-1", ports, "10.0.0.1", true);
        store.take_dirty();
        let swapped = json!([{"name": "http", "port": 9393}, {"name": "admin", "port": 9292}]);
        apply_slice(&store, "app-1", swapped.clone(), "10.0.0.1", true);
        assert!(store.take_dirty());
        assert_eq!(dialled(&store, 80), ["10.0.0.1:9393"]);
        apply_slice(&store, "app-1", swapped, "10.0.0.1", true);
        assert!(!store.take_dirty(), "an unchanged slice does not");
    }

    /// Deleting the Service withdraws the endpoints; its surviving manual slice
    /// serves again as soon as the Service returns.
    #[test]
    fn test_e2e_named_target_port_across_service_deletion() {
        use serde_json::json;
        let store = store_routing_to_app(&[80]);
        let ports = json!([{"name": "http", "port": 80, "targetPort": "web"}]);
        apply_service(&store, ports.clone());
        let slice_ports = json!([{"name": "http", "port": 9292}]);
        apply_slice(&store, "app-1", slice_ports, "10.0.0.1", true);
        crate::reconcilers::service::forget(&store, "apps", "app");
        assert!(dialled(&store, 80).is_empty());
        apply_service(&store, ports);
        assert_eq!(dialled(&store, 80), ["10.0.0.1:9292"]);
    }

    /// Numeric and unset targetPorts keep working, also with a manual slice
    /// whose ports do not carry the Service port's name.
    #[test]
    fn test_e2e_numeric_and_unset_target_ports_are_unchanged() {
        use serde_json::json;
        let store = store_routing_to_app(&[8080, 5000]);
        apply_service(
            &store,
            json!([{"name": "http", "port": 8080, "targetPort": 3000}, {"name": "raw", "port": 5000}]),
        );
        for names in [["http", "raw"], ["other", "names"]] {
            let slice_ports =
                json!([{"name": names[0], "port": 3000}, {"name": names[1], "port": 5000}]);
            apply_slice(&store, "app-1", slice_ports, "10.0.0.1", true);
            assert_eq!(dialled(&store, 8080), ["10.0.0.1:3000"], "{names:?}");
            assert_eq!(dialled(&store, 5000), ["10.0.0.1:5000"], "{names:?}");
        }
    }

    /// A manual EndpointSlice outlives its Service (#130). A controller that
    /// starts then must not take the slice for the Service, as one that saw the
    /// deletion does not.
    #[test]
    fn test_e2e_slice_of_a_deleted_service_is_not_the_service_after_a_restart() {
        use serde_json::json;
        let service_ports = json!([{"name": "http", "port": 80}]);
        let slice_ports = json!([{"name": "http", "port": 80}]);

        let running = store_routing_to_app(&[80]);
        apply_service(&running, service_ports.clone());
        apply_slice(&running, "app-1", slice_ports.clone(), "10.0.0.1", true);
        assert!(running.service_exists("apps", "app"));
        crate::reconcilers::service::forget(&running, "apps", "app");

        let restarted = store_routing_to_app(&[80]);
        apply_slice(&restarted, "app-1", slice_ports, "10.0.0.1", true);

        for store in [&running, &restarted] {
            assert!(!store.service_exists("apps", "app"));
            assert!(dialled(store, 80).is_empty());
            // The slice serves as soon as the Service is back.
            apply_service(store, service_ports.clone());
            assert!(store.service_exists("apps", "app"));
            assert_eq!(dialled(store, 80), ["10.0.0.1:80"]);
        }
    }
}
