//! Dataplane integration tests for Gateway API v1.7.0 `HTTPRouteRuleOrder`
//! (Task 6 of `docs/conformance-1.7-task-plan.md`).
//!
//! Verifies end-to-end proto compilation -> `ProxySnapshot` -> `plan_request`:
//! 1. Identical-match rules give precedence to the first rule in YAML order.
//! 2. An invalid first rule (missing endpoints / unresolved backendRef) wins
//!    and never falls through to a subsequent valid rule with the same match.

use minkgw_dataplane_core::config_receiver::{
    build_lb_map_from_proto, build_listener_buckets_from_proto,
};
use minkgw_dataplane_core::metrics::ProxyMetrics;
use minkgw_dataplane_core::plan::{Plan, RequestFacts, plan_request};
use minkgw_dataplane_core::router::{ProxySnapshot, RequestHeaders};
use minkgw_types::{BackendEndpoint, BackendGroup, HeaderMatch, PathRule, RouteConfig};

struct SliceHeaders<'a>(&'a [(&'a str, &'a str)]);

impl RequestHeaders for SliceHeaders<'_> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_bytes())
    }

    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) {
        for (k, v) in self.0 {
            f(k, v.as_bytes());
        }
    }
}

#[tokio::test]
async fn httproute_rule_order_first_rule_wins_and_invalid_first_rule_does_not_fall_through() {
    let routes = vec![
        // Case 1: Identical matches (headers listed in opposite order) -> rule 0 wins.
        RouteConfig {
            host: "*".into(),
            paths: vec![PathRule {
                path: "/rule-order".into(),
                match_type: "Exact".into(),
            }],
            header_matches: vec![
                HeaderMatch {
                    name: "x-version".into(),
                    value: "one".into(),
                    match_type: "Exact".into(),
                },
                HeaderMatch {
                    name: "x-color".into(),
                    value: "blue".into(),
                    match_type: "Exact".into(),
                },
            ],
            service_name: "infra-backend-v1".into(),
            port: 8080,
            listener_port: 80,
            ..Default::default()
        },
        RouteConfig {
            host: "*".into(),
            paths: vec![PathRule {
                path: "/rule-order".into(),
                match_type: "Exact".into(),
            }],
            header_matches: vec![
                HeaderMatch {
                    name: "x-color".into(),
                    value: "blue".into(),
                    match_type: "Exact".into(),
                },
                HeaderMatch {
                    name: "x-version".into(),
                    value: "one".into(),
                    match_type: "Exact".into(),
                },
            ],
            service_name: "infra-backend-v2".into(),
            port: 8080,
            listener_port: 80,
            ..Default::default()
        },
        // Case 2: Rule 0 targets nonexistent Service (empty endpoints -> pool=None -> HTTP 500);
        // Rule 1 targets healthy infra-backend-v2. Must NOT fall through to rule 1.
        RouteConfig {
            host: "*".into(),
            paths: vec![PathRule {
                path: "/rule-order-invalid-backend".into(),
                match_type: "Exact".into(),
            }],
            service_name: "nonexistent".into(),
            port: 8080,
            listener_port: 80,
            ..Default::default()
        },
        RouteConfig {
            host: "*".into(),
            paths: vec![PathRule {
                path: "/rule-order-invalid-backend".into(),
                match_type: "Exact".into(),
            }],
            service_name: "infra-backend-v2".into(),
            port: 8080,
            listener_port: 80,
            ..Default::default()
        },
        // Case 3: Rule 0 has empty service_name (InvalidKind / RefNotPermitted -> direct HTTP 500);
        // Rule 1 targets healthy infra-backend-v2. Must NOT fall through to rule 1.
        RouteConfig {
            host: "*".into(),
            paths: vec![PathRule {
                path: "/rule-order-invalid-kind".into(),
                match_type: "Exact".into(),
            }],
            service_name: String::new(),
            port: 0,
            listener_port: 80,
            ..Default::default()
        },
        RouteConfig {
            host: "*".into(),
            paths: vec![PathRule {
                path: "/rule-order-invalid-kind".into(),
                match_type: "Exact".into(),
            }],
            service_name: "infra-backend-v2".into(),
            port: 8080,
            listener_port: 80,
            ..Default::default()
        },
    ];

    let backends = vec![
        BackendGroup {
            service_name: "infra-backend-v1".into(),
            port: 8080,
            endpoints: vec![BackendEndpoint {
                address: "10.0.0.1".into(),
                port: 8080,
            }],
            ..Default::default()
        },
        BackendGroup {
            service_name: "infra-backend-v2".into(),
            port: 8080,
            endpoints: vec![BackendEndpoint {
                address: "10.0.0.2".into(),
                port: 8080,
            }],
            ..Default::default()
        },
        BackendGroup {
            service_name: "nonexistent".into(),
            port: 8080,
            endpoints: vec![],
            ..Default::default()
        },
    ];

    let (listeners_by_port, any_port_listeners) = build_listener_buckets_from_proto(&routes);
    let (lbs, lb_signatures) =
        build_lb_map_from_proto(&backends, &Default::default(), &Default::default());
    let snap = ProxySnapshot {
        listeners_by_port,
        any_port_listeners,
        lbs,
        lb_signatures,
        ..ProxySnapshot::default()
    };
    let metrics = ProxyMetrics::new();

    // 1. Identical matches -> first rule (`infra-backend-v1`) wins.
    let hdrs = SliceHeaders(&[("x-color", "blue"), ("x-version", "one")]);
    let facts = RequestFacts {
        host: "example.com",
        path: "/rule-order",
        path_and_query: "/rule-order",
        query: None,
        method: "GET",
        headers: &hdrs,
        local_port: 80,
        socket_is_tls: false,
        sni: None,
        peer_ip: None,
    };
    match plan_request(&snap, facts, &metrics).await {
        Plan::Forward(f) => {
            assert_eq!(f.service_name.as_ref(), "infra-backend-v1");
            assert!(f.pool.is_some());
        }
        Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => panic!(
            "expected forward to infra-backend-v1, got status {}",
            r.status
        ),
    }

    // 2. Nonexistent backend in first rule -> selects `nonexistent` with pool=None (-> HTTP 500),
    //    never falling through to `infra-backend-v2`.
    let empty_hdrs = SliceHeaders(&[]);
    let invalid_facts = RequestFacts {
        host: "example.com",
        path: "/rule-order-invalid-backend",
        path_and_query: "/rule-order-invalid-backend",
        query: None,
        method: "GET",
        headers: &empty_hdrs,
        local_port: 80,
        socket_is_tls: false,
        sni: None,
        peer_ip: None,
    };
    match plan_request(&snap, invalid_facts, &metrics).await {
        Plan::Forward(f) => {
            assert_eq!(f.service_name.as_ref(), "nonexistent");
            assert!(
                f.pool.is_none(),
                "nonexistent backend must have no endpoint pool (proxy returns 500)"
            );
        }
        Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => assert_eq!(r.status, 500),
    }

    // 3. InvalidKind / RefNotPermitted first rule -> responds 500 directly,
    //    never falling through to `infra-backend-v2`.
    let invalid_kind_facts = RequestFacts {
        host: "example.com",
        path: "/rule-order-invalid-kind",
        path_and_query: "/rule-order-invalid-kind",
        query: None,
        method: "GET",
        headers: &empty_hdrs,
        local_port: 80,
        socket_is_tls: false,
        sni: None,
        peer_ip: None,
    };
    match plan_request(&snap, invalid_kind_facts, &metrics).await {
        Plan::Respond(r) | Plan::PostAuthRespond { reply: r, .. } => assert_eq!(r.status, 500),
        Plan::Forward(f) => panic!(
            "invalid-kind first rule must return 500, not forward to {}",
            f.service_name
        ),
    }
}
