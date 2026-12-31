//! Limits on the size of compiled routes.
//!
//! A compiled route has one hostname and one match, so the filters and backends
//! of a rule are copied for each of them. One route of 1 MiB, which Kubernetes
//! allows, could become gigabytes without a limit.

use std::collections::BTreeMap;

use minkgw_types::RouteConfig;
use minkgw_types::proto::minkgw::config::v1::{ExternalAuthConfig, WeightedBackend};

use crate::reconcilers::http_route::namespace_allowed;
use crate::route_size::Size;
use crate::store::{
    BackendRefState, ConfigStore, ExternalAuthFilterState, GRPCRouteRuleState, HTTPFilterState,
    HTTPRouteRuleState, NamespacedName, ParentKind, ParentRefState, RouteKind,
};

/// The most that the copies of one route may take.
pub(crate) const MAX_ROUTE: Size = Size::mib(4, 16);

/// The most that the routes of one Gateway may take. The rest of a message to a
/// data plane (`grpc_server::MAX_CONFIG_BYTES`) is for certificates and endpoints.
/// The controller can have four copies in memory: the old and the new config,
/// and the parts for two data planes that it is about to send.
const MAX_GATEWAY: Size = Size::mib(40, 64);

/// The same with the denials of the routes that do not fit.
const MAX_GATEWAY_WITH_DENIALS: Size = Size::mib(48, 72);

/// What the denials of whole hostnames may take on top of both.
const MAX_GATEWAY_CLOSED: Size = Size::mib(2, 4);

/// About what a compiled route takes with the names in it, such as those of its
/// Gateway, listener and hostname.
const COPY: Size = Size {
    message: 256,
    memory: size_of::<RouteConfig>() + 512,
};

/// How much smaller the limits of a Gateway are in the models that ask for it.
#[cfg(all(test, not(coverage)))]
const SMALLER: usize = 1200;

/// The limit that a model check asks for: usually `limit`.
#[cfg(all(test, not(coverage)))]
pub(crate) fn limit_in_model(limit: Size) -> Size {
    use crate::esr_model::mutations;
    let part = |of: usize| Size {
        message: limit.message / of,
        memory: limit.memory / of,
    };
    if mutations::routes_have_no_budget() {
        Size {
            message: usize::MAX,
            memory: usize::MAX,
        }
    } else if !mutations::small_budgets() {
        limit
    } else if limit == MAX_ROUTE {
        // Larger than the others, so that three routes are too much for a Gateway.
        part(500)
    } else {
        part(SMALLER)
    }
}

/// Whether the compiled routes of a Gateway take no more than all limits together.
#[cfg(all(test, not(coverage)))]
pub(crate) fn within_all_limits(size: Size) -> bool {
    use crate::esr_model::mutations;
    let part = if mutations::small_budgets() {
        SMALLER
    } else {
        1
    };
    let limit = MAX_GATEWAY_WITH_DENIALS + MAX_GATEWAY_CLOSED;
    size.message <= limit.message / part && size.memory <= limit.memory / part
}

/// The message of the `Accepted` condition of a route over `MAX_ROUTE`.
pub(crate) const ROUTE_TOO_LARGE: &str = "Route is too large: every match and hostname needs its own \
    copy of the filters and backends of its rule. All copies together may take 4 MiB, and 16 MiB \
    in memory. Its requests are answered with an error, and all requests for its hostnames if \
    its matches alone are too large. Split the route, or use fewer hostnames, \
    matches, headers or backends";

/// A rule whose compiled size is limited.
pub(crate) trait LimitedRule {
    /// What each match gets a copy of.
    fn copied(&self) -> Size;
    fn matches(&self) -> usize;
    fn matches_size(&self) -> Size;
    /// Makes the data plane answer the requests of this rule with an error.
    fn deny(&mut self);
    /// Replaces the rule with one that closes the hostnames of its route.
    fn close_hostnames(&mut self);
    fn filters(&self) -> &[HTTPFilterState];
}

impl LimitedRule for HTTPRouteRuleState {
    fn copied(&self) -> Size {
        filters_size(&self.filters) + backends_size(&self.backend_refs)
    }

    fn matches(&self) -> usize {
        self.matches.len()
    }

    fn matches_size(&self) -> Size {
        let conditions = self
            .matches
            .iter()
            .flat_map(|m| m.headers.iter().chain(&m.query_params))
            .flat_map(|(name, value, kind)| [name, value, kind]);
        let paths = self.matches.iter().filter_map(|m| m.path.as_ref());
        texts(conditions.chain(paths.flat_map(|(path, kind)| [path, kind])))
    }

    fn deny(&mut self) {
        let sentinel = ExternalAuthFilterState::fail_closed_sentinel();
        self.filters = vec![HTTPFilterState::ExternalAuth(sentinel)];
        self.backend_refs = Vec::new();
    }

    fn close_hostnames(&mut self) {
        self.matches.clear();
        self.filters = vec![HTTPFilterState::MatchesTooLarge];
    }

    fn filters(&self) -> &[HTTPFilterState] {
        &self.filters
    }
}

impl LimitedRule for GRPCRouteRuleState {
    fn copied(&self) -> Size {
        filters_size(&self.filters) + backends_size(&self.backend_refs)
    }

    fn matches(&self) -> usize {
        self.matches.len()
    }

    fn matches_size(&self) -> Size {
        let headers = self
            .matches
            .iter()
            .flat_map(|m| &m.headers)
            .flat_map(|(name, value, kind)| [name, value, kind]);
        let names = self.matches.iter().flat_map(|m| [&m.service, &m.method]);
        let kinds = self.matches.iter().map(|m| &m.match_type);
        // The path is made of the service and the method.
        texts(names.flatten()) * 2 + texts(headers.chain(kinds))
    }

    fn deny(&mut self) {
        self.filters = vec![HTTPFilterState::UnresolvedExtensionRef];
        self.backend_refs = Vec::new();
    }

    fn close_hostnames(&mut self) {
        self.matches.clear();
        self.filters = vec![HTTPFilterState::MatchesTooLarge];
    }

    fn filters(&self) -> &[HTTPFilterState] {
        &self.filters
    }
}

fn texts<'a>(texts: impl IntoIterator<Item = &'a String>) -> Size {
    texts.into_iter().map(|text| Size::of_text(text)).sum()
}

fn in_memory(memory: usize) -> Size {
    Size { message: 0, memory }
}

/// Headers become a table, in which up to every other place is free.
fn pairs(list: &[(String, String)]) -> Size {
    let free = in_memory(size_of::<(String, String)>());
    texts(list.iter().flat_map(|(name, value)| [name, value])) + free * list.len()
}

fn backends_size(backends: &[BackendRefState]) -> Size {
    backends
        .iter()
        .map(|b| {
            in_memory(size_of::<WeightedBackend>())
                + texts([&b.namespace, &b.name])
                + filters_size(&b.filters)
        })
        .sum()
}

fn filters_size(filters: &[HTTPFilterState]) -> Size {
    filters
        .iter()
        .map(|filter| match filter {
            HTTPFilterState::RequestHeaderModifier { add, set, remove }
            | HTTPFilterState::ResponseHeaderModifier { add, set, remove } => {
                pairs(add) + pairs(set) + texts(remove)
            }
            HTTPFilterState::RequestRedirect {
                scheme,
                hostname,
                path,
                ..
            } => texts([scheme, hostname, path].into_iter().flatten()),
            HTTPFilterState::URLRewrite { hostname, path, .. } => {
                texts([hostname, path].into_iter().flatten())
            }
            HTTPFilterState::RequestMirror { backend, .. } => {
                backends_size(std::slice::from_ref(backend))
            }
            HTTPFilterState::CORS {
                allow_origins,
                allow_methods,
                allow_headers,
                expose_headers,
                ..
            } => texts(
                [allow_origins, allow_methods, allow_headers, expose_headers]
                    .into_iter()
                    .flatten(),
            ),
            HTTPFilterState::UnresolvedExtensionRef | HTTPFilterState::MatchesTooLarge => {
                Size::default()
            }
            HTTPFilterState::ExternalAuth(auth) => {
                let names = [&auth.service_namespace, &auth.service_name];
                in_memory(size_of::<ExternalAuthConfig>())
                    + texts(
                        names
                            .into_iter()
                            .chain(&auth.allowed_request_headers)
                            .chain(&auth.allowed_response_headers)
                            .chain(&auth.http_path_prefix),
                    )
            }
        })
        .sum()
}

/// About what `rules` take when they are compiled for `copies` pairs of a
/// listener and a hostname.
fn compiled_size<R: LimitedRule>(rules: &[R], copies: usize) -> Size {
    let one: Size = rules
        .iter()
        .map(|rule| (COPY + rule.copied()) * rule.matches().max(1) + rule.matches_size())
        .sum();
    one * copies
}

/// Whether the rules of a route are too large to be compiled for its listeners
/// and hostnames. Such rules are replaced with ones that deny the same requests,
/// or everything for its hostnames if their matches alone are too large.
pub(crate) fn limit_rules<R: LimitedRule>(rules: &mut Vec<R>, copies: usize) -> bool {
    if compiled_size(rules, copies).fits(MAX_ROUTE) {
        return false;
    }
    #[cfg(all(test, not(coverage)))]
    if crate::esr_model::mutations::routes_over_budget_are_dropped() {
        rules.clear();
        return true;
    }
    rules.iter_mut().for_each(R::deny);
    if !compiled_size(rules, copies).fits(MAX_ROUTE) {
        rules.truncate(1);
        rules.iter_mut().for_each(R::close_hostnames);
    }
    true
}

/// Whether [`limit_rules`] could not keep the matches of these rules.
pub(crate) fn matches_too_large<R: LimitedRule>(rules: &[R]) -> bool {
    rules
        .iter()
        .any(|rule| rule.filters().contains(&HTTPFilterState::MatchesTooLarge))
}

/// How many pairs of a listener and a hostname the compiler makes for a route.
pub(crate) fn listener_hostname_pairs(
    kind: RouteKind,
    parents: &[ParentRefState],
    route_namespace: &str,
    hostnames: &[String],
    store: &ConfigStore,
) -> usize {
    let labels = store.cached_namespace_labels(route_namespace);
    parents
        .iter()
        .filter(|parent| parent.accepted)
        .map(|parent| {
            let key = NamespacedName {
                namespace: parent.gateway_namespace.clone(),
                name: parent.gateway_name.clone(),
            };
            let listeners = match parent.parent_kind {
                ParentKind::Gateway => store.gateways.get(&key).map(|gw| gw.listeners.clone()),
                ParentKind::ListenerSet => {
                    store.listener_sets.get(&key).map(|ls| ls.listeners.clone())
                }
            };
            listeners
                .unwrap_or_default()
                .iter()
                .filter(|l| {
                    l.accepted
                        && l.admits_kind(kind)
                        && parent
                            .section_name
                            .as_ref()
                            .is_none_or(|name| l.name == *name)
                        && parent.port.is_none_or(|port| l.port == port)
                        && namespace_allowed(
                            &l.allowed_routes,
                            route_namespace,
                            &parent.gateway_namespace,
                            labels.as_ref(),
                        )
                })
                .map(|l| crate::compiler::effective_hostnames(l, hostnames).len())
                .sum::<usize>()
        })
        .sum()
}

/// What the compiled routes of each Gateway take. Routes are added from the
/// oldest to the newest, so that a new one does not displace those that already
/// work.
#[derive(Default)]
pub(crate) struct GatewayBudgets {
    gateways: BTreeMap<(String, String), GatewayBudget>,
}

/// The port, hostname and name of a listener.
type ListenerId = (u32, String, String);

#[derive(Default)]
struct GatewayBudget {
    used: Size,
    /// What the denials in the following two take that did not fit into `used`.
    closed: Size,
    /// For each hostname of a listener with a match that could not be denied
    /// alone, one denial of everything, and what it takes of `closed`.
    closed_hostnames: BTreeMap<(ListenerId, String), (Size, RouteConfig)>,
    /// The same for a listener with too many of those.
    closed_listeners: BTreeMap<ListenerId, RouteConfig>,
}

impl GatewayBudgets {
    /// Counts the routes from `start` on, which were compiled from `route` for
    /// `gateway`. The ones that do not fit are kept as denials, without filters
    /// and backends, so that no other route gets their requests.
    pub(crate) fn add(
        &mut self,
        routes: &mut Vec<RouteConfig>,
        start: usize,
        gateway: NamespacedName,
        route: &NamespacedName,
    ) {
        let key = (gateway.namespace, gateway.name);
        // Copy the key only for the first route of a Gateway.
        let budget = match self.gateways.get_mut(&key) {
            Some(budget) => budget,
            None => self.gateways.entry(key.clone()).or_default(),
        };
        let size: Size = routes[start..].iter().map(Size::of).sum();
        // Usually all of them fit.
        if !budget.has_closed_any() && (budget.used + size).fits(MAX_GATEWAY) {
            budget.used += size;
            return;
        }
        let mut denied = 0;
        for compiled in routes.split_off(start) {
            if budget.has_closed(&compiled) {
                denied += 1;
                continue;
            }
            let size = Size::of(&compiled);
            if (budget.used + size).fits(MAX_GATEWAY) {
                budget.used += size;
                routes.push(compiled);
                continue;
            }
            denied += 1;
            #[cfg(all(test, not(coverage)))]
            if crate::esr_model::mutations::routes_over_budget_are_dropped() {
                continue;
            }
            let denial = denial_of(compiled);
            let size = Size::of(&denial);
            if (budget.used + size).fits(MAX_GATEWAY_WITH_DENIALS) {
                budget.used += size;
                routes.push(denial);
            } else {
                budget.close(denial);
            }
        }
        if denied > 0 {
            log::error!(
                "Gateway {}/{}: its routes need more than {MAX_GATEWAY}, or a hostname is denied; requests for {denied} matches of route {}/{} are answered with an error",
                key.0,
                key.1,
                route.namespace,
                route.name,
            );
        }
    }

    /// Denies all requests for the hostnames of the routes from `start` on, which
    /// were compiled from `route`, whose matches are too large to keep.
    pub(crate) fn close(
        &mut self,
        routes: &mut Vec<RouteConfig>,
        start: usize,
        gateway: NamespacedName,
        route: &NamespacedName,
    ) {
        log::error!(
            "Gateway {}/{}: the matches of route {}/{} are too large to deny them alone; all requests for its hostnames are answered with an error",
            gateway.namespace,
            gateway.name,
            route.namespace,
            route.name,
        );
        let key = (gateway.namespace, gateway.name);
        let budget = self.gateways.entry(key).or_default();
        for compiled in routes.split_off(start) {
            if !budget.has_closed(&compiled) {
                budget.close(denial_of(compiled));
            }
        }
    }

    /// Replaces all routes of a hostname with one denial if one of its matches
    /// could not be denied. Without this match, other routes would get its
    /// requests.
    pub(crate) fn close_hostnames(self, routes: &mut Vec<RouteConfig>) {
        let mut gateways = self.gateways;
        gateways.retain(|_, budget| budget.has_closed_any());
        if gateways.is_empty() {
            return;
        }
        routes.retain(|route| {
            let key = (route.gateway_namespace.clone(), route.gateway_name.clone());
            gateways.get(&key).is_none_or(|b| !b.has_closed(route))
        });
        for ((namespace, name), budget) in gateways {
            log::error!("Gateway {namespace}/{name}: {}", budget.closed_message());
            routes.extend(
                budget
                    .closed_hostnames
                    .into_values()
                    .map(|(_, denial)| denial),
            );
            routes.extend(budget.closed_listeners.into_values());
        }
    }
}

impl GatewayBudget {
    fn has_closed_any(&self) -> bool {
        !self.closed_hostnames.is_empty() || !self.closed_listeners.is_empty()
    }

    fn has_closed(&self, route: &RouteConfig) -> bool {
        // Usually nothing is.
        if !self.has_closed_any() {
            return false;
        }
        let listener = listener_id(route);
        self.closed_listeners.contains_key(&listener)
            || self
                .closed_hostnames
                .contains_key(&(listener, route.host.clone()))
    }

    /// Denies all requests for the hostname of `denial`, or for its listener if
    /// there is no room for that.
    fn close(&mut self, denial: RouteConfig) {
        let listener = listener_id(&denial);
        let mut denial = RouteConfig {
            paths: Vec::new(),
            header_matches: Vec::new(),
            method_match: Default::default(),
            query_param_matches: Vec::new(),
            grpc_match: None,
            ..denial
        };
        let size = Size::of(&denial);
        let mut close = |reserve: Size, denial: RouteConfig| {
            let hostname = denial.host.clone();
            let closed = (reserve, denial);
            self.closed_hostnames
                .insert((listener.clone(), hostname), closed);
        };
        if (self.used + size).fits(MAX_GATEWAY_WITH_DENIALS) {
            self.used += size;
            return close(Size::default(), denial);
        }
        if (self.closed + size).fits(MAX_GATEWAY_CLOSED) {
            self.closed += size;
            return close(size, denial);
        }
        denial.host = match denial.listener_hostname.as_str() {
            "" => "*".into(),
            hostname => hostname.into(),
        };
        denial.route_hostname = denial.host.clone();
        self.closed += Size::of(&denial);
        self.closed_hostnames.retain(|(of, _), (reserve, _)| {
            let keep = *of != listener;
            if !keep {
                self.closed -= *reserve;
            }
            keep
        });
        self.closed_listeners.insert(listener, denial);
    }

    fn closed_message(&self) -> String {
        const SHOWN: usize = 5;
        let hostnames = self
            .closed_hostnames
            .keys()
            .map(|((port, ..), hostname)| format!("{hostname}:{port}"));
        let listeners = self
            .closed_listeners
            .keys()
            .map(|(port, _, name)| format!("listener {name} on port {port}"));
        let count = self.closed_hostnames.len() + self.closed_listeners.len();
        let shown: Vec<_> = listeners.chain(hostnames).take(SHOWN).collect();
        let more = match count.saturating_sub(SHOWN) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        format!(
            "some matches are too large to deny them alone, or its routes need more than \
             {MAX_GATEWAY_WITH_DENIALS} with the matches that are answered with an error; all \
             requests for {}{more} are answered with an error",
            shown.join(", "),
        )
    }
}

fn listener_id(route: &RouteConfig) -> ListenerId {
    (
        route.listener_port,
        route.listener_hostname.clone(),
        route.listener_name.clone(),
    )
}

/// Matches the same requests as `route` and answers them with an error.
fn denial_of(route: RouteConfig) -> RouteConfig {
    RouteConfig {
        host: route.host,
        route_hostname: route.route_hostname,
        protocol: route.protocol,
        paths: route.paths,
        header_matches: route.header_matches,
        method_match: route.method_match,
        query_param_matches: route.query_param_matches,
        grpc_match: route.grpc_match,
        listener_name: route.listener_name,
        listener_port: route.listener_port,
        listener_hostname: route.listener_hostname,
        gateway_namespace: route.gateway_namespace,
        gateway_name: route.gateway_name,
        unresolved_filter: true,
        ..Default::default()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::compiler::{compile_config, scope_config};
    use crate::reconcilers::ReconcileContext;
    use crate::reconcilers::grpc_route::reconcile_grpc_route;
    use crate::reconcilers::http_route::reconcile_http_route;
    use crate::store::{AllowedRoutesState, GatewayState, ListenerState};
    use minkgw_dataplane_core::config_receiver::build_listener_buckets_from_proto_with_listeners;
    use minkgw_dataplane_core::router::select_listener_bucket;
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    const ERROR: &str = "error";

    fn key(name: &str) -> NamespacedName {
        NamespacedName {
            namespace: "apps".into(),
            name: name.into(),
        }
    }

    /// A Gateway with listeners on two ports, and a client that collects the
    /// status patches.
    pub(crate) fn setup() -> (Arc<ReconcileContext>, Arc<Mutex<Vec<Value>>>) {
        let store = Arc::new(ConfigStore::new());
        let listener = |name: &str, port| ListenerState {
            name: name.into(),
            port,
            protocol: "HTTP".into(),
            accepted: true,
            resolved_refs: true,
            hostname: None,
            conflicted: false,
            allowed_routes: AllowedRoutesState::from_spec(None),
            tls_cert_refs: vec![],
            tls_mode: None,
            external_auth_filters: vec![],
            tls_cert_blocked: false,
        };
        let gateway = GatewayState {
            name: "gw".into(),
            namespace: "apps".into(),
            listeners: vec![listener("http", 80), listener("other", 81)],
            ..Default::default()
        };
        store.gateways.insert(key("gw"), gateway);
        let patches = Arc::new(Mutex::new(Vec::new()));
        let seen = patches.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let seen = seen.clone();
            async move {
                let body = request.into_body().collect_bytes().await.unwrap();
                if let Ok(patch) = serde_json::from_slice(&body) {
                    seen.lock().unwrap().push(patch);
                }
                let object = json!({"metadata": {"name": "r", "namespace": "apps"}, "spec": {}});
                let object = serde_json::to_vec(&object).unwrap();
                Ok::<_, tower::BoxError>(http::Response::new(kube::client::Body::from(object)))
            }
        });
        let client = kube::Client::new(service, "apps");
        (Arc::new(ReconcileContext { store, client }), patches)
    }

    #[derive(Clone, Copy)]
    struct Spec<'a> {
        kind: &'a str,
        domain: &'a str,
        hostnames: usize,
        matches: usize,
        /// Bytes of header values that the rule sets.
        header_values: usize,
        match_values: usize,
        /// How many headers with values of one character it adds.
        short_headers: usize,
    }

    const SMALL: Spec = Spec {
        kind: "HTTPRoute",
        domain: "example.com",
        hostnames: 1,
        matches: 1,
        header_values: 0,
        match_values: 0,
        short_headers: 0,
    };

    fn size_of_routes(config: &minkgw_types::CompiledConfig) -> Size {
        config.routes.iter().map(Size::of).sum()
    }

    /// Headers whose values take `bytes`.
    fn headers(bytes: usize) -> impl Iterator<Item = (String, String)> {
        (0..bytes.div_ceil(4096)).map(|i| (format!("x-{i}"), "v".repeat(4096)))
    }

    /// Reconciles a route with one rule. Its second match is for `/admin`. A rule
    /// without matches gets all requests.
    async fn apply(ctx: &Arc<ReconcileContext>, name: &str, created: u32, spec: Spec<'_>) {
        let values = |bytes: usize| -> Vec<_> {
            headers(bytes)
                .map(|(name, value)| json!({"name": name, "value": value}))
                .collect()
        };
        let http = spec.kind == "HTTPRoute";
        let matches: Vec<_> = (0..spec.matches)
            .map(|i| {
                let name = if i == 1 {
                    "admin".into()
                } else {
                    format!("p{i}")
                };
                let headers = values(spec.match_values);
                if http {
                    let path = json!({"type": "PathPrefix", "value": format!("/{name}")});
                    json!({"path": path, "headers": headers})
                } else {
                    json!({"method": {"service": name}, "headers": headers})
                }
            })
            .collect();
        let route = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": spec.kind,
            "metadata": {
                "name": name,
                "namespace": "apps",
                "creationTimestamp": format!("2026-01-01T00:00:{created:02}Z")
            },
            "spec": {
                "parentRefs": [{"name": "gw"}],
                "hostnames": (0..spec.hostnames)
                    .map(|i| format!("h{i}.{}", spec.domain))
                    .collect::<Vec<_>>(),
                "rules": [{
                    "matches": matches,
                    "filters": [{
                        "type": "RequestHeaderModifier",
                        "requestHeaderModifier": {
                            "set": values(spec.header_values),
                            "add": (0..spec.short_headers)
                                .map(|i| json!({"name": format!("{i:x}"), "value": "v"}))
                                .collect::<Vec<_>>()
                        }
                    }],
                    "backendRefs": [{"name": name, "port": 80}]
                }]
            }
        });
        if http {
            let route = serde_json::from_value(route).unwrap();
            reconcile_http_route(Arc::new(route), ctx.clone())
                .await
                .unwrap();
        } else {
            let route = serde_json::from_value(route).unwrap();
            reconcile_grpc_route(Arc::new(route), ctx.clone())
                .await
                .unwrap();
        }
    }

    /// The `Accepted` condition of the last patch.
    fn accepted(patches: &Mutex<Vec<Value>>) -> (String, String, String) {
        let patch = patches.lock().unwrap().pop().unwrap();
        let conditions = &patch["status"]["parents"][0]["conditions"];
        let mut conditions = conditions.as_array().unwrap().iter();
        let accepted = conditions.find(|c| c["type"] == "Accepted").unwrap();
        let field = |name: &str| accepted[name].as_str().unwrap().to_string();
        (field("status"), field("reason"), field("message"))
    }

    /// The compiled routes for `path`, by the Service that they have or `ERROR`.
    fn services<'a>(config: &'a minkgw_types::CompiledConfig, path: &str) -> Vec<&'a str> {
        let routes = config.routes.iter();
        let with_path = routes.filter(|r| match r.paths.as_slice() {
            [] => path == "/",
            paths => paths[0].path == path,
        });
        with_path
            .map(|r| {
                let denied = r.unresolved_filter
                    || r.external_auth_filters
                        .iter()
                        .any(|f| f.fail_closed_invalid);
                if denied { ERROR } else { &r.service_name }
            })
            .collect()
    }

    /// What a data plane does with a request on port 80: the Service that it
    /// selects, or `ERROR`.
    fn answer(
        config: &minkgw_types::CompiledConfig,
        host: &str,
        path: &str,
        headers: &http::HeaderMap,
    ) -> String {
        let (buckets, _) =
            build_listener_buckets_from_proto_with_listeners(&config.routes, &config.listeners);
        let bucket = select_listener_bucket(host, &buckets[&80]).unwrap();
        let route = bucket.match_request(host, path, "GET", headers, None);
        let route = route.unwrap_or_else(|| panic!("no route for {host}{path}"));
        if route.unresolved_filter {
            ERROR.into()
        } else {
            route.service_name.to_string()
        }
    }

    /// The estimate is what a limit is checked against before anything is copied.
    #[tokio::test]
    async fn the_estimate_is_close_to_the_compiled_size() {
        for kind in ["HTTPRoute", "GRPCRoute"] {
            for (matches, header_values, match_values, short_headers) in [
                (1, 64 * 1024, 0, 0),
                (64, 8192, 0, 0),
                (20, 0, 8192, 0),
                (64, 0, 0, 0),
                (64, 0, 0, 100),
            ] {
                let (ctx, _) = setup();
                let spec = Spec {
                    kind,
                    hostnames: 4,
                    matches,
                    header_values,
                    match_values,
                    short_headers,
                    ..SMALL
                };
                apply(&ctx, "r", 0, spec).await;
                let estimate = match kind {
                    "HTTPRoute" => {
                        compiled_size(&ctx.store.http_routes.get(&key("r")).unwrap().rules, 4 * 2)
                    }
                    _ => compiled_size(&ctx.store.grpc_routes.get(&key("r")).unwrap().rules, 4 * 2),
                };
                let config = compile_config(&ctx.store);
                assert_eq!(config.routes.len(), 4 * 2 * matches);
                let actual = size_of_routes(&config);
                // How full the tables of headers get differs.
                for (estimate, actual, copy, slack) in [
                    (estimate.message, actual.message, COPY.message, 0.1),
                    (estimate.memory, actual.memory, COPY.memory, 0.5),
                ] {
                    let slack = copy * config.routes.len() + (actual as f64 * slack) as usize;
                    assert!(
                        (actual..actual + slack).contains(&estimate),
                        "{kind}, {matches} matches: {estimate}, {actual}"
                    );
                }
            }
        }
    }

    /// Such a route is rejected with a message, and keeps its paths, so that a
    /// less specific route does not get its requests.
    #[tokio::test]
    async fn a_route_with_too_many_copies_is_rejected_and_denies_its_requests() {
        for (kind, prefix) in [("HTTPRoute", "/"), ("GRPCRoute", "/")] {
            let path = |name: &str| format!("{prefix}{name}");
            let (ctx, patches) = setup();
            // 128 matches for 16 hostnames and two listeners.
            let large = Spec {
                kind,
                hostnames: 16,
                matches: 128,
                ..SMALL
            };
            apply(&ctx, "large", 0, large).await;
            assert_eq!(accepted(&patches).0, "True", "{kind}");
            let config = compile_config(&ctx.store);
            assert_eq!(services(&config, &path("admin")), ["large"; 32], "{kind}");

            // The matches of the first route are kept. Those of the second one
            // are too large themselves, so that all of its hostname is denied.
            for (header_values, match_values, short_headers, denied, siblings) in [
                (64 * 1024, 0, 0, path("admin"), 2),
                (0, 8192, 0, "/".to_string(), 0),
                (0, 0, 128, path("admin"), 2),
            ] {
                let (ctx, patches) = setup();
                let too_large = Spec {
                    kind,
                    hostnames: 16,
                    matches: 64,
                    header_values,
                    match_values,
                    short_headers,
                    ..SMALL
                };
                apply(&ctx, "too-large", 0, too_large).await;
                let (status, reason, message) = accepted(&patches);
                assert_eq!(
                    (status.as_str(), reason.as_str()),
                    ("False", "UnsupportedValue")
                );
                assert_eq!(message, ROUTE_TOO_LARGE);
                apply(&ctx, "small", 1, Spec { kind, ..SMALL }).await;
                assert_eq!(accepted(&patches).0, "True");

                let config = compile_config(&ctx.store);
                assert!(size_of_routes(&config).fits(MAX_ROUTE));
                assert_eq!(services(&config, &denied), [ERROR; 32], "{kind} {denied}");
                let small = services(&config, &path("p0"));
                let working = small.iter().filter(|s| **s == "small").count();
                assert_eq!(working, siblings, "{kind}");
                assert!(!small.contains(&"too-large"), "{kind}");
            }
        }
    }

    /// If the matches of a route are too large to keep, a sibling with the same
    /// hostname could be more specific than a denial of everything, or older.
    #[tokio::test]
    async fn the_requests_of_a_route_with_too_large_matches_go_to_no_sibling() {
        let matching: http::HeaderMap = headers(8192)
            .map(|(name, value)| {
                let name: http::HeaderName = name.parse().unwrap();
                (name, value.parse().unwrap())
            })
            .collect();
        let kinds = ["HTTPRoute", "GRPCRoute"];
        for (kind, sibling) in kinds.into_iter().flat_map(|k| kinds.map(|s| (k, s))) {
            // The sibling names a path of the route, or matches everything.
            for (created, matches) in [(0, 1), (2, 1), (0, 0), (2, 0)] {
                let case = format!("{kind}, {sibling} at {created} with {matches} matches");
                let (ctx, patches) = setup();
                let too_large = Spec {
                    kind,
                    hostnames: 16,
                    matches: 64,
                    match_values: 8192,
                    ..SMALL
                };
                apply(&ctx, "too-large", 1, too_large).await;
                assert_eq!(accepted(&patches).0, "False", "{case}");
                let small = Spec {
                    kind: sibling,
                    matches,
                    ..SMALL
                };
                apply(&ctx, "sibling", created, small).await;
                let domain = "other.example.com";
                apply(&ctx, "other", created, Spec { domain, ..small }).await;

                let config = compile_config(&ctx.store);
                assert!(size_of_routes(&config).fits(MAX_ROUTE), "{case}");
                let answer = |host: &str| answer(&config, host, "/p0/Get", &matching);
                assert_eq!(answer("h0.example.com"), ERROR, "{case}");
                assert_eq!(answer("h15.example.com"), ERROR, "{case}");
                assert_eq!(answer("h0.other.example.com"), "other", "{case}");
            }
        }
    }

    /// Many large routes do not keep a Gateway from getting its config. The
    /// oldest ones still work, and the others deny their requests.
    #[tokio::test]
    async fn the_newest_routes_are_denied_if_a_gateway_has_too_many() {
        for (header_values, short_headers) in [(60 * 1024, 0), (0, 500)] {
            let (ctx, patches) = setup();
            for i in 0..14 {
                let spec = Spec {
                    hostnames: 16,
                    matches: 2,
                    header_values,
                    short_headers,
                    ..SMALL
                };
                // Of two routes, the one with the greater number is the older one.
                apply(&ctx, &format!("r{i}"), 59 - i, spec).await;
                assert_eq!(accepted(&patches).0, "True");
            }
            let grpc = Spec {
                kind: "GRPCRoute",
                ..SMALL
            };
            apply(&ctx, "grpc", 0, grpc).await;

            let config = scope_config(&compile_config(&ctx.store), "apps", "gw");
            assert!(size_of_routes(&config).fits(MAX_GATEWAY_WITH_DENIALS));
            let services = services(&config, "/admin");
            assert_eq!(services.len(), 14 * 32);
            let (work, denied) =
                services.split_at(services.iter().position(|s| *s == ERROR).unwrap());
            assert_eq!(work[0], "r13");
            assert!(
                work.len() > 9 * 32 && !work.contains(&"r0"),
                "{}",
                work.len()
            );
            assert!(denied.iter().all(|s| *s == ERROR));
        }
    }

    /// Neither kind of route can take the budget of older ones of the other.
    #[tokio::test]
    async fn the_oldest_routes_of_both_kinds_keep_working() {
        const COUNT: usize = 14;
        let kinds = ["HTTPRoute", "GRPCRoute"];
        let orders: [fn(usize) -> usize; 3] = [|i| i / 7, |i| 1 - i / 7, |i| i % 2];
        for order in orders {
            let (ctx, _) = setup();
            let domain = |i: usize| format!("r{i}.example.com");
            for i in (0..COUNT).rev() {
                let spec = Spec {
                    kind: kinds[order(i)],
                    domain: &domain(i),
                    hostnames: 16,
                    matches: 2,
                    header_values: 60 * 1024,
                    ..SMALL
                };
                apply(&ctx, &format!("r{i}"), i as u32, spec).await;
            }
            let config = scope_config(&compile_config(&ctx.store), "apps", "gw");
            let none = http::HeaderMap::new();
            let answers: Vec<_> = (0..COUNT)
                .map(|i| answer(&config, &format!("h15.{}", domain(i)), "/admin", &none))
                .collect();
            let working = answers.iter().take_while(|a| *a != ERROR).count();
            assert!((9..COUNT).contains(&working), "{answers:?}");
            let expected: Vec<_> = (0..COUNT)
                .map(|i| match i < working {
                    true => format!("r{i}"),
                    false => ERROR.into(),
                })
                .collect();
            assert_eq!(answers, expected);
        }
    }

    /// If there is no room for the denial of a match either, another route of the
    /// hostname could get its requests.
    #[tokio::test]
    async fn a_match_without_a_denial_does_not_leave_its_requests_to_others() {
        let (ctx, _) = setup();
        for (name, domain) in [("open", "shop.example.com"), ("other", "other.example.com")] {
            let spec = Spec {
                domain,
                hostnames: 16,
                matches: 0,
                ..SMALL
            };
            apply(&ctx, name, 0, spec).await;
        }
        let large = Spec {
            hostnames: 16,
            matches: 2,
            ..SMALL
        };
        for i in 1..=11 {
            let spec = Spec {
                header_values: 60 * 1024,
                ..large
            };
            apply(&ctx, &format!("large{i}"), i, spec).await;
        }
        // Their matches are as large as they are.
        for (i, domain) in (12..).zip(["a.example.com", "b.example.com", "shop.example.com"]) {
            let spec = Spec {
                domain,
                match_values: 60 * 1024,
                ..large
            };
            apply(&ctx, &format!("protected{i}"), i, spec).await;
        }

        let config = scope_config(&compile_config(&ctx.store), "apps", "gw");
        assert!(size_of_routes(&config).fits(MAX_GATEWAY_WITH_DENIALS));
        let matching: http::HeaderMap = headers(60 * 1024)
            .map(|(name, value)| {
                let name: http::HeaderName = name.parse().unwrap();
                (name, value.parse().unwrap())
            })
            .collect();
        for i in 0..16 {
            let host = format!("h{i}.shop.example.com");
            assert_eq!(answer(&config, &host, "/admin", &matching), ERROR, "{host}");
        }
        assert_eq!(
            answer(&config, "h0.other.example.com", "/admin", &matching),
            "other"
        );
    }

    /// One tenant may name many hostnames in routes that are too large. That
    /// closes no hostname of others.
    #[test]
    fn many_routes_with_too_large_matches_close_only_their_hostnames() {
        let route = |host: String| RouteConfig {
            host,
            service_name: "web".into(),
            listener_name: "http".into(),
            listener_port: 80,
            gateway_namespace: "apps".into(),
            gateway_name: "gw".into(),
            ..Default::default()
        };
        let mut budgets = GatewayBudgets::default();
        let mut routes = vec![route("*".into())];
        budgets.add(&mut routes, 0, key("gw"), &key("old"));
        for i in 0..1000 {
            let start = routes.len();
            routes.extend((0..16).map(|h| route(format!("h{h}.r{i}.example.com"))));
            budgets.close(&mut routes, start, key("gw"), &key("too-large"));
        }
        budgets.close_hostnames(&mut routes);
        let config = minkgw_types::CompiledConfig {
            routes,
            ..Default::default()
        };
        assert!(size_of_routes(&config).fits(MAX_GATEWAY_WITH_DENIALS));
        let none = http::HeaderMap::new();
        assert_eq!(answer(&config, "h15.r999.example.com", "/", &none), ERROR);
        assert_eq!(answer(&config, "www.example.com", "/", &none), "web");
    }

    /// The denials of hostnames are limited too. A listener with too many of them
    /// denies everything, and the others are not affected.
    #[test]
    fn a_listener_with_too_many_closed_hostnames_denies_everything() {
        let route = |listener: &str, port, host: String| RouteConfig {
            host,
            service_name: "web".into(),
            listener_name: listener.into(),
            listener_port: port,
            gateway_namespace: "apps".into(),
            gateway_name: "gw".into(),
            ..Default::default()
        };
        for count in [3, 100_000] {
            let mut budgets = GatewayBudgets::default();
            let working = [
                route("http", 80, "*".into()),
                route("other", 81, "*".into()),
            ];
            let mut routes = working.to_vec();
            budgets.add(&mut routes, 0, key("gw"), &key("old"));
            let budget = budgets.gateways.values_mut().next().unwrap();
            budget.used = MAX_GATEWAY_WITH_DENIALS;
            for port in [80, 81] {
                let hosts = match port {
                    80 => count,
                    _ => 1,
                };
                let name = if port == 80 { "http" } else { "other" };
                let start = routes.len();
                routes.extend((0..hosts).map(|i| route(name, port, format!("h{i}.example.com"))));
                budgets.add(&mut routes, start, key("gw"), &key("new"));
            }
            let message = budgets.gateways.values().next().unwrap().closed_message();
            budgets.close_hostnames(&mut routes);

            let config = minkgw_types::CompiledConfig {
                routes,
                ..Default::default()
            };
            assert!(size_of_routes(&config).fits(Size::mib(3, 5)));
            let none = http::HeaderMap::new();
            let answer = |host: &str| answer(&config, host, "/", &none);
            assert_eq!(answer("h0.example.com"), ERROR);
            assert_eq!(answer(&format!("h{}.example.com", count - 1)), ERROR);
            let (others, shown) = match count {
                3 => (
                    "web",
                    "h0.example.com:80, h1.example.com:80, h2.example.com:80",
                ),
                _ => (ERROR, "listener http on port 80"),
            };
            assert_eq!(answer("www.example.com"), others);
            assert!(message.contains(shown), "{message}");
            let on_81 = config.routes.iter().filter(|r| r.listener_port == 81);
            let on_81: Vec<_> = on_81
                .map(|r| (r.host.as_str(), r.unresolved_filter))
                .collect();
            assert_eq!(on_81, [("*", false), ("h0.example.com", true)]);
        }
    }
}
