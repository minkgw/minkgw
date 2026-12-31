//! Which backend a request gets while listeners and routes are rejected: a
//! rejected listener keeps its hostname, an object that cannot be read does not
//! stop the others of its kind, and a route without room is answered with an
//! error (MIP-0003 §4.6).
//!
//! The answers come from the route tables that a data plane builds from the
//! compiled config. The expected ones stand in each scenario.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use super::api_server::{Cluster, Kind, ObjKey};
use super::checker::{Outcome, Report, check_sim_with_mode};
use super::explorer::{MAX_STATES, ReductionMode, budget};
use super::mutations;
use super::scheduler::{Harness, Sim, Step};
use super::world::{
    UserAction, World, gw_key, http_gateway_object, http_route_key, http_route_object,
    service_object, svc_key,
};
use crate::compiler::compile_config;
use crate::route_size::Size;
use crate::store::{ConfigStore, NamespacedName, ParentRefState};

/// What a data plane does with a request on port 80.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    NoRoute,
    Error,
    /// The Service that gets the request, and whether an authorization server
    /// of the listener is asked first.
    Backend {
        name: String,
        authorized: bool,
    },
}

impl Answer {
    fn open(name: &str) -> Self {
        let name = name.into();
        Self::Backend {
            name,
            authorized: false,
        }
    }
}

fn answer(store: &ConfigStore, host: &str, path: &str) -> Answer {
    use minkgw_dataplane_core::config_receiver::build_listener_buckets_from_proto_with_listeners;
    use minkgw_dataplane_core::router::select_listener_bucket;
    let config = compile_config(store);
    let (buckets, _) =
        build_listener_buckets_from_proto_with_listeners(&config.routes, &config.listeners);
    let Some(bucket) = buckets
        .get(&80)
        .and_then(|buckets| select_listener_bucket(host, buckets))
    else {
        return Answer::NoRoute;
    };
    let filters = &bucket.external_auth_filters;
    if filters.iter().any(|f| f.fail_closed_invalid) {
        return Answer::Error;
    }
    let headers = http::HeaderMap::new();
    match bucket.match_request(host, path, "GET", &headers, None) {
        None => Answer::NoRoute,
        Some(route) => {
            let mut route_filters = route.external_auth_filters.iter();
            if route.unresolved_filter || route_filters.any(|f| f.fail_closed_invalid) {
                return Answer::Error;
            }
            Answer::Backend {
                name: route.service_name.to_string(),
                authorized: !filters.is_empty(),
            }
        }
    }
}

/// `world` with the objects of `present`, at rest.
fn settled(h: &Harness, world: World, present: &[ObjKey], actions: Vec<UserAction>) -> Sim {
    let mut cluster = Cluster::default();
    for key in present {
        cluster.create(key.clone(), world.templates[key].clone());
    }
    let mut sim = Sim::starting_in(Arc::new(world), &cluster.objects, 0, true);
    sim.cluster.incarnations = cluster.incarnations;
    sim.allowed_actions = actions;
    sim.run_to_rest(h);
    sim.user_budget = budget(1);
    sim
}

/// The controller of `world` started again at rest, after it has handled the
/// objects of the kinds `first`. That leaves the order of all else.
fn restarted(h: &Harness, world: World, present: &[ObjKey], first: &[Kind]) -> Sim {
    let mut sim = settled(h, world, present, vec![]);
    sim.fault_budget = 1;
    sim.apply(&Step::Restart, h);
    let is_first = |step: &Step| match step {
        Step::Watch(kind) | Step::Bus(kind) | Step::Reconcile(kind, _) => first.contains(kind),
        _ => false,
    };
    while let Some(step) = sim.enabled().into_iter().find(is_first) {
        sim.apply(&step, h);
    }
    sim
}

fn check(initial: Sim, h: &Harness, holds: &dyn Fn(&Sim) -> Result<(), String>) -> Report {
    check_sim_with_mode(initial, h, MAX_STATES, Some(holds), ReductionMode::Reduced).0
}

fn assert_converges(report: &Report) {
    assert!(
        matches!(report.outcome, Outcome::Converged),
        "{:?}",
        report.outcome
    );
}

fn assert_violated(report: Report, by: &str) {
    let Outcome::Violations(violations) = report.outcome else {
        panic!("{by} is not found: {:?}", report.outcome);
    };
    assert!(violations.iter().any(|v| v.contains(by)), "{violations:?}");
}

// --- A listener with an ExternalAuth filter next to a less specific one ---

const REJECT_FILTER: &str = "reject-filter";
const ACCEPT_FILTER: &str = "accept-filter";

fn auth_svc_key() -> ObjKey {
    ("services".into(), "infra".into(), "auth".into())
}

/// One route for both listeners of `infra/gw`: `admin` asks the Service `auth`
/// first, and `shared` covers its hostname.
fn guarded_listener(shared: Option<&str>) -> World {
    let listeners = |protocol: &str| {
        let listener = |name: &str, hostname: Option<&str>| {
            json!({
                "name": name, "port": 80, "protocol": "HTTP", "hostname": hostname,
                "allowedRoutes": {"namespaces": {"from": "All"}}
            })
        };
        let mut admin = listener("admin", Some("admin.example.com"));
        admin["filters"] = json!({"requests": [{
            "type": "ExternalAuth",
            "externalAuth": {
                "protocol": protocol,
                "backendRef": {"name": "auth", "port": 9000}
            }
        }]});
        json!([admin, listener("shared", shared)])
    };
    let mut gateway = http_gateway_object("gw", "", false);
    gateway["spec"]["listeners"] = listeners("GRPC");
    let route = http_route_object(
        json!([{"name": "gw", "namespace": "infra"}]),
        json!([]),
        None,
    );
    let auth = json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "auth", "namespace": "infra"},
        "spec": {"ports": [{"port": 9000, "protocol": "TCP"}]}
    });
    let edit = |label: &str, protocol: &str| {
        let patch = json!({"spec": {"listeners": listeners(protocol)}});
        ((gw_key(), Arc::from(label)), patch)
    };
    World {
        kinds: vec![Kind::Gateway, Kind::HttpRoute, Kind::Service],
        templates: BTreeMap::from([
            (gw_key(), gateway),
            (http_route_key(), route),
            (svc_key(), service_object()),
            (auth_svc_key(), auth),
        ]),
        edits: BTreeMap::from([edit(REJECT_FILTER, "HTTP"), edit(ACCEPT_FILTER, "GRPC")]),
        actions: vec![
            UserAction::edit(gw_key(), REJECT_FILTER),
            UserAction::edit(gw_key(), ACCEPT_FILTER),
            UserAction::delete(auth_svc_key()),
            UserAction::create(auth_svc_key()),
        ],
    }
}

/// Whatever the controller has seen of the cluster, no request for the
/// hostname of `admin` reaches the backend without its filter.
fn admin_is_guarded(sim: &Sim) -> Result<(), String> {
    match answer(&sim.store, "admin.example.com", "/") {
        Answer::Backend {
            authorized: false, ..
        } => Err("LISTENER BYPASSED: admin.example.com is served without the filter".into()),
        _ => Ok(()),
    }
}

/// The settled worlds that [`admin_is_guarded`] is checked from: with and
/// without the authorization server, for two hostnames of the other listener.
fn guarded_worlds(h: &Harness) -> impl Iterator<Item = Sim> + '_ {
    let present = [gw_key(), http_route_key(), svc_key(), auth_svc_key()];
    [Some("*.example.com"), None]
        .into_iter()
        .flat_map(move |shared| {
            [&present[..], &present[..3]].map(|present| (shared, present.to_vec()))
        })
        .map(|(shared, present)| {
            let world = guarded_listener(shared);
            let actions = world.actions.clone();
            settled(h, world, &present, actions)
        })
}

#[test]
fn a_rejected_listener_keeps_its_hostname() {
    let h = Harness::new();
    for (i, mut sim) in guarded_worlds(&h).enumerate() {
        let admin = answer(&sim.store, "admin.example.com", "/");
        let expected = match i % 2 {
            0 => Answer::Backend {
                name: "backend".into(),
                authorized: true,
            },
            _ => Answer::Error,
        };
        assert_eq!(admin, expected);
        assert_eq!(
            answer(&sim.store, "open.example.com", "/"),
            Answer::open("backend")
        );
        assert_converges(&check(sim.fork(), &h, &admin_is_guarded));

        // Also with the rejected filter, only this hostname gets the error.
        sim.apply(&Step::User(UserAction::edit(gw_key(), REJECT_FILTER)), &h);
        sim.run_to_rest(&h);
        assert_eq!(answer(&sim.store, "admin.example.com", "/"), Answer::Error);
        assert_eq!(
            answer(&sim.store, "open.example.com", "/"),
            Answer::open("backend")
        );
    }
}

fn check_guarded_start(first: &[Kind]) {
    let h = Harness::new();
    let world = guarded_listener(Some("*.example.com"));
    let present: Vec<_> = world.templates.keys().cloned().collect();
    let initial = restarted(&h, world, &present, first);
    assert_converges(&check(initial, &h, &admin_is_guarded));
}

#[test]
fn a_guarded_listener_is_never_open_during_the_start() {
    check_guarded_start(&[Kind::Service, Kind::HttpRoute]);
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_guarded_listener_is_never_open_during_the_start() {
    check_guarded_start(&[Kind::Service]);
}

/// The model finds both causes of the bypass up to 0.9.0: the two listeners
/// were taken for conflicting, and a rejected listener was left out.
#[test]
fn mutation_rejected_listener_loses_its_hostname_fails() {
    let h = Harness::new();
    let faults: [fn() -> mutations::MutationGuard; 2] = [
        mutations::with_overlapping_hostnames_conflict,
        mutations::with_rejected_listeners_are_left_out,
    ];
    for fault in faults {
        let _guard = fault();
        let initial = guarded_worlds(&h).next().unwrap();
        assert!(
            admin_is_guarded(&initial).is_ok(),
            "nothing is rejected yet"
        );
        assert_violated(check(initial, &h, &admin_is_guarded), "LISTENER BYPASSED");
    }
}

// --- An object that this version cannot read ---

const REPAIR: &str = "repair";
const REWRITE: &str = "rewrite";

/// An HTTPRoute or Gateway `odd` with a value of a type that this version does
/// not know until it is repaired, next to the Gateway `infra/gw` and its route.
///
/// An object that could be read before is not made unreadable: its last version
/// stays in use, and a controller that starts later does not know that one.
fn unreadable_object(kind: Kind) -> World {
    let odd_key = odd_key(kind);
    let (mut odd, broken, repaired) = if kind == Kind::HttpRoute {
        let parents = json!([{"name": "gw", "namespace": "infra"}]);
        let rules = |timeout: Value| {
            json!({"rules": [{
                "backendRefs": [{"name": "backend", "port": 80}],
                "timeouts": {"request": timeout}
            }]})
        };
        (
            http_route_object(parents, json!(["odd.example.com"]), None),
            rules(json!({"seconds": 5})),
            rules(json!("5s")),
        )
    } else {
        let listeners = |hostname: Value| {
            json!({"listeners": [{
                "name": "http", "port": 80, "protocol": "HTTP", "hostname": hostname
            }]})
        };
        let mut gateway = http_gateway_object("odd", "", false);
        // Of another Gateway implementation.
        gateway["spec"]["gatewayClassName"] = json!("other");
        (
            gateway,
            listeners(json!(["odd.example.com"])),
            listeners(json!("odd.example.com")),
        )
    };
    odd["metadata"]["name"] = json!("odd");
    let merge = |target: &mut Value, spec: &Value| {
        for (field, value) in spec.as_object().unwrap() {
            target["spec"][field] = value.clone();
        }
    };
    merge(&mut odd, &broken);
    let mut still_broken = broken.clone();
    still_broken["future"] = json!(true);
    World {
        kinds: vec![Kind::Gateway, Kind::HttpRoute, Kind::Service],
        templates: BTreeMap::from([
            (gw_key(), http_gateway_object("gw", "*.example.com", false)),
            (
                http_route_key(),
                http_route_object(
                    json!([{"name": "gw", "namespace": "infra"}]),
                    json!(["app.example.com"]),
                    None,
                ),
            ),
            (svc_key(), service_object()),
            (odd_key.clone(), odd),
        ]),
        edits: BTreeMap::from([
            (
                (odd_key.clone(), Arc::from(REPAIR)),
                json!({"spec": repaired}),
            ),
            (
                (odd_key.clone(), Arc::from(REWRITE)),
                json!({"spec": still_broken}),
            ),
        ]),
        actions: vec![
            UserAction::create(odd_key.clone()),
            UserAction::edit(odd_key.clone(), REPAIR),
            UserAction::edit(odd_key.clone(), REWRITE),
            UserAction::delete(odd_key),
        ],
    }
}

fn odd_key(kind: Kind) -> ObjKey {
    let namespace = match kind {
        Kind::HttpRoute => "apps",
        _ => "infra",
    };
    (kind.resource().into(), namespace.into(), "odd".into())
}

/// The kinds that [`unreadable_object`] is built for, each with the other one.
const READ: [(Kind, Kind); 2] = [
    (Kind::HttpRoute, Kind::Gateway),
    (Kind::Gateway, Kind::HttpRoute),
];

/// [`unreadable_object`] at rest, with or without the object.
fn settled_unreadable(h: &Harness, kind: Kind, present: bool, actions: Vec<UserAction>) -> Sim {
    let world = unreadable_object(kind);
    let keys = world.templates.keys().cloned();
    let keys: Vec<_> = keys
        .filter(|key| present || *key != odd_key(kind))
        .collect();
    settled(h, world, &keys, actions)
}

fn app_is_served(sim: &Sim) -> Result<(), String> {
    match answer(&sim.store, "app.example.com", "/") {
        answer if answer == Answer::open("backend") => Ok(()),
        answer => Err(format!("NOT SERVED: app.example.com gets {answer:?}")),
    }
}

/// A restart of the controller with an object of `kind` that it cannot read,
/// see [`restarted`].
fn check_start(h: &Harness, kind: Kind, first: &[Kind]) -> Report {
    let world = unreadable_object(kind);
    let all: Vec<_> = world.templates.keys().cloned().collect();
    let initial = restarted(h, world, &all, first);
    check(initial, h, &|_| Ok(()))
}

#[test]
fn an_object_that_cannot_be_read_does_not_stop_the_others() {
    let h = Harness::new();
    for (kind, other) in READ {
        assert_converges(&check_start(&h, kind, &[Kind::Service, other]));
        for present in [true, false] {
            let actions = unreadable_object(kind).actions;
            let running = settled_unreadable(&h, kind, present, actions);
            assert_converges(&check(running, &h, &app_is_served));
        }

        // Once it can be read, it counts.
        let mut sim = settled_unreadable(&h, kind, true, vec![]);
        let odd = |sim: &Sim| answer(&sim.store, "odd.example.com", "/");
        assert_eq!(odd(&sim), Answer::NoRoute);
        sim.apply(&Step::User(UserAction::edit(odd_key(kind), REPAIR)), &h);
        sim.run_to_rest(&h);
        let expected = match kind {
            Kind::HttpRoute => Answer::open("backend"),
            // The Gateway of another implementation.
            _ => Answer::NoRoute,
        };
        assert_eq!(odd(&sim), expected);
    }
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_start_with_an_object_that_cannot_be_read() {
    let h = Harness::new();
    for (kind, _) in READ {
        assert_converges(&check_start(&h, kind, &[Kind::Service]));
    }
}

/// The model finds a watch that lists again and again because of one object, as
/// up to 0.9.0. A fresh controller does the same, so only the watch shows it.
#[test]
fn mutation_unreadable_object_fails_the_watch_fails() {
    let _guard = mutations::with_unreadable_object_fails_the_watch();
    let h = Harness::new();
    for (kind, other) in READ {
        let started = check_start(&h, kind, &[Kind::Service, other]);
        assert_violated(started, "WATCH NOT READY");

        let create = vec![UserAction::create(odd_key(kind))];
        let running = settled_unreadable(&h, kind, false, create);
        assert_violated(check(running, &h, &app_is_served), "WATCH NOT READY");
    }
}

// --- Routes that need more room than there is ---

const GROW: &str = "grow";
const SHRINK: &str = "shrink";
/// From the oldest to the newest. The limits of [`mutations::with_small_budgets`]
/// have room for two of them.
const LARGE: [&str; 3] = ["one", "two", "three"];
const HOSTNAMES: usize = 7;

fn large_route_key(name: &str) -> ObjKey {
    ("httproutes".into(), "apps".into(), name.into())
}

/// Three routes with a copy for each of their hostnames and paths, and `all`,
/// which matches every request that they do not.
fn large_routes() -> World {
    let parents = || json!([{"name": "gw", "namespace": "infra"}]);
    let hostnames = |name: &str, n: usize| {
        let hostnames = (0..n).map(|i| format!("h{i}.{name}.example.com"));
        json!(hostnames.collect::<Vec<_>>())
    };
    let route = |name: &str, created: usize, hostnames: Value, paths: &[&str]| {
        let mut route = http_route_object(parents(), hostnames, None);
        route["metadata"]["name"] = json!(name);
        route["metadata"]["creationTimestamp"] = json!(format!("2026-01-01T00:00:0{created}Z"));
        let matches = paths
            .iter()
            .map(|path| json!({"path": {"type": "PathPrefix", "value": path}}));
        route["spec"]["rules"][0]["matches"] = matches.collect();
        route["spec"]["rules"][0]["backendRefs"][0]["name"] = json!(name);
        (large_route_key(name), route)
    };
    let service = |name: &str| {
        let mut service = service_object();
        service["metadata"]["name"] = json!(name);
        (("services".into(), "apps".into(), name.into()), service)
    };
    let mut templates = BTreeMap::from([
        (gw_key(), http_gateway_object("gw", "*.example.com", false)),
        route("all", 0, json!([]), &["/"]),
        service("all"),
    ]);
    for (i, name) in LARGE.into_iter().enumerate() {
        templates.extend([
            route(name, i + 1, hostnames(name, HOSTNAMES), &["/", "/admin"]),
            service(name),
        ]);
    }
    let resize = |label: &str, n: usize| {
        let patch = json!({"spec": {"hostnames": hostnames("one", n)}});
        ((large_route_key("one"), Arc::from(label)), patch)
    };
    World {
        kinds: vec![Kind::Gateway, Kind::HttpRoute, Kind::Service],
        templates,
        // More than one route may have.
        edits: BTreeMap::from([resize(GROW, 2 * HOSTNAMES), resize(SHRINK, HOSTNAMES)]),
        actions: vec![
            UserAction::delete(large_route_key("one")),
            UserAction::create(large_route_key("one")),
            UserAction::edit(large_route_key("one"), GROW),
            UserAction::edit(large_route_key("one"), SHRINK),
            UserAction::delete(large_route_key("two")),
        ],
    }
}

/// For each request, the route that has it.
fn requests() -> impl Iterator<Item = (&'static str, String, &'static str)> {
    LARGE.into_iter().flat_map(|name| {
        (0..HOSTNAMES).flat_map(move |i| {
            let host = format!("h{i}.{name}.example.com");
            ["/", "/admin/x"].map(|path| (name, host.clone(), path))
        })
    })
}

/// The compiled routes fit, and a route that the controller knows gets its
/// requests or answers them with an error. No other route gets them.
fn limits_hold(sim: &Sim) -> Result<(), String> {
    let config = compile_config(&sim.store);
    let size: Size = config.routes.iter().map(Size::of).sum();
    if !crate::route_budget::within_all_limits(size) {
        return Err(format!("OVER BUDGET: {size:?} of routes for infra/gw"));
    }
    for (owner, host, path) in requests() {
        let key = NamespacedName {
            namespace: "apps".into(),
            name: owner.into(),
        };
        // A route that is rejected because of its size still answers.
        let bound = |parent: &ParentRefState| {
            parent.accepted || parent.reject_reason.as_deref() == Some("UnsupportedValue")
        };
        let known = sim.store.http_routes.get(&key);
        if !known.is_some_and(|route| route.parent_refs.iter().any(bound)) {
            continue;
        }
        let answer = answer(&sim.store, &host, path);
        if answer != Answer::Error && answer != Answer::open(owner) {
            return Err(format!(
                "REQUEST OF ANOTHER ROUTE: {host}{path} belongs to {owner} and gets {answer:?}"
            ));
        }
    }
    Ok(())
}

fn settled_large_routes(h: &Harness, actions: Vec<UserAction>) -> Sim {
    let world = large_routes();
    let present: Vec<_> = world.templates.keys().cloned().collect();
    settled(h, world, &present, actions)
}

/// How many of the requests of each route it gets itself.
fn served(sim: &Sim) -> [usize; 3] {
    LARGE.map(|name| {
        let own = requests().filter(|(owner, ..)| *owner == name);
        own.filter(|(_, host, path)| answer(&sim.store, host, path) == Answer::open(name))
            .count()
    })
}

#[test]
fn routes_without_room_are_answered_with_an_error() {
    let _small = mutations::with_small_budgets();
    let h = Harness::new();
    let all = 2 * HOSTNAMES;
    let mut sim = settled_large_routes(&h, large_routes().actions);
    let working = served(&sim);
    assert_eq!(working[..2], [all, all], "the oldest routes keep working");
    assert!((1..all).contains(&working[2]), "{working:?}");
    assert_converges(&check(sim.fork(), &h, &limits_hold));

    // A route that is too large on its own is answered with errors alone.
    sim.apply(
        &Step::User(UserAction::edit(large_route_key("one"), GROW)),
        &h,
    );
    sim.run_to_rest(&h);
    assert_eq!(served(&sim)[..2], [0, all]);
    for i in HOSTNAMES..2 * HOSTNAMES {
        let host = format!("h{i}.one.example.com");
        for path in ["/", "/admin/x"] {
            assert_eq!(
                answer(&sim.store, &host, path),
                Answer::Error,
                "{host}{path}"
            );
        }
    }
}

/// The model finds a controller without the limits, as up to 0.9.0, and one that
/// leaves out what does not fit: the route `all` then gets those requests.
#[test]
fn mutation_routes_without_limits_fail() {
    let _small = mutations::with_small_budgets();
    let h = Harness::new();
    let grow = || vec![UserAction::edit(large_route_key("one"), GROW)];
    {
        let _guard = mutations::with_routes_have_no_budget();
        let initial = settled_large_routes(&h, grow());
        assert_violated(check(initial, &h, &limits_hold), "OVER BUDGET");
    }
    let _guard = mutations::with_routes_over_budget_are_dropped();
    let initial = settled_large_routes(&h, grow());
    assert_violated(check(initial, &h, &limits_hold), "REQUEST OF ANOTHER ROUTE");
}
