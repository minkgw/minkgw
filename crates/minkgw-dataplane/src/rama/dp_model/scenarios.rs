//! The named request worlds and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::HashSet;
use std::time::Instant;

use minkgw_model_check::search::{Exploration, World, assert_equal_futures, explore};

use super::Mutation;
use super::requests::{Auth, RequestStep, Requests};

const LISTENER: Auth = Auth {
    listener: true,
    route: false,
};
const ROUTE: Auth = Auth {
    listener: false,
    route: true,
};
const BOTH: Auth = Auth {
    listener: true,
    route: true,
};
const NONE: Auth = Auth {
    listener: false,
    route: false,
};

/// B has other endpoints, and asks at its route instead of its listener.
fn moved() -> Requests {
    Requests {
        name: "reload to other endpoints",
        auth: [LISTENER, ROUTE],
        same_endpoints: false,
        requests: 2,
        publications: 1,
        failures: 1,
        cancellations: 1,
        max_states: 5_000,
    }
}

/// B has the endpoints of A, so that both share a rotation.
fn shared() -> Requests {
    Requests {
        name: "reload with a shared pool",
        auth: [ROUTE, NONE],
        same_endpoints: true,
        cancellations: 0,
        ..moved()
    }
}

fn explored(world: &Requests) -> Exploration<Requests> {
    explore(world).unwrap_or_else(|e| panic!("{}: {e}", world.name()))
}

/// The shortest path to a violation: its steps and a description.
fn violation(found: &Exploration<Requests>) -> Option<(Vec<RequestStep>, String)> {
    let paths = found.graph.shortest_paths();
    let edges = found.graph.nodes.iter().enumerate().flat_map(|(n, node)| {
        let bad = |i: &usize| node.edges[*i].effect.violation.is_some();
        (0..node.edges.len()).filter(bad).map(move |i| (n, i))
    });
    let last = edges.min_by_key(|&(n, _)| paths.distance(n))?;
    let mut path = paths.path_to(last.0);
    path.push(last);
    let mut text = String::from("COUNTEREXAMPLE\n");
    for &step in &path {
        let edge = found.graph.edge(step);
        text.push_str(&format!("  {}: {:?}\n", edge.label, edge.effect.events));
    }
    let why = found.graph.edge(last).effect.violation.as_deref();
    text.push_str(why.unwrap_or_default());
    Some((found.steps_of(&path), text))
}

/// Check every step, and that each request ends once its peers have answered:
/// their answers form no cycle, and without one left nothing is in flight.
fn assert_holds(world: &Requests) -> Exploration<Requests> {
    let started = Instant::now();
    let found = explored(world);
    let components = found.graph.components(|edge| edge.is_system);
    let stuck = (0..found.keys.len()).find(|&n| {
        let rests = !found.graph.nodes[n].edges.iter().any(|e| e.is_system);
        components.is_cyclic(components.component_of(n))
            || (rests && !Requests::is_good(&found.keys[n]))
    });
    let failure = violation(&found).map(|(_, text)| text);
    println!(
        "dp_model scenario=\"{}\" {} states={} edges={} runtime={:.2?} verdict={}",
        world.name(),
        world.bounds(),
        found.keys.len(),
        found.edge_count(),
        started.elapsed(),
        if failure.is_none() && stuck.is_none() {
            "PASS"
        } else {
            "FAIL"
        },
    );
    if let Some(text) = failure {
        panic!("{}: {text}", world.name());
    }
    if let Some(n) = stuck {
        let path = found.steps_of(&found.graph.shortest_paths().path_to(n));
        panic!("COUNTEREXAMPLE {}: stuck after {path:?}", world.name());
    }
    found
}

/// Every kind of event that a client or a peer can see. A world that misses
/// one has not reached its branches.
fn kinds(found: &Exploration<Requests>) -> HashSet<String> {
    let events = found.edges().flat_map(|(_, _, seen, _)| &seen.events);
    let words = events.map(|event| event.split_once(' ').expect("two words").1.to_string());
    words.collect()
}

#[test]
fn a_request_keeps_the_config_it_arrived_with() {
    let found = assert_holds(&moved());
    let kinds = kinds(&found);
    for kind in [
        "checked by 10.0.1.1",
        "checked by 10.0.1.2",
        "to 10.0.2.1",
        "to 10.0.2.2",
        "sent to 10.0.0.1 by a",
        "sent to 10.0.0.2 by a",
        "sent to 10.0.0.3 by b",
        "sent to 10.0.0.4 by b",
        "got 200 by a",
        "got 200 by b",
        "got 403",
        "got 503 by b",
        "stopped",
        "left 10.0.1.1",
        "left 10.0.1.2",
        "lost its connection",
    ] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
}

#[test]
fn requests_of_both_configs_share_the_rotation_of_unchanged_endpoints() {
    let found = assert_holds(&shared());
    let kinds = kinds(&found);
    for config in ["a", "b"] {
        for endpoint in ["10.0.0.1", "10.0.0.2"] {
            assert!(kinds.contains(&format!("sent to {endpoint} by {config}")));
        }
    }
}

#[test]
fn faulty_handlers_are_found_with_their_trace() {
    use RequestStep::{Allow, Arrive, Cancel, Publish, Unavailable};
    let both = Requests {
        auth: [BOTH, ROUTE],
        ..moved()
    };
    let route = Requests {
        auth: [ROUTE, ROUTE],
        ..moved()
    };
    for (mutation, world, path, seen) in [
        (
            Mutation::RouteInNewestSnapshot,
            moved(),
            vec![Arrive, Publish, Allow(0)],
            "checked by 10.0.1.2",
        ),
        (
            Mutation::AuthInNewestSnapshot,
            both,
            vec![Arrive, Publish, Allow(0)],
            "checked by 10.0.1.2",
        ),
        (
            Mutation::MirrorInNewestSnapshot,
            route.clone(),
            vec![Arrive, Publish, Allow(0)],
            "mirrored to 10.0.2.2",
        ),
        (
            Mutation::RetryInNewestSnapshot,
            moved(),
            vec![Arrive, Publish, Allow(0), Unavailable(0)],
            "sent to 10.0.0.3 by a",
        ),
        (
            Mutation::MirrorEveryAttempt,
            moved(),
            vec![Arrive, Allow(0), Unavailable(0)],
            "mirrored to 10.0.2.1",
        ),
        (
            Mutation::OutliveListenerAuth,
            moved(),
            vec![Arrive, Cancel(0)],
            "r0 stopped",
        ),
        (
            Mutation::OutliveRouteAuth,
            route,
            vec![Arrive, Cancel(0)],
            "r0 stopped",
        ),
        (
            Mutation::OutliveExchange,
            moved(),
            vec![Arrive, Allow(0), Cancel(0)],
            "10.0.0.1 lost its connection",
        ),
        (
            Mutation::RebuildPools,
            shared(),
            vec![Publish],
            "got pool None",
        ),
    ] {
        // One request is enough for each, and keeps the search small.
        let world = Requests {
            requests: 1,
            ..world
        };
        let found = mutation.during(|| explored(&world));
        let (steps, text) =
            violation(&found).unwrap_or_else(|| panic!("{mutation:?} is not found"));
        assert_eq!(steps, path, "{mutation:?}: {text}");
        assert!(text.contains(seen), "{mutation:?}: {text}");
        assert!(violation(&explored(&world)).is_none(), "{mutation:?}");
    }
}

#[test]
fn equal_request_keys_have_equal_futures() {
    assert_equal_futures(&shared(), 5);
}

/// Both orders of auth on both sides, a rollback to A, and enough failures and
/// cancellations for both requests.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_requests_keep_their_config_through_a_rollback() {
    for same_endpoints in [false, true] {
        for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
            assert_holds(&Requests {
                name: "rollback",
                auth,
                same_endpoints,
                publications: 2,
                failures: 2,
                cancellations: 2,
                max_states: 100_000,
                ..moved()
            });
        }
    }
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_three_requests_keep_their_config() {
    for world in [moved(), shared()] {
        assert_holds(&Requests {
            requests: 3,
            cancellations: 1,
            max_states: 200_000,
            ..world
        });
    }
}
