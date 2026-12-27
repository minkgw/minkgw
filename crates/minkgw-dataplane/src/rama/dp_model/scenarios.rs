//! The named request worlds and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::HashSet;

use minkgw_model_check::search::{Exploration, assert_equal_futures};

use super::Mutation;
use super::requests::{Auth, HOST, RequestStep, Requests};
use super::run::{assert_holds, explored, violation};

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
        claimed: [false, false],
        same_endpoints: false,
        requests: 2,
        publications: 1,
        failures: 1,
        cancellations: 1,
        max_states: 5_000,
        names_user: false,
        hosts: &[&[HOST]],
        claims_origin: false,
        open_wildcard: false,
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

/// In B another listener, which has no route, claims the host: B's route
/// belongs to a listener for a wildcard of the host. No listener of B asks an
/// authorization server, which up to `0.8.0` was what kept the two apart.
fn claimed() -> Requests {
    Requests {
        name: "reload to a host that a listener without routes claims",
        claimed: [false, true],
        ..moved()
    }
}

/// Each client claims to be a user of its choice and lists that header in
/// `Connection`. A asks at its listener and its route, B nowhere.
fn named_user() -> Requests {
    Requests {
        name: "a client that names the authorization server's header",
        auth: [BOTH, NONE],
        names_user: true,
        ..moved()
    }
}

/// The first request arrives over TLS and the second does not. Each client
/// claims the other scheme and another host, and the route rewrites the host.
/// A asks at its listener and its route, B nowhere.
fn claimed_origin() -> Requests {
    Requests {
        name: "clients that claim another origin",
        auth: [BOTH, NONE],
        hosts: &[&["app.example.com.:80"], &[HOST]],
        claims_origin: true,
        ..moved()
    }
}

/// The first client writes the host in upper case, the second with a trailing
/// dot and a port. A route for a wildcard of the host, without auth, has what
/// the host's own route does not get. In B another listener claims the host.
fn spelled() -> Requests {
    Requests {
        name: "other spellings of the host",
        auth: [ROUTE, LISTENER],
        hosts: &[&["APP.example.com"], &["app.example.com.:80"]],
        open_wildcard: true,
        ..claimed()
    }
}

/// The first request has a second `Host` field, the other one does not.
fn two_hosts() -> Requests {
    Requests {
        name: "a request with two hosts",
        auth: [ROUTE, LISTENER],
        hosts: &[&[HOST, "other.example.com"], &[HOST]],
        open_wildcard: true,
        ..moved()
    }
}

/// The first request has a `Host` that names the route's host to one reader and
/// another host to a URI parser.
fn two_names() -> Requests {
    Requests {
        name: "a request with two names in its host",
        hosts: &[&["app.example.com:x@other.example.com"], &[HOST]],
        ..two_hosts()
    }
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

/// What a client lists in `Connection` are its own headers. The header that an
/// authorization server set reaches the backend as it was set, on the first
/// attempt and on a retry, and the client's header of that name reaches nobody.
#[test]
fn a_client_cannot_name_away_what_an_authorization_server_set() {
    let found = assert_holds(&named_user());
    let kinds = kinds(&found);
    for kind in [
        "sent to 10.0.0.1 by a as [\"checked\"]",
        "sent to 10.0.0.2 by a as [\"checked\"]",
        "sent to 10.0.0.3 by b",
        "sent to 10.0.0.4 by b",
        "got 200 by a",
        "got 200 by b",
    ] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
    assert!(
        !kinds.iter().any(|kind| kind.contains("client")),
        "{kinds:?}"
    );
}

/// The backend is told the scheme of the connection and the host that the
/// client asked for (Portus#7), on the first attempt and on a retry, under both
/// configs, and so are the authorization servers of the listener and the route. What the client claims reaches nobody.
#[test]
fn a_backend_is_told_the_origin_that_the_client_used() {
    let found = assert_holds(&claimed_origin());
    let kinds = kinds(&found);
    let first = "from [\"https\"] [\"app.example.com.:80\"]";
    let second = "from [\"http\"] [\"app.example.com\"]";
    for (sent, origin) in [
        ("10.0.0.1 by a", first),
        ("10.0.0.2 by a", first),
        ("10.0.0.3 by b", first),
        ("10.0.0.1 by a", second),
        ("10.0.0.2 by a", second),
        ("10.0.0.4 by b", second),
    ] {
        let kind = format!("sent to {sent} {origin}");
        assert!(kinds.contains(&kind), "{kind} is not in {kinds:?}");
    }
    for origin in [first, second] {
        let kind = format!("checked by 10.0.1.1 {origin}");
        assert!(kinds.contains(&kind), "{kind} is not in {kinds:?}");
    }
    assert!(!kinds.iter().any(|kind| kind.contains("bank")), "{kinds:?}");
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

/// A listener keeps its hostname from less specific listeners of its port also
/// when it has no route (GatewayHTTPListenerIsolation): a request that arrives
/// under B gets 404 and reaches nobody, while one that arrived under A goes on
/// as A has it.
#[test]
fn a_host_that_a_listener_without_routes_claims_reaches_no_other_listener() {
    let found = assert_holds(&claimed());
    let kinds = kinds(&found);
    for kind in [
        "got 404",
        "checked by 10.0.1.1",
        "sent to 10.0.0.1 by a",
        "got 200 by a",
    ] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
    let of_b = |kind: &&String| kind.ends_with("by b") || kind.ends_with(".2");
    assert_eq!(kinds.iter().filter(of_b).count(), 0, "{kinds:?}");
}

/// No spelling of the host gets a request past its own route, and the auth of
/// that route, to the open route for a wildcard of the host, or past the
/// listener that claims the host.
#[test]
fn a_host_is_the_same_however_it_is_spelled() {
    let found = assert_holds(&spelled());
    let kinds = kinds(&found);
    for kind in [
        "got 404",
        "checked by 10.0.1.1",
        "sent to 10.0.0.1 by a",
        "got 200 by a",
    ] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
    let of_b = |kind: &&String| kind.ends_with("by b") || kind.ends_with(".2");
    assert_eq!(kinds.iter().filter(of_b).count(), 0, "{kinds:?}");
}

/// The backend could read another host from several fields, or from one that is
/// not a host, than routing and auth did, so such a request gets 400 and
/// reaches nobody, under either config.
#[test]
fn a_request_with_an_ambiguous_host_reaches_nobody() {
    for world in [two_hosts(), two_names()] {
        let found = assert_holds(&world);
        let seen = kinds(&found);
        for kind in ["got 400", "got 200 by a", "got 200 by b"] {
            assert!(seen.contains(kind), "{kind} is not in {seen:?}");
        }
        let only = assert_holds(&Requests {
            requests: 1,
            ..world
        });
        let expected = ["got 400", "is complete"].map(String::from);
        assert_eq!(kinds(&only), HashSet::from(expected));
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
            Mutation::DropNamedHeadersLast,
            named_user(),
            vec![Arrive, Allow(0), Allow(0)],
            "r0 sent to 10.0.0.1 by a\"",
        ),
        (
            Mutation::KeepClaimedOrigin,
            claimed_origin(),
            vec![Arrive],
            "from [\\\"http,http\\\"]",
        ),
        (
            Mutation::SetOriginAfterAuth,
            claimed_origin(),
            vec![Arrive],
            "from [\\\"http,http\\\"]",
        ),
        (
            Mutation::ForwardRewrittenHost,
            claimed_origin(),
            vec![Publish, Arrive],
            "rewritten.internal",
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
        (
            Mutation::ForgetListenersWithoutRoutes,
            claimed(),
            vec![Publish, Arrive],
            "checked by 10.0.1.2",
        ),
        (
            Mutation::RouteHostAsSpelled,
            spelled(),
            vec![Arrive],
            "r0 sent to 10.0.0.1 by open",
        ),
        (
            Mutation::TakeFirstHost,
            two_hosts(),
            vec![Arrive],
            "checked by 10.0.1.1",
        ),
        (
            Mutation::ReadHostAsAuthority,
            two_names(),
            vec![Arrive],
            "r0 sent to 10.0.0.1 by open",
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

/// The claim comes and goes, in either order, with every order of auth.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_claimed_host_reaches_no_other_listener_through_a_rollback() {
    for claimed in [[false, true], [true, false], [true, true]] {
        for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [NONE, NONE]] {
            assert_holds(&Requests {
                name: "claimed host, rollback",
                auth,
                claimed,
                publications: 2,
                failures: 2,
                cancellations: 2,
                max_states: 100_000,
                ..moved()
            });
        }
    }
}

/// Other spellings of the host and a second one, while the claim on the host
/// comes and goes, with every order of auth.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_host_is_the_same_however_it_is_spelled() {
    for hosts in [spelled().hosts, two_hosts().hosts, two_names().hosts] {
        for claimed in [[false, false], [false, true], [true, false]] {
            for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [NONE, NONE]] {
                assert_holds(&Requests {
                    name: "hosts, rollback",
                    auth,
                    claimed,
                    hosts,
                    open_wildcard: true,
                    publications: 2,
                    failures: 2,
                    cancellations: 2,
                    max_states: 100_000,
                    ..moved()
                });
            }
        }
    }
}

/// Every order of auth on both sides, with a rollback, failures and
/// cancellations.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_client_cannot_name_away_what_an_authorization_server_set() {
    for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
        assert_holds(&Requests {
            name: "named header, rollback",
            auth,
            publications: 2,
            failures: 2,
            cancellations: 2,
            max_states: 100_000,
            ..named_user()
        });
    }
}

/// Every order of auth on both sides, with a rollback, failures and
/// cancellations.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_backend_is_told_the_origin_that_the_client_used() {
    for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
        assert_holds(&Requests {
            name: "claimed origin, rollback",
            auth,
            publications: 2,
            failures: 2,
            cancellations: 2,
            max_states: 100_000,
            ..claimed_origin()
        });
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
