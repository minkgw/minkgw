//! The named request worlds and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::HashSet;

use minkgw_model_check::search::{Exploration, assert_equal_futures};

use super::Mutation;
use super::requests::{Auth, HOST, RequestStep, Requests, Spelling, User};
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
        user: None,
        hosts: &[&[HOST]],
        claims_origin: None,
        open_wildcard: false,
        offers: &[],
        paths: &[],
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
        user: Some(User::Set),
        ..moved()
    }
}

/// Each client claims to be a user of its choice, and what authorization server
/// is asked overwrites that with an empty value: this one is no user. A asks at
/// its listener and its route, B nowhere.
fn cleared_user() -> Requests {
    Requests {
        name: "an authorization server that clears a header",
        user: Some(User::Clear),
        ..named_user()
    }
}

/// Paths that name `/admin` to every reader.
const DOT_AND_DOUBLE_SLASH: &[Spelling] = &[
    Spelling {
        sent: "/public/../admin",
        told: "/admin",
        clear: true,
    },
    // A doubled slash can matter to a backend, so it is passed on.
    Spelling {
        sent: "//admin",
        told: "//admin",
        clear: true,
    },
];
/// The second path names `/admin` to a backend that decodes slashes, and a path
/// of the open route to others.
const ENCODED: &[Spelling] = &[
    Spelling {
        sent: "/%61dmin/%2e/x",
        told: "/admin/x",
        clear: true,
    },
    Spelling {
        sent: "/public%2F..%2Fadmin",
        told: "/public%2F..%2Fadmin",
        clear: false,
    },
];

/// The route is for `/admin`, and each client spells that in its own way. A route
/// for `/`, without auth, has what the other route does not get. A asks at its
/// route, B at its listener.
fn spelled_path(paths: &'static [Spelling]) -> Requests {
    Requests {
        name: "other spellings of the path",
        auth: [ROUTE, LISTENER],
        paths,
        ..moved()
    }
}

/// The first request arrives over TLS and the second does not. Each client
/// claims the other scheme and another host, but what the client of the request
/// `dropped` claims does not arrive. The route rewrites the host. A asks at its
/// listener and its route, B nowhere.
fn claimed_origin(dropped: usize) -> Requests {
    Requests {
        name: "clients that claim another origin",
        auth: [BOTH, NONE],
        hosts: &[&["app.example.com.:80"], &[HOST]],
        claims_origin: Some(dropped),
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

/// The first client asks for a WebSocket or HTTP/2, the second only for HTTP/2.
/// A asks at its listener and its route, B nowhere.
fn upgrading() -> Requests {
    Requests {
        name: "clients that ask for an upgrade",
        auth: [BOTH, NONE],
        offers: &[("websocket, h2c", Some("websocket")), ("h2c", None)],
        ..moved()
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

/// What the client sent under a name that an authorization server overwrites
/// with an empty value reaches no backend, on the first attempt and on a retry.
/// A config that asks no authorization server leaves the header alone.
#[test]
fn an_empty_value_of_an_authorization_server_replaces_the_clients() {
    let found = assert_holds(&cleared_user());
    let kinds = kinds(&found);
    for kind in [
        "sent to 10.0.0.1 by a",
        "sent to 10.0.0.2 by a",
        "sent to 10.0.0.3 by b as [\"client\"]",
        "sent to 10.0.0.4 by b as [\"client\"]",
        "got 200 by a",
        "got 200 by b",
    ] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
    let as_client = |kind: &&String| kind.contains(" by a as ");
    assert_eq!(kinds.iter().filter(as_client).count(), 0, "{kinds:?}");
}

/// The backend is told HTTPS if the request arrived over TLS, and the host that
/// the client asked for (Portus#7), unless the request names them itself: on the
/// first attempt and on a retry, under both configs. The authorization servers
/// of the listener and the route are told the same.
#[test]
fn a_backend_is_told_the_origin_that_the_client_used() {
    for (dropped, first, second) in [
        (
            0,
            [r#"["https"] ["app.example.com.:80"]"#; 2],
            [
                r#"["https", "https"] ["bank.example", "bank.example"]"#,
                r#"["https,https"] ["bank.example,bank.example"]"#,
            ],
        ),
        (
            1,
            [
                r#"["http", "http"] ["bank.example", "bank.example"]"#,
                r#"["http,http"] ["bank.example,bank.example"]"#,
            ],
            [r#"[] ["app.example.com"]"#; 2],
        ),
    ] {
        let found = assert_holds(&claimed_origin(dropped));
        let kinds = kinds(&found);
        for (event, origin) in [
            ("sent to 10.0.0.1 by a", first[0]),
            ("sent to 10.0.0.2 by a", first[0]),
            ("sent to 10.0.0.3 by b", first[0]),
            ("checked by 10.0.1.1", first[1]),
            ("sent to 10.0.0.1 by a", second[0]),
            ("sent to 10.0.0.2 by a", second[0]),
            ("sent to 10.0.0.4 by b", second[0]),
            ("checked by 10.0.1.1", second[1]),
        ] {
            let kind = format!("{event} from {origin}");
            assert!(kinds.contains(&kind), "{kind} is not in {kinds:?}");
        }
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

/// No spelling of the path gets a request past its route, and the auth of that
/// route, to the open route for all paths. The authorization servers and the
/// backend are told one path, on the first attempt and on a retry, under both
/// configs. A path that leads to either route, depending on the reader, gets 400
/// and reaches no backend.
#[test]
fn a_path_is_the_same_however_it_is_spelled() {
    let slashes: &[&str] = &[
        "checked by 10.0.1.1 for /admin",
        "checked by 10.0.1.1 for //admin",
        "checked by 10.0.1.2 for //admin",
        "sent to 10.0.0.1 by a for /admin",
        "sent to 10.0.0.2 by a for /admin",
        "sent to 10.0.0.2 by a for //admin",
        "sent to 10.0.0.3 by b for /admin",
        "got 200 by b",
    ];
    let encoded: &[&str] = &[
        "checked by 10.0.1.1 for /admin/x",
        "checked by 10.0.1.2 for /public%2F..%2Fadmin",
        "sent to 10.0.0.1 by a for /admin/x",
        "sent to 10.0.0.3 by b for /admin/x",
        "got 400",
    ];
    for (paths, expected) in [(DOT_AND_DOUBLE_SLASH, slashes), (ENCODED, encoded)] {
        let found = assert_holds(&spelled_path(paths));
        let kinds = kinds(&found);
        for kind in expected {
            assert!(kinds.contains(*kind), "{kind} is not in {kinds:?}");
        }
        let past_the_route = |kind: &&String| {
            kind.contains("open") || (kind.contains("sent to") && kind.contains("/public"))
        };
        assert_eq!(kinds.iter().filter(past_the_route).count(), 0, "{kinds:?}");
    }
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

/// A tunnel leads past routing, authorization and header changes, so a backend is
/// never offered one that carries HTTP, on the first attempt and on a retry. A
/// `101` has the headers that the route and the authorization servers of the
/// request's config set, like every other response, and its tunnel outlives that
/// config.
#[test]
fn an_upgrade_leads_past_no_filter() {
    let found = assert_holds(&upgrading());
    let kinds = kinds(&found);
    for kind in [
        r#"sent to 10.0.0.1 by a offering ["upgrade"] ["websocket"] []"#,
        r#"sent to 10.0.0.2 by a offering ["upgrade"] ["websocket"] []"#,
        r#"sent to 10.0.0.3 by b offering ["upgrade"] ["websocket"] []"#,
        "sent to 10.0.0.1 by a offering [] [] []",
        "sent to 10.0.0.2 by a offering [] [] []",
        "sent to 10.0.0.4 by b offering [] [] []",
        r#"got 101 by a with ["a", "a"]"#,
        "got 101 by b with []",
        r#"got 200 by a with ["a", "a"]"#,
        "got 200 by b with []",
        "got 503 by b with []",
        "got 403 with []",
        r#"got 403 with ["a"]"#,
    ] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
    let http = |kind: &&String| kind.contains("h2c") || kind.contains("AAMA");
    assert_eq!(kinds.iter().filter(http).count(), 0, "{kinds:?}");
    let reloaded_in_tunnel = found
        .edges()
        .any(|(key, step, ..)| matches!(step, RequestStep::Publish) && key.has_open_tunnel());
    assert!(
        reloaded_in_tunnel,
        "no config changes while a tunnel is open"
    );
}

#[test]
fn faulty_handlers_are_found_with_their_trace() {
    use RequestStep::{Allow, Arrive, Cancel, Publish, Switch, Unavailable};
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
            Mutation::KeepEmptyOverwrite,
            cleared_user(),
            vec![Arrive, Allow(0), Allow(0)],
            r#"r0 sent to 10.0.0.1 by a as [\"client\"]"#,
        ),
        (
            Mutation::RoutePathAsSpelled,
            spelled_path(DOT_AND_DOUBLE_SLASH),
            vec![Arrive],
            "r0 sent to 10.0.0.1 by open for /public/../admin",
        ),
        (
            Mutation::ForwardPathAsSpelled,
            spelled_path(DOT_AND_DOUBLE_SLASH),
            vec![Arrive, Allow(0)],
            "r0 sent to 10.0.0.1 by a for /public/../admin",
        ),
        (
            Mutation::OfferHttpUpgrades,
            upgrading(),
            vec![Publish, Arrive],
            r#"offering [\"upgrade\"] [\"websocket, h2c\"] [\"AAMA\"]"#,
        ),
        (
            Mutation::SkipRouteHeadersOnUpgrade,
            upgrading(),
            vec![Publish, Arrive, Switch(0)],
            "r0 got 101 with []",
        ),
        (
            Mutation::SkipAuthHeadersOnUpgrade,
            upgrading(),
            vec![Arrive, Allow(0), Allow(0), Switch(0)],
            "r0 got 101 by a with []",
        ),
        (
            Mutation::ReplaceClaimedOrigin,
            claimed_origin(1),
            vec![Arrive],
            r#"from [\"https\"] [\"app.example.com.:80\"]"#,
        ),
        (
            Mutation::SetOriginAfterAuth,
            claimed_origin(0),
            vec![Arrive],
            "checked by 10.0.1.1 from [] []",
        ),
        (
            Mutation::ForwardRewrittenHost,
            claimed_origin(0),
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

/// A tunnel takes a connection from the idle ones for good, which no key shows.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_equal_keys_of_upgrades_have_equal_futures() {
    assert_equal_futures(&upgrading(), 6);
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
    for world in [named_user(), cleared_user()] {
        for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
            assert_holds(&Requests {
                name: "named or cleared header, rollback",
                auth,
                publications: 2,
                failures: 2,
                cancellations: 2,
                max_states: 100_000,
                ..world.clone()
            });
        }
    }
}

/// Every order of auth on both sides, with a rollback, failures and
/// cancellations.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_path_is_the_same_however_it_is_spelled() {
    for paths in [DOT_AND_DOUBLE_SLASH, ENCODED] {
        for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
            assert_holds(&Requests {
                name: "paths, rollback",
                auth,
                publications: 2,
                failures: 2,
                cancellations: 2,
                max_states: 100_000,
                ..spelled_path(paths)
            });
        }
    }
}

/// Every order of auth on both sides, with a rollback, failures and
/// cancellations.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_a_backend_is_told_the_origin_that_the_client_used() {
    for dropped in [0, 1] {
        for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
            assert_holds(&Requests {
                name: "claimed origin, rollback",
                auth,
                publications: 2,
                failures: 2,
                cancellations: 2,
                max_states: 100_000,
                ..claimed_origin(dropped)
            });
        }
    }
}

/// Either client asks first, with every order of auth, a rollback, failures and
/// cancellations.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_an_upgrade_leads_past_no_filter() {
    const HTTP_FIRST: &[(&str, Option<&str>)] =
        &[("h2c", None), ("h2c, websocket", Some("websocket"))];
    for offers in [upgrading().offers, HTTP_FIRST] {
        for auth in [[BOTH, BOTH], [LISTENER, ROUTE], [ROUTE, NONE], [NONE, BOTH]] {
            assert_holds(&Requests {
                name: "upgrades, rollback",
                auth,
                offers,
                publications: 2,
                failures: 2,
                cancellations: 2,
                max_states: 100_000,
                ..upgrading()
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
