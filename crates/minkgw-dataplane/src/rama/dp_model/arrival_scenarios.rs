//! The named first-request worlds and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::HashSet;

use minkgw_model_check::search::assert_equal_futures;

use super::Mutation;
use super::arrival::{ArrivalStep, Arrivals, Protocol};
use super::run::{assert_holds, explored, violation};

/// An HTTP/1 and an HTTP/2 connection, which the server may get at different
/// times, with a request each.
fn mixed() -> Arrivals {
    Arrivals {
        name: "an HTTP/1 and an HTTP/2 connection",
        connections: &[Protocol::Http1, Protocol::Http2],
        requests: 1,
        ticks: 4,
        max_states: 20_000,
    }
}

/// A connection is closed at the limit if it has sent nothing, part of a
/// request head, or only what opens an HTTP/2 connection. One whose first
/// request arrived in time stays, while the request waits for its answer and
/// after it, whatever the other connection of the same server does.
#[test]
fn only_a_connection_without_a_first_request_is_closed_at_the_limit() {
    let world = mixed();
    let found = assert_holds(&world);
    let events = found.edges().flat_map(|(_, _, seen, _)| &seen.events);
    let events: HashSet<&str> = events.map(String::as_str).collect();
    for event in [
        "c0 is closed",
        "c1 is closed",
        "c0 has sent a request",
        "c1 has sent a request",
        "c0 got its answer",
        "c1 got its answer",
    ] {
        assert!(events.contains(event), "{event} is not in {events:?}");
    }
    // To the end of the world: one is closed while the other, which made a
    // request, is still open.
    let split = found.keys.iter().any(|key| {
        let open = |c: usize| key.connections[c].filter(|c| !c.closed);
        let closed = |c: usize| key.connections[c].is_some_and(|c| c.closed);
        let outlives = |c: usize| open(c).is_some_and(|c| c.arrived == 1);
        key.ticks == world.ticks && (outlives(0) && closed(1) || outlives(1) && closed(0))
    });
    assert!(split, "no state with one connection closed and one kept");
}

#[test]
fn faulty_limits_are_found_with_their_trace() {
    for (mutation, steps, seen) in [
        // Open, and two ticks.
        (
            Mutation::NoFirstRequestLimit,
            3,
            "instead of [\"c0 is closed\"]",
        ),
        // Open, the two parts of a request, and two ticks.
        (
            Mutation::LimitAfterFirstRequest,
            5,
            "[\"c0 is closed\"]\ninstead of []",
        ),
    ] {
        let world = Arrivals {
            connections: &[Protocol::Http1],
            ..mixed()
        };
        let found = mutation.during(|| explored(&world));
        let (path, text) = violation(&found).unwrap_or_else(|| panic!("{mutation:?} is not found"));
        assert_eq!(path.len(), steps, "{mutation:?}: {text}");
        assert_eq!(
            path.last(),
            Some(&ArrivalStep::Tick),
            "{mutation:?}: {text}"
        );
        assert!(text.contains(seen), "{mutation:?}: {text}");
        assert!(violation(&explored(&world)).is_none(), "{mutation:?}");
    }
}

#[test]
fn equal_arrival_keys_have_equal_futures() {
    assert_equal_futures(&mixed(), 6);
}

/// Two requests on each connection, the second after the limit, and two
/// connections of each protocol.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_later_requests_and_connections_do_not_change_the_limit() {
    assert_holds(&Arrivals {
        name: "two requests on each connection",
        requests: 2,
        ticks: 5,
        max_states: 200_000,
        ..mixed()
    });
    for connections in [
        &[Protocol::Http1, Protocol::Http1],
        &[Protocol::Http2, Protocol::Http2],
    ] {
        assert_holds(&Arrivals {
            name: "two connections of one protocol",
            connections,
            ticks: 5,
            max_states: 200_000,
            ..mixed()
        });
    }
}
