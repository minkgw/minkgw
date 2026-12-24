//! The named idle budget worlds of MIP-0004 §5.1 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::HashSet;

use minkgw_model_check::search::{Exploration, assert_equal_futures};

use super::Mutation;
use super::budget::{BudgetStep, Returning};
use super::run::{assert_holds, explored, violation};

/// A target without idle connections, one that is full, and the one that has
/// the free places, if there are any.
const NEW: u16 = 8081;
const FULL: u16 = 9000;
const LAST: u16 = 9003;

/// One place is left, for two workers.
fn last_place() -> Returning {
    Returning {
        name: "returns to the last place",
        free: 1,
        expired: 0,
        ports: &[NEW, FULL, LAST],
        workers: 2,
        returns: 2,
        takes: 0,
        sweeps: 0,
        max_states: 5_000,
    }
}

/// Each return has to evict: by age, or, with an expired connection, by sweep.
fn full(expired: usize) -> Returning {
    Returning {
        name: "returns to a full pool",
        free: 0,
        expired,
        ports: &[NEW, FULL],
        returns: 3,
        ..last_place()
    }
}

/// What happened to the returns, whatever the target.
fn ends(found: &Exploration<Returning>) -> HashSet<&str> {
    let events = found.edges().flat_map(|(_, _, seen, _)| &seen.events);
    events
        .map(|event| event.split_once(' ').expect("two words").1)
        .collect()
}

#[test]
fn two_workers_keep_the_budget_in_every_order() {
    let found = assert_holds(&last_place());
    let both = |busy: &[_]| busy.len() == 2;
    assert!(found.keys.iter().any(|key| both(&key.busy)));
    assert_eq!(
        ends(&found),
        ["admitted", "evicted", "returned", "rejected"].into()
    );
    for expired in [0, 1] {
        let found = assert_holds(&full(expired));
        assert!(ends(&found).is_superset(&["evicted", "returned", "rejected"].into()));
    }
}

#[test]
fn faulty_returns_are_found_with_their_trace() {
    use BudgetStep::{Go, Return};
    for (mutation, world, path, seen) in [
        (
            // The race of §5.1: both workers have seen the last place.
            Mutation::ReserveAfterInsert,
            last_place(),
            vec![Return(NEW), Return(NEW), Go(0), Go(0)],
            "1025 idle connections",
        ),
        (
            Mutation::KeepEvictedPlace,
            full(0),
            vec![Return(NEW), Return(NEW), Go(0)],
            "1023 idle connections with 1025 places",
        ),
        (
            Mutation::EvictOnce,
            full(0),
            vec![Return(NEW), Return(NEW), Go(0)],
            "inserted: false, but fits: true",
        ),
        (
            Mutation::LeakRejectedPlace,
            last_place(),
            vec![Return(FULL), Go(0)],
            "1024 places for 1023 idle connections and 0 workers",
        ),
    ] {
        let found = mutation.during(|| explored(&world));
        let (steps, text) =
            violation(&found).unwrap_or_else(|| panic!("{mutation:?} is not found"));
        assert_eq!(steps, path, "{mutation:?}: {text}");
        assert!(text.contains(seen), "{mutation:?}: {text}");
    }
}

#[test]
fn equal_budget_keys_have_equal_futures() {
    let world = Returning {
        ports: &[NEW],
        takes: 2,
        sweeps: 2,
        ..full(1)
    };
    assert_equal_futures(&world, 5);
}

/// Every order of three workers, with one place left and with none, with and
/// without an expired connection, while requests take connections.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_three_workers_keep_the_budget() {
    for free in [0, 1] {
        for expired in [0, 1] {
            let found = assert_holds(&Returning {
                name: "three workers",
                free,
                expired,
                workers: 3,
                returns: 3,
                takes: 1,
                sweeps: expired,
                max_states: 200_000,
                ..last_place()
            });
            let ends = ends(&found);
            assert!(ends.is_superset(&["evicted", "returned", "rejected", "taken"].into()));
            // With a place left, two rivals are too few to take three.
            assert_eq!(ends.contains("crowded-out"), free == 0);
        }
    }
}
