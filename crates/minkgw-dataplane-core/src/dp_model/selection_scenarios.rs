//! The named selection worlds of MIP-0004 §4.4 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use super::Mutation;
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::selection::{Rule, Selecting, SelectionStep};
use super::verdict::Failure;

const HALF: (u32, u32) = (1, 2);
const ALWAYS: (u32, u32) = (100, 100);
const NEVER: (u32, u32) = (0, 100);
/// A fraction that is not set, which mirrors all requests.
const UNSET: (u32, u32) = (0, 0);

/// The routes, by their index in [`routes`].
const SPLIT: usize = 0;
const SPLIT_WITH_AUTH: usize = 1;
const ZERO: usize = 2;
const ZERO_WITH_AUTH: usize = 3;

fn routes() -> Vec<Rule> {
    let rule = |weights, mirrors, authorized| Rule {
        weights,
        mirrors,
        authorized,
    };
    vec![
        rule(&[1, 1], &[HALF], false),
        rule(&[1, 1], &[HALF, ALWAYS], true),
        rule(&[0], &[HALF], false),
        rule(&[0, 0], &[HALF], true),
        rule(&[0, 1], &[NEVER, ALWAYS, UNSET], false),
        rule(&[], &[HALF, HALF], false),
    ]
}

fn mixed() -> Selecting {
    Selecting {
        name: "selection inputs",
        rules: routes(),
        requests: 3,
        first_position: 1,
        max_states: 20_000,
    }
}

#[test]
fn every_request_draws_exactly_the_choices_it_needs() {
    assert_recovers(&mixed());
}

#[test]
fn faulty_selections_are_found_with_their_trace() {
    use SelectionStep::{Allow, Request};
    // Every fault but the last two shows in the plan itself.
    for (mutation, path, violation) in [
        (
            // The bug of §4.4: the first entry gets the traffic.
            Mutation::ForwardZeroTotal,
            vec![Request(ZERO)],
            "backend: Some(\"svc-0\")",
        ),
        (
            Mutation::ZeroTotalUsesRoute,
            vec![Request(ZERO)],
            "backend: Some(\"ordinary\")",
        ),
        (
            Mutation::ZeroTotalDrawsPosition,
            vec![Request(ZERO)],
            "positions: 1",
        ),
        (
            Mutation::ZeroTotalSkipsAuth,
            vec![Request(ZERO_WITH_AUTH)],
            "answered without auth",
        ),
        (
            Mutation::InclusiveInterval,
            vec![Request(SPLIT)],
            "backend: Some(\"svc-0\")",
        ),
        (
            Mutation::MirrorBeforeAuth,
            vec![Request(SPLIT_WITH_AUTH)],
            "mirrors: [\"mirror-0\", \"mirror-1\"]",
        ),
        (
            Mutation::RollForCertainMirror,
            vec![Request(SPLIT_WITH_AUTH), Allow(0)],
            "rolls: 2",
        ),
    ] {
        // `[0, 1]` has a mirror with a certain outcome, but no auth.
        let scenario = Selecting {
            rules: routes()[..4].to_vec(),
            ..mixed()
        };
        let exploration = mutation.during(|| explored(&scenario));
        let found = progress(&exploration).expect_err("the fault is found");
        let text = describe(&exploration, &found);
        assert_eq!(found.failure, Failure::UnsafeStep, "{text}");
        assert!(text.contains(violation), "{mutation:?}: {text}");
        assert_eq!(exploration.steps_of(&found.path), path, "{mutation:?}");
    }
}

#[test]
fn equal_selection_keys_have_equal_futures() {
    assert_equal_futures(&mixed(), 4);
}

/// More requests, so that several wait for auth while others draw, and every
/// alignment of the rotation with uneven weights.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_requests_never_take_the_choices_of_others() {
    for first_position in 0..6 {
        let uneven = Rule {
            weights: &[3, 0, 2, 1],
            mirrors: &[(1, 4), (3, 4)],
            authorized: true,
        };
        let scenario = Selecting {
            rules: routes().into_iter().chain([uneven]).collect(),
            requests: 4,
            first_position,
            max_states: 1_000_000,
            ..mixed()
        };
        assert_recovers(&scenario);
    }
}
