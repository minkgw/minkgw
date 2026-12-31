//! The named accept world of MIP-0004 §4.7 and its deliberate faults.

use super::Mutation;
use super::accept::{AcceptStep, Accepting};
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::verdict::Failure;

fn accepting() -> Accepting {
    Accepting {
        name: "accept loop",
        connections: 3,
        changes: 3,
        max_states: 20_000,
    }
}

#[test]
fn an_accept_loop_without_files_waits_and_then_serves_everyone() {
    let exploration = assert_recovers(&Accepting {
        connections: 5,
        changes: 6,
        ..accepting()
    });
    // It has seen a pause, and a drain that cut one short.
    let keys = &exploration.keys;
    assert!(keys.iter().any(|key| key.is_paused()));
    assert!(keys.iter().any(|key| key.ended_in_a_pause()));
}

#[test]
fn faulty_accept_loops_are_found_with_their_trace() {
    use AcceptStep::{Connect, ConnectAndReset, Drain, RunOut};
    for (mutation, path, violation) in [
        (
            Mutation::RetryAcceptAtOnce,
            vec![RunOut, Connect],
            "asked again after 0ns",
        ),
        (
            Mutation::PauseAfterEveryAcceptError,
            vec![ConnectAndReset, Connect],
            "1 wait, although files are free",
        ),
        (
            Mutation::PauseOutlivesDrain,
            vec![RunOut, Connect, Drain],
            "draining: true, ended: false",
        ),
        (
            Mutation::DropAccepted,
            vec![Connect],
            "served [] of [0], [] wait",
        ),
    ] {
        let exploration = mutation.during(|| explored(&accepting()));
        let found = progress(&exploration).expect_err("the fault is found");
        let text = describe(&exploration, &found);
        assert_eq!(found.failure, Failure::UnsafeStep, "{text}");
        assert!(text.contains(violation), "{mutation:?}: {text}");
        assert_eq!(exploration.steps_of(&found.path), path, "{mutation:?}");
    }
}

#[test]
fn equal_accept_keys_have_equal_futures() {
    assert_equal_futures(&accepting(), 5);
}
