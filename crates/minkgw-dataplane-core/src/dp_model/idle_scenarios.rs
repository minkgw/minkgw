//! The named L4 session worlds of MIP-0004 §4.4 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use super::Mutation;
use super::explore::{Exploration, World};
use super::idle::{End, IdleStep, Idling};
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::verdict::Failure;

/// A response that takes two reads of the client, and a request that takes one.
fn plain() -> Idling {
    Idling {
        name: "L4 session",
        parts: [vec!["q"], vec!["abc"]],
        window: 2,
        client_buffers: false,
        max_states: 20_000,
    }
}

fn terminated() -> Idling {
    Idling {
        name: "terminated TLS session",
        client_buffers: true,
        ..plain()
    }
}

/// The search must have seen every way for a session to end.
fn assert_covers_every_end(exploration: &Exploration<Idling>) {
    let keys = &exploration.keys;
    assert!(keys.iter().any(|key| matches!(key.ended, Some(Ok(_)))));
    assert!(keys.iter().any(|key| key.is_stalled_write()));
    assert!(keys.iter().any(|key| key.is_stalled_shutdown()));
}

#[test]
fn a_session_ends_exactly_when_both_directions_have_been_idle() {
    for scenario in [plain(), terminated()] {
        assert_covers_every_end(&assert_recovers(&scenario));
    }
}

/// A peer that merely does not read is no stalled write.
#[test]
fn only_undelivered_bytes_count_as_a_stalled_write() {
    use IdleStep::{Send, Tick};
    for scenario in [plain(), terminated()] {
        let stalls = |steps: &[IdleStep]| {
            let mut harness = scenario.start().unwrap();
            for step in steps {
                Idling::apply(&mut harness, step).unwrap();
            }
            let key = Idling::key(&harness);
            assert_eq!(key.ended, Some(Err(std::io::ErrorKind::TimedOut)));
            key.is_stalled_write()
        };
        assert!(!stalls(&[Tick, Tick, Tick]));
        assert!(stalls(&[Send(End::Backend), Tick, Tick, Tick]));
    }
}

#[test]
fn faulty_sessions_are_found_with_their_trace() {
    use End::{Backend, Client};
    use IdleStep::{Close, Read, Send, Tick};
    for (mutation, scenario, path, violation) in [
        (
            Mutation::TrustStaleTimer,
            plain(),
            vec![Tick, Tick, Send(Client), Tick],
            "closed after 1 idle ticks",
        ),
        (
            Mutation::RestartIdleTimer,
            plain(),
            vec![Tick, Send(Client), Tick, Tick, Tick],
            "open after 3 idle ticks",
        ),
        (
            Mutation::ResendWrittenPrefix,
            plain(),
            vec![Read(Client), Send(Backend), Read(Client)],
            "Client got \"abab\" of \"abc\"",
        ),
        (
            Mutation::IgnorePartialWrites,
            plain(),
            vec![Send(Backend), Tick, Tick, Read(Client), Tick],
            "closed after 1 idle ticks",
        ),
        (
            Mutation::SkipFlush,
            terminated(),
            vec![Send(Backend), Read(Client)],
            "Client reads, but got only \"\" of \"abc\"",
        ),
        (
            Mutation::UnboundedShutdown,
            plain(),
            vec![Tick, Tick, Close(Client), Close(Backend), Tick],
            "open after 3 idle ticks",
        ),
        (
            Mutation::FreshShutdownBudget,
            plain(),
            vec![Tick, Tick, Close(Client), Tick],
            "open after 3 idle ticks",
        ),
        (
            Mutation::SwallowShutdownTimeout,
            plain(),
            vec![Tick, Tick, Close(Client), Close(Backend), Tick],
            "a clean end after (0, 0) bytes",
        ),
    ] {
        let exploration = mutation.during(|| explored(&scenario));
        let found = progress(&exploration).expect_err("the fault is found");
        let text = describe(&exploration, &found);
        assert_eq!(found.failure, Failure::UnsafeStep, "{text}");
        assert!(text.contains(violation), "{mutation:?}: {text}");
        assert_eq!(exploration.steps_of(&found.path), path, "{mutation:?}");
    }
}

#[test]
fn equal_session_keys_have_equal_futures() {
    assert_equal_futures(&plain(), 4);
    assert_equal_futures(&terminated(), 4);
}

/// More parts in both directions, and ends that read a few bytes at a time.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_sessions_survive_every_partial_write() {
    for window in [1, 2, 3] {
        for scenario in [plain(), terminated()] {
            let scenario = Idling {
                parts: [vec!["q", "rs"], vec!["abc", "de"]],
                window,
                max_states: 1_000_000,
                ..scenario
            };
            assert_covers_every_end(&assert_recovers(&scenario));
        }
    }
}
