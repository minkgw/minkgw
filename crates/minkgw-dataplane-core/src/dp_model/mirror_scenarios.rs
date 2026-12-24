//! The named mirror worlds of MIP-0004 §4.3 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::BTreeSet;

use super::Mutation;
use super::explore::Exploration;
use super::mirror::{MirrorStep, Mirroring};
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::verdict::Failure;

/// Three parts, of which the queue holds two.
fn chunked() -> Mirroring {
    Mirroring {
        name: "chunked mirror",
        parts: vec!["ab", "cde", "f"],
        sized: false,
        trailer: Some(("x-sum", "7")),
        queued_parts: 2,
        window: 100,
        max_states: 20_000,
    }
}

fn sized() -> Mirroring {
    Mirroring {
        name: "mirror with a length",
        sized: true,
        trailer: None,
        ..chunked()
    }
}

/// The search must have seen a delivered mirror and every kind of failure.
fn assert_covers_every_outcome(exploration: &Exploration<Mirroring>) {
    assert!(exploration.keys.iter().any(|key| key.is_delivered()));
    let failures: BTreeSet<_> = exploration.keys.iter().filter_map(|k| k.failure).collect();
    let every = [
        "aborted", "closed", "connect", "idle", "overflow", "timeout", "write",
    ];
    assert_eq!(failures, every.into());
}

#[test]
fn a_mirror_is_delivered_whole_or_counted_as_failed() {
    for scenario in [chunked(), sized()] {
        assert_covers_every_outcome(&assert_recovers(&scenario));
    }
}

#[test]
fn faulty_mirrors_are_found_with_their_trace() {
    use MirrorStep::{Abort, Accept, End, Part, Read};
    let one_part = |scenario: Mirroring| Mirroring {
        parts: vec!["hello"],
        ..scenario
    };
    for (mutation, scenario, path, violation) in [
        (
            // The bug of §4.3: a length is announced, but no body follows.
            Mutation::MirrorHeadersOnly,
            one_part(sized()),
            vec![Part, End, Accept, Read],
            "without cause",
        ),
        (
            Mutation::MirrorHeadersOnly,
            one_part(chunked()),
            vec![Part, End, Accept, Read],
            "\"\" passes for the whole body",
        ),
        (
            // Unlike a cancelled mirror, this one would go on without the part.
            Mutation::SkipOverflowingPart,
            chunked(),
            vec![Part, Part, Part],
            "bytes queued, over",
        ),
        (
            Mutation::UnboundedMirrorQueue,
            chunked(),
            vec![Part, Part, Part],
            "bytes queued, over",
        ),
        (
            Mutation::QueueReadBuffer,
            chunked(),
            vec![Part],
            "keeps the read buffer",
        ),
        (
            Mutation::MirrorOutlivesTarget,
            chunked(),
            vec![Accept, Read, MirrorStep::Respond],
            "outlives its target",
        ),
        (
            Mutation::EndAbortedMirror,
            chunked(),
            vec![Abort, Accept, Read],
            "\"\" passes for the whole body",
        ),
        (
            Mutation::DropMirrorTrailers,
            one_part(chunked()),
            vec![Part, End, Accept, Read],
            "trailers []",
        ),
        (
            Mutation::HideMirrorFailure,
            chunked(),
            vec![MirrorStep::Expire],
            "0 failures counted instead of 1",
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
fn a_mirror_without_a_time_limit_holds_its_slot_for_ever() {
    Mutation::MirrorWaitsForever.during(|| {
        let exploration = explored(&chunked());
        let found = progress(&exploration).expect_err("the slot is never released");
        assert_eq!(found.failure, Failure::BadCycle);
        assert_eq!(exploration.steps_of(&found.path), []);
        assert_eq!(exploration.steps_of(&found.cycle), [MirrorStep::Expire]);
    });
}

/// A client that pauses its upload must not hold the slot either.
#[test]
fn a_mirror_that_waits_for_an_idle_client_holds_its_slot_for_ever() {
    Mutation::MirrorWaitsForIdleClient.during(|| {
        let exploration = explored(&chunked());
        let found = progress(&exploration).expect_err("the slot is never released");
        assert_eq!(found.failure, Failure::BadCycle);
        let path = exploration.steps_of(&found.path);
        assert_eq!(path, [MirrorStep::Accept, MirrorStep::Read]);
        assert_eq!(exploration.steps_of(&found.cycle), [MirrorStep::Expire]);
    });
}

#[test]
fn equal_mirror_keys_have_equal_futures() {
    assert_equal_futures(&chunked(), 6);
    assert_equal_futures(&sized(), 6);
}

/// More parts, and targets that accept a few bytes at a time, so that every
/// write can stop in the middle of the framing.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_mirrors_survive_every_partial_write() {
    for window in [7, 20, 33] {
        for scenario in [chunked(), sized()] {
            let scenario = Mirroring {
                parts: vec!["ab", "cde", "f", "ghij", "klmno"],
                window,
                max_states: 1_000_000,
                ..scenario
            };
            assert_covers_every_outcome(&assert_recovers(&scenario));
        }
    }
}
