//! The named ejection worlds of MIP-0004 §5.1 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use super::Mutation;
use super::ejection::{EjectStep, Ejecting};
use super::explore::{Exploration, World, explore};
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::verdict::Failure;

/// Two endpoints, each of which a worker may eject.
fn pair() -> Ejecting {
    Ejecting {
        name: "ejections from one pool",
        pools: &[&[1, 2]],
        workers: 2,
        failures: 2,
        selections: 1,
        max_states: 5_000,
    }
}

/// Two of three endpoints can be out at once.
fn trio() -> Ejecting {
    Ejecting {
        name: "ejections of three endpoints",
        pools: &[&[1, 2, 3]],
        failures: 3,
        selections: 0,
        ..pair()
    }
}

/// Endpoint 1 belongs to two Services.
fn shared() -> Ejecting {
    Ejecting {
        name: "ejections from two pools",
        pools: &[&[1, 2], &[1, 3]],
        selections: 0,
        ..pair()
    }
}

/// The search must have seen the races that the checkpoints are there for.
fn assert_covers_the_races(exploration: &Exploration<Ejecting>) {
    let keys = &exploration.keys;
    assert!(keys.iter().any(|key| key.ejecting() == 2));
    assert!(keys.iter().any(|key| key.has_stale_timer()));
}

#[test]
fn a_pool_keeps_a_ready_endpoint_in_every_order_of_two_workers() {
    for scenario in [pair(), shared()] {
        assert_covers_the_races(&assert_recovers(&scenario));
    }
}

#[test]
fn faulty_ejections_are_found_with_their_trace() {
    use EjectStep::{Fail, Go, Readmit, Select, Tick};
    for (mutation, scenario, path, violation) in [
        (
            // The race of §5.1: both workers have seen two ready endpoints.
            Mutation::EjectUnchecked,
            pair(),
            vec![Fail(0, 1), Fail(0, 2), Go(0), Go(0)],
            "but ejection allowed: false",
        ),
        (
            Mutation::StaleTimerReadmits,
            pair(),
            vec![Fail(0, 1), Fail(0, 1), Go(0), Tick, Go(0), Readmit(0, 1, 0)],
            "is ready: true, with Some(20s) left",
        ),
        (
            Mutation::SelectWithoutRescan,
            pair(),
            vec![
                Fail(0, 1),
                Fail(0, 2),
                Go(0),
                Select(0),
                Tick,
                Readmit(0, 1, 0),
                Go(0),
                Go(0),
                Go(0),
            ],
            "selected None",
        ),
        (
            Mutation::CountEveryEjection,
            shared(),
            vec![Fail(0, 1), Fail(1, 1), Go(0), Go(0)],
            "out for 20s instead of 10s",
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

/// A lost report must not hang the search or count as a violation.
#[test]
fn a_lost_timer_report_is_inconclusive() {
    let Err(lost) = Mutation::LoseTimerDone.during(|| explore(&pair())) else {
        panic!("the search went on without the report");
    };
    let text = lost.to_string();
    assert_eq!(text, "INCONCLUSIVE: no timer reported within 1s");
}

/// Two ejections that end in the same tick are lifted one by one, in both
/// orders, and a worker can eject the third endpoint in between.
#[test]
fn a_worker_runs_between_two_timers_of_one_tick() {
    use EjectStep::{Fail, Go, Readmit, Tick};
    let scenario = trio();
    let exploration = assert_recovers(&scenario);
    for (first, second) in [(1, 2), (2, 1)] {
        let mut harness = scenario.start().unwrap();
        let mut ready_after = |steps: &[EjectStep]| {
            for step in steps {
                let effects = Ejecting::apply(&mut harness, step).unwrap();
                assert_eq!(effects.violation, None, "{step}");
            }
            let key = Ejecting::key(&harness);
            assert!(exploration.keys.contains(&key), "not reached: {key}");
            key.ready(0)
        };
        let eject = [Fail(0, 1), Go(0), Fail(0, 2), Go(0), Tick];
        assert_eq!(ready_after(&eject), [3]);
        assert_eq!(ready_after(&[Readmit(0, first, 0)]), [first, 3]);
        assert_eq!(ready_after(&[Fail(0, 3), Go(0)]), [first]);
        assert_eq!(ready_after(&[Readmit(0, second, 0)]), [1, 2]);
    }
}

#[test]
fn equal_ejection_keys_have_equal_futures() {
    assert_equal_futures(&pair(), 5);
}

/// Every order of three workers, in pools of two and three endpoints, with
/// enough failures for one ejection to follow another.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_three_workers_never_empty_a_pool() {
    const POOLS: [&[&[u8]]; 2] = [&[&[1, 2]], &[&[1, 2, 3]]];
    for pools in POOLS {
        let exploration = assert_recovers(&Ejecting {
            name: "three workers, one pool",
            pools,
            workers: 3,
            failures: 3,
            selections: 2,
            max_states: 1_000_000,
        });
        assert_covers_the_races(&exploration);
        assert!(exploration.keys.iter().any(|key| key.scanned_in_vain()));
    }
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_three_workers_eject_a_shared_endpoint_in_two_pools() {
    let exploration = assert_recovers(&Ejecting {
        name: "three workers, two pools",
        workers: 3,
        failures: 3,
        selections: 1,
        max_states: 1_000_000,
        ..shared()
    });
    assert_covers_the_races(&exploration);
}
