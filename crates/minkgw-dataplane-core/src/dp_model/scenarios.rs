//! The named listener worlds of MIP-0004 §2 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use super::verdict::{Counterexample, Failure, check_progress};
use super::world::{
    Budget, Effects, Exploration, Harness, Inconclusive, Key, ReleaseDelay, Scenario, Sockets,
    Step, Transition, explore, show, successors,
};
use super::{AppliedConfig, Mutation};
use crate::listener_manager::Transport::{Tcp, Udp};
use crate::listener_manager::tests::Socket;

const TCP: Socket = (Tcp, 8000);
const UDP: Socket = (Udp, 8000);

/// §2.1: one TCP and one UDP socket on the same port number, from an empty
/// manager.
fn two_sockets() -> Scenario {
    Scenario {
        name: "two sockets",
        sockets: vec![TCP, UDP],
        setup: vec![],
        budget: Budget {
            publish: 2,
            fail: 1,
            die: 1,
        },
        release_delay: ReleaseDelay::default(),
        max_states: 10_000,
    }
}

/// §2.3, the separate check: publications only, with every socket released
/// `delay` ticks after its task is aborted.
fn delayed_release(delay: u8) -> Scenario {
    Scenario {
        name: "delayed release",
        budget: Budget {
            publish: 3,
            fail: 0,
            die: 0,
        },
        release_delay: ReleaseDelay::both(delay),
        ..two_sockets()
    }
}

/// §2.3: both sockets bound and a live UDP session that keeps the UDP socket
/// for `delay` ticks after an abort.
fn live_udp_session(delay: u8) -> Scenario {
    Scenario {
        name: "live UDP session",
        setup: vec![Step::publish(&[TCP, UDP]), Step::tick()],
        budget: Budget {
            publish: 2,
            fail: 0,
            die: 0,
        },
        release_delay: ReleaseDelay { tcp: 0, udp: delay },
        ..two_sockets()
    }
}

fn explored(scenario: &Scenario) -> Exploration {
    explore(scenario).unwrap_or_else(|e| panic!("{e}"))
}

fn progress(exploration: &Exploration) -> Result<(), Counterexample> {
    check_progress(&exploration.graph, |n| exploration.keys[n].is_good())
}

fn describe(exploration: &Exploration, found: &Counterexample) -> String {
    found.describe(&exploration.graph, |n| &exploration.keys[n])
}

/// A finished search with its report line and, if it failed, the replayable
/// counterexample.
struct Checked {
    exploration: Exploration,
    report: String,
    failure: Option<String>,
}

/// Explore the scenario and require progress from every state.
fn check(scenario: &Scenario) -> Checked {
    let started = Instant::now();
    let exploration = explored(scenario);
    let failure = progress(&exploration)
        .err()
        .map(|found| describe(&exploration, &found));
    let report = format!(
        "dp_model scenario=\"{}\" sockets={} {:?} {:?} states={} edges={} runtime={:.2?} verdict={}",
        scenario.name,
        scenario.sockets.len(),
        scenario.budget,
        scenario.release_delay,
        exploration.keys.len(),
        exploration.edge_count(),
        started.elapsed(),
        if failure.is_none() { "PASS" } else { "FAIL" },
    );
    Checked {
        exploration,
        report,
        failure,
    }
}

/// Check the scenario, print its report and fail with the counterexample.
fn assert_recovers(scenario: &Scenario) -> Exploration {
    let checked = check(scenario);
    println!("{}", checked.report);
    if let Some(failure) = checked.failure {
        panic!("{}: {failure}", scenario.name);
    }
    checked.exploration
}

/// A state as §2.1 counts it: wanted sockets, handles and which are dead,
/// whether the config changed, the retry flag if the rule has one, the sockets
/// awaiting release (§2.3) and the budgets.
type SpecKey = (
    Sockets,
    BTreeMap<Socket, bool>,
    bool,
    Option<bool>,
    BTreeMap<Socket, u8>,
    Budget,
);

#[derive(Debug, PartialEq, Eq)]
struct Counts {
    states: usize,
    edges: usize,
    wrong_steady: usize,
}

/// Merge the explored states that §2.1 does not distinguish and count.
fn spec_counts(exploration: &Exploration, with_retry_flag: bool) -> Counts {
    let project = |key: &Key| -> SpecKey {
        (
            key.wanted.clone(),
            key.manager.handles.clone(),
            key.manager.applied != AppliedConfig::Current,
            with_retry_flag.then_some(key.manager.retry),
            key.held.clone(),
            key.budget,
        )
    };
    let states: HashSet<SpecKey> = exploration.keys.iter().map(project).collect();
    let edges: HashSet<(SpecKey, &Step, SpecKey)> = exploration
        .edges()
        .map(|(from, step, _, to)| (project(from), step, project(to)))
        .collect();
    let wrong_steady = edges
        .iter()
        .filter(|(from, step, to)| {
            let (wanted, handles, ..) = from;
            let serving = handles.iter().filter(|(_, dead)| !**dead).map(|(s, _)| s);
            step.is_system() && from == to && !serving.eq(wanted)
        })
        .count();
    Counts {
        states: states.len(),
        edges: edges.len(),
        wrong_steady,
    }
}

fn counts(states: usize, edges: usize, wrong_steady: usize) -> Counts {
    Counts {
        states,
        edges,
        wrong_steady,
    }
}

#[test]
fn two_sockets_recover_and_match_the_specified_counts() {
    let exploration = assert_recovers(&two_sockets());
    assert_eq!(spec_counts(&exploration, true), counts(187, 431, 0));
    // Without the flag these are the states and edges of the rule that runs a
    // pass when a desired handle is missing.
    assert_eq!(spec_counts(&exploration, false), counts(155, 375, 0));
    // The full key has 20 more states. It also separates a manager that never
    // applied a config from one that applied an older one, and keeps the
    // remembered bind warnings.
    assert_eq!(
        (exploration.keys.len(), exploration.edge_count()),
        (207, 475)
    );
}

#[test]
fn restoring_the_faulty_skip_condition_loses_a_port() {
    Mutation::IgnoreRetry.during(|| {
        let scenario = two_sockets();
        let exploration = explored(&scenario);
        assert_eq!(spec_counts(&exploration, false), counts(148, 344, 12));

        let found = progress(&exploration).expect_err("the port never comes back");
        assert_eq!(found.failure, Failure::BadCycle);
        let path = exploration.steps_of(&found.path);
        assert_eq!(
            path,
            [
                Step::publish(&[TCP]),
                Step::Tick {
                    failing: [TCP].into()
                }
            ]
        );
        assert_eq!(exploration.steps_of(&found.cycle), [Step::tick()]);
        let text = describe(&exploration, &found);
        assert!(
            text.contains("expected live {tcp:8000}, observed live {}"),
            "{text}"
        );

        // The reported cycle repeats on the real manager: the port is free,
        // yet a tick does nothing.
        let stuck = &exploration.keys[found.node(&exploration.graph)];
        let mut harness = Harness::replay(&scenario, &path, stuck).unwrap();
        for _ in 0..3 {
            let effects = harness.apply(&Step::tick()).unwrap();
            assert!(!effects.touches_sockets());
            assert_eq!(effects.missed, [TCP].into());
            assert_eq!(harness.key(), *stuck);
        }
    });
}

#[test]
fn forgetting_a_udp_failure_loses_only_the_udp_port() {
    Mutation::ForgetUdpFailure.during(|| {
        let exploration = explored(&two_sockets());
        let found = progress(&exploration).expect_err("the UDP port never comes back");
        assert_eq!(found.failure, Failure::BadCycle);
        assert_eq!(
            exploration.steps_of(&found.path),
            [
                Step::publish(&[UDP]),
                Step::Tick {
                    failing: [UDP].into()
                }
            ]
        );
        let stuck_without_tcp = exploration.edges().any(|(from, step, _, to)| {
            step.is_system()
                && from == to
                && from.wanted.contains(&TCP)
                && !from.live.contains(&TCP)
        });
        assert!(!stuck_without_tcp);
    });
}

#[test]
fn unsafe_socket_operations_are_reported_with_their_trace() {
    let bind_fails = Step::Tick {
        failing: [TCP].into(),
    };
    for (mutation, path, violation) in [
        (
            // The retry of TCP must leave the healthy UDP listener alone.
            Mutation::AbortWanted,
            vec![Step::publish(&[TCP, UDP]), bind_fails.clone(), Step::tick()],
            "abort of wanted {udp:8000}",
        ),
        (
            Mutation::RetryRemovedPorts,
            vec![
                Step::publish(&[TCP]),
                bind_fails.clone(),
                Step::publish(&[]),
                Step::tick(),
            ],
            "bind of unwanted {tcp:8000}",
        ),
        (
            Mutation::RebindLive,
            vec![Step::publish(&[TCP, UDP]), bind_fails, Step::tick()],
            "second bind of live {udp:8000}",
        ),
    ] {
        let exploration = mutation.during(|| explored(&two_sockets()));
        let found = progress(&exploration).expect_err("the operation is forbidden");
        assert_eq!(found.failure, Failure::UnsafeStep, "{mutation:?}");
        assert_eq!(exploration.steps_of(&found.path), path, "{mutation:?}");
        let text = describe(&exploration, &found);
        assert!(text.contains(&format!("tick -- {violation}")), "{text}");
    }
}

/// Recovering one tick late still ends in a healthy cycle, so only the tick
/// that left the free port unbound shows the fault.
#[test]
fn recovery_one_tick_late_fails_with_a_replayable_trace() {
    let bind_fails = Step::Tick {
        failing: [TCP].into(),
    };
    let injected = vec![Step::publish(&[TCP]), bind_fails, Step::tick()];
    let released = vec![
        Step::publish(&[]),
        Step::tick(),
        Step::publish(&[UDP]),
        Step::tick(),
        Step::tick(),
    ];
    for (scenario, path, port) in [
        (two_sockets(), injected, TCP),
        (live_udp_session(1), released, UDP),
    ] {
        Mutation::DeferRetry.during(|| {
            let checked = check(&scenario);
            assert!(
                checked.report.ends_with("verdict=FAIL"),
                "{}",
                checked.report
            );
            let failure = checked.failure.expect("a failed verdict has a trace");
            assert!(failure.starts_with("COUNTEREXAMPLE MissedBind: "));
            let miss = format!("    tick -- left free {} unbound\n", show([&port]));
            assert!(failure.ends_with(&miss), "{failure}");

            let found = progress(&checked.exploration).unwrap_err();
            assert_eq!(checked.exploration.steps_of(&found.path), path);
            let late = found.node(&checked.exploration.graph);
            let mut harness =
                Harness::replay(&scenario, &path, &checked.exploration.keys[late]).unwrap();
            assert_eq!(harness.apply(&Step::tick()).unwrap().bound, [port].into());
            let healthy = harness.key();
            assert!(healthy.is_good());
            assert_eq!(harness.apply(&Step::tick()).unwrap(), Effects::default());
            assert_eq!(harness.key(), healthy, "the final cycle is healthy");
        });
    }
}

#[test]
fn delayed_release_recovers_on_the_first_tick_after_release() {
    for delay in 0..=2 {
        let exploration = assert_recovers(&delayed_release(delay));
        let refused = exploration
            .edges()
            .any(|(_, _, effects, _)| !effects.in_use.is_empty());
        assert_eq!(refused, delay > 0, "a bind meets a held socket");
        assert_eq!(spec_counts(&exploration, true).wrong_steady, 0);

        Mutation::IgnoreRetry.during(|| {
            let exploration = explored(&delayed_release(delay));
            let wrong = if delay == 0 { 0 } else { 5 };
            assert_eq!(spec_counts(&exploration, false).wrong_steady, wrong);
            assert_eq!(progress(&exploration).is_err(), delay > 0);
        });
    }
}

#[test]
fn live_udp_session_recovers_for_every_release_delay() {
    for delay in 0..=2 {
        assert_recovers(&live_udp_session(delay));
    }
}

/// Remove and re-add UDP while its old socket is held, checking the effects of
/// every tick. TCP on the same port number must stay bound throughout.
#[test]
fn udp_port_held_by_its_old_socket_is_bound_once_released() {
    let trace = |delay: u8| -> Vec<Effects> {
        let mut harness = Harness::new(&live_udp_session(delay)).unwrap();
        let mut ticks = Vec::new();
        for step in [
            Step::publish(&[TCP]),
            Step::tick(),
            Step::publish(&[TCP, UDP]),
            Step::tick(),
            Step::tick(),
            Step::tick(),
            Step::tick(),
        ] {
            let effects = harness.apply(&step).unwrap();
            assert!(harness.key().live.contains(&TCP), "{step}");
            if step == Step::tick() {
                ticks.push(effects);
            }
        }
        ticks
    };
    let udp = || Sockets::from([UDP]);
    let aborted = Effects {
        aborted: udp(),
        ..Effects::default()
    };
    let refused = Effects {
        in_use: udp(),
        ..Effects::default()
    };
    let refused_then_released = Effects {
        released: udp(),
        ..refused.clone()
    };
    let bound = Effects {
        bound: udp(),
        ..Effects::default()
    };
    let skipped = Effects::default();

    let [a, b, s] = [&aborted, &bound, &skipped].map(Clone::clone);
    assert_eq!(trace(0), [a, b, s.clone(), s.clone(), s]);
    let [a, r, b, s] = [&aborted, &refused_then_released, &bound, &skipped].map(Clone::clone);
    assert_eq!(trace(1), [a, r, b, s.clone(), s]);
    let last = [
        aborted.clone(),
        refused,
        refused_then_released.clone(),
        bound,
        skipped.clone(),
    ];
    assert_eq!(trace(2), last);

    // The faulty rule gives up after the refused bind.
    let missed = Effects {
        missed: udp(),
        ..Effects::default()
    };
    Mutation::IgnoreRetry.during(|| {
        assert_eq!(
            trace(1),
            [
                aborted,
                refused_then_released,
                missed.clone(),
                missed.clone(),
                missed
            ]
        );
    });
}

/// States with equal keys must behave alike, whatever events led to them: walk
/// the unmerged tree and compare every visit of a key with the first one.
#[test]
fn equal_keys_have_equal_futures() {
    for (scenario, depth) in [(two_sockets(), 6), (delayed_release(2), 7)] {
        type Future = Vec<(Step, Effects, Key)>;
        let mut futures: HashMap<Key, Future> = HashMap::new();
        let mut revisits = 0;
        let mut open = vec![(Vec::new(), Harness::new(&scenario).unwrap().key())];
        while let Some((prefix, key)) = open.pop() {
            let future: Future = successors(&scenario, &prefix, &key)
                .unwrap()
                .into_iter()
                .map(|Transition { step, effects, to }| (step, effects, to))
                .collect();
            if prefix.len() < depth {
                open.extend(future.iter().map(|(step, _, to)| {
                    let next = prefix.iter().chain([step]).cloned().collect();
                    (next, to.clone())
                }));
            }
            if let Some(known) = futures.get(&key) {
                assert_eq!(*known, future, "after {prefix:?}");
                revisits += 1;
            } else {
                futures.insert(key, future);
            }
        }
        println!(
            "{} unmerged to depth {depth}: {} keys, {revisits} revisits",
            scenario.name,
            futures.len()
        );
        assert!(revisits > futures.len());
    }
}

#[test]
fn incomplete_searches_are_inconclusive() {
    let inconclusive = |result: Result<(), Inconclusive>| {
        let message = result.expect_err("must not pass").to_string();
        assert!(message.starts_with("INCONCLUSIVE: "), "{message}");
    };
    let complete = explored(&two_sockets()).keys.len();
    let capped = |max_states| Scenario {
        max_states,
        ..two_sockets()
    };
    inconclusive(explore(&capped(complete - 1)).map(drop));
    assert!(
        explore(&capped(complete)).is_ok(),
        "the exact size suffices"
    );

    // A replay that ends elsewhere, or that has no bind left to fail.
    let initial = Harness::new(&two_sockets()).unwrap().key();
    inconclusive(Harness::replay(&two_sockets(), &[Step::tick()], &initial).map(drop));
    let failing = Step::Tick {
        failing: [TCP].into(),
    };
    inconclusive(Harness::replay(&two_sockets(), &[failing], &initial).map(drop));
}

/// Larger budgets, with task deaths, simultaneous bind failures and releases
/// that take up to two ticks, whether a task is aborted or dies.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_two_sockets_recover_from_repeated_faults() {
    for delay in 0..=2 {
        assert_recovers(&Scenario {
            name: "two sockets, repeated faults",
            budget: Budget {
                publish: 4,
                fail: 3,
                die: 3,
            },
            release_delay: ReleaseDelay::both(delay),
            max_states: 1_000_000,
            ..two_sockets()
        });
    }
}

#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_four_sockets_recover_from_simultaneous_faults() {
    for delay in 0..=2 {
        let exploration = assert_recovers(&Scenario {
            name: "four sockets, simultaneous faults",
            sockets: vec![TCP, (Tcp, 8001), UDP, (Udp, 8001)],
            budget: Budget {
                publish: 3,
                fail: 2,
                die: 2,
            },
            release_delay: ReleaseDelay::both(delay),
            max_states: 1_000_000,
            ..two_sockets()
        });
        let simultaneous = |effects: &Effects| effects.injected.len() == 2;
        assert!(exploration.edges().any(|(_, _, e, _)| simultaneous(e)));
    }
}

/// The delayed releases of §2.3 with more publications, and the faulty rule.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_delayed_release_recovers_on_the_first_tick_after_release() {
    for delay in 0..=2 {
        for scenario in [delayed_release(delay), live_udp_session(delay)] {
            let scenario = Scenario {
                budget: Budget {
                    publish: 6,
                    ..scenario.budget
                },
                max_states: 1_000_000,
                ..scenario
            };
            assert_recovers(&scenario);
            let faulty = Mutation::IgnoreRetry.during(|| progress(&explored(&scenario)));
            assert_eq!(faulty.is_err(), delay > 0);
        }
    }
}
