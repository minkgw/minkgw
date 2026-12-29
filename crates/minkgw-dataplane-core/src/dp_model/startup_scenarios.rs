//! The named startup worlds of MIP-0004 §4.1 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use super::Mutation;
use super::explore::{Exploration, Inconclusive, World, explore};
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::startup::{
    Config, End, Incoming, Phase, ReceiverEvent, Served, Startup, StartupBudget, StartupHarness,
    StartupKey, StartupStep,
};
use super::verdict::Failure;
use super::world::Effects;

use Config::{
    Audit, Enforce, Http, Https, InvalidPolicy, Legacy, OtherMajor, Sentinel, UnsupportedAuth,
};
use ReceiverEvent::{Exited, Installed, Reported, Requested, Started};
use StartupStep::{Accept, Advance, Answer, Poll, Receive, ReceiverDies, Refuse, Timer};

const HTTP: u64 = 0xf0;
const HTTPS: u64 = 0xf1;
const ENFORCE: u64 = 0xf3;
const AUDIT: u64 = 0xf4;

const REPLY: StartupStep = Answer { ok: true };

fn end(end: End) -> StartupStep {
    StartupStep::Arrive(Incoming::End(end))
}

fn deliver(config: Config) -> StartupStep {
    StartupStep::deliver(config)
}

/// Bring up a pod that serves `config` over an open stream.
fn warm(config: Config) -> Vec<StartupStep> {
    vec![Accept, deliver(config), REPLY, Poll, StartupStep::tick()]
}

/// A cold pod whose controller may send a supported config or one with
/// unsupported auth, around every deadline of the startup.
fn cold_start() -> Startup {
    Startup {
        name: "cold start",
        configs: vec![Http, UnsupportedAuth],
        setup: vec![],
        budget: StartupBudget {
            deliver: 2,
            fail_report: 1,
            fail_bind: 1,
            die: 1,
            ..Default::default()
        },
        polls: vec![1_000, 59_000, 60_000, 60_100],
        grace_secs: 0,
        max_states: 20_000,
    }
}

/// Every way to take, refuse or skip a config on a warm pod, with a reconnect.
fn rollback() -> Startup {
    Startup {
        name: "rollback",
        configs: vec![Http, UnsupportedAuth, InvalidPolicy],
        setup: warm(Http),
        budget: StartupBudget {
            deliver: 3,
            disconnect: 1,
            ..Default::default()
        },
        ..cold_start()
    }
}

/// Messages that install nothing or claim less, and frontend TLS that cannot
/// be installed, on a cold pod.
fn skipped_and_failed_configs() -> Startup {
    Startup {
        name: "skipped and failed configs",
        configs: vec![Https, Audit, Legacy, Sentinel, OtherMajor],
        budget: StartupBudget {
            deliver: 3,
            fail_install: 1,
            ..Default::default()
        },
        polls: vec![1_000, 60_100],
        ..cold_start()
    }
}

/// Repeated failed reconnects and a drain under a positive grace period.
fn lost_controller() -> Startup {
    Startup {
        name: "lost controller",
        configs: vec![Http],
        setup: warm(Http),
        budget: StartupBudget {
            deliver: 1,
            // The fourth failure in a row reaches the backoff cap.
            disconnect: 4,
            drain: 1,
            die: 1,
            ..Default::default()
        },
        grace_secs: 5,
        ..cold_start()
    }
}

/// An acknowledged config whose first bind fails, with a lost report and a
/// reconnect.
fn acknowledged_listener() -> Startup {
    Startup {
        name: "acknowledged listener",
        configs: vec![Http, Https],
        budget: StartupBudget {
            deliver: 2,
            disconnect: 1,
            fail_report: 1,
            fail_bind: 1,
            ..Default::default()
        },
        polls: vec![60_100],
        ..cold_start()
    }
}

fn fast_worlds() -> [Startup; 5] {
    [
        cold_start(),
        rollback(),
        skipped_and_failed_configs(),
        lost_controller(),
        acknowledged_listener(),
    ]
}

/// Some reachable step matches: the scenario covers this branch.
fn covers(
    exploration: &Exploration<Startup>,
    branch: impl Fn(&StartupKey, &StartupStep, &Effects, &StartupKey) -> bool,
) -> bool {
    exploration
        .edges()
        .any(|(from, step, effects, to)| branch(from, step, effects, to))
}

/// Run `steps` from the scenario's initial state. Every step must be enabled
/// where it is taken and allowed by the specification.
fn run(scenario: &Startup, steps: &[StartupStep]) -> (Vec<ReceiverEvent>, StartupKey) {
    let (events, harness) = run_harness(scenario, steps);
    (events, Startup::key(&harness))
}

fn run_harness(scenario: &Startup, steps: &[StartupStep]) -> (Vec<ReceiverEvent>, StartupHarness) {
    let mut harness = scenario.start().unwrap();
    let mut events = Vec::new();
    for (n, step) in steps.iter().enumerate() {
        let enabled = scenario
            .enabled(&steps[..n], &Startup::key(&harness))
            .unwrap();
        assert!(enabled.contains(step), "{step} after {:?}", &steps[..n]);
        let effects = harness.apply(step).unwrap();
        assert_eq!(effects.violation, None, "{step} after {:?}", &steps[..n]);
        events.extend(effects.receiver);
    }
    (events, harness)
}

#[test]
fn fast_worlds_are_safe_and_make_progress() {
    let [cold, rollback, skipped, lost, acknowledged] =
        fast_worlds().map(|scenario| assert_recovers(&scenario));

    assert!(covers(&cold, |_, _, e, _| e.receiver == [Exited]));
    assert!(covers(&cold, |from, step, e, _| *step == Poll
        && from.installed == Some(UnsupportedAuth)
        && e.receiver == [Exited]));
    assert!(covers(&rollback, |_, _, e, _| {
        e.receiver == [Requested(0)]
    }));
    assert!(covers(&skipped, |from, step, e, _| {
        from.installed.is_some() && *step == deliver(Legacy) && e.receiver.is_empty()
    }));
    assert!(covers(&lost, |from, step, _, to| {
        *step == Advance && from.ready && !to.ready
    }));
    assert!(covers(&acknowledged, |from, _, e, _| {
        from.ready && !e.injected.is_empty()
    }));
    assert!(covers(&acknowledged, |_, step, e, _| {
        *step == Receive && e.receiver.contains(&Installed(Https))
    }));
}

/// A pod that only gets a config with unsupported auth exits: it installs the
/// fail-closed snapshot, but neither reports nor binds anything.
#[test]
fn cold_pod_with_unsupported_auth_exits_after_the_deadline() {
    let steps = [
        Accept,
        deliver(UnsupportedAuth),
        Advance,
        Poll,
        Advance,
        Poll,
        Advance,
        Poll,
    ];
    let (events, key) = run(&cold_start(), &steps);
    assert_eq!(events, [Installed(UnsupportedAuth)]);
    assert_eq!(key.phase, Phase::Waiting, "still waiting at exactly 60 s");

    let (events, key) = run(&cold_start(), &[&steps[..], &[Advance, Poll]].concat());
    assert_eq!(events, [Installed(UnsupportedAuth), Exited]);
    assert!(!key.ready && key.listeners.live.is_empty());
}

/// On a warm pod the same config moves the listeners, still unacknowledged.
#[test]
fn warm_pod_with_unsupported_auth_moves_its_listeners() {
    let steps = [deliver(UnsupportedAuth), StartupStep::tick()];
    let (events, key) = run(&rollback(), &steps);
    assert_eq!(events, [Installed(UnsupportedAuth)]);
    assert_eq!(key.listeners.live, UnsupportedAuth.sockets());
    assert!(key.ready);
}

/// The first report goes out at 59 s and its answer competes with the poll at
/// 60.1 s, the first one past the deadline.
#[test]
fn first_report_near_the_startup_deadline() {
    let held = [
        Accept,
        Advance,
        Poll,
        Advance,
        Poll,
        deliver(Http),
        Advance,
        Poll,
        Advance,
    ];
    let (events, key) = run(&cold_start(), &held);
    assert_eq!(events, [Installed(Http), Reported(HTTP)]);
    assert!(key.phase == Phase::Waiting && !key.configured);

    let (events, key) = run(&cold_start(), &[&held[..], &[Poll]].concat());
    assert_eq!(events[2..], [Exited]);
    assert!(key.listeners.live.is_empty());

    let reply_first = [REPLY, Poll, StartupStep::tick()];
    let (events, key) = run(&cold_start(), &[&held[..], &reply_first].concat());
    assert_eq!(events[2..], [Started]);
    assert_eq!(key.listeners.live, Http.sockets());
}

/// A → B → reconnect → A, twice, for both configs that withhold the report.
/// Unsupported auth replaces A, unsupported enforcement does not.
#[test]
fn rollback_after_a_withheld_report_applies_the_old_config_again() {
    let scenario = Startup {
        budget: StartupBudget {
            deliver: 6,
            disconnect: 2,
            ..Default::default()
        },
        ..rollback()
    };
    for (config, meanwhile) in [(UnsupportedAuth, UnsupportedAuth), (InvalidPolicy, Http)] {
        // The second delivery of B installs nothing.
        let away = [deliver(config), deliver(config)];
        let round = [&away[..], &[end(End::Clean), Accept, deliver(Http), REPLY]].concat();
        let installed = (config == meanwhile).then_some(Installed(config));
        let events: Vec<_> = installed
            .into_iter()
            .chain([Requested(0), Installed(Http), Reported(HTTP)])
            .collect();
        let twice = [round.clone(), round].concat();
        let (observed, key) = run(&scenario, &twice);
        assert_eq!(observed, [events.clone(), events].concat(), "{config:?}");
        assert!(key.ready);

        // B's request meets the fail-closed sentinel or, if B was refused,
        // no listener, while A's port keeps serving. Losing the stream changes
        // nothing, and A's return restores normal service.
        let served = Served::By("http".into());
        let during = match config {
            UnsupportedAuth => [Served::NoListener, Served::FailClosed],
            _ => [served.clone(), Served::NoListener],
        };
        for (steps, expected) in [
            (2, &during),
            (3, &during),
            (4, &during),
            (6, &[served, Served::NoListener]),
        ] {
            let (_, harness) = run_harness(&scenario, &twice[..steps]);
            let observed = [Http, config].map(|c| harness.request(c));
            assert_eq!(observed, *expected, "{config:?} after {steps} steps");
        }
    }
}

/// The port of an acknowledged config is bound by the next fault-free tick,
/// without another config, also if the report was lost and the controller
/// learns the fingerprint from the reconnect.
#[test]
fn acknowledged_listener_binds_after_a_failed_first_bind() {
    let bind_fails = StartupStep::Tick {
        failing: Http.sockets(),
    };
    for (lost, reconnect) in [
        (false, vec![]),
        (true, vec![end(End::Clean), Accept]),
        (true, vec![end(End::Error), Timer, Accept]),
    ] {
        let mut steps = vec![Accept, deliver(Http), Answer { ok: !lost }, Poll];
        steps.push(bind_fails.clone());
        for step in reconnect {
            if step == Timer {
                steps.push(Advance);
            }
            steps.push(step);
        }
        let (events, key) = run(&acknowledged_listener(), &steps);
        assert_eq!(events[..3], [Installed(Http), Reported(HTTP), Started]);
        assert_eq!(events.contains(&Requested(HTTP)), lost);
        assert!(key.ready && key.listeners.live.is_empty());

        steps.push(StartupStep::tick());
        let (_, key) = run(&acknowledged_listener(), &steps);
        assert_eq!(key.listeners.live, Http.sockets());
    }
}

/// The same content is not installed again, so only the retry tells the
/// controller about it.
#[test]
fn failed_report_is_sent_again_although_only_heartbeats_follow() {
    let steps = [
        Accept,
        deliver(Http),
        Answer { ok: false },
        Poll,
        StartupStep::tick(),
        deliver(Http),
        Advance,
        Timer,
        REPLY,
    ];
    let (events, key) = run(&cold_start(), &steps);
    let expected = [Installed(Http), Reported(HTTP), Started, Reported(HTTP)];
    assert_eq!(events, expected);
    assert!(key.ready && key.listeners.is_good());
}

/// The first config withdraws the last client CA. Its TLS policy is installed
/// at the report, while the gate is still shut (checked on every report).
#[test]
fn unanswered_report_of_an_empty_ca_list_opens_the_gate_after_its_timeout() {
    let steps = [
        Accept,
        deliver(Https),
        Advance,
        Poll,
        Advance,
        Timer,
        Poll,
        StartupStep::tick(),
    ];
    let scenario = Startup {
        configs: vec![Https],
        ..cold_start()
    };
    let (events, key) = run(&scenario, &steps);
    assert_eq!(events, [Installed(Https), Reported(HTTPS), Started]);
    assert_eq!(key.listeners.live, Https.sockets());
}

#[test]
fn receiver_that_dies_before_the_first_config_ends_the_process() {
    let (events, key) = run(&cold_start(), &[Accept, ReceiverDies, Poll]);
    assert_eq!(events, [Exited]);
    assert_eq!(key.phase, Phase::Exited);
}

/// Each fault with the scenario that finds it, the failure and the end of the
/// shortest counterexample.
#[test]
fn deliberate_faults_are_reported_with_their_trace() {
    let cases: Vec<(Mutation, Startup, Failure, Vec<StartupStep>, &str)> = vec![
        (
            Mutation::ForgetLiveIdentity,
            rollback(),
            Failure::UnsafeStep,
            vec![deliver(UnsupportedAuth)],
            "live identity: expected (242, 2), observed (240, 2)",
        ),
        (
            Mutation::ForgetLiveVersion,
            rollback(),
            Failure::UnsafeStep,
            vec![deliver(UnsupportedAuth)],
            "live identity: expected (242, 2), observed (242, 0)",
        ),
        (
            Mutation::KeepIdentityOnRefusal,
            rollback(),
            Failure::UnsafeStep,
            vec![deliver(InvalidPolicy)],
            "live identity: expected (0, 0), observed (240, 2)",
        ),
        (
            Mutation::ClaimUnsupportedAuth,
            rollback(),
            Failure::UnsafeStep,
            vec![deliver(UnsupportedAuth)],
            "reports: expected []",
        ),
        (
            Mutation::HeartbeatConfigures,
            cold_start(),
            Failure::UnsafeStep,
            vec![Accept, deliver(UnsupportedAuth), deliver(UnsupportedAuth)],
            "configured: expected false, observed true",
        ),
        (
            Mutation::ClaimFailedInstall,
            skipped_and_failed_configs(),
            Failure::UnsafeStep,
            vec![
                Accept,
                StartupStep::Arrive(Incoming::Config {
                    config: Https,
                    install_fails: true,
                }),
            ],
            "reports: expected []",
        ),
        (
            Mutation::ConfigureBeforeReport,
            cold_start(),
            Failure::UnsafeStep,
            vec![Accept, deliver(Http)],
            r#"observed [((240, 2, "default", "none"), {}, true)]"#,
        ),
        (
            Mutation::WaitForReport,
            acknowledged_listener(),
            Failure::UnsafeStep,
            vec![Accept, deliver(Http), Advance, Timer],
            "receiver: expected Message, observed Answer",
        ),
        (
            Mutation::ReportOnce,
            cold_start(),
            Failure::UnsafeStep,
            vec![],
            r#"reports: expected [((240, 2, "default", "none"), {}, true)], observed []"#,
        ),
        (
            Mutation::SilentAfterReconnect,
            lost_controller(),
            Failure::UnsafeStep,
            vec![],
            r#"reports: expected [((240, 2, "default", "none"), {}, true)], observed []"#,
        ),
        (
            Mutation::RetryWithdrawnReport,
            cold_start(),
            Failure::UnsafeStep,
            vec![],
            r#"reports: expected [], observed [((240, 2, "default", "none"), {}, true)]"#,
        ),
        (
            Mutation::RestartGrace,
            Startup {
                budget: StartupBudget {
                    disconnect: 2,
                    ..Default::default()
                },
                ..lost_controller()
            },
            Failure::UnsafeStep,
            vec![end(End::Error), Advance, Timer],
            "disconnected since: expected 1700000000, observed 1700000001",
        ),
        (
            Mutation::KeepBackoffAfterCleanEnd,
            lost_controller(),
            Failure::UnsafeStep,
            vec![
                end(End::Error),
                Advance,
                Timer,
                Accept,
                end(End::Clean),
                Refuse,
                Advance,
                Timer,
            ],
            r#"claims on connect: expected [(240, 2, "default", "none")], observed []"#,
        ),
        (
            Mutation::GateChecksDeadlineFirst,
            cold_start(),
            Failure::UnsafeStep,
            vec![],
            "startup gate: expected Running, observed Exited",
        ),
        (
            Mutation::GateNeverExpires,
            cold_start(),
            Failure::BadTerminal,
            vec![],
            "",
        ),
        (
            Mutation::IgnoreRetry,
            acknowledged_listener(),
            Failure::BadCycle,
            vec![
                Accept,
                deliver(Http),
                REPLY,
                Poll,
                StartupStep::Tick {
                    failing: Http.sockets(),
                },
            ],
            "expected live {tcp:8000}, observed live {}",
        ),
    ];
    for (mutation, scenario, failure, path, message) in cases {
        let exploration = mutation.during(|| explored(&scenario));
        let found = progress(&exploration).expect_err("the fault must be found");
        let text = describe(&exploration, &found);
        assert_eq!(found.failure, failure, "{mutation:?}: {text}");
        assert!(text.contains(message), "{mutation:?}: {text}");
        if !path.is_empty() {
            let observed = exploration.steps_of(&found.path);
            assert_eq!(observed, path, "{mutation:?}: {text}");
        }
    }
}

#[test]
fn equal_startup_keys_have_equal_futures() {
    assert_equal_futures(&cold_start(), 6);
    assert_equal_futures(&lost_controller(), 5);
}

/// Exercise all three Phase-2 TLS crypto policy outcomes (supported Enforce,
/// Valid Audit carrying Enforce+Audit (now Supported in Phase 3), and refused
/// InvalidPolicy) on cold and warm pods, including reconnect digest claims.
#[test]
fn policy_outcomes_match_model_and_report_digests() {
    let scenario = Startup {
        name: "policy outcomes",
        configs: vec![Http, Enforce, Audit, InvalidPolicy],
        setup: warm(Http),
        budget: StartupBudget {
            deliver: 2,
            disconnect: 1,
            ..Default::default()
        },
        polls: vec![1_000, 60_100],
        ..cold_start()
    };
    assert_recovers(&scenario);

    let (observed, key) = run(
        &Startup {
            budget: StartupBudget {
                deliver: 3,
                disconnect: 3,
                ..Default::default()
            },
            ..scenario
        },
        &[
            deliver(Enforce),
            REPLY,
            end(End::Clean),
            Accept,
            deliver(InvalidPolicy),
            end(End::Clean),
            Accept,
            deliver(Audit),
            REPLY,
            end(End::Clean),
            Accept,
        ],
    );
    assert!(key.ready);
    assert_eq!(
        observed,
        vec![
            Installed(Enforce),
            Reported(ENFORCE),
            Requested(ENFORCE),
            Requested(0),
            Installed(Audit),
            Reported(AUDIT),
            Requested(AUDIT),
        ]
    );
}

/// Every config, with more deliveries than the fast tier.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_every_config_on_cold_and_warm_pods() {
    for setup in [vec![], warm(Http)] {
        assert_recovers(&Startup {
            name: "every config",
            configs: vec![
                Http,
                Https,
                UnsupportedAuth,
                Enforce,
                Audit,
                Legacy,
                Sentinel,
                OtherMajor,
                InvalidPolicy,
            ],
            setup,
            budget: StartupBudget {
                deliver: 4,
                fail_install: 1,
                disconnect: 1,
                fail_report: 1,
                ..Default::default()
            },
            max_states: 1_000_000,
            ..cold_start()
        });
    }
}

/// One of each fault at once around the startup deadlines, with and without a
/// grace period.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_simultaneous_faults_from_a_cold_start() {
    for grace_secs in [0, 5] {
        assert_recovers(&Startup {
            name: "simultaneous faults",
            configs: vec![Http, Https, UnsupportedAuth],
            budget: StartupBudget {
                deliver: 3,
                fail_install: 1,
                disconnect: 2,
                fail_report: 1,
                fail_bind: 1,
                drain: 1,
                die: 1,
            },
            grace_secs,
            max_states: 1_000_000,
            ..cold_start()
        });
    }
}

#[test]
fn incomplete_startup_searches_are_inconclusive() {
    let capped = Startup {
        max_states: 10,
        ..cold_start()
    };
    let Err(Inconclusive(message)) = explore(&capped) else {
        panic!("ten states cannot suffice");
    };
    assert_eq!(message, "cold start needs more than 10 states");
}
