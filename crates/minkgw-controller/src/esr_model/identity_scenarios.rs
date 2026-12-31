//! The named scenarios of [`identity`](super::identity).

use minkgw_model_check::search::assert_equal_futures;

use super::identity::{Failure, Fault, Mutation, PodRef, Scenario, check};

const A1: PodRef = PodRef {
    namespace: "a",
    name: "dp-1",
    gateway: "gw",
};
const A2: PodRef = PodRef { name: "dp-2", ..A1 };
/// Of another Gateway in the same namespace.
const A_OTHER: PodRef = PodRef {
    name: "dp-3",
    gateway: "other",
    ..A1
};
/// Of a Gateway with the same name in another namespace.
const B1: PodRef = PodRef {
    namespace: "b",
    ..A1
};

const ONE_POD: Scenario = Scenario {
    name: "",
    pods: &[A1],
    faults: &[],
    budget: 2,
    room: 1,
    max_states: 20_000,
    reports_after_reconnect: true,
};

fn three_gateways() -> Scenario {
    Scenario {
        name: "three Gateways",
        pods: &[A1, A_OTHER, B1],
        faults: &[Fault::Publish],
        budget: 1,
        room: 3,
        ..ONE_POD
    }
}

fn two_tenants() -> Scenario {
    Scenario {
        name: "two tenants",
        pods: &[A1, B1],
        budget: 0,
        room: 2,
        ..ONE_POD
    }
}

fn renewal() -> Scenario {
    Scenario {
        name: "expired token, lost connection and deleted pod",
        faults: &[
            Fault::Publish,
            Fault::Rotate(0),
            Fault::Disconnect(0),
            Fault::Delete(0),
            Fault::Stall,
        ],
        ..ONE_POD
    }
}

fn outage() -> Scenario {
    Scenario {
        name: "API outage",
        faults: &[Fault::ApiDown, Fault::Delete(0), Fault::Publish],
        ..ONE_POD
    }
}

fn stray_reports() -> Scenario {
    Scenario {
        name: "reports without a reason",
        faults: &[Fault::Report(0), Fault::Delete(0), Fault::Disconnect(0)],
        ..ONE_POD
    }
}

/// Only one of two pods fits at first.
fn full_store() -> Scenario {
    Scenario {
        name: "full store",
        pods: &[A1, A2],
        faults: &[Fault::MakeRoom, Fault::Delete(0), Fault::Disconnect(1)],
        budget: 1,
        ..ONE_POD
    }
}

/// The data planes of one tenant take all the room it has, and none of the room
/// of the other.
fn full_store_of_a_neighbour() -> Scenario {
    Scenario {
        name: "full store of a neighbour",
        faults: &[Fault::Publish, Fault::MakeRoom, Fault::Disconnect(1)],
        budget: 1,
        room: 0,
        ..two_tenants()
    }
}

/// The second pod is refused, reconnects while there is no room, and gets the
/// place of the first.
fn room_after_a_reconnect() -> Scenario {
    Scenario {
        name: "room after a reconnect",
        faults: &[Fault::Delete(0), Fault::Disconnect(1)],
        budget: 2,
        ..full_store()
    }
}

/// Whoever holds a stream sends made-up tokens from its address, also when the
/// stream's review is due and after its token has expired or its pod is gone.
fn flood() -> Scenario {
    Scenario {
        name: "refused calls from a stream's address",
        faults: &[Fault::Flood(0), Fault::Rotate(0), Fault::Delete(0)],
        ..ONE_POD
    }
}

fn assert_holds(scenario: &Scenario) {
    if let (_, Err((_, trace))) = check(scenario) {
        panic!("{}: {trace}", scenario.name);
    }
}

#[test]
fn identity_three_gateways() {
    assert_holds(&three_gateways());
}

#[test]
fn identity_renewal() {
    assert_holds(&renewal());
}

#[test]
fn identity_outage() {
    assert_holds(&outage());
}

#[test]
fn identity_stray_reports() {
    assert_holds(&stray_reports());
}

#[test]
fn identity_full_store() {
    assert_holds(&full_store());
    assert_holds(&full_store_of_a_neighbour());
}

#[test]
fn identity_flood() {
    assert_holds(&flood());
}

/// Each fault with a scenario that finds it and what is wrong.
#[test]
fn identity_deliberate_faults_are_found() {
    use Mutation::*;
    let cases = [
        (IgnoreNamespace, two_tenants(), "is accepted for"),
        (SendWholeConfig, two_tenants(), "gets the key of"),
        (OpenFromMemory, renewal(), "observed Opened"),
        (ReviewOnce, renewal(), "expected Review"),
        (SendBeforeReview, renewal(), "observed Config"),
        (OutlastOutage, outage(), "expected End"),
        (TrustNodeId, renewal(), "a/somebody-else"),
        (RecordWithoutStream, stray_reports(), "observed Reported"),
        (ForgetOnAnyClose, renewal(), "observed Held { records: {}"),
        (ForgetWithoutGrace, renewal(), "observed Held { records: {}"),
        (
            ReviewWaitsForItsAddress,
            flood(),
            "expected Review, observed Nothing",
        ),
    ];
    for (mutation, scenario, expected) in cases {
        let (_, verdict) = mutation.during(|| check(&scenario));
        let Err((Failure::Unsafe(why), _)) = verdict else {
            panic!("{mutation:?}: {verdict:?}");
        };
        assert!(why.contains(expected), "{mutation:?}: {why}");
    }
}

/// The server cannot recover the record alone: a pod must report again after
/// each reconnect.
#[test]
#[ignore = "deep tier: run by esr-deep.yml"]
fn identity_deep_needs_the_report_after_a_reconnect() {
    let scenario = Scenario {
        reports_after_reconnect: false,
        ..room_after_a_reconnect()
    };
    let (_, verdict) = check(&scenario);
    let failure = verdict.expect_err("the pod stays unrecorded").0;
    assert_eq!(failure, Failure::BadCycle);
}

/// States that the search merges behave alike.
#[test]
fn identity_equal_states_have_equal_futures() {
    assert_equal_futures(&renewal(), 8);
    assert_equal_futures(&flood(), 8);
}

#[test]
#[ignore = "deep tier: run by esr-deep.yml"]
fn identity_deep_room_after_a_reconnect() {
    assert_holds(&room_after_a_reconnect());
    assert_holds(&Scenario {
        budget: 2,
        ..full_store()
    });
}

#[test]
#[ignore = "deep tier: run by esr-deep.yml"]
fn identity_deep_every_fault() {
    assert_holds(&Scenario {
        name: "every fault",
        faults: &[
            Fault::Publish,
            Fault::Rotate(0),
            Fault::Disconnect(0),
            Fault::Delete(0),
            Fault::Report(0),
            Fault::ApiDown,
            Fault::Stall,
        ],
        budget: 3,
        max_states: 200_000,
        ..ONE_POD
    });
}

#[test]
#[ignore = "deep tier: run by esr-deep.yml"]
fn identity_deep_flood() {
    assert_holds(&Scenario {
        faults: &[
            Fault::Flood(0),
            Fault::Rotate(0),
            Fault::Delete(0),
            Fault::Disconnect(0),
            Fault::Report(0),
            Fault::ApiDown,
            Fault::Publish,
        ],
        budget: 3,
        max_states: 200_000,
        ..flood()
    });
}

#[test]
#[ignore = "deep tier: run by esr-deep.yml"]
fn identity_deep_two_tenants() {
    assert_holds(&Scenario {
        faults: &[Fault::Publish, Fault::Rotate(0), Fault::Delete(1)],
        budget: 2,
        max_states: 200_000,
        ..two_tenants()
    });
}
