//! The named L4 selection worlds of MIP-0004 §4.5 and their deliberate faults.
//!
//! `deep_` scenarios are ignored here and run nightly in `dp-deep.yml`.

use super::Mutation;
use super::l4_selection::{L4Selecting, L4Step, Published, Route};
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::verdict::Failure;

const SPLIT: Route = Route {
    listener: "l4",
    weights: &[("a", 1), ("b", 1)],
};
const BASE: Published = Published {
    tcp: SPLIT,
    udp: SPLIT,
    groups: &["a", "b"],
    http: None,
};

/// The configs, by their index in [`configs`].
const ZERO: usize = 2;
const WITHOUT_GROUPS: usize = 3;
const OTHER_LISTENER: usize = 4;

fn configs() -> Vec<Published> {
    vec![
        BASE,
        // An unrelated HTTP route, and the groups in another order.
        Published {
            groups: &["b", "a"],
            http: Some("web.example"),
            ..BASE
        },
        Published {
            tcp: Route {
                weights: &[("a", 0), ("b", 0)],
                ..SPLIT
            },
            ..BASE
        },
        Published {
            groups: &[],
            ..BASE
        },
        Published {
            tcp: Route {
                listener: "other",
                ..SPLIT
            },
            ..BASE
        },
        // Uneven weights for UDP, and only one of its backends is healthy.
        Published {
            udp: Route {
                weights: &[("a", 2), ("b", 1)],
                ..SPLIT
            },
            groups: &["b"],
            ..BASE
        },
    ]
}

fn mixed() -> L4Selecting {
    L4Selecting {
        name: "L4 selection",
        configs: configs(),
        publications: 2,
        connections: 3,
        max_states: 50_000,
    }
}

#[test]
fn every_connection_follows_the_rotation_and_groups_of_its_config() {
    assert_recovers(&mixed());
}

#[test]
fn faulty_l4_selections_are_found_with_their_trace() {
    use L4Step::{Choose, Publish, Tcp, Udp};
    const A: &str = "chose Some(\"10.0.0.97:5432\")";
    const B: &str = "chose Some(\"10.0.0.98:5432\")";
    let scenario = L4Selecting {
        connections: 2,
        ..mixed()
    };
    for (mutation, path, violation) in [
        (
            // The first bug of §4.5: the last group with the name wins.
            Mutation::L4IgnoresNamespace,
            vec![Tcp, Choose(0)],
            B,
        ),
        (
            // The second one: even an equal config restarts the rotation.
            Mutation::RestartL4Rotation,
            vec![Tcp, Publish(0), Tcp, Choose(0), Choose(0)],
            A,
        ),
        (
            Mutation::KeepOtherListenersRotation,
            vec![Tcp, Publish(OTHER_LISTENER), Tcp, Choose(0), Choose(0)],
            B,
        ),
        (
            Mutation::KeepChangedBackends,
            vec![Publish(ZERO), Tcp, Choose(0)],
            A,
        ),
        (
            Mutation::ShareTcpRotation,
            vec![Tcp, Udp, Choose(0), Choose(0)],
            B,
        ),
        (
            // The groups of a later config serve a connection of an older one.
            Mutation::QualifiedNameOnlyFallback,
            vec![Publish(WITHOUT_GROUPS), Tcp, Publish(0), Choose(0)],
            B,
        ),
        (
            Mutation::ForwardZeroTotal,
            vec![Publish(ZERO), Tcp, Choose(0)],
            A,
        ),
        (
            Mutation::ZeroTotalDrawsPosition,
            vec![Publish(ZERO), Tcp, Choose(0)],
            "left position 1 instead of 0",
        ),
        (
            Mutation::InclusiveInterval,
            vec![Tcp, Tcp, Choose(0), Choose(0)],
            A,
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
fn equal_l4_selection_keys_have_equal_futures() {
    let scenario = L4Selecting {
        configs: configs()[..3].to_vec(),
        ..mixed()
    };
    assert_equal_futures(&scenario, 4);
}

/// The bounds of §7: four selections and three updates.
#[test]
#[ignore = "deep tier: run with cargo test --release -- --ignored"]
fn deep_connections_follow_their_rotation_through_three_updates() {
    assert_recovers(&L4Selecting {
        publications: 3,
        connections: 4,
        max_states: 2_000_000,
        ..mixed()
    });
}
