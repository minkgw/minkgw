//! The named TLS name world of MIP-0004 §4.6 and its deliberate faults.

use super::Mutation;
use super::run::{assert_equal_futures, assert_recovers, describe, explored, progress};
use super::tls_names::{Asked, Kind, Listening, NameStep, Naming};
use super::verdict::Failure;

const fn listening(name: &'static str, kind: Kind, port: u16, hostname: &'static str) -> Listening {
    Listening {
        name,
        kind,
        port,
        hostname,
    }
}

const SHOP: &str = "shop.example.com";
const BLOG: &str = "blog.example.com";
const OTHER: &str = "other.org";
const EXAMPLE: &str = "*.example.com";

/// The HTTPS listener of the other port must never have a say.
const FEW: &[Listening] = &[
    listening("https-shop", Kind::Https, 443, SHOP),
    listening("https-example", Kind::Https, 443, EXAMPLE),
    listening("https-shop-8443", Kind::Https, 8443, SHOP),
    listening("tls-example", Kind::Tls(&[EXAMPLE]), 443, EXAMPLE),
    listening("tls-com", Kind::Tls(&[]), 443, "*.com"),
];

const ALL: &[Listening] = &[
    FEW[0],
    FEW[1],
    FEW[2],
    FEW[3],
    FEW[4],
    listening("https-any", Kind::Https, 443, ""),
    listening("https-com-8443", Kind::Https, 8443, "*.com"),
    listening("tls-shop", Kind::Tls(&[SHOP]), 443, SHOP),
    listening("tls-any", Kind::Tls(&[SHOP, BLOG, OTHER]), 443, ""),
];

/// The most specific listener gets a name. Between two with the same hostname
/// it is the TLS listener.
const NAMES: &[Asked] = &[
    Asked {
        name: SHOP,
        order: &[
            "tls-shop",
            "https-shop",
            "tls-example",
            "https-example",
            "tls-com",
            "tls-any",
            "https-any",
        ],
    },
    Asked {
        name: BLOG,
        order: &[
            "tls-example",
            "https-example",
            "tls-com",
            "tls-any",
            "https-any",
        ],
    },
    Asked {
        name: OTHER,
        order: &["tls-any", "https-any"],
    },
];

fn naming(listeners: &'static [Listening]) -> Naming {
    Naming {
        name: "TLS names",
        listeners,
        names: NAMES,
        max_states: 1_000,
    }
}

#[test]
fn the_most_specific_listener_gets_a_name_in_every_config() {
    let exploration = assert_recovers(&naming(ALL));
    assert_eq!(exploration.keys.len(), 1 << ALL.len());
}

#[test]
fn faulty_name_decisions_are_found_with_their_trace() {
    use NameStep::{Ask, Toggle};
    for (mutation, path, violation) in [
        (
            // The bug of §4.6: a route takes over the name of an HTTPS listener.
            Mutation::TlsListenersFirst,
            vec![Toggle("https-shop"), Toggle("tls-example"), Ask(SHOP)],
            "the backend of tls-example got shop.example.com",
        ),
        (
            Mutation::HttpsListenersFirst,
            vec![Toggle("https-example"), Toggle("tls-example"), Ask(SHOP)],
            "the HTTP stack got shop.example.com",
        ),
        (
            Mutation::OtherPortsTakeNames,
            vec![Toggle("https-shop-8443"), Toggle("tls-example"), Ask(SHOP)],
            "the HTTP stack got shop.example.com",
        ),
    ] {
        let exploration = mutation.during(|| explored(&naming(FEW)));
        let found = progress(&exploration).expect_err("the fault is found");
        let text = describe(&exploration, &found);
        assert_eq!(found.failure, Failure::UnsafeStep, "{text}");
        assert!(text.contains(violation), "{mutation:?}: {text}");
        assert_eq!(exploration.steps_of(&found.path), path, "{mutation:?}");
    }
}

#[test]
fn equal_name_keys_have_equal_futures() {
    assert_equal_futures(&naming(FEW), 3);
}
