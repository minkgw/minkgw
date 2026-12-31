//! Bounded model check of the request handler while configs change, of the
//! idle connection budget (MIP-0004 §4.2, §4.3, §5.1 and §7), and of the limit
//! on a connection's first request.
//!
//! [`requests`] drives the production [`ProxyService`] between scripted
//! authorization servers and backends, with configs published by the
//! production `apply_config`. [`budget`] returns connections to the production
//! HTTP/1 pool from several worker threads. [`arrival`] serves in-memory
//! connections with the production HTTP server while time passes.
//! [`scenarios`], [`budget_scenarios`] and [`arrival_scenarios`] hold the named
//! worlds and their deliberate faults. The search is the one of
//! `minkgw-model-check`.
//!
//! [`ProxyService`]: super::proxy::ProxyService

mod arrival;
mod arrival_scenarios;
mod budget;
mod budget_scenarios;
mod requests;
mod run;
mod scenarios;

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use minkgw_dataplane_core::mirror::Mirror;
use minkgw_dataplane_core::pool::Pool;
use minkgw_dataplane_core::router::ProxySnapshot;

/// A deliberate fault, which the model must detect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mutation {
    /// Match the route in the snapshot that is current after listener auth.
    RouteInNewestSnapshot,
    /// Look up the authorization server in the current snapshot.
    AuthInNewestSnapshot,
    /// Resolve the mirrors that waited for route auth in the current snapshot.
    MirrorInNewestSnapshot,
    /// Retry with the pool of the current snapshot.
    RetryInNewestSnapshot,
    /// Mirror each attempt instead of each request.
    MirrorEveryAttempt,
    /// Drop the headers that the client's `Connection` names when the request
    /// is sent, after the filters have run, as up to `0.8.0`.
    DropNamedHeadersLast,
    /// Offer the backend every upgrade that the client asks for, also to
    /// another form of HTTP, as up to `0.8.2`.
    OfferHttpUpgrades,
    /// Give the client a `101` without the changes of the route, as up to
    /// `0.8.2`.
    SkipRouteHeadersOnUpgrade,
    /// The same without those of the authorization servers.
    SkipAuthHeadersOnUpgrade,
    /// Replace the `X-Forwarded-Proto` and `X-Forwarded-Host` that a request
    /// came with, which may be those of a load balancer.
    ReplaceClaimedOrigin,
    /// Set the two headers when the request is sent, after the authorization
    /// servers have read what the client claims.
    SetOriginAfterAuth,
    /// Give the backend the host that the route rewrites to as the client's.
    ForwardRewrittenHost,
    /// Leave what the client sent under a name that an authorization server
    /// overwrites with an empty value, as up to `0.9.0`.
    KeepEmptyOverwrite,
    /// Tell the authorization servers and the backend the path as the client
    /// spelled it, and match routes with that, as up to `0.9.0`.
    RoutePathAsSpelled,
    /// Give only the backend the path as the client spelled it.
    ForwardPathAsSpelled,
    /// Go on with a request whose client has left during listener auth.
    OutliveListenerAuth,
    /// The same during route auth.
    OutliveRouteAuth,
    /// The same once a backend has the request.
    OutliveExchange,
    /// Build new pools for every config, even for unchanged endpoints.
    RebuildPools,
    /// Give a listener without routes no place among the listeners of its
    /// port, as up to `0.8.0` unless one of them asked an authorization server.
    ForgetListenersWithoutRoutes,
    /// Match listeners and routes by the host as the client spelled it, as up to
    /// `0.8.0`.
    RouteHostAsSpelled,
    /// Read `Host` as a URI authority, which may have user information.
    ReadHostAsAuthority,
    /// Serve a request with several `Host` fields by the first, as up to
    /// `0.8.0`.
    TakeFirstHost,
    /// Check the idle budget before a connection is inserted, but count the
    /// connection only then, as before §5.1.
    ReserveAfterInsert,
    /// Take the place that an eviction freed without checking that it is still
    /// free, as before §5.1.
    KeepEvictedPlace,
    /// Drop a return that has lost the place it freed once.
    EvictOnce,
    /// Keep the place of a connection that a full target rejects.
    LeakRejectedPlace,
    /// Wait for a connection's first request without a limit, as up to `0.8.0`.
    NoFirstRequestLimit,
    /// Close a connection at the limit although its first request arrived.
    LimitAfterFirstRequest,
}

/// What one event was seen to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Seen {
    pub(super) events: Vec<String>,
    /// How that differs from what should have happened.
    pub(super) violation: Option<String>,
}

thread_local! {
    static ACTIVE: Cell<Option<Mutation>> = const { Cell::new(None) };
    /// What the running model has seen, if one runs on this thread.
    static LOG: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

impl Mutation {
    fn active() -> Option<Self> {
        ACTIVE.get()
    }

    pub(super) fn is_active(self) -> bool {
        Self::active() == Some(self)
    }

    /// Activates the current thread's fault on the thread that calls the result.
    fn inherit() -> impl Fn() + Sync {
        let active = Self::active();
        move || ACTIVE.set(active)
    }

    /// Run `f` with this fault active on the current thread.
    fn during<T>(self, f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE.set(None);
            }
        }
        ACTIVE.set(Some(self));
        let _reset = Reset;
        f()
    }
}

fn record(event: String) {
    LOG.with_borrow_mut(|log| {
        if let Some(log) = log {
            log.push(event);
        }
    });
}

/// Called with the mirrors that are about to be sent. A running model records
/// them instead, because they would dial real sockets.
pub(super) fn captured(mirrors: &[Mirror]) -> bool {
    let running = LOG.with_borrow(Option::is_some);
    if running {
        for mirror in mirrors {
            record(format!("mirrored to {}", mirror.addr().ip()));
        }
    }
    running
}

/// The primary pool of the model's configs.
pub(super) fn pool_of(snapshot: &ProxySnapshot) -> Option<Arc<Pool>> {
    snapshot.lookup_pool(requests::NAMESPACE, requests::WEB, requests::PORT)
}
