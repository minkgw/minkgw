//! Bounded model check of the request handler while configs change (MIP-0004
//! §4.2, §4.3 and Phase 3 of §7).
//!
//! [`requests`] drives the production [`ProxyService`] between scripted
//! authorization servers and backends, with configs published by the
//! production `apply_config`. [`scenarios`] holds the named worlds and their
//! deliberate faults. The search is the one of `minkgw-model-check`.
//!
//! [`ProxyService`]: super::proxy::ProxyService

mod requests;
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
    /// Go on with a request whose client has left during listener auth.
    OutliveListenerAuth,
    /// The same during route auth.
    OutliveRouteAuth,
    /// The same once a backend has the request.
    OutliveExchange,
    /// Build new pools for every config, even for unchanged endpoints.
    RebuildPools,
}

thread_local! {
    static ACTIVE: Cell<Option<Mutation>> = const { Cell::new(None) };
    /// What the running model has seen, if one runs on this thread.
    static LOG: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

impl Mutation {
    pub(super) fn is_active(self) -> bool {
        ACTIVE.get() == Some(self)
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
