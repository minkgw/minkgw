//! Network-stack-independent core of the minkgw data plane.
//!
//! Everything a minkgw data plane does apart from speaking HTTP on a socket
//! lives here: receiving `CompiledConfig` slices from the controller, building
//! the route tables and endpoint pools, matching requests, route filters (CORS,
//! retries, mirrors), passive outlier ejection, TLS material and hot reload,
//! the SNI mux and the L4/UDP proxies, metrics and readiness.
//!
//! The network stack adapter (Rama, in `minkgw-dataplane`) turns a [`bootstrap::Bootstrap`] into
//! a running proxy: it accepts the connections the listener manager hands off,
//! drives one request through [`router`]'s decisions and talks to the backend
//! the [`pool::Pool`] picked. Nothing in this crate names a proxy framework.

pub mod bootstrap;
pub mod choice;
pub mod clock;
pub mod config_receiver;
pub mod connect;
#[cfg(all(test, not(coverage)))]
mod dp_model;
pub mod drain;
#[cfg(test)]
mod drain_tests;
pub mod ext_authz;
pub mod h2;
pub mod l4_proxy;
pub mod listen;
mod listener_manager;
pub mod metrics;
pub mod mirror;
pub mod otel;
pub mod outlier;
pub mod plan;
pub mod pool;
pub mod readiness;
pub mod request_path;
pub mod router;
pub mod runtime;
mod share;
pub mod stack;
pub mod stop;
pub mod tls;
pub mod tls_compliance;
pub mod tls_policy;
pub mod types;
pub mod udp_proxy;
pub mod upgrade;
