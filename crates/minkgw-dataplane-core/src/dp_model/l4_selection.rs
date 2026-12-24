//! The L4 selection world: TCP connections and UDP sessions that choose their
//! backend while configs are published (MIP-0004 §4.5).
//!
//! The production [`apply_config`] installs each config. A connection first
//! takes the current config and chooses from it later, so that a publication may
//! come in between. The harness keeps its own account of every rotation and
//! compares each choice, its endpoint and the position left behind with it.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use minkgw_types::{CompiledConfig, L4ProxyRoute};

use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::config_receiver::{ProxyState, apply_config};
use crate::l4_proxy::selection_tests::{
    L4, backend_ref, config, group, l4_route, state, with_http_route,
};
use crate::l4_proxy::{L4Config, L4RouteTarget, select_upstream};

const PORT: u16 = 5000;

/// A route to the Services `db` of some namespaces, with their weights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Route {
    pub(super) listener: &'static str,
    pub(super) weights: &'static [(&'static str, u32)],
}

impl Route {
    fn compiled(self) -> L4ProxyRoute {
        let backends = self.weights.iter();
        L4ProxyRoute {
            listener_name: self.listener.into(),
            ..l4_route(backends.map(|(ns, w)| backend_ref(ns, "db", *w)).collect())
        }
    }

    /// The namespace of the backend at `position`, or None if none may get
    /// traffic.
    fn at(self, position: u64) -> Option<&'static str> {
        let backends = self.weights.iter();
        let rotation: Vec<_> = backends
            .flat_map(|&(ns, weight)| std::iter::repeat_n(ns, weight as usize))
            .collect();
        let at = position.checked_rem(rotation.len() as u64)?;
        Some(rotation[at as usize])
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Published {
    pub(super) tcp: Route,
    pub(super) udp: Route,
    /// The namespaces whose `db` has an endpoint, in the order of the groups.
    pub(super) groups: &'static [&'static str],
    /// The host of an unrelated HTTP route.
    pub(super) http: Option<&'static str>,
}

fn endpoint(namespace: &str) -> SocketAddr {
    ([10, 0, 0, namespace.as_bytes()[0]], 5432).into()
}

impl Published {
    fn route(&self, l4: L4) -> Route {
        match l4 {
            L4::Tcp => self.tcp,
            L4::Udp => self.udp,
        }
    }

    fn compiled(&self) -> CompiledConfig {
        let groups = self.groups.iter().map(|ns| group(ns, "db", endpoint(ns)));
        let config = config(
            Some(self.tcp.compiled()),
            Some(self.udp.compiled()),
            groups.collect(),
        );
        match self.http {
            Some(host) => with_http_route(config, host),
            None => config,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct L4Selecting {
    pub(super) name: &'static str,
    /// The first one is installed at the start.
    pub(super) configs: Vec<Published>,
    pub(super) publications: usize,
    pub(super) connections: usize,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum L4Step {
    /// Install this config.
    Publish(usize),
    /// A TCP connection arrives and takes the current config.
    Tcp,
    /// A datagram of a new UDP client does.
    Udp,
    /// This one of the arrived connections and sessions chooses its endpoint.
    Choose(usize),
}

impl fmt::Display for L4Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// One rotation as the harness accounts for it.
struct Rotation {
    route: Route,
    position: u64,
}

struct Arrived {
    l4: L4,
    published: usize,
    config: Arc<L4Config>,
    /// Its rotation in the account.
    rotation: usize,
}

pub(super) struct L4Harness {
    configs: Vec<Published>,
    state: ProxyState,
    published: usize,
    publications: usize,
    connections: usize,
    rotations: Vec<Rotation>,
    /// The current rotations of TCP and UDP.
    current: [usize; 2],
    arrived: Vec<Arrived>,
    violated: bool,
}

/// A target as production and the account see it. Both number their targets in
/// the order in which the key lists them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Target {
    allocation: usize,
    position: u64,
    rotation: usize,
    expected_position: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct L4Key {
    published: usize,
    publications: usize,
    connections: usize,
    /// Transport and config of each one that has arrived but not chosen.
    arrived: Vec<(bool, usize)>,
    /// The current TCP and UDP targets, then those of `arrived`.
    targets: Vec<Target>,
    violated: bool,
}

impl fmt::Display for L4Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let positions: Vec<_> = self.targets.iter().map(|t| t.position).collect();
        write!(
            f,
            "config {} after {} publications, {} arrived, {} still to choose, positions {positions:?}",
            self.published,
            self.publications,
            self.connections,
            self.arrived.len()
        )
    }
}

fn target(config: &L4Config, l4: L4) -> &Arc<L4RouteTarget> {
    match l4 {
        L4::Tcp => &config.tcp_proxy[&PORT],
        L4::Udp => &config.udp_proxy[&PORT],
    }
}

/// The index of `item` in `known`, where it is added if it is new.
fn number<T>(known: &mut Vec<T>, item: T, same: impl Fn(&T, &T) -> bool) -> usize {
    let found = known.iter().position(|other| same(other, &item));
    found.unwrap_or_else(|| {
        known.push(item);
        known.len() - 1
    })
}

impl L4Harness {
    fn publish(&mut self, index: usize) -> Result<(), Inconclusive> {
        self.published = index;
        let published = self.configs[index];
        for (slot, l4) in [L4::Tcp, L4::Udp].into_iter().enumerate() {
            let route = published.route(l4);
            let current = self.rotations.get(self.current[slot]);
            if current.is_none_or(|rotation| rotation.route != route) {
                self.current[slot] = self.rotations.len();
                self.rotations.push(Rotation { route, position: 0 });
            }
        }
        apply_config(published.compiled(), &self.state).map_err(Inconclusive)
    }

    fn arrive(&mut self, l4: L4) {
        self.connections += 1;
        self.arrived.push(Arrived {
            l4,
            published: self.published,
            config: self.state.l4_config.load_full(),
            rotation: self.current[l4 as usize],
        });
    }

    fn choose(&mut self, index: usize) -> Result<(), String> {
        let arrived = self.arrived.remove(index);
        let rotation = &mut self.rotations[arrived.rotation];
        let backend = rotation.route.at(rotation.position);
        rotation.position += u64::from(backend.is_some());
        let groups = self.configs[arrived.published].groups;
        let expected = backend.filter(|ns| groups.contains(ns)).map(endpoint);

        let target = target(&arrived.config, arrived.l4);
        let chosen = select_upstream(&arrived.config, &self.state.lbs, target, "L4", PORT);
        let found = chosen.ok().map(|(_, addr)| addr);
        if found != expected.map(|addr| addr.to_string()) {
            return Err(format!("chose {found:?} instead of {expected:?}"));
        }
        if target.position() != rotation.position {
            return Err(format!(
                "left position {} instead of {}",
                target.position(),
                rotation.position
            ));
        }
        Ok(())
    }
}

impl World for L4Selecting {
    type Harness = L4Harness;
    type Key = L4Key;
    type Step = L4Step;
    type Effects = Effects;

    fn inherit_fault() -> impl Fn() + Sync {
        super::Mutation::inherit()
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn bounds(&self) -> String {
        format!(
            "configs={} publications={} connections={}",
            self.configs.len(),
            self.publications,
            self.connections
        )
    }

    fn start(&self) -> Result<L4Harness, Inconclusive> {
        let mut harness = L4Harness {
            configs: self.configs.clone(),
            state: state(),
            published: 0,
            publications: 0,
            connections: 0,
            rotations: Vec::new(),
            current: [usize::MAX; 2],
            arrived: Vec::new(),
            violated: false,
        };
        harness.publish(0)?;
        Ok(harness)
    }

    fn key(harness: &L4Harness) -> L4Key {
        let config = harness.state.l4_config.load_full();
        let current = [L4::Tcp, L4::Udp].map(|l4| (&config, l4, harness.current[l4 as usize]));
        let arrived = harness.arrived.iter();
        let held = arrived.map(|a| (&a.config, a.l4, a.rotation));
        let (mut allocations, mut rotations) = (Vec::new(), Vec::new());
        let targets = current.into_iter().chain(held).map(|(config, l4, n)| {
            let target = target(config, l4);
            Target {
                allocation: number(&mut allocations, target, |a, b| Arc::ptr_eq(a, b)),
                position: target.position(),
                rotation: number(&mut rotations, n, |a, b| a == b),
                expected_position: harness.rotations[n].position,
            }
        });
        L4Key {
            published: harness.published,
            publications: harness.publications,
            connections: harness.connections,
            targets: targets.collect(),
            arrived: harness
                .arrived
                .iter()
                .map(|a| (a.l4 == L4::Udp, a.published))
                .collect(),
            violated: harness.violated,
        }
    }

    fn apply(harness: &mut L4Harness, step: &L4Step) -> Result<Effects, Inconclusive> {
        let mut effects = Effects::default();
        match *step {
            L4Step::Publish(index) => {
                harness.publications += 1;
                harness.publish(index)?;
            }
            L4Step::Tcp => harness.arrive(L4::Tcp),
            L4Step::Udp => harness.arrive(L4::Udp),
            L4Step::Choose(index) => {
                if let Err(violation) = harness.choose(index) {
                    effects.violate(violation);
                    harness.violated = true;
                }
            }
        }
        Ok(effects)
    }

    fn enabled(&self, _prefix: &[L4Step], key: &L4Key) -> Result<Vec<L4Step>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let publications = (0..self.configs.len())
            .filter(|_| key.publications < self.publications)
            .map(L4Step::Publish);
        let arrivals = [L4Step::Tcp, L4Step::Udp]
            .into_iter()
            .filter(|_| key.connections < self.connections);
        let choices = (0..key.arrived.len()).map(L4Step::Choose);
        Ok(publications.chain(arrivals).chain(choices).collect())
    }

    fn is_system(step: &L4Step) -> bool {
        matches!(step, L4Step::Choose(_))
    }

    fn is_timer(_step: &L4Step) -> bool {
        false
    }

    fn is_good(key: &L4Key) -> bool {
        key.arrived.is_empty()
    }
}
