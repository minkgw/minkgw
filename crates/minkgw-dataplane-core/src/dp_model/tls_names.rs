//! The TLS name world: HTTPS and TLS listeners share a port while they come and
//! go, and clients ask for names (MIP-0004 §4.6).
//!
//! The production [`apply_config`] installs each config on top of the one
//! before. Who must get a name stands in a table of the scenario, so that the
//! harness does not repeat how production compares hostnames.

use std::collections::BTreeSet;
use std::fmt;

use minkgw_types::{CompiledConfig, Listener, TlsPassthroughRoute};

use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::config_receiver::{ProxyState, apply_config};
use crate::l4_proxy::selection_tests::{config, state};
use crate::l4_proxy::{L4Config, MuxDecision, sni_mux_decision_for_port};

const PORT: u16 = 443;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Https,
    /// A TLS listener. If it has a route, the route has these hostnames and a
    /// backend in a namespace of its own.
    Tls(&'static [&'static str]),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Listening {
    pub(super) name: &'static str,
    pub(super) kind: Kind,
    pub(super) port: u16,
    pub(super) hostname: &'static str,
}

/// A name, and the listeners of the port that may get it, the first one first.
#[derive(Clone, Copy, Debug)]
pub(super) struct Asked {
    pub(super) name: &'static str,
    pub(super) order: &'static [&'static str],
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Naming {
    pub(super) name: &'static str,
    pub(super) listeners: &'static [Listening],
    pub(super) names: &'static [Asked],
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum NameStep {
    /// Publish a config with one listener more or less.
    Toggle(&'static str),
    /// A client asks for this name.
    Ask(&'static str),
}

impl fmt::Display for NameStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

pub(super) struct NameHarness {
    scenario: Naming,
    state: ProxyState,
    present: BTreeSet<&'static str>,
    violated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct NameKey {
    present: BTreeSet<&'static str>,
    /// What production knows of the listeners.
    installed: BTreeSet<(u16, String, usize)>,
    violated: bool,
}

impl fmt::Display for NameKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "listeners {:?}", self.present)
    }
}

impl Listening {
    fn listener(&self) -> Listener {
        let protocol = match self.kind {
            Kind::Https => "HTTPS",
            Kind::Tls(_) => "TLS",
        };
        Listener {
            name: self.name.into(),
            port: self.port.into(),
            protocol: protocol.into(),
            hostname: self.hostname.into(),
            ..Default::default()
        }
    }

    fn route(&self) -> Option<TlsPassthroughRoute> {
        let hostnames: Vec<_> = match self.kind {
            Kind::Https | Kind::Tls([]) => return None,
            Kind::Tls(hostnames) => hostnames.iter().map(|h| h.to_string()).collect(),
        };
        Some(TlsPassthroughRoute {
            sni_hostnames: hostnames.clone(),
            route_hostnames: hostnames,
            backend_namespace: self.name.into(),
            backend_service: "web".into(),
            backend_port: 443,
            listener_name: self.name.into(),
            listener_hostname: self.hostname.into(),
            tls_mode: "Passthrough".into(),
            listener_port: self.port.into(),
            ..Default::default()
        })
    }
}

impl NameHarness {
    fn present(&self) -> impl Iterator<Item = &'static Listening> {
        let listeners = self.scenario.listeners.iter();
        listeners.filter(|listening| self.present.contains(listening.name))
    }

    fn compiled(&self) -> CompiledConfig {
        CompiledConfig {
            listeners: self.present().map(Listening::listener).collect(),
            tls_passthrough_routes: self.present().filter_map(Listening::route).collect(),
            ..config(None, None, Vec::new())
        }
    }

    /// The listener that must get `name`.
    fn owner(&self, name: &str) -> Option<&'static Listening> {
        let asked = self
            .scenario
            .names
            .iter()
            .find(|asked| asked.name == name)?;
        let mut order = asked.order.iter();
        order.find_map(|first| self.present().find(|listening| listening.name == *first))
    }

    fn ask(&self, name: &str) -> Result<(), String> {
        let owner = self.owner(name);
        let expected = match owner.map(|owner| (owner.name, owner.kind)) {
            None | Some((_, Kind::Https)) => "the HTTP stack".to_string(),
            Some((_, Kind::Tls([]))) => "nobody".to_string(),
            Some((owner, Kind::Tls(_))) => format!("the backend of {owner}"),
        };
        let config = self.state.l4_config.load();
        let found = match sni_mux_decision_for_port(&config, Some(name), PORT) {
            MuxDecision::Terminate => "the HTTP stack".to_string(),
            MuxDecision::Passthrough { namespace, .. } => format!("the backend of {namespace}"),
            MuxDecision::Reject => "nobody".to_string(),
            other @ MuxDecision::TlsTerminate { .. } => format!("{other:?}"),
        };
        if found == expected {
            Ok(())
        } else {
            Err(format!("{found} got {name} instead of {expected}"))
        }
    }
}

fn installed(config: &L4Config) -> BTreeSet<(u16, String, usize)> {
    let tls = config.tls_listeners.iter();
    let tls = tls.map(|l| {
        (
            l.listener_port,
            format!("TLS {}", l.hostname),
            l.routes.len(),
        )
    });
    let https = config.https_hostnames.iter().flat_map(|(port, hostnames)| {
        let hostnames = hostnames.iter();
        hostnames.map(|hostname| (*port, format!("HTTPS {hostname}"), 0))
    });
    tls.chain(https).collect()
}

impl World for Naming {
    type Harness = NameHarness;
    type Key = NameKey;
    type Step = NameStep;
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
            "listeners={} names={}",
            self.listeners.len(),
            self.names.len()
        )
    }

    fn start(&self) -> Result<NameHarness, Inconclusive> {
        Ok(NameHarness {
            scenario: *self,
            state: state(),
            present: BTreeSet::new(),
            violated: false,
        })
    }

    fn key(harness: &NameHarness) -> NameKey {
        NameKey {
            present: harness.present.clone(),
            installed: installed(&harness.state.l4_config.load()),
            violated: harness.violated,
        }
    }

    fn apply(harness: &mut NameHarness, step: &NameStep) -> Result<Effects, Inconclusive> {
        let mut effects = Effects::default();
        match *step {
            NameStep::Toggle(name) => {
                if !harness.present.remove(name) {
                    harness.present.insert(name);
                }
                apply_config(harness.compiled(), &harness.state).map_err(Inconclusive)?;
            }
            NameStep::Ask(name) => {
                if let Err(violation) = harness.ask(name) {
                    effects.violate(violation);
                    harness.violated = true;
                }
            }
        }
        Ok(effects)
    }

    fn enabled(&self, _prefix: &[NameStep], key: &NameKey) -> Result<Vec<NameStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let listeners = self.listeners.iter();
        let toggles = listeners.map(|listening| NameStep::Toggle(listening.name));
        let names = self.names.iter().map(|asked| NameStep::Ask(asked.name));
        Ok(toggles.chain(names).collect())
    }

    fn is_system(_step: &NameStep) -> bool {
        false
    }

    fn is_timer(_step: &NameStep) -> bool {
        false
    }

    fn is_good(_key: &NameKey) -> bool {
        true
    }
}
