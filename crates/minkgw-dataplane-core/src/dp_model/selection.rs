//! The selection world: requests that draw their backend and their mirrors from
//! one script, through the production planner and mirror selection (MIP-0004
//! §4.4).
//!
//! Requests to routes with auth wait for their answer, while others go on
//! drawing. After each event the harness compares what was drawn and chosen
//! with its own account, which lists the rotation of a route in full.

use std::fmt;
use std::sync::Arc;

use hashbrown::HashMap;
use http::HeaderMap;

use super::explore::{Inconclusive, World};
use super::world::Effects;
use crate::choice::{Drawn, Script};
use crate::ext_authz::ExternalAuthFilter;
use crate::mirror::{Mirror, select_mirrors_with_choices};
use crate::plan::{Forward, Plan, RequestFacts, plan_request_with_choices};
use crate::pool::Pool;
use crate::router::test_support::{path_route, weighted_backends};
use crate::router::{HostRoutes, ListenerBucket, MirrorTarget, ProxySnapshot};
use crate::types::PathMatchType;

/// The backend that a route names besides its weighted ones.
const ORDINARY: &str = "ordinary";
const ROLLS: [f64; 4] = [0.25, 0.5, 0.75, 0.0];

/// One route. Its weighted backends are called `svc-0`, `svc-1` and so on.
#[derive(Clone, Debug)]
pub(super) struct Rule {
    pub(super) weights: &'static [u32],
    /// The sampled fraction of each mirror, `mirror-0`, `mirror-1` and so on.
    pub(super) mirrors: &'static [(u32, u32)],
    pub(super) authorized: bool,
}

impl Rule {
    /// The backend at `position`, or None if no backend may get traffic.
    fn backend_at(&self, position: u64) -> Option<String> {
        if self.weights.is_empty() {
            return Some(ORDINARY.into());
        }
        let rotation: Vec<usize> = (0..self.weights.len())
            .flat_map(|n| std::iter::repeat_n(n, self.weights[n] as usize))
            .collect();
        let at = position.checked_rem(rotation.len() as u64)?;
        Some(format!("svc-{}", rotation[at as usize]))
    }

    fn draws_position(&self) -> bool {
        self.weights.iter().any(|weight| *weight > 0)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Selecting {
    pub(super) name: &'static str,
    pub(super) rules: Vec<Rule>,
    pub(super) requests: usize,
    pub(super) first_position: u64,
    pub(super) max_states: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum SelectionStep {
    /// A request for this route arrives.
    Request(usize),
    /// Auth allows this one of the waiting requests.
    Allow(usize),
    Deny(usize),
}

impl fmt::Display for SelectionStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A request that waits for auth: its route and its backend, if it has one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Waiting {
    rule: usize,
    backend: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct SelectionKey {
    arrived: usize,
    drawn: Drawn,
    waiting: Vec<Waiting>,
    violated: bool,
}

impl fmt::Display for SelectionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} requests drew {} positions and {} rolls, waiting for auth: {:?}",
            self.arrived, self.drawn.positions, self.drawn.rolls, self.waiting
        )
    }
}

pub(super) struct SelectionHarness {
    rules: Vec<Rule>,
    snapshot: ProxySnapshot,
    script: Script,
    arrived: usize,
    waiting: Vec<(usize, Plan)>,
    violated: bool,
}

/// What a step should draw and what it should lead to.
#[derive(Debug, PartialEq)]
struct Account {
    drawn: Drawn,
    /// The backend that gets the request, or None if it is answered with 500.
    backend: Option<String>,
    mirrors: Vec<String>,
}

fn names(mirrors: &[Mirror]) -> Vec<String> {
    mirrors.iter().map(|m| m.service.to_string()).collect()
}

/// The backend of a plan, or None for the answer to a route without one.
fn backend_of(plan: &Plan) -> Result<Option<String>, String> {
    match plan {
        Plan::Forward(forward) => Ok(Some(forward.service_name.to_string())),
        Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } if reply.status == 500 => {
            Ok(None)
        }
        Plan::Respond(reply) | Plan::PostAuthRespond { reply, .. } => {
            Err(format!("answered with {}", reply.status))
        }
    }
}

impl SelectionHarness {
    fn new(scenario: &Selecting) -> Self {
        let rules = scenario.rules.iter().enumerate().map(|(n, rule)| {
            let mut route = path_route(&format!("/{n}"), PathMatchType::Exact);
            route.service_name = Arc::from(ORDINARY);
            route.weighted_backends = weighted_backends(rule.weights);
            route.total_weight = rule.weights.iter().sum();
            let targets = rule.mirrors.iter().enumerate();
            route.mirror_backends = targets
                .map(|(m, &(numerator, denominator))| MirrorTarget {
                    service_namespace: Arc::from(""),
                    service_name: Arc::from(format!("mirror-{m}")),
                    port: 8080,
                    numerator,
                    denominator,
                })
                .collect();
            if rule.authorized {
                let filter = ExternalAuthFilter::from_proto(&Default::default());
                route.external_auth_filters = Arc::new(vec![filter]);
            }
            route
        });
        let routes = HostRoutes {
            exact_map: HashMap::new(),
            rules: rules.collect(),
            catch_all: None,
        };
        let most_mirrors = scenario.most_mirrors();
        let mut snapshot = ProxySnapshot {
            any_port_listeners: vec![ListenerBucket {
                listener_hostname: Arc::from(""),
                exact: HashMap::from([("h".to_string(), routes)]),
                domain_wildcards: HashMap::new(),
                catch_all: None,
                external_auth_filters: Arc::default(),
            }],
            ..ProxySnapshot::default()
        };
        for m in 0..most_mirrors {
            let pool = Arc::new(Pool::new([([10, 0, 0, 1], 8080).into()]));
            let key = (Arc::from(format!("mirror-{m}")), 8080);
            snapshot.lbs.insert(key, pool);
        }
        // One step more than needed, so that a faulty one can draw too much.
        let steps = scenario.requests + 1;
        let positions = (scenario.first_position..).take(steps);
        let rolls = ROLLS.into_iter().cycle().take(steps * (most_mirrors + 1));
        Self {
            rules: scenario.rules.clone(),
            snapshot,
            script: Script {
                positions: positions.collect(),
                rolls: rolls.collect(),
                drawn: Drawn::default(),
            },
            arrived: 0,
            waiting: Vec::new(),
            violated: false,
        }
    }

    fn plan(&mut self, rule: usize) -> Plan {
        let path = format!("/{rule}");
        let headers = HeaderMap::new();
        let facts = RequestFacts {
            host: "h",
            path: &path,
            path_and_query: &path,
            query: None,
            method: "GET",
            headers: &headers,
            local_port: 80,
            socket_is_tls: false,
            sni: None,
            peer_ip: None,
        };
        let bucket = self.snapshot.any_port_listeners.first();
        let metrics = crate::metrics::shared_metrics();
        plan_request_with_choices(&self.snapshot, bucket, facts, metrics, &mut self.script)
    }

    /// Select the mirrors that waited for auth, as the adapter does.
    fn deferred_mirrors(&mut self, forward: &Forward) -> Vec<Mirror> {
        select_mirrors_with_choices(
            &forward.deferred_mirrors,
            "GET",
            "/",
            "h",
            &HeaderMap::new(),
            &self.snapshot,
            crate::metrics::shared_metrics(),
            &mut self.script,
        )
    }

    /// The mirrors that `rule` gets with the next rolls, which `drawn` counts.
    fn sampled(&self, rule: &Rule, drawn: &mut Drawn) -> Vec<String> {
        let mut mirrors = Vec::new();
        for (m, &(numerator, denominator)) in rule.mirrors.iter().enumerate() {
            let partial = 0 < numerator && numerator < denominator;
            let share = f64::from(numerator) / f64::from(denominator);
            let selected = if partial {
                drawn.rolls += 1;
                self.script.rolls[drawn.rolls - 1] < share
            } else {
                // No denominator means that the fraction is not set: all requests.
                numerator > 0 || denominator == 0
            };
            if selected {
                mirrors.push(format!("mirror-{m}"));
            }
        }
        mirrors
    }

    fn arrive(&mut self, index: usize) -> Result<(), String> {
        let rule = self.rules[index].clone();
        let mut drawn = self.script.drawn;
        let backend = rule.backend_at(self.script.positions[drawn.positions]);
        drawn.positions += usize::from(rule.draws_position());
        let mirrors = if backend.is_some() && !rule.authorized {
            self.sampled(&rule, &mut drawn)
        } else {
            Vec::new()
        };
        let expected = Account {
            drawn,
            backend,
            mirrors,
        };

        self.arrived += 1;
        let plan = self.plan(index);
        let waits = match &plan {
            Plan::Respond(_) => false,
            Plan::PostAuthRespond { .. } => true,
            Plan::Forward(forward) => !forward.external_auth_filters.is_empty(),
        };
        let found = backend_of(&plan).map(|backend| Account {
            drawn: self.script.drawn,
            backend,
            mirrors: match &plan {
                Plan::Forward(forward) => names(&forward.mirrors),
                _ => Vec::new(),
            },
        });
        if waits {
            self.waiting.push((index, plan));
        }
        if waits != rule.authorized {
            return Err("answered without auth".into());
        }
        compare(expected, found)
    }

    fn allow(&mut self, waiting: usize) -> Result<(), String> {
        let (index, plan) = self.waiting.remove(waiting);
        let rule = self.rules[index].clone();
        let mut drawn = self.script.drawn;
        let backend = backend_of(&plan)?;
        let mirrors = match &backend {
            Some(_) => self.sampled(&rule, &mut drawn),
            None => Vec::new(),
        };
        let expected = Account {
            drawn,
            backend: backend.clone(),
            mirrors,
        };
        let mirrors = match &plan {
            Plan::Forward(forward) => names(&self.deferred_mirrors(forward)),
            _ => Vec::new(),
        };
        let drawn = self.script.drawn;
        compare(
            expected,
            Ok(Account {
                drawn,
                backend,
                mirrors,
            }),
        )
    }
}

fn compare(expected: Account, found: Result<Account, String>) -> Result<(), String> {
    let found = found?;
    if found == expected {
        Ok(())
    } else {
        Err(format!("{found:?} instead of {expected:?}"))
    }
}

impl Selecting {
    fn most_mirrors(&self) -> usize {
        let counts = self.rules.iter().map(|rule| rule.mirrors.len());
        counts.max().unwrap_or(0)
    }
}

impl World for Selecting {
    type Harness = SelectionHarness;
    type Key = SelectionKey;
    type Step = SelectionStep;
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
            "routes={} requests={} first_position={}",
            self.rules.len(),
            self.requests,
            self.first_position
        )
    }

    fn start(&self) -> Result<SelectionHarness, Inconclusive> {
        Ok(SelectionHarness::new(self))
    }

    fn key(harness: &SelectionHarness) -> SelectionKey {
        SelectionKey {
            arrived: harness.arrived,
            drawn: harness.script.drawn,
            waiting: harness
                .waiting
                .iter()
                .map(|(rule, plan)| Waiting {
                    rule: *rule,
                    backend: backend_of(plan).unwrap_or_default(),
                })
                .collect(),
            violated: harness.violated,
        }
    }

    fn apply(
        harness: &mut SelectionHarness,
        step: &SelectionStep,
    ) -> Result<Effects, Inconclusive> {
        let checked = match *step {
            SelectionStep::Request(rule) => harness.arrive(rule),
            SelectionStep::Allow(waiting) => harness.allow(waiting),
            SelectionStep::Deny(waiting) => {
                harness.waiting.remove(waiting);
                Ok(())
            }
        };
        let mut effects = Effects::default();
        if let Err(violation) = checked {
            effects.violate(violation);
            harness.violated = true;
        }
        Ok(effects)
    }

    fn enabled(
        &self,
        _prefix: &[SelectionStep],
        key: &SelectionKey,
    ) -> Result<Vec<SelectionStep>, Inconclusive> {
        if key.violated {
            return Ok(Vec::new());
        }
        let arrivals = (0..self.rules.len())
            .filter(|_| key.arrived < self.requests)
            .map(SelectionStep::Request);
        let answers =
            (0..key.waiting.len()).flat_map(|n| [SelectionStep::Allow(n), SelectionStep::Deny(n)]);
        Ok(arrivals.chain(answers).collect())
    }

    /// Every check is answered or times out, which denies the request.
    fn is_system(step: &SelectionStep) -> bool {
        !matches!(step, SelectionStep::Request(_))
    }

    fn is_timer(_step: &SelectionStep) -> bool {
        false
    }

    fn is_good(key: &SelectionKey) -> bool {
        key.waiting.is_empty()
    }
}
