//! The exhaustive search shared by the dataplane's worlds.
//!
//! A state is identified by its key and reproduced by replaying its events
//! against a fresh harness, so no production type has to be cloneable. Every
//! replay is compared with the key it should reach.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::{self, Debug, Display};
use std::hash::Hash;

use crate::{CheckEdge, CheckGraph, CheckNode, EdgeRef};

/// The search ended without covering its declared bounds.
#[derive(Debug)]
pub struct Inconclusive(pub String);

impl Display for Inconclusive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "INCONCLUSIVE: {}", self.0)
    }
}

/// A named scenario: production code in a harness, and the events it may see.
pub trait World {
    type Harness;
    type Key: Clone + Debug + Display + Eq + Hash;
    type Step: Clone + Debug + Display + PartialEq;
    /// What a step was seen to do.
    type Effects: Clone + Debug + PartialEq;

    fn name(&self) -> &'static str;
    /// A search that needs more states is inconclusive.
    fn max_states(&self) -> usize;
    /// The search bounds, for the report.
    fn bounds(&self) -> String;
    fn start(&self) -> Result<Self::Harness, Inconclusive>;
    fn key(harness: &Self::Harness) -> Self::Key;
    fn apply(harness: &mut Self::Harness, step: &Self::Step)
    -> Result<Self::Effects, Inconclusive>;
    /// Every event enabled in the state `key`, which `prefix` reaches.
    fn enabled(
        &self,
        prefix: &[Self::Step],
        key: &Self::Key,
    ) -> Result<Vec<Self::Step>, Inconclusive>;
    /// Whether the event still happens once the environment stops.
    fn is_system(step: &Self::Step) -> bool;
    fn is_timer(step: &Self::Step) -> bool;
    /// Whether the dataplane may stay in this state for ever.
    fn is_good(key: &Self::Key) -> bool;
}

/// A fresh harness taken through `steps`, which must end in `expected`.
pub fn replay<W: World>(
    world: &W,
    steps: &[W::Step],
    expected: &W::Key,
) -> Result<W::Harness, Inconclusive> {
    let mut harness = world.start()?;
    for step in steps {
        W::apply(&mut harness, step)?;
    }
    let observed = W::key(&harness);
    if observed != *expected {
        return Err(Inconclusive(format!(
            "divergent replay of {steps:?}: expected {expected:?}, observed {observed:?}"
        )));
    }
    Ok(harness)
}

pub struct Transition<W: World> {
    pub step: W::Step,
    pub effects: W::Effects,
    pub to: W::Key,
}

/// Run every event enabled in the state that `prefix` reaches.
pub fn successors<W: World>(
    world: &W,
    prefix: &[W::Step],
    key: &W::Key,
) -> Result<Vec<Transition<W>>, Inconclusive> {
    let run = |step: W::Step| {
        let mut harness = replay(world, prefix, key)?;
        let effects = W::apply(&mut harness, &step)?;
        let to = W::key(&harness);
        Ok(Transition { step, effects, to })
    };
    world.enabled(prefix, key)?.into_iter().map(run).collect()
}

/// The complete reachable graph. Node `n` is in the state `keys[n]`, and
/// `steps[n][i]` is the event of its edge `i`.
pub struct Exploration<W: World> {
    pub graph: CheckGraph<W::Effects>,
    pub keys: Vec<W::Key>,
    pub steps: Vec<Vec<W::Step>>,
}

impl<W: World> Exploration<W> {
    pub fn edge_count(&self) -> usize {
        self.steps.iter().map(Vec::len).sum()
    }

    /// Every edge, with its source and target.
    pub fn edges(&self) -> impl Iterator<Item = (&W::Key, &W::Step, &W::Effects, &W::Key)> {
        self.graph
            .nodes
            .iter()
            .enumerate()
            .flat_map(move |(n, node)| {
                node.edges
                    .iter()
                    .zip(&self.steps[n])
                    .map(move |(e, step)| (&self.keys[n], step, &e.effect, &self.keys[e.to]))
            })
    }

    pub fn steps_of(&self, edges: &[EdgeRef]) -> Vec<W::Step> {
        edges
            .iter()
            .map(|&(node, index)| self.steps[node][index].clone())
            .collect()
    }
}

/// Breadth-first search of the whole scenario, without reductions. Effects are
/// recorded on every edge, including those that lead to a known state.
pub fn explore<W: World>(world: &W) -> Result<Exploration<W>, Inconclusive> {
    let initial = W::key(&world.start()?);
    let mut ids = HashMap::from([(initial.clone(), 0)]);
    let mut out = Exploration {
        graph: CheckGraph { nodes: Vec::new() },
        keys: vec![initial],
        steps: Vec::new(),
    };
    let mut prefixes: Vec<Vec<W::Step>> = vec![Vec::new()];
    let mut current = 0;
    while current < out.keys.len() {
        // Each node is expanded once, so its prefix is not needed again.
        let prefix = std::mem::take(&mut prefixes[current]);
        let mut node = CheckNode::default();
        let mut steps = Vec::new();
        for Transition { step, effects, to } in successors(world, &prefix, &out.keys[current])? {
            let next = out.keys.len();
            let to = match ids.entry(to) {
                Entry::Occupied(known) => *known.get(),
                Entry::Vacant(new) => {
                    if next >= world.max_states() {
                        return Err(Inconclusive(format!(
                            "{} needs more than {} states",
                            world.name(),
                            world.max_states()
                        )));
                    }
                    out.keys.push(new.key().clone());
                    prefixes.push(prefix.iter().chain([&step]).cloned().collect());
                    *new.insert(next)
                }
            };
            node.edges.push(CheckEdge {
                is_system: W::is_system(&step),
                is_timer: W::is_timer(&step),
                effect: effects,
                label: step.to_string(),
                to,
            });
            steps.push(step);
        }
        out.graph.nodes.push(node);
        out.steps.push(steps);
        current += 1;
    }
    Ok(out)
}

/// States with equal keys must behave alike, whatever events led to them: walk
/// the unmerged tree and compare every visit of a key with the first one.
pub fn assert_equal_futures<W: World>(world: &W, depth: usize) {
    type Future<W> = Vec<(<W as World>::Step, <W as World>::Effects, <W as World>::Key)>;
    let mut futures: HashMap<W::Key, Future<W>> = HashMap::new();
    let mut revisits = 0;
    let initial = world.start().unwrap_or_else(|e| panic!("{e}"));
    let mut open = vec![(Vec::new(), W::key(&initial))];
    while let Some((prefix, key)) = open.pop() {
        let future: Future<W> = successors(world, &prefix, &key)
            .unwrap_or_else(|e| panic!("{e}"))
            .into_iter()
            .map(|Transition { step, effects, to }| (step, effects, to))
            .collect();
        if prefix.len() < depth {
            open.extend(future.iter().map(|(step, _, to)| {
                let next = prefix.iter().chain([step]).cloned().collect();
                (next, to.clone())
            }));
        }
        if let Some(known) = futures.get(&key) {
            assert_eq!(*known, future, "after {prefix:?}");
            revisits += 1;
        } else {
            futures.insert(key, future);
        }
    }
    println!(
        "{} unmerged to depth {depth}: {} keys, {revisits} revisits",
        world.name(),
        futures.len()
    );
    assert!(revisits > futures.len());
}
