use std::collections::{HashMap, VecDeque};

use super::api_server::ObjKey;
use super::scheduler::{Harness, Sim, Step};

pub(crate) const MAX_STATES: usize = 12_000_000;

/// How many user actions a run explores. `MODEL_BUDGET` deepens it; each
/// extra action multiplies the state space by about a thousand.
pub(crate) fn budget(default: u8) -> u8 {
    std::env::var("MODEL_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[derive(Clone, Debug)]
pub(crate) struct Edge {
    pub(crate) step: Step,
    pub(crate) to: usize,
    pub(crate) writes: Vec<(ObjKey, Option<String>)>,
    pub(crate) mutated_server: bool,
}

#[derive(Default)]
pub(crate) struct GraphNode {
    pub(crate) edges: Vec<Edge>,
    pub(crate) parent: Option<(usize, Step)>,
}

pub(crate) struct Graph {
    pub(crate) nodes: Vec<GraphNode>,
    pub(crate) edges: usize,
    pub(crate) invariant_violation: Option<(usize, String)>,
}

pub(crate) enum ExploreResult {
    Complete(Graph),
    CapHit {
        states: usize,
        edges: usize,
        max_states: usize,
    },
}

pub(crate) fn path_to(nodes: &[GraphNode], mut id: usize) -> Vec<Step> {
    let mut path = Vec::new();
    while let Some((parent, step)) = &nodes[id].parent {
        path.push(step.clone());
        id = *parent;
    }
    path.reverse();
    path
}

pub(crate) fn replay(root: &Sim, nodes: &[GraphNode], id: usize, h: &Harness) -> Sim {
    let mut sim = root.fork();
    for step in path_to(nodes, id) {
        sim.apply(&step, h);
    }
    sim
}

pub(crate) type StateInvariant<'a> = &'a dyn Fn(&Sim) -> Result<(), String>;

/// Explore the reachable state graph from `initial` using explicit-stack DFS,
/// returning either the complete transition graph (with BFS shortest-path
/// parent links) or [`ExploreResult::CapHit`] if `max_states` is reached.
pub(crate) fn explore(
    initial: Sim,
    h: &Harness,
    max_states: usize,
    state_invariant: Option<StateInvariant<'_>>,
) -> ExploreResult {
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let mut nodes: Vec<GraphNode> = vec![GraphNode::default()];
    let mut edges = 0usize;
    let mut invariant_violation: Option<(usize, String)> = None;

    if let Some(inv) = state_invariant
        && let Err(msg) = inv(&initial)
    {
        invariant_violation = Some((0, msg));
    }

    ids.insert(initial.digest(), 0);
    let mut stack: Vec<(usize, Sim)> = vec![(0, initial)];

    while let Some((id, sim)) = stack.pop() {
        for step in sim.enabled() {
            let rv_before = sim.cluster.rv;
            let mut next = sim.fork();
            next.apply(&step, h);
            let writes = std::mem::take(&mut next.cluster.last_writes);
            let mutated_server = next.cluster.rv != rv_before;
            let digest = next.digest();
            edges += 1;
            let next_id = match ids.get(&digest) {
                Some(&known) => known,
                None => {
                    let new_id = nodes.len();
                    if new_id >= max_states {
                        return ExploreResult::CapHit {
                            states: nodes.len(),
                            edges,
                            max_states,
                        };
                    }
                    if new_id.is_multiple_of(500_000) {
                        eprintln!("... {new_id} states so far");
                    }
                    if invariant_violation.is_none()
                        && let Some(inv) = state_invariant
                        && let Err(msg) = inv(&next)
                    {
                        invariant_violation = Some((new_id, msg));
                    }
                    ids.insert(digest, new_id);
                    nodes.push(GraphNode::default());
                    stack.push((new_id, next));
                    new_id
                }
            };
            nodes[id].edges.push(Edge {
                step,
                to: next_id,
                writes,
                mutated_server,
            });
        }
    }

    // Shortest paths, for counterexamples a person can read.
    let mut seen = vec![false; nodes.len()];
    seen[0] = true;
    let mut queue = VecDeque::from([0usize]);
    while let Some(id) = queue.pop_front() {
        for edge_idx in 0..nodes[id].edges.len() {
            let to = nodes[id].edges[edge_idx].to;
            if !seen[to] {
                seen[to] = true;
                let step = nodes[id].edges[edge_idx].step.clone();
                nodes[to].parent = Some((id, step));
                queue.push_back(to);
            }
        }
    }

    ExploreResult::Complete(Graph {
        nodes,
        edges,
        invariant_violation,
    })
}
