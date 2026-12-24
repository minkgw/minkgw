//! Graph routines shared by the bounded model checkers (MIP-0004 §3).
//!
//! A model checker explores its own state space, converts it to a
//! [`CheckGraph`] and draws its own verdict from the strongly connected
//! components, shortest paths and cycles computed here. Node 0 is the initial
//! state.
//!
//! Paths and cycles are returned as [`EdgeRef`]s, never as labels: two edges
//! with the same label can stand for different steps, and only the index
//! identifies the one to replay.
//!
//! Test-only: crates take this as a dev-dependency, and coverage builds
//! compile it out.
#![cfg(not(coverage))]

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};

pub mod race;
pub mod search;

/// An edge, as `(source node, index into its outgoing edges)`.
pub type EdgeRef = (usize, usize);

/// One transition. `E` is what the model records about its effects.
#[derive(Clone, Debug)]
pub struct CheckEdge<E> {
    /// Taken by the system under test rather than by its environment.
    pub is_system: bool,
    pub is_timer: bool,
    pub effect: E,
    pub label: String,
    pub to: usize,
}

#[derive(Clone, Debug)]
pub struct CheckNode<E> {
    pub edges: Vec<CheckEdge<E>>,
    /// A reduced search pruned enabled steps here, so missing edges give no
    /// evidence that the state is at rest.
    pub sleep_blocked: bool,
}

impl<E> Default for CheckNode<E> {
    fn default() -> Self {
        Self {
            edges: Vec::new(),
            sleep_blocked: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CheckGraph<E> {
    pub nodes: Vec<CheckNode<E>>,
}

/// Breadth-first distances and parent edges from node 0.
#[derive(Clone, Debug)]
pub struct ShortestPaths {
    dist: Vec<usize>,
    parent: Vec<Option<EdgeRef>>,
}

impl ShortestPaths {
    /// Steps from node 0 to `node`, or `usize::MAX` if it is unreachable.
    pub fn distance(&self, node: usize) -> usize {
        self.dist[node]
    }

    /// The edges of a shortest path from node 0 to `node`, in order. Empty for
    /// node 0 and for an unreachable node.
    pub fn path_to(&self, node: usize) -> Vec<EdgeRef> {
        let mut path: Vec<EdgeRef> =
            std::iter::successors(self.parent[node], |&(from, _)| self.parent[from]).collect();
        path.reverse();
        path
    }

    /// The member closest to node 0; the first one listed wins a tie.
    pub fn closest(&self, members: &[usize]) -> Option<usize> {
        members.iter().copied().min_by_key(|&m| self.dist[m])
    }
}

/// Strongly connected components of the subgraph of followed edges.
#[derive(Clone, Debug)]
pub struct Components {
    members: Vec<Vec<usize>>,
    component_of: Vec<usize>,
    cyclic: Vec<bool>,
    closed: Vec<bool>,
}

impl Components {
    /// Component IDs, successors before predecessors.
    pub fn ids(&self) -> std::ops::Range<usize> {
        0..self.members.len()
    }

    pub fn members(&self, component: usize) -> &[usize] {
        &self.members[component]
    }

    pub fn component_of(&self, node: usize) -> usize {
        self.component_of[node]
    }

    /// Whether followed edges can repeat for ever inside the component: it has
    /// several members, or one with a self-loop.
    pub fn is_cyclic(&self, component: usize) -> bool {
        self.cyclic[component]
    }

    /// Whether no followed edge leaves the component.
    pub fn is_closed(&self, component: usize) -> bool {
        self.closed[component]
    }
}

impl<E> CheckGraph<E> {
    pub fn edge(&self, (from, index): EdgeRef) -> &CheckEdge<E> {
        &self.nodes[from].edges[index]
    }

    pub fn labels(&self, edges: &[EdgeRef]) -> Vec<&str> {
        edges.iter().map(|&e| self.edge(e).label.as_str()).collect()
    }

    /// Shortest paths from node 0 over all edges, environment steps included.
    pub fn shortest_paths(&self) -> ShortestPaths {
        let n = self.nodes.len();
        let mut dist = vec![usize::MAX; n];
        let mut parent = vec![None; n];
        let mut queue = VecDeque::new();
        if n > 0 {
            dist[0] = 0;
            queue.push_back(0);
        }
        while let Some(v) = queue.pop_front() {
            for (index, e) in self.nodes[v].edges.iter().enumerate() {
                if dist[e.to] == usize::MAX {
                    dist[e.to] = dist[v] + 1;
                    parent[e.to] = Some((v, index));
                    queue.push_back(e.to);
                }
            }
        }
        ShortestPaths { dist, parent }
    }

    /// Components of the subgraph made of the edges that `follow` accepts.
    pub fn components(&self, follow: impl Fn(&CheckEdge<E>) -> bool) -> Components {
        let adj: Vec<Vec<usize>> = self
            .nodes
            .iter()
            .map(|node| {
                node.edges
                    .iter()
                    .filter(|e| follow(e))
                    .map(|e| e.to)
                    .collect()
            })
            .collect();
        let members = tarjan_sccs(&adj);
        let mut component_of = vec![0; adj.len()];
        for (c, nodes) in members.iter().enumerate() {
            for &m in nodes {
                component_of[m] = c;
            }
        }
        let cyclic = members
            .iter()
            .map(|nodes| nodes.len() > 1 || nodes.iter().any(|m| adj[*m].contains(m)))
            .collect();
        let closed = members
            .iter()
            .enumerate()
            .map(|(c, nodes)| {
                nodes
                    .iter()
                    .all(|&m| adj[m].iter().all(|&to| component_of[to] == c))
            })
            .collect();
        Components {
            members,
            component_of,
            cyclic,
            closed,
        }
    }

    /// Whether the search was pruned at any of `members`, so that a closed
    /// component made of them must not be counted as a resting place.
    pub fn any_sleep_blocked(&self, members: &[usize]) -> bool {
        members.iter().any(|&m| self.nodes[m].sleep_blocked)
    }

    /// The system edge closest to node 0 that stays inside `component` and
    /// whose effect `forbidden_at_rest` rejects. Ties go to the lowest node,
    /// then to its first such edge.
    pub fn forbidden_edge_at_rest(
        &self,
        components: &Components,
        component: usize,
        paths: &ShortestPaths,
        forbidden_at_rest: impl Fn(&E) -> bool,
    ) -> Option<EdgeRef> {
        components
            .members(component)
            .iter()
            .filter_map(|&m| {
                self.nodes[m]
                    .edges
                    .iter()
                    .position(|e| {
                        e.is_system
                            && components.component_of(e.to) == component
                            && forbidden_at_rest(&e.effect)
                    })
                    .map(|index| (m, index))
            })
            .min_by_key(|&(m, _)| (paths.distance(m), m))
    }

    /// A shortest non-empty cycle from `start` back to itself over followed
    /// edges between `members`.
    pub fn shortest_cycle(
        &self,
        start: usize,
        members: &[usize],
        follow: impl Fn(&CheckEdge<E>) -> bool,
    ) -> Option<Vec<EdgeRef>> {
        self.search(start, start, members, follow)
    }

    /// A shortest path over followed edges between `members`; empty if `from`
    /// is `to`, and `None` if either end is not a member.
    pub fn shortest_path_within(
        &self,
        from: usize,
        to: usize,
        members: &[usize],
        follow: impl Fn(&CheckEdge<E>) -> bool,
    ) -> Option<Vec<EdgeRef>> {
        if !members.contains(&from) || !members.contains(&to) {
            return None;
        }
        if from == to {
            return Some(Vec::new());
        }
        self.search(from, to, members, follow)
    }

    /// Breadth-first search for a non-empty walk from `start` to `goal`.
    fn search(
        &self,
        start: usize,
        goal: usize,
        members: &[usize],
        follow: impl Fn(&CheckEdge<E>) -> bool,
    ) -> Option<Vec<EdgeRef>> {
        let members: HashSet<usize> = members.iter().copied().collect();
        let mut parent: HashMap<usize, EdgeRef> = HashMap::new();
        let mut queue = VecDeque::from([start]);
        while let Some(v) = queue.pop_front() {
            for (index, e) in self.nodes[v].edges.iter().enumerate() {
                if !follow(e) || !members.contains(&e.to) {
                    continue;
                }
                if e.to == goal {
                    let mut edges = vec![(v, index)];
                    let mut cur = v;
                    while cur != start {
                        let edge = parent[&cur];
                        edges.push(edge);
                        cur = edge.0;
                    }
                    edges.reverse();
                    return Some(edges);
                }
                if e.to != start
                    && let Entry::Vacant(slot) = parent.entry(e.to)
                {
                    slot.insert((v, index));
                    queue.push_back(e.to);
                }
            }
        }
        None
    }
}

/// Iterative Tarjan SCCs on an adjacency list.
fn tarjan_sccs(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let (mut index, mut low) = (vec![usize::MAX; n], vec![0; n]);
    let mut on_stack = vec![false; n];
    let (mut stack, mut out, mut next) = (Vec::new(), Vec::new(), 0usize);
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work = vec![(root, 0usize)];
        while let Some(&mut (v, ref mut i)) = work.last_mut() {
            if *i == 0 {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if let Some(&w) = adj[v].get(*i) {
                *i += 1;
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    out.push(comp);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
