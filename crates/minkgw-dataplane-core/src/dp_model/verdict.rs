//! The dataplane's progress verdict (MIP-0004 §3.2).
//!
//! Once the environment stops, in whatever state, every continuation of system
//! steps must reach a good state and stay good. In a finite graph that fails
//! exactly when a bad state lies on a cycle of system steps or has no system
//! step at all. A cycle with an exit still fails, because it can repeat for
//! ever. A cycle of good states is legal, with or without an exit, as long as
//! it leaves the sockets alone.
//!
//! A tick must also bind every wanted socket that is free, so that recovery
//! happens on the first tick after a release (§2.3). A later tick may repair a
//! missed bind, so this is checked on every step.

use std::fmt;

use minkgw_model_check::{CheckEdge, CheckGraph, EdgeRef};

use super::world::{Effects, show};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// The last step of the path did something forbidden in any state.
    UnsafeStep,
    /// The path ends in a bad state on a cycle of system steps.
    BadCycle,
    /// The path ends in a bad state without a system step.
    BadTerminal,
    /// The first step of the cycle binds or aborts a socket.
    RestingEffect,
    /// The last step of the path left a free, wanted socket unbound.
    MissedBind,
}

/// A path from the initial state and, for the cyclic failures, a cycle of
/// system steps from its end back to itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Counterexample {
    pub(super) failure: Failure,
    pub(super) path: Vec<EdgeRef>,
    pub(super) cycle: Vec<EdgeRef>,
}

impl Counterexample {
    /// The state the path ends in.
    pub(super) fn node(&self, graph: &CheckGraph<Effects>) -> usize {
        self.path.last().map_or(0, |&e| graph.edge(e).to)
    }

    pub(super) fn describe<'a, S: fmt::Display>(
        &self,
        graph: &'a CheckGraph<Effects>,
        state: impl Fn(usize) -> S + 'a,
    ) -> String {
        let node = self.node(graph);
        let mut out = format!("COUNTEREXAMPLE {:?}: {}\n", self.failure, state(node));
        for (title, edges) in [("path", &self.path), ("cycle", &self.cycle)] {
            if edges.is_empty() {
                continue;
            }
            out.push_str(&format!("  {title}:\n"));
            for &e in edges {
                let edge = graph.edge(e);
                out.push_str(&format!("    {}", edge.label));
                for event in &edge.effect.receiver {
                    out.push_str(&format!(", {event:?}"));
                }
                if let Some(violation) = &edge.effect.violation {
                    out.push_str(&format!(" -- {violation}"));
                } else if !edge.effect.missed.is_empty() {
                    let missed = show(&edge.effect.missed);
                    out.push_str(&format!(" -- left free {missed} unbound"));
                } else if edge.effect.touches_sockets() {
                    out.push_str(&format!(" -- {:?}", edge.effect));
                }
                out.push('\n');
            }
        }
        out
    }
}

fn is_system(edge: &CheckEdge<Effects>) -> bool {
    edge.is_system
}

/// Check a complete graph, in which every node is reachable from node 0.
/// Reports the kinds in the order of [`Failure`], closest to node 0 first.
pub(super) fn check_progress(
    graph: &CheckGraph<Effects>,
    is_good: impl Fn(usize) -> bool,
) -> Result<(), Counterexample> {
    let nodes: Vec<usize> = (0..graph.nodes.len()).collect();
    assert!(
        !graph.any_sleep_blocked(&nodes),
        "INCONCLUSIVE: the search was pruned"
    );
    let paths = graph.shortest_paths();

    // Every edge counts, not only those that first reached a state.
    let first_step = |failure, matches: fn(&Effects) -> bool| {
        let find = |&n: &usize| {
            let index = graph.nodes[n]
                .edges
                .iter()
                .position(|e| matches(&e.effect))?;
            Some((n, index))
        };
        let step = nodes
            .iter()
            .filter_map(find)
            .min_by_key(|&(n, _)| paths.distance(n))?;
        let mut path = paths.path_to(step.0);
        path.push(step);
        Some(Counterexample {
            failure,
            path,
            cycle: Vec::new(),
        })
    };
    if let Some(found) = first_step(Failure::UnsafeStep, |e| e.violation.is_some()) {
        return Err(found);
    }

    let components = graph.components(is_system);
    let (mut bad_cyclic, mut bad_terminal) = (Vec::new(), Vec::new());
    for &n in nodes.iter().filter(|&&n| !is_good(n)) {
        if components.is_cyclic(components.component_of(n)) {
            bad_cyclic.push(n);
        } else if !graph.nodes[n].edges.iter().any(is_system) {
            bad_terminal.push(n);
        }
    }
    if let Some(n) = paths.closest(&bad_cyclic) {
        let members = components.members(components.component_of(n));
        return Err(Counterexample {
            failure: Failure::BadCycle,
            path: paths.path_to(n),
            cycle: graph
                .shortest_cycle(n, members, is_system)
                .expect("a member of a cyclic component lies on a cycle"),
        });
    }
    if let Some(n) = paths.closest(&bad_terminal) {
        return Err(Counterexample {
            failure: Failure::BadTerminal,
            path: paths.path_to(n),
            cycle: Vec::new(),
        });
    }

    let resting_effect = components
        .ids()
        .filter_map(|c| {
            graph.forbidden_edge_at_rest(&components, c, &paths, Effects::touches_sockets)
        })
        .min_by_key(|&(n, _)| paths.distance(n));
    if let Some(step) = resting_effect {
        let members = components.members(components.component_of(step.0));
        let mut cycle = vec![step];
        cycle.extend(
            graph
                .shortest_path_within(graph.edge(step).to, step.0, members, is_system)
                .expect("an edge inside a component lies on a cycle"),
        );
        return Err(Counterexample {
            failure: Failure::RestingEffect,
            path: paths.path_to(step.0),
            cycle,
        });
    }
    first_step(Failure::MissedBind, |e| !e.missed.is_empty()).map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use minkgw_model_check::CheckNode;

    use super::*;
    use crate::listener_manager::Transport::Tcp;

    /// A graph of labelled edges: `(from, to, is_system, effects)`.
    fn graph(nodes: usize, edges: &[(usize, usize, bool, Effects)]) -> CheckGraph<Effects> {
        let mut graph = CheckGraph {
            nodes: vec![CheckNode::default(); nodes],
        };
        for (from, to, is_system, effect) in edges {
            graph.nodes[*from].edges.push(CheckEdge {
                is_system: *is_system,
                is_timer: *is_system,
                effect: effect.clone(),
                label: format!("{from}->{to}"),
                to: *to,
            });
        }
        graph
    }

    fn quiet() -> Effects {
        Effects::default()
    }

    fn binds() -> Effects {
        Effects {
            bound: [(Tcp, 8000)].into(),
            ..Effects::default()
        }
    }

    fn forbidden() -> Effects {
        Effects {
            violation: Some("forbidden".into()),
            ..Effects::default()
        }
    }

    /// The failure with the labels of its path and cycle.
    fn failure(
        graph: &CheckGraph<Effects>,
        good: &[usize],
    ) -> Option<(Failure, Vec<String>, Vec<String>)> {
        let labels = |edges: &[EdgeRef]| -> Vec<String> {
            graph.labels(edges).into_iter().map(String::from).collect()
        };
        check_progress(graph, |n| good.contains(&n))
            .err()
            .map(|c| (c.failure, labels(&c.path), labels(&c.cycle)))
    }

    fn expect(
        failure: Failure,
        path: &[&str],
        cycle: &[&str],
    ) -> Option<(Failure, Vec<String>, Vec<String>)> {
        let own = |labels: &[&str]| labels.iter().map(|l| l.to_string()).collect();
        Some((failure, own(path), own(cycle)))
    }

    #[test]
    fn correct_timer_loop_passes() {
        let g = graph(2, &[(0, 1, true, binds()), (1, 1, true, quiet())]);
        assert_eq!(failure(&g, &[1]), None);
    }

    #[test]
    fn missing_listener_with_a_self_loop_fails() {
        let g = graph(2, &[(0, 1, false, quiet()), (1, 1, true, quiet())]);
        assert_eq!(
            failure(&g, &[0]),
            expect(Failure::BadCycle, &["0->1"], &["1->1"])
        );
    }

    #[test]
    fn bad_loop_with_an_exit_fails() {
        // 1 and 2 can retry for ever, although 2 may also reach the good 3.
        let g = graph(
            4,
            &[
                (0, 1, true, quiet()),
                (1, 2, true, quiet()),
                (2, 1, true, quiet()),
                (2, 3, true, binds()),
                (3, 3, true, quiet()),
            ],
        );
        let found = expect(Failure::BadCycle, &["0->1", "1->2"], &["2->1", "1->2"]);
        // One bad member is enough, even if the loop also passes a good state.
        assert_eq!(failure(&g, &[0, 1, 3]), found);
        assert_eq!(
            failure(&g, &[3]),
            expect(Failure::BadCycle, &["0->1"], &["1->2", "2->1"])
        );
    }

    #[test]
    fn good_loop_with_a_harmless_exit_passes() {
        let g = graph(
            3,
            &[
                (0, 1, true, quiet()),
                (1, 0, true, quiet()),
                (1, 2, true, quiet()),
                (2, 2, true, quiet()),
            ],
        );
        assert_eq!(failure(&g, &[0, 1, 2]), None);
    }

    #[test]
    fn environment_steps_neither_form_a_cycle_nor_give_progress() {
        // The bad 0 has a way out of its own; the loop through 1 needs help.
        let g = graph(
            3,
            &[
                (0, 1, false, quiet()),
                (1, 0, false, quiet()),
                (0, 2, true, quiet()),
                (1, 2, true, quiet()),
                (2, 2, true, quiet()),
            ],
        );
        assert_eq!(failure(&g, &[2]), None);
        // Only the environment could repair 1.
        let g = graph(
            3,
            &[
                (0, 1, false, quiet()),
                (0, 0, true, quiet()),
                (1, 2, false, quiet()),
                (2, 2, true, quiet()),
            ],
        );
        assert_eq!(
            failure(&g, &[0, 2]),
            expect(Failure::BadTerminal, &["0->1"], &[])
        );
        assert_eq!(failure(&g, &[0, 1, 2]), None, "a good state may be final");
    }

    #[test]
    fn socket_effect_in_a_resting_loop_fails() {
        let g = graph(
            3,
            &[
                (0, 1, true, binds()),
                (1, 2, true, quiet()),
                (2, 1, true, binds()),
            ],
        );
        assert_eq!(
            failure(&g, &[0, 1, 2]),
            expect(Failure::RestingEffect, &["0->1", "1->2"], &["2->1", "1->2"])
        );
    }

    #[test]
    fn bad_effect_leading_to_a_visited_state_fails() {
        // The second edge to 1 adds no state, only its effect.
        let mut edges = vec![
            (0, 1, true, quiet()),
            (0, 1, false, forbidden()),
            (1, 1, true, quiet()),
        ];
        let g = graph(2, &edges);
        let found = check_progress(&g, |_| true).unwrap_err();
        assert_eq!(found.failure, Failure::UnsafeStep);
        assert_eq!(found.path, [(0, 1)], "the second edge, not its twin");
        edges[1].3 = quiet();
        assert_eq!(failure(&graph(2, &edges), &[0, 1]), None);
    }

    #[test]
    fn missed_bind_repaired_by_the_next_tick_fails() {
        let missed = Effects {
            missed: [(Tcp, 8000)].into(),
            ..Effects::default()
        };
        let g = graph(
            3,
            &[
                (0, 1, false, quiet()),
                (1, 2, true, binds()),
                (0, 0, true, quiet()),
                (2, 2, true, quiet()),
                (1, 1, false, missed),
            ],
        );
        assert_eq!(
            failure(&g, &[0, 2]),
            expect(Failure::MissedBind, &["0->1", "1->1"], &[])
        );
    }

    #[test]
    #[should_panic(expected = "INCONCLUSIVE")]
    fn pruned_search_is_inconclusive() {
        let mut g = graph(1, &[(0, 0, true, quiet())]);
        g.nodes[0].sleep_blocked = true;
        let _ = check_progress(&g, |_| true);
    }
}
