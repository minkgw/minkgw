use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use super::api_server::{canonical_observable, clean_for_oracle};
use super::explorer::{
    ExploreResult, Graph, GraphNode, ReductionMode, StateInvariant, explore_with_mode, path_to,
    replay,
};
use super::properties;
use super::scheduler::{Harness, Sim, Step};
use crate::store::ConfigStore;

#[derive(Clone, Debug)]
pub(crate) struct CheckEdge {
    pub(crate) is_system: bool,
    pub(crate) is_timer: bool,
    pub(crate) mutated_server: bool,
    pub(crate) label: String,
    pub(crate) to: usize,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CheckNode {
    pub(crate) edges: Vec<CheckEdge>,
    pub(crate) sleep_blocked: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct CheckGraph {
    pub(crate) nodes: Vec<CheckNode>,
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Converged,
    Violations(Vec<String>),
    Inconclusive {
        states: usize,
        edges: usize,
        max_states: usize,
    },
}

#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) states: usize,
    pub(crate) edges: usize,
    pub(crate) resting: usize,
    pub(crate) outcome: Outcome,
}

pub(crate) fn assert_converges(report: &Report) {
    eprintln!(
        "explored {} states, {} transitions, {} resting places",
        report.states, report.edges, report.resting
    );
    match &report.outcome {
        Outcome::Converged => {}
        Outcome::Inconclusive {
            states,
            edges,
            max_states,
        } => panic!(
            "INCONCLUSIVE: state space reached cap {max_states} ({states} states, {edges} transitions)"
        ),
        Outcome::Violations(violations) => panic!(
            "{} violation(s) across {} resting places; the shortest:\n{}",
            violations.len(),
            report.resting,
            violations[0]
        ),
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

fn bfs_distances_and_parents(graph: &CheckGraph) -> (Vec<usize>, Vec<Option<(usize, String)>>) {
    let n = graph.nodes.len();
    let mut dist = vec![usize::MAX; n];
    let mut parent = vec![None; n];
    if n == 0 {
        return (dist, parent);
    }
    dist[0] = 0;
    let mut q = VecDeque::from([0usize]);
    while let Some(v) = q.pop_front() {
        for e in &graph.nodes[v].edges {
            if dist[e.to] == usize::MAX {
                dist[e.to] = dist[v] + 1;
                parent[e.to] = Some((v, e.label.clone()));
                q.push_back(e.to);
            }
        }
    }
    (dist, parent)
}

fn trace_from_parents(parent: &[Option<(usize, String)>], mut id: usize) -> String {
    let mut steps = Vec::new();
    while let Some((p, label)) = &parent[id] {
        steps.push(label.clone());
        id = *p;
    }
    steps.reverse();
    steps
        .into_iter()
        .enumerate()
        .map(|(i, s)| format!("  {:>2}. {s}\n", i + 1))
        .collect()
}

fn shortest_cycle_in_comp(
    graph: &CheckGraph,
    start: usize,
    members: &HashSet<usize>,
    allow_timer: bool,
) -> Vec<String> {
    let mut prev: HashMap<usize, (usize, String)> = HashMap::new();
    let mut q = VecDeque::new();
    for e in &graph.nodes[start].edges {
        if !e.is_system || (!allow_timer && e.is_timer) || !members.contains(&e.to) {
            continue;
        }
        if e.to == start {
            return vec![e.label.clone()];
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = prev.entry(e.to) {
            slot.insert((start, e.label.clone()));
            q.push_back(e.to);
        }
    }
    while let Some(v) = q.pop_front() {
        for e in &graph.nodes[v].edges {
            if !e.is_system || (!allow_timer && e.is_timer) || !members.contains(&e.to) {
                continue;
            }
            if e.to == start {
                let mut labels = vec![e.label.clone()];
                let mut cur = v;
                while cur != start {
                    let (p, lbl) = &prev[&cur];
                    labels.push(lbl.clone());
                    cur = *p;
                }
                labels.reverse();
                return labels;
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = prev.entry(e.to) {
                slot.insert((v, e.label.clone()));
                q.push_back(e.to);
            }
        }
    }
    Vec::new()
}

pub(crate) fn check_abstract_graph(
    graph: &CheckGraph,
    observable_of: impl FnMut(usize) -> String,
    oracle_of: impl FnMut(usize) -> String,
) -> (usize, Outcome) {
    let (resting, outcome, _) =
        check_abstract_graph_with_properties(graph, observable_of, oracle_of, |_| Vec::new());
    (resting, outcome)
}

pub(crate) fn check_abstract_graph_with_properties(
    graph: &CheckGraph,
    mut observable_of: impl FnMut(usize) -> String,
    mut oracle_of: impl FnMut(usize) -> String,
    mut resting_properties_of: impl FnMut(usize) -> Vec<String>,
) -> (usize, Outcome, Vec<usize>) {
    let n = graph.nodes.len();
    let (dist, parent) = bfs_distances_and_parents(graph);

    let sys_adj: Vec<Vec<usize>> = graph
        .nodes
        .iter()
        .map(|node| {
            node.edges
                .iter()
                .filter(|e| e.is_system)
                .map(|e| e.to)
                .collect()
        })
        .collect();
    let sys_comps = tarjan_sccs(&sys_adj);
    let mut comp_of = vec![0usize; n];
    for (c, members) in sys_comps.iter().enumerate() {
        for &m in members {
            comp_of[m] = c;
        }
    }

    let nontimer_adj: Vec<Vec<usize>> = graph
        .nodes
        .iter()
        .map(|node| {
            node.edges
                .iter()
                .filter(|e| e.is_system && !e.is_timer)
                .map(|e| e.to)
                .collect()
        })
        .collect();
    let nontimer_comps = tarjan_sccs(&nontimer_adj);

    let mut violations: Vec<(usize, usize, String)> = Vec::new();
    let mut non_timer_bad_nodes: HashSet<usize> = HashSet::new();

    // Check 1A: no cycle of system steps outside a closed resting place.
    for (c, members) in sys_comps.iter().enumerate() {
        let leaves = members.iter().any(|&m| {
            graph.nodes[m]
                .edges
                .iter()
                .any(|e| e.is_system && comp_of[e.to] != c)
        });
        if leaves {
            let has_cycle = members.len() > 1 || sys_adj[members[0]].contains(&members[0]);
            if has_cycle {
                let entry = *members
                    .iter()
                    .min_by_key(|&&m| dist[m])
                    .expect("non-empty component");
                let member_set: HashSet<usize> = members.iter().copied().collect();
                let cycle = shortest_cycle_in_comp(graph, entry, &member_set, true);
                violations.push((
                    dist[entry],
                    entry,
                    format!(
                        "TERMINATION (cycle outside resting place): {}\n  reached by\n{}",
                        cycle.join(" -> "),
                        trace_from_parents(&parent, entry)
                    ),
                ));
            }
        }
    }

    // Check 1B: no non-timer cycle anywhere in the system-step graph.
    for members in &nontimer_comps {
        let has_cycle = members.len() > 1 || nontimer_adj[members[0]].contains(&members[0]);
        if has_cycle {
            for &m in members {
                non_timer_bad_nodes.insert(m);
            }
            let entry = *members
                .iter()
                .min_by_key(|&&m| dist[m])
                .expect("non-empty component");
            let member_set: HashSet<usize> = members.iter().copied().collect();
            let cycle = shortest_cycle_in_comp(graph, entry, &member_set, false);
            violations.push((
                dist[entry],
                entry,
                format!(
                    "TERMINATION (non-timer livelock): {}\n  reached by\n{}",
                    cycle.join(" -> "),
                    trace_from_parents(&parent, entry)
                ),
            ));
        }
    }

    let mut resting = 0usize;
    for (c, members) in sys_comps.iter().enumerate() {
        let leaves = members.iter().any(|&m| {
            graph.nodes[m]
                .edges
                .iter()
                .any(|e| e.is_system && comp_of[e.to] != c)
        });
        if leaves {
            continue;
        }
        if members.iter().any(|&m| graph.nodes[m].sleep_blocked) {
            continue;
        }
        resting += 1;
        if members.iter().any(|m| non_timer_bad_nodes.contains(m)) {
            continue;
        }

        let first = *members
            .iter()
            .min_by_key(|&&m| dist[m])
            .expect("non-empty component");
        if let Some(write_edge) = members.iter().find_map(|&m| {
            graph.nodes[m]
                .edges
                .iter()
                .find(|e| e.is_system && comp_of[e.to] == c && e.mutated_server)
        }) {
            violations.push((
                dist[first],
                first,
                format!(
                    "WRITE LOOP: resting place mutates the API server ({}), reached by\n{}",
                    write_edge.label,
                    trace_from_parents(&parent, first)
                ),
            ));
            continue;
        }
        let actual = observable_of(first);
        if members
            .iter()
            .any(|&m| m != first && observable_of(m) != actual)
        {
            violations.push((
                dist[first],
                first,
                format!(
                    "LIVELOCK: {} states the controller cycles through for ever, reached by\n{}",
                    members.len(),
                    trace_from_parents(&parent, first)
                ),
            ));
            continue;
        }

        for prop_err in resting_properties_of(first) {
            violations.push((
                dist[first],
                first,
                format!(
                    "{prop_err}\n  reached by\n{}",
                    trace_from_parents(&parent, first)
                ),
            ));
        }

        let expected = oracle_of(first);
        if actual != expected {
            violations.push((
                dist[first],
                first,
                format!(
                    "NOT CONVERGED after\n{}--- the controller rests with\n{actual}--- a fresh controller on the same cluster computes\n{expected}",
                    trace_from_parents(&parent, first)
                ),
            ));
        }
    }

    violations.sort_by_key(|(d, _, msg)| {
        let is_supplementary =
            msg.starts_with("DANGLING STORE PARENT") || msg.starts_with("COMPILED CONFIG MISMATCH");
        (*d, is_supplementary, msg.len())
    });
    let bad_nodes: Vec<usize> = violations.iter().map(|(_, id, _)| *id).collect();
    let violations: Vec<String> = violations.into_iter().map(|(_, _, msg)| msg).collect();
    let outcome = if violations.is_empty() {
        Outcome::Converged
    } else {
        Outcome::Violations(violations)
    };
    (resting, outcome, bad_nodes)
}

fn to_check_graph(nodes: &[GraphNode]) -> CheckGraph {
    CheckGraph {
        nodes: nodes
            .iter()
            .map(|n| CheckNode {
                edges: n
                    .edges
                    .iter()
                    .map(|e| CheckEdge {
                        is_system: e.step.is_system(),
                        is_timer: e.step.is_timer(),
                        mutated_server: e.mutated_server,
                        label: format!("{:?}", e.step),
                        to: e.to,
                    })
                    .collect(),
                sleep_blocked: n.sleep_blocked,
            })
            .collect(),
    }
}

fn assert_trace_enabled_in_full_model(root: &Sim, steps: &[Step], h: &Harness) {
    let mut sim = root.fork();
    for (i, step) in steps.iter().enumerate() {
        assert!(
            sim.enabled().contains(step),
            "reduced trace step {} ({step:?}) is not enabled in the full model",
            i + 1
        );
        sim.apply(step, h);
    }
}

pub(crate) fn check_sim_with_mode(
    initial: Sim,
    h: &Harness,
    max_states: usize,
    state_invariant: Option<StateInvariant<'_>>,
    mode: ReductionMode,
) -> (Report, Option<Graph>) {
    let replay_root = initial.fork();
    let graph = match explore_with_mode(initial, h, max_states, state_invariant, mode) {
        ExploreResult::CapHit {
            states,
            edges,
            max_states,
        } => {
            return (
                Report {
                    states,
                    edges,
                    resting: 0,
                    outcome: Outcome::Inconclusive {
                        states,
                        edges,
                        max_states,
                    },
                },
                None,
            );
        }
        ExploreResult::Complete(g) => g,
    };

    if let Some((bad_id, msg)) = &graph.invariant_violation {
        let steps = path_to(&graph.nodes, *bad_id);
        if mode == ReductionMode::Reduced {
            assert_trace_enabled_in_full_model(&replay_root, &steps, h);
        }
        let trace: String = steps
            .iter()
            .enumerate()
            .map(|(i, s)| format!("  {:>2}. {s:?}\n", i + 1))
            .collect();
        return (
            Report {
                states: graph.nodes.len(),
                edges: graph.edges,
                resting: 0,
                outcome: Outcome::Violations(vec![format!(
                    "INVARIANT VIOLATED ({msg}) after\n{trace}"
                )]),
            },
            Some(graph),
        );
    }

    let check_graph = to_check_graph(&graph.nodes);
    let sim_cache: RefCell<HashMap<usize, Sim>> = RefCell::new(HashMap::new());
    let obs_cache: RefCell<HashMap<usize, String>> = RefCell::new(HashMap::new());
    let oracle_cache: RefCell<HashMap<String, (String, Arc<ConfigStore>)>> =
        RefCell::new(HashMap::new());

    let get_oracle = |sim: &Sim| -> (String, Arc<ConfigStore>) {
        let cleaned = clean_for_oracle(
            &sim.cluster.objects,
            &sim.managed_classes,
            &sim.recovery_evidence,
        );
        let cluster_key = format!(
            "{:?}",
            cleaned
                .iter()
                .map(|(k, v)| (k, canonical_observable(v)))
                .collect::<Vec<_>>()
        );
        oracle_cache
            .borrow_mut()
            .entry(cluster_key)
            .or_insert_with(|| {
                let mut fresh = sim.fresh_controller_on(&cleaned);
                fresh.run_to_rest(h);
                let obs = fresh.observable();
                let store = Arc::clone(&fresh.store);
                (obs, store)
            })
            .clone()
    };

    let (resting, outcome, bad_nodes) = check_abstract_graph_with_properties(
        &check_graph,
        |id| {
            if let Some(obs) = obs_cache.borrow().get(&id) {
                return obs.clone();
            }
            let obs = {
                let mut sims = sim_cache.borrow_mut();
                let sim = sims
                    .entry(id)
                    .or_insert_with(|| replay(&replay_root, &graph.nodes, id, h));
                sim.observable()
            };
            obs_cache.borrow_mut().insert(id, obs.clone());
            obs
        },
        |id| {
            let mut sims = sim_cache.borrow_mut();
            let sim = sims
                .entry(id)
                .or_insert_with(|| replay(&replay_root, &graph.nodes, id, h));
            get_oracle(sim).0
        },
        |id| {
            let mut sims = sim_cache.borrow_mut();
            let sim = sims
                .entry(id)
                .or_insert_with(|| replay(&replay_root, &graph.nodes, id, h));
            let mut errs = Vec::new();
            if let Err(msg) = properties::check_no_dangling_store_parents(&sim.store) {
                errs.push(msg);
            }
            let (_, fresh_store) = get_oracle(sim);
            if let Err(msg) =
                properties::check_compiled_config_matches_fresh(&sim.store, &fresh_store)
            {
                errs.push(msg);
            }
            errs
        },
    );

    if mode == ReductionMode::Reduced {
        for bad_id in bad_nodes {
            let steps = path_to(&graph.nodes, bad_id);
            assert_trace_enabled_in_full_model(&replay_root, &steps, h);
        }
    }

    let report = Report {
        states: graph.nodes.len(),
        edges: graph.edges,
        resting,
        outcome,
    };
    (report, Some(graph))
}

pub(crate) fn check_sim(
    initial: Sim,
    h: &Harness,
    max_states: usize,
    state_invariant: Option<StateInvariant<'_>>,
) -> (Report, Option<Graph>) {
    check_sim_with_mode(initial, h, max_states, state_invariant, ReductionMode::Full)
}

pub(crate) fn check(initial: Sim, h: &Harness, max_states: usize) -> Report {
    check_sim(initial, h, max_states, None).0
}

pub(crate) fn check_reduced(initial: Sim, h: &Harness, max_states: usize) -> Report {
    check_sim_with_mode(initial, h, max_states, None, ReductionMode::Reduced).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esr_model::scheduler::Sim;
    use std::collections::BTreeMap;

    fn sys_edge(label: &str, to: usize) -> CheckEdge {
        CheckEdge {
            is_system: true,
            is_timer: false,
            mutated_server: false,
            label: label.into(),
            to,
        }
    }

    fn timer_edge(label: &str, to: usize) -> CheckEdge {
        CheckEdge {
            is_system: true,
            is_timer: true,
            mutated_server: false,
            label: label.into(),
            to,
        }
    }

    #[test]
    fn checker_rejects_non_timer_self_loop_with_exit() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![sys_edge("Reconcile", 0), sys_edge("Watch", 1)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![],
                    ..Default::default()
                },
            ],
        };
        let (_, outcome) = check_abstract_graph(&g, |_| "same".into(), |_| "same".into());
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("TERMINATION")));
    }

    #[test]
    fn checker_rejects_timer_self_loop_with_exit() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![timer_edge("Timer", 0), sys_edge("Watch", 1)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![],
                    ..Default::default()
                },
            ],
        };
        let (_, outcome) = check_abstract_graph(&g, |_| "same".into(), |_| "same".into());
        assert!(
            matches!(outcome, Outcome::Violations(v) if v[0].contains("cycle outside resting place"))
        );
    }

    #[test]
    fn checker_rejects_bus_reconcile_ping_pong_with_constant_observable() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![sys_edge("Bus", 1)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![sys_edge("Reconcile", 0)],
                    sleep_blocked: false,
                },
            ],
        };
        let (_, outcome) = check_abstract_graph(&g, |_| "same".into(), |_| "same".into());
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("non-timer livelock")));
    }

    #[test]
    fn checker_rejects_non_timer_subcycle_inside_timer_resting_place() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![sys_edge("Bus", 1), timer_edge("Timer", 0)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![sys_edge("Reconcile", 0)],
                    sleep_blocked: false,
                },
            ],
        };
        let (_, outcome) = check_abstract_graph(&g, |_| "same".into(), |_| "same".into());
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("non-timer livelock")));
    }

    #[test]
    fn checker_accepts_timer_cycle_with_constant_observable() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![timer_edge("Timer(a)", 1)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![timer_edge("Timer(b)", 0)],
                    sleep_blocked: false,
                },
            ],
        };
        let (resting, outcome) = check_abstract_graph(&g, |_| "same".into(), |_| "same".into());
        assert_eq!(resting, 1);
        assert!(matches!(outcome, Outcome::Converged));
    }

    #[test]
    fn checker_rejects_timer_cycle_that_changes_observable() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![timer_edge("Timer(a)", 1)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![timer_edge("Timer(b)", 0)],
                    sleep_blocked: false,
                },
            ],
        };
        let (_, outcome) = check_abstract_graph(
            &g,
            |id| if id == 0 { "a".into() } else { "b".into() },
            |_| "a".into(),
        );
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("LIVELOCK")));
    }

    #[test]
    fn checker_rejects_convergence_mismatch_with_oracle() {
        let g = CheckGraph {
            nodes: vec![CheckNode {
                edges: vec![],
                ..Default::default()
            }],
        };
        let (resting, outcome) = check_abstract_graph(&g, |_| "stale".into(), |_| "fresh".into());
        assert_eq!(resting, 1);
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("NOT CONVERGED")));
    }

    #[test]
    fn checker_reports_inconclusive_when_state_cap_is_hit() {
        let h = Harness::new();
        let report = check(Sim::starting_on(&BTreeMap::new(), 1), &h, 2);
        assert!(matches!(report.outcome, Outcome::Inconclusive { .. }));
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_converges(&report);
        }))
        .unwrap_err();
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(msg.contains("INCONCLUSIVE"), "got: {msg}");
    }

    #[test]
    fn checker_rejects_resting_place_with_server_mutating_write() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![CheckEdge {
                        is_system: true,
                        is_timer: true,
                        mutated_server: true,
                        label: "Reconcile(Gateway)".into(),
                        to: 1,
                    }],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![timer_edge("Watch(Gateway)", 0)],
                    sleep_blocked: false,
                },
            ],
        };
        let (_, outcome) = check_abstract_graph(&g, |_| "same".into(), |_| "same".into());
        assert!(
            matches!(outcome, Outcome::Violations(ref v) if v[0].contains("WRITE LOOP")),
            "got {outcome:?}"
        );
    }

    #[test]
    fn checker_orders_violations_by_bfs_distance_not_message_length() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![sys_edge("one-step", 1), sys_edge("to-mid", 2)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![],
                    ..Default::default()
                },
                CheckNode {
                    edges: vec![sys_edge("two-step", 3)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![],
                    ..Default::default()
                },
            ],
        };
        let long_obs = "x".repeat(200);
        let (_, outcome) = check_abstract_graph(
            &g,
            |id| {
                if id == 1 {
                    long_obs.clone()
                } else {
                    "y".into()
                }
            },
            |id| if id == 1 { "fresh".into() } else { "z".into() },
        );
        match outcome {
            Outcome::Violations(v) => {
                assert_eq!(v.len(), 2, "expected 2 violations, got {v:?}");
                assert!(
                    v[0].contains("one-step"),
                    "expected 1-step failure first, got:\n{}",
                    v[0]
                );
                assert!(
                    v[1].contains("two-step"),
                    "expected 2-step failure second, got:\n{}",
                    v[1]
                );
            }
            other => panic!("expected Violations, got {other:?}"),
        }
    }
}
