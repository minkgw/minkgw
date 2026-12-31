use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use minkgw_model_check::{EdgeRef, ShortestPaths};

use super::api_server::{ObjKey, canonical_observable, clean_for_oracle};
use super::explorer::{
    self, ExploreResult, Graph, GraphNode, InvariantViolation, ReductionMode, StateInvariant,
    ViolationOrigin, explore_with_mode, path_to, replay,
};
use super::properties;
use super::scheduler::{Harness, Sim, Step};
use crate::store::ConfigStore;

/// The effect that is forbidden at rest: a write to `/status`, even one that
/// leaves the resource version unchanged, or any other change to the server.
fn writes_status_or_mutates(writes: &[(ObjKey, Option<String>)], mutated_server: bool) -> bool {
    mutated_server
        || writes
            .iter()
            .any(|(_, sub)| sub.as_deref() == Some("status"))
}

/// Shared graph types. An edge's effect is [`writes_status_or_mutates`].
pub(crate) type CheckEdge = minkgw_model_check::CheckEdge<bool>;
pub(crate) type CheckNode = minkgw_model_check::CheckNode<bool>;
pub(crate) type CheckGraph = minkgw_model_check::CheckGraph<bool>;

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

fn format_trace(steps: &[&str]) -> String {
    steps
        .iter()
        .enumerate()
        .map(|(i, s)| format!("  {:>2}. {s}\n", i + 1))
        .collect()
}

fn trace_to(graph: &CheckGraph, paths: &ShortestPaths, id: usize) -> String {
    format_trace(&graph.labels(&paths.path_to(id)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BadWitness {
    Cycle {
        entry: usize,
        cycle_edges: Vec<EdgeRef>,
    },
    WriteEdge {
        from: usize,
        edge_idx: usize,
    },
    ObservableDrift {
        first: usize,
        path_edges: Vec<EdgeRef>,
    },
    Resting {
        node: usize,
    },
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
) -> (usize, Outcome, Vec<BadWitness>) {
    let paths = graph.shortest_paths();
    let is_system = |e: &CheckEdge| e.is_system;
    let is_non_timer = |e: &CheckEdge| e.is_system && !e.is_timer;
    let sys_comps = graph.components(is_system);
    let nontimer_comps = graph.components(is_non_timer);

    let mut violations: Vec<(usize, BadWitness, String)> = Vec::new();
    let mut non_timer_bad_nodes: HashSet<usize> = HashSet::new();

    // Check 1A: no cycle of system steps outside a closed resting place.
    for c in sys_comps.ids() {
        if sys_comps.is_closed(c) || !sys_comps.is_cyclic(c) {
            continue;
        }
        let members = sys_comps.members(c);
        let entry = paths.closest(members).expect("non-empty component");
        let cycle_edges = graph
            .shortest_cycle(entry, members, is_system)
            .expect("cyclic component");
        violations.push((
            paths.distance(entry),
            BadWitness::Cycle {
                entry,
                cycle_edges: cycle_edges.clone(),
            },
            format!(
                "TERMINATION (cycle outside resting place): {}\n  reached by\n{}",
                graph.labels(&cycle_edges).join(" -> "),
                trace_to(graph, &paths, entry)
            ),
        ));
    }

    // Check 1B: no non-timer cycle anywhere in the system-step graph.
    for c in nontimer_comps.ids() {
        if !nontimer_comps.is_cyclic(c) {
            continue;
        }
        let members = nontimer_comps.members(c);
        non_timer_bad_nodes.extend(members);
        let entry = paths.closest(members).expect("non-empty component");
        let cycle_edges = graph
            .shortest_cycle(entry, members, is_non_timer)
            .expect("cyclic component");
        violations.push((
            paths.distance(entry),
            BadWitness::Cycle {
                entry,
                cycle_edges: cycle_edges.clone(),
            },
            format!(
                "TERMINATION (non-timer livelock): {}\n  reached by\n{}",
                graph.labels(&cycle_edges).join(" -> "),
                trace_to(graph, &paths, entry)
            ),
        ));
    }

    let mut resting = 0usize;
    for c in sys_comps.ids() {
        let members = sys_comps.members(c);
        // A pruned branch gives no evidence of rest.
        if !sys_comps.is_closed(c) || graph.any_sleep_blocked(members) {
            continue;
        }
        resting += 1;
        if members.iter().any(|m| non_timer_bad_nodes.contains(m)) {
            continue;
        }

        let first = paths.closest(members).expect("non-empty component");
        if let Some(write) =
            graph.forbidden_edge_at_rest(&sys_comps, c, &paths, |forbidden| *forbidden)
        {
            let (from, edge_idx) = write;
            let mut steps = paths.path_to(from);
            steps.push(write);
            violations.push((
                paths.distance(from).saturating_add(1),
                BadWitness::WriteEdge { from, edge_idx },
                format!(
                    "WRITE LOOP: resting component attempted a status write or changed server state ({}), reached by\n{}",
                    graph.edge(write).label,
                    format_trace(&graph.labels(&steps))
                ),
            ));
            continue;
        }
        let actual = observable_of(first);
        if let Some(&drifted) = members
            .iter()
            .find(|&&m| m != first && observable_of(m) != actual)
        {
            let path_edges = graph
                .shortest_path_within(first, drifted, members, is_system)
                .expect("strongly connected component");
            violations.push((
                paths.distance(first),
                BadWitness::ObservableDrift { first, path_edges },
                format!(
                    "LIVELOCK: {} states the controller cycles through for ever, reached by\n{}",
                    members.len(),
                    trace_to(graph, &paths, first)
                ),
            ));
            continue;
        }

        for prop_err in resting_properties_of(first) {
            violations.push((
                paths.distance(first),
                BadWitness::Resting { node: first },
                format!(
                    "{prop_err}\n  reached by\n{}",
                    trace_to(graph, &paths, first)
                ),
            ));
        }

        let expected = oracle_of(first);
        if actual != expected {
            violations.push((
                paths.distance(first),
                BadWitness::Resting { node: first },
                format!(
                    "NOT CONVERGED after\n{}--- the controller rests with\n{actual}--- a fresh controller on the same cluster computes\n{expected}",
                    trace_to(graph, &paths, first)
                ),
            ));
        }
    }

    violations.sort_by_key(|(d, _, msg)| {
        let is_supplementary =
            msg.starts_with("DANGLING STORE PARENT") || msg.starts_with("COMPILED CONFIG MISMATCH");
        (*d, is_supplementary, msg.len())
    });
    let witnesses: Vec<BadWitness> = violations.iter().map(|(_, w, _)| w.clone()).collect();
    let violations: Vec<String> = violations.into_iter().map(|(_, _, msg)| msg).collect();
    let outcome = if violations.is_empty() {
        Outcome::Converged
    } else {
        Outcome::Violations(violations)
    };
    (resting, outcome, witnesses)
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
                        effect: writes_status_or_mutates(&e.writes, e.mutated_server),
                        label: format!("{:?}", e.step),
                        to: e.to,
                    })
                    .collect(),
                sleep_blocked: n.sleep_blocked,
            })
            .collect(),
    }
}

fn replay_checked_in_full_model(root: &Sim, steps: &[Step], h: &Harness) -> Sim {
    let mut sim = root.fork();
    for (i, step) in steps.iter().enumerate() {
        assert!(
            sim.enabled().contains(step),
            "reduced trace step {} ({step:?}) is not enabled in the full model",
            i + 1
        );
        sim.apply(step, h);
    }
    sim
}

fn verify_invariant_violation_in_full_model(
    root: &Sim,
    nodes: &[GraphNode],
    violation: &InvariantViolation,
    state_invariant: Option<StateInvariant<'_>>,
    h: &Harness,
) {
    match &violation.origin {
        ViolationOrigin::State(bad_id) => {
            let steps = path_to(nodes, *bad_id);
            let sim = replay_checked_in_full_model(root, &steps, h);
            if let Some(inv) = state_invariant {
                assert!(
                    inv(&sim).is_err(),
                    "state invariant violation did not reproduce on full-model replay"
                );
            }
        }
        ViolationOrigin::Edge { from, step } => {
            let prefix = path_to(nodes, *from);
            let before = replay_checked_in_full_model(root, &prefix, h);
            assert!(
                before.enabled().contains(step),
                "offending edge step ({step:?}) is not enabled in the full model"
            );
            let rv_before = before.cluster.rv;
            let mut after = before.fork();
            after.apply(step, h);
            let writes = std::mem::take(&mut after.cluster.last_writes);
            let mutated_server = after.cluster.rv != rv_before;
            assert!(
                explorer::check_step_properties(step, &before, &after, &writes, mutated_server)
                    .is_err(),
                "edge property violation ({}) did not reproduce on full-model replay of {step:?}",
                violation.message
            );
        }
    }
}

fn verify_witness_in_full_model(
    root: &Sim,
    nodes: &[GraphNode],
    witness: &BadWitness,
    h: &Harness,
) {
    match witness {
        BadWitness::Cycle { entry, cycle_edges } => {
            assert!(
                !cycle_edges.is_empty(),
                "cycle witness at node {entry} must contain at least one edge"
            );
            let prefix = path_to(nodes, *entry);
            let mut sim = replay_checked_in_full_model(root, &prefix, h);
            let entry_digest = sim.digest();
            for (i, &(u, ei)) in cycle_edges.iter().enumerate() {
                let step = &nodes[u].edges[ei].step;
                assert!(
                    sim.enabled().contains(step),
                    "cycle step {} ({step:?}) is not enabled in the full model",
                    i + 1
                );
                sim.apply(step, h);
            }
            assert_eq!(
                sim.digest(),
                entry_digest,
                "cycle witness starting at node {entry} did not close in the full model"
            );
        }
        BadWitness::WriteEdge { from, edge_idx } => {
            let prefix = path_to(nodes, *from);
            let before = replay_checked_in_full_model(root, &prefix, h);
            let step = &nodes[*from].edges[*edge_idx].step;
            assert!(
                before.enabled().contains(step),
                "write-loop edge ({step:?}) is not enabled in the full model"
            );
            let rv_before = before.cluster.rv;
            let mut after = before.fork();
            after.apply(step, h);
            let writes = std::mem::take(&mut after.cluster.last_writes);
            assert!(
                writes_status_or_mutates(&writes, after.cluster.rv != rv_before),
                "write-loop edge ({step:?}) neither mutated the API server nor wrote /status in the full model"
            );
        }
        BadWitness::ObservableDrift { first, path_edges } => {
            let prefix = path_to(nodes, *first);
            let mut sim = replay_checked_in_full_model(root, &prefix, h);
            let obs1 = sim.observable();
            for (i, &(u, ei)) in path_edges.iter().enumerate() {
                let step = &nodes[u].edges[ei].step;
                assert!(
                    sim.enabled().contains(step),
                    "observable-drift step {} ({step:?}) is not enabled in the full model",
                    i + 1
                );
                sim.apply(step, h);
            }
            assert_ne!(
                sim.observable(),
                obs1,
                "observable-drift witness did not change observable in the full model"
            );
        }
        BadWitness::Resting { node } => {
            let steps = path_to(nodes, *node);
            let _ = replay_checked_in_full_model(root, &steps, h);
        }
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

    if let Some(violation) = &graph.invariant_violation {
        let steps = match &violation.origin {
            ViolationOrigin::State(bad_id) => path_to(&graph.nodes, *bad_id),
            ViolationOrigin::Edge { from, step } => {
                let mut s = path_to(&graph.nodes, *from);
                s.push(step.clone());
                s
            }
        };
        if mode == ReductionMode::Reduced {
            verify_invariant_violation_in_full_model(
                &replay_root,
                &graph.nodes,
                violation,
                state_invariant,
                h,
            );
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
                    "INVARIANT VIOLATED ({}) after\n{trace}",
                    violation.message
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

    let (resting, outcome, witnesses) = check_abstract_graph_with_properties(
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
            if let Err(msg) = properties::check_watches_ready(sim) {
                errs.push(msg);
            }
            let (_, fresh_store) = get_oracle(sim);
            if let Err(msg) =
                properties::check_compiled_config_matches_fresh(&sim.store, &fresh_store)
            {
                errs.push(msg);
            }
            if let Err(msg) = properties::check_l4_backends_permitted(&sim.store) {
                errs.push(msg);
            }
            if let Err(msg) = properties::check_listener_sets_permitted(&sim.cluster, &sim.store) {
                errs.push(msg);
            }
            if let Err(msg) = properties::check_backend_tls_applied(&sim.cluster, &sim.store) {
                errs.push(msg);
            }
            if let Err(msg) = properties::check_backend_endpoints(&sim.cluster, &sim.store) {
                errs.push(msg);
            }
            errs
        },
    );

    if mode == ReductionMode::Reduced {
        for witness in &witnesses {
            verify_witness_in_full_model(&replay_root, &graph.nodes, witness, h);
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
            effect: false,
            label: label.into(),
            to,
        }
    }

    fn timer_edge(label: &str, to: usize) -> CheckEdge {
        CheckEdge {
            is_system: true,
            is_timer: true,
            effect: false,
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
                        effect: true,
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
    fn checker_write_loop_report_includes_steps_to_writing_state_and_write() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![timer_edge("Timer(a)", 1)],
                    sleep_blocked: false,
                },
                CheckNode {
                    edges: vec![CheckEdge {
                        is_system: true,
                        is_timer: true,
                        effect: true,
                        label: "Reconcile(Gateway)".into(),
                        to: 0,
                    }],
                    sleep_blocked: false,
                },
            ],
        };
        let (resting, outcome, witnesses) = check_abstract_graph_with_properties(
            &g,
            |_| "same".into(),
            |_| "same".into(),
            |_| Vec::new(),
        );
        assert_eq!(resting, 1);
        assert_eq!(
            witnesses,
            vec![BadWitness::WriteEdge {
                from: 1,
                edge_idx: 0,
            }]
        );
        match outcome {
            Outcome::Violations(v) => {
                assert_eq!(v.len(), 1, "expected 1 violation, got {v:?}");
                let msg = &v[0];
                assert!(msg.contains("WRITE LOOP"), "got:\n{msg}");
                let timer_pos = msg
                    .find("   1. Timer(a)\n")
                    .unwrap_or_else(|| panic!("missing timer step before write:\n{msg}"));
                let write_pos = msg
                    .find("   2. Reconcile(Gateway)\n")
                    .unwrap_or_else(|| panic!("missing final write step:\n{msg}"));
                assert!(
                    timer_pos < write_pos,
                    "expected timer step before write step:\n{msg}"
                );
            }
            other => panic!("expected Violations, got {other:?}"),
        }
    }

    #[test]
    fn checker_skips_components_with_a_sleep_blocked_node() {
        // Node 2 looks like a diverged resting place, but its steps were pruned.
        let mut g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![sys_edge("Watch", 1), sys_edge("Bus", 2)],
                    sleep_blocked: false,
                },
                CheckNode::default(),
                CheckNode {
                    edges: vec![timer_edge("Timer", 2)],
                    sleep_blocked: true,
                },
            ],
        };
        let check = |g: &CheckGraph| {
            check_abstract_graph_with_properties(
                g,
                |id| if id == 2 { "stale".into() } else { "ok".into() },
                |_| "ok".into(),
                |_| Vec::new(),
            )
        };
        let (resting, outcome, witnesses) = check(&g);
        assert_eq!(resting, 1);
        assert!(matches!(outcome, Outcome::Converged), "got {outcome:?}");
        assert!(witnesses.is_empty());

        g.nodes[2].sleep_blocked = false;
        let (resting, outcome, witnesses) = check(&g);
        assert_eq!(resting, 2);
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("NOT CONVERGED")));
        assert_eq!(witnesses, vec![BadWitness::Resting { node: 2 }]);
    }

    #[test]
    fn checker_reports_a_failing_resting_property_with_its_trace() {
        let g = CheckGraph {
            nodes: vec![
                CheckNode {
                    edges: vec![sys_edge("Watch", 1)],
                    sleep_blocked: false,
                },
                CheckNode::default(),
            ],
        };
        let (resting, outcome, witnesses) = check_abstract_graph_with_properties(
            &g,
            |_| "same".into(),
            |_| "same".into(),
            |id| vec![format!("PROPERTY FAILED at {id}")],
        );
        assert_eq!(resting, 1);
        assert_eq!(witnesses, vec![BadWitness::Resting { node: 1 }]);
        match outcome {
            Outcome::Violations(v) => assert_eq!(
                v,
                ["PROPERTY FAILED at 1\n  reached by\n   1. Watch\n"],
                "the property must run at rest only"
            ),
            other => panic!("expected Violations, got {other:?}"),
        }
    }

    #[test]
    fn checker_write_witness_identifies_the_second_of_two_equally_labelled_edges() {
        let g = CheckGraph {
            nodes: vec![CheckNode {
                edges: vec![
                    timer_edge("Reconcile(Gateway)", 0),
                    CheckEdge {
                        effect: true,
                        ..timer_edge("Reconcile(Gateway)", 0)
                    },
                ],
                sleep_blocked: false,
            }],
        };
        let (resting, outcome, witnesses) = check_abstract_graph_with_properties(
            &g,
            |_| "same".into(),
            |_| "same".into(),
            |_| Vec::new(),
        );
        assert_eq!(resting, 1);
        assert!(matches!(outcome, Outcome::Violations(v) if v[0].contains("WRITE LOOP")));
        assert_eq!(
            witnesses,
            vec![BadWitness::WriteEdge {
                from: 0,
                edge_idx: 1,
            }]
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

    #[test]
    fn checker_returns_root_self_loop_witness_and_verifies_cycle_step() {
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
        let (_, outcome, witnesses) = check_abstract_graph_with_properties(
            &g,
            |_| "same".into(),
            |_| "same".into(),
            |_| Vec::new(),
        );
        assert!(matches!(outcome, Outcome::Violations(ref v) if v[0].contains("TERMINATION")));
        assert!(!witnesses.is_empty());
        assert!(witnesses.iter().all(|w| {
            *w == BadWitness::Cycle {
                entry: 0,
                cycle_edges: vec![(0, 0)],
            }
        }));

        // Verify full-model witness replay actually executes the cycle edge
        // rather than passing vacuously with 0 prefix steps.
        let h = Harness::new();
        let root = Sim::starting_on(&BTreeMap::new(), 0);
        let nodes = vec![GraphNode {
            edges: vec![crate::esr_model::explorer::Edge {
                step: Step::Watch(crate::esr_model::api_server::Kind::Gateway),
                to: 0,
                writes: Vec::new(),
                mutated_server: false,
            }],
            parent: None,
            sleep_blocked: false,
        }];
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            verify_witness_in_full_model(&root, &nodes, &witnesses[0], &h);
        }))
        .unwrap_err();
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            msg.contains("cycle step 1"),
            "expected root self-loop step to be replayed and checked, got: {msg}"
        );
    }

    #[test]
    fn checker_replays_offending_edge_not_benign_bfs_path_for_foreign_status() {
        use crate::esr_model::api_server::{Cluster, Kind};
        use crate::esr_model::mutations;
        use crate::esr_model::world::{World, gw_key, route_key, svc_key};
        use serde_json::json;

        let h = Harness::new();
        let mut cluster = Cluster::default();
        let mut route = crate::esr_model::world::route_object();
        route["status"] = json!({
            "parents": [{
                "parentRef": { "name": "gw", "namespace": "infra" },
                "controllerName": "other.example.com/controller",
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "reason": "Accepted",
                    "message": "foreign",
                    "observedGeneration": 1,
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }]
        });
        cluster.put(gw_key(), crate::esr_model::world::gateway_object());
        cluster.put(route_key(), route);
        cluster.put(svc_key(), crate::esr_model::world::service_object());

        let mut root = Sim::starting_in(
            Arc::new(World::tcp_without_endpoint_slice()),
            &cluster.objects,
            0,
            true,
        );
        root.run_to_rest(&h);
        // Queue a route reconcile and push harmless Bus events for an unused
        // Service so node 1 has two incoming paths:
        //   - shorter BFS path: 0 --Bus(TcpRoute)--> 1 (preserves foreign status)
        //   - longer offending path: 0 --Bus(Gateway)--> 2 --Reconcile(TcpRoute)--> 1 (drops foreign status)
        let route_short = ("apps".to_string(), "r".to_string());
        root.sched_mut(Kind::TcpRoute)
            .queue
            .insert(route_short.clone());
        let unused_svc_ev = crate::store::Event::Service(crate::store::NamespacedName {
            namespace: "apps".into(),
            name: "unused".into(),
        });
        root.sched_mut(Kind::TcpRoute)
            .pending
            .push_back(unused_svc_ev.clone());
        root.sched_mut(Kind::Gateway)
            .pending
            .push_back(unused_svc_ev);

        let _guard = mutations::with_drop_foreign_status_entries();
        let mut seeded_route = root.cluster.objects[&route_key()].as_ref().clone();
        if let Some(parents) = seeded_route["status"]["parents"].as_array_mut() {
            parents
                .retain(|p| p["controllerName"].as_str() == Some("other.example.com/controller"));
        }
        root.cluster
            .objects
            .insert(route_key(), Arc::new(seeded_route));
        root.cluster.rv += 1;
        let updated = root.cluster.objects[&route_key()].clone();
        let store = Arc::clone(&root.store);
        root.kind_mut(Kind::TcpRoute)
            .deliver(("apps".into(), "r".into()), Some(updated), &store);

        let benign_step = Step::Bus(Kind::TcpRoute);
        let prefix_step = Step::Bus(Kind::Gateway);
        let offending_step = Step::Reconcile(Kind::TcpRoute, route_short);
        let nodes = vec![
            GraphNode {
                edges: vec![
                    crate::esr_model::explorer::Edge {
                        step: benign_step.clone(),
                        to: 1,
                        writes: Vec::new(),
                        mutated_server: false,
                    },
                    crate::esr_model::explorer::Edge {
                        step: prefix_step.clone(),
                        to: 2,
                        writes: Vec::new(),
                        mutated_server: false,
                    },
                ],
                parent: None,
                sleep_blocked: false,
            },
            GraphNode {
                edges: Vec::new(),
                parent: Some((0, benign_step.clone())),
                sleep_blocked: false,
            },
            GraphNode {
                edges: vec![crate::esr_model::explorer::Edge {
                    step: offending_step.clone(),
                    to: 1,
                    writes: Vec::new(),
                    mutated_server: true,
                }],
                parent: Some((0, prefix_step)),
                sleep_blocked: false,
            },
        ];

        // Offending edge (from node 2) must reproduce the foreign-status violation.
        let offending_violation = InvariantViolation {
            origin: ViolationOrigin::Edge {
                from: 2,
                step: offending_step,
            },
            message: "FOREIGN STATUS DROPPED".into(),
        };
        verify_invariant_violation_in_full_model(&root, &nodes, &offending_violation, None, &h);

        // Benign shorter BFS edge (from node 0 -> 1) must NOT pass verification.
        let benign_violation = InvariantViolation {
            origin: ViolationOrigin::Edge {
                from: 0,
                step: benign_step,
            },
            message: "FOREIGN STATUS DROPPED".into(),
        };
        let benign_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            verify_invariant_violation_in_full_model(&root, &nodes, &benign_violation, None, &h);
        }))
        .unwrap_err();
        let msg = benign_err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| benign_err.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            msg.contains("did not reproduce"),
            "expected benign BFS edge replay to fail reproduction, got: {msg}"
        );
    }
}
