use super::*;

fn edge(label: &str, to: usize) -> CheckEdge<bool> {
    CheckEdge {
        is_system: true,
        is_timer: false,
        effect: false,
        label: label.into(),
        to,
    }
}

fn environment(label: &str, to: usize) -> CheckEdge<bool> {
    CheckEdge {
        is_system: false,
        ..edge(label, to)
    }
}

fn timer(label: &str, to: usize) -> CheckEdge<bool> {
    CheckEdge {
        is_timer: true,
        ..edge(label, to)
    }
}

fn forbidden(label: &str, to: usize) -> CheckEdge<bool> {
    CheckEdge {
        effect: true,
        ..edge(label, to)
    }
}

fn graph(nodes: Vec<Vec<CheckEdge<bool>>>) -> CheckGraph<bool> {
    CheckGraph {
        nodes: nodes
            .into_iter()
            .map(|edges| CheckNode {
                edges,
                ..Default::default()
            })
            .collect(),
    }
}

fn system(e: &CheckEdge<bool>) -> bool {
    e.is_system
}

/// Entry nodes of the closed system components that a verdict may treat as
/// resting places.
fn resting_entries(g: &CheckGraph<bool>) -> Vec<usize> {
    let comps = g.components(system);
    let paths = g.shortest_paths();
    comps
        .ids()
        .filter(|&c| comps.is_closed(c) && !g.any_sleep_blocked(comps.members(c)))
        .map(|c| paths.closest(comps.members(c)).expect("non-empty"))
        .collect()
}

/// Follow `edges` from `start`, checking that each one leaves the current
/// node, and return the node reached.
fn walk(g: &CheckGraph<bool>, start: usize, edges: &[EdgeRef]) -> usize {
    edges.iter().fold(start, |at, &e| {
        assert_eq!(e.0, at, "edge {e:?} does not start at node {at}");
        g.edge(e).to
    })
}

#[test]
fn empty_graph_has_no_components() {
    let g = graph(vec![]);
    g.shortest_paths();
    assert!(g.components(system).ids().is_empty());
}

#[test]
fn shortest_paths_use_environment_edges_and_mark_unreachable_nodes() {
    let g = graph(vec![
        vec![edge("slow", 1), environment("fast", 2)],
        vec![edge("to-goal", 2)],
        vec![],
        vec![edge("orphan", 0)],
    ]);
    let paths = g.shortest_paths();
    assert_eq!(paths.distance(0), 0);
    assert!(paths.path_to(0).is_empty());
    assert_eq!(paths.distance(2), 1);
    assert_eq!(paths.path_to(2), [(0, 1)]);
    assert_eq!(paths.distance(3), usize::MAX);
    assert!(paths.path_to(3).is_empty());
}

#[test]
fn components_report_cycles_and_exits_over_followed_edges_only() {
    let g = graph(vec![
        vec![edge("ping", 1), environment("reset", 0)],
        vec![edge("pong", 0), edge("exit", 2)],
        vec![timer("tick", 2)],
        vec![environment("edit", 0)],
    ]);

    let comps = g.components(system);
    let ping_pong = comps.component_of(0);
    assert_eq!(comps.component_of(1), ping_pong);
    assert!(comps.is_cyclic(ping_pong) && !comps.is_closed(ping_pong));
    let ticking = comps.component_of(2);
    assert_eq!(comps.members(ticking), [2]);
    assert!(comps.is_cyclic(ticking) && comps.is_closed(ticking));
    let terminal = comps.component_of(3);
    assert!(!comps.is_cyclic(terminal) && comps.is_closed(terminal));

    let without_timers = g.components(|e| e.is_system && !e.is_timer);
    assert!(!without_timers.is_cyclic(without_timers.component_of(2)));
}

#[test]
fn shortest_cycle_respects_the_edge_filter_and_the_members() {
    let g = graph(vec![
        vec![timer("tick", 0), edge("a", 1), edge("detour", 3)],
        vec![edge("b", 2)],
        vec![edge("c", 0)],
        vec![edge("back", 0)],
    ]);
    assert_eq!(
        g.shortest_cycle(0, &[0, 1, 2, 3], system),
        Some(vec![(0, 0)])
    );
    let untimed = |e: &CheckEdge<bool>| e.is_system && !e.is_timer;
    assert_eq!(
        g.shortest_cycle(0, &[0, 1, 2, 3], untimed),
        Some(vec![(0, 2), (3, 0)])
    );
    let cycle = g
        .shortest_cycle(1, &[0, 1, 2], untimed)
        .expect("cycle through node 1");
    assert_eq!(cycle, [(1, 0), (2, 0), (0, 1)]);
    assert_eq!(walk(&g, 1, &cycle), 1);
    assert_eq!(g.shortest_cycle(0, &[0, 1], untimed), None);
}

#[test]
fn shortest_path_within_stays_inside_the_members() {
    let g = graph(vec![
        vec![edge("self", 0), edge("shortcut", 3), edge("a", 1)],
        vec![edge("b", 2)],
        vec![],
        vec![edge("d", 2)],
    ]);
    assert_eq!(
        g.shortest_path_within(0, 2, &[0, 1, 2], system),
        Some(vec![(0, 2), (1, 0)])
    );
    assert_eq!(g.shortest_path_within(0, 0, &[0], system), Some(vec![]));
    assert_eq!(g.shortest_path_within(0, 2, &[0, 2], system), None);
    // Both ends must be members, even for a direct edge or an empty path.
    assert_eq!(g.shortest_path_within(0, 1, &[1], system), None);
    assert_eq!(g.shortest_path_within(0, 1, &[0], system), None);
    assert_eq!(g.shortest_path_within(0, 0, &[1], system), None);
}

#[test]
fn blocked_component_is_not_a_resting_place() {
    // Both leaves have no edges, but the search was pruned in node 2.
    let mut g = graph(vec![vec![edge("a", 1), edge("b", 2)], vec![], vec![]]);
    assert_eq!(resting_entries(&g), [1, 2]);
    g.nodes[2].sleep_blocked = true;
    assert_eq!(resting_entries(&g), [1]);

    // One pruned member, whichever it is, blocks a whole component.
    for pruned in [0, 1] {
        let mut g = graph(vec![vec![timer("a", 1)], vec![timer("b", 0)]]);
        assert_eq!(resting_entries(&g), [0]);
        g.nodes[pruned].sleep_blocked = true;
        assert!(resting_entries(&g).is_empty(), "node {pruned} was pruned");
    }
}

#[test]
fn shortest_cycle_prefers_fewer_steps_over_edge_order() {
    // The first edge of node 0 starts the two-step cycle, the second a
    // three-step one.
    let g = graph(vec![
        vec![edge("short", 1), edge("long", 2)],
        vec![edge("back", 0)],
        vec![edge("on", 3)],
        vec![edge("back", 0)],
    ]);
    assert_eq!(
        g.shortest_cycle(0, &[0, 1, 2, 3], system),
        Some(vec![(0, 0), (1, 0)])
    );
}

#[test]
fn equally_distant_forbidden_edges_resolve_to_the_lowest_node() {
    let g = graph(vec![
        vec![edge("a", 1), edge("b", 2)],
        vec![forbidden("from 1", 0)],
        vec![forbidden("from 2", 0)],
    ]);
    let paths = g.shortest_paths();
    let comps = g.components(system);
    assert_eq!(
        g.forbidden_edge_at_rest(&comps, comps.component_of(0), &paths, |f| *f),
        Some((1, 0))
    );
}

#[test]
fn edge_into_a_finished_component_does_not_merge_it() {
    // Node 2 reaches node 1 only after node 1's component is complete.
    let g = graph(vec![
        vec![edge("a", 1), edge("b", 2)],
        vec![],
        vec![edge("c", 1)],
    ]);
    assert_eq!(g.components(system).ids().len(), 3);
}

#[test]
fn failing_resting_property_is_reached_by_an_indexed_path() {
    // The property fails in states 1 and 3, but the system rests only in 2 and 3.
    let holds = [true, false, true, false];
    let g = graph(vec![
        vec![edge("step", 1), edge("step", 2)],
        vec![edge("step", 3)],
        vec![],
        vec![],
    ]);
    let failing: Vec<usize> = resting_entries(&g)
        .into_iter()
        .filter(|&node| !holds[node])
        .collect();
    assert_eq!(failing, [3]);
    let path = g.shortest_paths().path_to(3);
    assert_eq!(path, [(0, 0), (1, 0)]);
    assert_eq!(walk(&g, 0, &path), 3);
}

#[test]
fn equally_labelled_edges_replay_by_index() {
    // Node 1 has two "write" steps back to itself. Only the second one has the
    // forbidden effect.
    let g = graph(vec![
        vec![edge("start", 1)],
        vec![edge("write", 1), forbidden("write", 1)],
    ]);
    let comps = g.components(system);
    let paths = g.shortest_paths();
    let resting = comps.component_of(1);
    let witness = g
        .forbidden_edge_at_rest(&comps, resting, &paths, |forbidden| *forbidden)
        .expect("forbidden edge");
    assert_eq!(witness, (1, 1));

    // Concrete steps of the model, by node and edge index.
    let deltas = [vec![0], vec![0, 1]];
    let replay = |edges: &[EdgeRef]| edges.iter().map(|&(v, i)| deltas[v][i]).sum::<i32>();
    let mut trace = paths.path_to(witness.0);
    trace.push(witness);
    assert_eq!(g.labels(&trace), ["start", "write"]);
    assert_eq!(replay(&trace), 1, "the indexed witness reproduces");

    let first_with_label = g.nodes[1]
        .edges
        .iter()
        .position(|e| e.label == g.edge(witness).label)
        .expect("label");
    assert_eq!(first_with_label, 0);
    assert_eq!(
        replay(&[(0, 0), (1, first_with_label)]),
        0,
        "the first edge with that label is a different step"
    );
}

#[test]
fn equally_labelled_edges_stay_distinct_in_paths_and_cycles() {
    let g = graph(vec![vec![edge("step", 1), edge("step", 0)], vec![]]);
    assert_eq!(g.shortest_cycle(0, &[0], system), Some(vec![(0, 1)]));
    assert_eq!(g.shortest_paths().path_to(1), [(0, 0)]);
}

#[test]
fn forbidden_edge_at_rest_ignores_exits_and_environment_steps_and_prefers_the_closest() {
    let g = graph(vec![
        vec![
            CheckEdge {
                is_system: false,
                ..forbidden("user", 0)
            },
            edge("a", 1),
        ],
        vec![edge("b", 2), forbidden("exit", 3)],
        vec![forbidden("far", 0), forbidden("far", 1)],
        vec![],
    ]);
    let paths = g.shortest_paths();
    let comps = g.components(system);
    let c = comps.component_of(0);
    assert_eq!(
        g.forbidden_edge_at_rest(&comps, c, &paths, |f| *f),
        Some((2, 0))
    );
    assert_eq!(
        g.forbidden_edge_at_rest(&comps, c, &paths, |_| true),
        Some((0, 1))
    );
    assert_eq!(g.forbidden_edge_at_rest(&comps, c, &paths, |_| false), None);
}

mod search {
    use std::cell::Cell;
    use std::thread::ThreadId;

    use crate::search::{Inconclusive, World, assert_equal_futures, explore, explore_on};

    thread_local! {
        static FAULTY: Cell<bool> = const { Cell::new(false) };
    }

    /// Counts to `target` by one or two. A faulty thread reports odd numbers.
    #[derive(Debug)]
    struct Counting {
        target: u32,
        max_states: usize,
        /// Reaching one of these ends the search.
        broken: &'static [u32],
    }

    const TO_NINE: Counting = Counting {
        target: 9,
        max_states: 10,
        broken: &[],
    };

    impl World for Counting {
        type Harness = (u32, ThreadId);
        type Key = u32;
        type Step = u32;
        type Effects = bool;

        fn inherit_fault() -> impl Fn() + Sync {
            let faulty = FAULTY.get();
            move || FAULTY.set(faulty)
        }

        fn name(&self) -> &'static str {
            "counting"
        }

        fn max_states(&self) -> usize {
            self.max_states
        }

        fn bounds(&self) -> String {
            String::new()
        }

        fn start(&self) -> Result<Self::Harness, Inconclusive> {
            Ok((0, std::thread::current().id()))
        }

        fn key(harness: &Self::Harness) -> u32 {
            harness.0
        }

        fn apply(harness: &mut Self::Harness, step: &u32) -> Result<bool, Inconclusive> {
            assert_eq!(harness.1, std::thread::current().id());
            harness.0 += step;
            Ok(FAULTY.get() && harness.0 % 2 == 1)
        }

        fn enabled(&self, _prefix: &[u32], key: &u32) -> Result<Vec<u32>, Inconclusive> {
            if self.broken.contains(key) {
                return Err(Inconclusive(format!("{key} is broken")));
            }
            Ok((1..=2).filter(|step| key + step <= self.target).collect())
        }

        fn is_system(_step: &u32) -> bool {
            true
        }

        fn is_timer(_step: &u32) -> bool {
            false
        }

        fn is_good(key: &u32) -> bool {
            *key > 0
        }
    }

    #[test]
    fn the_graph_does_not_depend_on_the_number_of_threads() {
        let one = explore_on(&TO_NINE, 1).unwrap();
        assert_eq!(one.keys, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(one.edge_count(), 17);
        for threads in [2, 5, 64] {
            let many = explore_on(&TO_NINE, threads).unwrap();
            assert_eq!(many.keys, one.keys);
            assert_eq!(many.steps, one.steps);
            assert!(many.edges().eq(one.edges()));
        }
        assert_equal_futures(&TO_NINE, 5);
    }

    #[test]
    fn search_threads_inherit_the_fault_of_the_caller() {
        FAULTY.set(true);
        let found = explore(&TO_NINE).unwrap();
        FAULTY.set(false);
        assert!(found.edges().all(|(_, _, odd, to)| *odd == (to % 2 == 1)));
    }

    #[test]
    fn a_search_that_fails_reports_its_first_state() {
        let failure = |world: Counting| explore_on(&world, 4).err().unwrap().0;
        // 3 and 4 are equally deep, and 3 is found first.
        let broken = Counting {
            broken: &[4, 3],
            ..TO_NINE
        };
        assert_eq!(failure(broken), "3 is broken");
        let capped = Counting {
            max_states: 9,
            ..TO_NINE
        };
        assert_eq!(failure(capped), "counting needs more than 9 states");
    }
}
