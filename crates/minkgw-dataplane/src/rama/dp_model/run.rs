//! Runs a scenario and reports the result.

use std::time::Instant;

use minkgw_model_check::search::{Exploration, World, explore};

use super::Seen;

pub(super) fn explored<W: World<Effects = Seen>>(world: &W) -> Exploration<W> {
    explore(world).unwrap_or_else(|e| panic!("{}: {e}", world.name()))
}

/// The shortest path to a violation: its steps and a description.
pub(super) fn violation<W: World<Effects = Seen>>(
    found: &Exploration<W>,
) -> Option<(Vec<W::Step>, String)> {
    let paths = found.graph.shortest_paths();
    let edges = found.graph.nodes.iter().enumerate().flat_map(|(n, node)| {
        let bad = |i: &usize| node.edges[*i].effect.violation.is_some();
        (0..node.edges.len()).filter(bad).map(move |i| (n, i))
    });
    let last = edges.min_by_key(|&(n, _)| paths.distance(n))?;
    let mut path = paths.path_to(last.0);
    path.push(last);
    let mut text = String::from("COUNTEREXAMPLE\n");
    for &step in &path {
        let edge = found.graph.edge(step);
        text.push_str(&format!("  {}: {:?}\n", edge.label, edge.effect.events));
    }
    let why = found.graph.edge(last).effect.violation.as_deref();
    text.push_str(why.unwrap_or_default());
    Some((found.steps_of(&path), text))
}

/// Check every step, and that all work ends once the environment stops: system
/// steps form no cycle, and a state without one is good.
pub(super) fn assert_holds<W: World<Effects = Seen>>(world: &W) -> Exploration<W> {
    let started = Instant::now();
    let found = explored(world);
    let components = found.graph.components(|edge| edge.is_system);
    let stuck = (0..found.keys.len()).find(|&n| {
        let rests = !found.graph.nodes[n].edges.iter().any(|e| e.is_system);
        components.is_cyclic(components.component_of(n)) || (rests && !W::is_good(&found.keys[n]))
    });
    let failure = violation(&found).map(|(_, text)| text);
    println!(
        "dp_model scenario=\"{}\" {} states={} edges={} runtime={:.2?} verdict={}",
        world.name(),
        world.bounds(),
        found.keys.len(),
        found.edge_count(),
        started.elapsed(),
        if failure.is_none() && stuck.is_none() {
            "PASS"
        } else {
            "FAIL"
        },
    );
    if let Some(text) = failure {
        panic!("{}: {text}", world.name());
    }
    if let Some(n) = stuck {
        let path = found.steps_of(&found.graph.shortest_paths().path_to(n));
        panic!("COUNTEREXAMPLE {}: stuck after {path:?}", world.name());
    }
    found
}
