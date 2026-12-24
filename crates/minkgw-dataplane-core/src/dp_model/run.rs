//! Runs a scenario and reports the result.

use std::collections::HashMap;
use std::time::Instant;

use super::explore::{Exploration, Transition, World, explore, successors};
use super::verdict::{Counterexample, check_progress};
use super::world::Effects;

pub(super) fn explored<W: World>(world: &W) -> Exploration<W> {
    explore(world).unwrap_or_else(|e| panic!("{e}"))
}

pub(super) fn progress<W: World>(exploration: &Exploration<W>) -> Result<(), Counterexample> {
    check_progress(&exploration.graph, |n| W::is_good(&exploration.keys[n]))
}

pub(super) fn describe<W: World>(exploration: &Exploration<W>, found: &Counterexample) -> String {
    found.describe(&exploration.graph, |n| &exploration.keys[n])
}

/// A finished search with its report line and, if it failed, the replayable
/// counterexample.
pub(super) struct Checked<W: World> {
    pub(super) exploration: Exploration<W>,
    pub(super) report: String,
    pub(super) failure: Option<String>,
}

/// Explore the scenario and require progress from every state.
pub(super) fn check<W: World>(world: &W) -> Checked<W> {
    let started = Instant::now();
    let exploration = explored(world);
    let failure = progress(&exploration)
        .err()
        .map(|found| describe(&exploration, &found));
    let report = format!(
        "dp_model scenario=\"{}\" {} states={} edges={} runtime={:.2?} verdict={}",
        world.name(),
        world.bounds(),
        exploration.keys.len(),
        exploration.edge_count(),
        started.elapsed(),
        if failure.is_none() { "PASS" } else { "FAIL" },
    );
    Checked {
        exploration,
        report,
        failure,
    }
}

/// Check the scenario, print its report and fail with the counterexample.
pub(super) fn assert_recovers<W: World>(world: &W) -> Exploration<W> {
    let checked = check(world);
    println!("{}", checked.report);
    if let Some(failure) = checked.failure {
        panic!("{}: {failure}", world.name());
    }
    checked.exploration
}

/// States with equal keys must behave alike, whatever events led to them: walk
/// the unmerged tree and compare every visit of a key with the first one.
pub(super) fn assert_equal_futures<W: World>(world: &W, depth: usize) {
    type Future<W> = Vec<(<W as World>::Step, Effects, <W as World>::Key)>;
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
