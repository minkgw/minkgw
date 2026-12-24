//! Runs a scenario and reports the result.

use std::time::Instant;

pub(super) use minkgw_model_check::search::assert_equal_futures;

use super::explore::{Exploration, World, explore};
use super::verdict::{Counterexample, check_progress};
use super::world::Effects;

pub(super) fn explored<W: World<Effects = Effects>>(world: &W) -> Exploration<W> {
    explore(world).unwrap_or_else(|e| panic!("{e}"))
}

pub(super) fn progress<W: World<Effects = Effects>>(
    exploration: &Exploration<W>,
) -> Result<(), Counterexample> {
    check_progress(&exploration.graph, |n| W::is_good(&exploration.keys[n]))
}

pub(super) fn describe<W: World<Effects = Effects>>(
    exploration: &Exploration<W>,
    found: &Counterexample,
) -> String {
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
pub(super) fn check<W: World<Effects = Effects>>(world: &W) -> Checked<W> {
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
pub(super) fn assert_recovers<W: World<Effects = Effects>>(world: &W) -> Exploration<W> {
    let checked = check(world);
    println!("{}", checked.report);
    if let Some(failure) = checked.failure {
        panic!("{}: {failure}", world.name());
    }
    checked.exploration
}
