//! Harness for the scenarios of the performance gate (`scripts/ci/perf-gate.py`).
//!
//! The gate runs one scenario per process under callgrind, which collects
//! instructions only inside [`perf_region`]. `scripts/ci/perf-gate.py` finds
//! that function by name.

/// A named workload. The gate compares scenarios of the same name between two
/// commits, so give a scenario a new name when its workload changes, and keep
/// the name when only the API it calls changes.
pub struct Scenario {
    pub name: &'static str,
    /// Does the setup, then passes the measured work to [`perf_region`].
    pub run: fn(),
}

/// Runs `op` `iterations` times. Everything else a scenario does is not
/// measured.
#[inline(never)]
pub fn perf_region(iterations: u32, op: &mut dyn FnMut()) {
    for _ in 0..iterations {
        op();
    }
}

/// `--list` prints the scenario names and a name runs that scenario. Without
/// either, every scenario runs once in a process of its own, because some use
/// process-wide state such as the metrics registry.
pub fn main(scenarios: &[Scenario]) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--list") {
        for scenario in scenarios {
            println!("{}", scenario.name);
        }
        return;
    }
    if let Some(name) = args.iter().find(|arg| !arg.starts_with('-')) {
        let scenario = scenarios.iter().find(|s| s.name == name);
        (scenario.expect("the name of a scenario").run)();
        println!("{name}: ok");
        return;
    }
    let exe = std::env::current_exe().expect("path of this executable");
    for scenario in scenarios {
        let status = std::process::Command::new(&exe)
            .arg(scenario.name)
            .status()
            .expect("start a scenario");
        assert!(status.success(), "scenario {} failed", scenario.name);
    }
}
