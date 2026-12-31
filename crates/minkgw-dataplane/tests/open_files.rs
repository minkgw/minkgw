//! The dataplane takes as many open files as it may, whatever soft limit the
//! container runtime gives it.

#![cfg(target_os = "linux")]

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The soft and the hard limit of open files of process `pid`.
fn open_files_limits(pid: u32) -> (String, String) {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))
        .unwrap();
    let mut values = line.split_whitespace().map(str::to_string);
    (values.next().unwrap(), values.next().unwrap())
}

#[test]
fn the_dataplane_raises_its_limit_of_open_files() {
    // It waits for its first config, which never comes.
    let start = format!(
        "ulimit -Sn 512 && exec '{}'",
        env!("CARGO_BIN_EXE_minkgw-dataplane")
    );
    let dataplane = Command::new("sh")
        .args(["-c", &start])
        .env("CONTROLLER_ADDR", "127.0.0.1:1")
        .stderr(Stdio::null())
        .spawn()
        .map(Killed)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        // The shell has lowered the limit before the dataplane takes its place.
        let program = std::fs::read_to_string(format!("/proc/{}/comm", dataplane.0.id())).unwrap();
        let (soft, hard) = open_files_limits(dataplane.0.id());
        assert_ne!(hard, "512", "this test needs a higher hard limit");
        if program.starts_with("minkgw") && soft == hard {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the limit is still {soft} of {hard}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
