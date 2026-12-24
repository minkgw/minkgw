//! Forces one interleaving of two OS threads (MIP-0004 §5.1).
//!
//! The code under test calls [`checkpoint`] between a read and the update that
//! relies on it. A test installs a [`Gate`] on a worker thread. The worker then
//! stops at the named checkpoint until the test releases it. On every other
//! thread a checkpoint does nothing.

use std::cell::RefCell;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

/// Bounds the wait for a checkpoint, so a missed one fails the test.
const PATIENCE: Duration = Duration::from_secs(10);

thread_local! {
    static GATES: RefCell<Vec<Gate>> = const { RefCell::new(Vec::new()) };
}

/// The worker's side: where it stops, once.
pub struct Gate {
    at: &'static str,
    reached: Sender<()>,
    released: Receiver<()>,
}

/// The test's side. Dropping it releases the worker, also when the test fails.
pub struct Held {
    at: &'static str,
    reached: Receiver<()>,
    _release: Sender<()>,
}

/// A gate at the checkpoint `at`, and the handle that waits for and releases
/// the worker.
pub fn gate(at: &'static str) -> (Gate, Held) {
    let (reached_tx, reached_rx) = channel();
    let (release_tx, release_rx) = channel();
    (
        Gate {
            at,
            reached: reached_tx,
            released: release_rx,
        },
        Held {
            at,
            reached: reached_rx,
            _release: release_tx,
        },
    )
}

impl Gate {
    /// Stop the current thread when it next reaches the checkpoint. Several
    /// gates at one checkpoint stop it at successive passes.
    pub fn install(self) {
        GATES.with_borrow_mut(|gates| gates.push(self));
    }
}

impl Held {
    /// Wait until the worker has stopped at its checkpoint.
    pub fn wait(&self) {
        if let Err(e) = self.reached.recv_timeout(PATIENCE) {
            panic!("no worker stopped at checkpoint '{}': {e}", self.at);
        }
    }

    pub fn release(self) {}
}

/// Stops the thread if its gate names this checkpoint. The gate is used up, so
/// a retry passes. Callers must not hold a lock here.
pub fn checkpoint(name: &str) {
    let gate = GATES.with_borrow_mut(|gates| {
        let next = gates.iter().position(|gate| gate.at == name)?;
        Some(gates.remove(next))
    });
    if let Some(gate) = gate {
        // Either channel closes only when the test has given up or released.
        let _ = gate.reached.send(());
        let _ = gate.released.recv();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn a_gated_thread_stops_once_at_its_checkpoint_until_released() {
        let steps = AtomicUsize::new(0);
        let work = || {
            for name in ["other", "read", "read"] {
                checkpoint(name);
                steps.fetch_add(1, Ordering::SeqCst);
            }
        };
        let (gate, held) = gate("read");
        std::thread::scope(|s| {
            let worker = s.spawn(|| {
                gate.install();
                work();
            });
            held.wait();
            assert_eq!(steps.load(Ordering::SeqCst), 1, "stopped before the update");
            // A thread without a gate passes the same checkpoint.
            work();
            assert_eq!(steps.load(Ordering::SeqCst), 4);
            held.release();
            worker.join().unwrap();
        });
        assert_eq!(steps.load(Ordering::SeqCst), 6);
    }

    #[test]
    #[should_panic(expected = "no worker stopped at checkpoint 'read'")]
    fn a_worker_that_misses_its_checkpoint_is_reported() {
        let (gate, held) = gate("read");
        std::thread::spawn(move || {
            gate.install();
            checkpoint("other");
        })
        .join()
        .unwrap();
        held.wait();
    }
}
