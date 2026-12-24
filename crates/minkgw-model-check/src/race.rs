//! Forces the interleaving of OS threads (MIP-0004 §5.1).
//!
//! The code under test calls [`checkpoint`] between a read and the update that
//! relies on it. A test installs a [`Gate`] on a worker thread. The worker then
//! stops at the named checkpoint until the test releases it. On every other
//! thread a checkpoint does nothing.
//!
//! A model that tries every interleaving runs its workers as [`Stepped`]
//! threads instead, which stop at each checkpoint on their list.

use std::cell::RefCell;
use std::panic::resume_unwind;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

/// Bounds the wait for a checkpoint, so a missed one fails the test.
const PATIENCE: Duration = Duration::from_secs(10);

thread_local! {
    static GATES: RefCell<Vec<Gate>> = const { RefCell::new(Vec::new()) };
    static STOPS: RefCell<Option<Stops>> = const { RefCell::new(None) };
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

/// The checkpoints at which a [`Stepped`] thread still has to stop.
struct Stops {
    left: Vec<&'static str>,
    reached: Sender<&'static str>,
    released: Receiver<()>,
}

/// A worker thread that runs from one checkpoint to the next. Dropping it lets
/// the worker run to its end and waits for that.
pub struct Stepped<T> {
    reached: Receiver<&'static str>,
    release: Option<Sender<()>>,
    thread: Option<JoinHandle<T>>,
}

/// Where a step of a worker ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress<T> {
    At(&'static str),
    Done(T),
}

impl<T: Send + 'static> Stepped<T> {
    /// A worker that will do `work`. Each entry of `stops` stops it once at the
    /// checkpoint of that name. It must hold no lock there that another worker
    /// needs, so a checkpoint that is also passed with a lock held may only be
    /// listed as often as it is passed without.
    pub fn new(stops: Vec<&'static str>, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (reached_tx, reached_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = release_rx.recv();
            let stops = Stops {
                left: stops,
                reached: reached_tx,
                released: release_rx,
            };
            STOPS.with_borrow_mut(|slot| *slot = Some(stops));
            work()
        });
        Self {
            reached: reached_rx,
            release: Some(release_tx),
            thread: Some(thread),
        }
    }

    /// Run the worker until its next stop or its end. A panic of the worker
    /// goes on in the caller.
    pub fn step(&mut self) -> Progress<T> {
        let release = self.release.as_ref().expect("the worker has not ended");
        // A worker that has panicked is reported by the join below.
        let _ = release.send(());
        match self.reached.recv_timeout(PATIENCE) {
            Ok(name) => Progress::At(name),
            Err(RecvTimeoutError::Timeout) => panic!("a worker is blocked between checkpoints"),
            Err(RecvTimeoutError::Disconnected) => {
                self.release = None;
                let thread = self.thread.take().expect("joined once");
                Progress::Done(thread.join().unwrap_or_else(|panic| resume_unwind(panic)))
            }
        }
    }
}

impl<T> Drop for Stepped<T> {
    fn drop(&mut self) {
        self.release = None;
        // After a failed step the worker may be blocked for ever.
        if let Some(thread) = self.thread.take().filter(|_| !std::thread::panicking()) {
            let _ = thread.join();
        }
    }
}

/// Stops the thread if its gate names this checkpoint. The gate is used up, so
/// a retry passes. Callers must not hold a lock here.
pub fn checkpoint(name: &str) {
    STOPS.with_borrow_mut(|stops| {
        let Some(stops) = stops else { return };
        if let Some(next) = stops.left.iter().position(|stop| *stop == name) {
            let _ = stops.reached.send(stops.left.swap_remove(next));
            let _ = stops.released.recv();
        }
    });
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
    fn a_stepped_worker_stops_as_often_as_listed() {
        let passes = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = passes.clone();
        let mut worker = Stepped::new(vec!["read", "retry", "read"], move || {
            for name in ["read", "other", "read", "read"] {
                checkpoint(name);
                passes.fetch_add(1, Ordering::SeqCst);
            }
            "done"
        });
        assert_eq!(
            seen.load(Ordering::SeqCst),
            0,
            "it waits for its first step"
        );
        assert_eq!(worker.step(), Progress::At("read"));
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        assert_eq!(worker.step(), Progress::At("read"));
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        assert_eq!(worker.step(), Progress::Done("done"));
        assert_eq!(seen.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn a_dropped_worker_runs_to_its_end() {
        let passes = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = passes.clone();
        let mut worker = Stepped::new(vec!["read", "read"], move || {
            for _ in 0..2 {
                checkpoint("read");
                passes.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert_eq!(worker.step(), Progress::At("read"));
        drop(worker);
        assert_eq!(seen.load(Ordering::SeqCst), 2);
    }

    #[test]
    #[should_panic(expected = "the worker failed")]
    fn a_panic_of_a_stepped_worker_reaches_the_caller() {
        Stepped::new(Vec::new(), || panic!("the worker failed")).step();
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
