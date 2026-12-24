//! The inputs that pick a request's backend and mirrors.
//!
//! Planning and forwarding draw them from one [`Choices`], so that a test can
//! script, and replay, what [`WorkerChoices`] leaves to the worker's history
//! and to chance.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

thread_local! {
    // Each worker walks its own rotation, so the proportions hold per worker
    // without a shared atomic that every request would bounce between cores.
    static POSITION: Cell<u64> = const { Cell::new(0) };
}

/// Supplies the positions of a rotation over weighted backends.
pub trait Positions {
    /// The next position. Drawn only for a list with a backend that may get
    /// traffic.
    fn position(&mut self) -> u64;
}

pub trait Choices: Positions {
    /// A uniform sample in `[0.0, 1.0)`. Drawn only for a mirror that gets some
    /// requests but not all.
    fn roll(&mut self) -> f64;
}

/// The choices of production: the current worker's rotation and random rolls.
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkerChoices;

impl Positions for WorkerChoices {
    fn position(&mut self) -> u64 {
        POSITION.with(|next| {
            let position = next.get();
            next.set(position.wrapping_add(1));
            position
        })
    }
}

impl Choices for WorkerChoices {
    fn roll(&mut self) -> f64 {
        rand::random()
    }
}

/// A rotation that all workers share, as each TCP and UDP target has one.
impl Positions for &AtomicU64 {
    fn position(&mut self) -> u64 {
        self.fetch_add(1, Ordering::Relaxed)
    }
}

/// Restart the current thread's rotation.
#[cfg(test)]
pub(crate) fn reset_position() {
    POSITION.set(0);
}

/// How far a [`Script`] has been read.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Drawn {
    pub(crate) positions: usize,
    pub(crate) rolls: usize,
}

/// Choices written down in advance. An unexpected draw panics.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Script {
    pub(crate) positions: Vec<u64>,
    pub(crate) rolls: Vec<f64>,
    pub(crate) drawn: Drawn,
}

#[cfg(test)]
impl Script {
    pub(crate) fn new(positions: &[u64], rolls: &[f64]) -> Self {
        Self {
            positions: positions.to_vec(),
            rolls: rolls.to_vec(),
            drawn: Drawn::default(),
        }
    }

    pub(crate) fn assert_used_up(&self) {
        let all = Drawn {
            positions: self.positions.len(),
            rolls: self.rolls.len(),
        };
        assert_eq!(self.drawn, all);
    }
}

#[cfg(test)]
impl Positions for Script {
    fn position(&mut self) -> u64 {
        let next = self.positions.get(self.drawn.positions);
        self.drawn.positions += 1;
        *next.expect("an unexpected draw of a position")
    }
}

#[cfg(test)]
impl Choices for Script {
    fn roll(&mut self) -> f64 {
        let next = self.rolls.get(self.drawn.rolls);
        self.drawn.rolls += 1;
        *next.expect("an unexpected roll")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_returns_its_position_before_it_moves_on_and_wraps() {
        reset_position();
        let mut worker = WorkerChoices;
        assert_eq!([worker.position(), worker.position()], [0, 1]);
        POSITION.set(u64::MAX);
        assert_eq!([worker.position(), worker.position()], [u64::MAX, 0]);
    }

    #[test]
    fn workers_do_not_share_their_position() {
        reset_position();
        WorkerChoices.position();
        let other = std::thread::spawn(|| WorkerChoices.position());
        assert_eq!(other.join().unwrap(), 0);
        assert_eq!(WorkerChoices.position(), 1);
    }

    #[test]
    fn rolls_are_samples_of_the_unit_interval() {
        assert!((0..1000).all(|_| (0.0..1.0).contains(&WorkerChoices.roll())));
    }
}
