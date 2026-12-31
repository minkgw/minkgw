//! Shares of a limited number of places.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// How many times as many places as are free one holder may have.
const SHARE: usize = 9;

/// Whether a holder of `held` places gets one more while `free` ones are left.
///
/// No holder can take the last places, so a new one always finds some. One alone
/// gets nine tenths of all places. Those that come later get less, until it has
/// given some back.
pub(crate) fn may_take(held: usize, free: usize) -> bool {
    held < free.saturating_mul(SHARE)
}

/// The places for the TCP connections of all ports.
pub(crate) struct Places(Mutex<Counts>);

struct Counts {
    free: usize,
    /// By port, as long as it holds any. A port can be removed and come back
    /// while its connections stay.
    held: BTreeMap<u16, usize>,
}

/// One connection's place, until it is dropped.
pub(crate) struct Place {
    places: Arc<Places>,
    port: u16,
}

impl Places {
    pub(crate) fn new(all: usize) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Counts {
            free: all,
            held: BTreeMap::new(),
        })))
    }

    /// A place for one more connection of `port`. If there is none for it, the
    /// number that it holds.
    pub(crate) fn take(self: &Arc<Self>, port: u16) -> Result<Place, usize> {
        let mut counts = self.counts();
        let held = counts.held.get(&port).copied().unwrap_or_default();
        if !may_take(held, counts.free) {
            return Err(held);
        }
        counts.held.insert(port, held + 1);
        counts.free -= 1;
        Ok(Place {
            places: Arc::clone(self),
            port,
        })
    }

    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.counts().free
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.places.counts();
        counts.free += 1;
        if let Some(held) = counts.held.get_mut(&self.port) {
            *held -= 1;
            if *held == 0 {
                counts.held.remove(&self.port);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Let each holder take what it can get of `all` places, in turns.
    fn fill(all: usize, holders: &mut [usize]) {
        loop {
            let before = holders.to_vec();
            for i in 0..holders.len() {
                let free = all - holders.iter().sum::<usize>();
                holders[i] += usize::from(may_take(holders[i], free));
            }
            if before == holders {
                return;
            }
        }
    }

    #[test]
    fn every_holder_gets_places_whatever_the_others_take() {
        let mut one = [0];
        fill(10_000, &mut one);
        assert_eq!(one, [9_000]);

        // The second one comes when the first one has all that it can get.
        let mut two = [9_000, 0];
        fill(10_000, &mut two);
        assert_eq!(two, [9_000, 900]);
        two[0] = 3_000;
        fill(10_000, &mut two);
        assert!(two[1] > 3_600, "{two:?}");

        assert!(may_take(0, 1));
        assert!(!may_take(0, 0));
    }

    #[test]
    fn a_place_is_counted_for_its_port_until_it_is_dropped() {
        let places = Places::new(4);
        let mut first = Vec::new();
        for _ in 0..3 {
            first.push(places.take(80).ok().unwrap());
        }
        let other = places.take(443).ok().unwrap();
        assert_eq!(places.free(), 0);
        assert_eq!(places.take(80).err(), Some(3));
        assert_eq!(places.take(443).err(), Some(1));
        assert_eq!(places.take(90).err(), Some(0));

        drop(other);
        assert!(!places.counts().held.contains_key(&443));
        drop(first);
        assert_eq!(places.free(), 4);
        assert!(places.counts().held.is_empty());
    }
}
