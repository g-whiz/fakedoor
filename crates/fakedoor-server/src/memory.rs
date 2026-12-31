//! Memory that requests share and take without waiting.

use std::sync::Arc;

use fakedoor_graph::Room;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Content does not count up to this size, because the limits on connections and
/// on lasting requests bound the memory of small content.
pub(crate) const SMALL_BYTES: usize = 64 * 1024;
/// The unit in which the memory is counted.
const UNIT_BYTES: usize = 1024;

/// The share of one request, which is free again when it is dropped.
#[derive(Default)]
pub(crate) struct Share(Option<OwnedSemaphorePermit>);

/// A number of bytes that all requests share.
pub(crate) struct Memory {
    /// The units that are free.
    free: Arc<Semaphore>,
    /// All units.
    units: usize,
}

const fn units(bytes: usize) -> usize {
    if bytes <= SMALL_BYTES {
        0
    } else {
        bytes.div_ceil(UNIT_BYTES)
    }
}

impl Share {
    fn units(&self) -> usize {
        self.0.as_ref().map_or(0, OwnedSemaphorePermit::num_permits)
    }

    /// Returns what the share covers beyond `bytes`.
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        let surplus = self.units().saturating_sub(units(bytes));
        if let Some(permit) = &mut self.0 {
            drop(permit.split(surplus));
        }
    }
}

impl Memory {
    pub(crate) fn new(bytes: usize) -> Self {
        let units = bytes.div_ceil(UNIT_BYTES).min(Semaphore::MAX_PERMITS);
        Self {
            free: Arc::new(Semaphore::new(units)),
            units,
        }
    }

    /// Lets `share` cover at least `bytes` in total, if so much is free.
    ///
    /// It never waits, because several requests that each hold a part of the
    /// memory could wait for each other.
    pub(crate) fn cover(&self, share: &mut Share, bytes: usize) -> Room {
        let units = units(bytes);
        if units > self.units {
            return Room::Insufficient;
        }
        let missing = units.saturating_sub(share.units());
        let more = u32::try_from(missing)
            .ok()
            .and_then(|missing| Arc::clone(&self.free).try_acquire_many_owned(missing).ok());
        match (more, &mut share.0) {
            (None, _) => return Room::Occupied,
            (Some(more), Some(permit)) => permit.merge(more),
            (more, permit) => *permit = more,
        }
        Room::Reserved
    }
}

#[cfg(test)]
mod tests {
    use super::{Memory, Room, SMALL_BYTES, Share};

    #[test]
    fn share_grows_while_memory_is_free_and_returns_it_at_its_end() {
        let memory = Memory::new(3 * SMALL_BYTES);
        let (mut first, mut second) = (Share::default(), Share::default());
        let cover = |share: &mut Share, bytes| memory.cover(share, bytes);
        assert_eq!(cover(&mut first, 2 * SMALL_BYTES), Room::Reserved);
        assert_eq!(cover(&mut second, SMALL_BYTES + 1025), Room::Occupied);
        assert_eq!(cover(&mut second, SMALL_BYTES), Room::Reserved);
        assert_eq!(cover(&mut first, 3 * SMALL_BYTES), Room::Reserved);
        assert_eq!(cover(&mut first, 3 * SMALL_BYTES + 1), Room::Insufficient);
        first.shrink_to(2 * SMALL_BYTES - 1024);
        assert_eq!(cover(&mut second, SMALL_BYTES + 1025), Room::Occupied);
        assert_eq!(cover(&mut second, SMALL_BYTES + 1024), Room::Reserved);
        drop(first);
        assert_eq!(cover(&mut second, 3 * SMALL_BYTES), Room::Reserved);
    }
}
