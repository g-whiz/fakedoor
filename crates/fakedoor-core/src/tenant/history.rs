//! The order in which the users and groups of a tenant were created and
//! changed, so that provisioning can tell what is new.

use std::collections::{BTreeSet, HashMap};

use crate::id::ObjectId;

/// The time in seconds after which a deleted user is gone for good, 30 days.
const RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;

/// The place of one object in the history. A larger number is later.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Stamp {
    pub(crate) created: u64,
    pub(crate) changed: u64,
    /// The last restore of a deleted user, or 0.
    pub(crate) restored: u64,
}

#[derive(Debug, Default)]
pub(crate) struct History {
    sequence: u64,
    stamps: HashMap<ObjectId, Stamp>,
    /// The offset of the emulated clock in seconds at each deletion.
    deleted: HashMap<ObjectId, u64>,
}

impl History {
    /// The number of the last change in the tenant.
    pub(crate) const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) fn stamp(&self, id: ObjectId) -> Stamp {
        self.stamps.get(&id).copied().unwrap_or_default()
    }

    /// Records a change of the object `id`, which can be its creation.
    pub(super) fn record_change(&mut self, id: ObjectId) {
        self.sequence = self.sequence.saturating_add(1);
        let sequence = self.sequence;
        let stamp = self.stamps.entry(id).or_insert(Stamp {
            created: sequence,
            ..Stamp::default()
        });
        stamp.changed = sequence;
    }

    pub(super) fn record_deletion(&mut self, id: ObjectId, offset_seconds: u64) {
        self.record_change(id);
        self.deleted.insert(id, offset_seconds);
    }

    pub(super) fn record_restore(&mut self, id: ObjectId) {
        self.record_change(id);
        self.deleted.remove(&id);
        let sequence = self.sequence;
        if let Some(stamp) = self.stamps.get_mut(&id) {
            stamp.restored = sequence;
        }
    }

    pub(super) fn forget(&mut self, id: ObjectId) {
        self.stamps.remove(&id);
        self.deleted.remove(&id);
    }

    /// The deleted users whose retention is over once the clock has the offset
    /// `offset_seconds`.
    pub(super) fn expired(&self, offset_seconds: u64) -> BTreeSet<ObjectId> {
        self.deleted
            .iter()
            .filter(|(_, at)| offset_seconds.saturating_sub(**at) >= RETENTION_SECONDS)
            .map(|(id, _)| *id)
            .collect()
    }
}
