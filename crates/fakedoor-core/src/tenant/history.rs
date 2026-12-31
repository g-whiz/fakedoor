//! The changes of the directory: a log for whoever follows them, and the last
//! change of each object, so that provisioning can tell what is new.

use std::collections::{BTreeSet, HashMap};

use super::change_log::{Change, ChangeKind, ChangeLog};
use super::directory::ObjectType;
use crate::id::{Guid, ObjectId};
use crate::time::UnixTime;

/// The time in seconds after which a deleted object is gone for good, 30 days.
const RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;

/// The place of one object in the history. A larger number is later.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Stamp {
    pub(crate) created: u64,
    pub(crate) changed: u64,
    /// The last restore of a deleted object, or 0.
    pub(crate) restored: u64,
}

#[derive(Debug)]
pub(crate) struct History {
    /// The identifier of this history, which no later tenant with the same ID
    /// has.
    id: Guid,
    sequence: u64,
    stamps: HashMap<ObjectId, Stamp>,
    /// The offset of the emulated clock in seconds at each soft delete.
    deleted: HashMap<ObjectId, u64>,
    log: ChangeLog,
}

impl History {
    pub(super) fn new(id: Guid) -> Self {
        Self {
            id,
            sequence: 0,
            stamps: HashMap::new(),
            deleted: HashMap::new(),
            log: ChangeLog::default(),
        }
    }

    pub(super) const fn id(&self) -> Guid {
        self.id
    }

    /// The number of the last change in the tenant.
    pub(crate) const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) fn stamp(&self, id: ObjectId) -> Stamp {
        self.stamps.get(&id).copied().unwrap_or_default()
    }

    pub(super) fn since(&self, sequence: u64) -> Option<impl Iterator<Item = &Change>> {
        (sequence <= self.sequence)
            .then(|| self.log.since(sequence))
            .flatten()
    }

    /// Makes the object `id` due for provisioning, as every write does, also one
    /// that changes nothing.
    pub(super) fn touch(&mut self, id: ObjectId) {
        let sequence = self.advance();
        let stamp = self.stamps.entry(id).or_insert(Stamp {
            created: sequence,
            ..Stamp::default()
        });
        stamp.changed = sequence;
    }

    fn advance(&mut self) -> u64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }

    fn log(&mut self, (kind, id): (ObjectType, ObjectId), change: ChangeKind, now: UnixTime) {
        self.log.push(self.sequence, now, (kind, id.0), change);
    }

    pub(super) fn record_creation(&mut self, object: (ObjectType, ObjectId), now: UnixTime) {
        self.touch(object.1);
        self.log(object, ChangeKind::Created, now);
    }

    /// Records a write of an object that gave new values to `properties`.
    pub(super) fn record_update(
        &mut self,
        object: (ObjectType, ObjectId),
        properties: &[impl AsRef<str>],
        now: UnixTime,
    ) {
        self.touch(object.1);
        if !properties.is_empty() {
            let change = self.log.update_of(properties);
            self.log(object, change, now);
        }
    }

    /// Records a soft delete at the offset `offset_seconds` of the clock.
    pub(super) fn record_deletion(
        &mut self,
        object: (ObjectType, ObjectId),
        offset_seconds: u64,
        now: UnixTime,
    ) {
        self.touch(object.1);
        self.deleted.insert(object.1, offset_seconds);
        self.log(object, ChangeKind::Deleted, now);
    }

    pub(super) fn record_restore(&mut self, object: (ObjectType, ObjectId), now: UnixTime) {
        self.touch(object.1);
        self.deleted.remove(&object.1);
        let sequence = self.sequence;
        if let Some(stamp) = self.stamps.get_mut(&object.1) {
            stamp.restored = sequence;
        }
        self.log(object, ChangeKind::Restored, now);
    }

    pub(super) fn record_purge(&mut self, object: (ObjectType, ObjectId), now: UnixTime) {
        self.stamps.remove(&object.1);
        self.deleted.remove(&object.1);
        self.advance();
        self.log(object, ChangeKind::DeletedPermanently, now);
    }

    /// Records a new or a lost member or owner of `object`, which is no change
    /// of the object itself for provisioning.
    pub(super) fn record_relation(
        &mut self,
        object: (ObjectType, ObjectId),
        change: ChangeKind,
        now: UnixTime,
    ) {
        self.advance();
        self.log(object, change, now);
    }

    /// The deleted objects whose retention is over once the clock has the offset
    /// `offset_seconds`.
    pub(super) fn expired(&self, offset_seconds: u64) -> BTreeSet<ObjectId> {
        self.deleted
            .iter()
            .filter(|(_, at)| offset_seconds.saturating_sub(**at) >= RETENTION_SECONDS)
            .map(|(id, _)| *id)
            .collect()
    }
}
