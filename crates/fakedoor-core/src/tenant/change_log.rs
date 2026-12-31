//! The ordered record of the changes in the directory of a tenant.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use crate::id::Guid;
use crate::tenant::directory::ObjectType;
use crate::time::UnixTime;

const MOST_CHANGES: usize = 100_000;

/// What happened to a directory object.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    /// The object is new.
    Created,
    /// The properties with these names have other values, of which the manager
    /// of a user is one.
    Updated(Vec<Arc<str>>),
    /// The object can still be restored.
    Deleted,
    /// The object came back from the deleted items.
    Restored,
    /// The object is gone for good. No entry for its members and owners
    /// follows.
    DeletedPermanently,
    /// The group has this new member.
    MemberAdded(Guid),
    /// The group lost this member.
    MemberRemoved(Guid),
    /// The object has this new owner.
    OwnerAdded(Guid),
    /// The object lost this owner.
    OwnerRemoved(Guid),
}

/// One entry of the change log. It holds no value of a property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    sequence: u64,
    time: UnixTime,
    object_type: ObjectType,
    object: Guid,
    kind: ChangeKind,
}

impl Change {
    /// The place of the change. A later change has a larger number, and numbers
    /// can be missing.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The emulated time of the change.
    #[must_use]
    pub const fn time(&self) -> UnixTime {
        self.time
    }

    /// The type of the object that changed.
    #[must_use]
    pub const fn object_type(&self) -> ObjectType {
        self.object_type
    }

    /// The `id` of the object that changed.
    #[must_use]
    pub const fn object(&self) -> Guid {
        self.object
    }

    /// What happened to the object.
    #[must_use]
    pub const fn kind(&self) -> &ChangeKind {
        &self.kind
    }
}

/// The newest changes, oldest first.
#[derive(Debug, Default)]
pub(super) struct ChangeLog {
    changes: VecDeque<Change>,
    /// The number of the last change that was dropped, or 0.
    dropped: u64,
    /// Each property name that a change has used, so that the entries share it.
    names: BTreeSet<Arc<str>>,
}

impl ChangeLog {
    pub(super) fn push(
        &mut self,
        sequence: u64,
        time: UnixTime,
        (object_type, object): (ObjectType, Guid),
        kind: ChangeKind,
    ) {
        if self.changes.len() >= MOST_CHANGES
            && let Some(oldest) = self.changes.pop_front()
        {
            self.dropped = oldest.sequence;
        }
        self.changes.push_back(Change {
            sequence,
            time,
            object_type,
            object,
            kind,
        });
    }

    /// The change of the properties `names`.
    pub(super) fn update_of(&mut self, names: &[impl AsRef<str>]) -> ChangeKind {
        let shared = names.iter().map(|name| {
            let name = name.as_ref();
            if let Some(known) = self.names.get(name) {
                return Arc::clone(known);
            }
            let new: Arc<str> = name.into();
            self.names.insert(Arc::clone(&new));
            new
        });
        ChangeKind::Updated(shared.collect())
    }

    /// The changes after the number `sequence`, oldest first, or `None` if one
    /// of them was dropped.
    pub(super) fn since(&self, sequence: u64) -> Option<impl Iterator<Item = &Change>> {
        let first = self
            .changes
            .partition_point(|change| change.sequence <= sequence);
        (sequence >= self.dropped).then(|| self.changes.range(first..))
    }
}

#[cfg(test)]
mod tests {
    use super::{ChangeKind, ChangeLog, MOST_CHANGES};
    use crate::id::Guid;
    use crate::tenant::directory::ObjectType;
    use crate::time::UnixTime;

    #[test]
    fn full_log_drops_its_oldest_change_and_says_so_to_whoever_needs_it() {
        let mut log = ChangeLog::default();
        let object = (ObjectType::User, Guid::from_u128(1));
        let last = u64::try_from(MOST_CHANGES).expect("the limit is small") + 1;
        for sequence in 1..last {
            log.push(sequence, UnixTime::EPOCH, object, ChangeKind::Created);
        }
        assert_eq!(log.since(0).map(Iterator::count), Some(MOST_CHANGES));
        log.push(last, UnixTime::EPOCH, object, ChangeKind::Deleted);
        assert!(log.since(0).is_none());
        assert_eq!(log.since(1).map(Iterator::count), Some(MOST_CHANGES));
        assert_eq!(log.since(last).map(Iterator::count), Some(0));
    }
}
