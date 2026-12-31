//! The owners of the groups, applications, and service principals of a tenant.

use std::collections::{BTreeSet, HashMap};

use super::Tenant;
use super::change_log::ChangeKind;
use super::directory::ObjectType;
use crate::control::{ControlError, Property};
use crate::id::{Guid, ObjectId};
use crate::time::UnixTime;

/// Which object owns which, also for deleted objects, which come back with
/// their owners and with what they own.
#[derive(Debug, Default)]
pub(super) struct Owners {
    /// The owners of each object.
    by_object: HashMap<ObjectId, BTreeSet<ObjectId>>,
    /// The objects of each owner.
    by_owner: HashMap<ObjectId, BTreeSet<ObjectId>>,
    count: usize,
}

impl Owners {
    pub(super) const fn count(&self) -> usize {
        self.count
    }

    fn of(&self, object: ObjectId) -> impl Iterator<Item = ObjectId> {
        self.by_object.get(&object).into_iter().flatten().copied()
    }

    fn insert(&mut self, object: ObjectId, owner: ObjectId) {
        if self.by_object.entry(object).or_default().insert(owner) {
            self.by_owner.entry(owner).or_default().insert(object);
            self.count = self.count.saturating_add(1);
        }
    }

    fn remove(&mut self, object: ObjectId, owner: ObjectId) -> bool {
        let removed = take(&mut self.by_object, object, owner);
        if removed {
            take(&mut self.by_owner, owner, object);
            self.count = self.count.saturating_sub(1);
        }
        removed
    }

    /// Removes the owners of `id`, and `id` as an owner of anything.
    pub(super) fn forget(&mut self, id: ObjectId) {
        for owner in self.by_object.get(&id).cloned().unwrap_or_default() {
            self.remove(id, owner);
        }
        for object in self.by_owner.get(&id).cloned().unwrap_or_default() {
            self.remove(object, id);
        }
    }
}

/// Removes `value` from the set of `key`, and a set that is then empty.
fn take(sets: &mut HashMap<ObjectId, BTreeSet<ObjectId>>, key: ObjectId, value: ObjectId) -> bool {
    let Some(set) = sets.get_mut(&key) else {
        return false;
    };
    let removed = set.remove(&value);
    if set.is_empty() {
        sets.remove(&key);
    }
    removed
}

impl Tenant {
    /// The owners of an object, without deleted ones.
    pub(super) fn owners(&self, object: ObjectId) -> Vec<ObjectId> {
        self.owners
            .of(object)
            .filter(|owner| self.object_type(*owner).is_some())
            .collect()
    }

    fn can_own(&self, id: ObjectId) -> bool {
        matches!(
            self.object_type(id),
            Some(ObjectType::User | ObjectType::ServicePrincipal)
        )
    }

    /// The owners that `object` would have after `change`, or `None` without a
    /// change.
    ///
    /// # Errors
    ///
    /// Returns an error for an ID that can own nothing or appears twice, and
    /// for a reached limit, also with `new_members` in the same change.
    pub(super) fn changed_owners(
        &self,
        object: ObjectId,
        change: Property<Vec<Guid>>,
        new_members: usize,
    ) -> Result<Option<BTreeSet<ObjectId>>, ControlError> {
        let ids = match change {
            Property::Absent => return Ok(None),
            Property::Null => Vec::new(),
            Property::Set(ids) => ids,
        };
        let mut owners = BTreeSet::new();
        for (index, id) in ids.into_iter().map(ObjectId).enumerate() {
            let field = || format!("owners[{index}]");
            if !self.can_own(id) {
                return Err(ControlError::invalid(
                    field(),
                    "no user or service principal has this object ID",
                ));
            }
            if !owners.insert(id) {
                return Err(ControlError::conflict(field(), "the owner appears twice"));
            }
        }
        let current: BTreeSet<_> = self.owners(object).into_iter().collect();
        let added = owners.difference(&current).count();
        let lost = current.difference(&owners).count();
        self.check_membership_room(new_members.saturating_add(added).saturating_sub(lost))?;
        Ok(Some(owners))
    }

    /// Makes `owners` the visible owners of an object. Its deleted owners stay,
    /// because a request cannot know them.
    pub(super) fn set_owners(
        &mut self,
        object: (ObjectType, ObjectId),
        owners: Option<BTreeSet<ObjectId>>,
        now: UnixTime,
    ) {
        let Some(owners) = owners else {
            return;
        };
        let current: BTreeSet<_> = self.owners(object.1).into_iter().collect();
        for owner in current.difference(&owners) {
            self.owners.remove(object.1, *owner);
            self.history
                .record_relation(object, ChangeKind::OwnerRemoved(owner.0), now);
        }
        for owner in owners.difference(&current) {
            self.owners.insert(object.1, *owner);
            self.history
                .record_relation(object, ChangeKind::OwnerAdded(owner.0), now);
        }
    }

    /// The type of a group, an application, or a service principal.
    fn owned_type(&self, id: ObjectId) -> Result<ObjectType, ControlError> {
        self.object_type(id)
            .filter(|kind| *kind != ObjectType::User)
            .ok_or_else(|| ControlError::not_found("object"))
    }

    pub(super) fn add_owner(
        &mut self,
        object: ObjectId,
        owner: ObjectId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let kind = self.owned_type(object)?;
        if !self.can_own(owner) {
            return Err(ControlError::invalid(
                "id",
                "no user or service principal has this object ID",
            ));
        }
        if self.owners(object).contains(&owner) {
            return Err(ControlError::conflict("id", "the object has this owner"));
        }
        self.check_membership_room(1)?;
        self.owners.insert(object, owner);
        self.history
            .record_relation((kind, object), ChangeKind::OwnerAdded(owner.0), now);
        Ok(())
    }

    pub(super) fn remove_owner(
        &mut self,
        object: ObjectId,
        owner: ObjectId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let kind = self.owned_type(object)?;
        if self.object_type(owner).is_none() || !self.owners.remove(object, owner) {
            return Err(ControlError::not_found("owner"));
        }
        self.history
            .record_relation((kind, object), ChangeKind::OwnerRemoved(owner.0), now);
        Ok(())
    }
}
