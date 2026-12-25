//! What a run has to do, as a snapshot of the directory gives it.

use std::collections::BTreeMap;

use super::mapping::MappedValue;
use super::{ObjectKey, Resource};
use crate::id::{Guid, ObjectId};

/// What a run has to reach for one object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Goal {
    /// The target holds the object with its current values.
    Provision,
    /// A soft-deleted user is disabled and has the changed name.
    Retire,
    /// A user that left the scope is disabled.
    Release,
    /// The resource is deleted.
    Remove,
    /// The target is not told that the object left the scope.
    Skip,
}

/// The manager of a user as the directory has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Manager {
    Unmapped,
    Nobody,
    User(ObjectId),
}

/// One object for a run, with the values from the start of the run.
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) resource: Resource,
    pub(crate) id: ObjectId,
    pub(crate) created: u64,
    pub(crate) goal: Goal,
    pub(crate) values: Vec<MappedValue>,
    pub(crate) manager: Manager,
}

impl Item {
    pub(super) const fn key(&self) -> ObjectKey {
        (self.resource, self.id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberKind {
    User,
    DeletedUser,
    Group,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Member {
    pub(crate) id: ObjectId,
    pub(crate) kind: MemberKind,
}

/// The members of one group as the directory has them.
#[derive(Debug)]
pub(crate) struct Membership {
    pub(crate) group: ObjectId,
    pub(crate) members: Vec<Member>,
    /// Whether `members` holds all of them, so that others have to go.
    pub(crate) is_complete: bool,
    /// Whether the run processes the group itself too.
    pub(crate) is_listed: bool,
}

/// A lookup of a random value, which tests the credentials.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Probe {
    pub(crate) resource: Resource,
    pub(crate) value: Guid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlanKind {
    TestConnection,
    /// A cycle over the directory as it was at the change `sequence`.
    Cycle {
        sequence: u64,
    },
    OnDemand,
}

/// A user with a manager who can lose the resource in the run.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectReport {
    pub(crate) user: ObjectId,
    pub(crate) is_in_scope: bool,
}

/// Everything that a run needs from the directory.
#[derive(Debug)]
pub(crate) struct Plan {
    pub(crate) kind: PlanKind,
    pub(crate) items: Vec<Item>,
    pub(crate) memberships: Vec<Membership>,
    /// The users whose manager each user is.
    pub(crate) direct_reports: BTreeMap<ObjectId, Vec<DirectReport>>,
}
