//! The steps for managers and members, which refer to other objects.

use std::collections::{BTreeSet, VecDeque};

use super::{ProvisioningRun, Stage, reaction, read_path, resource_path};
use crate::id::ObjectId;
use crate::provisioning::Resource;
use crate::provisioning::body::{self, ShownManager};
use crate::provisioning::job::{Finding, Link, SentMember};
use crate::provisioning::plan::{Manager, Member, MemberKind, Membership, PlanKind};
use crate::provisioning::report::{
    Code, Evidence, Failure, Purpose, Reaction, ReactionKind, ReferenceOutcome,
};
use crate::provisioning::target_id::TargetId;

/// A manager that the target may have to learn.
#[derive(Debug)]
pub(super) struct ManagerTask {
    pub(super) user: ObjectId,
    pub(super) wanted: Manager,
    /// The manager that the target last showed.
    pub(super) shown: ShownManager,
}

#[derive(Clone, Copy, Debug)]
enum MemberChange {
    Add,
    Remove,
}

/// Members to add or to remove in one PATCH, each with its target ID.
#[derive(Debug)]
pub(super) struct Batch {
    change: MemberChange,
    members: Vec<(ObjectId, TargetId)>,
    /// What was known about each of them before the PATCH.
    earlier: Vec<Option<SentMember>>,
}

/// What the target needs to know about a manager.
enum ManagerStep {
    Nothing,
    /// Set the manager to this target ID, or clear it.
    Send(Option<TargetId>),
    /// The manager has no link yet.
    Wait(ObjectId),
}

/// The members of a group that need a request or an entry in the report.
struct SortedMembers {
    /// The target IDs of all that are linked.
    present: BTreeSet<TargetId>,
    /// Those that the target lacks, or of which nobody knows whether it does.
    added: Vec<(ObjectId, TargetId)>,
    unsent: Vec<(ObjectId, ReferenceOutcome)>,
}

#[derive(Debug)]
pub(super) struct MembersTask {
    pub(super) group: ObjectId,
    batches: VecDeque<Batch>,
}

impl MembersTask {
    /// Plans a PATCH for each member of a refused batch, so that one of them
    /// does not hold up the others.
    fn split(&mut self, batch: &Batch) {
        for (member, earlier) in batch.members.iter().zip(&batch.earlier).rev() {
            self.batches.push_front(Batch {
                change: batch.change,
                members: vec![member.clone()],
                earlier: vec![*earlier],
            });
        }
    }
}

impl ProvisioningRun {
    fn compare_manager(&self, task: &ManagerTask) -> ManagerStep {
        let wanted = match task.wanted {
            Manager::Nobody | Manager::Unmapped => None,
            Manager::User(id) => match self.links.get(&(Resource::User, id)) {
                Some(link) => Some(link.target_id.clone()),
                None if self.is_another_person(&task.shown) => None,
                None => return ManagerStep::Wait(id),
            },
        };
        if task.shown.is(wanted.as_ref()) {
            ManagerStep::Nothing
        } else {
            ManagerStep::Send(wanted)
        }
    }

    /// Whether the shown manager is the resource of anyone, given that the right
    /// manager has none.
    fn is_another_person(&self, shown: &ShownManager) -> bool {
        match shown {
            ShownManager::Known(id) => self.owners.contains_key(&(Resource::User, id.clone())),
            ShownManager::Nobody | ShownManager::Unusable | ShownManager::Unread => false,
        }
    }

    pub(super) fn begin_manager(&mut self, task: ManagerTask) {
        let user = (Resource::User, task.user);
        self.awaiting_manager.remove(&task.user);
        if self.report.has_failed(user) {
            return;
        }
        let can_change = task.shown == ShownManager::Unread
            || matches!(self.compare_manager(&task), ManagerStep::Send(_));
        let needs_read = can_change && self.kind != PlanKind::OnDemand;
        if !needs_read {
            self.update_manager(task);
        } else if let Some(link) = self.links.get(&user) {
            let path = read_path(Resource::User, &link.target_id);
            self.report.set_target(user, Some(link.target_id.clone()));
            let stage = Stage::ReadForManager(task);
            self.send(stage, Purpose::Read, "GET", path, None);
        }
    }

    pub(super) fn update_manager(&mut self, task: ManagerTask) {
        let user = (Resource::User, task.user);
        let wanted = match self.compare_manager(&task) {
            ManagerStep::Nothing => {
                self.findings.push(Finding::Settled(user));
                return;
            }
            ManagerStep::Wait(manager) => {
                self.report
                    .add_reference(user, Some(manager), ReferenceOutcome::Deferred);
                return;
            }
            ManagerStep::Send(wanted) => wanted,
        };
        if let Some(link) = self.links.get(&user) {
            let body = body::manager_update(
                self.settings.target.dialect(),
                wanted.as_ref().map(TargetId::as_str),
            );
            let path = resource_path(Resource::User, &link.target_id);
            let stage = Stage::UpdateManager(task, wanted);
            self.send(stage, Purpose::Update, "PATCH", path, Some(body));
        }
    }

    pub(super) fn begin_members(&mut self, membership: Membership) {
        let group = membership.group;
        let key = (Resource::Group, group);
        if self.report.has_failed(key) {
            return;
        }
        let Some(link) = self.links.get(&key) else {
            return;
        };
        let SortedMembers {
            present,
            added,
            unsent,
        } = self.sort_members(link, membership.members);
        let mut removed: Vec<_> = link
            .members
            .iter()
            .filter(|(target_id, _)| membership.is_complete && !present.contains(target_id))
            .map(|(target_id, sent)| (sent.id, target_id.clone()))
            .collect();
        removed.sort_by_key(|(id, _)| *id);
        let size = self.settings.members_per_patch;
        let is_unclear = |(_, target_id): &(ObjectId, TargetId)| {
            let sent = link.members.get(target_id);
            sent.is_some_and(|sent| !sent.is_confirmed)
        };
        let mut batches = VecDeque::new();
        let mut unclear_batches = VecDeque::new();
        for (change, members) in [(MemberChange::Add, added), (MemberChange::Remove, removed)] {
            let (unclear, clear): (Vec<_>, Vec<_>) = members.into_iter().partition(is_unclear);
            let batch = |members: &[(ObjectId, TargetId)]| Batch {
                change,
                earlier: members
                    .iter()
                    .map(|(_, id)| link.members.get(id).copied())
                    .collect(),
                members: members.to_vec(),
            };
            batches.extend(clear.chunks(size).map(batch));
            unclear_batches.extend(unclear.chunks(1).map(batch));
        }
        batches.append(&mut unclear_batches);
        if membership.is_listed || !batches.is_empty() {
            for (id, outcome) in unsent {
                self.report.add_reference(key, Some(id), outcome);
            }
        }
        self.update_members(MembersTask { group, batches });
    }

    fn sort_members(&self, link: &Link, members: Vec<Member>) -> SortedMembers {
        let mut present = BTreeSet::new();
        let mut added = Vec::new();
        let mut unsent = Vec::new();
        for member in members {
            match (member.kind, self.links.get(&(Resource::User, member.id))) {
                (MemberKind::Group, _) => unsent.push((member.id, ReferenceOutcome::Skipped)),
                (MemberKind::User | MemberKind::DeletedUser, Some(user)) => {
                    present.insert(user.target_id.clone());
                    let sent = link.members.get(&user.target_id);
                    let has_member =
                        sent.is_some_and(|sent| sent.is_confirmed && sent.id == member.id);
                    if !has_member {
                        added.push((member.id, user.target_id.clone()));
                    }
                }
                (MemberKind::User, None) => unsent.push((member.id, ReferenceOutcome::Deferred)),
                (MemberKind::DeletedUser, None) => {}
            }
        }
        SortedMembers {
            present,
            added,
            unsent,
        }
    }

    /// Sends the next batch. Its members count as unconfirmed until the target
    /// accepts it, because a request without a clear result can have worked.
    pub(super) fn update_members(&mut self, mut task: MembersTask) {
        let group = (Resource::Group, task.group);
        let Some(target_id) = self.links.get(&group).map(|link| link.target_id.clone()) else {
            return;
        };
        let Some(batch) = task.batches.pop_front() else {
            return;
        };
        let dialect = self.settings.target.dialect();
        let ids: Vec<_> = batch.members.iter().map(|(_, id)| id.as_str()).collect();
        let body = match batch.change {
            MemberChange::Add => body::member_addition(dialect, &ids),
            MemberChange::Remove => body::member_removal(dialect, &ids),
        };
        let path = resource_path(Resource::Group, &target_id);
        self.report.set_target(group, Some(target_id));
        for (id, target_id) in &batch.members {
            let sent = SentMember {
                id: *id,
                is_confirmed: false,
            };
            self.set_member(task.group, target_id.clone(), Some(sent));
        }
        let stage = Stage::UpdateMembers(task, batch);
        self.send(stage, Purpose::Update, "PATCH", path, Some(body));
    }

    /// Goes on after an answer that accepts no member of `batch`. The members of
    /// a clearly refused batch are sent again one by one, and only a refusal of
    /// one of these fails the group.
    pub(super) fn refuse_members(
        &mut self,
        mut task: MembersTask,
        batch: Batch,
        failure: Failure,
        reason: &str,
    ) -> Reaction {
        let group = (Resource::Group, task.group);
        let is_clear = failure.is_clear_refusal();
        let can_go_on = failure.allows_another_patch();
        let reaction = if is_clear && failure.code != Code::Unauthorized && batch.members.len() > 1
        {
            task.split(&batch);
            reaction(
                ReactionKind::Continued,
                Some(failure.code),
                Evidence::Assumed,
                format!("{reason}, so each member is sent again in a PATCH of its own"),
            )
        } else {
            self.refuse(Some(group), failure, reason)
        };
        if is_clear {
            self.restore_members(task.group, batch);
        }
        if can_go_on && !self.report.is_stopped() {
            self.update_members(task);
        }
        reaction
    }

    /// Restores what was known about the members of a batch that the target
    /// refused.
    fn restore_members(&mut self, group: ObjectId, batch: Batch) {
        for ((_, target_id), sent) in batch.members.into_iter().zip(batch.earlier) {
            self.set_member(group, target_id, sent);
        }
    }

    /// Records the members of a batch that the target has accepted.
    pub(super) fn store_members(&mut self, group: ObjectId, batch: Batch) {
        for (id, target_id) in batch.members {
            let (outcome, sent) = match batch.change {
                MemberChange::Add => {
                    let sent = SentMember {
                        id,
                        is_confirmed: true,
                    };
                    (ReferenceOutcome::Added, Some(sent))
                }
                MemberChange::Remove => (ReferenceOutcome::Removed, None),
            };
            self.report
                .add_reference((Resource::Group, group), Some(id), outcome);
            self.set_member(group, target_id, sent);
        }
    }

    /// Remembers what was sent about the member of a group, or forgets it.
    pub(super) fn set_member(
        &mut self,
        group: ObjectId,
        member: TargetId,
        sent: Option<SentMember>,
    ) {
        if let Some(link) = self.links.get_mut(&(Resource::Group, group)) {
            link.set_member(member.clone(), sent);
            self.findings.push(Finding::Member(group, member, sent));
        }
    }
}
