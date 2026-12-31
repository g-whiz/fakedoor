//! The users and groups of a tenant.

use std::collections::BTreeSet;
use std::iter;
use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use super::Tenant;
use super::change_log::ChangeKind;
use super::deletion::changed_properties;
use super::directory::ObjectType;
use crate::control::{ControlError, ControlErrorCode, List, Object, Property};
use crate::error::Aadsts;
use crate::group::{Group, GroupSpec, GroupView, MemberSpec, MemberView};
use crate::id::{ClientId, Guid, ObjectId, RoleId};
use crate::model::{Application, ServicePrincipal};
use crate::time::UnixTime;
use crate::user::{LONGEST_PRINCIPAL_NAME, User, UserSpec, UserView, name_key};

/// Each membership and each ownership is stored twice, so their number needs a
/// limit of its own.
const MOST_MEMBERSHIPS: usize = 100_000;

/// The owners that an entry of a seed names, with the field of the entry.
pub(super) type SentOwners = (String, (ObjectType, ObjectId), Property<Vec<Guid>>);

impl Tenant {
    /// Creates the users of a new tenant, whose managers can come later in the
    /// list.
    pub(super) fn create_users(
        &mut self,
        specs: Vec<Object<UserSpec>>,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let mut managers = Vec::new();
        for (index, Object(mut spec)) in specs.into_iter().enumerate() {
            let manager = spec.take_manager();
            let id = self
                .create_user(spec, now)
                .map_err(|error| error.within(&format!("users[{index}]")))?;
            managers.push((id, manager));
        }
        for (index, (id, manager)) in managers.into_iter().enumerate() {
            let Property::Set(manager) = manager else {
                continue;
            };
            self.refuse_unknown_manager(Some(ObjectId(manager)))
                .map_err(|error| error.within(&format!("users[{index}]")))?;
            if let Some(user) = self.users.get_mut(&id) {
                Arc::make_mut(user).manager = Some(ObjectId(manager));
            }
        }
        Ok(())
    }

    pub(crate) fn users(&self) -> List<UserView<'_>> {
        List {
            value: self.users.values().map(|user| user.view()).collect(),
        }
    }

    /// The enabled users in the order of their user principal names.
    pub(crate) fn enabled_users(&self) -> impl Iterator<Item = &User> {
        self.user_names
            .values()
            .filter_map(|id| self.users.get(id))
            .map(Arc::as_ref)
            .filter(|user| user.is_enabled)
    }

    /// The user `id`, if the user may sign in and use what came from a sign-in.
    pub(crate) fn enabled_user(&self, id: ObjectId) -> Result<&User, Aadsts> {
        self.users
            .get(&id)
            .map(Arc::as_ref)
            .filter(|user| user.is_enabled)
            .ok_or(Aadsts::UserDisabled)
    }

    /// The user whom a token names by `object`, its claim `oid`, or else by
    /// `subject`, its pairwise claim `sub` for `application`. A user in `oid`
    /// can be absent from the tenant.
    pub(crate) fn user_in_token(
        &self,
        object: Option<ObjectId>,
        subject: Option<&str>,
        application: ClientId,
    ) -> Option<ObjectId> {
        object.or_else(|| {
            let subject = subject?;
            let mut ids = self.users.keys();
            ids.find(|id| self.subject(**id, application) == subject)
                .copied()
        })
    }

    /// The user that the parameter `login_hint` names, by the user principal
    /// name or by the claim of that name.
    pub(crate) fn hinted_user(&self, hint: &str) -> Option<ObjectId> {
        if hint.len() > LONGEST_PRINCIPAL_NAME {
            return None;
        }
        self.user_names.get(&name_key(hint)).copied().or_else(|| {
            let id = BASE64_URL_SAFE_NO_PAD.decode(hint).ok()?;
            let id = ObjectId(Guid::parse(str::from_utf8(&id).ok()?)?);
            let user = self.users.get(&id)?;
            (user.login_hint() == hint).then_some(id)
        })
    }

    pub(crate) fn user(&self, id: ObjectId) -> Result<&User, ControlError> {
        self.users
            .get(&id)
            .map(Arc::as_ref)
            .ok_or_else(|| ControlError::not_found("user"))
    }

    pub(crate) fn create_user(
        &mut self,
        spec: UserSpec,
        now: UnixTime,
    ) -> Result<ObjectId, ControlError> {
        let id = self.object_id(spec.id);
        let user = User::from_spec(id, spec, now)?;
        self.refuse_unknown_manager(user.manager)?;
        self.refuse_taken_name(&user)?;
        self.reserve_object_id(id)?;
        self.store_user(user);
        self.history.record_creation((ObjectType::User, id), now);
        Ok(id)
    }

    pub(crate) fn update_user(
        &mut self,
        id: ObjectId,
        spec: UserSpec,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let current = self.user(id)?;
        let user = current.updated(spec)?;
        if user.manager != current.manager {
            self.refuse_unknown_manager(user.manager)?;
        }
        self.refuse_taken_name(&user)?;
        let changed = changed_properties(&current.view(), &user.view());
        let replaced = name_key(&current.principal_name);
        self.user_names.remove(&replaced);
        self.store_user(user);
        self.history
            .record_update((ObjectType::User, id), &changed, now);
        Ok(())
    }

    pub(super) fn store_user(&mut self, user: User) {
        self.user_names
            .insert(name_key(&user.principal_name), user.id);
        self.users.insert(user.id, Arc::new(user));
    }

    pub(super) fn refuse_taken_name(&self, user: &User) -> Result<(), ControlError> {
        let owner = self.user_names.get(&name_key(&user.principal_name));
        if owner.is_some_and(|owner| *owner != user.id) {
            return Err(ControlError::conflict(
                "userPrincipalName",
                "another user has this name",
            ));
        }
        Ok(())
    }

    fn refuse_unknown_manager(&self, manager: Option<ObjectId>) -> Result<(), ControlError> {
        if manager.is_some_and(|manager| !self.users.contains_key(&manager)) {
            return Err(ControlError::invalid(
                "manager",
                "no user has this object ID",
            ));
        }
        Ok(())
    }

    /// Ends every session of a user, and what came from it until `now`.
    pub(crate) fn revoke_sessions(
        &mut self,
        id: ObjectId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let user = self
            .users
            .get_mut(&id)
            .ok_or_else(|| ControlError::not_found("user"))?;
        Arc::make_mut(user).revocations.add(now);
        self.sign_ins.forget_users(&BTreeSet::from([id]));
        Ok(())
    }

    /// Finds the user that `autoApproveUser` names by the object ID or the user
    /// principal name. The object ID of the user `current`, whom the application
    /// has already, is valid even while that user is deleted.
    pub(super) fn auto_approve_user(
        &self,
        name: Property<String>,
        current: Option<ObjectId>,
    ) -> Result<Property<ObjectId>, ControlError> {
        let name = match name {
            Property::Absent => return Ok(Property::Absent),
            Property::Null => return Ok(Property::Null),
            Property::Set(name) => name,
        };
        Guid::parse(&name)
            .map(ObjectId)
            .filter(|id| current == Some(*id) || self.users.contains_key(id))
            .or_else(|| self.user_names.get(&name_key(&name)).copied())
            .map(Property::Set)
            .ok_or_else(|| {
                ControlError::invalid(
                    "autoApproveUser",
                    "no user has this object ID or user principal name",
                )
            })
    }

    /// Creates the groups of a new tenant, whose members can be groups later in
    /// the list. The caller sets the owners, which do not exist yet.
    pub(super) fn create_groups(
        &mut self,
        specs: Vec<Object<GroupSpec>>,
        now: UnixTime,
    ) -> Result<Vec<SentOwners>, ControlError> {
        let mut members = Vec::new();
        let mut owners = Vec::new();
        for (index, Object(mut spec)) in specs.into_iter().enumerate() {
            let field = format!("groups[{index}]");
            let ids = spec.take_members();
            let sent = spec.take_owners();
            let id = self
                .create_group(spec, now)
                .map_err(|error| error.within(&field))?;
            members.push((id, ids));
            owners.push((field, (ObjectType::Group, id), sent));
        }
        for ((group, ids), (field, ..)) in members.into_iter().zip(&owners) {
            self.check_members(group, &ids)
                .map_err(|error| error.within(field))?;
            self.insert_members(group, &ids, now);
        }
        Ok(owners)
    }

    pub(super) fn group_view<'a>(&self, group: &'a Group) -> GroupView<'a> {
        group.view(self.owners(group.id))
    }

    pub(crate) fn groups(&self) -> List<GroupView<'_>> {
        List {
            value: self
                .groups
                .values()
                .map(|group| self.group_view(group))
                .collect(),
        }
    }

    pub(crate) fn group(&self, id: ObjectId) -> Result<&Group, ControlError> {
        self.groups
            .get(&id)
            .map(Arc::as_ref)
            .ok_or_else(|| ControlError::not_found("group"))
    }

    pub(crate) fn create_group(
        &mut self,
        mut spec: GroupSpec,
        now: UnixTime,
    ) -> Result<ObjectId, ControlError> {
        let members = spec.take_members();
        let owners = spec.take_owners();
        let id = self.object_id(spec.id);
        let group = Group::from_spec(id, spec, now)?;
        self.refuse_taken_id(id)?;
        self.check_members(id, &members)?;
        let owners = self.changed_owners(id, owners, members.len())?;
        self.reserve_object_id(id)?;
        self.groups.insert(id, Arc::new(group));
        let object = (ObjectType::Group, id);
        self.history.record_creation(object, now);
        self.insert_members(id, &members, now);
        self.set_owners(object, owners, now);
        Ok(id)
    }

    /// Fails unless all of `members` can join `group`, which can be a new
    /// one.
    fn check_members(&self, group: ObjectId, members: &[Guid]) -> Result<(), ControlError> {
        let mut seen = BTreeSet::new();
        for (index, id) in members.iter().enumerate() {
            let field = format!("members[{index}]");
            self.check_member(group, ObjectId(*id))
                .map_err(|error| error.within(&field))?;
            if !seen.insert(id) {
                return Err(member_conflict().within(&field));
            }
        }
        self.check_membership_room(members.len())
    }

    fn check_member(&self, group: ObjectId, id: ObjectId) -> Result<(), ControlError> {
        if id == group {
            return Err(ControlError::invalid(
                "id",
                "a group cannot be a member of itself",
            ));
        }
        if self.member(id).is_none() {
            return Err(ControlError::invalid(
                "id",
                "no user or group has this object ID",
            ));
        }
        if self.has_member(group, id) {
            return Err(member_conflict());
        }
        Ok(())
    }

    pub(super) fn has_member(&self, group: ObjectId, id: ObjectId) -> bool {
        let members = self.members_of.get(&group);
        members.is_some_and(|members| members.contains(&id))
    }

    /// The members of a group, also the deleted ones.
    pub(super) fn member_ids(&self, group: ObjectId) -> impl Iterator<Item = ObjectId> {
        self.members_of.get(&group).into_iter().flatten().copied()
    }

    /// Fails if `count` more members and owners would exceed the limit.
    pub(super) fn check_membership_room(&self, count: usize) -> Result<(), ControlError> {
        let held = self.membership_count.saturating_add(self.owners.count());
        if count > 0 && held.saturating_add(count) > MOST_MEMBERSHIPS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("the tenant holds the limit of {MOST_MEMBERSHIPS} members and owners"),
            ));
        }
        Ok(())
    }

    fn insert_members(&mut self, group: ObjectId, members: &[Guid], now: UnixTime) {
        for member in members {
            let id = ObjectId(*member);
            self.members_of.entry(group).or_default().insert(id);
            self.groups_of.entry(id).or_default().insert(group);
            self.membership_count = self.membership_count.saturating_add(1);
            self.history.record_relation(
                (ObjectType::Group, group),
                ChangeKind::MemberAdded(*member),
                now,
            );
        }
    }

    pub(crate) fn update_group(
        &mut self,
        id: ObjectId,
        mut spec: GroupSpec,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let owners = spec.take_owners();
        let current = self.group(id)?;
        let group = current.updated(spec)?;
        let changed = changed_properties(&current.view(Vec::new()), &group.view(Vec::new()));
        let owners = self.changed_owners(id, owners, 0)?;
        self.groups.insert(id, Arc::new(group));
        let object = (ObjectType::Group, id);
        self.history.record_update(object, &changed, now);
        self.set_owners(object, owners, now);
        Ok(())
    }

    /// Removes a group, deleted or not, with its memberships and its role
    /// assignments.
    pub(crate) fn delete_group(&mut self, id: ObjectId, now: UnixTime) -> Result<(), ControlError> {
        if !self.groups.contains_key(&id) && !self.deleted_groups.contains_key(&id) {
            return Err(ControlError::not_found("group"));
        }
        self.purge(&BTreeSet::from([id]), now);
        Ok(())
    }

    /// The members of a group, without deleted ones.
    pub(crate) fn members(&self, group: ObjectId) -> Result<List<MemberView<'_>>, ControlError> {
        self.group(group)?;
        let members = self.member_ids(group);
        Ok(List {
            value: members.filter_map(|id| self.member(id)).collect(),
        })
    }

    fn member(&self, id: ObjectId) -> Option<MemberView<'_>> {
        let user = self.users.get(&id).map(|user| MemberView {
            kind: ObjectType::User.odata_type(),
            id,
            display_name: user.profile.display_name.as_deref(),
        });
        user.or_else(|| {
            self.groups.get(&id).map(|group| MemberView {
                kind: ObjectType::Group.odata_type(),
                id,
                display_name: Some(&group.display_name),
            })
        })
    }

    pub(crate) fn add_member(
        &mut self,
        group: ObjectId,
        spec: &MemberSpec,
        now: UnixTime,
    ) -> Result<MemberView<'_>, ControlError> {
        let id = ObjectId(spec.id);
        self.group(group)?;
        self.check_member(group, id)?;
        self.check_membership_room(1)?;
        self.insert_members(group, &[spec.id], now);
        self.member(id)
            .ok_or_else(|| ControlError::not_found("member"))
    }

    /// Adds all of `members` to `group`, or none of them.
    pub(crate) fn add_members(
        &mut self,
        group: ObjectId,
        members: &[Guid],
        now: UnixTime,
    ) -> Result<(), ControlError> {
        self.group(group)?;
        self.check_members(group, members)?;
        self.insert_members(group, members, now);
        Ok(())
    }

    pub(crate) fn delete_member(
        &mut self,
        group: ObjectId,
        member: ObjectId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        self.group(group)?;
        self.member(member)
            .ok_or_else(|| ControlError::not_found("member"))?;
        let removed = self
            .members_of
            .get_mut(&group)
            .is_some_and(|members| members.remove(&member));
        if !removed {
            return Err(ControlError::not_found("member"));
        }
        if let Some(groups) = self.groups_of.get_mut(&member) {
            groups.remove(&group);
        }
        self.membership_count = self.membership_count.saturating_sub(1);
        self.history.record_relation(
            (ObjectType::Group, group),
            ChangeKind::MemberRemoved(member.0),
            now,
        );
        Ok(())
    }

    /// The groups of which the object `id` is a direct member, without deleted
    /// ones.
    pub(super) fn direct_groups(&self, id: ObjectId) -> impl Iterator<Item = ObjectId> {
        self.groups_of
            .get(&id)
            .into_iter()
            .flatten()
            .copied()
            .filter(|group| self.groups.contains_key(group))
    }

    /// The object `id` itself, then the groups of which it is a direct member.
    pub(super) fn with_direct_groups(&self, id: ObjectId) -> impl Iterator<Item = ObjectId> {
        iter::once(id).chain(self.direct_groups(id))
    }

    /// Whether the user or the service principal `member` has any app role of
    /// `application`, directly or as a direct member of a group.
    pub(crate) fn is_assigned(
        &self,
        member: ObjectId,
        application: &Application,
        principal: ObjectId,
    ) -> bool {
        self.with_direct_groups(member)
            .any(|holder| self.has_any_role(holder, application, principal))
    }

    /// Fails if `client` admits only assigned users and `user` is not assigned
    /// to it.
    pub(crate) fn check_user_assignment(
        &self,
        user: &User,
        client: &Application,
        principal: &ServicePrincipal,
    ) -> Result<(), Aadsts> {
        if principal.app_role_assignment_required
            && !self.is_assigned(user.id, client, principal.id)
        {
            return Err(Aadsts::UserNotAssigned {
                client: client.app_id,
                client_name: client.display_name.clone(),
                user: user.principal_name.clone(),
            });
        }
        Ok(())
    }

    /// Whether the user or group `holder` itself has any app role of
    /// `application`.
    pub(super) fn has_any_role(
        &self,
        holder: ObjectId,
        application: &Application,
        principal: ObjectId,
    ) -> bool {
        let roles = application.app_roles.iter().map(|role| role.id);
        roles
            .chain([RoleId::DEFAULT])
            .any(|role| self.assigned.contains(&(holder, principal, role)))
    }
}

fn member_conflict() -> ControlError {
    ControlError::conflict("id", "the group has this member")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::Tenant;
    use crate::control::ControlErrorCode;
    use crate::emulator::Limits;
    use crate::entropy::Entropy;
    use crate::graph_permission::GraphPermissions;
    use crate::group::MemberSpec;
    use crate::id::{Guid, ObjectId};
    use crate::time::UnixTime;

    const NOW: UnixTime = UnixTime::EPOCH;

    #[test]
    fn membership_counts_until_its_group_or_its_member_goes() {
        let [ada, ben, group, other] = [1, 2, 3, 4].map(Guid::from_u128);
        let spec = json!({
            "users": [{"id": ada, "userPrincipalName": "ada@alpha.test"},
                {"id": ben, "userPrincipalName": "ben@alpha.test"}],
            "groups": [{"id": group, "displayName": "a", "members": [ada, ben, other]},
                {"id": other, "displayName": "b", "members": [ada]}],
        });
        let spec = serde_json::from_value(spec).expect("the tenant is valid");
        let entropy = Entropy::from([7; 32]);
        let mut tenant = Tenant::from_spec(
            spec,
            &entropy,
            Limits::default(),
            GraphPermissions::default(),
            NOW,
        )
        .expect("the tenant is valid");
        assert_eq!(tenant.membership_count, 4);
        let [ada, ben, group, other] = [ada, ben, group, other].map(ObjectId);
        tenant
            .delete_member(group, ben, NOW)
            .expect("ben is a member");
        assert_eq!(tenant.membership_count, 3);
        tenant.delete_softly(ada, NOW).expect("ada exists");
        assert_eq!(tenant.membership_count, 3);
        tenant.purge_deleted(ada, NOW).expect("ada is deleted");
        assert_eq!(tenant.membership_count, 1);
        tenant.delete_group(group, NOW).expect("the group exists");
        assert_eq!(tenant.membership_count, 0);

        tenant.membership_count = 100_000;
        let member = MemberSpec { id: ben.0 };
        let error = tenant
            .add_member(other, &member, NOW)
            .err()
            .expect("the limit is reached");
        assert_eq!(error.code(), ControlErrorCode::LimitExceeded);
        tenant.membership_count -= 1;
        tenant
            .add_member(other, &member, NOW)
            .expect("there is room");
    }
}
