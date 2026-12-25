//! The users and groups of a tenant.

use std::collections::BTreeSet;
use std::iter;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use super::Tenant;
use crate::control::{ControlError, ControlErrorCode, List, Object, Property};
use crate::error::Aadsts;
use crate::group::{Group, GroupSpec, MemberSpec, MemberView};
use crate::id::{ClientId, Guid, ObjectId, RoleId};
use crate::model::{Application, ServicePrincipal};
use crate::time::UnixTime;
use crate::user::{LONGEST_PRINCIPAL_NAME, User, UserSpec, UserView, name_key};

/// Each membership is stored twice, so their number needs a limit of its own.
const MOST_MEMBERSHIPS: usize = 100_000;

impl Tenant {
    /// Creates the users of a new tenant, whose managers can come later in the
    /// list.
    pub(super) fn create_users(
        &mut self,
        specs: Vec<Object<UserSpec>>,
    ) -> Result<(), ControlError> {
        let mut managers = Vec::new();
        for (index, Object(mut spec)) in specs.into_iter().enumerate() {
            let manager = spec.take_manager();
            let user = self
                .create_user(spec)
                .map_err(|error| error.within(&format!("users[{index}]")))?;
            managers.push((user.id, manager));
        }
        for (index, (id, manager)) in managers.into_iter().enumerate() {
            let Property::Set(manager) = manager else {
                continue;
            };
            self.refuse_unknown_manager(Some(ObjectId(manager)))
                .map_err(|error| error.within(&format!("users[{index}]")))?;
            if let Some(user) = self.users.get_mut(&id) {
                user.manager = Some(ObjectId(manager));
            }
        }
        Ok(())
    }

    pub(crate) fn users(&self) -> List<UserView<'_>> {
        List {
            value: self.users.values().map(User::view).collect(),
        }
    }

    /// The enabled users in the order of their user principal names.
    pub(crate) fn enabled_users(&self) -> impl Iterator<Item = &User> {
        self.user_names
            .values()
            .filter_map(|id| self.users.get(id))
            .filter(|user| user.is_enabled)
    }

    /// The user `id`, if the user may sign in and use what came from a sign-in.
    pub(crate) fn enabled_user(&self, id: ObjectId) -> Result<&User, Aadsts> {
        self.users
            .get(&id)
            .filter(|user| user.is_enabled)
            .ok_or(Aadsts::UserDisabled)
    }

    /// The user whose pairwise subject for `application` is `subject`.
    pub(crate) fn user_with_subject(
        &self,
        subject: &str,
        application: ClientId,
    ) -> Option<ObjectId> {
        let mut ids = self.users.keys();
        ids.find(|id| self.subject(**id, application) == subject)
            .copied()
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
            .ok_or_else(|| ControlError::not_found("user"))
    }

    pub(crate) fn create_user(&mut self, spec: UserSpec) -> Result<&User, ControlError> {
        let id = self.object_id(spec.id);
        let user = User::from_spec(id, spec)?;
        self.refuse_unknown_manager(user.manager)?;
        self.refuse_taken_name(&user)?;
        self.reserve_object_id(user.id)?;
        Ok(self.store_user(user))
    }

    pub(crate) fn update_user(
        &mut self,
        id: ObjectId,
        spec: UserSpec,
    ) -> Result<&User, ControlError> {
        let current = self.user(id)?;
        let user = current.updated(spec)?;
        if user.manager != current.manager {
            self.refuse_unknown_manager(user.manager)?;
        }
        self.refuse_taken_name(&user)?;
        let replaced = name_key(&current.principal_name);
        self.user_names.remove(&replaced);
        Ok(self.store_user(user))
    }

    fn store_user(&mut self, user: User) -> &User {
        self.history.record_change(user.id);
        self.user_names
            .insert(name_key(&user.principal_name), user.id);
        self.users.entry(user.id).insert_entry(user).into_mut()
    }

    fn refuse_taken_name(&self, user: &User) -> Result<(), ControlError> {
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
        user.revocations.add(now);
        self.sign_ins.forget_users(&BTreeSet::from([id]));
        Ok(())
    }

    /// Moves a user to the deleted objects. What refers to the user stays, and
    /// works again after a restore.
    pub(crate) fn delete_user(&mut self, id: ObjectId) -> Result<(), ControlError> {
        let user = self
            .users
            .remove(&id)
            .ok_or_else(|| ControlError::not_found("user"))?;
        self.user_names.remove(&name_key(&user.principal_name));
        self.deleted_users.insert(id, user);
        self.history.record_deletion(id, self.offset_seconds);
        Ok(())
    }

    pub(crate) fn deleted_user(&self, id: ObjectId) -> Result<&User, ControlError> {
        self.deleted_users
            .get(&id)
            .ok_or_else(|| ControlError::not_found("deleted user"))
    }

    pub(crate) fn restore_user(&mut self, id: ObjectId) -> Result<&User, ControlError> {
        self.refuse_taken_name(self.deleted_user(id)?)?;
        let user = self
            .deleted_users
            .remove(&id)
            .ok_or_else(|| ControlError::not_found("deleted user"))?;
        self.history.record_restore(id);
        Ok(self.store_user(user))
    }

    /// Removes a deleted user with everything that refers to the user.
    pub(crate) fn purge_user(&mut self, id: ObjectId) -> Result<(), ControlError> {
        if !self.deleted_users.contains_key(&id) {
            return Err(ControlError::not_found("deleted user"));
        }
        self.purge_users(&BTreeSet::from([id]));
        Ok(())
    }

    /// Removes the deleted users among `ids`, as [`Self::purge_user`] does.
    pub(super) fn purge_users(&mut self, ids: &BTreeSet<ObjectId>) {
        for id in ids {
            self.deleted_users.remove(id);
            self.object_ids.remove(id);
            self.history.forget(*id);
            self.leave_groups(*id);
        }
        self.remove_references(ids);
        self.sign_ins.forget_users(ids);
        self.codes.forget_users(ids);
        self.refresh_tokens.forget_users(ids);
        let is_purged = |id: Option<ObjectId>| id.is_some_and(|id| ids.contains(&id));
        for user in self
            .users
            .values_mut()
            .chain(self.deleted_users.values_mut())
        {
            if is_purged(user.manager) {
                user.manager = None;
                self.history.record_change(user.id);
            }
        }
        for application in self.applications.values_mut() {
            if is_purged(application.auto_approve_user) {
                application.auto_approve_user = None;
            }
        }
    }

    /// Finds the user that `autoApproveUser` names by the object ID or the user
    /// principal name.
    pub(super) fn auto_approve_user(
        &self,
        name: Property<String>,
    ) -> Result<Property<ObjectId>, ControlError> {
        let name = match name {
            Property::Absent => return Ok(Property::Absent),
            Property::Null => return Ok(Property::Null),
            Property::Set(name) => name,
        };
        Guid::parse(&name)
            .map(ObjectId)
            .filter(|id| self.users.contains_key(id))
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
    /// the list.
    pub(super) fn create_groups(
        &mut self,
        specs: Vec<Object<GroupSpec>>,
    ) -> Result<(), ControlError> {
        let mut members = Vec::new();
        for (index, Object(mut spec)) in specs.into_iter().enumerate() {
            let ids = spec.take_members();
            let group = self
                .insert_group(spec)
                .map_err(|error| error.within(&format!("groups[{index}]")))?;
            members.push((group, ids));
        }
        for (index, (group, ids)) in members.into_iter().enumerate() {
            self.add_members(group, ids)
                .map_err(|error| error.within(&format!("groups[{index}]")))?;
        }
        Ok(())
    }

    pub(crate) fn groups(&self) -> List<&Group> {
        List {
            value: self.groups.values().collect(),
        }
    }

    pub(crate) fn group(&self, id: ObjectId) -> Result<&Group, ControlError> {
        self.groups
            .get(&id)
            .ok_or_else(|| ControlError::not_found("group"))
    }

    pub(crate) fn create_group(&mut self, mut spec: GroupSpec) -> Result<&Group, ControlError> {
        let members = spec.take_members();
        let id = self.insert_group(spec)?;
        if let Err(error) = self.add_members(id, members) {
            self.delete_group(id)?;
            return Err(error);
        }
        self.group(id)
    }

    fn insert_group(&mut self, spec: GroupSpec) -> Result<ObjectId, ControlError> {
        let id = self.object_id(spec.id);
        let group = Group::from_spec(id, spec)?;
        self.reserve_object_id(id)?;
        self.history.record_change(id);
        self.groups.insert(id, group);
        Ok(id)
    }

    fn add_members(&mut self, group: ObjectId, members: Vec<Guid>) -> Result<(), ControlError> {
        for (index, id) in members.into_iter().enumerate() {
            self.add_member(group, &MemberSpec { id })
                .map_err(|error| error.within(&format!("members[{index}]")))?;
        }
        Ok(())
    }

    pub(crate) fn update_group(
        &mut self,
        id: ObjectId,
        spec: GroupSpec,
    ) -> Result<&Group, ControlError> {
        let group = self
            .groups
            .get_mut(&id)
            .ok_or_else(|| ControlError::not_found("group"))?;
        group.update(spec)?;
        self.history.record_change(id);
        Ok(group)
    }

    /// Removes a group with its memberships and its role assignments.
    pub(crate) fn delete_group(&mut self, id: ObjectId) -> Result<(), ControlError> {
        let group = self
            .groups
            .remove(&id)
            .ok_or_else(|| ControlError::not_found("group"))?;
        self.object_ids.remove(&id);
        self.history.forget(id);
        self.membership_count = self.membership_count.saturating_sub(group.members.len());
        for member in group.members {
            if let Some(groups) = self.groups_of.get_mut(&member) {
                groups.remove(&id);
            }
        }
        self.leave_groups(id);
        self.remove_references(&BTreeSet::from([id]));
        Ok(())
    }

    /// Ends the memberships of the user or group `member`.
    fn leave_groups(&mut self, member: ObjectId) {
        for id in self.groups_of.remove(&member).unwrap_or_default() {
            if let Some(group) = self.groups.get_mut(&id)
                && group.members.remove(&member)
            {
                self.membership_count = self.membership_count.saturating_sub(1);
            }
        }
    }

    /// The members of a group, without deleted users.
    pub(crate) fn members(&self, group: ObjectId) -> Result<List<MemberView<'_>>, ControlError> {
        let members = &self.group(group)?.members;
        Ok(List {
            value: members.iter().filter_map(|id| self.member(*id)).collect(),
        })
    }

    fn member(&self, id: ObjectId) -> Option<MemberView<'_>> {
        let user = self.users.get(&id).map(|user| MemberView {
            kind: "#microsoft.graph.user",
            id,
            display_name: user.profile.display_name.as_deref(),
        });
        user.or_else(|| {
            self.groups.get(&id).map(|group| MemberView {
                kind: "#microsoft.graph.group",
                id,
                display_name: Some(&group.display_name),
            })
        })
    }

    pub(crate) fn add_member(
        &mut self,
        group: ObjectId,
        spec: &MemberSpec,
    ) -> Result<MemberView<'_>, ControlError> {
        let id = ObjectId(spec.id);
        let members = &self.group(group)?.members;
        if self.member(id).is_none() {
            return Err(ControlError::invalid(
                "id",
                "no user or group has this object ID",
            ));
        }
        if id == group {
            return Err(ControlError::invalid(
                "id",
                "a group cannot be a member of itself",
            ));
        }
        if members.contains(&id) {
            return Err(ControlError::conflict("id", "the group has this member"));
        }
        if self.membership_count >= MOST_MEMBERSHIPS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("the groups of the tenant hold the limit of {MOST_MEMBERSHIPS} members"),
            ));
        }
        if let Some(group) = self.groups.get_mut(&group) {
            group.members.insert(id);
        }
        self.groups_of.entry(id).or_default().insert(group);
        self.membership_count = self.membership_count.saturating_add(1);
        self.member(id)
            .ok_or_else(|| ControlError::not_found("member"))
    }

    pub(crate) fn delete_member(
        &mut self,
        group: ObjectId,
        member: ObjectId,
    ) -> Result<(), ControlError> {
        self.group(group)?;
        self.member(member)
            .ok_or_else(|| ControlError::not_found("member"))?;
        let removed = self
            .groups
            .get_mut(&group)
            .is_some_and(|group| group.members.remove(&member));
        if !removed {
            return Err(ControlError::not_found("member"));
        }
        if let Some(groups) = self.groups_of.get_mut(&member) {
            groups.remove(&group);
        }
        self.membership_count = self.membership_count.saturating_sub(1);
        Ok(())
    }

    /// The object `id` itself, then the groups of which it is a direct member.
    pub(super) fn with_direct_groups(&self, id: ObjectId) -> impl Iterator<Item = ObjectId> {
        iter::once(id).chain(self.groups_of.get(&id).into_iter().flatten().copied())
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::Tenant;
    use crate::control::ControlErrorCode;
    use crate::emulator::Limits;
    use crate::entropy::Entropy;
    use crate::group::MemberSpec;
    use crate::id::{Guid, ObjectId};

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
        let mut tenant =
            Tenant::from_spec(spec, &entropy, Limits::default()).expect("the tenant is valid");
        assert_eq!(tenant.membership_count, 4);
        let [ada, ben, group, other] = [ada, ben, group, other].map(ObjectId);
        tenant.delete_member(group, ben).expect("ben is a member");
        assert_eq!(tenant.membership_count, 3);
        tenant.delete_user(ada).expect("ada exists");
        assert_eq!(tenant.membership_count, 3);
        tenant.purge_user(ada).expect("ada is deleted");
        assert_eq!(tenant.membership_count, 1);
        tenant.delete_group(group).expect("the group exists");
        assert_eq!(tenant.membership_count, 0);

        tenant.membership_count = 100_000;
        let member = MemberSpec { id: ben.0 };
        let error = tenant
            .add_member(other, &member)
            .err()
            .expect("the limit is reached");
        assert_eq!(error.code(), ControlErrorCode::LimitExceeded);
        tenant.membership_count -= 1;
        tenant.add_member(other, &member).expect("there is room");
    }
}
