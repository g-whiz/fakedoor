//! Soft deletes, restores, and permanent deletes of directory objects.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use super::Tenant;
use super::directory::ObjectType;
use crate::control::{ControlBody, ControlError, List, json_value};
use crate::id::{ClientId, ObjectId};
use crate::model::{Application, Secrets, ServicePrincipal};
use crate::time::UnixTime;
use crate::user::{User, UserSpec, name_key};

/// A deleted object with its type.
#[derive(Serialize)]
struct DeletedView {
    #[serde(rename = "@odata.type")]
    kind: &'static str,
    #[serde(flatten)]
    object: Value,
}

fn deleted_item() -> ControlError {
    ControlError::not_found("deleted object")
}

impl Tenant {
    /// The type of a deleted object that can be restored.
    pub(super) fn deleted_type(&self, id: ObjectId) -> Option<ObjectType> {
        if self.deleted_users.contains_key(&id) {
            Some(ObjectType::User)
        } else if self.deleted_groups.contains_key(&id) {
            Some(ObjectType::Group)
        } else if self.deleted_application(id).is_some() {
            Some(ObjectType::Application)
        } else if self.deleted_principals.contains_key(&id) {
            Some(ObjectType::ServicePrincipal)
        } else {
            None
        }
    }

    fn deleted_application(&self, id: ObjectId) -> Option<&Application> {
        self.deleted_applications
            .get(self.application_ids.get(&id)?)
    }

    /// The service principals of an application, also the deleted ones.
    pub(super) fn principals_of(
        &self,
        app_id: ClientId,
    ) -> impl Iterator<Item = &ServicePrincipal> {
        self.service_principals.get(&app_id).into_iter().chain(
            self.deleted_principals
                .values()
                .filter(move |principal| principal.app_id == app_id),
        )
    }

    /// The deleted objects of every type, or of the type `kind`.
    pub(crate) fn deleted_items(&self, kind: Option<ObjectType>) -> ControlBody {
        let ids = self
            .deleted_users
            .keys()
            .chain(self.deleted_groups.keys())
            .copied()
            .chain(self.deleted_applications.values().map(|item| item.id))
            .chain(self.deleted_principals.keys().copied());
        ControlBody::new(&List {
            value: ids
                .filter(|id| kind.is_none() || self.deleted_type(*id) == kind)
                .filter_map(|id| self.deleted_view(id))
                .collect(),
        })
    }

    pub(crate) fn deleted_item(&self, id: ObjectId) -> Result<ControlBody, ControlError> {
        self.deleted_view(id)
            .map(|item| ControlBody::new(&item))
            .ok_or_else(deleted_item)
    }

    fn deleted_view(&self, id: ObjectId) -> Option<DeletedView> {
        let kind = self.deleted_type(id)?;
        let object = match kind {
            ObjectType::User => json_value(&self.deleted_users.get(&id)?.view()),
            ObjectType::Group => json_value(&self.deleted_groups.get(&id)?.view(self.owners(id))),
            ObjectType::Application => json_value(
                &self
                    .deleted_application(id)?
                    .view(&Secrets::Hidden, self.owners(id)),
            ),
            ObjectType::ServicePrincipal => {
                json_value(&self.deleted_principals.get(&id)?.view(self.owners(id)))
            }
        };
        Some(DeletedView {
            kind: kind.odata_type(),
            object,
        })
    }

    /// Moves an object to the deleted ones. What refers to it stays, hidden, and
    /// works again after a restore. The service principal of an application is
    /// deleted with it.
    pub(crate) fn delete_softly(
        &mut self,
        id: ObjectId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let kind = self
            .object_type(id)
            .ok_or_else(|| ControlError::not_found("object"))?;
        match kind {
            ObjectType::User => {
                if let Some(mut user) = self.users.remove(&id) {
                    self.user_names.remove(&name_key(&user.principal_name));
                    Arc::make_mut(&mut user).lifetime.deleted = Some(now);
                    self.deleted_users.insert(id, user);
                }
            }
            ObjectType::Group => {
                if let Some(mut group) = self.groups.remove(&id) {
                    Arc::make_mut(&mut group).lifetime.deleted = Some(now);
                    self.deleted_groups.insert(id, group);
                }
            }
            ObjectType::Application => {
                let app_id = self.application_ids.get(&id).copied();
                if let Some(app_id) = app_id
                    && let Some(mut application) = self.applications.remove(&app_id)
                {
                    application.lifetime.deleted = Some(now);
                    self.deleted_applications.insert(app_id, application);
                    if let Some(principal) = self.service_principals.get(&app_id) {
                        self.delete_softly(principal.id, now)?;
                    }
                }
            }
            ObjectType::ServicePrincipal => {
                let app_id = self.principal_ids.remove(&id);
                if let Some(mut principal) =
                    app_id.and_then(|app_id| self.service_principals.remove(&app_id))
                {
                    principal.lifetime.deleted = Some(now);
                    self.deleted_principals.insert(id, principal);
                }
            }
        }
        self.history
            .record_deletion((kind, id), self.offset_seconds, now);
        Ok(())
    }

    /// Brings a deleted object back. A user can get the name `principal_name` in
    /// place of the earlier one, which another user can have taken.
    ///
    /// The service principal of an application is restored on its own.
    pub(crate) fn restore(
        &mut self,
        id: ObjectId,
        principal_name: Option<String>,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let kind = self.deleted_type(id).ok_or_else(deleted_item)?;
        if principal_name.is_some() && kind != ObjectType::User {
            return Err(ControlError::invalid(
                "userPrincipalName",
                "expected none, because only a user has this name",
            ));
        }
        match kind {
            ObjectType::User => return self.restore_user(id, principal_name, now),
            ObjectType::Group => {
                if let Some(mut group) = self.deleted_groups.remove(&id) {
                    Arc::make_mut(&mut group).lifetime.deleted = None;
                    self.groups.insert(id, group);
                }
            }
            ObjectType::Application => {
                let app_id = self.application_ids.get(&id).copied();
                if let Some(app_id) = app_id
                    && let Some(mut application) = self.deleted_applications.remove(&app_id)
                {
                    application.lifetime.deleted = None;
                    self.applications.insert(app_id, application);
                }
            }
            ObjectType::ServicePrincipal => self.restore_principal(id)?,
        }
        self.history.record_restore((kind, id), now);
        Ok(())
    }

    fn restore_user(
        &mut self,
        id: ObjectId,
        principal_name: Option<String>,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let deleted = self.deleted_users.get(&id).ok_or_else(deleted_item)?;
        let mut user = match principal_name {
            Some(name) => deleted.updated(UserSpec::renamed(name))?,
            None => User::clone(deleted),
        };
        self.refuse_taken_name(&user)?;
        let changed = changed_properties(&deleted.view(), &user.view());
        user.lifetime.deleted = None;
        self.deleted_users.remove(&id);
        self.store_user(user);
        let object = (ObjectType::User, id);
        self.history.record_restore(object, now);
        self.history.record_update(object, &changed, now);
        Ok(())
    }

    fn restore_principal(&mut self, id: ObjectId) -> Result<(), ControlError> {
        let mut principal = self
            .deleted_principals
            .get(&id)
            .cloned()
            .ok_or_else(deleted_item)?;
        let app_id = principal.app_id;
        if self.registration(app_id).is_none() {
            return Err(ControlError::invalid(
                "appId",
                "the application of the service principal is deleted",
            ));
        }
        if self.service_principals.contains_key(&app_id) {
            return Err(ControlError::conflict(
                "appId",
                "the application has a service principal",
            ));
        }
        self.deleted_principals.remove(&id);
        principal.lifetime.deleted = None;
        self.principal_ids.insert(id, app_id);
        self.service_principals.insert(app_id, principal);
        Ok(())
    }

    /// Removes a deleted object with everything that refers to it.
    pub(crate) fn purge_deleted(
        &mut self,
        id: ObjectId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        self.deleted_type(id).ok_or_else(deleted_item)?;
        self.purge(&BTreeSet::from([id]), now);
        Ok(())
    }

    /// Removes objects, whether they are deleted or not, with everything that
    /// refers to them, and frees their identifiers. An application takes its
    /// service principals with it, also the deleted ones, because they would
    /// otherwise belong to a later application with the same client ID.
    pub(super) fn purge(&mut self, ids: &BTreeSet<ObjectId>, now: UnixTime) {
        let clients: BTreeSet<_> = ids
            .iter()
            .filter_map(|id| self.application_ids.get(id).copied())
            .collect();
        let mut all = ids.clone();
        all.extend(
            clients
                .iter()
                .filter_map(|app_id| self.service_principals.get(app_id))
                .chain(
                    self.deleted_principals
                        .values()
                        .filter(|principal| clients.contains(&principal.app_id)),
                )
                .map(|principal| principal.id),
        );
        let mut users = BTreeSet::new();
        for id in &all {
            let Some(kind) = self.object_type(*id).or_else(|| self.deleted_type(*id)) else {
                continue;
            };
            match kind {
                ObjectType::User => {
                    self.remove_user(*id);
                    users.insert(*id);
                }
                ObjectType::Group => self.remove_group(*id),
                ObjectType::Application => self.remove_application(*id),
                ObjectType::ServicePrincipal => self.remove_principal(*id),
            }
            self.leave_groups(*id);
            self.owners.forget(*id);
            self.object_ids.remove(id);
            self.history.record_purge((kind, *id), now);
        }
        self.remove_references(&all);
        if !clients.is_empty() {
            self.remove_agents_of(&clients);
            self.codes.forget_clients(&clients);
            self.refresh_tokens.forget_clients(&clients);
        }
        if !users.is_empty() {
            self.forget_users(&users, now);
        }
    }

    fn remove_user(&mut self, id: ObjectId) {
        self.deleted_users.remove(&id);
        if let Some(user) = self.users.remove(&id) {
            self.user_names.remove(&name_key(&user.principal_name));
        }
    }

    fn remove_group(&mut self, id: ObjectId) {
        self.groups.remove(&id);
        self.deleted_groups.remove(&id);
        let members = self.members_of.remove(&id).unwrap_or_default();
        self.membership_count = self.membership_count.saturating_sub(members.len());
        for member in members {
            if let Some(groups) = self.groups_of.get_mut(&member) {
                groups.remove(&id);
            }
        }
    }

    fn remove_application(&mut self, id: ObjectId) {
        let Some(app_id) = self.application_ids.remove(&id) else {
            return;
        };
        let application = self.applications.remove(&app_id);
        if let Some(application) = application.or_else(|| self.deleted_applications.remove(&app_id))
        {
            self.unindex_identifier_uris(&application);
        }
        self.jobs.remove(&app_id);
    }

    fn remove_principal(&mut self, id: ObjectId) {
        self.deleted_principals.remove(&id);
        if let Some(app_id) = self.principal_ids.remove(&id) {
            self.service_principals.remove(&app_id);
        }
    }

    /// Ends the memberships of the user or group `member`.
    fn leave_groups(&mut self, member: ObjectId) {
        for id in self.groups_of.remove(&member).unwrap_or_default() {
            if let Some(members) = self.members_of.get_mut(&id)
                && members.remove(&member)
            {
                self.membership_count = self.membership_count.saturating_sub(1);
            }
        }
    }

    /// Ends what the users `ids` left behind outside the directory itself.
    fn forget_users(&mut self, ids: &BTreeSet<ObjectId>, now: UnixTime) {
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
                Arc::make_mut(user).manager = None;
                self.history
                    .record_update((ObjectType::User, user.id), &["manager"], now);
            }
        }
        for application in self
            .applications
            .values_mut()
            .chain(self.deleted_applications.values_mut())
        {
            if is_purged(application.auto_approve_user) {
                application.auto_approve_user = None;
                let object = (ObjectType::Application, application.id);
                self.history
                    .record_update(object, &["autoApproveUser"], now);
            }
        }
    }
}

/// The names of the properties of which `old` and `new`, two forms of one
/// object, have different values.
pub(super) fn changed_properties<T: Serialize>(old: &T, new: &T) -> Vec<String> {
    let (Value::Object(mut old), Value::Object(new)) = (json_value(old), json_value(new)) else {
        return Vec::new();
    };
    let mut changed: Vec<_> = new
        .into_iter()
        .filter(|(name, value)| old.remove(name).as_ref() != Some(value))
        .map(|(name, _)| name)
        .collect();
    changed.extend(old.into_iter().map(|(name, _)| name));
    changed
}
