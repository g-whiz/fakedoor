//! The operations of the control API on the directory objects of a tenant.

use super::Emulator;
use crate::agent::AgentIdentitySpec;
use crate::control::{ControlBody, ControlError, ControlErrorCode, parse, parse_nothing};
use crate::directory_role::RoleAssignmentSpec;
use crate::group::MemberSpec;
use crate::id::{ClientId, Guid, ObjectId};
use crate::model::{AppRoleAssignmentSpec, Secrets};
use crate::permission::PermissionGrantSpec;
use crate::tenant::Tenant;
use crate::tenant::directory::{ObjectDraft, ObjectType, TenantDirectory};
use crate::time::UnixTime;

/// A kind of directory object that the control API manages in a tenant.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Collection {
    /// Users, addressed by `id`. A deleted user can be restored.
    Users,
    /// Groups, addressed by `id`.
    Groups,
    /// Applications, addressed by `appId`.
    Applications,
    /// Service principals, addressed by `appId`.
    ServicePrincipals,
    /// App role assignments, addressed by `id`. They cannot be updated.
    AppRoleAssignments,
    /// Grants of delegated permissions, addressed by `id`. They cannot be
    /// updated.
    PermissionGrants,
    /// Agent identities, addressed by `appId`. They cannot be updated.
    AgentIdentities,
    /// Assignments of directory roles, addressed by `id`. They cannot be
    /// updated.
    RoleAssignments,
}

impl Emulator {
    /// Runs `run` with the directory of a tenant, which no other request sees
    /// or changes meanwhile. `now` is real time.
    ///
    /// If `run` fails, the writes that it made before stay, because nothing rolls
    /// them back. `run` must not call the emulator. A call for the same tenant or
    /// for the list of tenants would wait for `run` and never return, and calls
    /// for other tenants can wait for each other.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, and the error of `run`.
    pub fn with_directory<T>(
        &self,
        tenant: &str,
        now: UnixTime,
        run: impl FnOnce(&mut TenantDirectory<'_>) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        self.with_tenant(tenant, |tenant| {
            let now = tenant.now(now);
            run(&mut TenantDirectory::new(tenant, now))
        })
    }

    /// Lists the objects of one kind in a tenant, without client secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn list(&self, tenant: &str, collection: Collection) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            Ok(match collection {
                Collection::Users => ControlBody::new(&tenant.users()),
                Collection::Groups => ControlBody::new(&tenant.groups()),
                Collection::Applications => ControlBody::new(&tenant.applications()),
                Collection::ServicePrincipals => ControlBody::new(&tenant.service_principals()),
                Collection::AppRoleAssignments => ControlBody::new(&tenant.assignments()),
                Collection::PermissionGrants => ControlBody::new(&tenant.permission_grants()),
                Collection::AgentIdentities => ControlBody::new(&tenant.agent_identities()),
                Collection::RoleAssignments => ControlBody::new(&tenant.role_assignments()),
            })
        })
    }

    /// Creates an object in a tenant and returns it with its client secrets.
    /// `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, for an invalid object or
    /// one that contradicts another, and for a reached limit.
    pub fn create(
        &self,
        tenant: &str,
        collection: Collection,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let create = |kind| {
            let draft = ObjectDraft::parse(kind, json)?;
            self.with_tenant(tenant, |tenant| {
                let (_, body) = tenant.create_object(draft, tenant.now(now))?;
                Ok(body)
            })
        };
        match collection {
            Collection::Users => create(ObjectType::User),
            Collection::Groups => create(ObjectType::Group),
            Collection::Applications => create(ObjectType::Application),
            Collection::ServicePrincipals => create(ObjectType::ServicePrincipal),
            Collection::AppRoleAssignments => {
                let spec: AppRoleAssignmentSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let now = tenant.now(now);
                    Ok(ControlBody::new(tenant.create_assignment(&spec, now)?))
                })
            }
            Collection::PermissionGrants => {
                let spec: PermissionGrantSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let grant = tenant.create_permission_grant(&spec)?;
                    Ok(ControlBody::new(&grant.view()))
                })
            }
            Collection::AgentIdentities => {
                let spec: AgentIdentitySpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_agent_identity(&spec)?))
                })
            }
            Collection::RoleAssignments => {
                let spec: RoleAssignmentSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_role_assignment(&spec)?))
                })
            }
        }
    }

    /// Returns one object of a tenant, without client secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist.
    pub fn get(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
    ) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| match collection {
            Collection::Users
            | Collection::Groups
            | Collection::Applications
            | Collection::ServicePrincipals => {
                let id = object_in(tenant, collection, id)?;
                tenant.object(id, &Secrets::Hidden)
            }
            Collection::AppRoleAssignments => {
                Ok(ControlBody::new(tenant.assignment(object_id(id)?)?))
            }
            Collection::PermissionGrants => {
                let grant = tenant.permission_grant(object_id(id)?)?;
                Ok(ControlBody::new(&grant.view()))
            }
            Collection::AgentIdentities => {
                Ok(ControlBody::new(tenant.agent_identity(client_id(id)?)?))
            }
            Collection::RoleAssignments => {
                Ok(ControlBody::new(tenant.role_assignment(object_id(id)?)?))
            }
        })
    }

    /// Changes the properties of an object that `json` names, and returns the
    /// object. The response shows client secrets only if the change sets them.
    /// `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist, for a
    /// change that is invalid, and for a kind of object that cannot change.
    /// The object is unchanged then.
    pub fn update(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let kind = match collection {
            Collection::Users => ObjectType::User,
            Collection::Groups => ObjectType::Group,
            Collection::Applications => ObjectType::Application,
            Collection::ServicePrincipals => ObjectType::ServicePrincipal,
            Collection::AppRoleAssignments
            | Collection::PermissionGrants
            | Collection::AgentIdentities
            | Collection::RoleAssignments => {
                return Err(ControlError::new(
                    ControlErrorCode::MethodNotAllowed,
                    "an assignment, a grant, or an agent identity cannot change",
                ));
            }
        };
        let draft = ObjectDraft::parse(kind, json)?;
        self.with_tenant(tenant, |tenant| {
            let id = object_in(tenant, collection, id)?;
            tenant.update_object(id, draft, tenant.now(now))
        })
    }

    /// Deletes an object with the role assignments and the grants from and to
    /// it. Deleting an application also deletes its service principal and its
    /// agent identities. `now` is real time.
    ///
    /// A user can be restored and keeps everything until [`Emulator::purge`].
    /// Anything else is gone for good, also an object that was already deleted
    /// in a way that allows a restore.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist.
    pub fn delete(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| {
            let now = tenant.now(now);
            match collection {
                Collection::Users => {
                    let id = object_in(tenant, collection, id)?;
                    tenant.delete_softly(id, now)
                }
                Collection::Groups => tenant.delete_group(object_id(id)?, now),
                Collection::Applications => tenant.delete_application(client_id(id)?, now),
                Collection::ServicePrincipals => {
                    tenant.delete_service_principal(client_id(id)?, now)
                }
                Collection::AppRoleAssignments => tenant.delete_assignment(object_id(id)?),
                Collection::PermissionGrants => tenant.delete_permission_grant(object_id(id)?),
                Collection::AgentIdentities => tenant.delete_agent_identity(client_id(id)?),
                Collection::RoleAssignments => tenant.delete_role_assignment(object_id(id)?),
            }
        })
    }

    /// Ends the browser sessions of a user, with the codes and the refresh
    /// tokens that came from them. `json` is empty or an object without fields.
    ///
    /// Returns `{"value": true}`. `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if `json` is anything else, or if the tenant or the user
    /// does not exist.
    pub fn revoke_sessions(
        &self,
        tenant: &str,
        id: &str,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        parse_nothing(json)?;
        self.with_tenant(tenant, |tenant| {
            tenant.revoke_sessions(object_id(id)?, tenant.now(now))?;
            Ok(ControlBody::new(&serde_json::json!({"value": true})))
        })
    }

    /// Lists the deleted users, groups, applications, and service principals that
    /// can be restored.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn deleted_items(&self, tenant: &str) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| Ok(tenant.deleted_items(None)))
    }

    /// Returns a deleted object, which any type can have. Its `id` names it,
    /// also for an application.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the deleted object does not exist.
    pub fn deleted_item(&self, tenant: &str, id: &str) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| tenant.deleted_item(object_id(id)?))
    }

    /// Restores a deleted object with the memberships, owners, assignments, and
    /// grants from before the deletion. `json` is empty or an object without
    /// fields, and `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the deleted object does not exist, if
    /// another object has taken its name or its place, and for a service
    /// principal whose application is deleted.
    pub fn restore(
        &self,
        tenant: &str,
        id: &str,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        parse_nothing(json)?;
        self.with_tenant(tenant, |tenant| {
            let id = object_id(id)?;
            tenant.restore(id, None, tenant.now(now))?;
            tenant.object(id, &Secrets::Hidden)
        })
    }

    /// Deletes a deleted object permanently, with everything that refers to it.
    /// `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the deleted object does not exist.
    pub fn purge(&self, tenant: &str, id: &str, now: UnixTime) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| {
            tenant.purge_deleted(object_id(id)?, tenant.now(now))
        })
    }

    /// Lists the users and groups that are direct members of a group.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the group does not exist.
    pub fn members(&self, tenant: &str, group: &str) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            Ok(ControlBody::new(&tenant.members(object_id(group)?)?))
        })
    }

    /// Adds the user or group that `json` names, `{"id": "..."}`, to a group.
    /// `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant, the group, or the member does not exist,
    /// if the group has the member, and for a reached limit.
    pub fn add_member(
        &self,
        tenant: &str,
        group: &str,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let spec: MemberSpec = parse(json)?;
        self.with_tenant(tenant, |tenant| {
            let now = tenant.now(now);
            let member = tenant.add_member(object_id(group)?, &spec, now)?;
            Ok(ControlBody::new(&member))
        })
    }

    /// Removes a member from a group. `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the group does not exist, or if the
    /// group does not have the member.
    pub fn delete_member(
        &self,
        tenant: &str,
        group: &str,
        member: &str,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| {
            tenant.delete_member(object_id(group)?, object_id(member)?, tenant.now(now))
        })
    }
}

pub(super) fn client_id(text: &str) -> Result<ClientId, ControlError> {
    Guid::parse(text)
        .map(ClientId)
        .ok_or_else(|| ControlError::not_found("object"))
}

fn object_id(text: &str) -> Result<ObjectId, ControlError> {
    Guid::parse(text)
        .map(ObjectId)
        .ok_or_else(|| ControlError::not_found("object"))
}

/// The `id` of the object that a path names in a collection of users, groups,
/// applications, or service principals.
fn object_in(tenant: &Tenant, collection: Collection, id: &str) -> Result<ObjectId, ControlError> {
    match collection {
        Collection::Users => tenant.user(object_id(id)?).map(|user| user.id),
        Collection::Groups => tenant.group(object_id(id)?).map(|group| group.id),
        Collection::Applications => tenant
            .application(client_id(id)?)
            .map(|application| application.id),
        Collection::ServicePrincipals => tenant
            .service_principal(client_id(id)?)
            .map(|principal| principal.id),
        Collection::AppRoleAssignments
        | Collection::PermissionGrants
        | Collection::AgentIdentities
        | Collection::RoleAssignments => Err(ControlError::not_found("object")),
    }
}

#[cfg(test)]
mod lifecycle;
