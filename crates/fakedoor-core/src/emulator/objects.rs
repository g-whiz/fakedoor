//! The operations of the control API on the directory objects of a tenant.

use super::Emulator;
use crate::agent::AgentIdentitySpec;
use crate::control::{ControlBody, ControlError, ControlErrorCode, parse, parse_nothing};
use crate::group::{GroupSpec, MemberSpec};
use crate::id::{ClientId, Guid, ObjectId};
use crate::model::{
    AppRoleAssignmentSpec, Application, ApplicationSpec, Secrets, ServicePrincipalSpec,
};
use crate::permission::PermissionGrantSpec;
use crate::time::UnixTime;
use crate::user::UserSpec;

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
}

impl Emulator {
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
            })
        })
    }

    /// Creates an object in a tenant and returns it with its client secrets.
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
    ) -> Result<ControlBody, ControlError> {
        match collection {
            Collection::Users => {
                let spec: UserSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let user = tenant.create_user(spec)?;
                    Ok(ControlBody::new(&user.view()))
                })
            }
            Collection::Groups => {
                let spec: GroupSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_group(spec)?))
                })
            }
            Collection::Applications => {
                let spec: ApplicationSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let application = tenant.create_application(spec)?;
                    Ok(ControlBody::new(
                        &application.view(&Secrets::New(Vec::new())),
                    ))
                })
            }
            Collection::ServicePrincipals => {
                let spec: ServicePrincipalSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_service_principal(&spec)?))
                })
            }
            Collection::AppRoleAssignments => {
                let spec: AppRoleAssignmentSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_assignment(&spec)?))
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
        self.with_tenant(tenant, |tenant| {
            Ok(match collection {
                Collection::Users => ControlBody::new(&tenant.user(object_id(id)?)?.view()),
                Collection::Groups => ControlBody::new(tenant.group(object_id(id)?)?),
                Collection::Applications => ControlBody::new(&Application::view(
                    tenant.application(client_id(id)?)?,
                    &Secrets::Hidden,
                )),
                Collection::ServicePrincipals => {
                    ControlBody::new(tenant.service_principal(client_id(id)?)?)
                }
                Collection::AppRoleAssignments => {
                    ControlBody::new(tenant.assignment(object_id(id)?)?)
                }
                Collection::PermissionGrants => {
                    ControlBody::new(&tenant.permission_grant(object_id(id)?)?.view())
                }
                Collection::AgentIdentities => {
                    ControlBody::new(tenant.agent_identity(client_id(id)?)?)
                }
            })
        })
    }

    /// Changes the properties of an object that `json` names, and returns the
    /// object. The response shows client secrets only if the change sets them.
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
    ) -> Result<ControlBody, ControlError> {
        match collection {
            Collection::Users => {
                let spec: UserSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let user = tenant.update_user(object_id(id)?, spec)?;
                    Ok(ControlBody::new(&user.view()))
                })
            }
            Collection::Groups => {
                let spec: GroupSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.update_group(object_id(id)?, spec)?))
                })
            }
            Collection::Applications => {
                let spec: ApplicationSpec = parse(json)?;
                let secrets = spec.new_secrets();
                self.with_tenant(tenant, |tenant| {
                    let application = tenant.update_application(client_id(id)?, spec)?;
                    Ok(ControlBody::new(&application.view(&secrets)))
                })
            }
            Collection::ServicePrincipals => {
                let spec: ServicePrincipalSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let principal = tenant.update_service_principal(client_id(id)?, &spec)?;
                    Ok(ControlBody::new(principal))
                })
            }
            Collection::AppRoleAssignments
            | Collection::PermissionGrants
            | Collection::AgentIdentities => Err(ControlError::new(
                ControlErrorCode::MethodNotAllowed,
                "an app role assignment, a grant, or an agent identity cannot change",
            )),
        }
    }

    /// Deletes an object with the role assignments and the grants from and to
    /// it. Deleting an application also deletes its service principal and its
    /// agent identities, and a deleted user keeps everything until
    /// [`Emulator::purge_user`].
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist.
    pub fn delete(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
    ) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| match collection {
            Collection::Users => tenant.delete_user(object_id(id)?),
            Collection::Groups => tenant.delete_group(object_id(id)?),
            Collection::Applications => tenant.delete_application(client_id(id)?),
            Collection::ServicePrincipals => tenant.delete_service_principal(client_id(id)?),
            Collection::AppRoleAssignments => tenant.delete_assignment(object_id(id)?),
            Collection::PermissionGrants => tenant.delete_permission_grant(object_id(id)?),
            Collection::AgentIdentities => tenant.delete_agent_identity(client_id(id)?),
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

    /// Returns a deleted user, whose name another user can have taken.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the deleted user does not exist.
    pub fn deleted_user(&self, tenant: &str, id: &str) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            let user = tenant.deleted_user(object_id(id)?)?;
            Ok(ControlBody::new(&user.view()))
        })
    }

    /// Restores a deleted user with the memberships, assignments, and grants
    /// from before the deletion. `json` is empty or an object without fields.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the deleted user does not exist, or if
    /// another user has taken the user principal name.
    pub fn restore_user(
        &self,
        tenant: &str,
        id: &str,
        json: &[u8],
    ) -> Result<ControlBody, ControlError> {
        parse_nothing(json)?;
        self.with_tenant(tenant, |tenant| {
            let user = tenant.restore_user(object_id(id)?)?;
            Ok(ControlBody::new(&user.view()))
        })
    }

    /// Deletes a deleted user permanently, with everything that refers to the
    /// user.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the deleted user does not exist.
    pub fn purge_user(&self, tenant: &str, id: &str) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| tenant.purge_user(object_id(id)?))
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
    ) -> Result<ControlBody, ControlError> {
        let spec: MemberSpec = parse(json)?;
        self.with_tenant(tenant, |tenant| {
            Ok(ControlBody::new(
                &tenant.add_member(object_id(group)?, &spec)?,
            ))
        })
    }

    /// Removes a member from a group.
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
    ) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| {
            tenant.delete_member(object_id(group)?, object_id(member)?)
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
