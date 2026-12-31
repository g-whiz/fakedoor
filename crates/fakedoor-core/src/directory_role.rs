//! The built-in directory roles, and their assignments to users.

use serde::{Deserialize, Serialize};

use crate::control::ControlError;
use crate::id::{Guid, ObjectId};

/// A built-in role that lets a user administer a part of the directory.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectoryRole {
    /// Manages every aspect of applications and service principals.
    ApplicationAdministrator,
    /// Registers applications.
    ApplicationDeveloper,
    /// Manages the authentication methods of users without a role.
    AuthenticationAdministrator,
    /// Manages applications and service principals, except for the proxy.
    CloudApplicationAdministrator,
    /// Reads and writes basic directory information.
    DirectoryWriters,
    /// Manages everything.
    GlobalAdministrator,
    /// Manages groups.
    GroupsAdministrator,
    /// Resets the passwords of users without a role and of its own holders.
    HelpdeskAdministrator,
    /// Manages the connection to a directory outside the cloud.
    HybridIdentityAdministrator,
    /// Manages who has access to what.
    IdentityGovernanceAdministrator,
    /// Manages the authentication methods of every user.
    PrivilegedAuthenticationAdministrator,
    /// Manages the assignments of roles.
    PrivilegedRoleAdministrator,
    /// Manages users and groups.
    UserAdministrator,
}

/// Each role with the identifier that Microsoft publishes for it.
const ROLES: [(DirectoryRole, u128); 13] = [
    (
        DirectoryRole::ApplicationAdministrator,
        0x9b89_5d92_2cd3_44c7_9d02_a6ac_2d5e_a5c3,
    ),
    (
        DirectoryRole::ApplicationDeveloper,
        0xcf1c_38e5_3621_4004_a7cb_8796_24dc_ed7c,
    ),
    (
        DirectoryRole::AuthenticationAdministrator,
        0xc4e3_9bd9_1100_46d3_8c65_fb16_0da0_071f,
    ),
    (
        DirectoryRole::CloudApplicationAdministrator,
        0x158c_047a_c907_4556_b7ef_4465_51a6_b5f7,
    ),
    (
        DirectoryRole::DirectoryWriters,
        0x9360_feb5_f418_4baa_8175_e2a0_0bac_4301,
    ),
    (
        DirectoryRole::GlobalAdministrator,
        0x62e9_0394_69f5_4237_9190_0121_7714_5e10,
    ),
    (
        DirectoryRole::GroupsAdministrator,
        0xfdd7_a751_b60b_444a_984c_0265_2fe8_fa1c,
    ),
    (
        DirectoryRole::HelpdeskAdministrator,
        0x7298_27e3_9c14_49f7_bb1b_9608_f156_bbb8,
    ),
    (
        DirectoryRole::HybridIdentityAdministrator,
        0x8ac3_fc64_6eca_42ea_9e69_59f4_c7b6_0eb2,
    ),
    (
        DirectoryRole::IdentityGovernanceAdministrator,
        0x45d8_d3c5_c802_45c6_b32a_1d70_b5e1_e86e,
    ),
    (
        DirectoryRole::PrivilegedAuthenticationAdministrator,
        0x7be4_4c8a_adaf_4e2a_84d6_ab26_49e0_8a13,
    ),
    (
        DirectoryRole::PrivilegedRoleAdministrator,
        0xe861_1ab8_c189_46e8_94e1_6021_3ab1_f814,
    ),
    (
        DirectoryRole::UserAdministrator,
        0xfe93_0be7_5e62_47db_91af_98c3_a49a_38b1,
    ),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RoleAssignmentSpec {
    pub(crate) id: Option<Guid>,
    pub(crate) principal_id: Guid,
    role_definition_id: Guid,
}

/// A role that a user has in the whole tenant.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RoleAssignment {
    pub(crate) id: ObjectId,
    pub(crate) principal_id: ObjectId,
    role_definition_id: Guid,
    #[serde(skip)]
    pub(crate) role: DirectoryRole,
}

impl RoleAssignment {
    pub(crate) fn from_spec(id: ObjectId, spec: &RoleAssignmentSpec) -> Result<Self, ControlError> {
        let role = ROLES
            .iter()
            .find(|(_, id)| Guid::from_u128(*id) == spec.role_definition_id)
            .map(|(role, _)| *role)
            .ok_or_else(|| {
                ControlError::invalid(
                    "roleDefinitionId",
                    "no built-in role that the emulator knows has this ID",
                )
            })?;
        Ok(Self {
            id,
            principal_id: ObjectId(spec.principal_id),
            role_definition_id: spec.role_definition_id,
            role,
        })
    }
}
