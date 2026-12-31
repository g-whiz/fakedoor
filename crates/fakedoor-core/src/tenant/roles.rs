//! The directory roles of the users of a tenant.

use super::{Tenant, directory::ObjectType};
use crate::control::{ControlError, ControlErrorCode, List};
use crate::directory_role::{DirectoryRole, RoleAssignment, RoleAssignmentSpec};
use crate::id::ObjectId;

const MOST_ROLE_ASSIGNMENTS: usize = 1000;

impl Tenant {
    /// The assignments of roles, without those of deleted users.
    pub(crate) fn role_assignments(&self) -> List<&RoleAssignment> {
        List {
            value: self
                .role_assignments
                .values()
                .filter(|assignment| self.users.contains_key(&assignment.principal_id))
                .collect(),
        }
    }

    pub(crate) fn role_assignment(&self, id: ObjectId) -> Result<&RoleAssignment, ControlError> {
        self.role_assignments
            .get(&id)
            .filter(|assignment| self.users.contains_key(&assignment.principal_id))
            .ok_or_else(|| ControlError::not_found("role assignment"))
    }

    /// The roles of the user `user`, in the order of their assignments' IDs.
    pub(super) fn roles_of(&self, user: ObjectId) -> impl Iterator<Item = DirectoryRole> {
        self.role_assignments
            .values()
            .filter(move |assignment| assignment.principal_id == user)
            .map(|assignment| assignment.role)
    }

    pub(crate) fn create_role_assignment(
        &mut self,
        spec: &RoleAssignmentSpec,
    ) -> Result<&RoleAssignment, ControlError> {
        let assignment = RoleAssignment::from_spec(self.object_id(spec.id), spec)?;
        if self.object_type(assignment.principal_id) != Some(ObjectType::User) {
            return Err(ControlError::invalid(
                "principalId",
                "no user has this object ID",
            ));
        }
        if self
            .roles_of(assignment.principal_id)
            .any(|role| role == assignment.role)
        {
            return Err(ControlError::conflict(
                "roleDefinitionId",
                "the user has this role",
            ));
        }
        if self.role_assignments.len() >= MOST_ROLE_ASSIGNMENTS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("the tenant holds the limit of {MOST_ROLE_ASSIGNMENTS} role assignments"),
            ));
        }
        self.reserve_object_id(assignment.id)?;
        Ok(self
            .role_assignments
            .entry(assignment.id)
            .insert_entry(assignment)
            .into_mut())
    }

    pub(crate) fn delete_role_assignment(&mut self, id: ObjectId) -> Result<(), ControlError> {
        self.role_assignment(id)?;
        self.role_assignments.remove(&id);
        self.object_ids.remove(&id);
        Ok(())
    }
}
