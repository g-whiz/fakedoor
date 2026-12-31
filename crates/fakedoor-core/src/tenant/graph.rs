//! What Microsoft Graph reads from a tenant.

use std::sync::Arc;

use super::Tenant;
use crate::graph::Organization;
use crate::group::Group;
use crate::id::{ClientId, Guid, ObjectId};
use crate::user::{User, name_key};

impl Tenant {
    /// Whether `client` has a service principal, enabled or not. An agent
    /// identity is one while its blueprint is not deleted.
    pub(crate) fn has_client_principal(&self, client: ClientId) -> bool {
        self.service_principals.contains_key(&client)
            || self
                .agent_identities
                .get(&client)
                .is_some_and(|agent| self.applications.contains_key(&agent.blueprint_app_id))
    }

    /// A secret key for one `purpose`.
    pub(crate) fn derived_key(&self, purpose: Guid) -> [u8; 32] {
        let mut key = [0; 32];
        for (byte, derived) in key.iter_mut().zip(self.derived(&[purpose]).as_ref()) {
            *byte = *derived;
        }
        key
    }

    pub(crate) fn organization(&self) -> Organization {
        Organization {
            id: self.id.0,
            display_name: self.settings.display_name().to_owned(),
            domains: self.settings.domains.clone(),
        }
    }

    pub(crate) fn user_named(&self, principal_name: &str) -> Option<&Arc<User>> {
        let id = self.user_names.get(&name_key(principal_name))?;
        self.users.get(id)
    }

    pub(crate) fn graph_user(&self, id: ObjectId) -> Option<Arc<User>> {
        self.users.get(&id).cloned()
    }

    pub(crate) fn graph_group(&self, id: ObjectId) -> Option<Arc<Group>> {
        self.groups.get(&id).cloned()
    }

    pub(crate) fn graph_users(&self) -> Vec<Arc<User>> {
        self.users.values().cloned().collect()
    }

    pub(crate) fn graph_groups(&self) -> Vec<Arc<Group>> {
        self.groups.values().cloned().collect()
    }

    pub(crate) fn direct_groups_of(&self, id: ObjectId) -> Vec<Arc<Group>> {
        self.groups_of
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(|group| self.groups.get(group))
            .cloned()
            .collect()
    }
}
