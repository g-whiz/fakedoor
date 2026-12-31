//! The agent identities of a tenant.

use std::collections::BTreeSet;

use super::Tenant;
use crate::agent::{AgentIdentity, AgentIdentitySpec};
use crate::control::{ControlError, List};
use crate::error::Failure;
use crate::id::{ClientId, Guid};

impl Tenant {
    pub(crate) fn agent_identities(&self) -> List<&AgentIdentity> {
        List {
            value: self.agent_identities.values().collect(),
        }
    }

    pub(crate) fn agent_identity(&self, app_id: ClientId) -> Result<&AgentIdentity, ControlError> {
        self.agent_identities
            .get(&app_id)
            .ok_or_else(|| ControlError::not_found("agent identity"))
    }

    /// Refuses a request whose `client_id` is an agent identity, which signs in
    /// by flows that the emulator does not have.
    pub(crate) fn refuse_agent_identity(&self, client_id: &str) -> Result<(), Failure> {
        let id = Guid::parse(client_id).map(ClientId);
        if id.is_some_and(|id| self.agent_identities.contains_key(&id)) {
            return Err(Failure::unmodelled(
                "invalid_request",
                "client_id of an agent identity",
            ));
        }
        Ok(())
    }

    pub(crate) fn create_agent_identity(
        &mut self,
        spec: &AgentIdentitySpec,
    ) -> Result<&AgentIdentity, ControlError> {
        let agent = AgentIdentity {
            app_id: self.client_id(spec.app_id),
            id: self.object_id(spec.id),
            blueprint_app_id: ClientId(spec.blueprint_app_id),
        };
        if !self.applications.contains_key(&agent.blueprint_app_id) {
            return Err(ControlError::invalid(
                "blueprintAppId",
                "no application has this client ID",
            ));
        }
        self.refuse_taken_client_id(agent.app_id)?;
        self.reserve_object_id(agent.id)?;
        Ok(self
            .agent_identities
            .entry(agent.app_id)
            .insert_entry(agent)
            .into_mut())
    }

    pub(crate) fn delete_agent_identity(&mut self, app_id: ClientId) -> Result<(), ControlError> {
        let agent = self
            .agent_identities
            .remove(&app_id)
            .ok_or_else(|| ControlError::not_found("agent identity"))?;
        self.object_ids.remove(&agent.id);
        Ok(())
    }

    /// Removes the agent identities whose blueprint is one of the
    /// applications `blueprints`.
    pub(super) fn remove_agents_of(&mut self, blueprints: &BTreeSet<ClientId>) {
        let object_ids = &mut self.object_ids;
        self.agent_identities.retain(|_, agent| {
            let keep = !blueprints.contains(&agent.blueprint_app_id);
            if !keep {
                object_ids.remove(&agent.id);
            }
            keep
        });
    }
}
