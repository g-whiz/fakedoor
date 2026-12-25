//! The grants of delegated permissions in a tenant.

use std::collections::HashSet;

use super::{Tenant, no_principal};
use crate::control::{ControlError, List};
use crate::error::Failure;
use crate::form::words;
use crate::id::{ClientId, ObjectId};
use crate::model::Application;
use crate::permission::{
    ConsentType, Parties, PermissionGrant, PermissionGrantSpec, PermissionGrantView,
};
use crate::scope::{Actors, Needed};

impl Tenant {
    pub(crate) fn permission_grants(&self) -> List<PermissionGrantView> {
        List {
            value: self
                .permission_grants
                .values()
                .map(PermissionGrant::view)
                .collect(),
        }
    }

    pub(crate) fn permission_grant(&self, id: ObjectId) -> Result<&PermissionGrant, ControlError> {
        self.permission_grants
            .get(&id)
            .ok_or_else(|| ControlError::not_found("permission grant"))
    }

    pub(crate) fn create_permission_grant(
        &mut self,
        spec: &PermissionGrantSpec,
    ) -> Result<&PermissionGrant, ControlError> {
        let user = match (spec.consent_type, spec.principal_id.map(ObjectId)) {
            (ConsentType::AllPrincipals, None) => None,
            (ConsentType::Principal, Some(id)) if self.users.contains_key(&id) => Some(id),
            (ConsentType::Principal, _) => {
                return Err(ControlError::invalid(
                    "principalId",
                    "expected the object ID of a user",
                ));
            }
            (ConsentType::AllPrincipals, Some(_)) => {
                return Err(ControlError::invalid(
                    "principalId",
                    "expected null, because the grant applies to every user",
                ));
            }
        };
        let parties = Parties {
            client: ObjectId(spec.client_id),
            resource: ObjectId(spec.resource_id),
            user,
        };
        if !self.principal_ids.contains_key(&parties.client) {
            return Err(no_principal("clientId"));
        }
        let resource = self.resource_of_principal(parties.resource)?;
        let scopes: Vec<_> = words(&spec.scope).collect();
        if scopes.is_empty()
            || scopes
                .iter()
                .any(|value| resource.permission_scope(value).is_none())
        {
            return Err(ControlError::invalid(
                "scope",
                "expected the values of scopes that the resource has, with spaces between them",
            ));
        }
        if self.granted.contains_key(&parties) {
            return Err(ControlError::conflict(
                "",
                "a grant between the same parties exists",
            ));
        }
        let id = self.object_id(spec.id);
        self.reserve_object_id(id)?;
        Ok(self.insert_permission_grant(id, parties, scopes))
    }

    /// Stores a grant whose ID is reserved.
    fn insert_permission_grant<'a>(
        &mut self,
        id: ObjectId,
        parties: Parties,
        scopes: impl IntoIterator<Item = &'a str>,
    ) -> &PermissionGrant {
        self.granted.insert(parties, id);
        let mut grant = PermissionGrant {
            id,
            parties,
            scopes: Vec::new(),
        };
        grant.extend(scopes);
        self.permission_grants
            .entry(id)
            .insert_entry(grant)
            .into_mut()
    }

    pub(crate) fn delete_permission_grant(&mut self, id: ObjectId) -> Result<(), ControlError> {
        let grant = self
            .permission_grants
            .remove(&id)
            .ok_or_else(|| ControlError::not_found("permission grant"))?;
        self.granted.remove(&grant.parties);
        self.object_ids.remove(&id);
        Ok(())
    }

    pub(super) fn refuse_loss_of_granted_scope(
        &self,
        updated: &Application,
    ) -> Result<(), ControlError> {
        let Some(principal) = self.service_principals.get(&updated.app_id) else {
            return Ok(());
        };
        let values: HashSet<_> = updated
            .permission_scopes
            .iter()
            .map(|scope| scope.value.as_str())
            .collect();
        let lost = self
            .permission_grants
            .values()
            .filter(|grant| grant.parties.resource == principal.id)
            .flat_map(|grant| &grant.scopes)
            .any(|scope| !values.contains(scope.as_str()));
        if lost {
            return Err(ControlError::conflict(
                "api.oauth2PermissionScopes",
                "a scope that is still granted would be lost",
            ));
        }
        Ok(())
    }

    /// The scopes of `resource` that the client has for the user, by a grant or
    /// without consent, in the order in which the resource defines them.
    pub(crate) fn granted_scopes(&self, actors: Actors, resource: ClientId) -> Vec<&str> {
        let (Some(application), Some(principal)) = (
            self.registration(resource),
            self.service_principals.get(&resource),
        ) else {
            return Vec::new();
        };
        let mut granted: HashSet<&str> = application
            .pre_authorized_scopes(actors.client)
            .map(|scope| scope.value.as_str())
            .collect();
        for user in [None, Some(actors.user)] {
            let parties = Parties {
                client: actors.principal,
                resource: principal.id,
                user,
            };
            let grant = self
                .granted
                .get(&parties)
                .and_then(|id| self.permission_grants.get(id));
            granted.extend(
                grant
                    .into_iter()
                    .flat_map(|grant| &grant.scopes)
                    .map(String::as_str),
            );
        }
        application
            .permission_scopes
            .iter()
            .map(|scope| scope.value.as_str())
            .filter(|scope| granted.contains(scope))
            .collect()
    }

    /// The granted scopes of `resource` that an access token for it names, which
    /// leave out `offline_access` of Microsoft Graph.
    pub(crate) fn access_token_scopes(&self, actors: Actors, resource: &Application) -> Vec<&str> {
        let mut scopes = self.granted_scopes(actors, resource.app_id);
        scopes.retain(|scope| !(self.is_graph(resource) && *scope == "offline_access"));
        scopes
    }

    /// Records that the user of `actors` lets the client use the scopes.
    ///
    /// # Errors
    ///
    /// Returns an error, and grants nothing, if a resource does not exist or if
    /// the new grants would exceed the limit of objects.
    pub(crate) fn consent(&mut self, actors: Actors, needed: &[Needed]) -> Result<(), Failure> {
        let mut granted = Vec::new();
        for Needed { resource, scopes } in needed {
            let (_, principal) = self.known_resource(&resource.to_string())?;
            let parties = Parties {
                client: actors.principal,
                resource: principal.id,
                user: Some(actors.user),
            };
            granted.push((parties, scopes));
        }
        let new = granted
            .iter()
            .filter(|(parties, _)| !self.granted.contains_key(parties));
        self.check_room(new.count())
            .ok()
            .ok_or_else(|| Failure::LimitReached {
                reason: "the tenant holds the limit of directory objects".to_owned(),
            })?;
        for (parties, scopes) in granted {
            let scopes = scopes.iter().map(String::as_str);
            let existing = self
                .granted
                .get(&parties)
                .and_then(|id| self.permission_grants.get_mut(id));
            if let Some(grant) = existing {
                grant.extend(scopes);
            } else {
                let id = self.object_id(None);
                self.object_ids.insert(id);
                self.insert_permission_grant(id, parties, scopes);
            }
        }
        Ok(())
    }
}
