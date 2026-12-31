//! Delegated permissions, which let a client act for a user: the scopes of an
//! API, the scopes that a client registers, and the grants of a tenant.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::control::{ControlError, Object};
use crate::entropy::Generator;
use crate::graph_permission::{ConsentBy, DelegatedGraphPermission, GraphPermissions};
use crate::id::{ClientId, Guid, ObjectId, ScopeId};

/// The client ID that Microsoft publishes for Microsoft Graph.
pub(crate) const MICROSOFT_GRAPH: ClientId =
    ClientId(Guid::from_u128(0x0000_0003_0000_0000_c000_0000_0000_0000));

/// Who can consent to a scope of an application. The emulator has no consent of
/// an administrator.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
enum ScopeConsent {
    #[default]
    User,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PermissionScopeSpec {
    id: Option<Guid>,
    value: String,
    #[serde(rename = "type", default)]
    consent_by: ScopeConsent,
    is_enabled: Option<bool>,
    admin_consent_display_name: Option<String>,
    admin_consent_description: Option<String>,
    user_consent_display_name: Option<String>,
    user_consent_description: Option<String>,
}

/// A delegated permission that an API offers.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PermissionScope {
    pub(crate) id: ScopeId,
    pub(crate) value: String,
    #[serde(rename = "type")]
    pub(crate) consent_by: ConsentBy,
    is_enabled: bool,
    admin_consent_display_name: Option<String>,
    admin_consent_description: Option<String>,
    user_consent_display_name: Option<String>,
    user_consent_description: Option<String>,
}

/// The largest number of slashes in the value of a scope, which bounds the search for
/// the end of the resource in a request.
pub(crate) const MOST_SLASHES: usize = 15;

impl PermissionScope {
    pub(crate) fn from_spec(
        spec: PermissionScopeSpec,
        generator: &mut Generator,
    ) -> Result<Self, ControlError> {
        if spec.value.is_empty()
            || spec.value.starts_with('.')
            || spec.value.contains(char::is_whitespace)
        {
            return Err(ControlError::invalid(
                "value",
                "expected text without spaces that does not start with a dot",
            ));
        }
        if spec.value.ends_with("/.default") {
            return Err(ControlError::invalid(
                "value",
                "expected text that does not end with /.default, which names all scopes of an API",
            ));
        }
        if spec.value.matches('/').count() > MOST_SLASHES {
            return Err(ControlError::invalid(
                "value",
                format!("expected at most {MOST_SLASHES} slashes"),
            ));
        }
        if spec.is_enabled == Some(false) {
            return Err(ControlError::invalid(
                "isEnabled",
                "expected true, because disabled scopes are not emulated",
            ));
        }
        Ok(Self {
            id: ScopeId(spec.id.unwrap_or_else(|| generator.guid())),
            value: spec.value,
            consent_by: match spec.consent_by {
                ScopeConsent::User => ConsentBy::User,
            },
            is_enabled: true,
            admin_consent_display_name: spec.admin_consent_display_name,
            admin_consent_description: spec.admin_consent_description,
            user_consent_display_name: spec.user_consent_display_name,
            user_consent_description: spec.user_consent_description,
        })
    }

    /// The scope of Microsoft Graph for `permission`, whose GUID is `id`.
    pub(crate) fn of_graph(id: Guid, permission: DelegatedGraphPermission) -> Self {
        Self {
            id: ScopeId(id),
            value: permission.name,
            consent_by: permission.consent_by,
            is_enabled: true,
            admin_consent_display_name: permission.for_admin.display_name,
            admin_consent_description: permission.for_admin.description,
            user_consent_display_name: permission.for_user.display_name,
            user_consent_description: permission.for_user.description,
        }
    }

    /// The name and the description that a user sees when a client asks for
    /// consent.
    pub(crate) fn consent_texts(&self) -> [Option<&str>; 2] {
        [
            (
                &self.user_consent_display_name,
                &self.admin_consent_display_name,
            ),
            (
                &self.user_consent_description,
                &self.admin_consent_description,
            ),
        ]
        .map(|(for_user, for_admin)| for_user.as_deref().or(for_admin.as_deref()))
    }
}

/// Refuses two scopes with the same ID or value.
pub(crate) fn validate_scopes(scopes: &[PermissionScope]) -> Result<(), ControlError> {
    let mut ids = HashSet::new();
    let mut values = HashSet::new();
    for (index, scope) in scopes.iter().enumerate() {
        let field = if !ids.insert(scope.id) {
            "id"
        } else if !values.insert(&scope.value) {
            "value"
        } else {
            continue;
        };
        return Err(ControlError::conflict(
            format!("api.oauth2PermissionScopes[{index}].{field}"),
            "another scope of the application has it",
        ));
    }
    Ok(())
}

/// A client that needs no consent for some permissions of an API.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PreAuthorizedApplication {
    pub(crate) app_id: Guid,
    pub(crate) delegated_permission_ids: Vec<Guid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RequiredResourceAccessSpec {
    resource_app_id: Guid,
    resource_access: Vec<Object<ResourceAccess>>,
}

/// Permissions for one resource that a client asks for with `.default`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequiredResourceAccess {
    pub(crate) resource_app_id: ClientId,
    pub(crate) resource_access: Vec<ResourceAccess>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourceAccess {
    pub(crate) id: Guid,
    #[serde(rename = "type")]
    pub(crate) kind: AccessKind,
}

/// The kind of a registered permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum AccessKind {
    Scope,
    /// An app role of Microsoft Graph, which has no effect until it is assigned.
    Role,
}

impl RequiredResourceAccess {
    /// Takes the permissions without a check of their IDs.
    pub(crate) fn from_spec(spec: RequiredResourceAccessSpec) -> Result<Self, ControlError> {
        let resource_app_id = ClientId(spec.resource_app_id);
        let resource_access: Vec<_> = spec
            .resource_access
            .into_iter()
            .map(|Object(access)| access)
            .collect();
        let is_role = |access: &ResourceAccess| access.kind == AccessKind::Role;
        if resource_app_id != MICROSOFT_GRAPH
            && let Some(index) = resource_access.iter().position(is_role)
        {
            return Err(ControlError::invalid(
                format!("resourceAccess[{index}].type"),
                "expected `Scope`, because `Role` is emulated only for Microsoft Graph",
            ));
        }
        Ok(Self {
            resource_app_id,
            resource_access,
        })
    }

    /// Checks the permissions of Microsoft Graph. Another resource can arrive
    /// later than its client, so its permissions are checked at the sign-in.
    pub(crate) fn check(&self, permissions: &GraphPermissions) -> Result<(), ControlError> {
        if self.resource_app_id != MICROSOFT_GRAPH {
            return Ok(());
        }
        let scopes = permissions.scopes();
        let roles = permissions.roles();
        let is_known = |access: &ResourceAccess| match access.kind {
            AccessKind::Scope => scopes.iter().any(|scope| scope.id.0 == access.id),
            AccessKind::Role => roles.iter().any(|role| role.id.0 == access.id),
        };
        match self
            .resource_access
            .iter()
            .position(|access| !is_known(access))
        {
            None => Ok(()),
            Some(index) => Err(ControlError::invalid(
                format!("resourceAccess[{index}].id"),
                "Microsoft Graph has no permission of this type with this ID",
            )),
        }
    }
}

/// Whether a grant applies to every user or to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum ConsentType {
    AllPrincipals,
    Principal,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PermissionGrantSpec {
    pub(crate) id: Option<Guid>,
    pub(crate) client_id: Guid,
    pub(crate) resource_id: Guid,
    pub(crate) consent_type: ConsentType,
    #[serde(default)]
    pub(crate) principal_id: Option<Guid>,
    pub(crate) scope: String,
}

/// The parties of a grant, which no two grants share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Parties {
    /// The service principal of the client.
    pub(crate) client: ObjectId,
    /// The service principal of the API.
    pub(crate) resource: ObjectId,
    /// The user, or `None` for a grant that applies to all of them.
    pub(crate) user: Option<ObjectId>,
}

/// The permissions that a client has for the users of an API.
#[derive(Clone, Debug)]
pub(crate) struct PermissionGrant {
    pub(crate) id: ObjectId,
    pub(crate) parties: Parties,
    /// The values of the scopes, without repetition.
    pub(crate) scopes: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PermissionGrantView {
    id: ObjectId,
    client_id: ObjectId,
    resource_id: ObjectId,
    consent_type: ConsentType,
    principal_id: Option<ObjectId>,
    scope: String,
}

impl PermissionGrant {
    /// Adds the scopes that the grant does not have yet.
    pub(crate) fn extend<'a>(&mut self, scopes: impl IntoIterator<Item = &'a str>) {
        for scope in scopes {
            if !self.scopes.iter().any(|known| known == scope) {
                self.scopes.push(scope.to_owned());
            }
        }
    }

    pub(crate) fn view(&self) -> PermissionGrantView {
        let Parties {
            client,
            resource,
            user,
        } = self.parties;
        PermissionGrantView {
            id: self.id,
            client_id: client,
            resource_id: resource,
            consent_type: match user {
                None => ConsentType::AllPrincipals,
                Some(_) => ConsentType::Principal,
            },
            principal_id: user,
            scope: self.scopes.join(" "),
        }
    }
}
