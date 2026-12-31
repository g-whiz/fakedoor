//! The parameter `scope` of requests for a user.

use crate::error::{Aadsts, Failure};
use crate::form::words;
use crate::id::{ClientId, ObjectId};
use crate::metadata::OIDC_SCOPES;
use crate::model::{Application, GRAPH_URI};
use crate::permission::{AccessKind, MICROSOFT_GRAPH, MOST_SLASHES};
use crate::tenant::Tenant;

const DEFAULT: &str = ".default";

/// The scope that asks for a refresh token and gives no access to an API.
const OFFLINE_ACCESS: &str = "offline_access";

/// OIDC scopes that Entra ID does not support.
const UNSUPPORTED: [&str; 2] = ["address", "phone"];

/// The scopes of a request, checked against the APIs of the tenant.
#[derive(Clone, Default)]
pub(crate) struct ScopeRequest {
    /// The resources in the order in which the request names them.
    pub(crate) resources: Vec<RequestedResource>,
    pub(crate) oidc: Vec<&'static str>,
}

/// The scopes of one resource.
#[derive(Clone)]
pub(crate) struct RequestedResource {
    pub(crate) app_id: ClientId,
    /// The client ID or the Application ID URI, as the request first wrote it.
    pub(crate) identifier: String,
    /// The scopes with a name.
    pub(crate) scopes: Vec<RequestedScope>,
    /// The spellings of the scope that ends with `.default`.
    pub(crate) defaults: Vec<String>,
}

/// One scope, which a request can write with each identifier of its resource.
#[derive(Clone)]
pub(crate) struct RequestedScope {
    /// The name without the resource.
    pub(crate) name: String,
    /// The different texts with the resource, in the order of the request.
    pub(crate) spellings: Vec<String>,
}

/// Scopes of one resource that need the consent of a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Needed {
    pub(crate) resource: ClientId,
    pub(crate) scopes: Vec<String>,
}

/// The client, its service principal, and the user of a request.
#[derive(Clone, Copy)]
pub(crate) struct Actors {
    pub(crate) client: ClientId,
    pub(crate) principal: ObjectId,
    pub(crate) user: ObjectId,
}

/// Which consent [`ScopeRequest::needed_consent`] lists.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extent {
    /// Only what has no grant yet.
    Missing,
    /// What has a grant too, for a consent page that the client asks for.
    All,
}

/// Splits a scope into the identifier of its resource and its name.
///
/// Both parts can contain slashes. The longest identifier of an API wins that
/// leaves the name of one of its scopes. Any other scope is split at the last
/// slash.
fn split<'a>(tenant: &Tenant, scope: &'a str) -> (&'a str, &'a str) {
    let Some(last) = scope.rsplit_once('/') else {
        return (GRAPH_URI, scope);
    };
    scope
        .rmatch_indices('/')
        .take(MOST_SLASHES.saturating_add(1))
        .filter_map(|(index, _)| scope.split_at_checked(index))
        .filter_map(|(identifier, name)| Some((identifier, name.strip_prefix('/')?)))
        .find(|(identifier, name)| {
            tenant
                .resource(identifier)
                .is_some_and(|(resource, _)| resource.permission_scope(name).is_some())
        })
        .unwrap_or(last)
}

/// The resource of the first scope that is no OIDC scope. A request with only
/// those is for Microsoft Graph.
pub(crate) fn first_resource<'a>(tenant: &Tenant, scope: &'a str) -> &'a str {
    words(scope)
        .find(|scope| oidc_scope(tenant, scope).is_none())
        .map_or(GRAPH_URI, |scope| split(tenant, scope).0)
}

/// The name of an OIDC scope, which a request writes alone or with Microsoft
/// Graph as its resource. The short name needs no service principal of
/// Microsoft Graph.
pub(crate) fn oidc_scope(tenant: &Tenant, scope: &str) -> Option<&'static str> {
    let (identifier, name) = split(tenant, scope);
    let is_of_graph = |identifier| {
        tenant
            .resource(identifier)
            .is_some_and(|(resource, _)| tenant.is_graph(resource))
    };
    OIDC_SCOPES
        .into_iter()
        .find(|known| *known == scope || (*known == name && is_of_graph(identifier)))
}

impl RequestedResource {
    /// Adds the scope `name`, which the request writes as `spelling`.
    fn add(&mut self, name: &str, spelling: &str) {
        let known = self.scopes.iter().position(|scope| scope.name == name);
        let spellings = if name == DEFAULT {
            &mut self.defaults
        } else if let Some(scope) = known.and_then(|index| self.scopes.get_mut(index)) {
            &mut scope.spellings
        } else {
            let scope = RequestedScope {
                name: name.to_owned(),
                spellings: Vec::new(),
            };
            &mut self.scopes.push_mut(scope).spellings
        };
        if !spellings.iter().any(|known| known == spelling) {
            spellings.push(spelling.to_owned());
        }
    }
}

impl ScopeRequest {
    /// Reads the scopes that `client` asks for in `text`.
    pub(crate) fn parse(
        tenant: &Tenant,
        client: &Application,
        text: &str,
    ) -> Result<Self, Failure> {
        let mut request = Self::default();
        for scope in words(text) {
            request.add(tenant, client, text, scope)?;
        }
        let has_default = request
            .resources
            .iter()
            .any(|resource| !resource.defaults.is_empty());
        let has_name = request
            .resources
            .iter()
            .any(|resource| !resource.scopes.is_empty());
        if has_default && has_name {
            return Err(invalid(text));
        }
        if request.resources.is_empty() && request.oidc == [OFFLINE_ACCESS] {
            return Err(Failure::unmodelled(
                "invalid_request",
                "scope with only 'offline_access'",
            ));
        }
        Ok(request)
    }

    fn add(
        &mut self,
        tenant: &Tenant,
        client: &Application,
        text: &str,
        scope: &str,
    ) -> Result<(), Failure> {
        if let Some(name) = oidc_scope(tenant, scope) {
            tenant.known_resource(GRAPH_URI)?;
            if !self.oidc.contains(&name) {
                self.oidc.push(name);
            }
            return Ok(());
        }
        let (identifier, name) = split(tenant, scope);
        let (resource, _) = tenant.known_resource(identifier)?;
        let is_graph = tenant.is_graph(resource);
        if is_graph && UNSUPPORTED.contains(&name) {
            return Err(invalid(text));
        }
        let is_default = name == DEFAULT;
        let is_own = resource.app_id == client.app_id;
        if is_default && is_own && client.has_identifier_uri(identifier) {
            return Err(Aadsts::TokenForItself {
                client: client.app_id,
                client_name: client.display_name.clone(),
            }
            .into());
        }
        if !is_default && resource.permission_scope(name).is_none() {
            let is_known = is_graph && tenant.graph_permissions.has_scope_without_id(name);
            return Err(if is_known {
                Failure::unmodelled(
                    "invalid_request",
                    format!("the permission {name} of Microsoft Graph, whose GUID is not known"),
                )
            } else {
                invalid(text)
            });
        }
        let known = self
            .resources
            .iter_mut()
            .position(|known| known.app_id == resource.app_id);
        let index = known.unwrap_or_else(|| {
            self.resources.push(RequestedResource {
                app_id: resource.app_id,
                identifier: identifier.to_owned(),
                scopes: Vec::new(),
                defaults: Vec::new(),
            });
            self.resources.len().saturating_sub(1)
        });
        if let Some(entry) = self.resources.get_mut(index) {
            entry.add(name, scope);
        }
        Ok(())
    }

    /// Leaves only the first spelling of each scope, so that registered names
    /// alone decide how much memory the scopes take.
    pub(crate) fn with_first_spellings(mut self) -> Self {
        for resource in &mut self.resources {
            let scopes = resource.scopes.iter_mut();
            for spellings in scopes
                .map(|scope| &mut scope.spellings)
                .chain([&mut resource.defaults])
            {
                spellings.truncate(1);
                spellings.shrink_to_fit();
            }
        }
        self
    }

    /// The scopes that the user has to consent to.
    pub(crate) fn needed_consent(
        &self,
        tenant: &Tenant,
        actors: Actors,
        extent: Extent,
    ) -> Result<Vec<Needed>, Failure> {
        let mut wanted: Vec<Needed> = Vec::new();
        let mut want = |resource: ClientId, scope: &str| {
            let index = wanted
                .iter()
                .position(|needed| needed.resource == resource)
                .unwrap_or_else(|| {
                    wanted.push(Needed {
                        resource,
                        scopes: Vec::new(),
                    });
                    wanted.len().saturating_sub(1)
                });
            if let Some(needed) = wanted.get_mut(index)
                && !needed.scopes.iter().any(|known| known == scope)
            {
                needed.scopes.push(scope.to_owned());
            }
        };
        for resource in &self.resources {
            for scope in &resource.scopes {
                want(resource.app_id, &scope.name);
            }
            if resource.defaults.is_empty() {
                continue;
            }
            let granted = tenant.granted_scopes(actors, resource.app_id);
            if granted.is_empty() {
                let registered = registered_scopes(tenant, actors.client)?;
                if !registered.iter().any(|(id, _)| *id == resource.app_id) {
                    return Err(Failure::unmodelled(
                        "invalid_request",
                        "scope with .default for a resource without a grant and without an entry in requiredResourceAccess",
                    ));
                }
                for (id, scope) in registered {
                    want(id, scope);
                }
            } else if extent == Extent::All {
                for scope in granted {
                    want(resource.app_id, scope);
                }
            }
        }
        for name in &self.oidc {
            want(MICROSOFT_GRAPH, name);
        }
        if extent == Extent::Missing {
            for needed in &mut wanted {
                let granted = tenant.granted_scopes(actors, needed.resource);
                needed
                    .scopes
                    .retain(|scope| !granted.contains(&scope.as_str()));
            }
            wanted.retain(|needed| !needed.scopes.is_empty());
        }
        Ok(wanted)
    }
}

/// The delegated permissions in `requiredResourceAccess` of `client`.
fn registered_scopes(tenant: &Tenant, client: ClientId) -> Result<Vec<(ClientId, &str)>, Failure> {
    let accesses = tenant
        .application(client)
        .map_or_default(|client| client.required_resource_access.as_slice());
    let mut scopes = Vec::new();
    for access in accesses {
        let resource = tenant
            .resource(&access.resource_app_id.to_string())
            .map(|(resource, _)| resource);
        let permissions = access.resource_access.iter();
        for permission in permissions.filter(|permission| permission.kind == AccessKind::Scope) {
            let scope = resource
                .and_then(|resource| {
                    resource
                        .permission_scopes
                        .iter()
                        .find(|scope| scope.id.0 == permission.id)
                })
                .ok_or_else(|| {
                    Failure::unmodelled(
                        "invalid_request",
                        "requiredResourceAccess with a permission that does not exist",
                    )
                })?;
            scopes.push((access.resource_app_id, scope.value.as_str()));
        }
    }
    Ok(scopes)
}

fn invalid(scope: &str) -> Failure {
    Aadsts::InvalidScope {
        scope: scope.to_owned(),
    }
    .into()
}
