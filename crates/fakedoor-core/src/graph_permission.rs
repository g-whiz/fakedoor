//! The permissions of Microsoft Graph, which the caller of the emulator passes
//! in.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use serde::Serialize;

use crate::id::{Guid, RoleId};
use crate::metadata::OIDC_SCOPES;
use crate::model::{AppRole, MemberType};
use crate::permission::PermissionScope;

/// Who can consent to a delegated permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[expect(
    clippy::exhaustive_enums,
    reason = "Microsoft Entra ID knows only these two types of consent"
)]
pub enum ConsentBy {
    /// Only an administrator.
    Admin,
    /// Each user, for their own account.
    User,
}

/// A permission with which a client acts for a user at Microsoft Graph.
#[derive(Clone, Debug)]
pub struct DelegatedGraphPermission {
    pub(crate) name: String,
    pub(crate) id: Option<Guid>,
    pub(crate) consent_by: ConsentBy,
    pub(crate) for_admin: ConsentTexts,
    pub(crate) for_user: ConsentTexts,
}

/// The name and the description that a person reads before a consent.
#[derive(Clone, Debug, Default)]
pub(crate) struct ConsentTexts {
    pub(crate) display_name: Option<String>,
    pub(crate) description: Option<String>,
}

impl ConsentTexts {
    fn new([display_name, description]: [Option<&str>; 2]) -> Self {
        Self {
            display_name: display_name.map(str::to_owned),
            description: description.map(str::to_owned),
        }
    }
}

impl DelegatedGraphPermission {
    /// Creates a permission without texts, whose `id` is `None` if its GUID is
    /// not known.
    #[must_use]
    pub fn new(name: &str, id: Option<Guid>, consent_by: ConsentBy) -> Self {
        Self {
            name: name.to_owned(),
            id,
            consent_by,
            for_admin: ConsentTexts::default(),
            for_user: ConsentTexts::default(),
        }
    }

    /// Sets the display name and the description that an administrator reads.
    #[must_use]
    pub fn with_admin_texts(mut self, texts: [Option<&str>; 2]) -> Self {
        self.for_admin = ConsentTexts::new(texts);
        self
    }

    /// Sets the display name and the description that a user reads.
    #[must_use]
    pub fn with_user_texts(mut self, texts: [Option<&str>; 2]) -> Self {
        self.for_user = ConsentTexts::new(texts);
        self
    }
}

/// A permission with which a client acts for itself at Microsoft Graph.
#[derive(Clone, Debug)]
pub struct ApplicationGraphPermission {
    pub(crate) name: String,
    pub(crate) id: Guid,
    pub(crate) display_name: String,
    pub(crate) description: String,
}

impl ApplicationGraphPermission {
    /// Creates a permission without texts.
    #[must_use]
    pub fn new(name: &str, id: Guid) -> Self {
        Self {
            name: name.to_owned(),
            id,
            display_name: String::new(),
            description: String::new(),
        }
    }

    /// Sets the display name and the description.
    #[must_use]
    pub fn with_texts(mut self, display_name: &str, description: &str) -> Self {
        display_name.clone_into(&mut self.display_name);
        description.clone_into(&mut self.description);
        self
    }
}

/// The permissions of Microsoft Graph that a tenant knows, which are cheap to
/// clone.
///
/// # Examples
///
/// ```
/// use fakedoor_core::{BaseUrl, ConsentBy, DelegatedGraphPermission, Emulator};
/// use fakedoor_core::{Entropy, GraphPermissions, Guid, Limits};
///
/// let id = Guid::parse("e1fe6dd8-ba31-4d61-89e7-88639da4683d");
/// let read = DelegatedGraphPermission::new("User.Read", id, ConsentBy::User);
/// let base_url = BaseUrl::localhost(8443);
/// let emulator = Emulator::new(base_url, Limits::default(), &Entropy::from([7; 32]))
///     .with_graph_permissions(GraphPermissions::new([read], []));
/// ```
#[derive(Clone, Default)]
pub struct GraphPermissions(Arc<Lists>);

#[derive(Default)]
struct Lists {
    scopes: Arc<[PermissionScope]>,
    roles: Arc<[AppRole]>,
    assignable_roles: Arc<HashSet<(RoleId, MemberType)>>,
    /// The names of the delegated permissions without a known GUID.
    scopes_without_id: HashSet<String>,
}

impl GraphPermissions {
    /// Takes the permissions in the order in which tokens name them, except
    /// that the scopes of `OpenID` Connect go last.
    #[must_use]
    pub fn new(
        delegated: impl IntoIterator<Item = DelegatedGraphPermission>,
        application: impl IntoIterator<Item = ApplicationGraphPermission>,
    ) -> Self {
        let mut scopes = Vec::new();
        let mut scopes_without_id = HashSet::new();
        for permission in delegated {
            match permission.id {
                Some(id) => scopes.push(PermissionScope::of_graph(id, permission)),
                None => {
                    scopes_without_id.insert(permission.name);
                }
            }
        }
        scopes.sort_by_key(|scope| {
            OIDC_SCOPES
                .iter()
                .position(|known| *known == scope.value)
                .map_or(0, |place| place.saturating_add(1))
        });
        let roles: Arc<[AppRole]> = application.into_iter().map(AppRole::of_graph).collect();
        let assignable_roles = roles
            .iter()
            .map(|role| (role.id, MemberType::Application))
            .collect();
        Self(Arc::new(Lists {
            scopes: scopes.into(),
            roles,
            assignable_roles: Arc::new(assignable_roles),
            scopes_without_id,
        }))
    }

    pub(crate) fn scopes(&self) -> Arc<[PermissionScope]> {
        Arc::clone(&self.0.scopes)
    }

    pub(crate) fn roles(&self) -> Arc<[AppRole]> {
        Arc::clone(&self.0.roles)
    }

    pub(crate) fn assignable_roles(&self) -> Arc<HashSet<(RoleId, MemberType)>> {
        Arc::clone(&self.0.assignable_roles)
    }

    /// Whether `name` is a delegated permission that nothing can grant, because
    /// its GUID is not known.
    pub(crate) fn has_scope_without_id(&self, name: &str) -> bool {
        self.0.scopes_without_id.contains(name)
    }
}

impl fmt::Debug for GraphPermissions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GraphPermissions")
            .field("delegated", &self.0.scopes.len())
            .field("application", &self.0.roles.len())
            .finish_non_exhaustive()
    }
}
