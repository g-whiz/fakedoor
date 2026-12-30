//! What Microsoft publishes about the types, permissions, and operations of
//! Microsoft Graph v1.0, as far as the emulator needs it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::LazyLock;

use fakedoor_core::Guid;
use serde::Deserialize;
use serde::de::DeserializeOwned;

static EMBEDDED: LazyLock<Tables> = LazyLock::new(|| {
    let types: TypesFile = read(include_str!("../tables/types.json"));
    Tables {
        resources: types.resources,
        types: types.types,
        delegated: read(include_str!("../tables/delegated-permissions.json")),
        application: read(include_str!("../tables/application-permissions.json")),
        operations: read(include_str!("../tables/operations.json")),
    }
});

#[expect(
    clippy::expect_used,
    reason = "the text is compiled into the crate, and a test reads all of it"
)]
fn read<T: DeserializeOwned>(json: &str) -> T {
    serde_json::from_str(json).expect("an embedded table has the shape of its type")
}

/// The tables that are compiled into this crate.
///
/// They come from files that Microsoft publishes, and never change while the
/// program runs. Every iterator is in the order of the names, and every name is
/// compared with its case.
///
/// # Examples
///
/// ```
/// use fakedoor_graph::{Alternative, Method, Requirement, Support, Tables};
///
/// # fn main() -> Result<(), &'static str> {
/// let tables = Tables::embedded();
///
/// let user = tables.graph_type("user").ok_or("no user")?;
/// assert!(matches!(user.property("displayName"), Some(Support::Modelled(_))));
/// assert!(matches!(user.property("aboutMe"), Some(Support::NotModelled)));
/// assert!(user.property("shoeSize").is_none());
///
/// let operation = tables
///     .operation(Method::Delete, "/users/{id}")
///     .ok_or("no such operation")?;
/// let Requirement::Permissions(permissions) = operation.requirement() else {
///     return Err("the type of the object does not matter");
/// };
/// assert!(permissions.application().any(|alternative| matches!(
///     alternative,
///     Alternative::Full(needed) if needed.are_held(&["User.ReadWrite.All"])
/// )));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Tables {
    resources: Vec<String>,
    types: Vec<GraphType>,
    delegated: Vec<DelegatedPermission>,
    application: Vec<ApplicationPermission>,
    operations: Vec<Operation>,
}

impl Tables {
    /// Returns the tables, which the first call reads.
    #[must_use]
    pub fn embedded() -> &'static Self {
        &EMBEDDED
    }

    /// Returns the first path segments that Microsoft Graph has, such as
    /// `users` and `me`, whether the emulator models them or not.
    pub fn resources(&self) -> impl Iterator<Item = &str> {
        self.resources.iter().map(String::as_str)
    }

    /// Returns a type by its name without the namespace, such as `user`, if the
    /// emulator models it.
    #[must_use]
    pub fn graph_type(&self, name: &str) -> Option<&GraphType> {
        by_name(&self.types, name, |graph_type| &graph_type.name)
    }

    /// Returns the delegated permissions of Microsoft Graph that the published
    /// files or the handwritten list name, without those that are granted for
    /// one team, chat, or user.
    pub fn delegated_permissions(&self) -> impl Iterator<Item = &DelegatedPermission> {
        self.delegated.iter()
    }

    /// Returns a delegated permission by its name, such as `User.Read`.
    #[must_use]
    pub fn delegated_permission(&self, name: &str) -> Option<&DelegatedPermission> {
        by_name(&self.delegated, name, |permission| &permission.name)
    }

    /// Returns the application permissions of Microsoft Graph that the published
    /// files or the handwritten list name, without those that are granted for
    /// one team, chat, or user.
    pub fn application_permissions(&self) -> impl Iterator<Item = &ApplicationPermission> {
        self.application.iter()
    }

    /// Returns an application permission by its name, such as `User.Read.All`.
    #[must_use]
    pub fn application_permission(&self, name: &str) -> Option<&ApplicationPermission> {
        by_name(&self.application, name, |permission| &permission.name)
    }

    /// Returns the operations that the emulator models, in the order of their
    /// paths.
    pub fn operations(&self) -> impl Iterator<Item = &Operation> {
        self.operations.iter()
    }

    /// Returns the operation for a method and a path template, such as
    /// `/groups/{id}/members/{id}/$ref`, if the emulator models it.
    ///
    /// Each object ID in the template is written `{id}`. A path in which an
    /// `appId` names the object belongs to the template with `{id}`. A cast to
    /// one type or `/$count` at the end of a list belongs to the list, except
    /// for the deleted items, whose templates name the type.
    #[must_use]
    pub fn operation(&self, method: Method, path: &str) -> Option<&Operation> {
        self.operations
            .iter()
            .find(|operation| operation.method == method && operation.path == path)
    }
}

fn by_name<'a, T>(rows: &'a [T], name: &str, name_of: impl Fn(&T) -> &str) -> Option<&'a T> {
    let index = rows.binary_search_by(|row| name_of(row).cmp(name)).ok()?;
    rows.get(index)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TypesFile {
    resources: Vec<String>,
    types: Vec<GraphType>,
}

/// Whether the emulator models something that Microsoft Graph has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a thing is modelled or not, and callers handle both"
)]
pub enum Support<'a, T> {
    /// The emulator models it as described.
    Modelled(&'a T),
    /// Microsoft Graph has it, and the emulator does not model it.
    NotModelled,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Members<T> {
    modelled: Vec<T>,
    unmodelled: Vec<String>,
}

impl<T> Members<T> {
    fn find(&self, name: &str, name_of: impl Fn(&T) -> &str) -> Option<Support<'_, T>> {
        by_name(&self.modelled, name, name_of)
            .map(Support::Modelled)
            .or_else(|| {
                by_name(&self.unmodelled, name, |unmodelled| unmodelled)
                    .map(|_| Support::NotModelled)
            })
    }
}

/// An entity type or a complex type of Microsoft Graph, with everything that it
/// inherits.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphType {
    name: String,
    properties: Members<PropertyDefinition>,
    navigations: Members<Navigation>,
    actions: Members<String>,
}

impl GraphType {
    /// Returns the name without the namespace, such as `user`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the properties that the emulator models.
    pub fn properties(&self) -> impl Iterator<Item = &PropertyDefinition> {
        self.properties.modelled.iter()
    }

    /// Looks up a property, and returns `None` if Microsoft Graph does not have
    /// it.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<Support<'_, PropertyDefinition>> {
        self.properties.find(name, |property| &property.name)
    }

    /// Looks up a navigation, which leads to other objects, such as the
    /// `members` of a group. Returns `None` if Microsoft Graph does not have it.
    #[must_use]
    pub fn navigation(&self, name: &str) -> Option<Support<'_, Navigation>> {
        self.navigations.find(name, |navigation| &navigation.name)
    }

    /// Looks up an action or a function that is called on an object of the type
    /// or on their collection, such as `revokeSignInSessions` of a user.
    /// Returns `None` if Microsoft Graph does not have it.
    ///
    /// A modelled one has its paths among the [operations](Tables::operation).
    /// `restore` belongs to `directoryObject` only, although it restores
    /// objects of several types.
    #[must_use]
    pub fn action(&self, name: &str) -> Option<Support<'_, String>> {
        self.actions.find(name, |action| action)
    }
}

/// A property of a [`GraphType`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyDefinition {
    name: String,
    #[serde(rename = "type")]
    type_name: String,
    collection: bool,
    nullable: bool,
}

impl PropertyDefinition {
    /// Returns the name, such as `displayName`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the type of the value or of each item, such as `Edm.String` or
    /// `microsoft.graph.passwordCredential`.
    #[must_use]
    pub fn type_name(&self) -> &str {
        &self.type_name
    }

    /// Returns whether the value is a list.
    #[must_use]
    pub fn is_collection(&self) -> bool {
        self.collection
    }

    /// Returns whether Microsoft allows `null` for the value, or for the items
    /// of a list.
    #[must_use]
    pub fn is_nullable(&self) -> bool {
        self.nullable
    }
}

/// A navigation of a [`GraphType`], which leads to other objects.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Navigation {
    name: String,
    #[serde(rename = "type")]
    type_name: String,
    collection: bool,
}

impl Navigation {
    /// Returns the type of each object that it leads to, such as
    /// `microsoft.graph.directoryObject`.
    #[must_use]
    pub fn type_name(&self) -> &str {
        &self.type_name
    }

    /// Returns whether it leads to a list of objects, and not to one at most.
    #[must_use]
    pub fn is_collection(&self) -> bool {
        self.collection
    }
}

/// A permission cannot be granted, because its GUID is not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoPublishedId<'a>(&'a str);

impl NoPublishedId<'_> {
    /// Returns the name of the permission.
    #[must_use]
    pub fn permission(&self) -> &str {
        self.0
    }
}

impl fmt::Display for NoPublishedId<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the permission {} cannot be granted, because its GUID is not known or the sources disagree about it",
            self.0
        )
    }
}

impl Error for NoPublishedId<'_> {}

/// Who can consent to a delegated permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[expect(
    clippy::exhaustive_enums,
    reason = "Microsoft Graph knows only these two types of consent"
)]
pub enum Consent {
    /// Only an administrator.
    Admin,
    /// Each user, for their own account.
    User,
}

/// A permission with which an application acts for a user.
///
/// It appears in the claim `scp` of an access token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DelegatedPermission {
    name: String,
    id: Option<Guid>,
    #[serde(rename = "type")]
    consent: Consent,
    admin_consent_display_name: Option<String>,
    admin_consent_description: Option<String>,
    user_consent_display_name: Option<String>,
    user_consent_description: Option<String>,
}

impl DelegatedPermission {
    /// Returns the name, such as `User.Read`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the GUID, by which a grant names the permission.
    ///
    /// # Errors
    ///
    /// Returns [`NoPublishedId`] if no GUID is known, or if the publications of
    /// Microsoft disagree about it. The permission cannot be granted then.
    pub fn id(&self) -> Result<Guid, NoPublishedId<'_>> {
        self.id.ok_or(NoPublishedId(&self.name))
    }

    /// Returns who can consent.
    #[must_use]
    pub fn consent(&self) -> Consent {
        self.consent
    }

    /// Returns the title that an administrator reads, if one is published.
    #[must_use]
    pub fn admin_consent_display_name(&self) -> Option<&str> {
        self.admin_consent_display_name.as_deref()
    }

    /// Returns the explanation that an administrator reads, if one is
    /// published.
    #[must_use]
    pub fn admin_consent_description(&self) -> Option<&str> {
        self.admin_consent_description.as_deref()
    }

    /// Returns the title that a user reads, if one is published.
    #[must_use]
    pub fn user_consent_display_name(&self) -> Option<&str> {
        self.user_consent_display_name.as_deref()
    }

    /// Returns the explanation that a user reads, if one is published.
    #[must_use]
    pub fn user_consent_description(&self) -> Option<&str> {
        self.user_consent_description.as_deref()
    }
}

/// A permission with which an application acts for itself.
///
/// It is an app role of Microsoft Graph, and appears in the claim `roles` of an
/// access token. Only an administrator can grant it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApplicationPermission {
    name: String,
    id: Option<Guid>,
    display_name: Option<String>,
    description: Option<String>,
}

impl ApplicationPermission {
    /// Returns the name, such as `User.Read.All`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the GUID, by which a grant names the permission.
    ///
    /// # Errors
    ///
    /// Returns [`NoPublishedId`] if no GUID is known, or if the publications of
    /// Microsoft disagree about it. The permission cannot be granted then.
    pub fn id(&self) -> Result<Guid, NoPublishedId<'_>> {
        self.id.ok_or(NoPublishedId(&self.name))
    }

    /// Returns the title, if one is published.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    /// Returns the explanation, if one is published.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

/// The HTTP method of an [`Operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[expect(
    clippy::exhaustive_enums,
    reason = "Microsoft Graph uses only these methods"
)]
pub enum Method {
    /// `DELETE`
    Delete,
    /// `GET`
    Get,
    /// `PATCH`
    Patch,
    /// `POST`
    Post,
    /// `PUT`
    Put,
}

/// One HTTP method on one path template of Microsoft Graph.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    method: Method,
    path: String,
    requirement: Requirement,
}

impl Operation {
    /// Returns the method.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// Returns the path template, such as `/users/{id}`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns what a token needs for the operation.
    #[must_use]
    pub fn requirement(&self) -> &Requirement {
        &self.requirement
    }
}

/// What a token needs for an [`Operation`].
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "code that authorizes a call has to handle every case"
)]
pub enum Requirement {
    /// Any valid token is enough.
    ValidToken,
    /// The token needs one of these alternatives.
    Permissions(OperationPermissions),
    /// The alternatives depend on the type of the object that the call deletes,
    /// restores, reads, or adds.
    PermissionsByType(PermissionsByType),
}

/// The permissions for an [`Operation`] on objects of several types.
#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub struct PermissionsByType(BTreeMap<String, OperationPermissions>);

impl PermissionsByType {
    /// Returns the permissions for an object of a type such as `user`, or
    /// `None` if the operation does not take objects of that type.
    #[must_use]
    pub fn for_type(&self, name: &str) -> Option<&OperationPermissions> {
        self.0.get(name)
    }
}

/// The alternatives that allow an [`Operation`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationPermissions {
    delegated: Vec<AlternativeRow>,
    application: Vec<AlternativeRow>,
}

impl OperationPermissions {
    /// Returns the alternatives for a call that acts for a user. There are none
    /// if such a call is not possible.
    pub fn delegated(&self) -> impl Iterator<Item = Alternative<'_>> {
        self.delegated.iter().map(AlternativeRow::alternative)
    }

    /// Returns the alternatives for a call without a user. There are none if
    /// such a call is not possible.
    pub fn application(&self) -> impl Iterator<Item = Alternative<'_>> {
        self.application.iter().map(AlternativeRow::alternative)
    }
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "RawAlternative")]
struct AlternativeRow {
    needed: NeededPermissions,
    reach: Reach,
    coverage: Coverage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAlternative {
    permissions: Vec<String>,
    least: bool,
    reach: Reach,
    coverage: Coverage,
}

impl TryFrom<RawAlternative> for AlternativeRow {
    type Error = &'static str;

    fn try_from(raw: RawAlternative) -> Result<Self, Self::Error> {
        if raw.permissions.is_empty() {
            return Err("an alternative without a permission would allow every token");
        }
        Ok(Self {
            needed: NeededPermissions {
                names: raw.permissions,
                least: raw.least,
            },
            reach: raw.reach,
            coverage: raw.coverage,
        })
    }
}

impl AlternativeRow {
    fn alternative(&self) -> Alternative<'_> {
        match (self.reach, &self.coverage) {
            (Reach::Every, Coverage::Everything) => Alternative::Full(&self.needed),
            (reach, coverage) => Alternative::Limited {
                needed: &self.needed,
                reach,
                coverage,
            },
        }
    }
}

/// One way to be allowed to call an [`Operation`].
///
/// With or without limits, three cases need more than the permissions, and the
/// caller has to check them:
///
/// - A list of related objects, such as the members of a group, shows only the
///   type and ID of an object that the token may not read.
/// - A change of a group to which a role can be assigned also needs
///   `RoleManagement.ReadWrite.Directory`.
/// - The members of a group with hidden membership also need
///   `Member.Read.Hidden`.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "code that authorizes a call has to handle the limits"
)]
pub enum Alternative<'a> {
    /// The permissions allow the operation on every object and property.
    Full(&'a NeededPermissions),
    /// The permissions allow the operation only within both limits.
    Limited {
        /// The permissions that the token needs.
        needed: &'a NeededPermissions,
        /// The objects that the permissions reach.
        reach: Reach,
        /// The properties that the permissions cover.
        coverage: &'a Coverage,
    },
}

/// The permissions that a token needs together for an [`Alternative`].
#[derive(Debug)]
pub struct NeededPermissions {
    names: Vec<String>,
    least: bool,
}

impl NeededPermissions {
    /// Returns whether a token holds all of the permissions.
    ///
    /// `held` has one item for each permission of the token. The claim `scp` is
    /// a single text, which the caller splits at the spaces.
    pub fn are_held<S: AsRef<str>>(&self, held: &[S]) -> bool {
        self.names
            .iter()
            .all(|name| held.iter().any(|held| held.as_ref() == name))
    }

    /// Returns the names in order, to show them.
    ///
    /// The token needs all of them. To check a token, use
    /// [`are_held`](Self::are_held).
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Returns whether Microsoft recommends the permissions as those with the
    /// fewest rights that suffice. An operation can have several or none.
    #[must_use]
    pub fn is_least_privileged(&self) -> bool {
        self.least
    }
}

/// The objects that an [`Alternative`] reaches.
///
/// It is about the object that the path names, and not about the objects to
/// which a relationship leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "code that authorizes a call has to handle every reach"
)]
pub enum Reach {
    /// Every object.
    Every,
    /// Only the user for whom the call acts.
    SignedInUser,
    /// Only the applications and service principals that the calling
    /// application owns.
    OwnedByClient,
    /// Only the users that belong to an agent.
    AgentUsers,
    /// Only the users that belong to an agent whose blueprint, the application
    /// from which the agent was created, is the calling application.
    AgentUsersOfBlueprint,
    /// Only the service principals that are the identity of an agent.
    AgentIdentities,
    /// Only the users from another cloud.
    ExternalUsers,
}

/// The properties that an [`Alternative`] covers.
///
/// It counts only for objects of the type that the permissions are about, such
/// as groups for `GroupMember.Read.All`. An object of another type in the same
/// list, such as a user among the members of a group, needs a permission of its
/// own.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "code that authorizes a call has to handle every coverage"
)]
pub enum Coverage {
    /// Every property.
    Everything,
    /// Only some properties, which Microsoft does not name.
    Unnamed,
    /// Every property except those with these names.
    AllExcept(Vec<String>),
    /// Only the properties with these names. The list is empty if the published
    /// types lack the one property that is covered.
    Properties(Vec<String>),
}

impl Coverage {
    /// Returns whether a property is certainly covered. For
    /// [`Unnamed`](Self::Unnamed), none is.
    ///
    /// Pass the property of the object itself, such as `passwordProfile`, and
    /// never one of a nested value, such as its `password`.
    #[must_use]
    pub fn covers(&self, property: &PropertyDefinition) -> bool {
        match self {
            Self::Everything => true,
            Self::Unnamed => false,
            Self::AllExcept(names) => !names.contains(&property.name),
            Self::Properties(names) => names.contains(&property.name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Alternative, AlternativeRow, Consent, Coverage, Method, Operation, OperationPermissions,
        PropertyDefinition, Reach, Requirement, Support, Tables,
    };

    fn requirement<'a>(method: Method, path: &str) -> &'a Requirement {
        Tables::embedded()
            .operation(method, path)
            .unwrap_or_else(|| panic!("no operation {path}"))
            .requirement()
    }

    fn permissions<'a>(method: Method, path: &str) -> &'a OperationPermissions {
        match requirement(method, path) {
            Requirement::Permissions(permissions) => permissions,
            other => panic!("{path}: {other:?}"),
        }
    }

    fn permissions_for<'a>(
        method: Method,
        path: &str,
        type_name: &str,
    ) -> &'a OperationPermissions {
        match requirement(method, path) {
            Requirement::PermissionsByType(types) => types.for_type(type_name).expect(type_name),
            other => panic!("{path}: {other:?}"),
        }
    }

    fn parts(alternative: Alternative<'_>) -> (Vec<&str>, Reach, Coverage) {
        let (needed, reach, coverage) = match alternative {
            Alternative::Full(needed) => (needed, Reach::Every, Coverage::Everything),
            Alternative::Limited {
                needed,
                reach,
                coverage,
            } => (needed, reach, coverage.clone()),
        };
        let names = needed.names().iter().map(String::as_str).collect();
        (names, reach, coverage)
    }

    fn limits_of<'a>(
        alternatives: impl Iterator<Item = Alternative<'a>>,
        names: &[&str],
    ) -> Vec<(Reach, Coverage)> {
        alternatives
            .map(parts)
            .filter(|(needed, _, _)| needed == names)
            .map(|(_, reach, coverage)| (reach, coverage))
            .collect()
    }

    fn named(names: &[&str]) -> Coverage {
        Coverage::Properties(names.iter().map(|name| (*name).to_owned()).collect())
    }

    fn all_permissions<'a>() -> impl Iterator<Item = (&'a Operation, &'a OperationPermissions)> {
        Tables::embedded().operations().flat_map(|operation| {
            let found: Vec<_> = match operation.requirement() {
                Requirement::ValidToken => Vec::new(),
                Requirement::Permissions(permissions) => vec![permissions],
                Requirement::PermissionsByType(types) => types.0.values().collect(),
            };
            found.into_iter().map(move |found| (operation, found))
        })
    }

    fn modelled<'a>(type_name: &str, name: &str) -> &'a PropertyDefinition {
        match Tables::embedded()
            .graph_type(type_name)
            .and_then(|graph_type| graph_type.property(name))
        {
            Some(Support::Modelled(property)) => property,
            other => panic!("{type_name}.{name}: {other:?}"),
        }
    }

    #[test]
    fn a_property_has_its_published_type() {
        let name = modelled("user", "displayName");
        assert_eq!(name.type_name(), "Edm.String");
        assert!(name.is_nullable() && !name.is_collection());

        let phones = modelled("user", "businessPhones");
        assert_eq!(phones.type_name(), "Edm.String");
        assert!(phones.is_collection() && !phones.is_nullable());

        let credentials = modelled("application", "passwordCredentials");
        assert_eq!(
            credentials.type_name(),
            "microsoft.graph.passwordCredential"
        );
    }

    #[test]
    fn a_type_has_the_properties_of_its_base_types() {
        assert_eq!(modelled("group", "id").type_name(), "Edm.String");
        assert_eq!(
            modelled("group", "deletedDateTime").type_name(),
            "Edm.DateTimeOffset"
        );
    }

    #[test]
    fn a_navigation_is_modelled_not_modelled_or_unknown() {
        let user = Tables::embedded().graph_type("user").expect("a user");
        let Some(Support::Modelled(manager)) = user.navigation("manager") else {
            panic!("no manager");
        };
        assert_eq!(manager.type_name(), "microsoft.graph.directoryObject");
        assert!(!manager.is_collection());
        assert!(matches!(
            user.navigation("messages"),
            Some(Support::NotModelled)
        ));
        assert!(user.navigation("displayName").is_none());
        assert!(user.navigation("Manager").is_none());
    }

    #[test]
    fn an_action_is_modelled_not_modelled_or_unknown() {
        let user = Tables::embedded().graph_type("user").expect("a user");
        for name in ["getMemberGroups", "revokeSignInSessions"] {
            let found = user.action(name);
            assert!(matches!(found, Some(Support::Modelled(_))), "{name}");
        }
        for name in ["assignLicense", "sendMail", "validateProperties"] {
            let found = user.action(name);
            assert!(matches!(found, Some(Support::NotModelled)), "{name}");
        }
        assert!(user.action("addPassword").is_none());
        assert!(user.action("displayName").is_none());
    }

    #[test]
    fn every_row_is_found_by_its_name() {
        let tables = Tables::embedded();
        for permission in tables.delegated_permissions() {
            let found = tables.delegated_permission(permission.name());
            assert!(found.is_some_and(|found| std::ptr::eq(found, permission)));
        }
        for permission in tables.application_permissions() {
            let found = tables.application_permission(permission.name());
            assert!(found.is_some_and(|found| std::ptr::eq(found, permission)));
        }
        for graph_type in &tables.types {
            assert!(tables.graph_type(graph_type.name()).is_some());
            for name in &graph_type.properties.unmodelled {
                let found = graph_type.property(name);
                assert!(matches!(found, Some(Support::NotModelled)), "{name}");
            }
            for property in graph_type.properties() {
                let found = graph_type.property(property.name());
                assert!(matches!(found, Some(Support::Modelled(_))), "{property:?}");
            }
            for name in &graph_type.navigations.unmodelled {
                let found = graph_type.navigation(name);
                assert!(matches!(found, Some(Support::NotModelled)), "{name}");
            }
            for name in &graph_type.actions.unmodelled {
                let found = graph_type.action(name);
                assert!(matches!(found, Some(Support::NotModelled)), "{name}");
            }
            for name in &graph_type.actions.modelled {
                let found = graph_type.action(name);
                assert!(matches!(found, Some(Support::Modelled(_))), "{name}");
            }
            for navigation in &graph_type.navigations.modelled {
                let found = graph_type.navigation(&navigation.name);
                assert!(
                    matches!(found, Some(Support::Modelled(_))),
                    "{navigation:?}"
                );
            }
        }
    }

    #[test]
    fn a_permission_has_the_guid_of_its_kind() {
        let tables = Tables::embedded();
        let delegated = tables.delegated_permission("User.Read.All").expect("a row");
        let application = tables
            .application_permission("User.Read.All")
            .expect("a row");
        assert_eq!(
            delegated.id().map(|id| id.to_string()).as_deref(),
            Ok("a154be20-db9c-4678-8ab7-66f6cc099a59")
        );
        assert_eq!(
            application.id().map(|id| id.to_string()).as_deref(),
            Ok("df021288-bdef-4463-88db-98f22de89214")
        );
    }

    #[test]
    fn only_some_delegated_permissions_need_an_administrator() {
        let tables = Tables::embedded();
        let consent = |name| {
            tables
                .delegated_permission(name)
                .map(super::DelegatedPermission::consent)
        };
        assert_eq!(consent("User.Read"), Some(Consent::User));
        assert_eq!(consent("Directory.Read.All"), Some(Consent::Admin));
    }

    #[test]
    fn the_newer_file_decides_whether_an_administrator_has_to_consent() {
        let tables = Tables::embedded();
        for (name, expected) in [
            ("MailboxFolder.Read", Consent::Admin),
            ("FileStorageContainer.Selected", Consent::User),
        ] {
            let permission = tables.delegated_permission(name).expect(name);
            assert_eq!(permission.consent(), expected, "{name}");
        }
    }

    #[test]
    fn a_permission_without_an_agreed_guid_is_reported_by_its_name() {
        let tables = Tables::embedded();
        for name in ["Place.ReadWrite.All", "Policy.Read.B2BManagementPolicy"] {
            let permission = tables.application_permission(name).expect(name);
            let error = permission.id().expect_err(name);
            assert_eq!(error.permission(), name);
            assert!(error.to_string().contains(name), "{error}");
        }
    }

    #[test]
    fn a_service_principal_has_the_creation_time_that_the_published_types_lack() {
        let created = modelled("servicePrincipal", "createdDateTime");
        assert_eq!(created.type_name(), "Edm.DateTimeOffset");
        assert!(created.is_nullable());
    }

    #[test]
    fn the_guid_is_the_one_on_which_two_sources_agree() {
        let tables = Tables::embedded();
        for (name, expected) in [
            (
                "Contacts-OnPremisesSyncBehavior.ReadWrite.All",
                "1e4c6c41-0803-4f52-85ef-0a5d63ad8670",
            ),
            (
                "EntraBackup.Read.All",
                "e3dbb094-f3f9-4625-bf6a-32e96856f34c",
            ),
            (
                "TeamsAppInstallation.ReadSelectedForChat",
                "0f3420c2-c6ec-46de-ab72-fd51267087d5",
            ),
            (
                "AppRegistration.Create",
                "b6401655-48ed-42aa-a4a5-298795b1e984",
            ),
            ("User.Create", "d8ce6a2a-46ff-438e-96bc-020f23870a55"),
        ] {
            let permission = tables.delegated_permission(name).expect(name);
            let id = permission.id().expect(name).to_string();
            assert_eq!(id, expected, "{name}");
        }
    }

    #[test]
    fn a_name_or_path_that_does_not_match_exactly_is_not_found() {
        let tables = Tables::embedded();
        assert!(tables.operation(Method::Put, "/users/{id}").is_none());
        assert!(tables.operation(Method::Get, "/Users/{id}").is_none());
        assert!(tables.graph_type("User").is_none());
        assert!(tables.delegated_permission("user.read").is_none());
        assert!(tables.application_permission("User.Read").is_none());
    }

    #[test]
    fn a_limit_that_the_type_does_not_know_is_refused() {
        let row = r#"{"permissions": ["A"], "least": true, "reach": "every",
            "coverage": "everything", "hours": "office"}"#;
        assert!(serde_json::from_str::<AlternativeRow>(row).is_err());
    }

    #[test]
    fn an_alternative_without_a_permission_is_refused() {
        let row = r#"{"permissions": [], "least": true, "reach": "every",
            "coverage": "everything"}"#;
        let error = serde_json::from_str::<AlternativeRow>(row).expect_err("refused");
        assert!(
            error.to_string().contains("without a permission"),
            "{error}"
        );
    }

    #[test]
    fn a_permission_is_held_only_under_its_whole_name() {
        let delete = permissions(Method::Delete, "/users/{id}");
        let needed = delete
            .application()
            .find_map(|alternative| match alternative {
                Alternative::Full(needed) if needed.names() == ["User.ReadWrite.All"] => {
                    Some(needed)
                }
                Alternative::Full(_) | Alternative::Limited { .. } => None,
            })
            .expect("a row");
        assert!(needed.are_held(&["Group.Read.All", "User.ReadWrite.All"]));
        assert!(!needed.are_held(&["IdentityRiskyUser.ReadWrite.All"]));
        assert!(!needed.are_held(&["Group.Read.All User.ReadWrite.All"]));
        assert!(!needed.are_held::<&str>(&[]));
    }

    #[test]
    fn only_a_property_that_is_certainly_covered_counts() {
        let name = modelled("user", "displayName");
        let names = || vec!["displayName".to_owned()];
        assert!(Coverage::Everything.covers(name));
        assert!(!Coverage::Unnamed.covers(name));
        assert!(!Coverage::AllExcept(names()).covers(name));
        assert!(Coverage::Properties(names()).covers(name));

        let other = modelled("user", "mail");
        assert!(Coverage::AllExcept(names()).covers(other));
        assert!(!Coverage::Properties(names()).covers(other));
    }

    #[test]
    fn permissions_are_held_only_together() {
        let assign = permissions(Method::Post, "/groups/{id}/appRoleAssignments");
        for alternative in assign.application().chain(assign.delegated()) {
            let Alternative::Full(needed) = alternative else {
                panic!("{alternative:?}");
            };
            let (assign, read) = ("AppRoleAssignment.ReadWrite.All", "Group.Read.All");
            assert!(!needed.are_held(&[assign]));
            assert!(!needed.are_held(&[read]));
            assert!(needed.are_held(&[read, assign]));
        }
    }

    #[test]
    fn the_least_privileged_permission_is_marked() {
        let least = |method, path, name: &str| {
            permissions(method, path)
                .application()
                .find_map(|alternative| {
                    let (Alternative::Full(needed) | Alternative::Limited { needed, .. }) =
                        alternative;
                    (needed.names() == [name]).then(|| needed.is_least_privileged())
                })
        };
        let list = "/applications";
        assert_eq!(least(Method::Get, list, "Application.Read.All"), Some(true));
        assert_eq!(
            least(Method::Get, list, "Application.ReadWrite.All"),
            Some(false)
        );
        let by_hand = "/groups/{id}/checkMemberGroups";
        assert_eq!(
            least(Method::Post, by_hand, "GroupMember.Read.All"),
            Some(true)
        );
        assert_eq!(least(Method::Post, by_hand, "Group.Read.All"), Some(false));
    }

    #[test]
    fn a_permission_for_the_signed_in_user_does_not_reach_the_others() {
        for name in ["User.Read", "User.ReadWrite"] {
            let delegated = permissions(Method::Get, "/users/{id}").delegated();
            assert_eq!(
                limits_of(delegated, &[name]),
                [(Reach::SignedInUser, Coverage::Everything)],
                "{name}"
            );
        }
        let delegated = permissions(Method::Get, "/users/{id}").delegated();
        assert_eq!(
            limits_of(delegated, &["User.Read.All"]),
            [(Reach::Every, Coverage::Everything)]
        );
    }

    #[test]
    fn a_reach_is_that_of_the_permission() {
        for (path, name, reach) in [
            (
                "/applications/{id}",
                "Application.ReadWrite.OwnedBy",
                Reach::OwnedByClient,
            ),
            (
                "/users/{id}",
                "AgentIdUser.ReadWrite.All",
                Reach::AgentUsers,
            ),
            (
                "/users/{id}",
                "AgentIdUser.ReadWrite.IdentityParentedBy",
                Reach::AgentUsersOfBlueprint,
            ),
            (
                "/users/{id}",
                "User.ReadWrite.CrossCloud",
                Reach::ExternalUsers,
            ),
            (
                "/servicePrincipals/{id}",
                "AgentIdentity.ReadWrite.All",
                Reach::AgentIdentities,
            ),
        ] {
            let update = permissions(Method::Patch, path).application();
            let reaches: Vec<_> = limits_of(update, &[name])
                .into_iter()
                .map(|(reach, _)| reach)
                .collect();
            assert_eq!(reaches, [reach], "{name}");
        }
        let list = permissions(Method::Get, "/applications").application();
        assert_eq!(
            limits_of(list, &["Application.ReadWrite.OwnedBy"]),
            [(Reach::Every, Coverage::Everything)]
        );
    }

    #[test]
    fn a_pair_reaches_what_its_permissions_give_together() {
        let basic = named(&[
            "displayName",
            "givenName",
            "id",
            "mail",
            "securityIdentifier",
            "surname",
            "userPrincipalName",
        ]);
        let reports = permissions(Method::Get, "/users/{id}/directReports").delegated();
        assert_eq!(
            limits_of(reports, &["User.Read", "User.ReadBasic.All"]),
            [(Reach::Every, basic)]
        );
        let groups = permissions(Method::Post, "/users/{id}/getMemberGroups").delegated();
        assert_eq!(
            limits_of(groups, &["GroupMember.Read.All", "User.Read"]),
            [(Reach::SignedInUser, Coverage::Everything)]
        );
        let owners = permissions(Method::Post, "/servicePrincipals/{id}/owners/$ref").application();
        assert_eq!(
            limits_of(
                owners,
                &["Application.ReadWrite.OwnedBy", "Directory.Read.All"]
            ),
            [(Reach::OwnedByClient, Coverage::Everything)]
        );
    }

    #[test]
    fn a_basic_permission_shows_only_the_signed_in_user_in_full() {
        let basic = named(&[
            "displayName",
            "givenName",
            "id",
            "mail",
            "securityIdentifier",
            "surname",
            "userPrincipalName",
        ]);
        let user = permissions(Method::Get, "/users/{id}");
        assert_eq!(
            limits_of(user.delegated(), &["User.ReadBasic.All"]),
            [
                (Reach::Every, basic.clone()),
                (Reach::SignedInUser, Coverage::Everything)
            ]
        );
        assert_eq!(
            limits_of(user.application(), &["User.ReadBasic.All"]),
            [(Reach::Every, basic)]
        );
    }

    #[test]
    fn a_basic_permission_never_shows_every_property_of_every_object() {
        for (operation, found) in all_permissions() {
            if operation.method() != Method::Get {
                continue;
            }
            for alternative in found.application().chain(found.delegated()) {
                let (names, reach, coverage) = parts(alternative);
                let basic = names.iter().any(|name| name.contains(".ReadBasic."));
                assert!(
                    !basic || reach == Reach::SignedInUser || coverage != Coverage::Everything,
                    "{}: {names:?}",
                    operation.path()
                );
            }
        }
    }

    #[test]
    fn an_update_changes_only_the_properties_that_the_permission_covers() {
        let update = || permissions(Method::Patch, "/users/{id}").delegated();
        assert_eq!(
            limits_of(update(), &["User-Phone.ReadWrite.All"]),
            [(Reach::Every, named(&["businessPhones", "mobilePhone"]))]
        );
        assert_eq!(
            limits_of(
                update(),
                &["User.EnableDisableAccount.All", "User.Read.All"]
            ),
            [(Reach::Every, named(&["accountEnabled"]))]
        );
        assert_eq!(limits_of(update(), &["User.EnableDisableAccount.All"]), []);

        let own = limits_of(update(), &["User.ReadWrite"]);
        let [(Reach::SignedInUser, Coverage::Properties(own))] = own.as_slice() else {
            panic!("{own:?}");
        };
        assert!(own.iter().any(|name| name == "mobilePhone"));
        assert!(!own.iter().any(|name| name == "jobTitle"));

        let create = permissions(Method::Post, "/users").delegated();
        assert_eq!(
            limits_of(create, &["User.ReadWrite.All"]),
            [(Reach::Every, Coverage::Everything)]
        );
    }

    #[test]
    fn only_its_own_permission_changes_the_password_of_a_user() {
        let password = modelled("user", "passwordProfile");
        let user = permissions(Method::Patch, "/users/{id}");
        let me = permissions(Method::Patch, "/me");
        for alternative in user
            .application()
            .chain(user.delegated())
            .chain(me.delegated())
        {
            let (names, _, coverage) = parts(alternative);
            assert_eq!(
                coverage.covers(password),
                names == ["User-PasswordProfile.ReadWrite.All"],
                "{names:?}"
            );
            if names == ["Directory.ReadWrite.All"] {
                assert!(coverage.covers(modelled("user", "jobTitle")));
            }
        }
    }

    #[test]
    fn basic_properties_of_a_group_are_not_named() {
        for name in ["Group.ReadBasic.All", "GroupMember.Read.All"] {
            let list = permissions(Method::Get, "/groups").application();
            assert_eq!(
                limits_of(list, &[name]),
                [(Reach::Every, Coverage::Unnamed)],
                "{name}"
            );
        }
    }

    #[test]
    fn a_signed_in_user_sees_only_the_ids_of_related_groups() {
        for path in ["/me/memberOf", "/me/ownedObjects", "/users/{id}/memberOf"] {
            let found = permissions(Method::Get, path).delegated();
            assert_eq!(
                limits_of(found, &["User.Read"]),
                [(Reach::SignedInUser, named(&["id"]))],
                "{path}"
            );
        }
    }

    #[test]
    fn a_call_without_a_user_gets_only_what_its_page_allows() {
        for path in ["/users/{id}/manager", "/users/{id}/ownedObjects"] {
            let found = permissions(Method::Get, path);
            assert_eq!(found.application().count(), 0, "{path}");
            assert!(found.delegated().count() > 0, "{path}");
        }
        let revoke = permissions(Method::Post, "/users/{id}/revokeSignInSessions");
        let names: Vec<_> = revoke.application().map(|found| parts(found).0).collect();
        assert_eq!(names, [["User.RevokeSessions.All"]]);
        let own = permissions(Method::Post, "/me/revokeSignInSessions");
        assert_eq!(own.application().count(), 0);
        assert_eq!(
            limits_of(own.delegated(), &["User.RevokeSessions.All"]).len(),
            1
        );
    }

    #[test]
    fn the_signed_in_user_sees_only_some_properties_of_the_organization() {
        let limited = [(
            Reach::Every,
            named(&["displayName", "id", "verifiedDomains"]),
        )];
        for path in ["/organization", "/organization/{id}"] {
            let found = permissions(Method::Get, path);
            assert_eq!(limits_of(found.delegated(), &["User.Read"]), limited);
            assert_eq!(
                limits_of(found.application(), &["Organization.Read.All"]),
                [(Reach::Every, Coverage::Everything)]
            );
        }
    }

    #[test]
    fn a_permission_for_devices_gives_no_access_to_users() {
        for (operation, found) in all_permissions() {
            for alternative in found.application().chain(found.delegated()) {
                let (names, _, _) = parts(alternative);
                assert!(
                    !names
                        .iter()
                        .any(|name| name.starts_with("DeviceManagement")),
                    "{}: {names:?}",
                    operation.path()
                );
            }
        }
    }

    #[test]
    fn permissions_that_only_read_never_allow_a_write() {
        let functions = [
            "/checkMemberGroups",
            "/checkMemberObjects",
            "/getByIds",
            "/getMemberGroups",
            "/getMemberObjects",
        ];
        for (operation, found) in all_permissions() {
            let path = operation.path();
            let reads = functions.iter().any(|function| path.ends_with(function));
            if operation.method() == Method::Get || reads {
                continue;
            }
            for alternative in found.application().chain(found.delegated()) {
                let (names, _, _) = parts(alternative);
                assert!(
                    !names
                        .iter()
                        .all(|name| name.contains(".Read.") || name.contains(".ReadBasic.")),
                    "{path}: {names:?}"
                );
            }
        }
    }

    #[test]
    fn a_link_to_an_owner_or_an_app_role_needs_a_pair() {
        for (path, write) in [
            (
                "/applications/{id}/owners/$ref",
                "Application.ReadWrite.All",
            ),
            (
                "/servicePrincipals/{id}/owners/$ref",
                "Application.ReadWrite.All",
            ),
            (
                "/servicePrincipals/{id}/appRoleAssignedTo",
                "AppRoleAssignment.ReadWrite.All",
            ),
            (
                "/servicePrincipals/{id}/appRoleAssignments",
                "AppRoleAssignment.ReadWrite.All",
            ),
        ] {
            let found = permissions(Method::Post, path);
            let pair = [write, "Directory.Read.All"];
            let owned = ["Application.ReadWrite.OwnedBy", "Directory.Read.All"];
            let may_add_owner = path == "/servicePrincipals/{id}/owners/$ref";
            assert_eq!(
                !limits_of(found.application(), &owned).is_empty(),
                may_add_owner,
                "{path}"
            );
            assert_eq!(limits_of(found.application(), &pair).len(), 1, "{path}");
            assert_eq!(limits_of(found.delegated(), &pair).len(), 1, "{path}");
            assert_eq!(limits_of(found.application(), &[write]), [], "{path}");
            assert_eq!(limits_of(found.delegated(), &[write]), [], "{path}");
        }
    }

    #[test]
    fn deleting_a_member_itself_needs_more_than_removing_it() {
        let removes = ["GroupMember.ReadWrite.All"];
        let reference = permissions(Method::Delete, "/groups/{id}/members/{id}/$ref");
        assert_eq!(limits_of(reference.application(), &removes).len(), 1);

        let user = permissions_for(Method::Delete, "/groups/{id}/members/{id}", "user");
        let both = ["GroupMember.ReadWrite.All", "User.ReadWrite.All"];
        assert_eq!(limits_of(user.application(), &both).len(), 1);
        for alternative in user.application().chain(user.delegated()) {
            let (names, _, _) = parts(alternative);
            assert!(names.contains(&"User.ReadWrite.All"), "{names:?}");
            assert!(names.len() > 1, "{names:?}");
        }
    }

    #[test]
    fn a_deleted_object_needs_the_permissions_of_its_type() {
        let path = "/directory/deletedItems/{id}";
        let user = permissions_for(Method::Get, path, "user");
        let group = permissions_for(Method::Get, path, "group");
        assert_eq!(limits_of(user.application(), &["User.Read.All"]).len(), 1);
        assert_eq!(limits_of(group.application(), &["User.Read.All"]), []);

        let group = permissions_for(Method::Delete, path, "group");
        assert_eq!(group.application().count(), 0);
        assert_eq!(group.delegated().count(), 1);

        let restore = "/directory/deletedItems/{id}/restore";
        let application = permissions_for(Method::Post, restore, "application");
        assert_eq!(
            limits_of(application.application(), &["Application.ReadWrite.All"]),
            [(Reach::Every, Coverage::Everything)]
        );

        let Requirement::PermissionsByType(types) = requirement(Method::Get, path) else {
            panic!("the type does not matter");
        };
        assert!(types.for_type("device").is_none());
    }

    #[test]
    fn only_a_batch_needs_no_permission_itself() {
        let batch: Vec<_> = Tables::embedded()
            .operations()
            .filter(|operation| matches!(operation.requirement(), Requirement::ValidToken))
            .map(|operation| (operation.method(), operation.path()))
            .collect();
        assert_eq!(batch, [(Method::Post, "/$batch")]);
    }

    #[test]
    fn resources_include_what_is_not_modelled_and_the_signed_in_user() {
        let resources: Vec<_> = Tables::embedded().resources().collect();
        for name in ["me", "sites", "users"] {
            assert!(resources.contains(&name), "{name}");
        }
        assert!(!resources.contains(&"user"));
    }
}
