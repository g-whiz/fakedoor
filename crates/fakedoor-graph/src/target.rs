//! The list that a request addresses, apart from its query.

use crate::property::{ResourceType, TypeName};

/// Where the objects of a request come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Source {
    /// All objects of a type, such as `/users`.
    Collection,
    /// The members of a group, direct or not.
    Members,
    /// The groups that an object belongs to, direct or not.
    Memberships,
    /// Any other relationship, such as `owners`.
    Relationship,
}

impl Source {
    /// A name that keeps the page tokens of different sources apart.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Collection => "collection",
            Self::Members => "members",
            Self::Memberships => "memberships",
            Self::Relationship => "relationship",
        }
    }

    /// Whether `$search` can name `property` here, if its type supports it.
    pub(crate) fn can_search(self, property: &str) -> bool {
        match self {
            Self::Collection | Self::Relationship => true,
            Self::Members => matches!(property, "displayName" | "description"),
            Self::Memberships => property == "displayName",
        }
    }
}

/// The list against which [`ListQuery::new`](crate::ListQuery::new) and
/// [`CountQuery::new`](crate::CountQuery::new) check a query.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub(crate) resource: &'a dyn ResourceType,
    pub(crate) source: Source,
    pub(crate) has_cast: bool,
}

/// Whether the request is an advanced query, which has the header
/// `ConsistencyLevel: eventual` and asks for a count, with `$count=true` or
/// with a path that ends in `/$count`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryMode {
    Simple,
    Advanced,
}

impl<'a> Target<'a> {
    /// The objects of the type `resource` that `source` names.
    #[must_use]
    pub const fn new(resource: &'a dyn ResourceType, source: Source) -> Self {
        Self {
            resource,
            source,
            has_cast: false,
        }
    }

    /// Marks that a type follows the relationship in the path, such as
    /// `/members/microsoft.graph.user`. Such a request needs the header
    /// `ConsistencyLevel: eventual`, and `$count=true` or a path that ends in
    /// `/$count`.
    #[must_use]
    pub const fn with_cast(self) -> Self {
        Self {
            has_cast: true,
            ..self
        }
    }

    /// Whether `$filter`, `$search`, and `$orderby` always need an advanced
    /// query. The documentation of app role assignments shows a filter without
    /// one.
    pub(crate) fn needs_advanced_query(&self) -> bool {
        self.source != Source::Collection && self.resource.name() != TypeName::AppRoleAssignment
    }
}

impl std::fmt::Debug for Target<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Target")
            .field("resource", &self.resource.name())
            .field("source", &self.source)
            .field("has_cast", &self.has_cast)
            .finish()
    }
}
