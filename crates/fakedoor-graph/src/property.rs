//! The interface through which a query learns about a type.

/// The kind of values that a property holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a new kind of value changes how every query compares"
)]
pub enum ValueType {
    /// `Edm.String`, and an enumeration that a filter writes as text.
    Text,
    /// `Edm.Boolean`.
    Boolean,
    /// `Edm.DateTimeOffset`.
    DateTime,
    /// `Edm.Guid`, which a filter writes without quotes.
    Guid,
    /// Any other type. No query can compare its values.
    Other,
}

/// Whether a property holds one value or a list of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "there is no third possibility")]
pub enum Cardinality {
    /// One value, which can be null.
    One,
    /// A collection.
    Many,
}

/// What the emulator knows about a property that Microsoft Graph has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "each case needs its own treatment in every option"
)]
pub enum Property {
    /// The emulator holds a value for each object.
    Held {
        /// The kind of the value, or of each element of a collection.
        value_type: ValueType,
        /// Whether the property is a collection.
        cardinality: Cardinality,
    },
    /// The emulator holds values, and the token of the request may not see
    /// them, nor those of the properties inside. A selection can name the
    /// property, which is then null. A filter that names it selects nothing, and
    /// a search or an order gives the error for a missing permission.
    Hidden {
        /// The kind of the value, or of each element of a collection.
        value_type: ValueType,
        /// Whether the property is a collection.
        cardinality: Cardinality,
    },
    /// A response shows a constant, because the emulator holds no value.
    Constant,
    /// The emulator lacks the property.
    NotHeld,
}

/// Whether the emulator can expand a relationship.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "there is no third possibility")]
pub enum Relationship {
    /// The emulator can return the related objects.
    Modelled,
    /// Microsoft Graph has the relationship, and the emulator lacks it.
    NotModelled,
}

/// The types whose lists and objects a query can address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TypeName {
    /// An app registration.
    Application,
    /// The assignment of an app role to a user, a group, or a client.
    AppRoleAssignment,
    /// Any object of the directory, for a list of several types.
    DirectoryObject,
    /// A group.
    Group,
    /// A delegated permission grant.
    OAuth2PermissionGrant,
    /// The tenant.
    Organization,
    /// A service principal.
    ServicePrincipal,
    /// A user.
    User,
}

impl TypeName {
    /// The name without its namespace, such as `servicePrincipal`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::AppRoleAssignment => "appRoleAssignment",
            Self::DirectoryObject => "directoryObject",
            Self::Group => "group",
            Self::OAuth2PermissionGrant => "oAuth2PermissionGrant",
            Self::Organization => "organization",
            Self::ServicePrincipal => "servicePrincipal",
            Self::User => "user",
        }
    }
}

/// A type of Microsoft Graph, as far as a query needs to know it.
///
/// The operators that each property supports are not part of the interface.
/// The crate holds them in a table for each [`TypeName`].
pub trait ResourceType {
    /// Which type this is.
    fn name(&self) -> TypeName;

    /// The property at `path`, or `None` if Microsoft Graph has none there.
    ///
    /// A path into a structure has slashes, such as `web/redirectUris`. The
    /// property of a structure in a collection has the cardinality
    /// [`Cardinality::Many`], such as `requiredResourceAccess/resourceAppId`.
    fn property(&self, path: &str) -> Option<Property>;

    /// The relationship `name`, or `None` if Microsoft Graph has none.
    fn relationship(&self, name: &str) -> Option<Relationship>;
}
