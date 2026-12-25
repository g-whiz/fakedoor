//! The attribute mappings of a job: which directory attribute fills which SCIM
//! attribute.

use std::sync::Arc;

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

use super::Resource;
use super::json::Json;
use super::path::AttributePath;
use super::target::Dialect;
use crate::control::{ControlError, Object};

const FULL_NAME: [&str; 2] = ["givenName", "surname"];
const ACCOUNT_ENABLED: &str = "accountEnabled";
const MANAGER: &str = "manager";
const MEMBERS: &str = "members";
/// A run holds the value of each mapping for each object at once.
const MOST_MAPPINGS: usize = 100;
const LONGEST_CONSTANT: usize = 1024;

/// A text attribute of a user or a group, under the name that Microsoft Graph
/// gives it, except for the `id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Attribute {
    BusinessPhones,
    City,
    Country,
    Department,
    DisplayName,
    EmployeeId,
    GivenName,
    JobTitle,
    Mail,
    MailNickname,
    MobilePhone,
    ObjectId,
    PostalCode,
    PreferredLanguage,
    State,
    StreetAddress,
    Surname,
    UserPrincipalName,
}

impl Attribute {
    const ALL: [Self; 18] = [
        Self::BusinessPhones,
        Self::City,
        Self::Country,
        Self::Department,
        Self::DisplayName,
        Self::EmployeeId,
        Self::GivenName,
        Self::JobTitle,
        Self::Mail,
        Self::MailNickname,
        Self::MobilePhone,
        Self::ObjectId,
        Self::PostalCode,
        Self::PreferredLanguage,
        Self::State,
        Self::StreetAddress,
        Self::Surname,
        Self::UserPrincipalName,
    ];

    fn parse(name: &str, resource: Resource) -> Option<Self> {
        let attribute = Self::ALL.into_iter().find(|known| known.name() == name)?;
        let exists = match resource {
            Resource::User => true,
            Resource::Group => matches!(attribute, Self::DisplayName | Self::ObjectId),
        };
        exists.then_some(attribute)
    }

    const fn name(self) -> &'static str {
        match self {
            Self::BusinessPhones => "businessPhones",
            Self::City => "city",
            Self::Country => "country",
            Self::Department => "department",
            Self::DisplayName => "displayName",
            Self::EmployeeId => "employeeId",
            Self::GivenName => "givenName",
            Self::JobTitle => "jobTitle",
            Self::Mail => "mail",
            Self::MailNickname => "mailNickname",
            Self::MobilePhone => "mobilePhone",
            Self::ObjectId => "objectId",
            Self::PostalCode => "postalCode",
            Self::PreferredLanguage => "preferredLanguage",
            Self::State => "state",
            Self::StreetAddress => "streetAddress",
            Self::Surname => "surname",
            Self::UserPrincipalName => "userPrincipalName",
        }
    }
}

/// Where the value of a SCIM attribute comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    /// The first of these attributes that has a value.
    Attributes(Vec<Attribute>),
    Constant(Arc<str>),
    /// The given name, a space, and the surname.
    FullName,
    /// True for an enabled account that is not deleted.
    AccountEnabled,
    /// The target ID of the manager.
    Manager,
    /// The target IDs of the members.
    Members,
}

/// The value of an attribute that is no reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    /// All objects share the text of a constant.
    Text(Arc<str>),
    Flag(bool),
}

impl Scalar {
    /// Whether the target holds this value already.
    pub(super) fn equals(&self, value: &Value) -> bool {
        match self {
            Self::Text(text) => value.as_str() == Some(&**text),
            Self::Flag(flag) => value.as_bool() == Some(*flag),
        }
    }

    pub(super) fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Flag(_) => None,
        }
    }

    pub(super) fn to_json(&self) -> Json {
        match self {
            Self::Text(text) => Json::text(text),
            Self::Flag(flag) => Json::Flag(*flag),
        }
    }

    /// The value in a PATCH body, where the default dialect writes a boolean as
    /// text.
    pub(super) fn to_patch_json(&self, dialect: Dialect) -> Json {
        match (self, dialect) {
            (Self::Flag(true), Dialect::Default) => Json::text("True"),
            (Self::Flag(false), Dialect::Default) => Json::text("False"),
            (Self::Flag(_) | Self::Text(_), _) => self.to_json(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mapping {
    path: AttributePath,
    source: Source,
}

/// A mapping as JSON. The variants of the source are tried in their order.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MappingSpec {
    path: String,
    source: SourceSpec,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum SourceSpec {
    Name(String),
    Names(Vec<String>),
    Constant(ConstantSpec),
    Join(JoinSpec),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ConstantSpec {
    constant: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JoinSpec {
    join: Vec<String>,
}

fn unknown_source() -> ControlError {
    ControlError::invalid(
        "source",
        "expected a directory attribute, a list of them, a constant, or the join of givenName and \
         surname, because the expression language is not emulated",
    )
}

impl Mapping {
    fn new(path: AttributePath, source: Source) -> Self {
        Self { path, source }
    }

    fn of(path: AttributePath, attribute: Attribute) -> Self {
        Self::new(path, Source::Attributes(vec![attribute]))
    }

    fn from_spec(spec: MappingSpec, resource: Resource) -> Result<Self, ControlError> {
        let path = AttributePath::parse(&spec.path).ok_or_else(|| {
            ControlError::invalid(
                "path",
                "expected a path such as title, name.givenName, emails[type eq \"work\"].value, \
                 or an attribute of the enterprise extension",
            )
        })?;
        let attributes = |names: &[String]| {
            let known: Option<Vec<_>> = names
                .iter()
                .map(|name| Attribute::parse(name, resource))
                .collect();
            known
                .filter(|known| !known.is_empty())
                .map(Source::Attributes)
        };
        let source = match spec.source {
            SourceSpec::Name(name) => match (resource, name.as_str()) {
                (Resource::User, ACCOUNT_ENABLED) => Some(Source::AccountEnabled),
                (Resource::User, MANAGER) => Some(Source::Manager),
                (Resource::Group, MEMBERS) => Some(Source::Members),
                _ => attributes(&[name]),
            },
            SourceSpec::Names(names) => attributes(&names),
            SourceSpec::Constant(ConstantSpec { constant }) => {
                if constant.len() > LONGEST_CONSTANT {
                    return Err(ControlError::invalid(
                        "source.constant",
                        format!("expected at most {LONGEST_CONSTANT} bytes"),
                    ));
                }
                Some(Source::Constant(constant.into()))
            }
            SourceSpec::Join(JoinSpec { join }) => {
                (join == FULL_NAME && resource == Resource::User).then_some(Source::FullName)
            }
        }
        .ok_or_else(unknown_source)?;
        let required = match resource {
            Resource::User if path == active() => Some(Source::AccountEnabled),
            Resource::User if path == manager() => Some(Source::Manager),
            Resource::Group if path == members() => Some(Source::Members),
            Resource::User | Resource::Group => None,
        };
        let is_special = matches!(
            source,
            Source::AccountEnabled | Source::Manager | Source::Members
        );
        let matches_path = match &required {
            Some(required) => *required == source,
            None => !is_special,
        };
        if !matches_path {
            return Err(ControlError::invalid(
                "source",
                "accountEnabled fills active, manager fills the manager of the enterprise \
                 extension, members fills members, and nothing else goes with them",
            ));
        }
        let is_list = path.is_filtered();
        if resource == Resource::Group && (is_list || matches!(path, AttributePath::Enterprise(_)))
        {
            return Err(ControlError::invalid(
                "path",
                "a group has no enterprise extension and no list with types",
            ));
        }
        if !path.has_known_form() {
            return Err(ControlError::invalid(
                "path",
                "nothing shows which form Entra ID gives this list entry, so only the work entry \
                 of emails and addresses and the work and mobile entries of phoneNumbers are \
                 emulated",
            ));
        }
        Ok(Self::new(path, source))
    }

    fn to_spec(&self) -> MappingSpec {
        let name = |name: &str| SourceSpec::Name(name.to_owned());
        MappingSpec {
            path: self.path.to_string(),
            source: match &self.source {
                Source::Attributes(attributes) => match attributes.as_slice() {
                    [attribute] => name(attribute.name()),
                    several => SourceSpec::Names(
                        several
                            .iter()
                            .map(|attribute| attribute.name().to_owned())
                            .collect(),
                    ),
                },
                Source::Constant(constant) => SourceSpec::Constant(ConstantSpec {
                    constant: constant.to_string(),
                }),
                Source::FullName => SourceSpec::Join(JoinSpec {
                    join: FULL_NAME.map(str::to_owned).into(),
                }),
                Source::AccountEnabled => name(ACCOUNT_ENABLED),
                Source::Manager => name(MANAGER),
                Source::Members => name(MEMBERS),
            },
        }
    }
}

pub(super) fn active() -> AttributePath {
    AttributePath::simple("active")
}

pub(super) fn manager() -> AttributePath {
    AttributePath::enterprise("manager")
}

fn members() -> AttributePath {
    AttributePath::simple("members")
}

/// The mappings of one kind of resource, in the order of the operations of a
/// PATCH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mappings(Vec<Mapping>);

impl Serialize for Mappings {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Mapping::to_spec))
    }
}

impl Mappings {
    /// The mappings of a job that names none.
    pub(super) fn defaults(resource: Resource) -> Self {
        Self(match resource {
            Resource::User => default_user_mappings(),
            Resource::Group => vec![
                Mapping::of(AttributePath::simple("displayName"), Attribute::DisplayName),
                Mapping::of(AttributePath::simple("externalId"), Attribute::ObjectId),
                Mapping::new(members(), Source::Members),
            ],
        })
    }

    pub(super) fn from_specs(
        specs: Vec<Object<MappingSpec>>,
        resource: Resource,
    ) -> Result<Self, ControlError> {
        if specs.len() > MOST_MAPPINGS {
            return Err(ControlError::invalid(
                "",
                format!("expected at most {MOST_MAPPINGS} mappings"),
            ));
        }
        let mut mappings: Vec<Mapping> = Vec::new();
        for (index, Object(spec)) in specs.into_iter().enumerate() {
            let mapping = Mapping::from_spec(spec, resource)
                .map_err(|error| error.within(&format!("[{index}]")))?;
            if mappings
                .iter()
                .any(|other| other.path.excludes(&mapping.path))
            {
                return Err(ControlError::conflict(
                    format!("[{index}].path"),
                    "another mapping fills this attribute",
                ));
            }
            mappings.push(mapping);
        }
        if resource == Resource::User && !mappings.iter().any(|mapping| mapping.path == active()) {
            return Err(ControlError::invalid(
                "",
                "the mapping of active is missing, without which no user can be disabled",
            ));
        }
        Ok(Self(mappings))
    }

    /// Whether a text goes to `path`, so that the path can match resources.
    pub(super) fn maps_text_to(&self, path: &AttributePath) -> bool {
        self.0.iter().any(|mapping| {
            mapping.path == *path
                && matches!(
                    mapping.source,
                    Source::Attributes(_) | Source::Constant(_) | Source::FullName
                )
        })
    }

    pub(crate) fn has_reference(&self) -> bool {
        self.0
            .iter()
            .any(|mapping| matches!(mapping.source, Source::Manager | Source::Members))
    }

    /// The value for each path, except for references. `read` gives the
    /// attributes of the object.
    pub(crate) fn evaluate(
        &self,
        is_active: bool,
        read: impl Fn(Attribute) -> Option<String>,
    ) -> Vec<MappedValue> {
        let read = |attribute| read(attribute).filter(|text| !text.is_empty());
        self.0
            .iter()
            .filter_map(|mapping| {
                let value = match &mapping.source {
                    Source::Attributes(attributes) => attributes
                        .iter()
                        .find_map(|attribute| read(*attribute))
                        .map(|text| Scalar::Text(text.into())),
                    Source::Constant(constant) => Some(Arc::clone(constant))
                        .filter(|constant| !constant.is_empty())
                        .map(Scalar::Text),
                    Source::FullName => {
                        let names: Vec<_> = [Attribute::GivenName, Attribute::Surname]
                            .into_iter()
                            .filter_map(read)
                            .collect();
                        (!names.is_empty()).then(|| Scalar::Text(names.join(" ").into()))
                    }
                    Source::AccountEnabled => Some(Scalar::Flag(is_active)),
                    Source::Manager | Source::Members => return None,
                };
                Some(MappedValue {
                    path: mapping.path.clone(),
                    value,
                })
            })
            .collect()
    }
}

/// What the target should hold at one path, or `None` if the directory has no
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MappedValue {
    pub(super) path: AttributePath,
    pub(super) value: Option<Scalar>,
}

impl MappedValue {
    /// The value that disables a user.
    pub(crate) fn inactive() -> Self {
        Self {
            path: active(),
            value: Some(Scalar::Flag(false)),
        }
    }
}

fn default_user_mappings() -> Vec<Mapping> {
    let simple = |path: &str, attribute| Mapping::of(AttributePath::simple(path), attribute);
    let work = |path: &str, sub: &str, attribute| {
        Mapping::of(AttributePath::typed(path, "work", sub), attribute)
    };
    vec![
        Mapping::new(active(), Source::AccountEnabled),
        simple("displayName", Attribute::DisplayName),
        simple("title", Attribute::JobTitle),
        work("emails", "value", Attribute::Mail),
        simple("userName", Attribute::UserPrincipalName),
        Mapping::of(
            AttributePath::nested("name", "givenName"),
            Attribute::GivenName,
        ),
        Mapping::of(
            AttributePath::nested("name", "familyName"),
            Attribute::Surname,
        ),
        Mapping::new(AttributePath::nested("name", "formatted"), Source::FullName),
        work("addresses", "streetAddress", Attribute::StreetAddress),
        work("addresses", "locality", Attribute::City),
        work("addresses", "region", Attribute::State),
        work("addresses", "postalCode", Attribute::PostalCode),
        work("addresses", "country", Attribute::Country),
        work("phoneNumbers", "value", Attribute::BusinessPhones),
        Mapping::of(
            AttributePath::typed("phoneNumbers", "mobile", "value"),
            Attribute::MobilePhone,
        ),
        simple("externalId", Attribute::MailNickname),
        Mapping::of(
            AttributePath::enterprise("employeeNumber"),
            Attribute::EmployeeId,
        ),
        Mapping::of(
            AttributePath::enterprise("department"),
            Attribute::Department,
        ),
        Mapping::new(manager(), Source::Manager),
    ]
}
