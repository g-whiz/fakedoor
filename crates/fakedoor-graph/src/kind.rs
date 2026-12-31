//! How the objects of the directory become objects of Microsoft Graph.
//!
//! A [`Kind`] says what the emulator holds of a type. A new type of object needs
//! a kind and an [`Entity`], and a new property needs a row in its kind and a
//! line in its entity.

use std::borrow::Cow;
use std::sync::Arc;

use fakedoor_core::{Group, Organization, UnixTime, User};
use serde_json::Value as Plain;

use crate::access::Visibility;
use crate::json::{Fields, Json};
use crate::object::{Object, Value};
use crate::property::{Cardinality, Property, Relationship, ResourceType, TypeName, ValueType};
use crate::tables::Tables;

/// A property for which the emulator holds a value.
type Held = (&'static str, ValueType, Cardinality);

/// The value of a property that the emulator does not hold. It is the one of an
/// object on which nobody has set the property.
#[derive(Clone, Copy)]
pub(crate) enum Constant {
    Null,
    Empty,
    Text(&'static str),
}

/// What the emulator holds of a type.
pub(crate) struct Kind {
    pub(crate) name: TypeName,
    /// The name of the collection in the context of a response.
    pub(crate) set: &'static str,
    held: &'static [Held],
    constants: &'static [(&'static str, Constant)],
    /// The properties of a response without `$select`, in order.
    defaults: &'static [&'static str],
}

const TEXT: (ValueType, Cardinality) = (ValueType::Text, Cardinality::One);

const fn text(name: &'static str) -> Held {
    (name, TEXT.0, TEXT.1)
}

const fn time(name: &'static str) -> Held {
    (name, ValueType::DateTime, Cardinality::One)
}

const fn boolean(name: &'static str) -> Held {
    (name, ValueType::Boolean, Cardinality::One)
}

pub(crate) static USER: Kind = Kind {
    name: TypeName::User,
    set: "users",
    held: &[
        boolean("accountEnabled"),
        ("businessPhones", ValueType::Text, Cardinality::Many),
        text("city"),
        text("companyName"),
        text("country"),
        time("createdDateTime"),
        time("deletedDateTime"),
        text("department"),
        text("displayName"),
        text("employeeId"),
        text("givenName"),
        text("id"),
        text("jobTitle"),
        text("mail"),
        text("mailNickname"),
        text("mobilePhone"),
        text("officeLocation"),
        ("otherMails", ValueType::Text, Cardinality::Many),
        text("postalCode"),
        text("preferredLanguage"),
        text("state"),
        text("streetAddress"),
        text("surname"),
        text("usageLocation"),
        text("userPrincipalName"),
        text("userType"),
    ],
    constants: &[],
    defaults: &[
        "businessPhones",
        "displayName",
        "givenName",
        "id",
        "jobTitle",
        "mail",
        "mobilePhone",
        "officeLocation",
        "preferredLanguage",
        "surname",
        "userPrincipalName",
    ],
};

pub(crate) static GROUP: Kind = Kind {
    name: TypeName::Group,
    set: "groups",
    held: &[
        time("createdDateTime"),
        time("deletedDateTime"),
        text("description"),
        text("displayName"),
        text("id"),
        boolean("mailEnabled"),
        text("mailNickname"),
        boolean("securityEnabled"),
    ],
    constants: &[
        ("classification", Constant::Null),
        ("expirationDateTime", Constant::Null),
        ("groupTypes", Constant::Empty),
        ("isAssignableToRole", Constant::Null),
        ("mail", Constant::Null),
        ("membershipRule", Constant::Null),
        ("membershipRuleProcessingState", Constant::Null),
        ("onPremisesDomainName", Constant::Null),
        ("onPremisesLastSyncDateTime", Constant::Null),
        ("onPremisesNetBiosName", Constant::Null),
        ("onPremisesProvisioningErrors", Constant::Empty),
        ("onPremisesSamAccountName", Constant::Null),
        ("onPremisesSecurityIdentifier", Constant::Null),
        ("onPremisesSyncEnabled", Constant::Null),
        ("preferredDataLocation", Constant::Null),
        ("preferredLanguage", Constant::Null),
        ("proxyAddresses", Constant::Empty),
        ("renewedDateTime", Constant::Null),
        ("resourceProvisioningOptions", Constant::Empty),
        ("securityIdentifier", Constant::Null),
        ("theme", Constant::Null),
        ("visibility", Constant::Null),
    ],
    defaults: &[
        "classification",
        "createdDateTime",
        "description",
        "displayName",
        "expirationDateTime",
        "groupTypes",
        "id",
        "isAssignableToRole",
        "mail",
        "mailEnabled",
        "mailNickname",
        "membershipRule",
        "membershipRuleProcessingState",
        "onPremisesDomainName",
        "onPremisesLastSyncDateTime",
        "onPremisesNetBiosName",
        "onPremisesProvisioningErrors",
        "onPremisesSamAccountName",
        "onPremisesSecurityIdentifier",
        "onPremisesSyncEnabled",
        "preferredDataLocation",
        "preferredLanguage",
        "proxyAddresses",
        "renewedDateTime",
        "resourceProvisioningOptions",
        "securityEnabled",
        "securityIdentifier",
        "theme",
        "visibility",
    ],
};

pub(crate) static ORGANIZATION: Kind = Kind {
    name: TypeName::Organization,
    set: "organization",
    held: &[
        text("displayName"),
        text("id"),
        ("verifiedDomains", ValueType::Other, Cardinality::Many),
    ],
    constants: &[("tenantType", Constant::Text("AAD"))],
    defaults: &["id", "displayName", "tenantType", "verifiedDomains"],
};

/// An object of the core that Microsoft Graph shows.
pub(crate) trait Entity: Object {
    /// What the emulator holds of the type.
    fn kind(&self) -> &'static Kind;

    /// The value of a property of the kind [`ValueType::Other`], which no query
    /// compares.
    fn structure(&self, name: &str) -> Json;
}

impl<T: Entity> Entity for Arc<T> {
    fn kind(&self) -> &'static Kind {
        (**self).kind()
    }

    fn structure(&self, name: &str) -> Json {
        (**self).structure(name)
    }
}

fn optional(text: Option<&str>) -> Value<'_> {
    text.map_or(Value::Null, |text| Value::Text(text.into()))
}

fn texts(texts: &[String]) -> Value<'_> {
    let texts = texts.iter().map(|text| Value::Text(text.into()));
    Value::Collection(texts.collect())
}

fn optional_time(time: Option<UnixTime>) -> Value<'static> {
    time.map_or(Value::Null, Value::DateTime)
}

impl Object for User {
    fn id(&self) -> Cow<'_, str> {
        Self::id(self).to_string().into()
    }

    fn value(&self, path: &str) -> Value<'_> {
        match path {
            "accountEnabled" => Value::Boolean(self.is_enabled()),
            "businessPhones" => texts(self.business_phones()),
            "city" => optional(self.city()),
            "companyName" => optional(self.company_name()),
            "country" => optional(self.country()),
            "createdDateTime" => Value::DateTime(self.created()),
            "deletedDateTime" => optional_time(self.deleted()),
            "department" => optional(self.department()),
            "displayName" => optional(self.display_name()),
            "employeeId" => optional(self.employee_id()),
            "givenName" => optional(self.given_name()),
            "jobTitle" => optional(self.job_title()),
            "mail" => optional(self.mail()),
            "mailNickname" => Value::Text(self.mail_nickname().into()),
            "mobilePhone" => optional(self.mobile_phone()),
            "officeLocation" => optional(self.office_location()),
            "otherMails" => texts(self.other_mails()),
            "postalCode" => optional(self.postal_code()),
            "preferredLanguage" => optional(self.preferred_language()),
            "state" => optional(self.state()),
            "streetAddress" => optional(self.street_address()),
            "surname" => optional(self.surname()),
            "usageLocation" => optional(self.usage_location()),
            "userPrincipalName" => Value::Text(self.principal_name().into()),
            "userType" => Value::Text(self.user_type().into()),
            _ => Value::Null,
        }
    }
}

impl Entity for User {
    fn kind(&self) -> &'static Kind {
        &USER
    }

    fn structure(&self, _: &str) -> Json {
        Plain::Null.into()
    }
}

impl Object for Group {
    fn id(&self) -> Cow<'_, str> {
        Self::id(self).to_string().into()
    }

    fn value(&self, path: &str) -> Value<'_> {
        match path {
            "createdDateTime" => Value::DateTime(self.created()),
            "deletedDateTime" => optional_time(self.deleted()),
            "description" => optional(self.description()),
            "displayName" => Value::Text(self.display_name().into()),
            "mailEnabled" => Value::Boolean(self.is_mail_enabled()),
            "mailNickname" => optional(self.mail_nickname()),
            "securityEnabled" => Value::Boolean(self.is_security_enabled()),
            _ => Value::Null,
        }
    }
}

impl Entity for Group {
    fn kind(&self) -> &'static Kind {
        &GROUP
    }

    fn structure(&self, _: &str) -> Json {
        Plain::Null.into()
    }
}

impl Object for Organization {
    fn id(&self) -> Cow<'_, str> {
        Self::id(self).to_string().into()
    }

    fn value(&self, path: &str) -> Value<'_> {
        match path {
            "displayName" => Value::Text(self.display_name().into()),
            _ => Value::Null,
        }
    }
}

impl Entity for Organization {
    fn kind(&self) -> &'static Kind {
        &ORGANIZATION
    }

    fn structure(&self, name: &str) -> Json {
        if name != "verifiedDomains" {
            return Plain::Null.into();
        }
        let domain = |(index, name): (usize, &String)| {
            Json::from(
                Fields::default()
                    .with("isDefault", index == 0)
                    .with("name", name.as_str()),
            )
        };
        Json::List(self.domains().iter().enumerate().map(domain).collect())
    }
}

/// A type as the token of a request sees it.
pub(crate) struct View {
    kind: &'static Kind,
    /// The type of the list, which is [`TypeName::DirectoryObject`] for related
    /// objects.
    listed_as: TypeName,
    visibility: Visibility,
}

impl View {
    pub(crate) const fn new(kind: &'static Kind, visibility: Visibility) -> Self {
        Self {
            kind,
            listed_as: kind.name,
            visibility,
        }
    }

    /// The view of related objects, which can have several types. The emulator
    /// holds only those of `kind`.
    pub(crate) const fn of_related(kind: &'static Kind, visibility: Visibility) -> Self {
        Self {
            kind,
            listed_as: TypeName::DirectoryObject,
            visibility,
        }
    }

    fn held(&self, name: &str) -> Option<Held> {
        let mut held = self.kind.held.iter();
        held.find(|(known, _, _)| *known == name).copied()
    }

    fn constant(&self, name: &str) -> Option<Constant> {
        let mut constants = self.kind.constants.iter();
        let found = constants.find(|(known, _)| *known == name);
        found.map(|(_, constant)| *constant)
    }

    fn shows(&self, name: &str) -> bool {
        self.visibility.shows(self.kind.name.as_str(), name)
    }

    /// The properties of `object` that `select` names, or the default ones. One
    /// that the token cannot see is null.
    pub(crate) fn render(&self, object: &impl Entity, select: Option<&[String]>) -> Fields {
        let mut fields = Fields::default();
        if self.listed_as == TypeName::DirectoryObject {
            let name = object.kind().name.as_str();
            fields.push("@odata.type", format!("#microsoft.graph.{name}"));
        }
        match select {
            Some(names) => {
                for name in names {
                    fields.push(name.clone(), self.value(object, name));
                }
            }
            None => {
                for name in self.kind.defaults {
                    fields.push(*name, self.value(object, name));
                }
            }
        }
        fields
    }

    fn value(&self, object: &impl Entity, name: &str) -> Json {
        if !self.shows(name) {
            return Plain::Null.into();
        }
        match (self.held(name), self.constant(name)) {
            (Some((_, ValueType::Other, _)), _) => object.structure(name),
            (Some(_), _) if name == "id" => plain(&Value::Text(object.id())).into(),
            (Some(_), _) => plain(&object.value(name)).into(),
            (None, Some(Constant::Empty)) => Json::List(Vec::new()),
            (None, Some(Constant::Text(text))) => text.into(),
            (None, Some(Constant::Null) | None) => Plain::Null.into(),
        }
    }
}

fn plain(value: &Value<'_>) -> Plain {
    match value {
        Value::Null => Plain::Null,
        Value::Text(text) => text.as_ref().into(),
        Value::Boolean(value) => (*value).into(),
        Value::DateTime(time) => time.to_rfc3339().into(),
        Value::Guid(id) => id.to_string().into(),
        Value::Collection(values) => values.iter().map(plain).collect(),
    }
}

impl ResourceType for View {
    fn name(&self) -> TypeName {
        self.listed_as
    }

    fn property(&self, path: &str) -> Option<Property> {
        if let Some((name, value_type, cardinality)) = self.held(path) {
            return Some(if self.shows(name) {
                Property::Held {
                    value_type,
                    cardinality,
                }
            } else {
                Property::Hidden {
                    value_type,
                    cardinality,
                }
            });
        }
        if self.constant(path).is_some() {
            return Some(Property::Constant);
        }
        let outer = path.split('/').next().unwrap_or_default();
        let others = [
            TypeName::Application,
            TypeName::ServicePrincipal,
            TypeName::User,
        ];
        let others = others
            .into_iter()
            .filter(|_| self.listed_as == TypeName::DirectoryObject);
        let is_known = [self.kind.name].into_iter().chain(others).any(|name| {
            Tables::embedded()
                .graph_type(name.as_str())
                .is_some_and(|graph_type| {
                    graph_type.property(outer).is_some()
                        || (outer != path && graph_type.navigation(outer).is_some())
                })
        });
        is_known.then_some(Property::NotHeld)
    }

    fn relationship(&self, name: &str) -> Option<Relationship> {
        let graph_type = Tables::embedded().graph_type(self.kind.name.as_str())?;
        graph_type
            .navigation(name)
            .map(|_| Relationship::NotModelled)
    }
}
