//! A small directory of objects, and shorthand for the queries on it.

use std::borrow::Cow;
use std::cell::Cell;

use fakedoor_core::{Guid, UnixTime};
use fakedoor_graph::{
    Cardinality, ConsistencyLevel, GraphError, ListQuery, Object, PageKey, Property, RawQuery,
    Relationship, ResourceType, Source, Target, TypeName, Value, ValueType,
};

pub(crate) const RESOURCE: &str = "aaaaaaaa-0000-4000-8000-000000000001";

/// A type of Microsoft Graph with a few of its properties.
pub(crate) struct Type(pub(crate) &'static str);

impl ResourceType for Type {
    fn name(&self) -> TypeName {
        type_name(self.0)
    }

    fn property(&self, path: &str) -> Option<Property> {
        let (value_type, cardinality) = match (self.0, path) {
            ("group", "theme" | "classification") => return Some(Property::Constant),
            ("user", "surname") => {
                return Some(Property::Hidden {
                    value_type: ValueType::Text,
                    cardinality: Cardinality::One,
                });
            }
            ("user", "employeeHireDate" | "aboutMe" | "deletedDateTime") => {
                return Some(Property::NotHeld);
            }
            ("application", "requiredResourceAccess") => (ValueType::Other, Cardinality::Many),
            ("application", "web") => (ValueType::Other, Cardinality::One),
            ("application", "requiredResourceAccess/resourceAppId" | "web/redirectUris")
            | ("user", "otherMails" | "businessPhones")
            | ("group", "groupTypes") => (ValueType::Text, Cardinality::Many),
            ("user", "accountEnabled") => (ValueType::Boolean, Cardinality::One),
            ("appRoleAssignment", "resourceId") => (ValueType::Guid, Cardinality::One),
            (_, "createdDateTime") => (ValueType::DateTime, Cardinality::One),
            (_, "id" | "displayName" | "description" | "mail")
            | ("user", "companyName" | "userPrincipalName")
            | ("oAuth2PermissionGrant", "clientId") => (ValueType::Text, Cardinality::One),
            _ => return None,
        };
        Some(Property::Held {
            value_type,
            cardinality,
        })
    }

    fn relationship(&self, name: &str) -> Option<Relationship> {
        match name {
            "manager" | "members" => Some(Relationship::Modelled),
            "calendar" => Some(Relationship::NotModelled),
            _ => None,
        }
    }
}

pub(crate) fn type_name(text: &str) -> TypeName {
    [
        TypeName::Application,
        TypeName::AppRoleAssignment,
        TypeName::DirectoryObject,
        TypeName::Group,
        TypeName::OAuth2PermissionGrant,
        TypeName::Organization,
        TypeName::ServicePrincipal,
        TypeName::User,
    ]
    .into_iter()
    .find(|name| name.as_str() == text)
    .expect("the type exists")
}

/// An object with the given values, of which an absent one is null.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    id: String,
    values: Vec<(&'static str, Value<'static>)>,
}

impl Item {
    pub(crate) fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            values: Vec::new(),
        }
    }

    pub(crate) fn with(mut self, path: &'static str, value: Value<'static>) -> Self {
        self.values.push((path, value));
        self
    }

    pub(crate) fn text(self, path: &'static str, text: &str) -> Self {
        self.with(path, text_value(text))
    }

    pub(crate) fn texts(self, path: &'static str, texts: &[&str]) -> Self {
        let values = texts.iter().map(|text| text_value(text)).collect();
        self.with(path, Value::Collection(values))
    }

    pub(crate) fn time(self, path: &'static str, seconds: u64) -> Self {
        let time = UnixTime::from_seconds(seconds).expect("the time is valid");
        self.with(path, Value::DateTime(time))
    }

    pub(crate) fn guid(self, path: &'static str, guid: &str) -> Self {
        self.with(path, Value::Guid(Guid::parse(guid).expect("a GUID")))
    }
}

fn text_value(text: &str) -> Value<'static> {
    Value::Text(text.to_owned().into())
}

impl Object for Item {
    fn id(&self) -> Cow<'_, str> {
        self.id.as_str().into()
    }

    fn value(&self, path: &str) -> Value<'_> {
        self.values
            .iter()
            .find(|(name, _)| *name == path)
            .map_or(Value::Null, |(_, value)| value.clone())
    }
}

/// An object that counts how often its values are read.
#[derive(Default)]
pub(crate) struct Counted(Cell<usize>);

impl Counted {
    pub(crate) fn reads(&self) -> usize {
        self.0.get()
    }
}

impl Object for Counted {
    fn id(&self) -> Cow<'_, str> {
        "a".into()
    }

    fn value(&self, _: &str) -> Value<'_> {
        self.0.set(self.0.get() + 1);
        Value::Text("hello world".into())
    }
}

/// How a test sends a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    Plain,
    Eventual,
    /// With the header and `$count=true`.
    Advanced,
}

pub(crate) fn send(target: &Target<'_>, sent: Sent, query: &str) -> Result<ListQuery, GraphError> {
    let (query, consistency) = match sent {
        Sent::Plain => (query.to_owned(), ConsistencyLevel::Default),
        Sent::Eventual => (query.to_owned(), ConsistencyLevel::Eventual),
        Sent::Advanced => (format!("$count=true&{query}"), ConsistencyLevel::Eventual),
    };
    ListQuery::new(&RawQuery::parse(&query), target, consistency)
}

pub(crate) fn list(
    resource: &'static str,
    sent: Sent,
    query: &str,
) -> Result<ListQuery, GraphError> {
    send(
        &Target::new(&Type(resource), Source::Collection),
        sent,
        query,
    )
}

pub(crate) fn key() -> PageKey {
    PageKey::from([7; 32])
}

/// The IDs of the `items` on the first page, separated by spaces.
pub(crate) fn found(resource: &'static str, sent: Sent, query: &str, items: &[Item]) -> String {
    let options = list(resource, sent, query).unwrap_or_else(|error| panic!("{query}: {error:?}"));
    let page = options
        .page(items, &key(), "list")
        .expect("the token is valid");
    let ids: Vec<_> = page.objects().iter().map(|item| item.id.as_str()).collect();
    ids.join(" ")
}
