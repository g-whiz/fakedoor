//! The paths of SCIM attributes that a mapping can fill.

use std::cmp::Ordering;
use std::fmt;

use serde_json::Value;

pub(super) const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const ENTERPRISE_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

/// Attributes that the target or the protocol sets.
const RESERVED: [&str; 3] = ["id", "schemas", "meta"];

/// The sub-attributes that describe an entry of a list and hold no value.
const DESCRIPTIVE: [&str; 2] = ["type", "primary"];

/// The lists with an entry whose form in a new resource is known, each with the
/// types and the sub-attributes of that entry.
const LISTS: [(&str, &[&str], &[&str]); 3] = [
    ("emails", &["work"], &["value"]),
    ("phoneNumbers", &["work", "mobile"], &["value"]),
    ("addresses", &["work"], &ADDRESS),
];

/// The parts of an address, which are present in a new resource even without a
/// value.
pub(super) const ADDRESS: [&str; 6] = [
    "country",
    "formatted",
    "locality",
    "postalCode",
    "region",
    "streetAddress",
];

/// The name of an attribute or the type of a list entry. It keeps its spelling
/// and compares without regard to case.
#[derive(Clone, Debug)]
pub(super) struct Name(String);

impl Name {
    fn new(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// Returns `None` for a text that cannot name an attribute.
    fn parse(text: &str) -> Option<Self> {
        let is_name = text.starts_with(|first: char| first.is_ascii_alphabetic())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        is_name.then(|| Self::new(text))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn is_any_of(&self, names: &[&str]) -> bool {
        names.iter().any(|name| self.0.eq_ignore_ascii_case(name))
    }

    fn folded(&self) -> impl Iterator<Item = u8> {
        self.0.bytes().map(|byte| byte.to_ascii_lowercase())
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Name {}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.folded().cmp(other.folded())
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The place of one attribute in a SCIM resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum AttributePath {
    /// Such as `title`.
    Simple(Name),
    /// Such as `name.givenName`.
    Nested { attribute: Name, sub: Name },
    /// Such as `emails[type eq "work"].value`.
    Filtered {
        attribute: Name,
        kind: Name,
        sub: Name,
    },
    /// An attribute of the enterprise extension, such as `department`.
    Enterprise(Name),
}

impl AttributePath {
    pub(super) fn simple(attribute: &str) -> Self {
        Self::Simple(Name::new(attribute))
    }

    pub(super) fn nested(attribute: &str, sub: &str) -> Self {
        Self::Nested {
            attribute: Name::new(attribute),
            sub: Name::new(sub),
        }
    }

    pub(super) fn typed(attribute: &str, kind: &str, sub: &str) -> Self {
        Self::Filtered {
            attribute: Name::new(attribute),
            kind: Name::new(kind),
            sub: Name::new(sub),
        }
    }

    pub(super) fn enterprise(attribute: &str) -> Self {
        Self::Enterprise(Name::new(attribute))
    }

    /// Reads a path in one of the four forms, or returns `None` for any other
    /// text and for an attribute that no mapping can fill.
    pub(super) fn parse(text: &str) -> Option<Self> {
        if let Some((schema, attribute)) = text.rsplit_once(':') {
            return Name::parse(attribute)
                .filter(|_| schema.eq_ignore_ascii_case(ENTERPRISE_SCHEMA))
                .map(Self::Enterprise);
        }
        let value = |sub| Name::parse(sub).filter(|sub| !sub.is_any_of(&DESCRIPTIVE));
        let path = if let Some((attribute, rest)) = text.split_once('[') {
            let (kind, sub) = rest.strip_prefix("type eq \"")?.split_once("\"].")?;
            Self::Filtered {
                attribute: Name::parse(attribute)?,
                kind: Name::parse(kind)?,
                sub: value(sub)?,
            }
        } else if let Some((attribute, sub)) = text.split_once('.') {
            Self::Nested {
                attribute: Name::parse(attribute)?,
                sub: value(sub)?,
            }
        } else {
            Self::Simple(Name::parse(text)?)
        };
        let is_reserved = path
            .attribute()
            .is_some_and(|attribute| attribute.is_any_of(&RESERVED));
        (!is_reserved).then_some(path)
    }

    /// Whether the form of this path in a new resource is known.
    pub(super) fn has_known_form(&self) -> bool {
        match self {
            Self::Simple(_) | Self::Nested { .. } | Self::Enterprise(_) => true,
            Self::Filtered {
                attribute,
                kind,
                sub,
            } => LISTS.iter().any(|(list, kinds, subs)| {
                attribute.is_any_of(&[list]) && kind.is_any_of(kinds) && sub.is_any_of(subs)
            }),
        }
    }

    /// The attribute of the core schema that holds the value.
    const fn attribute(&self) -> Option<&Name> {
        match self {
            Self::Simple(attribute)
            | Self::Nested { attribute, .. }
            | Self::Filtered { attribute, .. } => Some(attribute),
            Self::Enterprise(_) => None,
        }
    }

    /// Whether a resource cannot hold values at both paths.
    pub(super) fn excludes(&self, other: &Self) -> bool {
        self == other
            || (std::mem::discriminant(self) != std::mem::discriminant(other)
                && self.attribute().is_some()
                && self.attribute() == other.attribute())
    }

    pub(super) const fn is_filtered(&self) -> bool {
        matches!(self, Self::Filtered { .. })
    }

    /// The value at this path in a resource of the target. An empty text and
    /// `null` count as absent.
    pub(super) fn find<'a>(&self, resource: &'a Value) -> Option<&'a Value> {
        let found = match self {
            Self::Simple(attribute) => member(resource, attribute.as_str()),
            Self::Nested { attribute, sub } => {
                member(member(resource, attribute.as_str())?, sub.as_str())
            }
            Self::Filtered {
                attribute,
                kind,
                sub,
            } => member(
                member(resource, attribute.as_str())?
                    .as_array()?
                    .iter()
                    .find(|item| {
                        member(item, "type")
                            .and_then(Value::as_str)
                            .is_some_and(|value| kind.is_any_of(&[value]))
                    })?,
                sub.as_str(),
            ),
            Self::Enterprise(attribute) => {
                member(member(resource, ENTERPRISE_SCHEMA)?, attribute.as_str())
            }
        };
        found.filter(|value| !value.is_null() && value.as_str() != Some(""))
    }
}

impl fmt::Display for AttributePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Simple(attribute) => write!(formatter, "{attribute}"),
            Self::Nested { attribute, sub } => write!(formatter, "{attribute}.{sub}"),
            Self::Filtered {
                attribute,
                kind,
                sub,
            } => write!(formatter, "{attribute}[type eq \"{kind}\"].{sub}"),
            Self::Enterprise(attribute) => write!(formatter, "{ENTERPRISE_SCHEMA}:{attribute}"),
        }
    }
}

/// The member `name` of an object. SCIM compares the names of attributes and
/// schemas without regard to case.
pub(super) fn member<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let object = value.as_object()?;
    object.get(name).or_else(|| {
        object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::{AttributePath, ENTERPRISE_SCHEMA, Name};

    proptest! {
        #[test]
        fn printed_path_parses_to_the_same_path(
            attribute in "[a-hj-z][a-zA-Z0-9]{4,8}",
            kind in "[a-z]{1,8}",
            sub in "[a-z][a-zA-Z0-9]{0,8}",
            form in 0..4_u8,
        ) {
            let [attribute, kind, sub] = [attribute, kind, sub].map(|text| Name::new(&text));
            prop_assume!(!attribute.is_any_of(&["schemas"]) && !sub.is_any_of(&["type", "primary"]));
            let path = match form {
                0 => AttributePath::Simple(attribute),
                1 => AttributePath::Nested { attribute, sub },
                2 => AttributePath::Filtered { attribute, kind, sub },
                _ => AttributePath::Enterprise(attribute),
            };
            let text = path.to_string();
            let parsed = AttributePath::parse(&text);
            prop_assert_eq!(parsed.as_ref().map(ToString::to_string), Some(text.clone()));
            prop_assert_eq!(parsed, Some(path.clone()));
            let shouted = text.to_uppercase().replace("TYPE EQ", "type eq");
            prop_assert_eq!(AttributePath::parse(&shouted), Some(path));
        }

        #[test]
        fn arbitrary_text_never_panics(text in "\\PC{0,40}") {
            drop(AttributePath::parse(&text));
        }
    }

    #[test]
    fn other_filters_deeper_paths_and_reserved_attributes_are_no_path() {
        for text in [
            "",
            "ID",
            "meta.created",
            "a.b.c",
            "emails[primary eq true].value",
            "emails[type eq \"work\"]",
            "emails[type eq \"work\"].Primary",
            "emails.primary",
            "emails[type eq \"work\" and primary eq true].value",
            "urn:example:custom:2.0:User:badge",
            &format!("{ENTERPRISE_SCHEMA}:manager.value"),
        ] {
            assert_eq!(AttributePath::parse(text), None, "{text}");
        }
    }

    #[test]
    fn value_is_found_without_regard_to_the_case_of_names_and_an_empty_one_is_absent() {
        let resource = json!({"Emails": [{"type": "home", "value": "h"}, {"Type": "Work", "Value": "w"}],
            "title": "", "name": {"givenName": null}});
        let find = |path: &str| {
            AttributePath::parse(path)
                .expect("the path is valid")
                .find(&resource)
                .cloned()
        };
        assert_eq!(find("emails[type eq \"work\"].value"), Some(json!("w")));
        assert_eq!(find("title"), None);
        assert_eq!(find("name.givenName"), None);
        assert_eq!(find("emails[type eq \"other\"].value"), None);
    }
}
