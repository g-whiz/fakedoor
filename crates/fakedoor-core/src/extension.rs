//! The directory extensions of users: their names and their input.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{DeserializeSeed, Error, IntoDeserializer, MapAccess, Unexpected};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::control::{ControlError, ControlErrorCode, Property};
use crate::id::ClientId;

/// How the name of an extension property starts.
pub const EXTENSION_PREFIX: &str = "extension_";
const CLIENT_ID_LENGTH: usize = 32;
const LONGEST_NAME: usize = 64;
const LONGEST_VALUE: usize = 1024;
const MOST_EXTENSIONS: usize = 100;

/// The full name of an extension property, such as
/// `extension_66666666777788889999aaaaaaaaaaaa_costCentre`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExtensionName {
    /// The client ID of the application that defines it, without hyphens.
    app_id: String,
    name: String,
}

impl ExtensionName {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (app_id, name) = text
            .strip_prefix(EXTENSION_PREFIX)?
            .split_at_checked(CLIENT_ID_LENGTH)?;
        let name = name.strip_prefix('_')?;
        let is_valid = app_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            && (1..=LONGEST_NAME).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        is_valid.then(|| Self {
            app_id: app_id.to_owned(),
            name: name.to_owned(),
        })
    }

    /// The extension property that `text` names, or `None` if the name is of
    /// another kind. Fails if it only starts like one.
    pub(crate) fn recognize<E: Error>(text: &str) -> Result<Option<Self>, E> {
        if !text.starts_with(EXTENSION_PREFIX) {
            return Ok(None);
        }
        Self::parse(text).map(Some).ok_or_else(|| {
            let form = format!(
                "the form `extension_{{appId}}_{{name}}`, with {CLIENT_ID_LENGTH} hexadecimal \
                 digits in lowercase and 1 to {LONGEST_NAME} letters, digits, or underscores"
            );
            E::invalid_value(Unexpected::Str(text), &form.as_str())
        })
    }

    /// Whether `application` defines the extension.
    pub(crate) fn belongs_to(&self, application: ClientId) -> bool {
        self.app_id == application.to_string().replace('-', "")
    }

    /// The name of the claim that an entry of `optionalClaims` asks for.
    pub(crate) fn claim(&self) -> String {
        format!("extn.{}", self.name)
    }
}

impl fmt::Display for ExtensionName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{EXTENSION_PREFIX}{}_{}", self.app_id, self.name)
    }
}

impl Serialize for ExtensionName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The values of the extension properties of one user.
pub(crate) type Extensions = BTreeMap<ExtensionName, String>;

/// The extension properties in a change of a user.
pub(crate) type ExtensionChanges = BTreeMap<ExtensionName, Property<String>>;

/// Applies `changes`, of which an empty text counts as `null`.
pub(crate) fn apply_extensions(
    changes: ExtensionChanges,
    extensions: &mut Extensions,
) -> Result<(), ControlError> {
    for (name, change) in changes {
        match change {
            Property::Absent => {}
            Property::Set(value) if value.len() > LONGEST_VALUE => {
                return Err(ControlError::invalid(
                    name.to_string(),
                    format!("expected at most {LONGEST_VALUE} bytes"),
                ));
            }
            Property::Set(value) if !value.is_empty() => {
                extensions.insert(name, value);
            }
            Property::Null | Property::Set(_) => {
                extensions.remove(&name);
            }
        }
    }
    if extensions.len() > MOST_EXTENSIONS {
        return Err(ControlError::new(
            ControlErrorCode::LimitExceeded,
            format!("a user has at most {MOST_EXTENSIONS} extension properties"),
        ));
    }
    Ok(())
}

/// The fields of a user without the extension properties, which it moves to
/// `changes`. A structure that refuses unknown fields can so be read from it.
pub(crate) struct WithoutExtensions<'a, A> {
    pub(crate) fields: A,
    pub(crate) changes: &'a mut ExtensionChanges,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for WithoutExtensions<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        mut seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        loop {
            match self.fields.next_key_seed(FieldSeed(seed))? {
                None => return Ok(None),
                Some(Field::Other(field)) => return Ok(Some(field)),
                Some(Field::Extension(name, unused)) => {
                    let change = self.fields.next_value()?;
                    if self.changes.contains_key(&name) {
                        return Err(A::Error::custom(format_args!("duplicate field `{name}`")));
                    }
                    self.changes.insert(name, change);
                    seed = unused;
                }
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, A::Error> {
        self.fields.next_value_seed(seed)
    }
}

/// The name of a field: an extension property, with the seed that did not read
/// it, or what the seed made of any other name.
enum Field<K, T> {
    Extension(ExtensionName, K),
    Other(T),
}

struct FieldSeed<K>(K);

impl<'de, K: DeserializeSeed<'de>> DeserializeSeed<'de> for FieldSeed<K> {
    type Value = Field<K, K::Value>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let text = String::deserialize(deserializer)?;
        match ExtensionName::recognize(&text)? {
            Some(name) => Ok(Field::Extension(name, self.0)),
            None => self
                .0
                .deserialize(text.into_deserializer())
                .map(Field::Other),
        }
    }
}
