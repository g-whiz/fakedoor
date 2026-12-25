//! GUIDs, and one type for each kind of identifier that is a GUID.

use std::borrow::Cow;
use std::fmt;

use serde::de::{Error, Unexpected};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

const HYPHENATED_LENGTH: usize = 36;

/// A globally unique identifier, printed in lowercase with hyphens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid(Uuid);

impl Guid {
    pub(crate) const fn from_u128(value: u128) -> Self {
        Self(Uuid::from_u128(value))
    }

    /// Makes a version 4 GUID from 16 random bytes.
    pub(crate) fn from_random_bytes(bytes: [u8; 16]) -> Self {
        Self(uuid::Builder::from_random_bytes(bytes).into_uuid())
    }

    /// Reads the form with hyphens in any case, and no other form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != HYPHENATED_LENGTH {
            return None;
        }
        Uuid::try_parse(text).ok().map(Self)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.as_hyphenated().fmt(formatter)
    }
}

impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Cow::<str>::deserialize(deserializer)?;
        Self::parse(&text)
            .ok_or_else(|| D::Error::invalid_value(Unexpected::Other("text"), &"a GUID"))
    }
}

/// The GUID of a tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct TenantId(pub(crate) Guid);

impl fmt::Display for TenantId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// The `appId` of an application, which is its client ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ClientId(pub(crate) Guid);

impl fmt::Display for ClientId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// The `id` of a directory object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub(crate) struct ObjectId(pub(crate) Guid);

/// The `id` of an app role, which is unique within its application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub(crate) struct RoleId(pub(crate) Guid);

impl RoleId {
    /// The role that Microsoft Graph uses for an assignment to an application
    /// without roles.
    pub(crate) const DEFAULT: Self = Self(Guid::from_u128(0));
}

/// The `id` of a permission scope, which is unique within its application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub(crate) struct ScopeId(pub(crate) Guid);

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Guid;

    proptest! {
        #[test]
        fn printed_guid_parses_to_the_same_value(value: u128) {
            let guid = Guid::from_u128(value);
            prop_assert_eq!(Guid::parse(&guid.to_string().to_uppercase()), Some(guid));
        }
    }

    #[test]
    fn forms_without_the_four_hyphens_are_no_guid() {
        for text in [
            "",
            "aaaaaaaabbbb4ccc8dddeeeeeeeeeeee",
            "{aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee}",
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee",
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeeg",
        ] {
            assert_eq!(Guid::parse(text), None, "{text}");
        }
    }
}
