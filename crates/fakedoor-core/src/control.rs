//! The JSON and the errors of the control API and of the seed file.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// The kind of a [`ControlError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the caller has to choose an HTTP status for every kind"
)]
pub enum ControlErrorCode {
    /// The input is not valid JSON or breaks a rule.
    InvalidRequest,
    /// The addressed object does not exist.
    NotFound,
    /// The resource does not have this operation.
    MethodNotAllowed,
    /// The change contradicts an object that exists.
    Conflict,
    /// The change would exceed a limit of the emulator.
    LimitExceeded,
    /// The input is too large.
    PayloadTooLarge,
    /// The address of the resource is too long.
    UriTooLong,
    /// The input did not arrive in time.
    RequestTimeout,
    /// The operating system failed the emulator.
    Internal,
    /// The input is not declared as JSON.
    UnsupportedMediaType,
}

impl ControlErrorCode {
    /// The text of `code` in the JSON form of the error.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalidRequest",
            Self::NotFound => "notFound",
            Self::MethodNotAllowed => "methodNotAllowed",
            Self::Conflict => "conflict",
            Self::LimitExceeded => "limitExceeded",
            Self::PayloadTooLarge => "payloadTooLarge",
            Self::UriTooLong => "uriTooLong",
            Self::RequestTimeout => "requestTimeout",
            Self::Internal => "internalError",
            Self::UnsupportedMediaType => "unsupportedMediaType",
        }
    }
}

/// Why the control API or the seed file was refused.
///
/// The text names the field at fault, such as
/// `applications[0].appRoles[1].value`, and never repeats a value of the
/// input, because the value could be a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlError {
    code: ControlErrorCode,
    field: String,
    reason: String,
}

impl ControlError {
    /// Creates an error that concerns no single field.
    #[must_use]
    pub fn new(code: ControlErrorCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            field: String::new(),
            reason: reason.into(),
        }
    }

    pub(crate) fn invalid(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            code: ControlErrorCode::InvalidRequest,
            field: field.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn conflict(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            code: ControlErrorCode::Conflict,
            field: field.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn not_found(what: &str) -> Self {
        Self::new(
            ControlErrorCode::NotFound,
            format!("the {what} does not exist"),
        )
    }

    /// Places the field at fault inside the field `outer`.
    pub(crate) fn within(mut self, outer: &str) -> Self {
        self.field = match (self.field.is_empty(), self.field.starts_with('[')) {
            (true, _) => outer.to_owned(),
            (false, true) => format!("{outer}{}", self.field),
            (false, false) => format!("{outer}.{}", self.field),
        };
        self
    }

    /// The kind of the error.
    #[must_use]
    pub const fn code(&self) -> ControlErrorCode {
        self.code
    }

    /// The JSON form, `{"error":{"code":"...","message":"..."}}`.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::json!({"error": {"code": self.code.as_str(), "message": self.to_string()}})
            .to_string()
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.field.is_empty() {
            write!(formatter, "{}: ", self.field)?;
        }
        formatter.write_str(&self.reason)
    }
}

impl std::error::Error for ControlError {}

/// JSON that answers a request to the control API.
///
/// It can hold a client secret, so its `Debug` output hides the text.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlBody(String);

impl ControlBody {
    #[expect(
        clippy::expect_used,
        reason = "the types of this crate serialize without a map key that is no string"
    )]
    pub(crate) fn new(value: &impl Serialize) -> Self {
        Self(serde_json::to_string(value).expect("the value serializes"))
    }

    /// The JSON text.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Debug for ControlBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ControlBody(..)")
    }
}

/// A JSON array under the name `value`, as Microsoft Graph returns lists.
#[derive(Serialize)]
pub(crate) struct List<T> {
    pub(crate) value: Vec<T>,
}

/// A property of an object, which a change can leave out, clear with `null`,
/// or set.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Property<T> {
    #[default]
    Absent,
    Null,
    Set(T),
}

impl<T> Property<T> {
    /// Replaces `target` with the new value, or with its default for `null`.
    pub(crate) fn apply_to(self, target: &mut T)
    where
        T: Default,
    {
        match self {
            Self::Absent => {}
            Self::Null => *target = T::default(),
            Self::Set(value) => *target = value,
        }
    }

    /// Replaces `target` with the new value, or with `None` for `null`.
    pub(crate) fn apply_to_option(self, target: &mut Option<T>) {
        match self {
            Self::Absent => {}
            Self::Null => *target = None,
            Self::Set(value) => *target = Some(value),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Property<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Option::deserialize(deserializer)? {
            Some(value) => Self::Set(value),
            None => Self::Null,
        })
    }
}

/// A JSON object that becomes a `T`.
///
/// The derived implementations also accept an array with the values of the
/// fields in their order, which hides a mistake.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Object<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = T;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(ObjectVisitor(PhantomData))
            .map(Self)
    }
}

/// Reads a JSON object, in which every object rejects unknown fields.
pub(crate) fn parse<T: DeserializeOwned>(json: &[u8]) -> Result<T, ControlError> {
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    let Object(value) = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        let path = error.path().to_string();
        let field = if path == "." { String::new() } else { path };
        ControlError::invalid(field, describe(error.inner()))
    })?;
    deserializer
        .end()
        .map_err(|error| ControlError::invalid("", describe(&error)))?;
    Ok(value)
}

/// Describes `error` without the value that caused it.
///
/// `serde` puts the value in front of the text `, expected `, and only the
/// messages about field names have no value in them.
fn describe(error: &serde_json::Error) -> String {
    let text = error.to_string();
    if !error.is_data() {
        return text;
    }
    let position = format!(" at line {} column {}", error.line(), error.column());
    let text = text.strip_suffix(&position).unwrap_or(&text);
    if ["unknown field ", "missing field ", "duplicate field "]
        .iter()
        .any(|safe| text.starts_with(safe))
    {
        return text.to_owned();
    }
    match text.rsplit_once(", expected ") {
        Some((_, "a sequence")) => "expected an array".to_owned(),
        Some((_, "u8" | "u32" | "u64")) => {
            "expected a whole number in the range of the field".to_owned()
        }
        Some((_, "string or map")) => "expected a string".to_owned(),
        Some((_, expected)) => format!("expected {expected}"),
        None => "the value is not valid".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde::Deserialize;

    use super::{ControlBody, ControlError, ControlErrorCode, parse};
    use crate::id::Guid;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "the tests only read the errors")]
    struct Example {
        list: Vec<Guid>,
        #[serde(default)]
        count: u8,
    }

    fn message(json: &str) -> String {
        parse::<Example>(json.as_bytes())
            .expect_err("the input is invalid")
            .to_string()
    }

    #[test]
    fn error_names_the_field_and_hides_its_value() {
        assert_eq!(
            message(r#"{"list":["hunter2"]}"#),
            "list[0]: expected a GUID"
        );
        assert_eq!(
            message(r#"{"list":"hunter2, expected x"}"#),
            "list: expected an array"
        );
        assert_eq!(
            message(r#"{"list":[],"count":777}"#),
            "count: expected a whole number in the range of the field"
        );
    }

    #[test]
    fn array_in_the_place_of_an_object_is_an_error() {
        assert_eq!(message(r#"[["hunter2"], 1]"#), "expected an object");
    }

    #[test]
    fn misspelled_missing_and_repeated_fields_are_named() {
        assert!(message(r#"{"list":[],"cuont":1}"#).contains("unknown field `cuont`"));
        assert!(message("{}").contains("missing field `list`"));
        assert!(message(r#"{"list":[],"list":[]}"#).contains("duplicate field `list`"));
    }

    #[test]
    fn text_after_the_value_is_an_error() {
        assert!(message(r#"{"list":[]} hunter2"#).contains("trailing characters"));
    }

    #[test]
    fn body_debug_output_hides_the_text() {
        assert_eq!(
            format!("{:?}", ControlBody::new(&"hunter2")),
            "ControlBody(..)"
        );
    }

    #[test]
    fn nested_errors_join_their_fields() {
        let error = ControlError::invalid("[1]", "wrong")
            .within("domains")
            .within("tenants[0]");
        assert_eq!(error.to_string(), "tenants[0].domains[1]: wrong");
        assert_eq!(error.code(), ControlErrorCode::InvalidRequest);
    }

    proptest! {
        #[test]
        fn every_truncation_of_valid_json_is_an_error(cut in 0..30_usize) {
            let json = br#"{"list":[],"count":1}         "#;
            let end = cut.min(json.len());
            let parsed = parse::<Example>(json.get(..end).unwrap_or_default());
            prop_assert_eq!(parsed.is_ok(), end >= 21);
        }
    }
}
