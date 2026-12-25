//! What crosses the boundary to the HTTP client: a planned request, and the
//! outcome of sending it.

use std::fmt;
use std::time::Duration;

use serde_json::Value;

use super::path::member;
use super::report::{Code, Failure, Purpose};
use super::target::Origin;
use super::target_id::TargetId;
use crate::secret::Secret;

const MEDIA_TYPE: &str = "application/scim+json";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// The longest number of seconds in a `Retry-After` header.
const MOST_SECONDS_DIGITS: usize = 10;
/// The length of a date such as `Sun, 06 Nov 1994 08:49:37 GMT`.
const DATE_LENGTH: usize = 29;

/// A request that the caller of the core sends to a provisioning target.
///
/// Its `Debug` output hides the bearer token.
#[derive(Clone)]
pub struct PlannedRequest {
    pub(super) method: &'static str,
    pub(super) origin: Origin,
    /// The path with the query.
    pub(super) target: String,
    pub(super) authorization: Secret,
    pub(super) body: Option<String>,
    pub(super) timeout: Duration,
}

impl PlannedRequest {
    /// The HTTP method.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        self.method
    }

    /// The path with the query, which starts with a slash.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether the target speaks TLS.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        self.origin.is_https
    }

    /// The host name or IP address of the target in lowercase, without the
    /// brackets of an IPv6 address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.origin.host
    }

    /// The port of the target.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.origin.port
    }

    /// The names and values of the headers. The value of `authorization` is a
    /// secret.
    pub fn headers(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let content_type = self.body.as_ref().map(|_| ("content-type", MEDIA_TYPE));
        [
            ("host", self.origin.authority()),
            ("authorization", self.authorization.reveal()),
            ("accept", MEDIA_TYPE),
        ]
        .into_iter()
        .chain(content_type)
    }

    /// The JSON body of a POST or PATCH.
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    /// The real time that the whole exchange may take.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl fmt::Debug for PlannedRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PlannedRequest")
            .field("method", &self.method)
            .field("host", &self.origin.authority())
            .field("target", &self.target)
            .field("body", &self.body)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Why a [`PlannedRequest`] got no complete response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportFailure {
    /// The timeout of the request passed.
    Timeout,
    /// The TLS handshake failed, such as for a certificate without trust.
    Tls,
    /// The connection could not be opened, or it broke.
    Connection,
    /// The target answered with something that is not valid HTTP.
    InvalidHttp,
    /// The body of the response exceeds the limit of the caller.
    ResponseTooLarge,
    /// The URL is too long for the HTTP client, so nothing was sent.
    RequestTooLong,
}

/// The outcome of sending a [`PlannedRequest`].
///
/// Its `Debug` output hides the header and the body, because a target can
/// return secrets.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetOutcome {
    /// The target answered.
    Response {
        /// The HTTP status.
        status: u16,
        /// The header `Retry-After`, if it is text.
        retry_after: Option<String>,
        /// The whole body.
        body: Vec<u8>,
    },
    /// No complete response arrived.
    Failed(TransportFailure),
}

impl fmt::Debug for TargetOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response { status, .. } => formatter
                .debug_struct("Response")
                .field("status", status)
                .finish_non_exhaustive(),
            Self::Failed(failure) => formatter.debug_tuple("Failed").field(failure).finish(),
        }
    }
}

/// What the target answered, as far as the purpose of the request matters.
pub(super) enum Verdict {
    Success(Vec<u8>),
    Failure(Failure, &'static str),
}

impl TargetOutcome {
    pub(super) const fn status(&self) -> Option<u16> {
        match self {
            Self::Response { status, .. } => Some(*status),
            Self::Failed(_) => None,
        }
    }

    /// Sorts the outcome into the cases that a run tells apart.
    pub(super) fn judge(self, purpose: Purpose, token: &Secret) -> Verdict {
        let (status, retry_after, body) = match self {
            Self::Failed(failure) => {
                let (code, reason) = match failure {
                    TransportFailure::Timeout => (Code::Timeout, "the target took too long"),
                    TransportFailure::Tls => (
                        Code::TlsError,
                        "the TLS handshake with the target failed, such as for a certificate \
                         without trust",
                    ),
                    TransportFailure::Connection => (
                        Code::ConnectionError,
                        "the connection to the target failed or broke",
                    ),
                    TransportFailure::InvalidHttp => (
                        Code::InvalidResponse,
                        "the target did not answer with valid HTTP, such as a target that expects \
                         https",
                    ),
                    TransportFailure::ResponseTooLarge => (
                        Code::ResponseTooLarge,
                        "the response of the target exceeds the limit",
                    ),
                    TransportFailure::RequestTooLong => (
                        Code::RequestTooLong,
                        "the URL of the request is too long to send",
                    ),
                };
                let failure = Failure {
                    code,
                    status: None,
                    retry_after: None,
                };
                return Verdict::Failure(failure, reason);
            }
            Self::Response {
                status,
                retry_after,
                body,
            } => (status, retry_after, body),
        };
        let needs_200 = matches!(purpose, Purpose::Probe | Purpose::Lookup | Purpose::Read);
        let (code, reason) = match status {
            200 => return Verdict::Success(body),
            201..=299 if !needs_200 => return Verdict::Success(body),
            201..=299 => (
                Code::InvalidResponse,
                "the target answered a GET with a success other than 200",
            ),
            401 | 403 => (Code::Unauthorized, "the target refused the token"),
            409 => (Code::Conflict, "the target answered with a conflict"),
            300..=399 => (
                Code::RedirectRefused,
                "the target answered with a redirect, which is not followed, so that the token \
                 stays with its host",
            ),
            _ => (Code::HttpError, "the target answered with an error"),
        };
        let failure = Failure {
            code,
            status: Some(status),
            retry_after: retry_after
                .filter(|text| is_retry_after(text) && !text.contains(token.reveal())),
        };
        Verdict::Failure(failure, reason)
    }
}

/// Whether `text` is a number of seconds or an HTTP date. Any other text could
/// be a secret that the target repeats.
fn is_retry_after(text: &str) -> bool {
    let is_number =
        (1..=MOST_SECONDS_DIGITS).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    let is_date = text.len() == DATE_LENGTH
        && text.ends_with(" GMT")
        && text.char_indices().all(|(index, character)| match index {
            0..=2 | 8..=10 | 26..=28 => character.is_ascii_alphabetic(),
            3 => character == ',',
            4 | 7 | 11 | 16 | 25 => character == ' ',
            19 | 22 => character == ':',
            _ => character.is_ascii_digit(),
        });
    is_number || is_date
}

/// The resources that a lookup found.
#[derive(Debug, PartialEq)]
pub(super) enum Found {
    Nothing,
    One {
        target_id: TargetId,
        resource: Value,
    },
    Several,
}

/// Why the body of a success cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unusable {
    /// It is not what the request asked for.
    Body,
    /// The ID of a resource is empty, too long, or missing.
    Id,
    /// The ID of a resource holds the token, which a report must not show.
    Token,
}

impl Unusable {
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::Body => "the body of the response is not what the request asked for",
            Self::Id => "the target returned a resource without a usable id",
            Self::Token => "the target returned a resource whose id holds the secret token",
        }
    }
}

/// The number of resources that a `ListResponse` says it found.
pub(super) fn read_total(body: &[u8]) -> Result<u64, Unusable> {
    parse_list(body).map(|(total, _)| total)
}

/// Parses a `ListResponse` with its `totalResults`. The members of the answer
/// are found without regard to the case of their names.
fn parse_list(body: &[u8]) -> Result<(u64, Value), Unusable> {
    let list: Value = serde_json::from_slice(body).or(Err(Unusable::Body))?;
    let schemas = member(&list, "schemas").and_then(Value::as_array);
    let is_list = schemas.into_iter().flatten().any(|schema| {
        schema
            .as_str()
            .is_some_and(|schema| schema.eq_ignore_ascii_case(LIST_SCHEMA))
    });
    let total = member(&list, "totalResults").and_then(Value::as_u64);
    let total = total.filter(|_| is_list).ok_or(Unusable::Body)?;
    Ok((total, list))
}

/// Reads the answer to a lookup, which is a `ListResponse`.
pub(super) fn read_list(body: &[u8], token: &Secret) -> Result<Found, Unusable> {
    let (total, list) = parse_list(body)?;
    let resources = match member(&list, "Resources") {
        None | Some(Value::Null) => Some([].as_slice()),
        Some(resources) => resources.as_array().map(Vec::as_slice),
    };
    match (total, resources) {
        (2.., _) => Ok(Found::Several),
        (0, Some([])) => Ok(Found::Nothing),
        (1, Some([resource])) => Ok(Found::One {
            target_id: resource_id(resource, token)?,
            resource: resource.clone(),
        }),
        _ => Err(Unusable::Body),
    }
}

/// Reads one resource, which needs an `id`.
pub(super) fn read_resource(body: &[u8], token: &Secret) -> Result<(TargetId, Value), Unusable> {
    let resource: Value = serde_json::from_slice(body).or(Err(Unusable::Body))?;
    Ok((resource_id(&resource, token)?, resource))
}

fn resource_id(resource: &Value, token: &Secret) -> Result<TargetId, Unusable> {
    let text = member(resource, "id")
        .and_then(Value::as_str)
        .ok_or(Unusable::Id)?;
    let id = TargetId::new(text).ok_or(Unusable::Id)?;
    if id.reveals(token) {
        return Err(Unusable::Token);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{
        Found, PlannedRequest, Purpose, TargetOutcome, Unusable, Verdict, is_retry_after,
        read_list, read_resource,
    };
    use crate::provisioning::target::TargetUrl;
    use crate::secret::Secret;

    #[test]
    fn debug_output_hides_the_token_and_the_answer() {
        let request = PlannedRequest {
            method: "GET",
            origin: TargetUrl::parse("https://app.example".to_owned())
                .expect("the URL is valid")
                .origin()
                .clone(),
            target: "/Users".to_owned(),
            authorization: Secret::new("Bearer hunter2".to_owned()),
            body: None,
            timeout: Duration::from_secs(1),
        };
        let outcome = TargetOutcome::Response {
            status: 200,
            retry_after: Some("hunter2".to_owned()),
            body: b"hunter2".to_vec(),
        };
        let text = format!("{request:?} {outcome:?}");
        let bytes = format!("{:?}", b"hunter2");
        assert!(
            !text.contains("hunter2") && !text.contains(&bytes),
            "{text}"
        );
    }

    #[test]
    fn retry_after_with_the_token_is_dropped() {
        for (token, shown) in [("48151623", None), ("hunter2", Some("48151623"))] {
            let outcome = TargetOutcome::Response {
                status: 429,
                retry_after: Some("48151623".to_owned()),
                body: Vec::new(),
            };
            let token = Secret::new(token.to_owned());
            let Verdict::Failure(failure, _) = outcome.judge(Purpose::Probe, &token) else {
                panic!("429 is a failure");
            };
            assert_eq!(failure.retry_after.as_deref(), shown);
        }
    }

    #[test]
    fn only_seconds_and_dates_count_as_retry_after() {
        for text in ["0", "120", "Sun, 06 Nov 1994 08:49:37 GMT"] {
            assert!(is_retry_after(text), "{text}");
        }
        for text in [
            "",
            "soon",
            "12345678901",
            "hunter2",
            "Sun, 06 Nov 1994 08:49:37 UTC",
        ] {
            assert!(!is_retry_after(text), "{text}");
        }
    }

    #[test]
    fn id_is_found_in_any_case_and_refused_if_it_is_unusable_or_holds_the_token() {
        let token = Secret::new("hunter2".to_owned());
        let id =
            |body: String| read_resource(body.as_bytes(), &token).map(|(id, _)| id.to_string());
        assert_eq!(id(r#"{"Id":"a"}"#.to_owned()), Ok("a".to_owned()));
        let longest = "i".repeat(1024);
        assert_eq!(id(format!(r#"{{"id":"{longest}"}}"#)), Ok(longest.clone()));
        assert_eq!(id(format!(r#"{{"id":"{longest}i"}}"#)), Err(Unusable::Id));
        for unusable in ["", ".", ".."] {
            assert_eq!(id(format!(r#"{{"id":"{unusable}"}}"#)), Err(Unusable::Id));
        }
        assert_eq!(
            id(r#"{"id":"Bearer hunter2"}"#.to_owned()),
            Err(Unusable::Token)
        );
        for (token, revealing) in [
            ("a%2Fb", "a/b"),
            ("Users/a%2F", "a/b"),
            (r#"a\"b"#, r#"a\"b"#),
            (r#"a\\\"b"#, r#"a\"b"#),
        ] {
            let token = Secret::new(token.to_owned());
            let body = format!(r#"{{"id":"{revealing}"}}"#);
            assert_eq!(
                read_resource(body.as_bytes(), &token),
                Err(Unusable::Token),
                "{revealing}"
            );
        }
        let list = br#"{"SCHEMAS":["urn:ietf:params:scim:api:messages:2.0:listresponse"],"totalresults":0,"resources":[]}"#;
        assert_eq!(read_list(list, &token), Ok(Found::Nothing));
    }

    proptest! {
        #[test]
        fn every_truncation_of_a_response_is_refused(cut in 0..130_usize) {
            let json = br#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"id":"x","Resources":[{"id":"a"}]}"#;
            let part = json.get(..cut).unwrap_or(json);
            let is_whole = part.len() == json.len();
            let token = Secret::new("hunter2".to_owned());
            prop_assert_eq!(matches!(read_list(part, &token), Ok(Found::One { .. })), is_whole);
            prop_assert_eq!(read_resource(part, &token).is_ok(), is_whole);
        }
    }
}
