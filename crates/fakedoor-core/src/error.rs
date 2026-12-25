//! The errors of the emulated endpoints and their two forms, JSON and an HTML
//! page.

use serde::Serialize;

use crate::catalogue::{self, Entry, fill};
use crate::id::{ClientId, Guid, TenantId};
use crate::reply::Body;
use crate::time::UnixTime;

/// An error of Entra ID with an AADSTS code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Aadsts {
    UnknownInstance,
    ResourceNotFound {
        name: String,
        tenant: TenantId,
    },
    ClientNotAssigned {
        client: ClientId,
        client_name: String,
        resource: ClientId,
        resource_name: String,
    },
    UnsupportedGrantType {
        grant_type: String,
    },
    InvalidScope {
        scope: String,
    },
    ApplicationNotFound {
        identifier: String,
        tenant: TenantId,
    },
    NoConfiguredKeys,
    TenantNotFound {
        tenant: String,
    },
    FieldMissing {
        name: &'static str,
    },
    ParameterMissing {
        parameter: &'static str,
    },
    ScopeWithoutDefault {
        scope: String,
    },
    WrongSecret {
        client: ClientId,
    },
    CredentialMissing,
    SecretExpired {
        client: ClientId,
    },
    ServicePrincipalMissing {
        client: ClientId,
        tenant: TenantId,
    },
    UnsupportedParameter {
        name: &'static str,
    },
    MalformedRequest,
    MalformedAssertion,
    UnsupportedValue {
        parameter: &'static str,
    },
    UnsupportedAlgorithm {
        algorithm: String,
    },
    ThumbprintMissing,
    InvalidAssertionSignature,
    AssertionOfOtherClient,
    WrongAssertionAudience,
    AssertionOutsideItsTime {
        now: UnixTime,
        /// The time in `nbf`, unless it is absent or unreadable.
        not_before: Option<UnixTime>,
        /// The time in `exp`, unless it is absent or unreadable.
        expiry: Option<UnixTime>,
    },
}

impl Aadsts {
    /// The record of the error, and the values for its message.
    fn record(&self) -> (Entry, Vec<(&'static str, String)>) {
        match self {
            Self::UnknownInstance => (catalogue::UNKNOWN_INSTANCE, vec![]),
            Self::ResourceNotFound { name, tenant } => (
                catalogue::RESOURCE_NOT_FOUND,
                vec![("requested", name.clone()), ("tenant", tenant.to_string())],
            ),
            Self::ClientNotAssigned {
                client,
                client_name,
                resource,
                resource_name,
            } => (
                catalogue::CLIENT_NOT_ASSIGNED,
                vec![
                    ("client", client.to_string()),
                    ("client_name", client_name.clone()),
                    ("resource", resource.to_string()),
                    ("resource_name", resource_name.clone()),
                ],
            ),
            Self::UnsupportedGrantType { grant_type } => (
                catalogue::UNSUPPORTED_GRANT_TYPE,
                vec![("grant_type", grant_type.clone())],
            ),
            Self::InvalidScope { scope } => {
                (catalogue::INVALID_SCOPE, vec![("scope", scope.clone())])
            }
            Self::ApplicationNotFound { identifier, tenant } => (
                catalogue::APPLICATION_NOT_FOUND,
                vec![
                    ("client", identifier.clone()),
                    ("tenant", tenant.to_string()),
                ],
            ),
            Self::NoConfiguredKeys => (catalogue::NO_CONFIGURED_KEYS, vec![]),
            Self::TenantNotFound { tenant } => (
                catalogue::TENANT_NOT_FOUND,
                vec![("tenant", tenant.clone())],
            ),
            Self::FieldMissing { name } => {
                (catalogue::FIELD_MISSING, vec![("name", (*name).to_owned())])
            }
            Self::ParameterMissing { parameter } => (
                catalogue::PARAMETER_MISSING,
                vec![("parameter", (*parameter).to_owned())],
            ),
            Self::ScopeWithoutDefault { scope } => (
                catalogue::SCOPE_WITHOUT_DEFAULT,
                vec![("scope", scope.clone())],
            ),
            Self::WrongSecret { client } => (
                catalogue::WRONG_SECRET,
                vec![("client", client.to_string())],
            ),
            Self::CredentialMissing => (catalogue::CREDENTIAL_MISSING, vec![]),
            Self::SecretExpired { client } => (
                catalogue::SECRET_EXPIRED,
                vec![("client", client.to_string())],
            ),
            Self::ServicePrincipalMissing { client, tenant } => (
                catalogue::SERVICE_PRINCIPAL_MISSING,
                vec![
                    ("client", client.to_string()),
                    ("tenant", tenant.to_string()),
                ],
            ),
            Self::UnsupportedParameter { name } => (
                catalogue::UNSUPPORTED_PARAMETER,
                vec![("name", (*name).to_owned())],
            ),
            Self::MalformedRequest => (catalogue::MALFORMED_REQUEST, vec![]),
            Self::MalformedAssertion => (catalogue::MALFORMED_ASSERTION, vec![]),
            Self::UnsupportedValue { parameter } => (
                catalogue::UNSUPPORTED_VALUE,
                vec![("parameter", (*parameter).to_owned())],
            ),
            Self::UnsupportedAlgorithm { algorithm } => (
                catalogue::UNSUPPORTED_ALGORITHM,
                vec![("algorithm", algorithm.clone())],
            ),
            Self::ThumbprintMissing => (catalogue::THUMBPRINT_MISSING, vec![]),
            Self::InvalidAssertionSignature => (catalogue::INVALID_ASSERTION_SIGNATURE, vec![]),
            Self::AssertionOfOtherClient => (catalogue::ASSERTION_OF_OTHER_CLIENT, vec![]),
            Self::WrongAssertionAudience => (catalogue::WRONG_ASSERTION_AUDIENCE, vec![]),
            Self::AssertionOutsideItsTime {
                now,
                not_before,
                expiry,
            } => {
                let times = [
                    ("now", Some(*now)),
                    ("valid_time", *not_before),
                    ("exp_time", *expiry),
                ];
                let known = times
                    .into_iter()
                    .filter_map(|(name, time)| Some((name, time?.to_rfc3339())));
                (catalogue::ASSERTION_OUTSIDE_ITS_TIME, known.collect())
            }
        }
    }
}

/// An error with an AADSTS code that a fault caused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InjectedError {
    pub(crate) code: u32,
    pub(crate) error: String,
    pub(crate) suberror: Option<&'static str>,
    pub(crate) status: u16,
    pub(crate) has_uri: bool,
    pub(crate) message: String,
    pub(crate) claims: Option<String>,
}

/// Whether an error is JSON or a page for a person.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Presentation {
    /// A JSON object, for a program.
    Json,
    /// An HTML page, for a browser.
    Page,
}

/// Why a request to an emulated endpoint failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Aadsts(Aadsts),
    /// The token endpoint got another method than POST or OPTIONS.
    TokenMethod {
        method: String,
    },
    /// A feature that Entra ID acts on and the emulator does not.
    Unmodelled {
        error: &'static str,
        feature: String,
        presentation: Presentation,
    },
    /// The request body exceeds the limit of the emulator.
    BodyTooLarge,
    /// The request body did not arrive in the time that the emulator allows.
    BodyTimedOut,
    /// The client cut the request body off or framed it wrongly.
    BodyInterrupted,
    /// No endpoint has this path.
    UnknownPath,
    /// The endpoint does not have this method.
    MethodNotAllowed,
    /// A fault asked for an error with a code.
    Injected(InjectedError),
    /// A fault asked for an HTTP status without a code.
    InjectedStatus {
        status: u16,
        retry_after: Option<u32>,
    },
    /// A fault asked for no answer at all.
    DroppedConnection,
}

impl From<Aadsts> for Failure {
    fn from(error: Aadsts) -> Self {
        Self::Aadsts(error)
    }
}

/// The identifiers that every response carries.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ids {
    pub(crate) trace: Guid,
    pub(crate) correlation: Guid,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    error_description: String,
    error_codes: Vec<u32>,
    timestamp: String,
    trace_id: Guid,
    correlation_id: Guid,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suberror: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claims: Option<&'a str>,
}

impl<'a> ErrorBody<'a> {
    /// An error of the emulator, which has no AADSTS code.
    fn new(error: &'a str, text: &str, ids: Ids, now: UnixTime) -> Self {
        let timestamp = now.to_error_timestamp();
        Self {
            error,
            error_description: format!(
                "{text} Trace ID: {} Correlation ID: {} Timestamp: {timestamp}",
                ids.trace, ids.correlation
            ),
            error_codes: Vec::new(),
            timestamp,
            trace_id: ids.trace,
            correlation_id: ids.correlation,
            error_uri: None,
            suberror: None,
            claims: None,
        }
    }

    fn with_code(
        error: &'a str,
        code: u32,
        has_uri: bool,
        message: &str,
        ids: Ids,
        now: UnixTime,
    ) -> Self {
        Self {
            error_codes: vec![code],
            error_uri: has_uri
                .then(|| format!("https://login.microsoftonline.com/error?code={code}")),
            ..Self::new(error, &format!("AADSTS{code}: {message}"), ids, now)
        }
    }
}

impl Failure {
    /// An unmodelled feature of a request with a JSON response.
    pub(crate) fn unmodelled(error: &'static str, feature: impl Into<String>) -> Self {
        Self::Unmodelled {
            error,
            feature: feature.into(),
            presentation: Presentation::Json,
        }
    }

    pub(crate) fn aadsts_code(&self) -> Option<u32> {
        match self {
            Self::Aadsts(error) => Some(error.record().0.code),
            Self::Injected(error) => Some(error.code),
            Self::TokenMethod { .. } => Some(900_561),
            Self::Unmodelled { .. }
            | Self::BodyTooLarge
            | Self::BodyTimedOut
            | Self::BodyInterrupted
            | Self::UnknownPath
            | Self::MethodNotAllowed
            | Self::InjectedStatus { .. }
            | Self::DroppedConnection => None,
        }
    }

    /// The HTTP status, or `None` if the client gets no answer.
    pub(crate) fn status(&self) -> Option<u16> {
        Some(match self {
            Self::Aadsts(error) => error.record().0.status,
            Self::TokenMethod { .. } => 200,
            Self::Unmodelled { .. } | Self::BodyInterrupted => 400,
            Self::BodyTimedOut => 408,
            Self::BodyTooLarge => 413,
            Self::UnknownPath => 404,
            Self::MethodNotAllowed => 405,
            Self::Injected(error) => error.status,
            Self::InjectedStatus { status, .. } => *status,
            Self::DroppedConnection => return None,
        })
    }

    pub(crate) const fn retry_after(&self) -> Option<u32> {
        match self {
            Self::InjectedStatus { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    pub(crate) fn body(&self, ids: Ids, now: UnixTime) -> Body {
        match self {
            Self::Aadsts(error) => {
                let (entry, values) = error.record();
                let message = fill(entry.message, &values);
                Body::json(&ErrorBody::with_code(
                    entry.error,
                    entry.code,
                    entry.has_uri,
                    &message,
                    ids,
                    now,
                ))
            }
            Self::Injected(injected) => Body::json(&ErrorBody {
                suberror: injected.suberror,
                claims: injected.claims.as_deref(),
                ..ErrorBody::with_code(
                    &injected.error,
                    injected.code,
                    injected.has_uri,
                    &injected.message,
                    ids,
                    now,
                )
            }),
            Self::InjectedStatus { .. } => Body::json(&ErrorBody::new(
                "temporarily_unavailable",
                "Injected outcome.",
                ids,
                now,
            )),
            Self::TokenMethod { method } => page_body(
                &format!(
                    "AADSTS900561: The endpoint only accepts POST, OPTIONS requests. Received a {method} request."
                ),
                ids,
                now,
            ),
            Self::Unmodelled {
                error,
                feature,
                presentation,
            } => {
                let text = format!("fakedoor does not emulate {feature}.");
                match presentation {
                    Presentation::Json => Body::json(&ErrorBody::new(error, &text, ids, now)),
                    Presentation::Page => page_body(&text, ids, now),
                }
            }
            Self::BodyTooLarge => refusal("its body exceeds the limit of the emulator", ids, now),
            Self::BodyTimedOut => refusal("its body did not arrive in time", ids, now),
            Self::BodyInterrupted => refusal("its body is incomplete", ids, now),
            Self::UnknownPath | Self::MethodNotAllowed | Self::DroppedConnection => Body::Empty,
        }
    }
}

/// An error of the emulator itself, which cannot be mistaken for one of Entra
/// ID.
fn refusal(reason: &str, ids: Ids, now: UnixTime) -> Body {
    let text = format!("fakedoor refused the request, because {reason}.");
    Body::json(&ErrorBody::new("invalid_request", &text, ids, now))
}

fn page_body(text: &str, ids: Ids, now: UnixTime) -> Body {
    Body::Html(format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head><title>fakedoor: request error</title></head>\n<body>\n<p>{}</p>\n<p>Trace ID: {}</p>\n<p>Correlation ID: {}</p>\n<p>Timestamp: {}</p>\n</body>\n</html>\n",
        escape_html(text),
        ids.trace,
        ids.correlation,
        now.to_error_timestamp(),
    ))
}

fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::{Failure, Ids, Presentation};
    use crate::id::Guid;
    use crate::reply::Body;
    use crate::time::UnixTime;

    #[test]
    fn page_escapes_the_markup_of_a_request() {
        let failure = Failure::Unmodelled {
            error: "invalid_request",
            feature: "path '/<script>&\"'".to_owned(),
            presentation: Presentation::Page,
        };
        let ids = Ids {
            trace: Guid::from_u128(1),
            correlation: Guid::from_u128(2),
        };
        let Body::Html(page) = failure.body(ids, UnixTime::EPOCH) else {
            panic!("the body is a page");
        };
        assert!(
            page.contains("path &#39;/&lt;script&gt;&amp;&quot;&#39;."),
            "{page}"
        );
    }
}
