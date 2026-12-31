//! The errors of the emulated endpoints and their two forms, JSON and an HTML
//! page.

use serde::Serialize;

use crate::catalogue::{self, Known, fill};
use crate::id::{ClientId, Guid, TenantId};
use crate::page::ErrorPage;
use crate::reply::Body;
use crate::return_address::ReturnAddress;
use crate::time::UnixTime;

/// The error body of `UserInfo`. The order of the fields is the order in the
/// JSON.
#[derive(Serialize)]
struct GraphErrorBody<'a> {
    error: GraphError<'a>,
}

#[derive(Serialize)]
struct GraphError<'a> {
    code: &'a str,
    message: &'a str,
    #[serde(rename = "innerError")]
    inner_error: InnerError,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct InnerError {
    date: String,
    request_id: Guid,
    client_request_id: Guid,
}

/// An error of Entra ID with an AADSTS code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Aadsts {
    UnknownInstance,
    ClientDisabled,
    ResourceDisabled {
        identifier: String,
    },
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
    SeveralResources {
        scope: String,
    },
    EmptyScope,
    UserDisabled,
    OwnSigningKeyMissing,
    MappedClaimsForOtherAudience,
    WrongReplyAddress {
        actual: String,
        provided: String,
    },
    WrongCodeVerifier,
    CodeAlreadyRedeemed,
    ConsentMissing {
        client: ClientId,
        client_name: String,
    },
    InvalidGrant,
    GrantExpired,
    GrantRevoked {
        signed_in: UnixTime,
        revoked: UnixTime,
    },
    RefreshTokenExpired {
        issued: UnixTime,
    },
    CredentialOfPublicClient,
    TokenForItself {
        client: ClientId,
        client_name: String,
    },
    CredentialParameterMissing,
    CrossOriginRedemption {
        origin: String,
    },
    /// The tenant did not issue the token that an API sent.
    UntrustedUserToken,
    IdTokenAsAssertion,
    TokenWithoutUser {
        client: ClientId,
    },
    TokenForOtherApi {
        /// The audience of the token, if it is an API of the tenant.
        audience: Option<String>,
        client: ClientId,
        client_name: String,
    },
    UserTokenOutsideItsTime {
        now: UnixTime,
        /// The time in `exp`, unless it is absent or unreadable.
        expiry: Option<UnixTime>,
    },
    UnregisteredReplyAddress {
        reply_address: String,
        client: ClientId,
    },
    NotSignedIn,
    UserNotAssigned {
        client: ClientId,
        client_name: String,
        user: String,
    },
    InvalidChallengeMethod,
    InvalidChallengeSize,
    ConsentDeclined,
    ResponseTypeNotEnabled {
        response_type: String,
    },
}

impl Aadsts {
    /// The record of the error, and the values for its message.
    #[expect(clippy::too_many_lines, reason = "each error has one short arm")]
    fn record(&self) -> (Known, Vec<(&'static str, String)>) {
        let (entry, values) = match self {
            Self::UnregisteredReplyAddress {
                reply_address,
                client,
            } => {
                return (
                    catalogue::UNREGISTERED_REPLY_ADDRESS,
                    vec![
                        ("reply_address", reply_address.clone()),
                        ("client", client.to_string()),
                    ],
                );
            }
            Self::NotSignedIn => return (catalogue::NOT_SIGNED_IN, vec![]),
            Self::UserNotAssigned {
                client,
                client_name,
                user,
            } => (
                catalogue::USER_NOT_ASSIGNED,
                vec![
                    ("client", client.to_string()),
                    ("client_name", client_name.clone()),
                    ("user", user.clone()),
                ],
            ),
            Self::InvalidChallengeMethod => return (catalogue::INVALID_CHALLENGE_METHOD, vec![]),
            Self::InvalidChallengeSize => return (catalogue::INVALID_CHALLENGE_SIZE, vec![]),
            Self::ConsentDeclined => return (catalogue::CONSENT_DECLINED, vec![]),
            Self::ResponseTypeNotEnabled { response_type } => {
                return (
                    catalogue::RESPONSE_TYPE_NOT_ENABLED,
                    vec![("response_type", response_type.clone())],
                );
            }
            Self::SeveralResources { scope } => {
                (catalogue::SEVERAL_RESOURCES, vec![("scope", scope.clone())])
            }
            Self::EmptyScope => (catalogue::EMPTY_SCOPE, vec![]),
            Self::UserDisabled => (catalogue::USER_DISABLED, vec![]),
            Self::OwnSigningKeyMissing => (catalogue::OWN_SIGNING_KEY_MISSING, vec![]),
            Self::MappedClaimsForOtherAudience => {
                (catalogue::MAPPED_CLAIMS_FOR_OTHER_AUDIENCE, vec![])
            }
            Self::WrongReplyAddress { actual, provided } => (
                catalogue::WRONG_REPLY_ADDRESS,
                vec![("actual", actual.clone()), ("provided", provided.clone())],
            ),
            Self::WrongCodeVerifier => (catalogue::WRONG_CODE_VERIFIER, vec![]),
            Self::CodeAlreadyRedeemed => (catalogue::CODE_ALREADY_REDEEMED, vec![]),
            Self::ConsentMissing {
                client,
                client_name,
            } => (
                catalogue::CONSENT_MISSING,
                vec![
                    ("client", client.to_string()),
                    ("client_name", client_name.clone()),
                ],
            ),
            Self::InvalidGrant => (catalogue::INVALID_GRANT, vec![]),
            Self::GrantExpired => (catalogue::GRANT_EXPIRED, vec![]),
            Self::GrantRevoked { signed_in, revoked } => (
                catalogue::GRANT_REVOKED,
                vec![
                    ("auth_time", signed_in.to_rfc3339()),
                    ("valid_date", revoked.to_rfc3339()),
                ],
            ),
            Self::RefreshTokenExpired { issued } => (
                catalogue::REFRESH_TOKEN_EXPIRED,
                vec![("issue_date", issued.to_rfc3339())],
            ),
            Self::CredentialOfPublicClient => (catalogue::CREDENTIAL_OF_PUBLIC_CLIENT, vec![]),
            Self::TokenForItself {
                client,
                client_name,
            } => (
                catalogue::TOKEN_FOR_ITSELF,
                vec![
                    ("client", client.to_string()),
                    ("client_name", client_name.clone()),
                ],
            ),
            Self::CredentialParameterMissing => (catalogue::CREDENTIAL_PARAMETER_MISSING, vec![]),
            Self::CrossOriginRedemption { origin } => (
                catalogue::CROSS_ORIGIN_REDEMPTION,
                vec![("origin", origin.clone())],
            ),
            Self::UntrustedUserToken => (catalogue::UNTRUSTED_USER_TOKEN, vec![]),
            Self::IdTokenAsAssertion => (catalogue::ID_TOKEN_AS_ASSERTION, vec![]),
            Self::TokenWithoutUser { client } => (
                catalogue::TOKEN_WITHOUT_USER,
                vec![("client", client.to_string())],
            ),
            Self::TokenForOtherApi {
                audience,
                client,
                client_name,
            } => {
                let mut values = vec![
                    ("expected_audience", client.to_string()),
                    ("client", client.to_string()),
                    ("client_name", client_name.clone()),
                ];
                values.extend(
                    audience
                        .clone()
                        .map(|audience| ("token_audience", audience)),
                );
                (catalogue::TOKEN_FOR_OTHER_API, values)
            }
            Self::UserTokenOutsideItsTime { now, expiry } => {
                let mut values = vec![("now", now.to_rfc3339())];
                values.extend(expiry.map(|expiry| ("exp_time", expiry.to_rfc3339())));
                (catalogue::USER_TOKEN_OUTSIDE_ITS_TIME, values)
            }
            Self::UnknownInstance => (catalogue::UNKNOWN_INSTANCE, vec![]),
            Self::ClientDisabled => (catalogue::CLIENT_DISABLED, vec![]),
            Self::ResourceDisabled { identifier } => (
                catalogue::RESOURCE_DISABLED,
                vec![("requested", identifier.clone())],
            ),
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
        };
        (entry.into(), values)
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
    },
    /// The request goes beyond a limit of the emulator.
    LimitReached {
        /// The limit and what exceeds it, as a part of a sentence.
        reason: String,
    },
    /// Another site sent the form of the login page.
    CrossSiteForm,
    /// `UserInfo` got no access token that it accepts.
    InvalidAccessToken,
    /// A failure that a person sees in a browser, or that a browser takes back
    /// to the client.
    Browser {
        failure: Box<Self>,
        target: Target,
    },
    /// The request body exceeds the limit of the emulator.
    BodyTooLarge,
    /// The request body did not arrive in the time that the emulator allows.
    BodyTimedOut,
    /// Other request bodies take all memory that the emulator has for them.
    NoMemoryForBody,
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

/// Where a browser gets an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// A page of the emulator.
    Page,
    /// The redirect URI of the client.
    Client {
        address: ReturnAddress,
        /// The value of `error`, if it is not the usual one of the code.
        error: Option<&'static str>,
    },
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

impl Failure {
    /// An unmodelled feature of a request with a JSON response.
    pub(crate) fn unmodelled(error: &'static str, feature: impl Into<String>) -> Self {
        Self::Unmodelled {
            error,
            feature: feature.into(),
        }
    }

    /// Shows the failure on a page, unless it already has a target.
    pub(crate) fn on_page(self) -> Self {
        match self {
            Self::Browser { .. } => self,
            failure => Self::Browser {
                failure: Box::new(failure),
                target: Target::Page,
            },
        }
    }

    pub(crate) fn aadsts_code(&self) -> Option<u32> {
        match self {
            Self::Aadsts(error) => Some(error.record().0.code),
            Self::Injected(error) => Some(error.code),
            Self::TokenMethod { .. } => Some(catalogue::TOKEN_METHOD.code),
            Self::Browser { failure, .. } => failure.aadsts_code(),
            Self::Unmodelled { .. }
            | Self::LimitReached { .. }
            | Self::CrossSiteForm
            | Self::InvalidAccessToken
            | Self::BodyTooLarge
            | Self::BodyTimedOut
            | Self::NoMemoryForBody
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
            Self::Aadsts(error) => error.record().0.status.unwrap_or(400),
            Self::Browser { failure, target } => match (&**failure, target) {
                (Self::DroppedConnection, _) => return None,
                (_, Target::Client { address, .. }) => address.status(),
                (Self::Aadsts(_) | Self::Injected(_), Target::Page) => 200,
                (failure, Target::Page) => return failure.status(),
            },
            Self::TokenMethod { .. } => 200,
            Self::Unmodelled { .. } | Self::LimitReached { .. } | Self::BodyInterrupted => 400,
            Self::InvalidAccessToken => 401,
            Self::CrossSiteForm => 403,
            Self::BodyTimedOut => 408,
            Self::NoMemoryForBody => 503,
            Self::BodyTooLarge => 413,
            Self::UnknownPath => 404,
            Self::MethodNotAllowed => 405,
            Self::Injected(error) => error.status,
            Self::InjectedStatus { status, .. } => *status,
            Self::DroppedConnection => return None,
        })
    }

    pub(crate) fn retry_after(&self) -> Option<u32> {
        match self {
            Self::Browser { failure, .. } => failure.retry_after(),
            Self::InjectedStatus { retry_after, .. } => *retry_after,
            Self::Aadsts(_)
            | Self::TokenMethod { .. }
            | Self::Unmodelled { .. }
            | Self::LimitReached { .. }
            | Self::CrossSiteForm
            | Self::InvalidAccessToken
            | Self::BodyTooLarge
            | Self::BodyTimedOut
            | Self::NoMemoryForBody
            | Self::BodyInterrupted
            | Self::UnknownPath
            | Self::MethodNotAllowed
            | Self::Injected(_)
            | Self::DroppedConnection => None,
        }
    }

    /// The value of `error`, and the text with the code if there is one.
    fn description(&self) -> (String, String) {
        let with_code = |code: u32, message: &str| format!("AADSTS{code}: {message}");
        let refused = |reason: &str| {
            (
                "invalid_request".to_owned(),
                format!("fakedoor refused the request, because {reason}."),
            )
        };
        match self {
            Self::Aadsts(error) => {
                let (known, values) = error.record();
                (
                    known.error.unwrap_or("invalid_request").to_owned(),
                    with_code(known.code, &fill(known.message, &values)),
                )
            }
            Self::Injected(injected) => (
                injected.error.clone(),
                with_code(injected.code, &injected.message),
            ),
            Self::InjectedStatus { .. } => (
                "temporarily_unavailable".to_owned(),
                "Injected outcome.".to_owned(),
            ),
            Self::TokenMethod { method } => (
                "invalid_request".to_owned(),
                with_code(
                    catalogue::TOKEN_METHOD.code,
                    &fill(
                        catalogue::TOKEN_METHOD.message,
                        &[("method", method.clone())],
                    ),
                ),
            ),
            Self::Unmodelled { error, feature } => (
                (*error).to_owned(),
                format!("fakedoor does not emulate {feature}."),
            ),
            Self::LimitReached { reason } => refused(reason),
            Self::CrossSiteForm => refused("another site sent the form"),
            Self::InvalidAccessToken => (
                "InvalidAuthenticationToken".to_owned(),
                "The access token is absent, expired, or not valid for this endpoint.".to_owned(),
            ),
            Self::BodyTooLarge => refused("its body exceeds the limit of the emulator"),
            Self::BodyTimedOut => refused("its body did not arrive in time"),
            Self::NoMemoryForBody => (
                "temporarily_unavailable".to_owned(),
                refused("the bodies of other requests take the memory for this one").1,
            ),
            Self::BodyInterrupted => refused("its body is incomplete"),
            Self::Browser { failure, .. } => failure.description(),
            Self::UnknownPath | Self::MethodNotAllowed | Self::DroppedConnection => {
                (String::new(), String::new())
            }
        }
    }

    fn has_uri(&self) -> bool {
        match self {
            Self::Aadsts(error) => error.record().0.has_uri,
            Self::Injected(injected) => injected.has_uri,
            Self::TokenMethod { .. }
            | Self::Unmodelled { .. }
            | Self::LimitReached { .. }
            | Self::CrossSiteForm
            | Self::InvalidAccessToken
            | Self::Browser { .. }
            | Self::BodyTooLarge
            | Self::BodyTimedOut
            | Self::NoMemoryForBody
            | Self::BodyInterrupted
            | Self::UnknownPath
            | Self::MethodNotAllowed
            | Self::InjectedStatus { .. }
            | Self::DroppedConnection => false,
        }
    }

    pub(crate) fn body(&self, ids: Ids, now: UnixTime) -> Body {
        let (error, text) = self.description();
        match self {
            Self::UnknownPath | Self::MethodNotAllowed | Self::DroppedConnection => Body::Empty,
            Self::TokenMethod { .. } => page_body(text, ids, now),
            Self::InvalidAccessToken => Body::json(&GraphErrorBody {
                error: GraphError {
                    code: &error,
                    message: &text,
                    inner_error: InnerError {
                        date: now.to_rfc3339(),
                        request_id: ids.trace,
                        client_request_id: ids.correlation,
                    },
                },
            }),
            Self::Browser { failure, target } => match target {
                Target::Page => page_body(text, ids, now),
                Target::Client {
                    address,
                    error: other_error,
                } => failure.respond_to_client(
                    address,
                    other_error.unwrap_or(&error),
                    &text,
                    ids,
                    now,
                ),
            },
            Self::Aadsts(_)
            | Self::Injected(_)
            | Self::InjectedStatus { .. }
            | Self::Unmodelled { .. }
            | Self::LimitReached { .. }
            | Self::CrossSiteForm
            | Self::BodyTooLarge
            | Self::BodyTimedOut
            | Self::NoMemoryForBody
            | Self::BodyInterrupted => {
                let (suberror, claims) = self.suberror_and_claims();
                Body::json(&ErrorBody {
                    error: &error,
                    error_description: with_trace(&text, ids, now),
                    error_codes: self.aadsts_code().into_iter().collect(),
                    timestamp: now.to_error_timestamp(),
                    trace_id: ids.trace,
                    correlation_id: ids.correlation,
                    error_uri: self.error_uri(),
                    suberror,
                    claims,
                })
            }
        }
    }

    fn suberror_and_claims(&self) -> (Option<&'static str>, Option<&str>) {
        match self {
            Self::Aadsts(error) => (error.record().0.suberror, None),
            Self::Injected(injected) => (injected.suberror, injected.claims.as_deref()),
            Self::TokenMethod { .. }
            | Self::Unmodelled { .. }
            | Self::LimitReached { .. }
            | Self::CrossSiteForm
            | Self::InvalidAccessToken
            | Self::Browser { .. }
            | Self::BodyTooLarge
            | Self::BodyTimedOut
            | Self::NoMemoryForBody
            | Self::BodyInterrupted
            | Self::UnknownPath
            | Self::MethodNotAllowed
            | Self::InjectedStatus { .. }
            | Self::DroppedConnection => (None, None),
        }
    }

    fn error_uri(&self) -> Option<String> {
        self.aadsts_code()
            .filter(|_| self.has_uri())
            .map(|code| format!("https://login.microsoftonline.com/error?code={code}"))
    }

    fn respond_to_client(
        &self,
        address: &ReturnAddress,
        error: &str,
        text: &str,
        ids: Ids,
        now: UnixTime,
    ) -> Body {
        let description = with_trace(text, ids, now);
        let error_uri = self.error_uri();
        let mut parameters = vec![("error", error), ("error_description", &description)];
        parameters.extend(error_uri.as_deref().map(|uri| ("error_uri", uri)));
        address.respond(&parameters, &[])
    }
}

fn with_trace(text: &str, ids: Ids, now: UnixTime) -> String {
    format!(
        "{text} Trace ID: {} Correlation ID: {} Timestamp: {}",
        ids.trace,
        ids.correlation,
        now.to_error_timestamp()
    )
}

fn page_body(text: String, ids: Ids, now: UnixTime) -> Body {
    Body::ErrorPage(ErrorPage {
        text,
        trace_id: ids.trace,
        correlation_id: ids.correlation,
        timestamp: now.to_error_timestamp(),
    })
}
