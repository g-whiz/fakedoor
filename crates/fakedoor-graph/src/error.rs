//! The errors of Microsoft Graph, with the text of each.

use std::borrow::Cow;
use std::fmt;

use fakedoor_core::GraphTokenError;

use crate::property::TypeName;

const LONGEST_VALUE: usize = 256;

/// The `code` of an error in the format of Microsoft Graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GraphErrorCode {
    /// The service cannot read the request.
    BadRequest,
    /// The directory cannot read the request.
    RequestBadRequest,
    /// The token is missing or not valid.
    InvalidAuthenticationToken,
    /// The client has no service principal in the tenant.
    AuthorizationIdentityNotFound,
    /// The token or its user lacks a permission.
    AuthorizationRequestDenied,
    /// The directory has no such object.
    RequestResourceNotFound,
    /// The item of a batch depends on one that failed.
    FailedDependency,
    /// The client sent too many requests.
    TooManyRequests,
    /// The page token is too old.
    DirectoryExpiredPageToken,
    /// The directory reads the query and does not support it.
    RequestUnsupportedQuery,
    /// The real service may accept the request, and the emulator lacks the
    /// feature. Microsoft does not use this code.
    NotEmulated,
    /// The request exceeds a limit that only the emulator has. Microsoft does
    /// not use this code.
    EmulatorLimit,
}

impl GraphErrorCode {
    /// The code as the response shows it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "BadRequest",
            Self::RequestBadRequest => "Request_BadRequest",
            Self::InvalidAuthenticationToken => "InvalidAuthenticationToken",
            Self::AuthorizationIdentityNotFound => "Authorization_IdentityNotFound",
            Self::AuthorizationRequestDenied => "Authorization_RequestDenied",
            Self::RequestResourceNotFound => "Request_ResourceNotFound",
            Self::FailedDependency => "FailedDependency",
            Self::TooManyRequests => "TooManyRequests",
            Self::DirectoryExpiredPageToken => "Directory_ExpiredPageToken",
            Self::RequestUnsupportedQuery => "Request_UnsupportedQuery",
            Self::NotEmulated => "NotEmulated",
            Self::EmulatorLimit => "EmulatorLimit",
        }
    }
}

/// The HTTP status of a request that exceeds a limit of the emulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LimitStatus {
    /// 400, for a limit on what the request contains or creates.
    BadRequest,
    /// 408, for a body that arrives too slowly.
    RequestTimeout,
    /// 413, for the size of the body.
    ContentTooLarge,
    /// 414, for the length of the path and query.
    UriTooLong,
    /// 503, for memory that all requests share.
    ServiceUnavailable,
}

impl LimitStatus {
    /// The status as a number.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::RequestTimeout => 408,
            Self::ContentTooLarge => 413,
            Self::UriTooLong => 414,
            Self::ServiceUnavailable => 503,
        }
    }
}

/// An error that the response of Microsoft Graph reports.
///
/// The code [`GraphErrorCode::NotEmulated`] means that the emulator lacks a
/// feature, so the error says nothing about the real service. A message that
/// starts with `fakedoor: ` belongs to an error of the real service whose text
/// is not known. The [`Display`](fmt::Display) form leaves the message out,
/// because it can repeat a value from the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphError {
    status: u16,
    code: GraphErrorCode,
    message: Cow<'static, str>,
}

impl GraphError {
    /// The HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The `code` of the response.
    #[must_use]
    pub const fn code(&self) -> GraphErrorCode {
        self.code
    }

    /// The `message` of the response.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    fn new(code: GraphErrorCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status: 400,
            code,
            message: message.into(),
        }
    }

    fn unsupported(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(GraphErrorCode::RequestUnsupportedQuery, message)
    }

    /// Refuses a request as the real service does, with a text of the emulator
    /// because that of the service is not known.
    pub(crate) fn refused(message: impl fmt::Display) -> Self {
        Self::new(
            GraphErrorCode::RequestBadRequest,
            format!("fakedoor: {message}"),
        )
    }

    /// Names a feature by its `kind`, such as an operator, and its `name`,
    /// which is never a value.
    pub(crate) fn not_emulated(kind: &str, name: &str) -> Self {
        Self::new(
            GraphErrorCode::NotEmulated,
            format!(
                "fakedoor does not emulate the {kind} '{}'.",
                shortened(name)
            ),
        )
    }

    /// Describes a feature that has no name.
    pub(crate) fn not_emulated_form(description: &str) -> Self {
        Self::new(
            GraphErrorCode::NotEmulated,
            format!("fakedoor does not emulate {description}."),
        )
    }

    /// The error for a request that exceeds a limit of the emulator. The
    /// `description` names the limit and holds nothing from the request.
    ///
    /// # Examples
    ///
    /// ```
    /// use fakedoor_graph::{GraphError, LimitStatus};
    ///
    /// let description = "the body has at most 1 MiB.";
    /// let error = GraphError::emulator_limit(LimitStatus::ContentTooLarge, description);
    /// assert_eq!(error.status(), 413);
    /// ```
    #[must_use]
    pub fn emulator_limit(status: LimitStatus, description: &str) -> Self {
        Self {
            status: status.as_u16(),
            ..Self::new(
                GraphErrorCode::EmulatorLimit,
                format!("fakedoor: {description}"),
            )
        }
    }

    fn with_status(
        status: u16,
        code: GraphErrorCode,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            status,
            ..Self::new(code, message)
        }
    }

    /// Refuses a token. The message never repeats a part of it.
    pub(crate) fn invalid_token(error: GraphTokenError) -> Self {
        let message = match error {
            GraphTokenError::Missing => "Access token is empty.",
            GraphTokenError::Malformed => {
                "IDX14100: JWT is not well formed, there are no dots (.)."
            }
            GraphTokenError::UnknownTenant => {
                "fakedoor: the token names no tenant of the emulator."
            }
            GraphTokenError::InvalidSignature => "Signature is invalid.",
            GraphTokenError::InvalidClaim(name) => {
                return Self::with_status(
                    401,
                    GraphErrorCode::InvalidAuthenticationToken,
                    format!("fakedoor: the claim '{name}' of the token is missing or malformed."),
                );
            }
            GraphTokenError::InvalidAudience => {
                "Access token validation failure. Invalid audience."
            }
            GraphTokenError::InvalidIssuer => {
                "fakedoor: the issuer of the token is not that of its tenant."
            }
            GraphTokenError::OutsideLifetime => "Lifetime validation failed, the token is expired.",
            GraphTokenError::UnknownClient => {
                return Self::with_status(
                    401,
                    GraphErrorCode::AuthorizationIdentityNotFound,
                    "The identity of the calling application could not be established.",
                );
            }
            GraphTokenError::UnknownUser => {
                "fakedoor: the user of the token is deleted or disabled."
            }
        };
        Self::with_status(401, GraphErrorCode::InvalidAuthenticationToken, message)
    }

    pub(crate) fn resource_not_found(key: &str) -> Self {
        Self::with_status(
            404,
            GraphErrorCode::RequestResourceNotFound,
            format!(
                "Resource '{}' does not exist or one of its queried reference-property objects are not present.",
                shortened(key)
            ),
        )
    }

    pub(crate) fn unknown_segment(segment: &str) -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            format!(
                "Resource not found for the segment '{}'.",
                shortened(segment)
            ),
        )
    }

    pub(crate) fn method_not_allowed() -> Self {
        Self::with_status(
            405,
            GraphErrorCode::RequestBadRequest,
            "Specified HTTP method is not allowed for the request target.",
        )
    }

    pub(crate) fn no_signed_in_user() -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            "fakedoor: '/me' needs a token with a user.",
        )
    }

    pub(crate) fn invalid_identifier(value: &str) -> Self {
        Self::new(
            GraphErrorCode::RequestBadRequest,
            format!("Invalid object identifier '{}'.", shortened(value)),
        )
    }

    pub(crate) fn unreadable_json() -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            "Unable to read JSON request payload. Please ensure Content-Type header is set and payload is of valid JSON format.",
        )
    }

    pub(crate) fn repeated_batch_id(id: &str) -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            format!("Request Id {} has to be unique in a batch.", shortened(id)),
        )
    }

    pub(crate) fn invalid_dependency(id: &str) -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            format!("Invalid dependency for request Id {}", shortened(id)),
        )
    }

    pub(crate) fn batch_too_long() -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            "Number of requests inside batch exceeds the limit.",
        )
    }

    /// Refuses a batch whose form is wrong in a way for which no text of the
    /// service is known.
    pub(crate) fn malformed_batch(description: &str) -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            format!("fakedoor: {description}"),
        )
    }

    pub(crate) fn failed_dependency() -> Self {
        Self::with_status(
            424,
            GraphErrorCode::FailedDependency,
            "fakedoor: the request depends on another one of the batch, which failed.",
        )
    }

    pub(crate) fn too_many_requests() -> Self {
        Self::with_status(
            429,
            GraphErrorCode::TooManyRequests,
            "Please retry again later.",
        )
    }

    pub(crate) fn expired_page_token() -> Self {
        Self::new(
            GraphErrorCode::DirectoryExpiredPageToken,
            "The specified page token value has expired and can no longer be included in your request.",
        )
    }

    /// Refuses a call for which the token lacks a permission, and a query that
    /// would reveal a value which the token cannot see.
    pub(crate) fn request_denied() -> Self {
        Self {
            status: 403,
            ..Self::new(
                GraphErrorCode::AuthorizationRequestDenied,
                "Insufficient privileges to complete the operation.",
            )
        }
    }

    pub(crate) fn search_without_header() -> Self {
        Self::unsupported(
            "Request with $search query parameter only works through MSGraph with a special request header: 'ConsistencyLevel: eventual'",
        )
    }

    pub(crate) fn ends_with_outside_advanced_query() -> Self {
        Self::unsupported(
            "Operator 'endsWith' is not supported because the required parameters might be missing. Try adding $count=true query parameter and ConsistencyLevel:eventual header. Refer to https://aka.ms/graph-docs/advanced-queries for more information",
        )
    }

    /// Names `resource` with a capital letter, as the service does here.
    pub(crate) fn unsupported_filter_clause(property: &str, resource: TypeName) -> Self {
        let mut letters = resource.as_str().chars();
        let first = letters.next().map(|first| first.to_ascii_uppercase());
        let resource: String = first.into_iter().chain(letters).collect();
        Self::unsupported(format!(
            "Unsupported or invalid query filter clause specified for property '{}' of resource '{resource}'.",
            shortened(property)
        ))
    }

    pub(crate) fn negation_outside_advanced_query() -> Self {
        Self::unsupported("Unsupported property filter clause operator 'NotEqualsMatch'.")
    }

    pub(crate) fn contains() -> Self {
        Self::unsupported("Unsupported property filter clause operator 'Contains'.")
    }

    pub(crate) fn all() -> Self {
        Self::unsupported("fakedoor: the operator 'all' is not supported in '$filter'.")
    }

    pub(crate) fn too_many_values(most: usize) -> Self {
        Self::unsupported(format!(
            "fakedoor: the operator 'in' takes at most {most} values outside an advanced query."
        ))
    }

    pub(crate) fn text_too_long(longest: usize) -> Self {
        Self::unsupported(format!(
            "fakedoor: the operator 'eq' takes a text of at most {longest} characters outside an advanced query."
        ))
    }

    pub(crate) fn query_too_long(longest: usize) -> Self {
        Self::unsupported(format!(
            "fakedoor: an advanced query with '$filter' has at most {longest} characters."
        ))
    }

    pub(crate) fn advanced_query_needed(feature: &str) -> Self {
        Self::unsupported(format!(
            "fakedoor: {feature} needs $count=true and the header 'ConsistencyLevel: eventual'."
        ))
    }

    pub(crate) fn unsupported_sorting() -> Self {
        Self::unsupported("Sorting not supported for current query.")
    }

    pub(crate) fn raw_count_without_header() -> Self {
        Self::unsupported(
            "Raw count (/$count) is not supported because the 'ConsistencyLevel:eventual' header is missing.",
        )
    }

    pub(crate) fn invalid_filter() -> Self {
        Self::new(GraphErrorCode::BadRequest, "Invalid filter clause")
    }

    pub(crate) fn unknown_property(name: &str, resource: TypeName) -> Self {
        Self::new(
            GraphErrorCode::BadRequest,
            format!(
                "Parsing OData Select and Expand failed: Could not find a property named '{}' on type 'microsoft.graph.{}'.",
                shortened(name),
                resource.as_str()
            ),
        )
    }

    pub(crate) fn page_size_out_of_range(value: &str, largest: usize) -> Self {
        Self::new(
            GraphErrorCode::RequestBadRequest,
            format!(
                "Invalid page size specified: '{}'. Must be between 1 and {largest} inclusive.",
                shortened(value)
            ),
        )
    }

    pub(crate) fn page_size_is_no_number(value: &str) -> Self {
        Self::new(
            GraphErrorCode::RequestBadRequest,
            format!(
                "Invalid value '{}' for $top query option found. The $top query option requires a non-negative integer value.",
                shortened(value)
            ),
        )
    }

    pub(crate) fn skip() -> Self {
        Self::new(
            GraphErrorCode::RequestBadRequest,
            "'$skip' is not supported by the service.",
        )
    }

    pub(crate) fn unknown_parameter(name: &str) -> Self {
        Self::new(
            GraphErrorCode::RequestBadRequest,
            format!(
                "Unrecognized query argument specified: '{}'.",
                shortened(name)
            ),
        )
    }

    pub(crate) fn unrecognized_page_token() -> Self {
        Self::refused("the value of '$skiptoken' is no page token of this tenant, list, and query.")
    }
}

impl fmt::Display for GraphError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            GraphErrorCode::BadRequest
            | GraphErrorCode::RequestBadRequest
            | GraphErrorCode::InvalidAuthenticationToken
            | GraphErrorCode::AuthorizationIdentityNotFound
            | GraphErrorCode::AuthorizationRequestDenied
            | GraphErrorCode::RequestResourceNotFound
            | GraphErrorCode::FailedDependency
            | GraphErrorCode::TooManyRequests
            | GraphErrorCode::DirectoryExpiredPageToken
            | GraphErrorCode::RequestUnsupportedQuery => {
                write!(
                    formatter,
                    "graph refuses the request with {}",
                    self.code.as_str()
                )
            }
            GraphErrorCode::NotEmulated => {
                formatter.write_str("the emulator lacks a feature that the request needs")
            }
            GraphErrorCode::EmulatorLimit => {
                formatter.write_str("the request exceeds a limit of the emulator")
            }
        }
    }
}

impl std::error::Error for GraphError {}

fn shortened(text: &str) -> &str {
    text.get(..text.floor_char_boundary(LONGEST_VALUE))
        .unwrap_or_default()
}
