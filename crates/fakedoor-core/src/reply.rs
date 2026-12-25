//! What the emulator reads from a request to an emulated endpoint, and what it
//! answers.

use std::fmt;

use serde::Serialize;

use crate::error::{Failure, Ids};
use crate::fault::AppliedFault;
use crate::form::Form;
use crate::id::Guid;
use crate::time::UnixTime;

/// The parts of a request that every emulated endpoint reads.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the caller has to supply every value, and a new one has to break its build"
)]
pub struct Request<'a> {
    /// The method, such as `POST`.
    pub method: &'a str,
    /// The path as it was sent, without the query string.
    pub path: &'a str,
    /// The decoded first path segment, which names the tenant by its GUID or a
    /// domain at every endpoint that has one.
    pub tenant: &'a str,
    /// The query string.
    pub query: Form,
    /// The value of the header `client-request-id`.
    pub client_request_id: Option<&'a str>,
    /// The real time, read once for this request.
    pub now: UnixTime,
    /// The injected fault that applies to the request.
    pub fault: Option<&'a AppliedFault>,
}

/// The body of a [`Reply`].
#[derive(PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the caller has to choose a content type for every kind of body"
)]
pub enum Body {
    /// No body.
    Empty,
    /// JSON text.
    Json(String),
    /// An HTML page.
    Html(String),
}

impl Body {
    #[expect(
        clippy::expect_used,
        reason = "the types of this crate serialize without a map key that is no string"
    )]
    pub(crate) fn json(value: &impl Serialize) -> Self {
        Self::Json(serde_json::to_string(value).expect("the value serializes"))
    }
}

/// Prints the kind of the body and not its text, which can hold a token.
impl fmt::Debug for Body {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "Empty",
            Self::Json(_) => "Json(..)",
            Self::Html(_) => "Html(..)",
        })
    }
}

/// The answer of an emulated endpoint.
#[derive(Debug)]
pub struct Reply {
    status: Option<u16>,
    retry_after: Option<u32>,
    aadsts_code: Option<u32>,
    request_id: Guid,
    client_request_id: Option<Guid>,
    body: Body,
    log_line: Option<String>,
}

impl Reply {
    pub(crate) fn new(
        ids: Ids,
        client_request_id: Option<Guid>,
        now: UnixTime,
        outcome: Result<Body, Failure>,
        log_line: Option<String>,
    ) -> Self {
        let retry_after = outcome.as_ref().err().and_then(Failure::retry_after);
        let (status, aadsts_code, body) = match outcome {
            Ok(body) => (Some(200), None, body),
            Err(failure) => (
                failure.status(),
                failure.aadsts_code(),
                failure.body(ids, now),
            ),
        };
        Self {
            status,
            retry_after,
            aadsts_code,
            request_id: ids.trace,
            client_request_id,
            body,
            log_line,
        }
    }

    /// The HTTP status code, or `None` if the caller has to close the
    /// connection without a response.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// The seconds for the header `Retry-After`.
    #[must_use]
    pub const fn retry_after(&self) -> Option<u32> {
        self.retry_after
    }

    /// The number after `AADSTS` in an error of Entra ID.
    #[must_use]
    pub const fn aadsts_code(&self) -> Option<u32> {
        self.aadsts_code
    }

    /// The new identifier of this exchange, which an error repeats as
    /// `trace_id`.
    #[must_use]
    pub const fn request_id(&self) -> Guid {
        self.request_id
    }

    /// The identifier that the client sent, if it was a GUID.
    #[must_use]
    pub const fn client_request_id(&self) -> Option<Guid> {
        self.client_request_id
    }

    /// One line of JSON for the log of the process, for a request that no
    /// request log of a tenant records. It holds no secret.
    #[must_use]
    pub fn log_line(&self) -> Option<&str> {
        self.log_line.as_deref()
    }

    /// The body, which can hold a token.
    #[must_use]
    pub fn into_body(self) -> Body {
        self.body
    }
}

#[cfg(test)]
mod tests {
    use super::Body;

    #[test]
    fn debug_output_hides_the_body() {
        let body = Body::json(&"a-token");
        assert_eq!(format!("{body:?}"), "Json(..)");
    }
}
