//! What the emulator reads from a request to an emulated endpoint, and what it
//! answers.

use std::fmt;
use std::net::IpAddr;

use serde::Serialize;

use crate::control::json_text;
use crate::error::{Failure, Ids};
use crate::fault::AppliedFault;
use crate::form::{Form, FormBody};
use crate::id::Guid;
use crate::page::{ConsentPage, ErrorPage, FormPost, LoginPage, SignedOutPage, StartPage};
use crate::session::SessionToken;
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
    /// The address of the client, which a token can report as `ipaddr`.
    pub address: Option<IpAddr>,
    /// The real time, read once for this request.
    pub now: UnixTime,
    /// The injected fault that applies to the request.
    pub fault: Option<&'a AppliedFault>,
}

impl Request<'_> {
    /// The parameters of a request that can send them in `body`, or `empty`.
    /// With a body, the query has no effect.
    pub(crate) fn form<'a>(&'a self, body: Option<&'a FormBody>, empty: &'a Form) -> &'a Form {
        body.map_or(&self.query, |body| body.form(empty))
    }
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
    /// A page with a form for a person, which no other site may show in a
    /// frame.
    LoginPage(LoginPage),
    /// Another page of that kind.
    ConsentPage(ConsentPage),
    /// A page that sends a response to a client.
    FormPost(FormPost),
    /// The page that ends a logout.
    SignedOutPage(SignedOutPage),
    /// The page at the base URL.
    StartPage(StartPage),
    /// A page that shows an error.
    ErrorPage(ErrorPage),
    /// No body, and an address for the header `Location`.
    Redirect(String),
}

/// The result of a request that succeeded.
pub(crate) trait Outcome {
    /// The HTTP status.
    fn status(&self) -> u16 {
        200
    }
}

impl Outcome for Body {
    fn status(&self) -> u16 {
        match self {
            Self::Redirect(_) => 302,
            Self::Empty
            | Self::Json(_)
            | Self::LoginPage(_)
            | Self::ConsentPage(_)
            | Self::FormPost(_)
            | Self::SignedOutPage(_)
            | Self::StartPage(_)
            | Self::ErrorPage(_) => 200,
        }
    }
}

impl Body {
    pub(crate) fn json(value: &impl Serialize) -> Self {
        Self::Json(json_text(value))
    }
}

/// Prints the kind of the body and not its text, which can hold a token or a code.
impl fmt::Debug for Body {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "Empty",
            Self::Json(_) => "Json(..)",
            Self::LoginPage(_) => "LoginPage(..)",
            Self::ConsentPage(_) => "ConsentPage(..)",
            Self::FormPost(_) => "FormPost(..)",
            Self::SignedOutPage(_) => "SignedOutPage(..)",
            Self::StartPage(_) => "StartPage(..)",
            Self::ErrorPage(_) => "ErrorPage(..)",
            Self::Redirect(_) => "Redirect(..)",
        })
    }
}

/// The answer of an emulated endpoint.
pub struct Reply {
    status: Option<u16>,
    retry_after: Option<u32>,
    aadsts_code: Option<u32>,
    request_id: Guid,
    client_request_id: Option<Guid>,
    body: Body,
    session: Option<SessionToken>,
    log_line: Option<String>,
}

/// Leaves out the session, which is a secret.
impl fmt::Debug for Reply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reply")
            .field("status", &self.status)
            .field("aadsts_code", &self.aadsts_code)
            .field("request_id", &self.request_id)
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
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
            Ok(body) => (Some(body.status()), None, body),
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
            session: None,
            log_line,
        }
    }

    pub(crate) fn with_session(mut self, session: Option<SessionToken>) -> Self {
        self.session = session;
        self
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

    /// The session that the browser has to keep for its tenant, in place of an
    /// earlier one.
    #[must_use]
    pub const fn session(&self) -> Option<&SessionToken> {
        self.session.as_ref()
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
