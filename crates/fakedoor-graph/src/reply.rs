//! What Microsoft Graph answers.

use std::borrow::Cow;
use std::fmt;

/// The headers that a [`Reply`] can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderName {
    /// `Cache-Control`.
    CacheControl,
    /// `client-request-id`.
    ClientRequestId,
    /// `Content-Type`.
    ContentType,
    /// `OData-Version`.
    ODataVersion,
    /// `request-id`.
    RequestId,
    /// `Retry-After`.
    RetryAfter,
    /// `WWW-Authenticate`.
    WwwAuthenticate,
    /// `x-ms-ags-diagnostic`.
    Diagnostic,
    /// `x-ms-resource-unit`.
    ResourceUnit,
}

impl HeaderName {
    /// The name as the item of a batch shows it. HTTP compares names without
    /// case.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CacheControl => "Cache-Control",
            Self::ClientRequestId => "client-request-id",
            Self::ContentType => "Content-Type",
            Self::ODataVersion => "OData-Version",
            Self::RequestId => "request-id",
            Self::RetryAfter => "Retry-After",
            Self::WwwAuthenticate => "WWW-Authenticate",
            Self::Diagnostic => "x-ms-ags-diagnostic",
            Self::ResourceUnit => "x-ms-resource-unit",
        }
    }
}

/// The answer to a [`Request`](crate::Request).
pub struct Reply {
    pub(crate) status: Option<u16>,
    pub(crate) headers: Vec<(HeaderName, Cow<'static, str>)>,
    pub(crate) body: String,
    pub(crate) log_lines: Vec<String>,
}

impl Reply {
    /// The HTTP status, from 200 to 599, or `None` if the connection has to
    /// close without an answer.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// The headers, each once.
    pub fn headers(&self) -> impl Iterator<Item = (HeaderName, &str)> {
        self.headers.iter().map(|(name, value)| (*name, &**value))
    }

    /// The lines for the process log, for a request whose token names no
    /// tenant.
    pub fn log_lines(&self) -> impl Iterator<Item = &str> {
        self.log_lines.iter().map(String::as_str)
    }

    /// The text of the body, whose type the header `Content-Type` gives.
    #[must_use]
    pub fn into_body(self) -> String {
        self.body
    }
}

/// Leaves out the body and the headers, because a link can hold a page token.
impl fmt::Debug for Reply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::Reply;

    #[test]
    fn debug_output_hides_the_body() {
        let reply = Reply {
            status: Some(200),
            headers: Vec::new(),
            body: "hunter2".to_owned(),
            log_lines: Vec::new(),
        };
        assert_eq!(format!("{reply:?}"), "Reply { status: Some(200), .. }");
    }
}
