//! What the emulator reads from a request to Microsoft Graph.

use std::fmt;

use fakedoor_core::{BearerToken, UnixTime};

/// The longest path and query of a request together, also of an item of a batch.
/// Each request log keeps paths, so their length needs a limit.
pub const LONGEST_TARGET_BYTES: usize = 8 * 1024;

/// The parts of a request that Microsoft Graph reads.
///
/// The path selects what the request does, and the host has no effect.
#[expect(
    clippy::exhaustive_structs,
    reason = "the caller has to supply every value, and a new one has to break its build"
)]
pub struct Request<'a> {
    /// The method, such as `GET`.
    pub method: &'a str,
    /// The path as it was sent, with its version and without the query string.
    pub path: &'a str,
    /// The text after the question mark, as it was sent.
    pub query: &'a str,
    /// The body, which can be empty.
    pub body: &'a [u8],
    /// The value of the header `Content-Type`.
    pub content_type: Option<&'a str>,
    /// The token in the header `Authorization`.
    pub token: &'a BearerToken,
    /// The value of the header `ConsistencyLevel`.
    pub consistency_level: Option<&'a str>,
    /// The value of the header `Prefer`.
    pub prefer: Option<&'a str>,
    /// The value of the header `client-request-id`.
    pub client_request_id: Option<&'a str>,
    /// The real time, read once for this request.
    pub now: UnixTime,
}

/// Leaves out the query and the body, because each can hold a secret.
impl fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("body_bytes", &self.body.len())
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl Request<'_> {
    /// Whether the header `Content-Type` says that the body is JSON.
    pub(crate) fn has_json(&self) -> bool {
        self.content_type
            .and_then(|content_type| content_type.split(';').next())
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    }

    /// Whether the header `Prefer` has the preference `name`.
    pub(crate) fn prefers(&self, name: &str) -> bool {
        self.prefer.is_some_and(|preferences| {
            preferences
                .split(',')
                .any(|preference| preference.trim().eq_ignore_ascii_case(name))
        })
    }
}

#[cfg(test)]
mod tests {
    use fakedoor_core::{BearerToken, UnixTime};

    use super::Request;

    #[test]
    fn debug_output_hides_the_query_the_body_and_the_token() {
        let token = BearerToken::new("hunter2".to_owned());
        let request = Request {
            method: "GET",
            path: "/v1.0/users",
            query: "$skiptoken=hunter2",
            body: b"hunter2",
            content_type: None,
            token: &token,
            consistency_level: None,
            prefer: None,
            client_request_id: None,
            now: UnixTime::EPOCH,
        };
        let text = format!("{request:?}");
        assert!(text.contains("/v1.0/users"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}
