//! The routes of Microsoft Graph, which turn HTTP into the requests and replies
//! of `fakedoor-graph`.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request as HttpRequest, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_HEADERS,
    ACCESS_CONTROL_REQUEST_METHOD, CONTENT_TYPE, ORIGIN,
};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use fakedoor_core::{GRAPH_VERSIONS, UnixTime};
use fakedoor_graph as graph;
use fakedoor_graph::{LimitStatus, Progress, Reply, Work};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::spawn_blocking;

use crate::body::BodyError;
use crate::connection::DropConnection;
use crate::memory::Share;
use crate::protocol::{CLIENT_REQUEST_ID, add_strict_transport, bearer_token, to_the_end};
use crate::server::{App, real_time, received_body, release_body};

const PREFER: HeaderName = HeaderName::from_static("prefer");
const CONSISTENCY_LEVEL: HeaderName = HeaderName::from_static("consistencylevel");

/// The headers that a page of another site can read in an answer.
const EXPOSED_HEADERS: &str = "ETag, Location, Preference-Applied, Content-Range, request-id, client-request-id, ReadWriteConsistencyToken";
const ALLOWED_METHODS: &str = "DELETE, GET, MERGE, OPTIONS, POST, PUT, PATCH";

/// Whether `path` belongs to Microsoft Graph.
pub(crate) fn is_graph_path(path: &str) -> bool {
    path.split('/')
        .nth(1)
        .is_some_and(|version| GRAPH_VERSIONS.contains(&version))
}

pub(crate) fn router() -> Router<Arc<App>> {
    let mut router = Router::new();
    for version in GRAPH_VERSIONS {
        for rest in ["", "/", "/{*rest}"] {
            router = router.route(&format!("/{version}{rest}"), any(serve));
        }
    }
    router
}

async fn serve(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let limit = match received_body(&parts.extensions) {
        Ok(_) => None,
        Err(BodyError::TooLarge) => Some(LimitStatus::ContentTooLarge),
        Err(BodyError::TimedOut) => Some(LimitStatus::RequestTimeout),
        Err(BodyError::NoMemory) => Some(LimitStatus::ServiceUnavailable),
        Err(BodyError::Interrupted) => Some(LimitStatus::BadRequest),
    };
    answer(app, parts, limit).await
}

/// Answers a request whose path and query are too long.
pub(crate) async fn uri_too_long(app: Arc<App>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    answer(app, parts, Some(LimitStatus::UriTooLong)).await
}

/// Answers a request.
///
/// It takes a place only after the check of its token. Until then it leaves no
/// trace, so it ends there if its client leaves. With the place, it can use up a
/// fault, so from then on it runs to its end.
async fn answer(app: Arc<App>, parts: Parts, limit: Option<LimitStatus>) -> Response {
    let exchange = Exchange {
        app: Arc::clone(&app),
        parts,
        now: real_time(),
        share: Share::default(),
    };
    if is_preflight(&exchange.parts) {
        return exchange.allow_call();
    }
    let check = move || {
        let progress =
            exchange.with_request(|request| graph::begin(&exchange.app.emulator, request, limit));
        (exchange, progress)
    };
    let Ok((exchange, progress)) = spawn_blocking(check).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match progress {
        Progress::Done(reply) => exchange.respond(reply),
        Progress::Pending { work, .. } => match app.graph_place().await {
            Some(place) => to_the_end(&app, exchange.finish(work, place)).await,
            None => DropConnection.into_response(),
        },
    }
}

/// Whether a browser asks if a page of another site may send a request.
fn is_preflight(parts: &Parts) -> bool {
    parts.method == Method::OPTIONS
        && parts.headers.contains_key(ORIGIN)
        && parts.headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD)
}

/// A request to Microsoft Graph and what its answer needs.
struct Exchange {
    app: Arc<App>,
    parts: Parts,
    /// The real time at the start of the request or after its delay, which all
    /// items of a batch share.
    now: UnixTime,
    /// The memory of the answer.
    share: Share,
}

impl Exchange {
    /// Answers a preflight, which has no token.
    fn allow_call(self) -> Response {
        let reply = self.with_request(|request| graph::preflight(&self.app.emulator, request));
        let asked = self
            .parts
            .headers
            .get(ACCESS_CONTROL_REQUEST_HEADERS)
            .cloned();
        let mut response = self.respond(reply);
        let headers = response.headers_mut();
        if let Some(asked) = asked {
            headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, asked);
        }
        headers.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOWED_METHODS),
        );
        headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
        response
    }

    /// Does the rest of the work on threads that may block, because a filter
    /// over a large directory can take seconds.
    ///
    /// Each part of the work has a place of its own, so that a batch does not
    /// hold up other requests until its last item, and a delay holds up none.
    async fn finish(mut self, mut work: Box<Work>, mut place: OwnedSemaphorePermit) -> Response {
        loop {
            let advance = move || {
                let progress = self.advance(work);
                drop(place);
                (self, progress)
            };
            let Ok((exchange, progress)) = spawn_blocking(advance).await else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            self = exchange;
            let delay = match progress {
                Progress::Done(reply) => return self.respond(reply),
                Progress::Pending { work: rest, delay } => {
                    work = rest;
                    delay
                }
            };
            if let Some(delay) = delay {
                if !self.app.wait(delay).await {
                    return DropConnection.into_response();
                }
                self.now = real_time();
            }
            if !work.needs_body() {
                release_body(&mut self.parts.extensions);
            }
            let Some(next) = self.app.graph_place().await else {
                return DropConnection.into_response();
            };
            place = next;
        }
    }

    fn advance(&mut self, work: Box<Work>) -> Progress {
        let mut share = std::mem::take(&mut self.share);
        let progress = self.with_request(|request| {
            work.advance(&self.app.emulator, request, &mut |bytes| {
                self.app.graph_answers.cover(&mut share, bytes)
            })
        });
        self.share = share;
        progress
    }

    /// Hands the parts of an HTTP request that Microsoft Graph reads to `run`.
    fn with_request<T>(&self, run: impl FnOnce(&graph::Request<'_>) -> T) -> T {
        let parts = &self.parts;
        let header = |name: HeaderName| {
            let value = parts.headers.get(name)?;
            value.to_str().ok()
        };
        let preferences = parts.headers.get_all(PREFER).iter();
        let preferences: Vec<_> = preferences.filter_map(|line| line.to_str().ok()).collect();
        let preferences = preferences.join(",");
        let body = received_body(&parts.extensions).unwrap_or_default();
        run(&graph::Request {
            method: parts.method.as_str(),
            path: parts.uri.path(),
            query: parts.uri.query().unwrap_or_default(),
            body: &body.kept,
            content_type: header(CONTENT_TYPE),
            token: &bearer_token(&parts.headers),
            consistency_level: header(CONSISTENCY_LEVEL),
            prefer: Some(&preferences),
            client_request_id: header(CLIENT_REQUEST_ID),
            now: self.now,
        })
    }

    fn respond(mut self, reply: Reply) -> Response {
        for line in reply.log_lines() {
            self.app.log.add(line);
        }
        let Some(status) = reply.status() else {
            return DropConnection.into_response();
        };
        #[expect(
            clippy::expect_used,
            reason = "the crate for Microsoft Graph uses only the statuses 200 to 599"
        )]
        let status = StatusCode::from_u16(status).expect("the status is valid");
        let mut response = status.into_response();
        let headers = response.headers_mut();
        for (name, value) in reply.headers() {
            let name = HeaderName::from_bytes(name.as_str().as_bytes());
            if let (Ok(name), Ok(value)) = (name, HeaderValue::from_str(value)) {
                headers.insert(name, value);
            }
        }
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        headers.insert(
            ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(EXPOSED_HEADERS),
        );
        add_strict_transport(&self.app, headers, "max-age=31536000");
        let body = reply.into_body();
        self.share.shrink_to(body.len());
        let body = Pending {
            body,
            _share: self.share,
        };
        *response.body_mut() = Bytes::from_owner(body).into();
        response
    }
}

/// A body that holds its memory until the last byte is sent.
struct Pending {
    body: String,
    _share: Share,
}

impl AsRef<[u8]> for Pending {
    fn as_ref(&self) -> &[u8] {
        self.body.as_bytes()
    }
}
