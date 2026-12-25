//! The routes of the emulated endpoints. Each handler hands the request to the
//! core and turns the answer into HTTP.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request as HttpRequest, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, EXPIRES, ORIGIN, PRAGMA, RETRY_AFTER,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_DNS_PREFETCH_CONTROL, X_XSS_PROTECTION,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get};
use fakedoor_core::{
    AppliedFault, BasicCredentials, Body, Form, Guid, Operation, Presentation, Reply, Request,
    TokenBody,
};
use percent_encoding::percent_decode_str;
use tokio::time::sleep;

use crate::connection::DropConnection;
use crate::server::{App, BodyError, has_media_type, real_time, received_body};

const CLIENT_REQUEST_ID: HeaderName = HeaderName::from_static("client-request-id");
const SERVER_NAME: &str = concat!(env!("CARGO_PKG_VERSION"), " - fakedoor");

const AUTHORIZE_PATH: &str = "/{tenant}/oauth2/v2.0/authorize";

/// The endpoints that Entra ID has and the emulator does not.
const UNMODELLED_PATHS: [(&str, Presentation); 20] = [
    (AUTHORIZE_PATH, Presentation::Page),
    ("/{tenant}/oauth2/v2.0/logout", Presentation::Page),
    ("/oidc/userinfo", Presentation::Json),
    ("/{tenant}/oauth2/v2.0/devicecode", Presentation::Json),
    ("/{tenant}/v2.0/adminconsent", Presentation::Json),
    ("/{tenant}/adminconsent", Presentation::Json),
    ("/{tenant}/oauth2/authorize", Presentation::Json),
    ("/{tenant}/oauth2/token", Presentation::Json),
    (
        "/{tenant}/.well-known/openid-configuration",
        Presentation::Json,
    ),
    ("/{tenant}/discovery/keys", Presentation::Json),
    ("/{tenant}/saml2", Presentation::Json),
    ("/{tenant}/saml2/", Presentation::Json),
    ("/{tenant}/saml2/{*rest}", Presentation::Json),
    ("/{tenant}/kerberos", Presentation::Json),
    ("/v1.0", Presentation::Json),
    ("/v1.0/", Presentation::Json),
    ("/v1.0/{*rest}", Presentation::Json),
    ("/beta", Presentation::Json),
    ("/beta/", Presentation::Json),
    ("/beta/{*rest}", Presentation::Json),
];

/// The groups of endpoints, which differ in their response headers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Metadata,
    Token,
    Authorize,
    Other,
}

pub(crate) fn router() -> Router<Arc<App>> {
    let mut router = Router::new()
        .route(
            "/{tenant}/v2.0/.well-known/openid-configuration",
            metadata(|| Operation::Discovery),
        )
        .route(
            "/{tenant}/discovery/v2.0/keys",
            metadata(|| Operation::KeySet),
        )
        .route(
            "/common/discovery/instance",
            metadata(|| Operation::InstanceDiscovery),
        )
        .route(
            "/{tenant}/oauth2/v2.0/token",
            any(token_method).options(token_preflight).post(token),
        )
        .fallback(unknown_path);
    for (path, presentation) in UNMODELLED_PATHS {
        let endpoint = if path == AUTHORIZE_PATH {
            Endpoint::Authorize
        } else {
            Endpoint::Other
        };
        let handler = async move |State(app): State<Arc<App>>, request: HttpRequest| {
            let (parts, _) = request.into_parts();
            let reply = with_request(&parts, None, |request| {
                app.emulator.unmodelled_path(request, presentation)
            });
            respond(&app, reply, endpoint)
        };
        router = router.route(path, any(handler));
    }
    router
}

/// Answers a request to an endpoint of a tenant, after the wait that an
/// injected fault asks for.
///
/// The wait and the answer run in a task of their own. A client that gives up
/// then still leaves an entry in the request log, which shows where the count
/// of the fault went.
async fn answer(app: Arc<App>, parts: Parts, operation: Operation, endpoint: Endpoint) -> Response {
    let fault = with_request(&parts, None, |request| {
        app.emulator.take_fault(request, &operation)
    });
    let delay = fault.as_ref().and_then(AppliedFault::delay);
    let finish = move || {
        let reply = with_request(&parts, fault.as_ref(), |request| {
            app.emulator.answer(request, &operation)
        });
        respond(&app, reply, endpoint)
    };
    let Some(delay) = delay else {
        return finish();
    };
    let delayed = tokio::spawn(async move {
        sleep(delay).await;
        finish()
    });
    delayed
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// A metadata endpoint, which has only GET and the preflight request.
fn metadata(operation: fn() -> Operation) -> MethodRouter<Arc<App>> {
    let handler = async move |State(app): State<Arc<App>>, request: HttpRequest| {
        let (parts, _) = request.into_parts();
        answer(app, parts, operation(), Endpoint::Metadata).await
    };
    get(handler)
        .head(metadata_method)
        .options(metadata_preflight)
        .fallback(metadata_method)
}

async fn metadata_preflight(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| app.emulator.preflight(request));
    respond(&app, reply, Endpoint::Metadata)
}

async fn metadata_method(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| {
        app.emulator.method_not_allowed(request)
    });
    let mut response = respond(&app, reply, Endpoint::Metadata);
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, OPTIONS"));
    response
}

async fn unknown_path(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| app.emulator.unknown_path(request));
    respond(&app, reply, Endpoint::Other)
}

async fn token_method(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| app.emulator.token_method(request));
    respond(&app, reply, Endpoint::Token)
}

async fn token_preflight(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| app.emulator.preflight(request));
    let mut response = respond(&app, reply, Endpoint::Token);
    let headers = response.headers_mut();
    for (name, value) in [
        (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (
            ACCESS_CONTROL_EXPOSE_HEADERS,
            "Content-Length,Content-Encoding,x-ms-request-id",
        ),
        (ACCESS_CONTROL_ALLOW_METHODS, "POST, OPTIONS"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn token(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let is_form = has_media_type(&parts.headers, "application/x-www-form-urlencoded");
    let body = match received_body(&parts.extensions) {
        Ok(bytes) if is_form => TokenBody::Form(Form::parse(&bytes)),
        Ok(_) => TokenBody::Other,
        Err(BodyError::TooLarge) => TokenBody::TooLarge,
        Err(BodyError::TimedOut) => TokenBody::TimedOut,
        Err(BodyError::Interrupted) => TokenBody::Interrupted,
    };
    let basic = basic_credentials(&parts.headers);
    let has_origin = parts.headers.contains_key(ORIGIN);
    let operation = Operation::Token { body, basic };
    let mut response = answer(app, parts, operation, Endpoint::Token).await;
    if has_origin {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    }
    response
}

/// Reads the header `Authorization`, of which only the scheme `Basic` is a
/// client credential.
fn basic_credentials(headers: &HeaderMap) -> BasicCredentials {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .map_or_else(BasicCredentials::default, |(_, encoded)| {
            BasicCredentials::parse(encoded.trim())
        })
}

/// Hands the parts of an HTTP request that the core reads to `run`.
fn with_request<T>(
    parts: &Parts,
    fault: Option<&AppliedFault>,
    run: impl FnOnce(&Request<'_>) -> T,
) -> T {
    let path = parts.uri.path();
    let segment = path.split('/').nth(1).unwrap_or_default();
    let tenant = percent_decode_str(segment).decode_utf8_lossy();
    run(&Request {
        method: parts.method.as_str(),
        path,
        tenant: &tenant,
        query: Form::parse(parts.uri.query().unwrap_or_default().as_bytes()),
        client_request_id: parts
            .headers
            .get(CLIENT_REQUEST_ID)
            .and_then(|value| value.to_str().ok()),
        now: real_time(),
        fault,
    })
}

/// Turns an answer of the core into HTTP with the headers of its endpoint.
fn respond(app: &App, reply: Reply, endpoint: Endpoint) -> Response {
    if let Some(line) = reply.log_line() {
        app.log.add(line);
    }
    let Some(status) = reply.status() else {
        return DropConnection.into_response();
    };
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let retry_after = reply.retry_after();
    let code = reply.aadsts_code();
    let request_id = reply.request_id();
    let client_request_id = reply.client_request_id();
    let (content_type, text) = match reply.into_body() {
        Body::Empty => (None, String::new()),
        Body::Json(text) => (Some("application/json; charset=utf-8"), text),
        Body::Html(text) => (Some("text/html; charset=utf-8"), text),
    };
    let is_json = content_type.is_some_and(|kind| kind.starts_with("application/json"));
    let mut response = (status, text).into_response();
    let headers = response.headers_mut();
    headers.remove(CONTENT_TYPE);
    if let Some(content_type) = content_type {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    add_common_headers(headers);
    add_guid(
        headers,
        HeaderName::from_static("x-ms-request-id"),
        request_id,
    );
    if let Some(id) = client_request_id {
        add_guid(headers, CLIENT_REQUEST_ID, id);
    }
    if let Some(seconds) = retry_after {
        headers.insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    match endpoint {
        Endpoint::Metadata => {
            let cache = if status == StatusCode::OK {
                "max-age=86400, private"
            } else {
                "private"
            };
            headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache));
            headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
            headers.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, OPTIONS"),
            );
        }
        Endpoint::Token | Endpoint::Authorize | Endpoint::Other => {
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-cache"),
            );
            headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
            headers.insert(EXPIRES, HeaderValue::from_static("-1"));
        }
    }
    if endpoint == Endpoint::Authorize {
        headers.insert(X_DNS_PREFETCH_CONTROL, HeaderValue::from_static("on"));
    }
    if let Some(code) = code.filter(|_| endpoint == Endpoint::Token && is_json) {
        let value = format!("e|{code}||microsoftonline.com|none");
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(HeaderName::from_static("x-ms-clientdata"), value);
        }
    }
    response
}

fn add_common_headers(headers: &mut HeaderMap) {
    for (name, value) in [
        (
            STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            HeaderName::from_static("p3p"),
            "CP=\"DSP CUR OTPi IND OTRi ONL FIN\"",
        ),
        (HeaderName::from_static("x-ms-srs"), "1.P"),
        (X_XSS_PROTECTION, "0"),
        (HeaderName::from_static("x-ms-ests-server"), SERVER_NAME),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

fn add_guid(headers: &mut HeaderMap, name: HeaderName, id: Guid) {
    if let Ok(value) = HeaderValue::from_str(&id.to_string()) {
        headers.insert(name, value);
    }
}
