//! The routes of the emulated endpoints. Each handler hands the request to the
//! core and turns the answer into HTTP.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request as HttpRequest, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, EXPIRES, InvalidHeaderValue,
    LOCATION, ORIGIN, PRAGMA, RETRY_AFTER, SET_COOKIE, STRICT_TRANSPORT_SECURITY, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS, X_DNS_PREFETCH_CONTROL, X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get, post};
use fakedoor_core::{
    AppliedFault, BaseUrl, BasicCredentials, BearerToken, Body, Browser, Form, FormBody, Guid,
    Operation, Reply, Request, SessionToken,
};
use percent_encoding::percent_decode_str;

use crate::body::BodyError;
use crate::connection::{ClientAddress, DropConnection};
use crate::page;
use crate::server::{App, FORM_MEDIA_TYPE, has_media_type, real_time, received_body};

pub(crate) const CLIENT_REQUEST_ID: HeaderName = HeaderName::from_static("client-request-id");
/// The name of the session cookie up to the ID of its tenant.
const SESSION_COOKIE: &str = "__Host-fakedoor-";
const JSON: &str = "application/json; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";
const SERVER_NAME: &str = concat!(env!("CARGO_PKG_VERSION"), " - fakedoor");

/// The endpoints that Entra ID has and the emulator does not.
const UNMODELLED_PATHS: [&str; 12] = [
    "/{tenant}/oauth2/v2.0/devicecode",
    "/{tenant}/v2.0/adminconsent",
    "/{tenant}/adminconsent",
    "/{tenant}/oauth2/authorize",
    "/{tenant}/oauth2/token",
    "/{tenant}/.well-known/openid-configuration",
    "/{tenant}/discovery/keys",
    "/{tenant}/saml2",
    "/{tenant}/saml2/",
    "/{tenant}/saml2/{*rest}",
    "/{tenant}/kerberos",
    "/{tenant}/users/{id}/getMemberObjects",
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
        .route(
            "/{tenant}/oauth2/v2.0/authorize",
            browser_endpoint(Endpoint::Authorize, |body, browser| Operation::Authorize {
                body,
                browser,
            }),
        )
        .route(
            "/{tenant}/oauth2/v2.0/logout",
            browser_endpoint(Endpoint::Other, |body, browser| Operation::Logout {
                body,
                browser,
            }),
        )
        .route(
            "/oidc/userinfo",
            get(user_info)
                .head(user_info_method)
                .post(user_info)
                .fallback(user_info_method),
        )
        .route("/", get(start_page).fallback(start_method))
        .route("/{tenant}/login", post(login).fallback(login_method))
        .fallback(unknown_path);
    for path in UNMODELLED_PATHS {
        let handler = async move |State(app): State<Arc<App>>, request: HttpRequest| {
            let (parts, _) = request.into_parts();
            let reply = with_request(&parts, None, |request| {
                app.emulator.unmodelled_path(request)
            });
            respond(&app, reply, Endpoint::Other)
        };
        router = router.route(path, any(handler));
    }
    router
}

/// Answers a request to an endpoint of a tenant, after the wait that an
/// injected fault asks for.
async fn answer(app: Arc<App>, parts: Parts, operation: Operation, endpoint: Endpoint) -> Response {
    let fault = with_request(&parts, None, |request| {
        app.emulator.take_fault(request, &operation)
    });
    let delay = fault.as_ref().and_then(AppliedFault::delay);
    let finishing = Arc::clone(&app);
    let finish = async move {
        let reply = with_request(&parts, fault.as_ref(), |request| {
            finishing.emulator.answer(request, &operation)
        });
        respond(&finishing, reply, endpoint)
    };
    let Some(delay) = delay else {
        return finish.await;
    };
    let waiting = Arc::clone(&app);
    let delayed = async move {
        if waiting.wait(delay).await {
            finish.await
        } else {
            DropConnection.into_response()
        }
    };
    to_the_end(&app, delayed).await
}

/// Runs `work` in a task of its own. A client that gives up then still leaves an
/// entry in the request log, which shows where the count of a fault went.
///
/// There are as many places for such tasks as for connections. Without a free
/// place, the work ends when the client leaves.
pub(crate) async fn to_the_end(
    app: &App,
    work: impl Future<Output = Response> + Send + 'static,
) -> Response {
    let Ok(place) = Arc::clone(&app.lasting_requests).try_acquire_owned() else {
        return work.await;
    };
    let lasting = async move {
        let answer = work.await;
        drop(place);
        answer
    };
    tokio::spawn(lasting)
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

/// An endpoint that a browser opens with GET, or with a form by POST.
fn browser_endpoint(
    endpoint: Endpoint,
    operation: fn(Option<FormBody>, Browser) -> Operation,
) -> MethodRouter<Arc<App>> {
    let handler = async move |State(app): State<Arc<App>>, request: HttpRequest| {
        let (parts, _) = request.into_parts();
        let body = (parts.method == Method::POST).then(|| form_body(&parts));
        let operation = operation(body, browser(&parts.headers));
        answer(app, parts, operation, endpoint).await
    };
    let refusal = async move |State(app): State<Arc<App>>, request: HttpRequest| {
        refuse_method(&app, request, endpoint, "GET, POST")
    };
    get(handler).head(refusal).post(handler).fallback(refusal)
}

async fn metadata_preflight(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| app.emulator.preflight(request));
    respond(&app, reply, Endpoint::Metadata)
}

async fn metadata_method(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    refuse_method(&app, request, Endpoint::Metadata, "GET, OPTIONS")
}

async fn user_info_method(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    refuse_method(&app, request, Endpoint::Other, "GET, POST")
}

async fn login_method(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    refuse_method(&app, request, Endpoint::Authorize, "POST")
}

/// Answers a method that the endpoint does not have, and names those that it
/// has in `allowed`.
fn refuse_method(
    app: &App,
    request: HttpRequest,
    endpoint: Endpoint,
    allowed: &'static str,
) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| {
        app.emulator.method_not_allowed(request)
    });
    let mut response = respond(app, reply, endpoint);
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(allowed));
    response
}

async fn user_info(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let token = bearer_token(&parts.headers);
    let operation = Operation::UserInfo { token };
    let mut response = answer(app, parts, operation, Endpoint::Other).await;
    if response.status() == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

async fn login(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let operation = Operation::Login {
        body: form_body(&parts),
        browser: browser(&parts.headers),
    };
    answer(app, parts, operation, Endpoint::Authorize).await
}

/// Reads one pair of the header `Cookie`, if it holds a session. The name of a
/// cookie is case-sensitive, unlike a GUID.
fn read_session(pair: &str) -> Option<SessionToken> {
    let (name, secret) = pair.split_once('=')?;
    let text = name.trim().strip_prefix(SESSION_COOKIE)?;
    let tenant = Guid::parse(text).filter(|tenant| tenant.to_string() == text)?;
    Some(SessionToken {
        tenant,
        secret: secret.trim().to_owned(),
    })
}

/// The value of `Set-Cookie` that stores a session.
///
/// It has `SameSite=None`, because a client on another site can open the
/// authorize endpoint in a frame or with a form post.
fn session_cookie(session: &SessionToken) -> Result<HeaderValue, InvalidHeaderValue> {
    let SessionToken { tenant, secret } = session;
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}{tenant}={secret}; Path=/; Secure; HttpOnly; SameSite=None"
    ))
}

fn browser(headers: &HeaderMap) -> Browser {
    let sessions = headers.get_all(COOKIE).iter().flat_map(|value| {
        let text = String::from_utf8_lossy(value.as_bytes());
        text.split(';').filter_map(read_session).collect::<Vec<_>>()
    });
    let text = |name: HeaderName| {
        let value = headers.get(name)?.to_str().unwrap_or_default();
        Some(value.to_owned())
    };
    Browser::new(
        sessions.collect(),
        text(ORIGIN),
        text(HeaderName::from_static("sec-fetch-site")),
    )
}

/// The form in the body of a request, or the reason why there is none.
fn form_body(parts: &Parts) -> FormBody {
    let is_form = has_media_type(&parts.headers, FORM_MEDIA_TYPE);
    match received_body(&parts.extensions) {
        Ok(body) if is_form => FormBody::Form(Form::parse(&body.kept)),
        Ok(body) if body.has_content => FormBody::Other,
        Ok(_) => FormBody::Empty,
        Err(BodyError::TooLarge) => FormBody::TooLarge,
        Err(BodyError::TimedOut) => FormBody::TimedOut,
        Err(BodyError::NoMemory) => FormBody::NoMemory,
        Err(BodyError::Interrupted) => FormBody::Interrupted,
    }
}

async fn start_page(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let (parts, _) = request.into_parts();
    let reply = with_request(&parts, None, |request| app.emulator.start_page(request));
    respond(&app, reply, Endpoint::Other)
}

async fn start_method(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    refuse_method(&app, request, Endpoint::Other, "GET, HEAD")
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
    let origin = parts.headers.get(ORIGIN);
    let has_origin = origin.is_some();
    let operation = Operation::Token {
        body: form_body(&parts),
        basic: authorization(&parts.headers, "basic")
            .map_or_else(BasicCredentials::default, BasicCredentials::parse),
        origin: origin.map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()),
    };
    let mut response = answer(app, parts, operation, Endpoint::Token).await;
    if has_origin {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    }
    response
}

/// The text after `scheme` in the header `Authorization`, if the header has
/// that scheme. The text is empty if it is absent or not UTF-8.
fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let value = headers.get(AUTHORIZATION)?.as_bytes();
    let end = value.iter().position(|byte| *byte == b' ');
    let (found, text) = value.split_at_checked(end.unwrap_or(value.len()))?;
    found
        .eq_ignore_ascii_case(scheme.as_bytes())
        .then(|| str::from_utf8(text).unwrap_or_default().trim())
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> BearerToken {
    authorization(headers, "bearer").map_or_else(BearerToken::default, |token| {
        BearerToken::new(token.to_owned())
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
        address: parts
            .extensions
            .get::<ClientAddress>()
            .map(|address| address.0),
        now: real_time(),
        fault,
    })
}

/// What a body of the core becomes in HTTP.
#[derive(Default)]
struct Rendered {
    content_type: Option<&'static str>,
    text: String,
    location: Option<String>,
    /// Whether no other site may show the page in a frame.
    is_login_page: bool,
    is_error_page: bool,
}

impl Rendered {
    fn of(body: Body) -> Self {
        let html = |text| Self {
            content_type: Some(HTML),
            text,
            ..Self::default()
        };
        match body {
            Body::Empty => Self::default(),
            Body::Json(text) => Self {
                content_type: Some(JSON),
                text,
                ..Self::default()
            },
            Body::LoginPage(shown) => Self {
                is_login_page: true,
                ..html(page::login(&shown))
            },
            Body::ConsentPage(shown) => Self {
                is_login_page: true,
                ..html(page::consent(&shown))
            },
            Body::FormPost(shown) => html(page::form_post(&shown)),
            Body::SignedOutPage(shown) => html(page::signed_out(&shown)),
            Body::StartPage(shown) => html(page::start(&shown)),
            Body::ErrorPage(shown) => Self {
                is_error_page: true,
                ..html(page::error(&shown))
            },
            Body::Redirect(address) => Self {
                location: Some(address),
                ..Self::default()
            },
        }
    }
}

/// Turns an answer of the core into HTTP with the headers of its endpoint.
fn respond(app: &App, reply: Reply, endpoint: Endpoint) -> Response {
    if let Some(line) = reply.log_line() {
        app.log.add(line);
    }
    let Some(status) = reply.status() else {
        return DropConnection.into_response();
    };
    #[expect(
        clippy::expect_used,
        reason = "the core uses only the statuses 200 to 599"
    )]
    let status = StatusCode::from_u16(status).expect("the status is valid");
    let retry_after = reply.retry_after();
    let code = reply.aadsts_code();
    let request_id = reply.request_id();
    let client_request_id = reply.client_request_id();
    let cookie = reply.session().map(session_cookie);
    let Rendered {
        content_type,
        text,
        location,
        is_login_page,
        is_error_page,
    } = Rendered::of(reply.into_body());
    let mut response = (status, text).into_response();
    let headers = response.headers_mut();
    headers.remove(CONTENT_TYPE);
    if let Some(content_type) = content_type {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    if let Some(Ok(cookie)) = cookie {
        headers.insert(SET_COOKIE, cookie);
    }
    if let Some(Ok(location)) = location.as_deref().map(HeaderValue::from_str) {
        headers.insert(LOCATION, location);
    }
    if is_login_page {
        headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    add_common_headers(headers);
    add_strict_transport(app, headers, "max-age=31536000; includeSubDomains");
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
    if endpoint == Endpoint::Authorize && content_type == Some(HTML) {
        headers.insert(X_DNS_PREFETCH_CONTROL, HeaderValue::from_static("on"));
    }
    let reports_code = match endpoint {
        Endpoint::Token => content_type == Some(JSON),
        Endpoint::Authorize => is_error_page,
        Endpoint::Metadata | Endpoint::Other => false,
    };
    if let Some(code) = code.filter(|_| reports_code) {
        let value = format!("e|{code}||microsoftonline.com|none");
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(HeaderName::from_static("x-ms-clientdata"), value);
        }
    }
    response
}

/// Adds `Strict-Transport-Security`, unless one of the public names of the
/// emulator is localhost.
///
/// Every port of such a name belongs to the computer of the browser. A browser
/// that keeps to HTTPS there also does so for an application that listens
/// without it, and the emulator can answer each request under both names.
pub(crate) fn add_strict_transport(app: &App, headers: &mut HeaderMap, value: &'static str) {
    let hosts = [app.emulator.base_url(), app.emulator.graph_url()].map(BaseUrl::host);
    let is_localhost = |host: &str| host == "localhost" || host.ends_with(".localhost");
    if !hosts.into_iter().any(is_localhost) {
        headers.insert(STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(value));
    }
}

fn add_common_headers(headers: &mut HeaderMap) {
    for (name, value) in [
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
