//! The routes of the control API, below `/_fakedoor/v1`.

mod provisioning;

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request as HttpRequest, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use fakedoor_core::{Collection, ControlBody, ControlError, ControlErrorCode, error_json};
use percent_encoding::percent_decode_str;

use crate::body::BodyError;
use crate::server::{App, JSON_MEDIA_TYPE, draw_entropy, has_media_type, real_time, received_body};

type Answer = Result<ControlBody, ControlError>;

const COLLECTIONS: [(&str, Collection); 8] = [
    ("users", Collection::Users),
    ("groups", Collection::Groups),
    ("applications", Collection::Applications),
    ("servicePrincipals", Collection::ServicePrincipals),
    ("appRoleAssignments", Collection::AppRoleAssignments),
    ("oauth2PermissionGrants", Collection::PermissionGrants),
    ("agentIdentities", Collection::AgentIdentities),
    ("roleAssignments", Collection::RoleAssignments),
];

pub(crate) fn router() -> Router<Arc<App>> {
    let mut router = Router::new()
        .route("/health", get(health))
        .route("/tenants", get(list_tenants).post(create_tenant))
        .route(
            "/tenants/{tenant}",
            get(get_tenant).patch(update_tenant).delete(delete_tenant),
        )
        .route("/tenants/{tenant}/clock", get(get_clock))
        .route("/tenants/{tenant}/clock/advance", post(advance_clock))
        .route("/tenants/{tenant}/signingKeys", get(list_signing_keys))
        .route(
            "/tenants/{tenant}/signingKeys/rotate",
            post(rotate_signing_keys),
        )
        .route("/tenants/{tenant}/tokens", post(mint_token))
        .route(
            "/tenants/{tenant}/requests",
            get(list_requests).delete(clear_requests),
        )
        .route(
            "/tenants/{tenant}/faults",
            get(list_faults).post(create_fault).delete(clear_faults),
        )
        .route(
            "/tenants/{tenant}/directory/deletedItems",
            get(list_deleted),
        )
        .route(
            "/tenants/{tenant}/directory/deletedItems/{id}",
            get(get_deleted).delete(purge),
        )
        .route(
            "/tenants/{tenant}/directory/deletedItems/{id}/restore",
            post(restore),
        )
        .route(
            "/tenants/{tenant}/users/{id}/revokeSignInSessions",
            post(revoke_sessions),
        )
        .route(
            "/tenants/{tenant}/groups/{id}/members",
            get(list_members).post(add_member),
        )
        .route(
            "/tenants/{tenant}/groups/{id}/members/{member}",
            delete(delete_member),
        )
        .merge(provisioning::routes());
    for (name, collection) in COLLECTIONS {
        router = router
            .route(
                &format!("/tenants/{{tenant}}/{name}"),
                get(
                    async move |State(app): State<Arc<App>>, Path(tenant): Path<String>| {
                        respond(StatusCode::OK, app.emulator.list(&tenant, collection))
                    },
                )
                .post(
                    async move |State(app): State<Arc<App>>,
                                Path(tenant): Path<String>,
                                request: HttpRequest| {
                        with_json(&app, &request, StatusCode::CREATED, |json| {
                            app.emulator.create(&tenant, collection, json, real_time())
                        })
                    },
                ),
            )
            .route(
                &format!("/tenants/{{tenant}}/{name}/{{id}}"),
                get(
                    async move |State(app): State<Arc<App>>,
                                Path((tenant, id)): Path<(String, String)>| {
                        respond(StatusCode::OK, app.emulator.get(&tenant, collection, &id))
                    },
                )
                .patch(
                    async move |State(app): State<Arc<App>>,
                                Path((tenant, id)): Path<(String, String)>,
                                request: HttpRequest| {
                        with_json(&app, &request, StatusCode::OK, |json| {
                            app.emulator
                                .update(&tenant, collection, &id, json, real_time())
                        })
                    },
                )
                .delete(
                    async move |State(app): State<Arc<App>>,
                                Path((tenant, id)): Path<(String, String)>| {
                        respond_deleted(app.emulator.delete(&tenant, collection, &id, real_time()))
                    },
                ),
            );
    }
    router
        .fallback(unknown_path)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(from_fn(refuse_broken_path))
}

/// Refuses a path that is not UTF-8 after its escapes are decoded, for which
/// the framework would answer with plain text.
async fn refuse_broken_path(request: HttpRequest, next: Next) -> Response {
    let path = percent_decode_str(request.uri().path());
    if path.decode_utf8().is_err() {
        return unknown_path().await;
    }
    next.run(request).await
}

pub(crate) fn uri_too_long() -> Response {
    json(
        StatusCode::URI_TOO_LONG,
        error_json("uriTooLong", "the path and the query are too long"),
    )
}

async fn health() -> Response {
    json(StatusCode::OK, r#"{"status":"ok"}"#.to_owned())
}

async fn list_tenants(State(app): State<Arc<App>>) -> Response {
    respond(StatusCode::OK, Ok(app.emulator.tenants()))
}

async fn create_tenant(State(app): State<Arc<App>>, request: HttpRequest) -> Response {
    let Ok(entropy) = draw_entropy() else {
        return json(
            StatusCode::INTERNAL_SERVER_ERROR,
            error_json("internalError", "the operating system gave no entropy"),
        );
    };
    with_json(&app, &request, StatusCode::CREATED, |json| {
        app.emulator.create_tenant(json, &entropy, real_time())
    })
}

async fn get_tenant(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond(StatusCode::OK, app.emulator.tenant(&tenant))
}

async fn update_tenant(
    State(app): State<Arc<App>>,
    Path(tenant): Path<String>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.update_tenant(&tenant, json)
    })
}

async fn delete_tenant(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond_deleted(app.emulator.delete_tenant(&tenant))
}

async fn get_clock(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond(StatusCode::OK, app.emulator.clock(&tenant, real_time()))
}

async fn advance_clock(
    State(app): State<Arc<App>>,
    Path(tenant): Path<String>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.advance_clock(&tenant, json, real_time())
    })
}

async fn list_signing_keys(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond(StatusCode::OK, app.emulator.signing_keys(&tenant))
}

async fn rotate_signing_keys(
    State(app): State<Arc<App>>,
    Path(tenant): Path<String>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.rotate_signing_keys(&tenant, json)
    })
}

async fn mint_token(
    State(app): State<Arc<App>>,
    Path(tenant): Path<String>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.mint_token(&tenant, json, real_time())
    })
}

async fn list_requests(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond(StatusCode::OK, app.emulator.requests(&tenant))
}

async fn clear_requests(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond_deleted(app.emulator.clear_requests(&tenant))
}

async fn create_fault(
    State(app): State<Arc<App>>,
    Path(tenant): Path<String>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::CREATED, |json| {
        app.emulator.create_fault(&tenant, json)
    })
}

async fn list_faults(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond(StatusCode::OK, app.emulator.faults(&tenant))
}

async fn clear_faults(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond_deleted(app.emulator.clear_faults(&tenant))
}

async fn list_deleted(State(app): State<Arc<App>>, Path(tenant): Path<String>) -> Response {
    respond(StatusCode::OK, app.emulator.deleted_items(&tenant))
}

async fn get_deleted(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
) -> Response {
    respond(StatusCode::OK, app.emulator.deleted_item(&tenant, &id))
}

async fn purge(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
) -> Response {
    respond_deleted(app.emulator.purge(&tenant, &id, real_time()))
}

async fn restore(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.restore(&tenant, &id, json, real_time())
    })
}

async fn revoke_sessions(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator
            .revoke_sessions(&tenant, &id, json, real_time())
    })
}

async fn list_members(
    State(app): State<Arc<App>>,
    Path((tenant, group)): Path<(String, String)>,
) -> Response {
    respond(StatusCode::OK, app.emulator.members(&tenant, &group))
}

async fn add_member(
    State(app): State<Arc<App>>,
    Path((tenant, group)): Path<(String, String)>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::CREATED, |json| {
        app.emulator.add_member(&tenant, &group, json, real_time())
    })
}

async fn delete_member(
    State(app): State<Arc<App>>,
    Path((tenant, group, member)): Path<(String, String, String)>,
) -> Response {
    respond_deleted(
        app.emulator
            .delete_member(&tenant, &group, &member, real_time()),
    )
}

async fn unknown_path() -> Response {
    refuse(
        ControlErrorCode::NotFound,
        "the control API has no such path",
    )
}

async fn method_not_allowed() -> Response {
    refuse(
        ControlErrorCode::MethodNotAllowed,
        "the resource does not have this method",
    )
}

fn refuse(code: ControlErrorCode, reason: &str) -> Response {
    respond(StatusCode::OK, Err(ControlError::new(code, reason)))
}

/// Reads a JSON body and answers with `run`.
fn with_json(
    app: &App,
    request: &HttpRequest,
    success: StatusCode,
    run: impl FnOnce(&[u8]) -> Answer,
) -> Response {
    let answer = json_body(app, request).map(|json| run(&json));
    answer.map_or_else(|refusal| refusal, |answer| respond(success, answer))
}

/// The JSON body of a request, or the answer that refuses it. The content type
/// is required so that a web page cannot send a change with a plain form.
fn json_body(app: &App, request: &HttpRequest) -> Result<Bytes, Response> {
    if !has_media_type(request.headers(), JSON_MEDIA_TYPE) {
        return Err(json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            error_json(
                "unsupportedMediaType",
                "the header Content-Type has to be application/json",
            ),
        ));
    }
    let body = received_body(request.extensions()).map(|body| body.kept);
    body.map_err(|error| match error {
        BodyError::TooLarge => json(
            StatusCode::PAYLOAD_TOO_LARGE,
            error_json(
                "payloadTooLarge",
                &format!("the body exceeds {} bytes", app.control_body_bytes),
            ),
        ),
        BodyError::TimedOut => json(
            StatusCode::REQUEST_TIMEOUT,
            error_json("requestTimeout", "the body did not arrive in time"),
        ),
        BodyError::NoMemory => json(
            StatusCode::SERVICE_UNAVAILABLE,
            error_json(
                "serviceUnavailable",
                "the bodies of other requests take the memory for this one",
            ),
        ),
        BodyError::Interrupted => {
            refuse(ControlErrorCode::InvalidRequest, "the body is incomplete")
        }
    })
}

fn respond(success: StatusCode, answer: Answer) -> Response {
    match answer {
        Ok(body) => json(success, body.into_string()),
        Err(error) => json(status_of(error.code()), error.to_json()),
    }
}

fn respond_deleted(answer: Result<(), ControlError>) -> Response {
    match answer {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => respond(StatusCode::OK, Err(error)),
    }
}

const fn status_of(code: ControlErrorCode) -> StatusCode {
    match code {
        ControlErrorCode::InvalidRequest
        | ControlErrorCode::LimitExceeded
        | ControlErrorCode::NotSupportedOnDemand => StatusCode::BAD_REQUEST,
        ControlErrorCode::NotFound => StatusCode::NOT_FOUND,
        ControlErrorCode::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        ControlErrorCode::Conflict | ControlErrorCode::RunInProgress => StatusCode::CONFLICT,
    }
}

fn json(status: StatusCode, text: String) -> Response {
    let mut response = (status, text).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
