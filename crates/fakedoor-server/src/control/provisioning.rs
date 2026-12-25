//! The routes of provisioning jobs, and the loop that carries out a run.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Request as HttpRequest, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use fakedoor_core::{ControlBody, RunMode, Step, error_json};

use super::{json, json_body, respond, respond_deleted, with_json};
use crate::server::App;

const JOB_PATH: &str = "/tenants/{tenant}/applications/{id}/provisioning";

const RUNS: [(&str, RunMode); 3] = [
    ("test-connection", RunMode::TestConnection),
    ("cycle", RunMode::Cycle),
    ("on-demand", RunMode::OnDemand),
];

pub(super) fn routes() -> Router<Arc<App>> {
    let mut router = Router::new()
        .route(JOB_PATH, get(get_job).put(put_job).delete(delete_job))
        .route(&format!("{JOB_PATH}/restart"), post(restart_job))
        .route(&format!("{JOB_PATH}/runs/{{run}}"), get(get_report));
    for (name, mode) in RUNS {
        router = router.route(
            &format!("{JOB_PATH}/{name}"),
            post(
                async move |State(app): State<Arc<App>>,
                            Path((tenant, id)): Path<(String, String)>,
                            request: HttpRequest| {
                    let answer = match json_body(&app, &request) {
                        Ok(body) => provision(&app, &tenant, &id, mode, &body).await,
                        Err(refusal) => Err(refusal),
                    };
                    answer.map_or_else(|refusal| refusal, |body| respond(StatusCode::OK, Ok(body)))
                },
            ),
        );
    }
    router
}

async fn get_job(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
) -> Response {
    respond(StatusCode::OK, app.emulator.provisioning(&tenant, &id))
}

async fn put_job(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.put_provisioning(&tenant, &id, json)
    })
}

async fn delete_job(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
) -> Response {
    respond_deleted(app.emulator.delete_provisioning(&tenant, &id))
}

async fn restart_job(
    State(app): State<Arc<App>>,
    Path((tenant, id)): Path<(String, String)>,
    request: HttpRequest,
) -> Response {
    with_json(&app, &request, StatusCode::OK, |json| {
        app.emulator.restart_provisioning(&tenant, &id, json)
    })
}

async fn get_report(
    State(app): State<Arc<App>>,
    Path((tenant, id, run)): Path<(String, String, String)>,
) -> Response {
    let report = app.emulator.provisioning_report(&tenant, &id, &run);
    respond(StatusCode::OK, report)
}

/// Runs a provisioning job to its end and returns the report. If the client
/// disconnects, the run is dropped with this future, and the job keeps what the
/// run had stored. No request follows once the job is deleted.
async fn provision(
    app: &App,
    tenant: &str,
    id: &str,
    mode: RunMode,
    spec: &[u8],
) -> Result<ControlBody, Response> {
    let refused = |error| respond(StatusCode::OK, Err(error));
    let emulator = &app.emulator;
    let mut run = emulator
        .start_provisioning(tenant, id, mode, spec)
        .map_err(refused)?;
    while let Step::Send(request) = run.next_step() {
        emulator.store_provisioning(&mut run).map_err(refused)?;
        let outcome = app.outbound.send(&request).await;
        run.consume(outcome).map_err(|error| {
            json(
                StatusCode::INTERNAL_SERVER_ERROR,
                error_json("internalError", &error.to_string()),
            )
        })?;
    }
    emulator.finish_provisioning(run).map_err(refused)
}
