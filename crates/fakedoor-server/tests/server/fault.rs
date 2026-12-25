use std::time::{Duration, Instant};

use hyper::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::support::{
    API, Answer, CLIENT, FORM, SECRET, TENANT, TestServer, read_to_the_end, seed,
};

const OTHER: &str = "22222222-2222-4222-8222-222222222222";

fn grant() -> String {
    format!(
        "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}&scope=api://orders/.default"
    )
}

fn faults_path() -> String {
    format!("/tenants/{TENANT}/faults")
}

async fn inject(server: &TestServer, fault: &Value) -> Value {
    let created = server
        .client
        .control(Method::POST, &faults_path(), fault)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    created.json()
}

async fn list(server: &TestServer, name: &str) -> Value {
    let path = format!("/_fakedoor/v1/tenants/{TENANT}/{name}");
    server.client.get(&path).await.json()["value"].clone()
}

async fn clear(server: &TestServer) {
    let path = faults_path();
    let answer = server
        .client
        .control(Method::DELETE, &path, &Value::Null)
        .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn fault_applies_to_the_next_requests_until_its_count_is_used() {
    let server = TestServer::seeded(&seed()).await;
    let fault = json!({
        "match": {"endpoint": "token", "grantType": "client_credentials"},
        "count": 2,
        "outcome": {"aadsts": 7_000_215},
    });
    let mut expected = inject(&server, &fault).await;
    let id = expected["id"].clone();
    assert_eq!(expected, {
        let mut fault = fault;
        fault["id"] = id.clone();
        fault
    });
    for (status, left) in [(401, Some(1)), (401, None), (200, None)] {
        let answer = server.client.token(TENANT, &grant()).await;
        assert_eq!(answer.status.as_u16(), status, "{}", answer.text);
        let listed = list(&server, "faults").await;
        let Some(left) = left else {
            assert_eq!(listed, json!([]));
            continue;
        };
        expected["count"] = json!(left);
        assert_eq!(listed, json!([expected]));
        assert_eq!(answer.json()["error_codes"], json!([7_000_215]));
        assert!(
            answer
                .text
                .contains(&format!("for a secret added to app '{CLIENT}'.")),
            "{}",
            answer.text
        );
    }
    let log = list(&server, "requests").await;
    assert_eq!(log[0]["fault"], id);
    assert_eq!(log[0]["aadstsCode"], 7_000_215);
    assert_eq!(log[2].get("fault"), None);
}

#[tokio::test]
async fn fault_matches_only_a_request_that_meets_all_its_conditions() {
    let server = TestServer::seeded(&seed()).await;
    let discovery = format!("/{TENANT}/v2.0/.well-known/openid-configuration");
    let keys = format!("/{TENANT}/discovery/v2.0/keys");
    for (criteria, hits) in [
        (json!({}), [true, true, true]),
        (json!({"endpoint": "discovery"}), [true, false, false]),
        (json!({"endpoint": "keys"}), [false, true, false]),
        (json!({"endpoint": "token"}), [false, false, true]),
        (
            json!({"grantType": "client_credentials"}),
            [false, false, true],
        ),
        (json!({"grantType": "password"}), [false, false, false]),
        (json!({"appId": CLIENT}), [true, false, true]),
        (json!({"appId": OTHER}), [false, false, false]),
        (json!({"resource": "api://orders"}), [false, false, true]),
        (json!({"resource": API}), [false, false, true]),
        (json!({"resource": "api://other"}), [false, false, false]),
        (json!({"userId": OTHER}), [false, false, false]),
        (
            json!({"endpoint": "token", "appId": OTHER}),
            [false, false, false],
        ),
    ] {
        inject(
            &server,
            &json!({"match": criteria, "count": 3, "outcome": {"status": 503}}),
        )
        .await;
        let answers = [
            server
                .client
                .get(&format!("{discovery}?appid={CLIENT}"))
                .await,
            server.client.get(&keys).await,
            server.client.token(TENANT, &grant()).await,
        ];
        let found = answers.map(|answer| answer.status == StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(found, hits, "{criteria}");
        clear(&server).await;
    }
}

#[tokio::test]
async fn oldest_of_several_matching_faults_applies_first() {
    let server = TestServer::seeded(&seed()).await;
    for status in [500, 501, 502] {
        inject(&server, &json!({"outcome": {"status": status}})).await;
    }
    for status in [500, 501, 502, 200] {
        let answer = server.client.token(TENANT, &grant()).await;
        assert_eq!(answer.status.as_u16(), status);
    }
}

/// The answer to the next token request, without the parts that differ each
/// time.
async fn injected(server: &TestServer, outcome: Value) -> (Answer, String) {
    inject(server, &json!({"outcome": outcome})).await;
    let answer = server.client.token(TENANT, &grant()).await;
    let error = answer.json();
    let mut text = answer.text.clone();
    for name in ["trace_id", "correlation_id", "timestamp"] {
        let value = error[name].as_str().expect("the field is text");
        text = text.replace(value, "_");
    }
    (answer, text)
}

#[tokio::test]
async fn injected_error_has_the_recorded_values_unless_the_fault_replaces_them() {
    let server = TestServer::seeded(&seed()).await;
    let claims = r#"{"access_token":{"nbf":{"essential":true}}}"#;
    let ids = "Trace ID: _ Correlation ID: _ Timestamp: _";
    let fields = r#""timestamp":"_","trace_id":"_","correlation_id":"_""#;
    for (outcome, status, body) in [
        (
            json!({"aadsts": 50076, "claims": claims}),
            400,
            format!(
                r#"{{"error":"invalid_grant","error_description":"AADSTS50076: Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access '{API}'. {ids}","error_codes":[50076],{fields},"suberror":"basic_action","claims":{}}}"#,
                json!(claims)
            ),
        ),
        (
            json!({"aadsts": 9_002_313, "error": "other", "status": 502, "message": "A {client}."}),
            502,
            format!(
                r#"{{"error":"other","error_description":"AADSTS9002313: A {{client}}. {ids}","error_codes":[9002313],{fields},"error_uri":"https://login.microsoftonline.com/error?code=9002313"}}"#
            ),
        ),
        (
            json!({"aadsts": 12345, "error": "server_error", "status": 500}),
            500,
            format!(
                r#"{{"error":"server_error","error_description":"AADSTS12345: Injected outcome. {ids}","error_codes":[12345],{fields}}}"#
            ),
        ),
        (
            json!({"aadsts": 54005}),
            400,
            format!(
                r#"{{"error":"invalid_grant","error_description":"AADSTS54005: OAuth2 Authorization code was already redeemed, please retry with a new valid code or use an existing refresh token. {ids}","error_codes":[54005],{fields}}}"#
            ),
        ),
    ] {
        let (answer, text) = injected(&server, outcome).await;
        assert_eq!(text, body);
        assert_eq!(answer.status.as_u16(), status);
        assert_eq!(answer.header("retry-after"), None);
    }
}

#[tokio::test]
async fn injected_status_has_retry_after_and_no_code() {
    let server = TestServer::seeded(&seed()).await;
    let body = r#"{"error":"temporarily_unavailable","error_description":"Injected outcome. Trace ID: _ Correlation ID: _ Timestamp: _","error_codes":[],"timestamp":"_","trace_id":"_","correlation_id":"_"}"#;
    for (outcome, retry_after) in [
        (json!({"status": 429}), Some("1")),
        (json!({"status": 429, "retryAfter": 7}), Some("7")),
        (json!({"status": 503}), None),
        (json!({"status": 503, "retryAfter": 0}), Some("0")),
    ] {
        let (answer, text) = injected(&server, outcome.clone()).await;
        assert_eq!(answer.status.as_u16(), outcome["status"], "{outcome}");
        assert_eq!(answer.header("retry-after"), retry_after, "{outcome}");
        assert_eq!(text, body, "{outcome}");
    }
}

#[tokio::test]
async fn retry_with_the_claims_of_a_fault_succeeds_also_after_a_client_changed_them() {
    let server = TestServer::seeded(&seed()).await;
    let sent = |claims: &Value| format!("{}&claims={claims}", grant());
    let capability = json!({"values": ["CP1"]});
    for (challenge, merged) in [
        (
            json!({"access_token": {"nbf": 1, "acrs": 2}}),
            json!({"access_token": {"acrs": 2, "nbf": 1, "xms_cc": capability}}),
        ),
        (
            json!({"id_token": {}}),
            json!({"id_token": {}, "access_token": {"xms_cc": capability}}),
        ),
        (
            json!({"id_token": {"acr": null}, "access_token": {}}),
            json!({"id_token": {"acr": null}, "access_token": {"xms_cc": capability}}),
        ),
    ] {
        for claims in [&challenge, &merged] {
            let early = server.client.token(TENANT, &sent(claims)).await;
            assert_eq!(early.status, StatusCode::BAD_REQUEST, "{claims}");
        }
        injected(
            &server,
            json!({"aadsts": 53003, "claims": challenge.to_string()}),
        )
        .await;
        for claims in [&challenge, &merged] {
            let retry = server.client.token(TENANT, &sent(claims)).await;
            assert_eq!(retry.status, StatusCode::OK, "{claims}: {}", retry.text);
        }
    }
}

fn raw_request() -> String {
    let body = grant();
    format!(
        "POST /{TENANT}/oauth2/v2.0/token HTTP/1.1\r\nHost: x\r\nContent-Type: {FORM}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_connection_ends_without_a_response() {
    let server = TestServer::seeded(&seed()).await;
    let fault = inject(&server, &json!({"outcome": {"dropConnection": true}})).await;
    let connection = server.client.send_raw(raw_request().as_bytes());
    assert_eq!(read_to_the_end(connection), "");
    let log = list(&server, "requests").await;
    assert_eq!(log[0]["fault"], fault["id"]);
    assert_eq!(log[0].get("status"), None);
}

#[tokio::test]
async fn delayed_request_is_answered_normally_after_the_delay() {
    let server = TestServer::seeded(&seed()).await;
    inject(&server, &json!({"outcome": {"delayMs": 300}})).await;
    let start = Instant::now();
    let answer = server.client.token(TENANT, &grant()).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(start.elapsed() >= Duration::from_millis(300));
}

#[tokio::test]
async fn delayed_requests_hold_up_no_other() {
    let server = TestServer::seeded(&seed()).await;
    let faults = json!({"count": 50, "outcome": {"delayMs": 30_000}});
    inject(&server, &faults).await;
    let mut delayed = JoinSet::new();
    for _ in 0..50 {
        let client = server.client.clone();
        delayed.spawn(async move { client.token(TENANT, &grant()).await.status });
    }
    while list(&server, "faults").await != json!([]) {}
    let other = server.client.token(TENANT, &grant()).await;
    assert_eq!(other.status, StatusCode::OK);
    assert!(delayed.try_join_next().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn delayed_request_whose_client_gave_up_still_reaches_the_log() {
    let server = TestServer::seeded(&seed()).await;
    let fault = inject(&server, &json!({"outcome": {"delayMs": 200}})).await;
    let connection = server.client.send_raw(raw_request().as_bytes());
    while list(&server, "faults").await != json!([]) {}
    drop(connection);
    let logged = async {
        loop {
            let log = list(&server, "requests").await;
            if log != json!([]) {
                return log;
            }
        }
    };
    let log = tokio::time::timeout(Duration::from_secs(10), logged)
        .await
        .expect("the request is logged");
    assert_eq!(log[0]["fault"], fault["id"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_requests_use_a_count_exactly() {
    let server = TestServer::seeded(&seed()).await;
    inject(&server, &json!({"count": 20, "outcome": {"status": 500}})).await;
    let mut requests = JoinSet::new();
    for _ in 0..60 {
        let client = server.client.clone();
        requests.spawn(async move { client.token(TENANT, &grant()).await.status });
    }
    let statuses = requests.join_all().await;
    let failed = statuses
        .iter()
        .filter(|status| **status == StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(failed.count(), 20);
}

#[tokio::test]
async fn fault_that_cannot_have_an_effect_is_refused() {
    let server = TestServer::seeded(&seed()).await;
    let options = "outcome: expected `aadsts` with `error`,";
    let no_default = "expected a value, because this code has no default";
    for (fault, message) in [
        (json!({}), "missing field `outcome`"),
        (json!({"outcome": {}}), options),
        (
            json!({"outcome": {"aadsts": 50076, "retryAfter": 1}}),
            options,
        ),
        (json!({"outcome": {"status": 500, "message": "x"}}), options),
        (json!({"outcome": {"status": 500, "delayMs": 1}}), options),
        (json!({"outcome": {"dropConnection": false}}), options),
        (
            json!({"match": {"resource": "api://orders/.default"}, "outcome": {"status": 500}}),
            "match.resource: expected the resource alone",
        ),
        (
            json!({"outcome": {"aadsts": 50076, "message": ""}}),
            "outcome.message: expected a text of 1 to 8192 bytes",
        ),
        (
            json!({"outcome": {"status": 200}}),
            "outcome.status: expected a number from 400 to 599",
        ),
        (
            json!({"outcome": {"delayMs": 30_001}}),
            "outcome.delayMs: expected a number from 1 to 30000",
        ),
        (
            json!({"outcome": {"aadsts": 12345, "status": 400}}),
            &format!("outcome.error: {no_default}"),
        ),
        (
            json!({"outcome": {"aadsts": 50058}}),
            &format!("outcome.status: {no_default}"),
        ),
        (
            json!({"outcome": {"aadsts": 50076, "claims": "[]"}}),
            "outcome.claims: expected the text of a JSON object",
        ),
        (
            json!({"count": 0, "outcome": {"status": 500}}),
            "count: expected at least 1",
        ),
        (
            json!({"match": {"grantType": "client_credential"}, "outcome": {"status": 500}}),
            "match.grantType: expected a grant type of Entra ID",
        ),
        (
            json!({"match": {"endpoint": "authorize"}, "outcome": {"status": 500}}),
            "match.endpoint: expected one of `discovery`, `keys`, `token`",
        ),
    ] {
        let answer = server
            .client
            .control(Method::POST, &faults_path(), &fault)
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{fault}");
        let found = answer.json()["error"]["message"].clone();
        let found = found.as_str().expect("the message is text");
        assert!(found.starts_with(message), "{fault}: {found}");
    }
    assert_eq!(list(&server, "faults").await, json!([]));
}
