use std::time::{Duration, Instant};

use hyper::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::browser::{Browser, code, parameter};
use crate::support::{
    API, Answer, CLIENT, FORM, REDIRECT, SECRET, TENANT, TestServer, encode_form, read_to_the_end,
    seed,
};
use crate::token::grant;

const ADA: &str = "a0000000-0000-4000-8000-000000000001";
const BEN: &str = "a0000000-0000-4000-8000-000000000002";
const OTHER: &str = "22222222-2222-4222-8222-222222222222";

/// The seed with object IDs for the users.
fn seed_with_ids() -> Value {
    let mut seed = seed();
    seed["tenants"][0]["users"][0]["id"] = json!(ADA);
    seed["tenants"][0]["users"][1]["id"] = json!(BEN);
    seed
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
        let answer = server.client.token(TENANT, &grant("api://orders")).await;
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
            server.client.token(TENANT, &grant("api://orders")).await,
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
        let answer = server.client.token(TENANT, &grant("api://orders")).await;
        assert_eq!(answer.status.as_u16(), status);
    }
}

/// The answer to the next token request, without the parts that differ each
/// time.
async fn injected(server: &TestServer, outcome: Value) -> (Answer, String) {
    inject(server, &json!({"outcome": outcome})).await;
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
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
            json!({"aadsts": 50105, "message": "A."}),
            400,
            format!(
                r#"{{"error":"interaction_required","error_description":"AADSTS50105: A. {ids}","error_codes":[50105],{fields}}}"#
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
    let sent = |claims: &Value| format!("{}&claims={claims}", grant("api://orders"));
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
            json!({"id_token": {"acr": null}, "access_token": {"XMS_CC": capability}}),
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
    let body = grant("api://orders");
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
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(start.elapsed() >= Duration::from_millis(300));
}

async fn wait_until_no_fault_is_left(server: &TestServer) {
    let applied = async { while list(server, "faults").await != json!([]) {} };
    tokio::time::timeout(Duration::from_secs(20), applied)
        .await
        .expect("the requests arrive");
}

#[tokio::test]
async fn delayed_requests_hold_up_no_other() {
    let server = TestServer::seeded(&seed()).await;
    let faults = json!({"count": 50, "outcome": {"delayMs": 30_000}});
    inject(&server, &faults).await;
    let mut delayed = JoinSet::new();
    for _ in 0..50 {
        let client = server.client.clone();
        delayed.spawn(async move { client.token(TENANT, &grant("api://orders")).await.status });
    }
    wait_until_no_fault_is_left(&server).await;
    let other = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(other.status, StatusCode::OK);
    assert!(delayed.try_join_next().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn delayed_request_whose_client_gave_up_still_reaches_the_log() {
    let server = TestServer::seeded(&seed()).await;
    let fault = inject(&server, &json!({"outcome": {"delayMs": 2_000}})).await;
    let connection = server.client.send_raw(raw_request().as_bytes());
    wait_until_no_fault_is_left(&server).await;
    drop(connection);
    let early = list(&server, "requests").await;
    assert_eq!(early, json!([]), "the client got its answer");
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
        requests.spawn(async move { client.token(TENANT, &grant("api://orders")).await.status });
    }
    let statuses = requests.join_all().await;
    let failed = statuses
        .iter()
        .filter(|status| **status == StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(failed.count(), 20);
}

#[tokio::test]
async fn fault_for_a_user_applies_once_that_user_signs_in() {
    let server = TestServer::seeded(&seed_with_ids()).await;
    let fault = json!({"match": {"endpoint": "authorize", "userId": BEN, "appId": CLIENT},
        "outcome": {"aadsts": 53003}});
    inject(&server, &fault).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let ada = browser.submit(&login, Some("Ada"), "sign-in").await;
    assert!(ada.text.contains("id=\"accept\""), "{}", ada.text);
    let ben = browser.submit(&login, Some("Ben"), "sign-in").await;
    assert_eq!(parameter(&ben, "error").as_deref(), Some("invalid_grant"));
    let description = parameter(&ben, "error_description").expect("there is a text");
    assert!(description.starts_with("AADSTS53003: "), "{description}");
    assert_eq!(parameter(&ben, "state").as_deref(), Some("a state"));
    assert_eq!(ben.header("set-cookie"), None);
    assert_eq!(list(&server, "faults").await, json!([]));
}

#[tokio::test]
async fn injected_error_goes_to_no_address_that_is_not_registered() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let error = json!({"match": {"endpoint": "authorize"}, "outcome": {"aadsts": 53003}});
    inject(&server, &error).await;
    let evil = [("redirect_uri", "https://evil.example/")];
    let answer = browser.open(&evil).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("location"), None);
    assert!(answer.text.contains("AADSTS53003: "), "{}", answer.text);

    let status = json!({"match": {"endpoint": "authorize"}, "outcome": {"status": 503}});
    inject(&server, &status).await;
    let answer = browser.open(&[]).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.header("location"), None);
    assert!(answer.text.contains("Injected outcome."), "{}", answer.text);
}

#[tokio::test]
async fn claims_challenge_at_the_token_endpoint_is_met_by_a_new_sign_in() {
    let server = TestServer::seeded(&seed_with_ids()).await;
    let challenge = r#"{"access_token":{"capolids":{"essential":true,"values":["x"]}}}"#;
    let fault = json!({"match": {"endpoint": "token", "userId": ADA, "resource": "api://orders"},
        "outcome": {"aadsts": 50076, "claims": challenge}});
    let id = inject(&server, &fault).await["id"].clone();
    let mut browser = Browser::new(&server);
    let mut redeem = async |changes: &[(&str, &str)]| {
        let code = code(&browser.sign_in(changes, "Ada").await);
        let body = encode_form(&[
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT),
            ("client_secret", SECRET),
            ("code", &code),
            ("redirect_uri", REDIRECT),
        ]);
        server.client.token(TENANT, &body).await
    };
    let refused = redeem(&[]).await;
    assert_eq!(refused.json()["error_codes"], json!([50076]));
    assert_eq!(refused.json()["claims"], challenge);
    assert_eq!(refused.json()["suberror"], "basic_action");
    let changes = [("claims", challenge), ("prompt", "login")];
    let answer = redeem(&changes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let log = list(&server, "requests").await;
    let applied = log.as_array().expect("a list").iter();
    let applied = applied.filter(|entry| entry["fault"] == id).count();
    assert_eq!(applied, 1);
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
            json!({"outcome": {"aadsts": 50076, "message": "x".repeat(8193)}}),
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
            json!({"outcome": {"aadsts": 50076, "claims": format!("{{}}{}", " ".repeat(8191))}}),
            "outcome.claims: expected a text of 1 to 8192 bytes",
        ),
        (
            json!({"count": 0, "outcome": {"status": 500}}),
            "count: expected at least 1",
        ),
        (
            json!({"match": {"resource": ""}, "outcome": {"status": 500}}),
            "match.resource: expected a text of 1 to 8192 bytes",
        ),
        (
            json!({"match": {"endpoint": "authorize"}, "outcome": {"aadsts": 50076, "status": 400}}),
            "outcome.status: expected none",
        ),
        (
            json!({"match": {"endpoint": "authorize"}, "outcome": {"aadsts": 50076, "claims": "{}"}}),
            "outcome.claims: expected none",
        ),
        (
            json!({"match": {"endpoint": "logout"}, "outcome": {"aadsts": 50076, "status": 400}}),
            "outcome.status: expected none",
        ),
        (
            json!({"match": {"endpoint": "logout", "appId": CLIENT}, "outcome": {"status": 500}}),
            "match.appId: expected none",
        ),
        (
            json!({"match": {"endpoint": "logout", "resource": API}, "outcome": {"status": 500}}),
            "match.resource: expected none",
        ),
        (
            json!({"match": {"endpoint": "logout", "grantType": "x"}, "outcome": {"status": 500}}),
            "match.grantType: expected none",
        ),
        (
            json!({"match": {"endpoint": "userinfo"}, "outcome": {"aadsts": 50076}}),
            "outcome.aadsts: expected none",
        ),
        (
            json!({"match": {"endpoint": "devicecode"}, "outcome": {"status": 500}}),
            "match.endpoint: expected one of `discovery`, `keys`, `token`, `authorize`, `userinfo`, `logout`",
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

#[tokio::test]
async fn fault_for_a_user_ignores_a_session_that_the_request_does_not_accept() {
    let server = TestServer::seeded(&seed_with_ids()).await;
    let mut browser = Browser::new(&server);
    code(&browser.sign_in(&[], "Ada").await);
    let fault = |user| json!({"match": {"endpoint": "authorize", "userId": user}, "outcome": {"aadsts": 53003}});
    inject(&server, &fault(ADA)).await;
    for change in [
        ("prompt", "login"),
        ("login_hint", "ben@alpha.test"),
        ("max_age", "0"),
    ] {
        let page = browser.open(&[change]).await;
        assert!(page.text.contains("id=\"sign-in\""), "{change:?}");
    }
    let client = format!("/applications/{CLIENT}");
    let approve = json!({"autoApproveUser": BEN});
    server.client.change(Method::PATCH, &client, &approve).await;
    inject(&server, &fault(BEN)).await;
    let ben = browser.open(&[("prompt", "login")]).await;
    let text = parameter(&ben, "error_description").expect("there is a text");
    assert!(text.starts_with("AADSTS53003: "), "{text}");
    assert_eq!(list(&server, "faults").await[0]["match"]["userId"], ADA);

    clear(&server).await;
    let nobody = json!({"autoApproveUser": null});
    server.client.change(Method::PATCH, &client, &nobody).await;
    let login = browser.open(&[("prompt", "login")]).await;
    let consents = [("prompt", "consent")];
    let of_ada = browser.open(&consents).await;
    browser.submit(&login, Some("Ben"), "sign-in").await;
    let of_ben = browser.open(&consents).await;
    inject(&server, &fault(BEN)).await;
    let page = browser.submit(&of_ada, None, "accept").await;
    assert!(page.text.contains("id=\"sign-in\""), "{}", page.text);
    let ben = browser.submit(&of_ben, None, "accept").await;
    let text = parameter(&ben, "error_description").expect("there is a text");
    assert!(text.starts_with("AADSTS53003: "), "{text}");
}

#[tokio::test]
async fn scope_of_only_spaces_counts_as_no_scope_for_a_fault() {
    let server = TestServer::seeded(&seed()).await;
    let graph = "https://graph.microsoft.com";
    let fault = json!({"match": {"endpoint": "authorize", "resource": graph},
        "outcome": {"status": 503}});
    inject(&server, &fault).await;
    let mut browser = Browser::new(&server);
    for scope in ["", "  "] {
        let answer = browser.open(&[("scope", scope)]).await;
        assert_ne!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{scope:?}");
    }
    let answer = browser.open(&[("scope", "openid")]).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn fault_for_an_api_applies_after_an_oidc_scope_in_its_full_form() {
    let server = TestServer::seeded(&seed()).await;
    let fault = json!({"match": {"resource": "api://orders"}, "count": 2,
        "outcome": {"status": 503}});
    inject(&server, &fault).await;
    let scope = "https://graph.microsoft.com/openid api://orders/read";
    let answer = Browser::new(&server).open(&[("scope", scope)]).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    let full = grant(API).replace("scope=", "scope=https://graph.microsoft.com/openid+");
    let answer = server.client.token(TENANT, &full).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    let answer = server.client.token(TENANT, &full).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}
