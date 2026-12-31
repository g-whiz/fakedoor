//! Injected faults at Microsoft Graph, and its entries in the request log.

use std::time::{Duration, Instant};

use fakedoor_server::Config;
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::code::ADA;
use crate::graph::{app_only, assert_graph_error, call, delegated, directory, read};
use crate::support::{CLIENT, RawConnection, TENANT, TestServer, read_to_the_end};

async fn inject(server: &TestServer, matched: Value, outcome: Value) {
    let fault = json!({"match": matched, "outcome": outcome});
    let answer = server.client.change(Method::POST, "/faults", &fault).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
}

async fn last_entry(server: &TestServer) -> Value {
    let log = server.client.read("/requests").await;
    let entries = log["value"].as_array().expect("there is a log");
    entries.last().expect("there is an entry").clone()
}

#[tokio::test]
async fn status_gives_the_usual_error_or_the_one_of_the_fault() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let missing = "Resource '00000000-0000-0000-0000-000000000000' does not exist or one of its queried reference-property objects are not present.";
    let expired =
        "The specified page token value has expired and can no longer be included in your request.";
    for (outcome, code, message) in [
        (
            json!({"status": 401}),
            "InvalidAuthenticationToken",
            "Lifetime validation failed, the token is expired.",
        ),
        (
            json!({"status": 403}),
            "Authorization_RequestDenied",
            "Insufficient privileges to complete the operation.",
        ),
        (json!({"status": 404}), "Request_ResourceNotFound", missing),
        (
            json!({"status": 429}),
            "TooManyRequests",
            "Please retry again later.",
        ),
        (
            json!({"status": 400, "code": "Directory_ExpiredPageToken"}),
            "Directory_ExpiredPageToken",
            expired,
        ),
        (
            json!({"status": 503, "code": "serviceNotAvailable", "message": "Later."}),
            "serviceNotAvailable",
            "Later.",
        ),
        (
            json!({"status": 500, "code": "generalException"}),
            "generalException",
            "fakedoor: injected outcome.",
        ),
    ] {
        inject(&server, json!({"endpoint": "graph"}), outcome.clone()).await;
        let answer = read(&server, "/me", &token).await;
        let status = outcome["status"]
            .as_u64()
            .and_then(|status| u16::try_from(status).ok());
        assert_graph_error(&answer, status.expect("a status"), code, message);
        let wait = (status == Some(429)).then_some("1");
        assert_eq!(answer.header("retry-after"), wait, "{code}");
        let next = read(&server, "/me", &token).await;
        assert_eq!(next.status, StatusCode::OK, "{code}");
    }
}

#[tokio::test]
async fn fault_matches_only_the_calls_that_it_describes() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let user = format!("/users/{ADA}");
    inject(&server, json!({}), json!({"status": 500})).await;
    assert_eq!(read(&server, "/me", &token).await.status, StatusCode::OK);
    for matched in [
        json!({"endpoint": "graph", "path": "/users/{id}"}),
        json!({"endpoint": "graph", "path": "/users/{id}", "method": "GET", "userId": ADA, "appId": CLIENT}),
    ] {
        inject(&server, matched, json!({"status": 429, "retryAfter": 7})).await;
        assert_eq!(read(&server, "/me", &token).await.status, StatusCode::OK);
        let answer = read(&server, &user, &token).await;
        assert_eq!(answer.header("retry-after"), Some("7"));
    }
    inject(
        &server,
        json!({"endpoint": "graph", "method": "POST"}),
        json!({"status": 429}),
    )
    .await;
    assert_eq!(read(&server, &user, &token).await.status, StatusCode::OK);
}

#[tokio::test]
async fn fault_that_graph_can_never_meet_is_refused() {
    let server = TestServer::seeded(&directory()).await;
    let graph = |name: &str, value: &str| json!({"endpoint": "graph", name: value});
    let failure = json!({"status": 429});
    let path = format!("/tenants/{TENANT}/faults");
    for (matched, outcome, field) in [
        (
            graph("resource", "api://orders"),
            failure.clone(),
            "match.resource",
        ),
        (
            graph("grantType", "password"),
            failure.clone(),
            "match.grantType",
        ),
        (graph("method", "get"), failure.clone(), "match.method"),
        (graph("path", "users"), failure.clone(), "match.path"),
        (graph("path", "/v1.0/me"), failure.clone(), "match.path"),
        (graph("path", "/users/{ID}"), failure.clone(), "match.path"),
        (graph("path", "/me/$count"), failure.clone(), "match.path"),
        (json!({"method": "GET"}), failure.clone(), "match.method"),
        (
            json!({"endpoint": "token", "path": "/users"}),
            failure,
            "match.path",
        ),
        (
            json!({"endpoint": "graph"}),
            json!({"aadsts": 53003}),
            "outcome.aadsts",
        ),
        (
            json!({"endpoint": "graph"}),
            json!({"status": 500}),
            "outcome.code",
        ),
        (
            json!({"endpoint": "graph"}),
            json!({"status": 500, "code": ""}),
            "outcome.code",
        ),
        (
            json!({"endpoint": "graph"}),
            json!({"status": 429, "message": "x".repeat(8193)}),
            "outcome.message",
        ),
        (
            json!({"endpoint": "token"}),
            json!({"status": 500, "code": "x"}),
            "outcome",
        ),
    ] {
        let fault = json!({"match": matched, "outcome": outcome});
        let answer = server.client.control(Method::POST, &path, &fault).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{fault}");
        assert!(
            answer.text.contains(&format!("{field}: ")),
            "{}",
            answer.text
        );
    }
}

#[tokio::test]
async fn item_of_a_batch_meets_an_error_and_the_batch_itself_waits() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    let item = |id: &str| json!({"id": id, "method": "GET", "url": "/me"});
    let batch = json!({"requests": [item("a"), item("b")]}).to_string();
    let send = async || {
        server
            .client
            .send(Method::POST, "/v1.0/$batch", &headers, &batch)
            .await
    };
    let statuses = |body: &Value| {
        let status = |index: usize| body["responses"][index]["status"].as_u64();
        (status(0), status(1))
    };
    inject(
        &server,
        json!({"endpoint": "graph"}),
        json!({"status": 429}),
    )
    .await;
    let body = send().await.json();
    assert_eq!(statuses(&body), (Some(429), Some(200)));
    assert_eq!(body["responses"][0]["headers"]["Retry-After"], "1");

    inject(&server, json!({"endpoint": "graph"}), json!({"delayMs": 1})).await;
    assert_eq!(statuses(&send().await.json()), (Some(200), Some(200)));
    let entry = last_entry(&server).await;
    assert_eq!(entry["operation"], "POST /$batch");
    assert!(entry["fault"].is_string(), "{entry}");

    inject(
        &server,
        json!({"endpoint": "graph", "path": "/$batch"}),
        json!({"status": 429}),
    )
    .await;
    assert_eq!(send().await.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_connection_ends_a_request_or_a_batch_and_no_item() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let lost = |method: &str, path: &str, body: &str| {
        let request = format!(
            "{method} /v1.0{path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        read_to_the_end(server.client.send_raw(request.as_bytes()))
    };
    let drop_one = json!({"dropConnection": true});
    let batch = r#"{"requests":[{"id":"a","method":"GET","url":"/me"}]}"#;
    for (method, path, body, operation) in [
        ("GET", "/me", "", "GET /me"),
        ("POST", "/$batch", batch, "POST /$batch"),
    ] {
        inject(&server, json!({"endpoint": "graph"}), drop_one.clone()).await;
        assert_eq!(lost(method, path, body), "", "{operation}");
        let entry = last_entry(&server).await;
        assert_eq!(entry["operation"], operation);
        assert_eq!(entry.get("status"), None);
        assert!(entry["fault"].is_string(), "{entry}");
    }
    let log = server.client.read("/requests").await;
    let entries = log["value"].as_array().expect("there is a log");
    assert!(entries.iter().all(|entry| entry.get("batch").is_none()));
}

#[tokio::test]
async fn request_that_is_refused_or_asks_for_permission_uses_up_no_fault() {
    let config = Config::default()
        .with_seed(directory().to_string().into_bytes())
        .with_graph_body_bytes(10);
    let server = TestServer::start(config).await;
    let token = delegated(&server, "User.Read").await;
    let failure = json!({"status": 429});
    inject(&server, json!({"endpoint": "graph"}), failure).await;
    let mut forged = token.clone();
    forged.push('A');
    let long = format!("/me?{}", "a".repeat(9000));
    let headers = |token: &str| {
        let token = format!("Bearer {token}");
        [
            ("authorization", token),
            ("content-type", "application/json".to_owned()),
        ]
    };
    let batch = async |token: &str| {
        let headers = headers(token);
        let headers = headers
            .each_ref()
            .map(|(name, value)| (*name, value.as_str()));
        let body = r#"{"requests":[]}"#;
        let answer = server
            .client
            .send(Method::POST, "/v1.0/$batch", &headers, body);
        answer.await.status.as_u16()
    };
    assert_eq!(read(&server, "/me", &forged).await.status, 401);
    assert_eq!(read(&server, &long, &forged).await.status, 401);
    assert_eq!(batch(&forged).await, 401);
    assert_eq!(read(&server, &long, &token).await.status, 414);
    assert_eq!(batch(&token).await, 413);
    let asks = [
        ("Origin", "https://app.example"),
        ("Access-Control-Request-Method", "GET"),
    ];
    let preflight = call(&server, Method::OPTIONS, "/me", &token, &asks).await;
    assert_eq!(preflight.status, StatusCode::OK);
    assert_eq!(read(&server, "/me", &token).await.status, 429);
}

#[tokio::test]
async fn delay_of_a_fault_holds_up_a_request_and_a_batch() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    let batch = r#"{"requests":[{"id":"a","method":"GET","url":"/me"}]}"#;
    let delay = Duration::from_millis(300);
    for (method, path, body) in [
        (Method::GET, "/v1.0/me", ""),
        (Method::POST, "/v1.0/$batch", batch),
    ] {
        inject(
            &server,
            json!({"endpoint": "graph"}),
            json!({"delayMs": 300}),
        )
        .await;
        let start = Instant::now();
        let answer = server.client.send(method, path, &headers, body).await;
        assert!(start.elapsed() >= delay, "{path}");
        assert_eq!(answer.status, StatusCode::OK, "{path}");
    }
}

/// Sends a request that waits for `delay_ms`, and returns once it waits.
async fn delayed(server: &TestServer, delay_ms: u32) -> RawConnection {
    let token = delegated(server, "User.Read").await;
    server
        .client
        .change(Method::DELETE, "/requests", &Value::Null)
        .await;
    inject(
        server,
        json!({"endpoint": "graph"}),
        json!({"delayMs": delay_ms}),
    )
    .await;
    let request =
        format!("GET /v1.0/me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\r\n");
    let connection = server.client.send_raw(request.as_bytes());
    let waits = async { while server.client.read("/faults").await["value"] != json!([]) {} };
    tokio::time::timeout(Duration::from_secs(20), waits)
        .await
        .expect("the request arrives");
    connection
}

#[tokio::test(flavor = "multi_thread")]
async fn delayed_graph_request_whose_client_gave_up_still_reaches_the_log() {
    let server = TestServer::seeded(&directory()).await;
    drop(delayed(&server, 1000).await);
    let logged = async {
        loop {
            let log = server.client.read("/requests").await;
            if log["value"] != json!([]) {
                return log;
            }
        }
    };
    let log = tokio::time::timeout(Duration::from_secs(20), logged)
        .await
        .expect("the request is logged");
    assert!(log["value"][0]["fault"].is_string(), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_the_delay_of_a_graph_request() {
    let server = TestServer::seeded(&directory()).await;
    let connection = delayed(&server, 30_000).await;
    let nothing_left = async {
        server.stop().await;
        let metrics = tokio::runtime::Handle::current().metrics();
        while metrics.num_alive_tasks() > 0 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), nothing_left)
        .await
        .expect("no task of the server waits for the delay");
    assert_eq!(read_to_the_end(connection), "");
}

#[tokio::test]
async fn unknown_method_reaches_the_log_shortened_and_names_no_operation() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let unknown = "M".repeat(5000);
    let method = Method::from_bytes(unknown.as_bytes()).expect("the method is a token");
    call(&server, method, "/me", &token, &[]).await;
    let single = last_entry(&server).await;
    let item = json!({"id": "a", "method": unknown, "url": "/me"});
    let batch = json!({"requests": [item]}).to_string();
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    let path = "/v1.0/$batch";
    server
        .client
        .send(Method::POST, path, &headers, &batch)
        .await;
    let log = server.client.read("/requests").await;
    let entries = log["value"].as_array().expect("there is a log");
    let of_item = entries.iter().find(|entry| entry["batch"].is_string());
    for entry in [&single, of_item.expect("the item has an entry")] {
        assert_eq!(entry["status"], 405);
        assert_eq!(entry.get("operation"), None);
        let method = entry["method"].as_str().expect("there is a method");
        assert!(method.len() < 300, "{method}");
    }
}

#[tokio::test]
async fn log_names_the_operation_and_the_permissions_and_no_value() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let path = format!("/users/{ADA}?$select=id&hunter2");
    read(&server, &path, &token).await;
    let entry = last_entry(&server).await;
    assert_eq!(entry["operation"], "GET /users/{id}");
    assert_eq!(entry["graphErrorCode"], "Request_BadRequest");
    assert_eq!(entry["roles"], json!(["User.Read.All"]));
    assert_eq!(entry["clientId"], CLIENT);
    assert_eq!(entry["parameters"], json!(["$select"]));
    assert_eq!(entry["invalidParameters"], 1);
    assert_eq!(entry["status"], 400);

    let user = delegated(&server, "User.Read.All").await;
    read(&server, "/users?$count=true", &user).await;
    let entry = last_entry(&server).await;
    assert_eq!(entry["scopes"], json!(["User.Read.All"]));
    assert_eq!(entry["notes"], json!(["countIgnored"]));
    assert_eq!(entry.get("roles"), None);
    assert_eq!(entry.get("graphErrorCode"), None);

    let log = server.client.read("/requests").await.to_string();
    assert!(!log.contains("hunter2"));
    read(&server, "/me?hunter2", "hunter2").await;
    let process_log = server.stop().await;
    assert_eq!(process_log.lines().count(), 1, "{process_log}");
    assert!(process_log.contains("InvalidAuthenticationToken"));
    assert!(!process_log.contains("hunter2"));
}
