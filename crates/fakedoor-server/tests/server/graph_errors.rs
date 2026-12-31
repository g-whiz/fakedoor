//! The errors of Microsoft Graph that do not depend on a query option.

use std::io::Read;
use std::time::{Duration, Instant};

use fakedoor_server::Config;
use hyper::Method;
use serde_json::{Value, json};

use crate::code::ADA;
use crate::graph::{
    BEN, GRAPH_URI, app_only, assert_denied, assert_graph_error, call, delegated, directory, read,
};
use crate::mint::mint;
use crate::support::{TENANT, TestServer, read_to_the_end};

const INVALID: &str = "InvalidAuthenticationToken";

#[tokio::test]
async fn each_check_of_the_token_has_its_own_error() {
    let server = TestServer::seeded(&directory()).await;
    let minted = async |changes: Value| mint(&server.client, changes).await;
    let graph = |claims: Value| json!({"resource": GRAPH_URI, "claims": claims});
    let valid = minted(graph(json!({}))).await;
    let (signed, signature) = valid.rsplit_once('.').expect("the token has a signature");
    let first = if signature.starts_with('A') { "B" } else { "A" };
    let forged = format!(
        "{signed}.{first}{}",
        signature.get(1..).expect("it is long")
    );
    let not_well_formed = "IDX14100: JWT is not well formed, there are no dots (.).";
    let expired = "Lifetime validation failed, the token is expired.";
    for (token, message) in [
        (String::new(), "Access token is empty."),
        ("hunter2".to_owned(), not_well_formed),
        ("a.b.c".to_owned(), not_well_formed),
        (forged, "Signature is invalid."),
        (
            minted(json!({})).await,
            "Access token validation failure. Invalid audience.",
        ),
        (
            minted(graph(json!({"iss": "https://issuer.test/"}))).await,
            "fakedoor: the issuer of the token is not that of its tenant.",
        ),
        (
            minted(graph(json!({"tid": ADA}))).await,
            "fakedoor: the token names no tenant of the emulator.",
        ),
        (minted(graph(json!({"exp": 1_000_000_000}))).await, expired),
        (
            minted(graph(json!({"nbf": 5_000_000_000_u64}))).await,
            expired,
        ),
    ] {
        for path in ["/me", "/robots", "/$batch"] {
            let answer = read(&server, path, &token).await;
            assert_graph_error(&answer, 401, INVALID, message);
        }
    }
    let answer = server.client.get("/beta/me").await;
    assert_graph_error(&answer, 401, INVALID, "Access token is empty.");
}

#[tokio::test]
async fn signed_token_with_a_missing_or_malformed_claim_is_refused_by_the_name_of_the_claim() {
    let server = TestServer::seeded(&directory()).await;
    for (name, value) in [
        ("tid", json!(null)),
        ("tid", json!("alpha.test")),
        ("aud", json!(null)),
        ("aud", json!([GRAPH_URI])),
        ("iss", json!(null)),
        ("exp", json!(null)),
        ("exp", json!("5000000000")),
        ("nbf", json!("0")),
        ("appid", json!(null)),
        ("oid", json!("ada")),
        ("scp", json!(["User.Read"])),
        ("roles", json!("User.Read.All")),
    ] {
        let changes = json!({"resource": GRAPH_URI, "claims": {name: value}});
        let token = mint(&server.client, changes).await;
        let answer = read(&server, "/users", &token).await;
        let message = format!("fakedoor: the claim '{name}' of the token is missing or malformed.");
        assert_graph_error(&answer, 401, INVALID, &message);
        let headers = [("authorization", format!("Bearer {token}"))];
        let headers = headers
            .each_ref()
            .map(|(name, value)| (*name, value.as_str()));
        let path = "/oidc/userinfo";
        let answer = server.client.send(Method::GET, path, &headers, "").await;
        assert_eq!(answer.status.as_u16(), 401, "{name}");
    }
}

#[tokio::test]
async fn token_without_an_object_id_finds_its_user_through_the_subject() {
    let server = TestServer::seeded(&directory()).await;
    let claims = json!({"scp": "User.Read", "oid": null});
    let changes = json!({"resource": GRAPH_URI, "userId": ADA, "claims": claims});
    let token = mint(&server.client, changes).await;
    let user = read(&server, "/me", &token).await.json();
    assert_eq!(user["id"], ADA);
}

#[tokio::test]
async fn token_ends_with_its_user_and_with_the_emulated_time() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let user = format!("/users/{ADA}");
    let disabled = json!({"accountEnabled": false});
    server.client.change(Method::PATCH, &user, &disabled).await;
    let answer = read(&server, "/me", &token).await;
    let message = "fakedoor: the user of the token is deleted or disabled.";
    assert_graph_error(&answer, 401, INVALID, message);

    let roles = app_only(&server, &["User.Read.All"]).await;
    let advance = json!({"seconds": 100_000});
    server
        .client
        .change(Method::POST, "/clock/advance", &advance)
        .await;
    let answer = read(&server, "/users", &roles).await;
    let message = "Lifetime validation failed, the token is expired.";
    assert_graph_error(&answer, 401, INVALID, message);
}

#[tokio::test]
async fn each_wrong_path_or_key_has_its_own_error() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All", "Group.Read.All"]).await;
    let missing = |key: &str| {
        format!(
            "Resource '{key}' does not exist or one of its queried reference-property objects are not present."
        )
    };
    let long = "x".repeat(300);
    let shortened = format!("Invalid object identifier '{}'.", "x".repeat(256));
    for (path, status, code, message) in [
        (format!("/users/{TENANT}"), 404, "Request_ResourceNotFound", missing(TENANT)),
        ("/users/nobody@x.test".to_owned(), 404, "Request_ResourceNotFound", missing("nobody@x.test")),
        (format!("/groups/{BEN}"), 404, "Request_ResourceNotFound", missing(BEN)),
        ("/groups/staff".to_owned(), 400, "Request_BadRequest", "Invalid object identifier 'staff'.".to_owned()),
        (format!("/groups/{long}"), 400, "Request_BadRequest", shortened),
        ("/robots".to_owned(), 400, "BadRequest", "Resource not found for the segment 'robots'.".to_owned()),
        (
            "/users/$carl@alpha.test".to_owned(), 400, "Request_BadRequest",
            "fakedoor: a user principal name that starts with '$' needs the form /users('{name}').".to_owned(),
        ),
        (
            "/users/$count".to_owned(), 400, "Request_UnsupportedQuery",
            "Raw count (/$count) is not supported because the 'ConsistencyLevel:eventual' header is missing.".to_owned(),
        ),
        ("/sites/root".to_owned(), 400, "NotEmulated", "fakedoor does not emulate the path '/v1.0/sites/root'.".to_owned()),
        ("/$metadata".to_owned(), 400, "NotEmulated", "fakedoor does not emulate the path '/v1.0/$metadata'.".to_owned()),
        ("/me/$count".to_owned(), 400, "NotEmulated", "fakedoor does not emulate the operation 'GET /me/$count'.".to_owned()),
    ] {
        assert_graph_error(&read(&server, &path, &token).await, status, code, &message);
    }
    for path in [
        "/beta/users",
        "/v2/users",
        "/v1.0",
        "/v1.0/",
        "/v2",
        "/beta/",
        "/v1.0/users/%zz",
    ] {
        let authorization = format!("Bearer {token}");
        let headers = [("authorization", authorization.as_str())];
        let answer = server.client.send(Method::GET, path, &headers, "").await;
        let message = format!("fakedoor does not emulate the path '{path}'.");
        assert_graph_error(&answer, 400, "NotEmulated", &message);
    }
}

#[tokio::test]
async fn method_that_a_path_cannot_have_is_not_allowed() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let user = format!("/users/{ADA}");
    let memberships = format!("{user}/memberOf");
    let manager = format!("{user}/manager");
    for (method, path) in [
        (Method::OPTIONS, "/users"),
        (Method::DELETE, "/users"),
        (Method::POST, &user),
        (Method::PATCH, "/me/memberOf"),
        (Method::PUT, &memberships),
        (Method::DELETE, &memberships),
        (Method::POST, &manager),
        (Method::PUT, "/users/$count"),
        (Method::GET, "/$batch"),
    ] {
        let answer = call(&server, method, path, &token, &[]).await;
        let message = "Specified HTTP method is not allowed for the request target.";
        assert_graph_error(&answer, 405, "Request_BadRequest", message);
    }
    let reference = format!("{manager}/$ref");
    let answer = call(&server, Method::PUT, &reference, &token, &[]).await;
    let message = "fakedoor does not emulate the operation 'PUT /users/{id}/manager/$ref'.";
    assert_graph_error(&answer, 400, "NotEmulated", message);
}

#[tokio::test]
async fn ampersand_in_a_search_is_refused_and_the_old_search_is_not_emulated() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let path = "/users?$search=%22displayName:a%26b%22";
    let eventual = ("ConsistencyLevel", "eventual");
    let answer = call(&server, Method::GET, path, &token, &[eventual]).await;
    let message = "Unrecognized query argument specified: ''.";
    assert_graph_error(&answer, 400, "Request_BadRequest", message);
    let headers = [
        eventual,
        ("Prefer", "odata.maxpagesize=5"),
        ("Prefer", "legacySearch"),
    ];
    let path = "/users?$search=%22displayName:ada%22";
    let other = app_only(&server, &["Group.Read.All"]).await;
    let answer = call(&server, Method::GET, path, &other, &headers).await;
    assert_denied(&answer);
    let memberships = "/me/memberOf?$search=%22displayName:a%22";
    let answer = call(&server, Method::GET, memberships, &token, &headers).await;
    let message = "fakedoor: '/me' needs a token with a user.";
    assert_graph_error(&answer, 400, "BadRequest", message);
    let answer = call(&server, Method::GET, path, &token, &headers).await;
    let message = "fakedoor does not emulate '$search' with the header 'Prefer: legacySearch'.";
    assert_graph_error(&answer, 400, "NotEmulated", message);
}

#[tokio::test]
async fn limit_of_the_emulator_has_an_error_in_the_format_of_graph() {
    let config = Config::default()
        .with_seed(directory().to_string().into_bytes())
        .with_graph_body_bytes(10);
    let server = TestServer::start(config).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    let batch = "{\"requests\": []}";
    let answer = server
        .client
        .send(Method::POST, "/v1.0/$batch", &headers, batch)
        .await;
    let message = "fakedoor: the body is larger than the limit of the emulator.";
    assert_graph_error(&answer, 413, "EmulatorLimit", message);

    let path = format!("/users?$filter={}", "a".repeat(9000));
    let answer = read(&server, &path, &token).await;
    let message = "fakedoor: the path and the query are longer than the limit of the emulator.";
    assert_graph_error(&answer, 414, "EmulatorLimit", message);
}

#[tokio::test]
async fn answer_takes_memory_until_it_is_sent_and_is_refused_without_any() {
    let mut seed = directory();
    let users: Vec<_> = (0..300)
        .map(|number| json!({"userPrincipalName": format!("user{number}@alpha.test"), "displayName": "x".repeat(200)}))
        .collect();
    seed["tenants"][0]["users"] = json!(users);
    seed["tenants"][0]["groups"] = json!([]);
    let large = "/users?$top=300";
    let start = async |bytes: usize| {
        let config = Config::default()
            .with_seed(seed.to_string().into_bytes())
            .with_graph_answer_bytes(bytes);
        let server = TestServer::start(config).await;
        let token = app_only(&server, &["User.Read.All"]).await;
        (server, token)
    };
    let message =
        "fakedoor: the answer is larger than all memory that the emulator has for answers.";
    let (server, token) = start(0).await;
    let answer = read(&server, large, &token).await;
    assert_graph_error(&answer, 503, "EmulatorLimit", message);
    assert_eq!(read(&server, "/users?$top=9", &token).await.status, 200);

    let (server, token) = start(1 << 20).await;
    let length = read(&server, large, &token).await.text.len();
    let (server, token) = start(3 * length).await;
    for _ in 0..4 {
        assert_eq!(read(&server, large, &token).await.status, 200);
    }
    let item = |id: &str| json!({"id": id, "method": "GET", "url": large});
    let batch = json!({"requests": [item("a"), item("b")]}).to_string();
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    let answer = server
        .client
        .send(Method::POST, "/v1.0/$batch", &headers, &batch)
        .await
        .json();
    assert_eq!(answer["responses"][0]["status"], 200);
    assert_eq!(answer["responses"][1]["status"], 503);
    let error = &answer["responses"][1]["body"]["error"];
    assert_eq!(error["message"], message);
}

#[tokio::test(flavor = "multi_thread")]
async fn answer_that_the_client_has_not_read_keeps_its_memory() {
    let mut seed = directory();
    let name = "x".repeat(1_500_000);
    seed["tenants"][0]["users"][0]["displayName"] = json!(name);
    let config = Config::default()
        .with_seed(seed.to_string().into_bytes())
        .with_graph_answer_bytes(26_000_000);
    let server = TestServer::start(config).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let url = format!("/users/{ADA}?$select=displayName");
    let item = |id: u8| json!({"id": id.to_string(), "method": "GET", "url": url});
    let batch = json!({"requests": (0..8).map(item).collect::<Vec<_>>()}).to_string();
    let request = format!(
        "POST /v1.0/$batch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{batch}",
        batch.len()
    );
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    let last = async || {
        let answer = server
            .client
            .send(Method::POST, "/v1.0/$batch", &headers, &batch);
        answer.await.json()["responses"][7].take()
    };
    let mut connection = server.client.send_raw(request.as_bytes());
    let mut start = [0; 12];
    connection
        .read_exact(&mut start)
        .expect("the answer starts");
    assert_eq!(&start, b"HTTP/1.1 200");
    let message = "fakedoor: other answers take all memory that the emulator has for them.";
    assert_eq!(last().await["body"]["error"]["message"], message);
    drop(connection);
    let free = async { while last().await["status"] != 200 {} };
    tokio::time::timeout(Duration::from_secs(30), free)
        .await
        .expect("the memory is free again");
}

/// A request with the first chunk of a body whose length it does not announce.
fn chunked(path: &str, token: &str, chunk: &str) -> Vec<u8> {
    let length = chunk.len();
    format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{length:x}\r\n{chunk}\r\n"
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn body_that_arrives_too_slowly_has_an_error_in_the_format_of_graph() {
    let config = Config::default()
        .with_seed(directory().to_string().into_bytes())
        .with_body_timeout(Duration::from_millis(100));
    let server = TestServer::start(config).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let late = chunked("/v1.0/$batch", &token, "ab");
    let answer = read_to_the_end(server.client.send_raw(&late));
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
    let error = r#""code":"EmulatorLimit","message":"fakedoor: the body took too long to arrive.""#;
    assert!(answer.contains(error), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_that_breaks_off_has_an_error_in_the_format_of_graph() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let mut broken = chunked("/v1.0/$batch", &token, "ab");
    broken.extend(b"x\r\n");
    let answer = read_to_the_end(server.client.send_raw(&broken));
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    let error = r#""code":"EmulatorLimit","message":"fakedoor: the body has to arrive complete.""#;
    assert!(answer.contains(error), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_that_finds_no_memory_has_an_error_in_the_format_of_graph() {
    let config = Config::default()
        .with_seed(directory().to_string().into_bytes())
        .with_idle_timeout(Duration::from_secs(1));
    let server = TestServer::start(config).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let mut large = chunked("/v1.0/$batch", &token, &"a".repeat(100_000));
    large.extend(b"0\r\n\r\n");
    let unfinished = chunked("/_fakedoor/v1/tenants", "", &"a".repeat(3_000_000));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut connections = Vec::new();
    let refused = loop {
        let answer = read_to_the_end(server.client.send_raw(&large));
        if answer.starts_with("HTTP/1.1 503 ") {
            break answer;
        }
        assert!(Instant::now() < deadline, "{answer}");
        connections.extend((0..16).map(|_| server.client.send_raw(&unfinished)));
    };
    assert!(refused.contains(r#""code":"EmulatorLimit""#), "{refused}");
}
