//! Batches of requests to Microsoft Graph.

use hyper::Method;
use serde_json::{Value, json};

use crate::code::ADA;
use crate::graph::{BEN, app_only, assert_graph_error, delegated, directory, read};
use crate::support::{Answer, TestServer};

async fn send(server: &TestServer, token: &str, body: &str) -> Answer {
    let authorization = format!("Bearer {token}");
    let headers = [
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    server
        .client
        .send(Method::POST, "/v1.0/$batch", &headers, body)
        .await
}

fn get(id: &str, url: &str) -> Value {
    json!({"id": id, "method": "GET", "url": url})
}

fn after(id: &str, needed: &[&str]) -> Value {
    json!({"id": id, "method": "GET", "url": "/me", "dependsOn": needed})
}

fn statuses(answer: &Answer) -> Vec<(String, u64)> {
    let body = answer.json();
    let responses = body["responses"].as_array().expect("there are responses");
    let status = |item: &Value| {
        let id = item["id"].as_str().expect("there is an ID").to_owned();
        (id, item["status"].as_u64().expect("there is a status"))
    };
    responses.iter().map(status).collect()
}

#[tokio::test]
async fn each_item_has_an_answer_of_its_own_in_the_order_of_the_batch() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read User.Read.All").await;
    let mut search = get("search", "users?$search=\"displayName:ada\"&$select=id");
    search["headers"] = json!({"consistencylevel": "eventual"});
    let mut own_token = get("token", "/me");
    own_token["headers"] = json!({"Authorization": "Bearer hunter2"});
    let nested = json!({"id": "nested", "method": "POST", "url": "/$batch",
        "headers": {"Content-Type": "application/json"}, "body": {"requests": []}});
    let batch = json!({"requests": [
        search,
        get("plain", "/users?$search=\"displayName:ada\""),
        get("denied", "/groups"),
        own_token,
        nested,
        get("count", "/users/$count"),
    ]});
    let answer = send(&server, &token, &batch.to_string()).await;
    let expected = [
        ("search", 200),
        ("plain", 400),
        ("denied", 403),
        ("token", 400),
        ("nested", 400),
        ("count", 400),
    ]
    .map(|(id, status)| (id.to_owned(), status));
    assert_eq!(statuses(&answer), expected);
    let body = answer.json();
    let first = &body["responses"][0];
    assert_eq!(first["body"]["value"], json!([{"id": ADA}]));
    assert_eq!(first["headers"]["OData-Version"], "4.0");
    for (index, code) in [
        (1, "Request_UnsupportedQuery"),
        (2, "Authorization_RequestDenied"),
        (3, "NotEmulated"),
        (4, "NotEmulated"),
        (5, "NotEmulated"),
    ] {
        assert_eq!(
            body["responses"][index]["body"]["error"]["code"], code,
            "{index}"
        );
    }

    let log = server.client.read("/requests").await;
    let entries = log["value"].as_array().expect("there is a log");
    let [items @ .., whole] = entries.as_slice() else {
        panic!("the log is empty");
    };
    assert_eq!(whole["operation"], "POST /$batch");
    assert_eq!(whole.get("batch"), None);
    assert_eq!(items.len(), 6);
    let batch = answer.header("request-id");
    assert!(items.iter().all(|item| item["batch"].as_str() == batch));
    assert!(!log.to_string().contains("hunter2"));
}

#[tokio::test]
async fn item_runs_only_if_the_one_before_it_succeeded() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let series = json!({"requests": [get("a", "/me"), after("B", &["A"]), after("c", &["b"])]});
    let answer = send(&server, &token, &series.to_string()).await;
    assert!(
        statuses(&answer).iter().all(|(_, status)| *status == 200),
        "{}",
        answer.text
    );

    let failing =
        json!({"requests": [get("a", "/robots"), after("b", &["a"]), after("c", &["b"])]});
    let answer = send(&server, &token, &failing.to_string()).await;
    let found: Vec<_> = statuses(&answer)
        .into_iter()
        .map(|(_, status)| status)
        .collect();
    assert_eq!(found, [400, 424, 424]);
    let error = &answer.json()["responses"][1]["body"]["error"];
    assert_eq!(error["code"], "FailedDependency");

    for (first, expected) in [
        ("/me", [200, 200, 200, 200]),
        ("/robots", [400, 424, 200, 424]),
    ] {
        let shared = json!({"requests": [get("a", first), after("b", &["a"]), get("c", "/me"), after("d", &["a"])]});
        let answer = send(&server, &token, &shared.to_string()).await;
        let found = statuses(&answer).into_iter().map(|(_, status)| status);
        assert!(found.eq(expected), "{}", answer.text);
    }
}

#[tokio::test]
async fn batch_has_at_most_20_items_whose_urls_have_at_most_8_kib() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let url = |length: usize| format!("{:?<length$}", "/me");
    let mut items: Vec<_> = (0..18).map(|id| get(&id.to_string(), "/me")).collect();
    items.push(get("longest", &url(8192)));
    items.push(get("too long", &url(8193)));
    let answer = send(&server, &token, &json!({"requests": items}).to_string()).await;
    let found = statuses(&answer);
    assert_eq!(found.len(), 20);
    let last = |id: &str, status: u64| (id.to_owned(), status);
    assert_eq!(
        found.get(18..),
        Some([last("longest", 400), last("too long", 414)].as_slice())
    );
    let body = answer.json();
    let error = &body["responses"][19]["body"]["error"];
    assert_eq!(error["code"], "EmulatorLimit");
}

#[tokio::test]
async fn next_link_of_an_item_is_an_address_that_a_client_can_send() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let url = "/users?$filter=jobTitle eq 'Engineer'&$select=id&$top=1";
    let batch = json!({"requests": [get("a", url)]}).to_string();
    let answer = send(&server, &token, &batch).await.json();
    let list = &answer["responses"][0]["body"];
    assert_eq!(list["value"], json!([{"id": ADA}]));
    let link = list["@odata.nextLink"].as_str().expect("there is a link");
    let start = format!(
        "{}/v1.0/users?$filter=jobTitle%20eq%20'Engineer'&$select=id&$top=1&$skiptoken=",
        server.base
    );
    assert!(link.starts_with(&start), "{link}");
    let path = link.split_once("/v1.0").expect("the link has a version").1;
    let next = read(&server, path, &token).await.json();
    assert_eq!(next["value"], json!([{"id": BEN}]));
}

#[tokio::test]
async fn query_option_of_a_batch_is_not_emulated() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let authorization = format!("Bearer {token}");
    let headers = [("authorization", authorization.as_str())];
    let path = "/v1.0/$batch?$select=id";
    let answer = server.client.send(Method::POST, path, &headers, "").await;
    let message = "fakedoor does not emulate a query option of a batch.";
    assert_graph_error(&answer, 400, "NotEmulated", message);
}

fn requests(requests: &Value) -> String {
    json!({"requests": requests}).to_string()
}

#[tokio::test]
async fn wrong_or_unknown_member_of_a_batch_is_named() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &[]).await;
    let no_list = "fakedoor: 'requests' has to be a list of at least one object.";
    let with = |name: &str, value: Value| {
        let mut item = get("b", "/me");
        item[name] = value;
        requests(&json!([get("a", "/me"), item]))
    };
    for (body, message) in [
        ("[]".to_owned(), "fakedoor: a batch has to be an object."),
        ("{}".to_owned(), no_list),
        (requests(&json!([])), no_list),
        (
            requests(&json!([1])),
            "fakedoor: 'requests[0]' has to be an object.",
        ),
        (
            with("id", json!(1)),
            "fakedoor: 'requests[1].id' has to be a text.",
        ),
        (
            with("method", json!(null)),
            "fakedoor: 'requests[1].method' has to be a text.",
        ),
        (
            with("url", json!([])),
            "fakedoor: 'requests[1].url' has to be a text.",
        ),
        (
            with("headers", json!("a")),
            "fakedoor: 'requests[1].headers' has to be an object.",
        ),
        (
            with("headers", json!({"Prefer": 1})),
            "fakedoor: each header of an item of a batch is a text.",
        ),
        (
            with("dependsOn", json!("a")),
            "fakedoor: 'requests[1].dependsOn' has to be a list of texts.",
        ),
        (
            with("id", json!("i".repeat(257))),
            "fakedoor: 'requests[1].id' has at most 256 bytes.",
        ),
    ] {
        let answer = send(&server, &token, &body).await;
        assert_graph_error(&answer, 400, "BadRequest", message);
    }
    for (body, message) in [
        (
            with("atomicityGroup", json!("hunter2")),
            "fakedoor does not emulate the member of 'requests[1]' with the name 'atomicityGroup'.",
        ),
        (
            with("depends_on", json!(["a"])),
            "fakedoor does not emulate the member of 'requests[1]' with the name 'depends_on'.",
        ),
        (
            json!({"requests": [get("a", "/me")], "x": 1}).to_string(),
            "fakedoor does not emulate the member of a batch with the name 'x'.",
        ),
    ] {
        let answer = send(&server, &token, &body).await;
        assert_graph_error(&answer, 400, "NotEmulated", message);
    }
    for accepted in [
        with("id", json!("i".repeat(256))),
        with("depends_on", json!([])),
    ] {
        let answer = send(&server, &token, &accepted).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
    }
}

#[tokio::test]
async fn error_in_the_form_of_a_batch_fails_all_of_it() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &[]).await;
    let many: Vec<_> = (0..21).map(|id| get(&id.to_string(), "/me")).collect();
    let mut bodied = get("a", "/me");
    bodied["body"] = json!({});
    let unreadable = "Unable to read JSON request payload. Please ensure Content-Type header is set and payload is of valid JSON format.";
    for (body, message) in [
        ("{\"requests\": [".to_owned(), unreadable),
        (
            requests(&json!(many)),
            "Number of requests inside batch exceeds the limit.",
        ),
        (
            requests(&json!([get("a", "/me"), get("A", "/me")])),
            "Request Id A has to be unique in a batch.",
        ),
        (
            requests(&json!([after("a", &["b"]), get("b", "/me")])),
            "Invalid dependency for request Id a",
        ),
        (
            requests(&json!([after("a", &["x"])])),
            "Invalid dependency for request Id a",
        ),
        (
            requests(&json!([
                get("a", "/me"),
                get("b", "/me"),
                after("c", &["a", "b"])
            ])),
            "Invalid dependency for request Id c",
        ),
        (
            requests(&json!([
                get("a", "/me"),
                get("b", "/me"),
                after("c", &["a"]),
                after("d", &["b"])
            ])),
            "Invalid dependency for request Id d",
        ),
        (
            requests(&json!([{"id": "a", "method": "GET /me", "url": "/me"}])),
            "fakedoor: the 'method' of an item of a batch is no method of HTTP.",
        ),
        (
            requests(&json!([bodied])),
            "fakedoor: an item of a batch with a body needs the header 'Content-Type'.",
        ),
    ] {
        let answer = send(&server, &token, &body).await;
        assert_graph_error(&answer, 400, "BadRequest", message);
    }
    let authorization = format!("Bearer {token}");
    let headers = [("authorization", authorization.as_str())];
    let body = requests(&json!([get("a", "/me")]));
    let answer = server
        .client
        .send(Method::POST, "/v1.0/$batch", &headers, &body)
        .await;
    assert_graph_error(&answer, 400, "BadRequest", unreadable);
}
