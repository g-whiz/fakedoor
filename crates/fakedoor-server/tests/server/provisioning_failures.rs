use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use hyper::{Method, StatusCode};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};

use crate::scim_target::{JOB, Reply, ScimService, TOKEN, Target, directory, entry};
use crate::support::{Answer, TENANT, TestServer, object, temporary_path};

async fn started(settings: Value) -> (TestServer, ScimService) {
    let server = TestServer::seeded(&directory()).await;
    let service = ScimService::start().await;
    server.put_job(&service.target.url, settings).await;
    (server, service)
}

fn reactions(report: &Value) -> Vec<(&str, &str, &str)> {
    report["exchanges"]
        .as_array()
        .expect("a list of exchanges")
        .iter()
        .filter(|exchange| !exchange["reaction"]["code"].is_null())
        .map(|exchange| {
            let text =
                |value: &'static str| exchange["reaction"][value].as_str().unwrap_or("not a text");
            assert!(text("reason").len() > 10 && !text("evidence").is_empty());
            let purpose = exchange["purpose"].as_str().unwrap_or("not a text");
            (purpose, text("action"), text("code"))
        })
        .collect()
}

#[tokio::test]
async fn failed_user_is_reported_with_the_cause_while_the_others_go_on() {
    let too_large = "x".repeat(1024 * 1024 + 1);
    let no_resource = json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 0});
    let no_resource = no_resource.to_string();
    let created = |body: &str| Reply::text(201, body.to_owned());
    for (method, reply, purpose, code, status) in [
        (
            "GET",
            Reply::status(200),
            "lookup",
            "invalid_response",
            json!(200),
        ),
        (
            "GET",
            Reply::text(200, "{\"id\":\"a\"}".to_owned()),
            "lookup",
            "invalid_response",
            json!(200),
        ),
        (
            "GET",
            Reply::text(202, no_resource),
            "lookup",
            "invalid_response",
            json!(202),
        ),
        (
            "GET",
            Reply::status(404),
            "lookup",
            "http_error",
            json!(404),
        ),
        ("GET", Reply::status(409), "lookup", "conflict", json!(409)),
        ("POST", created("{}"), "create", "missing_id", json!(201)),
        (
            "POST",
            created("{\"id\":7}"),
            "create",
            "missing_id",
            json!(201),
        ),
        ("POST", Reply::status(409), "create", "conflict", json!(409)),
        (
            "POST",
            Reply::status(400),
            "create",
            "http_error",
            json!(400),
        ),
        (
            "POST",
            Reply::status(503),
            "create",
            "http_error",
            json!(503),
        ),
        (
            "POST",
            Reply::text(400, too_large.clone()),
            "create",
            "response_too_large",
            Value::Null,
        ),
        (
            "POST",
            created(&too_large),
            "create",
            "response_too_large",
            Value::Null,
        ),
        (
            "POST",
            Reply::Close,
            "create",
            "connection_error",
            Value::Null,
        ),
    ] {
        let (server, service) = started(json!({})).await;
        service.answer_next(method, "/Users", reply);
        let report = server.cycle().await;
        assert_eq!(report["result"], "completed_with_failures", "{code}");
        assert_eq!(report["stopReason"], Value::Null);
        assert_eq!(reactions(&report), [(purpose, "object_failed", code)]);
        let ada = entry(&report, 1);
        assert_eq!(ada["action"], "failed");
        let error = json!({"code": code, "status": status, "retryAfter": null});
        assert_eq!(ada["error"], error);
        assert_eq!(entry(&report, 2)["action"], "created");
        let report = server.cycle().await;
        assert_eq!(report["kind"], "incremental");
        assert_eq!(report["counts"]["created"], 1, "the next cycle tries again");
        assert_eq!(report["counts"]["failed"], 0);
        assert_eq!(server.cycle().await["objects"], json!([]), "settled");
    }
}

#[tokio::test]
async fn id_that_is_too_long_or_holds_the_token_is_not_accepted() {
    for id in ["i".repeat(1025), format!("Bearer {TOKEN}")] {
        let (server, service) = started(json!({})).await;
        let resource = json!({"id": id, "userName": "ada@alpha.test"});
        service.answer_next("POST", "/Users", Reply::json(201, &resource));
        let report = server.cycle().await;
        assert_eq!(entry(&report, 1)["error"]["code"], "missing_id");
        service.add_user(resource);
        let report = server.cycle().await;
        assert_eq!(entry(&report, 1)["error"]["code"], "invalid_response");
        assert_eq!(entry(&report, 1)["targetId"], Value::Null);
    }
}

#[tokio::test]
async fn retry_after_is_reported_only_when_it_has_the_form_of_one() {
    for (value, expected) in [("120", json!("120")), (TOKEN, Value::Null)] {
        let (server, service) = started(json!({})).await;
        let reply = Reply::status(429).with_header("retry-after", value);
        service.answer_next("POST", "/Users", reply);
        let report = server.cycle().await;
        let error = json!({"code": "http_error", "status": 429, "retryAfter": expected});
        assert_eq!(entry(&report, 1)["error"], error);
        assert_eq!(service.users().len(), 1, "the run does not try again");
    }
}

#[tokio::test]
async fn failed_change_and_failed_deletion_are_tried_again_by_the_next_cycle() {
    let (server, service) = started(json!({})).await;
    server.cycle().await;
    server.change_user(1, json!({"jobTitle": "Lead"})).await;
    service.answer_next("PATCH", "/Users/u1", Reply::status(500));
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["error"]["code"], "http_error");
    assert_eq!(entry(&server.cycle().await, 1)["action"], "updated");
    server.delete_user(1).await;
    server.purge_user(1).await;
    service.answer_next("DELETE", "/Users/u1", Reply::status(500));
    assert_eq!(entry(&server.cycle().await, 1)["action"], "failed");
    service.answer_next("DELETE", "/Users/u1", Reply::status(404));
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "deleted");
    let last = report["exchanges"].as_array().and_then(|all| all.last());
    assert_eq!(last.expect("a DELETE")["reaction"]["action"], "continued");
}

#[tokio::test]
async fn refused_token_stops_the_run_and_the_next_cycle_starts_over() {
    for status in [401, 403] {
        let (server, service) = started(json!({})).await;
        service.answer_next("POST", "/Users", Reply::status(status));
        let report = server.cycle().await;
        assert_eq!(report["result"], "stopped");
        assert_eq!(report["stopReason"], "unauthorized");
        let stopped = [("create", "run_stopped", "unauthorized")];
        assert_eq!(reactions(&report), stopped);
        assert_eq!(report["objects"].as_array().map(Vec::len), Some(1));
        let report = server.cycle().await;
        assert_eq!(report["kind"], "initial", "the watermark did not move");
        assert_eq!(report["counts"]["created"], 2);
    }
}

#[tokio::test]
async fn failed_probe_stops_the_run_before_any_object() {
    for (reply, code) in [
        (Reply::status(401), "unauthorized"),
        (Reply::status(500), "http_error"),
        (Reply::status(302), "redirect_refused"),
        (Reply::text(200, "[]".to_owned()), "invalid_response"),
        (Reply::Close, "connection_error"),
    ] {
        for mode in ["test-connection", "cycle"] {
            let (server, service) = started(json!({})).await;
            service.answer_next("GET", "probe", reply.clone());
            let report = server.run_job(mode, json!({})).await;
            assert_eq!(report["result"], "stopped");
            assert_eq!(report["stopReason"], code);
            assert_eq!(reactions(&report), [("probe", "run_stopped", code)]);
            assert_eq!(report["objects"], json!([]));
            assert_eq!(service.target.count(), 1);
        }
    }
}

#[tokio::test]
async fn retry_after_of_a_failed_probe_is_in_the_exchange() {
    let (server, service) = started(json!({})).await;
    let reply = Reply::status(429).with_header("retry-after", "120");
    service.answer_next("GET", "probe", reply);
    let report = server.cycle().await;
    assert_eq!(report["exchanges"][0]["retryAfter"], "120");
}

#[tokio::test]
async fn test_connection_fails_when_a_random_value_finds_a_resource() {
    let (server, service) = started(json!({})).await;
    let without_an_id = json!({"id": null});
    for everyone in [
        Reply::list(&[json!({"id": "a"})]),
        Reply::list(&[without_an_id]),
    ] {
        service.answer_next("GET", "probe", everyone.clone());
        let report = server.run_job("test-connection", json!({})).await;
        assert_eq!(report["stopReason"], "invalid_response");
        service.answer_next("GET", "probe", everyone);
        let report = server.cycle().await;
        assert_eq!(report["result"], "completed");
        let evidence = &report["exchanges"][0]["reaction"]["evidence"];
        assert_eq!(evidence, "assumed");
    }
}

#[tokio::test]
async fn target_can_have_an_ipv6_address() {
    let service = ScimService::listen_at("[::1]", None).await;
    let server = TestServer::seeded(&directory()).await;
    server.put_job(&service.target.url, json!({})).await;
    assert_eq!(server.cycle().await["result"], "completed");
    let host = service.target.url.strip_prefix("http://");
    let requests = service.target.take();
    let received = requests[0]
        .headers
        .get("host")
        .and_then(|host| host.to_str().ok());
    assert_eq!(received, host);
}

#[tokio::test]
async fn redirect_is_not_followed_so_the_token_stays_with_its_host() {
    let (server, service) = started(json!({})).await;
    let other = Target::start(|_| Reply::status(200)).await;
    for status in [301, 302, 307, 308] {
        let location = format!("{}/Users", other.url);
        let reply = Reply::status(status).with_header("location", &location);
        service.answer_next("POST", "/Users", reply);
        let report = server.cycle().await;
        let failed = [("create", "object_failed", "redirect_refused")];
        assert_eq!(reactions(&report), failed, "{status}");
        let restart = json!({"resetLinks": true});
        server
            .client
            .change(Method::POST, &format!("{JOB}/restart"), &restart)
            .await;
        service.clear();
    }
    assert_eq!(other.count(), 0);
}

#[tokio::test]
async fn target_that_never_answers_costs_the_request_timeout() {
    let server = TestServer::seeded(&directory()).await;
    let silent = Target::start(|_| Reply::Hang).await;
    let settings = json!({"requestTimeoutMs": 100});
    server.put_job(&silent.url, settings).await;
    let report = server.cycle().await;
    assert_eq!(reactions(&report), [("probe", "run_stopped", "timeout")]);
}

#[tokio::test]
async fn timeout_of_a_later_request_costs_only_one_user() {
    let (server, service) = started(json!({"requestTimeoutMs": 2000})).await;
    service.answer_next("POST", "/Users", Reply::Hang);
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["error"]["code"], "timeout");
    assert_eq!(entry(&report, 2)["action"], "created");
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "created");
}

/// Answers one connection with `bytes` as soon as anything arrives, and closes
/// it. Returns the port.
fn answer_once(bytes: &'static [u8]) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port is free");
    let port = listener.local_addr().expect("the port is known").port();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the listener works");
        let mut start = [0; 4096];
        let _count = stream.read(&mut start).expect("bytes arrive");
        stream.write_all(bytes).expect("the client reads");
    });
    port
}

#[tokio::test]
async fn broken_connection_and_an_answer_without_valid_http_are_told_apart() {
    let truncated = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{}";
    let tls_alert = b"\x15\x03\x01\x00\x02\x02\x46";
    for (scheme, bytes, code) in [
        ("https", [].as_slice(), "connection_error"),
        ("http", truncated, "connection_error"),
        ("http", tls_alert, "invalid_response"),
    ] {
        let server = TestServer::seeded(&directory()).await;
        let port = answer_once(bytes);
        let url = format!("{scheme}://localhost:{port}");
        server.put_job(&url, json!({})).await;
        let report = server.cycle().await;
        assert_eq!(report["stopReason"], code, "{scheme}");
    }
}

#[tokio::test]
async fn value_that_makes_the_url_too_long_is_not_sent() {
    let mut seed = directory();
    let name = "n".repeat(70_000);
    seed["tenants"][0]["groups"] = json!([{"id": object(11), "displayName": name}]);
    let server = TestServer::seeded(&seed).await;
    let service = ScimService::start().await;
    let settings = json!({"scope": "all"});
    server.put_job(&service.target.url, settings).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 11)["error"]["code"], "request_too_long");
    assert!(
        service
            .target
            .take_lines()
            .iter()
            .all(|line| line.contains("/Users"))
    );
}

#[tokio::test]
async fn unusable_answer_about_a_linked_user_fails_the_user_at_each_step() {
    let corrupt = || Reply::text(200, "{".to_owned());
    for (path, change, exchanges) in [
        ("/Users/u1", json!({"jobTitle": "Lead"}), 1),
        ("eq", json!({"userPrincipalName": "a@alpha.test"}), 2),
        ("/Users/u1", json!({"manager": object(2)}), 2),
    ] {
        let (server, service) = started(json!({})).await;
        server.cycle().await;
        server.change_user(1, change.clone()).await;
        if exchanges == 2 && path != "eq" {
            let ada = service.users()[0].clone();
            service.answer_next("GET", path, Reply::json(200, &ada));
        }
        service.answer_next("GET", path, corrupt());
        let report = server.cycle().await;
        let ada = entry(&report, 1);
        assert_eq!(ada["error"]["code"], "invalid_response", "{change}");
        assert_eq!(ada["exchanges"].as_array().map(Vec::len), Some(exchanges));
    }
}

#[tokio::test]
async fn target_that_does_not_listen_is_a_connection_error() {
    let server = TestServer::seeded(&directory()).await;
    let closed = Target::start(|_| Reply::Close).await;
    let url = closed.url.clone();
    drop(closed);
    server.put_job(&url, json!({})).await;
    assert_eq!(server.cycle().await["stopReason"], "connection_error");
}

/// A CA in PEM, and TLS for `localhost` with a certificate of that CA.
fn certificate_authority() -> (String, ServerConfig) {
    let key = || KeyPair::generate().expect("a key");
    let mut ca = CertificateParams::new(Vec::new()).expect("valid settings");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, key()).expect("a CA");
    let leaf_key = key();
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])
        .and_then(|leaf| leaf.signed_by(&leaf_key, &ca))
        .expect("a certificate");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let leaf_key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the provider supports the versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf.into()], leaf_key)
        .expect("the key belongs to the certificate");
    (ca.pem(), config)
}

#[tokio::test]
async fn https_target_is_trusted_only_through_the_outbound_ca_file() {
    let (ca, tls) = certificate_authority();
    let service = ScimService::listen(Some(tls)).await;
    let (other_ca, _) = certificate_authority();
    let seed = directory().to_string().into_bytes();
    for (ca, result) in [
        (None, "stopped"),
        (Some(other_ca), "stopped"),
        (Some(ca), "completed"),
    ] {
        let mut config = fakedoor_server::Config::default().with_seed(seed.clone());
        let path = temporary_path("outbound-ca.pem");
        if let Some(ca) = &ca {
            std::fs::write(&path, ca).expect("the CA file is written");
            config = config.with_outbound_ca_file(path.clone());
        }
        let server = TestServer::start(config).await;
        server.put_job(&service.target.url, json!({})).await;
        let report = server.cycle().await;
        assert_eq!(report["result"], result);
        if result == "stopped" {
            assert_eq!(report["stopReason"], "tls_error");
            assert_eq!(service.target.count(), 0);
        }
        if ca.is_some() {
            std::fs::remove_file(path).expect("the CA file can be removed");
        }
    }
    assert_eq!(service.users().len(), 2);
}

#[tokio::test]
async fn token_is_in_the_authorization_header_and_nowhere_else() {
    let (server, service) = started(json!({})).await;
    let echo = json!({"schemas": [TOKEN], "detail": TOKEN});
    service.answer_next("POST", "/Users", Reply::json(500, &echo));
    let report = server.cycle().await.to_string();
    let sent = service.target.take();
    let post = sent
        .iter()
        .find(|request| request.method == "POST")
        .expect("a POST");
    assert_eq!(post.headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(post.headers["accept"], "application/scim+json");
    assert_eq!(post.headers["content-type"], "application/scim+json");
    assert!(!post.headers.contains_key("user-agent"));
    let get = sent
        .iter()
        .find(|request| request.method == "GET")
        .expect("a GET");
    assert!(!get.headers.contains_key("content-type"));
    let stored = server.client.read(&format!("{JOB}/runs/1")).await;
    assert_eq!(stored.to_string(), report);
    let applications = server.client.read("/applications").await.to_string();
    let requests = server.client.read("/requests").await.to_string();
    let log = server.stop().await;
    for text in [report, applications, requests, log] {
        assert!(!text.contains(TOKEN), "{text}");
    }
}

async fn control(server: &TestServer, method: Method, path: &str) -> Answer {
    let path = format!("/tenants/{TENANT}{JOB}{path}");
    server.client.control(method, &path, &json!({})).await
}

/// Waits until `is_done`, without a limit of its own.
async fn wait_until(mut is_done: impl AsyncFnMut() -> bool) {
    while !is_done().await {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn busy_job_refuses_changes_until_its_client_disconnects_and_keeps_its_links() {
    let (server, service) = started(json!({"requestTimeoutMs": 120_000})).await;
    service.answer_next("POST", "/Users", Reply::json(201, &json!({"id": "kept"})));
    service.answer_next("POST", "/Users", Reply::Hang);
    let request = format!(
        "POST /_fakedoor/v1/tenants/{TENANT}{JOB}/cycle HTTP/1.1\r\nhost: localhost\r\n\
         content-type: application/json\r\ncontent-length: 0\r\n\r\n"
    );
    let client = server.client.clone();
    let connection = tokio::task::spawn_blocking(move || {
        let mut connection = client.send_raw(request.as_bytes());
        connection.flush().expect("the server reads");
        connection
    })
    .await
    .expect("the request is sent");
    wait_until(async || service.target.count() == 5).await;

    for (method, path) in [
        (Method::POST, "/cycle"),
        (Method::POST, "/restart"),
        (Method::DELETE, ""),
    ] {
        let refused = control(&server, method, path).await;
        assert_eq!(refused.status, StatusCode::CONFLICT);
        assert_eq!(refused.json()["error"]["code"], "runInProgress");
    }

    drop(connection);
    wait_until(async || {
        control(&server, Method::POST, "/restart")
            .await
            .status
            .is_success()
    })
    .await;
    service.add_user(
        json!({"id": "kept", "userName": "ada@alpha.test", "active": true,
        "displayName": "Ada Example", "externalId": "ada"}),
    );
    let report = server.cycle().await;
    assert_eq!(report["kind"], "initial");
    assert_eq!(entry(&report, 1)["targetId"], "kept");
    assert_eq!(report["exchanges"][1]["purpose"], "read");
    assert_eq!(report["exchanges"][1]["path"], "/Users/kept");
    assert_eq!(entry(&report, 2)["action"], "created");
}

#[tokio::test]
async fn user_who_vanishes_before_the_manager_is_sent_fails_and_loses_the_link() {
    let (server, service) = started(json!({})).await;
    server.cycle().await;
    let change = json!({"manager": object(2)});
    server.change_user(1, change).await;
    let ada = service.users()[0].clone();
    service.answer_next("GET", "/Users/u1", Reply::json(200, &ada));
    service.answer_next("GET", "/Users/u1", Reply::status(404));
    let report = server.cycle().await;
    let error = json!({"code": "http_error", "status": 404, "retryAfter": null});
    assert_eq!(entry(&report, 1)["error"], error);
    let report = server.cycle().await;
    assert_eq!(report["exchanges"][1]["purpose"], "lookup");
    assert_eq!(entry(&report, 1)["references"][0]["outcome"], "added");
}
