use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::scim_target::{JOB, ScimService, TOKEN, directory};
use crate::support::{Answer, CLIENT, TENANT, TestServer, object};

async fn send(server: &TestServer, method: Method, path: &str, body: &Value) -> Answer {
    let path = format!("/tenants/{TENANT}{path}");
    server.client.control(method, &path, body).await
}

#[tokio::test]
async fn job_shows_its_defaults_and_never_its_token() {
    let server = TestServer::seeded(&directory()).await;
    let created = server
        .put_job("https://app.example/scim/v2", json!({}))
        .await;
    assert!(!created.text.contains(TOKEN));
    let job = server.client.read(JOB).await;
    assert_eq!(job, created.json());
    assert_eq!(job["secretTokenSet"], true);
    assert_eq!(job["scope"], "assigned");
    let matching = json!({"users": "userName", "groups": "displayName"});
    assert_eq!(job["matching"], matching);
    assert_eq!(job["provisionGroups"], true);
    assert_eq!(job["skipOutOfScopeDeletions"], false);
    assert_eq!(job["membersPerPatch"], 1);
    assert_eq!(job["requestTimeoutMs"], 30_000);
    let mut again = job.clone();
    let settings = again.as_object_mut().expect("an object");
    settings.remove("secretTokenSet");
    let replaced = send(&server, Method::PUT, JOB, &again).await;
    assert_eq!(replaced.json(), job, "the shown form is accepted");
}

#[tokio::test]
async fn token_is_needed_again_only_when_the_address_changes() {
    let server = TestServer::seeded(&directory()).await;
    let service = ScimService::start().await;
    let missing = json!({"tenantUrl": service.target.url});
    let refused = send(&server, Method::PUT, JOB, &missing).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.text.contains("client credentials are not emulated"));
    server.put_job(&service.target.url, json!({})).await;
    let kept = send(&server, Method::PUT, JOB, &missing).await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.text);
    server.cycle().await;
    let sent = service.target.take();
    let expected = format!("Bearer {TOKEN}");
    assert!(
        sent.iter()
            .all(|request| request.headers["authorization"] == expected)
    );
    let moved = json!({"tenantUrl": "https://other.example"});
    let refused = send(&server, Method::PUT, JOB, &moved).await;
    assert!(refused.text.contains("secretToken: a change of tenantUrl"));
}

#[tokio::test]
async fn setting_that_is_not_emulated_or_out_of_range_is_named() {
    let server = TestServer::seeded(&directory()).await;
    let users = |mapping: Value| json!({"mappings": {"users": [{"path": "active", "source": "accountEnabled"}, mapping]}});
    for (settings, message) in [
        (
            json!({"scopingFilters": []}),
            "unknown field `scopingFilters`",
        ),
        (
            json!({"accidentalDeletionThreshold": 5}),
            "unknown field `accidentalDeletionThreshold`",
        ),
        (json!({"membersPerPatch": 0}), "membersPerPatch: "),
        (json!({"membersPerPatch": 101}), "membersPerPatch: "),
        (json!({"requestTimeoutMs": 99}), "requestTimeoutMs: "),
        (json!({"requestTimeoutMs": 120_001}), "requestTimeoutMs: "),
        (json!({"secretToken": "a\r\nb"}), "secretToken: "),
        (json!({"secretToken": "\\\""}), "secretToken: "),
        (
            json!({"tenantUrl": "https://app.example?feature=1"}),
            "'feature'",
        ),
        (
            json!({"matching": {"users": "nickName"}}),
            "matching.users: ",
        ),
        (json!({"mappings": {"users": []}}), "mappings.users: "),
        (
            json!({"mappings": {"users": vec![json!({"path": "title", "source": "mail"}); 101]}}),
            "mappings.users: expected at most 100",
        ),
        (
            json!({"mappings": {"groups": vec![json!({"path": "displayName", "source": "displayName"}); 101]}}),
            "mappings.groups: expected at most 100",
        ),
        (
            users(json!({"path": "title", "source": {"constant": "x".repeat(1025)}})),
            "mappings.users[1].source.constant: expected at most 1024",
        ),
        (
            users(json!({"path": "title", "source": "Replace([mail], \"a\", , , \"b\", , )"})),
            "mappings.users[1].source: ",
        ),
        (
            users(json!({"path": "title", "source": {"join": ["surname", "givenName"]}})),
            "mappings.users[1].source: ",
        ),
        (
            users(json!({"path": "title", "source": "manager"})),
            "mappings.users[1].source: ",
        ),
        (
            users(json!({"path": "emails[type eq \"home\"].value", "source": "mail"})),
            "mappings.users[1].path: ",
        ),
        (
            users(json!({"path": "ims[type eq \"work\"].value", "source": "mail"})),
            "mappings.users[1].path: ",
        ),
        (
            users(json!({"path": "emails.primary", "source": "mail"})),
            "mappings.users[1].path: ",
        ),
        (
            users(json!({"path": "Title", "source": "manager"})),
            "mappings.users[1].source: ",
        ),
        (
            users(json!({"path": "id", "source": "objectId"})),
            "mappings.users[1].path: ",
        ),
        (
            json!({"mappings": {"groups": [{"path": "displayName", "source": "mail"}]}}),
            "mappings.groups[0].source: ",
        ),
        (
            json!({"mappings": {"groups": [
                {"path": "emails[type eq \"work\"].value", "source": "displayName"}]}}),
            "mappings.groups[0].path: ",
        ),
    ] {
        let mut job = json!({"tenantUrl": "https://app.example", "secretToken": TOKEN});
        for (name, value) in settings.as_object().expect("an object") {
            job[name] = value.clone();
        }
        let refused = send(&server, Method::PUT, JOB, &job).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{settings}");
        assert!(
            refused.text.replace("\\\"", "\"").contains(message),
            "{}",
            refused.text
        );
        assert!(!refused.text.contains(TOKEN));
    }
    let absent = send(&server, Method::GET, JOB, &Value::Null).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn two_mappings_of_one_attribute_are_a_conflict_in_any_case() {
    let server = TestServer::seeded(&directory()).await;
    let active = json!({"path": "active", "source": "accountEnabled"});
    for (first, second) in [
        ("title", "title.formatted"),
        ("title", "Title"),
        ("name.givenName", "Name.GivenName"),
        (
            "emails[type eq \"work\"].value",
            "Emails[type eq \"Work\"].Value",
        ),
    ] {
        let mapping = |path| json!({"path": path, "source": "mail"});
        let job = json!({"tenantUrl": "https://app.example", "secretToken": TOKEN,
            "mappings": {"users": [active, mapping(first), mapping(second)]}});
        let refused = send(&server, Method::PUT, JOB, &job).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{second}");
        assert!(refused.text.contains("mappings.users[2].path"));
    }
    let constant = json!({"path": "Active", "source": {"constant": "x"}});
    let job = json!({"tenantUrl": "https://app.example", "secretToken": TOKEN,
        "mappings": {"users": [constant]}});
    let refused = send(&server, Method::PUT, JOB, &job).await;
    assert!(refused.text.contains("mappings.users[0].source"));
}

#[tokio::test]
async fn job_ends_with_a_deletion_of_itself_or_of_its_application() {
    let server = TestServer::seeded(&directory()).await;
    let unknown = format!("/applications/{}/provisioning", object(1));
    let job = json!({"tenantUrl": "https://app.example", "secretToken": TOKEN});
    let refused = send(&server, Method::PUT, &unknown, &job).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    server.put_job("https://app.example", json!({})).await;
    let deleted = send(&server, Method::DELETE, JOB, &Value::Null).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let absent = send(&server, Method::POST, &format!("{JOB}/cycle"), &json!({})).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    server.put_job("https://app.example", json!({})).await;
    let application = format!("/applications/{CLIENT}");
    send(&server, Method::DELETE, &application, &Value::Null).await;
    let again = json!({"appId": CLIENT, "displayName": "Orders"});
    send(&server, Method::POST, "/applications", &again).await;
    let absent = send(&server, Method::GET, JOB, &Value::Null).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn report_is_kept_until_20_later_runs() {
    let server = TestServer::seeded(&directory()).await;
    let service = ScimService::start().await;
    server.put_job(&service.target.url, json!({})).await;
    let first = server.run_job("test-connection", json!({})).await;
    assert_eq!(first["runId"], "1");
    let path = format!("{JOB}/runs/1");
    for _ in 0..19 {
        server.run_job("test-connection", json!({})).await;
    }
    assert_eq!(server.client.read(&path).await, first);
    server.run_job("test-connection", json!({})).await;
    let dropped = send(&server, Method::GET, &path, &Value::Null).await;
    assert_eq!(dropped.status, StatusCode::NOT_FOUND);
}
