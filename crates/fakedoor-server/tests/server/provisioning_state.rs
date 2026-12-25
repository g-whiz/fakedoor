//! What a job remembers from one run to the next.

use std::sync::Arc;
use std::time::Duration;

use hyper::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::scim_target::{
    ENTERPRISE, JOB, Reply, ScimService, TOKEN, assignment, directory, entry,
};
use crate::support::{Answer, CLIENT, TENANT, TestServer, object};

const ADA: &str = "ada@alpha.test";
const LOOKUP: &str = r#"GET /Users?filter=userName eq "ada@alpha.test""#;

async fn started(settings: Value) -> (TestServer, ScimService) {
    started_with(&directory(), settings).await
}

async fn started_with(seed: &Value, settings: Value) -> (TestServer, ScimService) {
    let server = TestServer::seeded(seed).await;
    let service = ScimService::start().await;
    server.put_job(&service.target.url, settings).await;
    (server, service)
}

async fn control(server: &TestServer, method: Method, path: &str, body: &Value) -> Answer {
    let path = format!("/tenants/{TENANT}{JOB}{path}");
    server.client.control(method, &path, body).await
}

/// Runs a cycle and returns its lines without the bodies of new resources.
async fn lines_of_cycle(server: &TestServer, service: &ScimService) -> Vec<String> {
    service.target.take();
    server.cycle().await;
    let mut lines = service.target.take_lines();
    for line in &mut lines {
        if let Some(end) = line.find(" {\"schemas\"") {
            line.truncate(end);
        }
    }
    lines
}

/// Waits until the target got a request whose line contains `text`.
async fn wait_for(service: &ScimService, text: &str) {
    let arrival = async {
        while !service.target.has_received(text) {
            tokio::task::yield_now().await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(30), arrival).await;
    assert!(result.is_ok(), "no request has {text}");
}

fn manager_patch(user: &str, manager: &str) -> String {
    format!(
        r#"PATCH /Users/{user} [{{"op":"Add","path":"{ENTERPRISE}:manager","value":"{manager}"}}]"#
    )
}

#[tokio::test]
async fn new_user_with_the_name_of_a_purged_one_gets_a_new_resource() {
    let (server, service) = started(json!({})).await;
    server.cycle().await;
    server.delete_user(1).await;
    server.purge_user(1).await;
    server.add_user(3, ADA).await;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(
        lines,
        ["GET /Users/u1", "DELETE /Users/u1", LOOKUP, "POST /Users"]
    );
    assert_eq!(service.users()[1]["id"], "u3");
}

#[tokio::test]
async fn new_user_with_the_name_of_a_deleted_one_gets_a_new_resource() {
    let (server, service) = started(json!({})).await;
    server.cycle().await;
    server.delete_user(1).await;
    server.add_user(3, ADA).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "disabled");
    assert_eq!(entry(&report, 3)["action"], "created");
    assert_eq!(service.users()[0]["active"], false);
    assert_ne!(service.users()[0]["userName"], ADA);
}

#[tokio::test]
async fn assumed_new_group_with_the_name_of_a_deleted_one_gets_a_new_resource() {
    let mut seed = directory();
    seed["tenants"][0]["groups"] = json!([{"id": object(11), "displayName": "Team"}]);
    let settings = json!({"scope": "all"});
    let (server, service) = started_with(&seed, settings).await;
    server.cycle().await;
    let old = format!("/groups/{}", object(11));
    server
        .client
        .change(Method::DELETE, &old, &Value::Null)
        .await;
    let new = json!({"id": object(12), "displayName": "Team"});
    server.client.change(Method::POST, "/groups", &new).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 11)["action"], "deleted");
    assert_eq!(entry(&report, 12)["action"], "created");
    assert_eq!(service.groups().len(), 1);
}

#[tokio::test]
async fn assumed_second_group_with_the_same_name_fails_and_leaves_the_first_alone() {
    let mut seed = directory();
    seed["tenants"][0]["groups"] = json!([
        {"id": object(11), "displayName": "Team"},
        {"id": object(12), "displayName": "Team"},
    ]);
    let settings = json!({"scope": "all"});
    let (server, service) = started_with(&seed, settings).await;
    let report = server.cycle().await;
    let error = json!({"code": "ambiguous_match", "status": 200, "retryAfter": null});
    let failed = [11, 12].map(|group| entry(&report, group)["error"].clone());
    assert_eq!(failed, [Value::Null, error]);
    assert_eq!(service.groups()[0]["externalId"], object(11));
}

#[tokio::test]
async fn created_resource_with_the_id_of_another_user_is_refused() {
    let (server, service) = started(json!({})).await;
    let same = || Reply::json(201, &json!({"id": "same"}));
    service.answer_next("POST", "/Users", same());
    service.answer_next("POST", "/Users", same());
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["targetId"], "same");
    assert_eq!(entry(&report, 2)["error"]["code"], "ambiguous_match");
}

#[tokio::test]
async fn resource_of_a_purged_user_who_had_left_the_scope_can_belong_to_a_new_user() {
    let (server, _service) = started(json!({})).await;
    server.cycle().await;
    server.unassign(101).await;
    server.cycle().await;
    server.delete_user(1).await;
    server.purge_user(1).await;
    server.add_user(3, ADA).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 3)["targetId"], "u1");
    assert_eq!(entry(&report, 3)["action"], "updated");
}

#[tokio::test]
async fn manager_is_sent_later_if_the_run_stopped_after_the_user_was_created() {
    let mut seed = directory();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][0]["manager"] = json!(object(2));
    tenant["appRoleAssignments"] = json!([assignment(102, 2)]);
    let (server, service) = started_with(&seed, json!({})).await;
    server.cycle().await;
    server.assign(101, 1).await;
    server.add_user(3, "cleo@alpha.test").await;
    let resource = json!({"id": "ada"});
    service.answer_next("POST", "/Users", Reply::json(201, &resource));
    service.answer_next("POST", "/Users", Reply::status(401));
    assert_eq!(server.cycle().await["result"], "stopped");
    service.add_user(resource);
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines.last(), Some(&manager_patch("ada", "u1")));
    assert!(
        lines_of_cycle(&server, &service).await.is_empty(),
        "settled"
    );
}

#[tokio::test]
async fn matched_user_is_compared_again_if_the_client_left_during_the_patch() {
    let mut seed = directory();
    seed["tenants"][0]["appRoleAssignments"] = json!([assignment(102, 2)]);
    let settings = json!({"requestTimeoutMs": 120_000});
    let (server, service) = started_with(&seed, settings).await;
    server.cycle().await;
    service.add_user(json!({"id": "old", "userName": ADA, "active": false}));
    server.assign(101, 1).await;
    service.answer_next("PATCH", "/Users/old", Reply::Hang);
    tokio::select! {
        _ = server.cycle() => unreachable!("the target never answers"),
        () = wait_for(&service, "PATCH /Users/old") => {}
    }
    let job = json!({"tenantUrl": service.target.url, "secretToken": TOKEN});
    while control(&server, Method::PUT, "", &job).await.status != StatusCode::OK {
        tokio::task::yield_now().await;
    }
    let report = server.cycle().await;
    assert_eq!(report["kind"], "incremental");
    assert_eq!(entry(&report, 1)["action"], "updated");
    let ada = service.users().pop().expect("a user");
    assert_eq!(ada["active"], true);
}

#[tokio::test]
async fn deleted_application_or_tenant_gets_no_further_request() {
    for path in [&format!("/applications/{CLIENT}"), ""] {
        let (server, service) = started(json!({})).await;
        let release = Arc::new(Notify::new());
        let nothing = Box::new(Reply::list(&[]));
        service.answer_next("GET", ADA, Reply::After(Arc::clone(&release), nothing));
        let delete = async {
            wait_for(&service, LOOKUP).await;
            server
                .client
                .change(Method::DELETE, path, &Value::Null)
                .await;
            release.notify_one();
        };
        let body = json!({});
        let run = control(&server, Method::POST, "/cycle", &body);
        let (ended, ()) = tokio::join!(run, delete);
        assert_eq!(ended.status, StatusCode::NOT_FOUND);
        assert_eq!(service.target.take_lines(), [LOOKUP]);
    }
}

#[tokio::test]
async fn run_of_a_replaced_job_writes_nothing_into_the_new_one() {
    let (server, service) = started(json!({})).await;
    let release = Arc::new(Notify::new());
    let created = Box::new(Reply::json(201, &json!({"id": "late"})));
    let reply = Reply::After(Arc::clone(&release), created);
    service.answer_next("POST", "/Users", reply);
    let replace = async {
        wait_for(&service, "POST /Users").await;
        let application = format!("/applications/{CLIENT}");
        let client = &server.client;
        client
            .change(Method::DELETE, &application, &Value::Null)
            .await;
        let again = json!({"appId": CLIENT, "displayName": "Orders"});
        client.change(Method::POST, "/applications", &again).await;
        server
            .put_job(&service.target.url, json!({"scope": "all"}))
            .await;
        release.notify_one();
    };
    let body = json!({});
    let run = control(&server, Method::POST, "/cycle", &body);
    let (ended, ()) = tokio::join!(run, replace);
    assert_eq!(ended.status, StatusCode::NOT_FOUND);
    let report = control(&server, Method::GET, "/runs/1", &Value::Null).await;
    assert_eq!(report.status, StatusCode::NOT_FOUND);
    let report = server.cycle().await;
    assert_eq!(report["kind"], "initial");
    assert_eq!(entry(&report, 1)["targetId"], "u1");
}

#[tokio::test]
async fn change_during_a_run_is_sent_by_the_next_cycle() {
    let (server, service) = started(json!({})).await;
    let release = Arc::new(Notify::new());
    let nothing = Box::new(Reply::list(&[]));
    let reply = Reply::After(Arc::clone(&release), nothing);
    service.answer_next("GET", "ben@alpha.test", reply);
    let change = async {
        wait_for(&service, "ben@alpha.test").await;
        server.change_user(1, json!({"jobTitle": "Lead"})).await;
        release.notify_one();
    };
    let (report, ()) = tokio::join!(server.cycle(), change);
    assert_eq!(report["result"], "completed");
    let patch = r#"PATCH /Users/u1 [{"op":"Add","path":"title","value":"Lead"}]"#;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines, ["GET /Users/u1", patch]);
}

#[tokio::test]
async fn group_renamed_while_the_job_had_no_groups_is_renamed_once_it_has_them() {
    let mut seed = directory();
    seed["tenants"][0]["groups"] = json!([{"id": object(11), "displayName": "Team"}]);
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    server.cycle().await;
    let url = &service.target.url;
    let settings = json!({"scope": "all", "provisionGroups": false});
    server.put_job(url, settings).await;
    let group = format!("/groups/{}", object(11));
    let name = json!({"displayName": "Crew"});
    server.client.change(Method::PATCH, &group, &name).await;
    server.cycle().await;
    server.put_job(url, json!({"scope": "all"})).await;
    assert_eq!(server.cycle().await["kind"], "initial");
    assert_eq!(service.groups()[0]["displayName"], "Crew");
}

#[tokio::test]
async fn other_address_starts_without_links_and_another_dialect_keeps_them() {
    let (server, service) = started(json!({})).await;
    server.cycle().await;
    let flagged = format!("{}?aadOptscim062020", service.target.url);
    server.put_job(&flagged, json!({})).await;
    assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
    let other = ScimService::start().await;
    server.put_job(&other.target.url, json!({})).await;
    let report = server.cycle().await;
    assert_eq!(report["kind"], "initial");
    assert_eq!(report["counts"]["created"], 2);
    assert_eq!(report["exchanges"][1]["purpose"], "lookup");
}

#[tokio::test]
async fn new_mappings_of_users_or_groups_need_an_initial_cycle() {
    let (server, service) = started(json!({})).await;
    server.cycle().await;
    let users = json!([{"path": "active", "source": "accountEnabled"},
        {"path": "userName", "source": "userPrincipalName"}]);
    let groups = json!([{"path": "displayName", "source": "displayName"}]);
    let url = &service.target.url;
    for mappings in [
        json!({"users": users}),
        json!({"users": users, "groups": groups}),
    ] {
        let settings = json!({"mappings": mappings});
        server.put_job(url, settings.clone()).await;
        assert_eq!(server.cycle().await["kind"], "initial", "{settings}");
        server.put_job(url, settings).await;
        assert_eq!(server.cycle().await["kind"], "incremental");
    }
}

#[tokio::test]
async fn assumed_users_get_the_new_id_of_a_manager_who_was_created_again() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    service.remove_user("u2");
    server.change_user(2, json!({"jobTitle": "Lead"})).await;
    let mut expected = ["GET /Users/u2", "", "POST /Users", "GET /Users/u1", ""].map(str::to_owned);
    expected[1] = LOOKUP.replace("ada@", "ben@");
    expected[4] = manager_patch("u1", "u3");
    assert_eq!(lines_of_cycle(&server, &service).await, expected);
    assert!(
        lines_of_cycle(&server, &service).await.is_empty(),
        "settled"
    );
}

#[tokio::test]
async fn assumed_users_get_the_new_id_also_if_the_manager_is_created_by_a_later_run() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    service.remove_user("u2");
    server.change_user(2, json!({"jobTitle": "Lead"})).await;
    service.answer_next("POST", "/Users", Reply::status(500));
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["references"][0]["outcome"], "deferred");
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines.last(), Some(&manager_patch("u1", "u3")));
}

#[tokio::test]
async fn purged_manager_is_cleared_and_a_deleted_user_is_sent_only_once() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    server.delete_user(2).await;
    assert_eq!(lines_of_cycle(&server, &service).await.len(), 3);
    assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
    server.purge_user(2).await;
    let lines = lines_of_cycle(&server, &service).await;
    let clear =
        format!(r#"PATCH /Users/u1 [{{"op":"Replace","path":"{ENTERPRISE}:manager","value":""}}]"#);
    assert_eq!(lines.last(), Some(&clear));
}

#[tokio::test]
async fn assumed_member_who_was_created_again_is_added_again_after_the_managers() {
    let mut seed = directory();
    seed["tenants"][0]["groups"] = json!([
        {"id": object(11), "displayName": "Team", "members": [object(1), object(2)]}]);
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    service.remove_user("u2");
    server.change_user(2, json!({"jobTitle": "Lead"})).await;
    let lines = lines_of_cycle(&server, &service).await;
    let member =
        r#"PATCH /Groups/g3 [{"op":"Add","path":"members","value":[{"$ref":null,"value":"u4"}]}]"#;
    let last = [manager_patch("u1", "u4"), member.to_owned()];
    assert_eq!(lines[lines.len() - 2..], last);
}

#[tokio::test]
async fn assumed_group_that_failed_gets_no_members_in_the_same_run() {
    let mut seed = directory();
    seed["tenants"][0]["groups"] = json!([
        {"id": object(11), "displayName": "Team", "members": [object(1)]}]);
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    server.cycle().await;
    let group = format!("/groups/{}", object(11));
    let name = json!({"displayName": "Crew"});
    server.client.change(Method::PATCH, &group, &name).await;
    let member = json!({"id": object(2)});
    let members = format!("{group}/members");
    server.client.change(Method::POST, &members, &member).await;
    service.answer_next("PATCH", "/Groups/g3", Reply::status(500));
    let patches = |lines: Vec<String>| lines.iter().filter(|line| line.contains("PATCH")).count();
    assert_eq!(patches(lines_of_cycle(&server, &service).await), 1);
    assert_eq!(patches(lines_of_cycle(&server, &service).await), 2);
}

#[tokio::test]
async fn users_are_created_in_the_order_of_the_directory() {
    let mut seed = directory();
    let names: Vec<_> = (1..=8).map(|user| format!("u{user}@alpha.test")).collect();
    let user = |name| json!({"userPrincipalName": name});
    seed["tenants"][0]["users"] = names.iter().map(user).collect();
    seed["tenants"][0]["appRoleAssignments"] = json!([]);
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    server.cycle().await;
    let users = service.users();
    let created: Vec<_> = users.iter().map(|user| &user["userName"]).collect();
    assert_eq!(created, names.iter().collect::<Vec<_>>());
}

#[tokio::test]
async fn restored_user_stays_accepted_on_demand_after_a_restart() {
    let (server, _service) = started(json!({})).await;
    server.cycle().await;
    server.delete_user(1).await;
    server.restore_user(1).await;
    server.cycle().await;
    server.restart_job().await;
    server
        .run_job("on-demand", json!({"userId": object(1)}))
        .await;
}

#[tokio::test]
async fn busy_job_refuses_new_settings() {
    let (server, service) = started(json!({})).await;
    let release = Arc::new(Notify::new());
    let nothing = Box::new(Reply::list(&[]));
    let reply = Reply::After(Arc::clone(&release), nothing);
    service.answer_next("GET", "probe", reply);
    let replace = async {
        wait_for(&service, "GET /Users").await;
        let job = json!({"tenantUrl": service.target.url, "secretToken": TOKEN});
        let refused = control(&server, Method::PUT, "", &job).await;
        release.notify_one();
        refused
    };
    let (_, refused) = tokio::join!(server.cycle(), replace);
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.json()["error"]["code"], "runInProgress");
}

#[tokio::test]
async fn user_whose_manager_is_unchanged_is_read_only_once() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    server.change_user(1, json!({"jobTitle": "Lead"})).await;
    let patch = r#"PATCH /Users/u1 [{"op":"Add","path":"title","value":"Lead"}]"#;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines, ["GET /Users/u1", patch]);
}

#[tokio::test]
async fn manager_that_the_second_read_shows_already_is_not_sent() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    let mut ada = json!({"id": "u1", "userName": ADA});
    ada[ENTERPRISE] = json!({"manager": {"value": "u2"}});
    service.answer_next("GET", "/Users/u1", Reply::json(200, &ada));
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines.last().map(String::as_str), Some("GET /Users/u1"));
    assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
}

#[tokio::test]
async fn assumed_new_user_takes_the_resource_of_a_released_one_with_the_same_name() {
    for is_renamed in [false, true] {
        let (server, service) = started(json!({})).await;
        server.cycle().await;
        server.unassign(101).await;
        server.cycle().await;
        if is_renamed {
            let name = json!({"userPrincipalName": "old@alpha.test"});
            server.change_user(1, name).await;
        } else {
            server.delete_user(1).await;
        }
        server.add_user(3, ADA).await;
        let report = server.cycle().await;
        assert_eq!(entry(&report, 3)["targetId"], "u1");
        assert_eq!(entry(&report, 3)["action"], "updated");
        assert_eq!(service.users()[0]["active"], true);
        if is_renamed {
            server.assign(104, 1).await;
            let lines = lines_of_cycle(&server, &service).await;
            assert_eq!(lines, [&LOOKUP.replace("ada@", "old@"), "POST /Users"]);
        } else {
            server.purge_user(1).await;
            assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
        }
    }
}

#[tokio::test]
async fn assumed_new_user_takes_the_resource_of_a_deleted_one_with_the_same_external_id() {
    let settings = json!({"matching": {"users": "externalId"}, "mappings": {"users": [
        {"path": "active", "source": "accountEnabled"},
        {"path": "userName", "source": "userPrincipalName"},
        {"path": "externalId", "source": "mail"}]}});
    let (server, service) = started(settings).await;
    server.change_user(1, json!({"mail": ADA})).await;
    server.cycle().await;
    server.delete_user(1).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "disabled");
    server.add_user(3, "new@alpha.test").await;
    server.change_user(3, json!({"mail": ADA})).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 3)["targetId"], "u1");
    assert_eq!(service.users()[0]["userName"], "new@alpha.test");
}

#[tokio::test]
async fn assumed_new_user_takes_the_resource_that_was_left_without_a_request() {
    let settings = json!({"skipOutOfScopeDeletions": true});
    let (server, _service) = started(settings).await;
    server.cycle().await;
    server.unassign(101).await;
    server.cycle().await;
    server.delete_user(1).await;
    server.add_user(3, ADA).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 3)["targetId"], "u1");
    assert_eq!(entry(&report, 3)["error"], Value::Null);
}

fn push(seed: &mut Value, list: &str, item: Value) {
    let list = seed["tenants"][0][list].as_array_mut();
    list.expect("the seed has the list").push(item);
}

fn group_of(members: &[u32]) -> Value {
    let members: Vec<_> = members.iter().map(|user| object(*user)).collect();
    let mut seed = directory();
    seed["tenants"][0]["groups"] =
        json!([{"id": object(11), "displayName": "Team", "members": members}]);
    seed
}

#[tokio::test]
async fn assumed_member_without_a_clear_result_waits_for_all_other_changes() {
    let (server, service) = started_with(&group_of(&[1]), json!({"scope": "all"})).await;
    server.cycle().await;
    change_member(&server, 1, false).await;
    change_member(&server, 2, true).await;
    service.answer_next("PATCH", "/Groups/g3", Reply::status(429));
    server.cycle().await;
    let mut lines = lines_of_cycle(&server, &service).await;
    lines.retain(|line| line.starts_with("PATCH"));
    let has_order = lines[0].contains("Remove") && lines[1].contains("Add");
    assert!(has_order, "{lines:?}");
}

#[tokio::test]
async fn assumed_member_whose_request_had_no_clear_result_is_sent_as_wanted_now() {
    for is_member in [false, true] {
        let seed = group_of(if is_member { &[1] } else { &[] });
        let settings = json!({"scope": "all", "requestTimeoutMs": 120_000});
        for reply in [Reply::status(504), Reply::Hang] {
            let (server, service) = started_with(&seed, settings.clone()).await;
            server.cycle().await;
            let is_dropped = matches!(reply, Reply::Hang);
            service.answer_next("PATCH", "/Groups/g3", reply);
            change_member(&server, 1, !is_member).await;
            service.target.take();
            if is_dropped {
                tokio::select! {
                    _ = server.cycle() => unreachable!("the target never answers"),
                    () = wait_for(&service, "PATCH /Groups/g3") => {}
                }
            } else {
                server.cycle().await;
            }
            change_member(&server, 1, is_member).await;
            wait_until_idle(&server).await;
            let lines = lines_of_cycle(&server, &service).await;
            let operation = if is_member { "Add" } else { "Remove" };
            let patch = format!(r#"PATCH /Groups/g3 [{{"op":"{operation}","path":"members""#);
            let last = lines.last().expect("a PATCH");
            assert!(
                last.starts_with(&patch) && last.contains("\"u1\""),
                "{last}"
            );
            assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
        }
    }
}

/// Waits until the server has noticed that the client of a run left, which is
/// long before the target times out.
async fn wait_until_idle(server: &TestServer) {
    let idle = async {
        let start = async || {
            let body = json!({});
            control(server, Method::POST, "/test-connection", &body).await
        };
        while start().await.status == StatusCode::CONFLICT {
            tokio::task::yield_now().await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(30), idle).await;
    assert!(result.is_ok(), "the job stays busy after the client left");
}

/// Puts a user into the group, or removes the user.
async fn change_member(server: &TestServer, user: u32, is_member: bool) {
    let members = format!("/groups/{}/members", object(11));
    let member = format!("{members}/{}", object(user));
    let user = json!({"id": object(user)});
    let (method, path, body) = if is_member {
        (Method::POST, members, user)
    } else {
        (Method::DELETE, member, Value::Null)
    };
    server.client.change(method, &path, &body).await;
}

#[tokio::test]
async fn assumed_manager_who_is_gone_at_the_second_read_gets_a_new_id_for_all_users() {
    let mut seed = directory();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][0]["manager"] = json!(object(2));
    tenant["users"][1]["manager"] = json!(object(3));
    let boss = json!({"id": object(3), "userPrincipalName": "cleo@alpha.test"});
    tenant["users"].as_array_mut().expect("a list").push(boss);
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    service.answer_next("GET", "/Users/u2", Reply::status(404));
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["references"][0]["outcome"], "added");
    assert_eq!(entry(&report, 2)["error"]["code"], "http_error");
    service.remove_user("u2");
    let lines = lines_of_cycle(&server, &service).await;
    assert!(lines.contains(&manager_patch("u1", "u4")), "{lines:?}");
    assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
}

#[tokio::test]
async fn failed_user_is_not_tried_again_in_the_run_when_the_manager_is_lost() {
    let mut seed = directory();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][0]["manager"] = json!(object(2));
    tenant["users"][1]["manager"] = json!(object(1));
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    service.answer_next("PATCH", "/Users/u1", Reply::status(500));
    service.answer_next("GET", "/Users/u2", Reply::status(404));
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["error"]["status"], 500);
    assert_eq!(entry(&report, 1)["references"], json!([]));
    assert_eq!(entry(&report, 2)["error"]["status"], 404);
}

#[tokio::test]
async fn assumed_deleted_user_with_a_taken_new_name_is_disabled_and_gives_way() {
    for is_purged in [false, true] {
        let (server, service) = started(json!({})).await;
        server.cycle().await;
        let name = format!("{}{ADA}", object(1).replace('-', ""));
        service.add_user(json!({"id": "other", "userName": name}));
        server.delete_user(1).await;
        let report = server.cycle().await;
        assert_eq!(entry(&report, 1)["error"]["code"], "ambiguous_match");
        let exchanges = report["exchanges"].as_array().expect("a list");
        let failed = exchanges
            .iter()
            .find(|one| !one["reaction"]["code"].is_null());
        let reason = &failed.expect("a failure")["reaction"]["reason"];
        assert!(
            reason
                .as_str()
                .is_some_and(|text| text.contains("only an initial cycle")),
            "{reason}"
        );
        assert_eq!(service.users()[0]["active"], false);
        assert_eq!(service.users()[0]["userName"], ADA);
        assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
        if is_purged {
            server.purge_user(1).await;
            let lines = lines_of_cycle(&server, &service).await;
            assert_eq!(lines, ["GET /Users/u1", "DELETE /Users/u1"]);
        } else {
            server.add_user(3, ADA).await;
            let report = server.cycle().await;
            assert_eq!(entry(&report, 3)["targetId"], "u1");
            assert_eq!(service.users()[0]["active"], true);
        }
    }
}

#[tokio::test]
async fn assumed_refused_member_holds_up_no_other_change_of_the_group() {
    for (reply, has_second, removed) in [
        (Reply::status(400), true, ["u2"].as_slice()),
        (Reply::status(503), true, &["u2", "u1"]),
        (Reply::status(408), true, &["u2", "u1"]),
        (Reply::status(429), false, &["u1"]),
        (Reply::Close, false, &["u1"]),
        (Reply::status(401), false, &[]),
    ] {
        let (server, service) = started_with(&group_of(&[]), json!({"scope": "all"})).await;
        server.cycle().await;
        for user in [1, 2] {
            change_member(&server, user, true).await;
        }
        service.answer_next("PATCH", "/Groups/g3", reply);
        let lines = lines_of_cycle(&server, &service).await;
        let is_second = |line: &String| line.starts_with("PATCH") && line.contains("\"u2\"");
        assert_eq!(lines.iter().any(is_second), has_second, "{lines:?}");
        for user in [1, 2] {
            change_member(&server, user, false).await;
        }
        let mut lines = lines_of_cycle(&server, &service).await;
        lines.retain(|line| line.starts_with("PATCH"));
        let patches = removed.iter().map(|id| {
            format!(r#"PATCH /Groups/g3 [{{"op":"Remove","path":"members","value":[{{"value":"{id}"}}]}}]"#)
        });
        assert_eq!(lines, patches.collect::<Vec<_>>());
    }
}

#[tokio::test]
async fn assumed_members_of_a_refused_patch_are_sent_one_by_one() {
    let settings = json!({"scope": "all", "membersPerPatch": 2});
    let (server, service) = started_with(&group_of(&[1, 2]), settings).await;
    for _ in 0..2 {
        service.answer_next("PATCH", "/Groups/g3", Reply::status(400));
    }
    let mut lines = lines_of_cycle(&server, &service).await;
    lines.retain(|line| line.starts_with("PATCH"));
    let patches = [
        r#"{"$ref":null,"value":"u1"},{"$ref":null,"value":"u2"}"#,
        r#"{"$ref":null,"value":"u1"}"#,
        r#"{"$ref":null,"value":"u2"}"#,
    ]
    .map(|ids| format!(r#"PATCH /Groups/g3 [{{"op":"Add","path":"members","value":[{ids}]}}]"#));
    assert_eq!(lines, patches);
    let mut lines = lines_of_cycle(&server, &service).await;
    lines.retain(|line| line.starts_with("PATCH"));
    assert_eq!(lines, patches[1..2]);
}

#[tokio::test]
async fn assumed_group_whose_members_arrive_one_by_one_has_not_failed() {
    let settings = json!({"scope": "all", "membersPerPatch": 2});
    let (server, service) = started_with(&group_of(&[1, 2]), settings).await;
    service.answer_next("PATCH", "/Groups/g3", Reply::status(400));
    let report = server.cycle().await;
    assert_eq!(report["result"], "completed");
    assert_eq!(entry(&report, 11)["action"], "created");
    assert_eq!(entry(&report, 11)["error"], Value::Null);
    let exchanges = report["exchanges"].as_array().expect("a list");
    let refused = exchanges.iter().find(|one| one["status"] == 400);
    let reaction = &refused.expect("the refused PATCH")["reaction"];
    assert_eq!(
        (&reaction["action"], &reaction["code"]),
        (&json!("continued"), &json!("http_error"))
    );
    assert_eq!(lines_of_cycle(&server, &service).await, [""; 0]);
}

#[tokio::test]
async fn assumed_refused_removal_of_two_members_is_sent_again_by_the_next_cycle() {
    let settings = json!({"scope": "all", "membersPerPatch": 2});
    let (server, service) = started_with(&group_of(&[1, 2]), settings).await;
    server.cycle().await;
    for user in [1, 2] {
        change_member(&server, user, false).await;
    }
    for _ in 0..3 {
        service.answer_next("PATCH", "/Groups/g3", Reply::status(400));
    }
    server.cycle().await;
    let mut lines = lines_of_cycle(&server, &service).await;
    lines.retain(|line| line.contains(r#""value":[{"value":"u1"},{"value":"u2"}]"#));
    assert_eq!(lines.len(), 1);
}

#[tokio::test]
async fn assumed_member_without_a_clear_result_shares_no_patch_with_others() {
    let settings = json!({"scope": "all", "membersPerPatch": 2});
    let (server, service) = started_with(&group_of(&[]), settings).await;
    server.cycle().await;
    for user in [1, 2] {
        change_member(&server, user, true).await;
    }
    service.answer_next("PATCH", "/Groups/g3", Reply::status(503));
    server.cycle().await;
    server.add_user(3, "cleo@alpha.test").await;
    change_member(&server, 3, true).await;
    let mut lines = lines_of_cycle(&server, &service).await;
    lines.retain(|line| line.starts_with("PATCH"));
    assert_eq!(lines.len(), 3, "{lines:?}");
}

#[tokio::test]
async fn assumed_deleted_group_leaves_the_user_with_the_same_target_id_a_member() {
    let (server, service) = started_with(&group_of(&[1]), json!({"scope": "all"})).await;
    server.cycle().await;
    let other = json!({"id": object(12), "displayName": "Other"});
    server.client.change(Method::POST, "/groups", &other).await;
    service.answer_next("POST", "/Groups", Reply::json(201, &json!({"id": "u1"})));
    server.cycle().await;
    let other = format!("/groups/{}", object(12));
    server
        .client
        .change(Method::DELETE, &other, &Value::Null)
        .await;
    change_member(&server, 1, false).await;
    let lines = lines_of_cycle(&server, &service).await;
    assert!(lines.contains(&"DELETE /Groups/u1".to_owned()), "{lines:?}");
    let last = lines.last().expect("a PATCH");
    assert!(
        last.contains(r#""op":"Remove""#) && last.contains("\"u1\""),
        "{lines:?}"
    );
}

#[tokio::test]
async fn assumed_group_that_takes_a_resource_removes_the_members_of_the_earlier_one() {
    for is_deleted in [false, true] {
        let mut seed = group_of(&[1, 2]);
        let other = json!({"id": object(12), "displayName": "Team", "members": [object(2)]});
        push(&mut seed, "groups", other);
        push(&mut seed, "appRoleAssignments", assignment(103, 11));
        let settings = json!({"skipOutOfScopeDeletions": true});
        let (server, service) = started_with(&seed, settings).await;
        server.cycle().await;
        server.unassign(103).await;
        if is_deleted {
            server.cycle().await;
            let earlier = format!("/groups/{}", object(11));
            server
                .client
                .change(Method::DELETE, &earlier, &Value::Null)
                .await;
            service.answer_next("GET", "/Users", Reply::status(503));
            server.cycle().await;
        }
        server.assign(104, 12).await;
        let lines = lines_of_cycle(&server, &service).await;
        let patches: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("members\","))
            .collect();
        assert_eq!(
            patches,
            [
                r#"PATCH /Groups/g3 [{"op":"Add","path":"members","value":[{"$ref":null,"value":"u2"}]}]"#,
                r#"PATCH /Groups/g3 [{"op":"Remove","path":"members","value":[{"value":"u1"}]}]"#,
            ]
        );
    }
}

#[tokio::test]
async fn assumed_manager_whose_resource_went_to_another_user_is_cleared() {
    let (server, service) = started(json!({})).await;
    server.change_user(2, json!({"manager": object(1)})).await;
    server.cycle().await;
    server.unassign(101).await;
    server.cycle().await;
    let name = json!({"userPrincipalName": "old@alpha.test"});
    server.change_user(1, name).await;
    server.add_user(3, ADA).await;
    let report = server
        .run_job("on-demand", json!({"userId": object(3)}))
        .await;
    assert_eq!(entry(&report, 3)["targetId"], "u1");
    service.target.take();
    let report = server.cycle().await;
    assert_eq!(entry(&report, 2)["references"][0]["outcome"], "deferred");
    let clearing =
        format!(r#"PATCH /Users/u2 [{{"op":"Replace","path":"{ENTERPRISE}:manager","value":""}}]"#);
    assert_eq!(service.target.take_lines().last(), Some(&clearing));
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines, ["GET /Users/u2"]);
}

#[tokio::test]
async fn assumed_manager_whose_resource_goes_to_another_user_in_a_cycle_is_cleared_by_it() {
    let (server, service) = started(json!({})).await;
    server.change_user(2, json!({"manager": object(1)})).await;
    server.cycle().await;
    server.unassign(101).await;
    server.cycle().await;
    let name = json!({"userPrincipalName": "old@alpha.test"});
    server.change_user(1, name).await;
    server.add_user(3, ADA).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 3)["targetId"], "u1");
    assert_eq!(entry(&report, 2)["references"][0]["outcome"], "deferred");
    assert_eq!(service.users()[1][ENTERPRISE]["manager"]["value"], "");
}

#[tokio::test]
async fn assumed_users_get_the_new_id_of_a_manager_whose_link_a_new_token_removed() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    let url = &service.target.url;
    server.put_job(url, json!({"secretToken": "u2"})).await;
    server.put_job(url, json!({"secretToken": "other"})).await;
    service.remove_user("u2");
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines.last(), Some(&manager_patch("u1", "u3")));
}

#[tokio::test]
async fn assumed_user_out_of_scope_gets_the_new_id_of_the_manager_after_the_return() {
    let (server, service) = started(json!({})).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    server.cycle().await;
    server.unassign(101).await;
    service.remove_user("u2");
    server
        .run_job("on-demand", json!({"userId": object(2)}))
        .await;
    server.assign(101, 1).await;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines.last(), Some(&manager_patch("u1", "u3")));
}

#[tokio::test]
async fn assumed_group_with_the_object_id_of_a_purged_user_is_another_object() {
    let (server, service) = started(json!({"scope": "all"})).await;
    server.cycle().await;
    server.delete_user(1).await;
    server.purge_user(1).await;
    let group = json!({"id": object(1), "displayName": "Team"});
    server.client.change(Method::POST, "/groups", &group).await;
    service.target.take();
    let group = json!({"groupId": object(1)});
    server.run_job("on-demand", group).await;
    let lines = service.target.take_lines();
    assert!(lines[0].starts_with("GET /Groups?"), "{lines:?}");
    service.answer_next("DELETE", "/Users/u1", Reply::status(500));
    let report = server.cycle().await;
    assert_eq!(report["objects"][0]["type"], "user");
    assert_eq!(report["objects"][0]["action"], "failed");
    assert_eq!(service.groups().len(), 1);
    assert_eq!(server.cycle().await["counts"]["deleted"], 1);
}

#[tokio::test]
async fn linked_user_without_a_value_to_match_by_fails_when_the_resource_is_gone() {
    let settings = json!({"matching": {"users": "externalId"}, "mappings": {"users": [
        {"path": "active", "source": "accountEnabled"},
        {"path": "userName", "source": "userPrincipalName"},
        {"path": "externalId", "source": "mail"}]}});
    let (server, service) = started(settings).await;
    server.change_user(1, json!({"mail": ADA})).await;
    server.cycle().await;
    service.remove_user("u1");
    server.change_user(1, json!({"mail": null})).await;
    let report = server.cycle().await;
    let read = &report["exchanges"][1]["reaction"];
    assert_eq!(read["action"], "object_failed");
    assert_eq!(read["code"], "no_matching_value");
    assert_eq!(entry(&report, 1)["error"]["code"], "no_matching_value");
}

#[tokio::test]
async fn new_token_that_a_stored_id_holds_is_in_no_report() {
    let seed = group_of(&[1]);
    let (server, service) = started_with(&seed, json!({"scope": "all"})).await;
    server.cycle().await;
    let settings = json!({"scope": "all", "secretToken": "u1"});
    server.put_job(&service.target.url, settings).await;
    let earlier = control(&server, Method::GET, "/runs/1", &Value::Null).await;
    assert_eq!(earlier.status, StatusCode::NOT_FOUND);
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["error"]["code"], "invalid_response");
    let text = report.to_string();
    assert!(!text.contains("/u1") && !text.contains("\"u1\""), "{text}");
}
