use hyper::Method;
use serde_json::{Value, json};

use crate::scim_target::{
    JOB, Received, Reply, ScimService, assignment, directory, entry, is_probe,
};
use crate::support::{TENANT, TestServer, object};

const FLAGGED: &str = "/?aadOptscim062020";
const NOTHING: [&str; 0] = [];

/// A server whose application has the group Team, object ID 11, with Ada and
/// Ben as members, and a target.
async fn started(query: &str, settings: Value) -> (TestServer, ScimService) {
    let mut seed = directory();
    let tenant = &mut seed["tenants"][0];
    tenant["groups"] = json!([
        {"id": object(11), "displayName": "Team", "members": [object(1), object(2)]},
        {"id": object(12), "displayName": "Nested"},
    ]);
    tenant["appRoleAssignments"] = json!([assignment(101, 11)]);
    let server = TestServer::seeded(&seed).await;
    let service = ScimService::start().await;
    let url = format!("{}{query}", service.target.url);
    server.put_job(&url, settings).await;
    (server, service)
}

async fn group_lines(server: &TestServer, service: &ScimService) -> Vec<String> {
    service.target.take();
    let report = server.cycle().await;
    assert_eq!(report["result"], "completed", "{report}");
    let mut lines = service.target.take_lines();
    lines.retain(|line| line.contains("/Groups"));
    lines
}

async fn change_group(server: &TestServer, method: Method, path: &str, body: Value) {
    let path = format!("/groups/{}{path}", object(11));
    server.client.change(method, &path, &body).await;
}

const LOOKUP: &str = r#"GET /Groups?excludedAttributes=members&filter=displayName eq "Team""#;

fn creation() -> String {
    format!(
        concat!(
            r#"POST /Groups {{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group","#,
            r#""http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"],"#,
            r#""externalId":"{}","displayName":"Team","meta":{{"resourceType":"Group"}}}}"#,
        ),
        object(11)
    )
}

/// Creates, renames, and deletes a group, and changes its members, one after
/// the other. The operations add the first member, add the second, rename the
/// group, and remove the first member.
async fn assert_life_cycle(query: &str, operations: [&str; 4]) {
    let [add_first, add_second, rename, remove] = operations;
    let (server, service) = started(query, json!({})).await;
    let patch = |operations: &str| format!("PATCH /Groups/g3 {operations}");
    assert_eq!(
        group_lines(&server, &service).await,
        [
            LOOKUP.to_owned(),
            creation(),
            patch(add_first),
            patch(add_second)
        ]
    );
    change_group(&server, Method::PATCH, "", json!({"displayName": "Crew"})).await;
    assert_eq!(
        group_lines(&server, &service).await,
        [
            "GET /Groups/g3?excludedAttributes=members".to_owned(),
            patch(rename)
        ]
    );
    let member = format!("/members/{}", object(1));
    change_group(&server, Method::DELETE, &member, Value::Null).await;
    assert_eq!(group_lines(&server, &service).await, [patch(remove)]);
    change_group(&server, Method::DELETE, "", Value::Null).await;
    assert_eq!(
        group_lines(&server, &service).await,
        ["DELETE /Groups/g3".to_owned()]
    );
    assert_eq!(group_lines(&server, &service).await, NOTHING);
}

#[tokio::test]
async fn documented_group_requests_create_rename_and_delete_it_and_change_its_members() {
    let operations = [
        r#"[{"op":"Add","path":"members","value":[{"$ref":null,"value":"u1"}]}]"#,
        r#"[{"op":"Add","path":"members","value":[{"$ref":null,"value":"u2"}]}]"#,
        r#"[{"op":"Replace","path":"displayName","value":"Crew"}]"#,
        r#"[{"op":"Remove","path":"members","value":[{"value":"u1"}]}]"#,
    ];
    assert_life_cycle("", operations).await;
}

#[tokio::test]
async fn assumed_group_requests_of_the_flagged_dialect_do_the_same_in_its_form() {
    let operations = [
        r#"[{"op":"add","path":"members","value":[{"$ref":null,"value":"u1"}]}]"#,
        r#"[{"op":"add","path":"members","value":[{"$ref":null,"value":"u2"}]}]"#,
        r#"[{"op":"replace","path":"displayName","value":"Crew"}]"#,
        r#"[{"op":"remove","path":"members[value eq \"u1\"]"}]"#,
    ];
    assert_life_cycle(FLAGGED, operations).await;
}

#[tokio::test]
async fn assumed_deletion_follows_when_a_group_leaves_the_scope() {
    let (server, service) = started("", json!({})).await;
    server.cycle().await;
    server.unassign(101).await;
    assert_eq!(group_lines(&server, &service).await, ["DELETE /Groups/g3"]);
}

#[tokio::test]
async fn assumed_batches_hold_as_many_members_as_the_job_says() {
    for (query, add, remove) in [
        (
            "",
            r#"[{"op":"Add","path":"members","value":[{"$ref":null,"value":"u1"},{"$ref":null,"value":"u2"}]}]"#,
            r#"[{"op":"Remove","path":"members","value":[{"value":"u1"},{"value":"u2"}]}]"#,
        ),
        (
            FLAGGED,
            r#"[{"op":"add","path":"members","value":[{"$ref":null,"value":"u1"},{"$ref":null,"value":"u2"}]}]"#,
            r#"[{"op":"remove","path":"members[value eq \"u1\"]"},{"op":"remove","path":"members[value eq \"u2\"]"}]"#,
        ),
    ] {
        let settings = json!({"membersPerPatch": 2, "scope": "all"});
        let (server, service) = started(query, settings).await;
        let lines = group_lines(&server, &service).await;
        assert_eq!(lines.last(), Some(&format!("PATCH /Groups/g3 {add}")));
        for member in [1, 2] {
            let member = format!("/members/{}", object(member));
            change_group(&server, Method::DELETE, &member, Value::Null).await;
        }
        let lines = group_lines(&server, &service).await;
        assert_eq!(lines, [format!("PATCH /Groups/g3 {remove}")]);
    }
}

#[tokio::test]
async fn assumed_nested_group_is_skipped_and_a_purged_member_leaves_without_a_request() {
    let (server, service) = started("", json!({})).await;
    change_group(&server, Method::POST, "/members", json!({"id": object(12)})).await;
    let report = server.cycle().await;
    let references = entry(&report, 11)["references"].as_array().expect("a list");
    let nested = json!({"attribute": "members", "objectId": object(12), "outcome": "skipped"});
    assert!(references.contains(&nested), "{references:?}");
    server.delete_user(1).await;
    assert_eq!(group_lines(&server, &service).await, NOTHING);
    server.purge_user(1).await;
    assert_eq!(group_lines(&server, &service).await, NOTHING);
}

#[tokio::test]
async fn assumed_member_who_failed_joins_the_group_once_the_user_is_linked() {
    let (server, service) = started("", json!({})).await;
    service.answer_next("POST", "/Users", Reply::status(500));
    let report = server.cycle().await;
    let team = entry(&report, 11);
    assert_eq!(team["action"], "created");
    assert_eq!(team["references"][0]["outcome"], "deferred");
    let patch =
        r#"PATCH /Groups/g2 [{"op":"Add","path":"members","value":[{"$ref":null,"value":"u3"}]}]"#;
    assert_eq!(group_lines(&server, &service).await, [patch]);
}

#[tokio::test]
async fn assumed_missing_group_is_created_again_with_all_its_members() {
    let (server, service) = started("", json!({})).await;
    server.cycle().await;
    service.clear();
    server
        .client
        .change(Method::POST, &format!("{JOB}/restart"), &json!({}))
        .await;
    let lines = group_lines(&server, &service).await;
    let member = |id| {
        format!(
            r#"PATCH /Groups/g6 [{{"op":"Add","path":"members","value":[{{"$ref":null,"value":"{id}"}}]}}]"#
        )
    };
    let expected = [
        "GET /Groups/g3?excludedAttributes=members".to_owned(),
        LOOKUP.to_owned(),
        creation(),
        member("u4"),
        member("u5"),
    ];
    assert_eq!(lines, expected);
}

#[tokio::test]
async fn documented_job_without_groups_sends_nothing_to_their_endpoint() {
    let (server, service) = started("", json!({"provisionGroups": false})).await;
    server.run_job("test-connection", json!({})).await;
    server.cycle().await;
    let requests = service.target.take();
    assert!(
        requests
            .iter()
            .all(|request| request.path.starts_with("/Users"))
    );
}

#[tokio::test]
async fn assumed_test_connection_probes_by_the_attributes_that_the_job_matches_by() {
    for (settings, attribute) in [
        (json!({}), "displayName"),
        (json!({"matching": {"groups": "externalId"}}), "externalId"),
    ] {
        let (server, service) = started("", settings).await;
        let report = server.run_job("test-connection", json!({})).await;
        assert_eq!(report["kind"], "test_connection");
        assert_eq!(report["result"], "completed");
        let requests = service.target.take();
        assert!(requests.iter().all(is_probe), "{requests:?}");
        let paths: Vec<_> = requests.iter().map(Received::decoded_path).collect();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].starts_with(r#"/Users?filter=userName eq ""#));
        let group = format!(r#"/Groups?excludedAttributes=members&filter={attribute} eq ""#);
        assert!(paths[1].starts_with(&group), "{paths:?}");
        let values = [0, 1].map(|probe| paths[probe].rsplit_once(" eq ").expect("a filter").1);
        assert_ne!(values[0], values[1]);
        let evidence = [0, 1].map(|probe| &report["exchanges"][probe]["reaction"]["evidence"]);
        assert_eq!(evidence, ["observed", "documented"]);
    }
}

#[tokio::test]
async fn assumed_on_demand_members_are_sent_once_in_the_order_of_their_creation() {
    let (server, service) = started("", json!({})).await;
    server.add_user(9, "nia@alpha.test").await;
    server.add_user(8, "max@alpha.test").await;
    let members = format!("/groups/{}/members", object(11));
    for user in [9, 8] {
        let member = json!({"id": object(user)});
        server.client.change(Method::POST, &members, &member).await;
        server
            .run_job("on-demand", json!({"userId": object(user)}))
            .await;
    }
    service.target.take();
    let body = json!({"groupId": object(11), "memberIds": [object(8), object(9), object(8)]});
    let report = server.run_job("on-demand", body).await;
    let sent = entry(&report, 11)["references"].as_array().expect("a list");
    let sent: Vec<_> = sent.iter().map(|one| &one["objectId"]).collect();
    assert_eq!(sent, [&json!(object(9)), &json!(object(8))]);
}

#[tokio::test]
async fn assumed_on_demand_run_sends_a_group_with_the_named_members_only() {
    let (server, service) = started("", json!({})).await;
    for user in [1, 2] {
        server
            .run_job("on-demand", json!({"userId": object(user)}))
            .await;
    }
    service.target.take();
    let body = json!({"groupId": object(11), "memberIds": [object(2)]});
    let report = server.run_job("on-demand", body).await;
    assert_eq!(entry(&report, 11)["action"], "created");
    let patch =
        r#"PATCH /Groups/g3 [{"op":"Add","path":"members","value":[{"$ref":null,"value":"u2"}]}]"#;
    assert_eq!(service.target.take_lines(), [LOOKUP, &creation(), patch]);
    let on_demand = format!("/tenants/{TENANT}{JOB}/on-demand");
    for (body, field) in [
        (json!({}), "userId"),
        (json!({"userId": object(9)}), "userId"),
        (json!({"groupId": object(1)}), "groupId"),
        (json!({"userId": object(1), "memberIds": []}), "userId"),
        (
            json!({"groupId": object(11), "memberIds": [object(12)]}),
            "memberIds[0]",
        ),
        (
            json!({"groupId": object(11), "memberIds": vec![object(1); 6]}),
            "at most 5",
        ),
    ] {
        let refused = server.client.control(Method::POST, &on_demand, &body).await;
        assert_eq!(refused.status, 400, "{body}");
        assert!(refused.text.contains(field), "{}", refused.text);
    }
    let settings = json!({"provisionGroups": false});
    server.put_job(&service.target.url, settings).await;
    service.target.take();
    let body = json!({"groupId": object(11)});
    let refused = server.client.control(Method::POST, &on_demand, &body).await;
    assert_eq!(refused.status, 400);
    assert_eq!(service.target.count(), 0);
}
