use hyper::Method;
use serde_json::{Value, json};

use crate::scim_target::{ENTERPRISE, JOB, Reply, ScimService, assignment, directory, entry};
use crate::support::{TestServer, object};

const FLAGGED: &str = "/?aadOptscim062020";
const NOTHING: [&str; 0] = [];

async fn started(query: &str, settings: Value) -> (TestServer, ScimService) {
    let server = TestServer::seeded(&directory()).await;
    let service = ScimService::start().await;
    let url = format!("{}{query}", service.target.url);
    server.put_job(&url, settings).await;
    (server, service)
}

/// Runs a cycle and returns the lines of every request except the probes, with
/// the enterprise schema shortened to `{ent}`.
async fn lines_of_cycle(server: &TestServer, service: &ScimService) -> Vec<String> {
    service.target.take();
    let report = server.cycle().await;
    assert_eq!(report["result"], "completed", "{report}");
    service
        .target
        .take_lines()
        .iter()
        .map(|line| line.replace(ENTERPRISE, "{ent}"))
        .collect()
}

#[tokio::test]
async fn new_user_is_looked_up_and_created_with_the_keys_in_a_fixed_order() {
    for query in ["", FLAGGED] {
        let (server, service) = started(query, json!({})).await;
        server.unassign(102).await;
        server
            .change_user(
                1,
                json!({"givenName": "Ada", "surname": "Example", "jobTitle": "Engineer",
                "mail": "ada@mail.test", "city": "Toronto", "streetAddress": "1 Main St", "state": "ON",
                "postalCode": "A1A 1A1", "country": "Canada", "businessPhones": ["+1 555 0100", "2"],
                "mobilePhone": "+1 555 0101", "department": "Research", "employeeId": "1001",
                "accountEnabled": false}),
            )
            .await;
        let report = server.cycle().await;
        assert_eq!(report["kind"], "initial");
        assert_eq!(entry(&report, 1)["action"], "created");
        assert_eq!(entry(&report, 1)["targetId"], "u1");
        let lines = service.target.take_lines();
        assert_eq!(
            lines,
            [
                r#"GET /Users?filter=userName eq "ada@alpha.test""#.to_owned(),
                format!(
                    concat!(
                        r#"POST /Users {{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{ent}"],"#,
                        r#""externalId":"ada","userName":"ada@alpha.test","active":false,"#,
                        r#""addresses":[{{"primary":false,"type":"work","country":"Canada","formatted":null,"#,
                        r#""locality":"Toronto","postalCode":"A1A 1A1","region":"ON","streetAddress":"1 Main St"}}],"#,
                        r#""displayName":"Ada Example","#,
                        r#""emails":[{{"type":"work","value":"ada@mail.test","primary":true}}],"#,
                        r#""meta":{{"resourceType":"User"}},"#,
                        r#""name":{{"formatted":"Ada Example","familyName":"Example","givenName":"Ada"}},"#,
                        r#""phoneNumbers":[{{"primary":false,"type":"mobile","value":"+1 555 0101"}},"#,
                        r#"{{"primary":true,"type":"work","value":"+1 555 0100"}}],"title":"Engineer","#,
                        r#""{ent}":{{"department":"Research","employeeNumber":"1001"}}}}"#,
                    ),
                    ent = ENTERPRISE
                ),
            ],
            "{query}"
        );
    }
}

/// The changes of Ada's directory entry, in order, with the requests of the
/// next cycle in the default and in the flagged dialect.
fn changes() -> Vec<(Value, Vec<&'static str>, Vec<&'static str>)> {
    vec![
        (
            json!({"accountEnabled": false}),
            vec![r#"PATCH /Users/u1 [{"op":"Replace","path":"active","value":"False"}]"#],
            vec![r#"PATCH /Users/u1 [{"op":"replace","path":"active","value":false}]"#],
        ),
        (
            json!({"accountEnabled": true}),
            vec![r#"PATCH /Users/u1 [{"op":"Replace","path":"active","value":"True"}]"#],
            vec![r#"PATCH /Users/u1 [{"op":"replace","path":"active","value":true}]"#],
        ),
        (
            json!({"jobTitle": "Engineer", "mail": "ada@mail.test"}),
            vec![
                r#"PATCH /Users/u1 [{"op":"Add","path":"title","value":"Engineer"},{"op":"Add","path":"emails[type eq "work"].value","value":"ada@mail.test"}]"#,
            ],
            vec![
                r#"PATCH /Users/u1 [{"op":"replace","path":"emails[type eq "work"].value","value":"ada@mail.test"},{"op":"add","path":"title","value":"Engineer"}]"#,
            ],
        ),
        (
            json!({"jobTitle": "Lead", "mail": "ada@other.test"}),
            vec![
                r#"PATCH /Users/u1 [{"op":"Replace","path":"title","value":"Lead"},{"op":"Replace","path":"emails[type eq "work"].value","value":"ada@other.test"}]"#,
            ],
            vec![
                r#"PATCH /Users/u1 [{"op":"replace","path":"emails[type eq "work"].value","value":"ada@other.test"},{"op":"replace","path":"title","value":"Lead"}]"#,
            ],
        ),
        (
            json!({"department": "Research", "displayName": "Ada Sample", "jobTitle": "Head"}),
            vec![
                r#"PATCH /Users/u1 [{"op":"Replace","path":"displayName","value":"Ada Sample"},{"op":"Replace","path":"title","value":"Head"},{"op":"Add","path":"{ent}:department","value":"Research"}]"#,
            ],
            vec![
                r#"PATCH /Users/u1 [{"op":"add","path":"{ent}:department","value":"Research"},{"op":"replace","value":{"displayName":"Ada Sample","title":"Head"}}]"#,
            ],
        ),
        (
            json!({"userPrincipalName": "ada.s@alpha.test", "mailNickname": "ada"}),
            vec![
                r#"GET /Users?filter=userName eq "ada.s@alpha.test""#,
                r#"PATCH /Users/u1 [{"op":"Replace","path":"userName","value":"ada.s@alpha.test"}]"#,
            ],
            vec![
                r#"GET /Users?filter=userName eq "ada.s@alpha.test""#,
                r#"PATCH /Users/u1 [{"op":"replace","path":"userName","value":"ada.s@alpha.test"}]"#,
            ],
        ),
        (
            json!({"manager": object(2)}),
            vec![
                "GET /Users/u1",
                r#"PATCH /Users/u1 [{"op":"Add","path":"{ent}:manager","value":"u2"}]"#,
            ],
            vec![
                "GET /Users/u1",
                r#"PATCH /Users/u1 [{"op":"add","path":"{ent}:manager","value":"u2"}]"#,
            ],
        ),
        (
            json!({"manager": null}),
            vec![
                "GET /Users/u1",
                r#"PATCH /Users/u1 [{"op":"Replace","path":"{ent}:manager","value":""}]"#,
            ],
            vec![
                "GET /Users/u1",
                r#"PATCH /Users/u1 [{"op":"replace","path":"{ent}:manager","value":""}]"#,
            ],
        ),
        (json!({"preferredLanguage": "fr-CA"}), vec![], vec![]),
    ]
}

#[tokio::test]
async fn each_change_of_a_user_sends_the_operations_of_the_dialect_after_a_read() {
    for (query, is_flagged) in [("", false), (FLAGGED, true)] {
        let (server, service) = started(query, json!({})).await;
        lines_of_cycle(&server, &service).await;
        for (change, default, flagged) in changes() {
            server.change_user(1, change.clone()).await;
            let mut expected = vec!["GET /Users/u1".to_owned()];
            let requests = if is_flagged { flagged } else { default };
            expected.extend(
                requests
                    .iter()
                    .map(|line| line.replace(r#"eq "work"]"#, r#"eq \"work\"]"#)),
            );
            let lines = lines_of_cycle(&server, &service).await;
            assert_eq!(lines, expected, "{query} {change}");
        }
        assert_eq!(lines_of_cycle(&server, &service).await, NOTHING);
    }
}

#[tokio::test]
async fn deletion_restore_and_permanent_deletion_disable_enable_and_delete_the_user() {
    for (query, disabled, enabled) in [
        (
            "",
            r#"[{"op":"Replace","path":"active","value":"False"},{"op":"Replace","path":"userName","value":"NEW"}]"#,
            r#"[{"op":"Replace","path":"active","value":"True"},{"op":"Replace","path":"userName","value":"OLD"}]"#,
        ),
        (
            FLAGGED,
            r#"[{"op":"replace","value":{"active":false,"userName":"NEW"}}]"#,
            r#"[{"op":"replace","value":{"active":true,"userName":"OLD"}}]"#,
        ),
    ] {
        let (server, service) = started(query, json!({})).await;
        lines_of_cycle(&server, &service).await;
        let old = "ada@alpha.test";
        let new = format!("{}{old}", object(1).replace('-', ""));
        let expected = |name: &str, operations: &str| {
            [
                "GET /Users/u1".to_owned(),
                format!(r#"GET /Users?filter=userName eq "{name}""#),
                format!("PATCH /Users/u1 {operations}")
                    .replace("NEW", &new)
                    .replace("OLD", old),
            ]
        };
        server.delete_user(1).await;
        let lines = lines_of_cycle(&server, &service).await;
        assert_eq!(lines, expected(&new, disabled));
        server.restore_user(1).await;
        let lines = lines_of_cycle(&server, &service).await;
        assert_eq!(lines, expected(old, enabled));
        server.delete_user(1).await;
        server.purge_user(1).await;
        let lines = lines_of_cycle(&server, &service).await;
        assert_eq!(lines, ["GET /Users/u1", "DELETE /Users/u1"]);
        assert_eq!(lines_of_cycle(&server, &service).await, NOTHING);
    }
}

#[tokio::test]
async fn deleted_user_is_gone_for_good_once_the_clock_passes_30_days() {
    let (server, service) = started("", json!({})).await;
    server.cycle().await;
    let days = |days: u64| json!({"seconds": days * 86_400});
    server
        .client
        .change(Method::POST, "/clock/advance", &days(5))
        .await;
    server.delete_user(1).await;
    server
        .client
        .change(Method::POST, "/clock/advance", &days(29))
        .await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "disabled");
    server
        .client
        .change(Method::POST, "/clock/advance", &days(1))
        .await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "deleted");
    assert_eq!(service.users().len(), 1);
}

#[tokio::test]
async fn unassigned_user_is_disabled_once_and_managed_again_after_an_assignment() {
    let (server, service) = started("", json!({})).await;
    lines_of_cycle(&server, &service).await;
    server.unassign(101).await;
    server.change_user(1, json!({"jobTitle": "Lead"})).await;
    let patch = r#"PATCH /Users/u1 [{"op":"Replace","path":"active","value":"False"}]"#;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines, ["GET /Users/u1", patch]);
    server.change_user(1, json!({"jobTitle": "Head"})).await;
    assert_eq!(lines_of_cycle(&server, &service).await, NOTHING);
    server.assign(103, 1).await;
    let patch = r#"PATCH /Users/u1 [{"op":"Replace","path":"active","value":"True"},{"op":"Add","path":"title","value":"Head"}]"#;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines, ["GET /Users/u1", patch]);
    server.unassign(103).await;
    lines_of_cycle(&server, &service).await;
    server.delete_user(1).await;
    server.purge_user(1).await;
    assert_eq!(lines_of_cycle(&server, &service).await, NOTHING);
}

#[tokio::test]
async fn skipped_out_of_scope_deletion_sends_nothing_when_a_user_leaves_the_scope() {
    let (server, service) = started("", json!({"skipOutOfScopeDeletions": true})).await;
    server.cycle().await;
    server.unassign(101).await;
    service.target.take();
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "skipped");
    assert_eq!(report["counts"]["skipped"], 1);
    assert_eq!(service.target.take_lines(), NOTHING);
}

#[tokio::test]
async fn scope_covers_direct_members_of_an_assigned_group_and_all_covers_everyone() {
    let mut seed = directory();
    let tenant = &mut seed["tenants"][0];
    tenant["users"]
        .as_array_mut()
        .expect("users")
        .push(json!({"id": object(3), "userPrincipalName": "cleo@alpha.test"}));
    tenant["groups"] = json!([
        {"id": object(11), "displayName": "Outer", "members": [object(1), object(12)]},
        {"id": object(12), "displayName": "Inner", "members": [object(2)]},
    ]);
    tenant["appRoleAssignments"] = json!([assignment(101, 11)]);
    let server = TestServer::seeded(&seed).await;
    let service = ScimService::start().await;
    let settings = json!({"provisionGroups": false});
    server.put_job(&service.target.url, settings).await;
    let report = server.cycle().await;
    assert_eq!(report["counts"]["created"], 1, "{report}");
    assert_eq!(entry(&report, 1)["action"], "created");
    let settings = json!({"provisionGroups": false, "scope": "all"});
    server.put_job(&service.target.url, settings).await;
    let report = server.cycle().await;
    assert_eq!(report["kind"], "initial", "a new scope starts again");
    assert_eq!(report["counts"]["created"], 2);
    assert_eq!(report["counts"]["unchanged"], 1);
}

#[tokio::test]
async fn existing_user_is_linked_by_the_lookup_and_only_differences_are_sent() {
    let (server, service) = started("", json!({})).await;
    service.add_user(
        json!({"id": "old", "userName": "ada@alpha.test", "active": true,
        "externalId": "ada", "title": "Clerk"}),
    );
    server.unassign(102).await;
    let report = server.cycle().await;
    let ada = entry(&report, 1);
    assert_eq!(ada["action"], "updated");
    assert_eq!(ada["targetId"], "old");
    assert_eq!(ada["notCleared"], json!(["title"]));
    assert_eq!(
        service.target.take_lines(),
        [
            r#"GET /Users?filter=userName eq "ada@alpha.test""#,
            r#"PATCH /Users/old [{"op":"Add","path":"displayName","value":"Ada Example"}]"#,
        ]
    );
}

#[tokio::test]
async fn user_who_matches_two_resources_or_takes_a_name_in_use_fails_but_is_disabled() {
    let (server, service) = started("", json!({})).await;
    for id in ["first", "second"] {
        service.add_user(json!({"id": id, "userName": "ada@alpha.test"}));
    }
    let report = server.cycle().await;
    assert_eq!(report["result"], "completed_with_failures");
    assert_eq!(entry(&report, 1)["error"]["code"], "ambiguous_match");
    assert_eq!(entry(&report, 2)["action"], "created");
    service.add_user(json!({"id": "taken", "userName": "b@alpha.test"}));
    let change = json!({"userPrincipalName": "b@alpha.test", "accountEnabled": false});
    server.change_user(2, change).await;
    for patches in [
        [r#"PATCH /Users/u1 [{"op":"Replace","path":"active","value":"False"},{"op":"Replace","path":"externalId","value":"b"}]"#].as_slice(),
        &[],
    ] {
        service.target.take();
        let report = server.cycle().await;
        assert_eq!(entry(&report, 2)["error"]["code"], "ambiguous_match");
        let lines = service.target.take_lines();
        let sent: Vec<_> = lines
            .iter()
            .filter(|line| line.starts_with("PATCH"))
            .collect();
        assert_eq!(sent, patches);
    }
}

#[tokio::test]
async fn missing_resource_is_created_again_and_linked_anew() {
    let (server, service) = started("", json!({})).await;
    server.cycle().await;
    service.clear();
    service.target.take();
    server.change_user(1, json!({"jobTitle": "Lead"})).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["targetId"], "u3");
    assert_eq!(report["exchanges"][1]["reaction"]["action"], "relinked");
    let lines = service.target.take_lines();
    let starts: Vec<_> = lines
        .iter()
        .map(|line| line.split(" {").next().unwrap_or_default())
        .collect();
    let lookup = r#"GET /Users?filter=userName eq "ada@alpha.test""#;
    assert_eq!(starts, ["GET /Users/u1", lookup, "POST /Users"]);
}

#[tokio::test]
async fn manager_who_is_not_linked_is_deferred_until_a_later_cycle() {
    let (server, service) = started("", json!({})).await;
    server.unassign(102).await;
    server.change_user(1, json!({"manager": object(2)})).await;
    let report = server.cycle().await;
    let deferred = json!([{"attribute": "manager", "objectId": object(2), "outcome": "deferred"}]);
    assert_eq!(entry(&report, 1)["references"], deferred);
    server.assign(103, 2).await;
    service.target.take();
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["references"][0]["outcome"], "added");
    assert_eq!(entry(&report, 1)["action"], "updated");
    let patch =
        format!(r#"PATCH /Users/u1 [{{"op":"Add","path":"{ENTERPRISE}:manager","value":"u2"}}]"#);
    assert_eq!(service.target.take_lines().last(), Some(&patch));
}

#[tokio::test]
async fn mapping_takes_the_first_value_of_a_list_a_constant_the_join_or_the_object_id() {
    let mappings = json!({"users": [
        {"path": "active", "source": "accountEnabled"},
        {"path": "userName", "source": ["mail", "userPrincipalName"]},
        {"path": "externalId", "source": "objectId"},
        {"path": "userType", "source": {"constant": "Employee"}},
        {"path": "displayName", "source": {"join": ["givenName", "surname"]}},
    ]});
    let settings = json!({"mappings": mappings, "matching": {"users": "externalId"}});
    let (server, service) = started("", settings).await;
    let change = json!({"mail": "ada@mail.test", "givenName": "Ada", "surname": "Byron"});
    server.change_user(1, change).await;
    server.cycle().await;
    let users = service.users();
    assert_eq!(users[0]["userName"], "ada@mail.test");
    assert_eq!(users[0]["externalId"], object(1));
    assert_eq!(users[0]["userType"], "Employee");
    assert_eq!(users[0]["displayName"], "Ada Byron");
    assert_eq!(users[1]["userName"], "ben@alpha.test");
    let lookup = format!(r#"GET /Users?filter=externalId eq "{}""#, object(1));
    let requests = service.target.take();
    assert!(requests.iter().any(|request| request.line() == lookup));
    let job = server.client.read(JOB).await;
    assert_eq!(job["mappings"]["users"], mappings["users"]);
}

#[tokio::test]
async fn user_without_a_value_to_match_by_fails_without_a_request() {
    let settings = json!({"mappings": {"users": [
        {"path": "active", "source": "accountEnabled"}, {"path": "userName", "source": "mail"},
    ]}});
    let (server, service) = started("", settings).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["error"]["code"], "no_matching_value");
    assert_eq!(service.target.take_lines(), NOTHING);
}

#[tokio::test]
async fn restart_visits_every_user_again_and_can_forget_the_links() {
    let (server, service) = started("", json!({})).await;
    lines_of_cycle(&server, &service).await;
    let restart = format!("{JOB}/restart");
    server
        .client
        .change(Method::POST, &restart, &json!({}))
        .await;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(lines, ["GET /Users/u1", "GET /Users/u2"]);
    let reset = json!({"resetLinks": true});
    server.client.change(Method::POST, &restart, &reset).await;
    let lines = lines_of_cycle(&server, &service).await;
    assert_eq!(
        lines,
        [
            r#"GET /Users?filter=userName eq "ada@alpha.test""#,
            r#"GET /Users?filter=userName eq "ben@alpha.test""#,
        ]
    );
}

#[tokio::test]
async fn on_demand_run_serves_one_user_and_leaves_the_next_cycle_as_it_was() {
    let (server, service) = started("", json!({})).await;
    server
        .change_user(1, json!({"accountEnabled": false, "manager": object(2)}))
        .await;
    server
        .run_job("on-demand", json!({"userId": object(2)}))
        .await;
    let report = server
        .run_job("on-demand", json!({"userId": object(1)}))
        .await;
    assert_eq!(report["kind"], "on_demand");
    assert_eq!(entry(&report, 1)["action"], "created");
    let lines = service.target.take_lines();
    assert!(
        lines
            .last()
            .is_some_and(|line| line.starts_with("PATCH /Users/u2")),
        "the manager follows without another read: {lines:?}"
    );
    server.unassign(101).await;
    let report = server
        .run_job("on-demand", json!({"userId": object(1)}))
        .await;
    assert_eq!(entry(&report, 1)["action"], "unchanged");
    assert_eq!(server.cycle().await["kind"], "initial");
}

#[tokio::test]
async fn on_demand_run_refuses_a_deleted_and_a_restored_user() {
    let (server, _service) = started("", json!({})).await;
    server.cycle().await;
    server.delete_user(1).await;
    let path = format!("/tenants/{}{JOB}/on-demand", crate::support::TENANT);
    let body = json!({"userId": object(1)});
    for state in ["deleted", "restored"] {
        let refused = server.client.control(Method::POST, &path, &body).await;
        assert_eq!(refused.status, 400, "{state}");
        assert_eq!(refused.json()["error"]["code"], "notSupportedOnDemand");
        assert!(refused.text.contains(state), "{}", refused.text);
        if state == "deleted" {
            server.restore_user(1).await;
        }
    }
    server.cycle().await;
    server.run_job("on-demand", body).await;
}

#[tokio::test]
async fn user_who_left_the_scope_and_the_target_is_skipped_and_not_created_again() {
    let (server, service) = started("", json!({})).await;
    server.cycle().await;
    server.unassign(101).await;
    service.clear();
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "skipped");
    server.assign(103, 1).await;
    let report = server.cycle().await;
    assert_eq!(entry(&report, 1)["action"], "created");
}

#[tokio::test]
async fn new_manager_replaces_the_old_one_with_an_addition() {
    let mut seed = directory();
    let users = seed["tenants"][0]["users"].as_array_mut().expect("users");
    users.push(json!({"id": object(3), "userPrincipalName": "cleo@alpha.test"}));
    let server = TestServer::seeded(&seed).await;
    let service = ScimService::start().await;
    let settings = json!({"scope": "all"});
    server.put_job(&service.target.url, settings).await;
    for (manager, target_id) in [(2, "u2"), (3, "u3")] {
        server
            .change_user(1, json!({"manager": object(manager)}))
            .await;
        let lines = lines_of_cycle(&server, &service).await;
        let patch = format!(
            r#"PATCH /Users/u1 [{{"op":"Add","path":"{{ent}}:manager","value":"{target_id}"}}]"#
        );
        assert_eq!(lines.last(), Some(&patch));
    }
}

#[tokio::test]
async fn new_name_that_finds_only_the_user_is_sent() {
    let (server, service) = started("", json!({})).await;
    server.cycle().await;
    let change = json!({"userPrincipalName": "ADA@alpha.test", "mailNickname": "ada"});
    server.change_user(1, change).await;
    let ada = service.users()[0].clone();
    service.answer_next("GET", "ADA@alpha.test", Reply::list(&[ada]));
    let lines = lines_of_cycle(&server, &service).await;
    let patch = r#"PATCH /Users/u1 [{"op":"Replace","path":"userName","value":"ADA@alpha.test"}]"#;
    assert_eq!(lines.last().map(String::as_str), Some(patch));
}

#[tokio::test]
async fn unreadable_manager_is_cleared_and_names_match_in_any_case() {
    for (manager, sends) in [
        (json!({"Value": "m1"}), true),
        (json!({"displayName": "Boss"}), true),
        (json!({"value": ""}), false),
        (json!({}), false),
    ] {
        let (server, service) = started("", json!({})).await;
        server.cycle().await;
        server.restart_job().await;
        let mut ada = service.users()[0].clone();
        ada[ENTERPRISE.to_uppercase()] = json!({"Manager": manager});
        for _ in 0..=usize::from(sends) {
            service.answer_next("GET", "/Users/u1", Reply::json(200, &ada));
        }
        let lines = lines_of_cycle(&server, &service).await;
        let is_sent = lines.iter().any(|line| line.contains(":manager"));
        assert_eq!(is_sent, sends, "{manager}");
    }
}
