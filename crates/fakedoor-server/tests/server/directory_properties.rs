//! The properties, owners, and roles of the directory in the control API and in
//! the seed.

use hyper::Method;
use serde_json::{Value, json};

use crate::support::{
    API, CLIENT, SECRET, SOME_TIME, TENANT, TestServer, object, seed, with_marked_times,
};

const GLOBAL_ADMINISTRATOR: &str = "62e90394-69f5-4237-9190-012177145e10";
const USER_ADMINISTRATOR: &str = "fe930be7-5e62-47db-91af-98c3a49a38b1";
const GRAPH: &str = "00000003-0000-0000-c000-000000000000";
const NO_ROLE: &str = "00000000-0000-0000-0000-000000000000";

/// The seed with two users, 1 and 2, a group, 3, and an application, 4 with the
/// service principal 5. Each of the last three has owners, who come later in
/// the seed for the group.
fn owned_seed() -> Value {
    let mut seed = seed();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][0]["id"] = json!(object(1));
    tenant["users"][1]["id"] = json!(object(2));
    tenant["groups"] = json!([{"id": object(3), "displayName": "Buyers",
        "description": "Who buys", "mailNickname": "buyers", "owners": [object(1), object(5)]}]);
    tenant["applications"][0]["id"] = json!(object(4));
    tenant["applications"][0]["owners"] = json!([object(2)]);
    tenant["servicePrincipals"][0]["id"] = json!(object(5));
    tenant["servicePrincipals"][0]["owners"] = json!([object(1)]);
    tenant["roleAssignments"] = json!([{"id": object(6), "principalId": object(1),
        "roleDefinitionId": GLOBAL_ADMINISTRATOR}]);
    seed
}

/// Sends each body and checks the status and the start of the message.
async fn assert_refused(server: &TestServer, cases: &[(Method, &str, Value, u16, &str)]) {
    for (method, path, body, status, message) in cases {
        let path = format!("/tenants/{TENANT}{path}");
        let answer = server.client.control(method.clone(), &path, body).await;
        assert_eq!(answer.status.as_u16(), *status, "{body}: {}", answer.text);
        let error = answer.json();
        let text = error["error"]["message"].as_str().expect("a message");
        assert!(text.starts_with(message), "{body}: {text}");
    }
}

#[tokio::test]
async fn properties_and_owners_of_the_seed_are_shown() {
    let server = TestServer::seeded(&owned_seed()).await;
    let group = server.client.read(&format!("/groups/{}", object(3))).await;
    let expected = json!({"id": object(3), "displayName": "Buyers", "description": "Who buys",
        "mailNickname": "buyers", "securityEnabled": true, "mailEnabled": false,
        "createdDateTime": SOME_TIME, "deletedDateTime": null,
        "owners": [object(1), object(5)]});
    assert_eq!(with_marked_times(group), expected);
    let application = server.client.read(&format!("/applications/{CLIENT}")).await;
    assert_eq!(application["owners"], json!([object(2)]));
    assert_eq!(application["passwordCredentials"][0]["hint"], SECRET[..3]);
    let principal = server
        .client
        .read(&format!("/servicePrincipals/{CLIENT}"))
        .await;
    let expected = json!({"id": object(5), "appId": CLIENT, "accountEnabled": true,
        "appRoleAssignmentRequired": false, "createdDateTime": SOME_TIME,
        "deletedDateTime": null, "owners": [object(1)]});
    assert_eq!(with_marked_times(principal), expected);
}

#[tokio::test]
async fn object_that_was_read_can_be_changed_and_sent_back() {
    let server = TestServer::seeded(&owned_seed()).await;
    for (path, name, value) in [
        (format!("/users/{}", object(1)), "officeLocation", "B-12"),
        (format!("/groups/{}", object(3)), "description", "Others"),
        (format!("/applications/{CLIENT}"), "displayName", "Renamed"),
    ] {
        let mut read = server.client.read(&path).await;
        read[name] = json!(value);
        let changed = server.client.change(Method::PATCH, &path, &read).await;
        assert_eq!(changed.json(), read, "{path}");
    }
    let path = format!("/servicePrincipals/{CLIENT}");
    let read = server.client.read(&path).await;
    let changed = server.client.change(Method::PATCH, &path, &read).await;
    assert_eq!(changed.json(), read);
}

/// The names of the lists of a tenant, in an order in which their objects can
/// be created.
const LISTS: [&str; 8] = [
    "users",
    "applications",
    "servicePrincipals",
    "groups",
    "appRoleAssignments",
    "oauth2PermissionGrants",
    "agentIdentities",
    "roleAssignments",
];

#[tokio::test]
async fn object_that_was_read_creates_the_same_one_in_another_tenant() {
    let mut seed = owned_seed();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][1]["manager"] = json!(object(1));
    tenant["applications"][0]["autoApproveUser"] = json!(object(2));
    tenant["applications"][0]["owners"] = json!([object(2)]);
    tenant["servicePrincipals"][1]["id"] = json!(object(8));
    tenant["appRoleAssignments"] = json!([{"id": object(9), "principalId": object(1),
        "resourceId": object(5), "appRoleId": NO_ROLE}]);
    tenant["oauth2PermissionGrants"] = json!([{"id": object(10), "clientId": object(5),
        "resourceId": object(8), "consentType": "AllPrincipals", "scope": "read"}]);
    tenant["agentIdentities"] = json!([{"id": object(11), "appId": object(12),
        "blueprintAppId": CLIENT}]);
    let server = TestServer::seeded(&seed).await;
    let mut read = json!({});
    for list in LISTS {
        read[list] = server.client.read(&format!("/{list}")).await["value"].take();
        assert_ne!(read[list], json!([]), "{list}");
    }
    let mut sent = read.clone();
    sent["applications"][0]["passwordCredentials"][0]["secretText"] = json!(SECRET);

    let mut whole = sent.clone();
    whole["id"] = json!(object(100));
    let at_once = server
        .client
        .control(Method::POST, "/tenants", &whole)
        .await;
    assert_eq!(at_once.status.as_u16(), 201, "{}", at_once.text);
    let empty = json!({"id": object(101)});
    let one_by_one = server
        .client
        .control(Method::POST, "/tenants", &empty)
        .await;
    assert_eq!(one_by_one.status.as_u16(), 201, "{}", one_by_one.text);
    for list in LISTS {
        for one in sent[list].as_array().expect("a list") {
            let path = format!("/tenants/{}/{list}", object(101));
            if one["appId"] != GRAPH {
                let created = server.client.control(Method::POST, &path, one).await;
                assert_eq!(created.status.as_u16(), 201, "{list}: {}", created.text);
            }
        }
        for tenant in [100, 101] {
            let path = format!("/_fakedoor/v1/tenants/{}/{list}", object(tenant));
            let mut copied = server.client.get(&path).await.json()["value"].take();
            let mut expected = read[list].clone();
            for value in [&mut copied, &mut expected] {
                let value = value.as_array_mut().expect("a list");
                value.retain(|one| one["appId"] != GRAPH);
            }
            assert_eq!(
                with_marked_times(copied),
                with_marked_times(expected),
                "{list}"
            );
        }
    }
}

#[tokio::test]
async fn null_clears_a_property_and_the_owners() {
    let server = TestServer::seeded(&owned_seed()).await;
    let path = format!("/groups/{}", object(3));
    let clear = json!({"description": null, "mailNickname": null, "owners": null});
    let changed = server.client.change(Method::PATCH, &path, &clear).await;
    let changed = changed.json();
    assert_eq!(changed["description"], Value::Null);
    assert_eq!(changed["mailNickname"], Value::Null);
    assert_eq!(changed["owners"], json!([]));
    assert_eq!(changed["displayName"], "Buyers");
}

#[tokio::test]
async fn refused_change_of_owners_changes_nothing_else() {
    let server = TestServer::seeded(&owned_seed()).await;
    for path in [
        format!("/groups/{}", object(3)),
        format!("/applications/{CLIENT}"),
    ] {
        let before = server.client.read(&path).await;
        let change = json!({"displayName": "Other", "owners": [object(3)]});
        let cases = [(Method::PATCH, path.as_str(), change, 400, "owners[0]: ")];
        assert_refused(&server, &cases).await;
        assert_eq!(server.client.read(&path).await, before, "{path}");
    }
}

#[tokio::test]
async fn invalid_property_of_a_user_or_a_group_is_refused_with_its_name() {
    let server = TestServer::seeded(&owned_seed()).await;
    let user = format!("/users/{}", object(1));
    let group = format!("/groups/{}", object(3));
    let time = "2020-01-01T00:00:00Z";
    let cases = [
        (
            &user,
            json!({"companyName": "x".repeat(65)}),
            400,
            "companyName: ",
        ),
        (
            &user,
            json!({"otherMails": ["a@b.example", ""]}),
            400,
            "otherMails[1]: ",
        ),
        (
            &user,
            json!({"usageLocation": "ca"}),
            400,
            "usageLocation: ",
        ),
        (
            &user,
            json!({"createdDateTime": time}),
            400,
            "createdDateTime: ",
        ),
        (
            &user,
            json!({"deletedDateTime": time}),
            400,
            "deletedDateTime: ",
        ),
        (&user, json!({"owners": []}), 400, "owners: unknown field"),
        (
            &group,
            json!({"mailNickname": "a b"}),
            400,
            "mailNickname: ",
        ),
        (
            &group,
            json!({"mailNickname": "x".repeat(65)}),
            400,
            "mailNickname: ",
        ),
        (
            &group,
            json!({"createdDateTime": null}),
            400,
            "createdDateTime: ",
        ),
        (
            &group,
            json!({"owners": [object(1), object(1)]}),
            409,
            "owners[1]: ",
        ),
    ]
    .map(|(path, body, status, message)| (Method::PATCH, path.as_str(), body, status, message));
    assert_refused(&server, &cases).await;
}

#[tokio::test]
async fn invalid_property_of_an_application_or_its_principal_is_refused_with_its_name() {
    let server = TestServer::seeded(&owned_seed()).await;
    let client = format!("/applications/{CLIENT}");
    let principal = format!("/servicePrincipals/{CLIENT}");
    let secret = |field: &str, value: &str| json!({"passwordCredentials": [{field: value}]});
    let time = "2020-01-01T00:00:00Z";
    let cases = [
        (&client, json!({"owners": [object(9)]}), 400, "owners[0]: "),
        (
            &client,
            json!({"deletedDateTime": time}),
            400,
            "deletedDateTime: ",
        ),
        (
            &client,
            secret("hint", "abc"),
            400,
            "passwordCredentials[0].hint: ",
        ),
        (
            &client,
            secret("startDateTime", "2999-01-01T00:00:00Z"),
            400,
            "passwordCredentials[0].startDateTime: ",
        ),
        (
            &principal,
            json!({"accountEnabled": false}),
            400,
            "accountEnabled: ",
        ),
        (
            &principal,
            json!({"createdDateTime": time}),
            400,
            "createdDateTime: ",
        ),
    ]
    .map(|(path, body, status, message)| (Method::PATCH, path.as_str(), body, status, message));
    assert_refused(&server, &cases).await;

    let deleted_object = json!({"displayName": "x", "deletedDateTime": time});
    let no_time = json!({"displayName": "x", "createdDateTime": "yesterday"});
    let assignment = json!({"createdDateTime": "yesterday", "principalId": object(1),
        "resourceId": object(5), "appRoleId": NO_ROLE});
    let mut assignment_at_null = assignment.clone();
    assignment_at_null["createdDateTime"] = Value::Null;
    let group_at_null = json!({"createdDateTime": null});
    let own = json!({"id": object(20), "appId": API, "owners": [object(20)]});
    let deleted = format!("/servicePrincipals/{API}");
    server
        .client
        .change(Method::DELETE, &deleted, &Value::Null)
        .await;
    let cases = [
        (
            Method::POST,
            "/groups",
            deleted_object,
            400,
            "deletedDateTime: ",
        ),
        (
            Method::POST,
            "/applications",
            no_time,
            400,
            "createdDateTime: ",
        ),
        (
            Method::POST,
            "/appRoleAssignments",
            assignment,
            400,
            "createdDateTime: ",
        ),
        (
            Method::POST,
            "/appRoleAssignments",
            assignment_at_null,
            400,
            "createdDateTime: ",
        ),
        (
            Method::POST,
            "/groups",
            group_at_null,
            400,
            "createdDateTime: ",
        ),
        (Method::POST, "/servicePrincipals", own, 400, "owners[0]: "),
    ];
    assert_refused(&server, &cases).await;
}

#[tokio::test]
async fn short_secret_has_no_hint_because_that_would_reveal_it() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/applications/{CLIENT}");
    let secrets = json!({"passwordCredentials": [{"secretText": "abc"},
        {"secretText": "abcd", "displayName": "Test", "startDateTime": "2020-01-01T00:00:00Z"}]});
    server.client.change(Method::PATCH, &path, &secrets).await;
    let read = server.client.read(&path).await;
    let [short, longer] = [0, 1].map(|index| &read["passwordCredentials"][index]);
    assert_eq!(short["hint"], Value::Null);
    assert_eq!(longer["hint"], "abc");
    assert_eq!(longer["displayName"], "Test");
    assert_eq!(longer["startDateTime"], "2020-01-01T00:00:00Z");
    assert_eq!(longer["secretText"], Value::Null);
}

#[tokio::test]
async fn tenant_is_called_after_its_first_domain_unless_it_has_a_name() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/tenants/{TENANT}");
    for (change, name) in [
        (json!({}), "alpha.test"),
        (json!({"displayName": "Alpha"}), "Alpha"),
        (json!({"domains": []}), "Alpha"),
        (json!({"displayName": null}), "fakedoor"),
    ] {
        let changed = server.client.control(Method::PATCH, &path, &change).await;
        assert_eq!(changed.json()["displayName"], name, "{}", changed.text);
        assert_eq!(server.client.read("").await["displayName"], name);
    }
}

#[tokio::test]
async fn app_role_assignment_has_the_time_of_its_creation() {
    let server = TestServer::seeded(&owned_seed()).await;
    let assignment = json!({"id": object(20), "principalId": object(1),
        "resourceId": object(5), "appRoleId": NO_ROLE});
    let created = server
        .client
        .change(Method::POST, "/appRoleAssignments", &assignment)
        .await;
    let mut expected = assignment;
    expected["createdDateTime"] = json!(SOME_TIME);
    assert_eq!(with_marked_times(created.json()), expected);
}

#[tokio::test]
async fn role_assignment_is_created_read_and_deleted_but_never_changed() {
    let server = TestServer::seeded(&owned_seed()).await;
    let seeded = server.client.read("/roleAssignments").await;
    let expected = json!({"id": object(6), "principalId": object(1),
        "roleDefinitionId": GLOBAL_ADMINISTRATOR});
    assert_eq!(seeded["value"], json!([expected]));
    let new = json!({"id": object(7), "principalId": object(1),
        "roleDefinitionId": USER_ADMINISTRATOR});
    let created = server
        .client
        .change(Method::POST, "/roleAssignments", &new)
        .await;
    assert_eq!(created.json(), new);
    let path = format!("/roleAssignments/{}", object(7));
    assert_eq!(server.client.read(&path).await, new);
    let role = |principal: u32, role: &str| json!({"principalId": object(principal), "roleDefinitionId": role});
    let unknown = role(2, "00000000-0000-0000-0000-000000000001");
    let cases = [
        (Method::PATCH, path.as_str(), new.clone(), 405, ""),
        (
            Method::POST,
            "/roleAssignments",
            new.clone(),
            409,
            "roleDefinitionId: ",
        ),
        (
            Method::POST,
            "/roleAssignments",
            unknown,
            400,
            "roleDefinitionId: ",
        ),
        (
            Method::POST,
            "/roleAssignments",
            role(3, USER_ADMINISTRATOR),
            400,
            "principalId: ",
        ),
    ];
    assert_refused(&server, &cases).await;
    server
        .client
        .change(Method::DELETE, &path, &Value::Null)
        .await;
    let gone = [(Method::GET, path.as_str(), Value::Null, 404, "")];
    assert_refused(&server, &gone).await;
}

#[tokio::test]
async fn tenant_has_at_most_1000_role_assignments() {
    let mut seed = owned_seed();
    let tenant = &mut seed["tenants"][0];
    for number in 0..1000 {
        let id = object(1000 + number);
        let user = json!({"id": id, "userPrincipalName": format!("user{number}@alpha.test")});
        let role = json!({"principalId": id, "roleDefinitionId": USER_ADMINISTRATOR});
        for (list, object) in [("users", user), ("roleAssignments", role)] {
            tenant[list].as_array_mut().expect("a list").push(object);
        }
    }
    let last = tenant["roleAssignments"]
        .as_array_mut()
        .and_then(Vec::pop)
        .expect("a role assignment");
    let server = TestServer::seeded(&seed).await;
    let path = format!("/tenants/{TENANT}/roleAssignments");
    let refused = server.client.control(Method::POST, &path, &last).await;
    assert_eq!(refused.json()["error"]["code"], "limitExceeded");
}

#[tokio::test]
async fn error_in_the_owners_of_a_new_tenant_names_the_object() {
    let server = TestServer::seeded(&seed()).await;
    for (list, object_of_list) in [
        ("groups", json!({"owners": [object(9)]})),
        ("applications", json!({"appId": API, "owners": [object(9)]})),
    ] {
        let tenant = json!({list: [{}, object_of_list]});
        let answer = server
            .client
            .control(Method::POST, "/tenants", &tenant)
            .await;
        let error = answer.json();
        let text = error["error"]["message"].as_str().expect("a message");
        assert!(
            text.starts_with(&format!("{list}[1].owners[0]: ")),
            "{text}"
        );
    }
}

#[tokio::test]
async fn deleted_items_are_listed_with_their_type() {
    let server = TestServer::seeded(&owned_seed()).await;
    let path = "/directory/deletedItems";
    assert_eq!(server.client.read(path).await, json!({"value": []}));
    let user = format!("/users/{}", object(2));
    server
        .client
        .change(Method::DELETE, &user, &Value::Null)
        .await;
    let listed = server.client.read(path).await;
    let one = server.client.read(&format!("{path}/{}", object(2))).await;
    assert_eq!(listed, json!({"value": [one]}));
    assert_eq!(one["@odata.type"], "#microsoft.graph.user");
}
