use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::support::{
    API, Answer, CLIENT, REDIRECT, SOME_TIME, TENANT, TestServer, object, seed, with_marked_times,
};

const GRAPH: &str = "00000003-0000-0000-c000-000000000000";

async fn control(server: &TestServer, method: Method, path: &str, body: &Value) -> Answer {
    let path = format!("/tenants/{TENANT}{path}");
    server.client.control(method, &path, body).await
}

async fn read(server: &TestServer, path: &str) -> Value {
    let answer = server
        .client
        .get(&format!("/_fakedoor/v1/tenants/{TENANT}{path}"))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text);
    answer.json()
}

/// The seed with object IDs for two users, a group of Ada, and both service
/// principals.
fn numbered_seed() -> Value {
    let mut seed = seed();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][0]["id"] = json!(object(1));
    tenant["users"][1]["id"] = json!(object(2));
    tenant["groups"] =
        json!([{"id": object(3), "displayName": "Buyers", "members": [object(1), object(2)]}]);
    tenant["servicePrincipals"] = json!([
        {"appId": CLIENT, "id": object(4)}, {"appId": API, "id": object(5)},
        {"appId": GRAPH, "id": object(6)},
    ]);
    seed
}

#[tokio::test]
async fn seed_of_a_web_application_and_its_api_loads_as_a_whole() {
    let server = TestServer::seeded(&seed()).await;
    let users = read(&server, "/users").await;
    let mut names: Vec<_> = users["value"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|user| user["userPrincipalName"].as_str().expect("a name"))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["ada@alpha.test", "ben@alpha.test"]);
    let client = read(&server, &format!("/applications/{CLIENT}")).await;
    assert_eq!(client["web"]["redirectUris"], json!([REDIRECT]));
    let api = read(&server, &format!("/applications/{API}")).await;
    let scope = &api["api"]["oauth2PermissionScopes"][0];
    assert_eq!(scope["value"], "read");
    assert_eq!(scope["type"], "User");
}

#[tokio::test]
async fn every_property_of_a_user_can_be_set_and_read() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let user = json!({
        "id": object(9), "userPrincipalName": "Cleo@alpha.test", "mailNickname": "cleo.c",
        "accountEnabled": false, "userType": "Member", "employeeId": "E-1",
        "displayName": "Cleo Example", "givenName": "Cleo", "surname": "Example",
        "mail": "cleo@alpha.test", "jobTitle": "Buyer", "department": "Sales",
        "manager": object(1), "preferredLanguage": "fr-CA", "streetAddress": "1 Example St",
        "city": "Toronto", "state": "ON", "postalCode": "A1A 1A1", "country": "Canada",
        "businessPhones": ["+1 555 0100"], "mobilePhone": "+1 555 0101", "amr": ["pwd", "mfa"],
        "companyName": "Alpha", "officeLocation": "B-12", "usageLocation": "CA",
        "otherMails": ["cleo@home.example"],
    });
    let created = control(&server, Method::POST, "/users", &user).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let path = format!("/users/{}", object(9));
    let mut shown = with_marked_times(read(&server, &path).await);
    assert_eq!(shown["deletedDateTime"].take(), Value::Null);
    let mut user = user;
    user["deletedDateTime"] = Value::Null;
    user["createdDateTime"] = json!(SOME_TIME);
    assert_eq!(shown, user);

    let change = json!({"mailNickname": null, "accountEnabled": null, "amr": null, "mail": ""});
    let changed = control(&server, Method::PATCH, &path, &change).await.json();
    assert_eq!(changed["mailNickname"], "Cleo");
    assert_eq!(changed["accountEnabled"], true);
    assert_eq!(changed["amr"], json!(["pwd"]));
    assert_eq!(changed["mail"], Value::Null);
    assert_eq!(changed["city"], "Toronto");
}

#[tokio::test]
async fn deleted_user_keeps_everything_until_the_permanent_deletion() {
    let mut seed = numbered_seed();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][1]["manager"] = json!(object(1));
    tenant["applications"][0]["autoApproveUser"] = json!("ADA@alpha.test");
    tenant["appRoleAssignments"] = json!([{"id": object(7), "principalId": object(1),
        "resourceId": object(4), "appRoleId": "00000000-0000-0000-0000-000000000000"}]);
    tenant["oauth2PermissionGrants"] = json!([{"id": object(8), "clientId": object(4),
        "resourceId": object(5), "consentType": "Principal", "principalId": object(1),
        "scope": "read"}]);
    let server = TestServer::seeded(&seed).await;
    let user = format!("/users/{}", object(1));
    let deleted = format!("/directory/deletedItems/{}", object(1));
    let members = format!("/groups/{}/members", object(3));
    let before = read(&server, &user).await;

    let answer = control(&server, Method::DELETE, &user, &Value::Null).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    let gone = control(&server, Method::GET, &user, &Value::Null).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let shown = read(&server, &deleted).await;
    assert_eq!(shown["@odata.type"], "#microsoft.graph.user");
    assert_ne!(shown["deletedDateTime"], Value::Null);
    for (name, value) in before.as_object().expect("a user") {
        assert!(name == "deletedDateTime" || shown[name] == *value, "{name}");
    }
    assert_eq!(
        read(&server, &members).await["value"][0]["id"],
        object(2),
        "a deleted user is no visible member"
    );

    let other = json!({"id": object(10), "userPrincipalName": "Ada@alpha.test"});
    let taken = control(&server, Method::POST, "/users", &other).await;
    assert_eq!(taken.status, StatusCode::CREATED);
    let restore = format!("{deleted}/restore");
    let refused = control(&server, Method::POST, &restore, &json!({})).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    let other = format!("/users/{}", object(10));
    control(&server, Method::DELETE, &other, &Value::Null).await;
    let restored = control(&server, Method::POST, &restore, &json!({})).await;
    assert_eq!(restored.json(), before);
    assert_eq!(read(&server, &members).await["value"][0]["id"], object(1));

    control(&server, Method::DELETE, &user, &Value::Null).await;
    let purged = control(&server, Method::DELETE, &deleted, &Value::Null).await;
    assert_eq!(purged.status, StatusCode::NO_CONTENT);
    for list in ["/appRoleAssignments", "/oauth2PermissionGrants"] {
        assert_eq!(read(&server, list).await["value"], json!([]), "{list}");
    }
    let ben = read(&server, &format!("/users/{}", object(2))).await;
    assert_eq!(ben["manager"], Value::Null);
    let client = read(&server, &format!("/applications/{CLIENT}")).await;
    assert_eq!(client["autoApproveUser"], Value::Null);
    let successor = json!({"id": object(1), "userPrincipalName": "ada@alpha.test"});
    let created = control(&server, Method::POST, "/users", &successor).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(read(&server, &members).await["value"][0]["id"], object(2));
}

#[tokio::test]
async fn restore_needs_the_content_type_that_a_web_page_cannot_send() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let user = format!("/users/{}", object(1));
    control(&server, Method::DELETE, &user, &Value::Null).await;
    let path = format!(
        "/_fakedoor/v1/tenants/{TENANT}/directory/deletedItems/{}/restore",
        object(1)
    );
    let answer = server.client.send(Method::POST, &path, &[], "").await;
    assert_eq!(answer.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let headers = [("content-type", "application/json")];
    let answer = server.client.send(Method::POST, &path, &headers, "").await;
    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn members_of_a_group_are_users_and_other_groups() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let outer = json!({"id": object(9), "displayName": "All", "members": [object(3)]});
    let created = control(&server, Method::POST, "/groups", &outer).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let members = format!("/groups/{}/members", object(9));
    assert_eq!(
        read(&server, &members).await["value"],
        json!([{"@odata.type": "#microsoft.graph.group", "id": object(3), "displayName": "Buyers"}])
    );
    for (id, status) in [
        (object(3), StatusCode::CONFLICT),
        (object(4), StatusCode::BAD_REQUEST),
        (object(9), StatusCode::BAD_REQUEST),
        (object(1), StatusCode::CREATED),
    ] {
        let answer = control(&server, Method::POST, &members, &json!({"id": id})).await;
        assert_eq!(answer.status, status, "{id}: {}", answer.text);
    }
    let ada = format!("{members}/{}", object(1));
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        let answer = control(&server, Method::DELETE, &ada, &Value::Null).await;
        assert_eq!(answer.status, status);
    }
    let inner = format!("/groups/{}", object(3));
    control(&server, Method::DELETE, &inner, &Value::Null).await;
    assert_eq!(read(&server, &members).await["value"], json!([]));
}

#[tokio::test]
async fn group_with_an_unknown_member_is_not_created() {
    let server = TestServer::seeded(&seed()).await;
    let group = json!({"displayName": "x", "members": [object(1)]});
    let refused = control(&server, Method::POST, "/groups", &group).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(read(&server, "/groups").await["value"], json!([]));
}

/// Sends each body and checks the status and the start of the message.
async fn assert_refused(server: &TestServer, cases: &[(Method, &str, Value, u16, &str)]) {
    for (method, path, body, status, message) in cases {
        let answer = control(server, method.clone(), path, body).await;
        assert_eq!(answer.status.as_u16(), *status, "{body}: {}", answer.text);
        let error = answer.json();
        let text = error["error"]["message"].as_str().expect("a message");
        assert!(text.starts_with(message), "{body}: {text}");
    }
}

#[tokio::test]
async fn invalid_user_or_group_is_refused_with_the_name_of_its_field() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let ada = format!("/users/{}", object(1));
    let user = |name: &str| json!({"userPrincipalName": name});
    let name = "userPrincipalName: ";
    let too_long = format!("{}@alpha.test", "x".repeat(1014));
    let cases = [
        (
            Method::POST,
            "/users",
            json!({}),
            400,
            "missing field `userPrincipalName`",
        ),
        (Method::POST, "/users", user("ada"), 400, name),
        (Method::PATCH, &ada, user(&too_long), 400, name),
        (Method::POST, "/users", user("ADA@alpha.test"), 409, name),
        (Method::PATCH, &ada, user("ben@alpha.test"), 409, name),
        (
            Method::PATCH,
            &ada,
            json!({"userType": "Guest"}),
            400,
            "userType: ",
        ),
        (
            Method::PATCH,
            &ada,
            json!({"manager": object(3)}),
            400,
            "manager: ",
        ),
        (Method::PATCH, &ada, json!({"amr": []}), 400, "amr: "),
        (
            Method::POST,
            "/groups",
            json!({"securityEnabled": false}),
            400,
            "securityEnabled: ",
        ),
    ];
    assert_refused(&server, &cases).await;
}

#[tokio::test]
async fn invalid_setting_of_a_client_is_refused_with_the_name_of_its_field() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let client = format!("/applications/{CLIENT}");
    let spa = json!({"spa": {"redirectUris": [REDIRECT]}});
    let insecure = json!({"web": {"redirectUris": ["http://app.example/"]}});
    let id_claims = json!({"optionalClaims": {"idToken": [{"name": "idtyp"}]}});
    let access_claims = json!({"optionalClaims": {"accessToken": [
        {"name": "email", "additionalProperties": ["include_user_token"]}]}});
    let access = json!({"requiredResourceAccess": [{"resourceAppId": GRAPH,
        "resourceAccess": [{"id": object(1), "type": "Scope"}]}]});
    let cases = [
        (insecure, 400, "web.redirectUris[0]: "),
        (spa, 409, "a redirect URI"),
        (
            json!({"autoApproveUser": "nobody@alpha.test"}),
            400,
            "autoApproveUser: ",
        ),
        (
            json!({"groupMembershipClaims": "DirectoryRole"}),
            400,
            "groupMembershipClaims: expected one of",
        ),
        (id_claims, 400, "optionalClaims.idToken[0].name: "),
        (
            access_claims,
            400,
            "optionalClaims.accessToken[0].additionalProperties: ",
        ),
        (
            access,
            400,
            "requiredResourceAccess[0].resourceAccess[0].id: ",
        ),
    ]
    .map(|(body, status, message)| (Method::PATCH, client.as_str(), body, status, message));
    assert_refused(&server, &cases).await;
}

#[tokio::test]
async fn invalid_permission_scope_or_grant_is_refused_with_the_name_of_its_field() {
    let mut seed = numbered_seed();
    seed["tenants"][0]["oauth2PermissionGrants"] = json!([{"clientId": object(4),
        "resourceId": object(5), "consentType": "AllPrincipals", "scope": "read"}]);
    let server = TestServer::seeded(&seed).await;
    let api = format!("/applications/{API}");
    let scopes = |scopes: Value| json!({"api": {"oauth2PermissionScopes": scopes}});
    let client = json!({"api": {"preAuthorizedApplications": [
        {"appId": CLIENT, "delegatedPermissionIds": [object(1)]}]}});
    let grant = |resource: u32, user: Value, scope: &str| {
        json!({"clientId": object(4), "resourceId": object(resource),
            "consentType": if user.is_null() { "AllPrincipals" } else { "Principal" },
            "principalId": user, "scope": scope})
    };
    let mut for_all_and_one = grant(6, json!(object(1)), "openid");
    for_all_and_one["consentType"] = json!("AllPrincipals");
    let mut no_client = grant(6, Value::Null, "openid");
    no_client["clientId"] = json!(object(3));
    let twice = scopes(json!([{"value": "read"}, {"value": "read"}]));
    let unknown = "api.preAuthorizedApplications[0].delegatedPermissionIds[0]: ";
    let grants = "/oauth2PermissionGrants";
    let with_tab = grant(6, Value::Null, "openid\tprofile");
    let cases = [
        (Method::POST, grants, with_tab, 400, "scope: "),
        (
            Method::PATCH,
            &api[..],
            scopes(json!([])),
            409,
            "api.oauth2PermissionScopes: ",
        ),
        (
            Method::PATCH,
            &api,
            twice,
            409,
            "api.oauth2PermissionScopes[1].value: ",
        ),
        (
            Method::PATCH,
            &api,
            scopes(json!([{"value": "a b"}])),
            400,
            "api.oauth2PermissionScopes[0].value: ",
        ),
        (
            Method::PATCH,
            &api,
            scopes(json!([{"value": "/".repeat(16)}])),
            400,
            "api.oauth2PermissionScopes[0].value: expected at most 15 slashes",
        ),
        (
            Method::PATCH,
            &api,
            scopes(json!([{"value": "orders/.default"}])),
            400,
            "api.oauth2PermissionScopes[0].value: ",
        ),
        (Method::PATCH, &api, client, 400, unknown),
        (
            Method::POST,
            grants,
            grant(5, Value::Null, "read"),
            409,
            "a grant",
        ),
        (
            Method::POST,
            grants,
            grant(6, Value::Null, "read"),
            400,
            "scope: ",
        ),
        (
            Method::POST,
            grants,
            grant(6, json!(object(3)), "openid"),
            400,
            "principalId: ",
        ),
        (
            Method::POST,
            grants,
            grant(3, Value::Null, "openid"),
            400,
            "resourceId: ",
        ),
        (Method::POST, grants, for_all_and_one, 400, "principalId: "),
        (Method::POST, grants, no_client, 400, "clientId: "),
    ];
    assert_refused(&server, &cases).await;
}

#[tokio::test]
async fn object_that_is_created_without_an_id_gets_a_free_one() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let tenant = async |last: u32, more: &dyn Fn(&mut Value)| {
        let mut tenant = numbered_seed()["tenants"][0].take();
        tenant["id"] = json!(object(last));
        tenant["domains"] = json!([]);
        tenant["seed"] = json!(7);
        more(&mut tenant);
        let created = server
            .client
            .control(Method::POST, "/tenants", &tenant)
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
        format!("/tenants/{}", object(last))
    };
    let path = tenant(100, &|_| {}).await + "/groups";
    let mut drawn = Vec::new();
    for _ in 0..2 {
        let group = json!({"displayName": "Drawn"});
        let created = server.client.control(Method::POST, &path, &group).await;
        drawn.push(created.json()["id"].clone());
    }
    let take = |tenant: &mut Value| {
        for (id, number) in drawn.iter().zip(50..) {
            let group = json!({"id": id, "displayName": "Taken"});
            let application = json!({"appId": id, "id": object(number)});
            for (list, object) in [("groups", group), ("applications", application)] {
                tenant[list].as_array_mut().expect("a list").push(object);
            }
        }
    };
    let kinds = [
        ("users", json!({"userPrincipalName": "new@alpha.test"})),
        ("groups", json!({"displayName": "New"})),
        ("applications", json!({"displayName": "New"})),
        ("servicePrincipals", json!({"appId": drawn[0]})),
        ("agentIdentities", json!({"blueprintAppId": CLIENT})),
        (
            "appRoleAssignments",
            json!({"principalId": object(1), "resourceId": object(5),
                "appRoleId": "00000000-0000-0000-0000-000000000000"}),
        ),
        (
            "oauth2PermissionGrants",
            json!({"clientId": object(4), "resourceId": object(6),
                "consentType": "AllPrincipals", "scope": "openid"}),
        ),
        ("faults", json!({"outcome": {"status": 503}})),
    ];
    for ((kind, body), last) in kinds.into_iter().zip(101..) {
        let path = format!("{}/{kind}", tenant(last, &take).await);
        if kind == "faults" {
            for id in &drawn {
                let mut taken = body.clone();
                taken["id"] = id.clone();
                server.client.control(Method::POST, &path, &taken).await;
            }
        }
        let created = server.client.control(Method::POST, &path, &body).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{kind}: {}",
            created.text
        );
        assert!(!drawn.contains(&created.json()["id"]), "{kind}");
    }
}

#[tokio::test]
async fn application_has_at_most_256_redirect_uris_on_all_platforms() {
    let server = TestServer::seeded(&seed()).await;
    let uris = |count: usize, prefix: &str| -> Vec<String> {
        (0..count)
            .map(|number| format!("https://{prefix}.example/{number}"))
            .collect()
    };
    let path = format!("/applications/{CLIENT}");
    for (count, status) in [(128, StatusCode::OK), (129, StatusCode::BAD_REQUEST)] {
        let body = json!({"web": {"redirectUris": uris(128, "web")},
            "spa": {"redirectUris": uris(count, "spa")}});
        let answer = control(&server, Method::PATCH, &path, &body).await;
        assert_eq!(answer.status, status, "{}", answer.text);
    }
}

#[tokio::test]
async fn user_who_came_back_after_a_deletion_does_not_expire() {
    for is_purged in [false, true] {
        let mut seed = numbered_seed();
        seed["tenants"][0]["users"] =
            json!([{"id": object(21), "userPrincipalName": "ada@alpha.test"}]);
        seed["tenants"][0]["groups"] = json!([{"id": object(31), "displayName": "Team"}]);
        let server = TestServer::seeded(&seed).await;
        let user = format!("/users/{}", object(21));
        let deleted = format!("/directory/deletedItems/{}", object(21));
        let mut steps = vec![(Method::DELETE, user.clone(), Value::Null)];
        if is_purged {
            let again = json!({"id": object(21), "userPrincipalName": "ada@alpha.test"});
            steps.push((Method::DELETE, deleted, Value::Null));
            steps.push((Method::POST, "/users".to_owned(), again));
        } else {
            steps.push((Method::POST, format!("{deleted}/restore"), json!({})));
        }
        let members = format!("/groups/{}/members", object(31));
        steps.push((Method::POST, members.clone(), json!({"id": object(21)})));
        let days = json!({"seconds": 31 * 24 * 60 * 60});
        steps.push((Method::POST, "/clock/advance".to_owned(), days));
        for (method, path, body) in steps {
            let answer = control(&server, method, &path, &body).await;
            assert!(answer.status.is_success(), "{path}: {}", answer.text);
        }
        assert_eq!(read(&server, &user).await["id"], object(21));
        assert_eq!(read(&server, &members).await["value"][0]["id"], object(21));
    }
}

#[tokio::test]
async fn users_who_expire_together_are_no_longer_the_managers_of_anyone() {
    let mut seed = numbered_seed();
    seed["tenants"][0]["users"] = json!([
        {"id": object(21), "userPrincipalName": "boss1@alpha.test"},
        {"id": object(22), "userPrincipalName": "boss2@alpha.test"},
        {"id": object(23), "userPrincipalName": "one@alpha.test", "manager": object(21)},
        {"id": object(24), "userPrincipalName": "two@alpha.test", "manager": object(22)},
    ]);
    seed["tenants"][0]["groups"] = json!([]);
    let server = TestServer::seeded(&seed).await;
    for boss in [21, 22] {
        let boss = format!("/users/{}", object(boss));
        control(&server, Method::DELETE, &boss, &Value::Null).await;
    }
    let days = json!({"seconds": 31 * 24 * 60 * 60});
    let advanced = control(&server, Method::POST, "/clock/advance", &days).await;
    assert!(advanced.status.is_success(), "{}", advanced.text);
    for user in [23, 24] {
        let user = read(&server, &format!("/users/{}", object(user))).await;
        assert_eq!(user["manager"], Value::Null, "{user}");
    }
}

#[tokio::test]
async fn group_can_change_and_a_new_name_of_a_user_frees_the_old_one() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let group = format!("/groups/{}", object(3));
    let change = json!({"displayName": "Sellers", "mailEnabled": true});
    server.client.change(Method::PATCH, &group, &change).await;
    let changed = read(&server, &group).await;
    assert_eq!(changed["displayName"], "Sellers");
    assert_eq!(changed["mailEnabled"], true);
    let cases = [
        (
            Method::PATCH,
            group.as_str(),
            json!({"id": object(9)}),
            400,
            "id: ",
        ),
        (
            Method::PATCH,
            &group,
            json!({"members": []}),
            400,
            "members: ",
        ),
    ];
    assert_refused(&server, &cases).await;

    let ada = format!("/users/{}", object(1));
    let name = json!({"userPrincipalName": "countess@alpha.test"});
    server.client.change(Method::PATCH, &ada, &name).await;
    let taken = control(&server, Method::POST, "/users", &name).await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    let old = json!({"userPrincipalName": "ada@alpha.test"});
    server.client.change(Method::POST, "/users", &old).await;
}
