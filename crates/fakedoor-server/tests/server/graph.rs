//! The reads of Microsoft Graph, and what the permissions of a token show.

use std::collections::BTreeSet;

use fakedoor_core::GraphMethod;
use fakedoor_graph::{Alternative, Requirement, Support, Tables};
use fakedoor_server::Config;
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::agent::AGENT;
use crate::code::ADA;
use crate::mint::mint;
use crate::support::{Answer, CLIENT, TENANT, TestServer, seed};
use crate::token::names;

pub(crate) const GRAPH_URI: &str = "https://graph.microsoft.com";
pub(crate) const BEN: &str = "b0000000-0000-4000-8000-000000000002";
const CARL: &str = "c0000000-0000-4000-8000-000000000003";
pub(crate) const STAFF: &str = "d0000000-0000-4000-8000-000000000001";
const PARENT: &str = "d0000000-0000-4000-8000-000000000002";
const ADVANCED: (&str, &str) = ("ConsistencyLevel", "eventual");
/// The reads that the emulator has, with a path for each.
const READS: [(&str, &str); 7] = [
    ("/organization", "/organization"),
    ("/me", "/me"),
    ("/me/memberOf", "/me/memberOf"),
    ("/users", "/users"),
    ("/users/{id}", "/users/a0000000-0000-4000-8000-000000000001"),
    ("/groups", "/groups"),
    (
        "/groups/{id}",
        "/groups/d0000000-0000-4000-8000-000000000001",
    ),
];

/// A tenant with three users, and with Ada in a group that is itself in a
/// group.
pub(crate) fn directory() -> Value {
    let mut seed = seed();
    seed["tenants"][0]["users"] = json!([
        {"id": ADA, "userPrincipalName": "ada@alpha.test", "displayName": "Ada Example",
         "givenName": "Ada", "surname": "Example", "mail": "ada@alpha.test",
         "jobTitle": "Engineer", "businessPhones": ["+1 555 0100"]},
        {"id": BEN, "userPrincipalName": "ben@alpha.test", "displayName": "Ben Example",
         "jobTitle": "Engineer", "accountEnabled": false},
        {"id": CARL, "userPrincipalName": "$carl@alpha.test", "displayName": "Carl"},
    ]);
    seed["tenants"][0]["groups"] = json!([
        {"id": STAFF, "displayName": "Staff", "members": [ADA, BEN]},
        {"id": PARENT, "displayName": "Parent", "members": [STAFF]},
    ]);
    seed
}

/// A token of Ada with `scopes`.
pub(crate) async fn delegated(server: &TestServer, scopes: &str) -> String {
    let changes = json!({"resource": GRAPH_URI, "userId": ADA, "claims": {"scp": scopes}});
    mint(&server.client, changes).await
}

/// A token without a user, with `roles`.
pub(crate) async fn app_only(server: &TestServer, roles: &[&str]) -> String {
    let changes = json!({"resource": GRAPH_URI, "claims": {"roles": roles}});
    mint(&server.client, changes).await
}

pub(crate) async fn call(
    server: &TestServer,
    method: Method,
    path: &str,
    token: &str,
    headers: &[(&str, &str)],
) -> Answer {
    let authorization = format!("Bearer {token}");
    let mut all = vec![("authorization", authorization.as_str())];
    all.extend(headers);
    let path = format!("/v1.0{path}");
    server.client.send(method, &path, &all, "").await
}

pub(crate) async fn read(server: &TestServer, path: &str, token: &str) -> Answer {
    call(server, Method::GET, path, token, &[]).await
}

/// Asserts an error in the format of Microsoft Graph.
pub(crate) fn assert_graph_error(answer: &Answer, status: u16, code: &str, message: &str) {
    assert_eq!(answer.status.as_u16(), status, "{}", answer.text);
    let error = &answer.json()["error"];
    assert_eq!(error["code"], code, "{message}");
    assert_eq!(error["message"], message);
    let inner = &error["innerError"];
    let names = names(inner);
    assert_eq!(names, ["client-request-id", "date", "request-id"]);
    assert_eq!(
        inner["request-id"].as_str(),
        answer.header("request-id"),
        "{message}"
    );
}

pub(crate) fn assert_denied(answer: &Answer) {
    assert_graph_error(
        answer,
        403,
        "Authorization_RequestDenied",
        "Insufficient privileges to complete the operation.",
    );
}

/// The values of `name` in a list.
fn values<'a>(list: &'a Value, name: &str) -> Vec<&'a str> {
    let items = list["value"].as_array().expect("there is a list");
    items
        .iter()
        .map(|item| item[name].as_str().unwrap_or("null"))
        .collect()
}

#[tokio::test]
async fn user_reads_their_own_profile_with_the_default_properties() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let answer = read(&server, "/me", &token).await;
    let base = &server.base;
    let expected = json!({
        "@odata.context": format!("{base}/v1.0/$metadata#users/$entity"),
        "businessPhones": ["+1 555 0100"], "displayName": "Ada Example", "givenName": "Ada",
        "id": ADA, "jobTitle": "Engineer", "mail": "ada@alpha.test", "mobilePhone": null,
        "officeLocation": null, "preferredLanguage": null, "surname": "Example",
        "userPrincipalName": "ada@alpha.test"});
    assert_eq!(answer.json(), expected);
    assert!(answer.text.starts_with("{\"@odata.context\":"));

    let selected = read(&server, "/me?$select=userType,id", &token).await;
    let context = format!("{base}/v1.0/$metadata#users(userType,id)/$entity");
    let expected = json!({"@odata.context": context, "userType": "Member", "id": ADA});
    assert_eq!(selected.json(), expected);
}

#[tokio::test]
async fn success_has_the_headers_of_the_service() {
    let server = TestServer::seeded_at(&directory(), "https://entra.test").await;
    let token = delegated(&server, "User.Read").await;
    let id = "eeeeeeee-0000-4000-8000-000000000001";
    let answer = call(
        &server,
        Method::GET,
        "/me",
        &token,
        &[("client-request-id", id)],
    )
    .await;
    for (name, value) in [
        (
            "content-type",
            "application/json;odata.metadata=minimal;odata.streaming=true;IEEE754Compatible=false;charset=utf-8",
        ),
        ("odata-version", "4.0"),
        ("cache-control", "no-cache"),
        ("client-request-id", id),
        ("x-ms-resource-unit", "1"),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        assert_eq!(answer.header(name), Some(value), "{name}");
    }
    let diagnostic = answer
        .header("x-ms-ags-diagnostic")
        .expect("the header exists");
    assert!(
        diagnostic.contains("\"DataCenter\":\"fakedoor\""),
        "{diagnostic}"
    );
    assert_ne!(answer.header("request-id"), Some(id));
    assert_eq!(answer.header("x-ms-ests-server"), None);

    let error = read(&server, "/me", "").await;
    assert_eq!(error.header("content-type"), Some("application/json"));
    assert_eq!(error.header("odata-version"), None);
    assert_eq!(
        error.header("client-request-id"),
        error.header("request-id")
    );
    let challenge = "Bearer realm=\"\", authorization_uri=\"https://entra.test/common/oauth2/authorize\", client_id=\"00000003-0000-0000-c000-000000000000\"";
    assert_eq!(error.header("www-authenticate"), Some(challenge));
}

#[tokio::test]
async fn organization_shows_what_the_permission_covers() {
    let mut seed = directory();
    seed["tenants"][0]["domains"] = json!(["alpha.test", "alpha.example"]);
    let server = TestServer::seeded(&seed).await;
    let item = |kind: Value| {
        json!({"id": TENANT, "displayName": "alpha.test", "tenantType": kind,
            "verifiedDomains": [{"isDefault": true, "name": "alpha.test"},
                {"isDefault": false, "name": "alpha.example"}]})
    };
    for (scope, kind) in [
        ("Organization.Read.All", json!("AAD")),
        ("User.Read", json!(null)),
    ] {
        let token = delegated(&server, scope).await;
        let list = read(&server, "/organization", &token).await.json();
        assert_eq!(list["value"], json!([item(kind)]), "{scope}");
    }
}

#[tokio::test]
async fn user_is_found_by_id_and_by_name_in_each_form() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    for (key, id) in [
        ("/b0000000-0000-4000-8000-000000000002", BEN),
        ("/BEN@alpha.test", BEN),
        ("('ben@alpha.test')", BEN),
        ("('$carl%40alpha.test')", CARL),
    ] {
        let answer = read(&server, &format!("/users{key}"), &token).await;
        assert_eq!(answer.json()["id"], id, "{key}");
    }
}

#[tokio::test]
async fn token_for_one_user_learns_nothing_about_another_key() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    for key in ["ada@alpha.test", ADA] {
        let own = read(&server, &format!("/users/{key}"), &token).await;
        assert_eq!(own.json()["jobTitle"], "Engineer", "{key}");
    }
    for key in [BEN, "ben@alpha.test", "nobody@alpha.test", TENANT] {
        assert_denied(&read(&server, &format!("/users/{key}"), &token).await);
    }
    assert_denied(&read(&server, "/users", &token).await);
}

#[tokio::test]
async fn basic_permission_hides_the_other_properties_except_in_the_own_profile() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.ReadBasic.All").await;
    let title = async |path: &str| {
        let user = read(&server, path, &token).await.json();
        assert_ne!(user["displayName"], json!(null));
        user["jobTitle"].clone()
    };
    assert_eq!(title(&format!("/users/{BEN}")).await, json!(null));
    assert_eq!(title("/me").await, "Engineer");
    let phone = delegated(&server, "User-Phone.ReadWrite.All").await;
    let user = read(&server, &format!("/users/{ADA}"), &phone).await.json();
    assert_eq!(user["businessPhones"], json!(["+1 555 0100"]));
    assert_eq!(user["displayName"], json!(null));
}

#[tokio::test]
async fn filter_on_a_hidden_property_selects_nothing_and_the_log_says_so() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.ReadBasic.All").await;
    for filter in [
        "jobTitle eq 'Engineer'",
        "not(jobTitle eq 'Engineer')",
        "jobTitle ne 'x'",
    ] {
        let filter = filter.replace(' ', "%20");
        let path = format!("/users?$count=true&$filter={filter}");
        let answer = call(&server, Method::GET, &path, &token, &[ADVANCED]).await;
        let list = answer.json();
        assert_eq!(list["value"], json!([]), "{filter}");
        assert_eq!(list["@odata.count"], 0, "{filter}");
        let log = server.client.read("/requests").await;
        let entries = log["value"].as_array().expect("there is a log");
        let entry = entries.last().expect("there is an entry");
        assert_eq!(entry["notes"], json!(["filterOnHiddenProperty"]));
    }
    let path = "/users?$search=%22jobTitle:Engineer%22";
    assert_denied(&call(&server, Method::GET, path, &token, &[ADVANCED]).await);
    let phone = delegated(&server, "User-Phone.ReadWrite.All").await;
    assert_denied(&read(&server, "/users?$orderby=displayName", &phone).await);
}

#[tokio::test]
async fn memberships_are_direct_and_show_what_the_token_can_read() {
    let server = TestServer::seeded(&directory()).await;
    for (scopes, name) in [
        ("User.Read", json!(null)),
        ("User.Read Group.Read.All", json!("Staff")),
        ("GroupMember.Read.All", json!("Staff")),
    ] {
        let token = delegated(&server, scopes).await;
        let list = read(&server, "/me/memberOf", &token).await.json();
        assert_eq!(values(&list, "id"), [STAFF], "{scopes}");
        assert_eq!(values(&list, "@odata.type"), ["#microsoft.graph.group"]);
        assert_eq!(list["value"][0]["displayName"], name, "{scopes}");
        let context = format!("{}/v1.0/$metadata#directoryObjects", server.base);
        assert_eq!(list["@odata.context"], context);
    }
}

#[tokio::test]
async fn filter_on_memberships_needs_no_permission_for_types_that_are_not_held() {
    let server = TestServer::seeded(&directory()).await;
    let path = "/me/memberOf?$count=true&$filter=displayName%20eq%20'Staff'";
    for (scopes, expected) in [
        ("GroupMember.Read.All", vec![STAFF]),
        ("User.Read", Vec::new()),
    ] {
        let token = delegated(&server, scopes).await;
        let answer = call(&server, Method::GET, path, &token, &[ADVANCED]).await;
        assert_eq!(values(&answer.json(), "id"), expected, "{scopes}");
    }
}

#[tokio::test]
async fn permission_for_other_users_alone_reads_no_usual_user() {
    let server = TestServer::seeded(&directory()).await;
    let user = format!("/users/{BEN}");
    for permission in [
        "AgentIdUser.ReadWrite.All",
        "AgentIdUser.ReadWrite.IdentityParentedBy",
        "User.ReadWrite.CrossCloud",
    ] {
        let roles = app_only(&server, &[permission]).await;
        let scopes = delegated(&server, permission).await;
        for path in ["/users", &user] {
            assert_denied(&read(&server, path, &roles).await);
            assert_denied(&read(&server, path, &scopes).await);
        }
        assert_denied(&read(&server, "/me", &scopes).await);
    }
}

#[tokio::test]
async fn agent_identity_reads_users_until_its_blueprint_is_deleted() {
    let mut seed = directory();
    seed["tenants"][0]["agentIdentities"] = json!([{"appId": AGENT, "blueprintAppId": CLIENT}]);
    let server = TestServer::seeded(&seed).await;
    let changes =
        json!({"appId": AGENT, "resource": GRAPH_URI, "claims": {"roles": ["User.Read.All"]}});
    let token = mint(&server.client, changes).await;
    assert_eq!(read(&server, "/users", &token).await.status, StatusCode::OK);
    let blueprint = format!("/applications/{CLIENT}");
    server
        .client
        .change(Method::DELETE, &blueprint, &Value::Null)
        .await;
    let answer = read(&server, "/users", &token).await;
    let code = "Authorization_IdentityNotFound";
    let message = "The identity of the calling application could not be established.";
    assert_graph_error(&answer, 401, code, message);
}

#[tokio::test]
async fn page_of_another_site_can_call_and_read_every_answer() {
    let server = TestServer::seeded(&directory()).await;
    let token = delegated(&server, "User.Read").await;
    let origin = ("origin", "https://app.test");
    let exposed = "ETag, Location, Preference-Applied, Content-Range, request-id, client-request-id, ReadWriteConsistencyToken";
    let preflight = [
        origin,
        ("access-control-request-method", "PATCH"),
        ("access-control-request-headers", "authorization,x-any"),
    ];
    let answer = server
        .client
        .send(Method::OPTIONS, "/v1.0/me", &preflight, "")
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.text, "");
    for (name, value) in [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-headers", "authorization,x-any"),
        (
            "access-control-allow-methods",
            "DELETE, GET, MERGE, OPTIONS, POST, PUT, PATCH",
        ),
        ("access-control-max-age", "86400"),
    ] {
        assert_eq!(answer.header(name), Some(value));
    }
    for (path, token, status) in [
        ("/me", &*token, 200),
        ("/users", &token, 403),
        ("/me", "", 401),
    ] {
        let answer = call(&server, Method::GET, path, token, &[origin]).await;
        assert_eq!(answer.status, status);
        assert_eq!(answer.header("access-control-allow-origin"), Some("*"));
        let found = answer.header("access-control-expose-headers");
        assert_eq!(found, Some(exposed));
    }
}

#[tokio::test]
async fn permission_that_shows_unnamed_properties_shows_a_group_only_if_the_design_says_so() {
    let server = TestServer::seeded(&directory()).await;
    let path = format!("/groups/{STAFF}");
    for role in ["Group.ReadBasic.All", "GroupMember.Read.All"] {
        let token = app_only(&server, &[role]).await;
        let group = read(&server, &path, &token).await.json();
        assert_eq!(group["displayName"], "Staff", "{role}");
        assert_eq!(group["securityEnabled"], true, "{role}");
        assert_eq!(group["proxyAddresses"], json!([]), "{role}");
        assert_eq!(names(&group).len(), 30, "{role}");
    }
    for role in [
        "Group.ManageProtection.All",
        "Group-NestingSupport.ReadWrite.All",
    ] {
        let token = app_only(&server, &[role]).await;
        assert_denied(&read(&server, &path, &token).await);
    }
}

#[tokio::test]
async fn each_read_has_a_route_that_needs_one_of_its_permissions() {
    let server = TestServer::seeded(&directory()).await;
    for (template, path) in READS {
        let operation = Tables::embedded()
            .operation(GraphMethod::Get, template)
            .expect("the operation is modelled");
        let Requirement::Permissions(permissions) = operation.requirement() else {
            panic!("{template} has no permissions");
        };
        let accepted = |alternative: Alternative<'_>| {
            let needed = match alternative {
                Alternative::Full(needed) | Alternative::Limited { needed, .. } => needed,
            };
            let names = needed.names().join(" ");
            let is_accepted =
                needed.is_least_privileged() && names != "Group-NestingSupport.ReadWrite.All";
            is_accepted.then_some(names)
        };
        let scopes: BTreeSet<_> = permissions.delegated().filter_map(accepted).collect();
        for scope in &scopes {
            let answer = read(&server, path, &delegated(&server, scope).await).await;
            assert_eq!(
                answer.status,
                StatusCode::OK,
                "{template} {scope}: {}",
                answer.text
            );
        }
        let roles: BTreeSet<_> = permissions.application().filter_map(accepted).collect();
        for role in &roles {
            let answer = read(&server, path, &app_only(&server, &[role]).await).await;
            assert_eq!(
                answer.status,
                StatusCode::OK,
                "{template} {role}: {}",
                answer.text
            );
        }
        assert_denied(&read(&server, path, &delegated(&server, "Mail.Read").await).await);
        let answer = read(&server, path, &app_only(&server, &["Mail.Read"]).await).await;
        if template.starts_with("/me") {
            let message = "fakedoor: '/me' needs a token with a user.";
            assert_graph_error(&answer, 400, "BadRequest", message);
        } else {
            assert_denied(&answer);
        }
    }
}

#[tokio::test]
async fn other_operation_of_the_tables_is_not_emulated() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &[]).await;
    for operation in Tables::embedded().operations() {
        let method = match operation.method() {
            GraphMethod::Delete => Method::DELETE,
            GraphMethod::Get => Method::GET,
            GraphMethod::Patch => Method::PATCH,
            GraphMethod::Post => Method::POST,
            GraphMethod::Put => Method::PUT,
        };
        let template = operation.path();
        let is_read = READS.iter().any(|(read, _)| *read == template);
        if template == "/$batch" || (method == Method::GET && is_read) {
            continue;
        }
        let path = template.replace("{id}", ADA);
        let answer = call(&server, method.clone(), &path, &token, &[]).await;
        let message = format!("fakedoor does not emulate the operation '{method} {template}'.");
        assert_graph_error(&answer, 400, "NotEmulated", &message);
    }
}

/// Whether `value` can be the value of a property with this published type.
fn has_type(value: &Value, type_name: &str, is_collection: bool) -> bool {
    if is_collection {
        let items = value.as_array();
        return items
            .is_some_and(|items| items.iter().all(|item| has_type(item, type_name, false)));
    }
    match type_name {
        "Edm.Boolean" => value.is_boolean() || value.is_null(),
        name if name.starts_with("Edm.") => value.is_string() || value.is_null(),
        _ => value.is_object() || value.is_null(),
    }
}

#[tokio::test]
async fn each_property_of_the_tables_can_be_selected_with_its_type_or_is_not_emulated() {
    let server = TestServer::seeded(&directory()).await;
    let roles = ["User.Read.All", "Group.Read.All", "Organization.Read.All"];
    let token = app_only(&server, &roles).await;
    let mut missing = Vec::new();
    for (type_name, path) in [
        ("user", "/users"),
        ("group", "/groups"),
        ("organization", "/organization"),
    ] {
        let graph_type = Tables::embedded()
            .graph_type(type_name)
            .expect("the type exists");
        for property in graph_type.properties() {
            let name = property.name();
            let answer = read(&server, &format!("{path}?$select={name}"), &token).await;
            if answer.status == StatusCode::BAD_REQUEST {
                let message = format!("fakedoor does not emulate the property '{name}'.");
                assert_graph_error(&answer, 400, "NotEmulated", &message);
                missing.push(format!("{type_name}.{name}"));
                continue;
            }
            let list = answer.json();
            let value = &list["value"][0][name];
            assert!(
                has_type(value, property.type_name(), property.is_collection()),
                "{type_name}.{name}: {value}"
            );
            assert!(matches!(
                graph_type.property(name),
                Some(Support::Modelled(_))
            ));
        }
    }
    assert_eq!(missing, ["user.passwordProfile",]);
}

#[tokio::test]
async fn read_shows_the_properties_that_the_control_api_shows() {
    let mut directory = directory();
    let tenant = &mut directory["tenants"][0];
    tenant["displayName"] = "Alpha".into();
    let user = json!({"companyName": "Fabrikam", "usageLocation": "CA", "officeLocation": "3/12",
        "otherMails": ["ada@example.test"]});
    for (name, value) in user.as_object().expect("the properties are an object") {
        tenant["users"][0][name] = value.clone();
    }
    tenant["groups"][0]["description"] = "All staff".into();
    tenant["groups"][0]["mailNickname"] = "staff".into();
    let server = TestServer::seeded(&directory).await;
    let roles = ["User.Read.All", "Group.Read.All", "Organization.Read.All"];
    let token = app_only(&server, &roles).await;
    for (collection, id, names) in [
        (
            "users",
            ADA,
            "companyName,createdDateTime,deletedDateTime,officeLocation,otherMails,usageLocation",
        ),
        (
            "groups",
            STAFF,
            "createdDateTime,deletedDateTime,description,mailNickname",
        ),
    ] {
        let shown = server
            .client
            .get(&format!("/_fakedoor/v1/tenants/{TENANT}/{collection}/{id}"))
            .await
            .json();
        let path = format!("/{collection}/{id}?$select={names}");
        let answer = read(&server, &path, &token).await.json();
        assert!(shown["createdDateTime"].is_string(), "{shown}");
        for name in names.split(',') {
            assert_eq!(answer[name], shown[name], "{name}");
        }
    }
    let organization = read(&server, "/organization", &token).await.json();
    assert_eq!(organization["value"][0]["displayName"], "Alpha");
}

#[tokio::test]
async fn list_continues_on_the_page_that_its_link_names() {
    let config = Config::default()
        .with_seed(directory().to_string().into_bytes())
        .with_base_url("https://entra.test".parse().expect("the URL is valid"))
        .with_graph_base_url("https://graph.test".parse().expect("the URL is valid"));
    let server = TestServer::start(config).await;
    let token = app_only(&server, &["User.Read.All", "Group.Read.All"]).await;
    let first = read(&server, "/users?$top=2&$select=displayName", &token)
        .await
        .json();
    assert_eq!(
        values(&first, "displayName"),
        ["Ada Example", "Ben Example"]
    );
    let context = "https://graph.test/v1.0/$metadata#users(displayName)";
    assert_eq!(first["@odata.context"], context);
    let link = first["@odata.nextLink"].as_str().expect("there is a link");
    let path = link
        .strip_prefix("https://graph.test/v1.0")
        .expect("the link leads to Graph");
    assert!(
        path.starts_with("/users?$top=2&$select=displayName&$skiptoken="),
        "{path}"
    );
    let last = read(&server, path, &token).await.json();
    assert_eq!(values(&last, "displayName"), ["Carl"]);
    assert_eq!(last.get("@odata.nextLink"), None);

    let other = path.replace("/users?", "/groups?");
    let message =
        "fakedoor: the value of '$skiptoken' is no page token of this tenant, list, and query.";
    let answer = read(&server, &other, &token).await;
    assert_graph_error(&answer, 400, "Request_BadRequest", message);
}

#[tokio::test]
async fn count_is_a_text_and_counts_what_the_filter_selects() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    for (query, count) in [("", "3"), ("?$filter=accountEnabled%20eq%20false", "1")] {
        let path = format!("/users/$count{query}");
        let answer = call(&server, Method::GET, &path, &token, &[ADVANCED]).await;
        assert_eq!(answer.text, count, "{query}");
        assert_eq!(
            answer.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
    }
}

#[tokio::test]
async fn disabled_service_principal_keeps_the_token_that_it_has() {
    let server = TestServer::seeded(&directory()).await;
    let token = app_only(&server, &["User.Read.All"]).await;
    let principal = format!("/servicePrincipals/{CLIENT}");
    let disabled = json!({"accountEnabled": false});
    let answer = server
        .client
        .change(Method::PATCH, &principal, &disabled)
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let users = read(&server, "/users", &token).await;
    assert_eq!(users.status, StatusCode::OK);

    server
        .client
        .change(Method::DELETE, &principal, &json!(null))
        .await;
    let answer = read(&server, "/users", &token).await;
    let message = "The identity of the calling application could not be established.";
    assert_graph_error(&answer, 401, "Authorization_IdentityNotFound", message);
}

#[tokio::test]
async fn token_reads_only_its_own_tenant() {
    let mut seed = directory();
    let mut other = seed["tenants"][0].clone();
    let other_tenant = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    other["id"] = json!(other_tenant);
    other["domains"] = json!(["beta.test"]);
    other["users"][0]["displayName"] = json!("Ada of Beta");
    seed["tenants"].as_array_mut().expect("a list").push(other);
    let server = TestServer::seeded(&seed).await;
    let token = delegated(&server, "User.Read").await;
    let mint = json!({"appId": CLIENT, "resource": GRAPH_URI, "userId": ADA,
        "claims": {"scp": "User.Read"}});
    let answer = server
        .client
        .change_in(other_tenant, Method::POST, "/tokens", &mint)
        .await;
    let beta = answer.text_field("token");
    for (token, tenant, name) in [
        (&token, TENANT, "Ada Example"),
        (&beta, other_tenant, "Ada of Beta"),
    ] {
        let user = read(&server, &format!("/{tenant}/me"), token).await.json();
        assert_eq!(user["displayName"], name);
    }
    let list = "/users?$top=1&$select=id";
    let alpha = app_only(&server, &["User.Read.All"]).await;
    let mint =
        json!({"appId": CLIENT, "resource": GRAPH_URI, "claims": {"roles": ["User.Read.All"]}});
    let answer = server
        .client
        .change_in(other_tenant, Method::POST, "/tokens", &mint)
        .await;
    let beta = answer.text_field("token");
    let first = read(&server, list, &alpha).await.json();
    let link = first["@odata.nextLink"].as_str().expect("there is a link");
    let next = link.split_once("/v1.0").expect("the link has a version").1;
    assert_eq!(read(&server, next, &alpha).await.status, StatusCode::OK);
    let answer = read(&server, next, &beta).await;
    let message =
        "fakedoor: the value of '$skiptoken' is no page token of this tenant, list, and query.";
    assert_graph_error(&answer, 400, "Request_BadRequest", message);

    let answer = read(&server, &format!("/{other_tenant}/me"), &token).await;
    let message = "fakedoor does not emulate a path with another tenant than that of the token.";
    assert_graph_error(&answer, 400, "NotEmulated", message);
}
