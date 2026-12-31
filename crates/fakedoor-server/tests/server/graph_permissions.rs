use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::authorize::{assert_error_page, assert_unmodelled, is_consent_page};
use crate::browser::{Browser, code};
use crate::code::{ADA, assert_refused, exchange, redeem, seed_with_public_client, tokens};
use crate::mint::mint;
use crate::on_behalf_of::ON_BEHALF_OF;
use crate::support::{API, CLIENT, TENANT, TestServer};
use crate::token::{grant, token_parts};
use crate::userinfo::ask;

const GRAPH: &str = "00000003-0000-0000-c000-000000000000";
const GRAPH_URI: &str = "https://graph.microsoft.com";
const WEB_PRINCIPAL: &str = "a0000000-0000-4000-8000-000000000002";
const API_PRINCIPAL: &str = "a0000000-0000-4000-8000-000000000003";
const GRAPH_PRINCIPAL: &str = "a0000000-0000-4000-8000-000000000004";
/// The GUID of `User.Read.All` as an application permission.
const READ_ALL_ROLE: &str = "df021288-bdef-4463-88db-98f22de89214";

/// The seed with object IDs for every service principal.
fn numbered_seed() -> Value {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["applications"][1]["passwordCredentials"] =
        json!([{"secretText": "api-secret"}]);
    seed["tenants"][0]["servicePrincipals"] = json!([
        {"appId": CLIENT, "id": WEB_PRINCIPAL},
        {"appId": API, "id": API_PRINCIPAL},
        {"appId": GRAPH, "id": GRAPH_PRINCIPAL},
    ]);
    seed
}

/// A grant of `scope` for Microsoft Graph to every user of the web client.
fn graph_grant(scope: &str) -> Value {
    json!({"clientId": WEB_PRINCIPAL, "resourceId": GRAPH_PRINCIPAL,
        "consentType": "AllPrincipals", "scope": scope})
}

#[tokio::test]
async fn permission_for_an_administrator_needs_a_grant_that_the_test_creates() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let mut browser = Browser::new(&server);
    let both = [("scope", "User.Read.All User.Read openid email")];
    let login = browser.open(&both).await;
    let answer = browser.submit(&login, Some("Ada"), "sign-in").await;
    assert_unmodelled(
        &answer,
        "the consent of an administrator, which the scope User.Read.All needs, so the test has to create the grant",
    );
    let grants = "/oauth2PermissionGrants";
    let given = graph_grant("User.Read.All");
    server.client.change(Method::POST, grants, &given).await;

    let consent = browser.open(&both).await;
    assert!(is_consent_page(&consent), "{}", consent.text);
    assert!(!consent.text.contains("User.Read.All"), "{}", consent.text);
    let answer = browser.submit(&consent, None, "accept").await;
    let answer = redeem(&server, &code(&answer), &[]).await;
    let [_, claims] = token_parts(&answer);
    assert_eq!(claims["scp"], "User.Read User.Read.All openid email");
    let again = [both[0], ("prompt", "consent")];
    let consent = browser.open(&again).await;
    assert!(is_consent_page(&consent), "{}", consent.text);
    assert!(!consent.text.contains("User.Read.All"), "{}", consent.text);
}

#[tokio::test]
async fn assigned_permission_of_microsoft_graph_reaches_the_token_of_the_application() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let graph = grant(GRAPH_URI);
    let [_, before] = token_parts(&server.client.token(TENANT, &graph).await);
    assert_eq!(before.get("roles"), None);
    let assignment = |role: &str| {
        json!({"principalId": WEB_PRINCIPAL,
        "resourceId": GRAPH_PRINCIPAL, "appRoleId": role})
    };
    let path = "/appRoleAssignments";
    let given = assignment(READ_ALL_ROLE);
    server.client.change(Method::POST, path, &given).await;
    let [_, after] = token_parts(&server.client.token(TENANT, &graph).await);
    assert_eq!(after["roles"], json!(["User.Read.All"]));

    let delegated = assignment("a154be20-db9c-4678-8ab7-66f6cc099a59");
    let path = format!("/tenants/{TENANT}{path}");
    let refused = server.client.control(Method::POST, &path, &delegated).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
}

#[tokio::test]
async fn grant_of_a_permission_without_a_guid_fails_with_its_name() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let path = format!("/tenants/{TENANT}/oauth2PermissionGrants");
    let given = graph_grant("User.Read ChannelMember.ReadWrite");
    let refused = server.client.control(Method::POST, &path, &given).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let message = "scope: ChannelMember.ReadWrite cannot be granted, because its GUID is not known";
    assert!(refused.text.contains(message), "{}", refused.text);
}

#[tokio::test]
async fn application_can_register_a_role_of_microsoft_graph_and_of_nothing_else() {
    let mut seed = numbered_seed();
    let access = |resource: &str, id: &str, kind: &str| {
        json!({"requiredResourceAccess": [{"resourceAppId": resource,
            "resourceAccess": [{"id": id, "type": kind}]}]})
    };
    let role = access(GRAPH, READ_ALL_ROLE, "Role");
    seed["tenants"][0]["applications"][0]["requiredResourceAccess"] =
        role["requiredResourceAccess"].clone();
    let server = TestServer::seeded(&seed).await;
    let path = format!("/applications/{CLIENT}");
    let stored = server.client.read(&path).await;
    assert_eq!(
        stored["requiredResourceAccess"],
        role["requiredResourceAccess"]
    );
    let graph = grant(GRAPH_URI);
    let [_, claims] = token_parts(&server.client.token(TENANT, &graph).await);
    assert_eq!(claims.get("roles"), None);

    let path = format!("/tenants/{TENANT}{path}");
    for (change, field) in [
        (access(API, READ_ALL_ROLE, "Role"), "type"),
        (access(GRAPH, READ_ALL_ROLE, "Scope"), "id"),
    ] {
        let refused = server.client.control(Method::PATCH, &path, &change).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{field}");
        let start = format!("requiredResourceAccess[0].resourceAccess[0].{field}: ");
        assert!(refused.text.contains(&start), "{}", refused.text);
    }
}

#[tokio::test]
async fn disabled_client_gets_no_new_token_and_keeps_the_earlier_ones() {
    let mut seed = numbered_seed();
    seed["tenants"][0]["oauth2PermissionGrants"] =
        json!([graph_grant("openid offline_access User.Read")]);
    let server = TestServer::seeded(&seed).await;
    let scope = [("scope", "openid offline_access User.Read")];
    let earlier = tokens(&server, &scope, &[]).await;
    let mut browser = Browser::new(&server);
    let unused = code(&browser.sign_in(&scope, "Ada").await);
    let path = format!("/servicePrincipals/{CLIENT}");
    let disabled = json!({"accountEnabled": false});
    let changed = server.client.change(Method::PATCH, &path, &disabled).await;
    assert_eq!(changed.json()["accountEnabled"], false);

    let refresh = [
        ("grant_type", "refresh_token"),
        ("refresh_token", &earlier.text_field("refresh_token")),
    ];
    for answer in [
        server.client.token(TENANT, &grant(GRAPH_URI)).await,
        redeem(&server, &unused, &[]).await,
        exchange(&server, &refresh, &[]).await,
        exchange(&server, &[("grant_type", ON_BEHALF_OF)], &[]).await,
    ] {
        assert_refused(&answer, "unauthorized_client", 7_000_112);
        let text = answer.text_field("error_description");
        assert!(
            text.starts_with("AADSTS7000112: The application is disabled. Trace ID: "),
            "{text}"
        );
    }
    assert_error_page(&browser.open(&scope).await, 7_000_112);
    let earlier = ask(&server, Method::GET, &earlier.text_field("access_token")).await;
    assert_eq!(earlier.status, StatusCode::OK, "{}", earlier.text);

    let enabled = json!({"accountEnabled": null});
    server.client.change(Method::PATCH, &path, &enabled).await;
    let answer = redeem(&server, &unused, &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test]
async fn disabled_api_gets_no_token_in_any_grant() {
    let mut seed = numbered_seed();
    let given = graph_grant("openid offline_access User.Read");
    seed["tenants"][0]["oauth2PermissionGrants"] = json!([given]);
    let server = TestServer::seeded(&seed).await;
    let scope = [("scope", "openid offline_access User.Read")];
    let earlier = tokens(&server, &scope, &[]).await;
    let mut browser = Browser::new(&server);
    let unused = code(&browser.sign_in(&scope, "Ada").await);
    let assertion = mint(
        &server.client,
        json!({"userId": ADA, "claims": {"scp": "read"}}),
    )
    .await;
    let path = format!("/servicePrincipals/{GRAPH}");
    let disabled = json!({"accountEnabled": false});
    server.client.change(Method::PATCH, &path, &disabled).await;

    let refresh = [
        ("grant_type", "refresh_token"),
        ("refresh_token", &earlier.text_field("refresh_token")),
    ];
    let on_behalf_of = [
        ("grant_type", ON_BEHALF_OF),
        ("requested_token_use", "on_behalf_of"),
        ("assertion", &assertion),
        ("client_id", API),
        ("client_secret", "api-secret"),
        ("scope", "https://graph.microsoft.com/.default"),
    ];
    for answer in [
        server.client.token(TENANT, &grant(GRAPH_URI)).await,
        redeem(&server, &unused, &[]).await,
        exchange(&server, &refresh, &[]).await,
        exchange(&server, &[], &on_behalf_of).await,
    ] {
        assert_refused(&answer, "invalid_resource", 500_014);
        let text = answer.text_field("error_description");
        let start = "AADSTS500014: The service principal for resource 'https://graph.microsoft.com' is disabled. ";
        assert!(text.starts_with(start), "{text}");
    }
    let answer = browser.open(&scope).await;
    assert_error_page(&answer, 500_014);
}
