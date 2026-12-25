use std::num::NonZeroUsize;

use fakedoor_server::{Config, Limits};
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::{Browser, Changes, code};
use crate::code::{
    ADA, PUBLIC, PUBLIC_REDIRECT, assert_refused, claims, exchange, redeem,
    seed_with_public_client, tokens,
};
use crate::support::{API, Answer, CLIENT, FORM, SECRET, TENANT, TestServer, encode_form};
use crate::token::validate_token;

pub(crate) const SCOPE: &str = "openid profile offline_access api://orders/read";
const DAY: u64 = 24 * 60 * 60;

pub(crate) async fn refresh(server: &TestServer, token: &str, changes: &[(&str, &str)]) -> Answer {
    let grant = [("grant_type", "refresh_token"), ("refresh_token", token)];
    exchange(server, &grant, changes).await
}

async fn renewed(server: &TestServer, token: &str, changes: &[(&str, &str)]) -> Answer {
    let answer = refresh(server, token, changes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    answer
}

pub(crate) fn refresh_token(answer: &Answer) -> String {
    let body = answer.json();
    let token = body["refresh_token"].as_str();
    token.expect("there is a refresh token").to_owned()
}

/// Signs Ada in and returns a refresh token.
async fn signed_in(server: &TestServer) -> String {
    refresh_token(&tokens(server, &[("scope", SCOPE)], &[]).await)
}

pub(crate) async fn advance(server: &TestServer, seconds: u64) {
    let body = json!({"seconds": seconds});
    let client = &server.client;
    client.change(Method::POST, "/clock/advance", &body).await;
}

/// The date by the clock of the tenant.
async fn today(server: &TestServer) -> String {
    let clock = server.client.read("/clock").await;
    let now = clock["now"].as_str().expect("there is a time");
    let (date, _) = now.split_once('T').expect("the time has a date");
    date.to_owned()
}

/// Fails unless the description of an error has one of two dates after `words`.
/// The date can change while a test runs.
fn assert_dated(answer: &Answer, words: &str, dates: &[String; 2]) {
    let body = answer.json();
    let text = body["error_description"].as_str().expect("there is a text");
    let has = |date| text.contains(&format!("{words}{date}T"));
    assert!(dates.iter().any(has), "{dates:?}: {text}");
}

pub(crate) async fn revoke(server: &TestServer) {
    let path = format!("/users/{ADA}/revokeSignInSessions");
    let answer = server.client.change(Method::POST, &path, &json!({})).await;
    assert_eq!(answer.json(), json!({"value": true}));
}

#[tokio::test]
async fn refresh_renews_every_token_and_leaves_the_old_refresh_token_valid() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let request = [("scope", SCOPE), ("nonce", "n-1"), ("max_age", "3600")];
    let first = tokens(&server, &request, &[]).await;
    let old = refresh_token(&first);
    assert!(old.len() >= 100, "{old}");
    advance(&server, 60).await;
    let second = renewed(&server, &old, &[]).await;
    let new = refresh_token(&second);
    assert_ne!(old, new);
    assert_eq!(second.json()["scope"], first.json()["scope"]);

    let (before, after) = (claims(&first, "id_token"), claims(&second, "id_token"));
    assert_eq!(before["nonce"], "n-1");
    assert_eq!(after["nonce"], Value::Null);
    assert_eq!(after["auth_time"], before["auth_time"]);
    assert_eq!(after["sub"], before["sub"]);
    for (audience, name) in [(CLIENT, "id_token"), (API, "access_token")] {
        let body = second.json();
        let token = body[name].as_str().expect("there is a token");
        let valid = validate_token(&server.client, &server.base, TENANT, audience, token).await;
        assert_eq!(valid.expect("the token is valid")["oid"], ADA);
    }

    let sid = claims(&first, "access_token")["sid"].clone();
    assert!(sid.is_string());
    for token in [&old, &new] {
        let again = renewed(&server, token, &[]).await;
        assert_eq!(claims(&again, "access_token")["sid"], sid);
    }
}

#[tokio::test]
async fn refresh_token_needs_a_request_and_a_grant_for_offline_access() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let without = tokens(&server, &[], &[]).await;
    assert_eq!(without.json()["refresh_token"], Value::Null);
    let not_granted = tokens(&server, &[], &[("scope", SCOPE)]).await;
    assert_eq!(not_granted.json()["refresh_token"], Value::Null);
    let in_token_request = [("scope", SCOPE)];
    tokens(&server, &in_token_request, &[]).await;
    let granted = tokens(&server, &[], &in_token_request).await;
    let next = renewed(&server, &refresh_token(&granted), &[]).await;

    let grants = server.client.read("/oauth2PermissionGrants").await;
    let grant = grants["value"]
        .as_array()
        .and_then(|grants| {
            grants.iter().find(|grant| {
                let scope = grant["scope"].as_str();
                scope.is_some_and(|scope| scope.contains("offline_access"))
            })
        })
        .expect("there is a grant");
    let id = grant["id"].as_str().expect("the grant has an ID");
    let path = format!("/oauth2PermissionGrants/{id}");
    server
        .client
        .change(Method::DELETE, &path, &json!({}))
        .await;
    let last = renewed(&server, &refresh_token(&next), &[]).await;
    refresh_token(&last);
}

#[tokio::test]
async fn refresh_reaches_every_granted_resource_and_keeps_the_original_scopes() {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["applications"][1]["api"]["oauth2PermissionScopes"] =
        json!([{"value": "read"}, {"value": "write"}]);
    let server = TestServer::seeded(&seed).await;
    let scope = format!("{SCOPE} api://orders/write User.Read");
    let first = tokens(
        &server,
        &[("scope", &scope)],
        &[("scope", "api://orders/read")],
    )
    .await;
    let token = refresh_token(&first);
    for (requested, audience, returned) in [
        (
            "User.Read",
            "https://graph.microsoft.com",
            "User.Read openid profile",
        ),
        (
            "api://orders/write",
            API,
            "api://orders/write api://orders/read",
        ),
        (
            "api://orders/read User.Read",
            API,
            "api://orders/read api://orders/write",
        ),
        (
            "api://orders/read email",
            API,
            "api://orders/read api://orders/write",
        ),
        (
            "api://orders/.default openid",
            API,
            "api://orders/read api://orders/write api://orders/.default",
        ),
    ] {
        let answer = renewed(&server, &token, &[("scope", requested)]).await;
        let body = answer.json();
        let sorted = |text: &str| {
            let mut scopes: Vec<_> = text.split(' ').map(str::to_owned).collect();
            scopes.sort_unstable();
            scopes
        };
        let found = body["scope"].as_str().expect("there is a text");
        assert_eq!(sorted(found), sorted(returned), "{requested}");
        assert_eq!(claims(&answer, "access_token")["aud"], audience);
        let next = refresh_token(&answer);
        for scope in ["-", ""] {
            let original = renewed(&server, &next, &[("scope", scope)]).await;
            assert_eq!(claims(&original, "access_token")["aud"], API, "{requested}");
        }
    }
}

#[tokio::test]
async fn refresh_reports_the_first_fault_and_issues_nothing() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = signed_in(&server).await;
    let other_client = [("client_id", PUBLIC), ("client_secret", "-")];
    let unknown_resource = "api://unknown/read api://orders/read";
    let cases: [(Changes<'_>, &str, u32); 14] = [
        (&[("client_id", "-")], "invalid_request", 900_144),
        (&[("resource", "x")], "invalid_request", 901_002),
        (&[("refresh_token", "-")], "invalid_request", 900_144),
        (&[("refresh_token", "x")], "invalid_grant", 70000),
        (&other_client, "invalid_grant", 70000),
        (&[("client_secret", "-")], "invalid_client", 7_000_218),
        (&[("client_secret", "x")], "invalid_client", 7_000_215),
        (&[("claims", "[")], "invalid_grant", 9_002_313),
        (&[("scope", "User.Read")], "invalid_grant", 65001),
        (&[("scope", unknown_resource)], "invalid_resource", 500_011),
        (&[("scope", "api://orders/x")], "invalid_scope", 70011),
        (
            &[("scope", "api://orders/.default api://orders/read")],
            "invalid_scope",
            70011,
        ),
        (&[("scope", "address")], "invalid_scope", 70011),
        (
            &[("client_id", API), ("client_secret", "-")],
            "invalid_grant",
            70000,
        ),
    ];
    for (changes, error, number) in cases {
        let answer = refresh(&server, &token, changes).await;
        assert_refused(&answer, error, number);
        assert_eq!(answer.json()["access_token"], Value::Null);
    }
    let body = encode_form(&[
        ("grant_type", "refresh_token"),
        ("client_id", CLIENT),
        ("client_secret", SECRET),
        ("refresh_token", &token),
    ]);
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let headers = [("content-type", FORM), ("origin", "https://app.example")];
    let client = &server.client;
    let answer = client.send(Method::POST, &path, &headers, &body).await;
    assert_refused(&answer, "invalid_request", 9_002_326);
}

#[tokio::test]
async fn refresh_token_lasts_90_days_by_the_clock_of_the_tenant_from_its_own_issue() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let before = today(&server).await;
    let first = signed_in(&server).await;
    let issue = [before, today(&server).await];
    advance(&server, 89 * DAY).await;
    let second = refresh_token(&renewed(&server, &first, &[]).await);
    advance(&server, DAY + 60).await;
    let answer = refresh(&server, &first, &[]).await;
    assert_refused(&answer, "invalid_grant", 700_082);
    assert_dated(&answer, "issued on ", &issue);
    renewed(&server, &second, &[]).await;

    revoke(&server).await;
    let user = format!("/users/{ADA}");
    for body in [json!({}), json!({"accountEnabled": false})] {
        server.client.change(Method::PATCH, &user, &body).await;
        for (token, code) in [(&first, 700_082), (&second, 50173)] {
            let answer = refresh(&server, token, &[]).await;
            assert_refused(&answer, "invalid_grant", code);
        }
    }
}

#[tokio::test]
async fn revocation_ends_what_came_before_it_and_nothing_after_it() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut browser = Browser::new(&server);
    let request = [("scope", SCOPE)];
    let day = today(&server).await;
    let text = code(&browser.sign_in(&request, "Ada").await);
    let sign_in = [day, today(&server).await];
    let before = refresh_token(&redeem(&server, &text, &[]).await);
    for _ in 0..2 {
        advance(&server, DAY - 600).await;
        code(&browser.open(&request).await);
    }
    let rotated = refresh_token(&renewed(&server, &before, &[]).await);
    let outstanding = code(&browser.open(&request).await);
    let mut ben = Browser::new(&server);
    let bens = redeem(&server, &code(&ben.sign_in(&[], "Ben").await), &[]).await;
    assert_eq!(bens.status, StatusCode::OK, "{}", bens.text);

    let day = today(&server).await;
    revoke(&server).await;
    let revocation = [day, today(&server).await];
    for token in [&before, &rotated] {
        let answer = refresh(&server, token, &[]).await;
        assert_refused(&answer, "invalid_grant", 50173);
        assert_dated(&answer, "issued on '", &sign_in);
        assert_dated(&answer, "for this user is '", &revocation);
    }
    let answer = redeem(&server, &outstanding, &[]).await;
    assert_refused(&answer, "invalid_grant", 50173);
    code(&ben.open(&[]).await);
    let page = browser.open(&request).await;
    let again = browser.submit(&page, Some("Ada"), "sign-in").await;
    let after = refresh_token(&redeem(&server, &code(&again), &[]).await);
    renewed(&server, &after, &[]).await;
    revoke(&server).await;
    let answer = refresh(&server, &after, &[]).await;
    assert_refused(&answer, "invalid_grant", 50173);

    let unknown = format!("/users/{CLIENT}/revokeSignInSessions");
    let answer = server
        .client
        .control(Method::POST, &unknown, &json!({}))
        .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn refresh_token_works_only_while_its_user_can_sign_in() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = signed_in(&server).await;
    let user = format!("/users/{ADA}");
    let deleted = format!("/directory/deletedItems/{ADA}");
    let restore = format!("{deleted}/restore");
    let none = json!({});
    let steps = [
        (
            Method::PATCH,
            &user,
            json!({"accountEnabled": false}),
            Some(50057),
        ),
        (Method::PATCH, &user, json!({"accountEnabled": true}), None),
        (Method::DELETE, &user, none.clone(), Some(50057)),
        (Method::POST, &restore, none.clone(), None),
        (Method::DELETE, &user, none.clone(), Some(50057)),
        (Method::DELETE, &deleted, none, Some(70000)),
    ];
    for (method, path, body, code) in steps {
        server.client.change(method, path, &body).await;
        let answer = refresh(&server, &token, &[]).await;
        match code {
            Some(code) => assert_refused(&answer, "invalid_grant", code),
            None => assert_eq!(answer.status, StatusCode::OK, "{}", answer.text),
        }
    }
}

#[tokio::test]
async fn refresh_token_ends_when_the_clock_deletes_the_user_permanently() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = signed_in(&server).await;
    let user = format!("/users/{ADA}");
    server
        .client
        .change(Method::DELETE, &user, &json!({}))
        .await;
    advance(&server, 31 * DAY).await;
    let successor = json!({"id": ADA, "userPrincipalName": "ada@alpha.test"});
    server
        .client
        .change(Method::POST, "/users", &successor)
        .await;
    let refused = refresh(&server, &token, &[]).await;
    assert_refused(&refused, "invalid_grant", 70000);
}

#[tokio::test]
async fn refresh_needs_the_assignment_that_the_client_requires_and_a_code_does_not() {
    let principal = "80000000-0000-4000-8000-000000000001";
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["servicePrincipals"][0]["id"] = json!(principal);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let request = [("scope", SCOPE)];
    let used = code(&browser.sign_in(&request, "Ada").await);
    let token = refresh_token(&redeem(&server, &used, &[]).await);
    let outstanding = code(&browser.open(&request).await);
    let client = &server.client;
    let path = format!("/servicePrincipals/{CLIENT}");
    let required = json!({"appRoleAssignmentRequired": true});
    client.change(Method::PATCH, &path, &required).await;
    let answer = refresh(&server, &token, &[]).await;
    assert_refused(&answer, "interaction_required", 50105);
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let answer = redeem(&server, &outstanding, &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let later = refresh_token(&answer);
    let assignment = json!({"principalId": ADA, "resourceId": principal,
        "appRoleId": "00000000-0000-0000-0000-000000000000"});
    let created = client
        .change(Method::POST, "/appRoleAssignments", &assignment)
        .await;
    renewed(&server, &later, &[]).await;
    renewed(&server, &token, &[]).await;

    let created = created.json();
    let id = created["id"].as_str().expect("the assignment has an ID");
    let path = format!("/appRoleAssignments/{id}");
    client.change(Method::DELETE, &path, &json!({})).await;
    revoke(&server).await;
    let answer = refresh(&server, &token, &[]).await;
    assert_refused(&answer, "invalid_grant", 50173);
}

#[tokio::test]
async fn refresh_declares_its_own_client_capability() {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["applications"][1]["optionalClaims"] =
        json!({"accessToken": [{"name": "xms_cc"}]});
    let server = TestServer::seeded(&seed).await;
    let declared = (
        "claims",
        r#"{"access_token":{"xms_cc":{"values":["cp1"]}}}"#,
    );
    let first = tokens(&server, &[("scope", SCOPE), declared], &[]).await;
    assert_eq!(claims(&first, "access_token")["xms_cc"], json!(["cp1"]));
    let token = refresh_token(&first);
    for (changes, expected) in [(&[declared][..], json!(["cp1"])), (&[], Value::Null)] {
        let answer = renewed(&server, &token, changes).await;
        assert_eq!(claims(&answer, "access_token")["xms_cc"], expected);
    }
}

#[tokio::test]
async fn refresh_token_of_a_public_client_needs_no_credential_and_refuses_one() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let client = [("client_id", PUBLIC), ("redirect_uri", PUBLIC_REDIRECT)];
    let authorize = [client[0], client[1], ("scope", SCOPE)];
    let redemption = [client[0], client[1], ("client_secret", "-")];
    let token = refresh_token(&tokens(&server, &authorize, &redemption).await);
    let answer = refresh(&server, &token, &client[..1]).await;
    assert_refused(&answer, "invalid_client", 700_025);
    let answer = renewed(&server, &token, &[client[0], ("client_secret", "-")]).await;
    assert_eq!(claims(&answer, "access_token")["azpacr"], "0");
}

#[tokio::test]
async fn fault_can_name_the_user_and_the_resource_of_a_code_and_a_refresh() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = Browser::new(&server)
        .sign_in(&[("scope", SCOPE)], "Ada")
        .await;
    let used = code(&answer);
    let token = refresh_token(&redeem(&server, &used, &[]).await);
    let fault = json!({"match": {"endpoint": "token", "userId": ADA, "resource": "api://orders"},
        "count": 4, "outcome": {"aadsts": 50076}});
    let client = &server.client;
    client.change(Method::POST, "/faults", &fault).await;
    let in_scope = [("scope", "api://orders/read")];
    for answer in [
        refresh(&server, &token, &[]).await,
        refresh(&server, &token, &[("scope", "  ")]).await,
        redeem(&server, &used, &in_scope).await,
        redeem(&server, &used, &[]).await,
    ] {
        assert_refused(&answer, "invalid_grant", 50076);
    }
    renewed(&server, &token, &[]).await;

    let only_oidc = [("scope", "openid offline_access")];
    let token = refresh_token(&tokens(&server, &only_oidc, &[]).await);
    let fault = json!({"match": {"endpoint": "token", "resource": "https://graph.microsoft.com"},
        "outcome": {"aadsts": 50076}});
    client.change(Method::POST, "/faults", &fault).await;
    let answer = refresh(&server, &token, &[]).await;
    assert_refused(&answer, "invalid_grant", 50076);
}

#[tokio::test]
async fn oldest_code_and_refresh_token_are_forgotten_at_the_limit() {
    let limits = Limits::default().with_sign_ins_per_tenant(NonZeroUsize::MIN);
    let config = Config::default()
        .with_seed(seed_with_public_client().to_string().into_bytes())
        .with_limits(limits);
    let server = TestServer::start(config).await;
    let mut browser = Browser::new(&server);
    let request = [("scope", SCOPE)];
    let first = code(&browser.sign_in(&request, "Ada").await);
    let second = code(&browser.open(&request).await);
    let answer = redeem(&server, &first, &[]).await;
    assert_refused(&answer, "invalid_grant", 70000);
    let old = refresh_token(&redeem(&server, &second, &[]).await);
    let new = refresh_token(&renewed(&server, &old, &[]).await);
    let answer = refresh(&server, &old, &[]).await;
    assert_refused(&answer, "invalid_grant", 70000);
    renewed(&server, &new, &[]).await;
}

#[tokio::test]
async fn new_application_with_the_id_of_a_deleted_one_gets_nothing_from_it() {
    let seed = seed_with_public_client();
    let server = TestServer::seeded(&seed).await;
    let token = signed_in(&server).await;
    let outstanding = code(&Browser::new(&server).sign_in(&[], "Ada").await);
    let client = &server.client;
    let path = format!("/applications/{CLIENT}");
    client.change(Method::DELETE, &path, &json!({})).await;
    let application = &seed["tenants"][0]["applications"][0];
    let answer = client
        .change(Method::POST, "/applications", application)
        .await;
    assert_eq!(answer.json()["appId"], CLIENT);
    let principal = json!({"appId": CLIENT});
    client
        .change(Method::POST, "/servicePrincipals", &principal)
        .await;
    for answer in [
        refresh(&server, &token, &[]).await,
        redeem(&server, &outstanding, &[]).await,
    ] {
        assert_refused(&answer, "invalid_grant", 70000);
    }
}

#[tokio::test]
async fn response_repeats_each_spelling_of_its_own_request_and_a_grant_keeps_the_first() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let graph = "https://graph.microsoft.com";
    let scope = format!(
        "api://orders/read {API}/read {}/read {graph}/openid {graph}/offline_access",
        API.to_uppercase()
    );
    let both = format!("{API}/read api://orders/read");
    let answer = tokens(&server, &[("scope", &scope)], &[("scope", &both)]).await;
    assert_eq!(answer.json()["scope"], both);
    assert_eq!(claims(&answer, "id_token")["aud"], CLIENT);
    let token = refresh_token(&answer);
    let defaults = format!("api://orders/.default {API}/.default");
    let with_defaults = format!("api://orders/read {defaults}");
    for (requested, returned) in [("-", "api://orders/read"), (&defaults, &with_defaults)] {
        let answer = renewed(&server, &token, &[("scope", requested)]).await;
        assert_eq!(answer.json()["scope"], returned);
    }
    let answer = tokens(&server, &[("scope", &defaults)], &[]).await;
    let kept = "api://orders/read api://orders/.default";
    assert_eq!(answer.json()["scope"], kept);
}

#[tokio::test]
async fn grant_stays_with_its_api_when_the_uri_moves_and_ends_when_the_api_is_deleted() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut browser = Browser::new(&server);
    let request = [("scope", SCOPE)];
    let used = code(&browser.sign_in(&request, "Ada").await);
    let token = refresh_token(&redeem(&server, &used, &[]).await);
    let outstanding = code(&browser.open(&request).await);
    let unused = code(&browser.open(&request).await);
    let client = &server.client;
    let api = format!("/applications/{API}");
    let renamed = json!({"identifierUris": ["api://renamed"]});
    client.change(Method::PATCH, &api, &renamed).await;
    let public = format!("/applications/{PUBLIC}");
    let moved = json!({"identifierUris": ["api://orders"]});
    client.change(Method::PATCH, &public, &moved).await;
    for answer in [
        redeem(&server, &outstanding, &[]).await,
        renewed(&server, &token, &[]).await,
    ] {
        assert_eq!(claims(&answer, "access_token")["aud"], API);
        assert_eq!(answer.json()["scope"], "api://orders/read");
    }
    let fault = json!({"match": {"resource": "api://renamed"}, "outcome": {"aadsts": 50076}});
    client.change(Method::POST, "/faults", &fault).await;
    let answer = refresh(&server, &token, &[]).await;
    assert_refused(&answer, "invalid_grant", 50076);

    client.change(Method::DELETE, &api, &json!({})).await;
    for answer in [
        redeem(&server, &unused, &[]).await,
        refresh(&server, &token, &[]).await,
    ] {
        assert_refused(&answer, "invalid_resource", 500_011);
        assert!(
            answer.text.contains("named api://orders "),
            "{}",
            answer.text
        );
    }
}
