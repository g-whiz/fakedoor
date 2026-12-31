use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::{Browser, code};
use crate::code::{
    ADA, PUBLIC, assert_refused, claims, exchange, redeem, seed_with_public_client, tokens,
};
use crate::groups::group;
use crate::mint::mint;
use crate::refresh::{advance, refresh, refresh_token, revoke};
use crate::signing_keys::{rotate, with_state};
use crate::support::{API, Answer, CLIENT, SECRET, TENANT, TestServer};
use crate::token::{parts, validate_token};

pub(crate) const ON_BEHALF_OF: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
pub(crate) const BILLING: &str = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
const ARCHIVE: &str = "88888888-9999-4aaa-8bbb-cccccccccccc";
const GRAPH: &str = "00000003-0000-0000-c000-000000000000";
const PASSWORD: &str = "api-secret";

/// The object ID of the service principal with this number.
fn principal(number: usize) -> String {
    format!("80000000-0000-4000-8000-{number:012}")
}

/// The seed with a chain of APIs: Orders of version 2.0, then Billing of
/// version 1.0, then Archive of version 2.0. Each may call the next one, and
/// Archive may call Orders.
pub(crate) fn seed_with_chain() -> Value {
    let mut seed = seed_with_public_client();
    let tenant = &mut seed["tenants"][0];
    tenant["applications"][1]["passwordCredentials"] = json!([{"secretText": PASSWORD}]);
    let applications = tenant["applications"].as_array_mut().expect("a list");
    for (id, name, version) in [(BILLING, "billing", 1), (ARCHIVE, "archive", 2)] {
        applications.push(json!({
            "appId": id, "displayName": name, "identifierUris": [format!("api://{name}")],
            "passwordCredentials": [{"secretText": PASSWORD}],
            "api": {"requestedAccessTokenVersion": version,
                "oauth2PermissionScopes": [{"value": "read"}, {"value": "write"}]},
        }));
    }
    tenant["servicePrincipals"] = json!([
        {"appId": CLIENT, "id": principal(0)}, {"appId": API, "id": principal(1)},
        {"appId": BILLING, "id": principal(2)}, {"appId": ARCHIVE, "id": principal(3)},
        {"appId": PUBLIC, "id": principal(4)},
    ]);
    tenant["oauth2PermissionGrants"] = [(0, 1), (1, 2), (2, 3), (3, 1)]
        .map(|(client, resource)| {
            json!({"clientId": principal(client), "resourceId": principal(resource),
                "consentType": "AllPrincipals", "scope": "read"})
        })
        .into();
    seed
}

async fn started() -> TestServer {
    TestServer::seeded(&seed_with_chain()).await
}

/// Exchanges a token as the Orders API for one to Billing, with `changes` to
/// the parameters.
pub(crate) async fn on_behalf_of(
    server: &TestServer,
    assertion: &str,
    changes: &[(&str, &str)],
) -> Answer {
    let grant = [
        ("grant_type", ON_BEHALF_OF),
        ("requested_token_use", "on_behalf_of"),
        ("assertion", assertion),
        ("scope", "api://billing/read"),
    ];
    let mut all = vec![("client_id", API), ("client_secret", PASSWORD)];
    all.extend(changes);
    exchange(server, &grant, &all).await
}

async fn exchanged(server: &TestServer, assertion: &str, changes: &[(&str, &str)]) -> Answer {
    let answer = on_behalf_of(server, assertion, changes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    answer
}

fn access_token(answer: &Answer) -> String {
    let body = answer.json();
    body["access_token"].as_str().expect("a token").to_owned()
}

/// A token of Ada for the Orders API, with `changes` to its claims.
async fn minted(server: &TestServer, changes: Value) -> String {
    let body = json!({"userId": ADA, "claims": changes});
    mint(&server.client, body).await
}

async fn sign_in(server: &TestServer, scope: &str) -> Answer {
    tokens(server, &[("scope", scope)], &[]).await
}

async fn change(server: &TestServer, method: Method, path: &str, body: &Value) {
    let path = format!("/tenants/{TENANT}{path}");
    let answer = server.client.control(method, &path, body).await;
    assert!(answer.status.is_success(), "{}", answer.text);
}

#[tokio::test]
async fn chain_of_three_apis_keeps_the_user_the_tenant_and_the_session() {
    let server = started().await;
    let first = sign_in(&server, "api://orders/read").await;
    let start = claims(&first, "access_token");
    assert_eq!(
        start["oid"],
        Value::Null,
        "the scope profile is not granted"
    );
    let session = &start["sid"];

    let second = exchanged(&server, &access_token(&first), &[]).await;
    let body = second.json();
    let mut names: Vec<_> = body.as_object().expect("an object").keys().collect();
    names.sort_unstable();
    let expected = [
        "access_token",
        "expires_in",
        "ext_expires_in",
        "scope",
        "token_type",
    ];
    assert_eq!(names, expected);
    assert_eq!(body["scope"], "api://billing/read");
    let billing = claims(&second, "access_token");
    assert_eq!(billing["aud"], "api://billing");
    assert_eq!(billing["ver"], "1.0");
    assert_eq!(billing["scp"], "read");
    assert_eq!(billing["appid"], API);
    assert_eq!(billing["appidacr"], "1");
    assert_ne!(billing["sub"], start["sub"]);
    assert_ne!(billing["uti"], start["uti"]);

    let as_billing = [("client_id", BILLING), ("scope", "api://archive/read")];
    let third = exchanged(&server, &access_token(&second), &as_billing).await;
    let archive = access_token(&third);
    let archive = validate_token(&server.client, &server.base, TENANT, ARCHIVE, &archive)
        .await
        .expect("the token is valid");
    assert_eq!(archive["azp"], BILLING);

    let as_archive = [("client_id", ARCHIVE), ("scope", "api://orders/read")];
    let fourth = exchanged(&server, &access_token(&third), &as_archive).await;
    let orders = claims(&fourth, "access_token");
    for later in [&billing, &archive, &orders] {
        assert_eq!(later["oid"], ADA);
        assert_eq!(later["tid"], TENANT);
        assert_eq!(&later["sid"], session);
    }
    assert_eq!(orders["sub"], start["sub"]);
}

#[tokio::test]
async fn each_wrong_parameter_has_its_own_error() {
    let server = started().await;
    let token = minted(&server, json!({})).await;
    let saml = "urn:ietf:params:oauth:token-type:saml2";
    for (name, value, error, code) in [
        ("requested_token_use", "-", "invalid_request", 900_144),
        ("requested_token_use", "other", "invalid_request", 90023),
        ("assertion", "-", "invalid_request", 900_144),
        ("scope", "-", "invalid_request", 90014),
        ("scope", " ", "invalid_request", 90014),
        ("requested_token_type", "other", "invalid_request", 90023),
        ("client_secret", "-", "invalid_client", 7_000_218),
        ("client_secret", "wrong", "invalid_client", 7_000_215),
        ("resource", "api://billing", "invalid_request", 901_002),
    ] {
        let answer = on_behalf_of(&server, &token, &[(name, value)]).await;
        assert_refused(&answer, error, code);
    }
    let answer = on_behalf_of(&server, &token, &[("requested_token_type", saml)]).await;
    assert_eq!(answer.json()["error"], "invalid_request");
    assert_eq!(answer.json()["error_codes"], json!([]), "{}", answer.text);
    let access_token = "urn:ietf:params:oauth:token-type:access_token";
    exchanged(&server, &token, &[("requested_token_type", access_token)]).await;
}

#[tokio::test]
async fn first_wrong_property_of_an_assertion_decides_the_error() {
    let server = started().await;
    let id_token = sign_in(&server, "openid api://orders/read").await.json();
    let id_token = id_token["id_token"].as_str().expect("a token");
    let past = json!(1000);
    let of_other = json!({"aud": "api://billing", "exp": past});
    let app_only = json!({"scp": null, "aud": "api://billing", "exp": past});
    let foreign = json!({"iss": "https://issuer.example/", "scp": null, "exp": past});
    let other_tenant = json!({"tid": BILLING, "scp": null});
    let no_client = json!({"azp": null, "iss": "https://issuer.example/", "scp": null});
    let unknown_user = json!({"oid": BILLING});
    let expired = json!({"exp": past, "oid": BILLING});
    let too_early = json!({"nbf": 99_999_999_999_u64});
    let unreadable = json!({"exp": "soon"});
    let unreadable_start = json!({"nbf": "soon"});
    let no_audience = json!({"aud": null});
    let unreadable_user = json!({"oid": 7});
    for (assertion, error, code) in [
        ("abc".to_owned(), "invalid_request", 50027),
        (id_token.to_owned(), "invalid_request", 240_002),
        (minted(&server, no_client).await, "invalid_request", 240_002),
        (minted(&server, foreign).await, "invalid_grant", 50013),
        (minted(&server, other_tenant).await, "invalid_grant", 50013),
        (
            minted(&server, app_only).await,
            "unauthorized_client",
            7_000_114,
        ),
        (minted(&server, of_other).await, "invalid_grant", 500_131),
        (minted(&server, expired).await, "invalid_grant", 500_133),
        (minted(&server, too_early).await, "invalid_grant", 500_133),
        (minted(&server, unreadable).await, "invalid_grant", 500_133),
        (
            minted(&server, unreadable_start).await,
            "invalid_grant",
            500_133,
        ),
        (minted(&server, no_audience).await, "invalid_grant", 500_131),
        (
            minted(&server, unreadable_user).await,
            "invalid_grant",
            50057,
        ),
        (minted(&server, unknown_user).await, "invalid_grant", 50057),
    ] {
        let unknown = [("scope", "api://unknown/read")];
        let answer = on_behalf_of(&server, &assertion, &unknown).await;
        assert_refused(&answer, error, code);
        let without_scope = on_behalf_of(&server, &assertion, &[("scope", "-")]).await;
        assert_refused(&without_scope, "invalid_request", 90014);
    }
    let app = mint(&server.client, json!({})).await;
    let answer = on_behalf_of(&server, &app, &[]).await;
    assert_refused(&answer, "unauthorized_client", 7_000_114);
}

#[tokio::test]
async fn signature_and_key_of_an_assertion_have_to_be_current() {
    let server = started().await;
    let keys = server.client.read("/signingKeys").await;
    let key = with_state(&keys, "withdrawn").remove(0);
    let body = json!({"userId": ADA, "kid": key});
    let withdrawn = mint(&server.client, body).await;
    let token = minted(&server, json!({})).await;
    let (signed, signature) = token.rsplit_once('.').expect("a JWT");
    let (header, _) = signed.split_once('.').expect("a JWT");
    let [_, mut content] = parts(&token);
    content["oid"] = json!(BILLING);
    let content = BASE64_URL_SAFE_NO_PAD.encode(content.to_string());
    let none = BASE64_URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"none"}"#);
    for assertion in [
        withdrawn,
        format!("{header}.{content}.{signature}"),
        format!("{none}.{content}."),
    ] {
        assert_refused(
            &on_behalf_of(&server, &assertion, &[]).await,
            "invalid_grant",
            50013,
        );
    }
    rotate(&server.client).await;
    exchanged(&server, &token, &[]).await;
    rotate(&server.client).await;
    assert_refused(
        &on_behalf_of(&server, &token, &[]).await,
        "invalid_grant",
        50013,
    );
}

#[tokio::test]
async fn audience_is_the_caller_with_or_without_a_slash_at_the_end() {
    let server = started().await;
    let capitals = API.to_uppercase();
    for audience in [API, &capitals, "api://orders", "api://orders/"] {
        let token = minted(&server, json!({"aud": audience})).await;
        exchanged(&server, &token, &[]).await;
    }
    let token = minted(&server, json!({"aud": "api://billing"})).await;
    let answer = on_behalf_of(&server, &token, &[]).await;
    assert_refused(&answer, "invalid_grant", 500_131);
    assert!(answer.text.contains("api://billing"), "{}", answer.text);
}

#[tokio::test]
async fn error_and_log_never_repeat_an_assertion() {
    let server = started().await;
    let marker = "private-marker";
    let foreign = minted(&server, json!({"aud": marker})).await;
    let answer = on_behalf_of(&server, &foreign, &[]).await;
    assert_refused(&answer, "invalid_grant", 500_131);
    let malformed = on_behalf_of(&server, marker, &[]).await;
    assert_refused(&malformed, "invalid_request", 50027);
    let valid = minted(&server, json!({})).await;
    exchanged(&server, &valid, &[]).await;
    let log = server.client.read("/requests").await.to_string();
    assert!(log.contains("requested_token_use"), "{log}");
    let output = server.stop().await;
    for text in [answer.text, malformed.text, log, output] {
        for secret in [marker, &foreign, &valid, PASSWORD] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

#[tokio::test]
async fn consent_decides_the_scopes_and_the_refresh_token() {
    let server = started().await;
    let token = minted(&server, json!({})).await;
    let oidc = "openid profile offline_access api://billing/read";
    let answer = exchanged(&server, &token, &[("scope", oidc)]).await.json();
    assert_eq!(answer["refresh_token"], Value::Null);
    assert_eq!(answer["id_token"], Value::Null);
    exchanged(&server, &token, &[("scope", "api://billing/.default")]).await;
    let own = format!("{API}/.default");
    for (scope, error, code) in [
        ("api://billing/write", "invalid_grant", 65001),
        ("api://archive/read", "invalid_grant", 65001),
        ("api://unknown/read", "invalid_resource", 500_011),
        (
            "api://billing/read api://archive/read",
            "invalid_scope",
            70011,
        ),
        ("api://orders/.default", "invalid_request", 90009),
        (&own, "invalid_grant", 65001),
    ] {
        let answer = on_behalf_of(&server, &token, &[("scope", scope)]).await;
        assert_refused(&answer, error, code);
    }
    let scope = "e0000000-0000-4000-8000-000000000002";
    let trust = json!({"api": {"oauth2PermissionScopes": [{"id": scope, "value": "read"}],
        "preAuthorizedApplications": [{"appId": API, "delegatedPermissionIds": [scope]}]}});
    let archive = format!("/applications/{ARCHIVE}");
    change(&server, Method::PATCH, &archive, &trust).await;
    exchanged(&server, &token, &[("scope", "api://archive/read")]).await;

    let graph = format!("/servicePrincipals/{GRAPH}");
    change(&server, Method::DELETE, &graph, &Value::Null).await;
    let answer = on_behalf_of(&server, &token, &[("scope", oidc)]).await;
    assert_refused(&answer, "invalid_resource", 500_011);
    exchanged(&server, &token, &[]).await;
}

#[tokio::test]
async fn api_with_a_grant_for_itself_exchanges_a_token_for_another_one_for_itself() {
    let server = started().await;
    let grant = json!({"clientId": principal(1), "resourceId": principal(1),
        "consentType": "AllPrincipals", "scope": "read"});
    let grants = "/oauth2PermissionGrants";
    change(&server, Method::POST, grants, &grant).await;
    let first = access_token(&sign_in(&server, "api://orders/read").await);
    let own = format!("{API}/.default");
    let mut token = first.clone();
    for _ in 0..2 {
        let answer = exchanged(&server, &token, &[("scope", &own)]).await;
        assert_eq!(answer.json()["scope"], format!("{API}/read {own}"));
        token = access_token(&answer);
    }
    let own = validate_token(&server.client, &server.base, TENANT, API, &token)
        .await
        .expect("the token is valid");
    assert_eq!([&own["azp"], &own["scp"]], [API, "read"]);
    assert_eq!(own["oid"], ADA);
    let [_, first] = parts(&first);
    assert_eq!([&own["sub"], &own["sid"]], [&first["sub"], &first["sid"]]);
}

#[tokio::test]
async fn refresh_token_belongs_to_the_api_and_outlives_the_assertion_until_a_later_revocation() {
    let mut seed = seed_with_chain();
    let grants = seed["tenants"][0]["oauth2PermissionGrants"].as_array_mut();
    let graph = principal(9);
    grants
        .expect("a list")
        .push(json!({"clientId": principal(1), "resourceId": graph,
        "consentType": "AllPrincipals", "scope": "openid offline_access"}));
    let principals = seed["tenants"][0]["servicePrincipals"].as_array_mut();
    principals
        .expect("a list")
        .push(json!({"appId": GRAPH, "id": graph}));
    let server = TestServer::seeded(&seed).await;
    let token = access_token(&sign_in(&server, "api://orders/read").await);
    let scope = [
        ("scope", "openid offline_access api://billing/read"),
        ("client_info", "1"),
    ];
    revoke(&server).await;
    let answer = exchanged(&server, &token, &scope).await;
    assert!(answer.json()["client_info"].is_string());
    assert_eq!(claims(&answer, "id_token")["aud"], API);
    let renewal = refresh_token(&answer);

    advance(&server, 3 * 60 * 60).await;
    assert_refused(
        &on_behalf_of(&server, &token, &[]).await,
        "invalid_grant",
        500_133,
    );
    let own = [("client_id", API), ("client_secret", PASSWORD)];
    let billing = [own[0], own[1], ("scope", "api://billing/read")];
    let renewed = refresh(&server, &renewal, &billing).await;
    let renewed = claims(&renewed, "access_token");
    assert_eq!(renewed["oid"], ADA);
    let before = claims(&answer, "access_token");
    assert_eq!(renewed["sid"], before["sid"]);
    let other = [("client_id", CLIENT), ("client_secret", SECRET)];
    assert_refused(
        &refresh(&server, &renewal, &other).await,
        "invalid_grant",
        70000,
    );
    revoke(&server).await;
    assert_refused(
        &refresh(&server, &renewal, &own).await,
        "invalid_grant",
        50173,
    );
}

#[tokio::test]
async fn state_of_the_user_counts_at_the_exchange_and_a_revocation_does_not() {
    let server = started().await;
    let token = minted(&server, json!({})).await;
    revoke(&server).await;
    exchanged(&server, &token, &[]).await;
    let assignment = format!("/servicePrincipals/{API}");
    let required = |is_required| json!({"appRoleAssignmentRequired": is_required});
    change(&server, Method::PATCH, &assignment, &required(true)).await;
    let answer = on_behalf_of(&server, &token, &[]).await;
    assert_refused(&answer, "interaction_required", 50105);
    change(&server, Method::PATCH, &assignment, &required(false)).await;
    let user = format!("/users/{ADA}");
    change(
        &server,
        Method::PATCH,
        &user,
        &json!({"accountEnabled": false}),
    )
    .await;
    assert_refused(
        &on_behalf_of(&server, &token, &[]).await,
        "invalid_grant",
        50057,
    );
    change(
        &server,
        Method::PATCH,
        &user,
        &json!({"accountEnabled": true}),
    )
    .await;
    exchanged(&server, &token, &[]).await;
    let deleted = format!("/directory/deletedItems/{ADA}");
    for path in [&user, &deleted] {
        change(&server, Method::DELETE, path, &Value::Null).await;
        assert_refused(
            &on_behalf_of(&server, &token, &[]).await,
            "invalid_grant",
            50057,
        );
    }
}

#[tokio::test]
async fn tenant_can_stop_the_copy_of_the_session_and_limit_the_lifetime() {
    let server = started().await;
    let tenant = format!("/tenants/{TENANT}");
    let control = |body: Value| {
        let (client, tenant) = (&server.client, &tenant);
        async move { client.control(Method::PATCH, tenant, &body).await.json() }
    };
    let token = minted(&server, json!({"amr": ["pwd", "mfa"]})).await;
    let [_, assertion] = parts(&token);
    let end = assertion["exp"].as_u64().expect("a number");
    let free = exchanged(&server, &token, &[]).await;
    let free = claims(&free, "access_token");
    assert_eq!(free["sid"], assertion["sid"]);
    assert_eq!(free["amr"], json!(["pwd", "mfa"]));

    let view = control(json!({"oboCopySid": false, "oboCapExpiry": true})).await;
    assert_eq!(view["oboCopySid"], false);
    assert_eq!(view["oboCapExpiry"], true);
    advance(&server, 1800).await;
    let limited = exchanged(&server, &token, &[]).await;
    let content = claims(&limited, "access_token");
    assert_eq!(content["exp"], end - 1);
    assert!(content["sid"].is_string());
    assert_ne!(content["sid"], assertion["sid"]);
    let view = control(json!({"domains": ["beta.test"]})).await;
    assert_eq!(view["oboCopySid"], false);
    assert_eq!(view["oboCapExpiry"], true);
    let lifetime = limited.json()["expires_in"].as_u64().expect("a number");
    assert!(lifetime <= 1799, "{lifetime}");

    let view = control(json!({"oboCopySid": null, "oboCapExpiry": null})).await;
    assert_eq!(view["oboCopySid"], true);
    assert_eq!(view["oboCapExpiry"], false);
    let later = claims(&exchanged(&server, &token, &[]).await, "access_token");
    assert!(later["exp"].as_u64() > Some(end), "{later}");
}

#[tokio::test]
async fn no_lifetime_left_under_the_limit_is_an_expired_assertion() {
    let mut seed = seed_with_chain();
    seed["tenants"][0]["oboCapExpiry"] = json!(true);
    seed["tenants"][0]["oboCopySid"] = json!(false);
    let server = TestServer::seeded(&seed).await;
    let [_, now] = parts(&minted(&server, json!({})).await);
    let start = now["iat"].as_u64().expect("a number") + 300;
    let ended = minted(&server, json!({"exp": start + 1})).await;
    let answer = on_behalf_of(&server, &ended, &[]).await;
    assert_refused(&answer, "invalid_grant", 500_133);
    let token = minted(&server, json!({})).await;
    let copied = claims(&exchanged(&server, &token, &[]).await, "access_token");
    assert_ne!(copied["sid"], parts(&token)[1]["sid"]);
}

/// The claims of the token for Billing, which has version 1.0, that Orders
/// gets for a token of Ada with `changes` to its claims.
async fn passed_on(server: &TestServer, changes: Value) -> Value {
    let token = minted(server, changes).await;
    claims(&exchanged(server, &token, &[]).await, "access_token")
}

#[tokio::test]
async fn readable_claims_about_the_sign_in_are_copied_and_others_count_as_absent() {
    let mut seed = seed_with_chain();
    seed["tenants"][0]["users"][0]["amr"] = json!(["fido"]);
    let server = TestServer::seeded(&seed).await;
    let own = json!(["fido"]);
    let (most, longest) = (json!(vec!["a"; 16]), json!(["a".repeat(1024)]));
    for (name, sent, expected) in [
        ("amr", json!(["pwd", "mfa"]), json!(["pwd", "mfa"])),
        ("amr", most.clone(), most),
        ("amr", longest.clone(), longest),
        ("amr", json!(vec![""; 17]), own.clone()),
        ("amr", json!(["a".repeat(1025)]), own.clone()),
        ("amr", json!([]), own.clone()),
        ("amr", json!(["pwd", 1]), own.clone()),
        ("amr", json!("pwd"), own.clone()),
        ("amr", Value::Null, own),
        ("acr", json!("0"), json!("0")),
        ("acr", json!("c1"), json!("1")),
        ("acr", Value::Null, json!("1")),
        ("ipaddr", json!("203.0.113.7"), json!("203.0.113.7")),
        ("ipaddr", json!("nowhere"), Value::Null),
        ("ipaddr", Value::Null, Value::Null),
    ] {
        let changes = Value::Object([(name.to_owned(), sent.clone())].into_iter().collect());
        let found = passed_on(&server, changes).await;
        assert_eq!(found[name], expected, "{name}: {sent}");
    }
    for session in [Value::Null, json!("session-1")] {
        let first = passed_on(&server, json!({"sid": session})).await;
        let second = passed_on(&server, json!({"sid": session})).await;
        assert!(first["sid"].is_string(), "{first}");
        assert_ne!(first["sid"], second["sid"]);
    }
}

#[tokio::test]
async fn session_of_the_user_and_of_nobody_else_fills_in_what_an_assertion_lacks() {
    let mut seed = seed_with_chain();
    seed["tenants"][0]["users"][0]["amr"] = json!(["pwd", "mfa"]);
    seed["tenants"][0]["users"][1]["amr"] = json!(["fido"]);
    let server = TestServer::seeded(&seed).await;
    let scope = [("scope", "api://orders/read")];
    let of_ada = claims(&sign_in(&server, scope[0].1).await, "access_token");
    let answer = Browser::new(&server).sign_in(&scope, "Ben").await;
    let of_ben = redeem(&server, &code(&answer), &[]).await;
    let of_ben = claims(&of_ben, "access_token");
    assert!(of_ben["sid"].is_string(), "{of_ben}");
    let user = format!("/users/{ADA}");
    let methods = json!({"amr": ["pwd"]});
    change(&server, Method::PATCH, &user, &methods).await;
    for (session, methods, address) in [
        (&of_ada["sid"], json!(["pwd", "mfa"]), json!("127.0.0.1")),
        (&of_ben["sid"], json!(["pwd"]), Value::Null),
    ] {
        let absent = json!({"sid": session, "amr": null, "ipaddr": null});
        let found = passed_on(&server, absent).await;
        assert_eq!(&found["sid"], session);
        assert_eq!(found["amr"], methods);
        assert_eq!(found["ipaddr"], address);
    }

    let sid = &of_ada["sid"];
    let absent = json!({"sid": sid, "amr": null, "ipaddr": null, "exp": 4_102_444_800_u64});
    let token = minted(&server, absent.clone()).await;
    change(&server, Method::DELETE, &user, &Value::Null).await;
    advance(&server, 31 * 24 * 60 * 60).await;
    let refused = on_behalf_of(&server, &token, &[]).await;
    assert_refused(&refused, "invalid_grant", 50057);
    let successor = json!({"id": ADA, "userPrincipalName": "ada@alpha.test", "amr": ["fido"]});
    change(&server, Method::POST, "/users", &successor).await;
    let found = passed_on(&server, absent).await;
    assert_eq!(found["amr"], json!(["fido"]), "the session has ended");
}

#[tokio::test]
async fn groups_and_roles_are_those_that_the_next_api_asks_for() {
    let mut seed = seed_with_chain();
    let tenant = &mut seed["tenants"][0];
    let role = "e0000000-0000-4000-8000-000000000001";
    tenant["groups"] = (1..=201)
        .map(|number| json!({"id": group(number), "displayName": "One", "members": [ADA]}))
        .collect();
    let billing = &mut tenant["applications"][3];
    assert_eq!(billing["appId"], BILLING);
    billing["groupMembershipClaims"] = json!("SecurityGroup");
    billing["appRoles"] = json!([{"id": role, "value": "Payer", "allowedMemberTypes": ["User"]}]);
    tenant["appRoleAssignments"] =
        json!([{"principalId": ADA, "resourceId": principal(2), "appRoleId": role}]);
    let server = TestServer::seeded(&seed).await;
    let token = minted(&server, json!({"roles": ["Other"], "groups": ["other"]})).await;
    let many = claims(&exchanged(&server, &token, &[]).await, "access_token");
    assert_eq!(many["roles"], json!(["Payer"]));
    assert_eq!(many["groups"], Value::Null);
    assert_eq!(many["_claim_names"], json!({"groups": "src1"}));
    let path = format!("/groups/{}", group(201));
    change(&server, Method::DELETE, &path, &Value::Null).await;
    let few = claims(&exchanged(&server, &token, &[]).await, "access_token");
    assert_eq!(few["groups"].as_array().map(Vec::len), Some(200));
}

#[tokio::test]
async fn fault_names_the_user_of_the_assertion_and_enrolment_needs_interaction() {
    let server = started().await;
    let with_oid = minted(&server, json!({})).await;
    let without_oid = access_token(&sign_in(&server, "api://orders/read").await);
    let expired = minted(&server, json!({"exp": 1000})).await;
    let app = mint(&server.client, json!({})).await;
    let challenge = r#"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#;
    let fault = json!({
        "match": {"grantType": ON_BEHALF_OF, "userId": ADA, "resource": "api://billing"},
        "count": 3, "outcome": {"aadsts": 50079, "claims": challenge}});
    server.client.change(Method::POST, "/faults", &fault).await;
    assert_refused(
        &on_behalf_of(&server, &app, &[]).await,
        "unauthorized_client",
        7_000_114,
    );
    let (signed, _) = with_oid.rsplit_once('.').expect("a JWT");
    let (_, signature) = expired.rsplit_once('.').expect("a JWT");
    let forged = format!("{signed}.{signature}");
    let answer = on_behalf_of(&server, &forged, &[]).await;
    assert_refused(&answer, "invalid_grant", 50013);
    for token in [&with_oid, &without_oid, &expired] {
        let answer = on_behalf_of(&server, token, &[]).await;
        assert_refused(&answer, "interaction_required", 50079);
        assert_eq!(answer.json()["claims"], challenge);
    }
    exchanged(&server, &with_oid, &[("claims", challenge)]).await;

    let fault = json!({"match": {"resource": "https://graph.microsoft.com"},
        "outcome": {"aadsts": 53003}});
    server.client.change(Method::POST, "/faults", &fault).await;
    for (scope, error, code) in [
        ("  ", "invalid_request", 90014),
        ("openid", "invalid_grant", 53003),
    ] {
        let answer = on_behalf_of(&server, &with_oid, &[("scope", scope)]).await;
        assert_refused(&answer, error, code);
    }

    for (outcome, grant, error) in [
        (
            json!({"aadsts": 50079}),
            "client_credentials",
            "invalid_grant",
        ),
        (
            json!({"aadsts": 50079, "error": "other"}),
            ON_BEHALF_OF,
            "other",
        ),
    ] {
        let fault = json!({"count": 1, "outcome": outcome});
        server.client.change(Method::POST, "/faults", &fault).await;
        let answer = on_behalf_of(&server, &with_oid, &[("grant_type", grant)]).await;
        assert_refused(&answer, error, 50079);
    }
}

#[tokio::test]
async fn token_that_an_agent_got_for_a_user_is_an_assertion_like_any_other() {
    let agent = "33333333-3333-4333-8333-333333333333";
    let mut seed = seed_with_chain();
    seed["tenants"][0]["agentIdentities"] = json!([{"appId": agent, "blueprintAppId": CLIENT}]);
    let server = TestServer::seeded(&seed).await;
    let body = json!({"appId": agent, "userId": ADA, "claims": {"scp": "read"}});
    let token = mint(&server.client, body).await;
    let billing = claims(&exchanged(&server, &token, &[]).await, "access_token");
    assert_eq!(billing["appid"], API);
    assert_eq!(billing["oid"], ADA);
    let as_agent = [("client_id", agent)];
    let answer = on_behalf_of(&server, &token, &as_agent).await;
    assert_eq!(answer.json()["error"], "invalid_request");
    assert_eq!(answer.json()["error_codes"], json!([]));
}
