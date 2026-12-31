use hyper::{Method, StatusCode};
use jsonwebtoken::errors::ErrorKind;
use serde_json::{Value, json};

use crate::certificate::Certificate;
use crate::code::{ADA, seed_with_public_client, tokens};
use crate::refresh::revoke;
use crate::signing_keys::{published_key_ids, rotate, with_state};
use crate::support::{API, CLIENT, Client, TENANT, TestServer, seed};
use crate::token::{grant, parts, token_parts, validate_token};
use crate::userinfo::ask;

const GRAPH: &str = "https://graph.microsoft.com";

/// Mints a token for the API of the seed, with `changes` to the request.
pub(crate) async fn mint(client: &Client, changes: Value) -> String {
    let mut body = json!({"appId": CLIENT, "resource": "api://orders"});
    let Value::Object(changes) = changes else {
        panic!("the changes are an object");
    };
    body.as_object_mut().expect("an object").extend(changes);
    let answer = client.change(Method::POST, "/tokens", &body).await;
    assert_eq!(answer.status, StatusCode::OK);
    answer.json()["token"]
        .as_str()
        .expect("there is a token")
        .to_owned()
}

/// Replaces what is random in the claims, or depends on the time, by its type.
fn without_chance(mut claims: Value) -> Value {
    for name in ["aio", "rh", "uti", "sid", "iat", "nbf", "exp"] {
        if let Some(claim) = claims.get_mut(name) {
            *claim = json!(claim.is_number());
        }
    }
    claims
}

/// The seed with one app role of the API for the client, another one for Ada,
/// and two authentication methods of Ada.
fn seed_with_roles() -> Value {
    let mut seed = seed_with_public_client();
    let tenant = &mut seed["tenants"][0];
    tenant["users"][0]["amr"] = json!(["pwd", "mfa"]);
    let [reader, writer, client, api] =
        [1, 2, 3, 4].map(|last| format!("e0000000-0000-4000-8000-{last:012}"));
    tenant["applications"][1]["appRoles"] = json!([
        {"id": reader, "value": "Reader", "allowedMemberTypes": ["Application"]},
        {"id": writer, "value": "Writer", "allowedMemberTypes": ["User"]},
    ]);
    tenant["servicePrincipals"][0]["id"] = json!(client);
    tenant["servicePrincipals"][1]["id"] = json!(api);
    tenant["appRoleAssignments"] = json!([
        {"principalId": client, "resourceId": api, "appRoleId": reader},
        {"principalId": ADA, "resourceId": api, "appRoleId": writer},
    ]);
    seed
}

#[tokio::test]
async fn minted_token_has_the_claims_of_an_issued_one_by_default() {
    let server = TestServer::seeded(&seed_with_roles()).await;
    let client = &server.client;
    let app_only = client.token(TENANT, &grant("api://orders")).await;
    let for_api = tokens(&server, &[], &[]).await;
    let for_graph = tokens(
        &server,
        &[("scope", "openid profile email offline_access")],
        &[],
    )
    .await;
    for (issued, request, name, value) in [
        (app_only, json!({}), "roles", json!(["Reader"])),
        (for_api, json!({"userId": ADA}), "roles", json!(["Writer"])),
        (
            for_graph,
            json!({"userId": ADA, "resource": GRAPH}),
            "amr",
            json!(["pwd", "mfa"]),
        ),
    ] {
        let minted = mint(client, request).await;
        let [mut header, minted] = parts(&minted);
        let [mut issued_header, issued] = token_parts(&issued);
        for header in [&mut header, &mut issued_header] {
            if let Some(nonce) = header.get_mut("nonce") {
                nonce.take();
            }
        }
        assert_eq!(header, issued_header);
        let mut expected = without_chance(issued);
        expected
            .as_object_mut()
            .expect("an object")
            .remove("ipaddr");
        assert_eq!(expected[name], value);
        assert_eq!(without_chance(minted), expected);
    }
}

#[tokio::test]
async fn requested_claims_replace_add_and_remove_claims() {
    let server = TestServer::seeded(&seed()).await;
    let changes = json!({"aud": ["a", "b"], "exp": 1, "roles": "Admin", "made_up": {"x": null},
        "tid": null});
    let token = mint(&server.client, json!({"claims": changes})).await;
    let [_, claims] = parts(&token);
    assert_eq!(claims["aud"], json!(["a", "b"]));
    assert_eq!(claims["exp"], 1);
    assert_eq!(claims["roles"], "Admin");
    assert_eq!(claims["made_up"], json!({"x": null}));
    assert_eq!(claims.get("tid"), None);
    assert_eq!(claims["azp"], CLIENT);
}

#[tokio::test]
async fn minted_token_validates_unless_its_claims_or_its_key_are_wrong() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let validate = async |changes: Value| {
        let token = mint(client, changes).await;
        validate_token(client, &server.base, TENANT, API, &token)
            .await
            .map_err(jsonwebtoken::errors::Error::into_kind)
    };
    validate(json!({})).await.expect("the token is valid");
    let expired = validate(json!({"claims": {"exp": 1_700_000_000}})).await;
    assert_eq!(expired, Err(ErrorKind::ExpiredSignature));
    let elsewhere = validate(json!({"claims": {"aud": "api://other"}})).await;
    assert_eq!(elsewhere, Err(ErrorKind::InvalidAudience));

    let keys = client.read("/signingKeys").await;
    let withdrawn = with_state(&keys, "withdrawn").remove(0);
    let [header, _] = parts(&mint(client, json!({"kid": withdrawn})).await);
    assert_eq!(header["kid"], withdrawn);
    let published = published_key_ids(client, TENANT).await;
    assert!(!published.contains(&withdrawn), "{published:?}");
    let previous = with_state(&keys, "previous").remove(0);
    let claims = validate(json!({"kid": previous})).await;
    claims.expect("the previous key is published");

    rotate(client).await;
    let active = with_state(&rotate(client).await, "active").remove(0);
    let [header, _] = parts(&mint(client, json!({})).await);
    assert_eq!(header["kid"], active);
}

#[tokio::test]
async fn credentials_of_the_client_decide_how_its_minted_token_says_it_authenticated() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let key = json!([{"key": Certificate::valid().pem}]);
    for (change, expected) in [
        (json!({"keyCredentials": key}), "1"),
        (json!({"passwordCredentials": null}), "2"),
        (json!({"keyCredentials": null}), "0"),
    ] {
        let path = format!("/applications/{CLIENT}");
        client.change(Method::PATCH, &path, &change).await;
        let [_, claims] = parts(&mint(client, json!({})).await);
        assert_eq!(claims["azpacr"], expected);
    }
}

#[tokio::test]
async fn user_without_a_grant_leaves_no_scopes_in_the_token_except_at_microsoft_graph() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let [_, claims] = parts(&mint(&server.client, json!({"userId": ADA})).await);
    assert_eq!(claims.get("scp"), None);
    assert!(claims["sid"].is_string(), "{claims}");
    let chosen = json!({"userId": ADA, "claims": {"scp": "read"}});
    let [_, claims] = parts(&mint(&server.client, chosen).await);
    assert_eq!(claims["scp"], "read");

    let graph = json!({"appId": CLIENT, "resource": GRAPH, "userId": ADA});
    let path = format!("/tenants/{TENANT}/tokens");
    let refused = server.client.control(Method::POST, &path, &graph).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let message = "resource: no scope of Microsoft Graph is granted to the client for this user, and `claims` has no `scp`";
    assert_eq!(refused.json()["error"]["message"], message);
}

#[tokio::test]
async fn minted_token_is_dated_by_the_clock_of_the_tenant() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let [_, before] = parts(&mint(client, json!({})).await);
    let advance = json!({"seconds": 1_000_000});
    client
        .change(Method::POST, "/clock/advance", &advance)
        .await;
    let [_, after] = parts(&mint(client, json!({})).await);
    let seconds = |claims: &Value, name: &str| claims[name].as_u64().expect("a number");
    assert!(seconds(&after, "iat") >= seconds(&before, "iat") + 1_000_000);
    assert_eq!(seconds(&after, "exp") - seconds(&after, "iat"), 3900);
}

#[tokio::test]
async fn request_for_a_party_or_a_key_that_does_not_exist_names_its_field() {
    let mut seed = seed_with_public_client();
    let principals = seed["tenants"][0]["servicePrincipals"].as_array_mut();
    let removed = principals.expect("a list").pop().expect("a principal");
    let without_principal = &removed["appId"];
    let server = TestServer::seeded(&seed).await;
    let unknown = "99999999-9999-4999-8999-999999999999";
    for (body, message) in [
        (json!({"resource": "api://orders"}), "missing field `appId`"),
        (json!({"appId": CLIENT}), "missing field `resource`"),
        (
            json!({"appId": without_principal, "resource": API}),
            "appId: ",
        ),
        (json!({"appId": unknown, "resource": API}), "appId: "),
        (
            json!({"appId": CLIENT, "resource": "api://x"}),
            "resource: ",
        ),
        (
            json!({"appId": CLIENT, "resource": API, "userId": unknown}),
            "userId: ",
        ),
        (
            json!({"appId": CLIENT, "resource": API, "agentUserId": ADA}),
            "agentUserId: expected an agent identity",
        ),
        (
            json!({"appId": CLIENT, "resource": API, "kid": "hunter2"}),
            "kid: ",
        ),
        (
            json!({"appId": CLIENT, "resource": API, "claims": ["hunter2"]}),
            "claims: expected an object",
        ),
        (
            json!({"appId": CLIENT, "resource": API, "scope": "read"}),
            "scope: unknown field `scope`",
        ),
    ] {
        let path = format!("/tenants/{TENANT}/tokens");
        let answer = server.client.control(Method::POST, &path, &body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
        let error = answer.json();
        let text = error["error"]["message"].as_str().expect("a message");
        assert!(text.starts_with(message), "{body}: {text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}

#[tokio::test]
async fn claims_keep_whole_numbers_exact_and_name_each_claim_once() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/_fakedoor/v1/tenants/{TENANT}/tokens");
    let headers = [("content-type", "application/json")];
    let send = async |claims: &str| {
        let body =
            format!(r#"{{"appId": "{CLIENT}", "resource": "{API}", "claims": {{{claims}}}}}"#);
        server
            .client
            .send(Method::POST, &path, &headers, &body)
            .await
    };
    let answer = send(r#""big": 18446744073709551615, "small": -9223372036854775808"#).await;
    let answer = answer.json();
    let [_, claims] = parts(answer["token"].as_str().expect("there is a token"));
    assert_eq!(claims["big"], u64::MAX);
    assert_eq!(claims["small"], i64::MIN);
    let repeated = send(r#""exp": 1, "exp": 2"#).await;
    assert_eq!(repeated.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        repeated.json()["error"]["message"],
        "claims: duplicate field `exp`"
    );
}

#[tokio::test]
async fn user_info_checks_the_issuer_and_the_times_of_a_minted_token() {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["v1Issuer"] = json!("https://issuer.example/");
    let server = TestServer::seeded(&seed).await;
    for (changes, expected) in [
        (json!({}), StatusCode::OK),
        (json!({"nbf": null}), StatusCode::OK),
        (json!({"nbf": 1_700_000_000.5}), StatusCode::OK),
        (json!({"nbf": 4_000_000_000.5}), StatusCode::UNAUTHORIZED),
        (json!({"exp": 4_000_000_000.5}), StatusCode::OK),
        (json!({"exp": 1_700_000_000.5}), StatusCode::UNAUTHORIZED),
        (
            json!({"iss": format!("https://sts.windows.net/{TENANT}/")}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            json!({"iss": format!("{}/{TENANT}/v2.0", server.base)}),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut claims = json!({"scp": "openid"});
        let changes = changes.as_object().expect("an object").clone();
        claims.as_object_mut().expect("an object").extend(changes);
        let request = json!({"resource": GRAPH, "userId": ADA, "claims": claims});
        let token = mint(&server.client, request).await;
        let answer = ask(&server, Method::GET, &token).await;
        assert_eq!(answer.status, expected, "{claims}: {}", answer.text);
    }
}

#[tokio::test]
async fn revocation_and_a_disabled_account_stop_no_minting_and_a_deletion_does() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let client = &server.client;
    let request = json!({"resource": GRAPH, "userId": ADA, "claims": {"scp": "openid"}});
    let before = mint(client, request.clone()).await;
    revoke(&server).await;
    for token in [&before, &mint(client, request.clone()).await] {
        let answer = ask(&server, Method::GET, token).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
    let user = format!("/users/{ADA}");
    let disabled = json!({"accountEnabled": false});
    client.change(Method::PATCH, &user, &disabled).await;
    let token = mint(client, request.clone()).await;
    let answer = ask(&server, Method::GET, &token).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    client.change(Method::DELETE, &user, &json!({})).await;
    let mut body = request;
    body["appId"] = json!(CLIENT);
    let path = format!("/tenants/{TENANT}/tokens");
    let answer = client.control(Method::POST, &path, &body).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        answer.json()["error"]["message"],
        "userId: no user has this object ID"
    );
}

#[tokio::test]
async fn minted_token_stays_out_of_both_logs_also_when_it_is_used() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let other = "99999999-9999-4999-8999-999999999999";
    let graph = json!({"resource": GRAPH, "userId": ADA, "claims": {"scp": "openid"}});
    let elsewhere =
        json!({"resource": GRAPH, "userId": ADA, "claims": {"scp": "openid", "tid": other}});
    let mut minted = Vec::new();
    for (changes, expected) in [
        (graph, StatusCode::OK),
        (elsewhere, StatusCode::UNAUTHORIZED),
    ] {
        let token = mint(&server.client, changes).await;
        assert_eq!(ask(&server, Method::GET, &token).await.status, expected);
        minted.push(token);
    }
    let log = server.client.read("/requests").await.to_string();
    let process_log = server.stop().await;
    for text in [&log, &process_log] {
        assert!(text.contains("/oidc/userinfo"), "{text}");
        for token in &minted {
            for part in token.split('.') {
                assert!(!text.contains(part), "{text}");
            }
        }
    }
}
