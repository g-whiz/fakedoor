use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::{Browser, Changes, code, parameter};
use crate::error_table;
use crate::support::{
    API, Answer, CLIENT, FORM, REDIRECT, SECRET, TENANT, TestServer, encode_form, seed,
};
use crate::token::{names, parts, token_parts, validate_token};

pub(crate) const ADA: &str = "a0000000-0000-4000-8000-000000000001";
pub(crate) const PUBLIC: &str = "22222222-2222-4222-8222-222222222222";
pub(crate) const PUBLIC_REDIRECT: &str = "http://localhost/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The seed with an object ID and names for Ada, and with a public client.
pub(crate) fn seed_with_public_client() -> Value {
    let mut seed = seed();
    let tenant = &mut seed["tenants"][0];
    let ada = &mut tenant["users"][0];
    ada["id"] = json!(ADA);
    ada["givenName"] = json!("Ada");
    ada["surname"] = json!("Example");
    let public = json!({"appId": PUBLIC, "displayName": "Orders CLI",
        "publicClient": {"redirectUris": [PUBLIC_REDIRECT]}});
    for (list, value) in [
        ("applications", public),
        ("servicePrincipals", json!({"appId": PUBLIC})),
    ] {
        tenant[list].as_array_mut().expect("a list").push(value);
    }
    seed
}

/// Redeems a code as the web client, with `changes` to the parameters.
pub(crate) async fn redeem(server: &TestServer, code: &str, changes: &[(&str, &str)]) -> Answer {
    let grant = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
    ];
    exchange(server, &grant, changes).await
}

/// Sends the parameters of a grant as the web client, with `changes` to them.
/// The value `-` removes a parameter.
pub(crate) async fn exchange(
    server: &TestServer,
    grant: &[(&str, &str)],
    changes: &[(&str, &str)],
) -> Answer {
    let mut parameters = vec![("client_id", CLIENT), ("client_secret", SECRET)];
    parameters.extend(grant);
    for &(name, value) in changes {
        parameters.retain(|(known, _)| *known != name);
        if value != "-" {
            parameters.push((name, value));
        }
    }
    server.client.token(TENANT, &encode_form(&parameters)).await
}

/// Signs Ada in and redeems the code.
pub(crate) async fn tokens(
    server: &TestServer,
    authorize: &[(&str, &str)],
    token: &[(&str, &str)],
) -> Answer {
    let mut browser = Browser::new(server);
    let answer = browser.sign_in(authorize, "Ada").await;
    let answer = redeem(server, &code(&answer), token).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    answer
}

/// The claims of a token without a check of its signature.
pub(crate) fn claims(answer: &Answer, token: &str) -> Value {
    let body = answer.json();
    let token = body[token].as_str().expect("there is a token");
    let [_, claims] = parts(token);
    claims
}

/// The time of an error as its message writes it.
pub(crate) fn current_time(answer: &Answer) -> String {
    let timestamp = answer.json()["timestamp"].to_string();
    timestamp.trim_matches('"').replace(' ', "T")
}

/// Checks the status and the body of an error in JSON, except for the field
/// `claims`, which only a fault can add.
#[track_caller]
pub(crate) fn assert_refused(answer: &Answer, error: &str, code: u32) {
    let status = error_table::status(error, code);
    assert_eq!(answer.status.as_u16(), status, "{code}: {}", answer.text);
    let mut expected = json!({"error": error, "error_codes": [code]});
    if let Some(suberror) = error_table::suberror(code) {
        expected["suberror"] = json!(suberror);
    }
    if let Some(uri) = error_table::error_uri(code) {
        expected["error_uri"] = json!(uri);
    }
    let mut body = answer.json();
    let fields = body.as_object_mut().expect("the error is an object");
    fields.remove("claims");
    let mut text = |name| {
        fields
            .remove(name)
            .and_then(|value| value.as_str().map(str::to_owned))
    };
    let description = text("error_description").expect("there is a description");
    let start = format!("AADSTS{code}: ");
    assert!(description.starts_with(&start), "{description}");
    for name in ["timestamp", "trace_id", "correlation_id"] {
        assert!(text(name).is_some(), "{name}: {}", answer.text);
    }
    assert_eq!(body, expected);
}

#[tokio::test]
async fn code_yields_tokens_that_validate_from_the_discovery_document() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = tokens(
        &server,
        &[
            ("nonce", "n-1"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            (
                "scope",
                "openid profile email offline_access api://orders/read",
            ),
        ],
        &[("code_verifier", VERIFIER), ("client_info", "1")],
    )
    .await;
    let body = answer.json();
    assert_eq!(
        names(&body),
        [
            "access_token",
            "client_info",
            "expires_in",
            "ext_expires_in",
            "id_token",
            "refresh_token",
            "scope",
            "token_type"
        ]
    );
    assert_eq!(body["scope"], "api://orders/read");
    let info = body["client_info"].as_str().expect("there is a text");
    let info = BASE64_URL_SAFE_NO_PAD.decode(info).expect("base64url");
    let info: Value = serde_json::from_slice(&info).expect("JSON");
    assert_eq!(info, json!({"uid": ADA, "utid": TENANT}));

    let validated = async |audience: &str, token: &str| {
        let token = body[token].as_str().expect("there is a token");
        validate_token(&server.client, &server.base, TENANT, audience, token)
            .await
            .expect("the token is valid")
    };
    let id_token = validated(CLIENT, "id_token").await;
    assert_eq!(
        names(&id_token),
        [
            "aio",
            "aud",
            "email",
            "exp",
            "iat",
            "iss",
            "name",
            "nbf",
            "nonce",
            "oid",
            "preferred_username",
            "rh",
            "sub",
            "tid",
            "uti",
            "ver"
        ]
    );
    assert_eq!(id_token["nonce"], "n-1");
    assert_eq!(id_token["oid"], ADA);
    assert_eq!(id_token["preferred_username"], "ada@alpha.test");
    assert_eq!(id_token["email"], "ada@alpha.test");
    assert_eq!(id_token["name"], "Ada Example");

    let access = validated(API, "access_token").await;
    assert_eq!(
        names(&access),
        [
            "aio",
            "aud",
            "azp",
            "azpacr",
            "email",
            "exp",
            "iat",
            "iss",
            "name",
            "nbf",
            "oid",
            "preferred_username",
            "rh",
            "scp",
            "sid",
            "sub",
            "tid",
            "uti",
            "ver"
        ]
    );
    assert_eq!(access["scp"], "read");
    assert_eq!(access["azpacr"], "1");
    assert_ne!(access["sub"], id_token["sub"]);
    assert_ne!(access["sub"], ADA);
}

#[tokio::test]
async fn code_works_once_and_only_a_success_uses_it_up() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut browser = Browser::new(&server);
    let challenge = [
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    let text = code(&browser.sign_in(&challenge, "Ada").await);
    let verifier = ("code_verifier", VERIFIER);
    let other_client = [
        verifier,
        ("client_id", PUBLIC),
        ("client_secret", "-"),
        ("redirect_uri", PUBLIC_REDIRECT),
    ];
    let unknown = "A".repeat(43);
    let two_resources = "api://orders/read User.Read";
    let cases: [(Changes<'_>, &str, u32); 17] = [
        (&[("code", "-")], "invalid_request", 900_144),
        (&[("redirect_uri", "-")], "invalid_request", 900_144),
        (&[("code", "short")], "invalid_grant", 9_002_313),
        (&[("code", &unknown)], "invalid_grant", 70000),
        (&other_client, "invalid_grant", 70000),
        (&[("client_secret", "-")], "invalid_client", 7_000_218),
        (&[("client_secret", "x")], "invalid_client", 7_000_215),
        (&[("resource", "x"), verifier], "invalid_request", 901_002),
        (
            &[("redirect_uri", "https://app.example/other"), verifier],
            "invalid_client",
            500_112,
        ),
        (&[], "invalid_grant", 501_481),
        (&[("code_verifier", CHALLENGE)], "invalid_grant", 501_481),
        (&[verifier, ("scope", "")], "invalid_request", 28003),
        (
            &[verifier, ("scope", two_resources)],
            "invalid_request",
            28000,
        ),
        (
            &[verifier, ("scope", "api://orders/x")],
            "invalid_scope",
            70011,
        ),
        (&[verifier, ("scope", "User.Read")], "invalid_grant", 65001),
        (&[verifier, ("claims", "[")], "invalid_grant", 9_002_313),
        (&[("client_id", "-")], "invalid_request", 900_144),
    ];
    for (changes, error, number) in cases {
        let answer = redeem(&server, &text, changes).await;
        assert_refused(&answer, error, number);
    }
    let answer = redeem(&server, &text, &[verifier]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let again = redeem(&server, &text, &[verifier]).await;
    assert_refused(&again, "invalid_grant", 54005);
}

#[tokio::test]
async fn code_expires_by_the_clock_of_the_tenant_and_with_its_user() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut browser = Browser::new(&server);
    let first = code(&browser.sign_in(&[], "Ada").await);
    let second = code(&browser.open(&[]).await);
    let advance = async |seconds: u32| {
        let body = json!({"seconds": seconds});
        let path = "/clock/advance";
        server.client.change(Method::POST, path, &body).await;
    };
    advance(30).await;
    let answer = redeem(&server, &first, &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    advance(60).await;
    assert_refused(&redeem(&server, &second, &[]).await, "invalid_grant", 70008);

    let last = code(&browser.open(&[]).await);
    let user = format!("/users/{ADA}");
    let disabled = json!({"accountEnabled": false});
    server.client.change(Method::PATCH, &user, &disabled).await;
    assert_refused(&redeem(&server, &last, &[]).await, "invalid_grant", 50057);

    let deleted = format!("/directory/deletedItems/{ADA}");
    for path in [&user, &deleted] {
        server
            .client
            .change(Method::DELETE, path, &Value::Null)
            .await;
    }
    let again = json!({"id": ADA, "userPrincipalName": "ada@alpha.test"});
    server.client.change(Method::POST, "/users", &again).await;
    assert_refused(&redeem(&server, &last, &[]).await, "invalid_grant", 70000);
    let silent = browser.open(&[("prompt", "none")]).await;
    assert_eq!(
        parameter(&silent, "error").as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn grant_that_ends_before_the_redemption_gives_no_token() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let text = code(&browser.sign_in(&[], "Ada").await);
    let grants = server.client.read("/oauth2PermissionGrants").await;
    let grants = grants["value"].as_array().expect("a list");
    let mut grant = grants
        .iter()
        .find(|grant| grant["scope"] == "read")
        .expect("the user granted the scope")
        .clone();
    let path = format!(
        "/oauth2PermissionGrants/{}",
        grant["id"].as_str().expect("an ID")
    );
    server
        .client
        .change(Method::DELETE, &path, &Value::Null)
        .await;
    assert_refused(&redeem(&server, &text, &[]).await, "invalid_grant", 65001);

    grant.as_object_mut().expect("an object").remove("id");
    server
        .client
        .change(Method::POST, "/oauth2PermissionGrants", &grant)
        .await;
    let answer = redeem(&server, &text, &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test]
async fn plain_challenge_is_the_default_and_compares_the_verifier_itself() {
    let server = TestServer::seeded(&seed()).await;
    let challenge = ("code_challenge", VERIFIER);
    let plain = ("code_challenge_method", "plain");
    for request in [&[challenge][..], &[challenge, plain]] {
        let text = code(&Browser::new(&server).sign_in(request, "Ada").await);
        let wrong = redeem(&server, &text, &[("code_verifier", CHALLENGE)]).await;
        assert_refused(&wrong, "invalid_grant", 501_481);
        let answer = redeem(&server, &text, &[("code_verifier", VERIFIER)]).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
}

#[tokio::test]
async fn public_client_needs_no_credential_and_may_send_none() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let address = "http://localhost:49152/callback";
    let mut browser = Browser::new(&server);
    let request = [("client_id", PUBLIC), ("redirect_uri", address)];
    let text = code(&browser.sign_in(&request, "Ada").await);
    let with_secret = [("client_id", PUBLIC), ("redirect_uri", address)];
    let answer = redeem(&server, &text, &with_secret).await;
    assert_refused(&answer, "invalid_client", 700_025);
    let without = [with_secret[0], with_secret[1], ("client_secret", "-")];
    let answer = redeem(&server, &text, &without).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    assert_eq!(claims(&answer, "access_token")["azpacr"], "0");
}

#[tokio::test]
async fn page_of_another_origin_cannot_redeem_a_code() {
    let server = TestServer::seeded(&seed()).await;
    let text = code(&Browser::new(&server).sign_in(&[], "Ada").await);
    let body = encode_form(&[
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT),
        ("client_secret", SECRET),
        ("code", &text),
        ("redirect_uri", REDIRECT),
    ]);
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let headers = [("content-type", FORM), ("origin", "https://app.example")];
    let answer = server
        .client
        .send(Method::POST, &path, &headers, &body)
        .await;
    assert_refused(&answer, "invalid_request", 9_002_326);
    let origin = "Request origin: 'https://app.example'.";
    assert!(answer.text.contains(origin), "{}", answer.text);
}

#[tokio::test]
async fn token_for_microsoft_graph_has_version_1_claims_and_short_scopes() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = tokens(
        &server,
        &[("scope", "openid profile offline_access User.Read")],
        &[],
    )
    .await;
    let scope = answer.json()["scope"].clone();
    let mut scopes: Vec<_> = scope.as_str().expect("a text").split(' ').collect();
    scopes.sort_unstable();
    assert_eq!(scopes, ["User.Read", "openid", "profile"]);
    let [header, claims] = token_parts(&answer);
    assert!(header["nonce"].is_string(), "{header}");
    assert_eq!(claims["aud"], "https://graph.microsoft.com");
    assert_eq!(claims["scp"], scope);
    assert_eq!(claims["ver"], "1.0");
    for (name, value) in [
        ("acr", json!("1")),
        ("amr", json!(["pwd"])),
        ("appid", json!(CLIENT)),
        ("appidacr", json!("1")),
        ("family_name", json!("Example")),
        ("given_name", json!("Ada")),
        ("ipaddr", json!("127.0.0.1")),
        ("name", json!("Ada Example")),
        ("oid", json!(ADA)),
        ("unique_name", json!("ada@alpha.test")),
        ("upn", json!("ada@alpha.test")),
    ] {
        assert_eq!(claims[name], value, "{name}");
    }
    for absent in ["idp", "idtyp", "preferred_username", "azp", "roles"] {
        assert!(claims.get(absent).is_none(), "{absent}: {claims}");
    }
}

#[tokio::test]
async fn tokens_name_the_user_only_with_the_scopes_for_it() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = tokens(&server, &[("scope", "openid api://orders/read")], &[]).await;
    let id_token = claims(&answer, "id_token");
    let access = claims(&answer, "access_token");
    for token in [&id_token, &access] {
        for absent in ["name", "oid", "preferred_username", "auth_time"] {
            assert!(token.get(absent).is_none(), "{absent}: {token}");
        }
    }
    assert!(id_token.get("email").is_none(), "{id_token}");

    let answer = tokens(&server, &[("scope", "api://orders/read")], &[]).await;
    assert!(answer.json().get("id_token").is_none(), "{}", answer.text);
}

#[tokio::test]
async fn id_token_has_the_optional_claims_of_the_client() {
    let mut seed = seed_with_public_client();
    let names = [
        "auth_time",
        "email",
        "family_name",
        "given_name",
        "ipaddr",
        "login_hint",
        "sid",
        "upn",
    ];
    let claims_of_client: Vec<_> = names.iter().map(|name| json!({"name": name})).collect();
    seed["tenants"][0]["applications"][0]["optionalClaims"] = json!({"idToken": claims_of_client});
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let answer = browser.sign_in(&[("scope", "openid")], "Ada").await;
    let answer = redeem(&server, &code(&answer), &[]).await;
    let token = claims(&answer, "id_token");
    assert!(token["auth_time"].is_u64(), "{token}");
    assert_eq!(token["email"], "ada@alpha.test");
    assert_eq!(token["family_name"], "Example");
    assert_eq!(token["given_name"], "Ada");
    assert_eq!(token["ipaddr"], "127.0.0.1");
    assert_eq!(token["upn"], "ada@alpha.test");
    let session = claims(&answer, "access_token")["sid"].clone();
    assert_eq!(token["sid"], session);

    let hint = token["login_hint"].as_str().expect("there is a hint");
    let answer = browser
        .open(&[("scope", "openid"), ("login_hint", hint)])
        .await;
    assert!(parameter(&answer, "code").is_some());
}

#[tokio::test]
async fn max_age_adds_the_time_of_the_sign_in_and_a_session_keeps_it() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let first = code(&browser.sign_in(&[("max_age", "0")], "Ada").await);
    let first = claims(&redeem(&server, &first, &[]).await, "id_token");
    let advance = json!({"seconds": 1000});
    server
        .client
        .change(Method::POST, "/clock/advance", &advance)
        .await;
    let later = code(&browser.open(&[("max_age", "5000")]).await);
    let later = claims(&redeem(&server, &later, &[]).await, "id_token");
    assert!(first["auth_time"].is_u64(), "{first}");
    assert_eq!(first["auth_time"], later["auth_time"]);
    let seconds = |name: &str| later[name].as_u64().expect("the claim is a number");
    assert!(seconds("iat") - seconds("auth_time") >= 700, "{later}");
    assert_eq!(seconds("exp") - seconds("iat"), 3900);
    assert_ne!(first["iat"], later["iat"]);
}

#[tokio::test]
async fn tokens_carry_the_type_and_the_roles_of_the_user_and_of_its_direct_groups() {
    let mut seed = seed_with_public_client();
    let tenant = &mut seed["tenants"][0];
    tenant["applications"][1]["optionalClaims"] = json!({"accessToken": [
        {"name": "idtyp", "additionalProperties": ["include_user_token"]}]});
    let group = "b0000000-0000-4000-8000-000000000003";
    let principal = "a0000000-0000-4000-8000-000000000004";
    let outer = "b0000000-0000-4000-8000-000000000005";
    let web = "a0000000-0000-4000-8000-000000000006";
    tenant["groups"] = json!([
        {"id": group, "displayName": "Buyers", "members": [ADA]},
        {"id": outer, "displayName": "Everyone", "members": [group]},
    ]);
    tenant["servicePrincipals"][0]["id"] = json!(web);
    tenant["servicePrincipals"][1]["id"] = json!(principal);
    let mut roles = Vec::new();
    let mut assignments = Vec::new();
    for (index, name, member) in [
        (1, "Buyer", ADA),
        (2, "Approver", group),
        (3, "Auditor", outer),
    ] {
        let id = format!("c0000000-0000-4000-8000-00000000000{index}");
        roles.push(json!({"id": id, "value": name, "allowedMemberTypes": ["User"]}));
        assignments.push(json!({"principalId": member, "resourceId": principal, "appRoleId": id}));
    }
    tenant["applications"][1]["appRoles"] = json!(roles);
    let role = "c0000000-0000-4000-8000-000000000007";
    tenant["applications"][0]["appRoles"] =
        json!([{"id": role, "value": "Visitor", "allowedMemberTypes": ["User"]}]);
    assignments.push(json!({"principalId": ADA, "resourceId": web, "appRoleId": role}));
    tenant["appRoleAssignments"] = json!(assignments);
    let server = TestServer::seeded(&seed).await;
    let answer = tokens(&server, &[], &[]).await;
    let mut found = claims(&answer, "access_token")["roles"].clone();
    let found = found.as_array_mut().expect("there are roles");
    found.sort_by_key(Value::to_string);
    assert_eq!(*found, [json!("Approver"), json!("Buyer")]);
    assert_eq!(claims(&answer, "id_token")["roles"], json!(["Visitor"]));
    assert_eq!(claims(&answer, "access_token")["idtyp"], "user");
}

#[tokio::test]
async fn subject_is_stable_for_a_user_and_differs_between_clients() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let web = claims(&tokens(&server, &[], &[]).await, "id_token");
    let again = claims(&tokens(&server, &[], &[]).await, "id_token");
    let public = [
        ("client_id", PUBLIC),
        ("redirect_uri", PUBLIC_REDIRECT),
        ("client_secret", "-"),
    ];
    let cli = claims(&tokens(&server, &public[..2], &public).await, "id_token");
    assert_eq!(web["sub"], again["sub"]);
    assert_ne!(web["sub"], cli["sub"]);
    assert_eq!(web["oid"], cli["oid"]);
    assert_eq!(web["sub"].as_str().map(str::len), Some(43));
}

#[tokio::test]
async fn token_carries_every_granted_scope_of_its_resource() {
    let mut seed = seed();
    seed["tenants"][0]["applications"][1]["api"]["oauth2PermissionScopes"] =
        json!([{"value": "read"}, {"value": "write"}]);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    browser
        .sign_in(&[("scope", "openid api://orders/write")], "Ada")
        .await;
    let consent = browser.open(&[("scope", "api://orders/read")]).await;
    let text = code(&browser.submit(&consent, None, "accept").await);
    let answer = redeem(&server, &text, &[]).await;
    assert_eq!(claims(&answer, "access_token")["scp"], "read write");
    assert_eq!(
        answer.json()["scope"],
        "api://orders/read api://orders/write"
    );

    let default = [("scope", "api://orders/.default")];
    let text = code(&browser.open(&default).await);
    let answer = redeem(&server, &text, &[]).await;
    assert_eq!(
        answer.json()["scope"],
        "api://orders/read api://orders/write api://orders/.default"
    );
}

#[tokio::test]
async fn client_gets_a_token_for_itself_by_its_client_id_once_it_has_a_grant() {
    let scope = "b0000000-0000-4000-8000-000000000001";
    let mut seed = seed_with_public_client();
    let client = &mut seed["tenants"][0]["applications"][0];
    client["identifierUris"] = json!(["api://web"]);
    let api =
        json!({"oauth2PermissionScopes": [{"id": scope, "value": "act"}, {"value": "extra"}]});
    client["api"] = api;
    let server = TestServer::seeded(&seed).await;
    let own = format!("{CLIENT}/.default");
    let mut browser = Browser::new(&server);
    let code_for_api = code(&browser.sign_in(&[], "Ada").await);
    let by_id = [("scope", own.as_str())];
    let answer = redeem(&server, &code_for_api, &by_id).await;
    assert_refused(&answer, "invalid_grant", 65001);
    let by_uri = [("scope", "api://web/.default")];
    let answer = redeem(&server, &code_for_api, &by_uri).await;
    assert_refused(&answer, "invalid_request", 90009);

    let path = format!("/applications/{CLIENT}");
    let trust = async |applications: Value| {
        let change = json!({"api": {"preAuthorizedApplications": applications}});
        server.client.change(Method::PATCH, &path, &change).await;
    };
    trust(json!([{"appId": CLIENT, "delegatedPermissionIds": [scope]}])).await;
    let answer = redeem(&server, &code_for_api, &by_id).await;
    assert_eq!(answer.json()["scope"], format!("{CLIENT}/act {own}"));
    assert_eq!(claims(&answer, "access_token")["scp"], "act");
    trust(json!([])).await;
    let unregistered = browser.open(&by_id).await;
    let text = "for a resource without a grant and without an entry in requiredResourceAccess";
    assert!(unregistered.text.contains(text), "{}", unregistered.text);

    let access = json!({"requiredResourceAccess": [
        {"resourceAppId": CLIENT, "resourceAccess": [{"id": scope, "type": "Scope"}]}]});
    server.client.change(Method::PATCH, &path, &access).await;
    let with_refresh = format!("{own} offline_access");
    let consent = browser.open(&[("scope", &with_refresh)]).await;
    assert_eq!(consent.text.matches("<li>").count(), 2, "{}", consent.text);
    let text = code(&browser.submit(&consent, None, "accept").await);
    let first = redeem(&server, &text, &[]).await;
    let body = first.json();
    let token = body["refresh_token"].as_str().expect("there is a token");
    let grant = [("grant_type", "refresh_token"), ("refresh_token", token)];
    let renewed = exchange(&server, &grant, &by_id).await;
    for answer in [&first, &renewed] {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        assert_eq!(answer.json()["scope"], format!("{CLIENT}/act {own}"));
        let claims = claims(answer, "access_token");
        assert_eq!([&claims["aud"], &claims["appid"]], [CLIENT, CLIENT]);
        assert_eq!(claims["scp"], "act");
    }
    let answer = exchange(&server, &grant, &by_uri).await;
    assert_refused(&answer, "invalid_request", 90009);
}
