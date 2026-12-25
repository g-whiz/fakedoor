use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use hyper::{Method, StatusCode};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Value, json};

use crate::browser::{Browser, parameter};
use crate::support::{API, Answer, CLIENT, Client, FORM, SECRET, TENANT, TestServer, seed};

const GUID_LENGTH: usize = 36;

/// The body of a client credentials request of the web client for a resource.
pub(crate) fn grant(resource: &str) -> String {
    format!(
        "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}&scope={resource}/.default"
    )
}

/// The header and the claims of `token`, without a check of its signature.
pub(crate) fn parts(token: &str) -> [Value; 2] {
    texts(token).map(|text| serde_json::from_str(&text).expect("the part is JSON"))
}

/// The same for the access token in `answer`.
pub(crate) fn token_parts(answer: &Answer) -> [Value; 2] {
    parts(&access_token(answer))
}

fn access_token(answer: &Answer) -> String {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    answer.json()["access_token"]
        .as_str()
        .expect("there is a token")
        .to_owned()
}

/// The header and the claims as text, which shows the order of the fields.
fn texts(token: &str) -> [String; 2] {
    let mut parts = token.split('.');
    [(); 2].map(|()| {
        let part = parts.next().expect("a token has three parts");
        let decoded = BASE64_URL_SAFE_NO_PAD
            .decode(part)
            .expect("the part is base64url");
        String::from_utf8(decoded).expect("the part is text")
    })
}

/// The ID of the key that signs, which the key set lists first.
async fn published_key_id(client: &Client) -> String {
    let path = format!("/{TENANT}/discovery/v2.0/keys");
    let keys = client.get(&path).await.json();
    keys["keys"][0]["kid"]
        .as_str()
        .expect("the key has an ID")
        .to_owned()
}

pub(crate) fn names(object: &Value) -> Vec<&str> {
    object
        .as_object()
        .expect("the value is an object")
        .keys()
        .map(String::as_str)
        .collect()
}

/// Validates the access token in `answer` as an API does.
async fn validate(
    client: &Client,
    base: &str,
    tenant: &str,
    audience: &str,
    answer: &Answer,
) -> jsonwebtoken::errors::Result<Value> {
    let body = answer.json();
    let token = body["access_token"].as_str().expect("there is a token");
    validate_token(client, base, tenant, audience, token).await
}

/// Validates a token with what the discovery document of `tenant` says.
pub(crate) async fn validate_token(
    client: &Client,
    base: &str,
    tenant: &str,
    audience: &str,
    token: &str,
) -> jsonwebtoken::errors::Result<Value> {
    let path = format!("/{tenant}/v2.0/.well-known/openid-configuration");
    let discovery = client.get(&path).await.json();
    let key_path = discovery["jwks_uri"]
        .as_str()
        .and_then(|uri| uri.strip_prefix(base))
        .expect("the key set is on the emulator");
    let keys: JwkSet =
        serde_json::from_str(&client.get(key_path).await.text).expect("the key set is standard");
    let key_id = decode_header(token)?.kid.expect("the header names a key");
    let key = keys.find(&key_id).expect("the key is published");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[audience]);
    validation.set_issuer(&[discovery["issuer"].as_str().expect("there is an issuer")]);
    validation.set_required_spec_claims(&["exp", "nbf", "aud", "iss"]);
    validation.validate_nbf = true;
    decode::<Value>(token, &DecodingKey::from_jwk(key)?, &validation).map(|data| data.claims)
}

#[tokio::test]
async fn version_2_token_validates_from_the_discovery_document_alone() {
    let server = TestServer::seeded(&seed()).await;
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    let claims = validate(&server.client, &server.base, TENANT, API, &answer)
        .await
        .expect("the token is valid");
    assert_eq!(
        names(&claims),
        [
            "aio", "aud", "azp", "azpacr", "exp", "iat", "idtyp", "iss", "nbf", "oid", "rh", "sub",
            "tid", "uti", "ver"
        ]
    );
    assert_eq!(claims["azp"], CLIENT);
    assert_eq!(claims["azpacr"], "1");
    assert_eq!(claims["idtyp"], "app");
    assert_eq!(claims["tid"], TENANT);
    assert_eq!(claims["ver"], "2.0");
    assert_eq!(claims["sub"], claims["oid"]);
    assert_eq!(claims["uti"].as_str().map(str::len), Some(22));
    let seconds = |name: &str| claims[name].as_u64().expect("the claim is a number");
    assert_eq!(seconds("nbf"), seconds("iat"));
    assert_eq!(seconds("exp") - seconds("iat"), 3900);
    let [header, _] = texts(&access_token(&answer));
    let id = published_key_id(&server.client).await;
    assert_eq!(
        header,
        format!(r#"{{"typ":"JWT","alg":"RS256","kid":"{id}"}}"#)
    );
    assert!(
        answer.text.starts_with(
            r#"{"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,"access_token":""#
        ),
        "{}",
        answer.text
    );
}

#[tokio::test]
async fn openid_connect_scopes_have_no_effect_and_name_no_resource() {
    let server = TestServer::seeded(&seed()).await;
    let body = grant("api://orders") + "+openid+offline_access+profile+email";
    let answer = server.client.token(TENANT, &body).await;
    let claims = validate(&server.client, &server.base, TENANT, API, &answer)
        .await
        .expect("the token is valid");
    assert!(claims.get("scp").is_none(), "{claims}");

    let alone = body.replace("api://orders/.default+", "");
    let answer = server.client.token(TENANT, &alone).await;
    assert_eq!(answer.json()["error_codes"], json!([1_002_012]));

    let graph = "/servicePrincipals/00000003-0000-0000-c000-000000000000";
    server
        .client
        .change(Method::DELETE, graph, &Value::Null)
        .await;
    let answer = server.client.token(TENANT, &body).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let silent = Browser::new(&server).open(&[("scope", "openid")]).await;
    let text = parameter(&silent, "error_description").expect("there is a text");
    assert!(text.starts_with("AADSTS500011: "), "{text}");
}

#[tokio::test]
async fn version_1_token_is_the_default_and_names_the_audience_as_requested() {
    let mut seed = seed();
    let api = &mut seed["tenants"][0]["applications"][1];
    for setting in ["api", "optionalClaims", "accessTokenLifetimeSeconds"] {
        api[setting] = Value::Null;
    }
    let server = TestServer::seeded(&seed).await;
    let id = published_key_id(&server.client).await;
    for resource in ["api://orders", API] {
        let answer = server.client.token(TENANT, &grant(resource)).await;
        let [header, _] = texts(&access_token(&answer));
        assert_eq!(
            header,
            format!(r#"{{"typ":"JWT","alg":"RS256","x5t":"{id}","kid":"{id}"}}"#)
        );
        let [_, claims] = token_parts(&answer);
        assert_eq!(
            names(&claims),
            [
                "aio", "appid", "appidacr", "aud", "exp", "iat", "idp", "iss", "nbf", "oid", "rh",
                "sub", "tid", "uti", "ver"
            ]
        );
        assert_eq!(claims["aud"], resource);
        assert_eq!(claims["iss"], format!("https://sts.windows.net/{TENANT}/"));
        assert_eq!(claims["idp"], claims["iss"]);
        assert_eq!(claims["appid"], CLIENT);
        assert_eq!(claims["appidacr"], "1");
        assert_eq!(claims["ver"], "1.0");
        let lifetime = answer.json()["expires_in"].as_u64().expect("a number");
        assert!((3600..=5400).contains(&lifetime), "{lifetime}");
    }
}

#[tokio::test]
async fn tenant_setting_replaces_the_issuer_of_version_1_only() {
    let mut seed = seed();
    seed["tenants"][0]["v1Issuer"] = json!("https://issuer.example/");
    let server = TestServer::seeded(&seed).await;
    let v2 = server.client.token(TENANT, &grant("api://orders")).await;
    let [_, claims] = token_parts(&v2);
    assert_eq!(claims["iss"], format!("{}/{TENANT}/v2.0", server.base));
    let change = json!({"api": {"requestedAccessTokenVersion": 1}});
    let path = format!("/tenants/{TENANT}/applications/{API}");
    server.client.control(Method::PATCH, &path, &change).await;
    let v1 = server.client.token(TENANT, &grant("api://orders")).await;
    let [_, claims] = token_parts(&v1);
    assert_eq!(claims["iss"], "https://issuer.example/");
}

#[tokio::test]
async fn default_role_admits_a_client_and_adds_no_claim() {
    let object = |number: u8| format!("c0000000-0000-4000-8000-00000000000{number}");
    let mut seed = seed();
    let tenant = &mut seed["tenants"][0];
    tenant["servicePrincipals"] = json!([
        {"appId": CLIENT, "id": object(1)},
        {"appId": API, "id": object(2), "appRoleAssignmentRequired": true},
    ]);
    tenant["appRoleAssignments"] = json!([{"principalId": object(1), "resourceId": object(2),
        "appRoleId": "00000000-0000-0000-0000-000000000000"}]);
    let server = TestServer::seeded(&seed).await;
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let [_, claims] = token_parts(&answer);
    assert!(claims.get("roles").is_none(), "{claims}");
}

#[tokio::test]
async fn roles_lists_the_assigned_app_roles_and_nothing_else() {
    const CLIENT_OBJECT: &str = "c0000000-0000-4000-8000-000000000001";
    const API_OBJECT: &str = "c0000000-0000-4000-8000-000000000002";
    const READ: &str = "c0000000-0000-4000-8000-000000000003";
    let mut seed = seed();
    let tenant = &mut seed["tenants"][0];
    tenant["applications"][1]["appRoles"] = json!([
        {"id": READ, "value": "Orders.Read"},
        {"value": "Orders.Write", "allowedMemberTypes": ["Application"]},
    ]);
    tenant["servicePrincipals"] = json!([
        {"appId": CLIENT, "id": CLIENT_OBJECT},
        {"appId": API, "id": API_OBJECT, "appRoleAssignmentRequired": true},
    ]);
    let server = TestServer::seeded(&seed).await;

    let refused = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let error = refused.json();
    assert_eq!(error["error"], "invalid_client");
    assert_eq!(error["error_codes"], json!([501_051]));
    let text = error["error_description"]
        .as_str()
        .expect("there is a text");
    assert!(
        text.starts_with(&format!(
            "AADSTS501051: Application '{CLIENT}'(Orders Web) is not assigned to a role for the application '{API}'(Orders API). Trace ID: "
        )),
        "{text}"
    );

    let assignment =
        json!({"principalId": CLIENT_OBJECT, "resourceId": API_OBJECT, "appRoleId": READ});
    let path = format!("/tenants/{TENANT}/appRoleAssignments");
    let created = server
        .client
        .control(Method::POST, &path, &assignment)
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    let [_, claims] = token_parts(&answer);
    assert_eq!(claims["roles"], json!(["Orders.Read"]));
    assert_eq!(claims["oid"], CLIENT_OBJECT);
}

#[tokio::test]
async fn error_has_the_exact_format_and_headers_of_the_real_service() {
    let server = TestServer::seeded(&seed()).await;
    let sent = "0f0f0f0f-1111-4222-8333-444444444444";
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let headers = [
        ("content-type", FORM),
        ("client-request-id", sent),
        ("origin", "https://app.example"),
    ];
    let answer = server.client.send(Method::POST, &path, &headers, "").await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let error = answer.json();
    let [trace, timestamp] = ["trace_id", "timestamp"].map(|name| {
        error[name]
            .as_str()
            .unwrap_or_else(|| panic!("{name} is text"))
    });
    assert_eq!(trace.len(), GUID_LENGTH);
    assert_eq!(timestamp.len(), "2026-12-24 20:22:05Z".len());
    let expected = [
        r#"{"error":"invalid_request","error_description":"AADSTS900144: The request body must contain the following parameter: 'grant_type'. Trace ID: {trace} Correlation ID: {sent} Timestamp: {time}","#,
        r#""error_codes":[900144],"timestamp":"{time}","trace_id":"{trace}","correlation_id":"{sent}","error_uri":"https://login.microsoftonline.com/error?code=900144"}"#,
    ]
    .concat()
    .replace("{trace}", trace)
    .replace("{sent}", sent)
    .replace("{time}", timestamp);
    assert_eq!(answer.text, expected);
    for (name, value) in [
        ("content-type", "application/json; charset=utf-8"),
        ("x-content-type-options", "nosniff"),
        ("p3p", "CP=\"DSP CUR OTPi IND OTRi ONL FIN\""),
        ("x-ms-srs", "1.P"),
        ("x-xss-protection", "0"),
        ("cache-control", "no-store, no-cache"),
        ("pragma", "no-cache"),
        ("expires", "-1"),
        ("x-ms-clientdata", "e|900144||microsoftonline.com|none"),
        ("x-ms-request-id", trace),
        ("client-request-id", sent),
        ("access-control-allow-origin", "*"),
        (
            "x-ms-ests-server",
            concat!(env!("CARGO_PKG_VERSION"), " - fakedoor"),
        ),
    ] {
        assert_eq!(answer.header(name), Some(value), "{name}");
    }
}

const NO_KEYS: &str = "22222222-2222-4222-8222-222222222222";
const NO_PRINCIPAL: &str = "33333333-3333-4333-8333-333333333333";

/// The usual seed with an application without credentials, and one without a
/// service principal.
fn seed_with_incomplete_applications() -> Value {
    let mut seed = seed();
    let tenant = &mut seed["tenants"][0];
    let mut add = |list: &str, object: Value| {
        tenant[list].as_array_mut().expect("an array").push(object);
    };
    add("applications", json!({"appId": NO_KEYS}));
    let secrets = json!([{"secretText": SECRET}]);
    add(
        "applications",
        json!({"appId": NO_PRINCIPAL, "passwordCredentials": secrets}),
    );
    add("servicePrincipals", json!({"appId": NO_KEYS}));
    seed
}

#[tokio::test]
async fn each_fault_gives_its_own_code_and_the_first_check_wins() {
    let server = TestServer::seeded(&seed_with_incomplete_applications()).await;
    let cc = "grant_type=client_credentials";
    let id = format!("client_id={CLIENT}");
    let secret = format!("client_secret={SECRET}");
    let scope = "scope=api://orders/.default";
    for (body, status, error, code) in [
        ("grant_type=%zz".to_owned(), 400, "invalid_grant", 9_002_313),
        (format!("{cc}&{cc}"), 400, "invalid_grant", 9_002_313),
        (id.clone(), 400, "invalid_request", 900_144),
        (
            "grant_type=nonsense".to_owned(),
            400,
            "unsupported_grant_type",
            70003,
        ),
        (cc.to_owned(), 400, "invalid_request", 900_144),
        (
            format!("{cc}&client_id=unknown"),
            401,
            "invalid_client",
            7_000_216,
        ),
        (
            format!("{cc}&{id}&client_secret=&{scope}"),
            401,
            "invalid_client",
            7_000_216,
        ),
        (
            format!("{cc}&client_id=unknown&client_secret=wrong"),
            400,
            "invalid_request",
            90014,
        ),
        (
            format!("{cc}&client_id=unknown&{secret}&{scope}"),
            400,
            "unauthorized_client",
            700_016,
        ),
        (
            format!("{cc}&client_id={NO_PRINCIPAL}&{secret}&{scope}"),
            400,
            "unauthorized_client",
            7_000_229,
        ),
        (
            format!("{cc}&{id}&client_secret=wrong&{scope}&resource=x"),
            400,
            "invalid_request",
            901_002,
        ),
        (
            format!("{cc}&client_id={NO_KEYS}&{secret}&{scope}"),
            401,
            "invalid_client",
            700_026,
        ),
        (
            format!("{cc}&{id}&client_secret=wrong&scope=bad"),
            401,
            "invalid_client",
            7_000_215,
        ),
        (
            format!("{cc}&{id}&{secret}&{scope}&claims=nonsense"),
            400,
            "invalid_grant",
            9_002_313,
        ),
        (
            format!("{cc}&{id}&{secret}&scope=api://orders/read"),
            400,
            "invalid_scope",
            1_002_012,
        ),
        (
            format!("{cc}&{id}&{secret}&{scope}+api://orders/read"),
            400,
            "invalid_scope",
            70011,
        ),
        (
            format!("{cc}&{id}&{secret}&scope=api://other/.default"),
            400,
            "invalid_resource",
            500_011,
        ),
    ] {
        let answer = server.client.token(TENANT, &body).await;
        assert_eq!(answer.status.as_u16(), status, "{body}: {}", answer.text);
        let found = answer.json();
        assert_eq!(found["error"], error, "{body}");
        assert_eq!(found["error_codes"], json!([code]), "{body}");
        assert!(!answer.text.contains(SECRET), "{body}: {}", answer.text);
    }
    let unknown = server.client.token("beta.test", "grant_type=%zz").await;
    assert_eq!(unknown.json()["error_codes"], json!([90002]));
}

#[tokio::test]
async fn features_that_are_not_emulated_never_result_in_a_token() {
    let server = TestServer::seeded(&seed()).await;
    let valid = grant("api://orders");
    let saml = "urn:ietf:params:oauth:token-type:saml2";
    for (body, error, text) in [
        (
            "grant_type=password".to_owned(),
            "unsupported_grant_type",
            "grant_type 'password'".to_owned(),
        ),
        (
            format!("{valid}&fmi_path=private-value"),
            "invalid_request",
            "fmi_path".to_owned(),
        ),
        (
            format!("{valid}&requested_token_type={saml}"),
            "invalid_request",
            format!("requested_token_type '{saml}'"),
        ),
        (
            format!("{valid}&claims={{\"private\":1}}"),
            "invalid_request",
            "claims".to_owned(),
        ),
        (
            format!("{valid}&client_assertion=x"),
            "invalid_request",
            "two methods of client authentication in one request".to_owned(),
        ),
    ] {
        let answer = server.client.token(TENANT, &body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer.header("x-ms-clientdata"), None);
        let found = answer.json();
        assert_eq!(found["error"], error, "{body}");
        assert_eq!(found["error_codes"], json!([]), "{body}");
        let description = found["error_description"]
            .as_str()
            .expect("there is a text");
        let start = format!("fakedoor does not emulate {text}. Trace ID: ");
        assert!(description.starts_with(&start), "{description}");
    }
    let shared = server.client.token("common", &valid).await;
    assert_eq!(shared.json()["error"], "invalid_request");
    assert_eq!(shared.json()["error_codes"], json!([]));
}

#[tokio::test]
async fn client_can_authenticate_with_http_basic_in_place_of_the_body() {
    let mut seed = seed();
    seed["tenants"][0]["applications"][0]["passwordCredentials"][0]["secretText"] =
        json!("a b:%&\"+");
    let server = TestServer::seeded(&seed).await;
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let body = "grant_type=client_credentials&scope=api://orders/.default";
    let encoded = BASE64_STANDARD.encode(format!("{CLIENT}:a+b%3A%25%26%22%2B"));
    let authorization = format!("Basic {encoded}");
    let headers = [
        ("content-type", FORM),
        ("authorization", authorization.as_str()),
    ];
    let post = async |body: &str| {
        server
            .client
            .send(Method::POST, &path, &headers, body)
            .await
    };
    assert_eq!(post(body).await.status, StatusCode::OK);
    let both = post(&format!("{body}&client_secret=x")).await;
    assert_eq!(both.json()["error_codes"], json!([]));
    let same_client = post(&format!("{body}&client_id={}", CLIENT.to_ascii_uppercase())).await;
    assert_eq!(same_client.status, StatusCode::OK);
    let other_client = post(&format!("{body}&client_id={API}")).await;
    assert_eq!(other_client.json()["error_codes"], json!([]));
    for broken in ["Basic ?", "Basic", "Basic \u{e9}"] {
        let headers = [("content-type", FORM), ("authorization", broken)];
        let refused = server
            .client
            .send(Method::POST, &path, &headers, body)
            .await;
        assert_eq!(
            refused.json()["error_codes"],
            json!([9_002_313]),
            "{broken}"
        );
    }
}

#[tokio::test]
async fn emulated_clock_moves_token_times_error_times_and_secret_expiry() {
    let server = TestServer::seeded(&seed()).await;
    let clock_path = format!("/tenants/{TENANT}/clock");
    let clock = server
        .client
        .get(&format!("/_fakedoor/v1{clock_path}"))
        .await;
    assert_eq!(clock.json()["offsetSeconds"], 0);
    let year = 365 * 24 * 3600;
    let end = "2099-01-01T00:00:00+01:00";
    let secrets = json!({"passwordCredentials": [{"secretText": SECRET, "endDateTime": end}]});
    let application = format!("/tenants/{TENANT}/applications/{CLIENT}");
    let changed = server
        .client
        .control(Method::PATCH, &application, &secrets)
        .await;
    assert_eq!(
        changed.json()["passwordCredentials"][0]["endDateTime"],
        "2098-12-31T23:00:00Z"
    );
    let [_, before] = token_parts(&server.client.token(TENANT, &grant("api://orders")).await);

    let advance = format!("{clock_path}/advance");
    let moved = server
        .client
        .control(Method::POST, &advance, &json!({"seconds": year}))
        .await;
    assert_eq!(moved.json()["offsetSeconds"], year);
    let [_, after] = token_parts(&server.client.token(TENANT, &grant("api://orders")).await);
    let passed =
        after["iat"].as_i64().expect("a number") - before["iat"].as_i64().expect("a number");
    assert!((year..year + 60).contains(&passed), "{passed}");

    server
        .client
        .control(Method::POST, &advance, &json!({"seconds": 80 * year}))
        .await;
    let expired = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    let error = expired.json();
    assert_eq!(error["error_codes"], json!([7_000_222]));
    let timestamp = error["timestamp"].as_str().expect("there is a time");
    assert!(timestamp > "2099-01-01 00:00:00Z", "{timestamp}");
}

#[tokio::test]
async fn tenants_with_the_same_client_id_accept_only_their_own_secrets() {
    let other = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let mut seed = seed();
    let mut second = seed["tenants"][0].clone();
    second["id"] = json!(other);
    second["domains"] = json!(["beta.test"]);
    second["applications"][0]["passwordCredentials"][0]["secretText"] = json!("other-secret");
    seed["tenants"]
        .as_array_mut()
        .expect("an array")
        .push(second);
    let server = TestServer::seeded(&seed).await;
    let own = grant("api://orders");
    let others = own.replace(SECRET, "other-secret");
    for (tenant, valid, invalid) in [(TENANT, &own, &others), (other, &others, &own)] {
        let accepted = server.client.token(tenant, valid).await;
        let claims = validate(&server.client, &server.base, tenant, API, &accepted)
            .await
            .expect("the token is valid in its tenant");
        assert_eq!(claims["tid"], tenant);
        let refused = server.client.token(tenant, invalid).await;
        assert_eq!(refused.json()["error_codes"], json!([7_000_215]));
    }
    let advance = format!("/tenants/{other}/clock/advance");
    server
        .client
        .control(Method::POST, &advance, &json!({"seconds": 1000}))
        .await;
    let clock = server
        .client
        .get(&format!("/_fakedoor/v1/tenants/{TENANT}/clock"))
        .await;
    assert_eq!(clock.json()["offsetSeconds"], 0);
}

#[tokio::test]
async fn client_capability_needs_the_setting_and_the_request() {
    let mut seed = seed();
    seed["tenants"][0]["applications"][1]["optionalClaims"] =
        json!({"accessToken": [{"name": "xms_cc"}]});
    let server = TestServer::seeded(&seed).await;
    let plain = grant("api://orders");
    let claims = r#"{"access_token":{"xms_cc":{"values":["CP1"]}}}"#;
    let [_, with] = token_parts(
        &server
            .client
            .token(TENANT, &format!("{plain}&claims={claims}"))
            .await,
    );
    assert_eq!(with["xms_cc"], json!(["cp1"]));
    let [_, without] = token_parts(&server.client.token(TENANT, &plain).await);
    assert_eq!(without.get("xms_cc"), None);
}

#[tokio::test]
async fn microsoft_graph_token_cannot_be_validated_like_the_token_of_an_api() {
    let server = TestServer::seeded(&seed()).await;
    let graph = "https://graph.microsoft.com";
    let answer = server.client.token(TENANT, &grant(graph)).await;
    let [header, claims] = token_parts(&answer);
    assert_eq!(claims["aud"], graph);
    assert!(header["nonce"].is_string());
    let error = validate(&server.client, &server.base, TENANT, graph, &answer)
        .await
        .expect_err("the signature covers another header");
    assert_eq!(
        error.kind(),
        &jsonwebtoken::errors::ErrorKind::InvalidSignature
    );
}

#[tokio::test]
async fn other_methods_than_post_get_a_page_and_preflight_gets_its_headers() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let page = server.client.send(Method::PUT, &path, &[], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    let text =
        "AADSTS900561: The endpoint only accepts POST, OPTIONS requests. Received a PUT request.";
    assert!(page.text.contains(text), "{}", page.text);

    let preflight = server.client.send(Method::OPTIONS, &path, &[], "").await;
    assert_eq!(preflight.status, StatusCode::OK);
    assert_eq!(preflight.text, "");
    for (name, value) in [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-methods", "POST, OPTIONS"),
        (
            "access-control-expose-headers",
            "Content-Length,Content-Encoding,x-ms-request-id",
        ),
    ] {
        assert_eq!(preflight.header(name), Some(value));
    }
}

#[tokio::test]
async fn body_that_is_no_form_counts_as_empty_and_one_over_the_limit_is_refused() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let headers = [("content-type", "application/json")];
    let json_body = server
        .client
        .send(Method::POST, &path, &headers, &grant("api://orders"))
        .await;
    assert_eq!(json_body.json()["error_codes"], json!([900_144]));

    let large = format!(
        "{}&padding={}",
        grant("api://orders"),
        "x".repeat(64 * 1024)
    );
    let refused = server.client.token(TENANT, &large).await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(refused.json()["error_codes"], json!([]));
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn only_spaces_separate_scopes_and_alone_they_count_as_no_scope() {
    let server = TestServer::seeded(&seed()).await;
    let body = grant("api://orders");
    let with = |scope: &str| body.replace("api://orders/.default", scope);
    for (scope, code) in [
        ("api://orders/.default++openid+", None),
        ("api://orders/.default%09openid", Some(1_002_012)),
        ("api://orders/.default%C2%A0openid", Some(1_002_012)),
        ("+", Some(90014)),
        ("%09", Some(1_002_012)),
    ] {
        let answer = server.client.token(TENANT, &with(scope)).await;
        let expected = code.map_or(Value::Null, |code| json!([code]));
        assert_eq!(answer.json()["error_codes"], expected, "{scope}");
    }
}
