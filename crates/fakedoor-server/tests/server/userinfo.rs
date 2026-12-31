use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::code::{ADA, claims, seed_with_public_client, tokens};
use crate::mint::mint;
use crate::support::{Answer, CLIENT, TENANT, TestServer};
use crate::token::grant;

const PATH: &str = "/oidc/userinfo";
const GRAPH_SCOPES: [(&str, &str); 1] = [("scope", "openid profile email")];

pub(crate) async fn ask(server: &TestServer, method: Method, token: &str) -> Answer {
    let header = format!("Bearer {token}");
    server
        .client
        .send(method, PATH, &[("authorization", &header)], "")
        .await
}

fn assert_unauthorized(answer: &Answer) {
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.text);
    assert_eq!(answer.header("www-authenticate"), Some("Bearer"));
    let body = answer.json();
    let inner = &body["error"]["innerError"];
    let id = answer.header("x-ms-request-id").expect("there is an ID");
    assert_eq!(
        answer.text,
        format!(
            r#"{{"error":{{"code":"InvalidAuthenticationToken","message":{},"innerError":{{"date":{},"request-id":"{id}","client-request-id":{}}}}}}}"#,
            body["error"]["message"], inner["date"], inner["client-request-id"]
        )
    );
}

#[tokio::test]
async fn granted_scopes_decide_what_user_info_shows() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = tokens(&server, &GRAPH_SCOPES, &[]).await;
    let subject = claims(&answer, "id_token")["sub"].clone();
    let subject = subject.as_str().expect("the subject is text");
    let token = answer.text_field("access_token");
    for method in [Method::GET, Method::POST] {
        let described = ask(&server, method, &token).await;
        assert_eq!(described.status, StatusCode::OK);
        assert_eq!(
            described.text,
            format!(
                r#"{{"sub":"{subject}","name":"Ada Example","family_name":"Example","given_name":"Ada","email":"ada@alpha.test"}}"#
            )
        );
    }

    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = tokens(&server, &[("scope", "openid")], &[]).await;
    let described = ask(&server, Method::GET, &answer.text_field("access_token")).await;
    let described = described.json();
    let fields = described.as_object().expect("the body is an object");
    assert_eq!(fields.keys().collect::<Vec<_>>(), ["sub"]);
}

#[tokio::test]
async fn token_that_is_not_a_valid_one_for_microsoft_graph_is_refused() {
    let mut seed = seed_with_public_client();
    let api = &mut seed["tenants"][0]["applications"][1]["api"];
    api["oauth2PermissionScopes"] = json!([{"value": "read"}, {"value": "openid"}]);
    api["requestedAccessTokenVersion"] = json!(1);
    let server = TestServer::seeded(&seed).await;
    assert_unauthorized(&server.client.get(PATH).await);
    for text in ["", "x", "a.b.c", "e30.e30.e30"] {
        assert_unauthorized(&ask(&server, Method::GET, text).await);
    }
    let without_openid = tokens(&server, &[("scope", "User.Read")], &[]).await;
    let without_openid = without_openid.text_field("access_token");
    assert_unauthorized(&ask(&server, Method::GET, &without_openid).await);
    let scope = "openid api://orders/read api://orders/openid";
    let for_api = tokens(&server, &[("scope", scope)], &[]).await;
    for name in ["access_token", "id_token"] {
        assert_unauthorized(&ask(&server, Method::GET, &for_api.text_field(name)).await);
    }
    let app_only = grant("https://graph.microsoft.com");
    let app_only = server.client.token(TENANT, &app_only).await;
    assert_unauthorized(&ask(&server, Method::GET, &app_only.text_field("access_token")).await);

    let valid = tokens(&server, &GRAPH_SCOPES, &[])
        .await
        .text_field("access_token");
    let (signed, _) = valid.rsplit_once('.').expect("a token has parts");
    let other = for_api.text_field("access_token");
    let (_, signature) = other.rsplit_once('.').expect("a token has parts");
    let forged = format!("{signed}.{signature}");
    assert_unauthorized(&ask(&server, Method::GET, &forged).await);

    let advance = json!({"seconds": 3500});
    server
        .client
        .change(Method::POST, "/clock/advance", &advance)
        .await;
    assert_eq!(
        ask(&server, Method::GET, &valid).await.status,
        StatusCode::OK
    );
    server
        .client
        .change(Method::POST, "/clock/advance", &json!({"seconds": 1901}))
        .await;
    assert_unauthorized(&ask(&server, Method::GET, &valid).await);
}

#[tokio::test]
async fn token_without_an_object_id_finds_its_user_by_the_subject() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = tokens(&server, &GRAPH_SCOPES, &[]).await;
    let subject = claims(&token, "access_token")["sub"].clone();
    let claims = json!({"scp": "openid", "oid": null, "sub": subject});
    let changes = json!({"resource": "https://graph.microsoft.com", "claims": claims});
    let minted = mint(&server.client, changes).await;
    let fault = json!({"match": {"userId": ADA}, "outcome": {"status": 503}});
    server.client.change(Method::POST, "/faults", &fault).await;
    for expected in [StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK] {
        assert_eq!(ask(&server, Method::GET, &minted).await.status, expected);
    }
}

#[tokio::test]
async fn token_of_a_client_without_a_service_principal_is_refused() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = tokens(&server, &GRAPH_SCOPES, &[])
        .await
        .text_field("access_token");
    server
        .client
        .change(
            Method::DELETE,
            &format!("/applications/{CLIENT}"),
            &Value::Null,
        )
        .await;
    assert_unauthorized(&ask(&server, Method::GET, &token).await);
}

#[tokio::test]
async fn token_of_a_disabled_user_is_refused() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = tokens(&server, &GRAPH_SCOPES, &[])
        .await
        .text_field("access_token");
    let disabled = json!({"accountEnabled": false});
    server
        .client
        .change(Method::PATCH, &format!("/users/{ADA}"), &disabled)
        .await;
    assert_unauthorized(&ask(&server, Method::GET, &token).await);
}

#[tokio::test]
async fn user_info_uses_the_faults_and_the_log_of_the_tenant_in_its_token() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let token = tokens(&server, &GRAPH_SCOPES, &[])
        .await
        .text_field("access_token");
    server
        .client
        .change(Method::DELETE, "/requests", &Value::Null)
        .await;
    for fault in [
        json!({"outcome": {"aadsts": 53003}}),
        json!({"match": {"userId": ADA, "resource": "https://graph.microsoft.com"},
            "outcome": {"status": 503}}),
    ] {
        server.client.change(Method::POST, "/faults", &fault).await;
    }
    let failed = ask(&server, Method::GET, &token).await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        ask(&server, Method::GET, &token).await.status,
        StatusCode::OK
    );
    let log = server.client.read("/requests").await;
    let of = |name: &str| [&log["value"][0][name], &log["value"][1][name]].map(Value::clone);
    assert_eq!(of("status"), [503, 200]);
    assert_eq!(of("path"), [PATH, PATH]);
    assert_eq!(of("clientId"), [CLIENT, CLIENT]);
    assert!(!log.to_string().contains(&token), "{log}");
}

#[tokio::test]
async fn user_info_has_only_two_methods() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    for method in [Method::HEAD, Method::PUT] {
        let answer = server.client.send(method, PATH, &[], "").await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(answer.header("allow"), Some("GET, POST"));
    }
}

#[tokio::test]
async fn user_info_repeats_the_request_id_of_the_query() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let path = format!("{PATH}?client-request-id={ADA}");
    let answer = server.client.get(&path).await;
    assert_eq!(answer.header("client-request-id"), Some(ADA));
    let inner = &answer.json()["error"]["innerError"];
    assert_eq!(inner["client-request-id"], ADA);
}
