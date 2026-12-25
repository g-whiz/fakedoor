use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::Browser;
use crate::code::{ADA, seed_with_public_client};
use crate::mint::mint;
use crate::support::{API, Answer, CLIENT, TENANT, TestServer};
use crate::token::{parts, validate_token};

pub(crate) const AGENT: &str = "33333333-3333-4333-8333-333333333333";
const AGENT_OBJECT: &str = "d0000000-0000-4000-8000-000000000001";
const OTHER_TENANT: &str = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

/// The seed with an agent identity whose blueprint is the web application.
pub(crate) fn seed_with_agent() -> Value {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["agentIdentities"] =
        json!([{"appId": AGENT, "id": AGENT_OBJECT, "blueprintAppId": CLIENT}]);
    seed
}

async fn control(server: &TestServer, method: Method, path: &str, body: &Value) -> Answer {
    let path = format!("/tenants/{TENANT}{path}");
    server.client.control(method, &path, body).await
}

#[tokio::test]
async fn agent_identity_is_created_read_and_deleted_but_never_changed() {
    let server = TestServer::seeded(&seed_with_agent()).await;
    let seeded = json!({"appId": AGENT, "id": AGENT_OBJECT, "blueprintAppId": CLIENT});
    let path = format!("/agentIdentities/{AGENT}");
    assert_eq!(server.client.read(&path).await, seeded);
    let blueprint = json!({"blueprintAppId": CLIENT});
    let created = control(&server, Method::POST, "/agentIdentities", &blueprint).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let created = created.json();
    assert_ne!(created["appId"], created["id"]);
    let list = server.client.read("/agentIdentities").await;
    let list = list["value"].as_array().expect("a list");
    assert_eq!(list.len(), 2);
    assert!(list.contains(&seeded) && list.contains(&created));

    let changed = control(&server, Method::PATCH, &path, &blueprint).await;
    assert_eq!(changed.status, StatusCode::METHOD_NOT_ALLOWED);
    for expected in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        let deleted = control(&server, Method::DELETE, &path, &Value::Null).await;
        assert_eq!(deleted.status, expected);
    }
    let again = control(&server, Method::POST, "/agentIdentities", &seeded).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text);

    let tenant = json!({"id": OTHER_TENANT, "applications": [{"appId": CLIENT}],
        "agentIdentities": [blueprint]});
    let tenant = server
        .client
        .control(Method::POST, "/tenants", &tenant)
        .await;
    assert_eq!(tenant.status, StatusCode::CREATED, "{}", tenant.text);
    let shown = &tenant.json()["agentIdentities"];
    assert_eq!(shown[0]["blueprintAppId"], CLIENT);
    let path = format!("/_fakedoor/v1/tenants/{OTHER_TENANT}/agentIdentities");
    assert_eq!(&server.client.get(&path).await.json()["value"], shown);
}

#[tokio::test]
async fn agent_identity_needs_a_blueprint_and_identifiers_of_its_own() {
    let server = TestServer::seeded(&seed_with_agent()).await;
    let graph = "00000003-0000-0000-c000-000000000000";
    for (path, body, status, field) in [
        (
            "/agentIdentities",
            json!({}),
            400,
            "missing field `blueprintAppId`",
        ),
        (
            "/agentIdentities",
            json!({"blueprintAppId": graph}),
            400,
            "blueprintAppId: ",
        ),
        (
            "/agentIdentities",
            json!({"blueprintAppId": CLIENT, "appId": API}),
            409,
            "appId: ",
        ),
        (
            "/agentIdentities",
            json!({"blueprintAppId": CLIENT, "appId": AGENT}),
            409,
            "appId: ",
        ),
        (
            "/agentIdentities",
            json!({"blueprintAppId": CLIENT, "id": ADA}),
            409,
            "id: ",
        ),
        ("/applications", json!({"appId": AGENT}), 409, "appId: "),
    ] {
        let answer = control(&server, Method::POST, path, &body).await;
        assert_eq!(answer.status.as_u16(), status, "{body}: {}", answer.text);
        let error = answer.json();
        let text = error["error"]["message"].as_str().expect("a message");
        assert!(text.starts_with(field), "{body}: {text}");
    }
}

#[tokio::test]
async fn agent_identities_end_with_their_blueprint() {
    let server = TestServer::seeded(&seed_with_agent()).await;
    let other = json!({"blueprintAppId": API});
    let kept = control(&server, Method::POST, "/agentIdentities", &other)
        .await
        .json();
    let path = format!("/applications/{CLIENT}");
    let deleted = control(&server, Method::DELETE, &path, &Value::Null).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let left = server.client.read("/agentIdentities").await;
    assert_eq!(left, json!({"value": [kept]}));
    let user = json!({"userPrincipalName": "new@alpha.test", "displayName": "New",
        "id": AGENT_OBJECT});
    let reused = control(&server, Method::POST, "/users", &user).await;
    assert_eq!(reused.status, StatusCode::CREATED, "{}", reused.text);
}

#[tokio::test]
async fn minted_token_of_an_agent_identity_says_for_whom_the_agent_acts() {
    let server = TestServer::seeded(&seed_with_agent()).await;
    for (request, facets) in [
        (json!({}), json!(["app", "11", "7"])),
        (json!({"userId": ADA}), json!(["user", null, "1"])),
        (json!({"agentUserId": ADA}), json!(["user", "13", null])),
    ] {
        let is_autonomous = request == json!({});
        let mut request = request;
        request["appId"] = json!(AGENT);
        let token = mint(&server.client, request).await;
        let claims = validate_token(&server.client, &server.base, TENANT, API, &token)
            .await
            .expect("the token is valid");
        let found = ["idtyp", "xms_sub_fct", "xms_idrel"].map(|name| claims.get(name));
        assert_eq!(json!(found), facets);
        assert_eq!(claims["xms_par_app_azp"], CLIENT);
        assert_eq!(claims["xms_act_fct"], "11");
        assert_eq!(claims.get("xms_tnt_fct"), None);
        assert_eq!(claims["azp"], AGENT);
        assert_eq!(claims["azpacr"], "2");
        let object = if is_autonomous { AGENT_OBJECT } else { ADA };
        assert_eq!(claims["oid"], object);
        assert_eq!(claims["sub"] == AGENT_OBJECT, is_autonomous);
        assert_eq!(claims.get("sid").is_none(), is_autonomous);
    }
    for (changes, reason) in [
        (
            json!({"userId": ADA, "agentUserId": ADA}),
            "a token has only one user",
        ),
        (json!({"agentUserId": AGENT}), "no user has this object ID"),
    ] {
        let mut body = json!({"appId": AGENT, "resource": API});
        let changes = changes.as_object().expect("an object").clone();
        body.as_object_mut().expect("an object").extend(changes);
        let refused = control(&server, Method::POST, "/tokens", &body).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        let message = format!("agentUserId: {reason}");
        assert!(refused.text.contains(&message), "{}", refused.text);
    }
}

#[tokio::test]
async fn version_1_token_of_an_agent_identity_has_the_same_facets() {
    let mut seed = seed_with_agent();
    seed["tenants"][0]["applications"][1]["api"]["requestedAccessTokenVersion"] = json!(1);
    let server = TestServer::seeded(&seed).await;
    let [_, claims] = parts(&mint(&server.client, json!({"appId": AGENT})).await);
    assert_eq!(claims["appid"], AGENT);
    assert_eq!(claims["appidacr"], "2");
    assert_eq!(claims["ver"], "1.0");
    assert_eq!(claims["xms_idrel"], "7");
}

#[tokio::test]
async fn sign_in_and_token_request_of_an_agent_identity_are_refused_as_not_emulated() {
    let server = TestServer::seeded(&seed_with_agent()).await;
    for grant in ["client_credentials", "authorization_code", "refresh_token"] {
        let body = format!(
            "grant_type={grant}&client_id={AGENT}&client_secret=x&scope=api://orders/.default"
        );
        let answer = server.client.token(TENANT, &body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{grant}");
        assert_eq!(answer.json()["error"], "invalid_request", "{grant}");
        let names_the_agent = answer.text.contains("client_id of an agent identity");
        assert!(names_the_agent, "{grant}: {}", answer.text);
    }
    let page = Browser::new(&server).open(&[("client_id", AGENT)]).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.text);
    assert!(page.text.contains("client_id of an agent identity"));
}
