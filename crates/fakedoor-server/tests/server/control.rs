use fakedoor_server::{Config, Limits};
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::support::{API, CLIENT, Client, SECRET, TENANT, TestServer, seed};

async fn get(client: &Client, path: &str) -> Value {
    let answer = client.get(&format!("/_fakedoor/v1{path}")).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text);
    answer.json()
}

#[tokio::test]
async fn created_tenant_has_its_authority_and_generated_values() {
    let server = TestServer::start(Config::default()).await;
    let body = json!({"domains": ["alpha.test"], "applications": [{"passwordCredentials": [{}]}]});
    let created = server.client.control(Method::POST, "/tenants", &body).await;
    assert_eq!(created.status, StatusCode::CREATED);
    let tenant = created.json();
    let id = tenant["id"].as_str().expect("the tenant has an ID");
    assert_eq!(tenant["authority"], format!("{}/{id}", server.base));
    let application = &tenant["applications"][0];
    let secret = application["passwordCredentials"][0]["secretText"]
        .as_str()
        .expect("the secret is shown once");
    assert_eq!(secret.len(), 40);

    let listed = get(&server.client, "/tenants").await;
    assert_eq!(listed["value"][0]["id"], id);
    let app_id = application["appId"].as_str().expect("there is a client ID");
    let read = get(
        &server.client,
        &format!("/tenants/{id}/applications/{app_id}"),
    )
    .await;
    assert_eq!(read["passwordCredentials"], json!([{"endDateTime": null}]));
}

#[tokio::test]
async fn tenant_with_a_fixed_seed_repeats_its_values() {
    let server = TestServer::start(Config::default()).await;
    let body = json!({"seed": 7, "applications": [{"passwordCredentials": [{}]}]});
    let first = server.client.control(Method::POST, "/tenants", &body).await;
    let id = first.json()["id"].as_str().expect("an ID").to_owned();
    let again = server.client.control(Method::POST, "/tenants", &body).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    let path = format!("/tenants/{id}");
    let deleted = server
        .client
        .control(Method::DELETE, &path, &Value::Null)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let second = server.client.control(Method::POST, "/tenants", &body).await;
    assert_eq!(first.text, second.text);
}

#[tokio::test]
async fn change_sets_the_named_properties_and_null_restores_a_default() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/tenants/{TENANT}/applications/{API}");
    let change = json!({"displayName": "Renamed", "accessTokenLifetimeSeconds": null});
    let changed = server.client.control(Method::PATCH, &path, &change).await;
    assert_eq!(changed.status, StatusCode::OK);
    let read = get(&server.client, &path).await;
    assert_eq!(read, changed.json());
    assert_eq!(read["displayName"], "Renamed");
    assert_eq!(read["accessTokenLifetimeSeconds"], Value::Null);
    assert_eq!(read["identifierUris"], json!(["api://orders"]));
}

/// Sends each body and checks the status and the start of the message.
async fn assert_refused(client: &Client, method: Method, path: &str, cases: &[(Value, u16, &str)]) {
    for (body, status, message) in cases {
        let answer = client.control(method.clone(), path, body).await;
        assert_eq!(answer.status.as_u16(), *status, "{body}: {}", answer.text);
        let error = answer.json();
        let text = error["error"]["message"]
            .as_str()
            .expect("there is a message");
        assert!(text.starts_with(message), "{body}: {text}");
        assert!(!answer.text.contains(SECRET), "{}", answer.text);
    }
}

#[tokio::test]
async fn invalid_object_is_refused_with_the_name_of_its_field() {
    let server = TestServer::seeded(&seed()).await;
    let graph = "00000003-0000-0000-c000-000000000000";
    let applications = [
        (
            json!({"displayname": "x"}),
            400,
            "displayname: unknown field `displayname`",
        ),
        (json!({"appId": CLIENT}), 409, "appId: "),
        (json!({"appId": graph}), 409, "appId: "),
        (
            json!({"identifierUris": ["api://orders"]}),
            409,
            "identifierUris[0]: ",
        ),
        (
            json!({"identifierUris": ["orders"]}),
            400,
            "identifierUris[0]: ",
        ),
        (
            json!({"signInAudience": "AzureADMultipleOrgs"}),
            400,
            "signInAudience: expected",
        ),
    ];
    let path = format!("/tenants/{TENANT}/applications");
    assert_refused(&server.client, Method::POST, &path, &applications).await;
    let principals = [
        (
            json!({"appId": "99999999-0000-4000-8000-000000000000"}),
            400,
            "appId: ",
        ),
        (json!({"appId": API}), 409, "appId: "),
    ];
    let path = format!("/tenants/{TENANT}/servicePrincipals");
    assert_refused(&server.client, Method::POST, &path, &principals).await;
}

#[tokio::test]
async fn invalid_change_is_refused_as_a_whole() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/tenants/{TENANT}/applications/{API}");
    let before = get(&server.client, &path).await;
    let expiry = json!([{"secretText": SECRET, "endDateTime": SECRET}]);
    let cases = [
        (
            json!({"displayName": "x", "accessTokenLifetimeSeconds": 599}),
            400,
            "accessTokenLifetimeSeconds: ",
        ),
        (
            json!({"displayName": "x", "api": {"requestedAccessTokenVersion": 3}}),
            400,
            "api.requestedAccessTokenVersion: ",
        ),
        (
            json!({"optionalClaims": {"accessToken": [{"name": "aud"}]}}),
            400,
            "optionalClaims.accessToken[0].name: expected one of",
        ),
        (
            json!({"passwordCredentials": SECRET}),
            400,
            "passwordCredentials: expected an array",
        ),
        (
            json!({"passwordCredentials": expiry}),
            400,
            "passwordCredentials[0].endDateTime: ",
        ),
        (
            json!({"appRoles": [{"value": "a"}, {"value": "a"}]}),
            409,
            "appRoles[1].value: ",
        ),
        (json!({"appId": CLIENT}), 400, "appId: "),
        (json!({"api": [2]}), 400, "api: expected an object"),
    ];
    assert_refused(&server.client, Method::PATCH, &path, &cases).await;
    assert_eq!(get(&server.client, &path).await, before);
}

#[tokio::test]
async fn deleting_an_application_deletes_what_refers_to_it() {
    let mut seed = seed();
    let object = |last: u8| format!("c0000000-0000-4000-8000-00000000000{last}");
    let tenant = &mut seed["tenants"][0];
    tenant["applications"][1]["appRoles"] = json!([{"id": object(3), "value": "Orders.Read"}]);
    tenant["servicePrincipals"] =
        json!([{"appId": CLIENT, "id": object(1)}, {"appId": API, "id": object(2)}]);
    tenant["appRoleAssignments"] = json!([{"id": object(4), "principalId": object(1), "resourceId": object(2), "appRoleId": object(3)}]);
    let server = TestServer::seeded(&seed).await;
    let root = format!("/tenants/{TENANT}");
    let api = format!("{root}/applications/{API}");
    let lost = server
        .client
        .control(Method::PATCH, &api, &json!({"appRoles": []}))
        .await;
    assert_eq!(lost.status, StatusCode::CONFLICT);
    let deleted = server
        .client
        .control(Method::DELETE, &api, &Value::Null)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(
        get(&server.client, &format!("{root}/appRoleAssignments")).await["value"],
        json!([])
    );
    let principals = get(&server.client, &format!("{root}/servicePrincipals")).await;
    let left: Vec<_> = principals["value"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|principal| principal["appId"].clone())
        .collect();
    assert_eq!(
        left,
        [json!("00000003-0000-0000-c000-000000000000"), json!(CLIENT)]
    );
    let reused = json!({"id": object(4)});
    let created = server
        .client
        .control(Method::POST, &format!("{root}/applications"), &reused)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
}

#[tokio::test]
async fn domain_belongs_to_one_tenant_until_that_tenant_gives_it_up() {
    let server = TestServer::seeded(&seed()).await;
    let body = json!({"domains": ["Alpha.test"]});
    let taken = server.client.control(Method::POST, "/tenants", &body).await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    let path = format!("/tenants/{TENANT}");
    let refused = json!({"domains": ["gamma.test"], "v1Issuer": ""});
    let refused = server.client.control(Method::PATCH, &path, &refused).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        get(&server.client, &path).await["domains"],
        json!(["alpha.test"])
    );
    let change = json!({"domains": ["gamma.test"]});
    let changed = server.client.control(Method::PATCH, &path, &change).await;
    assert_eq!(changed.json()["domains"], json!(["gamma.test"]));
    let free = server.client.control(Method::POST, "/tenants", &body).await;
    assert_eq!(free.status, StatusCode::CREATED);
}

#[tokio::test]
async fn limits_on_tenants_objects_and_bodies_are_errors() {
    let limits = Limits::default().with_tenants(1).with_objects_per_tenant(2);
    let config = Config::default()
        .with_limits(limits)
        .with_control_body_bytes(200);
    let server = TestServer::start(config).await;
    let first = server
        .client
        .control(Method::POST, "/tenants", &json!({"id": TENANT}))
        .await;
    assert_eq!(first.status, StatusCode::CREATED);
    let applications = format!("/tenants/{TENANT}/applications");
    let large = json!({"displayName": "x".repeat(200)});
    for (path, body, status, code) in [
        (
            "/tenants",
            json!({}),
            StatusCode::BAD_REQUEST,
            "limitExceeded",
        ),
        (applications.as_str(), json!({}), StatusCode::CREATED, ""),
        (
            &applications,
            json!({}),
            StatusCode::BAD_REQUEST,
            "limitExceeded",
        ),
        (
            &applications,
            large,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payloadTooLarge",
        ),
    ] {
        let answer = server.client.control(Method::POST, path, &body).await;
        assert_eq!(answer.status, status, "{}", answer.text);
        if !code.is_empty() {
            assert_eq!(answer.json()["error"]["code"], code);
        }
    }
}

#[tokio::test]
async fn request_that_reaches_no_resource_gets_an_error_of_the_control_api() {
    let server = TestServer::seeded(&seed()).await;
    let form = [("content-type", crate::support::FORM)];
    let tenant = format!("/_fakedoor/v1/tenants/{TENANT}");
    let long = format!("/_fakedoor/v1/{}", "a".repeat(9000));
    for (method, path, status, code) in [
        (
            Method::POST,
            "/_fakedoor/v1/tenants",
            415,
            "unsupportedMediaType",
        ),
        (Method::GET, "/_fakedoor/v1", 404, "notFound"),
        (Method::GET, "/_fakedoor/v1/nothing", 404, "notFound"),
        (Method::GET, "/_fakedoor/v1/tenants/%ff", 404, "notFound"),
        (Method::GET, &format!("{tenant}/users"), 404, "notFound"),
        (
            Method::GET,
            &format!("{tenant}/applications/nothing"),
            404,
            "notFound",
        ),
        (
            Method::GET,
            "/_fakedoor/v1/tenants/alpha.test",
            404,
            "notFound",
        ),
        (Method::PUT, &tenant, 405, "methodNotAllowed"),
        (Method::GET, &long, 414, "uriTooLong"),
    ] {
        let answer = server.client.send(method, path, &form, "{}").await;
        assert_eq!(answer.status.as_u16(), status, "{path}");
        assert_eq!(answer.json()["error"]["code"], code, "{path}");
        assert_eq!(answer.header("access-control-allow-origin"), None);
    }
}

#[tokio::test]
async fn clock_only_moves_forward_and_not_past_the_year_9999() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/tenants/{TENANT}/clock/advance");
    for seconds in [json!(-1), json!(u64::MAX)] {
        let body = json!({"seconds": seconds});
        let answer = server.client.control(Method::POST, &path, &body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
    }
}

#[tokio::test]
async fn identifier_uri_is_free_again_after_its_application_gives_it_up() {
    let server = TestServer::seeded(&seed()).await;
    let applications = format!("/tenants/{TENANT}/applications");
    let api = format!("{applications}/{API}");
    let renamed = json!({"identifierUris": ["api://renamed"]});
    server.client.control(Method::PATCH, &api, &renamed).await;
    for (uri, status) in [
        ("api://orders", StatusCode::CREATED),
        ("api://renamed", StatusCode::CONFLICT),
    ] {
        let body = json!({"identifierUris": [uri]});
        let answer = server
            .client
            .control(Method::POST, &applications, &body)
            .await;
        assert_eq!(answer.status, status, "{uri}: {}", answer.text);
    }
}
