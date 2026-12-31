use std::time::Duration;

use fakedoor_server::{Config, Limits};
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::support::{
    API, CLIENT, Client, SECRET, SOME_TIME, TENANT, TestServer, seed, with_marked_times,
};
use crate::token::grant;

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
    let key_id = &application["passwordCredentials"][0]["keyId"];
    let without_secret = json!([{"keyId": key_id, "displayName": null,
        "hint": &secret[..3], "startDateTime": SOME_TIME, "endDateTime": null}]);
    assert_eq!(
        with_marked_times(read["passwordCredentials"].clone()),
        without_secret
    );
    let list = get(&server.client, &format!("/tenants/{id}/applications")).await;
    assert_eq!(list["value"][0], read);
}

#[tokio::test]
async fn change_with_the_credentials_of_a_response_keeps_their_secrets() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/tenants/{TENANT}/applications/{CLIENT}");
    let mut application = get(&server.client, &path).await;
    let kept = application["passwordCredentials"][0].clone();
    let with_another = json!([kept, {}]);
    application["passwordCredentials"] = with_another;
    let changed = server
        .client
        .control(Method::PATCH, &path, &application)
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text);
    let credentials = &changed.json()["passwordCredentials"];
    assert_eq!(credentials[0], kept);
    let new = credentials[1]["secretText"]
        .as_str()
        .expect("the new secret");
    for secret in [SECRET, new] {
        let body = format!(
            "grant_type=client_credentials&client_id={CLIENT}&client_secret={secret}&scope=api://orders/.default"
        );
        let token = server.client.token(TENANT, &body).await;
        assert_eq!(token.status, StatusCode::OK, "{}", token.text);
    }
    let mut read = kept.clone();
    read["secretText"] = json!("new");
    let replaced = json!({"passwordCredentials": [read]});
    let changed = server.client.control(Method::PATCH, &path, &replaced).await;
    let shown = &changed.json()["passwordCredentials"][0];
    assert_eq!(shown["keyId"], kept["keyId"]);
    assert_eq!(shown["secretText"], "new");
    let twice =
        json!({"passwordCredentials": [{"keyId": kept["keyId"]}, {"keyId": kept["keyId"]}]});
    let outdated = json!({"passwordCredentials": [kept]});
    let unknown = json!({"passwordCredentials": [{"keyId": TENANT}]});
    let cases = [
        (twice, 409, "passwordCredentials[1].keyId: "),
        (unknown, 400, "passwordCredentials[0].keyId: "),
        (outdated, 400, "passwordCredentials[0].hint: "),
    ];
    assert_refused(&server.client, Method::PATCH, &path, &cases).await;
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
    assert_eq!(
        with_marked_times(first.json()),
        with_marked_times(second.json())
    );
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
    let cleared = json!({
        "passwordCredentials": null,
        "appRoles": null,
        "optionalClaims": {"accessToken": null},
    });
    let filled = json!({
        "passwordCredentials": [{}],
        "appRoles": [{"value": "a"}],
        "optionalClaims": {"accessToken": [{"name": "upn"}]},
    });
    for change in [filled, cleared] {
        let changed = server.client.control(Method::PATCH, &path, &change).await;
        assert_eq!(changed.status, StatusCode::OK, "{}", changed.text);
    }
    let read = get(&server.client, &path).await;
    for list in [
        "/passwordCredentials",
        "/appRoles",
        "/optionalClaims/accessToken",
    ] {
        assert_eq!(read.pointer(list), Some(&json!([])), "{list}");
    }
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
            json!({"identifierUris": ["api://a", "api://a"]}),
            409,
            "identifierUris[1]: ",
        ),
        (
            json!({"signInAudience": "AzureADMultipleOrgs"}),
            400,
            "signInAudience: expected",
        ),
        (
            json!({"passwordCredentials": [{"secretText": ""}]}),
            400,
            "passwordCredentials[0].secretText: ",
        ),
        (
            json!({"appRoles": [{"value": "a b"}]}),
            400,
            "appRoles[0].value: ",
        ),
        (
            json!({"appRoles": [{"value": "a", "isEnabled": false}]}),
            400,
            "appRoles[0].isEnabled: ",
        ),
        (
            json!({"appRoles": [{"value": "a", "allowedMemberTypes": []}]}),
            400,
            "appRoles[0].allowedMemberTypes: ",
        ),
        (
            json!({"appRoles": [{"id": API, "value": "a"}, {"id": API, "value": "b"}]}),
            409,
            "appRoles[1].id: ",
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
async fn domain_is_a_name_that_no_other_path_has() {
    let server = TestServer::start(Config::default()).await;
    let many: Vec<_> = (0..1001).map(|number| format!("d{number}.test")).collect();
    let cases = [
        (json!({"domains": ["a b.test"]}), 400, "domains[0]: "),
        (json!({"domains": ["a", "Common"]}), 400, "domains[1]: "),
        (json!({"domains": [TENANT]}), 400, "domains[0]: "),
        (json!({"domains": ["beta"]}), 400, "domains[0]: "),
        (json!({"domains": ["v1.0"]}), 400, "domains[0]: "),
        (json!({"domains": ["V2"]}), 400, "domains[0]: "),
        (
            json!({"domains": ["x.test", "X.test"]}),
            409,
            "domains[1]: ",
        ),
        (json!({"domains": many}), 400, "a tenant has at most 1000 "),
    ];
    assert_refused(&server.client, Method::POST, "/tenants", &cases).await;
    let one_label = json!({"domains": ["alpha"]});
    let created = server
        .client
        .control(Method::POST, "/tenants", &one_label)
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
}

#[tokio::test]
async fn role_ends_with_its_assignment_and_tokens_with_the_service_principal() {
    let mut seed = seed();
    let object = |last: u8| format!("c0000000-0000-4000-8000-00000000000{last}");
    let tenant = &mut seed["tenants"][0];
    tenant["applications"][1]["appRoles"] = json!([
        {"id": object(3), "value": "Orders.Read"},
        {"id": object(4), "value": "Orders.Ask", "allowedMemberTypes": ["User"]},
    ]);
    tenant["servicePrincipals"] =
        json!([{"appId": CLIENT, "id": object(1)}, {"appId": API, "id": object(2)}]);
    let server = TestServer::seeded(&seed).await;
    let assignment = |principal: u8, resource: u8, role: u8| json!({"principalId": object(principal), "resourceId": object(resource), "appRoleId": object(role)});
    let assignments = "/appRoleAssignments";
    let valid = assignment(1, 2, 3);
    let created = server
        .client
        .change(Method::POST, assignments, &valid)
        .await;
    let created = created.json();
    let cases = [
        (assignment(9, 2, 3), 400, "principalId: "),
        (assignment(1, 9, 3), 400, "resourceId: "),
        (assignment(1, 2, 4), 400, "appRoleId: "),
        (valid.clone(), 409, ""),
    ];
    let root = format!("/tenants/{TENANT}");
    let path = format!("{root}{assignments}");
    assert_refused(&server.client, Method::POST, &path, &cases).await;

    let one = format!("{path}/{}", created["id"].as_str().expect("an ID"));
    assert_eq!(get(&server.client, &one).await, created);
    let changed = server.client.control(Method::PATCH, &one, &valid).await;
    assert_eq!(changed.status, StatusCode::METHOD_NOT_ALLOWED);

    let body = grant("api://orders");
    let codes = async || {
        let answer = server.client.token(TENANT, &body).await;
        answer.json()["error_codes"].clone()
    };
    let principal = |app_id: &str| format!("/servicePrincipals/{app_id}");
    let required = json!({"appRoleAssignmentRequired": true});
    server
        .client
        .change(Method::PATCH, &principal(API), &required)
        .await;
    assert_eq!(codes().await, Value::Null);
    for (deleted, code) in [
        (one.replace(&root, ""), 501_051),
        (principal(CLIENT), 7_000_229),
    ] {
        if code == 7_000_229 {
            server
                .client
                .change(Method::POST, assignments, &valid)
                .await;
            assert_eq!(codes().await, Value::Null);
        }
        server
            .client
            .change(Method::DELETE, &deleted, &Value::Null)
            .await;
        assert_eq!(codes().await, json!([code]));
    }
}

#[tokio::test]
async fn limits_on_tenants_objects_and_bodies_are_errors() {
    let limits = Limits::default()
        .with_tenants(1)
        .with_objects_per_tenant(2)
        .with_injected_delay(Duration::from_millis(100));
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
    let faults = format!("/tenants/{TENANT}/faults");
    let delay = |milliseconds: u32| json!({"outcome": {"delayMs": milliseconds}});
    let large = json!({"displayName": "x".repeat(200)});
    for (path, body, status, code) in [
        (
            "/tenants",
            json!({}),
            StatusCode::BAD_REQUEST,
            "limitExceeded",
        ),
        (applications.as_str(), json!({}), StatusCode::CREATED, ""),
        (&faults, delay(100), StatusCode::CREATED, ""),
        (
            &faults,
            delay(101),
            StatusCode::BAD_REQUEST,
            "invalidRequest",
        ),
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
    let created = get(&server.client, &applications).await;
    let id = created["value"][0]["appId"].as_str().expect("an ID");
    let tenant = format!("/tenants/{TENANT}");
    for (deleted, collection) in [
        (format!("{applications}/{id}"), applications.as_str()),
        (tenant, "/tenants"),
    ] {
        let client = &server.client;
        client.control(Method::DELETE, &deleted, &Value::Null).await;
        let answer = client.control(Method::POST, collection, &json!({})).await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    }
}

#[tokio::test]
async fn delay_limit_outside_the_range_of_a_fault_is_named_as_what_applies() {
    for (limit, sent, reason) in [
        (Duration::ZERO, 1, "the server allows no delay"),
        (Duration::MAX, 0, "expected a number from 1 to 4294967295"),
    ] {
        let config = Config::default()
            .with_seed(seed().to_string().into_bytes())
            .with_limits(Limits::default().with_injected_delay(limit));
        let server = TestServer::start(config).await;
        let path = format!("/tenants/{TENANT}/faults");
        let fault = json!({"outcome": {"delayMs": sent}});
        let answer = server.client.control(Method::POST, &path, &fault).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.text.contains(reason), "{}", answer.text);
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
        (Method::GET, &format!("{tenant}/nothing"), 404, "notFound"),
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
    let too_far = "seconds: the clock cannot pass the year 9999";
    let cases = [
        (
            json!({"seconds": -1}),
            400,
            "seconds: expected a whole number",
        ),
        (json!({"seconds": u64::MAX}), 400, too_far),
        (json!({"seconds": 253_402_300_799_u64}), 400, too_far),
    ];
    assert_refused(&server.client, Method::POST, &path, &cases).await;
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
