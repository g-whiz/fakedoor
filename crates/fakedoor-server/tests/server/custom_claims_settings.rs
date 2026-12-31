//! The settings of custom claims in the control API: extension properties of
//! users, optional claims, and claims mapping policies.

use hyper::{Method, StatusCode};
use serde_json::{Map, Value, json};

use crate::code::{ADA, seed_with_public_client};
use crate::support::{API, TENANT, TestServer};

pub(crate) const COST_CENTRE: &str = "extension_66666666777788889999aaaaaaaaaaaa_costCentre";
/// An extension that the web application defines.
pub(crate) const BADGE: &str = "extension_11111111222233334444555555555555_badge";

/// A list with one policy, whose `ClaimsSchema` is `schema`.
pub(crate) fn policies(schema: &Value) -> Value {
    policies_with(&json!({"ClaimsSchema": schema}))
}

/// A list with one policy, with `changes` to the fields of an empty one.
fn policies_with(changes: &Value) -> Value {
    let mut policy = json!({"Version": 1, "IncludeBasicClaimSet": "true", "ClaimsSchema": []});
    for (name, value) in changes.as_object().expect("an object") {
        policy[name] = value.clone();
    }
    let definition = json!({"ClaimsMappingPolicy": policy}).to_string();
    json!([{"displayName": "Orders claims", "definition": [definition]}])
}

/// Sends each body as a change of the object at `path`, and checks that the
/// answer is 400 with a message that starts with the given text.
async fn assert_refused(server: &TestServer, path: &str, cases: &[(Value, String)]) {
    let path = format!("/tenants/{TENANT}{path}");
    for (body, message) in cases {
        let answer = server.client.control(Method::PATCH, &path, body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
        let error = answer.json();
        assert_eq!(error["error"]["code"], "invalidRequest", "{body}");
        let text = error["error"]["message"].as_str().expect("a message");
        assert!(text.starts_with(message), "{body}: {text}");
    }
}

#[tokio::test]
async fn settings_that_were_read_can_be_sent_back_and_null_removes_them() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let entry = json!({"name": COST_CENTRE, "source": "user", "essential": true});
    let sent = json!({"name": "email", "source": null, "essential": null});
    for (path, change, shown, removal, default) in [
        (
            format!("/users/{ADA}"),
            json!({COST_CENTRE: "4711", BADGE: ""}),
            json!({COST_CENTRE: "4711"}),
            json!({COST_CENTRE: null}),
            json!({}),
        ),
        (
            format!("/applications/{API}"),
            json!({"api": {"acceptMappedClaims": true}}),
            json!({"api": {"acceptMappedClaims": true}}),
            json!({"api": null}),
            json!({"api": {"acceptMappedClaims": false}}),
        ),
        (
            format!("/applications/{API}"),
            json!({"optionalClaims": {"accessToken": [entry, sent]}}),
            json!({"optionalClaims": {"accessToken": [entry, {"name": "email"}]}}),
            json!({"optionalClaims": null}),
            json!({"optionalClaims": {"accessToken": []}}),
        ),
        (
            format!("/servicePrincipals/{API}"),
            json!({"claimsMappingPolicies": policies(&json!([{"Value": "x", "JwtClaimType": "y"}]))}),
            json!({"claimsMappingPolicies": policies(&json!([{"Value": "x", "JwtClaimType": "y"}]))}),
            json!({"claimsMappingPolicies": null}),
            json!({"claimsMappingPolicies": []}),
        ),
    ] {
        for (change, shown) in [(change, shown), (removal, default)] {
            server.client.change(Method::PATCH, &path, &change).await;
            let read = server.client.read(&path).await;
            for (name, value) in shown.as_object().expect("an object") {
                match value {
                    Value::Object(fields) => {
                        for (field, value) in fields {
                            assert_eq!(read[name][field], *value, "{path}: {name}.{field}");
                        }
                    }
                    value => assert_eq!(read[name], *value, "{path}: {name}"),
                }
            }
            assert_eq!(read.get(BADGE), None);
            let same = server.client.change(Method::PATCH, &path, &read).await;
            assert_eq!(same.json(), read, "{path}");
        }
        let read = server.client.read(&path).await;
        assert_eq!(read.get(COST_CENTRE), None);
    }
}

#[tokio::test]
async fn extension_property_that_breaks_a_rule_is_refused_by_its_name() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let app_id = "66666666777788889999aaaaaaaaaaaa";
    let mut cases: Vec<_> = [
        "extension_costCentre".to_owned(),
        format!("extension_{app_id}_"),
        format!("extension_{app_id}_cost-centre"),
        format!("extension_{app_id}_{}", "n".repeat(65)),
        format!("extension_{}_costCentre", app_id.to_uppercase()),
    ]
    .into_iter()
    .map(|name| {
        let message = format!("{name}: expected the form `extension_{{appId}}_{{name}}`, ");
        (json!({name: "x"}), message)
    })
    .collect();
    cases.push((
        json!({"displayname": "x"}),
        "displayname: unknown field `displayname`, expected one of `id`, ".to_owned(),
    ));
    for value in [json!(4711), json!(["4711"]), json!("x".repeat(1025))] {
        cases.push((
            json!({COST_CENTRE: value}),
            format!("{COST_CENTRE}: expected "),
        ));
    }
    assert_refused(&server, &format!("/users/{ADA}"), &cases).await;

    let twice = format!(r#"{{"{COST_CENTRE}":"a","{COST_CENTRE}":"b"}}"#);
    let path = format!("/_fakedoor/v1/tenants/{TENANT}/users/{ADA}");
    let headers = [("content-type", "application/json")];
    let answer = server
        .client
        .send(Method::PATCH, &path, &headers, &twice)
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.text.contains("duplicate field"), "{}", answer.text);
}

#[tokio::test]
async fn user_and_policy_can_reach_each_limit_and_one_more_extension_is_too_many() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let extension = |name: &str| format!("extension_66666666777788889999aaaaaaaaaaaa_{name}");
    let mut most: Map<_, _> = (1..100)
        .map(|number| (extension(&format!("n{number}")), json!("x")))
        .collect();
    most.insert(extension(&"n".repeat(64)), json!("x".repeat(1024)));
    let user = format!("/users/{ADA}");
    let most = json!(most);
    server.client.change(Method::PATCH, &user, &most).await;
    let read = server.client.read(&user).await;
    for (name, value) in most.as_object().expect("an object") {
        assert_eq!(read[name], *value, "{name}");
    }
    let path = format!("/tenants/{TENANT}{user}");
    let another = json!({extension("another"): "x"});
    let answer = server.client.control(Method::PATCH, &path, &another).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let error = &answer.json()["error"];
    assert_eq!(error["code"], "limitExceeded");
    assert_eq!(
        error["message"],
        "a user has at most 100 extension properties"
    );

    let mut schema: Vec<_> = (1..50)
        .map(|number| constant(&format!("c{number}")))
        .collect();
    schema.push(json!({"Value": "x".repeat(1024), "JwtClaimType": "long"}));
    let mut policies = policies(&json!(schema));
    let definition = policies[0]["definition"][0].as_str().expect("a text");
    let padding = " ".repeat(65536 - definition.len());
    policies[0]["definition"][0] = json!(format!("{definition}{padding}"));
    let body = json!({"claimsMappingPolicies": policies});
    let path = format!("/servicePrincipals/{API}");
    let changed = server.client.change(Method::PATCH, &path, &body).await;
    assert_eq!(changed.json()["claimsMappingPolicies"], policies);
}

#[tokio::test]
async fn optional_claim_with_the_wrong_source_or_application_is_refused() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let extension = |number: u32| {
        let name = format!("extension_66666666777788889999aaaaaaaaaaaa_n{number}");
        json!({"name": name, "source": "user"})
    };
    let ten: Vec<_> = (0..10).map(extension).collect();
    let both = json!({"optionalClaims": {"accessToken": ten, "idToken": ten}});
    let path = format!("/applications/{API}");
    server.client.change(Method::PATCH, &path, &both).await;
    let cases = [
        (json!([{"name": BADGE, "source": "user"}]), "[0].name: "),
        (
            json!([{"name": "extension_costCentre", "source": "user"}]),
            "[0].name: expected the form `extension_{appId}_{name}`, ",
        ),
        (json!([{"name": COST_CENTRE}]), "[0].source: "),
        (json!([{"name": "email", "source": "user"}]), "[0].source: "),
        (json!([{"name": "email"}, extension(10)]), "[1].name: "),
        (
            json!([{"name": COST_CENTRE, "source": "user", "additionalProperties": ["include_user_token"]}]),
            "[0].additionalProperties: ",
        ),
    ]
    .map(|(claims, place)| {
        let body = json!({"optionalClaims": {"idToken": claims}});
        (body, format!("optionalClaims.idToken{place}"))
    });
    assert_refused(&server, &path, &cases).await;
}

/// Fails unless each change of a policy is refused with an error that names the
/// field at fault within the policy.
async fn assert_policies_refused(cases: Vec<(Value, String)>) {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let cases: Vec<_> = cases
        .into_iter()
        .map(|(changes, message)| {
            let body = json!({"claimsMappingPolicies": policies_with(&changes)});
            let place = "claimsMappingPolicies[0].definition[0].ClaimsMappingPolicy";
            (body, format!("{place}.{message}"))
        })
        .collect();
    assert_refused(&server, &format!("/servicePrincipals/{API}"), &cases).await;
}

fn constant(name: &str) -> Value {
    json!({"Value": "x", "JwtClaimType": name})
}

#[tokio::test]
async fn application_has_one_policy_with_one_definition_and_microsoft_graph_has_none() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let path = format!("/servicePrincipals/{API}");
    for included in [json!("true"), json!("TRUE"), json!(true)] {
        let policies = policies_with(&json!({"IncludeBasicClaimSet": included}));
        let body = json!({"claimsMappingPolicies": policies});
        let changed = server.client.change(Method::PATCH, &path, &body).await;
        assert_eq!(changed.json()["claimsMappingPolicies"], policies);
    }
    let policy = policies(&json!([]))[0].take();
    let graph = "/servicePrincipals/00000003-0000-0000-c000-000000000000";
    for (path, list, place) in [
        (path.as_str(), json!([policy, policy]), ": "),
        (&path, json!([{"definition": []}]), "[0].definition: "),
        (
            &path,
            json!([{"definition": [" ".repeat(65537)]}]),
            "[0].definition[0]: expected at most ",
        ),
        (graph, json!([policy]), ": expected none"),
    ] {
        let message = format!("claimsMappingPolicies{place}");
        let cases = [(json!({"claimsMappingPolicies": list}), message)];
        assert_refused(&server, path, &cases).await;
    }
}

#[tokio::test]
async fn policy_outside_what_is_emulated_is_refused_by_the_field_at_fault() {
    let omission = "IncludeBasicClaimSet: the omission of the basic claim set is not emulated";
    let many: Vec<_> = (0..51)
        .map(|number| constant(&format!("c{number}")))
        .collect();
    let cases = [
        (json!({"Version": 2}), "Version: "),
        (json!({"IncludeBasicClaimSet": "false"}), omission),
        (json!({"IncludeBasicClaimSet": false}), omission),
        (
            json!({"IncludeBasicClaimSet": 1}),
            "IncludeBasicClaimSet: expected ",
        ),
        (
            json!({"ClaimsTransformation": []}),
            "ClaimsTransformation: claims transformations are not emulated",
        ),
        (
            json!({"ClaimsTransformations": null}),
            "ClaimsTransformations: claims transformations are not emulated",
        ),
        (json!({"GroupFilter": {}}), "GroupFilter: unknown field "),
        (json!({"ClaimsSchema": many}), "ClaimsSchema: "),
        (
            json!({"ClaimsSchema": [constant("a"), constant("a")]}),
            "ClaimsSchema[1].JwtClaimType: ",
        ),
    ];
    let cases = cases.map(|(changes, message)| (changes, message.to_owned()));
    assert_policies_refused(cases.into()).await;
}

#[tokio::test]
async fn entry_of_a_policy_that_breaks_a_rule_is_refused_by_the_field_at_fault() {
    let cases = [
        (
            json!({"Source": "company", "ID": "tenantcountry", "JwtClaimType": "a"}),
            ".Source: ",
        ),
        (
            json!({"Source": "user", "ID": "shoesize", "JwtClaimType": "a"}),
            ".ID: ",
        ),
        (
            json!({"Source": "user", "ExtensionID": "extension_x", "JwtClaimType": "a"}),
            ".ExtensionID: ",
        ),
        (json!({"Value": "", "JwtClaimType": "a"}), ".Value: "),
        (
            json!({"Value": "x".repeat(1025), "JwtClaimType": "a"}),
            ".Value: ",
        ),
        (constant("EMAIL"), ".JwtClaimType: "),
        (constant("a b"), ".JwtClaimType: "),
        (constant(""), ".JwtClaimType: "),
        (json!({"Value": "x"}), ": missing field `JwtClaimType`"),
        (
            json!({"Source": "user", "JwtClaimType": "a"}),
            ": expected either ",
        ),
        (
            json!({"Source": "user", "ID": "mail", "Value": "x", "JwtClaimType": "a"}),
            ": expected either ",
        ),
        (
            json!({"Value": "x", "JwtClaimType": "a", "TransformationID": "t"}),
            ".TransformationID: unknown field ",
        ),
    ];
    let cases = cases.map(|(entry, message)| {
        let changes = json!({"ClaimsSchema": [entry]});
        (changes, format!("ClaimsSchema[0]{message}"))
    });
    assert_policies_refused(cases.into()).await;
}
