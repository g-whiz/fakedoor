//! The custom claims in tokens: directory extensions, mapped claims, and
//! `xms_edov`.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hyper::{Method, StatusCode};
use serde_json::{Map, Value, json};

use crate::browser::{Browser, code};
use crate::code::{ADA, assert_refused, claims, redeem, seed_with_public_client, tokens};
use crate::custom_claims_settings::{BADGE, COST_CENTRE, policies};
use crate::mint::mint;
use crate::on_behalf_of::{BILLING, on_behalf_of, seed_with_chain};
use crate::refresh::{refresh, refresh_token};
use crate::support::{API, Answer, CLIENT, TENANT, TestServer};
use crate::token::{grant, parts, token_parts};
use crate::userinfo::ask;

const INVALID: &str = "invalid_request";
const SCOPE: &str = "openid offline_access api://orders/read";

/// Changes the object at `path`.
async fn change(server: &TestServer, path: &str, body: Value) {
    server.client.change(Method::PATCH, path, &body).await;
}

/// Decides whether the application `id` accepts mapped claims.
async fn accept(server: &TestServer, id: &str, accepts: bool) {
    let body = json!({"api": {"acceptMappedClaims": accepts}});
    change(server, &format!("/applications/{id}"), body).await;
}

/// Gives the application `id` a policy, which it accepts.
async fn map(server: &TestServer, id: &str, schema: Value) {
    accept(server, id, true).await;
    let body = json!({"claimsMappingPolicies": policies(&schema)});
    change(server, &format!("/servicePrincipals/{id}"), body).await;
}

/// The claims with these names, of which absent ones are left out.
fn selected(claims: &Value, names: &[&str]) -> Value {
    let found = names
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), claims.get(name)?.clone())));
    found.collect::<Map<_, _>>().into()
}

/// How often the payload of a token has the claim `name`.
fn occurrences(answer: &Answer, token: &str, name: &str) -> usize {
    let token = answer.text_field(token);
    let payload = token.split('.').nth(1).expect("a token has a payload");
    let payload = BASE64_URL_SAFE_NO_PAD.decode(payload).expect("base64url");
    let payload = String::from_utf8(payload).expect("text");
    payload.matches(&format!("\"{name}\":")).count()
}

#[tokio::test]
async fn each_token_has_the_extensions_and_the_mapped_claims_of_its_own_application() {
    const NAMES: [&str; 6] = [
        "extn.costCentre",
        "extn.badge",
        "employee",
        "cost",
        "region",
        "absent",
    ];
    let mut seed = seed_with_public_client();
    let tenant = &mut seed["tenants"][0];
    let ada = &mut tenant["users"][0];
    ada["employeeId"] = json!("1001");
    ada[COST_CENTRE] = json!("4711");
    ada[BADGE] = json!("B-7");
    let request = |name: &str| json!({"name": name, "source": "user"});
    tenant["applications"][0]["optionalClaims"] = json!({"idToken": [request(BADGE)]});
    tenant["applications"][0]["api"] = json!({"acceptMappedClaims": true});
    let api = &mut tenant["applications"][1];
    api["optionalClaims"] = json!({"accessToken": [request(COST_CENTRE)]});
    api["identifierUris"] = json!(["api://orders", "api://alpha.test/orders"]);
    api["api"]["acceptMappedClaims"] = json!(true);
    tenant["servicePrincipals"][0]["claimsMappingPolicies"] =
        policies(&json!([{"Value": "south", "JwtClaimType": "region"}]));
    tenant["servicePrincipals"][1]["claimsMappingPolicies"] = policies(&json!([
        {"Source": "user", "ID": "employeeid", "JwtClaimType": "employee"},
        {"Source": "user", "ExtensionID": BADGE, "JwtClaimType": "cost"},
        {"Source": "user", "ID": "department", "JwtClaimType": "absent"},
        {"Value": "north", "JwtClaimType": "region", "SamlClaimType": "urn:region"},
    ]));
    let server = TestServer::seeded(&seed).await;
    let scope = "openid api://alpha.test/orders/read";
    for version in [2, 1] {
        let path = format!("/applications/{API}");
        let body = json!({"api": {"requestedAccessTokenVersion": version}});
        change(&server, &path, body).await;
        let answer = tokens(&server, &[("scope", scope)], &[]).await;
        let expected = json!({"extn.costCentre": ["4711"], "employee": "1001", "cost": "B-7",
            "region": "north"});
        let access = claims(&answer, "access_token");
        assert_eq!(selected(&access, &NAMES), expected);
        let expected = json!({"extn.badge": ["B-7"], "region": "south"});
        assert_eq!(selected(&claims(&answer, "id_token"), &NAMES), expected);
    }

    let app_only = server
        .client
        .token(TENANT, &grant("api://alpha.test/orders"))
        .await;
    let [_, app_only] = token_parts(&app_only);
    let expected = json!({"region": "north"});
    assert_eq!(selected(&app_only, &NAMES), expected);
    let mut browser = Browser::new(&server);
    let answer = browser.sign_in(&[("scope", scope)], "Ben").await;
    let answer = redeem(&server, &code(&answer), &[]).await;
    assert_eq!(selected(&claims(&answer, "access_token"), &NAMES), expected);
}

#[tokio::test]
async fn policy_can_name_each_attribute_that_a_user_has() {
    let mut seed = seed_with_public_client();
    let ada = &mut seed["tenants"][0]["users"][0];
    let texts = [
        "city",
        "companyName",
        "country",
        "department",
        "displayName",
        "employeeId",
        "givenName",
        "jobTitle",
        "mail",
        "mailNickname",
        "mobilePhone",
        "officeLocation",
        "postalCode",
        "preferredLanguage",
        "state",
        "streetAddress",
        "surname",
    ];
    for name in texts {
        ada[name] = json!(format!("the {name}"));
    }
    ada["businessPhones"] = json!(["+1 555 0100", "+1 555 0101"]);
    ada["otherMails"] = json!(["first@beta.test", "second@beta.test"]);
    let server = TestServer::seeded(&seed).await;
    let mut expected: Map<_, _> = texts
        .iter()
        .map(|name| (name.to_ascii_lowercase(), json!(format!("the {name}"))))
        .collect();
    let user = server.client.read(&format!("/users/{ADA}")).await;
    for (id, value) in [
        ("accountenabled", json!("true")),
        ("createddatetime", user["createdDateTime"].clone()),
        ("ObjectID", json!(ADA)),
        ("othermail", json!("first@beta.test")),
        ("telephonenumber", json!("+1 555 0100")),
        ("userprincipalname", json!("ada@alpha.test")),
        ("usertype", json!("Member")),
    ] {
        expected.insert(id.to_owned(), value);
    }
    let schema: Vec<_> = expected
        .keys()
        .map(|id| json!({"Source": "user", "ID": id, "JwtClaimType": format!("a.{id}")}))
        .collect();
    map(&server, API, json!(schema)).await;
    let token = mint(&server.client, json!({"userId": ADA})).await;
    let [_, access] = parts(&token);
    for (id, value) in expected {
        assert_eq!(access[format!("a.{id}")], value, "{id}");
    }
}

#[tokio::test]
async fn mapped_name_replaces_the_usual_one_unless_the_user_lacks_the_attribute() {
    const NAMES: [&str; 3] = ["name", "given_name", "family_name"];
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let optional = json!([{"name": "given_name"}, {"name": "family_name"}]);
    let body = json!({"optionalClaims": {"accessToken": optional, "idToken": optional}});
    for id in [API, CLIENT] {
        change(&server, &format!("/applications/{id}"), body.clone()).await;
        let schema: Vec<_> = [
            ("city", "name"),
            ("state", "given_name"),
            ("country", "family_name"),
        ]
        .map(|(id, name)| json!({"Source": "user", "ID": id, "JwtClaimType": name}))
        .into();
        map(&server, id, json!(schema)).await;
    }
    let user = format!("/users/{ADA}");
    let mapped = json!({"name": "Ottawa", "given_name": "Ontario", "family_name": "Canada"});
    let usual = json!({"name": "Ada Example", "given_name": "Ada", "family_name": "Example"});
    let without_name = json!({"given_name": "Ada", "family_name": "Example"});
    let cities = json!({"city": "Ottawa", "state": "Ontario", "country": "Canada"});
    let nothing = json!({"city": null, "state": null, "country": null});
    let [without, with] =
        ["openid", "openid profile"].map(|scope| format!("{scope} api://orders/read"));
    for (values, scope, expected) in [
        (&nothing, &without, without_name),
        (&cities, &without, mapped.clone()),
        (&cities, &with, mapped),
        (&nothing, &with, usual),
    ] {
        change(&server, &user, values.clone()).await;
        let answer = tokens(&server, &[("scope", scope)], &[]).await;
        for token in ["access_token", "id_token"] {
            let found = claims(&answer, token);
            assert_eq!(selected(&found, &NAMES), expected, "{token}, {scope}");
            for name in NAMES {
                let count = usize::from(found.get(name).is_some());
                assert_eq!(occurrences(&answer, token, name), count, "{token}: {name}");
            }
        }
    }
}

#[tokio::test]
async fn application_that_does_not_accept_mapped_claims_gets_no_token_from_any_grant() {
    let server = TestServer::seeded(&seed_with_chain()).await;
    let empty = json!([]);
    let first = tokens(&server, &[("scope", SCOPE)], &[]).await;
    let old = refresh_token(&first);
    let for_orders = first.text_field("access_token");
    let mut browser = Browser::new(&server);
    let text = code(&browser.sign_in(&[("scope", SCOPE)], "Ada").await);
    for id in [API, CLIENT] {
        map(&server, id, empty.clone()).await;
        accept(&server, id, false).await;
        assert_refused(&redeem(&server, &text, &[]).await, INVALID, 50146);
        assert_refused(&refresh(&server, &old, &[]).await, INVALID, 50146);
        let app_only = server.client.token(TENANT, &grant("api://orders")).await;
        if id == API {
            assert_refused(&app_only, INVALID, 50146);
        } else {
            assert_eq!(app_only.status, StatusCode::OK, "{}", app_only.text);
        }
        accept(&server, id, true).await;
    }
    let answer = redeem(&server, &text, &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);

    map(&server, BILLING, empty).await;
    accept(&server, BILLING, false).await;
    let exchanged = on_behalf_of(&server, &for_orders, &[]).await;
    assert_refused(&exchanged, INVALID, 50146);
    let no_grant = on_behalf_of(&server, &for_orders, &[("scope", "api://billing/write")]).await;
    assert_refused(&no_grant, "invalid_grant", 65001);
    accept(&server, BILLING, true).await;
    let exchanged = on_behalf_of(&server, &for_orders, &[]).await;
    assert_refused(&exchanged, INVALID, 501_461);
}

#[tokio::test]
async fn audience_of_version_1_has_to_be_the_client_id_or_on_a_domain_of_the_tenant() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let own = format!("api://{API}");
    let own_in_capitals = API.to_uppercase();
    let cases = [
        ("api://orders", false),
        (&own, false),
        ("https://other.example?.alpha.test", false),
        ("https://other.example#.alpha.test", false),
        ("https://alpha.test:x@evil.example/", false),
        ("https://alpha.test:443@evil.example", false),
        ("https://evil.example\\.alpha.test/", false),
        ("https://evil.example%2f.alpha.test/", false),
        ("api://.alpha.test", false),
        ("api://..alpha.test", false),
        ("urn:x?u=https://alpha.test/", false),
        ("https://alpha.test?x", true),
        ("https://alpha.test#x", true),
        (&own_in_capitals, true),
        ("https://notalpha.test/orders", false),
        ("https://alpha.test.example/orders", false),
        ("urn:alpha.test", false),
        (API, true),
        ("api://alpha.test/orders", true),
        ("https://Orders.Alpha.test:8443/x", true),
        ("https://alpha.test:99999/x", false),
        ("ms-app.x+y://alpha.test/orders", true),
    ];
    let uris: Vec<_> = cases
        .iter()
        .map(|(uri, _)| uri)
        .filter(|uri| uri.contains(':'))
        .collect();
    let body = json!({"identifierUris": uris, "api": {"requestedAccessTokenVersion": 1}});
    change(&server, &format!("/applications/{API}"), body).await;
    map(&server, API, json!([])).await;
    for (uri, passes) in cases {
        let encoded = uri.replace('%', "%25").replace('+', "%2B");
        let answer = server.client.token(TENANT, &grant(&encoded)).await;
        if passes {
            let [_, claims] = token_parts(&answer);
            assert_eq!(claims["aud"], uri);
        } else {
            assert_refused(&answer, INVALID, 501_461);
        }
    }
    let body = json!({"api": {"requestedAccessTokenVersion": 2}});
    change(&server, &format!("/applications/{API}"), body).await;
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test]
async fn policy_of_the_client_counts_only_with_an_id_token_and_after_that_of_the_resource() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    map(&server, CLIENT, json!([])).await;
    accept(&server, CLIENT, false).await;
    let request = async |scope: &str| {
        let mut browser = Browser::new(&server);
        let text = code(&browser.sign_in(&[("scope", scope)], "Ada").await);
        redeem(&server, &text, &[]).await
    };
    let answer = request("api://orders/read").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    assert_eq!(answer.json().get("id_token"), None);
    assert_refused(&request("openid profile").await, INVALID, 50146);

    map(&server, API, json!([])).await;
    let body = json!({"api": {"requestedAccessTokenVersion": 1}});
    change(&server, &format!("/applications/{API}"), body).await;
    assert_refused(&request(SCOPE).await, INVALID, 501_461);
}

#[tokio::test]
async fn refresh_reads_the_policy_again() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut token = refresh_token(&tokens(&server, &[("scope", SCOPE)], &[]).await);
    for region in ["north", "south"] {
        map(
            &server,
            API,
            json!([{"Value": region, "JwtClaimType": "region"}]),
        )
        .await;
        let answer = refresh(&server, &token, &[]).await;
        assert_eq!(claims(&answer, "access_token")["region"], region);
        token = refresh_token(&answer);
    }
}

#[tokio::test]
async fn email_on_a_domain_of_the_tenant_is_marked_as_verified() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let api = format!("/applications/{API}");
    let with_email = json!([{"name": "email"}, {"name": "xms_edov"}]);
    let alone = json!([{"name": "xms_edov"}]);
    let id_token = json!({"optionalClaims": {"idToken": alone}});
    change(&server, &format!("/applications/{CLIENT}"), id_token).await;

    let user = server.client.read(&format!("/users/{ADA}")).await;
    assert_eq!(user["mail"], "ada@alpha.test");
    let answer = tokens(&server, &[("scope", "openid")], &[]).await;
    let id_token = claims(&answer, "id_token");
    assert_eq!(selected(&id_token, &["email", "xms_edov"]), json!({}));

    let scope = [("scope", "openid email api://orders/read")];
    for (mail, optional, expected) in [
        (json!("ada@Alpha.test"), &with_email, true),
        (json!("ada@alpha.test"), &alone, false),
        (json!("ada@beta.test"), &with_email, false),
        (json!("ada@mail.alpha.test"), &with_email, false),
        (json!("ada@alpha.test@beta.test"), &with_email, false),
        (json!("ada@beta.test@alpha.test"), &with_email, true),
        (json!(null), &with_email, false),
    ] {
        change(&server, &format!("/users/{ADA}"), json!({"mail": mail})).await;
        change(
            &server,
            &api,
            json!({"optionalClaims": {"accessToken": optional}}),
        )
        .await;
        let answer = tokens(&server, &scope, &[]).await;
        let access = claims(&answer, "access_token");
        let marked = expected.then_some(json!(true));
        assert_eq!(
            access.get("xms_edov"),
            marked.as_ref(),
            "{mail}, {optional}"
        );
        if optional == &with_email {
            let id_token = claims(&answer, "id_token");
            assert_eq!(id_token.get("xms_edov"), marked.as_ref(), "{mail}");
            assert_eq!(id_token["email"], mail);
        }
    }
}

#[tokio::test]
async fn minted_token_has_the_custom_claims_without_the_checks_and_the_request_wins() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let schema = json!([
        {"Value": "north", "JwtClaimType": "region"},
        {"Source": "user", "ID": "mail", "JwtClaimType": "address"},
    ]);
    map(&server, API, schema).await;
    accept(&server, API, false).await;
    let names = ["region", "address"];
    for (changes, expected) in [
        (json!({}), json!({"region": "north"})),
        (
            json!({"userId": ADA}),
            json!({"region": "north", "address": "ada@alpha.test"}),
        ),
        (
            json!({"userId": ADA, "claims": {"region": "west", "address": null}}),
            json!({"region": "west"}),
        ),
    ] {
        let token = mint(&server.client, changes).await;
        let [_, found] = parts(&token);
        assert_eq!(selected(&found, &names), expected);
    }
}

#[tokio::test]
async fn custom_claims_of_the_client_do_not_reach_user_info() {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["users"][0][BADGE] = json!("B-7");
    let server = TestServer::seeded(&seed).await;
    let described = async || {
        let answer = tokens(&server, &[("scope", "openid profile email")], &[]).await;
        let token = answer.text_field("access_token");
        let described = ask(&server, Method::GET, &token).await;
        assert_eq!(described.status, StatusCode::OK, "{}", described.text);
        described.text
    };
    let before = described().await;
    let optional = json!([{"name": "xms_edov"}, {"name": BADGE, "source": "user"}]);
    let body = json!({"optionalClaims": {"accessToken": optional, "idToken": optional}});
    change(&server, &format!("/applications/{CLIENT}"), body).await;
    map(
        &server,
        CLIENT,
        json!([{"Value": "x", "JwtClaimType": "name"}]),
    )
    .await;
    assert_eq!(described().await, before);
}
