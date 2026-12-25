//! The errors that only a fault causes, and the values in the messages of the
//! others.

use hyper::Method;
use serde_json::{Value, json};

use crate::authorize::{assert_error_page, assert_error_response};
use crate::browser::{Browser, code, parameter};
use crate::code::{ADA, assert_refused, current_time, exchange, redeem, seed_with_public_client};
use crate::mint::mint;
use crate::on_behalf_of::ON_BEHALF_OF;
use crate::support::{API, Answer, CLIENT, SECRET, TENANT, TestServer, seed};
use crate::token::grant;

#[tokio::test]
async fn code_that_only_a_fault_causes_has_its_recorded_values_at_each_endpoint() {
    let server = TestServer::seeded(&seed()).await;
    let challenge = r#"{"access_token":{"capolids":{"essential":true,"values":["x"]}}}"#;
    let mfa = format!("you must use multi-factor authentication to access '{API}'. Trace");
    let enrolment = format!("you must enroll in multi-factor authentication to access '{API}'. ");
    for (code, error, message) in [
        (50076, "invalid_grant", mfa.as_str()),
        (50079, "invalid_grant", &enrolment),
        (50158, "interaction_required", "challenge not satisfied. "),
        (50196, "invalid_grant", "a client request loop. "),
        (
            53000,
            "interaction_required",
            "device state: noncompliant. ",
        ),
        (53003, "invalid_grant", "does not allow token issuance. "),
    ] {
        let exchange_error = if code == 50079 {
            "interaction_required"
        } else {
            error
        };
        let client_credentials = grant("api://orders");
        let on_behalf_of = client_credentials.replace("client_credentials", ON_BEHALF_OF);
        for (body, error, claims) in [
            (&client_credentials, error, None),
            (&client_credentials, error, Some(challenge)),
            (&on_behalf_of, exchange_error, Some(challenge)),
        ] {
            let mut fault = json!({"outcome": {"aadsts": code}});
            if let Some(claims) = claims {
                fault["outcome"]["claims"] = json!(claims);
            }
            server.client.change(Method::POST, "/faults", &fault).await;
            let answer = server.client.token(TENANT, body).await;
            assert_refused(&answer, error, code);
            let found = answer.json();
            assert_eq!(found.get("claims").and_then(Value::as_str), claims);
            assert!(answer.text.contains(message), "{}", answer.text);
        }

        let fault = json!({"count": 2, "match": {"endpoint": "authorize"},
            "outcome": {"aadsts": code}});
        server.client.change(Method::POST, "/faults", &fault).await;
        let mut browser = Browser::new(&server);
        let answer = browser.open(&[("scope", "api://orders/read")]).await;
        assert_error_response(&answer, error, code);
        let text = parameter(&answer, "error_description").expect("there is a text");
        assert!(text.contains(message), "{text}");
        let evil = [("redirect_uri", "https://evil.example/")];
        assert_error_page(&browser.open(&evil).await, code);
    }
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    assert!(answer.status.is_success(), "{}", answer.text);
}

/// The text of an error in JSON, on a page, or in a redirect.
fn text(answer: &Answer) -> String {
    if answer.header("location").is_some() {
        return parameter(answer, "error_description").expect("there is a text");
    }
    answer.text.replace("&#39;", "'")
}

#[tokio::test]
async fn message_for_a_client_names_the_values_of_its_request() {
    let server = TestServer::seeded(&seed()).await;
    let other = "99999999-0000-4000-8000-000000000000";
    let request = [
        ("grant_type", "client_credentials"),
        ("scope", "api://orders/.default"),
    ];
    let own = format!("'{CLIENT}'");
    for (change, code, expected) in [
        (
            ("grant_type", "nonsense"),
            70003,
            "unsupported grant type 'nonsense'.",
        ),
        (("grant_type", "-"), 900_144, "parameter: 'grant_type'."),
        (("scope", "-"), 90014, "required field 'scope' is"),
        (
            ("client_id", other),
            700_016,
            &format!("identifier '{other}' was not found in the directory '{TENANT}'."),
        ),
        (
            ("client_secret", "wrong"),
            7_000_215,
            &format!("added to app {own}."),
        ),
        (
            ("resource", "x"),
            901_002,
            "The 'resource' request parameter",
        ),
        (
            ("scope", "api://x/.default"),
            500_011,
            &format!("principal named api://x was not found in the tenant named {TENANT}."),
        ),
        (
            ("scope", "api://orders/read"),
            1_002_012,
            "value for scope api://orders/read is not valid.",
        ),
        (
            ("scope", "api://a/.default api://b/.default"),
            70011,
            "The scope api://a/.default api://b/.default is not valid. Trace",
        ),
    ] {
        let answer = exchange(&server, &request, &[change]).await;
        assert_eq!(answer.json()["error_codes"], json!([code]));
        assert!(text(&answer).contains(expected), "{}", answer.text);
    }
    let unknown = server.client.token("beta.test", "").await;
    let expected = "AADSTS90002: Tenant 'beta.test' not found.";
    assert!(unknown.text.contains(expected), "{}", unknown.text);

    let principal = format!("/servicePrincipals/{CLIENT}");
    let client = &server.client;
    client
        .change(Method::DELETE, &principal, &Value::Null)
        .await;
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    let expected =
        format!("application {CLIENT} is missing service principal in the tenant {TENANT}.");
    assert!(answer.text.contains(&expected), "{}", answer.text);
    assert!(!answer.text.contains(SECRET), "{}", answer.text);
}

#[tokio::test]
async fn message_about_an_assertion_names_its_values() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let own = format!("'{CLIENT}'");
    let app_only = mint(&server.client, json!({})).await;
    let for_api = json!({"userId": ADA, "claims": {"aud": API, "scp": "read"}});
    let for_api = mint(&server.client, for_api).await;
    let expired = json!({"userId": ADA, "claims": {"aud": CLIENT, "scp": "read", "exp": 1000}});
    let expired = mint(&server.client, expired).await;
    for (assertion, purpose, expected) in [
        (
            &app_only,
            "other",
            "'requested_token_use' value.".to_owned(),
        ),
        (
            &app_only,
            "on_behalf_of",
            format!("Application {own} is not"),
        ),
        (
            &for_api,
            "on_behalf_of",
            format!(
                "in the assertion was '{API}' and the expected audience is {own} or one of the Application Uris of this application with App ID {own}(Orders Web)."
            ),
        ),
        (
            &expired,
            "on_behalf_of",
            "Current time: {now}, expiry time of assertion 1970-01-01T00:16:40Z.".to_owned(),
        ),
    ] {
        let exchanged = [
            ("grant_type", ON_BEHALF_OF),
            ("requested_token_use", purpose),
            ("assertion", assertion),
            ("scope", "api://orders/read"),
        ];
        let answer = exchange(&server, &exchanged, &[]).await;
        let expected = expected.replace("{now}", &current_time(&answer));
        assert!(text(&answer).contains(&expected), "{}", answer.text);
    }
}

#[tokio::test]
async fn message_about_a_code_names_the_values_of_its_redemption() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let own = format!("'{CLIENT}'");
    let mut browser = Browser::new(&server);
    let used = code(&browser.sign_in(&[], "Ada").await);
    for (change, expected) in [
        (
            ("redirect_uri", "https://a.example/"),
            "address 'https://a.example/' does not match the reply address 'https://app.example/callback' provided",
        ),
        (
            ("scope", "User.Read"),
            &format!("application with ID {own} named 'Orders Web'."),
        ),
        (
            ("scope", "User.Read api://orders/read"),
            "Scope User.Read api://orders/read is not valid.",
        ),
    ] {
        let answer = redeem(&server, &used, &[change]).await;
        assert!(text(&answer).contains(expected), "{}", answer.text);
    }
}

#[tokio::test]
async fn message_about_a_sign_in_names_the_values_of_its_request() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let own = format!("'{CLIENT}'");
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let uris = json!({"identifierUris": ["api://web"]});
    let application = format!("/applications/{CLIENT}");
    let client = &server.client;
    client.change(Method::PATCH, &application, &uris).await;
    let principal = format!("/servicePrincipals/{CLIENT}");
    for (change, expected) in [
        (
            ("redirect_uri", "https://a.example/"),
            format!(
                "The redirect URI 'https://a.example/' specified in the request does not match the redirect URIs configured for the application {own}."
            ),
        ),
        (
            ("response_type", "x"),
            "response_type 'x' is not".to_owned(),
        ),
        (
            ("response_mode", "x"),
            "Unsupported 'response_mode'".to_owned(),
        ),
        (("prompt", "x"), "Unsupported 'prompt'".to_owned()),
        (("max_age", "x"), "Unsupported 'max_age'".to_owned()),
        (
            ("scope", "api://web/.default"),
            format!("Application {own}(Orders Web) is requesting"),
        ),
        (
            ("state", "assigned"),
            format!(
                "the application Orders Web ({own}) to block users unless they are specifically granted ('assigned') access to the application. The signed in user 'ada@alpha.test' is"
            ),
        ),
    ] {
        if change.1 == "assigned" {
            let required = json!({"appRoleAssignmentRequired": true});
            client.change(Method::PATCH, &principal, &required).await;
        }
        let answer = browser.open(&[change]).await;
        assert!(text(&answer).contains(&expected), "{}", text(&answer));
    }
}
