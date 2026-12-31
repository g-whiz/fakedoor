use std::num::NonZeroUsize;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use fakedoor_server::{Config, Limits};
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::{Browser, Changes, code, filled, parameter, request, response};
use crate::error_table::error_uri;
use crate::support::{API, Answer, CLIENT, FORM, REDIRECT, TENANT, TestServer, encode_form, seed};

const GRAPH: &str = "00000003-0000-0000-c000-000000000000";
const ADA: &str = "a0000000-0000-4000-8000-000000000001";
const CLIENT_PRINCIPAL: &str = "a0000000-0000-4000-8000-000000000002";

/// The seed with object IDs for Ada and for the service principal of the
/// client.
fn numbered_seed() -> Value {
    let mut seed = seed();
    seed["tenants"][0]["users"][0]["id"] = json!(ADA);
    seed["tenants"][0]["servicePrincipals"][0]["id"] = json!(CLIENT_PRINCIPAL);
    seed
}

fn is_login_page(answer: &Answer) -> bool {
    answer.status == StatusCode::OK && answer.text.contains("id=\"sign-in\"")
}

pub(crate) fn is_consent_page(answer: &Answer) -> bool {
    answer.status == StatusCode::OK && answer.text.contains("id=\"accept\"")
}

/// Checks that a person sees the error on a page, and that no client gets it.
#[track_caller]
pub(crate) fn assert_error_page(answer: &Answer, code: u32) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    assert!(
        answer.text.contains(&format!("<p>AADSTS{code}: ")),
        "{code}: {}",
        answer.text
    );
    assert_eq!(answer.header("location"), None);
    let expected = format!("e|{code}||microsoftonline.com|none");
    assert_eq!(answer.header("x-ms-clientdata"), Some(expected.as_str()));
}

#[track_caller]
pub(crate) fn assert_unmodelled(answer: &Answer, feature: &str) {
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    let text = format!("fakedoor does not emulate {feature}.");
    assert!(answer.text.contains(&text), "{feature}: {}", answer.text);
}

/// Checks the error that the client gets, with its code in the description.
#[track_caller]
pub(crate) fn assert_error_response(answer: &Answer, error: &str, code: u32) {
    assert_eq!(parameter(answer, "error").as_deref(), Some(error), "{code}");
    let description = parameter(answer, "error_description").expect("there is a description");
    let start = format!("AADSTS{code}: ");
    assert!(description.starts_with(&start), "{description}");
    assert_eq!(parameter(answer, "error_uri"), error_uri(code), "{code}");
    assert_eq!(parameter(answer, "state").as_deref(), Some("a state"));
}

#[tokio::test]
async fn person_signs_in_consents_once_and_stays_signed_in() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[("client_info", "1")]).await;
    assert!(is_login_page(&login), "{}", login.text);
    assert_eq!(login.header("x-frame-options"), Some("DENY"));
    assert_eq!(login.header("x-dns-prefetch-control"), Some("on"));
    let html = Some("text/html; charset=utf-8");
    assert_eq!(login.header("content-type"), html);
    assert!(!login.text.contains("password"), "{}", login.text);
    assert_eq!(login.header("set-cookie"), None);

    let consent = browser.submit(&login, Some("Ada Example"), "sign-in").await;
    assert!(is_consent_page(&consent), "{}", consent.text);
    assert_eq!(consent.header("x-frame-options"), Some("DENY"));
    for scope in ["openid", "profile", "read"] {
        let entry = format!("<code>{scope}</code>");
        assert!(consent.text.contains(&entry), "{scope}: {}", consent.text);
    }
    let cookie = consent.header("set-cookie").expect("a session starts");
    let (name, rest) = cookie.split_once('=').expect("the cookie has a value");
    assert_eq!(name, format!("__Host-fakedoor-{TENANT}"));
    let (value, attributes) = rest.split_once(';').expect("the cookie has attributes");
    assert_eq!(value.len(), 43);
    assert_eq!(attributes, " Path=/; Secure; HttpOnly; SameSite=None");

    let answer = browser.submit(&consent, None, "accept").await;
    let names: Vec<_> = response(&answer).into_iter().map(|pair| pair.0).collect();
    assert_eq!(names, ["code", "client_info", "state", "session_state"]);
    let location = answer.header("location").expect("there is a redirect");
    assert!(location.starts_with(&format!("{REDIRECT}?code=")));
    let grants = server.client.read("/oauth2PermissionGrants").await;
    let mut granted: Vec<_> = grants["value"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|grant| (&grant["principalId"], &grant["scope"]))
        .collect();
    granted.sort_by_key(|(_, scope)| scope.to_string());
    assert_eq!(
        granted,
        [
            (&json!(ADA), &json!("openid profile")),
            (&json!(ADA), &json!("read"))
        ]
    );

    let again = browser.open(&[]).await;
    assert_ne!(code(&again), code(&answer));
    assert_eq!(
        parameter(&again, "session_state"),
        parameter(&answer, "session_state")
    );
}

#[tokio::test]
async fn response_arrives_in_the_requested_mode() {
    let mut seed = seed();
    seed["tenants"][0]["applications"][0]["web"]["redirectUris"] = json!([
        "https://app.example",
        "https://app.example/callback?a=b",
        "http://localhost/callback"
    ]);
    seed["tenants"][0]["applications"][0]["autoApproveUser"] = json!("ada@alpha.test");
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let error = "error=interaction_required&error_description=AADSTS65001";
    for (uri, mode, start, has_fragment) in [
        ("https://app.example", "", "https://app.example/?", false),
        (
            "https://app.example/callback?a=b",
            "query",
            "https://app.example/callback?a=b&",
            false,
        ),
        (
            "https://app.example",
            "fragment",
            "https://app.example/#",
            true,
        ),
        (
            "http://localhost:5000/callback",
            "query",
            "http://localhost:5000/callback?",
            false,
        ),
    ] {
        let answer = browser
            .open(&[("redirect_uri", uri), ("response_mode", mode)])
            .await;
        let location = answer.header("location").expect("there is a redirect");
        assert!(
            location.starts_with(&format!("{start}{error}")),
            "{location}"
        );
        assert_eq!(location.ends_with('#'), !has_fragment, "{location}");
    }

    let state = "\"><script>alert(1)</script>";
    let answer = browser
        .open(&[
            ("redirect_uri", "https://app.example"),
            ("response_mode", "form_post"),
            ("state", "\"'&"),
        ])
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    let form = r#"<form method="POST" name="hiddenform" action="https://app.example">"#;
    assert!(answer.text.contains(form), "{}", answer.text);
    assert!(answer.text.contains("value=\"&quot;&#39;&amp;\""));
    assert_eq!(answer.header("x-frame-options"), None);
    assert_eq!(answer.header("x-ms-clientdata"), None);
    let refused = browser
        .open(&[("redirect_uri", "https://app.example"), ("state", state)])
        .await;
    assert_unmodelled(&refused, "state with &lt; or &gt;");
}

#[tokio::test]
async fn wrong_parameter_is_reported_to_the_client_before_anyone_signs_in() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let short = "a".repeat(42);
    let long = "a".repeat(129);
    let cases: [(Changes<'_>, &str, u32); 16] = [
        (&[("response_type", "")], "invalid_request", 900_144),
        (
            &[("response_type", "x")],
            "unsupported_response_type",
            700_051,
        ),
        (&[("response_mode", "x")], "invalid_request", 90023),
        (&[("prompt", "x")], "invalid_request", 90023),
        (&[("max_age", "-1")], "invalid_request", 90023),
        (&[("scope", "")], "invalid_request", 900_144),
        (&[("scope", "openid phone")], "invalid_scope", 70011),
        (&[("scope", "api://orders/write")], "invalid_scope", 70011),
        (&[("scope", "api://x/read")], "invalid_resource", 500_011),
        (
            &[("scope", "api://orders/.default api://orders/read")],
            "invalid_scope",
            70011,
        ),
        (&[("claims", "{")], "invalid_grant", 9_002_313),
        (&[("code_challenge", &short)], "invalid_request", 501_491),
        (&[("code_challenge", &long)], "invalid_request", 501_491),
        (
            &[("code_challenge_method", "S256")],
            "invalid_request",
            501_491,
        ),
        (
            &[
                ("code_challenge", &short),
                ("code_challenge_method", "s256"),
            ],
            "invalid_request",
            50149,
        ),
        (
            &[("prompt", "none"), ("scope", "phone")],
            "interaction_required",
            70011,
        ),
    ];
    for (changes, error, code) in cases {
        let answer = browser.open(changes).await;
        assert_error_response(&answer, error, code);
    }
    let own = json!({"identifierUris": ["api://web"]});
    let path = format!("/applications/{CLIENT}");
    server.client.change(Method::PATCH, &path, &own).await;
    let answer = browser.open(&[("scope", "api://web/.default")]).await;
    assert_error_response(&answer, "invalid_request", 90009);
}

#[tokio::test]
async fn scope_of_microsoft_graph_means_the_same_in_its_full_form() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    for prefix in ["", "https://graph.microsoft.com/"] {
        for name in ["address", "phone"] {
            let scope = format!("openid {prefix}{name}");
            let answer = browser.open(&[("scope", &scope)]).await;
            assert_error_response(&answer, "invalid_scope", 70011);
        }
    }
    let joined = browser.open(&[("scope", "openid\tprofile")]).await;
    assert_error_response(&joined, "invalid_scope", 70011);
}

#[tokio::test]
async fn request_without_a_client_or_for_an_unmodelled_feature_gets_a_page() {
    let mut seed = seed();
    seed["tenants"][0]["applications"][0]["spa"] =
        json!({"redirectUris": ["https://spa.example/"]});
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    assert_error_page(&browser.open(&[("client_id", "")]).await, 900_144);
    let query = encode_form(&request(&[]));
    let path = format!("/{TENANT}/oauth2/v2.0/authorize?{query}&state=2");
    assert_error_page(&browser.send(Method::GET, &path, &[], "").await, 9_002_313);
    let path = format!("/other.test/oauth2/v2.0/authorize?{query}");
    assert_error_page(&browser.send(Method::GET, &path, &[], "").await, 90002);
    let cases: [(Changes<'_>, &str); 9] = [
        (
            &[("redirect_uri", "https://spa.example/")],
            "the &#39;spa&#39; platform of redirect_uri",
        ),
        (
            &[("response_type", "code id_token")],
            "response_type &#39;code id_token&#39;",
        ),
        (&[("prompt", "create")], "prompt &#39;create&#39;"),
        (
            &[("prompt", "select_account"), ("login_hint", "x")],
            "login_hint with prompt &#39;select_account&#39;",
        ),
        (&[("claims", "{\"id_token\":{}}")], "claims"),
        (
            &[("scope", "ChannelMember.ReadWrite")],
            "the permission ChannelMember.ReadWrite of Microsoft Graph, whose GUID is not known",
        ),
        (
            &[("scope", "offline_access")],
            "scope with only &#39;offline_access&#39;",
        ),
        (
            &[("prompt", "none"), ("state", "<")],
            "state with &lt; or &gt;",
        ),
        (
            &[("response_type", "token"), ("prompt", "none")],
            "response_type &#39;token&#39;",
        ),
    ];
    for (changes, feature) in cases {
        assert_unmodelled(&browser.open(changes).await, feature);
    }
}

#[tokio::test]
async fn unknown_client_or_address_is_reported_after_the_sign_in_and_never_by_redirect() {
    let mut seed = seed();
    let applications = &mut seed["tenants"][0]["applications"];
    let without_principal = "22222222-2222-4222-8222-222222222222";
    applications
        .as_array_mut()
        .expect("a list")
        .push(json!({"appId": without_principal}));
    let server = TestServer::seeded(&seed).await;
    for (changes, code) in [
        ([("client_id", TENANT)], 700_016),
        ([("client_id", "not-a-guid")], 700_016),
        ([("client_id", without_principal)], 7_000_229),
        ([("client_id", API)], 50011),
        ([("redirect_uri", "https://evil.example/")], 50011),
        ([("redirect_uri", "https://app.example/callback/")], 50011),
    ] {
        let mut browser = Browser::new(&server);
        let silent = [changes[0], ("prompt", "none")];
        assert_error_page(&browser.open(&silent).await, 50058);
        let login = browser.open(&changes).await;
        assert!(is_login_page(&login), "{changes:?}: {}", login.text);
        let answer = browser.submit(&login, Some("Ada"), "sign-in").await;
        assert_error_page(&answer, code);
        assert_error_page(&browser.open(&silent).await, code);
        let repeated = browser.open(&[changes[0], ("max_age", "0")]).await;
        assert!(is_login_page(&repeated), "{changes:?}: {}", repeated.text);
        assert_error_page(&browser.submit(&login, None, "cancel").await, code);
    }
}

#[tokio::test]
async fn absent_redirect_uri_means_the_first_registered_one() {
    let server = TestServer::seeded(&seed()).await;
    let answer = Browser::new(&server)
        .open(&[("redirect_uri", ""), ("prompt", "none")])
        .await;
    assert_error_response(&answer, "login_required", 50058);
    let location = answer.header("location").expect("there is a redirect");
    assert!(location.starts_with(REDIRECT), "{location}");
}

#[tokio::test]
async fn prompt_decides_whether_a_session_is_enough() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    browser.submit(&login, Some("Ada"), "sign-in").await;
    let silent = browser.open(&[("prompt", "none")]).await;
    assert_error_response(&silent, "interaction_required", 65001);
    let consent = browser.open(&[]).await;
    browser.submit(&consent, None, "accept").await;
    code(&browser.open(&[("prompt", "none")]).await);

    assert!(is_consent_page(
        &browser.open(&[("prompt", "consent")]).await
    ));
    for prompt in ["login", "select_account"] {
        let page = browser.open(&[("prompt", prompt)]).await;
        assert!(is_login_page(&page), "{prompt}: {}", page.text);
        code(&browser.submit(&page, Some("Ada"), "sign-in").await);
    }
    let other = browser.open(&[("login_hint", "BEN@alpha.test")]).await;
    assert!(is_login_page(&other), "{}", other.text);
    let checked: Vec<_> = other
        .text
        .lines()
        .filter(|line| line.contains(" checked"))
        .collect();
    assert_eq!(checked.len(), 1, "{}", other.text);
    assert!(checked[0].contains("Ben Example"));
    code(&browser.open(&[("login_hint", "ada@alpha.test")]).await);
}

#[tokio::test]
async fn sign_in_that_is_too_old_is_repeated() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let advance = async |seconds: u32| {
        let body = json!({"seconds": seconds});
        server
            .client
            .change(Method::POST, "/clock/advance", &body)
            .await;
    };
    code(&browser.open(&[("max_age", "3600")]).await);
    let page = browser.open(&[("max_age", "0")]).await;
    code(&browser.submit(&page, Some("Ada"), "sign-in").await);
    advance(3601).await;
    let silent = browser
        .open(&[("max_age", "3500"), ("prompt", "none")])
        .await;
    assert_error_response(&silent, "login_required", 50058);

    advance(80_000).await;
    code(&browser.open(&[]).await);
    advance(80_000).await;
    code(&browser.open(&[]).await);
    advance(86_400).await;
    assert!(is_login_page(&browser.open(&[]).await));
}

#[tokio::test]
async fn person_can_leave_the_login_page_and_decline_the_consent() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let cancelled = browser.submit(&login, None, "cancel").await;
    let expected = [
        ("error", "access_denied"),
        ("error_subcode", "cancel"),
        ("state", "a state"),
    ];
    let expected = expected.map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(response(&cancelled), expected);
    assert!(login.text.contains("required>"));
    let attribute = "formnovalidate>Cancel";
    assert_eq!(login.text.matches("formnovalidate").count(), 1);
    assert!(login.text.contains(attribute));

    let consent = browser.submit(&login, Some("Ada"), "sign-in").await;
    let declined = browser.submit(&consent, None, "decline").await;
    assert_error_response(&declined, "consent_required", 65004);
    let grants = server.client.read("/oauth2PermissionGrants").await;
    assert_eq!(grants["value"], json!([]));
}

#[tokio::test]
async fn login_page_comes_back_when_nobody_is_chosen_or_the_session_is_another() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let page = browser.submit(&login, None, "sign-in").await;
    assert!(is_login_page(&page), "{}", page.text);
    assert!(page.text.contains("<p>Choose an account to sign in.</p>"));
    let consent = browser.submit(&login, Some("Ada"), "sign-in").await;
    browser.submit(&login, Some("Ben"), "sign-in").await;
    let page = browser.submit(&consent, None, "accept").await;
    assert!(is_login_page(&page), "{}", page.text);
    let grants = server.client.read("/oauth2PermissionGrants").await;
    assert_eq!(grants["value"], json!([]));
}

#[tokio::test]
async fn auto_approve_needs_no_page_and_never_consents() {
    let mut seed = numbered_seed();
    seed["tenants"][0]["applications"][0]["autoApproveUser"] = json!(ADA);
    let server = TestServer::seeded(&seed).await;
    for prompt in ["", "login", "consent"] {
        let answer = Browser::new(&server).open(&[("prompt", prompt)]).await;
        assert_error_response(&answer, "interaction_required", 65001);
    }
    let silent = Browser::new(&server).open(&[("prompt", "none")]).await;
    assert_error_response(&silent, "login_required", 50058);
    let principals = server.client.read("/servicePrincipals").await;
    let principal = |app_id: &str| {
        principals["value"]
            .as_array()
            .and_then(|list| list.iter().find(|principal| principal["appId"] == app_id))
            .map(|principal| principal["id"].clone())
            .expect("the application has a principal")
    };
    for (resource, scope) in [(GRAPH, "openid profile"), (API, "read")] {
        let grant = json!({"clientId": CLIENT_PRINCIPAL, "resourceId": principal(resource),
            "consentType": "AllPrincipals", "scope": scope});
        server
            .client
            .change(Method::POST, "/oauth2PermissionGrants", &grant)
            .await;
    }
    let mut browser = Browser::new(&server);
    let fault = json!({"match": {"userId": ADA}, "outcome": {"aadsts": 53003}});
    for scope in ["User.Read", "openid profile"] {
        let fault = json!({"match": {"resource": "https://graph.microsoft.com"},
            "outcome": {"status": 503}});
        server.client.change(Method::POST, "/faults", &fault).await;
        let answer = browser.open(&[("scope", scope)]).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{scope}");
    }
    for prompt in ["", "none"] {
        server.client.change(Method::POST, "/faults", &fault).await;
        let answer = browser.open(&[("prompt", prompt)]).await;
        let text = parameter(&answer, "error_description").expect("there is a text");
        assert!(text.starts_with("AADSTS53003: "), "{text}");
        code(&browser.open(&[]).await);
    }
    for prompt in ["", "login", "consent", "none"] {
        code(&browser.open(&[("prompt", prompt)]).await);
    }
    let evil = browser
        .open(&[("redirect_uri", "https://evil.example/")])
        .await;
    assert_error_page(&evil, 50011);
}

#[tokio::test]
async fn pre_authorized_client_and_default_scope_follow_the_registrations() {
    let mut seed = seed();
    let applications = &mut seed["tenants"][0]["applications"];
    let scope = "b0000000-0000-4000-8000-000000000001";
    applications[1]["api"]["oauth2PermissionScopes"] = json!([
        {"id": scope, "value": "read"},
        {"value": "write", "adminConsentDisplayName": "<b>Change orders</b>"},
    ]);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let default = [("scope", "api://orders/.default")];
    assert_unmodelled(
        &{
            let login = browser.open(&default).await;
            browser.submit(&login, Some("Ada"), "sign-in").await
        },
        "scope with .default for a resource without a grant and without an entry in requiredResourceAccess",
    );
    let write = browser.open(&[("scope", "api://orders/write")]).await;
    assert!(
        write.text.contains("&lt;b&gt;Change orders&lt;/b&gt;"),
        "{}",
        write.text
    );
    let access = json!({"requiredResourceAccess": [
        {"resourceAppId": API, "resourceAccess": [{"id": scope, "type": "Scope"}]},
        {"resourceAppId": GRAPH, "resourceAccess": [
            {"id": "e1fe6dd8-ba31-4d61-89e7-88639da4683d", "type": "Scope"}]},
    ]});
    let client = format!("/applications/{CLIENT}");
    server.client.change(Method::PATCH, &client, &access).await;
    let consent = browser.open(&default).await;
    assert_eq!(consent.text.matches("<li>").count(), 2, "{}", consent.text);
    assert!(consent.text.contains("Sign you in and read your profile"));

    let trust = json!({"api": {"preAuthorizedApplications": [
        {"appId": CLIENT, "delegatedPermissionIds": [scope]}]}});
    let api = format!("/applications/{API}");
    server.client.change(Method::PATCH, &api, &trust).await;
    code(&browser.open(&[("scope", "api://orders/read")]).await);
    code(&browser.open(&default).await);
}

#[tokio::test]
async fn required_assignment_admits_a_user_directly_or_through_a_group() {
    let mut seed = numbered_seed();
    let role = "b0000000-0000-4000-8000-000000000002";
    let group = "b0000000-0000-4000-8000-000000000003";
    let tenant = &mut seed["tenants"][0];
    tenant["servicePrincipals"][0]["appRoleAssignmentRequired"] = json!(true);
    tenant["applications"][0]["appRoles"] = json!([
        {"id": role, "value": "Buyer", "allowedMemberTypes": ["User"]}]);
    tenant["groups"] = json!([{"id": group, "displayName": "Buyers", "members": [ADA]}]);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let refused = browser.submit(&login, Some("Ada"), "sign-in").await;
    assert_error_page(&refused, 50105);
    assert!(refused.text.contains("ada@alpha.test"));
    let silent = browser.open(&[("prompt", "none")]).await;
    assert_error_response(&silent, "interaction_required", 50105);
    let assignment =
        json!({"principalId": group, "resourceId": CLIENT_PRINCIPAL, "appRoleId": role});
    server
        .client
        .change(Method::POST, "/appRoleAssignments", &assignment)
        .await;
    assert!(is_consent_page(&browser.open(&[]).await));
    let member = format!("/groups/{group}/members/{ADA}");
    server
        .client
        .change(Method::DELETE, &member, &Value::Null)
        .await;
    assert_error_page(&browser.open(&[]).await, 50105);
}

#[tokio::test]
async fn consent_beyond_the_object_limit_grants_nothing() {
    let config = Config::default()
        .with_limits(Limits::default().with_objects_per_tenant(8))
        .with_seed(numbered_seed().to_string().into_bytes());
    let server = TestServer::start(config).await;
    let mut browser = Browser::new(&server);
    let answer = browser.sign_in(&[], "Ada").await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    assert!(answer.text.contains("directory objects"), "{}", answer.text);
    assert_eq!(answer.header("location"), None);
    let grants = server.client.read("/oauth2PermissionGrants").await;
    assert_eq!(grants["value"], json!([]));
    let last = json!({"displayName": "Last"});
    server.client.change(Method::POST, "/groups", &last).await;
}

#[tokio::test]
async fn slash_in_an_identifier_or_in_a_scope_name_is_kept() {
    let mut seed = seed();
    let applications = &mut seed["tenants"][0]["applications"];
    applications[1]["identifierUris"] = json!(["api://shop", "https://shop.example/"]);
    applications[1]["api"]["oauth2PermissionScopes"] =
        json!([{"value": "orders/read"}, {"value": "read"}]);
    let server = TestServer::seeded(&seed).await;
    let fault = json!({"match": {"resource": "api://shop"},
        "outcome": {"aadsts": 53003}});
    server.client.change(Method::POST, "/faults", &fault).await;
    let mut browser = Browser::new(&server);
    let request = [("scope", "openid api://shop/orders/read")];
    assert_error_response(&browser.open(&request).await, "invalid_grant", 53003);
    let consent = browser.sign_in(&request, "Ada").await;
    code(&consent);
    let request = [("scope", "https://shop.example//read")];
    let consent = browser.open(&request).await;
    assert!(is_consent_page(&consent), "{}", consent.text);

    let most = "a/".repeat(15);
    let nested = json!({"displayName": "Nested API", "identifierUris": ["api://shop/orders"],
        "api": {"oauth2PermissionScopes": [{"value": "both"}]}});
    let created = server
        .client
        .change(Method::POST, "/applications", &nested)
        .await;
    let principal = json!({"appId": created.json()["appId"]});
    server
        .client
        .change(Method::POST, "/servicePrincipals", &principal)
        .await;
    let values = ["orders/read", "orders/both", "read", &most];
    let scopes = values.map(|value| json!({"value": value}));
    let api = json!({"api": {"oauth2PermissionScopes": scopes}});
    let path = format!("/applications/{API}");
    server.client.change(Method::PATCH, &path, &api).await;
    for (name, resource) in [
        ("orders/read", "Orders API"),
        ("orders/both", "Nested API"),
        (most.as_str(), "Orders API"),
    ] {
        let scope = format!("api://shop/{name}");
        let request = [("scope", scope.as_str()), ("prompt", "consent")];
        let page = browser.open(&request).await;
        assert!(is_consent_page(&page), "{name}: {}", page.text);
        assert!(page.text.contains(resource), "{name}: {}", page.text);
    }
}

#[tokio::test]
async fn disabled_or_deleted_user_cannot_sign_in() {
    let ben = "a0000000-0000-4000-8000-000000000003";
    let mut seed = numbered_seed();
    seed["tenants"][0]["users"][1]["id"] = json!(ben);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    browser.submit(&login, Some("Ada"), "sign-in").await;
    let ada = format!("/users/{ADA}");
    let enabled = |value: bool| json!({"accountEnabled": value});
    server
        .client
        .change(Method::PATCH, &ada, &enabled(false))
        .await;
    assert_error_page(&browser.open(&[]).await, 50057);
    assert_error_page(&browser.submit(&login, Some("Ada"), "sign-in").await, 50057);
    let page = browser.open(&[("prompt", "login")]).await;
    assert!(!page.text.contains("Ada"), "{}", page.text);
    server
        .client
        .change(Method::PATCH, &ada, &enabled(true))
        .await;
    server
        .client
        .change(Method::DELETE, &ada, &Value::Null)
        .await;
    let page = browser.open(&[]).await;
    assert!(is_login_page(&page) && !page.text.contains("Ada"));
    let restore = format!("/directory/deletedItems/{ADA}/restore");
    server
        .client
        .change(Method::POST, &restore, &json!({}))
        .await;
    assert!(is_consent_page(&browser.open(&[]).await));

    let ben = format!("/users/{ben}");
    server
        .client
        .change(Method::DELETE, &ben, &Value::Null)
        .await;
    server
        .client
        .change(Method::PATCH, &ada, &enabled(false))
        .await;
    let page = browser.open(&[("prompt", "login")]).await;
    assert!(!page.text.contains("id=\"sign-in\""), "{}", page.text);
    let cancelled = browser.submit(&page, None, "cancel").await;
    let error = parameter(&cancelled, "error");
    assert_eq!(error.as_deref(), Some("access_denied"));
}

#[tokio::test]
async fn names_from_the_directory_and_the_request_are_no_markup() {
    let mut seed = seed();
    let hostile = "<img src=x>\"'";
    seed["tenants"][0]["users"][0]["displayName"] = json!(hostile);
    seed["tenants"][0]["users"][0]["userPrincipalName"] = json!("<i>\"@alpha.test");
    seed["tenants"][0]["applications"][0]["displayName"] = json!(hostile);
    let api = &mut seed["tenants"][0]["applications"][1];
    api["displayName"] = json!(hostile);
    api["api"]["oauth2PermissionScopes"] = json!([{"value": "<b>\"read"}]);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let scope = "openid api://orders/<b>\"read";
    let login = browser.open(&[("nonce", hostile), ("scope", scope)]).await;
    let consent = browser.submit(&login, Some("@alpha.test"), "sign-in").await;
    for value in ["&lt;i&gt;&quot;@alpha.test", "&lt;b&gt;&quot;read"] {
        assert!(consent.text.contains(value), "{}", consent.text);
    }
    let unknown = [("redirect_uri", hostile)];
    let error = browser.open(&unknown).await;
    for page in [login, consent, error] {
        for tag in ["<img", "<i>", "<b>"] {
            assert!(!page.text.contains(tag), "{}", page.text);
        }
        assert!(page.text.contains("&lt;img src=x&gt;&quot;&#39;"));
    }
}

#[tokio::test]
async fn form_that_another_site_sends_is_refused() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let (path, body) = filled(&login, Some("Ada"), "sign-in");
    for (name, value, status) in [
        ("sec-fetch-site", "cross-site", StatusCode::FORBIDDEN),
        ("sec-fetch-site", "same-site", StatusCode::FORBIDDEN),
        ("origin", "https://evil.example", StatusCode::FORBIDDEN),
        ("origin", "null", StatusCode::FORBIDDEN),
        ("origin", &server.base, StatusCode::OK),
        ("x-plain-client", "1", StatusCode::OK),
    ] {
        let headers = [("content-type", FORM), (name, value)];
        let answer = browser.send(Method::POST, &path, &headers, &body).await;
        assert_eq!(answer.status, status, "{name}: {value}: {}", answer.text);
        assert_eq!(
            answer.header("set-cookie").is_some(),
            status == StatusCode::OK
        );
    }

    let consent = browser.submit(&login, Some("Ada"), "sign-in").await;
    for button in ["accept", "decline"] {
        let (path, body) = filled(&consent, None, button);
        let headers = [("content-type", FORM), ("sec-fetch-site", "cross-site")];
        let answer = browser.send(Method::POST, &path, &headers, &body).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{button}");
    }
    let grants = server.client.read("/oauth2PermissionGrants").await;
    assert_eq!(grants["value"], json!([]));
}

#[tokio::test]
async fn changed_form_of_the_login_page_is_checked_like_a_new_request() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let (path, body) = filled(&login, Some("Ada"), "sign-in");
    let user = body
        .split('&')
        .find(|pair| pair.starts_with("user="))
        .expect("the form has a user");
    let evil = encode_form(&request(&[("redirect_uri", "https://evil.example/")]));
    let evil = BASE64_URL_SAFE_NO_PAD.encode(evil);
    let request = body.split('&').next().expect("the form has a request");
    for (form, code) in [
        (format!("request={evil}&{user}&action=sign-in"), 50011),
        (format!("request=%25&{user}&action=sign-in"), 9_002_313),
        (format!("{user}&action=sign-in"), 9_002_313),
        (format!("{request}&{user}"), 9_002_313),
        (format!("{request}&{user}&action=Accept"), 9_002_313),
        (format!("{request}&user=Ada&action=sign-in"), 9_002_313),
        (format!("{request}&{user}&{user}&action=sign-in"), 9_002_313),
        (format!("{request}&session=1&action=accept"), 9_002_313),
    ] {
        let headers = [("content-type", FORM)];
        let answer = browser.send(Method::POST, &path, &headers, &form).await;
        assert_error_page(&answer, code);
    }
}

#[tokio::test]
async fn login_page_of_a_large_tenant_shows_some_accounts_and_the_hinted_one() {
    let mut seed = seed();
    let longest = format!("{}@alpha.test", "x".repeat(1013));
    let users: Vec<_> = (100..201)
        .map(|number| format!("u{number}@alpha.test"))
        .chain([longest.clone()])
        .map(|name| json!({"userPrincipalName": name}))
        .collect();
    seed["tenants"][0]["users"] = json!(users);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let rows = |page: &Answer| page.text.matches("type=\"radio\"").count();
    let page = browser.open(&[]).await;
    assert_eq!(rows(&page), 100);
    assert!(page.text.contains("<code>login_hint</code>"));
    assert!(!page.text.contains(&longest));
    let page = browser
        .open(&[("login_hint", &longest.to_uppercase())])
        .await;
    assert_eq!(rows(&page), 100);
    assert_eq!(page.text.matches(" checked").count(), 1);
    let next = browser.submit(&page, Some(&longest), "sign-in").await;
    assert!(is_consent_page(&next), "{}", next.text);
}

#[tokio::test]
async fn request_of_the_largest_size_can_be_continued_and_a_larger_one_is_refused() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let authorize = format!("/{TENANT}/oauth2/v2.0/authorize");
    let headers = [("content-type", FORM)];
    let usual = encode_form(&request(&[]));
    let body = format!("{usual}&ui_locales={}", "(".repeat(65_000 - usual.len()));
    let login = browser
        .send(Method::POST, &authorize, &headers, &body)
        .await;
    let consent = browser.submit(&login, Some("Ada"), "sign-in").await;
    code(&browser.submit(&consent, None, "accept").await);

    let login = format!("/{TENANT}/login");
    for (path, size) in [(authorize, 66_000), (login, 264_000)] {
        let body = format!("ui_locales={}", "x".repeat(size));
        let answer = browser.send(Method::POST, &path, &headers, &body).await;
        assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        assert!(answer.text.contains("its body exceeds the limit"));
    }
    code(&browser.open(&[]).await);
}

#[tokio::test]
async fn sign_in_beyond_the_limit_ends_the_session_of_another_browser_only() {
    let config = Config::default()
        .with_limits(Limits::default().with_sign_ins_per_tenant(NonZeroUsize::MIN))
        .with_seed(seed().to_string().into_bytes());
    let server = TestServer::start(config).await;
    let [mut first, mut second] = [Browser::new(&server), Browser::new(&server)];
    code(&first.sign_in(&[], "Ada").await);
    second.sign_in(&[], "Ada").await;
    code(&second.open(&[]).await);
    assert!(is_login_page(&first.open(&[]).await));
    code(&first.sign_in(&[], "Ada").await);
}

#[tokio::test]
async fn login_form_can_repeat_a_long_query_despite_a_small_limit_on_bodies() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_protocol_body_bytes(1024);
    let server = TestServer::start(config).await;
    let mut browser = Browser::new(&server);
    let state = "\u{e9}".repeat(1200);
    let login = browser.open(&[("state", &state)]).await;
    let consent = browser.submit(&login, Some("Ada"), "sign-in").await;
    assert!(is_consent_page(&consent), "{}", consent.text);
}

#[tokio::test]
async fn session_survives_foreign_cookies_and_ends_with_the_next_sign_in() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let cookie = browser.cookie.expect("there is a session");
    let upper = TENANT.to_uppercase();
    let foreign =
        format!("name=J\u{e9}r\u{f4}me; __Host-fakedoor-{upper}=x; __Host-fakedoor-{API}=x");
    browser.cookie = Some(format!("{foreign}; {cookie}"));
    code(&browser.open(&[("prompt", "none")]).await);

    browser.cookie = Some(cookie.clone());
    let login = browser.open(&[("prompt", "login")]).await;
    browser.submit(&login, Some("Ada"), "sign-in").await;
    code(&browser.open(&[("prompt", "none")]).await);
    browser.cookie = Some(cookie);
    let replaced = browser.open(&[("prompt", "none")]).await;
    assert_error_response(&replaced, "login_required", 50058);
}

#[tokio::test]
async fn authorize_reads_a_form_post_and_has_no_other_method() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let path = format!("/{TENANT}/oauth2/v2.0/authorize");
    let body = encode_form(&request(&[("prompt", "none")]));
    let headers = [("content-type", FORM), ("sec-fetch-site", "cross-site")];
    let answer = browser.send(Method::POST, &path, &headers, &body).await;
    assert_error_response(&answer, "login_required", 50058);
    let login = format!("/{TENANT}/login");
    for (method, path, allowed) in [
        (Method::HEAD, &path, "GET, POST"),
        (Method::PUT, &path, "GET, POST"),
        (Method::GET, &login, "POST"),
    ] {
        let answer = browser.send(method, path, &[], "").await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(answer.header("allow"), Some(allowed));
    }
}

#[tokio::test]
async fn nonce_beyond_its_limit_is_refused_on_a_page() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let longest = "n".repeat(2048);
    code(&browser.sign_in(&[("nonce", &longest)], "Ada").await);
    let answer = browser.open(&[("nonce", &format!("{longest}n"))]).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let reason = "fakedoor refused the request, because `nonce` is longer than 2048 bytes.";
    assert!(answer.text.contains(reason), "{}", answer.text);
    code(&browser.open(&[]).await);
}

#[tokio::test]
async fn refused_sign_in_of_a_disabled_user_keeps_the_session_of_the_browser() {
    let server = TestServer::seeded(&numbered_seed()).await;
    let mut browser = Browser::new(&server);
    let login = browser.open(&[]).await;
    let foreign = [("redirect_uri", "https://evil.example/")];
    let foreign = browser.open(&foreign).await;
    code(&browser.sign_in(&[], "Ben").await);
    let disabled = json!({"accountEnabled": false});
    let ada = format!("/users/{ADA}");
    server.client.change(Method::PATCH, &ada, &disabled).await;
    let refused = browser.submit(&login, Some("Ada"), "sign-in").await;
    assert_error_page(&refused, 50057);
    assert_eq!(refused.header("set-cookie"), None);
    let refused = browser.submit(&foreign, Some("Ada"), "sign-in").await;
    assert_error_page(&refused, 50011);
    assert_eq!(refused.header("set-cookie"), None);

    let client = format!("/applications/{CLIENT}");
    let approve = json!({"autoApproveUser": ADA});
    server.client.change(Method::PATCH, &client, &approve).await;
    let refused = browser.open(&[("prompt", "login")]).await;
    assert_error_page(&refused, 50057);
    assert_eq!(refused.header("set-cookie"), None);
    code(&browser.open(&[("prompt", "none")]).await);
}

#[tokio::test]
async fn consent_gets_an_id_that_no_object_of_a_repeated_seed_has() {
    let mut seed = numbered_seed();
    seed["tenants"][0]["seed"] = json!(7);
    seed["tenants"][0]["groups"] = json!([{"id": GRAPH, "displayName": "Buyers"}]);
    for _ in 0..2 {
        let server = TestServer::seeded(&seed).await;
        code(&Browser::new(&server).sign_in(&[], "Ada").await);
        let grants = server.client.read("/oauth2PermissionGrants").await;
        let second = &grants["value"][1]["id"];
        assert!(second.is_string(), "{grants}");
        let group = &mut seed["tenants"][0]["groups"][0];
        assert_ne!(group["id"], *second);
        *group = json!({"id": second, "displayName": "Buyers"});
    }
}

#[tokio::test]
async fn consent_page_prefers_the_texts_for_users_and_falls_back_to_the_others() {
    let mut seed = seed();
    seed["tenants"][0]["applications"][1]["api"]["oauth2PermissionScopes"] = json!([
        {"value": "read", "userConsentDisplayName": "user name",
         "userConsentDescription": "user description",
         "adminConsentDisplayName": "unseen name",
         "adminConsentDescription": "unseen description"},
        {"value": "write", "adminConsentDescription": "admin description"},
    ]);
    let server = TestServer::seeded(&seed).await;
    let mut browser = Browser::new(&server);
    let scope = [("scope", "api://orders/read api://orders/write")];
    let login = browser.open(&scope).await;
    let page = browser.submit(&login, Some("Ada"), "sign-in").await;
    for text in ["user name", "user description", "admin description"] {
        assert!(page.text.contains(text), "{text}: {}", page.text);
    }
    assert!(!page.text.contains("unseen"), "{}", page.text);
}
