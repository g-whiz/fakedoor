use hyper::{Method, StatusCode};
use serde_json::json;

use crate::browser::{Browser, Changes, code, parameter, request};
use crate::code::{ADA, PUBLIC_REDIRECT, claims, redeem, seed_with_public_client};
use crate::refresh::{SCOPE, refresh, refresh_token};
use crate::support::{
    Answer, CLIENT, FORM, REDIRECT, TENANT, TestServer, encode_form, read_to_the_end,
};

const PATH: &str = "/oauth2/v2.0/logout";

async fn log_out(browser: &mut Browser, parameters: Changes<'_>) -> Answer {
    let path = format!("/{TENANT}{PATH}?{}", encode_form(parameters));
    browser.send(Method::GET, &path, &[], "").await
}

fn assert_page(answer: &Answer, title: &str) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    assert_eq!(answer.header("location"), None);
    let heading = format!("<h1>{title}</h1>");
    assert!(answer.text.contains(&heading), "{}", answer.text);
}

fn assert_signed_out_page(answer: &Answer) {
    assert_page(answer, "Signed out");
    assert_eq!(answer.header("x-dns-prefetch-control"), None);
}

/// Whether the browser gets a code without a page.
async fn has_session(browser: &mut Browser) -> bool {
    let answer = browser.open(&[("prompt", "none")]).await;
    parameter(&answer, "code").is_some()
}

#[tokio::test]
async fn logout_ends_the_session_and_returns_only_to_a_registered_address() {
    let mut seed = seed_with_public_client();
    let with_query = "https://app.example/end?x=1";
    let addresses = &mut seed["tenants"][0]["applications"][0]["web"]["redirectUris"];
    let addresses = addresses.as_array_mut().expect("there is a list");
    addresses.push(json!(with_query));
    addresses.push(json!("https://app.example"));
    let server = TestServer::seeded(&seed).await;
    let with_state = format!("{REDIRECT}?state=a%20%26%20b");
    let both = format!("{with_query}&state=s");
    let local = PUBLIC_REDIRECT.replace("localhost", "localhost:50123");
    let to = "post_logout_redirect_uri";
    let bare = "https://app.example";
    let padded = PUBLIC_REDIRECT.replace("localhost", "localhost:000080");
    let cases: [(Changes<'_>, Option<&str>); 9] = [
        (&[], None),
        (&[(to, REDIRECT)], Some(REDIRECT)),
        (&[(to, REDIRECT), ("state", "a & b")], Some(&with_state)),
        (&[(to, with_query), ("state", "s")], Some(&both)),
        (&[(to, &local), ("id_token_hint", "x")], Some(&local)),
        (
            &[(to, bare), ("state", "x")],
            Some("https://app.example/?state=x"),
        ),
        (&[(to, &padded)], None),
        (&[(to, "https://app.example/other")], None),
        (&[(to, "https://evil.example/")], None),
    ];
    for (parameters, address) in cases {
        let mut browser = Browser::new(&server);
        browser.sign_in(&[], "Ada").await;
        assert!(has_session(&mut browser).await);
        let answer = log_out(&mut browser, parameters).await;
        match address {
            Some(address) => {
                assert_eq!(answer.status, StatusCode::FOUND, "{}", answer.text);
                let found = answer.header("location").expect("there is an address");
                assert_eq!(found.replace('+', "%20"), address);
            }
            None => assert_signed_out_page(&answer),
        }
        assert!(!has_session(&mut browser).await, "{parameters:?}");
        assert_signed_out_page(&log_out(&mut browser, &[(to, REDIRECT)]).await);
    }
}

#[tokio::test]
async fn logout_leaves_other_browsers_and_refresh_tokens_alone() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut other = Browser::new(&server);
    other.sign_in(&[], "Ada").await;
    let mut browser = Browser::new(&server);
    let text = code(&browser.sign_in(&[("scope", SCOPE)], "Ada").await);
    let token = refresh_token(&redeem(&server, &text, &[]).await);
    let path = format!("/{TENANT}{PATH}");
    let body = encode_form(&[("post_logout_redirect_uri", REDIRECT)]);
    let answer = browser
        .send(Method::POST, &path, &[("content-type", FORM)], &body)
        .await;
    assert_eq!(answer.header("location"), Some(REDIRECT));
    assert!(!has_session(&mut browser).await);
    assert!(has_session(&mut other).await);
    let answer = refresh(&server, &token, &[]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test]
async fn logout_leaves_the_session_with_another_tenant_alone() {
    let other = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let mut seed = seed_with_public_client();
    let mut second = seed["tenants"][0].clone();
    second["id"] = json!(other);
    second["domains"] = json!(["beta.test"]);
    let tenants = seed["tenants"].as_array_mut().expect("there is a list");
    tenants.push(second);
    let server = TestServer::seeded(&seed).await;
    let authorize = format!("/{other}/oauth2/v2.0/authorize");
    let mut foreign = Browser::new(&server);
    let path = format!("{authorize}?{}", encode_form(&request(&[])));
    let page = foreign.send(Method::GET, &path, &[], "").await;
    foreign.submit(&page, Some("Ada"), "sign-in").await;
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let cookies = [foreign.cookie, browser.cookie].map(|cookie| cookie.expect("there is a cookie"));
    browser.cookie = Some(cookies.join("; "));

    let answer = log_out(&mut browser, &[("post_logout_redirect_uri", REDIRECT)]).await;
    assert_eq!(answer.header("location"), Some(REDIRECT));
    assert!(!has_session(&mut browser).await);
    let silent = encode_form(&request(&[("prompt", "none")]));
    let path = format!("{authorize}?{silent}");
    let answer = browser.send(Method::GET, &path, &[], "").await;
    let error = parameter(&answer, "error");
    assert_eq!(error.as_deref(), Some("interaction_required"), "no session");
}

#[tokio::test]
async fn logout_hint_selects_the_session_of_its_user() {
    let mut seed = seed_with_public_client();
    seed["tenants"][0]["applications"][0]["optionalClaims"] =
        json!({"idToken": [{"name": "login_hint"}]});
    let server = TestServer::seeded(&seed).await;
    let mut hints = Vec::new();
    for user in ["Ben", "Ada"] {
        let answer = Browser::new(&server).sign_in(&[], user).await;
        let answer = redeem(&server, &code(&answer), &[]).await;
        let hint = claims(&answer, "id_token")["login_hint"].clone();
        hints.push(hint.as_str().expect("there is a hint").to_owned());
    }
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let to = ("post_logout_redirect_uri", REDIRECT);
    for hint in [&hints[0], "ada@alpha.test"] {
        let answer = log_out(&mut browser, &[to, ("logout_hint", hint)]).await;
        assert_page(&answer, "Still signed in");
        assert!(has_session(&mut browser).await);
    }
    let answer = log_out(&mut browser, &[to, ("logout_hint", &hints[1])]).await;
    assert_eq!(answer.status, StatusCode::FOUND);
    assert!(!has_session(&mut browser).await);

    browser.sign_in(&[], "Ada").await;
    let client = &server.client;
    let none = json!({});
    let user = format!("/users/{ADA}");
    client.change(Method::DELETE, &user, &none).await;
    let answer = log_out(&mut browser, &[to, ("logout_hint", &hints[1])]).await;
    assert_eq!(answer.status, StatusCode::FOUND);
    let restore = format!("/directory/deletedItems/{ADA}/restore");
    client.change(Method::POST, &restore, &none).await;
    assert!(!has_session(&mut browser).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_by_post_needs_a_form_or_no_body_and_ignores_its_query() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let path = format!("/{TENANT}{PATH}");
    let json = [("content-type", "application/json")];
    let answer = browser.send(Method::POST, &path, &json, "{}").await;
    assert!(answer.text.contains("AADSTS9002313"), "{}", answer.text);
    let form = [("content-type", FORM)];
    let large = "a".repeat(66_000);
    let answer = browser.send(Method::POST, &path, &form, &large).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    let cookie = browser.cookie.clone().expect("there is a session");
    let chunked = |path: &str, chunks: &str| {
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}0\r\n\r\n"
        );
        read_to_the_end(server.client.send_raw(request.as_bytes()))
    };
    let answer = chunked(&path, "2\r\n{}\r\n");
    assert!(answer.contains("AADSTS9002313"), "{answer}");
    assert!(has_session(&mut browser).await);

    let query = encode_form(&[("post_logout_redirect_uri", REDIRECT)]);
    let with_address = format!("{path}?{query}");
    let answer = chunked(&with_address, "");
    assert!(answer.contains("<h1>Signed out</h1>"), "{answer}");
    assert!(!has_session(&mut browser).await);
    browser.sign_in(&[], "Ada").await;
    let answer = browser.send(Method::POST, &with_address, &[], "").await;
    assert_signed_out_page(&answer);
    assert!(!has_session(&mut browser).await);

    browser.sign_in(&[], "Ada").await;
    let body = format!("{query}&state=body");
    let path = format!("{path}?state=query");
    let answer = browser.send(Method::POST, &path, &form, &body).await;
    let expected = format!("{REDIRECT}?state=body");
    assert_eq!(answer.header("location"), Some(expected.as_str()));
}

#[tokio::test]
async fn fault_can_name_the_user_of_the_session_that_a_logout_ends() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let fault = json!({"match": {"endpoint": "logout", "userId": ADA},
        "outcome": {"aadsts": 50076}});
    let client = &server.client;
    client.change(Method::POST, "/faults", &fault).await;
    let mut ben = Browser::new(&server);
    ben.sign_in(&[], "Ben").await;
    for _ in 0..2 {
        assert_signed_out_page(&log_out(&mut ben, &[]).await);
    }
    let mut ada = Browser::new(&server);
    ada.sign_in(&[], "Ada").await;
    let answer = log_out(&mut ada, &[]).await;
    assert!(answer.text.contains("AADSTS50076"), "{}", answer.text);
}

#[tokio::test]
async fn refused_logout_shows_a_page_and_keeps_the_session() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let mut browser = Browser::new(&server);
    browser.sign_in(&[], "Ada").await;
    let fault = json!({"match": {"endpoint": "logout"}, "outcome": {"aadsts": 50076}});
    let client = &server.client;
    client.change(Method::POST, "/faults", &fault).await;
    let to = ("post_logout_redirect_uri", REDIRECT);
    let path = format!("/{TENANT}{PATH}");
    let unknown = format!("/{CLIENT}{PATH}");
    for (path, code) in [
        (path.clone(), 50076),
        (format!("{path}?state=a&state=b"), 9_002_313),
        (unknown, 90002),
    ] {
        let answer = browser.send(Method::GET, &path, &[], "").await;
        let text = format!("AADSTS{code}");
        assert!(answer.text.contains(&text), "{path}: {}", answer.text);
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        assert_eq!(answer.header("x-ms-clientdata"), None);
        assert_eq!(answer.header("location"), None);
    }
    let answer = browser.send(Method::PUT, &path, &[], "").await;
    assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(has_session(&mut browser).await);
    let answer = log_out(&mut browser, &[to]).await;
    assert_eq!(answer.header("location"), Some(REDIRECT));
}
