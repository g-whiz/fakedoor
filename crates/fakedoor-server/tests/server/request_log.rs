use fakedoor_server::{Config, Limits};
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::{Browser, code};
use crate::support::{CLIENT, FORM, REDIRECT, SECRET, TENANT, TestServer, encode_form, seed};

#[tokio::test]
async fn entry_describes_the_request_without_a_secret_or_an_unknown_value() {
    let server = TestServer::seeded(&seed()).await;
    let sent = "0f0f0f0f-1111-4222-8333-444444444444";
    let path = format!("/{TENANT}/oauth2/v2.0/token");
    let body = format!(
        "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}&scope=api://orders/.default&made_up=private-value&pasted-{SECRET}&client-request-id={sent}"
    );
    let headers = [("content-type", FORM)];
    let answer = server
        .client
        .send(
            Method::POST,
            &format!("{path}?code=query-value"),
            &headers,
            &body,
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    let token = answer.json()["access_token"]
        .as_str()
        .expect("a token")
        .to_owned();

    let log_path = format!("/tenants/{TENANT}/requests");
    let log = server.client.get(&format!("/_fakedoor/v1{log_path}")).await;
    for hidden in [SECRET, "private-value", "query-value", token.as_str()] {
        assert!(!log.text.contains(hidden), "{}", log.text);
    }
    let mut log = log.json();
    let entry = log["value"][0].take();
    assert!(entry["time"].is_string());
    assert_eq!(
        entry,
        json!({
            "time": entry["time"],
            "method": "POST",
            "path": path,
            "grantType": "client_credentials",
            "clientId": CLIENT,
            "scopes": ["api://orders/.default"],
            "omittedScopes": 0,
            "correlationId": sent,
            "parameters": ["grant_type", "client_id", "client_secret", "scope", "client-request-id"],
            "unrecognizedParameters": ["code", "made_up"],
            "omittedParameters": 0,
            "invalidParameters": 1,
            "status": 200,
        })
    );
}

#[tokio::test]
async fn sign_in_leaves_no_code_cookie_token_or_state_in_the_log() {
    let server = TestServer::seeded(&seed()).await;
    let mut browser = Browser::new(&server);
    let sent = "0f0f0f0f-1111-4222-8333-444444444444";
    let changes = [
        ("state", "private-state"),
        ("nonce", "private-nonce"),
        ("login_hint", "private-hint"),
        ("client-request-id", sent),
    ];
    let answer = browser.sign_in(&changes, "Ada").await;
    let code = code(&answer);
    let body = encode_form(&[
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT),
        ("client_secret", SECRET),
        ("code", &code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", "private-verifier"),
    ]);
    server.client.token(TENANT, &body).await;
    let cookie = browser.cookie.clone().expect("a session started");
    let (_, cookie) = cookie.rsplit_once('=').expect("the cookie has a value");
    let path = format!("/_fakedoor/v1/tenants/{TENANT}/requests");
    let log = server.client.get(&path).await;
    let process_log = server.stop().await;
    for text in [&log.text, &process_log] {
        for hidden in ["private-", code.as_str(), cookie, SECRET] {
            assert!(!text.contains(hidden), "{hidden}: {text}");
        }
    }
    let log = log.json();
    let entries = log["value"].as_array().expect("a list");
    let of = |name: &str| -> Vec<_> { entries.iter().map(|entry| entry[name].clone()).collect() };
    assert_eq!(of("status"), [200, 200, 302, 400]);
    let login = format!("/{TENANT}/login");
    let authorize = format!("/{TENANT}/oauth2/v2.0/authorize");
    let token = format!("/{TENANT}/oauth2/v2.0/token");
    assert_eq!(of("path"), [authorize, login.clone(), login, token]);
    assert_eq!(of("clientId"), [CLIENT; 4]);
    for entry in &entries[..3] {
        assert_eq!(entry["correlationId"], sent);
        assert_eq!(
            entry["scopes"],
            json!(["openid", "profile", "api://orders/read"])
        );
    }
    assert_eq!(
        entries[1]["parameters"],
        json!(["request", "user", "action"])
    );
}

#[tokio::test]
async fn secret_in_the_place_of_the_client_id_stays_out_of_the_error_and_the_log() {
    let server = TestServer::seeded(&seed()).await;
    let body = format!("grant_type=client_credentials&client_id={SECRET}&client_secret=x&scope=y");
    let error = server.client.token(TENANT, &body).await;
    let expected = "Application with identifier 'unknown' was not found";
    assert!(error.text.contains(expected), "{}", error.text);
    let log = server
        .client
        .get(&format!("/_fakedoor/v1/tenants/{TENANT}/requests"))
        .await;
    assert!(!log.text.contains(SECRET), "{}", log.text);
    assert_eq!(log.json()["value"][0]["aadstsCode"], 700_016);
}

#[tokio::test]
async fn entry_keeps_a_bounded_part_of_a_large_request() {
    let server = TestServer::seeded(&seed()).await;
    let accents = "\u{e9}".repeat(200);
    let scopes = format!("{accents} {}", "s ".repeat(50));
    let names = "name=x&".repeat(5000);
    server
        .client
        .token(TENANT, &format!("{names}scope={scopes}"))
        .await;
    let log = server
        .client
        .get(&format!("/_fakedoor/v1/tenants/{TENANT}/requests"))
        .await;
    assert!(log.text.len() < 2000, "{}", log.text.len());
    let entry = &log.json()["value"][0];
    assert_eq!(
        entry["unrecognizedParameters"].as_array().map(Vec::len),
        Some(20)
    );
    assert_eq!(entry["omittedParameters"], 4980);
    assert_eq!(entry["scopes"].as_array().map(Vec::len), Some(10));
    assert_eq!(entry["omittedScopes"], 41);
    assert_eq!(entry["scopes"][0], format!("{}...", "\u{e9}".repeat(128)));
}

#[tokio::test]
async fn secret_in_the_place_of_a_grant_type_or_a_name_stays_out_of_the_log() {
    let server = TestServer::seeded(&seed()).await;
    for body in ["grant_type=hunter2", "aHVudGVyMg=", "aHVudGVyMg=="] {
        server.client.token(TENANT, body).await;
    }
    let log = server
        .client
        .get(&format!("/_fakedoor/v1/tenants/{TENANT}/requests"))
        .await;
    assert!(
        !log.text.contains("hunter2") && !log.text.contains("aHVudGVyMg"),
        "{}",
        log.text
    );
    let entries = log.json();
    assert_eq!(entries["value"][0]["grantType"], "(unrecognized)");
    assert_eq!(entries["value"][2]["invalidParameters"], 1);
}

#[tokio::test]
async fn full_log_drops_its_oldest_entry_and_counts_it_until_it_is_cleared() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_limits(Limits::default().with_log_entries_per_tenant(2));
    let server = TestServer::start(config).await;
    for name in ["one", "two", "three"] {
        server.client.get(&format!("/{TENANT}/{name}")).await;
    }
    let path = format!("/tenants/{TENANT}/requests");
    let log = server
        .client
        .get(&format!("/_fakedoor/v1{path}"))
        .await
        .json();
    assert_eq!(log["dropped"], 1);
    let paths: Vec<_> = log["value"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|entry| entry["path"].clone())
        .collect();
    assert_eq!(
        paths,
        [format!("/{TENANT}/two"), format!("/{TENANT}/three")]
    );
    server
        .client
        .control(Method::DELETE, &path, &Value::Null)
        .await;
    let cleared = server
        .client
        .get(&format!("/_fakedoor/v1{path}"))
        .await
        .json();
    assert_eq!(cleared, json!({"value": [], "dropped": 0}));
}

#[tokio::test]
async fn request_without_an_existing_tenant_goes_to_the_process_log_only() {
    let server = TestServer::seeded(&seed()).await;
    let body = format!("grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}");
    server.client.token(TENANT, &body).await;
    server.client.token("beta.test", &body).await;
    let output = server.stop().await;
    assert!(!output.contains(SECRET), "{output}");
    let lines: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).expect("each line is JSON"))
        .collect();
    assert_eq!(lines.len(), 1, "{output}");
    assert_eq!(lines[0]["path"], "/beta.test/oauth2/v2.0/token");
    assert_eq!(lines[0]["aadstsCode"], 90002);
}
