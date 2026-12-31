use hyper::{Method, StatusCode};
use serde_json::Value;

use crate::support::{TENANT, TestServer, seed};

#[tokio::test]
async fn start_page_says_what_it_is_also_in_the_place_of_the_real_host() {
    for base_url in [
        "https://entra.test:8443",
        "https://login.microsoftonline.com",
    ] {
        let server = TestServer::seeded_at(&seed(), base_url).await;
        let answer = server.client.get("/").await;
        assert_eq!(answer.status, StatusCode::OK);
        for expected in [
            "This is not Microsoft Entra ID.",
            "fakedoor, an unofficial emulator",
            "Never use it to protect anything real.",
            "Its signing keys are public",
            "are you tired of real doors",
            env!("CARGO_PKG_VERSION"),
            &format!("<code>{base_url}</code>"),
            &format!("<code>{base_url}/{{tenant}}/v2.0/.well-known/openid-configuration</code>"),
        ] {
            assert!(
                answer.text.contains(expected),
                "{expected}: {}",
                answer.text
            );
        }
        for hidden in ["<script", TENANT, "alpha.test"] {
            assert!(!answer.text.contains(hidden), "{hidden}: {}", answer.text);
        }
        for (name, value) in [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store, no-cache"),
            ("x-content-type-options", "nosniff"),
        ] {
            assert_eq!(answer.header(name), Some(value), "{name}");
        }
    }
}

#[tokio::test]
async fn links_of_the_start_page_are_relative_and_lead_to_an_answer() {
    let server = TestServer::seeded(&seed()).await;
    let page = server.client.get("/").await.text;
    let links: Vec<_> = page
        .split("href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert_eq!(
        links,
        ["/_fakedoor/v1/health", "/_fakedoor/v1/tenants"],
        "{page}"
    );
    for link in links {
        let answer = server.client.get(link).await;
        assert_eq!(answer.status, StatusCode::OK, "{link}");
    }
}

#[tokio::test]
async fn start_page_repeats_nothing_from_the_request() {
    let server = TestServer::seeded(&seed()).await;
    let hostile = "evil.example\"><script>alert(1)</script>";
    let headers = [
        ("host", hostile),
        ("x-forwarded-host", hostile),
        ("referer", hostile),
    ];
    let usual = server.client.get("/").await;
    let path = "/?a=%3Cscript%3Eevil.example";
    let answer = server.client.send(Method::GET, path, &headers, "").await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.text, usual.text);
    assert!(!answer.text.contains("unknown.example"));
    assert!(!format!("{:?}", answer.headers).contains("evil"));
}

#[tokio::test]
async fn start_page_has_only_get_and_head_and_goes_to_the_process_log() {
    let server = TestServer::seeded(&seed()).await;
    let head = server.client.send(Method::HEAD, "/", &[], "").await;
    assert_eq!((head.status, &*head.text), (StatusCode::OK, ""));
    let refused = server.client.send(Method::POST, "/", &[], "").await;
    assert_eq!(refused.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(refused.header("allow"), Some("GET, HEAD"));
    let log = server.stop().await;
    let entries: Vec<_> = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("each line is JSON"))
        .map(|entry| (entry["path"].clone(), entry["status"].clone()))
        .collect();
    assert_eq!(
        entries,
        [("/".into(), 200.into()), ("/".into(), 405.into())]
    );
}
