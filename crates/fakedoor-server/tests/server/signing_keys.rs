use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::browser::{Browser, code};
use crate::code::{redeem, seed_with_public_client, tokens};
use crate::refresh::{SCOPE, refresh, refresh_token};
use crate::support::{API, CLIENT, Client, REDIRECT, TENANT, TestServer, encode_form, seed};
use crate::token::{grant, validate_token};
use crate::userinfo::ask;

const OTHER_TENANT: &str = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

async fn token(client: &Client) -> String {
    let answer = client.token(TENANT, &grant("api://orders")).await.json();
    answer["access_token"]
        .as_str()
        .expect("there is a token")
        .to_owned()
}

fn key_id(token: &str) -> String {
    jsonwebtoken::decode_header(token)
        .expect("the header is valid")
        .kid
        .expect("the header names a key")
}

pub(crate) async fn published_key_ids(client: &Client, tenant: &str) -> Vec<String> {
    let path = format!("/{tenant}/discovery/v2.0/keys");
    let mut ids: Vec<_> = client.get(&path).await.json()["keys"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|key| key["kid"].as_str().expect("the key has an ID").to_owned())
        .collect();
    ids.sort_unstable();
    ids
}

/// The IDs of the keys that the control API shows with this state.
pub(crate) fn with_state(keys: &Value, state: &str) -> Vec<String> {
    let keys = keys["value"].as_array().expect("a list").iter();
    keys.filter(|key| key["state"] == state)
        .map(|key| key["kid"].as_str().expect("the key has an ID").to_owned())
        .collect()
}

pub(crate) async fn rotate(client: &Client) -> Value {
    let answer = client
        .change(Method::POST, "/signingKeys/rotate", &json!({}))
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    answer.json()
}

#[tokio::test]
async fn token_validates_after_one_rotation_and_loses_its_key_after_two() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let earlier = token(client).await;
    rotate(client).await;
    let later = token(client).await;
    assert_ne!(key_id(&later), key_id(&earlier));
    for token in [&earlier, &later] {
        validate_token(client, &server.base, TENANT, API, token)
            .await
            .expect("the key is published");
    }
    rotate(client).await;
    let published = published_key_ids(client, TENANT).await;
    assert!(!published.contains(&key_id(&earlier)));
    validate_token(client, &server.base, TENANT, API, &later)
        .await
        .expect("the key is still published");
}

#[tokio::test]
async fn four_rotations_use_each_key_once_and_show_the_state_of_all() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let first = client.read("/signingKeys").await;
    let mut before = with_state(&first, "active");
    let mut used = before.clone();
    for rotation in 1..=4 {
        let keys = rotate(client).await;
        assert_eq!(keys["value"][rotation % 4]["state"], "active");
        assert_eq!(client.read("/signingKeys").await, keys);
        let active = with_state(&keys, "active");
        assert_eq!(with_state(&keys, "previous"), before);
        assert_eq!(with_state(&keys, "withdrawn").len(), 2);
        assert_eq!(active, [key_id(&token(client).await)]);
        let mut published = [active.clone(), before].concat();
        published.sort_unstable();
        assert_eq!(published_key_ids(client, TENANT).await, published);
        used.extend(active.clone());
        before = active;
    }
    assert_eq!(used.first(), used.last());
    used.sort_unstable();
    used.dedup();
    assert_eq!(used.len(), 4);
}

#[tokio::test]
async fn rotation_leaves_the_keys_of_another_tenant_alone() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let created = client
        .control(Method::POST, "/tenants", &json!({"id": OTHER_TENANT}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let before = published_key_ids(client, OTHER_TENANT).await;
    rotate(client).await;
    assert_eq!(published_key_ids(client, OTHER_TENANT).await, before);
    assert_ne!(published_key_ids(client, TENANT).await, before);
}

#[tokio::test]
async fn advance_leaves_the_clock_of_another_tenant_alone() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    client
        .control(Method::POST, "/tenants", &json!({"id": OTHER_TENANT}))
        .await;
    let ten_years = json!({"seconds": 10 * 365 * 24 * 60 * 60});
    let advanced = client.change(Method::POST, "/clock/advance", &ten_years);
    let advanced = advanced.await.text_field("now");
    let other = client.read_in(OTHER_TENANT, "/clock").await;
    assert_eq!(other.json()["offsetSeconds"], 0);
    let other = other.text_field("now");
    assert!(other < advanced, "{other} is not before {advanced}");
}

#[tokio::test]
async fn code_refresh_token_and_session_outlive_the_key_of_their_sign_in() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let client = &server.client;
    let mut browser = Browser::new(&server);
    let request = [("scope", SCOPE)];
    let first = code(&browser.sign_in(&request, "Ada").await);
    let first = redeem(&server, &first, &[]).await;
    let outstanding = code(&browser.open(&request).await);
    rotate(client).await;
    let active = with_state(&rotate(client).await, "active");

    let later = code(&browser.open(&request).await);
    for answer in [
        redeem(&server, &outstanding, &[]).await,
        refresh(&server, &refresh_token(&first), &[]).await,
        redeem(&server, &later, &[]).await,
    ] {
        let body = answer.json();
        for (audience, name) in [(CLIENT, "id_token"), (API, "access_token")] {
            let token = body[name].as_str().expect("there is a token");
            assert_eq!([key_id(token)], active[..], "{name}");
            validate_token(client, &server.base, TENANT, audience, token)
                .await
                .expect("the key is published");
        }
    }

    let body = first.json();
    let hint = body["id_token"].as_str().expect("there is a token");
    let query = encode_form(&[
        ("post_logout_redirect_uri", REDIRECT),
        ("id_token_hint", hint),
    ]);
    let path = format!("/{TENANT}/oauth2/v2.0/logout?{query}");
    let answer = browser.send(Method::GET, &path, &[], "").await;
    assert_eq!(answer.header("location"), Some(REDIRECT));
}

#[tokio::test]
async fn user_info_refuses_a_token_whose_key_was_withdrawn() {
    let server = TestServer::seeded(&seed_with_public_client()).await;
    let answer = tokens(&server, &[("scope", "openid")], &[]).await.json();
    let token = answer["access_token"].as_str().expect("there is a token");
    for expected in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
        rotate(&server.client).await;
        let answer = ask(&server, Method::GET, token).await;
        assert_eq!(answer.status, expected, "{}", answer.text);
    }
}

#[tokio::test]
async fn refused_rotation_changes_no_key() {
    let server = TestServer::seeded(&seed()).await;
    let client = &server.client;
    let before = client.read("/signingKeys").await;
    let path = format!("/_fakedoor/v1/tenants/{TENANT}/signingKeys/rotate");
    let json = [("content-type", "application/json")];
    for (headers, body, status) in [
        (&json[..], r#"{"count": 2}"#, StatusCode::BAD_REQUEST),
        (&[], "", StatusCode::UNSUPPORTED_MEDIA_TYPE),
    ] {
        let answer = client.send(Method::POST, &path, headers, body).await;
        assert_eq!(answer.status, status, "{}", answer.text);
    }
    assert_eq!(client.read("/signingKeys").await, before);
    let accepted = client.send(Method::POST, &path, &json, "").await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text);
}
