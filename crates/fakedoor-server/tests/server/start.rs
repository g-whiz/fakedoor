use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fakedoor_server::{Certificates, Config, Server, StartError};
use hyper::{Method, StatusCode};
use rcgen::{CertificateParams, KeyPair};
use serde_json::json;

use crate::support::{
    FORM, SECRET, SharedLog, TENANT, TestServer, read_to_the_end, seed, temporary_path,
};

const HALF_A_HEADER: &[u8] = b"GET /_fakedoor/v1/health HTTP/1.1\r\nHo";

#[tokio::test]
async fn generated_certificate_covers_the_public_host_and_the_loopback_names() {
    let config = Config::default()
        .with_base_url("https://entra.test:8443".parse().expect("the URL is valid"));
    let server = TestServer::start(config).await;
    for host in ["entra.test", "localhost", "127.0.0.1", "::1"] {
        let answer = server
            .client
            .send_to(host, Method::GET, "/_fakedoor/v1/health", &[], "")
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn supplied_certificate_and_key_are_used() {
    let key = KeyPair::generate().expect("a key is generated");
    let certificate = CertificateParams::new(vec!["localhost".to_owned()])
        .and_then(|params| params.self_signed(&key))
        .expect("a certificate is generated");
    let certificate_file = temporary_path("server.pem");
    let key_file = temporary_path("server.key");
    fs::write(&certificate_file, certificate.pem()).expect("the file is written");
    fs::write(&key_file, key.serialize_pem()).expect("the file is written");
    let config = |key_file| {
        Config::default()
            .with_address(([127, 0, 0, 1], 0).into())
            .with_certificates(Certificates::Supplied {
                certificate_file: certificate_file.clone(),
                key_file,
            })
    };
    let server = Server::bind(&config(key_file.clone())).expect("the server starts");
    let server = TestServer::run(
        server,
        certificate.into(),
        io::empty(),
        SharedLog::default(),
    );
    let health = server.client.get("/_fakedoor/v1/health").await;
    assert_eq!(health.json(), json!({"status": "ok"}));

    let error = Server::bind(&config(certificate_file.clone())).expect_err("the key is missing");
    assert!(
        error
            .to_string()
            .contains(&certificate_file.display().to_string()),
        "{error}"
    );
    for file in [certificate_file, key_file] {
        fs::remove_file(file).expect("the file can be removed");
    }
}

#[tokio::test]
async fn second_start_on_an_address_fails_and_keeps_the_ca_file_of_the_first() {
    let ca_file = temporary_path("kept-ca.pem");
    let config = Config::default().with_certificates(Certificates::Generated {
        ca_file: Some(ca_file.clone()),
    });
    let first = Server::bind(&config.clone().with_address(([127, 0, 0, 1], 0).into()))
        .expect("the server starts");
    let before = fs::read(&ca_file).expect("the CA file is written");
    let error =
        Server::bind(&config.with_address(first.local_addr())).expect_err("the address is in use");
    assert!(matches!(error, StartError::Bind { .. }), "{error}");
    let after = fs::read(&ca_file).expect("the CA file is still there");
    assert_eq!(before, after);
    fs::remove_file(ca_file).expect("the file can be removed");
}

#[test]
fn invalid_seed_names_the_field_and_hides_the_secret() {
    let mut misplaced = seed();
    misplaced["tenants"][0]["applications"][0]["passwordCredentials"] = json!(SECRET);
    let mut misspelled = seed();
    misspelled["tenants"][0]["applications"][1]["identifierUri"] = json!("api://orders");
    let mut contradictory = seed();
    contradictory["tenants"][0]["servicePrincipals"][1]["appId"] =
        contradictory["tenants"][0]["servicePrincipals"][0]["appId"].clone();
    for (seed, field) in [
        (
            misplaced.to_string(),
            "tenants[0].applications[0].passwordCredentials: ",
        ),
        (
            misspelled.to_string(),
            "tenants[0].applications[1].identifierUri: unknown field",
        ),
        (
            contradictory.to_string(),
            "tenants[0].servicePrincipals[1].appId: ",
        ),
        (format!("{{\"tenants\": {SECRET}"), "line 1"),
    ] {
        let config = Config::default()
            .with_address(([127, 0, 0, 1], 0).into())
            .with_seed(seed.into_bytes());
        let error = Server::bind(&config).expect_err("the seed is invalid");
        let text = error.to_string();
        assert!(text.contains(field), "{text}");
        assert!(!text.contains(SECRET), "{text}");
    }
}

#[tokio::test]
async fn client_that_never_finishes_its_handshake_blocks_nobody_and_no_shutdown() {
    let server = TestServer::start(Config::default()).await;
    let port: u16 = server
        .base
        .rsplit(':')
        .next()
        .and_then(|port| port.parse().ok())
        .expect("the base has a port");
    let mut silent = TcpStream::connect(("127.0.0.1", port)).expect("the server listens");
    let health = server.client.get("/_fakedoor/v1/health").await;
    assert_eq!(health.status, StatusCode::OK);
    server.stop().await;
    let read = silent.read(&mut [0; 1]);
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_without_a_complete_header_is_closed() {
    let config = Config::default().with_idle_timeout(Duration::from_secs(1));
    let (server, ca) = TestServer::bind(config);
    let log = SharedLog::default();
    let server = TestServer::run(server, ca, log.clone(), log);
    let connection = server.client.send_raw(HALF_A_HEADER);
    assert_eq!(read_to_the_end(connection), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn half_a_header_does_not_hold_up_the_shutdown() {
    let server = TestServer::start(Config::default()).await;
    let connection = server.client.send_raw(HALF_A_HEADER);
    let health = server.client.get("/_fakedoor/v1/health").await;
    assert_eq!(health.status, StatusCode::OK);
    let start = Instant::now();
    server.stop().await;
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(read_to_the_end(connection), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_serves_another_request_after_a_body_that_nothing_reads() {
    let config = Config::default().with_seed(seed().to_string().into_bytes());
    let server = TestServer::start(config).await;
    for (method, path, status) in [
        ("POST", format!("/{TENANT}/oauth2/v2.0/devicecode"), 400),
        ("GET", format!("/{TENANT}/discovery/v2.0/keys"), 200),
        ("POST", "/_fakedoor/v1/tenants".to_owned(), 415),
        (
            "DELETE",
            format!("/_fakedoor/v1/tenants/{TENANT}/requests"),
            204,
        ),
    ] {
        let head = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 50000\r\n\r\n");
        let mut connection = server.client.send_raw(head.as_bytes());
        connection
            .write_all("a".repeat(50_000).as_bytes())
            .expect("the server reads the body");
        connection
            .write_all(b"GET /_fakedoor/v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .expect("the connection is open");
        let answers = read_to_the_end(connection);
        assert!(
            answers.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answers}"
        );
        assert!(answers.ends_with(r#"{"status":"ok"}"#), "{answers}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn body_that_does_not_arrive_in_time_is_refused_as_json() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_body_timeout(Duration::from_millis(100));
    let server = TestServer::start(config).await;
    for (path, content_type, error) in [
        (
            format!("/{TENANT}/oauth2/v2.0/token"),
            FORM,
            "fakedoor refused the request, because its body did not arrive in time.",
        ),
        (
            "/_fakedoor/v1/tenants".to_owned(),
            "application/json",
            r#""code":"requestTimeout""#,
        ),
    ] {
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {content_type}\r\nContent-Length: 9\r\n\r\nab"
        );
        let response = read_to_the_end(server.client.send_raw(request.as_bytes()));
        assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
        assert!(response.contains("\r\nconnection: close\r\n"), "{response}");
        assert!(response.contains(error), "{response}");
    }
}

/// A writer whose first write returns only when the test ends.
struct NeverRead(mpsc::Receiver<()>);

impl Write for NeverRead {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.recv().unwrap_or_default();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn process_log_that_nobody_reads_blocks_neither_requests_nor_the_shutdown() {
    let (_until_the_end, blocked) = mpsc::channel();
    let (server, ca) = TestServer::bind(Config::default());
    let server = TestServer::run(server, ca, NeverRead(blocked), SharedLog::default());
    for _ in 0..3 {
        let unknown = server.client.get("/beta.test/discovery/v2.0/keys").await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    }
    server.stop().await;
}
