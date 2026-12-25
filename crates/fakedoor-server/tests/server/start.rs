use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::num::NonZeroUsize;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fakedoor_server::{Certificates, Config, Limits, Server, StartError};
use hyper::{Method, StatusCode};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use serde_json::json;

use crate::support::{
    FORM, RawConnection, SECRET, SharedLog, TENANT, TestServer, read_to_the_end, seed,
    temporary_path,
};
use crate::token::grant;

/// A certificate of X.509 version 1, which `rcgen` does not create.
const VERSION_1: &str = "MIIBFDCBuwIUGxNCqhTUt9BW1LjL6BwB39SDQL8wCgYIKoZIzj0EAwIwDDEKMAgGA1UEAwwBYTAgFw0yNjEyMjUwMzQzNDdaGA8yMTI2MTIwMTAzNDM0N1owDDEKMAgGA1UEAwwBYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABONYj5rOnPSUCo2vcWRDIVRXKDWPxOd7YV2u6IdUaG/1BTA92YC94urg8Ina0UavpSkqD3c/zZmSDLhAJyQ6oUowCgYIKoZIzj0EAwIDSAAwRQIhAJdiF+PgD7mAwdRvyYYptcSUKs8yLb85VCj6mjhiHViqAiBFiX46tzVHeVUDuXIaW2Rx/V84ZBTJRXXCuCFnZA2YCA==";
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
    let config = Config::default()
        .with_address(([127, 0, 0, 1], 0).into())
        .with_certificates(Certificates::Supplied {
            certificate_file: certificate_file.clone(),
            key_file: key_file.clone(),
        });
    let server = Server::bind(&config).expect("the server starts");
    let server = TestServer::run(
        server,
        certificate.into(),
        io::empty(),
        SharedLog::default(),
    );
    let health = server.client.get("/_fakedoor/v1/health").await;
    assert_eq!(health.json(), json!({"status": "ok"}));

    for file in [certificate_file, key_file] {
        fs::remove_file(file).expect("the file can be removed");
    }
}

fn certificate_with(key: &KeyPair, extensions: Vec<CustomExtension>) -> String {
    let mut params =
        CertificateParams::new(vec!["localhost".to_owned()]).expect("the name is valid");
    params.custom_extensions = extensions;
    let certificate = params.self_signed(key);
    certificate.expect("the key can sign").pem()
}

#[test]
fn unusable_certificate_or_key_names_its_file_and_hides_its_content() {
    let key_pair = KeyPair::generate().expect("a key is generated");
    let certificate = certificate_with(&key_pair, vec![]);
    let mut unknown = CustomExtension::from_oid_content(&[1, 2, 3], vec![5, 0]);
    unknown.set_criticality(true);
    let critical = certificate_with(&key_pair, vec![unknown]);
    let key = key_pair.serialize_pem();
    let other_key = KeyPair::generate()
        .expect("a key is generated")
        .serialize_pem();
    let version_1 =
        format!("-----BEGIN CERTIFICATE-----\n{VERSION_1}\n-----END CERTIFICATE-----\n");
    let no_base64 = key.replacen("MIG", "M?G", 1);
    let no_key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let encrypted = "# J\u{e9}\n".to_owned() + &key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
    let latin_1 =
        |text: &str| -> Vec<u8> { text.chars().filter_map(|c| u8::try_from(c).ok()).collect() };
    let old_encrypted = key.replace("PRIVATE KEY", "RSA PRIVATE KEY").replacen(
        "KEY-----\n",
        "KEY-----\nProc-Type: 4,ENCRYPTED\n\n",
        1,
    );
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let certificate_file = temporary_path("unusable.pem");
    let key_file = temporary_path("unusable.key");
    let one_line = |pem: &str| pem.replace('\n', "");
    let escaped = key.trim_end().replace('\n', "\\n");
    let without_end = one_line(&key).replace("-----END PRIVATE KEY-----", "");
    let lost = "line breaks are lost";
    for (certificate_text, key_text, at_fault, reason) in [
        (&*certificate, &*one_line(&key), &key_file, lost),
        (&certificate, &escaped, &key_file, lost),
        (&certificate, &without_end, &key_file, lost),
        (&one_line(&key), &key, &certificate_file, lost),
        (&certificate, "", &key_file, "it holds no PEM private key"),
        (&key, &key, &certificate_file, "it holds no PEM certificate"),
        (
            broken,
            &key,
            &certificate_file,
            "no valid X.509 certificate",
        ),
        (
            &version_1,
            &key,
            &certificate_file,
            "has to be X.509 version 3",
        ),
        (
            &critical,
            &key,
            &certificate_file,
            "does not support its first certificate",
        ),
        (&certificate, &other_key, &key_file, "does not belong"),
        (&certificate, &no_base64, &key_file, "not valid base64"),
        (
            &certificate,
            no_key,
            &key_file,
            "cannot use its private key",
        ),
        (
            &certificate,
            &encrypted,
            &key_file,
            "its private key is encrypted",
        ),
        (
            &certificate,
            &old_encrypted,
            &key_file,
            "its private key is encrypted",
        ),
    ] {
        fs::write(&certificate_file, certificate_text).expect("the file is written");
        fs::write(&key_file, latin_1(key_text)).expect("the file is written");
        let config = Config::default()
            .with_address(([127, 0, 0, 1], 0).into())
            .with_certificates(Certificates::Supplied {
                certificate_file: certificate_file.clone(),
                key_file: key_file.clone(),
            });
        let error = Server::bind(&config).expect_err("the files are unusable");
        let secret = key.lines().nth(1).expect("the key has a second line");
        let bytes = format!("{:?}", secret.as_bytes());
        let bytes = bytes.trim_matches(['[', ']']);
        for text in [error.to_string(), format!("{error:?}")] {
            let names_file = format!("{}", at_fault.display());
            assert!(
                text.contains(&names_file) && text.contains(reason),
                "{text}"
            );
            assert!(!text.contains(secret) && !text.contains(bytes), "{text}");
        }
    }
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

#[tokio::test]
async fn restart_replaces_the_ca_file_in_one_step_and_keeps_its_mode_and_a_link() {
    let directory = temporary_path("restart");
    fs::create_dir(&directory).expect("the directory can be created");
    let ca_file = directory.join("ca.pem");
    let link = directory.join("link.pem");
    symlink(&ca_file, &link).expect("the link can be created");
    let start = |path: &Path| {
        let config = Config::default()
            .with_address(([127, 0, 0, 1], 0).into())
            .with_certificates(Certificates::Generated {
                ca_file: Some(path.to_path_buf()),
            });
        drop(Server::bind(&config).expect("the server starts"));
        fs::read_to_string(&ca_file).expect("the CA file is written")
    };
    let first = start(&ca_file);
    fs::set_permissions(&ca_file, Permissions::from_mode(0o640)).expect("the mode can be set");
    let mut reader = fs::File::open(&ca_file).expect("the CA file is there");
    let second = start(&ca_file);
    let mut read = String::new();
    reader
        .read_to_string(&mut read)
        .expect("the file can be read");
    assert_eq!(read, first);
    assert_ne!(second, first);
    let mode = fs::metadata(&ca_file).expect("the CA file is there").mode();
    assert_eq!(mode & 0o777, 0o640);
    assert_ne!(start(&link), second);
    assert!(link.is_symlink());
    let files = fs::read_dir(&directory).expect("the directory can be read");
    assert_eq!(files.count(), 2);
    fs::remove_dir_all(directory).expect("the directory can be removed");
}

#[test]
fn file_or_seed_that_cannot_be_used_stops_the_start() {
    let config = Config::default().with_address(([127, 0, 0, 1], 0).into());
    let ca_file = temporary_path("missing").join("ca.pem");
    let name = ca_file.display().to_string();
    let unwritable = config.clone().with_certificates(Certificates::Generated {
        ca_file: Some(ca_file),
    });
    let error = Server::bind(&unwritable).expect_err("the directory is missing");
    assert!(matches!(error, StartError::CaFile { .. }), "{error}");
    assert!(error.to_string().contains(&name), "{error}");

    let large = config
        .with_control_body_bytes(10)
        .with_seed(br#"{"tenants":[]}"#.to_vec());
    let error = Server::bind(&large).expect_err("the seed is too large");
    assert_eq!(error.to_string(), "the seed file exceeds 10 bytes");
}

#[tokio::test]
async fn new_ca_file_avoids_a_planted_link_and_a_failure_keeps_the_old_file() {
    let directory = temporary_path("planted");
    fs::create_dir(&directory).expect("the directory can be created");
    let start = |path: &Path| {
        let config = Config::default()
            .with_address(([127, 0, 0, 1], 0).into())
            .with_certificates(Certificates::Generated {
                ca_file: Some(path.to_path_buf()),
            });
        Server::bind(&config).map(drop)
    };
    let ca_file = directory.join("ca.pem");
    let victim = directory.join("victim");
    let planted = directory.join(format!("ca.pem.{}-0.tmp", std::process::id()));
    fs::write(&victim, "precious").expect("the file can be written");
    symlink(&victim, &planted).expect("the link can be created");
    start(&ca_file).expect("the server starts");
    assert_eq!(
        fs::read_to_string(&victim).ok().as_deref(),
        Some("precious")
    );
    assert!(ca_file.is_file() && !ca_file.is_symlink());

    let without_room_for_a_suffix = directory.join("a".repeat(255));
    fs::write(&without_room_for_a_suffix, "old").expect("the file can be written");
    let error = start(&without_room_for_a_suffix).expect_err("no new file can be created");
    assert!(matches!(error, StartError::CaFile { .. }), "{error}");
    let kept = fs::read_to_string(&without_room_for_a_suffix);
    assert_eq!(kept.ok().as_deref(), Some("old"));
    fs::remove_dir_all(directory).expect("the directory can be removed");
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
    let mut with_long_name = seed();
    let name = format!("{}@alpha.test", "x".repeat(1014));
    with_long_name["tenants"][0]["users"] = json!([{"userPrincipalName": name}]);
    let mut with_many_slashes = seed();
    with_many_slashes["tenants"][0]["applications"][1]["api"] =
        json!({"oauth2PermissionScopes": [{"value": "/".repeat(16)}]});
    let mut without_blueprint = seed();
    without_blueprint["tenants"][0]["agentIdentities"] =
        json!([{"blueprintAppId": "99999999-9999-4999-8999-999999999999"}]);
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
        (
            without_blueprint.to_string(),
            "tenants[0].agentIdentities[0].blueprintAppId: ",
        ),
        (
            with_long_name.to_string(),
            "tenants[0].users[0].userPrincipalName: expected at most 1024 bytes",
        ),
        (
            with_many_slashes.to_string(),
            "tenants[0].applications[1].api.oauth2PermissionScopes[0].value: expected at most 15 slashes",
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
    let stopped = tokio::time::timeout(Duration::from_secs(5), server.stop()).await;
    stopped.expect("the shutdown does not wait for the handshake");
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

/// Sends a request that waits for `delay_ms`, and returns once it waits.
async fn delayed_request(server: &TestServer, delay_ms: u32) -> RawConnection {
    let faults = format!("/tenants/{TENANT}/faults");
    let fault = json!({"outcome": {"delayMs": delay_ms}});
    server.client.control(Method::POST, &faults, &fault).await;
    let keys = format!("GET /{TENANT}/discovery/v2.0/keys HTTP/1.1\r\nHost: x\r\n\r\n");
    let connection = server.client.send_raw(keys.as_bytes());
    let waits = async { while server.client.read("/faults").await["value"] != json!([]) {} };
    tokio::time::timeout(Duration::from_secs(10), waits)
        .await
        .expect("the request arrives");
    connection
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_finishes_a_short_request_and_gives_up_a_long_one() {
    let server = TestServer::seeded(&seed()).await;
    let connection = delayed_request(&server, 500).await;
    server.stop().await;
    let answer = read_to_the_end(connection);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");

    let server = TestServer::seeded(&seed()).await;
    let connection = delayed_request(&server, 30_000).await;
    let nothing_left = async {
        server.stop().await;
        let metrics = tokio::runtime::Handle::current().metrics();
        while metrics.num_alive_tasks() > 0 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), nothing_left)
        .await
        .expect("no task of the server waits for the delay");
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
async fn body_that_does_not_arrive_as_a_whole_is_refused_as_json() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_body_timeout(Duration::from_millis(100));
    let server = TestServer::start(config).await;
    let token = format!("/{TENANT}/oauth2/v2.0/token");
    let token = (token.as_str(), FORM);
    let control = ("/_fakedoor/v1/tenants", "application/json");
    let late = "Content-Length: 9\r\n\r\nab";
    let broken = "Transfer-Encoding: chunked\r\n\r\nno size\r\n";
    for ((path, content_type), body, status, error) in [
        (
            token,
            late,
            408,
            "fakedoor refused the request, because its body did not arrive in time.",
        ),
        (control, late, 408, r#""code":"requestTimeout""#),
        (
            token,
            broken,
            400,
            "fakedoor refused the request, because its body is incomplete.",
        ),
        (control, broken, 400, "the body is incomplete"),
    ] {
        let request =
            format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {content_type}\r\n{body}");
        let response = read_to_the_end(server.client.send_raw(request.as_bytes()));
        let expected = format!("HTTP/1.1 {status} ");
        assert!(response.starts_with(&expected), "{response}");
        assert!(response.contains("\r\nconnection: close\r\n"), "{response}");
        assert!(response.contains(error), "{response}");
        let answer = server.client.token(TENANT, &grant("api://orders")).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn header_beyond_its_limit_is_refused_and_the_largest_one_is_served() {
    const MOST_BYTES: usize = 417_792;
    let server = TestServer::start(Config::default()).await;
    let start = "GET /_fakedoor/v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n";
    let fields = |count: usize| format!("{start}{}\r\n", "a: b\r\n".repeat(count - 2));
    let unfinished = format!("{start}a: ");
    let filled = |bytes: usize| format!("{unfinished}{}", "b".repeat(bytes - unfinished.len()));
    for (request, status) in [
        (fields(101), 431),
        (fields(100), 200),
        (filled(MOST_BYTES), 431),
        (filled(MOST_BYTES - 5) + "\r\n\r\n", 200),
    ] {
        let answer = read_to_the_end(server.client.send_raw(request.as_bytes()));
        let expected = format!("HTTP/1.1 {status} ");
        assert!(answer.starts_with(&expected), "{status}: {answer}");
        assert_eq!(answer.ends_with("\r\n\r\n"), status == 431, "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn path_and_query_have_a_limit_and_only_the_control_api_explains_it() {
    let server = TestServer::start(Config::default()).await;
    let explained = "uriTooLong";
    for (start, length, status, text) in [
        ("/_fakedoor/v1/", 8192, 404, "notFound"),
        ("/_fakedoor/v1/", 8193, 414, explained),
        ("/_fakedoor/v1/health?", 8192, 200, "ok"),
        ("/_fakedoor/v1/health?", 8193, 414, explained),
        ("/_fakedoor/v1/", 65_534, 414, explained),
        ("/_fakedoor/v1/", 65_535, 414, ""),
        ("/", 8192, 404, ""),
        ("/", 8193, 414, ""),
    ] {
        let target = format!("{start}{}", "a".repeat(length - start.len()));
        let request = format!("GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let answer = read_to_the_end(server.client.send_raw(request.as_bytes()));
        let expected = format!("HTTP/1.1 {status} ");
        assert!(answer.starts_with(&expected), "{start} {length}: {answer}");
        let (_, body) = answer.split_once("\r\n\r\n").expect("there is a head");
        assert!(body.contains(text), "{start} {length}: {answer}");
        assert_eq!(body.is_empty(), text.is_empty(), "{start} {length}: {body}");
    }
}

/// Sends requests until the server closes the connection, and reads no answer.
fn send_without_reading(mut connection: RawConnection) {
    let request = format!("GET /{TENANT}/discovery/v2.0/keys HTTP/1.1\r\nHost: x\r\n\r\n");
    while connection.write_all(request.as_bytes()).is_ok() {}
}

#[tokio::test(flavor = "multi_thread")]
async fn client_that_waits_or_never_reads_keeps_its_place_only_for_the_idle_time() {
    let idle_timeout = Duration::from_secs(1);
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_idle_timeout(idle_timeout)
        .with_connections(NonZeroUsize::MIN);
    let server = TestServer::start(config).await;

    let start = Instant::now();
    let mut idle = server
        .client
        .send_raw(b"GET /_fakedoor/v1/health HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut status = [0; 13];
    idle.read_exact(&mut status).expect("the server answers");
    assert_eq!(&status, b"HTTP/1.1 200 ");
    let next = server.client.get("/_fakedoor/v1/health").await;
    assert_eq!(next.status, StatusCode::OK);
    assert!(start.elapsed() >= idle_timeout, "the limit is not applied");
    let answers = read_to_the_end(idle);
    assert!(!answers.contains("HTTP/1.1 200 "), "{answers}");

    let connection = server.client.send_raw(b"");
    let silent = tokio::task::spawn_blocking(|| send_without_reading(connection));
    let end = tokio::time::timeout(Duration::from_secs(30), silent).await;
    end.expect("the server closes the connection")
        .expect("the client does not panic");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_over_the_limit_gets_an_answer_whether_the_client_waits_or_not() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_control_body_bytes(100_000);
    let server = TestServer::start(config).await;
    let head = |path: &str, media_type: &str, more: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {media_type}\r\nContent-Length: 8000000\r\n{more}\r\n"
        )
    };
    let token = format!("/{TENANT}/oauth2/v2.0/token");
    for (path, media_type, status) in [
        (token.as_str(), FORM, 413),
        ("/_fakedoor/v1/tenants", "application/json", 413),
        ("/_fakedoor/v1zzz", "application/json", 404),
    ] {
        let request = head(path, media_type, "Expect: 100-continue\r\n");
        let refused = read_to_the_end(server.client.send_raw(request.as_bytes()));
        let expected = format!("HTTP/1.1 {status} ");
        assert!(refused.starts_with(&expected), "{refused}");
        let body = "a".repeat(8_000_000);
        let announced = head(path, media_type, "") + &body;
        let chunked = chunked(path, media_type, "", &body) + "0\r\n\r\n";
        for request in [announced, chunked] {
            let refused = read_to_the_end(server.client.send_raw(request.as_bytes()));
            assert!(refused.starts_with(&expected), "{refused}");
            assert!(refused.contains("\r\nconnection: close\r\n"), "{refused}");
        }
    }
    let answer = server.client.token(TENANT, &grant("api://orders")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_body_is_refused_while_other_bodies_take_the_memory() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_idle_timeout(Duration::from_secs(1))
        .with_protocol_body_bytes(1024 * 1024);
    let server = TestServer::start(config).await;
    let tenants = "/_fakedoor/v1/tenants";
    let token = format!("/{TENANT}/oauth2/v2.0/token");
    let unfinished = chunked(tenants, "application/json", "", &"a".repeat(3_000_000));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut connections = Vec::new();
    for (path, media_type, error) in [
        (
            tenants,
            "application/json",
            r#""code":"serviceUnavailable""#,
        ),
        (&token, FORM, r#""error":"temporarily_unavailable""#),
    ] {
        let body = "a".repeat(100_000);
        let request = chunked(path, media_type, "", &body) + "0\r\n\r\n";
        let refused = loop {
            let answer = read_to_the_end(server.client.send_raw(request.as_bytes()));
            if answer.starts_with("HTTP/1.1 503 ") {
                break answer;
            }
            assert!(Instant::now() < deadline, "{answer}");
            connections.extend((0..16).map(|_| server.client.send_raw(unfinished.as_bytes())));
        };
        assert!(refused.contains("\r\nconnection: close\r\n"), "{refused}");
        assert!(refused.contains(error), "{refused}");
    }
}

/// A request with the first chunk of a body whose length it does not announce.
fn chunked(path: &str, media_type: &str, more: &str, chunk: &str) -> String {
    let length = chunk.len();
    format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {media_type}\r\nTransfer-Encoding: chunked\r\n{more}\r\n{length:x}\r\n{chunk}\r\n"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_that_stall_take_no_memory_from_others_even_without_a_limit() {
    let config = Config::default().with_seed(seed().to_string().into_bytes());
    let tenants = "/_fakedoor/v1/tenants";
    let waits = "Expect: 100-continue\r\n";
    let large = json!({"displayName": "x".repeat(1_000_000)});
    for limit in [Config::DEFAULT_CONTROL_BODY_BYTES, usize::MAX] {
        let config = config
            .clone()
            .with_control_body_bytes(limit)
            .with_protocol_body_bytes(limit);
        let server = TestServer::start(config).await;
        let stalled: Vec<_> = (0..16)
            .map(|_| {
                let request = chunked(tenants, "application/json", waits, "{");
                let mut connection = server.client.send_raw(request.as_bytes());
                let mut answer = [0; 25];
                connection
                    .read_exact(&mut answer)
                    .expect("the server asks for the body");
                assert_eq!(&answer, b"HTTP/1.1 100 Continue\r\n\r\n");
                connection
            })
            .collect();
        let path = format!("/tenants/{TENANT}/applications");
        let created = server.client.control(Method::POST, &path, &large).await;
        assert_eq!(created.status, StatusCode::CREATED, "{limit}");
        drop(stalled);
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

/// The number of bodies that take all the memory for bodies.
const BODIES: usize = 4;
const BODY_BYTES: usize = 9_000_000;
/// A delay that no test sees the end of.
const ENDLESS_MS: u32 = 3_600_000;

/// A server with one place more for connections than there are bodies.
async fn server_with_few_places() -> TestServer {
    let limits = Limits::default().with_injected_delay(Duration::from_hours(1));
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_limits(limits)
        .with_protocol_body_bytes(16 * 1024 * 1024)
        .with_connections(NonZeroUsize::new(BODIES + 1).expect("there are connections"));
    TestServer::start(config).await
}

/// Lets a delay without an end hold all the memory for bodies, closes these
/// connections, and returns one that takes the other place. The server then
/// accepts the next connection only after it has seen one of them close.
async fn abandon_delayed_bodies(server: &TestServer) -> RawConnection {
    let fault = json!({"count": BODIES, "outcome": {"delayMs": ENDLESS_MS}});
    server.client.change(Method::POST, "/faults", &fault).await;
    let request = token_request("");
    let connections: Vec<_> = (0..BODIES)
        .map(|_| server.client.send_raw(request.as_bytes()))
        .collect();
    let waits = async { while server.client.read("/faults").await["value"] != json!([]) {} };
    tokio::time::timeout(Duration::from_mins(1), waits)
        .await
        .expect("the requests arrive");
    let other_place = server.client.send_raw(HALF_A_HEADER);
    drop(connections);
    other_place
}

/// A token request with a large body.
fn token_request(more: &str) -> String {
    let token = format!("/{TENANT}/oauth2/v2.0/token");
    chunked(&token, FORM, more, &"a".repeat(BODY_BYTES)) + "0\r\n\r\n"
}

#[tokio::test(flavor = "multi_thread")]
async fn delayed_body_keeps_its_memory_after_its_client_left() {
    let server = server_with_few_places().await;
    let _other_place = abandon_delayed_bodies(&server).await;
    let next = token_request("Connection: close\r\n");
    let answer = read_to_the_end(server.client.send_raw(next.as_bytes()));
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn delay_ends_with_its_client_while_as_many_others_left_as_there_are_places() {
    let server = server_with_few_places().await;
    for _ in 0..=BODIES {
        drop(delayed_request(&server, ENDLESS_MS).await);
    }
    let fault = json!({"outcome": {"delayMs": 1}});
    server.client.change(Method::POST, "/faults", &fault).await;
    let keys = format!("/{TENANT}/discovery/v2.0/keys");
    assert_eq!(server.client.get(&keys).await.status, StatusCode::OK);

    let _other_place = abandon_delayed_bodies(&server).await;
    let next = token_request("Connection: close\r\n");
    let deadline = Instant::now() + Duration::from_mins(1);
    loop {
        let answer = read_to_the_end(server.client.send_raw(next.as_bytes()));
        if answer.starts_with("HTTP/1.1 400 ") {
            break;
        }
        assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
        assert!(Instant::now() < deadline, "the memory is not free");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn client_that_still_sends_when_the_time_ends_gets_an_answer() {
    let config = Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_control_body_bytes(16_000_000)
        .with_body_timeout(Duration::ZERO);
    let server = TestServer::start(config).await;
    let body = "a".repeat(8_000_000);
    let request = chunked("/_fakedoor/v1/tenants", "application/json", "", &body) + "0\r\n\r\n";
    let answer = read_to_the_end(server.client.send_raw(request.as_bytes()));
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
}
