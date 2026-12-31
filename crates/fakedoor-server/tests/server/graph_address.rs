use std::fs;

use fakedoor_server::{Certificates, Config, Server};
use hyper::{Method, StatusCode};
use rcgen::{CertificateParams, KeyPair};

use crate::support::{TENANT, TestServer, seed, temporary_path};

/// The settings of an emulator that has one host for the login and another one
/// for Microsoft Graph.
fn two_hosts() -> Config {
    Config::default()
        .with_seed(seed().to_string().into_bytes())
        .with_base_url("https://entra.test:8443".parse().expect("the URL is valid"))
        .with_graph_base_url("https://graph.test:9443".parse().expect("the URL is valid"))
}

#[tokio::test]
async fn generated_certificate_covers_the_host_of_microsoft_graph() {
    let server = TestServer::start(two_hosts()).await;
    for host in ["entra.test", "graph.test"] {
        let health = "/_fakedoor/v1/health";
        let answer = server
            .client
            .send_to(host, Method::GET, health, &[], "")
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn discovery_names_the_address_of_microsoft_graph() {
    let server = TestServer::start(two_hosts()).await;
    let path = format!("/{TENANT}/v2.0/.well-known/openid-configuration");
    let document = server.client.get(&path).await.json();
    assert_eq!(document["msgraph_host"], "graph.test:9443");
    let user_info = "https://graph.test:9443/oidc/userinfo";
    assert_eq!(document["userinfo_endpoint"], user_info);
    let token = document["token_endpoint"].to_string();
    assert!(token.starts_with("\"https://entra.test:8443/"), "{token}");
}

#[test]
fn supplied_certificate_has_to_name_the_host_of_microsoft_graph() {
    let key = KeyPair::generate().expect("a key is generated");
    let certificate = CertificateParams::new(vec!["*.graph.test".to_owned()])
        .and_then(|params| params.self_signed(&key))
        .expect("a certificate is generated");
    let certificate_file = temporary_path("graph.pem");
    let key_file = temporary_path("graph.key");
    fs::write(&certificate_file, certificate.pem()).expect("the file is written");
    fs::write(&key_file, key.serialize_pem()).expect("the file is written");
    let config = Config::default()
        .with_address(([127, 0, 0, 1], 0).into())
        .with_certificates(Certificates::Supplied {
            certificate_file: certificate_file.clone(),
            key_file: key_file.clone(),
        });
    let bind = |url: &str| {
        let url = url.parse().expect("the URL is valid");
        Server::bind(&config.clone().with_graph_base_url(url))
    };
    drop(bind("https://one.graph.test:8443").expect("the certificate names the host"));
    let error = bind("https://graph.test").expect_err("the certificate names another host");
    let expected = format!(
        "cannot use the file {}: its first certificate does not name graph.test, the host of the address of Microsoft Graph",
        certificate_file.display()
    );
    assert_eq!(error.to_string(), expected);
    for file in [certificate_file, key_file] {
        fs::remove_file(file).expect("the file can be removed");
    }
}
