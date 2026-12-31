//! A running server, and a client that trusts only its CA.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use fakedoor_server::{Certificates, Config, Server};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

pub(crate) const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
pub(crate) const CLIENT: &str = "11111111-2222-3333-4444-555555555555";
pub(crate) const API: &str = "66666666-7777-8888-9999-aaaaaaaaaaaa";
pub(crate) const SECRET: &str = "example-secret";
pub(crate) const FORM: &str = "application/x-www-form-urlencoded";

pub(crate) const REDIRECT: &str = "https://app.example/callback";

/// The seed of a web application that signs users in, with an API that is a
/// registration of its own and accepts version 2.0.
pub(crate) fn seed() -> Value {
    serde_json::json!({"tenants": [{
        "id": TENANT,
        "domains": ["alpha.test"],
        "users": [
            {"userPrincipalName": "ada@alpha.test", "displayName": "Ada Example",
             "mail": "ada@alpha.test", "accountEnabled": true},
            {"userPrincipalName": "ben@alpha.test", "displayName": "Ben Example",
             "mail": "ben@alpha.test", "accountEnabled": true},
        ],
        "applications": [
            {"appId": CLIENT, "displayName": "Orders Web",
             "web": {"redirectUris": [REDIRECT]},
             "passwordCredentials": [{"secretText": SECRET}]},
            {"appId": API, "displayName": "Orders API",
             "identifierUris": ["api://orders"],
             "api": {"requestedAccessTokenVersion": 2, "oauth2PermissionScopes": [{"value": "read"}]},
             "optionalClaims": {"accessToken": [{"name": "idtyp"}, {"name": "email"}]},
             "accessTokenLifetimeSeconds": 3600},
        ],
        "servicePrincipals": [{"appId": CLIENT}, {"appId": API}],
    }]})
}

/// Encodes the parameters of a form or a query string.
pub(crate) fn encode_form(parameters: &[(&str, &str)]) -> String {
    let encode = |text| utf8_percent_encode(text, NON_ALPHANUMERIC);
    let pairs: Vec<_> = parameters
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect();
    pairs.join("&")
}

/// A path in the directory for temporary test files that no other test uses.
pub(crate) fn temporary_path(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{}-{number}-{name}", std::process::id()))
}

pub(crate) type RawConnection = rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>;

/// Everything that the server sends before it closes the connection.
pub(crate) fn read_to_the_end(mut connection: RawConnection) -> String {
    let mut received = Vec::new();
    let end = connection.read_to_end(&mut received);
    assert!(
        end.as_ref()
            .err()
            .is_none_or(|error| error.kind() == io::ErrorKind::UnexpectedEof),
        "{end:?}"
    );
    String::from_utf8(received).expect("the response is text")
}

pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) text: String,
}

impl Answer {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("no JSON: {}", self.text))
    }

    /// One text in the JSON object of the body.
    pub(crate) fn text_field(&self, name: &str) -> String {
        let body = self.json();
        let text = body[name].as_str();
        text.unwrap_or_else(|| panic!("no {name}: {body}"))
            .to_owned()
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .map(|value| value.to_str().expect("the header is text"))
    }
}

#[derive(Clone)]
pub(crate) struct Client {
    port: u16,
    tls: Arc<ClientConfig>,
}

impl Client {
    pub(crate) fn new(port: u16, ca: CertificateDer<'static>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(ca).expect("the CA is a certificate");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the provider supports the versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            port,
            tls: Arc::new(config),
        }
    }

    /// Sends `bytes` on a new connection, which blocks the thread.
    pub(crate) fn send_raw(&self, bytes: &[u8]) -> RawConnection {
        let tcp =
            std::net::TcpStream::connect(("127.0.0.1", self.port)).expect("the server listens");
        let name = ServerName::try_from("localhost").expect("the host is valid");
        let tls = rustls::ClientConnection::new(Arc::clone(&self.tls), name)
            .expect("the settings are valid");
        let mut stream = RawConnection::new(tls, tcp);
        stream.write_all(bytes).expect("the server reads");
        stream
    }

    /// Sends one request on a new connection whose certificate has to be valid
    /// for `host`.
    pub(crate) async fn send_to(
        &self,
        host: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        let tcp = TcpStream::connect(("127.0.0.1", self.port))
            .await
            .expect("the server listens");
        let name = ServerName::try_from(host.to_owned()).expect("the host is valid");
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(name, tcp)
            .await
            .expect("the certificate is trusted");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("the server speaks HTTP");
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "unknown.example");
        for (name, value) in headers {
            request = request.header(*name, value.as_bytes());
        }
        let request = request
            .body(Full::new(Bytes::from(body.to_owned())))
            .expect("the request is valid");
        let response = sender
            .send_request(request)
            .await
            .expect("the server answers");
        let (parts, body) = response.into_parts();
        let body = body.collect().await.expect("the body arrives").to_bytes();
        Answer {
            status: parts.status,
            headers: parts.headers,
            text: String::from_utf8(body.to_vec()).expect("the body is text"),
        }
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        self.send_to("localhost", method, path, headers, body).await
    }

    pub(crate) async fn get(&self, path: &str) -> Answer {
        self.send(Method::GET, path, &[], "").await
    }

    /// Sends a form to the token endpoint of `tenant`.
    pub(crate) async fn token(&self, tenant: &str, body: &str) -> Answer {
        let path = format!("/{tenant}/oauth2/v2.0/token");
        self.send(Method::POST, &path, &[("content-type", FORM)], body)
            .await
    }

    /// Reads the control API of the tenant of the seed at `path`.
    pub(crate) async fn read(&self, path: &str) -> Value {
        self.read_in(TENANT, path).await.json()
    }

    /// Reads the control API of `tenant` at `path`.
    pub(crate) async fn read_in(&self, tenant: &str, path: &str) -> Answer {
        let path = format!("/_fakedoor/v1/tenants/{tenant}{path}");
        let answer = self.get(&path).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text);
        answer
    }

    /// Changes the tenant of the seed at `path` of the control API.
    pub(crate) async fn change(&self, method: Method, path: &str, body: &Value) -> Answer {
        self.change_in(TENANT, method, path, body).await
    }

    /// Changes `tenant` at `path` of the control API.
    pub(crate) async fn change_in(
        &self,
        tenant: &str,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Answer {
        let path = format!("/tenants/{tenant}{path}");
        let answer = self.control(method, &path, body).await;
        assert!(answer.status.is_success(), "{path}: {}", answer.text);
        answer
    }

    /// Sends JSON to the control API at `path`, relative to its root.
    pub(crate) async fn control(&self, method: Method, path: &str, body: &Value) -> Answer {
        let headers = [("content-type", "application/json")];
        let path = format!("/_fakedoor/v1{path}");
        self.send(method, &path, &headers, &body.to_string()).await
    }
}

/// A process log that a test can read.
#[derive(Clone, Default)]
pub(crate) struct SharedLog(Arc<Mutex<Vec<u8>>>);

impl SharedLog {
    fn text(&self) -> String {
        let bytes = self.0.lock().expect("no test thread panicked").clone();
        String::from_utf8(bytes).expect("the log is text")
    }
}

impl Write for SharedLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("no test thread panicked").write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct TestServer {
    pub(crate) client: Client,
    pub(crate) base: String,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
    log: SharedLog,
}

impl TestServer {
    pub(crate) async fn start(config: Config) -> Self {
        let log = SharedLog::default();
        let (server, ca) = Self::bind(config);
        let started = Self::run(server, ca, log.clone(), log);
        let health = started.client.get("/_fakedoor/v1/health").await;
        assert_eq!(health.status, StatusCode::OK);
        started
    }

    /// Binds a free port and returns the server with its CA.
    pub(crate) fn bind(config: Config) -> (Server, CertificateDer<'static>) {
        let ca_file = temporary_path("ca.pem");
        let server = Server::bind(
            &config
                .with_address(([127, 0, 0, 1], 0).into())
                .with_certificates(Certificates::Generated {
                    ca_file: Some(ca_file.clone()),
                }),
        )
        .expect("the server starts");
        let ca = CertificateDer::from_pem_file(&ca_file).expect("the CA file is written");
        std::fs::remove_file(ca_file).expect("the CA file can be removed");
        (server, ca)
    }

    /// Runs `server` with `writer` as its process log, whose text `log` keeps.
    pub(crate) fn run(
        server: Server,
        ca: CertificateDer<'static>,
        writer: impl Write + Send + 'static,
        log: SharedLog,
    ) -> Self {
        let client = Client::new(server.local_addr().port(), ca);
        let base = server.base_url().to_string();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let shutdown = async { drop(stopped.await) };
            server.run(shutdown, writer).await.expect("the server runs");
        });
        Self {
            client,
            base,
            stop,
            task,
            log,
        }
    }

    pub(crate) async fn seeded(seed: &Value) -> Self {
        Self::start(Config::default().with_seed(seed.to_string().into_bytes())).await
    }

    /// Starts a server with `seed` at another base URL than the default one.
    pub(crate) async fn seeded_at(seed: &Value, base_url: &str) -> Self {
        let config = Config::default()
            .with_seed(seed.to_string().into_bytes())
            .with_base_url(base_url.parse().expect("the URL is valid"));
        Self::start(config).await
    }

    /// Stops the server and returns what it wrote to the process log.
    pub(crate) async fn stop(self) -> String {
        self.stop.send(()).expect("the server still runs");
        self.task.await.expect("the server stops");
        self.log.text()
    }
}

/// What [`with_marked_times`] puts in place of a time.
pub(crate) const SOME_TIME: &str = "some time";

/// Replaces the times at which the emulator created something by
/// [`SOME_TIME`], after a check that they are times.
pub(crate) fn with_marked_times(mut value: Value) -> Value {
    mark_times(&mut value);
    value
}

fn mark_times(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(mark_times),
        Value::Object(fields) => {
            for (name, value) in fields {
                if matches!(name.as_str(), "createdDateTime" | "startDateTime") {
                    let time = value.as_str().expect("the time is text");
                    assert!(time.starts_with("20") && time.ends_with('Z'), "{time}");
                    *value = Value::from(SOME_TIME);
                } else {
                    mark_times(value);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// The object ID that ends with `last`.
pub(crate) fn object(last: u32) -> String {
    format!("c0000000-0000-4000-8000-{last:012}")
}
