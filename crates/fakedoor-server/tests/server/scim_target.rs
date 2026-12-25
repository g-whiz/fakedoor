//! A SCIM service that a test starts itself, and a job that points to it.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use rustls::ServerConfig;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::support::{Answer, CLIENT, TENANT, TestServer, object};

pub(crate) const TOKEN: &str = "example-bearer-token";
pub(crate) const PRINCIPAL: &str = "d0000000-0000-4000-8000-000000000001";
pub(crate) const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub(crate) const JOB: &str = "/applications/11111111-2222-3333-4444-555555555555/provisioning";

/// The assignment `id` of `principal` to the application, as JSON.
pub(crate) fn assignment(id: u32, principal: u32) -> Value {
    json!({"id": object(id), "principalId": object(principal), "resourceId": PRINCIPAL,
        "appRoleId": "00000000-0000-0000-0000-000000000000"})
}

/// A request as it arrived at the target.
#[derive(Clone, Debug)]
pub(crate) struct Received {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: String,
}

impl Received {
    /// The path with its escapes decoded.
    pub(crate) fn decoded_path(&self) -> String {
        percent_decode_str(&self.path)
            .decode_utf8()
            .expect("the path is UTF-8")
            .into_owned()
    }

    /// The method, the decoded path, and the operations of a PATCH or the whole
    /// body of a POST, as one line.
    pub(crate) fn line(&self) -> String {
        let prefix =
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":"#;
        let body = self
            .body
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix('}'))
            .unwrap_or(&self.body);
        format!("{} {} {body}", self.method, self.decoded_path())
            .trim_end()
            .to_owned()
    }
}

/// What the target does with a request.
#[derive(Clone, Debug)]
pub(crate) enum Reply {
    Answer {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: String,
    },
    /// The target never answers.
    Hang,
    /// The target closes the connection.
    Close,
    /// The target gives this answer after the signal.
    After(Arc<Notify>, Box<Self>),
}

impl Reply {
    pub(crate) fn json(status: u16, body: &Value) -> Self {
        Self::text(status, body.to_string())
    }

    pub(crate) const fn text(status: u16, body: String) -> Self {
        Self::Answer {
            status,
            headers: Vec::new(),
            body,
        }
    }

    pub(crate) fn status(status: u16) -> Self {
        Self::text(status, String::new())
    }

    pub(crate) fn with_header(self, name: &'static str, value: &str) -> Self {
        match self {
            Self::Answer {
                status,
                mut headers,
                body,
            } => {
                headers.push((name, value.to_owned()));
                Self::Answer {
                    status,
                    headers,
                    body,
                }
            }
            other => other,
        }
    }

    pub(crate) fn list(resources: &[Value]) -> Self {
        Self::json(
            200,
            &json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                "totalResults": resources.len(), "Resources": resources}),
        )
    }
}

type Handler = Box<dyn FnMut(&Received) -> Reply + Send>;

struct Shared {
    handler: Mutex<Handler>,
    received: Mutex<Vec<Received>>,
}

/// A listening target, which stops when it is dropped.
pub(crate) struct Target {
    pub(crate) url: String,
    shared: Arc<Shared>,
    _connections: JoinSet<()>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no test thread panicked")
}

impl Target {
    pub(crate) async fn start(handler: impl FnMut(&Received) -> Reply + Send + 'static) -> Self {
        Self::listen("127.0.0.1", None, handler).await
    }

    /// Starts a target on the loopback address `address`, which speaks TLS with
    /// `config` if there is one. Its URL has `localhost` for an IPv4 address.
    pub(crate) async fn listen(
        address: &str,
        config: Option<ServerConfig>,
        handler: impl FnMut(&Received) -> Reply + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind(format!("{address}:0"))
            .await
            .expect("a port is free");
        let port = listener.local_addr().expect("the port is known").port();
        let is_ipv6 = address.starts_with('[');
        let host = if is_ipv6 { address } else { "localhost" };
        let scheme = if config.is_some() { "https" } else { "http" };
        let shared = Arc::new(Shared {
            handler: Mutex::new(Box::new(handler)),
            received: Mutex::default(),
        });
        let tls = config.map(|config| TlsAcceptor::from(Arc::new(config)));
        let mut connections = JoinSet::new();
        let accepting = Arc::clone(&shared);
        connections.spawn(async move {
            let mut open = JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.expect("the listener works");
                let shared = Arc::clone(&accepting);
                let tls = tls.clone();
                open.spawn(async move {
                    match tls {
                        None => serve(stream, shared).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve(stream, shared).await;
                            }
                        }
                    }
                });
            }
        });
        Self {
            url: format!("{scheme}://{host}:{port}"),
            shared,
            _connections: connections,
        }
    }

    /// Everything that arrived since the last call.
    pub(crate) fn take(&self) -> Vec<Received> {
        std::mem::take(&mut locked(&self.shared.received))
    }

    /// The requests since the last call as lines, without the probes, which look
    /// up a random GUID.
    pub(crate) fn take_lines(&self) -> Vec<String> {
        self.take()
            .iter()
            .filter(|received| !is_probe(received))
            .map(Received::line)
            .collect()
    }

    /// Whether a request whose line contains `text` waits for `take`.
    pub(crate) fn has_received(&self, text: &str) -> bool {
        locked(&self.shared.received)
            .iter()
            .any(|received| received.line().contains(text))
    }

    pub(crate) fn count(&self) -> usize {
        locked(&self.shared.received).len()
    }
}

/// Whether a request looks up a random GUID by an attribute.
pub(crate) fn is_probe(received: &Received) -> bool {
    let path = received.decoded_path();
    let value = path.rsplit_once(" eq \"").map(|(_, value)| value);
    received.method == "GET"
        && value.is_some_and(|value| {
            value.len() == 37 && value.as_bytes().get(14) == Some(&b'4') && value.ends_with('"')
        })
}

async fn serve(stream: impl AsyncRead + AsyncWrite + Unpin, shared: Arc<Shared>) {
    let service = service_fn(async |request: Request<Incoming>| {
        let (parts, body) = request.into_parts();
        let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
        let received = Received {
            method: parts.method.to_string(),
            path: parts.uri.to_string(),
            headers: parts.headers,
            body: String::from_utf8(body.to_vec()).expect("the body is text"),
        };
        locked(&shared.received).push(received.clone());
        let mut reply = locked(&shared.handler)(&received);
        while let Reply::After(signal, then) = reply {
            signal.notified().await;
            reply = *then;
        }
        match reply {
            Reply::Answer {
                status,
                headers,
                body,
            } => {
                let mut response = Response::builder().status(status);
                for (name, value) in headers {
                    response = response.header(name, value);
                }
                response
                    .body(Full::new(Bytes::from(body)))
                    .map_err(io::Error::other)
            }
            Reply::Hang | Reply::After(..) => std::future::pending().await,
            Reply::Close => Err(io::Error::other("the target closes the connection")),
        }
    });
    let connection =
        hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service);
    drop(connection.await);
}

/// A reply that replaces the usual one for the next request with this method
/// and a path that contains this text. The text `probe` stands for a probe with
/// any path, and no other text matches a probe.
type Override = (&'static str, String, Reply);

/// The resources of a target that keeps what it is sent.
#[derive(Default)]
struct Store {
    users: Vec<Value>,
    groups: Vec<Value>,
    created: usize,
    overrides: VecDeque<Override>,
}

/// A target that behaves as a simple SCIM service.
pub(crate) struct ScimService {
    pub(crate) target: Target,
    store: Arc<Mutex<Store>>,
}

impl ScimService {
    pub(crate) async fn start() -> Self {
        Self::listen(None).await
    }

    pub(crate) async fn listen(config: Option<ServerConfig>) -> Self {
        Self::listen_at("127.0.0.1", config).await
    }

    pub(crate) async fn listen_at(address: &str, config: Option<ServerConfig>) -> Self {
        let store = Arc::new(Mutex::new(Store::default()));
        let handling = Arc::clone(&store);
        let target = Target::listen(address, config, move |request| {
            locked(&handling).handle(request)
        })
        .await;
        Self { target, store }
    }

    /// Replaces the next answer to `method` on a path that contains `path`.
    /// Probes are left out, and the text `probe` selects the next one instead.
    pub(crate) fn answer_next(&self, method: &'static str, path: &str, reply: Reply) {
        locked(&self.store)
            .overrides
            .push_back((method, path.to_owned(), reply));
    }

    /// Adds a resource that no run created.
    pub(crate) fn add_user(&self, user: Value) {
        locked(&self.store).users.push(user);
    }

    pub(crate) fn remove_user(&self, id: &str) {
        locked(&self.store).users.retain(|user| user["id"] != id);
    }

    pub(crate) fn groups(&self) -> Vec<Value> {
        locked(&self.store).groups.clone()
    }

    pub(crate) fn users(&self) -> Vec<Value> {
        locked(&self.store).users.clone()
    }

    /// Forgets every resource, as a target does after a reset.
    pub(crate) fn clear(&self) {
        let mut store = locked(&self.store);
        store.users.clear();
        store.groups.clear();
    }
}

impl Store {
    fn handle(&mut self, request: &Received) -> Reply {
        let path = request.decoded_path();
        let replaced = self.overrides.iter().position(|(method, part, _)| {
            *method == request.method && path.contains(part.as_str()) && !is_probe(request)
                || (part == "probe" && is_probe(request))
        });
        if let Some((_, _, reply)) = replaced.and_then(|index| self.overrides.remove(index)) {
            return reply;
        }
        let (path, query) = path.split_once('?').unwrap_or((&path, ""));
        let is_user = path.starts_with("/Users");
        let prefix = if is_user { "u" } else { "g" };
        let resources = if is_user {
            &mut self.users
        } else {
            &mut self.groups
        };
        let id = path.rsplit('/').next().unwrap_or_default();
        let index = resources.iter().position(|resource| resource["id"] == id);
        match (request.method.as_str(), index) {
            ("GET", None) if query.contains("filter=") => {
                let (_, filter) = query.split_once("filter=").expect("a filter");
                let (attribute, value) = filter.rsplit_once(" eq ").expect("an operator");
                let value: Value = serde_json::from_str(value).expect("a JSON string");
                let found: Vec<_> = resources
                    .iter()
                    .filter(|resource| resource[attribute] == value)
                    .cloned()
                    .collect();
                Reply::list(&found)
            }
            ("GET", Some(index)) => Reply::json(200, &resources[index]),
            ("POST", _) => {
                self.created += 1;
                let mut resource: Value = serde_json::from_str(&request.body).expect("JSON");
                resource["id"] = json!(format!("{prefix}{}", self.created));
                resources.push(resource.clone());
                Reply::json(201, &resource)
            }
            ("PATCH", Some(index)) => {
                let body: Value = serde_json::from_str(&request.body).expect("JSON");
                for operation in body["Operations"].as_array().expect("operations") {
                    apply(&mut resources[index], operation);
                }
                Reply::status(204)
            }
            ("DELETE", Some(index)) => {
                resources.remove(index);
                Reply::status(204)
            }
            _ => Reply::json(404, &json!({"status": "404"})),
        }
    }
}

fn apply(resource: &mut Value, operation: &Value) {
    let value = &operation["value"];
    match operation["path"].as_str() {
        Some(path) if path.starts_with("members") => {}
        Some(path) => set(resource, path, value),
        None => {
            for (path, value) in value.as_object().expect("a merged value") {
                set(resource, path, value);
            }
        }
    }
}

fn set(resource: &mut Value, path: &str, value: &Value) {
    let value = match value.as_str() {
        Some("True") => json!(true),
        Some("False") => json!(false),
        _ => value.clone(),
    };
    let enterprise = path
        .strip_prefix(ENTERPRISE)
        .and_then(|rest| rest.strip_prefix(':'));
    if let Some(attribute) = enterprise {
        let value = if attribute == "manager" {
            json!({"value": value})
        } else {
            value
        };
        resource[ENTERPRISE][attribute] = value;
    } else if let Some((attribute, rest)) = path.split_once("[type eq \"") {
        let (kind, sub) = rest.split_once("\"].").expect("a filtered path");
        if !resource[attribute].is_array() {
            resource[attribute] = json!([]);
        }
        let entries = resource[attribute].as_array_mut().expect("an array");
        let index = entries.iter().position(|entry| entry["type"] == kind);
        let index = index.unwrap_or_else(|| {
            entries.push(json!({"type": kind}));
            entries.len() - 1
        });
        entries[index][sub] = value;
    } else if let Some((attribute, sub)) = path.split_once('.') {
        resource[attribute][sub] = value;
    } else {
        resource[path] = value;
    }
}

/// A tenant with one application, whose users `users` are Ada and Ben with the
/// object IDs 1 and 2. Both have an app role assignment.
pub(crate) fn directory() -> Value {
    json!({"tenants": [{
        "id": TENANT,
        "seed": 1,
        "users": [
            {"id": object(1), "userPrincipalName": "ada@alpha.test", "displayName": "Ada Example"},
            {"id": object(2), "userPrincipalName": "ben@alpha.test", "displayName": "Ben Example"},
        ],
        "applications": [{"appId": CLIENT, "displayName": "Orders"}],
        "servicePrincipals": [{"appId": CLIENT, "id": PRINCIPAL}],
        "appRoleAssignments": [assignment(101, 1), assignment(102, 2)],
    }]})
}

/// The operations of the control API on the job of the application.
impl TestServer {
    /// Creates the job with `settings` besides the address and the token.
    pub(crate) async fn put_job(&self, url: &str, settings: Value) -> Answer {
        let mut job = Map::new();
        job.insert("tenantUrl".to_owned(), json!(url));
        job.insert("secretToken".to_owned(), json!(TOKEN));
        if let Value::Object(settings) = settings {
            job.extend(settings);
        }
        self.client
            .change(Method::PUT, JOB, &Value::Object(job))
            .await
    }

    /// Starts a run and returns its report.
    pub(crate) async fn run_job(&self, mode: &str, body: Value) -> Value {
        let path = format!("{JOB}/{mode}");
        let report = self.client.change(Method::POST, &path, &body).await;
        assert_eq!(report.status, StatusCode::OK);
        assert!(!report.text.contains(TOKEN), "{}", report.text);
        report.json()
    }

    pub(crate) async fn cycle(&self) -> Value {
        self.run_job("cycle", json!({})).await
    }

    pub(crate) async fn assign(&self, assignment: u32, principal: u32) {
        let body = self::assignment(assignment, principal);
        self.client
            .change(Method::POST, "/appRoleAssignments", &body)
            .await;
    }

    pub(crate) async fn unassign(&self, assignment: u32) {
        let path = format!("/appRoleAssignments/{}", object(assignment));
        self.client
            .change(Method::DELETE, &path, &Value::Null)
            .await;
    }

    pub(crate) async fn change_user(&self, user: u32, change: Value) {
        let path = format!("/users/{}", object(user));
        self.client.change(Method::PATCH, &path, &change).await;
    }

    pub(crate) async fn delete_user(&self, user: u32) {
        let path = format!("/users/{}", object(user));
        self.client
            .change(Method::DELETE, &path, &Value::Null)
            .await;
    }

    /// Creates a user with an assignment.
    pub(crate) async fn add_user(&self, user: u32, name: &str) {
        let body = json!({"id": object(user), "userPrincipalName": name});
        self.client.change(Method::POST, "/users", &body).await;
        self.assign(user + 100, user).await;
    }

    pub(crate) async fn restart_job(&self) {
        let path = format!("{JOB}/restart");
        self.client.change(Method::POST, &path, &json!({})).await;
    }

    pub(crate) async fn restore_user(&self, user: u32) {
        let path = format!("/directory/deletedItems/{}/restore", object(user));
        self.client.change(Method::POST, &path, &json!({})).await;
    }

    pub(crate) async fn purge_user(&self, user: u32) {
        let path = format!("/directory/deletedItems/{}", object(user));
        self.client
            .change(Method::DELETE, &path, &Value::Null)
            .await;
    }
}

/// The entry of an object in a report.
pub(crate) fn entry(report: &Value, last: u32) -> &Value {
    report["objects"]
        .as_array()
        .expect("a list of objects")
        .iter()
        .find(|entry| entry["objectId"] == object(last))
        .unwrap_or_else(|| panic!("no object {last}: {report}"))
}
