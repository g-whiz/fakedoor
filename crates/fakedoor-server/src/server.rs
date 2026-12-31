//! The life of a server: preparation, serving, and shutdown.

use std::fmt;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::thread::available_parallelism;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request as HttpRequest, State};
use axum::http::header::{CONNECTION, CONTENT_TYPE, EXPECT};
use axum::http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use fakedoor_core::{BaseUrl, Emulator, Entropy, UnixTime};
use fakedoor_graph::{LONGEST_TARGET_BYTES, Tables};
use rustls::ServerConfig;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::body::{BodyError, BodyReader, Received, Wanted};
use crate::config::Config;
use crate::connection::Connections;
use crate::error::StartError;
use crate::listener::TlsListener;
use crate::memory::Memory;
use crate::outbound::OutboundClient;
use crate::process_log::{PendingLines, ProcessLog, process_log};
use crate::{control, graph, protocol, tls};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const CONTROL_PATH: &str = "/_fakedoor/v1";

/// The media type of every body that the control API uses.
pub(crate) const JSON_MEDIA_TYPE: &str = "application/json";
/// The media type of every body that the emulated endpoints use.
pub(crate) const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";

/// What every handler needs.
pub(crate) struct App {
    pub(crate) emulator: Emulator,
    pub(crate) outbound: OutboundClient,
    pub(crate) protocol_body_bytes: usize,
    pub(crate) control_body_bytes: usize,
    graph_body_bytes: usize,
    bodies: BodyReader,
    /// The places for requests that go on when their client leaves.
    pub(crate) lasting_requests: Arc<Semaphore>,
    graph_places: Arc<Semaphore>,
    /// The memory for answers of Microsoft Graph that are not sent yet.
    pub(crate) graph_answers: Memory,
    pub(crate) log: ProcessLog,
    /// Closes when the server stops, which ends the delays of faults.
    running: watch::Receiver<()>,
}

impl App {
    /// Waits for a place to work on a request to Microsoft Graph, or returns
    /// `None` once the server has stopped.
    ///
    /// There are as many places as processors. The work builds its
    /// answer in memory, so the places also limit that.
    pub(crate) async fn graph_place(&self) -> Option<OwnedSemaphorePermit> {
        tokio::select! {
            biased;
            () = self.stopped() => None,
            place = Arc::clone(&self.graph_places).acquire_owned() => place.ok(),
        }
    }

    /// Waits for the `delay` of an injected fault, and returns whether the server
    /// still runs.
    pub(crate) async fn wait(&self, delay: Duration) -> bool {
        tokio::select! {
            biased;
            () = self.stopped() => false,
            () = sleep(delay) => true,
        }
    }

    /// Waits until the server has stopped.
    pub(crate) async fn stopped(&self) {
        let mut running = self.running.clone();
        while running.changed().await.is_ok() {}
    }
}

/// The real time. A computer whose clock is before 1970 counts as 1970.
pub(crate) fn real_time() -> UnixTime {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| UnixTime::from_seconds(elapsed.as_secs()))
        .unwrap_or(UnixTime::EPOCH)
}

pub(crate) fn draw_entropy() -> Result<Entropy, StartError> {
    let mut bytes = [0; 32];
    match rand::fill(&mut bytes) {
        Ok(()) => Ok(Entropy::from(bytes)),
        Err(_) => Err(StartError::Entropy),
    }
}

/// The body of a request, which [`receive_body`] reads before any handler runs.
#[derive(Clone)]
struct ReceivedBody(Result<Received, BodyError>);

/// The body of the request that has `extensions`.
pub(crate) fn received_body(extensions: &Extensions) -> Result<Received, BodyError> {
    let received = extensions.get::<ReceivedBody>();
    received.map_or_else(
        || Ok(Received::default()),
        |ReceivedBody(body)| body.clone(),
    )
}

/// Drops the body of the request that has `extensions`, and with the last copy
/// also its share of the memory for bodies.
pub(crate) fn release_body(extensions: &mut Extensions) {
    extensions.remove::<ReceivedBody>();
}

/// Whether the header `Content-Type` names `media_type`, with any parameters.
pub(crate) fn has_media_type(headers: &HeaderMap, media_type: &str) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(media_type))
}

/// An emulator that is bound to an address and ready to serve.
///
/// # Examples
///
/// ```no_run
/// use fakedoor_server::{Config, Server};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let server = Server::bind(&Config::default())?;
/// println!("{}", server.base_url());
/// server.run(std::future::pending(), std::io::stderr()).await?;
/// # Ok(())
/// # }
/// ```
pub struct Server {
    listener: TcpListener,
    address: SocketAddr,
    tls: Arc<ServerConfig>,
    app: Arc<App>,
    log_lines: PendingLines,
    running: watch::Sender<()>,
    connections: NonZeroUsize,
    idle_timeout: Duration,
}

impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("address", &self.address)
            .field("base_url", self.base_url())
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Binds the address, creates the tenants of the seed, and prepares the
    /// certificates. Connections wait until [`Server::run`] accepts them.
    ///
    /// The address is bound first, so that a second start on the same address
    /// fails before it replaces the CA file of the first.
    ///
    /// # Errors
    ///
    /// Returns an error if the address is in use, the seed is invalid or too
    /// large, or a certificate file cannot be read or written.
    pub fn bind(config: &Config) -> Result<Self, StartError> {
        let bind_error = |source| StartError::Bind {
            address: config.address,
            source,
        };
        let listener = TcpListener::bind(config.address).map_err(bind_error)?;
        listener.set_nonblocking(true).map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        let base_url = config
            .base_url
            .clone()
            .unwrap_or_else(|| BaseUrl::localhost(address.port()));
        let graph_url = config
            .graph_base_url
            .clone()
            .unwrap_or_else(|| base_url.clone());
        let emulator = Emulator::new(base_url, config.limits, &draw_entropy()?)
            .with_graph_url(graph_url)
            .with_graph_permissions(Tables::embedded().permissions())
            .with_graph_paths(Tables::embedded().path_templates());
        if let Some(seed) = &config.seed {
            if seed.len() > config.control_body_bytes {
                return Err(StartError::SeedTooLarge {
                    limit: config.control_body_bytes,
                });
            }
            emulator
                .load_seed(seed, &draw_entropy()?, real_time())
                .map_err(StartError::Seed)?;
        }
        let outbound = OutboundClient::new(config.outbound_ca_file.as_deref())?;
        let tls = tls::server_config(
            &config.certificates,
            emulator.base_url().host(),
            config.graph_base_url.as_ref().map(BaseUrl::host),
            OffsetDateTime::from(SystemTime::now()),
        )?;
        let (log, log_lines) = process_log();
        let (running, is_running) = watch::channel(());
        Ok(Self {
            listener,
            address,
            tls,
            app: Arc::new(App {
                emulator,
                outbound,
                protocol_body_bytes: config.protocol_body_bytes,
                control_body_bytes: config.control_body_bytes,
                graph_body_bytes: config.graph_body_bytes,
                bodies: BodyReader::new(
                    config.body_timeout,
                    login_body_bytes(config.protocol_body_bytes)
                        .max(config.control_body_bytes)
                        .max(config.graph_body_bytes),
                ),
                lasting_requests: Arc::new(Semaphore::new(
                    config.connections.get().min(Semaphore::MAX_PERMITS),
                )),
                graph_places: Arc::new(Semaphore::new(
                    available_parallelism().map_or(1, NonZeroUsize::get),
                )),
                graph_answers: Memory::new(config.graph_answer_bytes),
                log,
                running: is_running,
            }),
            log_lines,
            running,
            connections: config.connections,
            idle_timeout: config.idle_timeout,
        })
    }

    /// The public address of the emulator.
    #[must_use]
    pub fn base_url(&self) -> &BaseUrl {
        self.app.emulator.base_url()
    }

    /// The bound address, with the port that the operating system chose for
    /// port 0.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Serves requests until `shutdown` completes, then finishes the open
    /// ones for at most 5 s.
    ///
    /// Each connection runs in a task of the current `tokio` runtime, and so
    /// does each request that waits for the delay of a fault or that Microsoft
    /// Graph works on. A thread writes
    /// the process log to `log`: one line of JSON for each request that named
    /// no existing tenant, without any secret, and one when the server begins
    /// to fail to accept connections. A failed write is ignored, and lines are
    /// lost while more than 1,024 of them wait. If a write never returns, the
    /// thread stays until the process ends, and the shutdown waits for it for
    /// at most 1 s.
    ///
    /// Dropping the future closes every connection and ends every delay.
    ///
    /// # Errors
    ///
    /// Returns an error if the `tokio` runtime cannot use the bound address, or
    /// if the thread cannot start.
    pub async fn run(
        self,
        shutdown: impl Future<Output = ()>,
        log: impl Write + Send + 'static,
    ) -> Result<(), StartError> {
        let written = self
            .log_lines
            .write_to(log)
            .map_err(StartError::ProcessLog)?;
        let process_log = self.app.log.clone();
        let mut listener = TlsListener::new(
            tokio::net::TcpListener::from_std(self.listener).map_err(StartError::Listener)?,
            TlsAcceptor::from(self.tls),
            HANDSHAKE_TIMEOUT,
            process_log.clone(),
        );
        let mut connections =
            Connections::new(router(self.app), self.connections, self.idle_timeout);
        let mut shutdown = pin!(shutdown);
        loop {
            tokio::select! {
                stream = accept(&mut listener, &mut connections) => connections.serve(stream),
                () = &mut shutdown => break,
            }
        }
        drop(listener);
        connections.finish().await;
        drop(self.running);
        process_log.finish(written).await;
        Ok(())
    }
}

/// Waits for a place and then for a client. Dropping the future loses no
/// connection.
async fn accept(listener: &mut TlsListener, connections: &mut Connections) -> TlsStream<TcpStream> {
    connections.place().await;
    listener.accept().await
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .nest(CONTROL_PATH, control::router())
        .merge(graph::router())
        .merge(protocol::router())
        .layer(from_fn_with_state(Arc::clone(&app), refuse_long_target))
        .layer(from_fn_with_state(Arc::clone(&app), receive_body))
        .with_state(app)
}

/// Whether `path` is the control API or lies below it.
fn is_control_path(path: &str) -> bool {
    path.strip_prefix(CONTROL_PATH)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether a handler may use the body of a request. Every handler that does
/// has one of two methods and requires the media type of its API.
fn uses_body(request: &HttpRequest) -> bool {
    let path = request.uri().path();
    let media_type = if is_control_path(path) || graph::is_graph_path(path) {
        JSON_MEDIA_TYPE
    } else {
        FORM_MEDIA_TYPE
    };
    [Method::POST, Method::PATCH, Method::PUT].contains(request.method())
        && has_media_type(request.headers(), media_type)
}

/// Receives the body of every request, and keeps it only where a handler may
/// use it.
///
/// The connection can serve another request only after the whole body is read.
/// If that fails, the response tells the client that the connection closes.
async fn receive_body(State(app): State<Arc<App>>, request: HttpRequest, next: Next) -> Response {
    let path = request.uri().path();
    let wanted = Wanted {
        limit: if is_control_path(path) {
            app.control_body_bytes
        } else if graph::is_graph_path(path) {
            app.graph_body_bytes
        } else if is_login_path(path) {
            login_body_bytes(app.protocol_body_bytes)
        } else {
            app.protocol_body_bytes
        },
        is_used: uses_body(&request),
        client_waits: request.headers().contains_key(EXPECT),
    };
    let (mut parts, body) = request.into_parts();
    let body = app.bodies.read(body, wanted).await;
    let is_complete = body.is_ok();
    parts.extensions.insert(ReceivedBody(body));
    let mut response = next
        .run(HttpRequest::from_parts(parts, Body::empty()))
        .await;
    if !is_complete {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// Whether `path` is that of the endpoint for the forms of the pages.
fn is_login_path(path: &str) -> bool {
    path.split('/').skip(2).eq(["login"])
}

/// The limit for a form of the login page or the consent page.
///
/// Such a form repeats an authorize request, which arrives in a body or in the
/// query. An escape makes a character three times as long, and base64 adds a
/// third.
fn login_body_bytes(protocol_body_bytes: usize) -> usize {
    protocol_body_bytes
        .max(LONGEST_TARGET_BYTES)
        .saturating_mul(4)
        .saturating_add(1024)
}

async fn refuse_long_target(
    State(app): State<Arc<App>>,
    request: HttpRequest,
    next: Next,
) -> Response {
    let target = request.uri().path_and_query();
    if target.is_some_and(|target| target.as_str().len() > LONGEST_TARGET_BYTES) {
        let path = request.uri().path();
        return if is_control_path(path) {
            control::uri_too_long()
        } else if graph::is_graph_path(path) {
            graph::uri_too_long(app, request).await
        } else {
            StatusCode::URI_TOO_LONG.into_response()
        };
    }
    next.run(request).await
}
