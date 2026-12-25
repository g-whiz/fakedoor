//! The life of a server: preparation, serving, and shutdown.

use std::fmt;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand;
use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request as HttpRequest, State};
use axum::http::header::{CONNECTION, CONTENT_TYPE};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use fakedoor_core::{BaseUrl, Emulator, Entropy, UnixTime};
use http_body_util::LengthLimitError;
use rustls::ServerConfig;
use time::OffsetDateTime;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::connection::Connections;
use crate::error::StartError;
use crate::listener::TlsListener;
use crate::process_log::{PendingLines, ProcessLog, process_log};
use crate::{control, protocol, tls};

/// Each request log keeps paths, so their length needs a limit.
const LONGEST_TARGET_BYTES: usize = 8 * 1024;

const CONTROL_PATH: &str = "/_fakedoor/v1";

/// What every handler needs.
pub(crate) struct App {
    pub(crate) emulator: Emulator,
    pub(crate) protocol_body_bytes: usize,
    pub(crate) control_body_bytes: usize,
    pub(crate) body_timeout: Duration,
    pub(crate) log: ProcessLog,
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

/// Why a request body could not be read.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BodyError {
    TooLarge,
    TimedOut,
    /// The client closed the connection or broke the HTTP framing.
    Interrupted,
}

/// The body of a request, which [`receive_body`] reads before any handler runs.
#[derive(Clone)]
struct ReceivedBody(Result<Bytes, BodyError>);

/// The body of the request that has `extensions`.
pub(crate) fn received_body(extensions: &Extensions) -> Result<Bytes, BodyError> {
    let received = extensions.get::<ReceivedBody>();
    received.map_or_else(|| Ok(Bytes::new()), |ReceivedBody(body)| body.clone())
}

impl App {
    /// Reads a request body of at most `limit` bytes.
    async fn read_body(&self, body: Body, limit: usize) -> Result<Bytes, BodyError> {
        let Ok(read) = timeout(self.body_timeout, to_bytes(body, limit)).await else {
            return Err(BodyError::TimedOut);
        };
        read.map_err(|error| {
            if error.into_inner().is::<LengthLimitError>() {
                BodyError::TooLarge
            } else {
                BodyError::Interrupted
            }
        })
    }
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
    /// Returns an error if the address is in use, the seed is invalid, or a
    /// certificate file cannot be read or written.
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
        let emulator = Emulator::new(base_url, config.limits, &draw_entropy()?);
        if let Some(seed) = &config.seed {
            emulator
                .load_seed(seed, &draw_entropy()?)
                .map_err(StartError::Seed)?;
        }
        let tls = tls::server_config(
            &config.certificates,
            emulator.base_url().host(),
            OffsetDateTime::from(SystemTime::now()),
        )?;
        let (log, log_lines) = process_log();
        Ok(Self {
            listener,
            address,
            tls,
            app: Arc::new(App {
                emulator,
                protocol_body_bytes: config.protocol_body_bytes,
                control_body_bytes: config.control_body_bytes,
                body_timeout: config.body_timeout,
                log,
            }),
            log_lines,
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
    /// Each connection runs in a task of the current `tokio` runtime. A thread
    /// writes the process log to `log`: one line of JSON for each request that
    /// named no existing tenant, without any secret. A failed write is
    /// ignored, and lines are lost while more than 1,024 of them wait. If a
    /// write never returns, the thread stays until the process ends, and the
    /// shutdown waits for it for at most 1 s.
    ///
    /// Dropping the future closes every connection.
    ///
    /// # Errors
    ///
    /// Returns an error if the `tokio` runtime cannot use the bound address, or
    /// if the thread cannot start.
    pub async fn run(
        self,
        shutdown: impl Future<Output = ()>,
        log: impl Write + Send + 'static,
    ) -> io::Result<()> {
        let written = self.log_lines.write_to(log)?;
        let process_log = self.app.log.clone();
        let mut listener = TlsListener::new(
            tokio::net::TcpListener::from_std(self.listener)?,
            TlsAcceptor::from(self.tls),
        );
        let mut connections = Connections::new(router(self.app), self.idle_timeout);
        let mut shutdown = pin!(shutdown);
        loop {
            tokio::select! {
                stream = listener.accept() => connections.serve(stream),
                () = &mut shutdown => break,
            }
        }
        drop(listener);
        connections.finish().await;
        process_log.finish(written).await;
        Ok(())
    }
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .nest(CONTROL_PATH, control::router())
        .merge(protocol::router())
        .layer(from_fn(refuse_long_target))
        .layer(from_fn_with_state(Arc::clone(&app), receive_body))
        .with_state(app)
}

/// Reads the body of every request, also where nothing uses it.
///
/// The connection can serve another request only after the whole body is read.
/// If that fails, the response tells the client that the connection closes.
async fn receive_body(State(app): State<Arc<App>>, request: HttpRequest, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let limit = if parts.uri.path().starts_with(CONTROL_PATH) {
        app.control_body_bytes
    } else {
        app.protocol_body_bytes
    };
    let body = app.read_body(body, limit).await;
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

async fn refuse_long_target(request: HttpRequest, next: Next) -> Response {
    let target = request.uri().path_and_query();
    if target.is_some_and(|target| target.as_str().len() > LONGEST_TARGET_BYTES) {
        return if request.uri().path().starts_with(CONTROL_PATH) {
            control::uri_too_long()
        } else {
            StatusCode::URI_TOO_LONG.into_response()
        };
    }
    next.run(request).await
}
