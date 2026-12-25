//! Serves accepted connections until the server stops.

use std::fmt;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;

/// The time that open requests get to finish after the shutdown began.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

/// The open connections, which close when this value is dropped.
pub(crate) struct Connections {
    router: Router,
    idle_timeout: Duration,
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl Connections {
    /// `idle_timeout` limits the wait for the complete header of a request. It
    /// starts when the connection opens or the response before it ends.
    pub(crate) fn new(router: Router, idle_timeout: Duration) -> Self {
        Self {
            router,
            idle_timeout,
            stop: watch::Sender::new(false),
            tasks: JoinSet::new(),
        }
    }

    pub(crate) fn serve(&mut self, stream: TlsStream<TcpStream>) {
        while self.tasks.try_join_next().is_some() {}
        self.tasks.spawn(serve(
            stream,
            self.router.clone(),
            self.idle_timeout,
            self.stop.subscribe(),
        ));
    }

    /// Closes the idle connections, and lets open requests finish within a
    /// limit.
    pub(crate) async fn finish(mut self) {
        self.stop.send_replace(true);
        let all = async { while self.tasks.join_next().await.is_some() {} };
        drop(timeout(SHUTDOWN_LIMIT, all).await);
    }
}

/// A response that is never sent, because the connection closes in its place.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DropConnection;

impl IntoResponse for DropConnection {
    fn into_response(self) -> Response {
        Extension(self).into_response()
    }
}

impl fmt::Display for DropConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a fault closes the connection")
    }
}

impl std::error::Error for DropConnection {}

/// Serves one connection until it ends or the server stops.
///
/// At the stop, hyper itself closes a connection that waits between two
/// requests, but it waits for the rest of a first header that has begun.
async fn serve(
    stream: TlsStream<TcpStream>,
    router: Router,
    idle_timeout: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let router = TowerToHyperService::new(router);
    let had_request = AtomicBool::new(false);
    let service = service_fn(|request| {
        had_request.store(true, Ordering::Relaxed);
        let response = router.call(request);
        async move {
            let Ok(response) = response.await;
            match response.extensions().get::<DropConnection>() {
                Some(drop) => Err(*drop),
                None => Ok(response),
            }
        }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(idle_timeout)
        .serve_connection(TokioIo::new(stream), service);
    let mut connection = pin!(connection);
    tokio::select! {
        _ = connection.as_mut() => return,
        _ = stop.wait_for(|stop| *stop) => connection.as_mut().graceful_shutdown(),
    }
    if had_request.load(Ordering::Relaxed) {
        drop(connection.await);
    }
}
