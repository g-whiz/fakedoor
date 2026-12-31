//! Serves accepted connections until the server stops.

use std::fmt;
use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use hyper::Request;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Sleep, sleep, timeout};
use tokio_rustls::server::TlsStream;

/// The time that open requests get to finish after the shutdown began.
pub(crate) const SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

/// The open connections, which close when this value is dropped.
pub(crate) struct Connections {
    router: Router,
    limit: NonZeroUsize,
    idle_timeout: Duration,
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl Connections {
    /// Creates an empty set of at most `limit` connections that `router`
    /// serves.
    ///
    /// `idle_timeout` limits the wait for the complete header of a request,
    /// which starts when the connection opens or the response before it ends,
    /// and the wait for a client that does not read its answer.
    pub(crate) fn new(router: Router, limit: NonZeroUsize, idle_timeout: Duration) -> Self {
        Self {
            router,
            limit,
            idle_timeout,
            stop: watch::Sender::new(false),
            tasks: JoinSet::new(),
        }
    }

    /// Waits until there is a place for another connection. Dropping the future
    /// loses nothing.
    pub(crate) async fn place(&mut self) {
        while self.tasks.try_join_next().is_some() {}
        while self.tasks.len() >= self.limit.get() {
            self.tasks.join_next().await;
        }
    }

    pub(crate) fn serve(&mut self, stream: TlsStream<TcpStream>) {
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

/// The address of the client, which every request of a connection carries.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClientAddress(pub(crate) IpAddr);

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

/// A stream that fails when its client reads nothing for a time, because such a
/// connection would keep its place for good.
struct WriteLimit<S> {
    stream: S,
    limit: Duration,
    /// Runs while a write waits for the client.
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S> WriteLimit<S> {
    fn check<T>(
        &mut self,
        context: &mut Context<'_>,
        written: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if written.is_ready() {
            self.timer = None;
            return written;
        }
        let limit = self.limit;
        let timer = self.timer.get_or_insert_with(|| Box::pin(sleep(limit)));
        timer
            .as_mut()
            .poll(context)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteLimit<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteLimit<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(context, bytes);
        self.check(context, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(context, buffers);
        self.check(context, written)
    }

    /// With this, hyper writes a body without a copy of its own, so the memory
    /// of an answer lasts exactly as long as its bytes.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.stream).poll_flush(context);
        self.check(context, flushed)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let closed = Pin::new(&mut self.stream).poll_shutdown(context);
        self.check(context, closed)
    }
}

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
    let address = stream.get_ref().0.peer_addr().ok();
    let service = service_fn(|mut request: Request<Incoming>| {
        if let Some(address) = address {
            let address = ClientAddress(address.ip().to_canonical());
            request.extensions_mut().insert(address);
        }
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
    let stream = WriteLimit {
        stream,
        limit: idle_timeout,
        timer: None,
    };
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::io::{self, ErrorKind};
    use std::task::Poll;
    use std::time::Duration;

    use tokio::time::advance;

    use super::WriteLimit;

    const LIMIT: Duration = Duration::from_secs(60);

    async fn check(writer: &mut WriteLimit<()>, has_written: bool) -> Poll<io::Result<()>> {
        poll_fn(|context| {
            let written = if has_written {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            };
            Poll::Ready(writer.check(context, written))
        })
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn write_ends_at_one_long_pause_and_not_at_several_short_ones() {
        let mut writer = WriteLimit {
            stream: (),
            limit: LIMIT,
            timer: None,
        };
        for _ in 0..3 {
            assert!(check(&mut writer, false).await.is_pending());
            advance(LIMIT * 2 / 3).await;
            assert!(check(&mut writer, false).await.is_pending());
            assert!(matches!(
                check(&mut writer, true).await,
                Poll::Ready(Ok(()))
            ));
        }
        assert!(check(&mut writer, false).await.is_pending());
        advance(LIMIT).await;
        let Poll::Ready(Err(error)) = check(&mut writer, false).await else {
            panic!("the write goes on");
        };
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }
}
