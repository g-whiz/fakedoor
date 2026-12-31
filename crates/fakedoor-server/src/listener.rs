//! Accepts TCP connections and performs their TLS handshakes in parallel.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use fakedoor_core::error_json;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::process_log::ProcessLog;

pub(crate) const HANDSHAKES_AT_ONCE: usize = 1024;
/// The pause after a failure that is not the fault of one connection, such as
/// too many open files.
const PAUSE_AFTER_ERROR: Duration = Duration::from_millis(100);

type Handshake = Option<TlsStream<TcpStream>>;

/// A listener that yields a connection after its handshake, so that a slow
/// client does not hold up the others.
pub(crate) struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    handshakes: JoinSet<Handshake>,
    most_handshakes: usize,
    handshake_timeout: Duration,
    log: ProcessLog,
    /// Whether the last connection could not be accepted.
    is_failing: bool,
}

impl TlsListener {
    /// Uses `log` to report that the operating system refuses to accept
    /// connections, once until it accepts one again.
    pub(crate) fn new(
        tcp: TcpListener,
        acceptor: TlsAcceptor,
        handshake_timeout: Duration,
        log: ProcessLog,
    ) -> Self {
        Self {
            tcp,
            acceptor,
            handshakes: JoinSet::new(),
            most_handshakes: HANDSHAKES_AT_ONCE,
            handshake_timeout,
            log,
            is_failing: false,
        }
    }

    /// Waits for the next connection whose handshake is complete. Dropping the
    /// future loses no connection.
    pub(crate) async fn accept(&mut self) -> TlsStream<TcpStream> {
        loop {
            tokio::select! {
                Some(finished) = self.handshakes.join_next() => {
                    if let Ok(Some(connection)) = finished {
                        return connection;
                    }
                }
                accepted = self.tcp.accept(), if self.handshakes.len() < self.most_handshakes => {
                    self.on_tcp(accepted).await;
                }
            }
        }
    }

    async fn on_tcp(&mut self, accepted: io::Result<(TcpStream, SocketAddr)>) {
        match accepted {
            Ok((stream, _)) => {
                self.is_failing = false;
                let handshake = handshake(self.acceptor.clone(), stream);
                let limit = self.handshake_timeout;
                self.handshakes
                    .spawn(async move { timeout(limit, handshake).await.ok()? });
            }
            Err(error) => {
                let one_connection = matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                );
                if !one_connection {
                    if !self.is_failing {
                        self.is_failing = true;
                        let message = format!("cannot accept connections: {error}");
                        self.log.add(&error_json("acceptFailed", &message));
                    }
                    sleep(PAUSE_AFTER_ERROR).await;
                }
            }
        }
    }
}

async fn handshake(acceptor: TlsAcceptor, stream: TcpStream) -> Handshake {
    stream.set_nodelay(true).ok()?;
    acceptor.accept(stream).await.ok()
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind};
    use std::time::Duration;

    use time::OffsetDateTime;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Instant, timeout};
    use tokio_rustls::TlsAcceptor;

    use super::{PAUSE_AFTER_ERROR, TlsListener};
    use crate::config::Certificates;
    use crate::process_log::process_log;
    use crate::tls::server_config;

    /// A listener on a free port whose handshakes end after `limit`.
    async fn listener(limit: Duration) -> (TlsListener, crate::process_log::PendingLines) {
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port is free");
        let certificates = Certificates::Generated { ca_file: None };
        let now = OffsetDateTime::now_utc();
        let tls = server_config(&certificates, "localhost", None, now).expect("TLS can be set up");
        let (log, lines) = process_log();
        let listener = TlsListener::new(tcp, TlsAcceptor::from(tls), limit, log);
        (listener, lines)
    }

    #[tokio::test]
    async fn client_that_never_starts_its_handshake_is_disconnected() {
        let (mut listener, _lines) = listener(Duration::from_millis(50)).await;
        let address = listener.tcp.local_addr().expect("the socket is bound");
        let client = TcpStream::connect(address).await.expect("it listens");
        let closed = async {
            tokio::select! {
                _ = listener.accept() => panic!("the handshake never completes"),
                closed = client.readable() => closed.expect("the socket is open"),
            }
        };
        timeout(Duration::from_secs(10), closed)
            .await
            .expect("the server closes the connection");
        assert_eq!(client.try_read(&mut [0]).ok(), Some(0));
    }

    #[tokio::test]
    async fn handshake_beyond_the_limit_waits_until_another_one_ends() {
        let (mut listener, _lines) = listener(Duration::from_hours(1)).await;
        listener.most_handshakes = 1;
        let address = listener.tcp.local_addr().expect("the socket is bound");
        let silent = TcpStream::connect(address).await.expect("it listens");
        let next = TcpStream::connect(address).await.expect("it listens");
        next.writable().await.expect("the socket is open");
        next.try_write(b"no TLS").expect("the socket is open");
        let mut refused = async |limit| {
            let answer = async {
                tokio::select! {
                    _ = listener.accept() => panic!("no handshake completes"),
                    answer = next.readable() => answer.expect("the socket is open"),
                }
            };
            timeout(limit, answer).await.is_ok()
        };
        assert!(!refused(Duration::from_millis(50)).await);
        drop(silent);
        assert!(refused(Duration::from_secs(10)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_failure_of_the_server_pauses_and_each_run_of_them_is_reported_once() {
        let (mut listener, lines) = listener(Duration::from_secs(1)).await;
        for (error, pause) in [
            (ErrorKind::ConnectionAborted, Duration::ZERO),
            (ErrorKind::OutOfMemory, PAUSE_AFTER_ERROR),
            (ErrorKind::OutOfMemory, PAUSE_AFTER_ERROR),
        ] {
            let start = Instant::now();
            listener.on_tcp(Err(io::Error::from(error))).await;
            assert_eq!(start.elapsed(), pause, "{error}");
        }
        let address = listener.tcp.local_addr().expect("the socket is bound");
        let _client = TcpStream::connect(address).await.expect("it listens");
        let accepted = listener.tcp.accept().await;
        listener.on_tcp(accepted).await;
        let error = io::Error::from(ErrorKind::OutOfMemory);
        listener.on_tcp(Err(error)).await;
        drop(listener);
        let line = r#"{"error":{"code":"acceptFailed","message":"cannot accept connections: out of memory"}}"#;
        assert_eq!(lines.into_text(), format!("{line}\n{line}"));
    }
}
