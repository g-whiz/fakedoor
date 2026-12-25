//! Accepts TCP connections and performs their TLS handshakes in parallel.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKES_AT_ONCE: usize = 1024;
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
}

impl TlsListener {
    pub(crate) fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            tcp,
            acceptor,
            handshakes: JoinSet::new(),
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
                accepted = self.tcp.accept(), if self.handshakes.len() < HANDSHAKES_AT_ONCE => {
                    self.on_tcp(accepted).await;
                }
            }
        }
    }

    async fn on_tcp(&mut self, accepted: io::Result<(TcpStream, SocketAddr)>) {
        match accepted {
            Ok((stream, _)) => {
                let acceptor = self.acceptor.clone();
                self.handshakes.spawn(handshake(acceptor, stream));
            }
            Err(error) => {
                let one_connection = matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                );
                if !one_connection {
                    sleep(PAUSE_AFTER_ERROR).await;
                }
            }
        }
    }
}

async fn handshake(acceptor: TlsAcceptor, stream: TcpStream) -> Handshake {
    stream.set_nodelay(true).ok()?;
    timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .ok()?
        .ok()
}
