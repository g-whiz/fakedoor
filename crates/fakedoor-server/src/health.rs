//! The question whether a running emulator is ready.

use std::fmt;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

const REQUEST: &[u8] =
    b"GET /_fakedoor/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const LONGEST_STATUS_LINE_BYTES: u64 = 256;

/// The health check of the container image has a limit of 5 s, and a check that
/// ends earlier can still say what is wrong.
const LONGEST_CHECK: Duration = Duration::from_secs(4);

/// Why [`check_health`] does not consider an emulator ready.
#[derive(Debug)]
#[non_exhaustive]
pub enum HealthError {
    /// Nothing at the address answered over HTTPS in time.
    NoAnswer {
        /// The address that was asked.
        address: SocketAddr,
        /// The error of the connection.
        source: io::Error,
    },
    /// The answer has another status than 200.
    Status {
        /// The address that was asked.
        address: SocketAddr,
        /// The HTTP status of the answer.
        status: u16,
    },
}

impl fmt::Display for HealthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAnswer { address, source } => {
                write!(formatter, "no answer from {address}: {source}")
            }
            Self::Status { address, status } => {
                write!(formatter, "{address} answered with status {status}")
            }
        }
    }
}

impl std::error::Error for HealthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoAnswer { source, .. } => Some(source),
            Self::Status { .. } => None,
        }
    }
}

/// Asks the emulator that is bound to `address` whether it is ready.
///
/// Use it from another process on the same computer, such as the health check
/// of a container. For an address that means every interface, such as
/// `0.0.0.0`, it asks on the loopback address. For `[::]`, it tries `[::1]` and
/// then `127.0.0.1`, because a computer can have IPv6 turned off. It blocks the
/// thread for at most 4 s, and the first of two addresses gets half of that to
/// accept the connection.
///
/// The function accepts any certificate. It sends no secret, and the caller
/// may not have the CA of the emulator.
///
/// # Examples
///
/// ```no_run
/// use fakedoor_server::check_health;
///
/// check_health(([0, 0, 0, 0], 8443).into())?;
/// # Ok::<(), fakedoor_server::HealthError>(())
/// ```
///
/// # Errors
///
/// Returns an error if the emulator does not answer with HTTP 200 in time.
pub fn check_health(address: SocketAddr) -> Result<(), HealthError> {
    check_within(address, LONGEST_CHECK)
}

fn check_within(bound: SocketAddr, limit: Duration) -> Result<(), HealthError> {
    let start = Instant::now();
    let deadline = start + limit;
    let (mut address, second) = reachable(bound);
    let connected = match second {
        None => connect(address, deadline),
        Some(second) => connect(address, start + limit / 2).or_else(|_| {
            address = second;
            connect(address, deadline)
        }),
    };
    let answered =
        connected.and_then(|stream| ask(address.ip(), TimedStream { deadline, ..stream }));
    match answered {
        Ok(200) => Ok(()),
        Ok(status) => Err(HealthError::Status { address, status }),
        Err(source) if matches!(source.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            let source = io::Error::new(
                ErrorKind::TimedOut,
                format!("the time limit of {limit:?} has passed"),
            );
            Err(HealthError::NoAnswer { address, source })
        }
        Err(source) => Err(HealthError::NoAnswer { address, source }),
    }
}

/// The address on which a listener at `bound` answers, and a second one to try.
fn reachable(bound: SocketAddr) -> (SocketAddr, Option<SocketAddr>) {
    let loopback = |ip: IpAddr| SocketAddr::new(ip, bound.port());
    match bound.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => (loopback(Ipv4Addr::LOCALHOST.into()), None),
        IpAddr::V6(ip) if ip.is_unspecified() => (
            loopback(Ipv6Addr::LOCALHOST.into()),
            Some(loopback(Ipv4Addr::LOCALHOST.into())),
        ),
        _ => (bound, None),
    }
}

/// A connection whose reads and writes all end at one deadline.
struct TimedStream {
    tcp: TcpStream,
    deadline: Instant,
}

/// The time until `deadline`, or an error when none is left.
fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn connect(address: SocketAddr, deadline: Instant) -> io::Result<TimedStream> {
    let tcp = TcpStream::connect_timeout(&address, time_left(deadline)?)?;
    Ok(TimedStream { tcp, deadline })
}

impl Read for TimedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(time_left(self.deadline)?))?;
        self.tcp.read(buffer)
    }
}

impl Write for TimedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(time_left(self.deadline)?))?;
        self.tcp.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// Sends the request and returns the HTTP status of the answer.
fn ask(ip: IpAddr, stream: TimedStream) -> io::Result<u16> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let tls =
        ClientConnection::new(Arc::new(config), ServerName::from(ip)).map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(tls, stream);
    stream.write_all(REQUEST)?;
    let mut line = String::new();
    BufReader::new(stream.take(LONGEST_STATUS_LINE_BYTES)).read_line(&mut line)?;
    line.strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|status| status.parse().ok())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "the answer is not HTTP/1.1"))
}

/// Accepts every certificate and every signature of a handshake.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use rustls::{ServerConnection, StreamOwned};
    use time::OffsetDateTime;

    use super::{HealthError, REQUEST, check_health, check_within, connect, reachable};
    use crate::config::Certificates;
    use crate::tls::server_config;

    fn listen() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port is free");
        let address = listener.local_addr().expect("the listener has an address");
        (listener, address)
    }

    /// The result of a check that takes a server on 127.0.0.1 for one that is
    /// bound to `bound`. The server gives `answer` to any request.
    fn check_answer(bound: IpAddr, answer: &'static [u8]) -> Result<(), HealthError> {
        let (listener, address) = listen();
        let now = OffsetDateTime::now_utc();
        let config = server_config(
            &Certificates::Generated { ca_file: None },
            "localhost",
            None,
            now,
        )
        .expect("a certificate is generated");
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept()?;
            let tls = ServerConnection::new(Arc::clone(&config)).expect("the settings are valid");
            let mut stream = StreamOwned::new(tls, tcp);
            stream.read_exact(&mut [0; REQUEST.len()])?;
            stream.write_all(answer)?;
            stream.flush()
        });
        let checked = check_health(SocketAddr::new(bound, address.port()));
        server
            .join()
            .expect("the server ends")
            .expect("the server answers");
        checked
    }

    #[test]
    fn only_status_200_counts_as_ready() {
        let local = IpAddr::from(Ipv4Addr::LOCALHOST);
        assert!(check_answer(local, b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
        let error = check_answer(local, b"HTTP/1.1 503 Service Unavailable\r\n\r\n");
        assert!(
            matches!(error, Err(HealthError::Status { status: 503, .. })),
            "{error:?}"
        );
        let error = check_answer(local, b"SSH-2.0-other\r\n");
        assert!(
            matches!(&error, Err(HealthError::NoAnswer { source, .. }) if source.kind() == ErrorKind::InvalidData),
            "{error:?}"
        );
    }

    #[test]
    fn emulator_on_every_ipv6_address_is_also_asked_over_ipv4() {
        let every = Ipv6Addr::UNSPECIFIED.into();
        let checked = check_answer(every, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(checked.is_ok(), "{checked:?}");
    }

    #[test]
    fn silent_listener_gives_an_error_that_names_the_time_limit() {
        let (_listener, address) = listen();
        let error = check_within(address, Duration::from_millis(50)).expect_err("nothing answers");
        assert_eq!(
            error.to_string(),
            format!("no answer from {address}: the time limit of 50ms has passed")
        );
    }

    #[test]
    fn deadline_ends_a_read_although_more_data_is_there() {
        let (listener, address) = listen();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut stream = connect(address, deadline).expect("the listener accepts");
        let (mut peer, _) = listener.accept().expect("the client connects");
        peer.write_all(b"ab").expect("the client is there");
        assert_eq!(stream.read(&mut [0; 1]).expect("time is left"), 1);
        stream.deadline = Instant::now();
        let error = stream.read(&mut [0; 1]).expect_err("no time is left");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn every_interface_is_asked_on_loopback_and_another_address_as_it_is() {
        for (bound, first, second) in [
            ("0.0.0.0:8443", "127.0.0.1:8443", None),
            ("[::]:8443", "[::1]:8443", Some("127.0.0.1:8443")),
            ("192.0.2.1:8443", "192.0.2.1:8443", None),
            ("[fe80::1%2]:8443", "[fe80::1%2]:8443", None),
        ] {
            let parse = |text: &str| text.parse().expect("the address is valid");
            assert_eq!(
                reachable(parse(bound)),
                (parse(first), second.map(parse)),
                "{bound}"
            );
        }
    }
}
