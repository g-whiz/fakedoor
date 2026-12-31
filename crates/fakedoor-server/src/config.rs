//! The settings of a server.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use fakedoor_core::{BaseUrl, Limits};

/// Where the certificate of a server comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Certificates {
    /// The server creates a CA and a certificate at each start.
    Generated {
        /// The file to which the server writes the certificate of the CA as
        /// PEM. The key of the CA is never written.
        ca_file: Option<PathBuf>,
    },
    /// The server uses files in the PEM format and writes no CA certificate.
    Supplied {
        /// The certificate of the server, then any intermediate certificates.
        certificate_file: PathBuf,
        /// The private key of the certificate.
        key_file: PathBuf,
    },
}

/// The settings of a [`Server`](crate::Server).
///
/// The default binds `127.0.0.1:8443`, generates its certificates without
/// writing the CA, and holds no tenant.
///
/// # Examples
///
/// ```
/// use fakedoor_server::Config;
///
/// let config = Config::default()
///     .with_address(([127, 0, 0, 1], 0).into())
///     .with_seed(br#"{"tenants": []}"#.to_vec());
/// # drop(config);
/// ```
#[derive(Clone)]
pub struct Config {
    pub(crate) address: SocketAddr,
    pub(crate) base_url: Option<BaseUrl>,
    pub(crate) graph_base_url: Option<BaseUrl>,
    pub(crate) certificates: Certificates,
    pub(crate) seed: Option<Vec<u8>>,
    pub(crate) outbound_ca_file: Option<PathBuf>,
    pub(crate) limits: Limits,
    pub(crate) protocol_body_bytes: usize,
    pub(crate) control_body_bytes: usize,
    pub(crate) graph_body_bytes: usize,
    pub(crate) graph_answer_bytes: usize,
    pub(crate) connections: NonZeroUsize,
    pub(crate) idle_timeout: Duration,
    pub(crate) body_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            address: Self::DEFAULT_ADDRESS,
            base_url: None,
            graph_base_url: None,
            certificates: Certificates::Generated { ca_file: None },
            seed: None,
            outbound_ca_file: None,
            limits: Limits::default(),
            protocol_body_bytes: Self::DEFAULT_PROTOCOL_BODY_BYTES,
            control_body_bytes: Self::DEFAULT_CONTROL_BODY_BYTES,
            graph_body_bytes: Self::DEFAULT_GRAPH_BODY_BYTES,
            graph_answer_bytes: Self::DEFAULT_GRAPH_ANSWER_BYTES,
            connections: Self::DEFAULT_CONNECTIONS,
            idle_timeout: Duration::from_secs(60),
            body_timeout: Duration::from_secs(30),
        }
    }
}

impl Config {
    /// The address that the server binds by default.
    pub const DEFAULT_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
    /// The default of [`Config::with_protocol_body_bytes`].
    pub const DEFAULT_PROTOCOL_BODY_BYTES: usize = 64 * 1024;
    /// The default of [`Config::with_control_body_bytes`].
    pub const DEFAULT_CONTROL_BODY_BYTES: usize = 4 * 1024 * 1024;
    /// The default of [`Config::with_graph_body_bytes`].
    pub const DEFAULT_GRAPH_BODY_BYTES: usize = 1024 * 1024;
    /// The default of [`Config::with_graph_answer_bytes`].
    pub const DEFAULT_GRAPH_ANSWER_BYTES: usize = 256 * 1024 * 1024;
    /// The default of [`Config::with_connections`].
    pub const DEFAULT_CONNECTIONS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1023);

    /// Sets the address to bind. Port 0 selects a free port.
    #[must_use]
    pub const fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = address;
        self
    }

    /// Sets the public address, which is `https://localhost` with the bound
    /// port by default.
    #[must_use]
    pub fn with_base_url(mut self, base_url: BaseUrl) -> Self {
        self.base_url = Some(base_url);
        self
    }

    /// Sets the public address of Microsoft Graph, which is that of the emulator
    /// by default. The server listens on no other address for it, and a supplied
    /// certificate has to name its host.
    #[must_use]
    pub fn with_graph_base_url(mut self, base_url: BaseUrl) -> Self {
        self.graph_base_url = Some(base_url);
        self
    }

    /// Sets the source of the certificate.
    #[must_use]
    pub fn with_certificates(mut self, certificates: Certificates) -> Self {
        self.certificates = certificates;
        self
    }

    /// Sets the content of the seed file, `{"tenants": [...]}`.
    #[must_use]
    pub fn with_seed(mut self, json: Vec<u8>) -> Self {
        self.seed = Some(json);
        self
    }

    /// Sets a PEM file of certificate authorities that provisioning trusts
    /// besides the public roots in the binary.
    #[must_use]
    pub fn with_outbound_ca_file(mut self, path: PathBuf) -> Self {
        self.outbound_ca_file = Some(path);
        self
    }

    /// Sets the limits on stored objects and on the delays of faults.
    #[must_use]
    pub const fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the largest request body of the emulated endpoints in bytes,
    /// 64 KiB by default. The limit for a form of the login page or the consent
    /// page is 1 KiB more than four times the larger of this size and 8 KiB,
    /// because the form repeats a request in an encoding.
    #[must_use]
    pub const fn with_protocol_body_bytes(mut self, bytes: usize) -> Self {
        self.protocol_body_bytes = bytes;
        self
    }

    /// Sets the largest request body of Microsoft Graph in bytes, 1 MiB by
    /// default.
    #[must_use]
    pub const fn with_graph_body_bytes(mut self, bytes: usize) -> Self {
        self.graph_body_bytes = bytes;
        self
    }

    /// Limits the memory for all answers of Microsoft Graph above 64 KiB that
    /// are not sent yet. An answer that finds none becomes an error.
    #[must_use]
    pub const fn with_graph_answer_bytes(mut self, bytes: usize) -> Self {
        self.graph_answer_bytes = bytes;
        self
    }

    /// Sets the largest request body of the control API in bytes, 4 MiB by
    /// default. The seed file has the same limit.
    #[must_use]
    pub const fn with_control_body_bytes(mut self, bytes: usize) -> Self {
        self.control_body_bytes = bytes;
        self
    }

    /// Sets the largest number of open connections, 1,024 by default. Another
    /// client waits until one of them closes.
    #[must_use]
    pub const fn with_connections(mut self, connections: NonZeroUsize) -> Self {
        self.connections = connections;
        self
    }

    /// Sets how long a connection may wait for its client, 60 s by default. The
    /// server then closes it.
    ///
    /// The limit applies to the wait for the complete header of the next
    /// request, and to the wait for a client that does not read an answer.
    #[must_use]
    pub const fn with_idle_timeout(mut self, limit: Duration) -> Self {
        self.idle_timeout = limit;
        self
    }

    /// Sets how long the body of a request may take to arrive, 30 s by default.
    /// The server then answers with status 408.
    #[must_use]
    pub const fn with_body_timeout(mut self, limit: Duration) -> Self {
        self.body_timeout = limit;
        self
    }
}

/// Leaves out the seed, which can hold client secrets.
impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("address", &self.address)
            .field("base_url", &self.base_url)
            .field("graph_base_url", &self.graph_base_url)
            .field("certificates", &self.certificates)
            .field("outbound_ca_file", &self.outbound_ca_file)
            .field("limits", &self.limits)
            .field("protocol_body_bytes", &self.protocol_body_bytes)
            .field("control_body_bytes", &self.control_body_bytes)
            .field("graph_body_bytes", &self.graph_body_bytes)
            .field("graph_answer_bytes", &self.graph_answer_bytes)
            .field("connections", &self.connections)
            .field("idle_timeout", &self.idle_timeout)
            .field("body_timeout", &self.body_timeout)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Config;
    use crate::connection::SHUTDOWN_LIMIT;
    use crate::listener::HANDSHAKES_AT_ONCE;
    use crate::process_log::PENDING_LINES;
    use crate::server::HANDSHAKE_TIMEOUT;

    #[test]
    fn limits_that_no_other_test_reaches_have_their_documented_numbers() {
        let config = Config::default();
        assert_eq!(config.control_body_bytes, 4 * 1024 * 1024);
        let places = [config.connections.get(), HANDSHAKES_AT_ONCE, PENDING_LINES];
        assert_eq!(places, [1024; 3]);
        let times = [
            HANDSHAKE_TIMEOUT,
            config.idle_timeout,
            config.body_timeout,
            SHUTDOWN_LIMIT,
        ];
        assert_eq!(times, [10, 60, 30, 5].map(Duration::from_secs));
    }

    #[test]
    fn debug_output_hides_the_seed() {
        let config = Config::default().with_seed(b"hunter2".to_vec());
        let text = format!("{config:?}");
        let bytes = format!("{:?}", b"hunter2");
        assert!(
            !text.contains("hunter2") && !text.contains(&bytes),
            "{text}"
        );
    }
}
