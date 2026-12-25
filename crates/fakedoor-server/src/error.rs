//! The error of a server that cannot start.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use fakedoor_core::ControlError;

/// Why a server could not start. The text names the cause.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    /// The address cannot be bound, such as when it is in use.
    Bind {
        /// The address.
        address: SocketAddr,
        /// The error of the operating system.
        source: io::Error,
    },
    /// The seed exceeds the limit of a body of the control API.
    SeedTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The seed file is not valid. The error names the field at fault.
    Seed(ControlError),
    /// A certificate or key file cannot be used.
    Certificate {
        /// The file.
        path: PathBuf,
        /// What is wrong with it, without its content.
        reason: String,
    },
    /// The certificate of the generated CA cannot be written.
    CaFile {
        /// The file.
        path: PathBuf,
        /// The error of the operating system.
        source: io::Error,
    },
    /// TLS cannot be set up from the certificate.
    Tls(String),
    /// The operating system gave no entropy.
    Entropy,
    /// The `tokio` runtime cannot use the bound address.
    Listener(io::Error),
    /// The thread that writes the process log cannot start.
    ProcessLog(io::Error),
}

impl StartError {
    pub(crate) fn certificate(path: &Path, reason: impl fmt::Display) -> Self {
        Self::Certificate {
            path: path.to_owned(),
            reason: reason.to_string(),
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind { address, source } => {
                write!(formatter, "cannot bind the address {address}: {source}")
            }
            Self::SeedTooLarge { limit } => {
                write!(formatter, "the seed file exceeds {limit} bytes")
            }
            Self::Seed(source) => write!(formatter, "the seed file is invalid: {source}"),
            Self::Certificate { path, reason } => {
                write!(
                    formatter,
                    "cannot use the file {}: {reason}",
                    path.display()
                )
            }
            Self::CaFile { path, source } => write!(
                formatter,
                "cannot write the CA certificate to {}: {source}",
                path.display()
            ),
            Self::Tls(reason) => write!(formatter, "cannot set up TLS: {reason}"),
            Self::Entropy => formatter.write_str("the operating system gave no entropy"),
            Self::Listener(source) => {
                write!(formatter, "cannot accept connections: {source}")
            }
            Self::ProcessLog(source) => {
                write!(
                    formatter,
                    "cannot start the thread of the process log: {source}"
                )
            }
        }
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind { source, .. }
            | Self::CaFile { source, .. }
            | Self::Listener(source)
            | Self::ProcessLog(source) => Some(source),
            Self::Seed(source) => Some(source),
            Self::SeedTooLarge { .. } | Self::Certificate { .. } | Self::Tls(_) | Self::Entropy => {
                None
            }
        }
    }
}
