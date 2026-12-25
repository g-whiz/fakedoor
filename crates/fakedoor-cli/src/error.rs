//! The error of a program that cannot serve.

use std::fmt;
use std::io;
use std::path::PathBuf;

use fakedoor_server::StartError;

/// Why the program could not serve. The text names the cause.
#[derive(Debug)]
pub(crate) enum ProgramError {
    /// The seed file cannot be read or is too large.
    SeedFile { path: PathBuf, source: io::Error },
    /// The server cannot start.
    Server(StartError),
    /// The operating system refuses the threads or the signals of the program.
    Runtime(io::Error),
}

impl fmt::Display for ProgramError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SeedFile { path, source } => write!(
                formatter,
                "cannot read the seed file {}: {source}",
                path.display()
            ),
            Self::Server(source) => write!(formatter, "{source}"),
            Self::Runtime(source) => write!(formatter, "cannot serve: {source}"),
        }
    }
}

impl std::error::Error for ProgramError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SeedFile { source, .. } | Self::Runtime(source) => Some(source),
            Self::Server(source) => Some(source),
        }
    }
}
