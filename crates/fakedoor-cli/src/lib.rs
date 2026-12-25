//! Runs the `fakedoor` command-line program on a list of arguments and two
//! output streams, and returns the outcome as a [`Status`].
//!
//! The binary `fakedoor` is a thin wrapper around [`run`]. Use [`run`] to call
//! the program from Rust, such as in a test, without starting a process.
//!
//! The program reads the command line and the seed file, starts the server of
//! the crate `fakedoor-server`, prints its base URL on standard output, and
//! serves until the process receives `SIGTERM` or `SIGINT`.
//!
//! # Features
//!
//! This crate has no Cargo features.

mod error;
mod options;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use fakedoor_server::Server;
use tokio::signal::unix::{SignalKind, signal};

use crate::error::ProgramError;
use crate::options::Options;

type ProcessLog = Box<dyn Write + Send>;

/// The outcome of one call of [`run`], which the binary turns into the exit
/// status of the process.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// The program printed the help or the version, or it served until a
    /// signal stopped it.
    Success,
    /// The server could not start, or a write to standard output failed.
    Failure,
    /// The command line is wrong, such as an unknown option.
    Usage,
}

/// Maps `Success` to 0, `Failure` to 1, and `Usage` to 2.
impl From<Status> for ExitCode {
    fn from(status: Status) -> Self {
        match status {
            Status::Success => Self::SUCCESS,
            Status::Failure => Self::FAILURE,
            Status::Usage => Self::from(2),
        }
    }
}

/// Runs the `fakedoor` program in the current process and returns its
/// [`Status`].
///
/// `args` holds the program name first, as [`std::env::args_os`] gives it.
/// Unless they ask for the help or the version, the function starts the server,
/// writes its base URL to `stdout` as one line, and returns after the process
/// received `SIGTERM` or `SIGINT`.
///
/// Requests that name no existing tenant appear in `process_log`, one line of
/// JSON each. A thread of the server owns that writer, so a reader that stops
/// reading does not hold up the server.
///
/// The function writes only to its three streams, and never exits the process.
/// A failed write to `stdout` gives [`Status::Failure`], with a diagnostic on
/// `stderr` unless the reader closed the pipe. A failed write to the other two
/// is ignored.
///
/// # Examples
///
/// ```
/// use std::io;
///
/// use fakedoor_cli::{Status, run};
///
/// let mut stdout = Vec::new();
/// let status = run(["fakedoor", "--version"], &mut stdout, &mut io::empty(), io::empty());
/// assert_eq!(status, Status::Success);
/// assert!(stdout.starts_with(b"fakedoor "));
/// ```
#[must_use]
pub fn run<I, T>(
    args: I,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    process_log: impl Write + Send + 'static,
) -> Status
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    run_args(
        args.into_iter().map(Into::into).collect(),
        stdout,
        stderr,
        Box::new(process_log),
    )
}

fn run_args(
    args: Vec<OsString>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    process_log: ProcessLog,
) -> Status {
    let error = match Options::try_parse_from(args) {
        Ok(options) => return serve(options, stdout, stderr, process_log),
        Err(error) => error,
    };
    let text = error.render().to_string();
    if error.use_stderr() {
        write_stderr(stderr, &text);
        return Status::Usage;
    }
    print(stdout, stderr, &text)
}

fn serve(
    options: Options,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    process_log: ProcessLog,
) -> Status {
    let outcome = options
        .into_config()
        .and_then(|config| Server::bind(&config).map_err(ProgramError::Server))
        .and_then(|server| {
            let runtime = tokio::runtime::Runtime::new().map_err(ProgramError::Runtime)?;
            runtime.block_on(async {
                let mut terminate =
                    signal(SignalKind::terminate()).map_err(ProgramError::Runtime)?;
                let mut interrupt =
                    signal(SignalKind::interrupt()).map_err(ProgramError::Runtime)?;
                let status = print(stdout, stderr, &format!("{}\n", server.base_url()));
                if status != Status::Success {
                    return Ok(status);
                }
                let shutdown = async {
                    tokio::select! {
                        _ = terminate.recv() => {}
                        _ = interrupt.recv() => {}
                    }
                };
                server
                    .run(shutdown, process_log)
                    .await
                    .map_err(ProgramError::Server)?;
                Ok(Status::Success)
            })
        });
    outcome.unwrap_or_else(|error| {
        write_stderr(stderr, &format!("error: {error}\n"));
        Status::Failure
    })
}

/// Writes `text` to `stdout`, and reports a failure unless the reader closed
/// the pipe.
fn print(stdout: &mut dyn Write, stderr: &mut dyn Write, text: &str) -> Status {
    match write_stdout(stdout, text) {
        Ok(()) => Status::Success,
        Err(error) => {
            if error.kind() != io::ErrorKind::BrokenPipe {
                write_stderr(
                    stderr,
                    &format!("error: cannot write to standard output: {error}\n"),
                );
            }
            Status::Failure
        }
    }
}

fn write_stdout(stdout: &mut dyn Write, text: &str) -> io::Result<()> {
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

fn write_stderr(stderr: &mut dyn Write, text: &str) {
    drop(stderr.write_all(text.as_bytes()));
}
