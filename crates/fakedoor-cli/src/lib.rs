//! Runs the `fakedoor` command-line program on a list of arguments and two
//! output streams, and returns the outcome as a [`Status`].
//!
//! The binary `fakedoor` is a thin wrapper around [`run`]. Use [`run`] to call
//! the program from Rust, such as in a test, without starting a process.
//!
//! The program reads the command line and the seed file, starts the server of
//! the crate `fakedoor-server`, prints its base URL on standard output, and
//! serves until the process receives `SIGTERM` or `SIGINT`. With
//! `--check-health`, it instead asks a running emulator whether it is ready.
//!
//! # Features
//!
//! This crate has no Cargo features.

mod error;
mod options;

use std::ffi::OsString;
use std::io::{self, Write};
use std::pin::pin;
use std::process::ExitCode;

use clap::Parser;
use fakedoor_server::{Server, check_health};
use tokio::signal::unix::{SignalKind, signal};

use crate::error::ProgramError;
use crate::options::Options;

type ProcessLog = Box<dyn Write + Send>;

/// The outcome of one call of [`run`], which the binary turns into the exit
/// status of the process.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// The program printed the help or the version, a signal stopped it during
    /// the start or while it served, or the emulator that it asked for its
    /// health is ready.
    Success,
    /// The server could not start, a write to standard output failed, or the
    /// emulator that the program asked for its health is not ready.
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
/// The environment variable `FAKEDOOR_BIND` replaces the default of `--bind`.
/// With `--check-health`, the function asks a running emulator whether it is
/// ready. Unless `args` ask for that, the help, or the version, it starts the
/// server, writes its base URL to `stdout` as one line, and returns after the process
/// received `SIGTERM` or `SIGINT`. A signal also ends a start that waits for its
/// seed file, and a thread that still reads that file is then left behind.
///
/// Requests that name no existing tenant appear in `process_log`, one line of
/// JSON each, and so does the start of a time in which the server cannot accept
/// connections. A thread of the server owns that writer, so a reader that stops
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
        Ok(options) if options.check_health => {
            return match check_health(options.bind) {
                Ok(()) => Status::Success,
                Err(error) => {
                    write_stderr(stderr, &format!("error: {error}\n"));
                    Status::Failure
                }
            };
        }
        Ok(options) => {
            if let Some(warning) = options.bind_warning() {
                write_stderr(stderr, &format!("warning: {warning}\n"));
            }
            return serve(options, stdout, stderr, process_log);
        }
        Err(error) => error,
    };
    let text = error.render().to_string();
    if error.use_stderr() {
        write_stderr(stderr, &text);
        return Status::Usage;
    }
    print(stdout, stderr, &text)
}

/// Serves until a signal arrives, and reports an error on `stderr`. A blocked
/// read of the seed file cannot be cancelled, so the runtime does not wait for
/// its thread at the end.
fn serve(
    options: Options,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    process_log: ProcessLog,
) -> Status {
    let outcome = tokio::runtime::Runtime::new()
        .map_err(ProgramError::Runtime)
        .and_then(|runtime| {
            let outcome = runtime.block_on(start_and_run(options, stdout, stderr, process_log));
            runtime.shutdown_background();
            outcome
        });
    outcome.unwrap_or_else(|error| {
        write_stderr(stderr, &format!("error: {error}\n"));
        Status::Failure
    })
}

/// Listens for signals before it reads or binds anything, because the kernel
/// discards a signal that the first process of a container does not handle, and
/// a stop during the start would then wait until the container runtime kills the
/// process.
///
/// The start runs on a thread of its own, because a seed file such as a pipe
/// can keep it waiting.
async fn start_and_run(
    options: Options,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    process_log: ProcessLog,
) -> Result<Status, ProgramError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(ProgramError::Runtime)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(ProgramError::Runtime)?;
    let mut stopped = pin!(async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    });
    let start = tokio::task::spawn_blocking(|| {
        options
            .into_config()
            .and_then(|config| Server::bind(&config).map_err(ProgramError::Server))
    });
    let server = tokio::select! {
        started = start => started.map_err(|error| ProgramError::Runtime(error.into()))??,
        () = &mut stopped => return Ok(Status::Success),
    };
    let status = print(stdout, stderr, &format!("{}\n", server.base_url()));
    if status != Status::Success {
        return Ok(status);
    }
    server
        .run(stopped, process_log)
        .await
        .map_err(ProgramError::Server)?;
    Ok(Status::Success)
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
