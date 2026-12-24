//! Runs the `fakedoor` command-line program on a list of arguments and two
//! output streams, and returns the outcome as a [`Status`].
//!
//! The binary `fakedoor` is a thin wrapper around [`run`]. Use [`run`] to call
//! the program from Rust, such as in a test, without starting a process.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "fakedoor", version, about, arg_required_else_help = true)]
struct Cli {}

/// The outcome of one call of [`run`], which the binary turns into the exit
/// status of the process.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// The program printed the help or the version.
    Success,
    /// A write to standard output failed.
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
/// `args` holds the program name first, as [`std::env::args_os`] gives it. The
/// function writes only to `stdout` and `stderr`, and never exits the process.
/// A failed write to `stdout` gives [`Status::Failure`], with a diagnostic on
/// `stderr` unless the reader closed the pipe. A failed write to `stderr` is
/// ignored.
///
/// # Examples
///
/// ```
/// use fakedoor_cli::{Status, run};
///
/// let mut stdout = Vec::new();
/// let status = run(["fakedoor", "--version"], &mut stdout, &mut Vec::new());
/// assert_eq!(status, Status::Success);
/// assert!(stdout.starts_with(b"fakedoor "));
/// ```
#[must_use]
pub fn run<I, T>(args: I, stdout: &mut impl Write, stderr: &mut impl Write) -> Status
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    run_args(args.into_iter().map(Into::into).collect(), stdout, stderr)
}

fn run_args(args: Vec<OsString>, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Status {
    let Err(error) = Cli::try_parse_from(args) else {
        return Status::Success;
    };
    let text = error.render().to_string();
    if error.use_stderr() {
        write_stderr(stderr, &text);
        return Status::Usage;
    }
    match write_stdout(stdout, &text) {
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
