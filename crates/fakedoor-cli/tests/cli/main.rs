//! Integration tests of `fakedoor-cli`, which call `run` with in-memory streams, except the smoke test that starts the binary.

use std::io::{self, Write};
use std::process::Command;

use fakedoor_cli::{Status, run};

fn run_args(args: &[&str]) -> (Status, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let all = ["fakedoor"].iter().chain(args).copied();
    let status = run(all, &mut stdout, &mut stderr);
    (
        status,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

struct FailingFlush(io::ErrorKind);

impl Write for FailingFlush {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(self.0.into())
    }
}

#[test]
fn help_option_prints_the_help_on_standard_output() {
    let (status, stdout, stderr) = run_args(&["--help"]);
    assert_eq!(status, Status::Success);
    assert!(stdout.contains("Usage: fakedoor"), "{stdout}");
    assert_eq!(stderr, "");
}

#[test]
fn no_argument_prints_the_help_on_standard_error() {
    let (status, stdout, stderr) = run_args(&[]);
    assert_eq!(status, Status::Usage);
    assert_eq!(stdout, "");
    assert!(stderr.contains("Usage: fakedoor"), "{stderr}");
}

#[test]
fn unknown_option_is_a_usage_error_that_names_the_option() {
    let (status, stdout, stderr) = run_args(&["--unknown"]);
    assert_eq!(status, Status::Usage);
    assert_eq!(stdout, "");
    assert!(stderr.contains("--unknown"), "{stderr}");
}

#[test]
fn failed_write_to_standard_output_is_reported() {
    let mut stderr = Vec::new();
    let status = run(
        ["fakedoor", "--version"],
        &mut FailingFlush(io::ErrorKind::StorageFull),
        &mut stderr,
    );
    assert_eq!(status, Status::Failure);
    assert!(stderr.starts_with(b"error: cannot write to standard output: "));
}

#[test]
fn closed_pipe_on_standard_output_is_not_reported() {
    let mut stderr = Vec::new();
    let status = run(
        ["fakedoor", "--version"],
        &mut FailingFlush(io::ErrorKind::BrokenPipe),
        &mut stderr,
    );
    assert_eq!(status, Status::Failure);
    assert_eq!(stderr, b"");
}

#[test]
fn binary_prints_its_name_and_version_and_maps_the_status_to_the_exit_code() {
    let fakedoor = env!("CARGO_BIN_EXE_fakedoor");
    let version = Command::new(fakedoor)
        .arg("--version")
        .output()
        .expect("the binary starts");
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        concat!("fakedoor ", env!("CARGO_PKG_VERSION"), "\n")
    );
    let unknown = Command::new(fakedoor)
        .arg("--unknown")
        .output()
        .expect("the binary starts");
    assert_eq!(unknown.status.code(), Some(2));
}
