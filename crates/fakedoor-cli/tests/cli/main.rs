//! Integration tests of `fakedoor-cli`, which call `run` with in-memory streams, except the tests that start the binary.

use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use fakedoor_cli::{Status, run};

fn run_args(args: &[&str]) -> (Status, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let all = ["fakedoor"].iter().chain(args).copied();
    let status = run(all, &mut stdout, &mut stderr, io::empty());
    (
        status,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

/// A path for a temporary file that no other test and no other run uses.
fn temporary_path(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{}-{number}-{name}", std::process::id()))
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
        io::empty(),
    );
    assert_eq!(status, Status::Failure);
    assert!(stderr.starts_with(b"error: cannot write to standard output: "));
}

#[test]
fn closed_pipe_on_standard_output_ends_the_program_without_a_report() {
    for args in [&["--version"][..], &["--bind", "127.0.0.1:0"]] {
        let mut stderr = Vec::new();
        let status = run(
            ["fakedoor"].iter().chain(args),
            &mut FailingFlush(io::ErrorKind::BrokenPipe),
            &mut stderr,
            io::empty(),
        );
        assert_eq!(status, Status::Failure, "{args:?}");
        assert_eq!(stderr, b"", "{args:?}");
    }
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

#[test]
fn binary_prints_its_base_url_and_exits_with_success_on_either_signal() {
    for signal in ["-TERM", "-INT"] {
        let seed_file = temporary_path("seed.json");
        let ca_file = temporary_path("ca.pem");
        std::fs::write(&seed_file, r#"{"tenants": [{"domains": ["alpha.test"]}]}"#)
            .expect("the seed file is written");
        let mut fakedoor = Command::new(env!("CARGO_BIN_EXE_fakedoor"))
            .args(["--bind", "127.0.0.1:0", "--seed-file"])
            .arg(&seed_file)
            .arg("--ca-file")
            .arg(&ca_file)
            .stdout(Stdio::piped())
            .spawn()
            .expect("the binary starts");
        let mut line = String::new();
        BufReader::new(fakedoor.stdout.take().expect("standard output is piped"))
            .read_line(&mut line)
            .expect("the binary prints a line");
        let port = line
            .strip_prefix("https://localhost:")
            .and_then(|rest| rest.trim_end().parse::<u16>().ok());
        assert!(port.is_some_and(|port| port != 0), "{line}");
        let ca = std::fs::read_to_string(&ca_file).expect("the CA file is written");
        assert!(ca.starts_with("-----BEGIN CERTIFICATE-----"), "{ca}");
        let killed = Command::new("kill")
            .args([signal, &fakedoor.id().to_string()])
            .status()
            .expect("kill runs");
        assert!(killed.success());
        let status = fakedoor.wait().expect("the binary exits");
        assert_eq!(status.code(), Some(0), "{signal}");
        for file in [seed_file, ca_file] {
            std::fs::remove_file(file).expect("the file can be removed");
        }
    }
}

#[test]
fn signal_ends_a_start_that_still_waits_for_its_seed_file() {
    let seed_file = temporary_path("seed.pipe");
    let created = Command::new("mkfifo")
        .arg(&seed_file)
        .status()
        .expect("mkfifo runs");
    assert!(created.success());
    let mut fakedoor = Command::new(env!("CARGO_BIN_EXE_fakedoor"))
        .args(["--bind", "127.0.0.1:0", "--seed-file"])
        .arg(&seed_file)
        .stdout(Stdio::null())
        .spawn()
        .expect("the binary starts");
    let seed = std::fs::OpenOptions::new()
        .write(true)
        .open(&seed_file)
        .expect("the binary opens the seed file");
    let killed = Command::new("kill")
        .args(["-TERM", &fakedoor.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(killed.success());
    let status = fakedoor.wait().expect("the binary exits");
    drop(seed);
    assert_eq!(status.code(), Some(0), "{status}");
    std::fs::remove_file(&seed_file).expect("the file can be removed");
}

#[test]
fn health_check_asks_the_address_in_the_environment_and_fails_once_the_emulator_is_gone() {
    let fakedoor = env!("CARGO_BIN_EXE_fakedoor");
    let mut server = Command::new(fakedoor)
        .args(["--bind", "0.0.0.0:0"])
        .env("FAKEDOOR_BIND", "0.0.0.0:8443")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary starts");
    let mut line = String::new();
    BufReader::new(server.stdout.take().expect("standard output is piped"))
        .read_line(&mut line)
        .expect("the binary prints a line");
    let port = line
        .trim_end()
        .rsplit(':')
        .next()
        .expect("the URL has a port");
    let check = || {
        Command::new(fakedoor)
            .arg("--check-health")
            .env("FAKEDOOR_BIND", format!("0.0.0.0:{port}"))
            .output()
            .expect("the binary starts")
    };
    let ready = check();
    server.kill().expect("the emulator is stopped");
    let output = server.wait_with_output().expect("the emulator exits");
    let warning = String::from_utf8_lossy(&output.stderr);
    assert!(
        warning.starts_with("warning: --bind 0.0.0.0:0 overrides FAKEDOOR_BIND=0.0.0.0:8443"),
        "{warning}"
    );
    let gone = check();
    assert_eq!(ready.status.code(), Some(0), "{ready:?}");
    assert_eq!(gone.status.code(), Some(1), "{gone:?}");
    let stderr = String::from_utf8_lossy(&gone.stderr);
    assert!(stderr.contains(&format!("127.0.0.1:{port}")), "{stderr}");
}

#[test]
fn address_from_the_environment_alone_gives_no_warning() {
    let output = Command::new(env!("CARGO_BIN_EXE_fakedoor"))
        .args(["--seed-file", "/dev/null/missing"])
        .env("FAKEDOOR_BIND", "127.0.0.1:0")
        .output()
        .expect("the binary starts");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error:"), "{stderr}");
}

#[test]
fn health_check_does_not_take_an_open_port_for_a_ready_emulator() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port is free");
    let address = listener.local_addr().expect("the listener has an address");
    let closing = std::thread::spawn(move || listener.accept().map(drop));
    let (status, _, stderr) = run_args(&["--check-health", "--bind", &address.to_string()]);
    assert_eq!(status, Status::Failure);
    assert!(stderr.contains("no answer from"), "{stderr}");
    closing
        .join()
        .expect("the thread ends")
        .expect("the health check connected");
}

#[test]
fn start_that_fails_names_the_file_and_the_field() {
    let seed_file = temporary_path("invalid-seed.json");
    let path = seed_file.to_str().expect("the path is text");
    std::fs::write(&seed_file, r#"{"tenants": [{"domain": "alpha.test"}]}"#)
        .expect("the seed file is written");
    let (status, stdout, stderr) = run_args(&["--bind", "127.0.0.1:0", "--seed-file", path]);
    assert_eq!((status, stdout.as_str()), (Status::Failure, ""));
    assert!(
        stderr.contains("tenants[0].domain: unknown field"),
        "{stderr}"
    );
    let limited = ["--seed-file", path, "--max-control-body-bytes", "10"];
    let (status, _, stderr) = run_args(&limited);
    assert_eq!(status, Status::Failure);
    assert!(
        stderr.contains(path) && stderr.contains("exceeds 10 bytes"),
        "{stderr}"
    );
    std::fs::remove_file(&seed_file).expect("the file can be removed");
}

#[test]
fn contradictory_options_are_a_usage_error_that_names_the_reason() {
    let both = ["--tls-cert-file", "a", "--tls-key-file", "b"];
    let and_ca = [&both[..], &["--ca-file", "c"]].concat();
    for (args, reason) in [
        (&both[..2], "--tls-key-file <"),
        (&both[2..], "--tls-cert-file <"),
        (&and_ca, "cannot be used with '--ca-file <"),
        (&["--base-url", "http://localhost"], "expected https://HOST"),
        (&["--max-delay-seconds", "0"], "1..=4294967"),
    ] {
        let (status, _, stderr) = run_args(args);
        assert_eq!(status, Status::Usage, "{args:?}: {stderr}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
    }
}

#[test]
fn outbound_ca_file_without_a_certificate_stops_the_start() {
    let ca_file = temporary_path("empty-ca.pem");
    let path = ca_file.to_str().expect("the path is text");
    std::fs::write(&ca_file, "no certificate").expect("the CA file is written");
    let args = ["--bind", "127.0.0.1:0", "--outbound-ca-file", path];
    let (status, stdout, stderr) = run_args(&args);
    assert_eq!((status, stdout.as_str()), (Status::Failure, ""));
    assert!(
        stderr.contains(path) && stderr.contains("holds no PEM certificate"),
        "{stderr}"
    );
    std::fs::remove_file(&ca_file).expect("the file can be removed");
}

#[test]
fn supplied_certificate_and_key_reach_the_server_as_such() {
    let key_file = temporary_path("server.key");
    std::fs::write(&key_file, "no key").expect("the file is written");
    let key = key_file.to_str().expect("the path is text");
    let files = [
        "--tls-cert-file",
        "/missing/cert.pem",
        "--tls-key-file",
        key,
    ];
    let (status, _, stderr) = run_args(&[&["--bind", "127.0.0.1:0"], &files[..]].concat());
    assert_eq!(status, Status::Failure);
    assert!(stderr.contains("/missing/cert.pem"), "{stderr}");
    std::fs::remove_file(&key_file).expect("the file can be removed");
}
