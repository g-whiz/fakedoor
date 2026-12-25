//! The command-line program `fakedoor`, which calls `fakedoor_cli::run` with
//! the arguments, standard output, and standard error of the process.

fn main() -> std::process::ExitCode {
    let status = fakedoor_cli::run(
        std::env::args_os(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        std::io::stderr(),
    );
    std::process::ExitCode::from(status)
}
