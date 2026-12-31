//! The command line and its translation into the settings of a server.

use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use fakedoor_server::{BaseUrl, Certificates, Config, Limits};

use crate::error::ProgramError;

const BIND_VARIABLE: &str = "FAKEDOOR_BIND";
/// The longest delay in whole seconds that a fault can name in milliseconds.
const LONGEST_DELAY_SECONDS: u32 = u32::MAX / 1000;

#[derive(Debug, Parser)]
#[command(name = "fakedoor", version, about)]
pub(crate) struct Options {
    /// Address and port to bind, where port 0 selects a free port
    #[arg(
        long,
        value_name = "ADDRESS",
        env = BIND_VARIABLE,
        default_value_t = Config::DEFAULT_ADDRESS
    )]
    pub(crate) bind: SocketAddr,

    /// Ask the emulator that is bound to the address of --bind whether it is ready, then exit. Other options have no effect
    #[arg(long)]
    pub(crate) check_health: bool,

    /// Public address that clients use [default: `https://localhost` with the bound port]
    #[arg(long, value_name = "URL")]
    base_url: Option<BaseUrl>,

    /// Public address of Microsoft Graph, if clients reach it under another name [default: the address of --base-url]
    #[arg(long, value_name = "URL")]
    graph_base_url: Option<BaseUrl>,

    /// JSON file with the tenants to create at the start
    #[arg(long, value_name = "FILE")]
    seed_file: Option<PathBuf>,

    /// File to which the certificate of the generated CA is written
    #[arg(long, value_name = "FILE", conflicts_with = "tls_cert_file")]
    ca_file: Option<PathBuf>,

    /// PEM file with the server certificate, in place of a generated one
    #[arg(long, value_name = "FILE", requires = "tls_key_file")]
    tls_cert_file: Option<PathBuf>,

    /// PEM file with the private key of the server certificate
    #[arg(long, value_name = "FILE", requires = "tls_cert_file")]
    tls_key_file: Option<PathBuf>,

    /// PEM file with CAs that provisioning trusts besides the public roots
    #[arg(long, value_name = "FILE")]
    outbound_ca_file: Option<PathBuf>,

    /// Largest request body of the emulated endpoints
    #[arg(long, value_name = "BYTES", default_value_t = Config::DEFAULT_PROTOCOL_BODY_BYTES)]
    max_body_bytes: usize,

    /// Largest request body of Microsoft Graph
    #[arg(long, value_name = "BYTES", default_value_t = Config::DEFAULT_GRAPH_BODY_BYTES)]
    max_graph_body_bytes: usize,

    /// Largest request body of the control API, and largest seed file
    #[arg(long, value_name = "BYTES", default_value_t = Config::DEFAULT_CONTROL_BODY_BYTES)]
    max_control_body_bytes: usize,

    /// Largest number of open connections
    #[arg(long, value_name = "COUNT", default_value_t = Config::DEFAULT_CONNECTIONS)]
    max_connections: NonZeroUsize,

    /// Largest number of tenants
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().tenants())]
    max_tenants: usize,

    /// Largest number of directory objects in a tenant
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().objects_per_tenant())]
    max_objects: usize,

    /// Largest number of entries in the request log of a tenant
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().log_entries_per_tenant())]
    max_log_entries: usize,

    /// Largest number of codes, of sessions, and of refresh tokens in a tenant
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().sign_ins_per_tenant())]
    max_sign_ins: NonZeroUsize,

    /// Longest delay that a fault can ask for
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = Limits::default().injected_delay().as_secs(),
        value_parser = clap::value_parser!(u64).range(1..=u64::from(LONGEST_DELAY_SECONDS))
    )]
    max_delay_seconds: u64,
}

impl Options {
    /// Says that `--bind` overrides a different address in the environment. The
    /// health check of a container sees only the environment, so it would ask
    /// at the wrong address.
    pub(crate) fn bind_warning(&self) -> Option<String> {
        let variable = std::env::var(BIND_VARIABLE).ok()?;
        (variable.parse() != Ok(self.bind)).then(|| {
            format!(
                "--bind {} overrides {BIND_VARIABLE}={variable}, and a health check in another process asks at the address in {BIND_VARIABLE}",
                self.bind
            )
        })
    }

    /// Reads the seed file and returns the settings.
    pub(crate) fn into_config(self) -> Result<Config, ProgramError> {
        let limits = Limits::default()
            .with_tenants(self.max_tenants)
            .with_objects_per_tenant(self.max_objects)
            .with_log_entries_per_tenant(self.max_log_entries)
            .with_sign_ins_per_tenant(self.max_sign_ins)
            .with_injected_delay(Duration::from_secs(self.max_delay_seconds));
        let certificates = match (self.tls_cert_file, self.tls_key_file) {
            (Some(certificate_file), Some(key_file)) => Certificates::Supplied {
                certificate_file,
                key_file,
            },
            _ => Certificates::Generated {
                ca_file: self.ca_file,
            },
        };
        let mut config = Config::default()
            .with_address(self.bind)
            .with_certificates(certificates)
            .with_limits(limits)
            .with_protocol_body_bytes(self.max_body_bytes)
            .with_graph_body_bytes(self.max_graph_body_bytes)
            .with_control_body_bytes(self.max_control_body_bytes)
            .with_connections(self.max_connections);
        if let Some(base_url) = self.base_url {
            config = config.with_base_url(base_url);
        }
        if let Some(base_url) = self.graph_base_url {
            config = config.with_graph_base_url(base_url);
        }
        if let Some(path) = self.outbound_ca_file {
            config = config.with_outbound_ca_file(path);
        }
        if let Some(path) = self.seed_file {
            let seed = read_up_to(&path, self.max_control_body_bytes)
                .map_err(|source| ProgramError::SeedFile { path, source })?;
            config = config.with_seed(seed);
        }
        Ok(config)
    }
}

fn read_up_to(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    let one_more = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    File::open(path)?.take(one_more).read_to_end(&mut content)?;
    if content.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("it exceeds {limit} bytes"),
        ));
    }
    Ok(content)
}
