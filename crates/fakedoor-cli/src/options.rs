//! The command line and its translation into the settings of a server.

use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Parser;
use fakedoor_server::{BaseUrl, Certificates, Config, Limits};

#[derive(Debug, Parser)]
#[command(name = "fakedoor", version, about)]
pub(crate) struct Options {
    /// Address and port to bind, where port 0 selects a free port
    #[arg(long, value_name = "ADDRESS", default_value = "127.0.0.1:8443")]
    bind: SocketAddr,

    /// Public address that clients use [default: `https://localhost` with the bound port]
    #[arg(long, value_name = "URL")]
    base_url: Option<BaseUrl>,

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

    /// Largest request body of the emulated endpoints
    #[arg(long, value_name = "BYTES", default_value_t = 64 * 1024)]
    max_body_bytes: usize,

    /// Largest request body of the control API, and largest seed file
    #[arg(long, value_name = "BYTES", default_value_t = 4 * 1024 * 1024)]
    max_control_body_bytes: usize,

    /// Largest number of tenants
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().tenants())]
    max_tenants: usize,

    /// Largest number of directory objects in a tenant
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().objects_per_tenant())]
    max_objects: usize,

    /// Largest number of entries in the request log of a tenant
    #[arg(long, value_name = "COUNT", default_value_t = Limits::default().log_entries_per_tenant())]
    max_log_entries: usize,
}

impl Options {
    /// Reads the seed file and returns the settings, or a message that names
    /// the file that cannot be read.
    pub(crate) fn into_config(self) -> Result<Config, String> {
        let limits = Limits::default()
            .with_tenants(self.max_tenants)
            .with_objects_per_tenant(self.max_objects)
            .with_log_entries_per_tenant(self.max_log_entries);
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
            .with_control_body_bytes(self.max_control_body_bytes);
        if let Some(base_url) = self.base_url {
            config = config.with_base_url(base_url);
        }
        if let Some(path) = self.seed_file {
            let seed = read_up_to(&path, self.max_control_body_bytes).map_err(|error| {
                format!("cannot read the seed file {}: {error}", path.display())
            })?;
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
