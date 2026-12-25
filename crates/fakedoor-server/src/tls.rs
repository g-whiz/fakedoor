//! The certificate of the server, generated or read from files.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

use crate::config::Certificates;
use crate::error::StartError;

const CA_NAME: &str = "Real Fake Doors Test CA";
const VALID_DAYS: i64 = 365;

/// Prepares TLS for `host` at the real time `now`, and writes the file that
/// `certificates` names for the generated CA.
pub(crate) fn server_config(
    certificates: &Certificates,
    host: &str,
    now: OffsetDateTime,
) -> Result<Arc<ServerConfig>, StartError> {
    let (chain, key) = match certificates {
        Certificates::Generated { ca_file } => {
            let generated =
                generate(host, now).map_err(|error| StartError::Tls(error.to_string()))?;
            if let Some(path) = ca_file {
                fs::write(path, &generated.ca_pem).map_err(|source| StartError::CaFile {
                    path: path.clone(),
                    source,
                })?;
            }
            (vec![generated.certificate], generated.key)
        }
        Certificates::Supplied {
            certificate_file,
            key_file,
        } => (read_chain(certificate_file)?, read_key(key_file)?),
    };
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|error| StartError::Tls(error.to_string()))?;
    Ok(Arc::new(config))
}

struct Generated {
    ca_pem: String,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

/// Creates a CA and a certificate for `host` and the loopback names. The key
/// of the CA is dropped when this function returns.
fn generate(host: &str, now: OffsetDateTime) -> Result<Generated, rcgen::Error> {
    let mut ca = params(Vec::new(), CA_NAME, now)?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;

    let mut names: Vec<String> = ["localhost", "127.0.0.1", "::1"].map(str::to_owned).into();
    if !names.iter().any(|name| name == host) {
        names.insert(0, host.to_owned());
    }
    let mut leaf = params(names, "fakedoor test server", now)?;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate()?;
    let certificate = leaf.signed_by(&leaf_key, &ca)?;
    Ok(Generated {
        ca_pem: ca.pem(),
        certificate: certificate.into(),
        key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    })
}

/// The parts that both certificates share. Strict validators, such as the one
/// in Python 3.13, reject a certificate without an authority key identifier.
fn params(
    names: Vec<String>,
    common_name: &str,
    now: OffsetDateTime,
) -> Result<CertificateParams, rcgen::Error> {
    let mut params = CertificateParams::new(names)?;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.not_before = now.saturating_sub(Duration::DAY);
    params.not_after = now.saturating_add(Duration::days(VALID_DAYS));
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, StartError> {
    let chain = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| StartError::certificate(path, error))?;
    if chain.is_empty() {
        return Err(StartError::certificate(path, "it holds no PEM certificate"));
    }
    Ok(chain)
}

fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, StartError> {
    PrivateKeyDer::from_pem_file(path).map_err(|error| StartError::certificate(path, error))
}
