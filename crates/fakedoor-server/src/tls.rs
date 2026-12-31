//! The certificate of the server, generated or read from files.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::client::verify_server_name;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::ParsedCertificate;
use time::{Duration, OffsetDateTime};

use crate::ca_file;
use crate::config::Certificates;
use crate::error::StartError;

const CA_NAME: &str = "Real Fake Doors Test CA";
const VALID_DAYS: i64 = 365;

/// Prepares TLS for `host` and `graph_host` at the real time `now`, and writes
/// the file that `certificates` names for the generated CA. A supplied
/// certificate has to name `graph_host`.
pub(crate) fn server_config(
    certificates: &Certificates,
    host: &str,
    graph_host: Option<&str>,
    now: OffsetDateTime,
) -> Result<Arc<ServerConfig>, StartError> {
    let (chain, key) = match certificates {
        Certificates::Generated { ca_file } => {
            let generated = generate(host, graph_host, now)
                .map_err(|error| StartError::Tls(error.to_string()))?;
            if let Some(path) = ca_file {
                ca_file::write(path, &generated.ca_pem).map_err(|source| StartError::CaFile {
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
    let first = chain.first().cloned();
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|error| unusable_pair(certificates, &error))?;
    if let (
        Certificates::Supplied {
            certificate_file, ..
        },
        Some(certificate),
        Some(host),
    ) = (certificates, &first, graph_host)
        && !names_host(certificate, host)
    {
        return Err(StartError::certificate(
            certificate_file,
            format!(
                "its first certificate does not name {host}, the host of the address of Microsoft Graph"
            ),
        ));
    }
    Ok(Arc::new(config))
}

/// Whether `certificate` is valid for `host`, as a client checks it.
fn names_host(certificate: &CertificateDer<'_>, host: &str) -> bool {
    let (Ok(certificate), Ok(name)) = (
        ParsedCertificate::try_from(certificate),
        ServerName::try_from(host),
    ) else {
        return false;
    };
    verify_server_name(&certificate, &name).is_ok()
}

/// Names the supplied file that caused `error`. The text of the library blames
/// the certificate of a peer, and there is none.
fn unusable_pair(certificates: &Certificates, error: &rustls::Error) -> StartError {
    let Certificates::Supplied {
        certificate_file,
        key_file,
    } = certificates
    else {
        return StartError::Tls(error.to_string());
    };
    match error {
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding) => {
            StartError::certificate(
                certificate_file,
                "its first certificate is no valid X.509 certificate",
            )
        }
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(reason))
            if reason.to_string() == "UnsupportedCertVersion" =>
        {
            StartError::certificate(
                certificate_file,
                "its first certificate has to be X.509 version 3",
            )
        }
        rustls::Error::InvalidCertificate(_) => StartError::certificate(
            certificate_file,
            "the server does not support its first certificate",
        ),
        rustls::Error::InconsistentKeys(_) => StartError::certificate(
            key_file,
            format!(
                "its key does not belong to the certificate in {}",
                certificate_file.display()
            ),
        ),
        _ => StartError::certificate(key_file, "the server cannot use its private key"),
    }
}

struct Generated {
    ca_pem: String,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

/// Creates a CA and a certificate for the public hosts and the loopback names.
/// The key of the CA is dropped when this function returns.
fn generate(
    host: &str,
    graph_host: Option<&str>,
    now: OffsetDateTime,
) -> Result<Generated, rcgen::Error> {
    let mut ca = params(Vec::new(), CA_NAME, now)?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;

    let mut names: Vec<String> = ["localhost", "127.0.0.1", "::1"].map(str::to_owned).into();
    for host in graph_host.into_iter().chain([host]) {
        if !names.iter().any(|name| name == host) {
            names.insert(0, host.to_owned());
        }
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

pub(crate) fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, StartError> {
    let chain = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| StartError::certificate(path, describe(&error)))?;
    if chain.is_empty() {
        return Err(StartError::certificate(path, "it holds no PEM certificate"));
    }
    Ok(chain)
}

fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, StartError> {
    let text = fs::read(path).map_err(|error| StartError::certificate(path, error.to_string()))?;
    PrivateKeyDer::from_pem_slice(&text).map_err(|error| match error {
        _ if is_encrypted(&text) => StartError::certificate(
            path,
            "its private key is encrypted, and the server reads only one without a password",
        ),
        pem::Error::NoItemsFound => StartError::certificate(path, "it holds no PEM private key"),
        error => StartError::certificate(path, describe(&error)),
    })
}

/// Whether a PEM file says that its private key is encrypted.
fn is_encrypted(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    [
        concat!("-----BEGIN ENCRYPTED ", "PRIVATE KEY-----"),
        "Proc-Type: 4,ENCRYPTED",
    ]
    .iter()
    .any(|mark| text.contains(mark))
}

/// Describes `error` without the text of the library, which repeats lines of
/// the file. A key file that lost its line breaks is one line.
fn describe(error: &pem::Error) -> String {
    match error {
        pem::Error::Io(error) => error.to_string(),
        pem::Error::MissingSectionEnd { .. } => {
            "a PEM section has no END line, or its line breaks are lost".to_owned()
        }
        pem::Error::IllegalSectionStart { .. } => {
            "a PEM section starts with an invalid line, or its line breaks are lost".to_owned()
        }
        pem::Error::Base64Decode(_) => "a PEM section is not valid base64".to_owned(),
        _ => "it is no valid PEM file".to_owned(),
    }
}
