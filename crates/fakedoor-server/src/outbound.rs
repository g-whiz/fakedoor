//! The HTTP client that sends the requests of a provisioning run to its
//! target.

use std::io;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::header::RETRY_AFTER;
use axum::http::{Request, Uri};
use fakedoor_core::{PlannedRequest, TargetOutcome, TransportFailure};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::error::StartError;
use crate::tls::read_chain;

const LARGEST_BODY_BYTES: usize = 1024 * 1024;

/// A client that verifies every certificate, follows no redirect, and opens a
/// new connection for each request.
pub(crate) struct OutboundClient {
    tls: TlsConnector,
}

impl OutboundClient {
    /// Creates a client that trusts the public roots in the binary, and the
    /// certificates in the PEM file `ca_file`.
    pub(crate) fn new(ca_file: Option<&Path>) -> Result<Self, StartError> {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(path) = ca_file {
            for certificate in read_chain(path)? {
                roots
                    .add(certificate)
                    .map_err(|error| StartError::certificate(path, error))?;
            }
        }
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| StartError::Tls(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    /// Sends `request` and reads the whole response.
    ///
    /// Dropping the future closes the connection. The target can have acted on
    /// the request then.
    pub(crate) async fn send(&self, request: &PlannedRequest) -> TargetOutcome {
        match timeout(request.timeout(), self.exchange(request)).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(failure)) => TargetOutcome::Failed(failure),
            Err(_) => TargetOutcome::Failed(TransportFailure::Timeout),
        }
    }

    async fn exchange(&self, planned: &PlannedRequest) -> Result<TargetOutcome, TransportFailure> {
        let broken = TransportFailure::Connection;
        let target: Uri = planned
            .target()
            .parse()
            .or(Err(TransportFailure::RequestTooLong))?;
        let mut request = Request::builder().method(planned.method()).uri(target);
        for (name, value) in planned.headers() {
            request = request.header(name, value);
        }
        let body = planned.body().unwrap_or_default().to_owned();
        let request = request.body(Full::new(Bytes::from(body))).or(Err(broken))?;

        let host = planned.host();
        let tcp = TcpStream::connect((host, planned.port()))
            .await
            .or(Err(broken))?;
        if !planned.is_https() {
            return converse(tcp, request).await;
        }
        let name = ServerName::try_from(host.to_owned()).or(Err(TransportFailure::Tls))?;
        let tls = self
            .tls
            .connect(name, tcp)
            .await
            .map_err(|error| handshake_failure(&error))?;
        converse(tls, request).await
    }
}

/// Tells a failure of TLS itself from a connection that broke meanwhile.
fn handshake_failure(error: &io::Error) -> TransportFailure {
    match error.get_ref() {
        Some(source) if source.is::<rustls::Error>() => TransportFailure::Tls,
        _ => TransportFailure::Connection,
    }
}

/// Sends one request over `stream` and reads the response.
async fn converse(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: Request<Full<Bytes>>,
) -> Result<TargetOutcome, TransportFailure> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .or(Err(TransportFailure::Connection))?;
    let mut answer = pin!(async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| broken_answer(&error))?;
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok(TargetOutcome::Response {
            status: response.status().as_u16(),
            retry_after,
            body: read_body(response.into_body()).await?,
        })
    });
    tokio::select! {
        answer = &mut answer => answer,
        _ = connection => answer.await,
    }
}

async fn read_body(body: Incoming) -> Result<Vec<u8>, TransportFailure> {
    match Limited::new(body, LARGEST_BODY_BYTES).collect().await {
        Ok(body) => Ok(body.to_bytes().to_vec()),
        Err(error) if error.is::<LengthLimitError>() => Err(TransportFailure::ResponseTooLarge),
        Err(error) => Err(error
            .downcast_ref()
            .map_or(TransportFailure::Connection, broken_answer)),
    }
}

/// Tells an answer that is not valid HTTP from a connection that broke.
fn broken_answer(error: &hyper::Error) -> TransportFailure {
    if error.is_parse() {
        TransportFailure::InvalidHttp
    } else {
        TransportFailure::Connection
    }
}
