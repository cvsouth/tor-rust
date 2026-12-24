//! The TLS connection of a link.

use std::sync::{Arc, LazyLock};

use rand::RngExt;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::debug;

use super::conn::Conn;
use crate::error::{Context, Error, Result};

/// Opens a TLS connection over `conn`. The second result is the certificate of the relay.
pub(super) async fn connect(conn: Conn) -> Result<(TlsStream<Conn>, CertificateDer<'static>)> {
    let name = ServerName::try_from(random_server_name()).expect("it is a valid name");
    let tls = TlsConnector::from(CONFIG.clone()).connect(name, conn).await.context("tls handshake")?;
    let (_, session) = tls.get_ref();
    debug!(version = ?session.protocol_version(), "tls established");
    let cert = session.peer_certificates().and_then(|certs| certs.first());
    let cert = cert.ok_or(Error::msg("the relay has no TLS certificate"))?.clone().into_owned();
    Ok((tls, cert))
}

static CONFIG: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| {
    let provider = aws_lc_rs::default_provider();
    let verifier = Arc::new(AnyCertificate(provider.signature_verification_algorithms));
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("the provider has cipher suites for all versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::disabled(); // It would let relays recognize the client
    Arc::new(config)
});

/// Accepts all certificates. Those of relays are signed by themselves, and the CERTS cell
/// proves who the relay is, also that this is its certificate (tor-spec, "CERTS cells"). But the
/// relay has to show that it has the key of the certificate: anybody can copy that and the
/// CERTS cell.
#[derive(Debug)]
struct AnyCertificate(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Returns a name in the form that C Tor sends, which is made up for each connection: 4 to 25
/// base32 characters between "www." and ".com". A connection without a server name would stand
/// out.
fn random_server_name() -> String {
    const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut rng = rand::rng();
    let len = rng.random_range(4..=25);
    let name: String = (0..len).map(|_| char::from(BASE32[rng.random_range(0..32)])).collect();
    format!("www.{name}.com")
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Anyone on the way to the guard can read the name.
    #[test]
    fn server_name() {
        let names: HashSet<String> = (0..1000).map(|_| random_server_name()).collect();
        assert!(names.len() > 990, "only {} different names", names.len());
        let lens: HashSet<usize> = names.iter().map(|name| name.len() - "www..com".len()).collect();
        assert_eq!((lens.iter().min(), lens.iter().max(), lens.len()), (Some(&4), Some(&25), 22));
        let format = regex::Regex::new(r"^www\.[a-z2-7]+\.com$").unwrap();
        assert!(names.iter().all(|name| format.is_match(name)));
    }
}
