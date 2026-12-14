//! Pinned-IP TLS handshake and X.509 certificate inspector.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use chrono::Utc;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::model::TlsInfo;

static SHARED_CRYPTO_PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

static SHARED_WEBPKI_VERIFIER: LazyLock<Arc<WebPkiServerVerifier>> = LazyLock::new(|| {
    let root_store = Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    WebPkiServerVerifier::builder_with_provider(root_store, SHARED_CRYPTO_PROVIDER.clone())
        .build()
        .expect("valid bundled webpki root store")
});

/// Wraps `WebPkiServerVerifier` to record real chain verification results while still letting
/// passive certificate inspection complete on expired, self-signed, or SAN-mismatched servers.
///
/// Safety: ONLY used on sockets that are closed immediately after reading `peer_certificates()`;
/// no application data or credentials are ever sent over this connection.
#[derive(Debug)]
struct InspectingCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    verify_error: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for InspectingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Err(err) = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            let mut slot = self.verify_error.lock().expect("tls verify mutex poisoned");
            *slot = Some(err.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Connects directly to `pinned_ip:port` using SNI `domain` and inspects the peer certificate.
pub async fn probe_tls(
    domain: &str,
    pinned_ip: IpAddr,
    port: u16,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<TlsInfo, String> {
    let addr = SocketAddr::new(pinned_ip, port);
    let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("TLS TCP connect to {addr} timed out"))?
        .map_err(|e| format!("TLS TCP connect to {addr} failed: {e}"))?;

    let verify_error = Arc::new(Mutex::new(None));
    let verifier = Arc::new(InspectingCertVerifier {
        inner: SHARED_WEBPKI_VERIFIER.clone(),
        verify_error: verify_error.clone(),
    });

    let mut config = rustls::ClientConfig::builder_with_provider(SHARED_CRYPTO_PROVIDER.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(domain.to_owned())
        .map_err(|_| format!("invalid TLS SNI domain '{domain}'"))?;

    let tls_stream = tokio::time::timeout(request_timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| format!("TLS handshake with {domain} timed out"))?
        .map_err(|e| format!("TLS handshake with {domain} failed: {e}"))?;

    let (_, conn) = tls_stream.get_ref();
    let protocol = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    let tls_version = conn.protocol_version().map(|v| match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1".to_owned(),
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1.0".to_owned(),
        other => format!("{other:?}"),
    });

    let Some(certs) = conn.peer_certificates() else {
        return Err("peer presented no TLS certificates".to_owned());
    };
    let Some(leaf) = certs.first() else {
        return Err("peer certificate chain is empty".to_owned());
    };

    let (_, cert) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;

    let not_after_ts = cert.validity().not_after.timestamp();
    let days_remaining = (not_after_ts - Utc::now().timestamp()) / 86_400;

    let issuer = extract_issuer(&cert);
    let san_matches = check_san_matches(&cert, domain);
    let recorded_verify_error = verify_error
        .lock()
        .expect("tls verify mutex poisoned")
        .clone();
    let valid = recorded_verify_error.is_none() && cert.validity().is_valid() && san_matches;

    Ok(TlsInfo {
        valid,
        days_remaining: Some(days_remaining),
        issuer,
        san_matches,
        protocol,
        tls_version,
        verify_error: recorded_verify_error,
    })
}

fn extract_issuer(cert: &X509Certificate<'_>) -> Option<String> {
    if let Some(cn) = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
    {
        return Some(cn.to_owned());
    }
    if let Some(org) = cert
        .issuer()
        .iter_organization()
        .next()
        .and_then(|attr| attr.as_str().ok())
    {
        return Some(org.to_owned());
    }
    let full = cert.issuer().to_string();
    if full.is_empty() { None } else { Some(full) }
}

fn check_san_matches(cert: &X509Certificate<'_>, domain: &str) -> bool {
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        return san_ext.value.general_names.iter().any(|name| match name {
            GeneralName::DNSName(pattern) => san_matches_domain(pattern, domain),
            _ => false,
        });
    }

    // Fallback to Subject CN only when SAN extension is absent.
    cert.subject()
        .iter_common_name()
        .any(|cn| cn.as_str().is_ok_and(|s| san_matches_domain(s, domain)))
}

/// Checks whether a certificate SAN DNS pattern matches `domain` (RFC 6125 single-label wildcard).
pub fn san_matches_domain(pattern: &str, domain: &str) -> bool {
    let pat = pattern.trim_end_matches('.').to_ascii_lowercase();
    let dom = domain.trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || dom.is_empty() {
        return false;
    }

    if pat == dom {
        return true;
    }

    if let Some(rest) = pat.strip_prefix("*.") {
        // RFC 6125: wildcard matches exactly one leftmost label.
        if let Some((left, suffix)) = dom.split_once('.') {
            return !left.is_empty() && suffix == rest;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_matches_exact_and_single_label_wildcard() {
        assert!(san_matches_domain("Example.COM", "example.com"));
        assert!(san_matches_domain("*.example.com", "www.example.com"));
        assert!(san_matches_domain("*.example.com", "api.example.com"));
        assert!(!san_matches_domain("*.example.com", "example.com"));
        assert!(!san_matches_domain("*.example.com", "a.b.example.com"));
        assert!(!san_matches_domain("other.com", "example.com"));
    }
}
