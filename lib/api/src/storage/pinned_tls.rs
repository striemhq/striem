//! TLS that trusts one certificate, by its SHA-256 fingerprint.
//!
//! A DuckLake server usually has a self-signed certificate: the one Quack makes
//! (`quack_generate_keys`, an X.509 v1 certificate for `localhost`), or the one
//! the Helm chart makes. No CA signed it and its names may not match the
//! address, so instead of checking a chain and a hostname, the client checks
//! that the server presents exactly the certificate it was told about. That is
//! what duckvector does over Quack (`ssl_fingerprint`).
//!
//! The server still has to prove that it holds the certificate's private key:
//! the handshake signature is checked against the certificate's public key.
//! rustls checks a bare public key only in TLS 1.3, so these connections use
//! TLS 1.3, which DuckDB's servers speak.

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};

/// A certificate's SHA-256 fingerprint: the hash of its DER bytes.
pub(crate) type Fingerprint = [u8; 32];

/// Parses a fingerprint in hex, with or without colons (the form openssl and
/// the ducklake server print).
pub(crate) fn parse_fingerprint(text: &str) -> Result<Fingerprint> {
    let hex: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    let bad = || anyhow::anyhow!("a TLS fingerprint is 64 hex digits (SHA-256), not '{text}'");
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// Returns the fingerprint of the first certificate in a PEM file.
pub(crate) fn fingerprint_of_pem_file(path: &str) -> Result<Fingerprint> {
    let cert = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("reading the TLS certificate {path}"))?
        .next()
        .with_context(|| format!("no certificate in {path}"))?
        .with_context(|| format!("reading the TLS certificate {path}"))?;
    Ok(Sha256::digest(cert.as_ref()).into())
}

/// A rustls client config that accepts only the certificate with this
/// fingerprint.
pub(crate) fn client_config(pin: Fingerprint) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("setting up TLS")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin, provider }))
        .with_no_client_auth();
    Ok(config)
}

#[derive(Debug)]
struct Pinned {
    pin: Fingerprint,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let presented: Fingerprint = Sha256::digest(end_entity.as_ref()).into();
        if presented == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Unreachable: the config offers only TLS 1.3.
        Err(Error::General("a pinned connection uses TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let spki = subject_public_key_info(cert.as_ref())
            .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Returns the DER `SubjectPublicKeyInfo` of an X.509 certificate, of any
/// version. (webpki, which rustls uses to read certificates, reads only v3.)
fn subject_public_key_info(cert: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    const VERSION: u8 = 0xa0; // [0] EXPLICIT, absent in v1
    let (tag, cert, _) = der(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, mut tbs, _) = der(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    if tbs.first() == Some(&VERSION) {
        tbs = der(tbs)?.2;
    }
    // serialNumber, signature, issuer, validity, subject, then the key.
    for _ in 0..5 {
        tbs = der(tbs)?.2;
    }
    let (tag, _, rest) = der(tbs)?;
    if tag != SEQUENCE {
        return None;
    }
    Some(&tbs[..tbs.len() - rest.len()])
}

/// Reads one DER element: its tag, its contents, and what follows it.
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (bytes, after) = rest.split_at(n);
        rest = after;
        bytes
            .iter()
            .fold(0usize, |len, b| (len << 8) | usize::from(*b))
    };
    if rest.len() < len {
        return None;
    }
    let (contents, rest) = rest.split_at(len);
    Some((tag, contents, rest))
}

/// Builds the HTTP client for a DuckLake server: pinned TLS with a
/// fingerprint, else the system's CA roots.
pub(crate) fn http_client(
    pin: Option<Fingerprint>,
    timeout: std::time::Duration,
) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder().timeout(timeout);
    let builder = match pin {
        Some(pin) => builder.use_preconfigured_tls(client_config(pin)?),
        None => builder,
    };
    builder.build().context("building the HTTP client")
}

/// Checks a fingerprint setting without connecting.
pub(crate) fn check_fingerprint(text: &str) -> Result<()> {
    parse_fingerprint(text).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1_CERT: &str = include_str!("testdata/v1.pem");
    const V3_CERT: &str = include_str!("testdata/v3.pem");

    #[test]
    fn fingerprints_parse_with_or_without_colons() {
        let colons = "EA:1A:E4:C0:97:9A:7E:0F:26:01:2F:18:45:FB:A3:D2:48:97:36:DF:E9:20:6D:6E:46:B0:A1:C8:88:9B:93:BA";
        let plain = colons.replace(':', "").to_lowercase();
        assert_eq!(
            parse_fingerprint(colons).unwrap(),
            parse_fingerprint(&plain).unwrap()
        );
        assert_eq!(parse_fingerprint(colons).unwrap()[0], 0xea);
        assert!(parse_fingerprint("EA:1A").is_err());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn the_public_key_is_found_in_v1_and_v3_certificates() {
        // A v1 certificate as quack_generate_keys makes it, and a v3 one as
        // the Helm chart's genSelfSignedCert makes it.
        for pem in [V1_CERT, V3_CERT] {
            let cert = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            let spki = subject_public_key_info(cert.as_ref()).unwrap();
            // A SubjectPublicKeyInfo is a SEQUENCE that starts with the
            // algorithm's SEQUENCE.
            assert_eq!(spki[0], 0x30);
            assert!(spki.len() > 64);
            assert!(cert.as_ref().windows(spki.len()).any(|w| w == spki));
        }
        assert!(subject_public_key_info(&[0x30, 0x03, 0x02, 0x01]).is_none());
    }
}
