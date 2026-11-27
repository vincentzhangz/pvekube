//! TLS certificate fingerprint pinning (TOFU) for the Proxmox endpoint.
//!
//! Proxmox usually serves a self-signed certificate, so instead of trusting
//! a CA bundle the CLI pins the SHA-256 fingerprint of the server's leaf
//! certificate (`proxmox.tlsFingerprint` in `cluster.yaml`). `init` shows
//! the fingerprint for confirmation and records it; later runs refuse to
//! connect if the presented certificate no longer matches.

use sha2::{Digest, Sha256};

use crate::ProxmoxError;

/// SHA-256 fingerprint of a DER certificate, lowercase hex without
/// separators — the canonical form used everywhere in pvekube.
pub fn sha256_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Normalize a user-supplied fingerprint: strip colons and whitespace,
/// lowercase, and require exactly 64 hex digits. Returns the canonical form.
pub fn normalize_fingerprint(raw: &str) -> Result<String, ProxmoxError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ProxmoxError::InvalidFingerprint(raw.to_owned()));
    }
    Ok(cleaned)
}

/// Build a rustls client config that trusts exactly one server certificate,
/// identified by its SHA-256 fingerprint (TOFU). The WebPKI chain, hostname
/// expiry checks of the CA path, and intermediates are not consulted; only
/// the fingerprint of the presented leaf certificate decides trust.
pub fn pinned_client_config(fingerprint: &str) -> Result<rustls::ClientConfig, ProxmoxError> {
    let pin_hex = normalize_fingerprint(fingerprint)?;
    let mut pin = [0u8; 32];
    for (index, chunk) in pin_hex.as_bytes().chunks_exact(2).enumerate() {
        pin[index] = u8::from_str_radix(std::str::from_utf8(chunk).expect("hex chunk"), 16)
            .expect("validated hex");
    }

    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone().into())
        .with_safe_default_protocol_versions()
        .map_err(|error| ProxmoxError::Tls(error.to_string()))?
        .with_root_certificates(root_store())
        .with_no_client_auth();
    config
        .dangerous()
        .set_certificate_verifier(std::sync::Arc::new(FingerprintVerifier {
            pin,
            algorithms: provider.signature_verification_algorithms,
        }));
    Ok(config)
}

/// Standard WebPKI trust store for the non-pinned path.
fn root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Server certificate verifier that pins the leaf certificate fingerprint.
///
/// Handshake signature verification still uses the ring provider's
/// algorithms; only certificate *trust* is fingerprint-based.
#[derive(Debug)]
struct FingerprintVerifier {
    pin: [u8; 32],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if digest == self.pin {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "TLS certificate fingerprint mismatch: expected {}, got {} \
                 (re-run `pvekube init` if the Proxmox host was rebuilt)",
                hex_upper(&self.pin),
                hex_upper(&digest),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_accepts_colon_separated_and_uppercase() {
        let raw = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let normalized = normalize_fingerprint(raw).expect("valid fingerprint");
        assert_eq!(normalized.len(), 64);
        assert!(normalized.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            normalize_fingerprint(&normalized).expect("canonical re-entry"),
            normalized
        );
    }

    #[test]
    fn normalize_rejects_short_or_non_hex() {
        assert!(matches!(
            normalize_fingerprint("not-a-fingerprint"),
            Err(ProxmoxError::InvalidFingerprint(_))
        ));
        assert!(normalize_fingerprint("a".repeat(63).as_str()).is_err());
    }

    #[test]
    fn verifier_rejects_wrong_fingerprint() {
        // verify_server_cert only hashes the DER bytes, so arbitrary bytes
        // stand in for a certificate.
        let cert = rustls::pki_types::CertificateDer::from(vec![0x30, 0x82, 0x01, 0x00]);
        let pin_hex = "ab".repeat(32);
        let config = pinned_client_config(&pin_hex).expect("config");
        // Dig the verifier out through a handshake-free path is not
        // possible; instead drive the unit directly.
        let provider = rustls::crypto::ring::default_provider();
        let verifier = FingerprintVerifier {
            pin: [0u8; 32],
            algorithms: provider.signature_verification_algorithms,
        };
        let _ = config;
        let result = rustls::client::danger::ServerCertVerifier::verify_server_cert(
            &verifier,
            &cert,
            &[],
            &rustls::pki_types::ServerName::try_from("pve.example.lan".to_owned())
                .expect("server name"),
            &[],
            rustls::pki_types::UnixTime::now(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn verifier_accepts_matching_fingerprint() {
        let cert_bytes = vec![0x30u8, 0x82, 0x01, 0x00, 0xde, 0xad];
        let pin = sha256_hex(&cert_bytes);
        let provider = rustls::crypto::ring::default_provider();
        let mut pin_bytes = [0u8; 32];
        for (index, chunk) in pin.as_bytes().chunks_exact(2).enumerate() {
            pin_bytes[index] =
                u8::from_str_radix(std::str::from_utf8(chunk).expect("hex chunk"), 16)
                    .expect("validated hex");
        }
        let verifier = FingerprintVerifier {
            pin: pin_bytes,
            algorithms: provider.signature_verification_algorithms,
        };
        let cert = rustls::pki_types::CertificateDer::from(cert_bytes);
        let result = rustls::client::danger::ServerCertVerifier::verify_server_cert(
            &verifier,
            &cert,
            &[],
            &rustls::pki_types::ServerName::try_from("pve.example.lan".to_owned())
                .expect("server name"),
            &[],
            rustls::pki_types::UnixTime::now(),
        );
        assert!(result.is_ok());
    }
}
