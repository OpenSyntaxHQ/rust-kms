use std::io::{self, Read};
use std::sync::Arc;

use kms_core::serde_zeroizing::SecretBuffer;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::{NamedGroup, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::ipc::TransportError;

/// Verifies that the `rustls` `aws-lc-rs` provider places `X25519MLKEM768` first.
///
/// Note: Verified against `rustls 0.23.49` — `X25519MLKEM768` remains first even under
/// `feature = "fips"` because `post_quantum_first: true` follows SP 800-56C rev 2.
pub fn verify_pq_tls_provider_priority() -> bool {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .first()
        .map(|g| g.name() == NamedGroup::X25519MLKEM768)
        .unwrap_or(false)
}

/// Parses a DER-encoded X.509 peer leaf certificate and returns `(subject_cn, spki_sha384_hex)`.
///
/// Rejects malformed DER, trailing garbage, missing/empty/multiple-control-char Subject CNs, and
/// empty SPKIs. The returned hash is SHA-384 over the certificate's `SubjectPublicKeyInfo` DER
/// (`tbs_certificate.subject_pki.raw`), never over the outer certificate bytes.
pub fn parse_peer_cert_cn_and_spki(der: &[u8]) -> Result<(String, String), TransportError> {
    if der.is_empty() || der.len() > 64 * 1024 {
        return Err(TransportError::Tls(
            "peer certificate DER length out of bounds".into(),
        ));
    }
    let (rem, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| TransportError::Tls(format!("invalid X.509 peer certificate: {e}")))?;
    if !rem.is_empty() {
        return Err(TransportError::Tls(
            "trailing bytes after X.509 peer certificate".into(),
        ));
    }

    let mut cn_iter = cert.subject().iter_common_name();
    let cn_attr = cn_iter
        .next()
        .ok_or_else(|| TransportError::Tls("peer certificate missing Subject CN".into()))?;
    if cn_iter.next().is_some() {
        return Err(TransportError::Tls(
            "peer certificate contains ambiguous multiple Subject CN values".into(),
        ));
    }
    let cn = cn_attr
        .as_str()
        .map_err(|e| TransportError::Tls(format!("peer certificate Subject CN not UTF-8: {e}")))?
        .trim()
        .to_string();
    if cn.is_empty()
        || cn.len() > 253
        || cn.chars().any(|c| {
            let code = c as u32;
            code < 0x20
                || code == 0x7f
                || (0x80..=0x9f).contains(&code)
                || matches!(
                    c,
                    ',' | '='
                        | '\u{061c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Err(TransportError::Tls(
            "peer certificate Subject CN is empty, too long, or contains disallowed delimiter/control/bidi characters".into(),
        ));
    }

    let spki_raw = cert.tbs_certificate.subject_pki.raw;
    if spki_raw.is_empty() {
        return Err(TransportError::Tls(
            "peer certificate has empty SubjectPublicKeyInfo".into(),
        ));
    }
    let spki_sha384 = kms_core::spki_sha384_hex(spki_raw);
    Ok((cn, spki_sha384))
}

/// Builds a TLS 1.3-only mutual-TLS `ServerConfig` preferring PQ hybrid key exchange.
///
/// When `cnsa2_strict` is true, restricts key exchange exclusively to `SECP384R1MLKEM1024`
/// (NIST Category 5) and restricts TLS 1.3 cipher suites exclusively to
/// `TLS13_AES_256_GCM_SHA384`.
pub fn build_pq_mtls_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca_roots: RootCertStore,
    cnsa2_strict: bool,
) -> Result<Arc<ServerConfig>, TransportError> {
    let mut provider: CryptoProvider = rustls::crypto::aws_lc_rs::default_provider();
    if cnsa2_strict {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
        provider.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    }

    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_ca_roots),
        Arc::new(provider.clone()),
    )
    .build()
    .map_err(|e| TransportError::Tls(format!("client verifier error: {e}")))?;

    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("TLS 1.3 config error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, server_key)
        .map_err(|e| TransportError::Tls(format!("server cert error: {e}")))?;

    Ok(Arc::new(config))
}

const MAX_PEM_FILE_BYTES: usize = 256 * 1024;

fn read_pem(reader: impl Read, label: &str) -> Result<SecretBuffer, TransportError> {
    SecretBuffer::read_from(reader, MAX_PEM_FILE_BYTES).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            TransportError::Tls(format!("{label} exceeds {MAX_PEM_FILE_BYTES} byte cap"))
        } else {
            TransportError::Tls(format!("read {label} failed: {error}"))
        }
    })
}

/// Loads the TLS certificate chain, private key and client roots from verified file handles.
/// Each file is read to EOF under a streaming size cap before parsing or provider work.
pub fn load_pq_mtls_config_from_pem_files(
    server_cert_pem: &std::path::Path,
    server_key_pem: &std::path::Path,
    client_ca_pem: &std::path::Path,
    cnsa2_strict: bool,
) -> Result<Arc<ServerConfig>, TransportError> {
    use rustls_pki_types::pem::PemObject;

    let cert_file = kms_os::open_verified_readonly_config_file(server_cert_pem)
        .map_err(|e| TransportError::Tls(format!("insecure server cert PEM permissions: {e}")))?;
    let cert_pem = read_pem(cert_file, "server cert PEM")?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_ref())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(format!("parse server cert PEM failed: {e}")))?;
    if certs.is_empty() {
        return Err(TransportError::Tls(
            "server cert PEM contains no certs".into(),
        ));
    }

    let ca_file = kms_os::open_verified_readonly_config_file(client_ca_pem)
        .map_err(|e| TransportError::Tls(format!("insecure client CA PEM permissions: {e}")))?;
    let ca_pem = read_pem(ca_file, "client CA PEM")?;
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_ref())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(format!("parse client CA PEM failed: {e}")))?;
    if ca_certs.is_empty() {
        return Err(TransportError::Tls(
            "client CA PEM contains no certs".into(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots
            .add(ca)
            .map_err(|e| TransportError::Tls(format!("invalid client CA cert: {e}")))?;
    }

    let key_file = kms_os::open_verified_private_file(server_key_pem)
        .map_err(|e| TransportError::Tls(format!("insecure server key permissions: {e}")))?;
    let key_pem = read_pem(key_file, "server key PEM")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_ref())
        .map_err(|e| TransportError::Tls(format!("parse server key PEM failed: {e}")))?;
    drop(key_pem);

    build_pq_mtls_server_config(certs, key, roots, cnsa2_strict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn pem_stream_rejects_a_file_that_grows_past_the_cap() -> std::io::Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let reader = file.reopen()?;
        assert_eq!(reader.metadata()?.len(), 0);
        let mut writer = std::fs::OpenOptions::new().append(true).open(file.path())?;
        writer.write_all(&vec![b'\n'; MAX_PEM_FILE_BYTES])?;
        assert_eq!(
            read_pem(file.reopen()?, "server key PEM")
                .map_err(io::Error::other)?
                .as_ref()
                .len(),
            MAX_PEM_FILE_BYTES
        );
        writer.write_all(b"\n")?;
        assert!(matches!(
            read_pem(reader, "server key PEM"),
            Err(TransportError::Tls(message)) if message == "server key PEM exceeds 262144 byte cap"
        ));
        Ok(())
    }
}
