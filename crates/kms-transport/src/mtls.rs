use std::sync::Arc;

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

/// Loads server cert chain, private key, and client CA roots from PEM files on disk using
/// fd-based `O_NOFOLLOW` + `fstat` verification (zero path-TOCTOU) and constructs a TLS 1.3-only
/// PQ mutual-TLS [`ServerConfig`].
const MAX_PEM_FILE_BYTES: u64 = 256 * 1024;

fn read_verified_pem_file(
    path: &std::path::Path,
    label: &str,
) -> Result<std::fs::File, TransportError> {
    let f = kms_os::open_verified_readonly_config_file(path)
        .map_err(|e| TransportError::Tls(format!("insecure {label} permissions: {e}")))?;
    let len = f
        .metadata()
        .map_err(|e| TransportError::Tls(format!("stat {label} failed: {e}")))?
        .len();
    if len > MAX_PEM_FILE_BYTES {
        return Err(TransportError::Tls(format!(
            "{label} exceeds {MAX_PEM_FILE_BYTES} byte cap"
        )));
    }
    Ok(f)
}

pub fn load_pq_mtls_config_from_pem_files(
    server_cert_pem: &std::path::Path,
    server_key_pem: &std::path::Path,
    client_ca_pem: &std::path::Path,
    cnsa2_strict: bool,
) -> Result<Arc<ServerConfig>, TransportError> {
    use rustls_pki_types::pem::PemObject;
    use std::io::BufReader;

    let cert_file = read_verified_pem_file(server_cert_pem, "server cert PEM")?;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut BufReader::new(cert_file))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TransportError::Tls(format!("parse server cert PEM failed: {e}")))?;
    if certs.is_empty() {
        return Err(TransportError::Tls(
            "server cert PEM contains no certs".into(),
        ));
    }

    let key_file = kms_os::open_verified_private_file(server_key_pem)
        .map_err(|e| TransportError::Tls(format!("insecure server key permissions: {e}")))?;
    let key = PrivateKeyDer::from_pem_reader(&mut BufReader::new(key_file))
        .map_err(|e| TransportError::Tls(format!("parse server key PEM failed: {e}")))?;

    let ca_file = read_verified_pem_file(client_ca_pem, "client CA PEM")?;
    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut BufReader::new(ca_file))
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

    build_pq_mtls_server_config(certs, key, roots, cnsa2_strict)
}
