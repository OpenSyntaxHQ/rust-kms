use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use rustls::client::Resumption;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use uuid::Uuid;
use zeroize::Zeroizing;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
// The raw lease inventory can exceed the SDK response cap near capacity.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PEM_BYTES: u64 = 256 * 1024;
const MAX_EXTRA_CLIENTS: usize = 250;

#[derive(Clone, Debug)]
pub enum Endpoint {
    #[cfg(windows)]
    Pipe { path: String, sid: String },
    #[cfg(unix)]
    Unix { path: std::path::PathBuf, uid: u32 },
    Mtls {
        address: SocketAddr,
        config: Arc<ClientConfig>,
    },
}

impl Endpoint {
    pub fn ipc(path: &str, sid: &str) -> Result<Self, Error> {
        #[cfg(windows)]
        {
            use kms_os::windows_ipc::{canonical_sid, validate_pipe_name};

            validate_pipe_name(path)?;
            Ok(Self::Pipe {
                path: path.to_owned(),
                sid: canonical_sid(sid)?,
            })
        }
        #[cfg(unix)]
        {
            let uid = if sid.is_empty() {
                kms_os::effective_uid()
            } else {
                sid.parse()?
            };
            Ok(Self::Unix {
                path: path.into(),
                uid,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, sid);
            Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported benchmark IPC").into())
        }
    }

    pub fn mtls(address: &str, dir: &Path) -> Result<Self, Error> {
        Self::mtls_with_identity(address, dir, "client")
    }

    pub fn mtls_for(address: &str, dir: &Path, index: usize) -> Result<Self, Error> {
        if index >= MAX_EXTRA_CLIENTS {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS client index").into(),
            );
        }
        Self::mtls_with_identity(address, dir, &format!("client-{index:03}"))
    }

    fn mtls_with_identity(address: &str, dir: &Path, stem: &str) -> Result<Self, Error> {
        let address: SocketAddr = address.parse()?;
        if !address.ip().is_loopback() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "mTLS requires loopback").into(),
            );
        }
        let mut roots = RootCertStore::empty();
        roots.add(read_certificate(&dir.join("ca.pem"))?)?;
        let cert = read_certificate(&dir.join(format!("{stem}.pem")))?;
        let key_file = kms_os::open_verified_private_file(&dir.join(format!("{stem}.key")))?;
        let key_pem = read_pem(key_file)?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem)?;

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        if !kms_transport::verify_pq_tls_provider_priority() {
            return Err(
                io::Error::other("AWS-LC TLS provider does not prefer X25519MLKEM768").into(),
            );
        }
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key)?;
        // Each newly opened connection must complete a full authenticated handshake.
        config.resumption = Resumption::disabled();
        Ok(Self::Mtls {
            address,
            config: Arc::new(config),
        })
    }

    pub async fn connect(&self) -> Result<Connection, Error> {
        timeout(CONNECT_TIMEOUT, self.open())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "benchmark connect timed out"))?
    }

    async fn open(&self) -> Result<Connection, Error> {
        match self {
            #[cfg(windows)]
            Self::Pipe { path, sid } => connect_pipe(path, sid).await,
            #[cfg(unix)]
            Self::Unix { path, uid } => {
                kms_os::verify_unix_socket_endpoint(path, Some(*uid))?;
                let stream = tokio::net::UnixStream::connect(path).await?;
                if stream.peer_cred()?.uid() != *uid {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Unix socket peer differs from the configured server UID",
                    )
                    .into());
                }
                Connection::new(stream).await
            }
            Self::Mtls { address, config } => {
                let stream = TcpStream::connect(address).await?;
                let tls = TlsConnector::from(Arc::clone(config))
                    .connect(ServerName::try_from("localhost")?, stream)
                    .await?;
                let group = tls.get_ref().1.negotiated_key_exchange_group();
                if group.map(|group| group.name()) != Some(NamedGroup::X25519MLKEM768) {
                    return Err(io::Error::other("mTLS did not negotiate X25519MLKEM768").into());
                }
                Connection::new(tls).await
            }
        }
    }
}

#[cfg(windows)]
async fn connect_pipe(path: &str, sid: &str) -> Result<Connection, Error> {
    use kms_os::windows_ipc::{PIPE_CLIENT_HELLO, PIPE_SERVER_ACK, open_verified_pipe_client};
    use std::os::windows::io::IntoRawHandle;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    let mut backoff = Duration::from_millis(1);
    let file = loop {
        match open_verified_pipe_client(path, sid) {
            Ok(file) => break file,
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_millis(25));
            }
            Err(error) => return Err(error.into()),
        }
    };
    // SAFETY: The checked File owns a live overlapped client handle. Tokio takes
    // ownership of that same handle and closes it on drop, including on error.
    let mut pipe = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }?;
    pipe.write_all(PIPE_CLIENT_HELLO).await?;
    let mut ack = [0; PIPE_SERVER_ACK.len()];
    pipe.read_exact(&mut ack).await?;
    if ack != *PIPE_SERVER_ACK {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "invalid pipe acknowledgement").into(),
        );
    }
    Connection::new(pipe).await
}

#[derive(Debug)]
pub struct Connection {
    sender: SendRequest<Full<Bytes>>,
    driver: JoinHandle<()>,
}

impl Connection {
    async fn new(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Result<Self, Error> {
        let (sender, connection) = http1::handshake(TokioIo::new(io)).await?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self { sender, driver })
    }

    pub async fn request(
        &mut self,
        method: Method,
        path: &str,
        body: Bytes,
        token: Option<&str>,
    ) -> Result<(StatusCode, Bytes), Error> {
        let (status, body, _) = self.request_outcome(method, path, body, token).await?;
        Ok((status, body))
    }

    pub async fn request_outcome(
        &mut self,
        method: Method,
        path: &str,
        body: Bytes,
        token: Option<&str>,
    ) -> Result<(StatusCode, Bytes, bool), Error> {
        let trace = Uuid::new_v4().to_string();
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("x-kms-trace-id", trace.as_str());
        if let Some(token) = token {
            let mut value = HeaderValue::from_str(token)?;
            value.set_sensitive(true);
            request = request.header("x-kms-lease-token", value);
        }
        let request = request.body(Full::new(body))?;
        let result = timeout(REQUEST_TIMEOUT, async {
            self.sender.ready().await?;
            let response = self.sender.send_request(request).await?;
            let status = response.status();
            let headers = response.headers();
            let unadmitted = status == StatusCode::TOO_MANY_REQUESTS
                && headers
                    .get("x-kms-trace-id")
                    .is_some_and(|id| id == trace.as_str())
                && headers
                    .get("x-kms-mutation-state")
                    .is_some_and(|value| value == "not_applied")
                && headers
                    .get("x-kms-credential-state")
                    .is_some_and(|value| value == "unused")
                && headers
                    .get("x-kms-audit-state")
                    .is_some_and(|value| value == "not_recorded");
            let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await?
                .to_bytes();
            Ok((status, body, unadmitted))
        })
        .await;
        match result {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(error)) => {
                self.driver.abort();
                Err(error)
            }
            Err(_) => {
                self.driver.abort();
                Err(io::Error::new(io::ErrorKind::TimedOut, "benchmark request timed out").into())
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

fn read_pem(file: std::fs::File) -> Result<Zeroizing<Vec<u8>>, Error> {
    let len = file.metadata()?.len();
    if len > MAX_PEM_BYTES {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "TLS PEM exceeds size limit").into(),
        );
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(len as usize + 1));
    file.take(len + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS PEM size changed during read",
        )
        .into());
    }
    Ok(bytes)
}

fn read_certificate(path: &Path) -> Result<CertificateDer<'static>, Error> {
    let file = kms_os::open_verified_readonly_config_file(path)?;
    Ok(CertificateDer::from_pem_slice(&read_pem(file)?)?)
}

pub fn generate_certs(dir: &Path, extra_clients: usize) -> Result<String, Error> {
    if extra_clients > MAX_EXTRA_CLIENTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many TLS client identities",
        )
        .into());
    }
    kms_os::offline::private_dir(dir)?;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "rust-kms-bench-ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.self_signed(&ca_key)?;
    write_pem(&dir.join("ca.pem"), "CERTIFICATE", ca.der())?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    write_identity(
        dir,
        "server",
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &issuer,
    )?;
    let base = write_identity(
        dir,
        "client",
        "bench-client.localhost",
        ExtendedKeyUsagePurpose::ClientAuth,
        &issuer,
    )?;
    let (_, base_pin) = kms_transport::parse_peer_cert_cn_and_spki(base.der())?;

    if extra_clients != 0 {
        let mut pins = Vec::with_capacity(extra_clients * 97);
        for index in 0..extra_clients {
            let stem = format!("client-{index:03}");
            let cert = write_identity(
                dir,
                &stem,
                &format!("bench-{stem}.localhost"),
                ExtendedKeyUsagePurpose::ClientAuth,
                &issuer,
            )?;
            let (_, pin) = kms_transport::parse_peer_cert_cn_and_spki(cert.der())?;
            writeln!(pins, "{pin}")?;
        }
        kms_os::offline::create_private(&dir.join("lease-pins.txt"), &pins)?;
    }
    Ok(base_pin)
}

fn write_identity(
    dir: &Path,
    stem: &str,
    name: &str,
    purpose: ExtendedKeyUsagePurpose,
    issuer: &Issuer<'_, &KeyPair>,
) -> Result<Certificate, Error> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let mut params = CertificateParams::new(vec![name.to_owned()])?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![purpose];
    let cert = params.signed_by(&key, issuer)?;
    write_pem(&dir.join(format!("{stem}.pem")), "CERTIFICATE", cert.der())?;
    write_pem(
        &dir.join(format!("{stem}.key")),
        "PRIVATE KEY",
        key.serialized_der(),
    )?;
    Ok(cert)
}

fn write_pem(path: &Path, label: &str, der: &[u8]) -> Result<(), Error> {
    let encoded = Zeroizing::new(STANDARD.encode(der));
    let mut pem = Zeroizing::new(Vec::with_capacity(
        encoded.len() + encoded.len().div_ceil(64) + 64,
    ));
    writeln!(pem, "-----BEGIN {label}-----")?;
    for line in encoded.as_bytes().chunks(64) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    writeln!(pem, "-----END {label}-----")?;
    kms_os::offline::create_private(path, &pem)?;
    Ok(())
}
