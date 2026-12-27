//! Local IPC (Unix Domain Sockets / Windows Named Pipes) and optional PQ mTLS transport.

pub mod ipc;
pub mod mtls;
pub mod router;

use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

pub use ipc::{MAX_BODY_BYTES, PeerIdentity, TransportError};
#[cfg(unix)]
pub use ipc::{
    bind_unix_socket, bind_unix_socket_guarded, extract_unix_peer, verify_inherited_unix_listener,
};
#[cfg(target_os = "windows")]
pub use ipc::{create_windows_named_pipe, windows_pipe_sddl};
pub use mtls::{
    build_pq_mtls_server_config, load_pq_mtls_config_from_pem_files, parse_peer_cert_cn_and_spki,
    verify_pq_tls_provider_priority,
};
pub use router::{
    AppState, AuthBindings, BackupRuntimeConfig, DecryptReq, EncryptReq, KeyStateReq,
    LifecycleController, LoginReq, ReEncryptReq, SignReq, UnsealReq, UnsealedServices,
    build_router, sanitize_scope, sanitize_trace_id,
};

const MAX_CONCURRENT_CONNS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Supervision channel for a bound listener and its connections.
#[derive(Debug, Clone)]
pub struct ListenerControl {
    stop: tokio::sync::watch::Receiver<bool>,
    failures: tokio::sync::mpsc::UnboundedSender<(&'static str, String)>,
}

impl ListenerControl {
    pub fn new(
        stop: tokio::sync::watch::Receiver<bool>,
        failures: tokio::sync::mpsc::UnboundedSender<(&'static str, String)>,
    ) -> Self {
        Self { stop, failures }
    }

    async fn finish(
        &self,
        label: &'static str,
        result: Result<(), TransportError>,
        connections: Connections,
    ) -> Result<(), TransportError> {
        if let Err(error) = &result {
            let _ = self.failures.send((label, error.to_string()));
        }
        let drained = connections.drain().await;
        if let Err(error) = &drained {
            let _ = self.failures.send((label, error.to_string()));
        }
        result.and(drained)
    }
}

async fn stopping(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

struct Connections {
    tasks: tokio::task::JoinSet<()>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Connections {
    fn new() -> Self {
        Self {
            tasks: tokio::task::JoinSet::new(),
            stop: tokio::sync::watch::channel(false).0,
        }
    }

    fn result(result: Option<Result<(), tokio::task::JoinError>>) -> Result<(), TransportError> {
        match result {
            Some(Err(error)) if !error.is_cancelled() => {
                Err(std::io::Error::other("connection worker stopped unexpectedly").into())
            }
            _ => Ok(()),
        }
    }

    async fn drain(mut self) -> Result<(), TransportError> {
        self.stop.send_replace(true);
        let mut result = Ok(());
        let deadline = tokio::time::sleep(CONNECTION_DRAIN_TIMEOUT);
        tokio::pin!(deadline);
        while !self.tasks.is_empty() {
            tokio::select! {
                joined = self.tasks.join_next() => result = result.and(Self::result(joined)),
                _ = &mut deadline => {
                    tracing::warn!("connection drain deadline exceeded; closing remaining sockets");
                    self.tasks.abort_all();
                    while !self.tasks.is_empty() {
                        result = result.and(Self::result(self.tasks.join_next().await));
                    }
                }
            }
        }
        result
    }

    #[cfg(unix)]
    fn ipc<I>(&mut self, stream: I, app: axum::Router, permit: tokio::sync::OwnedSemaphorePermit)
    where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let stop = self.stop.subscribe();
        self.tasks.spawn(async move {
            let _permit = permit;
            serve_ipc_connection(stream, app, stop).await;
        });
    }
}

async fn serve_ipc_connection<I>(
    stream: I,
    app: axum::Router,
    mut stop: tokio::sync::watch::Receiver<bool>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .keep_alive(true);
    let conn = builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
    tokio::pin!(conn);
    tokio::select! {
        biased;
        _ = stopping(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
        _ = &mut conn => {}
    }
}

/// Serves the KMS router over a Unix Domain Socket injecting `PeerIdentity::Unix` on every req.
#[cfg(unix)]
pub async fn serve_unix(
    listener: tokio::net::UnixListener,
    app: axum::Router,
    allow_root_cli: bool,
    mut control: ListenerControl,
) -> Result<(), TransportError> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut connections = Connections::new();
    let result = async {
        loop {
            let (stream, _) = tokio::select! {
                biased;
                _ = stopping(&mut control.stop) => break Ok(()),
                joined = connections.tasks.join_next(), if !connections.tasks.is_empty() => {
                    Connections::result(joined)?;
                    continue;
                }
                accepted = listener.accept() => accepted?,
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                tracing::warn!("IPC connection cap reached; dropping connection");
                continue;
            };
            let peer = match extract_unix_peer(&stream, allow_root_cli) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "rejected IPC caller");
                    continue;
                }
            };
            let app_with_peer = app.clone().layer(axum::Extension(peer));
            connections.ipc(stream, app_with_peer, permit);
        }
    }
    .await;
    drop(listener);
    control.finish("local IPC", result, connections).await
}

/// Serves the KMS router over an optional TLS 1.3-only PQ mutual-TLS TCP listener.
pub async fn serve_mtls(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    app: axum::Router,
    mut control: ListenerControl,
) -> Result<(), TransportError> {
    let acceptor = TlsAcceptor::from(tls_config);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut connections = Connections::new();
    let result = async {
      loop {
        let (tcp, addr) = tokio::select! {
            biased;
            _ = stopping(&mut control.stop) => break Ok(()),
            joined = connections.tasks.join_next(), if !connections.tasks.is_empty() => {
                Connections::result(joined)?;
                continue;
            }
            accepted = listener.accept() => accepted?,
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            tracing::warn!(remote = %addr, "mTLS connection cap reached; dropping connection");
            continue;
        };
        let acceptor = acceptor.clone();
        let app_clone = app.clone();
        let mut stop = connections.stop.subscribe();
        connections.tasks.spawn(async move {
            let _permit = permit;
            let handshake = tokio::select! {
                biased;
                _ = stopping(&mut stop) => return,
                result = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)) => result,
            };
            let tls_stream = match handshake {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::warn!(remote = %addr, error = %e, "rejected PQ mTLS handshake");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(remote = %addr, "PQ mTLS handshake timed out");
                        return;
                    }
                };
            let leaf_der = match tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
            {
                Some(cert) => cert.as_ref(),
                None => {
                    tracing::warn!(remote = %addr, "rejecting mTLS connection without peer certificate");
                    return;
                }
            };
            let (subject_cn, spki_sha384) = match parse_peer_cert_cn_and_spki(leaf_der) {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(remote = %addr, error = %e, "rejecting invalid mTLS peer certificate");
                    return;
                }
            };
            let peer = PeerIdentity::MtlsCert {
                subject_cn,
                spki_sha384,
            };
            let io = TokioIo::new(tls_stream);
            let service = TowerToHyperService::new(app_clone.layer(axum::Extension(peer)));
            let mut builder = ConnBuilder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(5))
                .keep_alive(true);
            builder
                .http2()
                .timer(hyper_util::rt::TokioTimer::new())
                .keep_alive_interval(Some(std::time::Duration::from_secs(15)))
                .keep_alive_timeout(std::time::Duration::from_secs(10));
            let conn = builder.serve_connection(io, service);
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => {}
                _ = stopping(&mut stop) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
      }
    }.await;
    drop(listener);
    control.finish("mTLS", result, connections).await
}

/// Serves the KMS router over a rotating Windows Named Pipe accept loop.
#[cfg(target_os = "windows")]
pub async fn serve_windows(
    mut server: tokio::net::windows::named_pipe::NamedPipeServer,
    pipe_name: String,
    sddl: String,
    app: axum::Router,
    mut control: ListenerControl,
) -> Result<(), TransportError> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut connections = Connections::new();
    let result = async {
        loop {
            tokio::select! {
                biased;
                _ = stopping(&mut control.stop) => break Ok(()),
                joined = connections.tasks.join_next(), if !connections.tasks.is_empty() => {
                    Connections::result(joined)?;
                    continue;
                }
                accepted = server.connect() => accepted?,
            }
            let next = create_windows_named_pipe(&pipe_name, &sddl, false)?;
            let mut connected = std::mem::replace(&mut server, next);
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                tracing::warn!("Windows pipe connection cap reached; dropping connection");
                continue;
            };
            let mut stop = connections.stop.subscribe();
            let app = app.clone();
            connections.tasks.spawn(async move {
                let _permit = permit;
                let handshake = tokio::select! {
                    biased;
                    _ = stopping(&mut stop) => return,
                    result = tokio::time::timeout(HANDSHAKE_TIMEOUT, ipc::authenticate_windows_pipe(&mut connected)) => result,
                };
                let peer = match handshake {
                    Ok(Ok(peer)) => peer,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "rejected Windows pipe handshake");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("Windows pipe handshake timed out");
                        return;
                    }
                };
                serve_ipc_connection(connected, app.layer(axum::Extension(peer)), stop).await;
            });
        }
    }
    .await;
    drop(server);
    control.finish("local IPC", result, connections).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use http::StatusCode;
    use http_body_util::{BodyExt, Full};
    use kms_audit::AuditWriter;
    use kms_auth::LeaseManager;
    use kms_core::AlgId;
    use kms_core::{derive_mek_subkeys, random_locked};
    use kms_keys::KeyManager;
    use kms_keys::KeyUsage;
    use kms_policy::{PolicyDoc, PqcPreset};
    use kms_store::KmsStore;
    use std::sync::RwLock;
    use uuid::Uuid;

    #[cfg(unix)]
    type TestFixture = (
        tempfile::TempDir,
        AppState,
        Arc<KeyManager>,
        Arc<LeaseManager>,
    );

    #[cfg(unix)]
    fn make_fixture(
        policy_toml: &str,
        preset: PqcPreset,
    ) -> Result<TestFixture, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let db_path = dir.path().join("state.redb");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let store = Arc::new(KmsStore::create(
            &db_path,
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?);
        let svc = fixture_services(dir.path(), store, policy_toml, preset)?;
        let keys = svc.keys.clone();
        let leases = svc.leases.clone();
        Ok((dir, AppState::new_unsealed(svc), keys, leases))
    }

    fn fixture_services(
        dir: &std::path::Path,
        store: Arc<KmsStore>,
        policy_toml: &str,
        preset: PqcPreset,
    ) -> Result<UnsealedServices, Box<dyn std::error::Error>> {
        let keys = Arc::new(KeyManager::new(store.clone(), preset));
        let leases = Arc::new(LeaseManager::load(store.clone())?);
        let audit = AuditWriter::open(dir.join("audit"), store.instance_uuid(), 1024 * 1024)?;

        let bindings = AuthBindings::default();
        #[cfg(unix)]
        let bindings = {
            let mut bindings = bindings;
            // SAFETY: `geteuid()` cannot fail.
            let my_uid = unsafe { libc::geteuid() };
            bindings.unix_uids.insert(my_uid, "svc:test-app".into());
            bindings
        };

        let policy = PolicyDoc::from_toml_str(policy_toml)?;
        Ok(UnsealedServices {
            store,
            keys,
            leases,
            audit,
            policies: Arc::new(RwLock::new(vec![policy])),
            auth_bindings: Arc::new(bindings),
        })
    }

    #[cfg(unix)]
    async fn call_router(
        app: &axum::Router,
        peer: PeerIdentity,
        method: &str,
        uri: &str,
        lease: Option<&str>,
        step_up: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> Result<(hyper::StatusCode, serde_json::Value), Box<dyn std::error::Error>> {
        use tower_service_call::oneshot_call;
        oneshot_call(app, peer, method, uri, lease, step_up, body).await
    }

    #[cfg(unix)]
    mod tower_service_call {
        use super::*;

        // Exercise real HTTP/1.1 framing over an in-memory duplex stream (zero extra tower dep).
        pub async fn oneshot_call(
            app: &axum::Router,
            peer: PeerIdentity,
            method: &str,
            uri: &str,
            lease: Option<&str>,
            step_up: Option<&str>,
            body: Option<serde_json::Value>,
        ) -> Result<(StatusCode, serde_json::Value), Box<dyn std::error::Error>> {
            let (status, _, body) =
                call_with_headers(app, peer, method, uri, lease, step_up, body).await?;
            Ok((status, body))
        }

        pub async fn call_with_headers(
            app: &axum::Router,
            peer: PeerIdentity,
            method: &str,
            uri: &str,
            lease: Option<&str>,
            step_up: Option<&str>,
            body: Option<serde_json::Value>,
        ) -> Result<(StatusCode, hyper::HeaderMap, serde_json::Value), Box<dyn std::error::Error>>
        {
            let (cli_io, srv_io) = tokio::io::duplex(MAX_BODY_BYTES + 64 * 1024);
            let svc = app.clone().layer(axum::Extension(peer));
            let srv_task = tokio::spawn(async move {
                let io = TokioIo::new(srv_io);
                let service = TowerToHyperService::new(svc);
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            });

            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(cli_io)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut builder = hyper::Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header("x-kms-trace-id", Uuid::new_v4().to_string());
            if let Some(t) = lease {
                builder = builder.header("x-kms-lease-token", t);
            }
            if let Some(s) = step_up {
                builder = builder.header("x-kms-stepup-token", s);
            }
            let raw = match body {
                Some(v) => bytes::Bytes::from(serde_json::to_vec(&v)?),
                None => bytes::Bytes::new(),
            };
            let req = builder.body(Full::new(raw))?;
            let resp = sender.send_request(req).await?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = resp.into_body().collect().await?.to_bytes();
            let json = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&bytes) }));
            srv_task.abort();
            let _ = srv_task.await;
            Ok((status, headers, json))
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mutation_audit_failure_distinguishes_intent_and_committed_state()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::router::operation::AuditFault;
        use tower_service_call::call_with_headers;

        let policy = r#"
policy_version = 1
name = "mutation-audit"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:SetPqcPreset"]
"#;
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        let peer = PeerIdentity::Unix {
            uid,
            gid: 0,
            pid: Some(1234),
        };
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
        let path = dir.path().join("state.redb");
        let store = Arc::new(KmsStore::create(&path, uuid, derive()?, "pq-hybrid")?);
        let svc = fixture_services(dir.path(), store.clone(), policy, PqcPreset::PqHybrid)?;
        let policies = svc.policies.clone();
        let keys = svc.keys.clone();
        let leases = svc.leases.clone();
        let app = build_router(AppState::new_unsealed(svc));
        let (_, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        let lease = login["lease_token"].as_str().ok_or("missing lease")?;
        let mut trace_ids = Vec::new();
        for (fault, effect, preset) in [
            (AuditFault::Intent, "not_applied", PqcPreset::PqHybrid),
            (AuditFault::Outcome, "applied", PqcPreset::PqStrict),
        ] {
            let fail_app = app.clone().layer(axum::Extension(fault));
            let (status, headers, _) = call_with_headers(
                &fail_app,
                peer.clone(),
                "PUT",
                "/v1/pqc-preset",
                Some(lease),
                None,
                Some(serde_json::json!({"pqc_preset":"pq-strict"})),
            )
            .await?;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(headers["x-kms-mutation-state"], effect);
            assert_eq!(headers["x-kms-audit-state"], "unconfirmed");
            assert_eq!(keys.pqc_preset(), preset);
            trace_ids.push(headers["x-kms-trace-id"].to_str()?.to_string());
        }
        policies.write().map_err(|_| "policy lock")?[0].rules[0]
            .conditions
            .step_up_mfa = true;
        let approval = leases.issue_step_up(
            "svc:test-app",
            "kms:SetPqcPreset",
            "*",
            &peer.canonical_binding_key(),
        )?;
        let (status, headers, _) = call_with_headers(
            &app.clone().layer(axum::Extension(AuditFault::Intent)),
            peer.clone(),
            "PUT",
            "/v1/pqc-preset",
            Some(lease),
            Some(&approval.token),
            Some(serde_json::json!({"pqc_preset":"pq-hybrid"})),
        )
        .await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(headers["x-kms-mutation-state"], "not_applied");
        assert_eq!(headers["x-kms-credential-state"], "consumed");
        assert!(
            leases
                .consume_step_up(
                    &approval.token,
                    "svc:test-app",
                    "kms:SetPqcPreset",
                    "*",
                    &peer.canonical_binding_key(),
                )
                .is_err()
        );
        drop(keys);
        drop(leases);
        drop(app);
        drop(store);
        let reopened = KmsStore::open(&path, derive()?)?;
        assert_eq!(
            reopened.get_meta(kms_store::META_PQC_PRESET)?.as_deref(),
            Some(b"pq-strict".as_slice())
        );
        for (trace_id, expected_attempt) in trace_ids.iter().zip([false, true]) {
            let evidence = kms_audit::verify::reconcile_trace(
                &dir.path().join("audit"),
                uuid,
                None,
                None,
                None,
                kms_audit::verify::TraceQuery {
                    trace_id,
                    principal: "svc:test-app",
                    peer: &peer.audit_label(),
                    action: "kms:SetPqcPreset",
                    resource: "pq-strict",
                },
            )?;
            assert_eq!(evidence.status, "inconclusive");
            assert_eq!(evidence.attempt_seq.is_some(), expected_attempt);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn admitted_policy_replacement_finishes_after_client_disconnect()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::router::operation::AuditPause;
        use tokio::io::AsyncWriteExt;
        use tokio::time::{Duration, timeout};

        let policy = r#"
policy_version = 1
name = "before-disconnect"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:PutPolicy"]
"#;
        let after = policy.replace("before-disconnect", "after-disconnect");
        let (dir, state, _, _) = make_fixture(policy, PqcPreset::PqHybrid)?;
        let uuid = state.instance_uuid;
        let state_check = state.clone();
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        let peer = PeerIdentity::Unix {
            uid,
            gid: 0,
            pid: Some(1234),
        };
        let app = build_router(state);
        let (_, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        let token = login["lease_token"].as_str().ok_or("no lease")?;
        let pause = Arc::new(AuditPause::default());
        let (mut client, server) = tokio::io::duplex(MAX_BODY_BYTES);
        let router = app
            .layer(axum::Extension(pause.clone()))
            .layer(axum::Extension(peer.clone()));
        let connection = tokio::spawn(async move {
            let _ = ConnBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
                .await;
        });
        let trace = Uuid::new_v4().to_string();
        let request = serde_json::to_string(&serde_json::json!({"policies_toml":[after]}))?;
        client.write_all(format!(
            "POST /v1/policy/apply HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Kms-Lease-Token: {token}\r\nX-Kms-Trace-Id: {trace}\r\nContent-Length: {}\r\n\r\n{request}",
            request.len(),
        ).as_bytes()).await?;
        timeout(Duration::from_secs(3), pause.reached.notified()).await?;
        drop(client);
        connection.abort();
        let _ = connection.await;
        pause.resume.notify_one();
        timeout(Duration::from_secs(3), pause.finished.notified()).await?;
        assert_eq!(
            state_check
                .maintain(|svc| svc.store.policies_managed())
                .await?
                .transpose()?,
            Some(true)
        );
        assert_eq!(
            state_check.policies.read().map_err(|_| "policy lock")?[0].name,
            "after-disconnect"
        );
        let evidence = kms_audit::verify::reconcile_trace(
            &dir.path().join("audit"),
            uuid,
            None,
            None,
            None,
            kms_audit::verify::TraceQuery {
                trace_id: &trace,
                principal: "svc:test-app",
                peer: &peer.audit_label(),
                action: "kms:PutPolicy",
                resource: "*",
            },
        )?;
        assert_eq!(evidence.status, "applied");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn seal_drains_owned_requests_and_maintenance() -> Result<(), Box<dyn std::error::Error>>
    {
        use crate::router::operation::{AuditFault, AuditPause};
        use tokio::time::timeout;

        let policy = r#"
policy_version = 1
name = "before-seal"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Seal", "kms:PutPolicy", "kms:Unseal"]
[[rules]]
effect = "allow"
resources = ["prod/app/data"]
actions = ["kms:Encrypt"]
"#;
        let (dir, state, keys, leases) = make_fixture(policy, PqcPreset::PqHybrid)?;
        keys.create_key("prod/app/data", AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        drop(keys);
        drop(leases);
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        let peer = PeerIdentity::Unix {
            uid,
            gid: 0,
            pid: None,
        };
        let app = build_router(state.clone());
        let (_, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        let token = login["lease_token"].as_str().ok_or("lease")?.to_owned();
        let pause = Arc::new(AuditPause::default());
        let mutation = {
            let app = app.clone().layer(axum::Extension(pause.clone()));
            let (peer, token) = (peer.clone(), token.clone());
            tokio::spawn(async move {
                let _ = call_router(
                    &app, peer, "POST", "/v1/policy/apply", Some(&token), None,
                    Some(serde_json::json!({"policies_toml":[policy.replace("before-seal", "drained")]})),
                ).await;
            })
        };
        timeout(Duration::from_secs(3), pause.reached.notified()).await?;
        mutation.abort();
        let _ = mutation.await;
        let crypto_pause = Arc::new(AuditPause {
            after_allow: true,
            ..AuditPause::default()
        });
        let encryption = {
            let app = app.clone().layer(axum::Extension(crypto_pause.clone()));
            let (peer, token) = (peer.clone(), token.clone());
            tokio::spawn(async move {
                let _ = call_router(
                    &app,
                    peer,
                    "POST",
                    "/v1/encrypt",
                    Some(&token),
                    None,
                    Some(serde_json::json!({"key_ref":"prod/app/data", "plaintext_b64":"aGk="})),
                )
                .await;
            })
        };
        timeout(Duration::from_secs(3), crypto_pause.reached.notified()).await?;
        encryption.abort();
        let _ = encryption.await;
        let (started, running) = tokio::sync::oneshot::channel();
        let (resume, paused) = tokio::sync::oneshot::channel();
        let maintenance = tokio::spawn({
            let state = state.clone();
            async move {
                state
                    .maintain(move |_| {
                        let _ = started.send(());
                        let _ = paused.blocking_recv();
                    })
                    .await
            }
        });
        timeout(Duration::from_secs(3), running).await??;
        let seal = {
            let app = app.clone().layer(axum::Extension(AuditFault::Outcome));
            let (peer, token) = (peer.clone(), token.clone());
            tokio::spawn(async move {
                tower_service_call::call_with_headers(
                    &app,
                    peer,
                    "POST",
                    "/v1/seal",
                    Some(&token),
                    None,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
            })
        };
        timeout(Duration::from_secs(3), async {
            loop {
                let (status, body) =
                    call_router(&app, peer.clone(), "GET", "/v1/health", None, None, None).await?;
                if body["lifecycle"] == "sealing" {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                    assert_eq!(body["sealed"], false);
                    break Ok::<_, Box<dyn std::error::Error>>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let (status, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/unseal",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) =
            call_router(&app, peer, "GET", "/v1/leases", Some(&token), None, None).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        pause.resume.notify_one();
        timeout(Duration::from_secs(3), pause.finished.notified()).await?;
        assert!(!seal.is_finished());
        assert!(resume.send(()).is_ok());
        maintenance.await??;
        assert!(!seal.is_finished());
        crypto_pause.resume.notify_one();
        timeout(Duration::from_secs(3), crypto_pause.finished.notified()).await?;
        let (status, headers, _) = timeout(Duration::from_secs(3), seal).await???;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(headers["x-kms-mutation-state"], "applied");
        assert_eq!(headers["x-kms-audit-state"], "unconfirmed");
        assert!(state.is_sealed());
        assert_eq!(
            state.policies.read().map_err(|_| "policy lock")?[0].name,
            "drained"
        );
        // The old writer has joined and released its directory lock after seal.
        drop(AuditWriter::open(
            dir.path().join("audit"),
            state.instance_uuid,
            1024 * 1024,
        )?);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn seal_flush_failure_still_closes_the_generation()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::router::operation::AuditFault;
        let policy = r#"
policy_version = 1
name = "seal"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Seal"]
"#;
        let (dir, state, _, _) = make_fixture(policy, PqcPreset::PqHybrid)?;
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        let peer = PeerIdentity::Unix {
            uid,
            gid: 0,
            pid: None,
        };
        let app = build_router(state.clone());
        let (_, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        let token = login["lease_token"].as_str().ok_or("lease")?;
        let (status, headers, _) = tower_service_call::call_with_headers(
            &app.clone().layer(axum::Extension(AuditFault::SealFlush)),
            peer.clone(),
            "POST",
            "/v1/seal",
            Some(token),
            None,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(headers["x-kms-mutation-state"], "partial");
        assert_eq!(headers["x-kms-audit-state"], "confirmed");
        assert!(state.is_sealed());
        let trace = headers["x-kms-trace-id"].to_str()?;
        let evidence = kms_audit::verify::reconcile_trace(
            &dir.path().join("audit"),
            state.instance_uuid,
            None,
            None,
            None,
            kms_audit::verify::TraceQuery {
                trace_id: trace,
                principal: "svc:test-app",
                peer: &peer.audit_label(),
                action: "kms:Seal",
                resource: "*",
            },
        )?;
        assert_eq!(evidence.status, "partial");
        Ok(())
    }

    #[cfg(unix)]
    fn private_socket_test_dir() -> std::io::Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;

        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_listeners_require_trusted_ancestry_and_verify_activated_path()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = private_socket_test_dir()?;
        let service_dir = temp.path().join("service");
        std::fs::create_dir(&service_dir)?;
        std::fs::set_permissions(&service_dir, std::fs::Permissions::from_mode(0o750))?;
        let socket = service_dir.join("kms.sock");
        let other_path = service_dir.join("other.sock");
        let symlink_dir = temp.path().join("symlink");
        symlink(&service_dir, &symlink_dir)?;
        assert!(bind_unix_socket_guarded(&symlink_dir.join("kms.sock")).is_err());
        assert!(bind_unix_socket_guarded(std::path::Path::new("kms.sock")).is_err());
        assert!(bind_unix_socket_guarded(&service_dir.join("../service/kms.sock")).is_err());
        assert!(bind_unix_socket_guarded(&temp.path().join("missing/kms.sock")).is_err());

        let (standalone, lock) = bind_unix_socket_guarded(&socket)?;
        kms_os::verify_unix_socket_endpoint(&socket, None)?;
        let symlink_socket = service_dir.join("symlink.sock");
        symlink(&socket, &symlink_socket)?;
        assert!(kms_os::verify_unix_socket_endpoint(&symlink_socket, None).is_err());
        let activated = standalone.into_std()?;
        verify_inherited_unix_listener(&activated, &socket)?;
        assert!(verify_inherited_unix_listener(&activated, &other_path).is_err());
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        assert!(verify_inherited_unix_listener(&activated, &socket).is_err());
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))?;

        for mode in [0o770, 0o1777] {
            std::fs::set_permissions(&service_dir, std::fs::Permissions::from_mode(mode))?;
            assert!(kms_os::verify_unix_socket_endpoint(&socket, None).is_err());
            assert!(bind_unix_socket_guarded(&other_path).is_err());
            assert!(verify_inherited_unix_listener(&activated, &socket).is_err());
        }
        std::fs::set_permissions(&service_dir, std::fs::Permissions::from_mode(0o750))?;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o770))?;
        assert!(kms_os::verify_unix_socket_endpoint(&socket, None).is_err());
        assert!(bind_unix_socket_guarded(&other_path).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o1777))?;
        let uid = kms_os::effective_uid();
        assert_eq!(
            kms_os::verify_unix_socket_endpoint(&socket, None).is_ok(),
            uid == 0
        );
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
        verify_inherited_unix_listener(&activated, &socket)?;
        if uid != 0 {
            assert!(kms_os::verify_unix_socket_endpoint(&socket, Some(0)).is_err());
        }
        drop(activated);
        drop(lock);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_listener_reports_unexpected_connection_worker_exit()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::AsyncWriteExt;

        let dir = private_socket_test_dir()?;
        let path = dir.path().join("kms.sock");
        let (listener, _lock) = bind_unix_socket_guarded(&path)?;
        async fn failed_connection() -> axum::http::StatusCode {
            std::panic::resume_unwind(Box::new("synthetic connection worker fault"))
        }
        let app = axum::Router::new().route("/", axum::routing::get(failed_connection));
        let (_stop, stop_rx) = tokio::sync::watch::channel(false);
        let (failure_tx, mut failures) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(serve_unix(
            listener,
            app,
            true,
            ListenerControl::new(stop_rx, failure_tx),
        ));
        let mut client = tokio::net::UnixStream::connect(&path).await?;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let (name, cause) = tokio::time::timeout(Duration::from_secs(3), failures.recv())
            .await?
            .ok_or("listener failure channel closed")?;
        assert_eq!(name, "local IPC");
        assert!(cause.contains("connection worker stopped"));
        assert!(server.await?.is_err());
        Ok(())
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_uses_a_prebound_pipe_and_reports_replacement_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let name = format!(r"\\.\pipe\rust-kms-test-{}", uuid::Uuid::new_v4());
        let sddl = windows_pipe_sddl(&[])?;
        let pipe = create_windows_named_pipe(&name, &sddl, true)?;
        assert!(create_windows_named_pipe(&name, &sddl, true).is_err());
        let sid = kms_os::windows_ipc::process_user_sid()?;
        let _client = kms_os::windows_ipc::open_verified_pipe_client(&name, &sid)?;
        let (_stop, stop_rx) = tokio::sync::watch::channel(false);
        let (failure_tx, mut failures) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(serve_windows(
            pipe,
            name,
            "invalid SDDL".into(),
            axum::Router::new(),
            ListenerControl::new(stop_rx, failure_tx),
        ));
        let (name, _) = tokio::time::timeout(Duration::from_secs(3), failures.recv())
            .await?
            .ok_or("listener failure channel closed")?;
        assert_eq!(name, "local IPC");
        assert!(server.await?.is_err());
        Ok(())
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_pipe_admits_only_after_handshake_and_drains_silent_client()
    -> Result<(), Box<dyn std::error::Error>> {
        use kms_os::windows_ipc::{
            PIPE_CLIENT_HELLO, PIPE_SERVER_ACK, open_verified_pipe_client, process_user_sid,
        };
        use std::os::windows::io::IntoRawHandle;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::NamedPipeClient;

        let name = format!(r"\\.\pipe\rust-kms-test-{}", uuid::Uuid::new_v4());
        let sddl = windows_pipe_sddl(&[])?;
        let pipe = create_windows_named_pipe(&name, &sddl, true)?;
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let (failure_tx, _failures) = tokio::sync::mpsc::unbounded_channel();
        let app =
            axum::Router::new().route(
                "/",
                axum::routing::get(
                    |axum::Extension(peer): axum::Extension<PeerIdentity>| async move {
                        peer.audit_label()
                    },
                ),
            );
        let sid = process_user_sid()?;
        let silent = open_verified_pipe_client(&name, &sid)?;
        let server = tokio::spawn(serve_windows(
            pipe,
            name.clone(),
            sddl,
            app,
            ListenerControl::new(stop_rx, failure_tx),
        ));
        let connect = || async {
            loop {
                match open_verified_pipe_client(&name, &sid) {
                    Ok(file) => return Ok::<_, std::io::Error>(file),
                    Err(error) if error.raw_os_error() == Some(231) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        };

        let file = tokio::time::timeout(Duration::from_secs(3), connect()).await??;
        // SAFETY: The verified File transfers an owned overlapped pipe client handle.
        let mut invalid = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }?;
        invalid
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut byte = [0];
        let rejected =
            tokio::time::timeout(Duration::from_secs(3), invalid.read(&mut byte)).await?;
        assert!(rejected.is_err() || matches!(rejected, Ok(0)));

        let file = tokio::time::timeout(Duration::from_secs(3), connect()).await??;
        // SAFETY: The verified File transfers an owned overlapped pipe client handle.
        let mut client = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }?;
        let response = tokio::time::timeout(Duration::from_secs(3), async {
            client.write_all(PIPE_CLIENT_HELLO).await?;
            let mut ack = [0; PIPE_SERVER_ACK.len()];
            client.read_exact(&mut ack).await?;
            assert_eq!(ack, *PIPE_SERVER_ACK);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, std::io::Error>(response)
        })
        .await??;
        let response = String::from_utf8(response)?;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains(&format!("win:sid={sid},pid={}", std::process::id())));
        stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(3), server).await???;
        drop(silent);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn records_current_archive_evidence_with_exact_global_step_up()
    -> Result<(), Box<dyn std::error::Error>> {
        use kms_core::{artifact_signing_digest, generate_signing_keypair, sha384, sign_message};
        use kms_store::{BackupOptions, RecoveryEvidence, RecoveryReceipt, RecoveryVerifier};

        let policy = r#"
policy_version = 1
name = "recovery-verifier"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:RecordBackupRecovery"]
[rules.conditions]
step_up_mfa = true
"#;
        let (dir, state, _, leases) = make_fixture(policy, PqcPreset::PqHybrid)?;
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        let peer = PeerIdentity::Unix {
            uid,
            gid: 0,
            pid: Some(21),
        };
        let archive_dir = dir.path().to_path_buf();
        let mut identities = state
            .maintain(move |svc| {
                let seal = archive_dir.join("sealed.mek");
                kms_os::offline::create_private(&seal, b"synthetic seal")?;
                kms_store::create_encrypted_backup_with_options(
                    &svc.store,
                    &archive_dir.join("state.redb"),
                    &seal,
                    &archive_dir.join("archive.rkmsbak"),
                    0,
                    "00".repeat(48),
                    BackupOptions::default(),
                )
            })
            .await?
            .ok_or("generation")??;
        let verifier = generate_signing_keypair(AlgId::MlDsa65)?;
        let app = build_router(state.with_recovery_verifier(Some(Arc::new(
            RecoveryVerifier::new(verifier.public_key.clone())?,
        ))));
        let (_, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        let lease = login["lease_token"].as_str().ok_or("lease")?;
        let body = |backup| -> Result<_, Box<dyn std::error::Error>> {
            let payload = RecoveryEvidence {
                receipt: RecoveryReceipt {
                    backup,
                    restore_id: Uuid::new_v4(),
                },
                verified_at_unix: kms_os::unix_now_secs(),
            }
            .encode()?;
            let sig = sign_message(&verifier, &artifact_signing_digest(&sha384(&payload)))?;
            Ok(
                serde_json::json!({ "payload_b64": B64.encode(payload), "signature_b64": B64.encode(sig) }),
            )
        };
        let action = "kms:RecordBackupRecovery";
        let binding = peer.canonical_binding_key();
        let valid = body(identities.identity.clone())?;
        let send = |token: Option<String>, payload: serde_json::Value| {
            let (app, peer) = (app.clone(), peer.clone());
            async move {
                tower_service_call::call_with_headers(
                    &app,
                    peer,
                    "POST",
                    "/v1/backup/evidence",
                    Some(lease),
                    token.as_deref(),
                    Some(payload),
                )
                .await
            }
        };
        assert_eq!(send(None, valid.clone()).await?.0, StatusCode::FORBIDDEN);
        let wrong = leases.issue_step_up("svc:test-app", "kms:Backup", "*", &binding)?;
        assert_eq!(
            send(Some(wrong.token.to_string()), valid.clone()).await?.0,
            StatusCode::FORBIDDEN
        );
        identities.identity.archive_sha384 = "23".repeat(48);
        let token = leases.issue_step_up("svc:test-app", action, "*", &binding)?;
        let (status, headers, _) =
            send(Some(token.token.to_string()), body(identities.identity)?).await?;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(headers["x-kms-credential-state"], "consumed");
        let token = leases.issue_step_up("svc:test-app", action, "*", &binding)?;
        let (status, headers, _) = send(Some(token.token.to_string()), valid.clone()).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-kms-mutation-state"], "applied");
        let duplicate = leases.issue_step_up("svc:test-app", action, "*", &binding)?;
        assert_eq!(
            send(Some(duplicate.token.to_string()), valid).await?.0,
            StatusCode::CONFLICT
        );
        let (_, health) = call_router(&app, peer, "GET", "/v1/health", None, None, None).await?;
        assert_eq!(health["backup"]["status"], "verified");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sealed_unseal_failure_keeps_service_unpublished()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Debug)]
        struct NoAuditWriter;
        impl LifecycleController for NoAuditWriter {
            fn prepare_unseal(
                &self,
                _: &UnsealReq,
                _: Arc<AuthBindings>,
                _: Arc<RwLock<Vec<PolicyDoc>>>,
            ) -> Result<(UnsealedServices, bool), String> {
                Err("synthetic audit writer unavailable".into())
            }

            fn backup_config(&self) -> Option<BackupRuntimeConfig> {
                None
            }
        }
        let policy = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "unseal-denial"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Unseal"]
"#,
        )?;
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        let mut bindings = AuthBindings::default();
        bindings.unix_uids.insert(uid, "svc:test-app".into());
        let peer = PeerIdentity::Unix {
            uid,
            gid: 0,
            pid: None,
        };
        let state = AppState::new_sealed_with_lifecycle(
            Uuid::new_v4(),
            Arc::new(bindings),
            Arc::new(RwLock::new(vec![policy])),
            Arc::new(NoAuditWriter),
            1,
        );
        let app = build_router(state.clone());
        let (status, headers, body) = tower_service_call::call_with_headers(
            &app,
            peer,
            "POST",
            "/v1/unseal",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(headers["x-kms-mutation-state"], "not_applied");
        assert_eq!(headers["x-kms-audit-state"], "not_recorded");
        assert!(headers.contains_key("x-kms-trace-id"));
        assert_eq!(body["message"], "unseal preparation failed");
        assert!(state.is_sealed());
        Ok(())
    }

    #[test]
    fn pq_key_exchange_is_first_preference() {
        assert!(verify_pq_tls_provider_priority());
    }

    #[test]
    fn sanitizers_reject_unsafe_inputs() {
        assert!(sanitize_trace_id("abc-123_XYZ:01.a").is_some());
        assert!(sanitize_trace_id("").is_none());
        assert!(sanitize_trace_id("bad\ntrace").is_none());
        assert!(sanitize_trace_id(&"a".repeat(129)).is_none());
        assert!(sanitize_scope("default").is_some());
        assert!(sanitize_scope("a\0b").is_none());
        assert!(sanitize_scope(&"s".repeat(65)).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn end_to_end_uds_peer_cred_login_and_crypto() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let sock = dir.path().join("kms.sock");
        let db_path = dir.path().join("state.redb");
        let audit_dir = dir.path().join("audit");

        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let store = Arc::new(KmsStore::create(
            &db_path,
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?);
        let keys = Arc::new(KeyManager::new(store.clone(), PqcPreset::PqHybrid));
        let key = keys.create_key(
            "prod/app/db-kek",
            AlgId::Aes256Gcm,
            KeyUsage::EncryptDecrypt,
        )?;
        let leases = Arc::new(LeaseManager::load(store.clone())?);
        let audit = AuditWriter::open(audit_dir, uuid, 1024 * 1024)?;

        let mut bindings = AuthBindings::default();
        // SAFETY: `geteuid()` cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        bindings.unix_uids.insert(my_uid, "svc:test-app".into());

        let policy = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "allow-test"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:GenerateDataKey", "kms:Decrypt"]
[rules.conditions]
transport = "ipc-only"
require_encryption_context_keys = ["tenant_id"]
[[rules]]
effect = "allow"
resources = ["prod/app/db-kek"]
actions = ["kms:GetUsage"]
"#,
        )?;

        let app = build_router(AppState::new_unsealed(UnsealedServices {
            store,
            keys: keys.clone(),
            leases,
            audit,
            policies: Arc::new(RwLock::new(vec![policy])),
            auth_bindings: Arc::new(bindings),
        }));

        let (listener, _sock_lock) = bind_unix_socket_guarded(&sock)?;
        // Live-socket unlink refusal check via companion flock!
        assert!(bind_unix_socket_guarded(&sock).is_err());

        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let (failures, _failure_rx) = tokio::sync::mpsc::unbounded_channel();
        let server_task = tokio::spawn(serve_unix(
            listener,
            app,
            true,
            ListenerControl::new(stop_rx, failures),
        ));

        let send_json =
            |method: &str, path: String, lease: Option<String>, payload: serde_json::Value| {
                let sock = sock.clone();
                let method = method.to_owned();
                async move {
                    let stream = tokio::net::UnixStream::connect(&sock).await?;
                    let io = TokioIo::new(stream);
                    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let mut builder = hyper::Request::builder()
                        .method(method.as_str())
                        .uri(path)
                        .header("host", "localhost")
                        .header("content-type", "application/json")
                        .header("x-kms-trace-id", Uuid::new_v4().to_string());
                    if let Some(tok) = lease {
                        builder = builder.header("x-kms-lease-token", tok);
                    }
                    let req = builder
                        .body(Full::new(bytes::Bytes::from(serde_json::to_vec(&payload)?)))?;
                    let resp = sender.send_request(req).await?;
                    let status = resp.status();
                    let body = resp.into_body().collect().await?.to_bytes();
                    let val: serde_json::Value = serde_json::from_slice(&body)?;
                    Ok::<_, Box<dyn std::error::Error>>((status, val))
                }
            };

        let (st, login) = send_json(
            "POST",
            "/v1/auth/ipc-login".into(),
            None,
            serde_json::json!({}),
        )
        .await?;
        assert_eq!(st, hyper::StatusCode::OK);
        let tok = login["lease_token"]
            .as_str()
            .ok_or("missing lease_token")?
            .to_string();

        let (st2, gdk) = send_json(
            "POST",
            "/v1/generate-data-key".into(),
            Some(tok.clone()),
            serde_json::json!({
                "key_ref": "prod/app/db-kek",
                "encryption_context": { "tenant_id": "acme" }
            }),
        )
        .await?;
        assert_eq!(st2, hyper::StatusCode::OK);
        let dek = gdk["plaintext_dek_b64"].as_str().ok_or("missing dek")?;
        let wrapped = gdk["wrapped_dek_b64"].as_str().ok_or("missing wrapped")?;
        assert_eq!(keys.flush_usage_deltas()?, 1);

        let (st3, dec) = send_json(
            "POST",
            "/v1/decrypt".into(),
            Some(tok.clone()),
            serde_json::json!({
                "envelope_b64": wrapped,
                "encryption_context": { "tenant_id": "acme" }
            }),
        )
        .await?;
        assert_eq!(st3, hyper::StatusCode::OK);
        assert_eq!(dec["plaintext_b64"].as_str(), Some(dek));
        assert_eq!(B64.decode(dek)?.len(), 32);

        for key_ref in [key.alias, key.key_uuid.to_string()] {
            let (status, response) = send_json(
                "GET",
                format!("/v1/keys/{key_ref}/usage"),
                Some(tok.clone()),
                serde_json::Value::Null,
            )
            .await?;
            assert_eq!(status, hyper::StatusCode::OK);
            let rows = response["usage"].as_array().ok_or("missing usage rows")?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["principal"], "svc:test-app");
            assert_eq!(rows[0]["version"], 1);
            assert_eq!(rows[0]["op_count"], 2);
        }
        assert_eq!(keys.flush_usage_deltas()?, 1);

        stop.send_replace(true);
        server_task.await??;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn collection_authorization_keys() -> Result<(), Box<dyn std::error::Error>> {
        check_collection("/v1/keys", "kms:ListKeys", "keys").await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn collection_authorization_kv() -> Result<(), Box<dyn std::error::Error>> {
        check_collection("/v1/kv", "kms:KvList", "secrets").await
    }

    #[cfg(unix)]
    async fn check_collection(
        uri: &str,
        action: &str,
        field: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use serde_json::json;
        let (dir, state, keys, leases) = make_fixture(
            r#"
policy_version = 1
name = "list"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:ListKeys", "kms:KvList", "kms:KvPut"]
"#,
            PqcPreset::PqHybrid,
        )?;
        let restrictions = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "restrictions"
principals = ["svc:test-app"]
[[rules]]
effect = "deny"
resources = ["prod/exact/db", "prod/private/*"]
actions = ["kms:ListKeys", "kms:KvList"]
[[rules]]
effect = "allow"
resources = ["prod/mfa/db"]
actions = ["kms:ListKeys", "kms:KvList"]
[rules.conditions]
step_up_mfa = true
"#,
        )?;
        let policies = state.policies.clone();
        let app = build_router(state);
        let peer = PeerIdentity::Unix {
            uid: 123,
            gid: 0,
            pid: None,
        };
        let binding = peer.canonical_binding_key();
        let lease = leases.issue_lease("svc:test-app", "list", &binding, None, false, false)?;
        let token = Some(lease.token.as_str());
        let paths = [
            "prod/exact/db",
            "prod/mfa/db",
            "prod/private/db",
            "prod/private2/db",
            "prod/public/db",
        ];
        for path in paths.into_iter().rev() {
            if field == "keys" {
                keys.create_key(path, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
            } else {
                for _ in 0..2 {
                    let (status, _) = call_router(
                        &app,
                        peer.clone(),
                        "POST",
                        &format!("/v1/kv/{path}"),
                        token,
                        None,
                        Some(json!("fixture")),
                    )
                    .await?;
                    assert_eq!(status, StatusCode::OK);
                }
            }
        }
        let list = |path| call_router(&app, peer.clone(), "GET", path, token, None, None);
        let check = |body: &serde_json::Value, expected: &[&str]| {
            if field == "keys" {
                let aliases: Vec<_> = body[field]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|key| &key["alias"])
                    .collect();
                assert!(body[field].is_array());
                assert_eq!(aliases, expected);
            } else {
                let rows: Vec<_> = expected
                    .iter()
                    .map(|path| json!({"path":path, "latest_version":2}))
                    .collect();
                assert_eq!(body[field], json!(rows));
            }
        };
        let (status, body) = list(uri).await?;
        assert_eq!(status, StatusCode::OK);
        check(&body, &paths);

        policies
            .write()
            .map_err(|_| "policy lock")?
            .push(restrictions);
        let approval = leases.issue_step_up("svc:test-app", action, "prod/mfa/db", &binding)?;
        for step_up in [None, Some(approval.token.as_str())] {
            let (status, body) =
                call_router(&app, peer.clone(), "GET", uri, token, step_up, None).await?;
            assert_eq!(status, StatusCode::OK);
            check(&body, &paths[3..]);
            policies.write().map_err(|_| "policy lock")?.reverse();
        }
        leases.consume_step_up(
            &approval.token,
            "svc:test-app",
            action,
            "prod/mfa/db",
            &binding,
        )?;
        if field == "keys" {
            let (status, body) = list("/v1/keys?search=exact").await?;
            assert_eq!(status, StatusCode::OK);
            check(&body, &[]);
            let (_, body) = list("/v1/keys?search=private").await?;
            check(&body, &["prod/private2/db"]);
        }
        {
            let mut docs = policies.write().map_err(|_| "policy lock")?;
            docs[1].rules[0].resources = vec!["prod/*".into()];
        }
        let (status, body) = list(uri).await?;
        assert_eq!(status, StatusCode::OK);
        check(&body, &[]);
        let trace = body["trace_id"].as_str().ok_or("missing trace")?;
        {
            let mut docs = policies.write().map_err(|_| "policy lock")?;
            docs.remove(1);
            docs[0].rules[0].resources = vec!["prod/public/db".into()];
        }
        let (status, body) = list(uri).await?;
        assert_eq!(status, StatusCode::OK);
        check(&body, &["prod/public/db"]);
        // A grant for the other list action cannot authorize this route.
        policies.write().map_err(|_| "policy lock")?[0].rules[0]
            .actions
            .retain(|a| a != action);
        let (status, body) = list(uri).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.get(field).is_none());

        let log = std::fs::read_to_string(dir.path().join("audit/audit-00000001.ndjson"))?;
        let events = log
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            events
                .iter()
                .filter(|e| e["trace_id"] == trace
                    && e["action"] == action
                    && e["resource"] == "*"
                    && e["outcome"] == "ALLOW")
                .count(),
            1
        );
        assert!(
            events
                .iter()
                .any(|e| e["action"] == action && e["resource"] == "*" && e["outcome"] == "DENY")
        );
        let wrong_peer = PeerIdentity::MtlsCert {
            subject_cn: "test".into(),
            spki_sha384: "aa".repeat(48),
        };
        let (status, _) = call_router(&app, wrong_peer, "GET", uri, token, None, None).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        leases.revoke_by_hash(&lease.record.token_hash)?;
        assert_eq!(list(uri).await?.0, StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "waits for the minimum real lease lifetime"]
    async fn collection_authorization_expired_lease() -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, state, _, leases) = make_fixture(
            r#"
policy_version = 1
name = "list"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:ListKeys", "kms:KvList"]
"#,
            PqcPreset::PqHybrid,
        )?;
        let app = build_router(state);
        let peer = PeerIdentity::Unix {
            uid: 123,
            gid: 0,
            pid: None,
        };
        let ttl = kms_auth::MIN_MACHINE_LEASE_TTL_SECS;
        let lease = leases.issue_lease(
            "svc:test-app",
            "list",
            &peer.canonical_binding_key(),
            Some(ttl),
            false,
            false,
        )?;
        let list = |uri| {
            call_router(
                &app,
                peer.clone(),
                "GET",
                uri,
                Some(&lease.token),
                None,
                None,
            )
        };
        for uri in ["/v1/keys", "/v1/kv"] {
            assert_eq!(list(uri).await?.0, StatusCode::OK);
        }
        tokio::time::sleep(std::time::Duration::from_secs(ttl + 1)).await;
        for uri in ["/v1/keys", "/v1/kv"] {
            assert_eq!(list(uri).await?.0, StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adversarial_security_regressions() -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, state, keys, leases) = make_fixture(
            r#"
policy_version = 1
name = "sec-tests"
principals = ["svc:test-app", "svc:mtls-bot"]
[[rules]]
effect = "allow"
resources = ["prod/src/*", "prod/dst/*", "prod/ca/*", "prod/kv/*"]
actions = [
  "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt", "kms:Sign",
  "kms:GenerateDataKey", "kms:KvPut", "kms:KvGet", "kms:KvList", "kms:KvDelete",
  "kms:UpdateKeyState", "kms:ScheduleDeletion", "kms:DestroyKey"
]
[[rules]]
effect = "deny"
resources = ["prod/secret/*"]
actions = ["*"]
"#,
            PqcPreset::PqHybrid,
        )?;
        let src = keys.create_key("prod/src/k1", AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let _dst = keys.create_key("prod/dst/k2", AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let secret =
            keys.create_key("prod/secret/k3", AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let ca = keys.create_key("prod/ca/root", AlgId::MlDsa65, KeyUsage::CaSigning)?;

        let app = build_router(state);
        // SAFETY: `geteuid()` cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        let ipc_peer = PeerIdentity::Unix {
            uid: my_uid,
            gid: 0,
            pid: Some(1234),
        };
        let mtls_peer = PeerIdentity::MtlsCert {
            subject_cn: "ci-bot.internal".into(),
            spki_sha384: "aa".repeat(48),
        };

        // 1. /metrics unauthenticated -> 401
        let (st, _) =
            call_router(&app, ipc_peer.clone(), "GET", "/metrics", None, None, None).await?;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 2. ipc-login over mTLS -> 403
        let (st, _) = call_router(
            &app,
            mtls_peer,
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Login over IPC
        let (st, login) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let tok = login["lease_token"].as_str().ok_or("no token")?.to_string();

        // 3. Unauth /v1/decrypt -> identical 401 for invalid & real UUID envelopes (no UUID oracle!)
        let (st_a, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/decrypt",
            None,
            None,
            Some(serde_json::json!({ "envelope_b64": "not-base64!!!" })),
        )
        .await?;
        let (env_secret, _) = keys.encrypt(
            "prod/secret/k3",
            b"classified",
            &kms_core::EncryptionContext::new(),
            "setup",
        )?;
        let env_secret_b64 = B64.encode(env_secret.encode()?);
        let (st_b, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/decrypt",
            None,
            None,
            Some(serde_json::json!({ "envelope_b64": env_secret_b64 })),
        )
        .await?;
        assert_eq!(st_a, StatusCode::UNAUTHORIZED);
        assert_eq!(st_b, StatusCode::UNAUTHORIZED);

        // 4. UUID deny bypass -> 403!
        let (st, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/encrypt",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "key_ref": secret.key_uuid.to_string(),
                "plaintext_b64": B64.encode(b"hi")
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 5. Cross-key re-encrypt bypass (source is denied `prod/secret/k3`, dest allowed) -> 403!
        let (st, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/re-encrypt",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "source_envelope_b64": env_secret_b64,
                "dest_key_ref": "prod/dst/k2"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Valid re-encrypt from src to dst works!
        let (env_src, _) = keys.encrypt(
            "prod/src/k1",
            b"hello",
            &kms_core::EncryptionContext::new(),
            "setup",
        )?;
        let (st, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/re-encrypt",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "source_envelope_b64": B64.encode(env_src.encode()?),
                "dest_key_ref": "prod/dst/k2"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let _ = src;

        // 6. handle_sign on ca-signing without step-up -> 403 AND zero usage delta recorded!
        let (st, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(keys.get_usage("prod/ca/root")?.is_empty());

        // Cross-principal step-up token -> 403!
        let wrong_prin_su = leases.issue_step_up(
            "svc:other",
            "kms:Sign",
            "prod/ca/root",
            &ipc_peer.canonical_binding_key(),
        )?;
        let (st, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(wrong_prin_su.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Cross-peer step-up token (same principal, different UID) -> 403!
        let wrong_peer_su = leases.issue_step_up(
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            "unix:uid=65534,gid=65534,pid=Some(1)",
        )?;
        let (st_wp, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(wrong_peer_su.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(st_wp, StatusCode::FORBIDDEN);

        // Valid bound step-up works once, then replay -> 403!
        let valid_su = leases.issue_step_up(
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            &ipc_peer.canonical_binding_key(),
        )?;
        let (st, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(valid_su.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let (st_replay, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(valid_su.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(st_replay, StatusCode::FORBIDDEN);

        // Bad base64 on /v1/sign MUST NOT burn a valid step-up token!
        let preserved_su = leases.issue_step_up(
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            &ipc_peer.canonical_binding_key(),
        )?;
        let (st_bad_b64, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(preserved_su.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": "!!!not-base64!!!"
            })),
        )
        .await?;
        assert_eq!(st_bad_b64, StatusCode::BAD_REQUEST);
        // Token still usable!
        let (st_after, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(preserved_su.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(st_after, StatusCode::OK);

        // 7. ca-signing rate limit (10/60s -> 11th returns 429!)
        for _ in 0..8 {
            let su = leases.issue_step_up(
                "svc:test-app",
                "kms:Sign",
                "prod/ca/root",
                &ipc_peer.canonical_binding_key(),
            )?;
            let (s, _) = call_router(
                &app,
                ipc_peer.clone(),
                "POST",
                "/v1/sign",
                Some(&tok),
                Some(su.token.as_str()),
                Some(serde_json::json!({
                    "key_ref": "prod/ca/root",
                    "message_b64": B64.encode(b"csr")
                })),
            )
            .await?;
            assert_eq!(s, StatusCode::OK);
        }
        let su_11 = leases.issue_step_up(
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            &ipc_peer.canonical_binding_key(),
        )?;
        let (s_11, _) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/sign",
            Some(&tok),
            Some(su_11.token.as_str()),
            Some(serde_json::json!({
                "key_ref": "prod/ca/root",
                "message_b64": B64.encode(b"csr")
            })),
        )
        .await?;
        assert_eq!(s_11, StatusCode::TOO_MANY_REQUESTS);
        let _ = ca;

        // 8. KV versioning v1 -> v2 -> get v1 -> list -> delete
        let (s, kv1) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/kv/prod/kv/db",
            Some(&tok),
            None,
            Some(serde_json::json!("secret-v1")),
        )
        .await?;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(kv1["version"], 1);
        let (s, kv2) = call_router(
            &app,
            ipc_peer.clone(),
            "POST",
            "/v1/kv/prod/kv/db",
            Some(&tok),
            None,
            Some(serde_json::json!("secret-v2")),
        )
        .await?;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(kv2["version"], 2);
        let (s, g1) = call_router(
            &app,
            ipc_peer.clone(),
            "GET",
            "/v1/kv/prod/kv/db?version=1",
            Some(&tok),
            None,
            None,
        )
        .await?;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(g1["version"], 1);
        let (s, gl) = call_router(
            &app,
            ipc_peer.clone(),
            "GET",
            "/v1/kv/prod/kv/db",
            Some(&tok),
            None,
            None,
        )
        .await?;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(gl["version"], 2);
        let (s, lst) = call_router(
            &app,
            ipc_peer.clone(),
            "GET",
            "/v1/kv",
            Some(&tok),
            None,
            None,
        )
        .await?;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(lst["secrets"][0]["latest_version"], 2);
        let (s, del) = call_router(
            &app,
            ipc_peer.clone(),
            "DELETE",
            "/v1/kv/prod/kv/db",
            Some(&tok),
            None,
            None,
        )
        .await?;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(del["deleted_versions"], 2);

        // 9. Body > 256 KiB -> 413 Payload Too Large
        let big = "A".repeat(MAX_BODY_BYTES + 1024);
        let (s_big, _) = call_router(
            &app,
            ipc_peer,
            "POST",
            "/v1/encrypt",
            Some(&tok),
            None,
            Some(serde_json::json!({ "key_ref": "prod/src/k1", "plaintext_b64": big })),
        )
        .await?;
        assert_eq!(s_big, StatusCode::PAYLOAD_TOO_LARGE);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_secret_json_without_echoing_it() -> Result<(), Box<dyn std::error::Error>> {
        use tower_service_call::call_with_headers;

        let (_dir, state, _keys, _leases) = make_fixture(
            r#"
policy_version = 1
name = "fixture"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:IpcLogin"]
"#,
            PqcPreset::PqHybrid,
        )?;
        let marker = "synthetic marker";
        let app = build_router(state);
        let peer = PeerIdentity::Unix {
            uid: 0,
            gid: 0,
            pid: None,
        };
        let (status, headers, response) = call_with_headers(
            &app,
            peer,
            "POST",
            "/v1/unseal",
            None,
            None,
            Some(serde_json::json!({
                "passphrase": marker,
                "hardware": marker,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response["raw"], "invalid JSON request");
        assert_eq!(headers["x-kms-mutation-state"], "not_applied");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_only_audit_dir_fails_closed_503_zero_plaintext()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let db_path = dir.path().join("state.redb");
        let audit_dir = dir.path().join("audit");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let store = Arc::new(KmsStore::create(
            &db_path,
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?);
        let keys = Arc::new(KeyManager::new(store.clone(), PqcPreset::PqHybrid));
        keys.create_key("prod/app/k1", AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let (env, _) = keys.encrypt(
            "prod/app/k1",
            b"do-not-leak-me",
            &kms_core::EncryptionContext::new(),
            "setup",
        )?;
        let leases = Arc::new(LeaseManager::load(store.clone())?);
        let audit = AuditWriter::open(audit_dir.clone(), uuid, 1024)?; // tiny segment triggers rotation!
        let mut bindings = AuthBindings::default();
        // SAFETY: `geteuid()` cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        bindings.unix_uids.insert(my_uid, "svc:test".into());
        let policy = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "allow-ro"
principals = ["svc:test"]
[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt", "kms:GenerateDataKey"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:ListKeys", "kms:KvList"]
"#,
        )?;
        let app = build_router(AppState::new_unsealed(UnsealedServices {
            store,
            keys,
            leases,
            audit,
            policies: Arc::new(RwLock::new(vec![policy])),
            auth_bindings: Arc::new(bindings),
        }));
        let peer = PeerIdentity::Unix {
            uid: my_uid,
            gid: 0,
            pid: Some(1),
        };
        let (_, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        let tok = login["lease_token"].as_str().ok_or("no token")?;

        // Make audit dir read-only and trigger a rotation -> append MUST fail closed!
        std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o555))?;
        let mut saw_503 = false;
        for _ in 0..10 {
            let (st, body) = call_router(
                &app,
                peer.clone(),
                "POST",
                "/v1/decrypt",
                Some(tok),
                None,
                Some(serde_json::json!({ "envelope_b64": B64.encode(env.encode()?) })),
            )
            .await?;
            if st == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(body["error"], "AuditUnavailable");
                assert!(body.get("plaintext_b64").is_none());
                saw_503 = true;
                break;
            }
        }
        // Rotation failure poisons the writer. Neither list may release a response.
        if saw_503 {
            for (uri, field) in [("/v1/keys", "keys"), ("/v1/kv", "secrets")] {
                let (status, body) =
                    call_router(&app, peer.clone(), "GET", uri, Some(tok), None, None).await?;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(body["error"], "AuditUnavailable");
                assert!(body.get(field).is_none());
            }
        }
        // Restore mode so TempDir cleans up cleanly.
        let _ = std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o750));
        // Note: as root (uid==0), chmod 0555 does not block writes; skip assertion only if euid==0.
        if my_uid != 0 {
            assert!(
                saw_503,
                "expected 503 AuditUnavailable when audit dir is read-only"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn loopback_pq_mtls_handshake_and_cert_extraction()
    -> Result<(), Box<dyn std::error::Error>> {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::ClientConfig;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio_rustls::TlsConnector;

        // Build ephemeral CA + server + client certs using ECDSA P-384 (FIPS/CNSA-2.0 compatible).
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let mut ca_params = CertificateParams::new(vec!["rust-kms-test-ca".into()])?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let mut srv_params = CertificateParams::new(vec!["localhost".into()])?;
        srv_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "kms-srv.local");
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer)?;

        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let mut cli_params = CertificateParams::new(vec!["ci-bot.internal".into()])?;
        cli_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ci-bot.internal");
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer)?;

        // Verify x509-parser extracts real Subject CN + SPKI SHA-384 (distinct from full cert hash).
        let (cn, spki_hex) = parse_peer_cert_cn_and_spki(cli_cert.der().as_ref())?;
        assert_eq!(cn, "ci-bot.internal");
        assert_eq!(spki_hex.len(), 96);
        assert_ne!(spki_hex, kms_core::spki_sha384_hex(cli_cert.der().as_ref()));

        // Untrusted rogue client cert.
        let rogue_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let mut rogue_params = CertificateParams::new(vec!["rogue".into()])?;
        rogue_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rogue");
        let rogue_cert = rogue_params.self_signed(&rogue_key)?;

        for (cnsa2, expected_kx) in [
            (false, rustls::NamedGroup::X25519MLKEM768),
            (true, rustls::NamedGroup::secp384r1MLKEM1024),
        ] {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ca_cert.der().to_vec()))?;
            let server_cfg = build_pq_mtls_server_config(
                vec![CertificateDer::from(srv_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
                roots.clone(),
                cnsa2,
            )?;

            let dir = tempfile::tempdir()?;
            kms_os::set_private_path_permissions(dir.path(), 0o700)?;
            let uuid = Uuid::new_v4();
            let mek = random_locked::<32>(true)?;
            let store = Arc::new(KmsStore::create(
                &dir.path().join("state.redb"),
                uuid,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                "pq-hybrid",
            )?);
            let mut svc = fixture_services(
                dir.path(),
                store,
                r#"
policy_version = 1
name = "mtls-test"
principals = ["svc:mtls-bot"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Metrics", "kms:GetPublicKey"]
[rules.conditions]
transport = "mtls-only"
"#,
                PqcPreset::PqHybrid,
            )?;
            // Register the exact 96-hex SPKI pin (A2-H2 enforces SPKI pinning instead of CN-only).
            let mut spki_bindings = (*svc.auth_bindings).clone();
            spki_bindings
                .mtls_spkis
                .insert(spki_hex.clone(), "svc:mtls-bot".into());
            svc.auth_bindings = Arc::new(spki_bindings);
            let signing =
                svc.keys
                    .create_key("dev/mtls/signer", AlgId::MlDsa65, KeyUsage::SignVerify)?;
            let app = build_router(AppState::new_unsealed(svc));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let (stop, stop_rx) = tokio::sync::watch::channel(false);
            let (failures, _failure_rx) = tokio::sync::mpsc::unbounded_channel();
            let srv_task = tokio::spawn(serve_mtls(
                listener,
                server_cfg,
                app,
                ListenerControl::new(stop_rx, failures),
            ));

            // Good client handshake + mtls-login
            let mut cli_provider = rustls::crypto::aws_lc_rs::default_provider();
            if cnsa2 {
                cli_provider.kx_groups =
                    vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
                cli_provider.cipher_suites =
                    vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
            }
            let cli_cfg = ClientConfig::builder_with_provider(Arc::new(cli_provider.clone()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(
                    vec![CertificateDer::from(cli_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cli_key.serialize_der())),
                )?;
            let connector = TlsConnector::from(Arc::new(cli_cfg));
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let tls = connector
                .connect(ServerName::try_from("localhost")?, tcp)
                .await?;
            let neg_kx = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            assert_eq!(neg_kx, Some(expected_kx));
            if cnsa2 {
                assert_eq!(
                    tls.get_ref().1.negotiated_cipher_suite().map(|c| c.suite()),
                    Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
                );
            }

            let io = TokioIo::new(tls);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = hyper::Request::builder()
                .method("POST")
                .uri("/v1/auth/mtls-login")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .body(Full::new(bytes::Bytes::from_static(b"{}")))?;
            let resp = sender.send_request(req).await?;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            let val: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(val["principal"], "svc:mtls-bot");
            let lease = val["lease_token"].as_str().ok_or("missing mTLS lease")?;
            let req = hyper::Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/keys/{}/public-key?version=1",
                    signing.key_uuid
                ))
                .header("host", "localhost")
                .header("x-kms-lease-token", lease)
                .body(Full::new(bytes::Bytes::new()))?;
            let resp = sender.send_request(req).await?;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await?.to_bytes();
            let exported: serde_json::Value = serde_json::from_slice(&body)?;
            let raw = B64.decode(
                exported["public_key_b64"]
                    .as_str()
                    .ok_or("missing public key")?,
            )?;
            let digest = hex::encode(kms_core::sha384(&raw));
            assert_eq!(exported["raw_public_key_sha384"], digest);
            assert_ne!(digest, spki_hex);
            assert!(exported.get("spki_sha384").is_none());

            // In TLS 1.3, server validates the client cert after ServerFinished; the rejection
            // arrives as a TLS alert on the first application read/request.
            let bad_cfg = ClientConfig::builder_with_provider(Arc::new(cli_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![CertificateDer::from(rogue_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rogue_key.serialize_der())),
                )?;
            let bad_tcp = tokio::net::TcpStream::connect(addr).await?;
            let bad_rejected = match TlsConnector::from(Arc::new(bad_cfg))
                .connect(ServerName::try_from("localhost")?, bad_tcp)
                .await
            {
                Err(_) => true,
                Ok(bad_tls) => {
                    let bad_io = TokioIo::new(bad_tls);
                    match hyper::client::conn::http1::handshake(bad_io).await {
                        Err(_) => true,
                        Ok((mut bad_sender, bad_conn)) => {
                            tokio::spawn(async move {
                                let _ = bad_conn.await;
                            });
                            let bad_req = hyper::Request::builder()
                                .method("POST")
                                .uri("/v1/auth/mtls-login")
                                .header("host", "localhost")
                                .header("content-type", "application/json")
                                .body(Full::new(bytes::Bytes::from_static(b"{}")))?;
                            bad_sender.send_request(bad_req).await.is_err()
                        }
                    }
                }
            };
            assert!(bad_rejected, "untrusted client cert must be rejected");

            stop.send_replace(true);
            srv_task.await??;
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn step_up_mfa_attestation_fail_closed_and_replay_protection()
    -> Result<(), Box<dyn std::error::Error>> {
        use zeroize::Zeroizing;

        let policy = r#"
policy_version = 1
name = "step-up-tests"
principals = ["svc:test-app"]
[[rules]]
effect = "allow"
resources = ["prod/ca/*"]
actions = ["kms:IssueStepUp", "kms:Sign"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:IssueStepUp"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:PutPolicy", "kms:SetPqcPreset"]
[rules.conditions]
step_up_mfa = true
"#;

        // SAFETY: `geteuid()` cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        let peer = PeerIdentity::Unix {
            uid: my_uid,
            gid: 0,
            pid: Some(4321),
        };

        // 1. Unconfigured verifier (step_up_hmac_key == None) -> 503 ServiceUnavailable.
        let (_dir1, state_unconfigured, keys1, _leases1) =
            make_fixture(policy, PqcPreset::PqHybrid)?;
        keys1.create_key("prod/ca/root", AlgId::MlDsa65, KeyUsage::CaSigning)?;
        let app_unconfigured = build_router(state_unconfigured);
        let (st, login) = call_router(
            &app_unconfigured,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let tok1 = login["lease_token"].as_str().ok_or("no token")?;
        let (st, _) = call_router(
            &app_unconfigured,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(tok1),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign",
                "resource": "prod/ca/root"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

        // 2. Configured verifier: check validation, self-approval, bad MAC, expiry, success, replay.
        let verifier_key = Zeroizing::new([0x42u8; 48]);
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
        let db_path = dir.path().join("state.redb");
        let store = Arc::new(KmsStore::create(&db_path, uuid, derive()?, "pq-hybrid")?);
        let generation = store.approval_generation();
        let state2 = AppState::new_unsealed(fixture_services(
            dir.path(),
            store.clone(),
            policy,
            PqcPreset::PqHybrid,
        )?);
        KeyManager::new(store.clone(), PqcPreset::PqHybrid).create_key(
            "prod/ca/root",
            AlgId::MlDsa65,
            KeyUsage::CaSigning,
        )?;
        let app = build_router(state2.with_step_up_hmac_key(Some(verifier_key.clone())));
        let (st, health) =
            call_router(&app, peer.clone(), "GET", "/v1/health", None, None, None).await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(health["instance_uuid"], uuid.to_string());
        assert_eq!(health["step_up_approval_context"]["version"], 2);
        assert_eq!(
            health["step_up_approval_context"]["generation"],
            generation.to_string()
        );
        let (st, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let tok = login["lease_token"].as_str().ok_or("no token")?.to_string();

        let sign_with_generation = |generation: Uuid,
                                    key: &[u8; 48],
                                    principal: &str,
                                    action: &str,
                                    resource: &str,
                                    approver: &str,
                                    nonce: &str,
                                    expires: u64|
         -> String {
            let mut msg = Vec::new();
            msg.extend_from_slice(b"rust-kms-step-up-v2\0");
            msg.extend_from_slice(uuid.as_bytes());
            msg.extend_from_slice(generation.as_bytes());
            for field in [principal, action, resource, approver, nonce] {
                msg.extend_from_slice(
                    &u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes(),
                );
                msg.extend_from_slice(field.as_bytes());
            }
            msg.extend_from_slice(&expires.to_be_bytes());
            hex::encode(kms_core::hmac_sha384(key, &msg))
        };
        let sign_attestation = |key, principal, action, resource, approver, nonce, expires| {
            sign_with_generation(
                generation, key, principal, action, resource, approver, nonce, expires,
            )
        };

        let now = kms_os::unix_now_secs();
        let exp = now + 60;

        // Wildcard resource -> 400.
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign",
                "resource": "*"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Control char in action -> 400.
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign\n",
                "resource": "prod/ca/root"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Missing proof -> 403.
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign",
                "resource": "prod/ca/root"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Self-approval (approver == principal) -> 403.
        let self_mac = sign_attestation(
            &verifier_key,
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            "svc:test-app",
            "nonce-self-0123456789",
            exp,
        );
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign",
                "resource": "prod/ca/root",
                "approver_principal": "svc:test-app",
                "approval_nonce": "nonce-self-0123456789",
                "approval_expires_at_unix": exp,
                "approval_mac_hex": self_mac
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Invalid MAC -> 403.
        let wrong_mac = sign_attestation(
            &[0x99u8; 48],
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            "admin:alice",
            "nonce-badmac-0123456789",
            exp,
        );
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign",
                "resource": "prod/ca/root",
                "approver_principal": "admin:alice",
                "approval_nonce": "nonce-badmac-0123456789",
                "approval_expires_at_unix": exp,
                "approval_mac_hex": wrong_mac
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Expired attestation -> 403.
        let expired_ts = now.saturating_sub(1);
        let expired_mac = sign_attestation(
            &verifier_key,
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            "admin:alice",
            "nonce-expired-0123456789",
            expired_ts,
        );
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(serde_json::json!({
                "action": "kms:Sign",
                "resource": "prod/ca/root",
                "approver_principal": "admin:alice",
                "approval_nonce": "nonce-expired-0123456789",
                "approval_expires_at_unix": expired_ts,
                "approval_mac_hex": expired_mac
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Valid distinct-approver HMAC-SHA-384 attestation -> 200.
        let valid_payload = serde_json::json!({
            "action": "kms:Sign",
            "resource": "prod/ca/root",
            "approver_principal": "admin:alice",
            "approval_nonce": "nonce-valid-0123456789",
            "approval_expires_at_unix": exp,
            "approval_mac_hex": sign_attestation(
                &verifier_key,
                "svc:test-app",
                "kms:Sign",
                "prod/ca/root",
                "admin:alice",
                "nonce-valid-0123456789",
                exp,
            )
        });
        let mut legacy_payload = valid_payload.clone();
        let mut legacy_bytes =
            b"rust-kms-step-up-v1\0svc:test-app\0kms:Sign\0prod/ca/root\0admin:alice\0nonce-valid-0123456789\0"
                .to_vec();
        legacy_bytes.extend_from_slice(&exp.to_be_bytes());
        legacy_payload["approval_mac_hex"] = hex::encode(kms_core::hmac_sha384(
            verifier_key.as_slice(),
            &legacy_bytes,
        ))
        .into();
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(legacy_payload),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, resp) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(valid_payload.clone()),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert!(
            resp["step_up_token"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert_eq!(resp["approver_principal"].as_str(), Some("admin:alice"));

        // Replayed nonce -> 403.
        let (st_replay, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(valid_payload.clone()),
        )
        .await?;
        assert_eq!(st_replay, StatusCode::FORBIDDEN);

        for (method, route, action, body) in [
            (
                "PUT",
                "/v1/pqc-preset",
                "kms:SetPqcPreset",
                serde_json::json!({"pqc_preset":"pq-strict"}),
            ),
            (
                "POST",
                "/v1/policy/apply",
                "kms:PutPolicy",
                serde_json::json!({"policies_toml":[policy]}),
            ),
        ] {
            let call = |step_up| {
                call_router(
                    &app,
                    peer.clone(),
                    method,
                    route,
                    Some(&tok),
                    step_up,
                    Some(body.clone()),
                )
            };
            assert_eq!(call(None).await?.0, StatusCode::FORBIDDEN);
            assert_eq!(
                call(resp["step_up_token"].as_str()).await?.0,
                StatusCode::FORBIDDEN
            );
            let nonce = format!("nonce-global-{action}");
            let (status, issued) = call_router(
                &app, peer.clone(), "POST", "/v1/auth/step-up", Some(&tok), None,
                Some(serde_json::json!({
                    "action": action,
                    "resource": "*",
                    "approver_principal": "admin:alice",
                    "approval_nonce": nonce,
                    "approval_expires_at_unix": exp,
                    "approval_mac_hex": sign_with_generation(generation, &verifier_key, "svc:test-app", action, "*", "admin:alice", &nonce, exp),
                })),
            ).await?;
            assert_eq!(status, StatusCode::OK);
            let global = issued["step_up_token"]
                .as_str()
                .ok_or("missing global token")?;
            assert_eq!(call(Some(global)).await?.0, StatusCode::OK);
            assert_eq!(call(Some(global)).await?.0, StatusCode::FORBIDDEN);
        }
        assert_eq!(
            store.get_meta(kms_store::META_PQC_PRESET)?.as_deref(),
            Some(b"pq-strict".as_slice())
        );
        assert!(store.policies_managed()?);

        let archive = dir.path().join("fixture.rkmsbak");
        let seal = dir.path().join("sealed.mek");
        kms_os::offline::create_private(&seal, b"synthetic seal")?;
        kms_store::create_encrypted_backup_with_options(
            &store,
            &db_path,
            &seal,
            &archive,
            1,
            "00".repeat(48),
            kms_store::BackupOptions::default(),
        )?;
        let restored = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(restored.path(), 0o700)?;
        let (_, recovered) = kms_store::restore_encrypted_backup_verified(
            &archive,
            derive()?,
            restored.path(),
            None,
        )?;
        let new_generation = recovered.approval_generation();
        assert_ne!(generation, new_generation);
        let state = AppState::new_unsealed(fixture_services(
            restored.path(),
            Arc::new(recovered),
            policy,
            PqcPreset::PqHybrid,
        )?);
        let app = build_router(state.with_step_up_hmac_key(Some(verifier_key.clone())));
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(&tok),
            None,
            Some(valid_payload.clone()),
        )
        .await?;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let (st, login) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/ipc-login",
            None,
            None,
            Some(serde_json::json!({})),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let lease = login["lease_token"].as_str().ok_or("no restored lease")?;
        let (st, _) = call_router(
            &app,
            peer.clone(),
            "POST",
            "/v1/auth/step-up",
            Some(lease),
            None,
            Some(valid_payload.clone()),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let mut refreshed = valid_payload;
        refreshed["approval_mac_hex"] = sign_with_generation(
            new_generation,
            &verifier_key,
            "svc:test-app",
            "kms:Sign",
            "prod/ca/root",
            "admin:alice",
            "nonce-valid-0123456789",
            exp,
        )
        .into();
        let (st, _) = call_router(
            &app,
            peer,
            "POST",
            "/v1/auth/step-up",
            Some(lease),
            None,
            Some(refreshed),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);

        Ok(())
    }
}
