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
pub use ipc::{bind_unix_socket, bind_unix_socket_guarded, extract_unix_peer};
#[cfg(target_os = "windows")]
pub use ipc::{create_windows_named_pipe, extract_windows_pipe_peer};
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

/// Serves the KMS router over a Unix Domain Socket injecting `PeerIdentity::Unix` on every req.
#[cfg(unix)]
pub async fn serve_unix(
    listener: tokio::net::UnixListener,
    app: axum::Router,
    allow_root_cli: bool,
) -> Result<(), TransportError> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let (stream, _) = listener.accept().await?;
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
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let service = TowerToHyperService::new(app_with_peer);
            // PERF-09: apply header read timeout instead of a hard 30s total-connection cap so
            // healthy HTTP/1.1 keep-alive connections stay open while slowloris headers time out.
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(5))
                .keep_alive(true)
                .serve_connection(io, service)
                .await;
        });
    }
}

/// Serves the KMS router over an optional TLS 1.3-only PQ mutual-TLS TCP listener.
pub async fn serve_mtls(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    app: axum::Router,
) -> Result<(), TransportError> {
    let acceptor = TlsAcceptor::from(tls_config);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let (tcp, addr) = listener.accept().await?;
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            tracing::warn!(remote = %addr, "mTLS connection cap reached; dropping connection");
            continue;
        };
        let acceptor = acceptor.clone();
        let app_clone = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls_stream =
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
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
            let _ = builder.serve_connection(io, service).await;
        });
    }
}

/// Serves the KMS router over a rotating Windows Named Pipe accept loop.
#[cfg(target_os = "windows")]
pub async fn serve_windows(
    pipe_name: String,
    sddl: String,
    app: axum::Router,
) -> Result<(), TransportError> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut server = create_windows_named_pipe(&pipe_name, &sddl, true)?;
    loop {
        server.connect().await?;
        let next = create_windows_named_pipe(&pipe_name, &sddl, false)?;
        let connected = std::mem::replace(&mut server, next);
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            tracing::warn!("Windows pipe connection cap reached; dropping connection");
            continue;
        };
        let peer = match extract_windows_pipe_peer(&connected) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "rejected Windows pipe caller");
                continue;
            }
        };
        let app_with_peer = app.clone().layer(axum::Extension(peer));
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(connected);
            let service = TowerToHyperService::new(app_with_peer);
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(5))
                .keep_alive(true)
                .serve_connection(io, service)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use base64::Engine;
    #[cfg(unix)]
    use base64::engine::general_purpose::STANDARD as B64;
    use http::StatusCode;
    use http_body_util::{BodyExt, Full};
    use kms_audit::AuditWriter;
    use kms_auth::LeaseManager;
    #[cfg(unix)]
    use kms_core::AlgId;
    use kms_core::{derive_mek_subkeys, random_locked};
    use kms_keys::KeyManager;
    #[cfg(unix)]
    use kms_keys::KeyUsage;
    use kms_policy::{PolicyDoc, PqcPreset};
    use kms_store::KmsStore;
    use std::sync::RwLock;
    use uuid::Uuid;

    type TestFixture = (
        tempfile::TempDir,
        AppState,
        Arc<KeyManager>,
        Arc<LeaseManager>,
    );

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
        let state = fixture_state(dir.path(), store, policy_toml, preset)?;
        let svc = state
            .unsealed
            .read()
            .map_err(|_| "fixture state poisoned")?
            .clone()
            .ok_or("fixture is sealed")?;
        Ok((dir, state, svc.keys.clone(), svc.leases.clone()))
    }

    fn fixture_state(
        dir: &std::path::Path,
        store: Arc<KmsStore>,
        policy_toml: &str,
        preset: PqcPreset,
    ) -> Result<AppState, Box<dyn std::error::Error>> {
        let keys = Arc::new(KeyManager::new(store.clone(), preset));
        let leases = Arc::new(LeaseManager::load(store.clone())?);
        let audit = AuditWriter::open(dir.join("audit"), store.instance_uuid(), 1024 * 1024)?;

        let mut bindings = AuthBindings::default();
        #[cfg(unix)]
        {
            // SAFETY: `geteuid()` cannot fail.
            let my_uid = unsafe { libc::geteuid() };
            bindings.unix_uids.insert(my_uid, "svc:test-app".into());
        }
        bindings
            .mtls_cns
            .insert("ci-bot.internal".into(), "svc:mtls-bot".into());

        let policy = PolicyDoc::from_toml_str(policy_toml)?;
        Ok(AppState::new_unsealed(UnsealedServices {
            store,
            keys,
            leases,
            audit,
            policies: Arc::new(RwLock::new(vec![policy])),
            auth_bindings: Arc::new(bindings),
        }))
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
            let bytes = resp.into_body().collect().await?.to_bytes();
            let json = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&bytes) }));
            srv_task.abort();
            Ok((status, json))
        }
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
        keys.create_key(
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

        let (listener, _sock_lock) = bind_unix_socket_guarded(&sock)?;
        // Live-socket unlink refusal check via companion flock!
        assert!(bind_unix_socket_guarded(&sock).is_err());

        let server_task = tokio::spawn(async move {
            let _ = serve_unix(listener, app, true).await;
        });

        let send_json = |path: String, lease: Option<String>, payload: serde_json::Value| {
            let sock = sock.clone();
            async move {
                let stream = tokio::net::UnixStream::connect(&sock).await?;
                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let mut builder = hyper::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("x-kms-trace-id", Uuid::new_v4().to_string());
                if let Some(tok) = lease {
                    builder = builder.header("x-kms-lease-token", tok);
                }
                let req =
                    builder.body(Full::new(bytes::Bytes::from(serde_json::to_vec(&payload)?)))?;
                let resp = sender.send_request(req).await?;
                let status = resp.status();
                let body = resp.into_body().collect().await?.to_bytes();
                let val: serde_json::Value = serde_json::from_slice(&body)?;
                Ok::<_, Box<dyn std::error::Error>>((status, val))
            }
        };

        let (st, login) =
            send_json("/v1/auth/ipc-login".into(), None, serde_json::json!({})).await?;
        assert_eq!(st, hyper::StatusCode::OK);
        let tok = login["lease_token"]
            .as_str()
            .ok_or("missing lease_token")?
            .to_string();

        let (st2, gdk) = send_json(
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

        let (st3, dec) = send_json(
            "/v1/decrypt".into(),
            Some(tok),
            serde_json::json!({
                "envelope_b64": wrapped,
                "encryption_context": { "tenant_id": "acme" }
            }),
        )
        .await?;
        assert_eq!(st3, hyper::StatusCode::OK);
        assert_eq!(dec["plaintext_b64"].as_str(), Some(dek));
        assert_eq!(B64.decode(dek)?.len(), 32);

        server_task.abort();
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

            let (_dir, state, _keys, _leases) = make_fixture(
                r#"
policy_version = 1
name = "mtls-test"
principals = ["svc:mtls-bot"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Metrics"]
[rules.conditions]
transport = "mtls-only"
"#,
                PqcPreset::PqHybrid,
            )?;
            // Register the exact 96-hex SPKI pin (A2-H2 enforces SPKI pinning instead of CN-only).
            let mut spki_bindings = (*state.auth_bindings).clone();
            spki_bindings
                .mtls_spkis
                .insert(spki_hex.clone(), "svc:mtls-bot".into());
            let mut state = state;
            if let Ok(mut g) = state.unsealed.write()
                && let Some(ref mut svc) = *g
            {
                svc.auth_bindings = Arc::new(spki_bindings.clone());
            }
            state.auth_bindings = Arc::new(spki_bindings);
            let app = build_router(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let srv_task = tokio::spawn(async move {
                let _ = serve_mtls(listener, server_cfg, app).await;
            });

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

            srv_task.abort();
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
        let state2 = fixture_state(dir.path(), store.clone(), policy, PqcPreset::PqHybrid)?;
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
        let state = fixture_state(
            restored.path(),
            Arc::new(recovered),
            policy,
            PqcPreset::PqHybrid,
        )?;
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
