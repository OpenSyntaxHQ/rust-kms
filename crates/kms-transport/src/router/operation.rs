use std::cell::RefCell;
use std::sync::Arc;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use kms_audit::event::UNSEAL_READY;
use kms_audit::{AuditEventInput, AuditWriter};
use kms_core::serde_zeroizing::{SecretBuffer, rpc_request_body_limit};

use super::{Access, ApiError, Gate, PeerIdentity, trace_id_from};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Effect {
    #[default]
    NotApplied,
    Applied,
    Partial,
    Unknown,
}

impl Effect {
    fn header(self) -> &'static str {
        match self {
            Self::NotApplied => "not_applied",
            Self::Applied => "applied",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }

    fn terminal(self) -> &'static str {
        match self {
            Self::NotApplied => "FAILED",
            Self::Applied => "APPLIED",
            Self::Partial => "PARTIAL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Credential {
    #[default]
    Unused,
    Consumed,
    Unknown,
}

impl Credential {
    fn header(self) -> &'static str {
        match self {
            Self::Unused => "unused",
            Self::Consumed => "consumed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Default)]
enum AuditState {
    #[default]
    NotRecorded,
    Confirmed,
    Unconfirmed,
}

impl AuditState {
    fn header(self) -> &'static str {
        match self {
            Self::NotRecorded => "not_recorded",
            Self::Confirmed => "confirmed",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

#[derive(Default)]
struct Progress {
    #[cfg(all(test, unix))]
    fault: Option<AuditFault>,
    #[cfg(all(test, unix))]
    pause: Option<std::sync::Arc<AuditPause>>,
    effect: Effect,
    credential: Credential,
    audit: AuditState,
    pending: Option<(AuditWriter, AuditEventInput)>,
    generation: Option<Access>,
}

#[cfg(all(test, unix))]
#[derive(Clone, Copy)]
pub(crate) enum AuditFault {
    Intent,
    Outcome,
    UnsealReadyAckLost,
    CredentialOutcome,
}

#[cfg(all(test, unix))]
#[derive(Default)]
pub(crate) struct AuditPause {
    pub reached: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
    pub finished: tokio::sync::Notify,
    pub after_allow: bool,
    pub after_ready: bool,
}

tokio::task_local! {
    static PROGRESS: RefCell<Progress>;
}

pub(super) fn retain(access: Access) {
    let _ = PROGRESS.try_with(|progress| {
        progress.borrow_mut().generation.get_or_insert(access);
    });
}

pub(super) fn effect(effect: Effect) {
    let _ = PROGRESS.try_with(|p| p.borrow_mut().effect = effect);
}

pub(super) fn credential(credential: Credential) {
    let _ = PROGRESS.try_with(|p| {
        let mut p = p.borrow_mut();
        if p.credential != Credential::Consumed {
            p.credential = credential;
        }
    });
}

pub(super) fn pending() -> bool {
    PROGRESS
        .try_with(|p| p.borrow().pending.is_some())
        .unwrap_or(false)
}

pub(super) async fn append(
    writer: &AuditWriter,
    mut entry: AuditEventInput,
) -> Result<(u64, String), ApiError> {
    let _ = PROGRESS.try_with(|p| {
        let mut p = p.borrow_mut();
        if p.pending.as_ref().is_some_and(|(_, intent)| {
            intent.action == entry.action && intent.resource == entry.resource
        }) {
            match entry.outcome.as_str() {
                "ALLOW" => {
                    entry.outcome = "APPLIED".into();
                    p.effect = Effect::Applied;
                    p.pending = None;
                }
                "PARTIAL" => {
                    p.effect = Effect::Partial;
                    p.pending = None;
                }
                // A READY record can survive a failed acknowledgement. It
                // authorizes later publication and never attests admission.
                UNSEAL_READY => p.pending = None,
                _ => {}
            }
        }
    });
    #[cfg(all(test, unix))]
    if PROGRESS
        .try_with(|p| {
            let mut p = p.borrow_mut();
            if matches!(
                (p.fault, entry.outcome.as_str()),
                (Some(AuditFault::Intent), "ATTEMPT")
                    | (Some(AuditFault::Outcome), "APPLIED" | UNSEAL_READY)
                    | (Some(AuditFault::CredentialOutcome), "CREDENTIAL_CONSUMED")
            ) {
                p.fault = None;
                p.audit = AuditState::Unconfirmed;
                true
            } else {
                false
            }
        })
        .unwrap_or(false)
    {
        return Err(ApiError::audit_unavailable(
            "injected acknowledgement failure",
        ));
    }
    let intent = (entry.outcome == "ATTEMPT").then(|| entry.clone());
    #[cfg(all(test, unix))]
    let allowed = entry.outcome == "ALLOW";
    #[cfg(all(test, unix))]
    let ready = entry.outcome == UNSEAL_READY;
    let result = writer.append(entry).await;
    let _ = PROGRESS.try_with(|p| {
        let mut p = p.borrow_mut();
        p.audit = if result.is_ok() {
            AuditState::Confirmed
        } else {
            AuditState::Unconfirmed
        };
        if let Some(intent) = intent.filter(|_| result.is_ok()) {
            p.pending = Some((writer.clone(), intent));
        }
    });
    #[cfg(all(test, unix))]
    if ready
        && result.is_ok()
        && PROGRESS
            .try_with(|p| {
                let mut p = p.borrow_mut();
                if matches!(p.fault, Some(AuditFault::UnsealReadyAckLost)) {
                    p.audit = AuditState::Unconfirmed;
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false)
    {
        return Err(ApiError::audit_unavailable(
            "injected lost unseal acknowledgement",
        ));
    }
    #[cfg(all(test, unix))]
    if result.is_ok()
        && let Some(pause) = PROGRESS
            .try_with(|p| {
                let p = p.borrow();
                p.pause
                    .as_ref()
                    .filter(|pause| {
                        if pause.after_ready {
                            ready
                        } else if pause.after_allow {
                            allowed
                        } else {
                            p.pending.is_some()
                        }
                    })
                    .cloned()
            })
            .unwrap_or(None)
    {
        pause.reached.notify_one();
        pause.resume.notified().await;
    }
    result.map_err(|_| ApiError::audit_unavailable("audit acknowledgement unavailable"))
}

pub(super) async fn finish_pending(status: StatusCode) -> Result<(), ApiError> {
    let pending = PROGRESS.with(|p| p.borrow_mut().pending.take());
    if let Some((writer, mut entry)) = pending {
        let effect = PROGRESS.with(|p| p.borrow().effect);
        entry.outcome = effect.terminal().into();
        entry.error_code = Some(format!("Http{}", status.as_u16()));
        append(&writer, entry).await?;
    }
    Ok(())
}

async fn finish(mut response: Response) -> Response {
    if pending() {
        if response.status().is_success() {
            response = ApiError::internal("operation outcome was not acknowledged").into_response();
        }
        if let Err(error) = finish_pending(response.status()).await {
            response = error.into_response();
        }
    }
    PROGRESS.with(|p| annotate(&mut response, &p.borrow()));
    #[cfg(all(test, unix))]
    PROGRESS.with(|p| {
        if let Some(pause) = &p.borrow().pause {
            pause.finished.notify_one();
        }
    });
    response
}

fn annotate(response: &mut Response, progress: &Progress) {
    let headers = response.headers_mut();
    headers.insert(
        "x-kms-mutation-state",
        HeaderValue::from_static(progress.effect.header()),
    );
    headers.insert(
        "x-kms-audit-state",
        HeaderValue::from_static(progress.audit.header()),
    );
    headers.insert(
        "x-kms-credential-state",
        HeaderValue::from_static(progress.credential.header()),
    );
}

fn rejected(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    annotate(&mut response, &Progress::default());
    response
}

fn ingress_peer(gate: &Gate, req: &Request) -> (Option<String>, bool) {
    let Some(peer) = req.extensions().get::<PeerIdentity>() else {
        return (None, false);
    };
    let binding = kms_auth::normalize_peer_for_dedup(&peer.canonical_binding_key());
    let bootstrap = matches!(
        req.uri().path(),
        "/v1/unseal" | "/v1/auth/ipc-login" | "/v1/auth/mtls-login"
    );
    // This lookup selects ingress capacity. Handler authorization uses the live lease.
    let session = !bootstrap
        && req
            .headers()
            .get("x-kms-lease-token")
            .and_then(|value| value.to_str().ok())
            .filter(|token| token.len() == kms_auth::LEASE_TOKEN_LEN)
            .is_some_and(|token| {
                let Ok(services) = gate.access() else {
                    return false;
                };
                services.leases.validate_token(token).is_ok_and(|lease| {
                    kms_auth::normalize_peer_for_dedup(&lease.peer_endpoint) == binding
                        && services.auth_bindings.resolve(peer).as_deref()
                            == Some(lease.principal.as_str())
                })
            });
    (Some(binding), session)
}

pub(super) async fn collect_body(gate: &Arc<Gate>, req: Request) -> Result<Request, ApiError> {
    if req.body().is_end_stream() {
        return Ok(req);
    }
    let (peer, session) = ingress_peer(gate, &req);
    let _ingress = gate.ingress(peer, session)?;
    let (parts, mut incoming) = req.into_parts();
    let collect = async {
        let mut bytes = SecretBuffer::new(rpc_request_body_limit(parts.uri.path()));
        while let Some(frame) = incoming.frame().await {
            if let Ok(data) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() {
                bytes
                    .append(&data)
                    .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
            }
        }
        Ok::<_, StatusCode>(bytes)
    };
    let result = tokio::select! {
        biased;
        () = gate.ingress_stopped() => return Err(ApiError::service_unavailable("KMS is stopping")),
        result = tokio::time::timeout(std::time::Duration::from_secs(15), collect) => result,
    };
    let body = match result {
        Ok(Ok(bytes)) => Bytes::from_owner(bytes),
        Ok(Err(status)) => {
            return Err(ApiError::pre_dispatch(
                status,
                "request body could not be read",
            ));
        }
        Err(_) => {
            return Err(ApiError::pre_dispatch(
                StatusCode::REQUEST_TIMEOUT,
                "request body deadline exceeded",
            ));
        }
    };
    Ok(Request::from_parts(parts, Body::from(body)))
}

// Once dispatched, the task keeps its request and generation permits through audit.
pub(super) async fn run(State(gate): State<Arc<Gate>>, req: Request, next: Next) -> Response {
    let health =
        req.uri().path() == "/v1/health" && matches!(*req.method(), Method::GET | Method::HEAD);
    let req = if health {
        let (parts, _) = req.into_parts();
        Request::from_parts(parts, Body::empty())
    } else {
        match collect_body(&gate, req).await {
            Ok(req) => req,
            Err(error) => return rejected(error),
        }
    };
    let permit = match gate.request() {
        Ok(permit) => permit,
        Err(error) if health && error.status == StatusCode::SERVICE_UNAVAILABLE => {
            return rejected(next.run(req).await);
        }
        Err(error) => return rejected(error),
    };
    let trace = trace_id_from(req.headers());
    let progress = Progress {
        #[cfg(all(test, unix))]
        fault: req.extensions().get::<AuditFault>().copied(),
        #[cfg(all(test, unix))]
        pause: req
            .extensions()
            .get::<std::sync::Arc<AuditPause>>()
            .cloned(),
        ..Progress::default()
    };
    match tokio::spawn(PROGRESS.scope(RefCell::new(progress), async move {
        let _permit = permit;
        finish(next.run(req).await).await
    }))
    .await
    {
        Ok(response) => response,
        Err(_) => {
            tracing::error!(trace_id = %trace, "operation task stopped before outcome acknowledgement");
            let mut response = ApiError::internal("operation task stopped").into_response();
            annotate(
                &mut response,
                &Progress {
                    effect: Effect::Unknown,
                    credential: Credential::Unknown,
                    audit: AuditState::Unconfirmed,
                    ..Progress::default()
                },
            );
            response
        }
    }
}
