#![no_main]
use std::sync::OnceLock;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use kms_core::serde_zeroizing::rpc_request_body_limit;
use kms_transport::{AppState, PeerIdentity, build_router};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;

const ROUTES: &[&str] = &[
    "/v1/sign",
    "/v1/encrypt",
    "/v1/decrypt",
    "/v1/re-encrypt",
    "/v1/hpke-open",
    "/v1/rotate",
    "/v1/generate-data-key",
];
const RAW_REQUEST_LIMIT: usize = 32 * 1024;
static FIXTURE: OnceLock<(Runtime, axum::Router)> = OnceLock::new();

async fn exchange(app: axum::Router, wire: &[u8]) -> Vec<u8> {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (read, mut write) = tokio::io::split(client);
    let connection = http1::Builder::new()
        .half_close(true)
        .serve_connection(TokioIo::new(server), TowerToHyperService::new(app));
    let send = async {
        // A rejection can close the connection before the whole request is written.
        let _ = write.write_all(wire).await;
        let _ = write.shutdown().await;
    };
    let receive = async {
        let mut response = Vec::new();
        let _ = read.take(16 * 1024).read_to_end(&mut response).await;
        response
    };
    let (_, response, _) = tokio::join!(send, receive, connection);
    response
}

fn boundary_request(route: &str, len: usize, chunked: bool, prefix: &[u8]) -> Vec<u8> {
    let mut body = vec![b' '; len];
    let prefix = &prefix[..prefix.len().min(64)];
    body[..prefix.len()].copy_from_slice(prefix);
    let mut wire = format!(
        "POST {route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n"
    )
    .into_bytes();
    if chunked {
        wire.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        for chunk in body.chunks(4096) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
    } else {
        wire.extend_from_slice(format!("Content-Length: {len}\r\n\r\n").as_bytes());
        wire.extend_from_slice(&body);
    }
    wire
}

fn fixture() -> &'static (Runtime, axum::Router) {
    FIXTURE.get_or_init(|| {
        let runtime = Builder::new_current_thread().enable_time().build().unwrap();
        let app = build_router(AppState::new_sealed(uuid::Uuid::nil())).layer(axum::Extension(
            PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
                pid: Some(1),
            },
        ));
        (runtime, app)
    })
}

async fn check_boundary(
    app: &axum::Router,
    route: &str,
    oversized: bool,
    chunked: bool,
    prefix: &[u8],
) {
    let len = rpc_request_body_limit(route) + usize::from(oversized);
    let request = boundary_request(route, len, chunked, prefix);
    let response = timeout(Duration::from_secs(5), exchange(app.clone(), &request))
        .await
        .expect("bounded ingress request reached its deadline");
    assert!(response.starts_with(b"HTTP/1.1 "));
    assert_eq!(response.get(9..12) == Some(b"413"), oversized);
    if oversized {
        let mut headers = response
            .split(|byte| *byte == b'\n')
            .take_while(|line| *line != b"\r");
        assert!(headers.any(|line| line == b"x-kms-mutation-state: not_applied\r"));
    }
}

fuzz_target!(init: {
    let (runtime, app) = fixture();
    runtime.block_on(async {
        for route in ROUTES {
            for chunked in [false, true] {
                check_boundary(app, route, false, chunked, b"{}").await;
                check_boundary(app, route, true, chunked, b"{}").await;
            }
        }
    });
}, |data: &[u8]| {
    let (runtime, app) = fixture();
    runtime.block_on(async {
        if let [0, route, options, prefix @ ..] = data {
            let route = ROUTES[usize::from(*route) % ROUTES.len()];
            check_boundary(app, route, options & 1 != 0, options & 2 != 0, prefix).await;
        } else {
            let request = &data[..data.len().min(RAW_REQUEST_LIMIT)];
            let _ = timeout(Duration::from_secs(1), exchange(app.clone(), request)).await;
        }
    });
});
