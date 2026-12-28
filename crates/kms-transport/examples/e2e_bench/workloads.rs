use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http::Method;
use kms_core::envelope::MAX_CIPHERTEXT_LEN;
use kms_core::serde_zeroizing::MAX_RPC_REQUEST_BYTES;
use serde_json::{Value, json};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, sleep_until};
use zeroize::Zeroizing;

use super::client::{Connection, Endpoint, Error};
use super::measure::{self, Evidence, Load, Process, Request};

const MIB: u64 = 1024 * 1024;
const SIGN_KEY: &str = "dev/bench/sign";
const ENCRYPT_KEY: &str = "dev/bench/encrypt";
// Both measured servers admit 64 operations. Leave room for a control call
// and work that is still draining after a foreground client disconnects.
const CONTROLLED_LOAD_LIMIT: usize = 60;
pub const EXTRA_CLIENTS: usize = 250;

#[derive(Copy, Clone)]
pub enum Mode {
    Smoke,
    Full,
    Telemetry,
}

impl Mode {
    pub fn parse(input: &str) -> Result<Self, Error> {
        match input {
            "smoke" => Ok(Self::Smoke),
            "full" => Ok(Self::Full),
            "telemetry" => Ok(Self::Telemetry),
            _ => Err("unknown workload matrix mode".into()),
        }
    }

    fn concurrency(self) -> &'static [usize] {
        match self {
            Self::Smoke => &[1, 8],
            Self::Full => &[1, 8, 32, 64, 128],
            Self::Telemetry => &[1, 32, 128],
        }
    }

    fn control_concurrency(self) -> &'static [usize] {
        match self {
            Self::Smoke => &[1, 64, 128],
            Self::Full | Self::Telemetry => self.concurrency(),
        }
    }

    fn repeats(self) -> usize {
        match self {
            Self::Smoke => 1,
            Self::Full | Self::Telemetry => 3,
        }
    }

    fn warmup(self) -> Duration {
        match self {
            Self::Smoke => Duration::from_millis(200),
            Self::Full | Self::Telemetry => Duration::from_millis(800),
        }
    }

    fn interval(self) -> Duration {
        match self {
            Self::Smoke => Duration::from_millis(400),
            Self::Full | Self::Telemetry => Duration::from_secs(3),
        }
    }

    fn inventories(self) -> &'static [usize] {
        match self {
            Self::Smoke => &[16, 32, 64],
            Self::Full => &[1_000, 10_000, 100_000],
            Self::Telemetry => &[],
        }
    }

    fn extra_identities(self) -> usize {
        match self {
            Self::Smoke => 2,
            Self::Full => EXTRA_CLIENTS,
            Self::Telemetry => 0,
        }
    }
}

pub enum Workload {
    Traffic,
    SeedBackup,
    RecipientBackup,
}

impl Workload {
    pub fn parse(input: &str) -> Result<Self, Error> {
        match input {
            "traffic" => Ok(Self::Traffic),
            "backup-seed" => Ok(Self::SeedBackup),
            "backup-recipient" => Ok(Self::RecipientBackup),
            _ => Err("unknown Windows benchmark workload".into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        self,
        mode: Mode,
        ipc: Endpoint,
        mtls: Endpoint,
        address: &str,
        certs: &Path,
        process: Process,
        backup_dir: &Path,
        evidence: &mut Evidence,
    ) -> Result<(), Error> {
        let ipc = Session::login(ipc, "ipc").await?;
        ipc.create_key(SIGN_KEY, "ML-DSA-65", "sign-verify").await?;
        ipc.create_key(ENCRYPT_KEY, "AES-256-GCM", "encrypt-decrypt")
            .await?;
        let mut matrix = Matrix {
            mode,
            process,
            evidence,
        };
        match self {
            Self::Traffic => {
                let mtls = Session::login(mtls, "mtls").await?;
                matrix.traffic(&ipc, &mtls, address, certs).await?;
            }
            Self::SeedBackup | Self::RecipientBackup => {
                let kind = if matches!(self, Self::SeedBackup) {
                    "mek-seed"
                } else {
                    "pq-hpke"
                };
                let mtls = Session::login(mtls, "mtls").await?;
                matrix.backups(&ipc, &mtls, backup_dir, kind).await?;
            }
        }
        Ok(())
    }
}

struct Session {
    endpoint: Endpoint,
    token: Arc<Zeroizing<String>>,
}

impl Session {
    async fn login(endpoint: Endpoint, transport: &str) -> Result<Self, Error> {
        let mut connection = endpoint.connect().await?;
        let token = issue_lease(&mut connection, transport, "default").await?;
        Ok(Self {
            endpoint,
            token: Arc::new(token),
        })
    }

    async fn checked(&self, request: &Request) -> Result<Bytes, Error> {
        let mut connection = self.endpoint.connect().await?;
        request
            .checked(&mut connection, Some(self.token.as_str()))
            .await
    }

    fn load(&self, pooled: bool, requests: Vec<Request>) -> Load {
        Load {
            endpoint: self.endpoint.clone(),
            token: Arc::clone(&self.token),
            pooled,
            requests,
        }
    }

    async fn create_key(&self, alias: &str, alg: &str, usage: &str) -> Result<(), Error> {
        self.checked(&create_key(alias, alg, usage)?).await?;
        Ok(())
    }
}

async fn issue_lease(
    connection: &mut Connection,
    transport: &str,
    scope: &str,
) -> Result<Zeroizing<String>, Error> {
    #[derive(serde::Deserialize)]
    struct Reply {
        lease_token: String,
    }
    let reply = Request::post(
        &format!("/v1/auth/{transport}-login"),
        json!({"scope": scope, "ttl_secs": 3600}),
    )?
    .checked(connection, None)
    .await?;
    let reply: Reply = serde_json::from_slice(&reply)?;
    Ok(Zeroizing::new(reply.lease_token))
}

fn create_key(alias: &str, alg: &str, usage: &str) -> Result<Request, Error> {
    Request::post(
        "/v1/keys",
        json!({"alias": alias, "alg": alg, "usage": usage}),
    )
}

fn sign(alias: &str, size: usize) -> Result<Request, Error> {
    Request::post(
        "/v1/sign",
        json!({
            "key_ref": alias,
            "message_b64": B64.encode(vec![41u8; size]),
        }),
    )
}

fn encrypt(size: usize) -> Result<Request, Error> {
    Request::post(
        "/v1/encrypt",
        json!({
            "key_ref": ENCRYPT_KEY,
            "plaintext_b64": B64.encode(vec![73u8; size]),
        }),
    )
}

/// Seed through authenticated API requests using a bounded number of connections.
async fn seed<F>(session: &Session, first: usize, count: usize, request: F) -> Result<(), Error>
where
    F: Fn(usize) -> Result<Request, Error> + Send + Sync + 'static,
{
    let next = Arc::new(AtomicUsize::new(first));
    let request = Arc::new(request);
    let mut workers = JoinSet::new();
    // All fixture workers share the same peer's four request-body readers.
    for _ in 0..count.min(4) {
        let endpoint = session.endpoint.clone();
        let token = Arc::clone(&session.token);
        let next = Arc::clone(&next);
        let request = Arc::clone(&request);
        workers.spawn(async move {
            let mut connection = endpoint.connect().await?;
            loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= first + count {
                    return Ok::<_, Error>(());
                }
                request(index)?
                    .checked(&mut connection, Some(token.as_str()))
                    .await?;
            }
        });
    }
    while let Some(result) = workers.join_next().await {
        result??;
    }
    Ok(())
}

struct Matrix<'a> {
    mode: Mode,
    process: Process,
    evidence: &'a mut Evidence,
}

impl Matrix<'_> {
    async fn fixed(&mut self, load: &Load, dimensions: Value) -> Result<(), Error> {
        for &concurrency in self.mode.concurrency() {
            for repeat in 1..=self.mode.repeats() {
                let limit = self.mode.interval();
                let window = load.start(
                    self.process.clone(),
                    concurrency,
                    concurrency,
                    self.mode.warmup(),
                    limit,
                );
                measure::until(window.begin(), limit).await;
                let samples = window.finish().await?;
                self.interval(
                    dimensions.clone(),
                    concurrency,
                    repeat,
                    samples,
                    Value::Null,
                )?;
            }
        }
        Ok(())
    }

    fn interval(
        &mut self,
        dimensions: Value,
        concurrency: usize,
        repeat: usize,
        samples: Value,
        additional: Value,
    ) -> Result<(), Error> {
        let success = samples["successes"].as_u64().unwrap_or_default() > 0;
        self.evidence.record(json!({
            "type": "interval",
            "dimensions": dimensions,
            "concurrency": concurrency,
            "repeat": repeat,
            "warmup_ms": self.mode.warmup().as_millis(),
            "samples": samples,
            "additional": additional,
        }))?;
        if !success {
            return Err("measurement interval completed without successful requests".into());
        }
        Ok(())
    }

    async fn traffic(
        &mut self,
        ipc: &Session,
        mtls: &Session,
        address: &str,
        certs: &Path,
    ) -> Result<(), Error> {
        if matches!(self.mode, Mode::Telemetry) {
            for (operation, request) in [("sign", sign(SIGN_KEY, 64)?), ("encrypt", encrypt(64)?)] {
                ipc.checked(&request).await?;
                self.fixed(
                    &ipc.load(true, vec![request]),
                    json!({"workload": operation, "payload_bytes": 64,
                           "transport": "ipc", "connection": "pooled"}),
                )
                .await?;
            }
            return self.rotations(ipc, mtls).await;
        }
        // The envelope route has its own decoded cap; sign uses the common encoded body cap.
        let sign_max = ((MAX_RPC_REQUEST_BYTES - sign(SIGN_KEY, 0)?.body.len()) / 4) * 3;
        let cases = [
            ("sign", 64, sign(SIGN_KEY, 64)?),
            ("sign", sign_max, sign(SIGN_KEY, sign_max)?),
            ("encrypt", 64, encrypt(64)?),
            ("encrypt", MAX_CIPHERTEXT_LEN, encrypt(MAX_CIPHERTEXT_LEN)?),
        ];
        for (transport, session) in [("ipc", ipc), ("mtls", mtls)] {
            for (operation, bytes, request) in &cases {
                session.checked(request).await?;
                for pooled in [false, true] {
                    self.fixed(
                        &session.load(pooled, vec![request.clone()]),
                        json!({
                            "workload": operation,
                            "payload_bytes": bytes,
                            "transport": transport,
                            "connection": if pooled { "pooled" } else { "cold" },
                        }),
                    )
                    .await?;
                }
            }
        }
        self.rotations(ipc, mtls).await?;

        let mut seeded = 0;
        for &total in self.mode.inventories() {
            let started = Instant::now();
            seed(ipc, seeded, total - seeded, |index| {
                create_key(
                    &format!("dev/inventory/key-{index:06}"),
                    "AES-256-GCM",
                    "encrypt-decrypt",
                )
            })
            .await?;
            self.evidence.record(json!({
                "type": "fixture", "inventory_keys": total, "seed_seconds": started.elapsed().as_secs_f64()
            }))?;
            seeded = total;
            let page = Request::get("/v1/keys?page_size=128&search=inventory");
            let missing = Request::get("/v1/keys?page_size=128&search=bench-no-match");
            for (name, request) in [("first_page", page), ("no_match_scan", missing)] {
                self.fixed(
                    &ipc.load(true, vec![request]),
                    json!({
                        "workload": "list_keys", "query": name, "inventory_keys": total,
                        "transport": "ipc", "connection": "pooled",
                    }),
                )
                .await?;
            }
        }

        near_cap_leases(address, certs, self.mode.extra_identities()).await?;
        let metrics = ipc.checked(&Request::get("/metrics")).await?;
        let text = std::str::from_utf8(&metrics)?;
        let total: usize = text
            .lines()
            .find_map(|line| line.strip_prefix("kms_active_leases_total "))
            .ok_or("server did not return live lease count")?
            .parse()?;
        if !(self.mode.extra_identities() * 16 + 2..=4096).contains(&total) {
            return Err(format!("unexpected active lease count: {total}").into());
        }
        self.fixed(
            &ipc.load(true, vec![Request::get("/v1/leases")]),
            json!({"workload": "list_leases", "active_leases": total,
                   "transport": "ipc", "connection": "pooled"}),
        )
        .await?;
        Ok(())
    }

    async fn rotations(&mut self, session: &Session, coordinator: &Session) -> Result<(), Error> {
        for &concurrency in self.mode.control_concurrency() {
            for repeat in 1..=self.mode.repeats() {
                let alias = format!("dev/bench/rotation-{concurrency}-{repeat}");
                session
                    .create_key(&alias, "ML-DSA-65", "sign-verify")
                    .await?;
                let mut control = coordinator.endpoint.connect().await?;
                let load = session.load(true, vec![sign(&alias, 64)?]);
                let interval = self.mode.interval().max(Duration::from_secs(2));
                let window = load.start(
                    self.process.clone(),
                    concurrency,
                    concurrency.min(CONTROLLED_LOAD_LIMIT),
                    self.mode.warmup(),
                    interval,
                );
                let begin = window.begin();
                let mut rotation = tokio::time::interval_at(begin, Duration::from_millis(250));
                rotation.set_missed_tick_behavior(MissedTickBehavior::Skip);
                let mut timings_us = Vec::new();
                let mut error = None;
                for version in 1.. {
                    rotation.tick().await;
                    if Instant::now() >= begin + interval {
                        break;
                    }
                    let request = Request::post(
                        "/v1/rotate",
                        json!({
                            "key_ref": alias, "expected_active_version": version,
                        }),
                    )?;
                    let started = Instant::now();
                    match request
                        .checked(&mut control, Some(coordinator.token.as_str()))
                        .await
                    {
                        Ok(_) => timings_us.push(started.elapsed().as_micros()),
                        Err(e) => {
                            error = Some(e.to_string());
                            break;
                        }
                    }
                }
                let samples = window.finish().await?;
                self.interval(
                    json!({"workload": "sign_with_rotation", "transport": "ipc", "connection": "pooled",
                           "rotation_transport": "mtls"}),
                    concurrency, repeat, samples,
                    json!({"rotation_request_times_us": timings_us, "rotation_error": error}),
                )?;
                if timings_us.is_empty() || error.is_some() {
                    return Err("rotation did not complete successfully during the interval".into());
                }
            }
        }
        Ok(())
    }

    async fn backups(
        &mut self,
        session: &Session,
        coordinator: &Session,
        dir: &Path,
        kind: &str,
    ) -> Result<(), Error> {
        let mut fixture = BackupFixture {
            dir,
            kind,
            rows: 0,
            prefix: &[],
            next_archive: 0,
        };
        let load = session.load(true, vec![sign(SIGN_KEY, 64)?, encrypt(64)?]);
        for point in ARCHIVE_POINTS {
            let target = point.target_mib * MIB;
            fixture.fill(session, point).await?;
            let bytes = fixture.backup(coordinator).await?;
            self.evidence.record(json!({
                "type": "fixture", "backup_mode": kind, "archive_target_bytes": target,
                "calibrated_archive_bytes": bytes, "kv_rows": fixture.rows + fixture.prefix.len(),
                "prefix_kib": fixture.prefix,
            }))?;
            if bytes.abs_diff(target) > 10 * MIB {
                return Err(format!(
                    "archive calibration missed target {target} bytes (observed {bytes} bytes)"
                )
                .into());
            }
            for &concurrency in self.mode.control_concurrency() {
                for repeat in 1..=self.mode.repeats() {
                    let dimensions = |backup| {
                        json!({
                            "workload": "backup_interference", "backup_active": backup,
                            "backup_mode": kind, "archive_target_bytes": target,
                            "transport": "ipc", "connection": "pooled",
                            "backup_transport": "mtls",
                        })
                    };
                    let window = load.start(
                        self.process.clone(),
                        concurrency,
                        concurrency.min(CONTROLLED_LOAD_LIMIT),
                        self.mode.warmup(),
                        self.mode.interval(),
                    );
                    measure::until(window.begin(), self.mode.interval()).await;
                    self.interval(
                        dimensions(false),
                        concurrency,
                        repeat,
                        window.finish().await?,
                        Value::Null,
                    )?;

                    let window = load.start(
                        self.process.clone(),
                        concurrency,
                        concurrency.min(CONTROLLED_LOAD_LIMIT),
                        self.mode.warmup(),
                        Duration::from_secs(130),
                    );
                    let begin = window.begin();
                    sleep_until(begin).await;
                    let started = Instant::now();
                    let result = fixture.backup(coordinator).await;
                    let backup_elapsed = started.elapsed();
                    // Give short archives at least two samples in the Windows telemetry timer.
                    measure::until(begin, Duration::from_millis(55)).await;
                    let samples = window.finish().await?;
                    let archive_bytes = result?;
                    self.interval(
                        dimensions(true),
                        concurrency,
                        repeat,
                        samples,
                        json!({
                            "archive_bytes": archive_bytes,
                            "backup_seconds": backup_elapsed.as_secs_f64(),
                        }),
                    )?;
                }
            }
        }
        Ok(())
    }
}

async fn near_cap_leases(address: &str, certs: &Path, total: usize) -> Result<(), Error> {
    let mut workers = JoinSet::new();
    let next = Arc::new(AtomicUsize::new(0));
    for _ in 0..total.min(8) {
        let address = address.to_owned();
        let certs = certs.to_owned();
        let next = Arc::clone(&next);
        workers.spawn(async move {
            loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= total {
                    return Ok::<_, Error>(());
                }
                let mut connection = Endpoint::mtls_for(&address, &certs, index)?
                    .connect()
                    .await?;
                for scope in 0..16 {
                    issue_lease(&mut connection, "mtls", &format!("bench-{scope:02}")).await?;
                }
            }
        });
    }
    while let Some(result) = workers.join_next().await {
        result??;
    }
    Ok(())
}

struct BackupFixture<'a> {
    dir: &'a Path,
    kind: &'a str,
    rows: usize,
    prefix: &'static [usize],
    next_archive: u64,
}

struct ArchivePoint {
    target_mib: u64,
    rows: usize,
    prefix_kib: &'static [usize],
}

// The pinned redb snapshots grow in allocation steps. Prefix rows sort
// before the bulk rows, setting different growth steps for each archive size.
const ARCHIVE_POINTS: [ArchivePoint; 3] = [
    ArchivePoint {
        target_mib: 128,
        rows: 700,
        prefix_kib: &[60, 120, 245, 256],
    },
    ArchivePoint {
        target_mib: 384,
        rows: 2600,
        prefix_kib: &[15, 15, 30, 120],
    },
    ArchivePoint {
        target_mib: 500,
        rows: 3200,
        prefix_kib: &[60, 120, 245, 256],
    },
];

impl BackupFixture<'_> {
    async fn backup(&mut self, session: &Session) -> Result<u64, Error> {
        self.next_archive += 1;
        let output = self
            .dir
            .join(format!("trial-{:04}.rkmsbak", self.next_archive));
        let path = output
            .to_str()
            .ok_or("benchmark backup path is not UTF-8")?;
        let reply = session
            .checked(&Request::post("/v1/backup", json!({"output_path": path}))?)
            .await?;
        let manifest: Value = serde_json::from_slice(&reply)?;
        if manifest["manifest"]["backup_mode"].as_str() != Some(self.kind) {
            return Err("archive manifest mode did not match the fixture".into());
        }
        let bytes = std::fs::metadata(&output)?.len();
        std::fs::remove_file(output)?;
        Ok(bytes)
    }

    async fn fill(&mut self, session: &Session, point: ArchivePoint) -> Result<(), Error> {
        for index in 0..self.prefix.len() {
            let path = format!("/v1/kv/dev/bench/base-{index:02}");
            session
                .checked(&Request::new(Method::DELETE, &path, Bytes::new()))
                .await?;
        }
        for (index, &kib) in point.prefix_kib.iter().enumerate() {
            let path = format!("/v1/kv/dev/bench/base-{index:02}");
            let body = Bytes::from(vec![91; kib * 1024]);
            session
                .checked(&Request::new(Method::POST, &path, body))
                .await?;
        }
        self.prefix = point.prefix_kib;

        let payload = Bytes::from(vec![91; 120 * 1024]);
        seed(session, self.rows, point.rows - self.rows, move |index| {
            Ok(Request::new(
                Method::POST,
                &format!("/v1/kv/dev/bench/fill-{index:06}"),
                payload.clone(),
            ))
        })
        .await?;
        self.rows = point.rows;
        Ok(())
    }
}
