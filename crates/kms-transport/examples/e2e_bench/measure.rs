use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, sleep_until};

use super::client::{Connection, Endpoint, Error};

pub struct Evidence(BufWriter<File>);

impl Evidence {
    pub fn create(path: &Path) -> Result<Self, Error> {
        let file = OpenOptions::new().write(true).create_new(true).open(path)?;
        Ok(Self(BufWriter::new(file)))
    }

    pub fn record(&mut self, row: Value) -> Result<(), Error> {
        serde_json::to_writer(&mut self.0, &row)?;
        self.0.write_all(b"\n")?;
        self.0.flush()?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct Request {
    pub method: Method,
    pub path: String,
    pub body: Bytes,
}

impl Request {
    pub fn get(path: &str) -> Self {
        Self::new(Method::GET, path, Bytes::new())
    }

    pub fn post(path: &str, body: Value) -> Result<Self, Error> {
        Ok(Self::new(
            Method::POST,
            path,
            serde_json::to_vec(&body)?.into(),
        ))
    }

    pub fn new(method: Method, path: &str, body: Bytes) -> Self {
        Self {
            method,
            path: path.into(),
            body,
        }
    }

    pub async fn send(
        &self,
        connection: &mut Connection,
        token: Option<&str>,
    ) -> Result<(StatusCode, Bytes), Error> {
        connection
            .request(self.method.clone(), &self.path, self.body.clone(), token)
            .await
    }

    pub async fn checked(
        &self,
        connection: &mut Connection,
        token: Option<&str>,
    ) -> Result<Bytes, Error> {
        let mut retries = 0;
        let (status, body) = loop {
            let (status, body, unadmitted) = connection
                .request_outcome(self.method.clone(), &self.path, self.body.clone(), token)
                .await?;
            // Only control traffic can wait out a correlated, unapplied admission rejection.
            if !unadmitted || retries == 20 {
                break (status, body);
            }
            retries += 1;
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        if !status.is_success() {
            let code = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("error")?
                        .as_str()
                        .filter(|code| {
                            code.len() <= 64
                                && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
                        })
                        .map(str::to_owned)
                });
            return Err(format!(
                "{} {} returned {status} ({})",
                self.method,
                self.path.split('?').next().unwrap_or_default(),
                code.as_deref().unwrap_or("no error code")
            )
            .into());
        }
        Ok(body)
    }
}

/// Thirty-two subdivisions per power of two, plus exact microsecond buckets below 64 µs.
#[derive(Default)]
struct Latency {
    buckets: BTreeMap<u64, u64>,
    count: u64,
}

impl Latency {
    fn push(&mut self, sample: Duration) {
        let micros = u64::try_from(sample.as_micros()).unwrap_or(u64::MAX);
        let shift = micros.checked_ilog2().unwrap_or(0).saturating_sub(5);
        let quantum = 1 << shift;
        let upper = (micros / quantum)
            .saturating_mul(quantum)
            .saturating_add(quantum - 1);
        *self.buckets.entry(upper).or_default() += 1;
        self.count += 1;
    }

    fn merge(&mut self, other: Self) {
        for (bound, count) in other.buckets {
            *self.buckets.entry(bound).or_default() += count;
        }
        self.count += other.count;
    }

    fn percentile(&self, percent: u64) -> Option<u64> {
        let mut remaining = (self.count * percent).div_ceil(100);
        if remaining == 0 {
            return None;
        }
        for (&bound, &count) in &self.buckets {
            if remaining <= count {
                return Some(bound);
            }
            remaining -= count;
        }
        None
    }

    fn percentiles(&self) -> Percentiles {
        Percentiles {
            p50: self.percentile(50),
            p95: self.percentile(95),
            p99: self.percentile(99),
        }
    }
}

#[derive(Serialize)]
struct Percentiles {
    p50: Option<u64>,
    p95: Option<u64>,
    p99: Option<u64>,
}

#[derive(Default)]
struct Samples {
    latency: Latency,
    by_route: BTreeMap<String, Latency>,
    completed_in_window: u64,
    response_bytes_max: usize,
    errors: BTreeMap<String, u64>,
}

impl Samples {
    fn merge(&mut self, other: Self) {
        self.latency.merge(other.latency);
        for (route, latency) in other.by_route {
            self.by_route.entry(route).or_default().merge(latency);
        }
        self.completed_in_window += other.completed_in_window;
        self.response_bytes_max = self.response_bytes_max.max(other.response_bytes_max);
        for (error, count) in other.errors {
            *self.errors.entry(error).or_default() += count;
        }
    }
}

#[derive(Clone)]
pub struct Load {
    pub endpoint: Endpoint,
    pub token: Arc<zeroize::Zeroizing<String>>,
    pub requests: Vec<Request>,
    pub pooled: bool,
}

pub struct Window {
    workers: JoinSet<Samples>,
    sampler: JoinHandle<Result<Telemetry, Error>>,
    begin: Instant,
    deadline: Instant,
    max_in_flight: usize,
    stopped: Arc<AtomicBool>,
}

impl Load {
    pub fn start(
        &self,
        process: Process,
        concurrency: usize,
        max_in_flight: usize,
        warmup: Duration,
        limit: Duration,
    ) -> Window {
        let begin = Instant::now() + warmup;
        let deadline = begin + limit;
        let stopped = Arc::new(AtomicBool::new(false));
        let dispatch =
            (max_in_flight < concurrency).then(|| Arc::new(Semaphore::new(max_in_flight)));
        let mut workers = JoinSet::new();
        for worker_index in 0..concurrency {
            let load = self.clone();
            let finished = Arc::clone(&stopped);
            let dispatch = dispatch.clone();
            workers.spawn(async move {
                let mut samples = Samples::default();
                let mut connection = None;
                let mut request_index = worker_index % load.requests.len();
                while Instant::now() < deadline && !finished.load(Ordering::Relaxed) {
                    let request = &load.requests[request_index];
                    request_index = (request_index + 1) % load.requests.len();
                    let started = Instant::now();
                    // Include time queued by the client in the observed latency.
                    let permit = if let Some(dispatch) = &dispatch {
                        let Ok(permit) = dispatch.acquire().await else {
                            break;
                        };
                        if Instant::now() >= deadline || finished.load(Ordering::Relaxed) {
                            break;
                        }
                        Some(permit)
                    } else {
                        None
                    };
                    let mut connected = false;
                    let reply = async {
                        if connection.is_none() {
                            connection = Some(load.endpoint.connect().await?);
                        }
                        connected = true;
                        let connection = connection.as_mut().ok_or("missing load connection")?;
                        request.send(connection, Some(load.token.as_str())).await
                    }
                    .await;
                    if !load.pooled || reply.is_err() {
                        connection = None;
                    }
                    drop(permit);
                    if started < begin {
                        continue;
                    }
                    match reply {
                        Ok((status, body)) if status.is_success() => {
                            let latency = started.elapsed();
                            samples.latency.push(latency);
                            if load.requests.len() > 1 {
                                if let Some(samples) = samples.by_route.get_mut(&request.path) {
                                    samples.push(latency);
                                } else {
                                    let mut route = Latency::default();
                                    route.push(latency);
                                    samples.by_route.insert(request.path.clone(), route);
                                }
                            }
                            if Instant::now() < deadline && !finished.load(Ordering::Relaxed) {
                                samples.completed_in_window += 1;
                            }
                            samples.response_bytes_max = samples.response_bytes_max.max(body.len());
                        }
                        Ok((status, _)) => {
                            *samples.errors.entry(status.to_string()).or_default() += 1;
                        }
                        Err(_) => {
                            let tag = if connected {
                                "response_transport"
                            } else {
                                "connect"
                            };
                            *samples.errors.entry(tag.into()).or_default() += 1;
                            // Keep immediate connection failures from creating a tight loop.
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
                samples
            });
        }
        let sampler = tokio::spawn(Telemetry::sample(
            process,
            begin,
            deadline,
            Arc::clone(&stopped),
        ));
        Window {
            workers,
            sampler,
            begin,
            deadline,
            max_in_flight,
            stopped,
        }
    }
}

impl Window {
    pub fn begin(&self) -> Instant {
        self.begin
    }

    pub async fn finish(mut self) -> Result<Value, Error> {
        let now = Instant::now();
        let elapsed = now.min(self.deadline).saturating_duration_since(self.begin);
        let begin_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .saturating_sub(now.saturating_duration_since(self.begin))
            .as_millis();
        self.stopped.store(true, Ordering::Relaxed);
        let mut samples = Samples::default();
        while let Some(result) = self.workers.join_next().await {
            samples.merge(result?);
        }
        let telemetry = self.sampler.await??;
        let by_route: BTreeMap<_, _> = samples
            .by_route
            .iter()
            .map(|(route, latency)| {
                (
                    route,
                    json!({"successes": latency.count, "latency_us_upper": latency.percentiles()}),
                )
            })
            .collect();
        Ok(json!({
            "seconds": elapsed.as_secs_f64(),
            "begin_unix_ms": begin_unix_ms,
            "end_unix_ms": begin_unix_ms + elapsed.as_millis(),
            "max_in_flight": self.max_in_flight,
            "successes": samples.latency.count,
            "successes_completed_in_window": samples.completed_in_window,
            "successes_per_second": samples.completed_in_window as f64 / elapsed.as_secs_f64(),
            "errors": samples.errors,
            "successful_latency_us_upper": samples.latency.percentiles(),
            "successful_latency_by_route": by_route,
            "max_successful_response_bytes": samples.response_bytes_max,
            "daemon_sampled_peak_working_set_bytes": telemetry.peak_working_set,
            "client_executor_lag_us_upper": telemetry.lag.percentiles(),
            "daemon_process_io": telemetry.last_io.zip(telemetry.first_io).map(|(last, first)| {
                json!({
                    "read_operations": last.read.saturating_sub(first.read),
                    "write_operations": last.write.saturating_sub(first.write),
                    "other_operations": last.other.saturating_sub(first.other),
                })
            }),
            "telemetry_samples": telemetry.lag.count,
        }))
    }
}

#[derive(Default)]
struct Telemetry {
    peak_working_set: u64,
    lag: Latency,
    first_io: Option<IoCounts>,
    last_io: Option<IoCounts>,
}

impl Telemetry {
    async fn sample(
        process: Process,
        begin: Instant,
        deadline: Instant,
        stopped: Arc<AtomicBool>,
    ) -> Result<Self, Error> {
        let mut result = Self::default();
        let mut interval = tokio::time::interval_at(begin, Duration::from_millis(25));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let tick = interval.tick().await;
            let now = Instant::now();
            if now >= deadline || stopped.load(Ordering::Relaxed) {
                return Ok(result);
            }
            result.lag.push(now.saturating_duration_since(tick));
            let (rss, io) = process.sample()?;
            result.peak_working_set = result.peak_working_set.max(rss);
            if result.first_io.is_none() {
                result.first_io = io;
            }
            result.last_io = io;
        }
    }
}

pub async fn until(begin: Instant, duration: Duration) {
    sleep_until(begin + duration).await;
}

#[derive(Clone, Copy)]
struct IoCounts {
    read: u64,
    write: u64,
    other: u64,
}

#[cfg(windows)]
mod process {
    use super::{Arc, Error, IoCounts};
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, IO_COUNTERS, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    #[derive(Clone)]
    pub struct Process(Arc<OwnedHandle>);

    impl Process {
        pub fn open(pid: u32) -> Result<Self, Error> {
            // SAFETY: OpenProcess returns a fresh handle to the given PID with query/read rights.
            let handle =
                unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
            if handle.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: This is the sole owner of the successful OpenProcess result.
            Ok(Self(Arc::new(unsafe {
                OwnedHandle::from_raw_handle(handle)
            })))
        }

        pub(super) fn sample(&self) -> Result<(u64, Option<IoCounts>), Error> {
            let mut memory = PROCESS_MEMORY_COUNTERS::default();
            let mut io = IO_COUNTERS::default();
            let size = u32::try_from(std::mem::size_of_val(&memory))?;
            memory.cb = size;
            // SAFETY: The handle remains open and both outputs are writable for the full call.
            let ok = unsafe {
                K32GetProcessMemoryInfo(self.0.as_raw_handle(), &mut memory, size) != 0
                    && GetProcessIoCounters(self.0.as_raw_handle(), &mut io) != 0
            };
            if !ok {
                return Err(io::Error::last_os_error().into());
            }
            Ok((
                memory.WorkingSetSize as u64,
                Some(IoCounts {
                    read: io.ReadOperationCount,
                    write: io.WriteOperationCount,
                    other: io.OtherOperationCount,
                }),
            ))
        }
    }
}

#[cfg(unix)]
mod process {
    use super::{Error, IoCounts};

    #[derive(Clone)]
    pub struct Process(u32);

    impl Process {
        pub fn open(pid: u32) -> Result<Self, Error> {
            Ok(Self(pid))
        }

        pub(super) fn sample(&self) -> Result<(u64, Option<IoCounts>), Error> {
            let status = std::fs::read_to_string(format!("/proc/{}/status", self.0))?;
            let rss = status
                .lines()
                .find_map(|line| line.strip_prefix("VmRSS:"))
                .and_then(|line| line.split_whitespace().next())
                .ok_or("missing VmRSS in process status")?;
            Ok((rss.parse::<u64>()? * 1024, None))
        }
    }
}

pub use process::Process;

#[cfg(test)]
mod tests {
    use super::Latency;
    use std::time::Duration;

    #[test]
    fn nearest_rank_and_bucket_upper_bound() {
        let mut first = Latency::default();
        assert_eq!(first.percentile(99), None);
        first.push(Duration::from_micros(10));
        first.push(Duration::from_micros(20));

        let mut second = Latency::default();
        second.push(Duration::from_micros(65));
        second.push(Duration::from_micros(512));

        first.merge(second);
        assert_eq!(first.percentile(50), Some(20));
        assert_eq!(first.percentile(95), Some(527));
        assert_eq!(first.percentile(99), Some(527));
    }
}
