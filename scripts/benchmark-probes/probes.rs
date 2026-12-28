//! Aggregate measurements for disposable benchmark builds.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BUCKETS: usize = 64 * 8;
const REPORT_PERIOD: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum Metric {
    ExecutorLagUs,
    LifecycleReadWaitUs,
    LifecycleReadHoldUs,
    LifecycleWriteWaitUs,
    LifecycleWriteHoldUs,
    RedbCommitUs,
    LedgerCommitUs,
    AuditSyncUs,
    AuditRecordsPerSync,
}

const NAMES: [&str; 9] = [
    "executor_lag_us",
    "lifecycle_read_wait_us",
    "lifecycle_read_hold_us",
    "lifecycle_write_wait_us",
    "lifecycle_write_hold_us",
    "redb_commit_us",
    "ledger_commit_us",
    "audit_sync_us",
    "audit_records_per_sync",
];

static ENABLED: AtomicBool = AtomicBool::new(false);
static HISTOGRAMS: [[AtomicU64; BUCKETS]; NAMES.len()] =
    [const { [const { AtomicU64::new(0) }; BUCKETS] }; NAMES.len()];

fn bucket(value: u64) -> usize {
    let shift = value.checked_ilog2().unwrap_or(0).saturating_sub(3);
    if shift == 0 {
        value as usize
    } else {
        (shift * 8) as usize + (value >> shift) as usize
    }
}

fn bucket_upper(index: usize) -> u64 {
    let shift = (index / 8).saturating_sub(1);
    let base = (index - shift * 8) as u64;
    (base << shift) | ((1 << shift) - 1)
}

fn observe(metric: Metric, value: u64) {
    HISTOGRAMS[metric as usize][bucket(value)].fetch_add(1, Relaxed);
}

pub fn observe_duration(metric: Metric, elapsed: Duration) {
    observe(
        metric,
        u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
    );
}

pub fn observe_value(metric: Metric, value: u64) {
    if ENABLED.load(Relaxed) {
        observe(metric, value);
    }
}

pub fn time<R>(metric: Metric, run: impl FnOnce() -> R) -> R {
    let start = ENABLED.load(Relaxed).then(Instant::now);
    let result = run();
    if let Some(start) = start {
        observe_duration(metric, start.elapsed());
    }
    result
}

/// Releases the original guard before adding the hold time to the histogram.
#[derive(Debug)]
pub struct TimedGuard<G> {
    guard: Option<G>,
    hold: Option<(Instant, Metric)>,
}

pub fn acquire<G, E>(
    wait: Metric,
    hold: Metric,
    lock: impl FnOnce() -> Result<G, E>,
) -> Result<TimedGuard<G>, E> {
    let start = ENABLED.load(Relaxed).then(Instant::now);
    let guard = lock()?;
    let hold = start.map(|start| {
        let acquired = Instant::now();
        observe_duration(wait, acquired.duration_since(start));
        (acquired, hold)
    });
    Ok(TimedGuard {
        guard: Some(guard),
        hold,
    })
}

impl<G> Drop for TimedGuard<G> {
    fn drop(&mut self) {
        drop(self.guard.take());
        if let Some((start, metric)) = self.hold {
            observe_duration(metric, start.elapsed());
        }
    }
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub fn start_reporting() -> io::Result<()> {
    let start = unix_ms();
    std::thread::Builder::new()
        .name("kms-bench-probes".into())
        .spawn(move || {
            let mut begin = start;
            loop {
                std::thread::sleep(REPORT_PERIOD);
                let end = unix_ms();
                if report(begin, end).is_err() {
                    return;
                }
                begin = end;
            }
        })?;
    ENABLED.store(true, Relaxed);
    Ok(())
}

fn report(begin: u128, end: u128) -> io::Result<()> {
    let mut counts = Vec::new();
    for (metric, hist) in NAMES.iter().zip(&HISTOGRAMS) {
        for (index, bucket) in hist.iter().enumerate() {
            if bucket.load(Relaxed) != 0 {
                let count = bucket.swap(0, Relaxed);
                counts.push(format!(r#"["{metric}",{},{count}]"#, bucket_upper(index)));
            }
        }
    }
    writeln!(
        io::stderr().lock(),
        r#"KMS_BENCH_PROBE_V1 {{"begin_unix_ms":{begin},"end_unix_ms":{end},"buckets":[{}]}}"#,
        counts.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_bounds_include_observations_and_keep_batch_sizes_exact() {
        for value in 0..16 {
            assert_eq!(bucket_upper(bucket(value)), value);
        }
        for exponent in 1..64 {
            let power = 1_u64 << exponent;
            for value in [power - 1, power, power + 1] {
                assert!(bucket(value) < BUCKETS);
                assert!(bucket_upper(bucket(value)) >= value);
            }
        }
        assert_eq!(bucket_upper(bucket(u64::MAX)), u64::MAX);
    }
}
