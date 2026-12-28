use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::Deserialize;
use serde_json::json;

use super::client::Error;
use super::measure::Evidence;

const PREFIX: &str = "KMS_BENCH_PROBE_V1 ";
const COMMON_METRICS: [&str; 8] = [
    "executor_lag_us",
    "lifecycle_read_wait_us",
    "lifecycle_read_hold_us",
    "lifecycle_write_wait_us",
    "lifecycle_write_hold_us",
    "redb_commit_us",
    "audit_sync_us",
    "audit_records_per_sync",
];
const LEDGER_METRIC: &str = "ledger_commit_us";

#[derive(Deserialize)]
struct Interval {
    dimensions: Dimensions,
    concurrency: usize,
    repeat: usize,
    samples: Window,
}

#[derive(Deserialize)]
struct Dimensions {
    workload: String,
}

#[derive(Deserialize)]
struct Window {
    begin_unix_ms: u64,
    end_unix_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slice {
    begin_unix_ms: u64,
    end_unix_ms: u64,
    buckets: Vec<(String, u64, u64)>,
}

type Histogram = BTreeMap<u64, u64>;

pub fn write(log: &Path, traffic: &Path, output: &Path, ledger: bool) -> Result<(), Error> {
    let intervals = BufReader::new(File::open(traffic)?)
        .lines()
        .map(|line| Ok(serde_json::from_str::<Interval>(&line?)?))
        .collect::<Result<Vec<_>, Error>>()?;
    let observed: BTreeSet<_> = intervals
        .iter()
        .map(|row| {
            (
                row.dimensions.workload.as_str(),
                row.concurrency,
                row.repeat,
            )
        })
        .collect();
    let expected = ["sign", "encrypt", "sign_with_rotation"]
        .into_iter()
        .flat_map(|case| {
            [1, 32, 128]
                .into_iter()
                .flat_map(move |n| (1..=3).map(move |r| (case, n, r)))
        })
        .collect();
    if observed != expected || intervals.len() != observed.len() {
        return Err("incomplete focused traffic matrix for server probes".into());
    }

    let mut slices = Vec::<Slice>::new();
    for line in BufReader::new(File::open(log)?).lines() {
        let line = line?;
        if let Some(payload) = line.strip_prefix(PREFIX) {
            // Only output our numeric measurements, never other daemon log fields.
            let slice =
                serde_json::from_str::<Slice>(payload).map_err(|_| "invalid server probe row")?;
            if slice.end_unix_ms <= slice.begin_unix_ms
                || slices
                    .last()
                    .is_some_and(|last| last.end_unix_ms != slice.begin_unix_ms)
                || slice.buckets.iter().any(|(name, _, count)| {
                    *count == 0
                        || !(COMMON_METRICS.contains(&name.as_str())
                            || ledger && name == LEDGER_METRIC)
                })
            {
                return Err("invalid server probe slice sequence or metric".into());
            }
            slices.push(slice);
        }
    }

    let mut evidence = Evidence::create(output)?;
    let mut names = BTreeSet::new();
    for row in intervals {
        let mut histograms: BTreeMap<&str, Histogram> = BTreeMap::new();
        let mut covered_ms = 0;
        // Exclude boundary slices that may include warmup, drain, or another operation mix.
        for slice in slices.iter().filter(|slice| {
            slice.begin_unix_ms >= row.samples.begin_unix_ms
                && slice.end_unix_ms <= row.samples.end_unix_ms
        }) {
            covered_ms += slice.end_unix_ms - slice.begin_unix_ms;
            for (name, upper, count) in &slice.buckets {
                let total = histograms
                    .entry(name)
                    .or_default()
                    .entry(*upper)
                    .or_default();
                *total = total
                    .checked_add(*count)
                    .ok_or("server probe sample overflow")?;
            }
        }
        if covered_ms < 1_000 || !histograms.contains_key("executor_lag_us") {
            return Err("insufficient server probe coverage inside the traffic interval".into());
        }
        let mut metrics = BTreeMap::new();
        for (name, histogram) in histograms {
            let count = histogram
                .values()
                .try_fold(0_u64, |sum, &value| sum.checked_add(value))
                .ok_or("server probe sample overflow")?;
            metrics.insert(
                name,
                json!({
                    "count": count,
                    "p50_upper": percentile(&histogram, count, 50),
                    "p95_upper": percentile(&histogram, count, 95),
                    "p99_upper": percentile(&histogram, count, 99),
                    "buckets": histogram,
                }),
            );
            names.insert(name);
        }
        evidence.record(json!({
            "workload": row.dimensions.workload, "concurrency": row.concurrency, "repeat": row.repeat,
            "begin_unix_ms": row.samples.begin_unix_ms, "end_unix_ms": row.samples.end_unix_ms,
            "covered_ms": covered_ms, "metrics": metrics,
        }))?;
    }
    if !COMMON_METRICS.iter().all(|metric| names.contains(metric))
        || (ledger && !names.contains(LEDGER_METRIC))
    {
        return Err("server probe evidence lacks a required metric".into());
    }
    Ok(())
}

fn percentile(histogram: &Histogram, count: u64, percent: u128) -> Option<u64> {
    let mut rank = (u128::from(count) * percent).div_ceil(100);
    for (&bound, &hits) in histogram {
        if rank <= u128::from(hits) {
            return Some(bound);
        }
        rank -= u128::from(hits);
    }
    None
}
