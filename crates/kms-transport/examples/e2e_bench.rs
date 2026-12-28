//! Drives release daemons from pinned revisions using the same measurement client.

#[path = "e2e_bench/client.rs"]
mod client;
#[path = "e2e_bench/measure.rs"]
mod measure;
#[path = "e2e_bench/probe_evidence.rs"]
mod probe_evidence;
#[path = "e2e_bench/workloads.rs"]
mod workloads;

use std::path::Path;

use client::{Endpoint, Error};
use workloads::{Mode, Workload};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("Benchmark: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, dir, count] if command == "certs" => {
            let count = count.parse::<usize>()?;
            if count > workloads::EXTRA_CLIENTS {
                return Err("too many ephemeral client identities".into());
            }
            println!("{}", client::generate_certs(Path::new(dir), count)?);
        }
        [command, log, traffic, output, ledger] if command == "probe-evidence" => {
            probe_evidence::write(
                Path::new(log),
                Path::new(traffic),
                Path::new(output),
                ledger.parse()?,
            )?;
        }
        [
            command,
            mode,
            workload,
            pipe,
            sid,
            address,
            certs,
            pid,
            backup,
            output,
        ] if command == "run" => {
            let mode = Mode::parse(mode)?;
            let workload = Workload::parse(workload)?;
            let ipc = Endpoint::ipc(pipe, sid)?;
            let mtls = Endpoint::mtls(address, Path::new(certs))?;
            let process = measure::Process::open(pid.parse()?)?;
            let mut evidence = measure::Evidence::create(Path::new(output))?;
            workload
                .run(
                    mode,
                    ipc,
                    mtls,
                    address,
                    Path::new(certs),
                    process,
                    Path::new(backup),
                    &mut evidence,
                )
                .await?;
        }
        _ => {
            return Err(concat!(
                "usage: e2e_bench certs DIR EXTRA_CLIENTS | ",
                "e2e_bench run MODE WORKLOAD IPC SID ADDRESS CERT_DIR PID BACKUP_DIR OUTPUT_JSONL | ",
                "e2e_bench probe-evidence DAEMON_LOG TRAFFIC_JSONL OUTPUT_JSONL HAS_LEDGER"
            )
            .into());
        }
    }
    Ok(())
}
