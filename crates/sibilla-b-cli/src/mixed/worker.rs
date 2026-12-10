// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Worker protocol and ordered extraction scheduling.
use super::{
    archive,
    catalog::{self, Request},
    checkpoint::Checkpoint,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sibilla_b_core::Worker;
use sibilla_b_output::{Row, mixed::ledger_schema};
use sibilla_b_schema::{
    Limits, Status,
    mixed::{FormatId, Observation},
};
use std::{
    path::{Path, PathBuf},
    sync::mpsc,
    time::Instant,
};

#[derive(Serialize, Deserialize)]
struct Job {
    sample_id: String,
    input: catalog::Input,
    alternate_sources: Vec<catalog::Input>,
    declared_format: Option<FormatId>,
    password_file: Option<PathBuf>,
    formats: Vec<FormatId>,
    limits: Limits,
}

/// Process archive or loose-file jobs and verify identity before static extraction.
pub(crate) fn worker() -> Result<()> {
    let mut reader = archive::Reader::default();
    sibilla_b_core::serve_jobs(|job: Job| {
        sibilla_b_core::set_cpu_budget(job.limits.timeout_seconds)?;
        let mut failure = None;
        for input in std::iter::once(&job.input).chain(&job.alternate_sources) {
            match read_verified(&mut reader, input, &job) {
                Ok(bytes) => {
                    let result = match job.declared_format {
                        Some(format) => {
                            sibilla_b_formats::observe_declared(&bytes, format, job.limits)
                        }
                        None => sibilla_b_formats::observe(&bytes, &job.formats, job.limits),
                    };
                    return Ok(result);
                }
                Err(reason) => {
                    failure.get_or_insert(reason);
                }
            }
        }
        let (stage, reason) = failure.context("worker job has no input outcome")?;
        Ok(Observation::failed(Status::Rejected, stage, reason))
    })
}

/// Verify a loose file or archive member before giving its bytes to a parser.
fn read_verified(
    reader: &mut archive::Reader,
    input: &catalog::Input,
    job: &Job,
) -> std::result::Result<Vec<u8>, (&'static str, &'static str)> {
    let bytes = reader
        .read(
            input,
            job.password_file.as_deref(),
            job.limits.max_size_bytes,
        )
        .map_err(|reason| ("read", reason))?;
    if bytes.len() as u64 > job.limits.max_size_bytes {
        return Err(("read", "size_limit"));
    }
    if format!("{:x}", Sha256::digest(&bytes)) != job.sample_id {
        return Err(("identity", "sample_id_mismatch"));
    }
    Ok(bytes)
}

/// Process requests in parallel and emit ledger rows in request order.
pub(super) fn visit_observations(
    requests: &[(String, Request)],
    workers: usize,
    limits: Limits,
    password_file: Option<&Path>,
    mut checkpoint: Option<&mut Checkpoint>,
    mut visit: impl FnMut(&str, &Request, Observation, u64) -> Result<Row>,
    ledger: &Path,
) -> Result<()> {
    let reused = checkpoint.as_deref().map_or(0, Checkpoint::reused);
    let remaining = &requests[reused..];
    let workers = workers.min(remaining.len());
    let executable = std::env::current_exe()?;
    std::thread::scope(|scope| {
        let mut receivers = Vec::with_capacity(workers);
        for index in 0..workers {
            let (tx, rx) = mpsc::sync_channel(2);
            receivers.push(rx);
            let executable = &executable;
            scope.spawn(move || {
                let mut worker = None;
                for (id, request) in remaining.iter().skip(index).step_by(workers) {
                    if crate::interrupt::requested() {
                        break;
                    }
                    let started = Instant::now();
                    let result =
                        extract_one(&mut worker, executable, id, request, limits, password_file);
                    if tx
                        .send((result, started.elapsed().as_millis() as u64))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        sibilla_b_output::write(
            ledger,
            ledger_schema(),
            requests.iter().enumerate().map(|(index, (id, request))| {
                crate::interrupt::check()?;
                let (observation, duration) = if index < reused {
                    checkpoint
                        .as_deref_mut()
                        .context("missing checkpoint")?
                        .read(index, id)?
                } else {
                    let result = receivers[(index - reused) % workers].recv();
                    crate::interrupt::check()?;
                    let (observation, duration) = result.context("worker results missing")?;
                    let observation = observation?;
                    if let Some(checkpoint) = checkpoint.as_deref_mut() {
                        checkpoint.write(index, id, &observation, duration)?;
                    }
                    (observation, duration)
                };
                visit(id, request, observation, duration)
            }),
        )
    })
}

/// Submit one request and discard the worker when its protocol or time budget fails.
fn extract_one(
    worker: &mut Option<Worker<Observation>>,
    executable: &Path,
    id: &str,
    request: &Request,
    limits: Limits,
    password_file: Option<&Path>,
) -> Result<Observation> {
    if worker.is_none() {
        *worker = Some(Worker::start_for(executable, "mixed-worker")?);
    }
    let job = Job {
        sample_id: id.into(),
        input: request.source.clone(),
        alternate_sources: request.alternate_sources.clone(),
        declared_format: request.declared_format,
        password_file: password_file.map(Path::to_path_buf),
        formats: request.formats.iter().copied().collect(),
        limits,
    };
    let active = worker.as_mut().context("worker unavailable")?;
    match active.submit(&job, limits.timeout_seconds) {
        Ok(result) => Ok(result),
        Err(failure) => {
            *worker = None;
            let (status, reason) = failure.outcome();
            Ok(Observation::failed(status, "worker", reason))
        }
    }
}
