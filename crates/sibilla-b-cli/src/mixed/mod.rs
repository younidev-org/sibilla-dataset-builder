// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

mod archive;
mod catalog;
use anyhow::{Context, Result, ensure};
use catalog::Request;
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sibilla_b_core::Worker;
use sibilla_b_output::{
    Row,
    mixed::{BaseMetadata, View, ViewRow, ledger_schema, mask_schema, profile},
    publish, registry,
};
use sibilla_b_schema::{
    Limits, Status, StreamMode,
    mixed::{COMMON_SCHEMA, CONTRACT, DETECTOR, FormatId, Observation, REGISTRY},
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    sync::mpsc,
    time::Instant,
};

const MIB: u64 = 1024 * 1024;

#[derive(Args)]
pub struct ExtractArgs {
    /// JSONL requests with one record per SHA-256
    #[arg(
        short = 'i',
        long,
        required_unless_present_any = ["bfsort_query", "bfsort_sqlite"],
        conflicts_with_all = ["bfsort_query", "bfsort_sqlite"]
    )]
    requests: Option<PathBuf>,
    /// Frozen output of BFsort query --json with occurrence rows
    #[arg(long)]
    bfsort_query: Option<PathBuf>,
    /// Combined BFsort SQLite catalog for the seven corpus formats
    #[arg(long, conflicts_with = "bfsort_query")]
    bfsort_sqlite: Option<PathBuf>,
    /// Optional file containing the authorized password for the BFsort ZIP exports
    #[arg(long, requires = "bfsort_sqlite")]
    password_file: Option<PathBuf>,
    /// Extra JSONL requests for loose files, such as benign samples
    #[arg(long, requires = "bfsort_sqlite")]
    additional_requests: Option<PathBuf>,
    /// Per-SHA-256 ClamAV verdicts in JSONL
    #[arg(long)]
    clamav_results: Option<PathBuf>,
    /// Root containing loose files, BFsort objects, or YEAR-malware-export directories
    #[arg(long)]
    root: PathBuf,
    /// Caller-supplied class for the BFsort catalog
    #[arg(long = "type", value_enum, conflicts_with = "requests")]
    label: Option<crate::Label>,
    /// New output directory
    #[arg(short, long)]
    output: PathBuf,
    /// Parallel parser processes
    #[arg(short = 'j', long, default_value_t = crate::default_workers() as u16, value_parser = clap::value_parser!(u16).range(1..=256))]
    workers: u16,
    #[command(flatten)]
    policy: Policy,
}

#[derive(Args)]
pub struct SchemaArgs {
    /// Format ID or common; omit to list all registered formats
    #[arg(short, long)]
    format: Option<String>,
    #[command(flatten)]
    policy: Policy,
}

#[derive(Args)]
struct Policy {
    /// Maximum input size per file
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u64).range(1..=256))]
    max_size_mb: u64,
    /// Per-file wall timeout in seconds
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout_seconds: u64,
    /// Decoded-byte budget per supported stage
    #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u64).range(1..=256))]
    max_decompressed_mb: u64,
    /// Structural observations or bounded optional decoding
    #[arg(long, default_value = "structural", value_parser = ["structural", "decoded"])]
    stream_mode: String,
    /// Enable the optional PDF JPEG decoding stage in decoded mode
    #[arg(long)]
    decode_images: bool,
}

impl Policy {
    fn limits(&self) -> Result<Limits> {
        let decoded = self.stream_mode == "decoded";
        ensure!(
            decoded || !self.decode_images,
            "--decode-images requires --stream-mode decoded"
        );
        Ok(Limits {
            max_size_bytes: self.max_size_mb * MIB,
            max_decompressed_bytes: self.max_decompressed_mb * MIB,
            timeout_seconds: self.timeout_seconds,
            stream_mode: if decoded {
                StreamMode::Decoded
            } else {
                StreamMode::Structural
            },
            decode_images: self.decode_images,
        })
    }
}

#[derive(Args)]
pub struct AssembleArgs {
    /// Base package produced by extract mixed
    #[arg(short, long)]
    base: PathBuf,
    /// Frozen JSONL assignments with sample_id, split and optional component_id
    #[arg(
        long,
        required_unless_present = "validation_year",
        conflicts_with = "validation_year"
    )]
    assignments: Option<PathBuf>,
    /// Start year for validation when deriving chronological splits
    #[arg(long, requires = "test_year")]
    validation_year: Option<u16>,
    /// Start year for the test split when deriving chronological splits
    #[arg(long, requires = "validation_year")]
    test_year: Option<u16>,
    /// New output directory
    #[arg(short, long)]
    output: PathBuf,
}

pub fn assemble(args: AssembleArgs, ui: &crate::ui::Ui) -> Result<()> {
    let progress = ui.progress("Validating base package and split assignments", None);
    if let Some(assignments) = args.assignments {
        sibilla_b_dataset::mixed::assemble(&args.base, &assignments, &args.output)?;
    } else {
        sibilla_b_dataset::mixed::assemble_chronological(
            &args.base,
            args.validation_year.context("validation year required")?,
            args.test_year.context("test year required")?,
            &args.output,
        )?;
    }
    progress.finish_and_clear();
    ui.success(&format!(
        "Split memberships published to {}",
        args.output.display()
    ));
    Ok(())
}

pub fn schema(args: SchemaArgs) -> Result<()> {
    let limits = args.policy.limits()?;
    let document = if let Some(name) = args.format {
        let format = if name == "common" {
            None
        } else {
            Some(FormatId::from_id(&name).context("unknown format ID")?)
        };
        let route = format.filter(|format| format.adapter().is_some());
        let view = View::new(route, limits, &registry::registry()?);
        json!({"contract": CONTRACT, "requested_format": name, "view_id": view.name(),
            "common_schema_id": COMMON_SCHEMA, "feature_schema_id": view.schema_id(),
            "profile": profile(limits, env!("CARGO_PKG_VERSION")),
            "columns": view.metadata(0).columns})
    } else {
        let formats: Vec<_> = FormatId::ALL.iter().map(|format|
            json!({"format_id": format, "family": format.family(), "feature_schema_id": format.schema(),
                "view_id": if format.adapter().is_some() { format.id() } else { "common" }})
        ).collect();
        json!({"contract": CONTRACT, "format_registry": REGISTRY, "formats": formats})
    };
    serde_json::to_writer_pretty(std::io::stdout().lock(), &document)?;
    println!();
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Job {
    sample_id: String,
    input: catalog::Input,
    password_file: Option<PathBuf>,
    formats: Vec<FormatId>,
    limits: Limits,
}

pub fn worker() -> Result<()> {
    let mut reader = archive::Reader::default();
    sibilla_b_core::serve_jobs(|job: Job| {
        sibilla_b_core::set_cpu_budget(job.limits.timeout_seconds)?;
        let bytes = match reader.read(
            &job.input,
            job.password_file.as_deref(),
            job.limits.max_size_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(reason) => return Ok(Observation::failed(Status::Rejected, "read", reason)),
        };
        if bytes.len() as u64 > job.limits.max_size_bytes {
            return Ok(Observation::failed(Status::Rejected, "read", "size_limit"));
        }
        if format!("{:x}", Sha256::digest(&bytes)) != job.sample_id {
            return Ok(Observation::failed(
                Status::Rejected,
                "identity",
                "sample_id_mismatch",
            ));
        }
        Ok(sibilla_b_formats::observe(&bytes, &job.formats, job.limits))
    })
}

pub fn run(args: ExtractArgs, ui: &crate::ui::Ui) -> Result<()> {
    let limits = args.policy.limits()?;
    let input_root = args.root.canonicalize().context("resolve sample root")?;
    ensure!(input_root.is_dir(), "--root must be a directory");
    let staging = publish::new_directory(&args.output)?;
    let root = staging.path();
    let label = match args.label {
        Some(crate::Label::Benign) => Some(0),
        Some(crate::Label::Malicious) => Some(1),
        _ => None,
    };
    let (kind, catalog_name) = if args.bfsort_sqlite.is_some() {
        ("bfsort_sqlite", "catalog.jsonl")
    } else if args.bfsort_query.is_some() {
        ("bfsort_query", "catalog.json")
    } else {
        ("requests", "catalog.jsonl")
    };
    let snapshot = root.join(catalog_name);
    let mut requests = match (args.requests, args.bfsort_query, args.bfsort_sqlite) {
        (Some(input), None, None) => {
            copy_synced(&input, &snapshot)?;
            catalog::requests(&snapshot, &input_root)?
        }
        (None, Some(input), None) => {
            copy_synced(&input, &snapshot)?;
            catalog::bfsort_query(&snapshot, &input_root, label)?
        }
        (None, None, Some(database)) => {
            catalog::snapshot_sqlite(&database, &snapshot)?;
            catalog::archive_requests(&snapshot, &input_root, label)?
        }
        _ => anyhow::bail!("exactly one catalog input is required"),
    };
    let mut artifacts = BTreeMap::new();
    if let Some(input) = args.additional_requests {
        let name = "additional-requests.jsonl";
        let snapshot = root.join(name);
        copy_synced(&input, &snapshot)?;
        for (id, request) in catalog::requests(&snapshot, &input_root)? {
            ensure!(
                request.formats.iter().copied().any(catalog::corpus_format),
                "additional requests must declare one of the seven corpus formats"
            );
            ensure!(
                requests.insert(id, request).is_none(),
                "duplicate SHA-256 across input catalogs"
            );
        }
        artifacts.insert(name.into(), publish::sha256(&snapshot)?);
    }
    let unmatched_verdicts = if let Some(input) = args.clamav_results {
        let name = "clamav.jsonl";
        let snapshot = root.join(name);
        copy_synced(&input, &snapshot)?;
        let unmatched = catalog::attach_clamav(&snapshot, &mut requests)?;
        artifacts.insert(name.into(), publish::sha256(&snapshot)?);
        unmatched
    } else {
        0
    };
    let snapshot_id = publish::sha256(&snapshot)?;
    let mut requests: Vec<_> = requests.into_iter().collect();
    if kind == "bfsort_sqlite" {
        // Reuse parsed ZIP directories across adjacent members in each worker.
        requests.sort_by(|(a_id, a), (b_id, b)| {
            (
                &a.source.path,
                a.source.member.as_ref().map(|m| &m.name),
                a_id,
            )
                .cmp(&(
                    &b.source.path,
                    b.source.member.as_ref().map(|m| &m.name),
                    b_id,
                ))
        });
    }
    let password_file = args
        .password_file
        .map(|path| path.canonicalize())
        .transpose()?;
    ensure!(
        !requests.is_empty(),
        "catalog contains no requested identities"
    );
    crate::interrupt::install()?;
    let features = registry::registry()?;
    let spool = tempfile::tempdir_in(root)?;
    let mut views = BTreeMap::new();
    let mut counts = BTreeMap::<String, usize>::new();
    let mut by_format = BTreeMap::<&str, Coverage>::new();
    let progress = ui.progress("Extracting static features", Some(requests.len() as u64));
    visit_observations(
        &requests,
        args.workers as usize,
        limits,
        password_file.as_deref(),
        |id, request, result, duration| {
            crate::interrupt::check()?;
            let ledger = ledger_row(id, request, &snapshot_id, &result, duration);
            let status = ledger["extraction_status"]
                .as_str()
                .context("invalid extraction status")?;
            *counts.entry(status.into()).or_default() += 1;
            by_format
                .entry(result.resolution.format.id())
                .or_default()
                .observe(request, status, result.usable());
            if result.usable() {
                let route = result.view();
                if let std::collections::btree_map::Entry::Vacant(slot) = views.entry(route) {
                    slot.insert(Spool::new(
                        spool.path(),
                        View::new(route, limits, &features),
                    )?);
                }
                views
                    .get_mut(&route)
                    .context("missing feature spool")?
                    .push(id, result)?;
            }
            progress.inc(1);
            Ok(ledger)
        },
        &root.join("outcomes.parquet"),
    )?;
    progress.finish_and_clear();
    let finalizing = ui.progress("Writing feature views and masks", Some(views.len() as u64));
    let mut metadata = BTreeMap::new();
    for (_, spool) in views {
        crate::interrupt::check()?;
        let name = spool.view.name().to_owned();
        let features = format!("features/{name}.parquet");
        let masks = format!("masks/{name}.parquet");
        metadata.insert(
            name,
            spool.publish(&root.join(&features), &root.join(&masks))?,
        );
        for path in [features, masks] {
            artifacts.insert(path.clone(), publish::sha256(&root.join(path))?);
        }
        finalizing.inc(1);
    }
    spool.close()?;
    finalizing.finish_and_clear();
    let usable: usize = metadata.values().map(|view| view.rows).sum();
    publish::json(
        &root.join("report.json"),
        &json!({
            "requested_identities": requests.len(), "usable_rows": usable,
            "catalog_occurrences": requests.iter().map(|(_, request)| request.occurrences).sum::<usize>(),
            "outcomes": counts, "policy": "retain_verified_common_features",
            "by_format": by_format,
            "unmatched_clamav_verdicts": unmatched_verdicts,
        }),
    )?;
    for path in [catalog_name, "outcomes.parquet", "report.json"] {
        artifacts.insert(path.into(), publish::sha256(&root.join(path))?);
    }
    let extractor_version = env!("CARGO_PKG_VERSION");
    publish::json(
        &root.join("base_metadata.json"),
        &BaseMetadata {
            contract: CONTRACT.into(),
            format_registry: REGISTRY.into(),
            detector: DETECTOR.into(),
            extractor_version: extractor_version.into(),
            catalog_snapshot: snapshot_id,
            catalog_kind: kind.into(),
            common_schema_id: COMMON_SCHEMA.into(),
            limits,
            extraction_profile_sha256: crate::config::fingerprint(&profile(
                limits,
                extractor_version,
            ))?,
            requested_identities: requests.len(),
            views: metadata,
            artifact_sha256: artifacts,
        },
    )?;
    crate::interrupt::check()?;
    publish::directory(staging, &args.output)?;
    ui.success(&format!(
        "Published {} outcomes and {usable} usable feature rows to {}",
        requests.len(),
        args.output.display()
    ));
    Ok(())
}

#[derive(Default, Serialize)]
struct Coverage {
    requested: usize,
    usable: usize,
    labels: BTreeMap<&'static str, usize>,
    outcomes: BTreeMap<String, usize>,
    clamav: BTreeMap<String, usize>,
}

impl Coverage {
    fn observe(&mut self, request: &Request, outcome: &str, usable: bool) {
        self.requested += 1;
        self.usable += usize::from(usable);
        let label = match request.label {
            Some(0) => "benign",
            Some(1) => "malicious",
            _ => "unknown",
        };
        *self.labels.entry(label).or_default() += 1;
        *self.outcomes.entry(outcome.into()).or_default() += 1;
        *self
            .clamav
            .entry(request.clamav_status.id().into())
            .or_default() += 1;
    }
}

fn copy_synced(source: &Path, destination: &Path) -> Result<()> {
    let mut source = File::open(source)?;
    ensure!(
        source.metadata()?.is_file(),
        "catalog must be a regular file"
    );
    let mut destination = File::create_new(destination)?;
    std::io::copy(&mut source, &mut destination)?;
    destination.sync_all()?;
    Ok(())
}

fn visit_observations(
    requests: &[(String, Request)],
    workers: usize,
    limits: Limits,
    password_file: Option<&Path>,
    mut visit: impl FnMut(&str, &Request, Observation, u64) -> Result<Row>,
    ledger: &Path,
) -> Result<()> {
    let workers = workers.min(requests.len());
    let executable = std::env::current_exe()?;
    std::thread::scope(|scope| {
        let mut receivers = Vec::with_capacity(workers);
        for index in 0..workers {
            let (tx, rx) = mpsc::sync_channel(2);
            receivers.push(rx);
            let executable = &executable;
            scope.spawn(move || {
                let mut worker = None;
                for (id, request) in requests.iter().skip(index).step_by(workers) {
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
                let result = receivers[index % workers].recv();
                crate::interrupt::check()?;
                let (observation, duration) = result.context("worker results missing")?;
                visit(id, request, observation?, duration)
            }),
        )
    })
}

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

fn ledger_row(
    id: &str,
    request: &Request,
    snapshot: &str,
    result: &Observation,
    duration: u64,
) -> Row {
    let resolution = &result.resolution;
    let view = result
        .usable()
        .then(|| result.view().map_or("common", FormatId::id));
    let schema = result.usable().then(|| {
        result
            .view()
            .and_then(FormatId::schema)
            .unwrap_or(COMMON_SCHEMA)
    });
    let catalog_formats = request
        .formats
        .iter()
        .map(|format| format.id())
        .collect::<Vec<_>>()
        .join("|");
    let local_formats = resolution
        .local_candidates
        .iter()
        .map(|format| format.id())
        .collect::<Vec<_>>()
        .join("|");
    let pdf = result.pdf.as_deref();
    BTreeMap::from([
        ("sample_id".into(), json!(id)),
        ("label".into(), json!(request.label)),
        (
            "is_malware".into(),
            json!(request.label.map(|label| label == 1)),
        ),
        ("clamav_status".into(), json!(request.clamav_status)),
        (
            "is_detected".into(),
            json!(request.clamav_status.is_detected()),
        ),
        ("year".into(), json!(request.year)),
        ("label_source".into(), json!(request.label_source)),
        ("catalog_snapshot".into(), json!(snapshot)),
        (
            "catalog_occurrence_count".into(),
            json!(request.occurrences),
        ),
        ("catalog_format_candidates".into(), json!(catalog_formats)),
        ("format_id".into(), json!(resolution.format)),
        ("format_family".into(), json!(resolution.format.family())),
        ("format_registry".into(), json!(REGISTRY)),
        ("local_format_candidates".into(), json!(local_formats)),
        (
            "local_detector_evidence".into(),
            json!(resolution.evidence.join("|")),
        ),
        ("local_mime_type".into(), json!(resolution.mime_type)),
        ("feature_schema_id".into(), json!(schema)),
        ("view_id".into(), json!(view)),
        ("identity_verified".into(), json!(result.common.is_some())),
        ("extraction_status".into(), json!(result.status)),
        ("failure_stage".into(), json!(result.failure_stage)),
        ("failure_reason".into(), json!(result.reason)),
        (
            "pdf_stream_decode_status".into(),
            json!(pdf.and_then(|pdf| pdf.stream_decode_status.as_deref())),
        ),
        (
            "pdf_payload_status".into(),
            json!(
                pdf.and_then(|pdf| pdf.malware.as_ref())
                    .map(|analysis| &analysis.payload_status)
            ),
        ),
        ("duration_ms".into(), Value::from(duration)),
    ])
}

struct Spool {
    view: View,
    writer: BufWriter<File>,
    path: PathBuf,
    count: usize,
}

impl Spool {
    fn new(directory: &Path, view: View) -> Result<Self> {
        let path = directory.join(view.name());
        let writer = BufWriter::new(File::create_new(&path)?);
        Ok(Self {
            view,
            writer,
            path,
            count: 0,
        })
    }

    fn push(&mut self, id: &str, observation: Observation) -> Result<()> {
        let row = self.view.row(id, observation)?;
        serde_json::to_writer(&mut self.writer, &row)?;
        writeln!(&mut self.writer)?;
        self.count += 1;
        Ok(())
    }

    fn publish(
        mut self,
        values: &Path,
        masks: &Path,
    ) -> Result<sibilla_b_output::mixed::ViewMetadata> {
        self.writer.flush()?;
        let rows = || -> Result<_> {
            Ok(BufReader::new(File::open(&self.path)?)
                .lines()
                .map(|line| -> Result<ViewRow> {
                    crate::interrupt::check()?;
                    Ok(serde_json::from_str(&line?)?)
                }))
        };
        sibilla_b_output::write(
            values,
            self.view.schema(),
            rows()?.map(|row| Ok(row?.values)),
        )?;
        sibilla_b_output::write(masks, mask_schema(), rows()?.map(|row| row?.masks()))?;
        Ok(self.view.metadata(self.count))
    }
}
