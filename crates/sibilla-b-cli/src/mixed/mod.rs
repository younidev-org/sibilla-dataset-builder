// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

mod archive;
mod catalog;
mod checkpoint;
mod package;
mod worker;

use anyhow::{Context, Result, ensure};
use clap::{ArgGroup, Args};
use serde_json::json;
use sibilla_b_output::{
    mixed::{View, profile},
    publish, registry,
};
use sibilla_b_schema::{
    Limits, StreamMode,
    mixed::{COMMON_SCHEMA, CONTRACT, FormatId, REGISTRY},
};
use std::path::{Path, PathBuf};
pub(crate) use worker::worker;

const MIB: u64 = 1024 * 1024;

#[derive(Args)]
#[command(group(ArgGroup::new("source").required(true).args([
    "files", "requests", "bfsort_query", "bfsort_sqlite", "catalog_sqlite"
])))]
pub struct ExtractArgs {
    /// Read one regular file or recursively scan a directory
    #[arg(long, requires = "label")]
    files: Option<PathBuf>,
    /// JSONL requests with one record per SHA-256
    #[arg(short = 'i', long, requires = "root")]
    requests: Option<PathBuf>,
    /// Frozen output of BFsort query --json with occurrence rows
    #[arg(long, requires = "root")]
    bfsort_query: Option<PathBuf>,
    /// Combined BFsort SQLite catalog for supported corpus formats
    #[arg(long, requires = "root", group = "archive_source")]
    bfsort_sqlite: Option<PathBuf>,
    /// Sibilla inventory SQLite catalog (schema v6, sibilla_b_manifest)
    #[arg(long, requires = "root", group = "archive_source")]
    catalog_sqlite: Option<PathBuf>,
    /// Optional file containing the authorized password for ZIP exports
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// Extra JSONL requests for loose files, such as benign samples
    #[arg(long, requires = "archive_source")]
    additional_requests: Option<PathBuf>,
    /// Root for loose supplemental files (defaults to --root)
    #[arg(long, requires = "additional_requests")]
    additional_root: Option<PathBuf>,
    /// Select catalog formats (repeat or supply comma-separated IDs)
    #[arg(long = "format", value_delimiter = ',', value_parser = corpus_format, requires = "archive_source")]
    formats: Vec<FormatId>,
    /// Select catalog years (repeat or supply comma-separated years)
    #[arg(long = "year", value_delimiter = ',', value_parser = clap::value_parser!(u16).range(1900..=9999), requires = "archive_source")]
    years: Vec<u16>,
    /// Save checkpoints and reuse them when this command is repeated
    #[arg(long)]
    resume: bool,
    /// Per-SHA-256 ClamAV verdicts in JSONL
    #[arg(long, conflicts_with = "catalog_sqlite")]
    clamav_results: Option<PathBuf>,
    /// Root containing loose files, BFsort objects, or YEAR-malware-export directories
    #[arg(long, visible_alias = "archive-root", conflicts_with = "files")]
    root: Option<PathBuf>,
    /// Caller-supplied class for loose files or the BFsort catalog
    #[arg(long = "type", value_enum, conflicts_with_all = ["requests", "catalog_sqlite"])]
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

fn corpus_format(value: &str) -> std::result::Result<FormatId, String> {
    FormatId::from_id(value)
        .filter(|format| FormatId::CORPUS.contains(format))
        .ok_or_else(|| format!("unsupported corpus format: {value}"))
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
    /// Convert CLI budgets and decoding settings into a worker extraction profile.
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
    /// Base package produced by extract corpus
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

/// Publish frozen or year-based splits for a validated base package.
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

/// Print the format registry or the columns for the selected feature profile.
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
        json!({"contract": CONTRACT, "format_registry": REGISTRY, "corpus_formats": FormatId::CORPUS, "formats": formats})
    };
    serde_json::to_writer_pretty(std::io::stdout().lock(), &document)?;
    println!();
    Ok(())
}

/// Resolve runtime settings, extract into staging, and publish the completed base.
pub fn run(args: ExtractArgs, ui: &crate::ui::Ui) -> Result<()> {
    let limits = args.policy.limits()?;
    ensure!(
        args.password_file.is_none()
            || args.bfsort_sqlite.is_some()
            || args.catalog_sqlite.is_some(),
        "--password-file requires --catalog-sqlite or --bfsort-sqlite"
    );
    crate::interrupt::install()?;
    let staging = publish::new_directory(&args.output)?;
    let root = staging.path();
    let catalog = catalog::freeze(&args, root, limits.max_size_bytes, ui)?;
    let password_file = args
        .password_file
        .map(|path| path.canonicalize())
        .transpose()?;
    let mut checkpoint = args
        .resume
        .then(|| {
            checkpoint::Checkpoint::open(&args.output, &catalog, limits, password_file.as_deref())
        })
        .transpose()?;
    let result = package::write(
        root,
        catalog,
        args.workers as usize,
        limits,
        password_file.as_deref(),
        checkpoint.as_mut(),
        ui,
    );
    check_interruption(args.resume)?;
    let (requested, usable) = result?;
    publish::directory(staging, &args.output)?;
    if let Some(checkpoint) = checkpoint {
        checkpoint.complete()?;
    }
    ui.success(&format!(
        "Published {requested} outcomes and {usable} usable feature rows to {}",
        args.output.display()
    ));
    Ok(())
}

fn check_interruption(resume: bool) -> Result<()> {
    if resume {
        crate::interrupt::check_checkpointed()
    } else {
        crate::interrupt::check()
    }
}

fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
