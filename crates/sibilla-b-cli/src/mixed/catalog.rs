// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

mod inventory;

use super::ExtractArgs;
use crate::discovery::hash_sample;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sibilla_b_output::{mixed::catalog_snapshot_name, publish};
use sibilla_b_schema::{
    mixed::{ClamavStatus, FormatId},
    valid_sample_id,
};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Component, Path, PathBuf},
};

/// Frozen inputs and checksums needed to write one corpus package.
pub(super) struct Catalog {
    pub kind: &'static str,
    pub snapshot_id: String,
    pub requests: Vec<(String, Request)>,
    pub artifacts: BTreeMap<String, String>,
    pub unmatched_verdicts: usize,
}

#[derive(Clone, Copy)]
enum Source {
    Files,
    Requests,
    BfsortQuery,
    BfsortSqlite,
    Inventory,
}

impl Source {
    /// Return the catalog kind persisted in base metadata.
    fn kind(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Requests => "requests",
            Self::BfsortQuery => "bfsort_query",
            Self::BfsortSqlite => "bfsort_sqlite",
            Self::Inventory => "catalog_sqlite",
        }
    }
}

/// Stage the primary and optional manifests, then order requests for extraction.
pub(super) fn freeze(
    args: &ExtractArgs,
    staging: &Path,
    limit: u64,
    ui: &crate::ui::Ui,
) -> Result<Catalog> {
    let root = args
        .root
        .as_ref()
        .map(|path| path.canonicalize().context("resolve sample root"))
        .transpose()?;
    ensure!(
        root.as_ref().is_none_or(|path| path.is_dir()),
        "--root must be a directory"
    );
    let label = args.label.and_then(crate::Label::value);
    let (source, input) = [
        (Source::Files, &args.files),
        (Source::Requests, &args.requests),
        (Source::BfsortQuery, &args.bfsort_query),
        (Source::BfsortSqlite, &args.bfsort_sqlite),
        (Source::Inventory, &args.catalog_sqlite),
    ]
    .into_iter()
    .find_map(|(source, path)| path.as_ref().map(|path| (source, path)))
    .context("catalog input is required")?;
    let kind = source.kind();
    let name = catalog_snapshot_name(kind).context("unknown catalog snapshot type")?;
    let snapshot = staging.join(name);
    let sample_root = || root.as_deref().context("--root is required");
    let mut requests = match source {
        Source::Files => {
            let progress = ui.progress("Hashing input files", None);
            let checkpoint = args
                .resume
                .then(|| super::checkpoint::directory(&args.output))
                .transpose()?;
            let requests = loose_files(input, &snapshot, checkpoint.as_deref(), limit, label)?;
            progress.finish_and_clear();
            requests
        }
        Source::Requests => {
            copy_synced(input, &snapshot)?;
            requests(&snapshot, sample_root()?)?
        }
        Source::BfsortQuery => {
            copy_synced(input, &snapshot)?;
            bfsort_query(&snapshot, sample_root()?, label)?
        }
        Source::BfsortSqlite => {
            snapshot_sqlite(input, &snapshot, args)?;
            archive_requests(&snapshot, sample_root()?, label)?
        }
        Source::Inventory => inventory::freeze(input, &snapshot, sample_root()?, args)?,
    };
    let snapshot_id = publish::sha256(&snapshot)?;
    let mut artifacts = BTreeMap::from([(name.into(), snapshot_id.clone())]);

    if let Some(input) = &args.additional_requests {
        let name = "additional-requests.jsonl";
        let snapshot = staging.join(name);
        copy_synced(input, &snapshot)?;
        let additional_root = args
            .additional_root
            .as_ref()
            .map(|path| path.canonicalize().context("resolve supplemental root"))
            .transpose()?;
        let root = additional_root.as_deref().map_or_else(sample_root, Ok)?;
        ensure!(root.is_dir(), "supplemental root must be a directory");
        add_requests(&mut requests, &snapshot, root, args)?;
        artifacts.insert(name.into(), publish::sha256(&snapshot)?);
    }
    let unmatched_verdicts = if let Some(input) = &args.clamav_results {
        let name = "clamav.jsonl";
        let snapshot = staging.join(name);
        copy_synced(input, &snapshot)?;
        let unmatched = attach_clamav(&snapshot, &mut requests)?;
        artifacts.insert(name.into(), publish::sha256(&snapshot)?);
        unmatched
    } else {
        0
    };

    ensure!(
        !requests.is_empty(),
        "catalog contains no requested identities"
    );
    let mut requests: Vec<_> = requests.into_iter().collect();
    if matches!(source, Source::BfsortSqlite | Source::Inventory) {
        // Keep members of the same ZIP adjacent so workers reuse its directory.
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
    Ok(Catalog {
        kind,
        snapshot_id,
        requests,
        artifacts,
        unmatched_verdicts,
    })
}

/// Merge supplemental loose-file requests with distinct identities and corpus formats.
fn add_requests(
    all: &mut BTreeMap<String, Request>,
    snapshot: &Path,
    root: &Path,
    args: &ExtractArgs,
) -> Result<()> {
    for (id, request) in requests(snapshot, root)? {
        ensure!(
            request
                .formats
                .iter()
                .any(|format| FormatId::CORPUS.contains(format)),
            "additional requests must declare a supported corpus format"
        );
        // Allow undated supplemental samples in a selected archive-year cohort.
        if (!args.formats.is_empty() && !args.formats.iter().any(|f| request.formats.contains(f)))
            || request
                .year
                .is_some_and(|year| !args.years.is_empty() && !args.years.contains(&year))
        {
            continue;
        }
        ensure!(
            all.insert(id, request).is_none(),
            "duplicate SHA-256 across input catalogs"
        );
    }
    Ok(())
}

/// Copy a regular input manifest into the staged, durable snapshot.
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

#[derive(Debug, Serialize)]
pub(super) struct Request {
    pub source: Input,
    pub alternate_sources: Vec<Input>,
    pub declared_format: Option<FormatId>,
    pub year: Option<u16>,
    pub clamav_status: ClamavStatus,
    pub label: Option<u8>,
    pub label_source: Option<String>,
    pub formats: BTreeSet<FormatId>,
    pub occurrences: usize,
}

impl Request {
    /// Preserve catalog order while avoiding redundant reads of the same ZIP member.
    fn add_copy(&mut self, source: Input) -> Result<()> {
        ensure!(
            self.source.member.as_ref().map(|member| member.size)
                == source.member.as_ref().map(|member| member.size),
            "inconsistent size for the same SHA-256"
        );
        if self.source != source && !self.alternate_sources.contains(&source) {
            self.alternate_sources.push(source);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Input {
    pub path: PathBuf,
    pub member: Option<Member>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Member {
    pub name: String,
    pub size: u64,
}

/// Check that a manifest path is relative and contains only normal components.
fn relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestRow {
    sample_id: String,
    path: PathBuf,
    label: Option<u8>,
    label_source: Option<String>,
    year: Option<u16>,
    format_id: Option<FormatId>,
    #[serde(default)]
    clamav_status: ClamavStatus,
    #[serde(default)]
    occurrence_ids: Vec<String>,
}

#[derive(Deserialize)]
struct BfsortQuery {
    occurrences: usize,
    unique_objects: usize,
    rows: Vec<BfsortOccurrence>,
}

#[derive(Deserialize)]
struct BfsortOccurrence {
    sha256: String,
    occurrence_id: String,
    detection: BfsortDetection,
}

#[derive(Deserialize)]
struct BfsortDetection {
    detected_format: FormatId,
}

#[derive(Serialize)]
struct LooseEntry<'a> {
    sample_id: &'a str,
    path: &'a Path,
    label: Option<u8>,
}

/// Snapshot loose file identities and coalesce repeated content before scheduling workers.
fn loose_files(
    input: &Path,
    snapshot: &Path,
    checkpoint: Option<&Path>,
    limit: u64,
    label: Option<u8>,
) -> Result<BTreeMap<String, Request>> {
    let metadata = input.symlink_metadata()?;
    ensure!(
        metadata.is_file() || metadata.is_dir(),
        "input must be a regular file or directory"
    );
    let input = input.canonicalize()?;
    let input_root = if metadata.is_dir() {
        &input
    } else {
        input.parent().context("file has no parent directory")?
    };
    let staging = snapshot
        .parent()
        .context("missing staging directory")?
        .canonicalize()?;
    let paths = crate::discovery::files(&input, true, &staging, false)?;
    let mut requests = BTreeMap::new();
    let mut writer = BufWriter::new(File::create_new(snapshot)?);
    for path in paths {
        crate::interrupt::check()?;
        if checkpoint.is_some_and(|checkpoint| path.starts_with(checkpoint)) {
            continue;
        }
        let sample_id = hash_sample(&path, limit)
            .with_context(|| format!("could not identify {}", path.display()))?;
        serde_json::to_writer(
            &mut writer,
            &LooseEntry {
                sample_id: &sample_id,
                path: path.strip_prefix(input_root)?,
                label,
            },
        )
        .with_context(|| format!("could not snapshot {}", path.display()))?;
        writeln!(&mut writer)?;
        let request = requests.entry(sample_id).or_insert_with(|| Request {
            source: Input { path, member: None },
            year: None,
            alternate_sources: Vec::new(),
            declared_format: None,
            clamav_status: ClamavStatus::Unknown,
            label,
            label_source: label.map(|_| "files_cli_label".into()),
            formats: BTreeSet::new(),
            occurrences: 0,
        });
        request.occurrences += 1;
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(requests)
}

/// Read JSONL manifest entries and validate sample identities, paths, and labels.
fn requests(path: &Path, root: &Path) -> Result<BTreeMap<String, Request>> {
    let mut requests = BTreeMap::new();
    let mut occurrences = BTreeSet::new();
    for (index, line) in BufReader::new(File::open(path)?).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let row: RequestRow = serde_json::from_str(&line)
            .with_context(|| format!("invalid request on line {}", index + 1))?;
        ensure!(
            valid_sample_id(&row.sample_id),
            "invalid sample_id on line {}",
            index + 1
        );
        ensure!(
            row.label.is_none_or(|value| value <= 1),
            "invalid label on line {}",
            index + 1
        );
        ensure!(
            relative(&row.path),
            "request path must be relative to --root without traversal on line {}",
            index + 1
        );
        for occurrence in &row.occurrence_ids {
            ensure!(
                !occurrence.is_empty() && occurrences.insert(occurrence.clone()),
                "empty or duplicate occurrence_id"
            );
        }
        ensure!(
            row.year.is_none_or(valid_year),
            "invalid year on request line {}",
            index + 1
        );
        let request = Request {
            source: Input {
                path: root.join(row.path),
                member: None,
            },
            year: row.year,
            alternate_sources: Vec::new(),
            declared_format: None,
            clamav_status: row.clamav_status,
            label: row.label,
            label_source: row.label.and_then(|_| {
                row.label_source
                    .or_else(|| Some("requests_manifest".into()))
            }),
            formats: row.format_id.into_iter().collect(),
            occurrences: row.occurrence_ids.len(),
        };
        ensure!(
            requests.insert(row.sample_id, request).is_none(),
            "duplicate sample_id on line {}",
            index + 1
        );
    }
    Ok(requests)
}

/// Collapse BFsort occurrences by hash and resolve paths to the repository object store.
fn bfsort_query(path: &Path, root: &Path, label: Option<u8>) -> Result<BTreeMap<String, Request>> {
    let query: BfsortQuery = serde_json::from_reader(BufReader::new(File::open(path)?))
        .context("expected a BFsort query JSON export with occurrence rows")?;
    ensure!(
        query.occurrences == query.rows.len(),
        "BFsort occurrence count mismatch"
    );
    let mut requests = BTreeMap::new();
    let mut occurrences = BTreeSet::new();
    for row in query.rows {
        ensure!(
            valid_sample_id(&row.sha256),
            "invalid BFsort object SHA-256"
        );
        ensure!(
            valid_sample_id(&row.occurrence_id) && occurrences.insert(row.occurrence_id),
            "invalid or repeated BFsort occurrence identity"
        );
        let request = requests
            .entry(row.sha256.clone())
            .or_insert_with(|| Request {
                source: Input {
                    path: root
                        .join("objects")
                        .join(&row.sha256[..2])
                        .join(&row.sha256),
                    member: None,
                },
                year: None,
                alternate_sources: Vec::new(),
                declared_format: None,
                clamav_status: ClamavStatus::Unknown,
                label,
                label_source: label.map(|_| "bfsort_query_cli_label".into()),
                formats: BTreeSet::new(),
                occurrences: 0,
            });
        request.occurrences += 1;
        request.formats.insert(row.detection.detected_format);
    }
    ensure!(
        requests.len() == query.unique_objects,
        "BFsort unique object count mismatch"
    );
    Ok(requests)
}

/// Check whether a year can be used by the chronological split policy.
fn valid_year(year: u16) -> bool {
    (1900..=9999).contains(&year)
}

const EXPORT_QUERY: &str = "
PRAGMA trusted_schema=OFF;
WITH provenance AS (
    SELECT year, hash, count(*) AS occurrences, min(source_archive) AS source_archive
    FROM occurrences GROUP BY year, hash
)
SELECT json_object(
    'year', e.year, 'archive', e.archive_path, 'member', e.path,
    'sample_id', e.sha256, 'size', e.size, 'format_id', e.detected_format,
    'occurrences', coalesce(p.occurrences, 0),
    'source_archive', CASE WHEN p.occurrences = 1 THEN p.source_archive END,
    'original_entry_name', e.original_entry_name, 'mismatch_status', e.mismatch_status
)
FROM export_entries e LEFT JOIN provenance p ON p.year = e.year AND p.hash = e.sha256
WHERE e.detected_format IN ({formats}){years}
ORDER BY e.year, e.archive_path, e.path";

/// Start a read-only SQLite CLI invocation with a fixed, restricted environment.
fn sqlite_readonly(database: &Path) -> std::process::Command {
    let mut command = std::process::Command::new("sqlite3");
    command
        .args([
            "-batch",
            "-bail",
            "-readonly",
            "-safe",
            "-noheader",
            "-list",
            "-init",
            "/dev/null",
        ])
        .arg(database)
        .stdin(std::process::Stdio::null());
    command
}

/// Resolve the SQLite input before passing it to the CLI.
fn sqlite_path(database: &Path) -> Result<PathBuf> {
    let database = database.canonicalize().context("resolve SQLite catalog")?;
    ensure!(database.is_file(), "SQLite catalog must be a regular file");
    Ok(database)
}

/// Build the SQL filter from validated format IDs and integer years.
fn corpus_formats_sql(args: &ExtractArgs) -> String {
    let formats = if args.formats.is_empty() {
        FormatId::CORPUS
    } else {
        &args.formats
    };
    formats
        .iter()
        .map(|format| format!("'{}'", format.id()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn corpus_years_sql(args: &ExtractArgs, column: &str) -> String {
    if args.years.is_empty() {
        return String::new();
    }
    let years = args
        .years
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(" AND {column} IN ({years})")
}

/// Freeze a read-only query's JSONL results and sync the snapshot.
fn sqlite_snapshot(database: &Path, destination: &Path, query: &str) -> Result<()> {
    let snapshot = File::create_new(destination)?;
    let status = sqlite_readonly(database)
        .arg(query)
        .stdout(snapshot.try_clone()?)
        .status()
        .context("run sqlite3 to read the catalog")?;
    ensure!(status.success(), "could not query the SQLite catalog");
    snapshot.sync_all()?;
    Ok(())
}

/// Freeze the legacy BFsort export tables.
fn snapshot_sqlite(database: &Path, destination: &Path, args: &ExtractArgs) -> Result<()> {
    sqlite_snapshot(
        &sqlite_path(database)?,
        destination,
        &EXPORT_QUERY
            .replace("{formats}", &corpus_formats_sql(args))
            .replace("{years}", &corpus_years_sql(args, "e.year")),
    )
}

/// Validate the relative ZIP path and exact member name shared by both SQLite modes.
fn valid_zip_location(archive: &Path, member: &str) -> bool {
    relative(archive)
        && archive
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
        && !archive.as_os_str().as_encoded_bytes().contains(&0)
        && relative(Path::new(member))
        && !member.contains(['\\', '\0'])
}

#[derive(Deserialize)]
struct ExportEntry {
    year: u16,
    archive: PathBuf,
    member: String,
    sample_id: String,
    size: u64,
    format_id: FormatId,
    occurrences: usize,
}

/// Resolve selected SQLite export members to sorted ZIP paths and preserve their metadata.
fn archive_requests(
    snapshot: &Path,
    root: &Path,
    label: Option<u8>,
) -> Result<BTreeMap<String, Request>> {
    let mut requests = BTreeMap::<String, Request>::new();
    for (index, line) in BufReader::new(File::open(snapshot)?).lines().enumerate() {
        let row: ExportEntry = serde_json::from_str(&line?)
            .with_context(|| format!("invalid SQLite export row {}", index + 1))?;
        ensure!(
            valid_sample_id(&row.sample_id) && valid_year(row.year),
            "invalid SHA-256 or export year"
        );
        ensure!(
            valid_zip_location(&row.archive, &row.member),
            "invalid ZIP archive or member path in export catalog"
        );
        let source = Input {
            path: root
                .join(format!("{}-malware-export", row.year))
                .join(row.archive),
            member: Some(Member {
                name: row.member,
                size: row.size,
            }),
        };
        let request = match requests.entry(row.sample_id) {
            Entry::Vacant(slot) => slot.insert(Request {
                source,
                year: Some(row.year),
                alternate_sources: Vec::new(),
                declared_format: None,
                clamav_status: ClamavStatus::Unknown,
                label,
                label_source: label.map(|_| "bfsort_sqlite_cli_label".into()),
                formats: BTreeSet::new(),
                occurrences: row.occurrences,
            }),
            Entry::Occupied(slot) => {
                let request = slot.into_mut();
                request.add_copy(source)?;
                request
            }
        };
        request.formats.insert(row.format_id);
    }
    Ok(requests)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    sample_id: String,
    status: ClamavStatus,
}

/// Join scanner verdicts by SHA-256 and count verdicts outside the selected corpus.
fn attach_clamav(snapshot: &Path, requests: &mut BTreeMap<String, Request>) -> Result<usize> {
    let mut seen = BTreeSet::new();
    let mut unmatched = 0;
    for (index, line) in BufReader::new(File::open(snapshot)?).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let scan: Scan = serde_json::from_str(&line)
            .with_context(|| format!("invalid ClamAV record on line {}", index + 1))?;
        ensure!(
            valid_sample_id(&scan.sample_id),
            "invalid ClamAV sample_id on line {}",
            index + 1
        );
        ensure!(
            seen.insert(scan.sample_id.clone()),
            "duplicate ClamAV verdict for a sample"
        );
        if let Some(request) = requests.get_mut(&scan.sample_id) {
            if scan.status != ClamavStatus::Unknown {
                ensure!(
                    request.clamav_status == ClamavStatus::Unknown
                        || request.clamav_status == scan.status,
                    "conflicting ClamAV verdicts for {} on scan line {}",
                    scan.sample_id,
                    index + 1
                );
                request.clamav_status = scan.status;
            }
        } else {
            unmatched += 1;
        }
    }
    Ok(unmatched)
}
