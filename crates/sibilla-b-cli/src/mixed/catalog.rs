// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sibilla_b_schema::{
    mixed::{ClamavStatus, FormatId},
    valid_sample_id,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
};

#[derive(Debug)]
pub(super) struct Request {
    pub source: Input,
    pub year: Option<u16>,
    pub clamav_status: ClamavStatus,
    pub label: Option<u8>,
    pub label_source: Option<String>,
    pub formats: BTreeSet<FormatId>,
    pub occurrences: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Input {
    pub path: PathBuf,
    pub member: Option<Member>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub(super) fn loose_files(
    input: &Path,
    snapshot: &Path,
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

/// Hash a regular input without retaining its bytes, enforcing the extraction size limit.
fn hash_sample(path: &Path, limit: u64) -> Result<String> {
    let file = sibilla_b_core::open_sample(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "not a regular file");
    ensure!(metadata.len() <= limit, "file exceeds --max-size-mb");
    let mut digest = Sha256::new();
    let count = std::io::copy(&mut file.take(limit + 1), &mut digest)?;
    ensure!(count <= limit, "file exceeds --max-size-mb");
    Ok(format!("{:x}", digest.finalize()))
}

/// Read JSONL manifest entries and validate sample identities, paths, and labels.
pub(super) fn requests(path: &Path, root: &Path) -> Result<BTreeMap<String, Request>> {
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
            clamav_status: ClamavStatus::Unknown,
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
pub(super) fn bfsort_query(
    path: &Path,
    root: &Path,
    label: Option<u8>,
) -> Result<BTreeMap<String, Request>> {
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
WHERE e.detected_format IN ({formats})
ORDER BY e.year, e.archive_path, e.path";

/// Freeze the relevant catalog projection of one read-only SQLite query.
pub(super) fn snapshot_sqlite(database: &Path, destination: &Path) -> Result<()> {
    let database = database.canonicalize().context("resolve SQLite catalog")?;
    ensure!(database.is_file(), "SQLite catalog must be a regular file");
    let snapshot = File::create_new(destination)?;
    let formats = FormatId::CORPUS
        .iter()
        .map(|format| format!("'{}'", format.id()))
        .collect::<Vec<_>>()
        .join(", ");
    let query = EXPORT_QUERY.replace("{formats}", &formats);
    let status = std::process::Command::new("sqlite3")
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
        .arg(query)
        .stdin(std::process::Stdio::null())
        .stdout(snapshot.try_clone()?)
        .status()
        .context("run sqlite3 to read the BFsort export catalog")?;
    ensure!(
        status.success(),
        "could not query the BFsort export catalog"
    );
    snapshot.sync_all()?;
    Ok(())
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
pub(super) fn archive_requests(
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
            relative(&row.archive)
                && row
                    .archive
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
                && relative(Path::new(&row.member))
                && !row.member.contains(['\\', '\0']),
            "invalid ZIP archive or member path in export catalog"
        );
        let request = requests.entry(row.sample_id).or_insert_with(|| Request {
            source: Input {
                path: root
                    .join(format!("{}-malware-export", row.year))
                    .join(row.archive),
                member: Some(Member {
                    name: row.member,
                    size: row.size,
                }),
            },
            year: Some(row.year),
            clamav_status: ClamavStatus::Unknown,
            label,
            label_source: label.map(|_| "bfsort_sqlite_cli_label".into()),
            formats: BTreeSet::new(),
            occurrences: row.occurrences,
        });
        ensure!(
            request
                .source
                .member
                .as_ref()
                .is_some_and(|m| m.size == row.size),
            "inconsistent size for the same SHA-256"
        );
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
pub(super) fn attach_clamav(
    snapshot: &Path,
    requests: &mut BTreeMap<String, Request>,
) -> Result<usize> {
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
            request.clamav_status = scan.status;
        } else {
            unmatched += 1;
        }
    }
    Ok(unmatched)
}
