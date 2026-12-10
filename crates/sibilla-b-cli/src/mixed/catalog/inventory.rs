// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Read the schema-v6 inventory view and freeze its archive-member provenance.
use super::{
    ExtractArgs, Input, Member, Request, corpus_formats_sql, corpus_years_sql, sqlite_path,
    sqlite_readonly, sqlite_snapshot, valid_year, valid_zip_location,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sibilla_b_schema::{
    mixed::{ClamavStatus, FormatId},
    valid_sample_id,
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs::File,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

const SCHEMA_VERSION: &str = "6";
const MANIFEST_COLUMNS: &[&str] = &[
    "sha256",
    "year",
    "size_bytes",
    "detected_format",
    "bfsort_file_family",
    "mime_type",
    "original_extension",
    "mismatch_status",
    "mismatch_reason",
    "detection_confidence",
    "detector_version",
    "detector_evidence",
    "source_collection",
    "source_archive_date",
    "source_archive_name",
    "source_archive_url",
    "source_entry_name",
    "export_archive_name",
    "export_member_path",
    "is_malware",
    "export_archive_relative_path",
    "payload_available_locally",
    "clamav_detected",
    "clamav_signature",
];

#[derive(Deserialize)]
struct ManifestRow {
    sha256: String,
    year: Option<u16>,
    size_bytes: u64,
    detected_format: FormatId,
    is_malware: Option<u8>,
    clamav_detected: Option<u8>,
    export_archive_relative_path: PathBuf,
    export_member_path: String,
}

/// Validate the inventory version and snapshot one row per selected archive member.
pub(super) fn freeze(
    database: &Path,
    snapshot: &Path,
    root: &Path,
    args: &ExtractArgs,
) -> Result<BTreeMap<String, Request>> {
    let database = sqlite_path(database)?;
    let version = sqlite_readonly(&database)
        .arg("PRAGMA user_version;")
        .output()
        .context("run sqlite3 to read the inventory schema version")?;
    ensure!(
        version.status.success(),
        "could not read the inventory schema version: {}",
        String::from_utf8_lossy(&version.stderr).trim()
    );
    let version = std::str::from_utf8(&version.stdout)?.trim();
    ensure!(
        version == SCHEMA_VERSION,
        "expected inventory schema version {SCHEMA_VERSION}, found {version}"
    );

    let fields = MANIFEST_COLUMNS
        .iter()
        .map(|column| format!("'{column}', {column}"))
        .collect::<Vec<_>>()
        .join(", ");
    let formats = corpus_formats_sql(args);
    let years = corpus_years_sql(args, "year");
    let query = format!(
        "PRAGMA trusted_schema=OFF;
         SELECT json_object({fields})
         FROM sibilla_b_manifest
         WHERE detected_format IN ({formats}){years}
         ORDER BY year IS NULL, year, export_archive_relative_path, export_member_path, sha256,
                  source_collection, source_archive_date, source_archive_name, source_entry_name"
    );
    sqlite_snapshot(&database, snapshot, &query)?;
    requests(snapshot, root)
}

/// Group manifest rows by SHA-256 and retain alternative ZIP members in snapshot order.
fn requests(snapshot: &Path, root: &Path) -> Result<BTreeMap<String, Request>> {
    let mut requests = BTreeMap::<String, Request>::new();
    for (index, line) in BufReader::new(File::open(snapshot)?).lines().enumerate() {
        crate::interrupt::check()?;
        let row: ManifestRow = serde_json::from_str(&line?)
            .with_context(|| format!("invalid inventory manifest row {}", index + 1))?;
        ensure!(valid_sample_id(&row.sha256), "invalid inventory SHA-256");
        ensure!(row.year.is_none_or(valid_year), "invalid inventory year");
        ensure!(
            row.is_malware.is_none_or(|value| value <= 1),
            "invalid inventory is_malware flag"
        );
        let clamav_status = match row.clamav_detected {
            Some(1) => ClamavStatus::Detected,
            Some(0) => ClamavStatus::NoDetection,
            None => ClamavStatus::Unknown,
            _ => anyhow::bail!("invalid inventory clamav_detected flag"),
        };
        ensure!(
            valid_zip_location(&row.export_archive_relative_path, &row.export_member_path),
            "invalid ZIP archive or member path in inventory manifest"
        );
        let source = Input {
            path: root.join(row.export_archive_relative_path),
            member: Some(Member {
                name: row.export_member_path,
                size: row.size_bytes,
            }),
        };

        match requests.entry(row.sha256) {
            Entry::Vacant(slot) => {
                slot.insert(Request {
                    source,
                    alternate_sources: Vec::new(),
                    declared_format: Some(row.detected_format),
                    year: row.year,
                    clamav_status,
                    label: row.is_malware,
                    label_source: row.is_malware.map(|_| "sibilla_b_manifest".into()),
                    formats: [row.detected_format].into(),
                    occurrences: 1,
                });
            }
            Entry::Occupied(mut slot) => {
                let request = slot.get_mut();
                ensure!(
                    request
                        .source
                        .member
                        .as_ref()
                        .is_some_and(|member| member.size == row.size_bytes)
                        && request.declared_format == Some(row.detected_format)
                        && request.label == row.is_malware
                        && request.clamav_status == clamav_status,
                    "inconsistent sample metadata for inventory SHA-256 {}",
                    slot.key()
                );
                let request = slot.get_mut();
                request.occurrences += 1;
                if request.source != source && !request.alternate_sources.contains(&source) {
                    request.alternate_sources.push(source);
                }
            }
        }
    }
    Ok(requests)
}
