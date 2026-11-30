// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Join validated base feature views to externally frozen assignments by content identity.
use anyhow::{Context, Result, ensure};
use arrow_schema::{DataType, Field, Schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sibilla_b_output::{
    Row,
    mixed::{BaseMetadata, View, ledger_schema_for, mask_schema, profile_for},
    parquet_rows, publish,
};
use sibilla_b_schema::{
    Status,
    mixed::{
        COMMON_SCHEMA, CONTRACT, ClamavStatus, DETECTOR, FormatId, LEGACY_CONTRACT,
        LEGACY_DETECTOR, REGISTRY, SCAN_METADATA_CONTRACT,
    },
    valid_sample_id,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader},
    path::Path,
    sync::Arc,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    sample_id: String,
    split: Partition,
    component_id: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Partition {
    Train,
    Validation,
    Test,
}

impl Partition {
    const ALL: [Self; 3] = [Self::Train, Self::Validation, Self::Test];
    /// Return the stable partition name used in artifact paths.
    fn name(self) -> &'static str {
        match self {
            Self::Train => "train",
            Self::Validation => "validation",
            Self::Test => "test",
        }
    }
}

struct Outcome {
    label: Option<u64>,
    year: Option<u16>,
    clamav: ClamavStatus,
    format: FormatId,
    view: Option<FormatId>,
    usable: bool,
    seen: bool,
}

enum SplitSource<'a> {
    Frozen(&'a Path),
    Chronological {
        validation_year: u16,
        test_year: u16,
    },
}

/// Validate a base package and publish an externally frozen split manifest.
pub fn assemble(base: &Path, assignments: &Path, output: &Path) -> Result<()> {
    assemble_from(base, SplitSource::Frozen(assignments), output)
}

/// Derive and publish disjoint splits from the supplied year cutoffs.
pub fn assemble_chronological(
    base: &Path,
    validation_year: u16,
    test_year: u16,
    output: &Path,
) -> Result<()> {
    ensure!(
        (1900..=9999).contains(&validation_year)
            && (1900..=9999).contains(&test_year)
            && validation_year < test_year,
        "validation year must precede test year"
    );
    assemble_from(
        base,
        SplitSource::Chronological {
            validation_year,
            test_year,
        },
        output,
    )
}

/// Validate a base package and return its extraction report and declared views.
pub fn inspect(base: &Path) -> Result<(BaseMetadata, Value)> {
    let metadata = serde_json::from_slice(&std::fs::read(base.join("base_metadata.json"))?)?;
    validate_metadata(base, &metadata)?;
    validate_tables(base, &metadata)?;
    let report = serde_json::from_slice(&std::fs::read(base.join("report.json"))?)?;
    Ok((metadata, report))
}

/// Validate inputs and use the selected split policy to publish checked artifacts.
fn assemble_from(base: &Path, source: SplitSource<'_>, output: &Path) -> Result<()> {
    let staging = publish::new_directory(output)?;
    let metadata_bytes = std::fs::read(base.join("base_metadata.json"))?;
    let metadata: BaseMetadata = serde_json::from_slice(&metadata_bytes)?;
    validate_metadata(base, &metadata)?;
    let outcomes = validate_tables(base, &metadata)?;
    let (assignment_bytes, policy) = match source {
        SplitSource::Frozen(path) => (std::fs::read(path)?, json!({"kind": "frozen"})),
        SplitSource::Chronological {
            validation_year,
            test_year,
        } => (
            chronological_assignments(&outcomes, validation_year, test_year)?,
            json!({"kind": "chronological", "validation_year": validation_year, "test_year": test_year}),
        ),
    };
    let assignments = parse_assignments(&outcomes, &assignment_bytes)?;

    let rooted_output = staging.path();
    let split_schema = Arc::new(Schema::new(vec![
        Field::new("sample_id", DataType::Utf8, false),
        Field::new("split", DataType::Utf8, false),
        Field::new("component_id", DataType::Utf8, true),
        Field::new("is_malware", DataType::Boolean, false),
        Field::new("clamav_status", DataType::Utf8, false),
        Field::new("is_detected", DataType::Boolean, true),
        Field::new("year", DataType::Int64, true),
        Field::new("format_id", DataType::Utf8, false),
    ]));
    let mut files = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let mut split_coverage = BTreeMap::new();
    for split in Partition::ALL {
        let name = split.name();
        let path = format!("splits/{name}.parquet");
        let mut count = 0;
        let mut coverage = BTreeMap::<(&str, &str, &str), usize>::new();
        let rows = assignments
            .values()
            .filter(|assignment| assignment.split == split)
            .map(|assignment| {
                count += 1;
                let outcome = outcomes
                    .get(&assignment.sample_id)
                    .context("missing assigned outcome")?;
                let is_malware = outcome.label == Some(1);
                let label = if is_malware { "malicious" } else { "benign" };
                *coverage
                    .entry((outcome.format.id(), label, outcome.clamav.id()))
                    .or_default() += 1;
                Ok(Row::from([
                    ("sample_id".into(), json!(assignment.sample_id)),
                    ("split".into(), json!(name)),
                    ("component_id".into(), json!(assignment.component_id)),
                    ("is_malware".into(), json!(is_malware)),
                    ("clamav_status".into(), json!(outcome.clamav)),
                    ("is_detected".into(), json!(outcome.clamav.is_detected())),
                    ("year".into(), json!(outcome.year)),
                    ("format_id".into(), json!(outcome.format)),
                ]))
            });
        sibilla_b_output::write(&rooted_output.join(&path), split_schema.clone(), rows)?;
        files.insert(path.clone(), publish::sha256(&rooted_output.join(path))?);
        counts.insert(name, count);
        split_coverage.insert(name, coverage.into_iter().map(|((format, label, clamav), count)| {
            json!({"format_id": format, "label": label, "clamav_status": clamav, "count": count})
        }).collect::<Vec<_>>());
    }
    let labeled_usable = outcomes
        .values()
        .filter(|row| row.label.is_some() && row.usable)
        .count();
    publish::json(
        &rooted_output.join("dataset_metadata.json"),
        &json!({
            "contract": "sibilla-frozen-splits-v2",
            "split_policy": policy,
            "base_contract": metadata.contract,
            "base_metadata_sha256": format!("{:x}", Sha256::digest(&metadata_bytes)),
            "extraction_profile_sha256": metadata.extraction_profile_sha256,
            "assignments_sha256": format!("{:x}", Sha256::digest(&assignment_bytes)),
            "requested_identities": outcomes.len(),
            "labeled_usable": labeled_usable,
            "assigned": assignments.len(),
            "labeled_usable_unassigned": labeled_usable - assignments.len(),
            "assigned_with_component": assignments.values().filter(|row| row.component_id.is_some()).count(),
            "split_counts": counts,
            "split_coverage": split_coverage,
            "artifact_sha256": files,
        }),
    )?;
    publish::directory(staging, output)
}

/// Derive assignments for usable labeled rows with year evidence.
fn chronological_assignments(
    outcomes: &BTreeMap<String, Outcome>,
    validation_year: u16,
    test_year: u16,
) -> Result<Vec<u8>> {
    let mut rows = Vec::new();
    let mut partitions = BTreeSet::new();
    for (sample_id, outcome) in outcomes
        .iter()
        .filter(|(_, row)| row.usable && row.label.is_some())
    {
        let year = outcome
            .year
            .context("a usable labeled sample has no year")?;
        let split = if year < validation_year {
            Partition::Train
        } else if year < test_year {
            Partition::Validation
        } else {
            Partition::Test
        };
        partitions.insert(split);
        serde_json::to_writer(
            &mut rows,
            &Assignment {
                sample_id: sample_id.clone(),
                split,
                component_id: None,
            },
        )?;
        rows.push(b'\n');
    }
    ensure!(
        partitions.len() == 3,
        "chronological cutoffs must produce three nonempty splits"
    );
    Ok(rows)
}

/// Check assignment membership, uniqueness, and supplied component isolation.
fn parse_assignments(
    outcomes: &BTreeMap<String, Outcome>,
    assignment_bytes: &[u8],
) -> Result<BTreeMap<String, Assignment>> {
    let mut assignments = BTreeMap::new();
    let mut components = BTreeMap::new();
    for (index, line) in BufReader::new(assignment_bytes).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let assignment: Assignment = serde_json::from_str(&line)
            .with_context(|| format!("invalid frozen assignment on line {}", index + 1))?;
        let outcome = outcomes.get(&assignment.sample_id).with_context(|| {
            format!(
                "assignment on line {} refers to an unrequested identity",
                index + 1
            )
        })?;
        ensure!(
            outcome.label.is_some() && outcome.usable,
            "assignment on line {} lacks a usable labeled observation",
            index + 1
        );
        if let Some(component) = &assignment.component_id {
            ensure!(
                !component.trim().is_empty(),
                "component_id must be nonempty"
            );
            ensure!(
                *components
                    .entry(component.clone())
                    .or_insert(assignment.split)
                    == assignment.split,
                "a protected component crosses frozen splits"
            );
        }
        ensure!(
            assignments
                .insert(assignment.sample_id.clone(), assignment)
                .is_none(),
            "duplicate frozen assignment"
        );
    }
    ensure!(!assignments.is_empty(), "no frozen assignments");

    Ok(assignments)
}

/// Validate the extraction profile and verify the base artifact inventory and checksums.
fn validate_metadata(base: &Path, metadata: &BaseMetadata) -> Result<()> {
    ensure!(
        matches!(
            metadata.contract.as_str(),
            CONTRACT | SCAN_METADATA_CONTRACT | LEGACY_CONTRACT
        ) && metadata.format_registry == REGISTRY
            && metadata.common_schema_id == COMMON_SCHEMA
            && matches!(metadata.detector.as_str(), DETECTOR | LEGACY_DETECTOR),
        "unsupported mixed-format base package"
    );
    ensure!(metadata.requested_identities > 0, "empty base package");
    let expected_profile = publish::fingerprint(&profile_for(
        metadata.limits,
        &metadata.extractor_version,
        &metadata.contract,
        &metadata.detector,
    ))?;
    ensure!(
        metadata.extraction_profile_sha256 == expected_profile,
        "extraction profile fingerprint mismatch"
    );
    let catalog_name = match metadata.catalog_kind.as_str() {
        "requests" | "bfsort_sqlite" | "files" => "catalog.jsonl",
        "bfsort_query" => "catalog.json",
        _ => anyhow::bail!("unknown catalog snapshot type"),
    };
    ensure!(
        metadata.artifact_sha256.get(catalog_name) == Some(&metadata.catalog_snapshot),
        "catalog snapshot fingerprint mismatch"
    );
    let mut paths = BTreeSet::from([
        catalog_name.into(),
        "outcomes.parquet".into(),
        "report.json".into(),
    ]);
    for name in ["additional-requests.jsonl", "clamav.jsonl"] {
        if metadata.contract != LEGACY_CONTRACT && metadata.artifact_sha256.contains_key(name) {
            paths.insert(name.into());
        }
    }
    for (name, entry) in &metadata.views {
        let expected_name = entry.format.map_or("common", FormatId::id);
        ensure!(
            name == expected_name
                && entry.rows > 0
                && entry.format.is_none_or(|format| format.adapter().is_some()),
            "invalid feature view declaration"
        );
        paths.insert(format!("features/{name}.parquet"));
        paths.insert(format!("masks/{name}.parquet"));
    }
    ensure!(
        paths.len() == metadata.artifact_sha256.len(),
        "base artifact inventory mismatch"
    );
    for path in paths {
        let digest = metadata
            .artifact_sha256
            .get(&path)
            .context("missing artifact checksum")?;
        ensure!(
            valid_sample_id(digest) && publish::sha256(&base.join(&path))? == *digest,
            "base artifact checksum mismatch: {path}"
        );
    }
    Ok(())
}

/// Reconcile outcomes, feature rows, and observation masks by sample identity.
fn validate_tables(base: &Path, metadata: &BaseMetadata) -> Result<BTreeMap<String, Outcome>> {
    let mut outcomes = BTreeMap::new();
    for row in parquet_rows(
        &base.join("outcomes.parquet"),
        ledger_schema_for(&metadata.contract),
    )? {
        let row = row?;
        let id = sample_id(&row)?;
        ensure!(
            row["catalog_snapshot"].as_str() == Some(&metadata.catalog_snapshot)
                && row["format_registry"].as_str() == Some(REGISTRY),
            "outcome provenance mismatch"
        );
        let format: FormatId =
            serde_json::from_value(row["format_id"].clone()).context("invalid outcome format")?;
        ensure!(
            row["format_family"].as_str() == Some(format.family()),
            "outcome format family mismatch"
        );
        let status: Status = serde_json::from_value(row["extraction_status"].clone())
            .context("invalid outcome status")?;
        let verified = row["identity_verified"]
            .as_bool()
            .context("invalid outcome identity flag")?;
        let usable = matches!(status, Status::Success | Status::Partial);
        ensure!(
            usable == verified,
            "outcome usability and identity disagree"
        );
        let view = format.adapter().map(|_| format);
        let view_name = view.map_or("common", FormatId::id);
        if usable {
            ensure!(
                row["view_id"].as_str() == Some(view_name)
                    && metadata
                        .views
                        .get(view_name)
                        .is_some_and(|entry| row["feature_schema_id"].as_str()
                            == Some(&entry.feature_schema_id)),
                "outcome refers to an incompatible or missing feature view"
            );
        } else {
            ensure!(
                row["view_id"].is_null() && row["feature_schema_id"].is_null(),
                "unusable outcome refers to a feature view"
            );
        }
        let label = row["label"].as_u64();
        ensure!(
            row["label"].is_null() || matches!(label, Some(0 | 1)),
            "invalid base label"
        );
        let (year, clamav) = if metadata.contract != LEGACY_CONTRACT {
            let year = row["year"]
                .as_u64()
                .and_then(|year| u16::try_from(year).ok());
            let clamav: ClamavStatus = serde_json::from_value(row["clamav_status"].clone())?;
            ensure!(
                (row["year"].is_null() || year.is_some_and(|year| (1900..=9999).contains(&year)))
                    && row["is_malware"] == json!(label.map(|label| label == 1))
                    && row["is_detected"] == json!(clamav.is_detected()),
                "inconsistent outcome annotations"
            );
            (year, clamav)
        } else {
            (None, ClamavStatus::Unknown)
        };
        ensure!(
            outcomes
                .insert(
                    id.into(),
                    Outcome {
                        label,
                        year,
                        clamav,
                        format,
                        view,
                        usable,
                        seen: false
                    }
                )
                .is_none(),
            "duplicate outcome identity"
        );
    }
    ensure!(
        outcomes.len() == metadata.requested_identities,
        "unaccounted requested identities"
    );

    let descriptors = sibilla_b_output::registry::registry()?;
    for (name, entry) in &metadata.views {
        let view = View::for_schema(
            entry.format,
            metadata.limits,
            &descriptors,
            &entry.feature_schema_id,
        )?;
        ensure!(
            view.metadata(entry.rows) == *entry,
            "incompatible schema for view {name}"
        );
        let values = parquet_rows(
            &base.join(format!("features/{name}.parquet")),
            view.schema(),
        )?;
        let mut masks = parquet_rows(&base.join(format!("masks/{name}.parquet")), mask_schema())?;
        let mut count = 0;
        for row in values {
            let row = row?;
            let mask = masks.next().context("missing feature mask")??;
            let id = sample_id(&row)?;
            ensure!(
                id == sample_id(&mask)?,
                "feature and mask identities differ"
            );
            let outcome = outcomes.get_mut(id).context("feature row has no outcome")?;
            ensure!(
                outcome.usable && outcome.view == entry.format && !outcome.seen,
                "duplicate, unusable or incorrectly routed feature identity"
            );
            view.validate_masks(
                &row,
                string(&mask, "applicable")?,
                string(&mask, "observed")?,
            )?;
            ensure!(
                row.iter()
                    .any(|(name, value)| name.starts_with("common.") && !value.is_null()),
                "usable feature row lacks shared measurements"
            );
            outcome.seen = true;
            count += 1;
        }
        ensure!(
            masks.next().is_none() && count == entry.rows,
            "feature view row count mismatch"
        );
    }
    ensure!(
        outcomes.values().all(|row| row.usable == row.seen),
        "outcome lacks its feature row"
    );
    Ok(outcomes)
}

/// Read and validate the SHA-256 join key from one row.
fn sample_id(row: &Row) -> Result<&str> {
    let id = string(row, "sample_id")?;
    ensure!(valid_sample_id(id), "invalid sample_id in base package");
    Ok(id)
}

/// Read a required string field from a scalar table row.
fn string<'a>(row: &'a Row, field: &str) -> Result<&'a str> {
    row.get(field)
        .and_then(Value::as_str)
        .with_context(|| format!("missing {field}"))
}
