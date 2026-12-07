// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Join validated base feature views to externally frozen assignments by content identity.
mod base;

use anyhow::{Context, Result, ensure};
use arrow_schema::{DataType, Field, Schema};
use base::{Outcome, ValidatedBase};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sibilla_b_output::{Row, mixed::BaseMetadata, publish};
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
    let ValidatedBase { metadata, .. } = ValidatedBase::load(base)?;
    let report = serde_json::from_slice(&std::fs::read(base.join("report.json"))?)?;
    Ok((metadata, report))
}

/// Validate inputs and use the selected split policy to publish checked artifacts.
fn assemble_from(base: &Path, source: SplitSource<'_>, output: &Path) -> Result<()> {
    let staging = publish::new_directory(output)?;
    let ValidatedBase {
        metadata,
        metadata_bytes,
        outcomes,
    } = ValidatedBase::load(base)?;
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
