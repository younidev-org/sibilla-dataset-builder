// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Reconcile the base package's artifact inventory, outcomes, features and masks.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sibilla_b_output::{
    Row,
    mixed::{
        BaseMetadata, View, catalog_snapshot_name, ledger_schema_for, mask_schema, profile_for,
    },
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
    path::Path,
};

pub(super) struct Outcome {
    pub(super) label: Option<u64>,
    pub(super) year: Option<u16>,
    pub(super) clamav: ClamavStatus,
    pub(super) format: FormatId,
    view: Option<FormatId>,
    pub(super) usable: bool,
    seen: bool,
}

pub(super) struct ValidatedBase {
    pub metadata: BaseMetadata,
    pub metadata_bytes: Vec<u8>,
    pub outcomes: BTreeMap<String, Outcome>,
}

impl ValidatedBase {
    /// Use the same metadata and table checks for inspection and split assembly.
    pub(super) fn load(base: &Path) -> Result<Self> {
        let metadata_bytes = std::fs::read(base.join("base_metadata.json"))?;
        let metadata = serde_json::from_slice(&metadata_bytes)?;
        validate_metadata(base, &metadata)?;
        let outcomes = validate_tables(base, &metadata)?;
        Ok(Self {
            metadata,
            metadata_bytes,
            outcomes,
        })
    }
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
    let catalog_name =
        catalog_snapshot_name(&metadata.catalog_kind).context("unknown catalog snapshot type")?;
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
