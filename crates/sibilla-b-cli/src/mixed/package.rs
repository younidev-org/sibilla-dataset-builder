// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Write an outcome ledger, format views and their metadata into a staged package.
use super::{
    catalog::{Catalog, Request},
    checkpoint::Checkpoint,
    worker::visit_observations,
};
use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use sibilla_b_output::{
    Row,
    mixed::{BaseMetadata, View, ViewRow, mask_schema, profile},
    publish, registry,
};
use sibilla_b_schema::{
    Limits,
    mixed::{COMMON_SCHEMA, CONTRACT, DETECTOR, FormatId, Observation, REGISTRY},
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};

/// Extract requests in catalog order and write the validated package layout.
pub(super) fn write(
    root: &Path,
    catalog: Catalog,
    workers: usize,
    limits: Limits,
    password_file: Option<&Path>,
    checkpoint: Option<&mut Checkpoint>,
    ui: &crate::ui::Ui,
) -> Result<(usize, usize)> {
    let Catalog {
        kind,
        snapshot_id,
        requests,
        mut artifacts,
        unmatched_verdicts,
    } = catalog;
    let features = registry::registry()?;
    let spool = tempfile::tempdir_in(root)?;
    let mut views = BTreeMap::new();
    let mut counts = BTreeMap::<String, usize>::new();
    let mut by_format = BTreeMap::<&str, Coverage>::new();
    let mut by_cohort = BTreeMap::<_, Coverage>::new();
    let progress = ui.progress("Extracting static features", Some(requests.len() as u64));
    visit_observations(
        &requests,
        workers,
        limits,
        password_file,
        checkpoint,
        |id, request, result, duration| {
            crate::interrupt::check()?;
            let status = result.status.id();
            let ledger = ledger_row(id, request, &snapshot_id, &result, duration);
            *counts.entry(status.into()).or_default() += 1;
            by_format
                .entry(result.resolution.format.id())
                .or_default()
                .observe(request, &result);
            let catalog_format = request.declared_format.or_else(|| {
                (request.formats.len() == 1)
                    .then(|| request.formats.first().copied())
                    .flatten()
            });
            by_cohort
                .entry((
                    catalog_format.unwrap_or(result.resolution.format).id(),
                    request.year,
                    request.label,
                    request.clamav_status.id(),
                ))
                .or_default()
                .observe(request, &result);
            if result.usable() {
                let route = result.view();
                let view = match views.entry(route) {
                    Entry::Occupied(slot) => slot.into_mut(),
                    Entry::Vacant(slot) => slot.insert(Spool::new(
                        spool.path(),
                        View::new(route, limits, &features),
                    )?),
                };
                view.push(id, result)?;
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
    let by_cohort: Vec<_> = by_cohort
        .into_iter()
        .map(|((format, year, is_malware, clamav_status), coverage)| {
            json!({
                "catalog_format": format, "year": year,
                "is_malware": is_malware.map(|label| label == 1), "clamav_status": clamav_status,
                "requested": coverage.requested, "usable": coverage.usable,
                "outcomes": coverage.outcomes, "failure_reasons": coverage.failure_reasons,
            })
        })
        .collect();
    publish::json(
        &root.join("report.json"),
        &json!({
            "requested_identities": requests.len(), "usable_rows": usable,
            "catalog_occurrences": requests.iter().map(|(_, request)| request.occurrences).sum::<usize>(),
            "outcomes": counts, "policy": "retain_verified_common_features",
            "by_format": by_format, "by_cohort": by_cohort,
            "unmatched_clamav_verdicts": unmatched_verdicts,
        }),
    )?;
    for path in ["outcomes.parquet", "report.json"] {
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
            extraction_profile_sha256: publish::fingerprint(&profile(limits, extractor_version))?,
            requested_identities: requests.len(),
            views: metadata,
            artifact_sha256: artifacts,
        },
    )?;
    Ok((requests.len(), usable))
}

#[derive(Default, Serialize)]
struct Coverage {
    requested: usize,
    usable: usize,
    labels: BTreeMap<&'static str, usize>,
    outcomes: BTreeMap<String, usize>,
    clamav: BTreeMap<String, usize>,
    failure_reasons: BTreeMap<String, usize>,
}

impl Coverage {
    /// Aggregate extraction, label, and scanner coverage for one outcome.
    fn observe(&mut self, request: &Request, result: &Observation) {
        self.requested += 1;
        self.usable += usize::from(result.usable());
        let label = match request.label {
            Some(0) => "benign",
            Some(1) => "malicious",
            _ => "unknown",
        };
        *self.labels.entry(label).or_default() += 1;
        *self.outcomes.entry(result.status.id().into()).or_default() += 1;
        if let Some(reasons) = &result.reason {
            for reason in reasons.split('|') {
                *self.failure_reasons.entry(reason.into()).or_default() += 1;
            }
        }
        *self
            .clamav
            .entry(request.clamav_status.id().into())
            .or_default() += 1;
    }
}

/// Build the outcome row separately from model feature values.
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
        ("extraction_status".into(), json!(result.status.id())),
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
    /// Open a scratch spool for one feature schema.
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

    /// Serialize one feature row and its masks to the spool.
    fn push(&mut self, id: &str, observation: Observation) -> Result<()> {
        let row = self.view.row(id, observation)?;
        serde_json::to_writer(&mut self.writer, &row)?;
        writeln!(&mut self.writer)?;
        self.count += 1;
        Ok(())
    }

    /// Stream a completed spool into its feature and mask Parquet tables.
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
