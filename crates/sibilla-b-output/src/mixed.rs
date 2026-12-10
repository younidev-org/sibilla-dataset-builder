// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Physical schemas for the mixed base package. Masks are kept outside the model input.
use crate::{
    Row,
    registry::{FeatureDescriptor, FeatureRole},
};
use anyhow::{Context, Result, ensure};
use arrow_schema::{DataType, Field, Schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sibilla_b_schema::{
    Extraction, Limits, Record, StreamMode,
    mixed::{Adapter, COMMON_SCHEMA, FormatId, Observation},
};
use std::sync::Arc;

/// Resolve the on-disk snapshot name for a supported catalog kind.
pub fn catalog_snapshot_name(kind: &str) -> Option<&'static str> {
    match kind {
        "requests" | "bfsort_sqlite" | "catalog_sqlite" | "files" => Some("catalog.jsonl"),
        "bfsort_query" => Some("catalog.json"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    pub id: String,
    pub data_type: String,
    pub unit: String,
    pub applicable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewMetadata {
    pub format: Option<FormatId>,
    pub feature_schema_id: String,
    pub columns: Vec<Column>,
    pub rows: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BaseMetadata {
    pub contract: String,
    pub format_registry: String,
    pub detector: String,
    pub extractor_version: String,
    pub catalog_snapshot: String,
    pub catalog_kind: String,
    pub common_schema_id: String,
    pub limits: Limits,
    pub extraction_profile_sha256: String,
    pub requested_identities: usize,
    pub views: std::collections::BTreeMap<String, ViewMetadata>,
    pub artifact_sha256: std::collections::BTreeMap<String, String>,
}

pub struct View {
    format: Option<FormatId>,
    schema_id: &'static str,
    fields: Vec<(Field, Column, String)>,
}

impl View {
    /// Build a feature view for the current schema of a resolved format.
    pub fn new(format: Option<FormatId>, limits: Limits, registry: &[FeatureDescriptor]) -> Self {
        let schema_id = format.and_then(FormatId::schema).unwrap_or(COMMON_SCHEMA);
        Self::build(format, limits, registry, schema_id)
    }

    /// Resolve a supported current or historical feature schema.
    pub fn for_schema(
        format: Option<FormatId>,
        limits: Limits,
        registry: &[FeatureDescriptor],
        schema: &str,
    ) -> Result<Self> {
        let current = format.and_then(FormatId::schema).unwrap_or(COMMON_SCHEMA);
        let schema_id = if schema == current {
            current
        } else if format == Some(FormatId::Docx) && schema == "docx-package-v2" {
            "docx-package-v2"
        } else if matches!(format, Some(FormatId::Doc | FormatId::Xls | FormatId::Ppt))
            && schema == "office-cfb-v2"
        {
            "office-cfb-v2"
        } else {
            format
                .and_then(FormatId::previous_feature_schema)
                .filter(|&previous| previous == schema)
                .context("unsupported feature view schema")?
        };
        Ok(Self::build(format, limits, registry, schema_id))
    }

    /// Select the ordered typed columns for a versioned view and extraction profile.
    fn build(
        format: Option<FormatId>,
        limits: Limits,
        registry: &[FeatureDescriptor],
        schema_id: &'static str,
    ) -> Self {
        let mut fields = Vec::new();
        for descriptor in registry {
            if descriptor.role != FeatureRole::Predictive || descriptor.id == "common.magic_present"
            {
                continue;
            }
            if !descriptor.id.starts_with("common.")
                && !(format == Some(FormatId::Pdf) && descriptor.id.starts_with("pdf."))
            {
                continue;
            }
            fields.push((
                Field::new(&descriptor.id, descriptor.data_type.clone(), true),
                Column {
                    id: descriptor.id.clone(),
                    unit: descriptor.unit.clone(),
                    data_type: descriptor.data_type.to_string(),
                    applicable: pdf_applicable(&descriptor.id, limits),
                },
                descriptor.exported_name.clone(),
            ));
        }
        if let Some((format, adapter)) =
            format.and_then(|f| f.adapter().map(|adapter| (f, adapter)))
        {
            let extended = format.previous_feature_schema().is_some()
                && Some(schema_id) == format.schema()
                || matches!(schema_id, "docx-package-v2" | "office-cfb-v2");
            for &(name, unit) in adapter.columns(extended) {
                if adapter == Adapter::Zip
                    && is_ooxml_field(name)
                    && !matches!(format, FormatId::Docx | FormatId::Xlsx | FormatId::Pptx)
                {
                    continue;
                }
                let macro_feature = matches!(
                    name,
                    "vba_present"
                        | "vba_source_module_count"
                        | "vba_auto_entry_token_count"
                        | "vba_launch_token_count"
                        | "vba_url_token_count"
                ) || name.starts_with("xlm_");
                if macro_feature && Some(schema_id) != format.schema()
                    || name.starts_with("xlm_") && format != FormatId::Xls
                {
                    continue;
                }
                let id = format!("{}.{name}", format.id());
                fields.push((
                    Field::new(&id, DataType::Int64, true),
                    Column {
                        id,
                        unit: unit.into(),
                        data_type: DataType::Int64.to_string(),
                        applicable: !(name.starts_with("external_")
                            || name == "executable_attachment_present"
                            || macro_feature)
                            || limits.stream_mode == StreamMode::Decoded,
                    },
                    name.into(),
                ));
            }
        }
        Self {
            format,
            schema_id,
            fields,
        }
    }

    /// Return the stable feature view name used in artifact paths.
    pub fn name(&self) -> &'static str {
        self.format.map_or("common", FormatId::id)
    }

    /// Return the version identifier of the selected feature schema.
    pub fn schema_id(&self) -> &'static str {
        self.schema_id
    }

    /// Describe the physical view, including ordered columns and row count.
    pub fn metadata(&self, rows: usize) -> ViewMetadata {
        ViewMetadata {
            format: self.format,
            feature_schema_id: self.schema_id().into(),
            columns: self
                .fields
                .iter()
                .map(|(_, spec, _)| spec.clone())
                .collect(),
            rows,
        }
    }

    /// Build the Arrow schema in the same order as the feature metadata.
    pub fn schema(&self) -> Arc<Schema> {
        Arc::new(Schema::new(
            std::iter::once(id())
                .chain(self.fields.iter().map(|(field, _, _)| field.clone()))
                .collect::<Vec<_>>(),
        ))
    }

    /// Combine available observations with explicit applicability and observation masks.
    pub fn row(&self, sample_id: &str, observation: Observation) -> Result<ViewRow> {
        let adapter = match observation.measurements {
            Some(measurements) => serde_json::to_value(measurements)?
                .as_object_mut()
                .and_then(|map| map.values_mut().next())
                .map(Value::take)
                .context("adapter emitted an invalid measurement block")?,
            None => Value::Null,
        };
        let legacy = crate::row(&Record {
            sample_id: None,
            label: None,
            file_format: self.name().into(),
            feature_schema_version: self.schema_id().into(),
            extractor_version: String::new(),
            original_relative_path: None,
            source_dataset: None,
            collection_id: None,
            extraction_duration_ms: 0,
            extraction: Extraction {
                status: observation.status,
                error_code: observation.reason,
                common_features: observation.common,
                format_features: observation.pdf.map(|features| *features),
            },
        })?;
        let mut values = Row::from([("sample_id".into(), json!(sample_id))]);
        let mut applicable = String::with_capacity(self.fields.len());
        let mut observed = String::with_capacity(self.fields.len());
        for (_, spec, source) in &self.fields {
            let value = if spec.applicable {
                legacy
                    .get(source)
                    .or_else(|| adapter.get(source))
                    .cloned()
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            applicable.push(if spec.applicable { '1' } else { '0' });
            observed.push(if value.is_null() { '0' } else { '1' });
            values.insert(spec.id.clone(), value);
        }
        Ok(ViewRow {
            values,
            applicable,
            observed,
        })
    }

    /// Check mask width and ensure the mask bits agree with declared applicability and supplied values.
    pub fn validate_masks(&self, values: &Row, applicable: &str, observed: &str) -> Result<()> {
        ensure!(
            applicable.len() == self.fields.len() && observed.len() == self.fields.len(),
            "mask width mismatch"
        );
        for ((_, spec, _), (applies, measured)) in self
            .fields
            .iter()
            .zip(applicable.bytes().zip(observed.bytes()))
        {
            let value = values
                .get(&spec.id)
                .context("feature value missing from row")?;
            ensure!(
                applies == if spec.applicable { b'1' } else { b'0' },
                "invalid applicability mask for {}",
                spec.id
            );
            ensure!(
                measured == if value.is_null() { b'0' } else { b'1' },
                "invalid observation mask for {}",
                spec.id
            );
            ensure!(
                applies == b'1' || measured == b'0',
                "inapplicable feature has a value"
            );
        }
        Ok(())
    }
}

/// Identify package measurements specific to Office Open XML files.
fn is_ooxml_field(name: &str) -> bool {
    matches!(
        name,
        "macro_part_count"
            | "embedded_part_count"
            | "relationship_part_count"
            | "external_relationship_count"
    )
}

/// Determine whether a PDF measurement is supported by the selected decode policy.
fn pdf_applicable(id: &str, limits: Limits) -> bool {
    let Some(field) = id.strip_prefix("pdf.") else {
        return true;
    };
    if matches!(
        field,
        "xref_table_count"
            | "duplicate_object_ids"
            | "inaccessible_objects"
            | "document_javascript_action_count"
    ) {
        return false;
    }
    if matches!(
        field,
        "images_decoded_bytes"
            | "images_dimension_mismatch_count"
            | "images_max_decoded_height"
            | "images_max_decoded_width"
    ) {
        return limits.decode_images;
    }
    if field.starts_with("decoded_stream_size_")
        || field.starts_with("supported_decoded_stream_size_")
        || matches!(
            field,
            "high_entropy_stream_ratio" | "image_stream_decode_skipped_count"
        )
        || (field.starts_with("malware_javascript_")
            && !matches!(
                field,
                "malware_javascript_count" | "malware_javascript_action_count"
            ))
        || (field.starts_with("malware_attachment_") && field != "malware_attachment_count")
    {
        return limits.stream_mode == StreamMode::Decoded;
    }
    true
}

#[derive(Serialize, Deserialize)]
pub struct ViewRow {
    pub values: Row,
    pub applicable: String,
    pub observed: String,
}

impl ViewRow {
    /// Project a feature observation into its sample key and two mask columns.
    pub fn masks(self) -> Result<Row> {
        Ok(Row::from([
            (
                "sample_id".into(),
                self.values
                    .get("sample_id")
                    .context("missing sample_id")?
                    .clone(),
            ),
            ("applicable".into(), json!(self.applicable)),
            ("observed".into(), json!(self.observed)),
        ]))
    }
}

/// Declare a required sample identity column for relational joins.
fn id() -> Field {
    Field::new("sample_id", DataType::Utf8, false)
}

/// Declare the typed layout of the applicability and observation table.
pub fn mask_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        id(),
        Field::new("applicable", DataType::Utf8, false),
        Field::new("observed", DataType::Utf8, false),
    ]))
}

/// Return the current outcome ledger schema.
pub fn ledger_schema() -> Arc<Schema> {
    ledger_schema_for(sibilla_b_schema::mixed::CONTRACT)
}

/// Return the outcome ledger layout for a supported base contract.
pub fn ledger_schema_for(contract: &str) -> Arc<Schema> {
    let mut fields = vec![
        id(),
        Field::new("label", DataType::Int64, true),
        Field::new("label_source", DataType::Utf8, true),
        Field::new("catalog_snapshot", DataType::Utf8, false),
        Field::new("catalog_occurrence_count", DataType::Int64, false),
        Field::new("catalog_format_candidates", DataType::Utf8, false),
        Field::new("format_id", DataType::Utf8, false),
        Field::new("format_family", DataType::Utf8, false),
        Field::new("format_registry", DataType::Utf8, false),
        Field::new("local_format_candidates", DataType::Utf8, false),
        Field::new("local_detector_evidence", DataType::Utf8, false),
        Field::new("local_mime_type", DataType::Utf8, true),
        Field::new("feature_schema_id", DataType::Utf8, true),
        Field::new("view_id", DataType::Utf8, true),
        Field::new("identity_verified", DataType::Boolean, false),
        Field::new("extraction_status", DataType::Utf8, false),
        Field::new("failure_stage", DataType::Utf8, true),
        Field::new("failure_reason", DataType::Utf8, true),
        Field::new("pdf_stream_decode_status", DataType::Utf8, true),
        Field::new("pdf_payload_status", DataType::Utf8, true),
        Field::new("duration_ms", DataType::Int64, false),
    ];
    if contract != sibilla_b_schema::mixed::LEGACY_CONTRACT {
        fields.extend([
            Field::new("is_malware", DataType::Boolean, true),
            Field::new("clamav_status", DataType::Utf8, false),
            Field::new("is_detected", DataType::Boolean, true),
            Field::new("year", DataType::Int64, true),
        ]);
    }
    Arc::new(Schema::new(fields))
}

/// Hash only settings that affect observations, independently of source and worker count.
pub fn profile(limits: Limits, extractor_version: &str) -> Value {
    profile_for(
        limits,
        extractor_version,
        sibilla_b_schema::mixed::CONTRACT,
        sibilla_b_schema::mixed::DETECTOR,
    )
}

/// Serialize a versioned observation policy for hashing and validation.
pub fn profile_for(
    limits: Limits,
    extractor_version: &str,
    contract: &str,
    detector: &str,
) -> Value {
    json!({
        "contract": contract,
        "registry": sibilla_b_schema::mixed::REGISTRY,
        "detector": detector,
        "common_schema_id": COMMON_SCHEMA,
        "extractor_version": extractor_version,
        "limits": limits,
    })
}
