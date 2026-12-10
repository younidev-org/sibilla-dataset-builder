// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! PDF feature rows and their stable Arrow schema.
use crate::{Row, registry};
use anyhow::Result;
use arrow_schema::{DataType, Field, Schema};
use serde_json::Value;
use sibilla_b_schema::{PDF_OBSERVED_NAMES, PdfFeatures, Record};
use std::sync::Arc;

/// Flatten nested serialized fields into stable scalar table columns.
fn flatten(prefix: &str, value: Value, row: &mut Row) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                flatten(
                    &if prefix.is_empty() {
                        key
                    } else {
                        format!("{prefix}_{key}")
                    },
                    value,
                    row,
                );
            }
        }
        Value::Array(values) => {
            for (i, value) in values.into_iter().enumerate() {
                row.insert(format!("{prefix}_{i:03}"), value);
            }
        }
        value => {
            row.insert(prefix.to_owned(), value);
        }
    }
}
/// Convert an extraction record into feature and quality table columns.
pub fn row(record: &Record) -> Result<Row> {
    let mut row = Row::new();
    flatten("", serde_json::to_value(record)?, &mut row);
    let parse_status = if record
        .extraction
        .format_features
        .as_ref()
        .is_some_and(|p| p.page_count.is_some())
    {
        "parsed"
    } else if record.extraction.format_features.is_some() {
        "failed"
    } else if matches!(
        record.extraction.status,
        sibilla_b_schema::Status::Timeout | sibilla_b_schema::Status::Failed
    ) {
        "unavailable"
    } else {
        "not_attempted"
    };
    row.insert("extraction_parse_status".into(), Value::from(parse_status));
    let stage = match record.extraction.error_code.as_deref() {
        Some("size_limit" | "input_read_failed") => Some("read"),
        Some("invalid_magic") => Some("format"),
        Some(code) if code.starts_with("pdf_parse_") || code == "pdf_password_required" => {
            Some("parse")
        }
        Some(code)
            if code == "stream_measurement_unavailable"
                || code.split('|').all(|c| {
                    c.starts_with("pdf_analysis_")
                        || matches!(
                            c,
                            "invalid_filter_chain"
                                | "unsupported_stream_filter"
                                | "decode_budget_exceeded"
                                | "malformed_stream"
                                | "feature_depth_limit"
                                | "malware_analysis_incomplete"
                        )
                }) =>
        {
            Some("features")
        }
        Some("worker_timeout" | "worker_crash") => Some("worker"),
        _ => None,
    };
    row.insert(
        "extraction_failure_stage".into(),
        stage.map(Value::from).unwrap_or(Value::Null),
    );
    row.insert(
        "extraction_common_features_magic_present".into(),
        if record.extraction.common_features.is_some() {
            Value::Bool(record.extraction.format_features.is_some())
        } else {
            Value::Null
        },
    );
    row.retain(|key, _| {
        !matches!(
            key.as_str(),
            "extraction_common_features" | "extraction_format_features"
        )
    });
    Ok(row)
}
/// Build the fixed nullable Arrow schema for extraction tables.
pub fn extraction_schema() -> Arc<Schema> {
    let template = Record {
        sample_id: Some(String::new()),
        label: Some(0),
        file_format: "pdf".into(),
        feature_schema_version: sibilla_b_schema::SCHEMA_VERSION.into(),
        extractor_version: env!("CARGO_PKG_VERSION").into(),
        original_relative_path: Some(String::new()),
        source_dataset: Some(String::new()),
        collection_id: Some(String::new()),
        extraction_duration_ms: 0,
        extraction: sibilla_b_schema::Extraction {
            common_features: Some(sibilla_b_common_features::extract(&[])),
            format_features: Some(PdfFeatures {
                image_decode_enabled: Some(false),
                images: Some(sibilla_b_schema::ImageFeatures {
                    grayscale_count: Some(0),
                    rgb_count: Some(0),
                    cmyk_count: Some(0),
                    other_color_space_count: Some(0),
                    max_bits_per_component: Some(0),
                    image_mask_count: Some(0),

                    decode_status: String::new(),
                    image_count: Some(0),
                    invalid_parameters_count: Some(0),
                    encoded_bytes: Some(0),
                    max_declared_width: Some(0),
                    max_declared_height: Some(0),
                    decoded_count: Some(0),
                    decoded_bytes: Some(0),
                    max_decoded_width: Some(0),
                    max_decoded_height: Some(0),
                    dimension_mismatch_count: Some(0),
                    unsupported_count: Some(0),
                    invalid_data_count: Some(0),
                    budget_exceeded_count: Some(0),
                }),
                declared_image_stream_count: Some(0),
                javascript_stream_count: Some(0),
                attachment_stream_count: Some(0),
                unknown_stream_count: Some(0),
                overlapping_stream_role_count: Some(0),
                image_stream_decode_skipped_count: Some(0),

                malware: Some(sibilla_b_schema::MalwareFeatures {
                    structure_status: String::new(),
                    payload_status: String::new(),
                    failure_reasons: String::new(),
                    annotation_primary_javascript_count: Some(0),
                    page_event_javascript_count: Some(0),
                    document_event_javascript_count: Some(0),

                    attachment_type_mismatch_count: Some(0),
                    reachable_objects: Some(0),
                    unreachable_objects: Some(0),
                    broken_references: Some(0),
                    max_graph_depth: Some(0),
                    action_count: Some(0),
                    javascript_action_count: Some(0),
                    document_open_javascript_count: Some(0),
                    additional_javascript_count: Some(0),
                    annotation_javascript_count: Some(0),
                    form_javascript_count: Some(0),
                    uri_action_count: Some(0),
                    launch_action_count: Some(0),
                    navigation_action_count: Some(0),
                    action_linked_attachments: Some(0),
                    javascript_count: Some(0),
                    javascript_bytes: Some(0),
                    javascript_suspicious_api_tokens: Some(0),
                    javascript_escape_sequences: Some(0),
                    javascript_long_strings: Some(0),
                    attachment_count: Some(0),
                    attachment_decoded_bytes: Some(0),
                    attachment_pe_signatures: Some(0),
                    attachment_elf_signatures: Some(0),
                    attachment_pdf_signatures: Some(0),
                    attachment_zip_signatures: Some(0),
                    attachment_script_signatures: Some(0),
                    attachment_max_decoded_bytes: Some(0),
                    attachment_executable_signatures: Some(0),
                    url_count: Some(0),
                    url_ip_literal_count: Some(0),
                    url_unusual_scheme_count: Some(0),
                    url_max_length: Some(0),
                    payload_attempted_count: Some(0),
                    payload_decoded_count: Some(0),
                    payload_failed_count: Some(0),
                }),
                stream_mode: Some(String::new()),
                stream_decode_unsupported_filters: Some(String::new()),
                stream_decode_status: Some(String::new()),
                stream_decode_success_count: Some(0),
                stream_decode_unsupported_count: Some(0),
                stream_decode_error_count: Some(0),
                stream_decode_coverage_ratio: Some(0.0),
                supported_decoded_stream_size_mean: Some(0.0),
                supported_decoded_stream_size_min: Some(0.0),
                supported_decoded_stream_size_max: Some(0.0),
                supported_decoded_stream_size_std: Some(0.0),
                header_offset: Some(0),
                version: Some(String::new()),
                eof_count: 0,
                trailing_eof: false,
                linearized: false,
                page_count: Some(0),
                object_count: Some(0),
                stream_count: Some(0),
                encrypted: Some(false),
                reference_count: Some(0),
                xref_table_count: Some(0),
                xref_stream_count: Some(0),
                object_stream_count: Some(0),
                duplicate_object_ids: Some(0),
                inaccessible_objects: Some(0),
                embedded_file_count: Some(0),
                filespec_count: Some(0),
                document_javascript_action_count: Some(0),
                catalog_action_reference_count: Some(0),
                external_uri_count: Some(0),
                external_host_count: Some(0),
                suspicious_filter_chain_count: Some(0),
                raw_stream_size_mean: Some(0.0),
                raw_stream_size_min: Some(0.0),
                raw_stream_size_max: Some(0.0),
                raw_stream_size_std: Some(0.0),
                decoded_stream_size_mean: Some(0.0),
                decoded_stream_size_min: Some(0.0),
                decoded_stream_size_max: Some(0.0),
                decoded_stream_size_std: Some(0.0),
                filter_depth_mean: Some(0.0),
                filter_depth_min: Some(0.0),
                filter_depth_max: Some(0.0),
                filter_depth_std: Some(0.0),
                high_entropy_stream_ratio: Some(0.0),
                catalog_present: Some(false),
                metadata_present: Some(false),
                acroform_present: Some(false),
                incremental_update_raw_count: 0,
                encoded_name_raw_count: 0,
                filter_counts: Some(
                    [
                        "ASCIIHexDecode",
                        "ASCII85Decode",
                        "LZWDecode",
                        "FlateDecode",
                        "RunLengthDecode",
                        "CCITTFaxDecode",
                        "JBIG2Decode",
                        "DCTDecode",
                        "JPXDecode",
                        "Crypt",
                        "other",
                    ]
                    .iter()
                    .map(|s| (s.to_string(), 0))
                    .collect(),
                ),
                raw_tokens: PDF_OBSERVED_NAMES
                    .iter()
                    .map(|t| (t.to_string(), 0))
                    .collect(),
                parsed_names: Some(
                    PDF_OBSERVED_NAMES
                        .iter()
                        .map(|t| (t.to_string(), 0))
                        .collect(),
                ),
            }),
            status: sibilla_b_schema::Status::Success,
            error_code: Some(String::new()),
        },
    };
    let fields: Vec<_> = row(&template)
        .expect("schema template")
        .iter()
        .map(|(key, value)| {
            Field::new(
                key,
                match value {
                    Value::Bool(_) => DataType::Boolean,
                    Value::Number(n) if n.is_f64() => DataType::Float64,
                    Value::Number(_) => DataType::Int64,
                    _ => DataType::Utf8,
                },
                true,
            )
        })
        .collect();
    Arc::new(Schema::new(fields))
}
/// Flatten selected measurements while keeping identity, provenance, and quality auditable.
/// Typed extractor placeholders for disabled groups become null only at this table boundary.
pub fn row_selected(
    record: &Record,
    selection: &sibilla_b_schema::profile::FeatureSelection,
) -> Result<Row> {
    let mut row = row(record)?;
    static DESCRIPTORS: std::sync::OnceLock<Vec<registry::FeatureDescriptor>> =
        std::sync::OnceLock::new();
    for descriptor in DESCRIPTORS
        .get_or_init(|| registry::registry().expect("validated built-in feature registry"))
    {
        if descriptor.role == registry::FeatureRole::Predictive
            && !selection.enabled(&descriptor.group)
        {
            row.insert(descriptor.exported_name.clone(), Value::Null);
        }
    }
    Ok(row)
}
