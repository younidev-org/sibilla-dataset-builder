// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Measurements of parsed PDF objects and streams.
use crate::roles;
use lopdf::{Document, Object};
use sibilla_b_schema::{Limits, PdfFeatures};
use std::collections::BTreeMap;

/// Compute population mean, minimum, maximum and standard deviation.
fn stats(values: &[f64]) -> (f64, f64, f64, f64) {
    let mean = values.iter().sum::<f64>() / values.len().max(1) as f64;
    (
        mean,
        values.iter().copied().reduce(f64::min).unwrap_or(0.0),
        values.iter().copied().reduce(f64::max).unwrap_or(0.0),
        (values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / values.len().max(1) as f64)
            .sqrt(),
    )
}
/// Count references in loaded object values within the nesting limit.
fn references(object: &Object, depth: usize) -> Option<usize> {
    if depth > 64 {
        return None;
    }
    match object {
        Object::Reference(_) => Some(1),
        Object::Array(items) => items
            .iter()
            .try_fold(0, |n, v| Some(n + references(v, depth + 1)?)),
        Object::Dictionary(dict) => dict
            .iter()
            .try_fold(0, |n, (_, v)| Some(n + references(v, depth + 1)?)),
        Object::Stream(s) => s
            .dict
            .iter()
            .try_fold(0, |n, (_, v)| Some(n + references(v, depth + 1)?)),
        _ => Some(0),
    }
}
/// Collect URI strings from parsed objects without making network requests.
fn uris(object: &Object, depth: usize, urls: &mut Vec<String>) -> bool {
    if depth > 64 {
        return false;
    }
    match object {
        Object::Dictionary(dict) => {
            if let Ok(Object::String(bytes, _)) = dict.get(b"URI") {
                urls.push(String::from_utf8_lossy(bytes).into_owned());
            }
            dict.iter().all(|(_, v)| uris(v, depth + 1, urls))
        }
        Object::Array(items) => items.iter().all(|v| uris(v, depth + 1, urls)),
        Object::Stream(s) => s.dict.iter().all(|(_, v)| uris(v, depth + 1, urls)),
        _ => true,
    }
}
/// Resolve stream filter and parameter references with the document's bounded dereferencer.
pub(super) fn resolved_stream<'a>(
    doc: &Document,
    stream: &'a lopdf::Stream,
) -> lopdf::Result<std::borrow::Cow<'a, lopdf::Stream>> {
    let indirect = [b"Filter".as_slice(), b"DecodeParms".as_slice()].iter().any(|key| {
        stream.dict.get(key).is_ok_and(|v| matches!(v, Object::Reference(_)) || matches!(v, Object::Array(a) if a.iter().any(|v| matches!(v, Object::Reference(_)))))
    });
    if !indirect {
        return Ok(std::borrow::Cow::Borrowed(stream));
    }
    let mut result = stream.clone();
    for key in [b"Filter".as_slice(), b"DecodeParms".as_slice()] {
        if let Ok(value) = stream.dict.get(key) {
            let (_, value) = doc.dereference(value)?;
            let value = if let Object::Array(values) = value {
                Object::Array(
                    values
                        .iter()
                        .map(|v| doc.dereference(v).map(|(_, v)| v.clone()))
                        .collect::<lopdf::Result<Vec<_>>>()?,
                )
            } else {
                value.clone()
            };
            result.dict.set(key, value);
        }
    }
    Ok(std::borrow::Cow::Owned(result))
}
/// Populate all measurement groups for synthetic regression tests.
#[cfg(test)]
pub(super) fn measurements(
    doc: &Document,
    features: &mut PdfFeatures,
    limits: Limits,
) -> std::collections::BTreeSet<&'static str> {
    measurements_selected(
        doc,
        features,
        limits,
        &sibilla_b_schema::profile::FeatureSelection::default(),
    )
}
/// Compute shared semantic data while skipping unrequested stream and URL traversals.
pub(super) fn measurements_selected(
    doc: &Document,
    features: &mut PdfFeatures,
    limits: Limits,
    selection: &sibilla_b_schema::profile::FeatureSelection,
) -> std::collections::BTreeSet<&'static str> {
    let catalog = doc.catalog().ok();
    features.catalog_present = Some(catalog.is_some());
    features.metadata_present = catalog.map(|c| c.has(b"Metadata"));
    features.acroform_present = catalog.map(|c| c.has(b"AcroForm"));
    if selection.enabled("pdf.structure") {
        features.reference_count = doc
            .objects
            .values()
            .try_fold(0, |n, o| Some(n + references(o, 0)?));
    }
    let type_count = |name: &[u8]| {
        doc.objects
            .values()
            .filter(|o| o.type_name().is_ok_and(|n| n == name))
            .count()
    };
    features.object_stream_count = Some(type_count(b"ObjStm"));
    features.xref_stream_count = Some(type_count(b"XRef"));
    features.embedded_file_count = Some(type_count(b"EmbeddedFile"));
    features.filespec_count = Some(type_count(b"Filespec"));
    let mut raw = Vec::new();
    let mut decoded = Vec::new();
    let mut depths = Vec::new();
    let mut remaining = limits.max_decompressed_bytes.min(usize::MAX as u64) as usize;
    let mut reasons = std::collections::BTreeSet::new();
    let mut high_entropy = 0;
    let mut unsupported = 0;
    let mut unsupported_names = std::collections::BTreeSet::new();
    let mut decode_errors = 0;
    let mut filters: BTreeMap<String, usize> = [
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
    .collect();
    if selection.enabled("pdf.stream_statistics") {
        let roles = roles::classify(doc);
        let mut skipped_images = 0;
        features.declared_image_stream_count = Some(0);
        features.javascript_stream_count = Some(0);
        features.attachment_stream_count = Some(0);
        features.unknown_stream_count = Some(0);
        features.overlapping_stream_role_count = Some(0);
        features.image_stream_decode_skipped_count = Some(0);
        for (id, object) in &doc.objects {
            if let Object::Stream(stream) = object {
                let role = roles.as_ref().and_then(|r| r.get(id)).copied().unwrap_or(0);
                if role & 1 != 0 {
                    *features.declared_image_stream_count.as_mut().unwrap() += 1;
                }
                if role & 2 != 0 {
                    *features.javascript_stream_count.as_mut().unwrap() += 1;
                }
                if role & 4 != 0 {
                    *features.attachment_stream_count.as_mut().unwrap() += 1;
                }
                if role == 0 {
                    *features.unknown_stream_count.as_mut().unwrap() += 1;
                }
                if role.count_ones() > 1 {
                    *features.overlapping_stream_role_count.as_mut().unwrap() += 1;
                }
                raw.push(stream.content.len() as f64);
                let stream = match resolved_stream(doc, stream) {
                    Ok(stream) => stream,
                    Err(_) => {
                        reasons.insert("invalid_filter_chain");
                        decode_errors += 1;
                        continue;
                    }
                };
                match if stream.dict.has(b"Filter") {
                    stream.filters()
                } else {
                    Ok(Vec::new())
                } {
                    Ok(chain) => {
                        depths.push(chain.len() as f64);
                        for filter in chain {
                            let name = std::str::from_utf8(filter).unwrap_or("other");
                            let key = if filters.contains_key(name) {
                                name
                            } else {
                                "other"
                            };
                            *filters.get_mut(key).expect("filter schema") += 1;
                        }
                    }
                    Err(_) => {
                        reasons.insert("invalid_filter_chain");
                        decode_errors += 1;
                        continue;
                    }
                }
                if limits.stream_mode == sibilla_b_schema::StreamMode::Structural {
                    continue;
                }
                if roles.is_some() && role == 1 {
                    skipped_images += 1;
                    continue;
                }
                let identity = !stream.dict.has(b"Filter")
                    || stream.filters().is_ok_and(|chain| chain.is_empty());
                let content = if identity {
                    if stream.content.len() <= remaining {
                        Ok(stream.content.clone())
                    } else {
                        Err(lopdf::Error::Decompress(
                            lopdf::DecompressError::MemoryLimitExceeded { limit: remaining },
                        ))
                    }
                } else {
                    stream.decompressed_content_with_limit(remaining)
                };
                match content {
                    Ok(bytes) if bytes.len() <= remaining => {
                        remaining -= bytes.len();
                        decoded.push(bytes.len() as f64);
                        if sibilla_b_common_features::extract(&bytes).entropy_global > 7.5 {
                            high_entropy += 1;
                        }
                    }
                    Err(lopdf::Error::Unimplemented(_)) => {
                        unsupported += 1;
                        for name in stream.filters().unwrap_or_default() {
                            if !matches!(
                                name,
                                b"FlateDecode"
                                    | b"BrotliDecode"
                                    | b"LZWDecode"
                                    | b"ASCII85Decode"
                                    | b"ASCIIHexDecode"
                                    | b"RunLengthDecode"
                            ) {
                                unsupported_names
                                    .insert(String::from_utf8_lossy(name).into_owned());
                            }
                        }
                        reasons.insert("unsupported_stream_filter");
                    }
                    Err(lopdf::Error::Decompress(
                        lopdf::DecompressError::MemoryLimitExceeded { .. },
                    )) => {
                        decode_errors += 1;
                        reasons.insert("decode_budget_exceeded");
                    }
                    Ok(_) => {
                        decode_errors += 1;
                        reasons.insert("decode_budget_exceeded");
                    }
                    Err(_) => {
                        decode_errors += 1;
                        reasons.insert("malformed_stream");
                    }
                }
            }
        }
        features.image_stream_decode_skipped_count = Some(skipped_images);
        if roles.is_none() {
            reasons.insert("feature_depth_limit");
            features.declared_image_stream_count = None;
            features.javascript_stream_count = None;
            features.attachment_stream_count = None;
            features.unknown_stream_count = None;
            features.overlapping_stream_role_count = None;
        }
        let (mean, min, max, std) = stats(&raw);
        features.raw_stream_size_mean = Some(mean);
        features.raw_stream_size_min = Some(min);
        features.raw_stream_size_max = Some(max);
        features.raw_stream_size_std = Some(std);
        if depths.len() == raw.len() {
            let (mean, min, max, std) = stats(&depths);
            features.filter_depth_mean = Some(mean);
            features.filter_depth_min = Some(min);
            features.filter_depth_max = Some(max);
            features.filter_depth_std = Some(std);
            features.suspicious_filter_chain_count =
                Some(depths.iter().filter(|&&d| d > 3.0).count());
            features.filter_counts = Some(filters);
        }
        if limits.stream_mode == sibilla_b_schema::StreamMode::Structural {
            features.stream_decode_status = Some("not_attempted".into());
        } else {
            features.stream_decode_status = Some(
                if decoded.len() + skipped_images == raw.len() && skipped_images > 0 {
                    "images_not_attempted"
                } else if decoded.len() == raw.len() {
                    "complete"
                } else {
                    "partial"
                }
                .into(),
            );
            features.stream_decode_unsupported_filters =
                Some(unsupported_names.into_iter().collect::<Vec<_>>().join("|"));
            features.stream_decode_success_count = Some(decoded.len());
            features.stream_decode_unsupported_count = Some(unsupported);
            features.stream_decode_error_count = Some(decode_errors);
            features.stream_decode_coverage_ratio = Some(if raw.is_empty() {
                1.0
            } else {
                decoded.len() as f64 / raw.len() as f64
            });
            if !decoded.is_empty() {
                let (mean, min, max, std) = stats(&decoded);
                features.supported_decoded_stream_size_mean = Some(mean);
                features.supported_decoded_stream_size_min = Some(min);
                features.supported_decoded_stream_size_max = Some(max);
                features.supported_decoded_stream_size_std = Some(std);
            }
        }
        if limits.stream_mode == sibilla_b_schema::StreamMode::Decoded && decoded.len() == raw.len()
        {
            let (mean, min, max, std) = stats(&decoded);
            features.decoded_stream_size_mean = Some(mean);
            features.decoded_stream_size_min = Some(min);
            features.decoded_stream_size_max = Some(max);
            features.decoded_stream_size_std = Some(std);
            features.high_entropy_stream_ratio =
                Some(high_entropy as f64 / raw.len().max(1) as f64);
        }
    } else {
        features.stream_decode_status = Some("not_attempted".into());
    }
    let mut urls = Vec::new();
    if selection.enabled("pdf.links") && doc.objects.values().all(|o| uris(o, 0, &mut urls)) {
        features.external_uri_count = Some(urls.len());
        let hosts: std::collections::BTreeSet<_> = urls
            .iter()
            .filter_map(|s| url::Url::parse(s).ok())
            .filter_map(|u| u.host_str().map(str::to_owned))
            .collect();
        features.external_host_count = Some(hosts.len());
    }
    if (selection.enabled("pdf.structure") && features.reference_count.is_none())
        || (selection.enabled("pdf.links") && features.external_uri_count.is_none())
    {
        reasons.insert("feature_depth_limit");
    }
    reasons
}
