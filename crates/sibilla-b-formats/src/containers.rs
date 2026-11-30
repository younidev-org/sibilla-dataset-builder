// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use crate::{Parsed, office_macros};
use quick_xml::{events::Event, name::ResolveResult, reader::NsReader};
use sibilla_b_schema::{
    Limits, StreamMode,
    mixed::{CompoundFeatures, FormatId, Measurements, ZipFeatures},
};
use std::io::{Cursor, Read};
use std::path::PathBuf;
use zip::ZipArchive;

const MAX_ENTRIES: usize = 100_000;
const MAX_RELATIONSHIP_BYTES: u64 = 4 * 1024 * 1024;
const PACKAGE_ROOTS: &[(&str, FormatId)] = &[
    ("word/document.xml", FormatId::Docx),
    ("xl/workbook.xml", FormatId::Xlsx),
    ("ppt/presentation.xml", FormatId::Pptx),
];
const COMPOUND_ROOTS: &[(&str, FormatId)] = &[
    ("WordDocument", FormatId::Doc),
    ("Workbook", FormatId::Xls),
    ("Book", FormatId::Xls),
    ("PowerPoint Document", FormatId::Ppt),
];

/// Check whether a byte slice has a ZIP signature.
pub(crate) fn is_zip(bytes: &[u8]) -> bool {
    infer::is(bytes, "zip")
}

/// Check for the Compound File Binary header.
pub(crate) fn is_compound(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
}

/// Identify ZIP-based formats and measure package structure and optional decoded parts.
pub(crate) fn zip(bytes: &[u8], limits: Limits) -> (Vec<FormatId>, Parsed) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return (
            vec![FormatId::Zip],
            Parsed::unavailable("malformed_structure"),
        );
    };
    if archive.len() > MAX_ENTRIES {
        return (
            vec![FormatId::Zip],
            Parsed::unavailable("structure_entry_limit"),
        );
    }
    let mut formats = Vec::new();
    let ooxml = archive.index_for_name("[Content_Types].xml").is_some();
    if ooxml {
        for &(path, format) in PACKAGE_ROOTS {
            if archive.index_for_name(path).is_some() {
                formats.push(format);
            }
        }
    }
    if archive.index_for_name("AndroidManifest.xml").is_some() {
        formats.push(FormatId::Apk);
    } else if archive.index_for_name("META-INF/MANIFEST.MF").is_some() {
        formats.push(FormatId::Jar);
    }
    if formats.is_empty() {
        formats.push(FormatId::Zip);
    }
    let mut directory_count = 0;
    let mut encrypted_count = 0;
    let mut compressed_bytes = Some(0_u64);
    let mut uncompressed_bytes = Some(0_u64);
    let mut max_member_size = 0;
    let mut macro_parts = Vec::new();
    let mut embedded_parts = 0;
    let mut relationships = Vec::new();
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index_data(index) else {
            return (formats, Parsed::unavailable("malformed_structure"));
        };
        directory_count += u64::from(entry.is_dir());
        encrypted_count += u64::from(entry.encrypted());
        compressed_bytes =
            compressed_bytes.and_then(|total| total.checked_add(entry.compressed_size()));
        uncompressed_bytes = uncompressed_bytes.and_then(|total| total.checked_add(entry.size()));
        max_member_size = max_member_size.max(entry.size());
        if entry.is_dir() {
            continue;
        }
        let name = entry.name_raw();
        if ooxml {
            if name
                .rsplit(|b| *b == b'/')
                .next()
                .is_some_and(|last| last.eq_ignore_ascii_case(b"vbaProject.bin"))
            {
                macro_parts.push(index);
            }
            embedded_parts += u64::from(
                name.starts_with(b"word/embeddings/")
                    || name.starts_with(b"xl/embeddings/")
                    || name.starts_with(b"ppt/embeddings/"),
            );
            if name.ends_with(b".rels") && name.split(|b| *b == b'/').any(|part| part == b"_rels") {
                relationships.push(index);
            }
        }
    }
    let mut reason = if archive.has_duplicate_names() {
        Some("duplicate_container_entries")
    } else if encrypted_count > 0 {
        Some("encrypted_container_entries")
    } else if compressed_bytes.is_none()
        || uncompressed_bytes.is_none()
        || max_member_size > i64::MAX as u64
        || compressed_bytes.is_some_and(|size| size > i64::MAX as u64)
        || uncompressed_bytes.is_some_and(|size| size > i64::MAX as u64)
    {
        Some("declared_size_out_of_range")
    } else {
        None
    };
    let mut external = None;
    if ooxml && limits.stream_mode == StreamMode::Decoded && !archive.has_duplicate_names() {
        match external_relationships(&mut archive, &relationships, limits.max_decompressed_bytes) {
            Ok(counts) => external = Some(counts),
            Err(error) => {
                reason.get_or_insert(error);
            }
        };
    }
    let mut presence = None;
    let mut vba = None;
    if formats.contains(&FormatId::Docx)
        && limits.stream_mode == StreamMode::Decoded
        && !archive.has_duplicate_names()
    {
        let limit = macro_limit(limits);
        if macro_parts.is_empty() {
            presence = Some(0);
            vba = Some([0; 4]);
        } else if let [index] = macro_parts.as_slice()
            && let Some(source) = read_vba_part(&mut archive, *index, limit)
        {
            presence = Some(1);
            vba = source;
        }
        if vba.is_none() {
            reason.get_or_insert("vba_source_analysis_incomplete");
        }
    }
    let features = ZipFeatures {
        entry_count: Some(archive.len() as u64),
        directory_count: Some(directory_count),
        encrypted_entry_count: Some(encrypted_count),
        declared_compressed_bytes: compressed_bytes.filter(|size| *size <= i64::MAX as u64),
        declared_uncompressed_bytes: uncompressed_bytes.filter(|size| *size <= i64::MAX as u64),
        max_declared_member_size: Some(max_member_size).filter(|size| *size <= i64::MAX as u64),
        macro_part_count: ooxml.then_some(macro_parts.len() as u64),
        embedded_part_count: ooxml.then_some(embedded_parts),
        relationship_part_count: ooxml.then_some(relationships.len() as u64),
        external_relationship_count: external.map(|counts| counts.iter().sum()),
        external_hyperlink_count: external.map(|counts| counts[0]),
        external_template_count: external.map(|counts| counts[1]),
        external_ole_object_count: external.map(|counts| counts[2]),
        external_image_count: external.map(|counts| counts[3]),
        external_other_relationship_count: external.map(|counts| counts[4]),
        vba_present: presence,
        vba_source_module_count: vba.map(|c| c[0]),
        vba_auto_entry_token_count: vba.map(|c| c[1]),
        vba_launch_token_count: vba.map(|c| c[2]),
        vba_url_token_count: vba.map(|c| c[3]),
    };
    (
        formats,
        Parsed::measured(Measurements::ZipFeatures(features), reason),
    )
}

/// Clamp macro decoding to both the extraction profile and the dedicated ceiling.
fn macro_limit(limits: Limits) -> usize {
    limits
        .max_decompressed_bytes
        .min(office_macros::LIMIT as u64) as usize
}

/// Read one declared OOXML VBA project, retaining presence when only body analysis fails.
fn read_vba_part(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    limit: usize,
) -> Option<Option<[u64; 4]>> {
    let part = archive.by_index(index).ok()?;
    if part.size() > limit as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    part.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > limit {
        return None;
    }
    let mut project = cfb::CompoundFile::open(Cursor::new(bytes)).ok()?;
    let dir = PathBuf::from("/VBA/dir");
    if !project.is_stream(&dir) {
        return None;
    }
    Some(office_macros::vba(&mut project, &[dir], limit))
}

/// Accumulate external relationship counts within the configured decode budget.
fn external_relationships(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    indexes: &[usize],
    mut remaining: u64,
) -> Result<[u64; 5], &'static str> {
    let mut totals = [0; 5];
    for &index in indexes {
        let metadata = archive
            .by_index_data(index)
            .map_err(|_| "malformed_structure")?;
        if metadata.encrypted() {
            return Err("encrypted_relationship_part");
        }
        let bound = remaining.min(MAX_RELATIONSHIP_BYTES);
        if metadata.size() > bound {
            return Err("relationship_decode_budget_exceeded");
        }
        let mut part = archive.by_index(index).map_err(|error| match error {
            zip::result::ZipError::UnsupportedArchive(_) => "unsupported_relationship_codec",
            _ => "malformed_relationship_part",
        })?;
        let mut bytes = Vec::new();
        part.by_ref()
            .take(bound + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "malformed_relationship_part")?;
        let used = bytes.len() as u64;
        if used > bound {
            return Err("relationship_decode_budget_exceeded");
        }
        remaining -= used;
        let counts = count_external(&bytes).ok_or("malformed_relationship_xml")?;
        for (total, count) in totals.iter_mut().zip(counts) {
            *total += count;
        }
    }
    Ok(totals)
}

/// Parse one relationship XML part and classify its external references.
fn count_external(bytes: &[u8]) -> Option<[u64; 5]> {
    const NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    let mut xml = NsReader::from_reader(bytes);
    let mut counts = [0; 5];
    let mut depth = 0;
    let mut root = false;
    loop {
        let (ns, event) = xml.read_resolved_event().ok()?;
        let is_relationship_namespace =
            matches!(ns, ResolveResult::Bound(name) if name.as_ref() == NS);
        let is_start = matches!(event, Event::Start(_));
        match event {
            Event::Start(tag) | Event::Empty(tag) => {
                if !is_relationship_namespace || depth > 1 {
                    return None;
                }
                if depth == 0 {
                    if root || tag.local_name().as_ref() != "Relationships" {
                        return None;
                    }
                    root = true;
                } else if tag.local_name().as_ref() == "Relationship" {
                    let mut external = false;
                    let mut kind = 4;
                    for attr in tag.attributes() {
                        let attr = attr.ok()?;
                        match attr.key.as_ref() {
                            "TargetMode" => {
                                external = attr
                                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                    .ok()?
                                    == "External"
                            }
                            "Type" => {
                                let value = attr
                                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                    .ok()?;
                                kind = relationship_kind(&value);
                            }
                            _ => {}
                        }
                    }
                    if external {
                        counts[kind] += 1;
                    }
                } else {
                    return None;
                }
                depth += usize::from(is_start);
            }
            Event::End(_) => depth = depth.checked_sub(1)?,
            Event::Text(text)
                if text
                    .as_ref()
                    .bytes()
                    .any(|byte| !byte.is_ascii_whitespace()) =>
            {
                return None;
            }
            Event::DocType(_) | Event::CData(_) | Event::GeneralRef(_) => return None,
            Event::Eof => return (root && depth == 0).then_some(counts),
            _ => {}
        }
    }
}

/// Map a recognized Office relationship URI to its count slot.
fn relationship_kind(value: &str) -> usize {
    let name = value
        .strip_prefix("http://schemas.openxmlformats.org/officeDocument/2006/relationships/")
        .or_else(|| value.strip_prefix("http://purl.oclc.org/ooxml/officeDocument/relationships/"));
    match name {
        Some("hyperlink") => 0,
        Some("attachedTemplate") => 1,
        Some("oleObject") => 2,
        Some("image") => 3,
        _ => 4,
    }
}

/// Inventory compound-file streams and inspect supported macro evidence in decoded mode.
pub(crate) fn compound(bytes: &[u8], limits: Limits) -> (Vec<FormatId>, Parsed) {
    let Ok(mut file) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return (
            vec![FormatId::Cfb],
            Parsed::unavailable("malformed_structure"),
        );
    };
    let mut formats = Vec::new();
    let mut storage_count = 0;
    let mut stream_count = 0;
    let mut stream_bytes = Some(0_u64);
    let mut max_stream = 0;
    let mut vba = 0;
    let mut embedded = 0;
    let mut encrypted = 0;
    let mut modules = 0;
    let mut vba_dirs = Vec::new();
    let mut native_objects = 0;
    let mut packaged_objects = 0;
    let mut links = 0;
    for (index, entry) in file.walk().enumerate() {
        if index > MAX_ENTRIES {
            return (
                formats_or_compound(formats),
                Parsed::unavailable("structure_entry_limit"),
            );
        }
        if entry.is_root() {
            continue;
        }
        let name = entry.name();
        let root_child = entry
            .path()
            .parent()
            .is_some_and(|path| path == std::path::Path::new("/"));
        if entry.is_stream() {
            stream_count += 1;
            stream_bytes = stream_bytes.and_then(|total| total.checked_add(entry.len()));
            max_stream = max_stream.max(entry.len());
            if entry
                .path()
                .parent()
                .and_then(|parent| parent.file_name())
                .is_some_and(|name| name.eq_ignore_ascii_case("VBA"))
            {
                if name.eq_ignore_ascii_case("dir") {
                    vba_dirs.push(entry.path().to_path_buf());
                } else if office_macros::is_module_candidate(name) {
                    modules += 1;
                }
            }
            native_objects += u64::from(name.eq_ignore_ascii_case("\u{1}Ole10Native"));
            packaged_objects += u64::from(name.eq_ignore_ascii_case("Package"));
            links += u64::from(name.eq_ignore_ascii_case("\u{3}LinkInfo"));

            if root_child {
                for &(path, format) in COMPOUND_ROOTS {
                    if name.eq_ignore_ascii_case(path) {
                        formats.push(format);
                    }
                }
                encrypted += u64::from(name.eq_ignore_ascii_case("EncryptedPackage"));
            }
        } else if entry.is_storage() {
            storage_count += 1;
            vba += u64::from(name.eq_ignore_ascii_case("VBA"));
            embedded += u64::from(name.eq_ignore_ascii_case("ObjectPool"));
        }
    }
    let mut presence = None;
    let mut vba_source = None;
    let mut xlm = None;
    let mut macro_reason = None;
    if limits.stream_mode == StreamMode::Decoded && encrypted == 0 {
        let limit = macro_limit(limits);
        if vba_dirs.is_empty() {
            if vba == 0
                && formats
                    .iter()
                    .any(|f| matches!(f, FormatId::Doc | FormatId::Xls))
                && !formats.contains(&FormatId::Ppt)
            {
                presence = Some(0);
                vba_source = Some([0; 4]);
            } else if vba > 0 {
                macro_reason = Some("vba_source_analysis_incomplete");
            }
        } else {
            presence = Some(1);
            vba_source = office_macros::vba(&mut file, &vba_dirs, limit);
            if vba_source.is_none() {
                macro_reason = Some("vba_source_analysis_incomplete");
            }
        }
        if formats.contains(&FormatId::Xls) {
            xlm = office_macros::xlm(&mut file, limit);
            if xlm.is_none() && macro_reason.is_none() {
                macro_reason = Some("xlm_analysis_incomplete");
            }
        }
    }
    let features = CompoundFeatures {
        storage_count: Some(storage_count),
        stream_count: Some(stream_count),
        declared_stream_bytes: stream_bytes.filter(|size| *size <= i64::MAX as u64),
        max_declared_stream_size: Some(max_stream).filter(|size| *size <= i64::MAX as u64),
        vba_storage_count: Some(vba),
        embedded_object_storage_count: Some(embedded),
        encrypted_package_stream_count: Some(encrypted),
        vba_module_candidate_count: Some(modules),
        vba_dir_stream_count: Some(vba_dirs.len() as u64),
        native_embedding_stream_count: Some(native_objects),
        packaged_embedding_stream_count: Some(packaged_objects),
        linked_object_marker_count: Some(links),
        vba_present: presence,
        vba_source_module_count: vba_source.map(|c| c[0]),
        vba_auto_entry_token_count: vba_source.map(|c| c[1]),
        vba_launch_token_count: vba_source.map(|c| c[2]),
        vba_url_token_count: vba_source.map(|c| c[3]),
        xlm_present: xlm.map(|(sheets, _)| u64::from(sheets > 0)),
        xlm_macro_sheet_count: xlm.map(|(sheets, _)| sheets),
        xlm_formula_record_count: xlm.map(|(_, formulas)| formulas),
    };
    let reason = if encrypted > 0 {
        Some("encrypted_compound_package")
    } else if features.declared_stream_bytes.is_none()
        || features.max_declared_stream_size.is_none()
    {
        Some("declared_size_out_of_range")
    } else {
        None
    };
    (
        formats_or_compound(formats),
        Parsed::measured(
            Measurements::CompoundFeatures(features),
            reason.or(macro_reason),
        ),
    )
}

/// Use the generic compound format when no document subtype is visible.
fn formats_or_compound(formats: Vec<FormatId>) -> Vec<FormatId> {
    if formats.is_empty() {
        vec![FormatId::Cfb]
    } else {
        formats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe;
    use sibilla_b_schema::Status;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn external_relationship_types_are_counted_separately() {
        let xml = br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
            <Relationship TargetMode="External" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"/>
            <Relationship TargetMode="External" Type="http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink"/>
            <Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject"/>
            <Relationship TargetMode="External" Type="https://example.org/attachedTemplate"/>
        </Relationships>"#;
        assert_eq!(count_external(xml), Some([1, 1, 0, 0, 1]));
    }

    #[test]
    fn compound_counts_vba_stream_candidates_without_including_metadata() {
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        file.create_storage("/VBA").unwrap();
        for stream in [
            "/VBA/dir",
            "/VBA/_VBA_PROJECT",
            "/VBA/__SRP_0",
            "/VBA/Module1",
        ] {
            file.create_stream(stream).unwrap();
        }
        let (_, parsed) = compound(&file.into_inner().into_inner(), Limits::default());
        let Some(Measurements::CompoundFeatures(features)) = parsed.measurements else {
            panic!("missing compound data");
        };
        assert_eq!(features.vba_dir_stream_count, Some(1));
        assert_eq!(features.vba_module_candidate_count, Some(1));
    }

    #[test]
    fn ooxml_relationships_preserve_policy_distinctions_and_budget() {
        let relationship = br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" TargetMode="External"/><Relationship Id="r2"/></Relationships>"#;
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, content) in [
            ("[Content_Types].xml", b"<Types/>".as_slice()),
            ("word/document.xml", b"<document/>"),
            ("word/_rels/document.xml.rels", relationship),
        ] {
            writer.start_file(name, options).unwrap();
            writer.write_all(content).unwrap();
        }
        let bytes = writer.finish().unwrap().into_inner();
        let measure = |mode, budget| {
            let result = observe(
                &bytes,
                &[FormatId::Zip],
                Limits {
                    stream_mode: mode,
                    max_decompressed_bytes: budget,
                    ..Default::default()
                },
            );
            assert_eq!(result.resolution.format, FormatId::Docx);
            let Some(Measurements::ZipFeatures(features)) = result.measurements else {
                panic!("ZIP measurements missing");
            };
            assert_eq!(features.relationship_part_count, Some(1));
            (
                result.status,
                result.reason,
                features.external_relationship_count,
            )
        };
        assert_eq!(
            measure(StreamMode::Structural, 0),
            (Status::Success, None, None)
        );
        assert_eq!(
            measure(StreamMode::Decoded, 4096),
            (Status::Success, None, Some(1))
        );
        assert_eq!(
            measure(StreamMode::Decoded, 16),
            (
                Status::Partial,
                Some("relationship_decode_budget_exceeded".into()),
                None
            )
        );
        assert_eq!(count_external(b"<Relationships/>"), None);
    }

    #[test]
    fn compound_formats_refine_generic_signatures_using_root_streams() {
        let mut writer = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        writer
            .create_stream("/Workbook")
            .unwrap()
            .write_all(b"test")
            .unwrap();
        let bytes = writer.into_inner().into_inner();
        let result = observe(&bytes, &[FormatId::Cfb], Limits::default());
        assert_eq!(result.resolution.format, FormatId::Xls);
        let Some(Measurements::CompoundFeatures(features)) = result.measurements else {
            panic!("CFB measurements missing");
        };
        assert_eq!(features.stream_count, Some(1));
        assert_eq!(features.declared_stream_bytes, Some(4));
        assert_eq!(features.vba_storage_count, Some(0));
    }
}
