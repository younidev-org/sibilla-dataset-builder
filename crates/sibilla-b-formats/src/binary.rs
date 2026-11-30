// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use crate::Parsed;
use object::{
    BinaryFormat, FileKind, Object, ObjectSection,
    read::macho::{FatArch, MachOFatFile32, MachOFatFile64},
};
use sibilla_b_schema::mixed::{BinaryFeatures, FormatId, Measurements};

pub(crate) fn detect(bytes: &[u8]) -> Option<FormatId> {
    match FileKind::parse(bytes).ok()? {
        FileKind::Pe32 | FileKind::Pe64 => Some(FormatId::Pe),
        FileKind::Elf32 | FileKind::Elf64 => Some(FormatId::Elf),
        FileKind::MachO32 | FileKind::MachO64 => Some(FormatId::Macho),
        // Java class files share the big-endian 32-bit fat magic.
        FileKind::MachOFat32
            if MachOFatFile32::parse(bytes).is_ok_and(|f| valid_slices(f.arches(), bytes)) =>
        {
            Some(FormatId::Macho)
        }
        FileKind::MachOFat64
            if MachOFatFile64::parse(bytes).is_ok_and(|f| valid_slices(f.arches(), bytes)) =>
        {
            Some(FormatId::Macho)
        }
        _ => None,
    }
}

fn valid_slices(arches: &[impl FatArch], bytes: &[u8]) -> bool {
    !arches.is_empty()
        && arches.len() <= 128
        && arches.iter().all(|arch| {
            arch.data(bytes).is_ok_and(|data| {
                matches!(
                    FileKind::parse(data),
                    Ok(FileKind::MachO32 | FileKind::MachO64)
                )
            })
        })
}

pub(crate) fn extract(format: FormatId, bytes: &[u8]) -> Parsed {
    if format == FormatId::Macho {
        let count = match FileKind::parse(bytes) {
            Ok(FileKind::MachOFat32) => MachOFatFile32::parse(bytes)
                .ok()
                .filter(|file| valid_slices(file.arches(), bytes))
                .map(|file| file.arches().len()),
            Ok(FileKind::MachOFat64) => MachOFatFile64::parse(bytes)
                .ok()
                .filter(|file| valid_slices(file.arches(), bytes))
                .map(|file| file.arches().len()),
            _ => None,
        };
        if let Some(count) = count {
            return Parsed::measured(
                Measurements::BinaryFeatures(BinaryFeatures {
                    architecture_count: Some(count as u64),
                    ..Default::default()
                }),
                Some("multi_architecture_binary"),
            );
        }
    }
    let Ok(file) = object::File::parse(bytes) else {
        return Parsed::unavailable("malformed_structure");
    };
    if !matches!(
        (format, file.format()),
        (FormatId::Pe, BinaryFormat::Pe)
            | (FormatId::Elf, BinaryFormat::Elf)
            | (FormatId::Macho, BinaryFormat::MachO)
    ) {
        return Parsed::unavailable("format_signature_missing");
    }
    let imports = file.imports().ok().map(|items| items.len() as u64);
    let exports = file.exports().ok().map(|items| items.len() as u64);
    let backed_bytes = file
        .sections()
        .try_fold(0_u64, |size, section| {
            size.checked_add(section.data().ok()?.len() as u64)
        })
        .filter(|&size| size <= i64::MAX as u64);
    let max_section_size = Some(
        file.sections()
            .map(|section| section.size())
            .max()
            .unwrap_or(0),
    )
    .filter(|&size| size <= i64::MAX as u64);
    let complete = [imports, exports, backed_bytes, max_section_size]
        .iter()
        .all(Option::is_some);
    Parsed::measured(
        Measurements::BinaryFeatures(BinaryFeatures {
            bits: Some(if file.is_64() { 64 } else { 32 }),
            little_endian: Some(u64::from(file.is_little_endian())),
            architecture_count: Some(1),
            section_count: Some(file.sections().count() as u64),
            segment_count: Some(file.segments().count() as u64),
            symbol_count: Some(file.symbols().count() as u64),
            import_count: imports,
            export_count: exports,
            file_backed_section_bytes: backed_bytes,
            max_section_size,
        }),
        (!complete).then_some("binary_measurement_unavailable"),
    )
}
