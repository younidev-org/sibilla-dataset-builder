// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use crate::Parsed;
use object::{
    BinaryFormat, FileKind, Object, ObjectSection, SectionFlags, elf,
    read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader},
    read::macho::{FatArch, MachOFatFile32, MachOFatFile64},
};
use sibilla_b_schema::mixed::{BinaryFeatures, FormatId, Measurements};

/// Classify validated binary header signatures without loading or executing code.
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

/// Check that each bounded universal binary slice has a supported Mach-O header.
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

/// Read binary headers and collect counts and bounded executable-section statistics.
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
    let mut complete = [imports, exports, backed_bytes, max_section_size]
        .iter()
        .all(Option::is_some);
    let mut features = BinaryFeatures {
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
        ..Default::default()
    };
    let elf_complete = match &file {
        object::File::Elf32(elf) => elf_headers(elf, &mut features),
        object::File::Elf64(elf) => elf_headers(elf, &mut features),
        _ => true,
    };
    if format == FormatId::Elf {
        features.static_symbol_table_present = Some(u64::from(file.symbol_table().is_some()));
        let mut remaining = bytes.len();
        let maximum_entropy = file
            .sections()
            .filter(|section| {
                matches!(section.flags(), SectionFlags::Elf { sh_flags }
                if sh_flags & u64::from(elf::SHF_EXECINSTR) != 0)
            })
            .try_fold(None::<u64>, |maximum, section| {
                let data = section.data().ok()?;
                remaining = remaining.checked_sub(data.len())?;
                if data.is_empty() {
                    return Some(maximum);
                }
                let entropy =
                    (sibilla_b_common_features::byte_entropy(data) * 1000.0).round() as u64;
                Some(Some(maximum.map_or(entropy, |value| value.max(entropy))))
            });
        features.max_executable_section_entropy_millibits = maximum_entropy.flatten();
        complete &= elf_complete && maximum_entropy.is_some();
    }
    Parsed::measured(
        Measurements::BinaryFeatures(features),
        (!complete).then_some("binary_measurement_unavailable"),
    )
}

/// Collect ELF program-header flags and dynamic library counts.
fn elf_headers<'data, H: FileHeader>(
    file: &ElfFile<'data, H>,
    features: &mut BinaryFeatures,
) -> bool {
    let endian = file.endian();
    let segments = file.elf_program_headers();
    let header = file.elf_header();
    features.machine_id = Some(header.e_machine(endian).into());
    features.object_type = Some(header.e_type(endian).into());
    let present = |kind| u64::from(segments.iter().any(|p| p.p_type(endian) == kind));
    features.interpreter_present = Some(present(elf::PT_INTERP));
    features.dynamic_segment_present = Some(present(elf::PT_DYNAMIC));
    features.relro_segment_present = Some(present(elf::PT_GNU_RELRO));
    features.executable_stack = segments
        .iter()
        .find(|p| p.p_type(endian) == elf::PT_GNU_STACK)
        .map(|p| u64::from(p.p_flags(endian) & elf::PF_X != 0));
    features.writable_executable_segment_count = Some(
        segments
            .iter()
            .filter(|p| {
                p.p_type(endian) == elf::PT_LOAD
                    && p.p_flags(endian) & (elf::PF_W | elf::PF_X) == (elf::PF_W | elf::PF_X)
            })
            .count() as u64,
    );
    let mut dynamic = segments
        .iter()
        .filter(|p| p.p_type(endian) == elf::PT_DYNAMIC);
    features.needed_library_count = match (dynamic.next(), dynamic.next()) {
        (None, None) => Some(0),
        (Some(segment), None) => segment
            .dynamic(endian, file.data())
            .ok()
            .flatten()
            .and_then(|entries| {
                let end = entries
                    .iter()
                    .position(|entry| entry.tag32(endian) == Some(elf::DT_NULL as i32))?;
                Some(
                    entries[..end]
                        .iter()
                        .filter(|entry| entry.tag32(endian) == Some(elf::DT_NEEDED as i32))
                        .count() as u64,
                )
            }),
        _ => None,
    };
    features.needed_library_count.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_observations_include_program_headers_and_executable_entropy() {
        let bytes = std::fs::read("/bin/true").unwrap();
        let parsed = extract(FormatId::Elf, &bytes);
        let Some(Measurements::BinaryFeatures(features)) = parsed.measurements else {
            panic!("missing ELF data");
        };
        assert!(features.machine_id.is_some_and(|id| id != 0));
        assert!(features.needed_library_count.is_some());
        assert!(features.writable_executable_segment_count.is_some());
        assert!(
            features
                .max_executable_section_entropy_millibits
                .is_some_and(|e| e > 0 && e <= 8000)
        );
    }
}
