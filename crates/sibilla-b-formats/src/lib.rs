// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Static format routing and parser adapters. Called inside a restricted worker.
mod binary;
mod containers;
mod office_macros;
mod pdf;
mod text_image;

use sibilla_b_schema::{
    FormatExtractor, Limits, Status,
    mixed::{Adapter, FormatId, Measurements, Observation, Resolution},
};

/// Resolve a format using content and catalog evidence, then collect static observations.
pub fn observe(bytes: &[u8], catalog: &[FormatId], limits: Limits) -> Observation {
    observe_with_route(bytes, catalog, None, limits)
}

/// Use the inventory's declared format while retaining independent content evidence.
pub fn observe_declared(bytes: &[u8], format: FormatId, limits: Limits) -> Observation {
    observe_with_route(bytes, &[format], Some(format), limits)
}

/// Collect local format evidence and run the selected static adapter.
fn observe_with_route(
    bytes: &[u8],
    catalog: &[FormatId],
    declared: Option<FormatId>,
    limits: Limits,
) -> Observation {
    let magic = infer::get(bytes);
    let mut local = Vec::new();
    let mut evidence = Vec::new();
    let magic_format = magic.and_then(|kind| match kind.extension() {
        "exe" | "dll" => Some(FormatId::Pe),
        "mach" => Some(FormatId::Macho),
        "class" => Some(FormatId::JavaClass),
        "jpg" => Some(FormatId::Jpeg),
        "tif" => Some(FormatId::Tiff),
        "gz" => Some(FormatId::Gzip),
        "bz2" => Some(FormatId::Bzip2),
        "zst" => Some(FormatId::Zstd),
        "pdf" => None,
        extension => FormatId::from_id(extension),
    });
    let binary = binary::detect(bytes);
    if let Some(format) = binary {
        local.push(format);
        evidence.push("object_file_kind".into());
    }
    if let Some(format) = magic_format
        && binary.is_none_or(|detected| {
            detected == format
                || !matches!(
                    format,
                    FormatId::JavaClass | FormatId::Pe | FormatId::Macho | FormatId::Elf
                )
        })
    {
        local.push(format);
        evidence.push("infer_signature".into());
    }
    if bytes.get(..bytes.len().min(1028)).is_some_and(|prefix| {
        prefix
            .windows(5)
            .position(|window| window == b"%PDF-")
            .is_some_and(|offset| offset < 1024)
    }) {
        local.push(FormatId::Pdf);
        evidence.push("pdf_header".into());
    }
    if text_image::has_shell_shebang(bytes) {
        local.push(FormatId::Shell);
        evidence.push("shell_shebang".into());
    }
    let mut container = None;
    if containers::is_zip(bytes) {
        let (formats, result) = containers::zip(bytes, limits);
        local.retain(|f| !matches!(f.adapter(), Some(Adapter::Zip)));
        local.extend(formats);
        evidence.push("zip_header_or_directory".into());
        container = Some((Adapter::Zip, result));
    } else if containers::is_compound(bytes) {
        let (formats, result) = containers::compound(bytes, limits);
        local.retain(|f| !matches!(f.adapter(), Some(Adapter::Compound)));
        local.extend(formats);
        evidence.push("cfb_header_or_directory".into());
        container = Some((Adapter::Compound, result));
    }
    local.sort_unstable();
    local.dedup();

    let requested = declared.unwrap_or_else(|| resolve_format(&local, catalog));
    let unsupported = !FormatId::CORPUS.contains(&requested)
        || (!local.contains(&requested)
            && local.iter().any(|format| {
                format.is_concrete()
                    && !FormatId::CORPUS.contains(format)
                    && !matches!(format, FormatId::Zip | FormatId::Cfb)
            }));
    let envelope = match (
        requested.adapter(),
        container.as_ref().map(|(adapter, _)| *adapter),
    ) {
        (Some(Adapter::Compound), Some(Adapter::Compound)) => Some(FormatId::Cfb),
        (Some(Adapter::Zip), Some(Adapter::Zip)) => Some(FormatId::Zip),
        _ => None,
    };
    let unconfirmed = envelope.filter(|_| !local.contains(&requested));
    let format = unconfirmed.unwrap_or(requested);
    if catalog.iter().any(|f| *f != FormatId::NotEvaluated) {
        evidence.push("catalog_detection".into());
    }
    let resolution = Resolution {
        format,
        local_candidates: local,
        mime_type: magic.map(|kind| kind.mime_type().to_owned()),
        evidence,
    };
    if unsupported {
        let reason = match requested {
            FormatId::Ambiguous => "ambiguous_format",
            FormatId::Unknown => "unknown_format",
            _ => "unsupported_format",
        };
        return Observation {
            resolution,
            ..Observation::failed(Status::Rejected, "format", reason)
        };
    }
    if format == FormatId::Pdf {
        let output = sibilla_b_pdf::PdfExtractor.extract(bytes, limits);
        let stage = match output.error_code.as_deref() {
            Some("invalid_magic") => Some("format"),
            Some(code) if code.starts_with("pdf_parse_") || code == "pdf_password_required" => {
                Some("parse")
            }
            Some(_) => Some("features"),
            None => None,
        };
        let measurements = output.format_features.as_ref().and_then(pdf::signals);
        return Observation {
            resolution,
            status: if output.common_features.is_some() && output.status == Status::Rejected {
                Status::Partial
            } else {
                output.status
            },
            failure_stage: stage.map(str::to_owned),
            reason: output.error_code,
            common: output.common_features,
            pdf: output.format_features.map(Box::new),
            measurements,
        };
    }
    let result = match format.adapter() {
        Some(Adapter::Binary) => binary::extract(format, bytes),
        Some(adapter @ (Adapter::Zip | Adapter::Compound)) => match container {
            Some((detected, mut result)) if detected == adapter => {
                if unconfirmed.is_some() && result.reason.is_none() {
                    result.reason = Some("container_subtype_unconfirmed");
                }
                result
            }
            _ => Parsed::unavailable("format_signature_missing"),
        },
        Some(Adapter::Script) => text_image::script(format, bytes),
        Some(Adapter::Image) => text_image::image(format, bytes),
        Some(Adapter::Pdf) => unreachable!("PDF handled above"),
        None => Parsed::unavailable(match format {
            FormatId::Ambiguous => "ambiguous_format",
            FormatId::Unknown => "unknown_format",
            _ => "adapter_unavailable",
        }),
    };
    let stage = result.reason.map(|reason| match reason {
        "ambiguous_format"
        | "unknown_format"
        | "adapter_unavailable"
        | "format_signature_missing" => "format",
        "malformed_structure" | "unsupported_text_encoding" => "parse",
        _ => "features",
    });
    Observation {
        resolution,
        status: if result.reason.is_some() {
            Status::Partial
        } else {
            Status::Success
        },
        failure_stage: stage.map(str::to_owned),
        reason: result.reason.map(str::to_owned),
        common: Some(sibilla_b_common_features::extract(bytes)),
        pdf: None,
        measurements: result.measurements,
    }
}

/// Resolve one concrete format, treating generic container signatures as envelope evidence.
fn resolve_format(local: &[FormatId], catalog: &[FormatId]) -> FormatId {
    if catalog.contains(&FormatId::Ambiguous) {
        return FormatId::Ambiguous;
    }
    let mut candidates: Vec<_> = local
        .iter()
        .chain(catalog)
        .copied()
        .filter(|format| format.is_concrete())
        .collect();
    for (envelope, adapter) in [
        (FormatId::Zip, Adapter::Zip),
        (FormatId::Cfb, Adapter::Compound),
    ] {
        if candidates
            .iter()
            .any(|format| *format != envelope && format.adapter() == Some(adapter))
        {
            candidates.retain(|format| *format != envelope);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    match candidates.as_slice() {
        [format] => *format,
        [] => FormatId::Unknown,
        _ => FormatId::Ambiguous,
    }
}

struct Parsed {
    measurements: Option<Measurements>,
    reason: Option<&'static str>,
}

impl Parsed {
    /// Build a parser result with no measurements and a diagnostic reason.
    fn unavailable(reason: &'static str) -> Self {
        Self {
            measurements: None,
            reason: Some(reason),
        }
    }

    /// Build a parser result with observations and an optional partial-result reason.
    fn measured(measurements: Measurements, reason: Option<&'static str>) -> Self {
        Self {
            measurements: Some(measurements),
            reason,
        }
    }
}
