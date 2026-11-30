// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use sibilla_b_schema::{
    PdfFeatures,
    mixed::{Measurements, PdfSignals},
};

/// Reduce parser observations to analyst-facing combinations while preserving unknowns.
pub(super) fn signals(pdf: &PdfFeatures) -> Option<Measurements> {
    let parsed = pdf.malware.as_ref()?;
    Some(Measurements::PdfSignals(PdfSignals {
        open_trigger_javascript_present: present(parsed.document_open_javascript_count),
        launch_and_linked_attachment_present: both(
            parsed.launch_action_count,
            parsed.action_linked_attachments,
        ),
        script_and_uri_action_present: both(parsed.javascript_count, parsed.uri_action_count),
        executable_attachment_present: present(parsed.attachment_executable_signatures),
        unreachable_objects_per_million: parsed
            .unreachable_objects
            .zip(parsed.reachable_objects)
            .and_then(|(unreachable, reachable)| {
                let total = unreachable.checked_add(reachable)?;
                unreachable.checked_mul(1_000_000)?.checked_div(total)
            }),
    }))
}

/// Convert an observed count into a nullable presence indicator.
fn present(value: Option<u64>) -> Option<u64> {
    value.map(|v| u64::from(v > 0))
}

/// Combine two nullable observations without interpreting unavailable evidence as absence.
fn both(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(0), _) | (_, Some(0)) => Some(0),
        (Some(_), Some(_)) => Some(1),
        _ => None,
    }
}
