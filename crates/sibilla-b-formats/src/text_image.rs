// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use crate::Parsed;
use sibilla_b_schema::mixed::{FormatId, ImageFeatures, Measurements, ScriptFeatures};
use std::io::Cursor;

pub(crate) fn script(bytes: &[u8]) -> Parsed {
    let (encoding, offset) =
        encoding_rs::Encoding::for_bom(bytes).unwrap_or((encoding_rs::UTF_8, 0));
    let Some(text) = encoding.decode_without_bom_handling_and_without_replacement(&bytes[offset..])
    else {
        return Parsed::unavailable("unsupported_text_encoding");
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n' | '\u{c}'))
    {
        return Parsed::unavailable("unsupported_text_encoding");
    }
    Parsed::measured(
        Measurements::ScriptFeatures(ScriptFeatures {
            line_count: Some(text.lines().count() as u64),
            max_line_characters: Some(
                text.lines()
                    .map(|line| line.chars().count())
                    .max()
                    .unwrap_or(0) as u64,
            ),
            nonempty_line_count: Some(
                text.lines().filter(|line| !line.trim().is_empty()).count() as u64
            ),
            character_count: Some(text.chars().count() as u64),
        }),
        None,
    )
}

pub(crate) fn image(format: FormatId, bytes: &[u8]) -> Parsed {
    let features = match format {
        FormatId::Png => {
            let mut decoder = png::Decoder::new(Cursor::new(bytes));
            decoder.set_limits(png::Limits { bytes: 64 * 1024 });
            decoder.read_header_info().ok().map(|info| ImageFeatures {
                width: Some(info.width.into()),
                height: Some(info.height.into()),
                components: Some(info.color_type.samples() as u64),
                bits_per_component: Some(info.bit_depth as u64),
            })
        }
        FormatId::Jpeg => {
            use jpeg_decoder::PixelFormat::{CMYK32, L8, L16, RGB24};
            let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(bytes));
            decoder
                .read_info()
                .ok()
                .and_then(|()| decoder.info())
                .map(|info| {
                    let (components, bits) = match info.pixel_format {
                        L8 => (1, Some(8)),
                        L16 => (1, None),
                        RGB24 => (3, Some(8)),
                        CMYK32 => (4, Some(8)),
                    };
                    ImageFeatures {
                        width: Some(info.width.into()),
                        height: Some(info.height.into()),
                        components: Some(components),
                        bits_per_component: bits,
                    }
                })
        }
        _ => unreachable!("image adapter route"),
    };
    match features {
        Some(features) => {
            let reason = features
                .bits_per_component
                .is_none()
                .then_some("image_precision_unavailable");
            Parsed::measured(Measurements::ImageFeatures(features), reason)
        }
        None => Parsed::unavailable("malformed_structure"),
    }
}
