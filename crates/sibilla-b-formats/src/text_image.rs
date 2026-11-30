// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use crate::Parsed;
use sibilla_b_schema::mixed::{FormatId, ImageFeatures, Measurements, ScriptFeatures};
use std::io::Cursor;

/// Recognize a bounded shell shebang without interpreting script contents or the filename.
pub(crate) fn has_shell_shebang(bytes: &[u8]) -> bool {
    let Some(header) = bytes.strip_prefix(b"#!") else {
        return false;
    };
    let prefix = &header[..header.len().min(256)];
    let line = match prefix.iter().position(|byte| *byte == b'\n') {
        Some(end) => &prefix[..end],
        None if prefix.len() == header.len() => prefix,
        None => return false,
    };
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let mut words = line.split_ascii_whitespace();
    let mut interpreter = words.next().unwrap_or("").rsplit('/').next().unwrap_or("");
    if interpreter == "env" {
        interpreter = words.next().unwrap_or("");
        if matches!(interpreter, "-S" | "--split-string") {
            interpreter = words.next().unwrap_or("");
        }
    }
    matches!(interpreter, "sh" | "bash" | "dash" | "ash" | "ksh" | "zsh")
}

/// Decode supported text encodings and count static script measurements.
pub(crate) fn script(format: FormatId, bytes: &[u8]) -> Parsed {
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
    let mut features = ScriptFeatures {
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
        ..Default::default()
    };
    let reason = if format == FormatId::Shell && !shell_tokens(&text, &mut features) {
        Some("shell_lexing_incomplete")
    } else {
        None
    };
    Parsed::measured(Measurements::ScriptFeatures(features), reason)
}

/// Count lexical candidates. A token can be an argument even when it looks like a command.
fn shell_tokens(text: &str, features: &mut ScriptFeatures) -> bool {
    let mut lexer = shlex::Shlex::new(text);
    let mut counts = [0_u64; 7];
    for token in &mut lexer {
        counts[6] += 1;
        let token = token.trim_matches(|ch| matches!(ch, ';' | '|' | '&' | '(' | ')'));
        let name = token.rsplit('/').next().unwrap_or(token);
        if token.starts_with("http://") || token.starts_with("https://") {
            counts[5] += 1;
        } else {
            match name {
                "curl" | "wget" | "ftp" | "scp" | "tftp" | "nc" | "socat" => counts[0] += 1,
                "sh" | "bash" | "dash" | "zsh" | "ash" => counts[1] += 1,
                "base64" | "xxd" | "openssl" => counts[2] += 1,
                "eval" => counts[3] += 1,
                "chmod" | "chown" | "chgrp" => counts[4] += 1,
                _ => {}
            }
        }
    }
    if lexer.had_error {
        return false;
    }
    features.network_tool_token_count = Some(counts[0]);
    features.shell_launcher_token_count = Some(counts[1]);
    features.decoder_token_count = Some(counts[2]);
    features.eval_token_count = Some(counts[3]);
    features.permission_change_token_count = Some(counts[4]);
    features.url_token_count = Some(counts[5]);
    features.lexical_token_count = Some(counts[6]);
    true
}

/// Read PNG or JPEG header metadata without decoding pixel data.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_lexical_observations_distinguish_comments_and_errors() {
        let parsed = script(
            FormatId::Shell,
            b"# wget\n/usr/bin/curl 'https://example.org'\necho ok\n",
        );
        let Some(Measurements::ScriptFeatures(features)) = parsed.measurements else {
            panic!("missing shell data");
        };
        assert_eq!(features.network_tool_token_count, Some(1));
        assert_eq!(features.url_token_count, Some(1));
        let parsed = script(FormatId::Shell, b"echo 'unterminated");
        assert_eq!(parsed.reason, Some("shell_lexing_incomplete"));
        let Some(Measurements::ScriptFeatures(features)) = parsed.measurements else {
            panic!("missing partial shell data");
        };
        assert_eq!(features.line_count, Some(1));
        assert_eq!(features.lexical_token_count, None);
    }
}
