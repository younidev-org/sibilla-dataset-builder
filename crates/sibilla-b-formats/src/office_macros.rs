// SPDX-License-Identifier: GPL-3.0-or-later
use cfb::CompoundFile;
use std::{io::{Read, Seek}, path::{Path, PathBuf}};

pub(crate) const LIMIT: usize = 8 * 1024 * 1024;

pub(crate) fn vba<R: Read + Seek>(
    file: &mut CompoundFile<R>, dirs: &[PathBuf], mut limit: usize,
) -> Option<[u64; 4]> {
    let mut counts = [0; 4];
    for dir in dirs {
        let data = stream(file, dir, limit)?;
        let directory = decompress(&data, limit)?;
        limit = limit.checked_sub(directory.len())?;
        let root = dir.parent()?;
        let candidates = file.read_storage(root).ok()?.filter(|entry| {
            entry.is_stream() && !entry.name().eq_ignore_ascii_case("dir")
                && !entry.name().eq_ignore_ascii_case("_VBA_PROJECT")
                && !entry.name().get(..6).is_some_and(|p| p.eq_ignore_ascii_case("__SRP_"))
        }).count();
        let mut seen = std::collections::BTreeSet::new();
        for (i, _) in directory.windows(2).enumerate().filter(|(_, w)| *w == [0x1a, 0]) {
            let Some((name, offset)) = module(&directory[i..]) else { continue };
            if name.is_empty() || name.contains(['/', '\\', '\0']) || !seen.insert(name.to_lowercase()) {
                return None;
            }
            let bytes = stream(file, &root.join(name), LIMIT)?;
            let code = decompress(bytes.get(offset..)?, limit)?;
            limit = limit.checked_sub(code.len())?;
            if code.contains(&0) { return None; }
            counts[0] += 1;
            for token in code.split(|b| !b.is_ascii_alphanumeric() && *b != b'_') {
                if [b"autoopen".as_slice(), b"auto_open", b"document_open", b"workbook_open", b"presentation_open"]
                    .iter().any(|name| token.eq_ignore_ascii_case(name)) { counts[1] += 1; }
                if [b"shell".as_slice(), b"shellexecute", b"createprocess", b"wscript"]
                    .iter().any(|name| token.eq_ignore_ascii_case(name)) { counts[2] += 1; }
            }
            counts[3] += code.windows(7).filter(|w| w.eq_ignore_ascii_case(b"http://")).count() as u64;
            counts[3] += code.windows(8).filter(|w| w.eq_ignore_ascii_case(b"https://")).count() as u64;
        }
        if seen.is_empty() || seen.len() != candidates { return None; }
    }
    Some(counts)
}

// Require the adjacent MS-OVBA records from MODULESTREAMNAME through MODULEOFFSET.
fn module(mut data: &[u8]) -> Option<(String, usize)> {
    fn record<'a>(data: &mut &'a [u8], kind: u16) -> Option<&'a [u8]> {
        if word(data, 0)? != kind { return None; }
        let end = 6_usize.checked_add(dword(data, 2)? as usize)?;
        let payload = data.get(6..end)?;
        *data = data.get(end..)?;
        Some(payload)
    }
    record(&mut data, 0x001a)?;
    let unicode = record(&mut data, 0x0032)?;
    if unicode.len() > 62 || unicode.len() % 2 != 0 { return None; }
    let name = String::from_utf16(&unicode.chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>()).ok()?;
    record(&mut data, 0x001c)?;
    record(&mut data, 0x0048)?;
    let offset = record(&mut data, 0x0031)?;
    if offset.len() != 4 { return None; }
    Some((name, dword(offset, 0)? as usize))
}

fn stream<R: Read + Seek>(file: &mut CompoundFile<R>, path: &Path, limit: usize) -> Option<Vec<u8>> {
    let stream = file.open_stream(path).ok()?;
    if stream.len() > limit as u64 { return None; }
    let mut bytes = Vec::new();
    stream.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

fn word(data: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(i..i+2)?.try_into().ok()?))
}

fn dword(data: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(i..i+4)?.try_into().ok()?))
}

// Each MS-OVBA chunk uses only its own 4 KiB history.
fn decompress(mut bytes: &[u8], limit: usize) -> Option<Vec<u8>> {
    bytes = bytes.strip_prefix(&[1])?;
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let header = word(bytes, 0)?;
        if header & 0x7000 != 0x3000 { return None; }
        let size = usize::from(header & 0xfff) + 3;
        let mut chunk = bytes.get(2..size)?;
        bytes = bytes.get(size..)?;
        let base = out.len();
        if header & 0x8000 == 0 {
            if chunk.len() != 4096 || out.len() + 4096 > limit { return None; }
            out.extend_from_slice(chunk);
            continue;
        }
        while let Some((&bits, rest)) = chunk.split_first() {
            chunk = rest;
            for bit in 0..8 {
                if chunk.is_empty() { break; }
                if bits & (1 << bit) == 0 {
                    if out.len() == limit || out.len() - base == 4096 { return None; }
                    out.push(chunk[0]);
                    chunk = &chunk[1..];
                } else {
                    let token = usize::from(word(chunk, 0)?);
                    chunk = &chunk[2..];
                    let produced = out.len() - base;
                    let shift = 16 - produced.next_power_of_two().trailing_zeros().max(4);
                    let length = (token & ((1 << shift) - 1)) + 3;
                    let distance = (token >> shift) + 1;
                    if distance > produced || produced + length > 4096 || out.len() + length > limit { return None; }
                    for _ in 0..length { out.push(out[out.len() - distance]); }
                }
            }
        }
    }
    Some(out)
}

pub(crate) fn xlm<R: Read + Seek>(file: &mut CompoundFile<R>, limit: usize) -> Option<(u64,u64)> {
    workbook(&stream(file, Path::new("/Workbook"), limit)?)
}

fn biff_record(data: &mut &[u8]) -> Option<(u16, usize)> {
    let kind = word(data, 0)?;
    let end = 4 + usize::from(word(data, 2)?);
    (end <= data.len()).then_some((kind, end))
}

fn bof(data: &[u8], kind: u16) -> bool {
    word(data, 0) == Some(0x0809) && word(data, 2).is_some_and(|size| size >= 4)
        && word(data, 4) == Some(0x0600) && word(data, 6) == Some(kind)
}

fn workbook(bytes: &[u8]) -> Option<(u64, u64)> {
    if !bof(bytes, 5) { return None; }
    let mut data = bytes;
    let mut offsets = std::collections::BTreeSet::new();
    loop {
        let (kind, end) = biff_record(&mut data)?;
        match kind {
            0x002f => return None, // FILEPASS
            0x000a => break,
            0x0085 => {
                let body = data.get(4..end)?;
                if *body.get(5)? == 1 && !offsets.insert(dword(body, 0)? as usize) { return None; }
            }
            _ => {}
        }
        data = &data[end..];
    }
    let mut formulas = 0;
    let mut minimum = bytes.len() - data.len() + 4;
    for &offset in &offsets {
        if offset < minimum { return None; }
        let mut sheet = bytes.get(offset..)?;
        if !bof(sheet, 0x0040) { return None; }
        let (_, end) = biff_record(&mut sheet)?;
        sheet = &sheet[end..];
        loop {
            let (kind, end) = biff_record(&mut sheet)?;
            sheet = &sheet[end..];
            match kind {
                0x000a => break,
                0x0006 if end >= 26 => formulas += 1,
                0x0006 | 0x0809 => return None,
                _ => {}
            }
        }
        minimum = bytes.len() - sheet.len();
    }
    Some((offsets.len() as u64, formulas))
}
