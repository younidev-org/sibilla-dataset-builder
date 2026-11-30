// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use super::catalog::{Input, Member};
use std::{
    fs::File,
    io::{BufReader, Read},
    path::{Path, PathBuf},
};
use zip::ZipArchive;

type ReadResult<T> = Result<T, &'static str>;

/// Keep one ZIP directory open per supervised worker. Members stay in memory.
#[derive(Default)]
pub(super) struct Reader {
    archive: Option<(PathBuf, ZipArchive<BufReader<File>>)>,
    password: Option<Vec<u8>>,
}

impl Reader {
    /// Read a loose file or a bounded ZIP member, reusing the current archive directory.
    pub(super) fn read(
        &mut self,
        input: &Input,
        password_file: Option<&Path>,
        limit: u64,
    ) -> ReadResult<Vec<u8>> {
        let Some(member) = &input.member else {
            return sibilla_b_core::read_sample(&input.path, limit)
                .map_err(|_| "input_read_failed");
        };
        if member.size > limit {
            return Err("size_limit");
        }
        if self
            .archive
            .as_ref()
            .is_none_or(|(path, _)| path != &input.path)
        {
            self.archive = Some((input.path.clone(), open(&input.path)?));
        }
        let (_, archive) = self.archive.as_mut().ok_or("archive_open_failed")?;
        let index = archive
            .index_for_name(&member.name)
            .ok_or("zip_member_missing")?;
        let entry = archive
            .by_index_data(index)
            .map_err(|_| "zip_member_read_failed")?;
        if !entry.is_file() || entry.size() != member.size {
            return Err("zip_member_metadata_mismatch");
        }
        let file = if entry.encrypted() {
            if self.password.is_none() {
                self.password = Some(read_password(password_file)?);
            }
            archive.by_index_decrypt(
                index,
                self.password.as_deref().ok_or("zip_password_required")?,
            )
        } else {
            archive.by_index(index)
        };
        read_member(file.map_err(|_| "zip_member_open_failed")?, member)
    }
}

/// Open a regular ZIP file and reject duplicate member names.
fn open(path: &Path) -> ReadResult<ZipArchive<BufReader<File>>> {
    let file = sibilla_b_core::open_sample(path).map_err(|_| "archive_open_failed")?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("archive_open_failed");
    }
    let archive = ZipArchive::new(BufReader::new(file)).map_err(|_| "invalid_zip_archive")?;
    if archive.has_duplicate_names() {
        return Err("duplicate_zip_member_names");
    }
    Ok(archive)
}

/// Read a single member and check the decoded byte count against the catalog.
fn read_member(file: impl Read, member: &Member) -> ReadResult<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(member.size + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "zip_member_read_failed")?;
    if bytes.len() as u64 != member.size {
        return Err("zip_member_size_mismatch");
    }
    Ok(bytes)
}

/// Read one bounded password line from the explicit local password file.
fn read_password(path: Option<&Path>) -> ReadResult<Vec<u8>> {
    let mut bytes = sibilla_b_core::read_sample(path.ok_or("zip_password_required")?, 4096)
        .map_err(|_| "zip_password_file_invalid")?;
    if bytes.len() > 4096 {
        return Err("zip_password_file_invalid");
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty() || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err("zip_password_file_invalid");
    }
    Ok(bytes)
}
