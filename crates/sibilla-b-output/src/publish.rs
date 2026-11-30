// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufWriter, Read, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
};

/// Create a temporary sibling directory for an output published only after validation.
pub fn new_directory(output: &Path) -> Result<tempfile::TempDir> {
    if output.symlink_metadata().is_ok() {
        bail!("output already exists");
    }
    let parent = parent(output);
    std::fs::create_dir_all(parent)?;
    Ok(tempfile::tempdir_in(parent)?)
}

/// Publish only finished directories and preserve concurrent creators' outputs.
pub fn directory(staging: tempfile::TempDir, output: &Path) -> Result<()> {
    let root = staging.path();
    File::open(root)?.sync_all()?;
    let from = std::ffi::CString::new(root.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(output.as_os_str().as_bytes())?;
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("publish output directory");
    }
    let _ = staging.keep();
    File::open(parent(output))?.sync_all()?;
    Ok(())
}

/// Create a new JSON artifact, flush its buffer, and sync it to disk.
pub fn json(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let file = File::create_new(path)?;
    let mut writer = BufWriter::new(&file);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writeln!(writer)?;
    writer.flush()?;
    file.sync_all()?;
    Ok(())
}

/// Compute the SHA-256 of a file with bounded memory.
pub fn sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// Hash the compact JSON representation used by extraction and assembly manifests.
pub fn fingerprint(value: &serde_json::Value) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}

/// Resolve the parent of an output path, using the working directory for bare filenames.
pub(crate) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
