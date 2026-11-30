// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use anyhow::Result;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// List regular inputs in directory order, skipping the supplied output workspace.
pub(crate) fn files(
    path: &Path,
    recursive: bool,
    skip: &Path,
    follow: bool,
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    visit(
        path,
        recursive,
        &mut files,
        skip,
        follow,
        &mut BTreeSet::new(),
    )?;
    Ok(files)
}

/// Collect input paths deterministically while respecting symlink and recursion policies.
fn visit(
    path: &Path,
    recursive: bool,
    files: &mut Vec<PathBuf>,
    skip: &Path,
    follow: bool,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    if path == skip {
        return Ok(());
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        if follow {
            visit(
                &std::fs::canonicalize(path)?,
                recursive,
                files,
                skip,
                follow,
                visited,
            )?;
        }
        return Ok(());
    }
    if metadata.is_file() {
        files.push(path.to_owned());
    } else if metadata.is_dir() {
        if !visited.insert(std::fs::canonicalize(path)?) {
            return Ok(());
        }
        let mut entries = std::fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let kind = entry.file_type()?;
            if kind.is_file()
                || (recursive && kind.is_dir())
                || (follow && kind.is_symlink() && (recursive || entry.path().is_file()))
            {
                visit(&entry.path(), recursive, files, skip, follow, visited)?;
            }
        }
    }
    Ok(())
}
