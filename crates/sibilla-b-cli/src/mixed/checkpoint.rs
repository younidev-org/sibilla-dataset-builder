// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use super::{catalog::Catalog, output_parent};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sibilla_b_output::publish;
use sibilla_b_schema::{Limits, mixed::Observation};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File},
    io::{BufRead, BufReader, BufWriter, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

const BATCH_SIZE: usize = 128;

#[derive(Deserialize, Serialize)]
struct Record<I, O> {
    id: I,
    observation: O,
    duration: u64,
}

/// Persist completed batches independently of the temporary Parquet package.
pub(super) struct Checkpoint {
    root: PathBuf,
    lock: File,
    total: usize,
    reused: usize,
    reader: Option<BufReader<File>>,
    writer: Option<BufWriter<tempfile::NamedTempFile>>,
}

impl Checkpoint {
    pub(super) fn open(
        output: &Path,
        catalog: &Catalog,
        limits: Limits,
        password_file: Option<&Path>,
    ) -> Result<Self> {
        let root = directory(output)?;
        match DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let lock = crate::extract::checkpoint_lock(&root)?;
        ensure!(!output.exists(), "output already exists");
        let manifest = root.join("manifest.json");
        let total = catalog.requests.len();
        let batches = committed_batches(&root, total)?;
        let fingerprint = fingerprint(catalog, limits, password_file)?;
        if manifest.try_exists()? {
            ensure!(
                manifest.symlink_metadata()?.is_file(),
                "invalid checkpoint manifest"
            );
            let previous: String = serde_json::from_reader(BufReader::new(File::open(&manifest)?))?;
            ensure!(
                previous == fingerprint,
                "corpus checkpoint inputs, extraction settings, or executable changed"
            );
        } else {
            ensure!(
                batches == 0,
                "missing manifest for existing corpus checkpoint batches"
            );
            crate::extract::atomic_record(&manifest, &fingerprint)?;
            File::open(output_parent(output))?.sync_all()?;
        }
        let reused = batches.saturating_mul(BATCH_SIZE).min(total);
        Ok(Self {
            root,
            lock,
            total,
            reused,
            reader: None,
            writer: None,
        })
    }

    pub(super) fn reused(&self) -> usize {
        self.reused
    }

    pub(super) fn read(&mut self, index: usize, id: &str) -> Result<(Observation, u64)> {
        if index.is_multiple_of(BATCH_SIZE) {
            self.reader = Some(BufReader::new(File::open(batch_path(
                &self.root,
                index / BATCH_SIZE,
            ))?));
        }
        let reader = self
            .reader
            .as_mut()
            .context("checkpoint batch is missing")?;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let record: Record<String, Observation> =
            serde_json::from_str(&line).context("invalid corpus checkpoint record")?;
        ensure!(
            record.id == id
                && record
                    .observation
                    .common
                    .as_ref()
                    .is_none_or(|common| common.sha256 == id),
            "corpus checkpoint sample ID mismatch"
        );
        if batch_last(index, self.total) {
            ensure!(
                reader.fill_buf()?.is_empty(),
                "extra corpus checkpoint records"
            );
        }
        Ok((record.observation, record.duration))
    }

    pub(super) fn write(
        &mut self,
        index: usize,
        id: &str,
        observation: &Observation,
        duration: u64,
    ) -> Result<()> {
        if self.writer.is_none() {
            self.writer = Some(BufWriter::new(tempfile::NamedTempFile::new_in(&self.root)?));
        }
        let writer = self
            .writer
            .as_mut()
            .context("checkpoint writer is missing")?;
        serde_json::to_writer(
            &mut *writer,
            &Record {
                id,
                observation,
                duration,
            },
        )?;
        writeln!(writer)?;
        if batch_last(index, self.total) {
            let file = self
                .writer
                .take()
                .context("checkpoint writer is missing")?
                .into_inner()?;
            file.as_file().sync_all()?;
            file.persist_noclobber(batch_path(&self.root, index / BATCH_SIZE))
                .context("commit corpus checkpoint batch")?;
            File::open(&self.root)?.sync_all()?;
        }
        Ok(())
    }

    pub(super) fn complete(self) -> Result<()> {
        for batch in 0..self.total.div_ceil(BATCH_SIZE) {
            fs::remove_file(batch_path(&self.root, batch))?;
        }
        fs::remove_file(self.root.join("manifest.json"))?;
        fs::remove_file(self.root.join("lock"))?;
        // A killed process may leave a temporary batch. Preserve any extra files.
        match fs::remove_dir(&self.root) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
            Err(error) => {
                return Err(error).context("corpus was published but checkpoint cleanup failed");
            }
        }
        drop(self.lock);
        Ok(())
    }
}

pub(super) fn directory(output: &Path) -> Result<PathBuf> {
    let filename = output.file_name().context("missing output name")?;
    let mut name = std::ffi::OsString::from(".");
    name.push(filename);
    name.push(".corpus-checkpoints");
    Ok(output_parent(output).canonicalize()?.join(name))
}

/// A committed run contains a contiguous prefix of regular, numbered batches.
fn committed_batches(root: &Path, total: usize) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(".jsonl")) else {
            continue;
        };
        ensure!(
            stem.len() == 20
                && stem.bytes().all(|byte| byte.is_ascii_digit())
                && entry.file_type()?.is_file(),
            "invalid corpus checkpoint batch {name:?}"
        );
        count += 1;
    }
    ensure!(
        count <= total.div_ceil(BATCH_SIZE),
        "extra corpus checkpoint batches"
    );
    for index in 0..count {
        ensure!(
            batch_path(root, index).try_exists()?,
            "missing corpus checkpoint batch {index}"
        );
    }
    Ok(count)
}

fn batch_last(index: usize, total: usize) -> bool {
    (index + 1).is_multiple_of(BATCH_SIZE) || index + 1 == total
}

fn batch_path(root: &Path, batch: usize) -> PathBuf {
    root.join(format!("{batch:020}.jsonl"))
}

/// Bind reuse to the selected rows, extraction profile, and local input identities.
fn fingerprint(catalog: &Catalog, limits: Limits, password_file: Option<&Path>) -> Result<String> {
    let binary = publish::sha256(&std::env::current_exe()?)?;
    let password = password_file.map(publish::sha256).transpose()?;
    let mut digest = Sha256::new();
    serde_json::to_writer(
        &mut digest,
        &(
            binary,
            password,
            limits,
            catalog.kind,
            &catalog.artifacts,
            &catalog.requests,
        ),
    )?;
    let paths: BTreeSet<_> = catalog
        .requests
        .iter()
        .flat_map(|(_, request)| std::iter::once(&request.source).chain(&request.alternate_sources))
        .map(|input| &input.path)
        .collect();
    for path in paths {
        crate::interrupt::check()?;
        let identity = match fs::symlink_metadata(path) {
            Ok(info) => Some((
                info.dev(),
                info.ino(),
                info.mode(),
                info.len(),
                info.mtime(),
                info.mtime_nsec(),
                info.ctime(),
                info.ctime_nsec(),
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("stat checkpoint input {}", path.display()));
            }
        };
        serde_json::to_writer(&mut digest, &identity)?;
    }
    Ok(format!("{:x}", digest.finalize()))
}
