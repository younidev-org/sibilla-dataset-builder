// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sibilla_b_output::{
    Row,
    mixed::{BaseMetadata, View, ledger_schema, mask_schema},
    parquet_rows, registry,
};
use sibilla_b_schema::mixed::FormatId;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sibilla-b"))
        .arg("--quiet")
        .args(args)
        .output()
        .unwrap()
}

fn succeeds(args: &[&str]) -> Output {
    let output = cli(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn jsonl(path: &Path, rows: &[Value]) {
    let records: Vec<_> = rows.iter().map(Value::to_string).collect();
    fs::write(path, records.join("\n")).unwrap();
}

fn outcomes(base: &Path) -> Vec<Row> {
    parquet_rows(&base.join("outcomes.parquet"), ledger_schema())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn mixed_cli_preserves_partial_unresolved_and_failed_observations() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let pdf = b"%PDF-1.7\n";
    let pdf_id = hash(pdf);
    let elf = fs::read("/bin/true").unwrap();
    let elf_id = hash(&elf);
    let unknown_id = hash(b"");
    let mismatch = "1".repeat(64);
    let missing = "2".repeat(64);
    let ambiguous = hash(b"%PDF-1.4\n");
    let script_id = hash(b"\xef\xbb\xbf# comment\necho test\n");
    fs::write(root.join("malformed.bin"), pdf).unwrap();
    fs::write(root.join("renamed.pdf"), elf).unwrap();
    fs::write(root.join("empty.pdf"), []).unwrap();
    fs::write(root.join("other.bin"), b"%PDF-1.4\n").unwrap();
    fs::write(root.join("script"), b"\xef\xbb\xbf# comment\necho test\n").unwrap();
    let requests = root.join("requests.jsonl");
    jsonl(
        &requests,
        &[
            json!({"sample_id": pdf_id, "path": "malformed.bin", "label": 0, "occurrence_ids": ["a", "b"]}),
            json!({"sample_id": elf_id, "path": "renamed.pdf", "label": 1}),
            json!({"sample_id": unknown_id, "path": "empty.pdf", "label": 0}),
            json!({"sample_id": mismatch, "path": "empty.pdf"}),
            json!({"sample_id": missing, "path": "missing"}),
            json!({"sample_id": ambiguous, "path": "other.bin", "format_id": "elf"}),
            json!({"sample_id": script_id, "path": "script", "format_id": "shell", "label": 0}),
        ],
    );
    let base = root.join("base");
    let extract = [
        "extract",
        "mixed",
        "-i",
        requests.to_str().unwrap(),
        "--root",
        root.to_str().unwrap(),
        "-o",
        base.to_str().unwrap(),
        "-j",
        "2",
    ];
    succeeds(&extract);
    assert!(!cli(&extract).status.success());
    let ledger = outcomes(&base);
    assert_eq!(ledger.len(), 7);
    assert!(
        ledger
            .windows(2)
            .all(|rows| rows[0]["sample_id"].as_str() < rows[1]["sample_id"].as_str())
    );
    let row = |id: &str| ledger.iter().find(|row| row["sample_id"] == id).unwrap();
    assert_eq!(row(&pdf_id)["extraction_status"], "partial");
    assert_eq!(row(&pdf_id)["catalog_occurrence_count"], 2);
    assert_eq!(row(&elf_id)["format_id"], "elf");
    assert_eq!(row(&elf_id)["extraction_status"], "success");
    assert_eq!(row(&unknown_id)["format_id"], "unknown");
    assert_eq!(row(&unknown_id)["view_id"], "common");
    assert_eq!(row(&ambiguous)["format_id"], "ambiguous");
    assert_eq!(row(&script_id)["feature_schema_id"], "shell-static-v2");
    assert_eq!(row(&mismatch)["failure_reason"], "sample_id_mismatch");
    assert_eq!(row(&missing)["failure_reason"], "input_read_failed");
    assert!(row(&mismatch)["view_id"].is_null());
    assert_eq!(row(&missing)["identity_verified"], false);

    let metadata: BaseMetadata =
        serde_json::from_slice(&fs::read(base.join("base_metadata.json")).unwrap()).unwrap();
    let descriptors = registry::registry().unwrap();
    let pdf = View::new(Some(FormatId::Pdf), metadata.limits, &descriptors);
    let pdf_row = parquet_rows(&base.join("features/pdf.parquet"), pdf.schema())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let pdf_mask = parquet_rows(&base.join("masks/pdf.parquet"), mask_schema())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let columns = &metadata.views["pdf"].columns;
    let position = |id| columns.iter().position(|column| column.id == id).unwrap();
    let applies = pdf_mask["applicable"].as_str().unwrap().as_bytes();
    let observed = pdf_mask["observed"].as_str().unwrap().as_bytes();
    let page_count = position("pdf.page_count");
    assert_eq!((applies[page_count], observed[page_count]), (b'1', b'0'));
    assert!(pdf_row["pdf.page_count"].is_null());
    let decoded = position("pdf.decoded_stream_size_mean");
    assert_eq!((applies[decoded], observed[decoded]), (b'0', b'0'));
    let common = View::new(None, metadata.limits, &descriptors);
    let rows = parquet_rows(&base.join("features/common.parquet"), common.schema()).unwrap();
    let empty = rows
        .map(Result::unwrap)
        .find(|row| row["sample_id"] == unknown_id)
        .unwrap();
    assert_eq!(empty["common.size_bytes"], 0);
    assert_eq!(empty["common.entropy_global"], 0.0);
    assert!(!empty.contains_key("label"));
    assert!(!empty.contains_key("common.magic_present"));

    let assignments = root.join("assignments.jsonl");
    let dataset = root.join("dataset");
    let assemble = [
        "dataset",
        "assemble",
        "--base",
        base.to_str().unwrap(),
        "--assignments",
        assignments.to_str().unwrap(),
        "-o",
        dataset.to_str().unwrap(),
    ];
    jsonl(
        &assignments,
        &[
            json!({"sample_id": pdf_id, "split": "train", "component_id": "crossing"}),
            json!({"sample_id": elf_id, "split": "test", "component_id": "crossing"}),
        ],
    );
    let failure = cli(&assemble);
    assert!(String::from_utf8_lossy(&failure.stderr).contains("component crosses"));
    assert!(!dataset.exists());

    jsonl(
        &assignments,
        &[
            json!({"sample_id": pdf_id, "split": "train", "component_id": "pdf-group"}),
            json!({"sample_id": elf_id, "split": "test", "component_id": "elf-group"}),
        ],
    );
    succeeds(&assemble);
    let frozen: Value =
        serde_json::from_slice(&fs::read(dataset.join("dataset_metadata.json")).unwrap()).unwrap();
    assert_eq!(
        frozen["split_counts"],
        json!({"train": 1, "validation": 0, "test": 1})
    );
    assert_eq!(frozen["labeled_usable_unassigned"], 2);

    fs::write(base.join("masks/pdf.parquet"), b"modified").unwrap();
    let second = root.join("second");
    let failure = cli(&[
        "dataset",
        "assemble",
        "-b",
        base.to_str().unwrap(),
        "--assignments",
        assignments.to_str().unwrap(),
        "-o",
        second.to_str().unwrap(),
    ]);
    assert!(String::from_utf8_lossy(&failure.stderr).contains("checksum mismatch"));
    assert!(!second.exists());
}

#[test]
fn bfsort_snapshot_preserves_occurrences_and_routes_once_per_hash() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let contents = b"%PDF-1.7\n";
    let id = hash(contents);
    let objects = root.join("objects").join(&id[..2]);
    fs::create_dir_all(&objects).unwrap();
    fs::write(objects.join(&id), contents).unwrap();
    let catalog = root.join("query.json");
    let query = json!({"occurrences": 2, "unique_objects": 1, "rows": [
        {"sha256": id, "occurrence_id": "a".repeat(64), "detection": {"detected_format":"pdf", "detector_version": "bfs-demo"}, "original_name": "first.pdf"},
        {"sha256": id, "occurrence_id": "b".repeat(64), "detection": {"detected_format":"pdf"}, "original_name": "second.pdf"}
    ]});
    fs::write(&catalog, query.to_string()).unwrap();
    let base = root.join("base");
    succeeds(&[
        "extract",
        "mixed",
        "--bfsort-query",
        catalog.to_str().unwrap(),
        "--root",
        root.to_str().unwrap(),
        "--type",
        "malicious",
        "-o",
        base.to_str().unwrap(),
    ]);
    let rows = outcomes(&base);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["sample_id"], id);
    assert_eq!(rows[0]["label"], 1);
    assert_eq!(rows[0]["catalog_occurrence_count"], 2);
    assert_eq!(
        fs::read(base.join("catalog.json")).unwrap(),
        fs::read(catalog).unwrap()
    );

    let output = succeeds(&["schema", "--format", "elf"]);
    let schema: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(schema["feature_schema_id"], "elf-v2");
    assert!(
        schema["columns"]
            .as_array()
            .unwrap()
            .iter()
            .any(|column| column["id"] == "elf.section_count")
    );
}

#[test]
fn sqlite_zip_corpus_keeps_both_scan_outcomes_and_freezes_year_splits() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let catalog = root.join("20-25-malware.sqlite");
    let mut sql = String::from(
        "CREATE TABLE occurrences(year, hash, source_archive);
         CREATE TABLE export_entries(year, archive_path, path, sha256, size,
             original_entry_name, detected_format, mismatch_status);",
    );
    let items = [
        (2023, b"%PDF-1.3\n".as_slice(), "pdf"),
        (2024, b"%PDF-1.4\n".as_slice(), "pdf"),
        (2025, b"%PDF-1.5\n".as_slice(), "pdf"),
        (2025, b"missing spreadsheet".as_slice(), "xlsx"),
        (2025, b"missing".as_slice(), "doc"),
    ];
    for (year, bytes, format) in items {
        let id = hash(bytes);
        let member = format!("{format}/{id}.sample");
        sql.push_str(&format!(
            "INSERT INTO export_entries VALUES({year},'{format}.zip','{member}','{id}',{},'original','{format}','match');
             INSERT INTO occurrences VALUES({year},'{id}','daily.zip');",
            bytes.len()
        ));
        if format == "pdf" {
            let dir = root.join(format!("{year}-malware-export"));
            fs::create_dir(&dir).unwrap();
            let mut writer = zip::ZipWriter::new(fs::File::create(dir.join("pdf.zip")).unwrap());
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .with_aes_encryption(zip::AesMode::Aes256, "fixture-password");
            writer.start_file(member, options).unwrap();
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap();
        }
    }
    // The earliest indexed copy is missing. A later copy should still verify.
    sql.push_str(&format!(
        "INSERT INTO export_entries VALUES(2021,'absent.zip','pdf/first.sample','{}',{},'original','pdf','match');",
        hash(items[0].1), items[0].1.len()
    ));
    let created = match Command::new("sqlite3").arg(&catalog).arg(sql).output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SQLite ZIP integration requires the optional sqlite3 CLI");
            return;
        }
        Err(error) => panic!("cannot start sqlite3: {error}"),
    };
    assert!(created.status.success(), "{:?}", created.stderr);

    let password = root.join("password");
    fs::write(&password, b"fixture-password\n").unwrap();
    let benign = b"%PDF-1.6\n";
    fs::write(root.join("benign.sample"), benign).unwrap();
    let additional = root.join("benign.jsonl");
    jsonl(
        &additional,
        &[json!({
            "sample_id": hash(benign), "path": "benign.sample", "label": 0, "year": 2025, "format_id": "pdf"
        })],
    );

    let scans = root.join("scans.jsonl");
    jsonl(
        &scans,
        &[
            json!({"sample_id": hash(items[0].1), "status": "detected"}),
            json!({"sample_id": hash(items[1].1), "status": "no_detection"}),
            json!({"sample_id": hash(items[3].1), "status": "no_detection"}),
            json!({"sample_id": hash(items[4].1), "status": "error"}),
        ],
    );
    let base = root.join("base");
    succeeds(&[
        "extract",
        "mixed",
        "--bfsort-sqlite",
        catalog.to_str().unwrap(),
        "--root",
        root.to_str().unwrap(),
        "--type",
        "malicious",
        "--password-file",
        password.to_str().unwrap(),
        "--additional-requests",
        additional.to_str().unwrap(),
        "--clamav-results",
        scans.to_str().unwrap(),
        "-o",
        base.to_str().unwrap(),
    ]);
    let rows = outcomes(&base);
    assert_eq!(rows.len(), 6);
    let find = |bytes: &[u8]| {
        let id = hash(bytes);
        rows.iter().find(|row| row["sample_id"] == id).unwrap()
    };
    assert_eq!(find(items[0].1)["identity_verified"], true);
    assert_eq!(find(items[0].1)["year"], 2021);
    assert_eq!(find(items[0].1)["is_detected"], true);
    assert_eq!(find(items[1].1)["is_detected"], false);
    assert_eq!(find(items[1].1)["is_malware"], true);
    assert!(find(items[2].1)["is_detected"].is_null());
    assert_eq!(find(items[2].1)["clamav_status"], "unknown");
    assert_eq!(find(items[4].1)["failure_reason"], "archive_open_failed");
    assert_eq!(find(items[4].1)["clamav_status"], "error");
    assert_eq!(find(benign)["is_malware"], false);
    assert_eq!(find(items[3].1)["catalog_format_candidates"], "xlsx");
    assert_eq!(find(items[3].1)["failure_reason"], "archive_open_failed");

    let dataset = root.join("splits");
    succeeds(&[
        "dataset",
        "assemble",
        "-b",
        base.to_str().unwrap(),
        "--validation-year",
        "2024",
        "--test-year",
        "2025",
        "-o",
        dataset.to_str().unwrap(),
    ]);
    let report: Value =
        serde_json::from_slice(&fs::read(dataset.join("dataset_metadata.json")).unwrap()).unwrap();
    assert_eq!(
        report["split_counts"],
        json!({"train": 1, "validation": 1, "test": 2})
    );
    assert_eq!(
        report["split_coverage"]["validation"][0],
        json!({
            "format_id": "pdf", "label": "malicious", "clamav_status": "no_detection", "count": 1
        })
    );
}

/// Carry all corpus views from loose, extensionless files through frozen splits.
#[test]
fn loose_corpus_routes_by_content_and_assembles_all_supported_formats() {
    use std::{
        io::{Cursor, Write},
        os::unix::fs::symlink,
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let office_fixture = |main_part| {
        let mut package = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ["[Content_Types].xml", main_part] {
            package
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            package.write_all(b"<fixture/>").unwrap();
        }
        package.finish().unwrap().into_inner()
    };
    let mut fixtures = vec![
        (FormatId::Pdf, b"%PDF-1.7\n".to_vec()),
        (FormatId::Elf, fs::read("/bin/true").unwrap()),
        (
            FormatId::Shell,
            b"#!/usr/bin/env -S bash -eu\necho fixture\n".to_vec(),
        ),
        (FormatId::Docx, office_fixture("word/document.xml")),
        (FormatId::Xlsx, office_fixture("xl/workbook.xml")),
    ];
    for (format, stream) in [
        (FormatId::Doc, "WordDocument"),
        (FormatId::Xls, "Workbook"),
        (FormatId::Ppt, "PowerPoint Document"),
    ] {
        let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        compound
            .create_stream(stream)
            .unwrap()
            .write_all(b"fixture")
            .unwrap();
        fixtures.push((format, compound.into_inner().into_inner()));
    }

    let samples = root.join("samples");
    let nested = samples.join("nested");
    fs::create_dir_all(&nested).unwrap();
    for (index, (_, bytes)) in fixtures.iter().enumerate() {
        fs::write(nested.join(format!("sample-{index}")), bytes).unwrap();
    }
    fs::copy(nested.join("sample-2"), samples.join("duplicate.pdf")).unwrap();
    symlink(nested.join("sample-0"), samples.join("ignored-link")).unwrap();

    let base = samples.join("base");
    succeeds(&[
        "extract",
        "corpus",
        "--files",
        samples.to_str().unwrap(),
        "--type",
        "benign",
        "-o",
        base.to_str().unwrap(),
        "-j",
        "2",
    ]);
    let ledger = outcomes(&base);
    assert_eq!(ledger.len(), FormatId::CORPUS.len());
    let mut assignments = Vec::new();
    for (index, (format, bytes)) in fixtures.iter().enumerate() {
        let id = hash(bytes);
        let row = ledger.iter().find(|row| row["sample_id"] == id).unwrap();
        assert_eq!(row["view_id"], format.id());
        assert_eq!(row["feature_schema_id"], format.schema().unwrap());
        assert_eq!(row["is_malware"], false);
        assert_eq!(row["identity_verified"], true);
        let split = ["train", "validation", "test"][index % 3];
        assignments.push(json!({"sample_id": id, "split": split}));
    }

    let output = succeeds(&["inspect", base.to_str().unwrap(), "--json", "--columns"]);
    let inspection: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inspection["catalog_kind"], "files");
    assert_eq!(inspection["report"]["usable_rows"], 8);
    assert_eq!(inspection["report"]["catalog_occurrences"], 9);
    assert!(inspection["views"]["shell"]["columns"].is_array());

    let assignment_path = root.join("assignments.jsonl");
    jsonl(&assignment_path, &assignments);
    let dataset = root.join("dataset");
    succeeds(&[
        "dataset",
        "assemble",
        "--base",
        base.to_str().unwrap(),
        "--assignments",
        assignment_path.to_str().unwrap(),
        "-o",
        dataset.to_str().unwrap(),
    ]);
    let metadata: Value =
        serde_json::from_slice(&fs::read(dataset.join("dataset_metadata.json")).unwrap()).unwrap();
    assert_eq!(
        metadata["split_counts"],
        json!({"train": 3, "validation": 3, "test": 2})
    );
}

/// Build a benign one-page PDF with correct object offsets for archive fixtures.
fn one_page_pdf() -> Vec<u8> {
    use std::io::Write;

    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (index, object) in [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] >>",
    ]
    .iter()
    .enumerate()
    {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj\n{object}\nendobj", index + 1).unwrap();
    }
    let xref = pdf.len();
    pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    writeln!(
        pdf,
        "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
    )
    .unwrap();
    pdf
}

/// Check that inventory metadata drives extraction, while archive bytes verify identity.
#[test]
fn inventory_v6_reads_archive_members_and_preserves_labels_and_verdicts() {
    use std::io::{Cursor, Write};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let database = root.join("sibilla-inventory-2020-2025.sqlite");
    let archive_root = root.join("exports");
    let archive = "2022-malware-export/mixed.zip";
    fs::create_dir_all(archive_root.join("2022-malware-export")).unwrap();

    let pdf = one_page_pdf();
    // The local detector finds a PDF header. The inventory declares this text as shell.
    let missed = b"# %PDF-1.7\nprintf 'fixture'\n";
    let unknown = b"#!/bin/sh\necho unknown\n";
    let pdf_id = hash(&pdf);
    let missed_id = hash(missed);
    let unknown_id = hash(unknown);
    let missing_member = hash(b"missing member");
    let missing_archive = hash(b"missing archive");
    let wrong_hash = hash(b"wrong");
    let wrong_size = hash(b"longer");
    let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    compound
        .create_stream("PROJECT")
        .unwrap()
        .write_all(b"fixture")
        .unwrap();
    let compound = compound.into_inner().into_inner();
    let compound_id = hash(&compound);
    let mut zip = zip::ZipWriter::new(fs::File::create(archive_root.join(archive)).unwrap());
    for (name, bytes) in [
        ("pdf/benign.sample", pdf.as_slice()),
        ("ppt/unconfirmed.sample", compound.as_slice()),
        ("shell/missed.sample", missed.as_slice()),
        ("shell/missed-copy.sample", missed.as_slice()),
        ("shell/unknown.sample", unknown.as_slice()),
        ("shell/hash-check.sample", b"other".as_slice()),
        ("shell/size-check.sample", b"tiny".as_slice()),
    ] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap();

    let mut sql = String::from(
        "PRAGMA user_version=6;
         CREATE TABLE members(sha256, year, size_bytes, detected_format, is_malware, clamav_detected,
             export_archive_relative_path, export_member_path);
         CREATE VIEW sibilla_b_manifest AS
         SELECT *, 'fixture' AS source_collection, '2022-01-01' AS source_archive_date,
             'source.zip' AS source_archive_name, NULL AS source_archive_url,
             export_member_path AS source_entry_name, 'mixed.zip' AS export_archive_name,
             'fixture' AS bfsort_file_family, NULL AS mime_type, NULL AS original_extension,
             NULL AS mismatch_status, NULL AS mismatch_reason, NULL AS detection_confidence,
             NULL AS detector_version, NULL AS detector_evidence,
             0 AS payload_available_locally, NULL AS clamav_signature
         FROM members;",
    );
    for (id, year, size, format, label, scan, path, member) in [
        (
            &pdf_id,
            2022,
            pdf.len(),
            "pdf",
            "0",
            "NULL",
            archive,
            "pdf/benign.sample",
        ),
        (
            &missed_id,
            2021,
            missed.len(),
            "shell",
            "1",
            "0",
            "missing.zip",
            "shell/primary.sample",
        ),
        (
            &missed_id,
            2022,
            missed.len(),
            "shell",
            "1",
            "0",
            archive,
            "shell/missed.sample",
        ),
        (
            &missed_id,
            2022,
            missed.len(),
            "shell",
            "1",
            "0",
            archive,
            "shell/missed-copy.sample",
        ),
        (
            &unknown_id,
            2022,
            unknown.len(),
            "shell",
            "NULL",
            "NULL",
            archive,
            "shell/unknown.sample",
        ),
        (
            &missing_member,
            2022,
            14,
            "pdf",
            "1",
            "1",
            archive,
            "pdf/missing.sample",
        ),
        (
            &missing_archive,
            2022,
            15,
            "shell",
            "1",
            "NULL",
            "absent.zip",
            "shell/missing.sample",
        ),
        (
            &wrong_hash,
            2022,
            5,
            "shell",
            "1",
            "NULL",
            archive,
            "shell/hash-check.sample",
        ),
        (
            &compound_id,
            2022,
            compound.len(),
            "ppt",
            "1",
            "0",
            archive,
            "ppt/unconfirmed.sample",
        ),
        (
            &wrong_size,
            2022,
            6,
            "shell",
            "1",
            "NULL",
            archive,
            "shell/size-check.sample",
        ),
    ] {
        sql.push_str(&format!(
            "INSERT INTO members VALUES('{id}',{year},{size},'{format}',{label},{scan},'{path}','{member}');"
        ));
    }
    let created = match Command::new("sqlite3").arg(&database).arg(sql).output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("inventory integration requires the optional sqlite3 CLI");
            return;
        }
        Err(error) => panic!("cannot start sqlite3: {error}"),
    };
    assert!(created.status.success(), "{:?}", created.stderr);
    let original_database = fs::read(&database).unwrap();

    let base = root.join("base");
    succeeds(&[
        "extract",
        "corpus",
        "--catalog-sqlite",
        database.to_str().unwrap(),
        "--archive-root",
        archive_root.to_str().unwrap(),
        "-o",
        base.to_str().unwrap(),
        "-j",
        "2",
    ]);
    assert_eq!(fs::read(&database).unwrap(), original_database);

    let ledger = outcomes(&base);
    assert_eq!(ledger.len(), 8);
    let row = |id: &str| ledger.iter().find(|row| row["sample_id"] == id).unwrap();
    assert_eq!(row(&pdf_id)["view_id"], "pdf");
    assert_eq!(row(&pdf_id)["extraction_status"], "success");
    assert_eq!(row(&pdf_id)["is_malware"], false);
    assert!(row(&pdf_id)["is_detected"].is_null());
    assert_eq!(row(&compound_id)["format_id"], "cfb");
    assert_eq!(row(&compound_id)["view_id"], "cfb");
    assert_eq!(row(&compound_id)["catalog_format_candidates"], "ppt");
    assert_eq!(
        row(&compound_id)["failure_reason"],
        "container_subtype_unconfirmed"
    );
    assert_eq!(row(&missed_id)["view_id"], "shell");
    assert_eq!(row(&missed_id)["local_format_candidates"], "pdf");
    assert_eq!(row(&missed_id)["is_malware"], true);
    assert_eq!(row(&missed_id)["is_detected"], false);
    assert_eq!(row(&missed_id)["clamav_status"], "no_detection");
    assert_eq!(row(&missed_id)["catalog_occurrence_count"], 3);
    assert_eq!(row(&missed_id)["year"], 2021);
    assert!(row(&unknown_id)["is_malware"].is_null());
    assert!(row(&unknown_id)["is_detected"].is_null());
    assert_eq!(row(&missing_member)["failure_reason"], "zip_member_missing");
    assert_eq!(row(&missing_member)["is_detected"], true);
    assert_eq!(
        row(&missing_archive)["failure_reason"],
        "archive_open_failed"
    );
    assert_eq!(row(&wrong_hash)["failure_reason"], "sample_id_mismatch");
    assert_eq!(
        row(&wrong_size)["failure_reason"],
        "zip_member_metadata_mismatch"
    );

    let snapshot = fs::read_to_string(base.join("catalog.jsonl")).unwrap();
    assert_eq!(snapshot.lines().count(), 10);
    let inspection = succeeds(&["inspect", base.to_str().unwrap(), "--json"]);
    let inspection: Value = serde_json::from_slice(&inspection.stdout).unwrap();
    assert_eq!(inspection["catalog_kind"], "catalog_sqlite");
    assert_eq!(inspection["views"]["pdf"]["rows"], 1);
    assert_eq!(inspection["views"]["shell"]["rows"], 2);
    assert_eq!(inspection["report"]["usable_rows"], 4);
    assert_eq!(inspection["views"]["cfb"]["rows"], 1);
    let cohorts = inspection["report"]["by_cohort"].as_array().unwrap();
    assert!(cohorts.iter().any(|entry| entry["catalog_format"] == "ppt"
        && entry["year"] == 2022
        && entry["clamav_status"] == "no_detection"
        && entry["failure_reasons"]["container_subtype_unconfirmed"] == 1));

    let benign_root = root.join("loose");
    fs::create_dir(&benign_root).unwrap();
    let benign = b"%PDF-1.6\n";
    fs::write(benign_root.join("benign.pdf"), benign).unwrap();
    let additional = root.join("additional.jsonl");
    jsonl(
        &additional,
        &[json!({
            "sample_id": hash(benign), "path": "benign.pdf", "format_id": "pdf",
            "label": 0, "clamav_status": "no_detection"
        })],
    );

    let filtered = root.join("filtered");
    succeeds(&[
        "extract",
        "corpus",
        "--catalog-sqlite",
        database.to_str().unwrap(),
        "--archive-root",
        archive_root.to_str().unwrap(),
        "--format",
        "pdf,shell",
        "--year",
        "2021",
        "--additional-requests",
        additional.to_str().unwrap(),
        "--additional-root",
        benign_root.to_str().unwrap(),
        "-o",
        filtered.to_str().unwrap(),
    ]);
    let selected = outcomes(&filtered);
    assert_eq!(selected.len(), 2);
    let benign_id = hash(benign);
    let benign_row = selected
        .iter()
        .find(|row| row["sample_id"] == benign_id)
        .unwrap();
    assert_eq!(benign_row["view_id"], "pdf");
    assert_eq!(benign_row["is_malware"], false);
    assert_eq!(benign_row["is_detected"], false);
    assert!(benign_row["year"].is_null());
    let selected_missed = selected
        .iter()
        .find(|row| row["sample_id"] == missed_id)
        .unwrap();
    assert_eq!(selected_missed["year"], 2021);
    assert_eq!(selected_missed["failure_reason"], "archive_open_failed");
    assert_eq!(selected_missed["catalog_occurrence_count"], 1);
    let metadata: BaseMetadata =
        serde_json::from_slice(&fs::read(base.join("base_metadata.json")).unwrap()).unwrap();
    let descriptors = registry::registry().unwrap();
    let shell = View::new(Some(FormatId::Shell), metadata.limits, &descriptors);
    let rows = parquet_rows(&base.join("features/shell.parquet"), shell.schema()).unwrap();
    let rows = rows.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(
        rows.iter()
            .filter(|row| row["sample_id"] == missed_id)
            .count(),
        1
    );
}

#[test]
fn conflicting_scan_evidence_fails_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sample = b"#!/bin/sh\n";
    fs::write(root.join("sample"), sample).unwrap();
    let manifest = root.join("requests.jsonl");
    let scans = root.join("scans.jsonl");
    let base = root.join("base");
    jsonl(
        &manifest,
        &[json!({"sample_id":hash(sample),"path":"sample","clamav_status":"detected"})],
    );
    let args = [
        "extract",
        "corpus",
        "--requests",
        manifest.to_str().unwrap(),
        "--root",
        root.to_str().unwrap(),
        "--clamav-results",
        scans.to_str().unwrap(),
        "-o",
        base.to_str().unwrap(),
    ];
    jsonl(
        &scans,
        &[json!({"sample_id":hash(sample),"status":"no_detection"})],
    );
    let result = cli(&args);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("conflicting ClamAV"));
    assert!(!base.exists());
    jsonl(
        &scans,
        &[json!({"sample_id":hash(sample),"status":"unknown"})],
    );
    succeeds(&args);
    assert_eq!(outcomes(&base)[0]["is_detected"], true);
}

#[test]
fn orphaned_batches_cannot_acquire_a_new_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sample = root.join("sample");
    fs::write(&sample, b"#!/bin/sh\n").unwrap();
    let checkpoint = root.join(".base.corpus-checkpoints");
    fs::create_dir(&checkpoint).unwrap();
    fs::write(checkpoint.join("00000000000000000000.jsonl"), b"stale").unwrap();
    let base = root.join("base");
    let result = cli(&[
        "extract",
        "corpus",
        "--files",
        sample.to_str().unwrap(),
        "--type",
        "benign",
        "--resume",
        "-o",
        base.to_str().unwrap(),
    ]);
    assert!(!result.status.success());
    assert!(!checkpoint.join("manifest.json").exists());
    assert!(!base.exists());
}
