// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Registry and typed observations for mixed-format base packages.
use crate::{CommonFeatures, PdfFeatures, Status};
use serde::{Deserialize, Serialize};

pub const LEGACY_CONTRACT: &str = "sibilla-base-v1";
pub const SCAN_METADATA_CONTRACT: &str = "sibilla-base-v2";
pub const CONTRACT: &str = "sibilla-base-v3";
pub const REGISTRY: &str = "sibilla-formats-v1";
pub const LEGACY_DETECTOR: &str = "sibilla-content-v1";
pub const DETECTOR: &str = "sibilla-content-v2";
pub const COMMON_SCHEMA: &str = "common-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adapter {
    Pdf,
    Binary,
    Zip,
    Compound,
    Script,
    Image,
}

macro_rules! registry {
    ($($variant:ident => $id:literal, $family:literal, $schema:expr, $adapter:expr;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum FormatId {
            $(#[serde(rename = $id)] $variant,)*
        }

        impl FormatId {
            pub const ALL: &[Self] = &[$(Self::$variant,)*];
            /// Return the canonical identifier written to metadata.
            pub const fn id(self) -> &'static str {
                match self { $(Self::$variant => $id,)* }
            }
            /// Return the declared family for this format or resolution status.
            pub const fn family(self) -> &'static str {
                match self { $(Self::$variant => $family,)* }
            }
            /// Return the current feature schema identifier when a dedicated view is available.
            pub const fn schema(self) -> Option<&'static str> {
                match self { $(Self::$variant => $schema,)* }
            }
            /// Return the static parser adapter registered for this format.
            pub const fn adapter(self) -> Option<Adapter> {
                match self { $(Self::$variant => $adapter,)* }
            }
            /// Resolve a canonical registry identifier from persisted data.
            pub fn from_id(id: &str) -> Option<Self> {
                match id { $($id => Some(Self::$variant),)* _ => None }
            }
        }
    };
}

use Adapter::*;
registry! {
    NotEvaluated => "not_evaluated", "unknown", None, None;
    Unknown => "unknown", "unknown", None, None;
    Ambiguous => "ambiguous", "ambiguous", None, None;
    Pe => "pe", "executable", Some("pe-v1"), Some(Binary);
    Elf => "elf", "executable", Some("elf-v2"), Some(Binary);
    Macho => "macho", "executable", Some("macho-v1"), Some(Binary);
    Pdf => "pdf", "document", Some("pdf-static-v6"), Some(Pdf);
    Rtf => "rtf", "document", None, None;
    Cfb => "cfb", "document", Some("cfb-directory-v1"), Some(Compound);
    Docx => "docx", "document", Some("docx-macros-v3"), Some(Zip);
    Xlsx => "xlsx", "document", Some("ooxml-package-v1"), Some(Zip);
    Pptx => "pptx", "document", Some("ooxml-package-v1"), Some(Zip);
    Javascript => "javascript", "script", Some("script-text-v1"), Some(Script);
    Powershell => "powershell", "script", Some("script-text-v1"), Some(Script);
    Python => "python", "script", Some("script-text-v1"), Some(Script);
    Shell => "shell", "script", Some("shell-static-v2"), Some(Script);
    Batch => "batch", "script", Some("script-text-v1"), Some(Script);
    Html => "html", "document", None, None;
    Xml => "xml", "document", None, None;
    Json => "json", "text", None, None;
    Text => "text", "text", None, None;
    Zip => "zip", "archive", Some("zip-directory-v1"), Some(Zip);
    Rar => "rar", "archive", None, None;
    SevenZip => "7z", "archive", None, None;
    Tar => "tar", "archive", None, None;
    Gzip => "gzip", "archive", None, None;
    Bzip2 => "bzip2", "archive", None, None;
    Xz => "xz", "archive", None, None;
    Jar => "jar", "package", Some("zip-directory-v1"), Some(Zip);
    Apk => "apk", "package", Some("zip-directory-v1"), Some(Zip);
    Png => "png", "image", Some("png-header-v1"), Some(Image);
    Jpeg => "jpeg", "image", Some("jpeg-header-v1"), Some(Image);
    Gif => "gif", "image", None, None;
    Webp => "webp", "image", None, None;
    Bmp => "bmp", "image", None, None;
    Tiff => "tiff", "image", None, None;
    Sqlite => "sqlite", "database", None, None;
    Wasm => "wasm", "executable", None, None;
    Dex => "dex", "executable", None, None;
    JavaClass => "java_class", "executable", None, None;
    Cab => "cab", "archive", None, None;
    Zstd => "zstd", "archive", None, None;
    Lz4 => "lz4", "archive", None, None;
    Ar => "ar", "archive", None, None;
    Swf => "swf", "document", None, None;
    Lnk => "lnk", "document", None, None;
    Doc => "doc", "document", Some("office-cfb-macros-v3"), Some(Compound);
    Xls => "xls", "document", Some("office-cfb-macros-v3"), Some(Compound);
    Ppt => "ppt", "document", Some("office-cfb-macros-v3"), Some(Compound);
    Msi => "msi", "package", Some("cfb-directory-v1"), Some(Compound);
}

impl FormatId {
    /// Dedicated profiles selected for the BFsort archive corpus.
    pub const CORPUS: &[Self] = &[
        Self::Elf,
        Self::Xls,
        Self::Xlsx,
        Self::Docx,
        Self::Shell,
        Self::Ppt,
        Self::Pdf,
        Self::Doc,
    ];

    /// Return the original mixed schema accepted for compatibility with older artifacts.
    pub const fn previous_feature_schema(self) -> Option<&'static str> {
        match self {
            Self::Elf => Some("elf-v1"),
            Self::Pdf => Some(crate::SCHEMA_VERSION),
            Self::Docx => Some("ooxml-package-v1"),
            Self::Doc | Self::Xls | Self::Ppt => Some("cfb-directory-v1"),
            Self::Shell => Some("script-text-v1"),
            _ => None,
        }
    }

    /// Distinguish identified formats from unresolved detector outcomes.
    pub fn is_concrete(self) -> bool {
        !matches!(self, Self::Unknown | Self::Ambiguous | Self::NotEvaluated)
    }
}

/// Adapter measurements and their column units have one declaration.
macro_rules! features {
    ($($name:ident { $($field:ident : $unit:literal),* $(,)? })*) => {
        $(
            #[derive(Debug, Clone, Default, Serialize, Deserialize)]
            pub struct $name { $(pub $field: Option<u64>,)* }

            impl $name {
                pub const COLUMNS: &[(&str, &str)] = &[$((stringify!($field), $unit),)*];
            }
        )*

        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Measurements {
            $($name($name),)*
        }
    };
}

features! {
    BinaryFeatures {
        bits: "bits",
        little_endian: "indicator",
        architecture_count: "count",
        section_count: "count",
        segment_count: "count",
        symbol_count: "count",
        import_count: "count",
        export_count: "count",
        file_backed_section_bytes: "bytes",
        max_section_size: "bytes",
        machine_id: "ELF e_machine",
        object_type: "ELF e_type",
        interpreter_present: "indicator",
        dynamic_segment_present: "indicator",
        executable_stack: "indicator",
        relro_segment_present: "indicator",
        writable_executable_segment_count: "count",
        needed_library_count: "count",
        static_symbol_table_present: "indicator",
        max_executable_section_entropy_millibits: "millibits per byte",
    }
    ZipFeatures {
        entry_count: "count",
        directory_count: "count",
        encrypted_entry_count: "count",
        declared_compressed_bytes: "bytes",
        declared_uncompressed_bytes: "bytes",
        max_declared_member_size: "bytes",
        macro_part_count: "count",
        embedded_part_count: "count",
        relationship_part_count: "count",
        external_relationship_count: "count",
        external_hyperlink_count: "count",
        external_template_count: "count",
        external_ole_object_count: "count",
        external_image_count: "count",
        external_other_relationship_count: "count",
        vba_present: "indicator",
        vba_source_module_count: "count",
        vba_auto_entry_token_count: "count",
        vba_launch_token_count: "count",
        vba_url_token_count: "count",
    }
    CompoundFeatures {
        storage_count: "count",
        stream_count: "count",
        declared_stream_bytes: "bytes",
        max_declared_stream_size: "bytes",
        vba_storage_count: "count",
        embedded_object_storage_count: "count",
        encrypted_package_stream_count: "count",
        vba_module_candidate_count: "count",
        vba_dir_stream_count: "count",
        native_embedding_stream_count: "count",
        packaged_embedding_stream_count: "count",
        linked_object_marker_count: "count",
        vba_present: "indicator",
        vba_source_module_count: "count",
        vba_auto_entry_token_count: "count",
        vba_launch_token_count: "count",
        vba_url_token_count: "count",
        xlm_present: "indicator",
        xlm_macro_sheet_count: "count",
        xlm_formula_record_count: "count",
    }
    ScriptFeatures {
        line_count: "count",
        max_line_characters: "characters",
        nonempty_line_count: "count",
        character_count: "characters",
        network_tool_token_count: "count",
        shell_launcher_token_count: "count",
        decoder_token_count: "count",
        eval_token_count: "count",
        permission_change_token_count: "count",
        url_token_count: "count",
        lexical_token_count: "count",
    }
    PdfSignals {
        open_trigger_javascript_present: "indicator",
        launch_and_linked_attachment_present: "indicator",
        script_and_uri_action_present: "indicator",
        executable_attachment_present: "indicator",
        unreachable_objects_per_million: "per million",
    }
    ImageFeatures {
        width: "pixels",
        height: "pixels",
        components: "count",
        bits_per_component: "bits",
    }
}

impl Adapter {
    /// Return the measurement columns for the requested generation of this adapter.
    pub fn columns(self, extended: bool) -> &'static [(&'static str, &'static str)] {
        let (cols, original) = match self {
            Pdf => (PdfSignals::COLUMNS, 0),
            Binary => (BinaryFeatures::COLUMNS, 10),
            Zip => (ZipFeatures::COLUMNS, 10),
            Compound => (CompoundFeatures::COLUMNS, 7),
            Script => (ScriptFeatures::COLUMNS, 4),
            Image => (ImageFeatures::COLUMNS, ImageFeatures::COLUMNS.len()),
        };
        if extended { cols } else { &cols[..original] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resolution {
    pub format: FormatId,
    pub local_candidates: Vec<FormatId>,
    pub mime_type: Option<String>,
    pub evidence: Vec<String>,
}

impl Default for Resolution {
    /// Represent an observation whose format evaluation has not begun.
    fn default() -> Self {
        Self {
            format: FormatId::NotEvaluated,
            local_candidates: Vec::new(),
            mime_type: None,
            evidence: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Observation {
    pub resolution: Resolution,
    pub status: Status,
    pub failure_stage: Option<String>,
    pub reason: Option<String>,
    pub common: Option<CommonFeatures>,
    pub pdf: Option<Box<PdfFeatures>>,
    pub measurements: Option<Measurements>,
}

impl Observation {
    /// Create an outcome with a failure reason and unavailable measurements.
    pub fn failed(status: Status, stage: &str, reason: &str) -> Self {
        Self {
            resolution: Resolution::default(),
            status,
            failure_stage: Some(stage.into()),
            reason: Some(reason.into()),
            common: None,
            pdf: None,
            measurements: None,
        }
    }

    /// Determine whether verified common observations can enter a feature view.
    pub fn usable(&self) -> bool {
        matches!(self.status, Status::Success | Status::Partial) && self.common.is_some()
    }

    /// Return the identified format when a dedicated feature view exists.
    pub fn view(&self) -> Option<FormatId> {
        let format = self.resolution.format;
        format.adapter().map(|_| format)
    }
}

/// Outcome from the baseline scanner, separate from the dataset class.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClamavStatus {
    Detected,
    NoDetection,
    Error,
    #[default]
    Unknown,
}

impl ClamavStatus {
    /// Return the stable serialized name of the scanner verdict.
    pub fn id(self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::NoDetection => "no_detection",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }

    /// Map known scan verdicts to booleans and preserve unknown or failed results.
    pub fn is_detected(self) -> Option<bool> {
        match self {
            Self::Detected => Some(true),
            Self::NoDetection => Some(false),
            Self::Error | Self::Unknown => None,
        }
    }
}
