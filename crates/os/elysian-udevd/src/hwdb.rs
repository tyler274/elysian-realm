//! Bounded in-memory hardware database (HWDB) modalias matcher.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::UdevError;
use crate::rules::{MAX_GLOB_STEPS, glob_match_bounded};
use crate::uevent::{validate_prop_key, validate_prop_value};

/// Maximum number of HWDB records stored in one `HwdbStore`.
pub const MAX_HWDB_ENTRIES: usize = 256;
/// Maximum number of properties stored in one HWDB record.
pub const MAX_HWDB_PROPS: usize = 32;
/// Maximum byte size accepted for a declarative HWDB text file.
pub const MAX_HWDB_FILE_BYTES: usize = 262_144;

/// One HWDB modalias pattern and its associated key/value properties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwdbEntry {
    /// Modalias glob pattern (for example `pci:v000010DEd*`).
    pub pattern: String,
    /// Properties returned when the pattern matches.
    pub properties: BTreeMap<String, String>,
}

/// Bounded in-memory HWDB store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HwdbStore {
    entries: Vec<HwdbEntry>,
}

impl HwdbStore {
    /// Creates an empty HWDB store.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts a validated HWDB entry.
    pub fn insert(
        &mut self,
        pattern: impl Into<String>,
        properties: BTreeMap<String, String>,
    ) -> Result<(), UdevError> {
        let pattern = pattern.into();
        if pattern.is_empty() || pattern.len() > 256 {
            return Err(UdevError::MalformedFrame(
                "hwdb pattern length out of bounds",
            ));
        }
        if self.entries.len() >= MAX_HWDB_ENTRIES {
            return Err(UdevError::LimitExceeded("too many hwdb entries"));
        }
        if properties.len() > MAX_HWDB_PROPS {
            return Err(UdevError::LimitExceeded("too many hwdb properties"));
        }
        for (k, v) in &properties {
            validate_prop_key(k)?;
            validate_prop_value(v)?;
        }
        self.entries.push(HwdbEntry {
            pattern,
            properties,
        });
        Ok(())
    }

    /// Merges all matching entries in insertion order for `modalias`.
    pub fn lookup(&self, modalias: &str) -> Result<BTreeMap<String, String>, UdevError> {
        let mut merged = BTreeMap::new();
        for entry in &self.entries {
            if glob_match_bounded(&entry.pattern, modalias, MAX_GLOB_STEPS)? {
                for (k, v) in &entry.properties {
                    merged.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(merged)
    }

    /// Number of registered HWDB entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Parses a bounded declarative HWDB text document (non-indented modalias
/// pattern followed by whitespace-indented `KEY=VALUE` property lines).
pub fn parse_hwdb_text(src: &str) -> Result<HwdbStore, UdevError> {
    if src.len() > MAX_HWDB_FILE_BYTES {
        return Err(UdevError::LimitExceeded("hwdb file exceeds maximum size"));
    }
    let mut store = HwdbStore::new();
    let mut cur_pattern: Option<String> = None;
    let mut cur_props: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            if cur_pattern.is_none() {
                return Err(UdevError::MalformedFrame(
                    "hwdb property appears before pattern",
                ));
            }
            let (k, v) = trimmed
                .split_once('=')
                .ok_or(UdevError::MalformedFrame("hwdb property missing '='"))?;
            let key = k.trim();
            let val = v.trim();
            validate_prop_key(key)?;
            validate_prop_value(val)?;
            if !cur_props.contains_key(key) && cur_props.len() >= MAX_HWDB_PROPS {
                return Err(UdevError::LimitExceeded("too many hwdb properties"));
            }
            cur_props.insert(key.to_string(), val.to_string());
        } else {
            if let Some(prev) = cur_pattern.take() {
                store.insert(prev, core::mem::take(&mut cur_props))?;
            }
            if trimmed.len() > 256 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(UdevError::MalformedFrame("invalid hwdb pattern"));
            }
            cur_pattern = Some(trimmed.to_string());
        }
    }
    if let Some(last) = cur_pattern.take() {
        store.insert(last, cur_props)?;
    }
    Ok(store)
}

/// Loads a bounded declarative HWDB text file, rejecting symlinks and oversized files.
pub fn load_hwdb_file(path: &Path) -> Result<HwdbStore, UdevError> {
    let meta = fs::symlink_metadata(path).map_err(|e| UdevError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(UdevError::InvalidPath("hwdb path must be a regular file"));
    }
    if meta.len() > MAX_HWDB_FILE_BYTES as u64 {
        return Err(UdevError::LimitExceeded("hwdb file exceeds maximum size"));
    }
    let content = fs::read_to_string(path).map_err(|e| UdevError::Io(e.to_string()))?;
    parse_hwdb_text(&content)
}
