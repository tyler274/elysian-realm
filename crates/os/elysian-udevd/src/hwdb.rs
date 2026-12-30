//! Bounded in-memory hardware database (HWDB) modalias matcher.

use std::collections::BTreeMap;

use crate::UdevError;
use crate::rules::{MAX_GLOB_STEPS, glob_match_bounded};
use crate::uevent::{validate_prop_key, validate_prop_value};

/// Maximum number of HWDB records stored in one `HwdbStore`.
pub const MAX_HWDB_ENTRIES: usize = 256;
/// Maximum number of properties stored in one HWDB record.
pub const MAX_HWDB_PROPS: usize = 32;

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
