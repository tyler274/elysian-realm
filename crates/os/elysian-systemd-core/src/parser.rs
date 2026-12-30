//! Strict unit file parser and bounded drop-in `.d/*.conf` merger.

use std::collections::BTreeMap;

use crate::{
    MAX_DROPIN_FILES, MAX_DROPIN_TOTAL_BYTES, MAX_UNIT_FILE_BYTES, MAX_UNIT_LINES,
    MAX_UNIT_NAME_BYTES, UnitError, UnitKind,
};

/// A single drop-in configuration snippet (e.g. `10-override.conf`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropInFile {
    /// Plain `.conf` filename (no path separators).
    pub name: String,
    /// Raw UTF-8 text contents.
    pub contents: String,
}

/// Parsed representation of one unit file (after optional drop-in merges).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitFile {
    /// Validated unit name including type suffix.
    pub name: String,
    /// Derived unit type.
    pub kind: UnitKind,
    /// Ordered sections mapping `Section -> Key -> Values`.
    pub sections: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

impl UnitFile {
    /// Parse a single unit file from UTF-8 text.
    pub fn parse(name: &str, contents: &str) -> Result<Self, UnitError> {
        let kind = validate_unit_name(name)?;
        let mut unit = Self {
            name: name.to_string(),
            kind,
            sections: BTreeMap::new(),
        };
        unit.apply_text(contents)?;
        Ok(unit)
    }

    /// Parse a base unit file and merge bounded drop-in `.conf` snippets in
    /// deterministic lexicographic order by filename.
    pub fn parse_with_dropins(
        name: &str,
        base_contents: &str,
        dropins: &[DropInFile],
    ) -> Result<Self, UnitError> {
        if dropins.len() > MAX_DROPIN_FILES {
            return Err(UnitError::LimitExceeded("drop-in file count"));
        }
        let mut total_bytes: usize = 0;
        let mut ordered: Vec<&DropInFile> = Vec::with_capacity(dropins.len());
        for d in dropins {
            validate_dropin_name(&d.name)?;
            total_bytes = total_bytes
                .checked_add(d.contents.len())
                .ok_or(UnitError::LimitExceeded("drop-in total bytes"))?;
            if total_bytes > MAX_DROPIN_TOTAL_BYTES {
                return Err(UnitError::LimitExceeded("drop-in total bytes"));
            }
            ordered.push(d);
        }
        ordered.sort_by(|a, b| a.name.cmp(&b.name));

        let mut unit = Self::parse(name, base_contents)?;
        for d in ordered {
            unit.apply_text(&d.contents)?;
        }
        Ok(unit)
    }

    /// Apply directives from a unit snippet; an empty value resets the key.
    fn apply_text(&mut self, contents: &str) -> Result<(), UnitError> {
        if contents.len() > MAX_UNIT_FILE_BYTES {
            return Err(UnitError::LimitExceeded("unit file bytes"));
        }
        if contents.bytes().any(|b| b == 0) {
            return Err(UnitError::SyntaxError {
                line: 1,
                reason: "NUL byte in unit file",
            });
        }

        let mut current_section: Option<String> = None;
        let mut line_count: usize = 0;
        let mut logical = String::new();
        let mut logical_start_line: usize = 0;

        for (idx, raw_line) in contents.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            line_count = line_count.saturating_add(1);
            if line_count > MAX_UNIT_LINES {
                return Err(UnitError::LimitExceeded("unit line count"));
            }

            let line = raw_line.trim_end_matches('\r');
            let trimmed_start = line.trim_start();
            if logical.is_empty() && (trimmed_start.is_empty() || is_comment(trimmed_start)) {
                continue;
            }
            if !logical.is_empty() && is_comment(trimmed_start) {
                continue;
            }

            if logical.is_empty() {
                logical_start_line = line_no;
            } else {
                logical.push(' ');
            }

            if let Some(without_bs) = line.strip_suffix('\\') {
                logical.push_str(without_bs.trim_end());
                continue;
            }
            logical.push_str(line.trim());

            let stmt = logical.trim();
            if stmt.starts_with('[') {
                if !stmt.ends_with(']') || stmt.len() < 3 {
                    return Err(UnitError::SyntaxError {
                        line: logical_start_line,
                        reason: "malformed section header",
                    });
                }
                let sec = stmt[1..stmt.len() - 1].trim();
                if sec.is_empty()
                    || !sec
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-' || b == b'_')
                {
                    return Err(UnitError::SyntaxError {
                        line: logical_start_line,
                        reason: "invalid section name",
                    });
                }
                current_section = Some(sec.to_string());
                self.sections.entry(sec.to_string()).or_default();
            } else {
                let sec = current_section
                    .as_deref()
                    .ok_or(UnitError::DirectiveOutsideSection {
                        line: logical_start_line,
                    })?;
                let (k, v) = stmt.split_once('=').ok_or(UnitError::SyntaxError {
                    line: logical_start_line,
                    reason: "expected key=value",
                })?;
                let key = k.trim();
                if key.is_empty()
                    || !key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(UnitError::SyntaxError {
                        line: logical_start_line,
                        reason: "invalid directive key",
                    });
                }
                let value = v.trim();
                let entry = self
                    .sections
                    .entry(sec.to_string())
                    .or_default()
                    .entry(key.to_string())
                    .or_default();
                if value.is_empty() {
                    entry.clear();
                } else {
                    entry.push(value.to_string());
                }
            }
            logical.clear();
        }

        if !logical.is_empty() {
            return Err(UnitError::SyntaxError {
                line: logical_start_line,
                reason: "dangling line continuation",
            });
        }
        Ok(())
    }

    /// Return all values for `(section, key)`.
    #[must_use]
    pub fn get_all(&self, section: &str, key: &str) -> &[String] {
        self.sections
            .get(section)
            .and_then(|s| s.get(key))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Return the last value for `(section, key)`, matching unit override semantics.
    #[must_use]
    pub fn get_last(&self, section: &str, key: &str) -> Option<&str> {
        self.get_all(section, key).last().map(String::as_str)
    }

    /// Return whitespace-split dependency tokens from `[Unit] <key>`.
    #[must_use]
    pub fn unit_list(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for val in self.get_all("Unit", key) {
            for tok in val.split_whitespace() {
                out.push(tok.to_string());
            }
        }
        out
    }
}

fn is_comment(trimmed: &str) -> bool {
    trimmed.starts_with('#') || trimmed.starts_with(';')
}

/// Validate a unit name and return its [`UnitKind`].
pub fn validate_unit_name(name: &str) -> Result<UnitKind, UnitError> {
    if name.is_empty() || name.len() > MAX_UNIT_NAME_BYTES {
        return Err(UnitError::InvalidUnitName(name.to_string()));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(UnitError::InvalidUnitName(name.to_string()));
    }
    if !name.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(UnitError::InvalidUnitName(name.to_string()));
    }
    let kind = UnitKind::from_unit_name(name)
        .ok_or_else(|| UnitError::InvalidUnitName(name.to_string()))?;
    if name.len() <= kind.suffix().len() {
        return Err(UnitError::InvalidUnitName(name.to_string()));
    }
    Ok(kind)
}

/// Validate a drop-in filename (must be a plain `.conf` basename with no traversal).
pub fn validate_dropin_name(name: &str) -> Result<(), UnitError> {
    if name.is_empty() || name.len() > MAX_UNIT_NAME_BYTES {
        return Err(UnitError::InvalidDropInName(name.to_string()));
    }
    if !name.ends_with(".conf") || name.len() <= ".conf".len() {
        return Err(UnitError::InvalidDropInName(name.to_string()));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(UnitError::InvalidDropInName(name.to_string()));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(UnitError::InvalidDropInName(name.to_string()));
    }
    Ok(())
}
