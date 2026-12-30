//! Read-only ELF dynamic symbol, version-script, struct layout, and errno
//! differential comparators.

use std::collections::{BTreeMap, BTreeSet};

use crate::OracleError;

/// Maximum symbols accepted from one ELF symbol table or version script.
pub const MAX_ORACLE_SYMBOLS: usize = 4_096;
/// Maximum CLI oracle cases accepted in a single comparison batch.
pub const MAX_CLI_CASES: usize = 256;

/// Recorded version mismatch for a symbol exported by both stock and Elysia.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMismatch {
    /// Exported symbol name.
    pub symbol: String,
    /// Symbol version tag declared by Elysia.
    pub ours: String,
    /// Symbol version tag observed in stock ELF.
    pub stock: String,
}

/// Complete differential symbol comparison (never masks mismatches or gaps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolDiffReport {
    /// Total defined `FUNC` symbols in stock library.
    pub stock_count: usize,
    /// Total symbols declared in Elysia version script.
    pub ours_count: usize,
    /// Symbols present in both stock and Elysia.
    pub matched: Vec<String>,
    /// Matched symbols whose version tag matches stock verbatim.
    pub ver_exact: Vec<String>,
    /// Matched symbols whose version tag disagrees with stock.
    pub ver_mismatches: Vec<VersionMismatch>,
    /// Symbols present in stock but absent from Elysia.
    pub missing: Vec<String>,
    /// Symbols present in Elysia but absent from stock.
    pub extra: Vec<String>,
}

/// Expected C struct size and alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StructAbiExpectation {
    /// C type name.
    pub name: &'static str,
    /// Expected `size_of::<T>()`.
    pub expected_size: usize,
    /// Expected `align_of::<T>()`.
    pub expected_align: usize,
}

/// Expected C-caller return/errno value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrnoExpectation {
    /// C symbol name.
    pub symbol: &'static str,
    /// Expected return/errno value.
    pub expected: i32,
}

fn strip_version_script_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'*') {
            let _ = chars.next();
            while let Some(c) = chars.next() {
                if c == '*' && chars.peek() == Some(&'/') {
                    let _ = chars.next();
                    break;
                }
            }
        } else if ch == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parses a GNU ld version script (`LIBSYSTEMD_*` / `LIBUDEV_*`) into `symbol -> version`.
pub fn parse_version_script(input: &str) -> Result<BTreeMap<String, String>, OracleError> {
    let cleaned = strip_version_script_comments(input);
    let mut out = BTreeMap::new();
    let mut rest = cleaned.as_str();
    let mut parsed_block = false;

    while let Some(open_idx) = rest.find('{') {
        let header = rest[..open_idx].trim();
        let version = header
            .split_whitespace()
            .last()
            .ok_or(OracleError::InvalidVersionScript)?;
        let after_open = &rest[open_idx + 1..];
        let close_idx = after_open
            .find('}')
            .ok_or(OracleError::InvalidVersionScript)?;
        let body = &after_open[..close_idx];
        parsed_block = true;

        if let Some(glob_idx) = body.find("global:") {
            let glob_body = &body[glob_idx + "global:".len()..];
            let glob_end = glob_body.find("local:").unwrap_or(glob_body.len());
            for tok in glob_body[..glob_end].split(';') {
                let sym = tok.trim();
                if sym.is_empty() || sym == "*" {
                    continue;
                }
                if out.len() >= MAX_ORACLE_SYMBOLS {
                    return Err(OracleError::LimitExceeded("version_script_symbols"));
                }
                out.insert(sym.to_owned(), version.to_owned());
            }
        }

        let after_close = &after_open[close_idx + 1..];
        rest = match after_close.find(';') {
            Some(semi) => &after_close[semi + 1..],
            None => "",
        };
    }

    if !parsed_block {
        return Err(OracleError::InvalidVersionScript);
    }
    Ok(out)
}

/// Parses `readelf --dyn-syms --wide` output into `symbol -> version` for defined `FUNC`s.
pub fn parse_readelf_dynsyms(output: &str) -> Result<BTreeMap<String, String>, OracleError> {
    let mut out = BTreeMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 8 {
            continue;
        }
        if parts[3] != "FUNC" || (parts[4] != "GLOBAL" && parts[4] != "WEAK") || parts[6] == "UND" {
            continue;
        }
        let raw = parts[7];
        let (name, ver) = if let Some((n, v)) = raw.split_once("@@") {
            (n, v)
        } else if let Some((n, v)) = raw.split_once('@') {
            (n, v)
        } else {
            (raw, "")
        };
        if name.is_empty() {
            continue;
        }
        if out.len() >= MAX_ORACLE_SYMBOLS {
            return Err(OracleError::LimitExceeded("readelf_dynsyms"));
        }
        out.insert(name.to_owned(), ver.to_owned());
    }
    Ok(out)
}

/// Computes an exact, unmasked differential report between stock and Elysia symbols.
#[must_use]
pub fn diff_symbols(
    stock: &BTreeMap<String, String>,
    ours: &BTreeMap<String, String>,
) -> SymbolDiffReport {
    let all_keys: BTreeSet<&String> = stock.keys().chain(ours.keys()).collect();
    let mut matched = Vec::new();
    let mut ver_exact = Vec::new();
    let mut ver_mismatches = Vec::new();
    let mut missing = Vec::new();
    let mut extra = Vec::new();

    for key in all_keys {
        match (stock.get(key), ours.get(key)) {
            (Some(sv), Some(ov)) => {
                matched.push(key.clone());
                if sv == ov {
                    ver_exact.push(key.clone());
                } else {
                    ver_mismatches.push(VersionMismatch {
                        symbol: key.clone(),
                        ours: ov.clone(),
                        stock: sv.clone(),
                    });
                }
            }
            (Some(_), None) => missing.push(key.clone()),
            (None, Some(_)) => extra.push(key.clone()),
            (None, None) => {}
        }
    }

    SymbolDiffReport {
        stock_count: stock.len(),
        ours_count: ours.len(),
        matched,
        ver_exact,
        ver_mismatches,
        missing,
        extra,
    }
}

/// Verifies that an observed C ABI struct layout matches expectations.
pub const fn compare_struct_layout(
    expected: StructAbiExpectation,
    actual_size: usize,
    actual_align: usize,
) -> Result<(), OracleError> {
    if actual_size != expected.expected_size || actual_align != expected.expected_align {
        return Err(OracleError::StructAbiMismatch {
            name: expected.name,
            expected_size: expected.expected_size,
            actual_size,
            expected_align: expected.expected_align,
            actual_align,
        });
    }
    Ok(())
}

/// Verifies that a C-caller return/errno value matches expectations.
pub const fn compare_errno(expected: ErrnoExpectation, actual: i32) -> Result<(), OracleError> {
    if actual != expected.expected {
        return Err(OracleError::ErrnoMismatch {
            symbol: expected.symbol,
            expected: expected.expected,
            actual,
        });
    }
    Ok(())
}
