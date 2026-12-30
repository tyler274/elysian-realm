//! `antt-core --show` report parser and axiom/extension allowlist gate.

use std::collections::BTreeSet;

use crate::AnttError;

/// Maximum byte length accepted for `antt-core --show` output.
pub const MAX_SHOW_BYTES: usize = 131_072;
/// Maximum line count accepted for `antt-core --show` output.
pub const MAX_SHOW_LINES: usize = 2_048;
/// Maximum distinct axioms allowed in one policy or report.
pub const MAX_AXIOMS: usize = 64;
/// Maximum distinct extensions allowed in one policy or report.
pub const MAX_EXTENSIONS: usize = 64;

/// Unconditionally banned escape tokens rejected regardless of policy.
const BANNED_AXIOMS: [&str; 4] = ["sorry", "admit", "trust_me", "unsafe_axiom"];

/// Parsed summary of an `antt-core --show` verification report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShowReport {
    /// Module name reported by `antt-core`.
    pub module: Option<String>,
    /// Axioms referenced by the checked module.
    pub axioms: BTreeSet<String>,
    /// Language extensions enabled by the checked module.
    pub extensions: BTreeSet<String>,
    /// Number of verified declarations reported.
    pub verified_decls: u64,
    /// Number of error declarations reported.
    pub error_count: u64,
}

/// Allowlist policy enforced against a parsed [`ShowReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxiomPolicy {
    /// Strictly permitted axiom names.
    pub allowed_axioms: BTreeSet<String>,
    /// Strictly permitted extension names.
    pub allowed_extensions: BTreeSet<String>,
}

impl AxiomPolicy {
    /// Returns the default Core-only axiom policy (`propext`, `Quot.sound`, `Classical.choice`).
    #[must_use]
    pub fn core_only() -> Self {
        let mut allowed_axioms = BTreeSet::new();
        allowed_axioms.insert("propext".to_string());
        allowed_axioms.insert("Quot.sound".to_string());
        allowed_axioms.insert("Classical.choice".to_string());
        Self {
            allowed_axioms,
            allowed_extensions: BTreeSet::new(),
        }
    }
}

/// Parses bounded key/value lines emitted by `antt-core --show`.
///
/// Supported keys: `module:`, `axiom:`, `extension:`, `verified:`, `errors:`.
pub fn parse_show_output(text: &str) -> Result<ShowReport, AnttError> {
    if text.len() > MAX_SHOW_BYTES {
        return Err(AnttError::LimitExceeded("--show output exceeds byte limit"));
    }
    if text.bytes().any(|b| b == 0) {
        return Err(AnttError::MalformedShow("--show output contains NUL byte"));
    }
    let mut report = ShowReport::default();
    let mut lines = 0usize;
    for raw in text.lines() {
        lines += 1;
        if lines > MAX_SHOW_LINES {
            return Err(AnttError::LimitExceeded("--show output exceeds line limit"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            return Err(AnttError::MalformedShow("expected key: value line"));
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            return Err(AnttError::MalformedShow("empty value in --show line"));
        }
        match key {
            "module" => {
                if report.module.is_some() {
                    return Err(AnttError::MalformedShow("duplicate module line"));
                }
                report.module = Some(val.to_string());
            }
            "axiom" => {
                if !report.axioms.contains(val) && report.axioms.len() >= MAX_AXIOMS {
                    return Err(AnttError::LimitExceeded("too many axioms in --show output"));
                }
                report.axioms.insert(val.to_string());
            }
            "extension" => {
                if !report.extensions.contains(val) && report.extensions.len() >= MAX_EXTENSIONS {
                    return Err(AnttError::LimitExceeded(
                        "too many extensions in --show output",
                    ));
                }
                report.extensions.insert(val.to_string());
            }
            "verified" => {
                report.verified_decls = val
                    .parse::<u64>()
                    .map_err(|_| AnttError::MalformedShow("invalid verified count"))?;
            }
            "errors" => {
                report.error_count = val
                    .parse::<u64>()
                    .map_err(|_| AnttError::MalformedShow("invalid errors count"))?;
            }
            _ => return Err(AnttError::MalformedShow("unknown key in --show output")),
        }
    }
    if report.module.is_none() {
        return Err(AnttError::MalformedShow("missing module line"));
    }
    Ok(report)
}

/// Enforces `policy` fail-closed against `report`.
pub fn verify_show_policy(report: &ShowReport, policy: &AxiomPolicy) -> Result<(), AnttError> {
    if report.error_count != 0 {
        return Err(AnttError::MalformedShow(
            "--show report contains non-zero errors",
        ));
    }
    for ax in &report.axioms {
        let lower = ax.to_ascii_lowercase();
        if BANNED_AXIOMS.iter().any(|b| lower == *b) {
            return Err(AnttError::DisallowedAxiom(ax.clone()));
        }
        if !policy.allowed_axioms.contains(ax) {
            return Err(AnttError::DisallowedAxiom(ax.clone()));
        }
    }
    for ext in &report.extensions {
        if !policy.allowed_extensions.contains(ext) {
            return Err(AnttError::DisallowedExtension(ext.clone()));
        }
    }
    Ok(())
}
