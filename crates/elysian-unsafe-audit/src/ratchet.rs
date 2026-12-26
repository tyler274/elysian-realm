//! Monotonic unsafe-code ratchet schema, zero-dependency JSON parser/writer,
//! and fail-closed regression evaluator.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::scanner::{CrateStats, RepoReport};

/// Canonical schema identifier written to `formal/unsafe-ratchet.json`.
pub const RATCHET_SCHEMA: &str = "elysian-unsafe-ratchet/v1";

/// Baseline constraints for one crate in one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateBaseline {
    /// If true, every present target root (`lib.rs`, `main.rs`) must keep `#![forbid(unsafe_code)]`
    /// and the crate must contain zero production `unsafe` items.
    pub require_forbid: bool,
    /// Maximum allowed `unsafe { ... }` blocks.
    pub max_unsafe_blocks: u64,
    /// Maximum allowed `unsafe fn` definitions/declarations.
    pub max_unsafe_fns: u64,
    /// Maximum allowed `unsafe impl` blocks.
    pub max_unsafe_impls: u64,
    /// Maximum allowed `unsafe trait` definitions.
    pub max_unsafe_traits: u64,
    /// Maximum allowed `unsafe extern` blocks.
    pub max_unsafe_externs: u64,
    /// Maximum allowed distinct production `unsafe` lines.
    pub max_unsafe_lines: u64,
    /// Maximum allowed `unsafe` sites missing a `// SAFETY:` / `# Safety` comment.
    pub max_missing_safety: u64,
}

impl CrateBaseline {
    /// Builds a strict monotonic baseline from measured crate statistics.
    pub fn from_stats(stats: &CrateStats) -> Self {
        Self {
            require_forbid: stats.all_targets_forbid && stats.total_items() == 0,
            max_unsafe_blocks: stats.unsafe_blocks,
            max_unsafe_fns: stats.unsafe_fns,
            max_unsafe_impls: stats.unsafe_impls,
            max_unsafe_traits: stats.unsafe_traits,
            max_unsafe_externs: stats.unsafe_externs,
            max_unsafe_lines: stats.unsafe_lines,
            max_missing_safety: stats.missing_safety,
        }
    }
}

/// Baseline constraints for one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoBaseline {
    /// Git commit SHA at which the baseline was measured.
    pub measured_commit: String,
    /// Aggregate maximum counts across the repository.
    pub totals: CrateBaseline,
    /// Per-crate category breakdown recorded at measurement time.
    pub categories: BTreeMap<String, u64>,
    /// Per-crate baselines keyed by repo-relative crate directory.
    pub crates: BTreeMap<String, CrateBaseline>,
}

/// Multi-repository ratchet document (`formal/unsafe-ratchet.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetDoc {
    /// Schema string, must equal [`RATCHET_SCHEMA`].
    pub schema: String,
    /// Map of repository name -> baseline.
    pub repos: BTreeMap<String, RepoBaseline>,
}

/// Single fail-closed ratchet violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetViolation {
    /// Repo-relative crate key (or `"<repo>"` for repository totals).
    pub crate_key: String,
    /// Human-readable violation description.
    pub reason: String,
}

/// Returns `true` iff `actual` violates `limit` under monotonic ratchet rules.
#[must_use]
pub fn crate_violates_limit(limit: &CrateBaseline, actual: &CrateStats) -> bool {
    (limit.require_forbid && (!actual.all_targets_forbid || actual.total_items() > 0))
        || actual.unsafe_blocks > limit.max_unsafe_blocks
        || actual.unsafe_fns > limit.max_unsafe_fns
        || actual.unsafe_impls > limit.max_unsafe_impls
        || actual.unsafe_traits > limit.max_unsafe_traits
        || actual.unsafe_externs > limit.max_unsafe_externs
        || actual.unsafe_lines > limit.max_unsafe_lines
        || actual.missing_safety > limit.max_missing_safety
}

/// Evaluates `report` monotonically against `baseline`.
///
/// Fails closed if:
/// - a crate marked `require_forbid` drops `#![forbid(unsafe_code)]` or gains any `unsafe` item;
/// - any audited crate increases `unsafe_blocks`, `unsafe_fns`, `unsafe_impls`,
///   `unsafe_traits`, `unsafe_externs`, `unsafe_lines`, or `missing_safety`;
/// - a newly discovered crate is not in `baseline` and either lacks `#![forbid(unsafe_code)]`
///   or contains any production `unsafe` item;
/// - repository aggregate counts exceed `baseline.totals`.
pub fn evaluate_ratchet(baseline: &RepoBaseline, report: &RepoReport) -> Vec<RatchetViolation> {
    let mut violations = Vec::new();

    for (crate_key, actual) in &report.crates {
        match baseline.crates.get(crate_key) {
            Some(limit) => {
                if limit.require_forbid && !actual.all_targets_forbid {
                    violations.push(RatchetViolation {
                        crate_key: crate_key.clone(),
                        reason: "dropped #![forbid(unsafe_code)] on crate root".to_string(),
                    });
                }
                if limit.require_forbid && actual.total_items() > 0 {
                    violations.push(RatchetViolation {
                        crate_key: crate_key.clone(),
                        reason: format!(
                            "pure-safe crate introduced {} unsafe item(s)",
                            actual.total_items()
                        ),
                    });
                }
                check_field(
                    &mut violations,
                    crate_key,
                    "unsafe_blocks",
                    actual.unsafe_blocks,
                    limit.max_unsafe_blocks,
                );
                check_field(
                    &mut violations,
                    crate_key,
                    "unsafe_fns",
                    actual.unsafe_fns,
                    limit.max_unsafe_fns,
                );
                check_field(
                    &mut violations,
                    crate_key,
                    "unsafe_impls",
                    actual.unsafe_impls,
                    limit.max_unsafe_impls,
                );
                check_field(
                    &mut violations,
                    crate_key,
                    "unsafe_traits",
                    actual.unsafe_traits,
                    limit.max_unsafe_traits,
                );
                check_field(
                    &mut violations,
                    crate_key,
                    "unsafe_externs",
                    actual.unsafe_externs,
                    limit.max_unsafe_externs,
                );
                check_field(
                    &mut violations,
                    crate_key,
                    "unsafe_lines",
                    actual.unsafe_lines,
                    limit.max_unsafe_lines,
                );
                check_field(
                    &mut violations,
                    crate_key,
                    "missing_safety",
                    actual.missing_safety,
                    limit.max_missing_safety,
                );
            }
            None => {
                // Fail closed on any new crate that is not pure-safe.
                if !actual.all_targets_forbid || actual.total_items() > 0 {
                    violations.push(RatchetViolation {
                        crate_key: crate_key.clone(),
                        reason: format!(
                            "new crate not in baseline is not pure-safe (all_targets_forbid={}, unsafe_items={})",
                            actual.all_targets_forbid,
                            actual.total_items()
                        ),
                    });
                }
            }
        }
    }

    // Repository aggregate ceiling checks.
    check_field(
        &mut violations,
        "<repo>",
        "unsafe_blocks",
        report.totals.unsafe_blocks,
        baseline.totals.max_unsafe_blocks,
    );
    check_field(
        &mut violations,
        "<repo>",
        "unsafe_fns",
        report.totals.unsafe_fns,
        baseline.totals.max_unsafe_fns,
    );
    check_field(
        &mut violations,
        "<repo>",
        "unsafe_impls",
        report.totals.unsafe_impls,
        baseline.totals.max_unsafe_impls,
    );
    check_field(
        &mut violations,
        "<repo>",
        "unsafe_traits",
        report.totals.unsafe_traits,
        baseline.totals.max_unsafe_traits,
    );
    check_field(
        &mut violations,
        "<repo>",
        "unsafe_externs",
        report.totals.unsafe_externs,
        baseline.totals.max_unsafe_externs,
    );
    check_field(
        &mut violations,
        "<repo>",
        "unsafe_lines",
        report.totals.unsafe_lines,
        baseline.totals.max_unsafe_lines,
    );
    check_field(
        &mut violations,
        "<repo>",
        "missing_safety",
        report.totals.missing_safety,
        baseline.totals.max_missing_safety,
    );

    violations
}

fn check_field(
    out: &mut Vec<RatchetViolation>,
    crate_key: &str,
    field: &str,
    actual: u64,
    limit: u64,
) {
    if actual > limit {
        out.push(RatchetViolation {
            crate_key: crate_key.to_string(),
            reason: format!("{field} regressed: {actual} > baseline {limit}"),
        });
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Serializes a [`RepoReport`] to deterministic pretty JSON.
pub fn format_repo_report_json(report: &RepoReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"repo\": \"{}\",", json_escape(&report.repo));
    let _ = writeln!(out, "  \"forbid_crates\": {},", report.forbid_crates);
    let _ = writeln!(out, "  \"totals\": {{");
    let _ = writeln!(out, "    \"files\": {},", report.totals.files);
    let _ = writeln!(out, "    \"prod_loc\": {},", report.totals.prod_loc);
    let _ = writeln!(
        out,
        "    \"unsafe_blocks\": {},",
        report.totals.unsafe_blocks
    );
    let _ = writeln!(out, "    \"unsafe_fns\": {},", report.totals.unsafe_fns);
    let _ = writeln!(out, "    \"unsafe_impls\": {},", report.totals.unsafe_impls);
    let _ = writeln!(
        out,
        "    \"unsafe_traits\": {},",
        report.totals.unsafe_traits
    );
    let _ = writeln!(
        out,
        "    \"unsafe_externs\": {},",
        report.totals.unsafe_externs
    );
    let _ = writeln!(out, "    \"unsafe_lines\": {},", report.totals.unsafe_lines);
    let _ = writeln!(
        out,
        "    \"missing_safety\": {}",
        report.totals.missing_safety
    );
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"categories\": {{");
    for (idx, (k, v)) in report.totals.categories.iter().enumerate() {
        let comma = if idx + 1 < report.totals.categories.len() {
            ","
        } else {
            ""
        };
        let _ = writeln!(out, "    \"{}\": {}{}", json_escape(k), v, comma);
    }
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"crates\": {{");
    for (idx, (k, st)) in report.crates.iter().enumerate() {
        let comma = if idx + 1 < report.crates.len() {
            ","
        } else {
            ""
        };
        let req = st.all_targets_forbid && st.total_items() == 0;
        let _ = writeln!(out, "    \"{}\": {{", json_escape(k));
        let _ = writeln!(out, "      \"require_forbid\": {req},");
        let _ = writeln!(
            out,
            "      \"all_targets_forbid\": {},",
            st.all_targets_forbid
        );
        let _ = writeln!(out, "      \"prod_loc\": {},", st.prod_loc);
        let _ = writeln!(out, "      \"unsafe_blocks\": {},", st.unsafe_blocks);
        let _ = writeln!(out, "      \"unsafe_fns\": {},", st.unsafe_fns);
        let _ = writeln!(out, "      \"unsafe_impls\": {},", st.unsafe_impls);
        let _ = writeln!(out, "      \"unsafe_traits\": {},", st.unsafe_traits);
        let _ = writeln!(out, "      \"unsafe_externs\": {},", st.unsafe_externs);
        let _ = writeln!(out, "      \"unsafe_lines\": {},", st.unsafe_lines);
        let _ = writeln!(out, "      \"missing_safety\": {}", st.missing_safety);
        let _ = writeln!(out, "    }}{comma}");
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    out
}

/// Serializes a multi-repo [`RatchetDoc`] to deterministic pretty JSON.
pub fn format_ratchet_json(doc: &RatchetDoc) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema\": \"{}\",", json_escape(&doc.schema));
    let _ = writeln!(out, "  \"repos\": {{");
    for (r_idx, (repo_name, repo)) in doc.repos.iter().enumerate() {
        let r_comma = if r_idx + 1 < doc.repos.len() { "," } else { "" };
        let _ = writeln!(out, "    \"{}\": {{", json_escape(repo_name));
        let _ = writeln!(
            out,
            "      \"measured_commit\": \"{}\",",
            json_escape(&repo.measured_commit)
        );
        let _ = writeln!(out, "      \"totals\": {{");
        format_baseline_fields(&mut out, &repo.totals, "        ");
        let _ = writeln!(out, "      }},");
        let _ = writeln!(out, "      \"categories\": {{");
        for (c_idx, (ck, cv)) in repo.categories.iter().enumerate() {
            let c_comma = if c_idx + 1 < repo.categories.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(out, "        \"{}\": {}{}", json_escape(ck), cv, c_comma);
        }
        let _ = writeln!(out, "      }},");
        let _ = writeln!(out, "      \"crates\": {{");
        for (k_idx, (ck, cb)) in repo.crates.iter().enumerate() {
            let k_comma = if k_idx + 1 < repo.crates.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(out, "        \"{}\": {{", json_escape(ck));
            format_baseline_fields(&mut out, cb, "          ");
            let _ = writeln!(out, "        }}{k_comma}");
        }
        let _ = writeln!(out, "      }}");
        let _ = writeln!(out, "    }}{r_comma}");
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    out
}

fn format_baseline_fields(out: &mut String, cb: &CrateBaseline, indent: &str) {
    let _ = writeln!(out, "{indent}\"require_forbid\": {},", cb.require_forbid);
    let _ = writeln!(
        out,
        "{indent}\"max_unsafe_blocks\": {},",
        cb.max_unsafe_blocks
    );
    let _ = writeln!(out, "{indent}\"max_unsafe_fns\": {},", cb.max_unsafe_fns);
    let _ = writeln!(
        out,
        "{indent}\"max_unsafe_impls\": {},",
        cb.max_unsafe_impls
    );
    let _ = writeln!(
        out,
        "{indent}\"max_unsafe_traits\": {},",
        cb.max_unsafe_traits
    );
    let _ = writeln!(
        out,
        "{indent}\"max_unsafe_externs\": {},",
        cb.max_unsafe_externs
    );
    let _ = writeln!(
        out,
        "{indent}\"max_unsafe_lines\": {},",
        cb.max_unsafe_lines
    );
    let _ = writeln!(
        out,
        "{indent}\"max_missing_safety\": {}",
        cb.max_missing_safety
    );
}

// --- Minimal bounded JSON parser (no external crate dependency) ---

const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Bool(bool),
    Num(u64),
    Str(String),
    Obj(BTreeMap<String, JsonVal>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Result<(), String> {
        match self.peek() {
            Some(c) if c == b => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "expected '{}' at byte {}, got {:?}",
                b as char, self.pos, other
            )),
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err("unterminated JSON escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err(format!("unsupported JSON escape '\\{}'", esc as char)),
                }
            } else {
                out.push(b as char);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected unsigned integer at byte {}", self.pos));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in integer".to_string())?;
        s.parse::<u64>()
            .map_err(|e| format!("invalid integer '{s}': {e}"))
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        match self.peek() {
            Some(b'{') => Ok(JsonVal::Obj(self.parse_obj(depth + 1)?)),
            Some(b'"') => Ok(JsonVal::Str(self.parse_str()?)),
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err(format!("invalid literal at byte {}", self.pos))
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err(format!("invalid literal at byte {}", self.pos))
                }
            }
            Some(c) if c.is_ascii_digit() => Ok(JsonVal::Num(self.parse_u64()?)),
            other => Err(format!(
                "unexpected token at byte {}: {:?}",
                self.pos, other
            )),
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<BTreeMap<String, JsonVal>, String> {
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }
        loop {
            let key = self.parse_str()?;
            self.expect(b':')?;
            let val = self.parse_val(depth)?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' at byte {}, got {:?}",
                        self.pos, other
                    ));
                }
            }
        }
        Ok(map)
    }
}

fn get_obj<'a>(
    map: &'a BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<&'a BTreeMap<String, JsonVal>, String> {
    match map.get(key) {
        Some(JsonVal::Obj(o)) => Ok(o),
        _ => Err(format!("missing or non-object field '{key}'")),
    }
}

fn get_str<'a>(map: &'a BTreeMap<String, JsonVal>, key: &str) -> Result<&'a str, String> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        _ => Err(format!("missing or non-string field '{key}'")),
    }
}

fn get_bool(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<bool, String> {
    match map.get(key) {
        Some(JsonVal::Bool(b)) => Ok(*b),
        _ => Err(format!("missing or non-bool field '{key}'")),
    }
}

fn get_u64(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<u64, String> {
    match map.get(key) {
        Some(JsonVal::Num(n)) => Ok(*n),
        _ => Err(format!("missing or non-integer field '{key}'")),
    }
}

fn parse_crate_baseline(map: &BTreeMap<String, JsonVal>) -> Result<CrateBaseline, String> {
    Ok(CrateBaseline {
        require_forbid: get_bool(map, "require_forbid")?,
        max_unsafe_blocks: get_u64(map, "max_unsafe_blocks")?,
        max_unsafe_fns: get_u64(map, "max_unsafe_fns")?,
        max_unsafe_impls: get_u64(map, "max_unsafe_impls")?,
        max_unsafe_traits: get_u64(map, "max_unsafe_traits")?,
        max_unsafe_externs: get_u64(map, "max_unsafe_externs")?,
        max_unsafe_lines: get_u64(map, "max_unsafe_lines")?,
        max_missing_safety: get_u64(map, "max_missing_safety")?,
    })
}

/// Parses a [`RatchetDoc`] from JSON and validates its schema identifier.
pub fn parse_ratchet_json(input: &str) -> Result<RatchetDoc, String> {
    let mut parser = JsonParser::new(input);
    let root = parser.parse_obj(0)?;
    if parser.peek().is_some() {
        return Err("trailing content after JSON object".to_string());
    }
    let schema = get_str(&root, "schema")?.to_string();
    if schema != RATCHET_SCHEMA {
        return Err(format!(
            "unsupported schema '{schema}', expected '{RATCHET_SCHEMA}'"
        ));
    }
    let repos_obj = get_obj(&root, "repos")?;
    let mut repos = BTreeMap::new();
    for (repo_name, repo_val) in repos_obj {
        let rm = match repo_val {
            JsonVal::Obj(o) => o,
            _ => return Err(format!("repo '{repo_name}' must be an object")),
        };
        let measured_commit = get_str(rm, "measured_commit")?.to_string();
        let totals = parse_crate_baseline(get_obj(rm, "totals")?)?;
        let mut categories = BTreeMap::new();
        for (ck, cv) in get_obj(rm, "categories")? {
            match cv {
                JsonVal::Num(n) => {
                    categories.insert(ck.clone(), *n);
                }
                _ => return Err(format!("category '{ck}' must be an integer")),
            }
        }
        let mut crates = BTreeMap::new();
        for (ck, cv) in get_obj(rm, "crates")? {
            match cv {
                JsonVal::Obj(o) => {
                    crates.insert(ck.clone(), parse_crate_baseline(o)?);
                }
                _ => return Err(format!("crate '{ck}' must be an object")),
            }
        }
        repos.insert(
            repo_name.clone(),
            RepoBaseline {
                measured_commit,
                totals,
                categories,
                crates,
            },
        );
    }
    Ok(RatchetDoc { schema, repos })
}
