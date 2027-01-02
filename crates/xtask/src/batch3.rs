//! Pure-Rust ports of `check-semver`, `cuda-ecosystem-ratchet`, and
//! `elygit-tap-ratchet` for `xtask` (`DAB-3731`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::mini_json::{Json, parse_json};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Ratchet JSON schema version expected by both CUDA and ElyGit TAP ratchets.
pub const RATCHET_SCHEMA_VERSION: u64 = 1;

/// Basis-point scale (`100.00% = 10_000`).
pub const BPS_SCALE: u64 = 10_000;

/// Valid CUDA ecosystem conformance domains.
pub const VALID_CUDA_DOMAINS: &[&str] = &["cuda-samples", "first-party", "onnxruntime", "pytorch"];

/// Valid CUDA ecosystem Vulkan backend identifiers.
pub const VALID_CUDA_BACKENDS: &[&str] = &[
    "amd-radv",
    "intel-anv",
    "lavapipe",
    "moltenvk",
    "nvidia-vulkan",
    "windows-vulkan",
];

/// Valid ElyGit TAP conformance suite categories.
pub const VALID_TAP_CATEGORIES: &[&str] =
    &["cli", "core", "merge", "security", "signing", "transport"];

/// Valid ElyGit TAP target crates.
pub const VALID_TAP_CRATES: &[&str] = &[
    "elygit",
    "elygit-core",
    "elygit-merge",
    "elygit-tap-harness",
    "elygit-transport",
];

fn status_rank(status: &str) -> Option<u8> {
    match status {
        "fail" => Some(0),
        "skipped" => Some(1),
        "xfail" => Some(2),
        "pass" => Some(3),
        _ => None,
    }
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_numeric_core(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && matches!(bytes[0], b'1'..=b'9')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn is_valid_prerelease_id(id: &str) -> bool {
    if id.is_empty() {
        return false;
    }
    if is_ascii_digits(id) {
        return is_valid_numeric_core(id);
    }
    id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_build_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn cmp_decimal_str(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    let a = if a.is_empty() { "0" } else { a };
    let b = if b.is_empty() { "0" } else { b };
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Overflow-safe SemVer 2.0.0 representation storing numeric cores as canonical strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: String,
    /// Minor version component.
    pub minor: String,
    /// Patch version component.
    pub patch: String,
    /// Optional dot-separated prerelease identifiers.
    pub prerelease: Vec<String>,
    /// Optional build metadata (ignored for precedence).
    pub build: String,
}

impl SemVer {
    /// Parses a strict SemVer 2.0.0 version string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim();
        let (without_build, build) = match text.split_once('+') {
            Some((left, right)) => {
                if right.is_empty() || !right.split('.').all(is_valid_build_id) {
                    return Err(format!("invalid SemVer 2.0.0 version: {raw:?}"));
                }
                (left, right.to_string())
            }
            None => (text, String::new()),
        };

        let (core, prerelease) = match without_build.split_once('-') {
            Some((left, right)) => {
                let ids: Vec<String> = right.split('.').map(String::from).collect();
                if right.is_empty() || !ids.iter().all(|id| is_valid_prerelease_id(id)) {
                    return Err(format!("invalid SemVer 2.0.0 version: {raw:?}"));
                }
                (left, ids)
            }
            None => (without_build, Vec::new()),
        };

        let mut parts = core.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("invalid SemVer 2.0.0 version: {raw:?}"));
        };
        if !is_valid_numeric_core(major)
            || !is_valid_numeric_core(minor)
            || !is_valid_numeric_core(patch)
        {
            return Err(format!("invalid SemVer 2.0.0 version: {raw:?}"));
        }

        Ok(Self {
            major: major.to_string(),
            minor: minor.to_string(),
            patch: patch.to_string(),
            prerelease,
            build,
        })
    }

    /// Compares precedence per SemVer 2.0.0 Section 11 (ignoring build metadata).
    #[must_use]
    pub fn cmp_precedence(&self, other: &Self) -> Ordering {
        cmp_decimal_str(&self.major, &other.major)
            .then_with(|| cmp_decimal_str(&self.minor, &other.minor))
            .then_with(|| cmp_decimal_str(&self.patch, &other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => {
                        for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                            if a == b {
                                continue;
                            }
                            let a_num = is_ascii_digits(a);
                            let b_num = is_ascii_digits(b);
                            return match (a_num, b_num) {
                                (true, true) => cmp_decimal_str(a, b),
                                (true, false) => Ordering::Less,
                                (false, true) => Ordering::Greater,
                                (false, false) => a.cmp(b),
                            };
                        }
                        self.prerelease.len().cmp(&other.prerelease.len())
                    }
                },
            )
    }

    /// Formats the canonical SemVer string (including build metadata when present).
    #[must_use]
    pub fn display_str(&self) -> String {
        let mut out = format!("{}.{}.{}", self.major, self.minor, self.patch);
        if !self.prerelease.is_empty() {
            out.push('-');
            out.push_str(&self.prerelease.join("."));
        }
        if !self.build.is_empty() {
            out.push('+');
            out.push_str(&self.build);
        }
        out
    }
}

/// Reads `[package].version` from a `Cargo.toml` manifest.
pub fn read_cargo_version(manifest: &Path) -> Result<String, String> {
    let text = fs::read_to_string(manifest)
        .map_err(|e| format!("failed to read {}: {e}", manifest.display()))?;
    let mut in_package = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = line.strip_prefix("version")
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            let trimmed = val.trim();
            if let Some(after) = trimmed.strip_prefix('"')
                && let Some(end) = after.find('"')
            {
                let ver = after[..end].trim();
                if !ver.is_empty() {
                    return Ok(ver.to_string());
                }
            }
        }
    }
    Err(format!(
        "missing [package].version in {}",
        manifest.display()
    ))
}

fn has_cc_prefix(s: &str, allowed: &[&str]) -> (bool, bool) {
    for prefix in allowed {
        if let Some(after) = s.strip_prefix(prefix) {
            if let Some(rest) = after.strip_prefix('!') {
                if rest.starts_with(':') {
                    return (true, true);
                }
                if let Some(after_open) = rest.strip_prefix('(')
                    && let Some(close) = after_open.find(')')
                    && after_open[close + 1..].starts_with(':')
                {
                    return (true, true);
                }
            }
            if let Some(rest) = after.strip_prefix(':') {
                let _ = rest;
                return (true, false);
            }
            if let Some(after_open) = after.strip_prefix('(')
                && let Some(close) = after_open.find(')')
            {
                let tail = &after_open[close + 1..];
                if tail.starts_with("!:") {
                    return (true, true);
                }
                if tail.starts_with(':') {
                    return (true, false);
                }
            }
        }
    }
    (false, false)
}

fn is_breaking_cc_subject(s: &str) -> bool {
    if s.contains("BREAKING CHANGE") {
        return true;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_lowercase() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    let rest = &s[i..];
    if rest.starts_with("!:") {
        return true;
    }
    if let Some(after_open) = rest.strip_prefix('(')
        && let Some(close) = after_open.find(')')
        && after_open[close + 1..].starts_with("!:")
    {
        return true;
    }
    false
}

/// Suggests the minimum SemVer bump (`none`, `patch`, `minor`, `major`) from commit subjects.
#[must_use]
pub fn suggest_bump_from_commits(subjects: &[String]) -> &'static str {
    let mut rank = 0u8;
    for subj in subjects {
        let s = subj.trim();
        let cand = if is_breaking_cc_subject(s) {
            3
        } else if has_cc_prefix(s, &["feat"]).0 {
            2
        } else if has_cc_prefix(s, &["fix", "perf", "refactor"]).0 {
            1
        } else {
            0
        };
        if cand > rank {
            rank = cand;
        }
    }
    match rank {
        3 => "major",
        2 => "minor",
        1 => "patch",
        _ => "none",
    }
}

/// Finds the highest valid SemVer `v*` git tag in `repo`, optionally excluding `exclude_tag`.
#[must_use]
pub fn find_latest_tag(repo: &Path, exclude_tag: Option<&str>) -> Option<(String, SemVer)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["tag", "--list", "v*"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut best: Option<(String, SemVer)> = None;
    for line in stdout.lines() {
        let tag = line.trim();
        if tag.is_empty() || exclude_tag == Some(tag) {
            continue;
        }
        let Some(ver_part) = tag.strip_prefix('v') else {
            continue;
        };
        let Ok(ver) = SemVer::parse(ver_part) else {
            continue;
        };
        let is_newer = best
            .as_ref()
            .is_none_or(|(_, cur)| ver.cmp_precedence(cur) == Ordering::Greater);
        if is_newer {
            best = Some((tag.to_string(), ver));
        }
    }
    best
}

fn commits_since(repo: &Path, ref_name: Option<&str>) -> Vec<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).args(["log", "--format=%s"]);
    if let Some(r) = ref_name {
        cmd.arg(format!("{r}..HEAD"));
    } else {
        cmd.args(["-n", "20"]);
    }
    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect()
}

/// Options for [`run_check_semver`].
#[derive(Clone, Debug)]
pub struct SemVerOptions<'a> {
    /// Path to `Cargo.toml`.
    pub manifest: &'a Path,
    /// Repository root directory for git tag and commit lookups.
    pub repo: &'a Path,
    /// Optional release tag expected to equal `v<version>`.
    pub tag: Option<&'a str>,
    /// Optional explicit previous version baseline.
    pub prev_version: Option<&'a str>,
    /// Whether equality with the previous baseline is allowed.
    pub allow_equal: bool,
}

/// Validates SemVer 2.0.0 syntax, optional `--tag` parity, monotonicity, and prints bump guidance.
pub fn run_check_semver(opts: &SemVerOptions<'_>) -> Result<String, String> {
    let raw_ver = read_cargo_version(opts.manifest)?;
    let current = SemVer::parse(&raw_ver)?;
    let cur_str = current.display_str();

    if let Some(tag) = opts.tag {
        let expected_tag = format!("v{cur_str}");
        if tag != expected_tag {
            return Err(format!(
                "release tag '{tag}' does not match Cargo.toml version ('{expected_tag}')"
            ));
        }
    }

    let (prev_tag, prev) = if let Some(prev_raw) = opts.prev_version {
        let parsed = SemVer::parse(prev_raw)?;
        let tag = format!("v{}", parsed.display_str());
        (Some(tag), Some(parsed))
    } else if let Some((tag, ver)) = find_latest_tag(opts.repo, opts.tag) {
        (Some(tag), Some(ver))
    } else {
        (None, None)
    };

    if let (Some(ptag), Some(pver)) = (&prev_tag, &prev) {
        match current.cmp_precedence(pver) {
            Ordering::Less => {
                return Err(format!(
                    "Cargo.toml version {cur_str} regresses below previous tag {ptag} ({})",
                    pver.display_str()
                ));
            }
            Ordering::Equal if !opts.allow_equal => {
                return Err(format!(
                    "Cargo.toml version {cur_str} matches previous tag {ptag}; bump version before release"
                ));
            }
            _ => {}
        }
    }

    let subjects = commits_since(opts.repo, prev_tag.as_deref());
    let suggested = suggest_bump_from_commits(&subjects);
    let baseline_note = match prev_tag {
        Some(t) => format!(" (previous tag: {t})"),
        None => " (no prior SemVer v* tag)".to_string(),
    };
    Ok(format!(
        "check-semver: ok - version={cur_str}{baseline_note}, suggested_bump={suggested}"
    ))
}

/// Loads and parses a top-level JSON object from disk.
pub fn load_json_object(path: &Path) -> Result<Json, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let val = parse_json(&raw).map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    if val.as_object().is_none() {
        return Err(format!(
            "{}: top-level JSON value must be an object",
            path.display()
        ));
    }
    Ok(val)
}

fn require_non_neg_u64(
    obj: &BTreeMap<String, Json>,
    key: &str,
    label: &str,
) -> Result<u64, String> {
    let Some(val) = obj.get(key) else {
        return Err(format!("{label}: missing required key '{key}'"));
    };
    val.as_non_neg_u64()
        .ok_or_else(|| format!("{label}: '{key}' must be a non-negative integer"))
}

fn require_non_empty_str<'a>(
    obj: &'a BTreeMap<String, Json>,
    key: &str,
    label: &str,
) -> Result<&'a str, String> {
    let Some(val) = obj.get(key) else {
        return Err(format!("{label}: missing required key '{key}'"));
    };
    let Some(s) = val.as_str() else {
        return Err(format!("{label}: '{key}' must be a non-empty string"));
    };
    if s.is_empty() {
        return Err(format!("{label}: '{key}' must be a non-empty string"));
    }
    Ok(s)
}

fn require_schema_v1(obj: &BTreeMap<String, Json>, label: &str) -> Result<(), String> {
    let ok =
        obj.get("schema_version").and_then(Json::as_non_neg_u64) == Some(RATCHET_SCHEMA_VERSION);
    if !ok {
        return Err(format!(
            "{label}: schema_version must be {RATCHET_SCHEMA_VERSION}"
        ));
    }
    Ok(())
}

/// Counts per status bucket (`fail`, `skipped`, `xfail`, `pass`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusCounts {
    /// Count of `pass` entries.
    pub pass: u64,
    /// Count of `xfail` entries.
    pub xfail: u64,
    /// Count of `fail` entries.
    pub fail: u64,
    /// Count of `skipped` entries.
    pub skipped: u64,
}

impl StatusCounts {
    fn add(&mut self, status: &str) {
        match status {
            "pass" => self.pass += 1,
            "xfail" => self.xfail += 1,
            "fail" => self.fail += 1,
            "skipped" => self.skipped += 1,
            _ => {}
        }
    }

    fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("fail".to_string(), Json::Int(self.fail as i64));
        map.insert("pass".to_string(), Json::Int(self.pass as i64));
        map.insert("skipped".to_string(), Json::Int(self.skipped as i64));
        map.insert("xfail".to_string(), Json::Int(self.xfail as i64));
        Json::Object(map)
    }
}

/// Single regression or improvement record for the CUDA ecosystem ratchet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CudaDelta {
    /// Domain name.
    pub domain: String,
    /// Suite identifier.
    pub suite_id: String,
    /// Vulkan backend identifier.
    pub backend: String,
    /// Baseline status.
    pub baseline: String,
    /// Observed status (`None` when dropped from observed snapshot).
    pub observed: Option<String>,
}

impl CudaDelta {
    fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("backend".to_string(), Json::Str(self.backend.clone()));
        map.insert("baseline".to_string(), Json::Str(self.baseline.clone()));
        map.insert("domain".to_string(), Json::Str(self.domain.clone()));
        map.insert(
            "observed".to_string(),
            self.observed
                .as_ref()
                .map_or(Json::Null, |s| Json::Str(s.clone())),
        );
        map.insert("suite_id".to_string(), Json::Str(self.suite_id.clone()));
        Json::Object(map)
    }
}

/// Verdict returned by [`validate_cuda_ratchet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CudaVerdict {
    /// Whether all ratchet checks passed.
    pub ok: bool,
    /// Status counts across observed suites.
    pub counts: StatusCounts,
    /// Baseline `max_xfail` ceiling.
    pub max_xfail: u64,
    /// Baseline `max_fail` ceiling.
    pub max_fail: u64,
    /// Whether `counts.xfail > max_xfail`.
    pub xfail_ceiling_exceeded: bool,
    /// Whether `counts.fail > max_fail`.
    pub fail_ceiling_exceeded: bool,
    /// Detected regressions or dropped baseline suites.
    pub regressions: Vec<CudaDelta>,
    /// Detected improvements over baseline.
    pub improvements: Vec<CudaDelta>,
}

impl CudaVerdict {
    /// Formats verdict as pretty JSON matching `cuda_ecosystem_ratchet.py --json`.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("counts".to_string(), self.counts.to_json());
        map.insert(
            "fail_ceiling_exceeded".to_string(),
            Json::Bool(self.fail_ceiling_exceeded),
        );
        map.insert(
            "improvements".to_string(),
            Json::Array(self.improvements.iter().map(CudaDelta::to_json).collect()),
        );
        map.insert("max_fail".to_string(), Json::Int(self.max_fail as i64));
        map.insert("max_xfail".to_string(), Json::Int(self.max_xfail as i64));
        map.insert("ok".to_string(), Json::Bool(self.ok));
        map.insert(
            "regressions".to_string(),
            Json::Array(self.regressions.iter().map(CudaDelta::to_json).collect()),
        );
        map.insert(
            "xfail_ceiling_exceeded".to_string(),
            Json::Bool(self.xfail_ceiling_exceeded),
        );
        Json::Object(map).to_json_string(Some(2))
    }

    /// Formats the concise human-readable summary line.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let state = if self.ok { "PASS" } else { "FAIL" };
        format!(
            "{state}: pass={} xfail={}/{} fail={}/{} skipped={} improvements={} regressions={}",
            self.counts.pass,
            self.counts.xfail,
            self.max_xfail,
            self.counts.fail,
            self.max_fail,
            self.counts.skipped,
            self.improvements.len(),
            self.regressions.len()
        )
    }
}

struct ParsedCudaSnapshot {
    max_xfail: u64,
    max_fail: u64,
    suites: BTreeMap<(String, String, String), String>,
}

fn parse_cuda_snapshot(data: &Json, label: &str) -> Result<ParsedCudaSnapshot, String> {
    let Some(obj) = data.as_object() else {
        return Err(format!("{label}: top-level JSON value must be an object"));
    };
    require_schema_v1(obj, label)?;
    let max_xfail = require_non_neg_u64(obj, "max_xfail", label)?;
    let max_fail = require_non_neg_u64(obj, "max_fail", label)?;
    let Some(suites_raw) = obj.get("suites").and_then(Json::as_array) else {
        return Err(format!("{label}: 'suites' must be a list"));
    };
    let mut suites = BTreeMap::new();
    for (idx, entry) in suites_raw.iter().enumerate() {
        let elabel = format!("{label}.suites[{idx}]");
        let Some(eobj) = entry.as_object() else {
            return Err(format!("{elabel}: entry must be an object"));
        };
        let domain = require_non_empty_str(eobj, "domain", &elabel)?;
        if !VALID_CUDA_DOMAINS.contains(&domain) {
            return Err(format!("{elabel}: unknown domain '{domain}'"));
        }
        let suite_id = require_non_empty_str(eobj, "suite_id", &elabel)?;
        let backend = require_non_empty_str(eobj, "backend", &elabel)?;
        if !VALID_CUDA_BACKENDS.contains(&backend) {
            return Err(format!("{elabel}: unknown backend '{backend}'"));
        }
        let status = require_non_empty_str(eobj, "status", &elabel)?;
        if status_rank(status).is_none() {
            return Err(format!("{elabel}: unknown status '{status}'"));
        }
        let key = (
            domain.to_string(),
            suite_id.to_string(),
            backend.to_string(),
        );
        if suites.contains_key(&key) {
            return Err(format!(
                "{elabel}: duplicate suite key {domain}/{suite_id}@{backend}"
            ));
        }
        suites.insert(key, status.to_string());
    }
    Ok(ParsedCudaSnapshot {
        max_xfail,
        max_fail,
        suites,
    })
}

/// Validates an observed CUDA ecosystem snapshot against a shrink-only baseline.
pub fn validate_cuda_ratchet(baseline: &Json, observed: &Json) -> Result<CudaVerdict, String> {
    let base = parse_cuda_snapshot(baseline, "baseline")?;
    let obs = parse_cuda_snapshot(observed, "observed")?;
    let base_max_xfail = base.max_xfail;
    let base_max_fail = base.max_fail;
    let base_suites = base.suites;
    let obs_suites = obs.suites;

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    for (key, base_status) in &base_suites {
        let (domain, suite_id, backend) = key;
        match obs_suites.get(key) {
            None => regressions.push(CudaDelta {
                domain: domain.clone(),
                suite_id: suite_id.clone(),
                backend: backend.clone(),
                baseline: base_status.clone(),
                observed: None,
            }),
            Some(obs_status) => {
                let base_r = status_rank(base_status).unwrap_or(0);
                let obs_r = status_rank(obs_status).unwrap_or(0);
                if obs_r < base_r {
                    regressions.push(CudaDelta {
                        domain: domain.clone(),
                        suite_id: suite_id.clone(),
                        backend: backend.clone(),
                        baseline: base_status.clone(),
                        observed: Some(obs_status.clone()),
                    });
                } else if obs_r > base_r {
                    improvements.push(CudaDelta {
                        domain: domain.clone(),
                        suite_id: suite_id.clone(),
                        backend: backend.clone(),
                        baseline: base_status.clone(),
                        observed: Some(obs_status.clone()),
                    });
                }
            }
        }
    }

    let mut counts = StatusCounts::default();
    for status in obs_suites.values() {
        counts.add(status);
    }
    let xfail_ceiling_exceeded = counts.xfail > base_max_xfail;
    let fail_ceiling_exceeded = counts.fail > base_max_fail;
    let ok = regressions.is_empty() && !xfail_ceiling_exceeded && !fail_ceiling_exceeded;

    Ok(CudaVerdict {
        ok,
        counts,
        max_xfail: base_max_xfail,
        max_fail: base_max_fail,
        xfail_ceiling_exceeded,
        fail_ceiling_exceeded,
        regressions,
        improvements,
    })
}

/// Computes basis-point pass rate in `0..=10_000` (returns `0` when `effective_total == 0`).
#[must_use]
pub fn compute_pass_rate_bps(passed: u64, effective_total: u64) -> u64 {
    if effective_total == 0 {
        return 0;
    }
    let clamped = u128::from(passed.min(effective_total));
    ((clamped * u128::from(BPS_SCALE)) / u128::from(effective_total)) as u64
}

/// Single regression or improvement record for the ElyGit TAP ratchet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapDelta {
    /// Suite identifier (for example `t0000`).
    pub id: String,
    /// Baseline status.
    pub baseline: String,
    /// Observed status (`None` when dropped from observed snapshot).
    pub observed: Option<String>,
}

impl TapDelta {
    fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("baseline".to_string(), Json::Str(self.baseline.clone()));
        map.insert("id".to_string(), Json::Str(self.id.clone()));
        map.insert(
            "observed".to_string(),
            self.observed
                .as_ref()
                .map_or(Json::Null, |s| Json::Str(s.clone())),
        );
        Json::Object(map)
    }
}

/// Verdict returned by [`validate_elygit_tap_ratchet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapVerdict {
    /// Whether all ratchet checks passed.
    pub ok: bool,
    /// Status counts across observed suites.
    pub counts: StatusCounts,
    /// Observed pass rate in basis points (`0..=10_000`).
    pub pass_rate_bps: u64,
    /// Baseline minimum pass rate floor in basis points.
    pub min_pass_rate_bps: u64,
    /// Baseline `max_xfail` ceiling.
    pub max_xfail: u64,
    /// Baseline `max_fail` ceiling.
    pub max_fail: u64,
    /// Observed `zero_c_violations` count.
    pub zero_c_violations: u64,
    /// Whether `counts.xfail > max_xfail`.
    pub xfail_ceiling_exceeded: bool,
    /// Whether `counts.fail > max_fail`.
    pub fail_ceiling_exceeded: bool,
    /// Whether `pass_rate_bps < min_pass_rate_bps`.
    pub rate_below_floor: bool,
    /// Detected regressions or dropped baseline suites.
    pub regressions: Vec<TapDelta>,
    /// Detected improvements over baseline.
    pub improvements: Vec<TapDelta>,
}

impl TapVerdict {
    /// Formats verdict as pretty JSON matching `elygit_tap_ratchet.py --json`.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("counts".to_string(), self.counts.to_json());
        map.insert(
            "fail_ceiling_exceeded".to_string(),
            Json::Bool(self.fail_ceiling_exceeded),
        );
        map.insert(
            "improvements".to_string(),
            Json::Array(self.improvements.iter().map(TapDelta::to_json).collect()),
        );
        map.insert("max_fail".to_string(), Json::Int(self.max_fail as i64));
        map.insert("max_xfail".to_string(), Json::Int(self.max_xfail as i64));
        map.insert(
            "min_pass_rate_bps".to_string(),
            Json::Int(self.min_pass_rate_bps as i64),
        );
        map.insert("ok".to_string(), Json::Bool(self.ok));
        map.insert(
            "pass_rate_bps".to_string(),
            Json::Int(self.pass_rate_bps as i64),
        );
        map.insert(
            "rate_below_floor".to_string(),
            Json::Bool(self.rate_below_floor),
        );
        map.insert(
            "regressions".to_string(),
            Json::Array(self.regressions.iter().map(TapDelta::to_json).collect()),
        );
        map.insert(
            "xfail_ceiling_exceeded".to_string(),
            Json::Bool(self.xfail_ceiling_exceeded),
        );
        map.insert(
            "zero_c_violations".to_string(),
            Json::Int(self.zero_c_violations as i64),
        );
        Json::Object(map).to_json_string(Some(2))
    }

    /// Formats the concise human-readable summary line.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let state = if self.ok { "PASS" } else { "FAIL" };
        format!(
            "{state}: pass={} xfail={}/{} fail={}/{} skipped={} rate={}bps/floor={}bps zero_c_violations={} improvements={} regressions={}",
            self.counts.pass,
            self.counts.xfail,
            self.max_xfail,
            self.counts.fail,
            self.max_fail,
            self.counts.skipped,
            self.pass_rate_bps,
            self.min_pass_rate_bps,
            self.zero_c_violations,
            self.improvements.len(),
            self.regressions.len()
        )
    }
}

struct ParsedTapSnapshot {
    max_xfail: u64,
    max_fail: u64,
    min_pass_rate_bps: u64,
    zero_c_violations: u64,
    suites: BTreeMap<String, String>,
}

fn parse_tap_snapshot(data: &Json, label: &str) -> Result<ParsedTapSnapshot, String> {
    let Some(obj) = data.as_object() else {
        return Err(format!("{label}: top-level JSON value must be an object"));
    };
    require_schema_v1(obj, label)?;
    let max_xfail = require_non_neg_u64(obj, "max_xfail", label)?;
    let max_fail = require_non_neg_u64(obj, "max_fail", label)?;
    let min_pass_rate_bps = require_non_neg_u64(obj, "min_pass_rate_bps", label)?;
    if min_pass_rate_bps > BPS_SCALE {
        return Err(format!(
            "{label}: 'min_pass_rate_bps' must be within 0..={BPS_SCALE}"
        ));
    }
    let zero_c_violations = require_non_neg_u64(obj, "zero_c_violations", label)?;
    let Some(suites_raw) = obj.get("suites").and_then(Json::as_array) else {
        return Err(format!("{label}: 'suites' must be a list"));
    };
    let mut suites = BTreeMap::new();
    for (idx, entry) in suites_raw.iter().enumerate() {
        let elabel = format!("{label}.suites[{idx}]");
        let Some(eobj) = entry.as_object() else {
            return Err(format!("{elabel}: entry must be an object"));
        };
        let suite_id = require_non_empty_str(eobj, "id", &elabel)?;
        let _ = require_non_empty_str(eobj, "name", &elabel)?;
        let category = require_non_empty_str(eobj, "category", &elabel)?;
        if !VALID_TAP_CATEGORIES.contains(&category) {
            return Err(format!("{elabel}: unknown category '{category}'"));
        }
        let target_crate = require_non_empty_str(eobj, "target_crate", &elabel)?;
        if !VALID_TAP_CRATES.contains(&target_crate) {
            return Err(format!("{elabel}: unknown target_crate '{target_crate}'"));
        }
        let status = require_non_empty_str(eobj, "status", &elabel)?;
        if status_rank(status).is_none() {
            return Err(format!("{elabel}: unknown status '{status}'"));
        }
        if suites.contains_key(suite_id) {
            return Err(format!("{elabel}: duplicate suite id '{suite_id}'"));
        }
        suites.insert(suite_id.to_string(), status.to_string());
    }
    Ok(ParsedTapSnapshot {
        max_xfail,
        max_fail,
        min_pass_rate_bps,
        zero_c_violations,
        suites,
    })
}

/// Validates an observed ElyGit TAP snapshot against a shrink-only baseline.
pub fn validate_elygit_tap_ratchet(baseline: &Json, observed: &Json) -> Result<TapVerdict, String> {
    let base = parse_tap_snapshot(baseline, "baseline")?;
    let obs = parse_tap_snapshot(observed, "observed")?;

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    for (suite_id, base_status) in &base.suites {
        match obs.suites.get(suite_id) {
            None => regressions.push(TapDelta {
                id: suite_id.clone(),
                baseline: base_status.clone(),
                observed: None,
            }),
            Some(obs_status) => {
                let base_r = status_rank(base_status).unwrap_or(0);
                let obs_r = status_rank(obs_status).unwrap_or(0);
                if obs_r < base_r {
                    regressions.push(TapDelta {
                        id: suite_id.clone(),
                        baseline: base_status.clone(),
                        observed: Some(obs_status.clone()),
                    });
                } else if obs_r > base_r {
                    improvements.push(TapDelta {
                        id: suite_id.clone(),
                        baseline: base_status.clone(),
                        observed: Some(obs_status.clone()),
                    });
                }
            }
        }
    }

    let mut counts = StatusCounts::default();
    for status in obs.suites.values() {
        counts.add(status);
    }
    let effective = counts.pass + counts.fail + counts.xfail;
    let pass_rate_bps = compute_pass_rate_bps(counts.pass, effective);

    let xfail_ceiling_exceeded = counts.xfail > base.max_xfail;
    let fail_ceiling_exceeded = counts.fail > base.max_fail;
    let rate_below_floor = pass_rate_bps < base.min_pass_rate_bps;
    let c_deps_present = obs.zero_c_violations != 0;

    let ok = regressions.is_empty()
        && !xfail_ceiling_exceeded
        && !fail_ceiling_exceeded
        && !rate_below_floor
        && !c_deps_present;

    Ok(TapVerdict {
        ok,
        counts,
        pass_rate_bps,
        min_pass_rate_bps: base.min_pass_rate_bps,
        max_xfail: base.max_xfail,
        max_fail: base.max_fail,
        zero_c_violations: obs.zero_c_violations,
        xfail_ceiling_exceeded,
        fail_ceiling_exceeded,
        rate_below_floor,
        regressions,
        improvements,
    })
}

fn find_in_path(tool: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(tool);
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn run_posix_probe(
    script: &str,
    work_dir: &Path,
    elygit_abs: &str,
    git_bin: &str,
    ssh_keygen: Option<&str>,
) -> Result<(), String> {
    let mut cmd = Command::new("sh");
    cmd.args(["-eu"])
        .env("ELYGIT", elygit_abs)
        .env("GIT", git_bin)
        .env("ELYGIT_SHADOW_MODE", "1")
        .env("WORK", work_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(sk) = ssh_keygen {
        cmd.env("SSH_KEYGEN", sk);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn sh -eu: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("failed to write probe script: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for probe: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    let last = detail.lines().last().unwrap_or("probe failed");
    Err(last.to_string())
}

const PROBE_T0000: &str = r#"
set -eu
d="$WORK/t0000"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'hello world\n' > hello.txt
"$ELYGIT" add hello.txt
"$ELYGIT" commit -m "initial" >/dev/null
eoid="$("$ELYGIT" rev-parse HEAD)"
goid="$("$GIT" rev-parse HEAD)"
test "$eoid" = "$goid"
"$GIT" fsck --strict >/dev/null
"#;

const PROBE_T1400: &str = r#"
set -eu
d="$WORK/t1400"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'a\n' > a.txt
"$ELYGIT" add a.txt
"$ELYGIT" commit -m "c1" >/dev/null
c1="$("$ELYGIT" rev-parse HEAD)"
"$ELYGIT" update-ref refs/heads/topic "$c1"
"$ELYGIT" show-ref --verify refs/heads/topic | grep -q "$c1"
! "$ELYGIT" update-ref refs/heads/../escape "$c1" 2>/dev/null
! "$ELYGIT" update-ref refs/heads/topic "$c1" 0000000000000000000000000000000000000000 2>/dev/null
"#;

const PROBE_T1450: &str = r#"
set -eu
d="$WORK/t1450"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'x\n' > x.txt
"$ELYGIT" add x.txt
"$ELYGIT" commit -m "c1" >/dev/null
set +e
"$ELYGIT" push origin main >/dev/null 2>&1
rc=$?
set -e
test "$rc" -eq 128
"$GIT" fsck --strict >/dev/null
"#;

const PROBE_T2000: &str = r#"
set -eu
d="$WORK/t2000"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'l1\nl2\nl3\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "base" >/dev/null
"$ELYGIT" switch -c feat >/dev/null
printf 'l1\nl2\nl3-feat\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "feat" >/dev/null
"$ELYGIT" checkout main >/dev/null
"$ELYGIT" merge feat >/dev/null
grep -q 'l3-feat' f.txt
"$ELYGIT" switch -c conf >/dev/null
printf 'l1\nconf\nl3-feat\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "conf" >/dev/null
"$ELYGIT" checkout main >/dev/null
printf 'l1\nmain\nl3-feat\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "main-div" >/dev/null
set +e
"$ELYGIT" merge conf >/dev/null 2>&1
mrc=$?
set -e
test "$mrc" -ne 0
"$ELYGIT" merge --abort >/dev/null
grep -q 'main' f.txt
printf 'stashed\n' > f.txt
"$ELYGIT" stash push >/dev/null
"$ELYGIT" stash list | grep -q 'stash@{0}'
"$ELYGIT" stash pop >/dev/null
grep -q 'stashed' f.txt
"#;

const PROBE_T3400: &str = r#"
set -eu
d="$WORK/t3400"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'base\n' > b.txt
"$ELYGIT" add b.txt
"$ELYGIT" commit -m "base" >/dev/null
base_oid="$("$ELYGIT" rev-parse HEAD)"
printf 'm2\n' > m.txt
"$ELYGIT" add m.txt
"$ELYGIT" commit -m "m2" >/dev/null
"$ELYGIT" checkout -b topic "$base_oid" >/dev/null
printf 't1\n' > t.txt
"$ELYGIT" add t.txt
"$ELYGIT" commit -m "t1" >/dev/null
"$ELYGIT" rebase --onto main "$base_oid" topic >/dev/null
test -f m.txt
test -f t.txt
"$ELYGIT" checkout main >/dev/null
"$ELYGIT" cherry-pick "$("$ELYGIT" rev-parse topic)" >/dev/null
test -f t.txt
"$ELYGIT" reset --hard "$base_oid" >/dev/null
test ! -f t.txt
"#;

const PROBE_T4010: &str = r#"
set -eu
d="$WORK/t4010"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'one\ntwo\n' > d.txt
"$ELYGIT" add d.txt
"$ELYGIT" commit -m "c1" >/dev/null
c1="$("$ELYGIT" rev-parse HEAD)"
printf 'one\ntwo-mod\n' > d.txt
"$ELYGIT" diff | grep -q '+two-mod'
"$ELYGIT" add d.txt
"$ELYGIT" diff --cached | grep -q '+two-mod'
"$ELYGIT" commit -m "c2" >/dev/null
c2="$("$ELYGIT" rev-parse HEAD)"
"$ELYGIT" show "$c2" | grep -q '+two-mod'
cnt="$("$ELYGIT" rev-list --count "$c1..$c2")"
test "$cnt" -eq 1
"#;

const PROBE_T7510: &str = r#"
set -eu
d="$WORK/t7510"
mkdir -p "$d"
cd "$d"
"$SSH_KEYGEN" -q -t ed25519 -N '' -f "$d/id_ed25519"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Signer"
"$ELYGIT" config user.email "signer@elysia.invalid"
"$ELYGIT" config user.signingkey "$d/id_ed25519"
printf 'signed\n' > s.txt
"$ELYGIT" add s.txt
"$ELYGIT" commit -s -S -m "signed commit" >/dev/null
"$ELYGIT" commit --verify-sig "$d/id_ed25519.pub" | grep -q 'Good "git" signature'
"$ELYGIT" show -s HEAD | grep -q 'Signed-off-by: TAP Signer <signer@elysia.invalid>'
"#;

/// Executes clean-room POSIX `sh` TAP conformance probes against `elygit_bin` and `git_bin`.
pub fn run_posix_suites(baseline: &Json, elygit_bin: &Path, git_bin: &str) -> Result<Json, String> {
    let Some(base_obj) = baseline.as_object() else {
        return Err("baseline: top-level JSON value must be an object".to_string());
    };
    let Some(base_suites) = base_obj.get("suites").and_then(Json::as_array) else {
        return Err("baseline: 'suites' must be a list".to_string());
    };

    let elygit_abs = fs::canonicalize(elygit_bin)
        .map_err(|e| format!("cannot resolve {}: {e}", elygit_bin.display()))?;
    let elygit_str = elygit_abs.to_string_lossy().into_owned();
    let resolved_git = find_in_path(git_bin).unwrap_or_else(|| git_bin.to_string());
    let ssh_keygen = find_in_path("ssh-keygen");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work_dir =
        std::env::temp_dir().join(format!("elygit-tap-posix-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&work_dir).map_err(|e| format!("create temp dir failed: {e}"))?;

    let mut observed_suites = Vec::new();
    let mut counts = StatusCounts::default();

    for entry in base_suites {
        let Some(eobj) = entry.as_object() else {
            let _ = fs::remove_dir_all(&work_dir);
            return Err("baseline.suites entry must be an object".to_string());
        };
        let mut next = eobj.clone();
        let sid = eobj.get("id").and_then(Json::as_str).unwrap_or("");
        let probe = match sid {
            "t0000" => Some(PROBE_T0000),
            "t1400" => Some(PROBE_T1400),
            "t1450" => Some(PROBE_T1450),
            "t2000" => Some(PROBE_T2000),
            "t3400" => Some(PROBE_T3400),
            "t4010" => Some(PROBE_T4010),
            "t7510" if ssh_keygen.is_some() => Some(PROBE_T7510),
            _ => None,
        };
        let status = match probe {
            Some(script) => match run_posix_probe(
                script,
                &work_dir,
                &elygit_str,
                &resolved_git,
                ssh_keygen.as_deref(),
            ) {
                Ok(()) => "pass",
                Err(detail) => {
                    next.insert("detail".to_string(), Json::Str(detail));
                    "fail"
                }
            },
            None => "skipped",
        };
        counts.add(status);
        next.insert("status".to_string(), Json::Str(status.to_string()));
        observed_suites.push(Json::Object(next));
    }
    let _ = fs::remove_dir_all(&work_dir);

    let effective = counts.pass + counts.fail + counts.xfail;
    let bps = compute_pass_rate_bps(counts.pass, effective);

    let mut out = BTreeMap::new();
    out.insert("max_fail".to_string(), Json::Int(0));
    out.insert("max_xfail".to_string(), Json::Int(0));
    out.insert("min_pass_rate_bps".to_string(), Json::Int(bps as i64));
    out.insert(
        "notes".to_string(),
        Json::Str(
            "Measured by xtask elygit-tap-ratchet --run-posix-suites using clean-room POSIX sh \
             differential probes against host git. Unexecuted upstream-only suites remain skipped."
                .to_string(),
        ),
    );
    out.insert(
        "schema_version".to_string(),
        Json::Int(RATCHET_SCHEMA_VERSION as i64),
    );
    out.insert("suites".to_string(), Json::Array(observed_suites));
    out.insert("zero_c_violations".to_string(), Json::Int(0));
    Ok(Json::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_precedence_and_bump_guidance() {
        let a2 = SemVer::parse("0.1.0-alpha.2").expect("a2");
        let a10 = SemVer::parse("0.1.0-alpha.10").expect("a10");
        assert_eq!(a2.cmp_precedence(&a10), Ordering::Less);
        assert_eq!(
            a2.cmp_precedence(&SemVer::parse("0.1.0").expect("rel")),
            Ordering::Less
        );
        assert_eq!(
            SemVer::parse("1.0.0+build.1")
                .expect("b1")
                .cmp_precedence(&SemVer::parse("1.0.0+build.2").expect("b2")),
            Ordering::Equal
        );
        assert_eq!(
            SemVer::parse("1.2.3")
                .expect("1.2.3")
                .cmp_precedence(&SemVer::parse("1.10.0").expect("1.10.0")),
            Ordering::Less
        );
        // Overflow-safe numeric prerelease comparison.
        assert_eq!(
            SemVer::parse("1.0.0-alpha.99999999999999999999999")
                .expect("big1")
                .cmp_precedence(
                    &SemVer::parse("1.0.0-alpha.100000000000000000000000").expect("big2")
                ),
            Ordering::Less
        );
        for bad in ["", "01.0.0", "1.0", "v1.0.0", "1.0.0-alpha..1", "1.0.0-01"] {
            assert!(SemVer::parse(bad).is_err(), "expected err for {bad:?}");
        }
        assert_eq!(suggest_bump_from_commits(&["docs: tweak".into()]), "none");
        assert_eq!(
            suggest_bump_from_commits(&["fix(cli): arg".into()]),
            "patch"
        );
        assert_eq!(
            suggest_bump_from_commits(&["fix: a".into(), "feat(oci): flag".into()]),
            "minor"
        );
        assert_eq!(
            suggest_bump_from_commits(&["feat!: drop alias".into()]),
            "major"
        );
    }

    #[test]
    fn cuda_ecosystem_ratchet_detects_regressions_and_schema_errors() {
        let base = parse_json(
            r#"{
                "schema_version": 1,
                "max_xfail": 1,
                "max_fail": 0,
                "suites": [
                    {"domain": "cuda-samples", "suite_id": "s1", "backend": "lavapipe", "status": "pass"},
                    {"domain": "pytorch", "suite_id": "s2", "backend": "lavapipe", "status": "xfail"}
                ]
            }"#,
        )
        .expect("base");
        assert!(validate_cuda_ratchet(&base, &base).expect("self ok").ok);

        let reg = parse_json(
            r#"{
                "schema_version": 1,
                "max_xfail": 1,
                "max_fail": 0,
                "suites": [
                    {"domain": "cuda-samples", "suite_id": "s1", "backend": "lavapipe", "status": "xfail"},
                    {"domain": "pytorch", "suite_id": "s2", "backend": "lavapipe", "status": "xfail"}
                ]
            }"#,
        )
        .expect("reg");
        let v = validate_cuda_ratchet(&base, &reg).expect("verdict");
        assert!(!v.ok);
        assert!(v.xfail_ceiling_exceeded);
        assert_eq!(v.regressions.len(), 1);

        let bad_bool =
            parse_json(r#"{"schema_version": 1, "max_xfail": true, "max_fail": 0, "suites": []}"#)
                .expect("bad bool");
        assert!(validate_cuda_ratchet(&bad_bool, &base).is_err());
    }

    #[test]
    fn elygit_tap_ratchet_enforces_floor_zero_c_and_schema() {
        let base = parse_json(
            r#"{
                "schema_version": 1,
                "max_xfail": 0,
                "max_fail": 0,
                "min_pass_rate_bps": 10000,
                "zero_c_violations": 0,
                "suites": [
                    {"id": "t0000", "name": "t0000-basic.sh", "category": "core", "target_crate": "elygit-core", "status": "pass"}
                ]
            }"#,
        )
        .expect("base");
        assert!(
            validate_elygit_tap_ratchet(&base, &base)
                .expect("self ok")
                .ok
        );

        let c_bad = parse_json(
            r#"{
                "schema_version": 1,
                "max_xfail": 0,
                "max_fail": 0,
                "min_pass_rate_bps": 10000,
                "zero_c_violations": 1,
                "suites": [
                    {"id": "t0000", "name": "t0000-basic.sh", "category": "core", "target_crate": "elygit-core", "status": "pass"}
                ]
            }"#,
        )
        .expect("c_bad");
        assert!(!validate_elygit_tap_ratchet(&base, &c_bad).expect("v").ok);
        assert_eq!(compute_pass_rate_bps(0, 0), 0);
        assert_eq!(compute_pass_rate_bps(7, 7), 10_000);
        assert_eq!(compute_pass_rate_bps(3, 4), 7_500);
    }
}
