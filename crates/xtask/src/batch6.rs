//! Pure-Rust ports of `install-git-hooks`, `compare-4fs-zen5`, and
//! `audit-corelibs-symbols` (`DAB-3503`, `M63.5` Batch 6).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::batch5::load_bounded_json_object;
use crate::mini_json::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Expected schema version for 4-FS Zen 5 benchmark and delta JSON reports.
pub const ZEN5_SCHEMA_VERSION: i64 = 1;

/// Allowed benchmark status tags in `tests/fs-4fs-zen5-baseline.json`.
pub const VALID_ZEN5_STATUSES: [&str; 4] =
    ["measured", "pending_78a", "skipped_tool_missing", "error"];

/// Maximum accepted size for 4-FS benchmark and corelibs fixture JSON files (4 MiB).
pub const MAX_BATCH6_JSON_BYTES: usize = 4 * 1_048_576;

/// Expected schema tag for `audit-corelibs-symbols` reports.
pub const CORELIBS_SCHEMA_VERSION: &str = "elysian-corelibs-symbol-audit/v1";

/// Maximum symbol entries allowed per library in a corelibs fixture.
pub const MAX_SYMBOLS_PER_LIB: usize = 100_000;

/// Maximum consumer entries allowed per library in a corelibs fixture.
pub const MAX_CONSUMERS_PER_LIB: usize = 10_000;

/// Metadata for a tracked M67.4 core library drop-in SONAME.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorelibTarget {
    /// Dynamic shared library SONAME.
    pub soname: &'static str,
    /// Functional family label.
    pub family: &'static str,
    /// Planned pure-Rust replacement summary.
    pub port: &'static str,
    /// Symbol name prefixes mapped to this library.
    pub symbol_prefixes: &'static [&'static str],
    /// Symbol version prefixes mapped to this library.
    pub version_prefixes: &'static [&'static str],
}

/// Ordered registry of tracked M67.4 core library targets.
pub const CORELIBS_TARGETS: [CorelibTarget; 6] = [
    CorelibTarget {
        soname: "libxml2.so.16",
        family: "xml",
        port: "quick-xml / roxmltree (C-ABI shim)",
        symbol_prefixes: &["xml", "html", "xpath", "xslt"],
        version_prefixes: &["LIBXML2_"],
    },
    CorelibTarget {
        soname: "libexpat.so.1",
        family: "xml",
        port: "quick-xml (C-ABI shim)",
        symbol_prefixes: &["XML_"],
        version_prefixes: &["EXPAT_"],
    },
    CorelibTarget {
        soname: "libdbus-1.so.3",
        family: "dbus",
        port: "zbus / dbus-broker",
        symbol_prefixes: &["dbus_"],
        version_prefixes: &["LIBDBUS_1_3"],
    },
    CorelibTarget {
        soname: "libblkid.so.1",
        family: "util-linux",
        port: "util-linux pure-Rust blkid shim",
        symbol_prefixes: &["blkid_"],
        version_prefixes: &["BLKID_"],
    },
    CorelibTarget {
        soname: "libuuid.so.1",
        family: "util-linux",
        port: "uuid crate (C-ABI shim)",
        symbol_prefixes: &["uuid_"],
        version_prefixes: &["UUID_"],
    },
    CorelibTarget {
        soname: "libmount.so.1",
        family: "util-linux",
        port: "util-linux pure-Rust mount shim",
        symbol_prefixes: &["mnt_"],
        version_prefixes: &["MOUNT_"],
    },
];

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Validates `.githooks/pre-commit` and `.githooks/pre-push` and sets `core.hooksPath=.githooks`.
pub fn configure_githooks_path(repo_root: &Path) -> Result<String, String> {
    for rel in [".githooks/pre-commit", ".githooks/pre-push"] {
        let hook = repo_root.join(rel);
        if !hook.is_file() {
            return Err(format!("missing hook {rel}"));
        }
        if !is_executable_file(&hook) {
            return Err(format!("hook {rel} is not executable (run chmod +x {rel})"));
        }
    }
    let out = Command::new("git")
        .args(["config", "core.hooksPath", ".githooks"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("failed to run git config: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git config core.hooksPath .githooks failed ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    Ok("Configured core.hooksPath=.githooks".to_string())
}

fn as_int(val: &Json) -> Option<i64> {
    match val {
        Json::Int(n) => Some(*n),
        _ => None,
    }
}

fn as_finite_f64(val: &Json) -> Option<f64> {
    match val {
        Json::Int(n) => Some(*n as f64),
        Json::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn is_non_empty_str(val: Option<&Json>) -> bool {
    val.and_then(Json::as_str).is_some_and(|s| !s.is_empty())
}

fn round_decimals(value: f64, places: u32) -> f64 {
    let scale = 10_f64.powi(i32::try_from(places).unwrap_or(0));
    (value * scale).round() / scale
}

/// Validates a `bench-4fs-zen5` JSON report strictly (fail-closed).
pub fn validate_4fs_baseline(doc: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    let schema = doc.get("schema_version").and_then(as_int);
    if schema != Some(ZEN5_SCHEMA_VERSION) {
        errors.push(format!("unexpected schema_version: {schema:?}"));
    }
    match doc.get("host").and_then(Json::as_object) {
        Some(host)
            if is_non_empty_str(host.get("cpu_model")) && is_non_empty_str(host.get("arch")) => {}
        _ => errors.push("missing host provenance (cpu_model, arch)".to_string()),
    }
    let Some(entries) = doc.get("benchmarks").and_then(Json::as_array) else {
        errors.push("benchmarks must be a non-empty list".to_string());
        return errors;
    };
    if entries.is_empty() {
        errors.push("benchmarks must be a non-empty list".to_string());
        return errors;
    }

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for (idx, raw) in entries.iter().enumerate() {
        let Some(entry) = raw.as_object() else {
            errors.push(format!("entry[{idx}] must be an object"));
            continue;
        };
        let (Some(fs_name), Some(bench_name)) = (
            entry
                .get("fs")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty()),
            entry
                .get("benchmark")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty()),
        ) else {
            errors.push(format!("entry[{idx}] missing fs or benchmark"));
            continue;
        };
        let key = (fs_name.to_string(), bench_name.to_string());
        if !seen.insert(key.clone()) {
            errors.push(format!("duplicate entry: ({}, {})", key.0, key.1));
        }
        let status = entry.get("status").and_then(Json::as_str);
        if !status.is_some_and(|s| VALID_ZEN5_STATUSES.contains(&s)) {
            errors.push(format!(
                "entry ({}, {}) invalid status: {status:?}",
                key.0, key.1
            ));
            continue;
        }
        if status == Some("measured") {
            let mut vals = [None, None, None];
            for (slot, field) in vals.iter_mut().zip(["p50_ns", "p95_ns", "p99_ns"]) {
                match entry.get(field).and_then(as_finite_f64) {
                    Some(v) if v >= 0.0 => *slot = Some(v),
                    _ => errors.push(format!(
                        "entry ({}, {}) invalid {field}: {:?}",
                        key.0,
                        key.1,
                        entry.get(field)
                    )),
                }
            }
            if !matches!(entry.get("rounds").and_then(as_int), Some(r) if r > 0) {
                errors.push(format!("entry ({}, {}) must have rounds > 0", key.0, key.1));
            }
            if let [Some(p50), Some(p95), Some(p99)] = vals
                && !(p50 <= p95 && p95 <= p99)
            {
                errors.push(format!(
                    "entry ({}, {}) violates p50 <= p95 <= p99",
                    key.0, key.1
                ));
            }
        } else {
            for field in ["p50_ns", "p95_ns", "p99_ns"] {
                if !matches!(entry.get(field), None | Some(Json::Null)) {
                    errors.push(format!(
                        "non-measured entry ({}, {}) must have null {field}",
                        key.0, key.1
                    ));
                }
            }
            let rounds_ok = match entry.get("rounds") {
                None => true,
                Some(v) => as_int(v) == Some(0),
            };
            if !rounds_ok {
                errors.push(format!(
                    "non-measured entry ({}, {}) must have rounds == 0",
                    key.0, key.1
                ));
            }
        }
    }
    errors
}

/// Computes a validated paired-A/B delta report and optional regression list.
pub fn compare_4fs_reports(
    baseline: &BTreeMap<String, Json>,
    candidate: &BTreeMap<String, Json>,
    max_regression_pct: Option<f64>,
) -> Result<(Json, Vec<String>), String> {
    let base_errs = validate_4fs_baseline(baseline);
    if !base_errs.is_empty() {
        return Err(format!("invalid baseline: {}", base_errs.join("; ")));
    }
    let cand_errs = validate_4fs_baseline(candidate);
    if !cand_errs.is_empty() {
        return Err(format!("invalid candidate: {}", cand_errs.join("; ")));
    }
    if let Some(limit) = max_regression_pct
        && (!limit.is_finite() || limit < 0.0)
    {
        return Err("max_regression_pct must be finite and >= 0".to_string());
    }

    let mut base_map: BTreeMap<(String, String), &BTreeMap<String, Json>> = BTreeMap::new();
    if let Some(items) = baseline.get("benchmarks").and_then(Json::as_array) {
        for item in items {
            if let Some(obj) = item.as_object()
                && let (Some(f), Some(b)) = (
                    obj.get("fs").and_then(Json::as_str),
                    obj.get("benchmark").and_then(Json::as_str),
                )
            {
                base_map.insert((f.to_string(), b.to_string()), obj);
            }
        }
    }
    let mut cand_map: BTreeMap<(String, String), &BTreeMap<String, Json>> = BTreeMap::new();
    if let Some(items) = candidate.get("benchmarks").and_then(Json::as_array) {
        for item in items {
            if let Some(obj) = item.as_object()
                && let (Some(f), Some(b)) = (
                    obj.get("fs").and_then(Json::as_str),
                    obj.get("benchmark").and_then(Json::as_str),
                )
            {
                cand_map.insert((f.to_string(), b.to_string()), obj);
            }
        }
    }

    let mut all_keys: BTreeSet<(String, String)> = BTreeSet::new();
    all_keys.extend(base_map.keys().cloned());
    all_keys.extend(cand_map.keys().cloned());

    let mut deltas = Vec::new();
    let mut regressions = Vec::new();
    let mut compared_count: i64 = 0;

    for key in all_keys {
        let b = base_map.get(&key).copied();
        let c = cand_map.get(&key).copied();
        let b_status = b
            .and_then(|o| o.get("status").and_then(Json::as_str))
            .unwrap_or("absent_in_baseline");
        let c_status = c
            .and_then(|o| o.get("status").and_then(Json::as_str))
            .unwrap_or("absent_in_candidate");

        let mut row = BTreeMap::new();
        row.insert("fs".to_string(), Json::Str(key.0.clone()));
        row.insert("benchmark".to_string(), Json::Str(key.1.clone()));

        if let (Some(bo), Some(co)) = (b, c)
            && b_status == "measured"
            && c_status == "measured"
            && let (Some(b_p50), Some(c_p50)) = (
                bo.get("p50_ns").and_then(as_finite_f64),
                co.get("p50_ns").and_then(as_finite_f64),
            )
        {
            compared_count += 1;
            let (speedup_x, delta_pct) = if b_p50 > 0.0 && c_p50 > 0.0 {
                (
                    Some(round_decimals(b_p50 / c_p50, 3)),
                    Some(round_decimals(((c_p50 - b_p50) / b_p50) * 100.0, 2)),
                )
            } else if b_p50 == 0.0 && c_p50 == 0.0 {
                (Some(1.0), Some(0.0))
            } else {
                (None, None)
            };
            row.insert("status".to_string(), Json::Str("compared".to_string()));
            row.insert("baseline_p50_ns".to_string(), Json::Float(b_p50));
            row.insert("candidate_p50_ns".to_string(), Json::Float(c_p50));
            row.insert(
                "baseline_p50_gb_s".to_string(),
                bo.get("p50_gb_s").cloned().unwrap_or(Json::Null),
            );
            row.insert(
                "candidate_p50_gb_s".to_string(),
                co.get("p50_gb_s").cloned().unwrap_or(Json::Null),
            );
            row.insert(
                "speedup_x".to_string(),
                speedup_x.map_or(Json::Null, Json::Float),
            );
            row.insert(
                "delta_pct".to_string(),
                delta_pct.map_or(Json::Null, Json::Float),
            );
            if let (Some(limit), Some(dp)) = (max_regression_pct, delta_pct)
                && dp > limit
            {
                regressions.push(format!(
                    "{}/{}: regressed +{dp:.2}% (limit +{limit:.2}%)",
                    key.0, key.1
                ));
            }
        } else {
            let status = if c.is_some() { c_status } else { b_status };
            row.insert("status".to_string(), Json::Str(status.to_string()));
            row.insert(
                "baseline_p50_ns".to_string(),
                b.and_then(|o| o.get("p50_ns"))
                    .cloned()
                    .unwrap_or(Json::Null),
            );
            row.insert(
                "candidate_p50_ns".to_string(),
                c.and_then(|o| o.get("p50_ns"))
                    .cloned()
                    .unwrap_or(Json::Null),
            );
            row.insert("speedup_x".to_string(), Json::Null);
            row.insert("delta_pct".to_string(), Json::Null);
        }
        deltas.push(Json::Object(row));
    }

    let mut report = BTreeMap::new();
    report.insert("schema_version".to_string(), Json::Int(ZEN5_SCHEMA_VERSION));
    report.insert(
        "baseline_host".to_string(),
        baseline.get("host").cloned().unwrap_or(Json::Null),
    );
    report.insert(
        "candidate_host".to_string(),
        candidate.get("host").cloned().unwrap_or(Json::Null),
    );
    report.insert(
        "max_regression_pct".to_string(),
        max_regression_pct.map_or(Json::Null, Json::Float),
    );
    report.insert("compared_count".to_string(), Json::Int(compared_count));
    report.insert("deltas".to_string(), Json::Array(deltas));
    Ok((Json::Object(report), regressions))
}

/// Validates a paired-A/B 4-FS delta JSON report strictly (fail-closed).
pub fn validate_delta_report(doc: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    let schema = doc.get("schema_version").and_then(as_int);
    if schema != Some(ZEN5_SCHEMA_VERSION) {
        errors.push(format!("unexpected schema_version: {schema:?}"));
    }
    let Some(deltas) = doc.get("deltas").and_then(Json::as_array) else {
        errors.push("deltas must be a non-empty list".to_string());
        return errors;
    };
    if deltas.is_empty() {
        errors.push("deltas must be a non-empty list".to_string());
        return errors;
    }

    let mut compared: i64 = 0;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for (idx, raw) in deltas.iter().enumerate() {
        let Some(row) = raw.as_object() else {
            errors.push(format!("deltas[{idx}] must be an object"));
            continue;
        };
        let (Some(fs_name), Some(bench_name)) = (
            row.get("fs")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty()),
            row.get("benchmark")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty()),
        ) else {
            errors.push(format!("deltas[{idx}] missing fs or benchmark"));
            continue;
        };
        let key = (fs_name.to_string(), bench_name.to_string());
        if !seen.insert(key.clone()) {
            errors.push(format!("duplicate delta entry: ({}, {})", key.0, key.1));
        }
        if row.get("status").and_then(Json::as_str) == Some("compared") {
            compared += 1;
            for field in ["baseline_p50_ns", "candidate_p50_ns"] {
                if !matches!(row.get(field).and_then(as_finite_f64), Some(v) if v >= 0.0) {
                    errors.push(format!(
                        "({}, {}) invalid {field}: {:?}",
                        key.0,
                        key.1,
                        row.get(field)
                    ));
                }
            }
            if let Some(sp) = row.get("speedup_x")
                && !matches!(sp, Json::Null)
                && !matches!(as_finite_f64(sp), Some(v) if v >= 0.0)
            {
                errors.push(format!("({}, {}) invalid speedup_x: {sp:?}", key.0, key.1));
            }
        } else if !matches!(row.get("speedup_x"), None | Some(Json::Null))
            || !matches!(row.get("delta_pct"), None | Some(Json::Null))
        {
            errors.push(format!(
                "non-compared entry ({}, {}) must have null speedup_x and delta_pct",
                key.0, key.1
            ));
        }
    }

    let got_count = doc.get("compared_count").and_then(as_int);
    if got_count != Some(compared) {
        errors.push(format!(
            "compared_count mismatch: {got_count:?} != {compared}"
        ));
    }
    errors
}

fn is_valid_symbol_name(sym: &str) -> bool {
    let bytes = sym.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'@' || b == b'.' || b == b'-')
}

fn is_valid_consumer(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F)
}

fn validate_symbol_list(val: Option<&Json>, label: &str) -> Result<Vec<String>, String> {
    let Some(items) = val.and_then(Json::as_array) else {
        return Err(format!("{label} must be a list of symbol strings"));
    };
    if items.len() > MAX_SYMBOLS_PER_LIB {
        return Err(format!(
            "{label} exceeds MAX_SYMBOLS_PER_LIB ({MAX_SYMBOLS_PER_LIB})"
        ));
    }
    let mut set = BTreeSet::new();
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(format!("invalid symbol name in {label}: {item:?}"));
        };
        if !is_valid_symbol_name(s) {
            return Err(format!("invalid symbol name in {label}: {s:?}"));
        }
        set.insert(s.to_string());
    }
    Ok(set.into_iter().collect())
}

fn validate_consumer_list(val: Option<&Json>, label: &str) -> Result<Vec<String>, String> {
    let Some(items) = val.and_then(Json::as_array) else {
        return Err(format!("{label} must be a list of consumer strings"));
    };
    if items.len() > MAX_CONSUMERS_PER_LIB {
        return Err(format!(
            "{label} exceeds MAX_CONSUMERS_PER_LIB ({MAX_CONSUMERS_PER_LIB})"
        ));
    }
    let mut set = BTreeSet::new();
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(format!("invalid consumer entry in {label}: {item:?}"));
        };
        if !is_valid_consumer(s) {
            return Err(format!("invalid consumer entry in {label}: {s:?}"));
        }
        set.insert(s.to_string());
    }
    Ok(set.into_iter().collect())
}

fn strip_symbol_version(sym: &str) -> &str {
    sym.split_once('@').map_or(sym, |(base, _)| base)
}

/// Classifies a dynamic symbol (with optional `@VERSION`) to a tracked corelib SONAME.
#[must_use]
pub fn classify_symbol_soname(symbol: &str) -> Option<&'static str> {
    let (base, ver) = match symbol.split_once('@') {
        Some((b, v)) => (b, Some(v.trim_start_matches('@'))),
        None => (symbol, None),
    };
    if let Some(ver_clean) = ver
        && !ver_clean.is_empty()
    {
        for target in &CORELIBS_TARGETS {
            if target
                .version_prefixes
                .iter()
                .any(|vp| ver_clean.starts_with(vp))
            {
                return Some(target.soname);
            }
        }
    }
    for target in &CORELIBS_TARGETS {
        if target.symbol_prefixes.iter().any(|sp| base.starts_with(sp)) {
            return Some(target.soname);
        }
    }
    None
}

/// Extracts tracked `DT_NEEDED` SONAMEs from `readelf -d -W` stdout.
#[must_use]
pub fn parse_readelf_needed(stdout: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for line in stdout.lines() {
        let Some((_, rest)) = line.split_once("(NEEDED)") else {
            continue;
        };
        let Some((_, after_label)) = rest.split_once("Shared library:") else {
            continue;
        };
        let trimmed = after_label.trim();
        let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            continue;
        };
        let soname = inner.trim();
        if CORELIBS_TARGETS.iter().any(|t| t.soname == soname) {
            found.insert(soname.to_string());
        }
    }
    found.into_iter().collect()
}

/// Extracts undefined dynamic symbols from `nm -D -u --with-symbol-versions` stdout.
#[must_use]
pub fn parse_nm_undefined(stdout: &str) -> BTreeMap<String, Vec<String>> {
    let mut buckets: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let (Some("U"), Some(sym), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if !is_valid_symbol_name(sym) {
            continue;
        }
        if let Some(soname) = classify_symbol_soname(sym) {
            buckets.entry(soname).or_default().insert(sym.to_string());
        }
    }
    buckets
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.into_iter().collect()))
        .collect()
}

struct ParsedLibInput {
    provided: Vec<String>,
    demanded: Vec<String>,
    consumers: Vec<String>,
}

/// Computes per-SONAME symbol coverage, missing symbols, and basis points.
pub fn evaluate_corelibs_coverage(raw_libs: &[Json]) -> Result<BTreeMap<String, Json>, String> {
    let mut by_soname: BTreeMap<String, ParsedLibInput> = BTreeMap::new();
    let empty_arr = Json::Array(Vec::new());

    for raw in raw_libs {
        let Some(entry) = raw.as_object() else {
            return Err("each library entry must be an object".to_string());
        };
        let Some(soname) = entry.get("soname").and_then(Json::as_str) else {
            return Err("unsupported or missing soname".to_string());
        };
        if !CORELIBS_TARGETS.iter().any(|t| t.soname == soname) {
            return Err(format!("unsupported or missing soname: {soname:?}"));
        }
        if by_soname.contains_key(soname) {
            return Err(format!("duplicate soname entry: {soname}"));
        }
        let provided = validate_symbol_list(
            Some(entry.get("provided").unwrap_or(&empty_arr)),
            &format!("{soname}.provided"),
        )?;
        let demanded = validate_symbol_list(
            Some(entry.get("demanded").unwrap_or(&empty_arr)),
            &format!("{soname}.demanded"),
        )?;
        let consumers = validate_consumer_list(
            Some(entry.get("consumers").unwrap_or(&empty_arr)),
            &format!("{soname}.consumers"),
        )?;
        by_soname.insert(
            soname.to_string(),
            ParsedLibInput {
                provided,
                demanded,
                consumers,
            },
        );
    }

    let mut results = Vec::new();
    let mut total_demanded: u64 = 0;
    let mut total_covered: u64 = 0;
    let mut total_missing: u64 = 0;
    let mut any_non_pending = false;

    for target in &CORELIBS_TARGETS {
        let mut row = BTreeMap::new();
        row.insert("soname".to_string(), Json::Str(target.soname.to_string()));
        row.insert("family".to_string(), Json::Str(target.family.to_string()));
        row.insert("port".to_string(), Json::Str(target.port.to_string()));

        let Some(data) = by_soname.get(target.soname) else {
            row.insert("status".to_string(), Json::Str("pending_live".to_string()));
            row.insert("provided_count".to_string(), Json::Int(0));
            row.insert("demanded_count".to_string(), Json::Int(0));
            row.insert("covered_count".to_string(), Json::Int(0));
            row.insert("missing_count".to_string(), Json::Int(0));
            row.insert("coverage_bps".to_string(), Json::Int(0));
            row.insert("missing_symbols".to_string(), Json::Array(Vec::new()));
            row.insert("consumers".to_string(), Json::Array(Vec::new()));
            results.push(Json::Object(row));
            continue;
        };

        any_non_pending = true;
        let provided_exact: BTreeSet<&str> = data.provided.iter().map(String::as_str).collect();
        let provided_base: BTreeSet<&str> = data
            .provided
            .iter()
            .map(|s| strip_symbol_version(s.as_str()))
            .collect();
        let missing: Vec<String> = data
            .demanded
            .iter()
            .filter(|s| {
                !provided_exact.contains(s.as_str())
                    && !provided_base.contains(strip_symbol_version(s.as_str()))
            })
            .cloned()
            .collect();
        let demanded_len = data.demanded.len() as u64;
        let missing_len = missing.len() as u64;
        let covered_len = demanded_len.saturating_sub(missing_len);
        let coverage_bps = if demanded_len == 0 {
            10_000
        } else {
            covered_len.saturating_mul(10_000) / demanded_len
        };
        let status = if missing.is_empty() {
            "complete"
        } else {
            "partial"
        };
        total_demanded = total_demanded.saturating_add(demanded_len);
        total_covered = total_covered.saturating_add(covered_len);
        total_missing = total_missing.saturating_add(missing_len);

        row.insert("status".to_string(), Json::Str(status.to_string()));
        row.insert(
            "provided_count".to_string(),
            Json::Int(i64::try_from(data.provided.len()).unwrap_or(i64::MAX)),
        );
        row.insert(
            "demanded_count".to_string(),
            Json::Int(i64::try_from(demanded_len).unwrap_or(i64::MAX)),
        );
        row.insert(
            "covered_count".to_string(),
            Json::Int(i64::try_from(covered_len).unwrap_or(i64::MAX)),
        );
        row.insert(
            "missing_count".to_string(),
            Json::Int(i64::try_from(missing_len).unwrap_or(i64::MAX)),
        );
        row.insert(
            "coverage_bps".to_string(),
            Json::Int(i64::try_from(coverage_bps).unwrap_or(i64::MAX)),
        );
        row.insert(
            "missing_symbols".to_string(),
            Json::Array(missing.into_iter().map(Json::Str).collect()),
        );
        row.insert(
            "consumers".to_string(),
            Json::Array(data.consumers.iter().cloned().map(Json::Str).collect()),
        );
        results.push(Json::Object(row));
    }

    let overall_bps = if total_demanded == 0 {
        if any_non_pending { 10_000 } else { 0 }
    } else {
        total_covered.saturating_mul(10_000) / total_demanded
    };

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(CORELIBS_SCHEMA_VERSION.to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-3673".to_string()));
    report.insert("milestone".to_string(), Json::Str("M67.4".to_string()));
    report.insert(
        "total_libraries".to_string(),
        Json::Int(i64::try_from(CORELIBS_TARGETS.len()).unwrap_or(i64::MAX)),
    );
    report.insert(
        "total_demanded".to_string(),
        Json::Int(i64::try_from(total_demanded).unwrap_or(i64::MAX)),
    );
    report.insert(
        "total_covered".to_string(),
        Json::Int(i64::try_from(total_covered).unwrap_or(i64::MAX)),
    );
    report.insert(
        "total_missing".to_string(),
        Json::Int(i64::try_from(total_missing).unwrap_or(i64::MAX)),
    );
    report.insert(
        "overall_coverage_bps".to_string(),
        Json::Int(i64::try_from(overall_bps).unwrap_or(i64::MAX)),
    );
    report.insert("libraries".to_string(), Json::Array(results));
    Ok(report)
}

/// Loads and validates an offline corelibs JSON symbol-demand fixture.
pub fn load_corelibs_fixture(path: &Path) -> Result<BTreeMap<String, Json>, String> {
    let payload = load_bounded_json_object(path, MAX_BATCH6_JSON_BYTES)?;
    let Some(libs) = payload.get("libraries").and_then(Json::as_array) else {
        return Err("fixture must contain a 'libraries' list".to_string());
    };
    evaluate_corelibs_coverage(libs)
}

/// Inspects ELF binaries read-only using argv-only `readelf` and `nm`.
pub fn inspect_corelibs_elf_paths(elf_paths: &[PathBuf]) -> Result<BTreeMap<String, Json>, String> {
    let mut demanded: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let mut consumers: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();

    for path in elf_paths {
        let text_path = path.to_string_lossy();
        if !is_valid_consumer(&text_path) {
            return Err(format!("invalid ELF path: {text_path:?}"));
        }
        let re_out = Command::new("readelf")
            .args(["-d", "-W"])
            .arg(path)
            .output()
            .map_err(|e| format!("failed to run readelf: {e}"))?;
        if !re_out.status.success() {
            return Err(format!(
                "readelf failed for {} ({})",
                path.display(),
                re_out.status
            ));
        }
        let re_text = String::from_utf8_lossy(&re_out.stdout);
        let needed: BTreeSet<String> = parse_readelf_needed(&re_text).into_iter().collect();
        for target in &CORELIBS_TARGETS {
            if needed.contains(target.soname) {
                consumers
                    .entry(target.soname)
                    .or_default()
                    .insert(text_path.to_string());
            }
        }

        let nm_out = Command::new("nm")
            .args(["-D", "-u", "--with-symbol-versions"])
            .arg(path)
            .output()
            .map_err(|e| format!("failed to run nm: {e}"))?;
        if !nm_out.status.success() {
            return Err(format!(
                "nm failed for {} ({})",
                path.display(),
                nm_out.status
            ));
        }
        let nm_text = String::from_utf8_lossy(&nm_out.stdout);
        let und = parse_nm_undefined(&nm_text);
        for target in &CORELIBS_TARGETS {
            if let Some(syms) = und.get(target.soname)
                && (needed.is_empty() || needed.contains(target.soname))
            {
                demanded
                    .entry(target.soname)
                    .or_default()
                    .extend(syms.iter().cloned());
                consumers
                    .entry(target.soname)
                    .or_default()
                    .insert(text_path.to_string());
            }
        }
    }

    let mut raw_libs = Vec::new();
    for target in &CORELIBS_TARGETS {
        let dem = demanded.get(target.soname);
        let con = consumers.get(target.soname);
        if dem.is_none_or(BTreeSet::is_empty) && con.is_none_or(BTreeSet::is_empty) {
            continue;
        }
        let mut entry = BTreeMap::new();
        entry.insert("soname".to_string(), Json::Str(target.soname.to_string()));
        entry.insert("provided".to_string(), Json::Array(Vec::new()));
        entry.insert(
            "demanded".to_string(),
            Json::Array(
                dem.into_iter()
                    .flat_map(|s| s.iter().cloned())
                    .map(Json::Str)
                    .collect(),
            ),
        );
        entry.insert(
            "consumers".to_string(),
            Json::Array(
                con.into_iter()
                    .flat_map(|s| s.iter().cloned())
                    .map(Json::Str)
                    .collect(),
            ),
        );
        raw_libs.push(Json::Object(entry));
    }
    evaluate_corelibs_coverage(&raw_libs)
}

/// Renders a corelibs audit report as a deterministic Markdown summary table.
#[must_use]
pub fn render_corelibs_markdown(report: &BTreeMap<String, Json>) -> String {
    let mut lines = vec![
        "# M67.4 Core Libraries Symbol-Demand Audit (`DAB-3673`)".to_string(),
        String::new(),
        "| SONAME | Family | Status | Demanded | Covered | Missing | Coverage (bps) |".to_string(),
        "| --- | --- | --- | ---: | ---: | ---: | ---: |".to_string(),
    ];
    if let Some(libs) = report.get("libraries").and_then(Json::as_array) {
        for raw in libs {
            if let Some(row) = raw.as_object() {
                let soname = row.get("soname").and_then(Json::as_str).unwrap_or("");
                let family = row.get("family").and_then(Json::as_str).unwrap_or("");
                let status = row.get("status").and_then(Json::as_str).unwrap_or("");
                let dem = row.get("demanded_count").and_then(as_int).unwrap_or(0);
                let cov = row.get("covered_count").and_then(as_int).unwrap_or(0);
                let mis = row.get("missing_count").and_then(as_int).unwrap_or(0);
                let bps = row.get("coverage_bps").and_then(as_int).unwrap_or(0);
                lines.push(format!(
                    "| `{soname}` | {family} | {status} | {dem} | {cov} | {mis} | {bps} |"
                ));
            }
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mini_json::parse_json;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repo root")
            .to_path_buf()
    }

    fn sample_zen5_report(p50: f64, extra: Vec<Json>) -> BTreeMap<String, Json> {
        let mut entry = BTreeMap::new();
        entry.insert("fs".to_string(), Json::Str("fs-xfs".to_string()));
        entry.insert("benchmark".to_string(), Json::Str("crc32c_4k".to_string()));
        entry.insert("status".to_string(), Json::Str("measured".to_string()));
        entry.insert("rounds".to_string(), Json::Int(31));
        entry.insert("p50_ns".to_string(), Json::Float(p50));
        entry.insert("p95_ns".to_string(), Json::Float(p50 + 10.0));
        entry.insert("p99_ns".to_string(), Json::Float(p50 + 20.0));
        entry.insert("payload_bytes".to_string(), Json::Int(4096));
        entry.insert(
            "p50_gb_s".to_string(),
            Json::Float(round_decimals(4096.0 / p50, 3)),
        );

        let mut benches = vec![Json::Object(entry)];
        benches.extend(extra);

        let mut host = BTreeMap::new();
        host.insert(
            "cpu_model".to_string(),
            Json::Str("AMD Ryzen 9 9950X3D".to_string()),
        );
        host.insert("arch".to_string(), Json::Str("x86_64".to_string()));

        let mut root = BTreeMap::new();
        root.insert("schema_version".to_string(), Json::Int(1));
        root.insert("host".to_string(), Json::Object(host));
        root.insert("benchmarks".to_string(), Json::Array(benches));
        root
    }

    #[test]
    fn configure_githooks_rejects_missing_hooks() {
        let tmp = std::env::temp_dir().join(format!("xtask-b6-hooks-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir tmp");
        let err = configure_githooks_path(&tmp).expect_err("must fail without hooks");
        assert!(err.contains("missing hook"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bounded_json_loader_rejects_oversized_file() {
        let tmp = std::env::temp_dir().join(format!("xtask-b5-bound-{}", std::process::id()));
        fs::write(&tmp, r#"{"key":"0123456789abcdef"}"#).expect("write tmp");
        let err = load_bounded_json_object(&tmp, 8).expect_err("must reject oversized");
        assert!(err.contains("max byte cap"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn compare_4fs_speedup_regression_and_pending() {
        let base = sample_zen5_report(6000.0, vec![]);
        let fast = sample_zen5_report(2400.0, vec![]);
        let (report, regs) = compare_4fs_reports(&base, &fast, Some(5.0)).expect("compare fast");
        assert!(regs.is_empty());
        let obj = report.as_object().expect("report obj");
        assert_eq!(obj.get("compared_count").and_then(as_int), Some(1));
        let row = obj["deltas"].as_array().expect("deltas")[0]
            .as_object()
            .expect("row");
        assert_eq!(row.get("speedup_x").and_then(as_finite_f64), Some(2.5));
        assert_eq!(row.get("delta_pct").and_then(as_finite_f64), Some(-60.0));
        assert!(validate_delta_report(obj).is_empty());

        let slow = sample_zen5_report(6600.0, vec![]);
        let (_, regs_slow) = compare_4fs_reports(&base, &slow, Some(5.0)).expect("compare slow");
        assert_eq!(regs_slow.len(), 1);
        assert!(regs_slow[0].contains("regressed +10.00%"));

        let mut pending = BTreeMap::new();
        pending.insert("fs".to_string(), Json::Str("fs-bcachefs".to_string()));
        pending.insert(
            "benchmark".to_string(),
            Json::Str("bcachefs_checksum_and_btree_baseline".to_string()),
        );
        pending.insert("status".to_string(), Json::Str("pending_78a".to_string()));
        pending.insert("rounds".to_string(), Json::Int(0));
        pending.insert("p50_ns".to_string(), Json::Null);
        pending.insert("p95_ns".to_string(), Json::Null);
        pending.insert("p99_ns".to_string(), Json::Null);

        let b2 = sample_zen5_report(1000.0, vec![Json::Object(pending.clone())]);
        let c2 = sample_zen5_report(900.0, vec![Json::Object(pending)]);
        let (rep2, regs2) = compare_4fs_reports(&b2, &c2, None).expect("compare pending");
        assert!(regs2.is_empty());
        let obj2 = rep2.as_object().expect("rep2 obj");
        assert_eq!(obj2.get("compared_count").and_then(as_int), Some(1));
        assert!(validate_delta_report(obj2).is_empty());
    }

    #[test]
    fn compare_4fs_rejects_fabricated_delta_and_checks_repo_fixtures() {
        let bad = parse_json(
            r#"{
              "schema_version": 1,
              "compared_count": 1,
              "deltas": [{
                "fs": "fs-bcachefs",
                "benchmark": "fake",
                "status": "pending_78a",
                "speedup_x": 1.5,
                "delta_pct": -10.0
              }]
            }"#,
        )
        .expect("parse bad");
        let errs = validate_delta_report(bad.as_object().expect("bad obj"));
        assert!(errs.iter().any(|e| e.contains("null speedup_x")));
        assert!(errs.iter().any(|e| e.contains("compared_count mismatch")));

        let root = repo_root();
        let baseline = load_bounded_json_object(
            &root.join("tests/fs-4fs-zen5-baseline.json"),
            MAX_BATCH6_JSON_BYTES,
        )
        .expect("load repo baseline");
        assert!(validate_4fs_baseline(&baseline).is_empty());

        let delta = load_bounded_json_object(
            &root.join("tests/fs-4fs-zen5-w79-delta.json"),
            MAX_BATCH6_JSON_BYTES,
        )
        .expect("load repo delta");
        assert!(validate_delta_report(&delta).is_empty());
    }

    #[test]
    fn corelibs_coverage_parsers_and_rejections() {
        let fixture = parse_json(
            r#"{
              "libraries": [
                {"soname":"libxml2.so.16","provided":["xmlReadMemory","xmlFreeDoc"],"demanded":["xmlReadMemory","xmlFreeDoc"],"consumers":["/bin/app-xml"]},
                {"soname":"libexpat.so.1","provided":["XML_ParserCreate"],"demanded":["XML_ParserCreate","XML_Parse"],"consumers":["/bin/app-expat"]},
                {"soname":"libdbus-1.so.3","provided":["dbus_bus_get@LIBDBUS_1_3"],"demanded":["dbus_bus_get@LIBDBUS_1_3"],"consumers":["/bin/app-dbus"]},
                {"soname":"libblkid.so.1","provided":["blkid_get_tag_value"],"demanded":["blkid_get_tag_value"],"consumers":["/bin/mount"]},
                {"soname":"libuuid.so.1","provided":["uuid_generate","uuid_unparse"],"demanded":["uuid_generate"],"consumers":["/bin/app-uuid"]}
              ]
            }"#,
        )
        .expect("parse fixture");
        let libs = fixture.as_object().expect("obj")["libraries"]
            .as_array()
            .expect("libs");
        let report = evaluate_corelibs_coverage(libs).expect("coverage");
        assert_eq!(
            report.get("schema").and_then(Json::as_str),
            Some(CORELIBS_SCHEMA_VERSION)
        );
        assert_eq!(report.get("total_libraries").and_then(as_int), Some(6));
        assert_eq!(report.get("total_demanded").and_then(as_int), Some(7));
        assert_eq!(report.get("total_covered").and_then(as_int), Some(6));
        assert_eq!(report.get("total_missing").and_then(as_int), Some(1));
        assert_eq!(
            report.get("overall_coverage_bps").and_then(as_int),
            Some(8571)
        );
        let md = render_corelibs_markdown(&report);
        assert!(md.contains("`libexpat.so.1`"));
        assert!(md.contains("pending_live"));
        assert!(!md.contains('\u{2014}'));

        let empty_and_ver = parse_json(
            r#"[
              {"soname":"libmount.so.1","provided":["mnt_new_context"],"demanded":["mnt_new_context@MOUNT_2.19"],"consumers":[]},
              {"soname":"libuuid.so.1","provided":[],"demanded":[],"consumers":[]}
            ]"#,
        )
        .expect("parse empty_and_ver");
        let r2 = evaluate_corelibs_coverage(empty_and_ver.as_array().expect("arr"))
            .expect("r2 coverage");
        let rows = r2["libraries"].as_array().expect("rows");
        let mount = rows
            .iter()
            .find_map(|v| {
                let o = v.as_object()?;
                (o.get("soname").and_then(Json::as_str) == Some("libmount.so.1")).then_some(o)
            })
            .expect("mount row");
        assert_eq!(mount.get("status").and_then(Json::as_str), Some("complete"));

        for bad_json in [
            r#"[{"soname":"libevil.so.1"}]"#,
            r#"[{"soname":"libuuid.so.1","provided":[],"demanded":[]},{"soname":"libuuid.so.1","provided":[],"demanded":[]}]"#,
            r#"[{"soname":"libuuid.so.1","demanded":["bad symbol!"]}]"#,
            r#"[{"soname":"libuuid.so.1","consumers":["ok\nctrl"]}]"#,
        ] {
            let val = parse_json(bad_json).expect("valid bad json");
            assert!(evaluate_corelibs_coverage(val.as_array().expect("arr")).is_err());
        }

        let re_out = concat!(
            " 0x0000000000000001 (NEEDED)             Shared library: [libxml2.so.16]\n",
            " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n",
            " 0x0000000000000001 (NEEDED)             Shared library: [libdbus-1.so.3]\n",
        );
        assert_eq!(
            parse_readelf_needed(re_out),
            vec!["libdbus-1.so.3".to_string(), "libxml2.so.16".to_string()]
        );

        let nm_out = concat!(
            "                 U xmlReadMemory@LIBXML2_2.6.0\n",
            "                 U dbus_connection_open@LIBDBUS_1_3\n",
            "                 U XML_ParserCreate@EXPAT_2_0\n",
            "                 U blkid_new_probe@BLKID_2.15\n",
            "                 U uuid_parse@UUID_1.0\n",
            "                 U mnt_new_table@MOUNT_2.19\n",
            "                 U printf@GLIBC_2.2.5\n",
        );
        let parsed = parse_nm_undefined(nm_out);
        assert_eq!(parsed.len(), 6);
        assert_eq!(
            parsed.get("libxml2.so.16"),
            Some(&vec!["xmlReadMemory@LIBXML2_2.6.0".to_string()])
        );
        assert_eq!(
            parsed.get("libmount.so.1"),
            Some(&vec!["mnt_new_table@MOUNT_2.19".to_string()])
        );
    }

    #[test]
    fn corelibs_nix_module_safety_invariants() {
        let nix_path = repo_root().join("nix/modules/elysian-rust-corelibs.nix");
        let text = fs::read_to_string(&nix_path).expect("read elysian-rust-corelibs.nix");
        assert!(!text.contains('\u{2014}'));
        assert!(text.contains("options.elysian.rustCorelibs"));
        assert!(text.contains("lib.mkIf cfg.enable"));
        for target in &CORELIBS_TARGETS {
            assert!(text.contains(target.soname), "missing {}", target.soname);
        }
        for denied in [
            "/nix/store",
            "/tmp",
            "/var/tmp",
            "/home",
            "/root",
            "/var/lib/sbctl",
        ] {
            assert!(text.contains(denied), "missing denied root {denied}");
        }
        assert!(text.contains("\"zbus\""));
        assert!(text.contains("\"dbus-broker\""));
    }
}
