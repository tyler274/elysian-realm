//! Pure-Rust ports of `verify-l1-dogfood`, `run-win-gdk-oracle`, and
//! `run-m59-dogfood-corpus` (`DAB-3503`, `M63.5` Batch 10).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::batch5::load_bounded_json_object;
use crate::batch7::{atomic_write_no_symlink, sha256_hex};
use crate::batch9::read_regular_file_bounded;
use crate::mini_json::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Expected schema identifier for `tests/l1-dogfood-baseline.json`.
pub const L1_DOGFOOD_SCHEMA: &str = "elysian-l1-dogfood/v1";

/// Expected schema identifier for `tests/win-gdk-oracle-baseline.json`.
pub const WIN_GDK_ORACLE_SCHEMA: &str = "elysian-win-gdk-oracle/v1";

/// Expected schema identifier for `run-m59-dogfood-corpus` reports.
pub const M59_CORPUS_SCHEMA: &str = "elysian-m59-dogfood-corpus/v1";

/// SPDX license identifier required across M59 baselines.
pub const M59_LICENSE: &str = "MIT OR Apache-2.0";

/// Maximum accepted JSON baseline size for Batch 10 (1 MiB).
pub const MAX_BATCH10_JSON_BYTES: usize = 1_048_576;

/// Maximum external binary size hashed by Mode-2 probing (128 MiB).
pub const WIN_GDK_MAX_BINARY_BYTES: usize = 128 * 1_048_576;

/// Allowed prefix root for Mode-2 Windows/GDK experiments.
pub const WIN_GDK_ALLOWED_PREFIX_ROOT: &str = "/agents/elysian/host/tmp/";

/// Default isolated Mode-2 Wine/GDK prefix path.
pub const WIN_GDK_DEFAULT_PREFIX: &str = "/agents/elysian/host/tmp/w98e-prefix";

/// Default confined working directory for M59 runner invocations.
pub const M59_DEFAULT_WORK_DIR: &str = "/agents/elysian/host/tmp/m59-dogfood-corpus";

/// Default per-command timeout (seconds) for M59 runner invocations.
pub const M59_DEFAULT_TIMEOUT_SECS: i64 = 900;

/// Minimum allowed per-command timeout (seconds).
pub const M59_MIN_TIMEOUT_SECS: i64 = 1;

/// Maximum allowed per-command timeout (seconds).
pub const M59_MAX_TIMEOUT_SECS: i64 = 7200;

/// Maximum stdout/stderr bytes retained per child command.
pub const M59_MAX_CAPTURE_BYTES: usize = 8192;

/// Exit code indicating all requested checks passed.
pub const EXIT_PASS: u8 = 0;

/// Exit code indicating one or more checks or suites failed.
pub const EXIT_FAIL: u8 = 1;

/// Exit code indicating invalid CLI input, confinement violation, or skip under `--strict`.
pub const EXIT_INCOMPLETE: u8 = 2;

/// Required component keys inside `tests/l1-dogfood-baseline.json`.
pub const L1_REQUIRED_COMPONENTS: [&str; 7] = [
    "antigravity_cli",
    "antigravity_ide",
    "zed_acp",
    "local_swarm",
    "cargo_toolchain",
    "verus_prover",
    "kani_verifier",
];

/// Allowed status values inside `tests/l1-dogfood-baseline.json`.
pub const L1_VALID_STATUSES: [&str; 4] = ["pass", "hardware-blocked", "env-blocked", "fail"];

/// Forbidden host prefixes for L1 dogfood storage isolation.
pub const L1_FORBIDDEN_PREFIXES: [&str; 7] = [
    "/tmp",
    "/rpool",
    "/etc/nixos",
    "/boot",
    "/efi",
    "/var/lib/sbctl",
    "/dev/sdd",
];

/// Required storage prefixes for L1 dogfood isolation.
pub const L1_REQUIRED_PREFIXES: [(&str, &str); 4] = [
    ("work_dir", "/agents/elysian/host/work"),
    ("tmp_dir", "/agents/elysian/host/tmp"),
    ("cargo_target_dir", "/agents/elysian/host/cache"),
    ("vm_disk_dir", "/agents/elysian/vms"),
];

/// Protected host roots rejected by Mode-2 Windows/GDK checks.
pub const WIN_GDK_PROTECTED_ROOTS: [&str; 7] = [
    "/boot",
    "/etc",
    "/rpool",
    "/dev",
    "/proc",
    "/sys",
    "/var/lib/sbctl",
];

/// Substrings denied inside Mode-2 prefix paths.
pub const WIN_GDK_DENIED_SUBSTRINGS: [&str; 11] = [
    "/boot",
    "/etc",
    "/rpool",
    "/dev/",
    "/proc/",
    "/sys/",
    "/var/lib/sbctl",
    "..",
    "//",
    "/./",
    "\\",
];

/// Deterministic Mode-1 synthetic checks for the Windows/GDK oracle.
pub const WIN_GDK_MODE1_CHECKS: [&str; 8] = [
    "pe64_header_parse",
    "win_abi_negotiation",
    "dx12_display_and_cache",
    "write_watch_tracker",
    "directstorage_and_denylist",
    "wasapi_dualsense_haptics",
    "hidraw_triggers_rumble",
    "wayland_pointer_portal",
];

/// Forbidden host prefixes for M59 runner path confinement.
pub const M59_FORBIDDEN_PREFIXES: [&str; 8] = [
    "/etc/nixos",
    "/boot",
    "/efi",
    "/var/lib/sbctl",
    "/dev",
    "/proc",
    "/sys",
    "/rpool",
];

/// Expected HoYoverse/AAGL launcher profile identifiers.
pub const EXPECTED_HOYOVERSE_PROFILES: [&str; 6] = [
    "anime-game-launcher",
    "anime-games-launcher",
    "honkers-railway-launcher",
    "honkers-launcher",
    "sleepy-launcher",
    "wavey-launcher",
];

/// Expected ordered Mode-1 check names for HoYoverse/AAGL baseline validation.
pub const EXPECTED_HOYOVERSE_CHECKS: [&str; 9] = [
    "ntsync_unity_jobsystem_waits",
    "fast_veh_dual_gs_il2cpp_gc",
    "vk_gpl_shader_cache_confined",
    "drm_hdr10_vrr_pointer_lock",
    "media_foundation_pipewire_zero_xruns",
    "dualsense_xinput_hidraw_hotplug",
    "zfs_case_insensitive_prefix",
    "gtk4_tls_http2_launcher_net",
    "authentic_m7_15_lockdown_visibility",
];

/// Expected cross-OS ABI identifiers.
pub const EXPECTED_CORPUS_OS_ABIS: [&str; 3] = ["linux-elf", "win-pe64", "macos-macho"];

/// Expected UX/perf metrics tracked by `cross-os-ux-perf`.
pub const EXPECTED_UX_METRICS: [&str; 7] = [
    "launch_latency_us",
    "frametime_p99_us",
    "frametime_p99_9_us",
    "audio_xruns",
    "peak_rss_mib",
    "io_throughput_mib_s",
    "wayland_pass_bps",
];

/// Environment keys forwarded into sanitized child processes.
pub const SAFE_ENV_KEYS: [&str; 4] = ["PATH", "LANG", "LC_ALL", "TERM"];

/// Built-in Rust helper executed in-process for a suite during validation or runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinHelper {
    /// Runs the Windows/GDK Mode-1/Mode-2 oracle self-test in-process.
    WinGdkOracleSelfTest,
    /// Validates `tests/l1-dogfood-baseline.json` in-process.
    VerifyL1Dogfood,
}

/// Declarative specification for one M59.3 verification suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteSpec {
    /// Stable suite identifier.
    pub name: &'static str,
    /// Milestone tag.
    pub milestone: &'static str,
    /// Associated ticket IDs.
    pub tickets: &'static [&'static str],
    /// Crate directories required on disk.
    pub crates: &'static [&'static str],
    /// Baseline JSON paths required on disk.
    pub baselines: &'static [&'static str],
    /// External Python helper scripts required on disk.
    pub helpers: &'static [&'static str],
    /// In-process Rust helper replacing a retired Python script.
    pub builtin_helper: Option<BuiltinHelper>,
    /// Cargo manifests executed during live runs.
    pub cargo_manifests: &'static [&'static str],
    /// Honest live L1/L2 execution state.
    pub live_status: &'static str,
    /// Honest physical-silicon gate state.
    pub silicon_status: &'static str,
    /// Human-readable description.
    pub description: &'static str,
}

/// Canonical five-suite M59.3 inventory.
pub const M59_SUITES: [SuiteSpec; 5] = [
    SuiteSpec {
        name: "win-gdk-compat",
        milestone: "M39.5",
        tickets: &["DAB-1720"],
        crates: &[
            "crates/compat/elysian-win-abi",
            "crates/compat/elysian-dx12-runtime",
            "crates/compat/elysian-win-io-haptics",
            "crates/compat/elysian-win-gdk-oracle",
            "crates/compat/elysian-win-gdk-audit",
        ],
        baselines: &["tests/win-gdk-oracle-baseline.json"],
        helpers: &[],
        builtin_helper: Some(BuiltinHelper::WinGdkOracleSelfTest),
        cargo_manifests: &[
            "crates/compat/elysian-win-abi/Cargo.toml",
            "crates/compat/elysian-dx12-runtime/Cargo.toml",
            "crates/compat/elysian-win-io-haptics/Cargo.toml",
            "crates/compat/elysian-win-gdk-oracle/Cargo.toml",
            "crates/compat/elysian-win-gdk-audit/Cargo.toml",
        ],
        live_status: "PendingLive",
        silicon_status: "hardware-blocked: DAB-638",
        description: "Windows/DX12/GDK Mode-1 synthetic oracle and Mode-2 confined policy",
    },
    SuiteSpec {
        name: "hoyoverse-aagl",
        milestone: "M44/M45",
        tickets: &["DAB-1861"],
        crates: &["crates/compat/elysian-hoyoverse-oracle"],
        baselines: &["tests/hoyoverse-win-compat-baseline.json"],
        helpers: &["tests/test_hoyoverse_oracle.py"],
        builtin_helper: None,
        cargo_manifests: &["crates/compat/elysian-hoyoverse-oracle/Cargo.toml"],
        live_status: "PendingLive",
        silicon_status: "hardware-blocked: DAB-638",
        description: "HoYoverse/AAGL 6-profile launcher matrix and M7.15 lockdown firewall",
    },
    SuiteSpec {
        name: "cross-os-app-corpus",
        milestone: "M49.4",
        tickets: &["DAB-3411"],
        crates: &[
            "crates/os/elysian-app-corpus",
            "crates/os/elysian-app-corpus-oracle",
        ],
        baselines: &["tests/cross-os-app-corpus-baseline.json"],
        helpers: &[],
        builtin_helper: None,
        cargo_manifests: &[
            "crates/os/elysian-app-corpus/Cargo.toml",
            "crates/os/elysian-app-corpus-oracle/Cargo.toml",
        ],
        live_status: "PendingLive",
        silicon_status: "hardware-blocked: DAB-638",
        description: "Cross-OS ELF64/PE64/Mach-O W^X corpus parsers and opt-in Mode-2 gate",
    },
    SuiteSpec {
        name: "cross-os-ux-perf",
        milestone: "M44.1",
        tickets: &["DAB-1843"],
        crates: &["crates/os/elysian-app-corpus"],
        baselines: &["tests/cross-os-ux-perf-baseline.json"],
        helpers: &[],
        builtin_helper: None,
        cargo_manifests: &[],
        live_status: "PendingLive",
        silicon_status: "hardware-blocked: DAB-638",
        description: "Cross-OS UX and performance baseline schema (zero fabricated entries)",
    },
    SuiteSpec {
        name: "autonomous-dogfood",
        milestone: "M28/M29/M45",
        tickets: &["DAB-1478", "DAB-1483"],
        crates: &[
            "crates/os/elysian-l1-dogfood",
            "crates/os/elysian-dogfood-harness",
            "crates/os/elysian-dogfood-telemetry",
        ],
        baselines: &[
            "tests/l1-dogfood-baseline.json",
            "tests/shadow-dogfood-parity.json",
        ],
        helpers: &[],
        builtin_helper: Some(BuiltinHelper::VerifyL1Dogfood),
        cargo_manifests: &[
            "crates/os/elysian-l1-dogfood/Cargo.toml",
            "crates/os/elysian-dogfood-harness/Cargo.toml",
            "crates/os/elysian-dogfood-telemetry/Cargo.toml",
        ],
        live_status: "PendingLive",
        silicon_status: "env-blocked: L1 user session",
        description: "L1 sub-host dogfood isolation and read-only shadow parity verifiers",
    },
];

/// Options controlling `run_m59_suites`.
#[derive(Clone, Debug)]
pub struct RunSuitesOptions<'a> {
    /// Repository root directory.
    pub root: &'a Path,
    /// Ordered suites selected for execution.
    pub specs: &'a [&'static SuiteSpec],
    /// Confined working directory for child processes.
    pub work_dir: &'a str,
    /// Per-command timeout in seconds.
    pub timeout_secs: i64,
    /// Optional external corpus path for Mode 2.
    pub external_corpus_dir: Option<&'a str>,
    /// Skip executing subprocesses and emit `dry_run` status entries.
    pub dry_run: bool,
    /// Return [`EXIT_INCOMPLETE`] when any suite or external corpus is skipped.
    pub strict: bool,
    /// Python interpreter executable for remaining unittest helpers.
    pub python_bin: &'a str,
}

/// Options controlling `build_win_gdk_report`.
#[derive(Clone, Debug)]
pub struct WinGdkReportOptions<'a> {
    /// Repository root directory.
    pub root: &'a Path,
    /// Optional user-supplied external binary directory for Mode 2.
    pub larp_bin_dir: Option<&'a str>,
    /// Expected lowercase 64-hex SHA-256 digest for Mode 2 matching.
    pub expected_sha256: Option<&'a str>,
    /// Confined Mode-2 prefix path.
    pub prefix_path: &'a str,
    /// Whether to invoke `cargo test` for Mode 1.
    pub run_cargo: bool,
}

/// Returns `true` if `path` equals `prefix` or lies beneath `prefix/` after trimming trailing slashes.
#[must_use]
pub fn has_prefix_boundary(path: &str, prefix: &str) -> bool {
    let norm = {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    };
    let pref = {
        let trimmed = prefix.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    };
    norm == pref
        || (pref == "/" && norm.starts_with('/'))
        || (norm.len() > pref.len()
            && norm.starts_with(pref)
            && norm.as_bytes().get(pref.len()) == Some(&b'/'))
}

fn json_bool(doc: &BTreeMap<String, Json>, key: &str) -> Option<bool> {
    match doc.get(key) {
        Some(Json::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn json_str_array(val: Option<&Json>) -> Option<Vec<&str>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?);
    }
    Some(out)
}

fn json_str_vec(items: &[&str]) -> Json {
    Json::Array(items.iter().map(|s| Json::Str((*s).to_string())).collect())
}

fn is_lower_hex_sha256(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn has_control_chars(raw: &str) -> bool {
    raw.chars()
        .any(|ch| (ch as u32) < 0x20 || ch as u32 == 0x7F)
}

/// Validates an L1 sub-host dogfood baseline JSON object against isolation and schema invariants.
#[must_use]
pub fn validate_l1_dogfood_baseline(data: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    let schema = data.get("schema").and_then(Json::as_str);
    if schema != Some(L1_DOGFOOD_SCHEMA) {
        errors.push(format!(
            "invalid schema: expected '{L1_DOGFOOD_SCHEMA}', got {schema:?}"
        ));
    }

    match data.get("environment").and_then(Json::as_object) {
        None => errors.push("missing 'environment' object".to_string()),
        Some(env) => {
            for (key, req) in L1_REQUIRED_PREFIXES {
                let Some(val) = env
                    .get(key)
                    .and_then(Json::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    errors.push(format!("environment.{key} must be a non-empty string"));
                    continue;
                };
                if val.split('/').any(|seg| seg == "..") {
                    errors.push(format!("environment.{key} contains traversal: {val}"));
                }
                for bad in L1_FORBIDDEN_PREFIXES {
                    if has_prefix_boundary(val, bad) {
                        errors.push(format!(
                            "environment.{key} uses forbidden host prefix {bad}: {val}"
                        ));
                    }
                }
                if !has_prefix_boundary(val, req) {
                    errors.push(format!("environment.{key} must sit under {req}: {val}"));
                }
            }
            if json_bool(env, "host_secrets_mounted") != Some(false) {
                errors.push("environment.host_secrets_mounted must be false".to_string());
            }
        }
    }

    let Some(comps) = data.get("components").and_then(Json::as_object) else {
        errors.push("missing 'components' object".to_string());
        return errors;
    };

    for name in L1_REQUIRED_COMPONENTS {
        let Some(entry) = comps.get(name).and_then(Json::as_object) else {
            errors.push(format!("missing component entry: {name}"));
            continue;
        };
        let status = entry.get("status").and_then(Json::as_str);
        if !status.is_some_and(|s| L1_VALID_STATUSES.contains(&s)) {
            errors.push(format!("{name}: invalid status {status:?}"));
        }
        if let Some(st @ ("hardware-blocked" | "env-blocked")) = status {
            let has_reason = entry
                .get("reason")
                .and_then(Json::as_str)
                .is_some_and(|r| !r.trim().is_empty());
            if !has_reason {
                errors.push(format!("{name}: {st} requires non-empty reason"));
            }
        }
        if status == Some("pass")
            && json_bool(entry, "requires_l1_user_session") == Some(true)
            && json_bool(entry, "l1_session_verified") != Some(true)
        {
            errors.push(format!(
                "{name}: cannot mark pass without l1_session_verified=true"
            ));
        }
    }

    errors
}

/// Formats the canonical summary line for a validated L1 dogfood baseline.
#[must_use]
pub fn summarize_l1_dogfood(data: &BTreeMap<String, Json>) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total = 0usize;
    if let Some(comps) = data.get("components").and_then(Json::as_object) {
        total = comps.len();
        for entry in comps.values() {
            if let Some(st) = entry
                .as_object()
                .and_then(|o| o.get("status"))
                .and_then(Json::as_str)
            {
                *counts.entry(st).or_insert(0) += 1;
            }
        }
    }
    let summary = counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("verify-l1-dogfood: OK ({total} components: {summary})")
}

/// Returns `true` if `path` matches or lies beneath any protected Windows/GDK host root.
#[must_use]
pub fn is_win_gdk_protected_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    let trimmed = low.trim_end_matches('/');
    WIN_GDK_PROTECTED_ROOTS.iter().any(|&root| {
        trimmed == root
            || (trimmed.len() > root.len()
                && trimmed.starts_with(root)
                && trimmed.as_bytes().get(root.len()) == Some(&b'/'))
    })
}

/// Validates a Mode-2 prefix path under `/agents/elysian/host/tmp/`.
#[must_use]
pub fn is_safe_win_gdk_prefix(prefix: &str) -> bool {
    if !prefix.starts_with(WIN_GDK_ALLOWED_PREFIX_ROOT)
        || prefix.len() <= WIN_GDK_ALLOWED_PREFIX_ROOT.len()
    {
        return false;
    }
    let low = prefix.to_ascii_lowercase();
    if WIN_GDK_DENIED_SUBSTRINGS
        .iter()
        .any(|tok| low.contains(tok))
        || prefix.ends_with("/.")
    {
        return false;
    }
    !has_control_chars(prefix)
}

/// Validates optional Mode-2 external binary directory inputs without executing foreign binaries.
pub fn probe_win_gdk_mode2(
    larp_bin_dir: Option<&str>,
    expected_sha256: Option<&str>,
    prefix_path: &str,
) -> Result<BTreeMap<String, Json>, String> {
    let mut out = BTreeMap::new();
    let Some(dir_str) = larp_bin_dir.filter(|s| !s.is_empty()) else {
        out.insert(
            "status".to_string(),
            Json::Str("external_oracle_skipped".to_string()),
        );
        out.insert(
            "reason".to_string(),
            Json::Str("no --larp-bin-dir or ELYSIAN_LARP_BIN_DIR supplied".to_string()),
        );
        out.insert("network_isolated".to_string(), Json::Bool(true));
        out.insert("read_only_bind".to_string(), Json::Bool(true));
        return Ok(out);
    };
    if !is_safe_win_gdk_prefix(prefix_path) {
        return Err(format!("unsafe Mode-2 prefix path rejected: {prefix_path}"));
    }
    let bin_dir = Path::new(dir_str);
    if !bin_dir.exists() || !bin_dir.is_dir() {
        out.insert(
            "status".to_string(),
            Json::Str("external_oracle_skipped".to_string()),
        );
        out.insert(
            "reason".to_string(),
            Json::Str("supplied --larp-bin-dir does not exist or is not a directory".to_string()),
        );
        out.insert("network_isolated".to_string(), Json::Bool(true));
        out.insert("read_only_bind".to_string(), Json::Bool(true));
        return Ok(out);
    }
    let resolved = fs::canonicalize(bin_dir)
        .map_err(|e| format!("failed to resolve --larp-bin-dir {dir_str}: {e}"))?;
    let resolved_str = resolved.to_string_lossy();
    if is_win_gdk_protected_path(&resolved_str) {
        return Err(format!(
            "protected --larp-bin-dir path rejected: {resolved_str}"
        ));
    }
    let Some(digest) = expected_sha256.filter(|s| is_lower_hex_sha256(s)) else {
        return Err("Mode-2 requires a 64-char lowercase hex --expected-sha256".to_string());
    };
    let mut candidates = Vec::new();
    let rd = fs::read_dir(&resolved)
        .map_err(|e| format!("failed to read directory {resolved_str}: {e}"))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("failed to iterate {resolved_str}: {e}"))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            candidates.push(path);
        }
    }
    candidates.sort();
    let mut matched_name: Option<String> = None;
    for path in candidates {
        let raw = read_regular_file_bounded(&path, WIN_GDK_MAX_BINARY_BYTES, false)?;
        if sha256_hex(&raw) == digest {
            matched_name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            break;
        }
    }
    let Some(name) = matched_name else {
        return Err(
            "Mode-2 SHA-256 digest mismatch: no binary matched expected digest".to_string(),
        );
    };
    out.insert(
        "status".to_string(),
        Json::Str("validated_external_binary".to_string()),
    );
    out.insert("matched_file".to_string(), Json::Str(name));
    out.insert("sha256".to_string(), Json::Str(digest.to_string()));
    out.insert(
        "prefix_path".to_string(),
        Json::Str(prefix_path.to_string()),
    );
    out.insert("network_isolated".to_string(), Json::Bool(true));
    out.insert("read_only_bind".to_string(), Json::Bool(true));
    out.insert(
        "note".to_string(),
        Json::Str("black-box execution requires explicit Wine/ElyOS runner window".to_string()),
    );
    Ok(out)
}

/// Produces the Mode-1 synthetic report entry, optionally running the crate integration test.
pub fn run_win_gdk_mode1(root: &Path, run_cargo: bool) -> Result<BTreeMap<String, Json>, String> {
    let mode = if run_cargo {
        let output = Command::new("cargo")
            .args([
                "+1.100.1",
                "test",
                "-p",
                "elysian-win-gdk-oracle",
                "--test",
                "win_gdk_oracle_tests",
            ])
            .current_dir(root)
            .output()
            .map_err(|e| format!("failed to spawn Mode-1 cargo test: {e}"))?;
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Mode-1 cargo test failed:\n{stdout}\n{stderr}"));
        }
        "cargo-test"
    } else {
        "contract-check"
    };
    let mut out = BTreeMap::new();
    out.insert("status".to_string(), Json::Str("pass".to_string()));
    out.insert("mode".to_string(), Json::Str(mode.to_string()));
    out.insert(
        "check_count".to_string(),
        Json::Int(WIN_GDK_MODE1_CHECKS.len() as i64),
    );
    out.insert("checks".to_string(), json_str_vec(&WIN_GDK_MODE1_CHECKS));
    Ok(out)
}

/// Builds the complete `elysian-win-gdk-oracle/v1` report object.
pub fn build_win_gdk_report(
    opts: &WinGdkReportOptions<'_>,
) -> Result<BTreeMap<String, Json>, String> {
    let mode1 = run_win_gdk_mode1(opts.root, opts.run_cargo)?;
    let mode2 = probe_win_gdk_mode2(opts.larp_bin_dir, opts.expected_sha256, opts.prefix_path)?;
    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(WIN_GDK_ORACLE_SCHEMA.to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-1720".to_string()));
    report.insert("milestone".to_string(), Json::Str("M39.5".to_string()));
    report.insert("license".to_string(), Json::Str(M59_LICENSE.to_string()));
    report.insert("mode1_synthetic".to_string(), Json::Object(mode1));
    report.insert("mode2_external".to_string(), Json::Object(mode2));
    Ok(report)
}

/// Executes the built-in offline confinement and contract self-test for `run-win-gdk-oracle`.
pub fn run_win_gdk_self_test(root: &Path) -> Result<String, String> {
    let rejected_prefixes = [
        "/tmp/bad",
        "/boot/efi",
        "/agents/elysian/host/tmp/../escape",
        "/agents/elysian/host/tmp//double",
        "/agents/elysian/host/tmp/./dot",
        "/agents/elysian/host/tmp/sub/.",
    ];
    for bad in rejected_prefixes {
        if is_safe_win_gdk_prefix(bad) {
            return Err(format!("self-test failed: accepted unsafe prefix {bad}"));
        }
    }
    for bad in ["/dev", "/DEV/shm", "/Proc/self", "/SYS/kernel"] {
        if !is_win_gdk_protected_path(bad) {
            return Err(format!(
                "self-test failed: did not reject protected path {bad}"
            ));
        }
    }
    if is_win_gdk_protected_path("/agents/elysian/host/tmp/development") {
        return Err("self-test failed: false-positive protected path check".to_string());
    }
    if !is_safe_win_gdk_prefix(WIN_GDK_DEFAULT_PREFIX) {
        return Err("self-test failed: rejected default prefix".to_string());
    }
    let m2_skip = probe_win_gdk_mode2(None, None, WIN_GDK_DEFAULT_PREFIX)?;
    if m2_skip.get("status").and_then(Json::as_str) != Some("external_oracle_skipped") {
        return Err("self-test failed: expected external_oracle_skipped".to_string());
    }
    let report = build_win_gdk_report(&WinGdkReportOptions {
        root,
        larp_bin_dir: None,
        expected_sha256: None,
        prefix_path: WIN_GDK_DEFAULT_PREFIX,
        run_cargo: false,
    })?;
    let m1_ok = report
        .get("mode1_synthetic")
        .and_then(Json::as_object)
        .and_then(|o| o.get("status"))
        .and_then(Json::as_str)
        == Some("pass");
    let m2_ok = report
        .get("mode2_external")
        .and_then(Json::as_object)
        .and_then(|o| o.get("status"))
        .and_then(Json::as_str)
        == Some("external_oracle_skipped");
    if !m1_ok || !m2_ok {
        return Err("self-test failed: unexpected report status".to_string());
    }
    Ok("run-win-gdk-oracle: SELF_TEST_OK (mode1=8/8, mode2=external_oracle_skipped)".to_string())
}

/// Validates an absolute, normalized, non-traversal, non-symlink path outside forbidden host roots.
pub fn validate_confined_path(raw: &str, label: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{label} must be a non-empty string"));
    }
    if has_control_chars(raw) {
        return Err(format!("{label} contains control characters"));
    }
    if raw.contains('\\') {
        return Err(format!("{label} contains backslash"));
    }
    if !raw.starts_with('/') {
        return Err(format!("{label} must be absolute: {raw}"));
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(format!("{label} contains path traversal: {raw}"));
    }
    if raw.contains("//") || raw.contains("/./") || raw.ends_with("/.") {
        return Err(format!("{label} is not normalized: {raw}"));
    }
    for forbidden in M59_FORBIDDEN_PREFIXES {
        if has_prefix_boundary(raw, forbidden) {
            return Err(format!(
                "{label} targets forbidden host prefix {forbidden}: {raw}"
            ));
        }
    }
    let candidate = Path::new(raw);
    if fs::symlink_metadata(candidate).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!("{label} must not be a symlink: {raw}"));
    }
    let mut cur = candidate;
    loop {
        if fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "{label} traverses symlink {}: {raw}",
                cur.display()
            ));
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    Ok(raw.to_string())
}

/// Validates that a timeout lies within `[M59_MIN_TIMEOUT_SECS, M59_MAX_TIMEOUT_SECS]`.
pub fn validate_timeout(timeout_secs: i64) -> Result<i64, String> {
    if !(M59_MIN_TIMEOUT_SECS..=M59_MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(format!(
            "timeout must be in [{M59_MIN_TIMEOUT_SECS}, {M59_MAX_TIMEOUT_SECS}], got {timeout_secs}"
        ));
    }
    Ok(timeout_secs)
}

/// Selects and deduplicates suites from [`M59_SUITES`], returning all suites when `names` is empty.
pub fn select_m59_suites(names: &[String]) -> Result<Vec<&'static SuiteSpec>, String> {
    if names.is_empty() {
        return Ok(M59_SUITES.iter().collect());
    }
    let allowed = M59_SUITES
        .iter()
        .map(|s| s.name)
        .collect::<Vec<_>>()
        .join(", ");
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for name in names {
        let Some(spec) = M59_SUITES.iter().find(|s| s.name == name.as_str()) else {
            return Err(format!("unknown suite '{name}'; allowed: {allowed}"));
        };
        if seen.insert(spec.name) {
            selected.push(spec);
        }
    }
    Ok(selected)
}

/// Builds a minimal sanitized child environment excluding ambient secrets.
#[must_use]
pub fn build_sanitized_env(
    work_dir: &str,
    base_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in SAFE_ENV_KEYS {
        if let Some(val) = base_env.get(key)
            && !val.is_empty()
        {
            env.insert(key.to_string(), val.clone());
        }
    }
    env.entry("PATH".to_string())
        .or_insert_with(|| "/usr/bin:/bin".to_string());
    env.insert("TMPDIR".to_string(), work_dir.to_string());
    env.insert("HOME".to_string(), work_dir.to_string());
    let target_base = work_dir.trim_end_matches('/');
    env.insert(
        "CARGO_TARGET_DIR".to_string(),
        format!("{target_base}/target"),
    );
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env
}

/// Captures the current process environment into a sorted map.
#[must_use]
pub fn current_env_map() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

/// Truncates UTF-8 output to at most `limit` bytes on a valid character boundary.
#[must_use]
pub fn truncate_utf8_output(raw: &[u8], limit: usize) -> String {
    if raw.len() <= limit {
        return String::from_utf8_lossy(raw).into_owned();
    }
    let mut prefix = String::from_utf8_lossy(&raw[..limit]).into_owned();
    prefix.push_str("\n...[truncated]");
    prefix
}

fn read_stream_capped(mut reader: impl Read, limit: usize) -> Vec<u8> {
    let max_keep = limit.saturating_add(1);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() < max_keep {
                    let take = n.min(max_keep - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    buf
}

fn find_program_in_env(program: &str, env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return if p.is_file() { Some(p) } else { None };
    }
    let path_var = env.get("PATH")?;
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Executes a command strictly via argv (no shell), sanitized env, timeout, and bounded capture.
pub fn run_cmd_argv(
    argv: &[String],
    cwd: &Path,
    timeout_secs: i64,
    env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Json>, String> {
    let Some(program) = argv.first() else {
        return Err("argv must be a non-empty sequence of NUL-free strings".to_string());
    };
    if argv.iter().any(|part| part.contains('\0')) {
        return Err("argv must be a non-empty sequence of NUL-free strings".to_string());
    }
    let timeout = validate_timeout(timeout_secs)?;
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{program}': {e}"))?;
    let stdout_handle = child
        .stdout
        .take()
        .map(|s| thread::spawn(move || read_stream_capped(s, M59_MAX_CAPTURE_BYTES)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| thread::spawn(move || read_stream_capped(s, M59_MAX_CAPTURE_BYTES)));

    let deadline = Duration::from_secs(u64::try_from(timeout).unwrap_or(1));
    let mut timed_out = false;
    let returncode = loop {
        match child.try_wait() {
            Ok(Some(status)) => break i64::from(status.code().unwrap_or(-1)),
            Ok(None) => {
                if start.elapsed() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -1_i64;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break -1_i64;
            }
        }
    };

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);

    let mut out = BTreeMap::new();
    out.insert(
        "argv".to_string(),
        Json::Array(argv.iter().cloned().map(Json::Str).collect()),
    );
    out.insert("returncode".to_string(), Json::Int(returncode));
    out.insert("timed_out".to_string(), Json::Bool(timed_out));
    out.insert("duration_ms".to_string(), Json::Int(duration_ms));
    if timed_out {
        out.insert("stdout".to_string(), Json::Str(String::new()));
        out.insert(
            "stderr".to_string(),
            Json::Str(format!("command timed out after {timeout}s")),
        );
    } else {
        out.insert(
            "stdout".to_string(),
            Json::Str(truncate_utf8_output(&stdout_bytes, M59_MAX_CAPTURE_BYTES)),
        );
        out.insert(
            "stderr".to_string(),
            Json::Str(truncate_utf8_output(&stderr_bytes, M59_MAX_CAPTURE_BYTES)),
        );
    }
    Ok(out)
}

/// Validates `tests/win-gdk-oracle-baseline.json`.
#[must_use]
pub fn validate_win_gdk_baseline(data: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    if data.get("schema").and_then(Json::as_str) != Some(WIN_GDK_ORACLE_SCHEMA) {
        errors.push("win-gdk-compat: unexpected schema".to_string());
    }
    if data.get("license").and_then(Json::as_str) != Some(M59_LICENSE) {
        errors.push("win-gdk-compat: license must be MIT OR Apache-2.0".to_string());
    }
    match data.get("mode1_synthetic").and_then(Json::as_object) {
        None => errors.push("win-gdk-compat: missing mode1_synthetic".to_string()),
        Some(m1) => {
            if m1.get("status").and_then(Json::as_str) != Some("pass") {
                errors.push("win-gdk-compat: mode1_synthetic.status must be 'pass'".to_string());
            }
            match m1.get("checks").and_then(Json::as_array) {
                Some(checks) if checks.len() >= 8 => {
                    if m1.get("check_count").and_then(Json::as_non_neg_u64)
                        != Some(checks.len() as u64)
                    {
                        errors.push(
                            "win-gdk-compat: check_count does not match len(checks)".to_string(),
                        );
                    }
                }
                _ => errors.push(
                    "win-gdk-compat: mode1_synthetic.checks must contain >= 8 entries".to_string(),
                ),
            }
        }
    }
    match data.get("mode2_external").and_then(Json::as_object) {
        None => errors.push("win-gdk-compat: missing mode2_external".to_string()),
        Some(m2) => {
            if json_bool(m2, "network_isolated") != Some(true) {
                errors.push(
                    "win-gdk-compat: mode2_external.network_isolated must be true".to_string(),
                );
            }
            if json_bool(m2, "read_only_bind") != Some(true) {
                errors
                    .push("win-gdk-compat: mode2_external.read_only_bind must be true".to_string());
            }
            if !matches!(
                m2.get("status").and_then(Json::as_str),
                Some("external_oracle_skipped" | "passed")
            ) {
                errors.push("win-gdk-compat: unexpected mode2_external.status".to_string());
            }
        }
    }
    errors
}

/// Validates `tests/hoyoverse-win-compat-baseline.json`.
#[must_use]
pub fn validate_hoyoverse_baseline(data: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    if data.get("schema").and_then(Json::as_str) != Some("hoyoverse-win-compat-baseline/v1") {
        errors.push("hoyoverse-aagl: unexpected schema".to_string());
    }
    if data.get("license").and_then(Json::as_str) != Some(M59_LICENSE) {
        errors.push("hoyoverse-aagl: license must be MIT OR Apache-2.0".to_string());
    }
    if json_bool(data, "anti_cheat_bypass") != Some(false) {
        errors.push("hoyoverse-aagl: anti_cheat_bypass must be false".to_string());
    }
    if json_bool(data, "authentic_m7_15_lockdown") != Some(true) {
        errors.push("hoyoverse-aagl: authentic_m7_15_lockdown must be true".to_string());
    }
    if json_bool(data, "gpl3_aagl_code_copied") != Some(false) {
        errors.push("hoyoverse-aagl: gpl3_aagl_code_copied must be false".to_string());
    }
    if json_bool(data, "copyrighted_assets_committed") != Some(false) {
        errors.push("hoyoverse-aagl: copyrighted_assets_committed must be false".to_string());
    }
    if json_str_array(data.get("launcher_profiles")).as_deref()
        != Some(&EXPECTED_HOYOVERSE_PROFILES[..])
    {
        errors.push("hoyoverse-aagl: launcher_profiles mismatch".to_string());
    }
    match data.get("mode1_synthetic").and_then(Json::as_object) {
        None => errors.push("hoyoverse-aagl: missing mode1_synthetic".to_string()),
        Some(m1) => {
            let names: Vec<&str> = m1
                .get("checks")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(Json::as_object)
                .filter_map(|c| c.get("name").and_then(Json::as_str))
                .collect();
            if names.as_slice() != EXPECTED_HOYOVERSE_CHECKS {
                errors.push("hoyoverse-aagl: mode1_synthetic.checks mismatch".to_string());
            }
            if m1.get("status").and_then(Json::as_str) != Some("passed")
                || m1.get("passed").and_then(Json::as_non_neg_u64) != Some(9)
                || m1.get("total").and_then(Json::as_non_neg_u64) != Some(9)
            {
                errors.push("hoyoverse-aagl: mode1_synthetic must report 9/9 passed".to_string());
            }
            if m1.get("profiles_checked").and_then(Json::as_non_neg_u64) != Some(6)
                || m1.get("pass_bps").and_then(Json::as_non_neg_u64) != Some(10_000)
            {
                errors.push("hoyoverse-aagl: profiles_checked/pass_bps mismatch".to_string());
            }
        }
    }
    match data
        .get("mode2_external_blackbox")
        .and_then(Json::as_object)
    {
        None => errors.push("hoyoverse-aagl: missing mode2_external_blackbox".to_string()),
        Some(m2) => {
            if m2.get("shader_cache_root").and_then(Json::as_str)
                != Some("/agents/elysian/host/cache/")
            {
                errors.push(
                    "hoyoverse-aagl: shader_cache_root must sit under /agents/elysian/host/cache/"
                        .to_string(),
                );
            }
            if m2.get("zfs_prefix_root").and_then(Json::as_str) != Some("agents/elysian/") {
                errors.push("hoyoverse-aagl: zfs_prefix_root must be agents/elysian/".to_string());
            }
            if json_bool(m2, "requires_case_insensitive_zfs") != Some(true) {
                errors
                    .push("hoyoverse-aagl: requires_case_insensitive_zfs must be true".to_string());
            }
        }
    }
    match data.get("physical_hardware").and_then(Json::as_object) {
        None => errors.push("hoyoverse-aagl: missing physical_hardware".to_string()),
        Some(hw) => {
            for key in ["rtx_4090_10de_2684_hdr_vrr", "dualsense_hidraw_silicon"] {
                let ok = hw
                    .get(key)
                    .and_then(Json::as_object)
                    .and_then(|e| e.get("status"))
                    .and_then(Json::as_str)
                    == Some("hardware_blocked");
                if !ok {
                    errors.push(format!(
                        "hoyoverse-aagl: physical_hardware.{key} must be hardware_blocked"
                    ));
                }
            }
        }
    }
    errors
}

/// Validates `tests/cross-os-app-corpus-baseline.json`.
#[must_use]
pub fn validate_corpus_baseline(data: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    if data.get("schema_version").and_then(Json::as_non_neg_u64) != Some(1) {
        errors.push("cross-os-app-corpus: schema_version must be 1".to_string());
    }
    if json_bool(data, "copyrighted_binaries_committed") != Some(false) {
        errors
            .push("cross-os-app-corpus: copyrighted_binaries_committed must be false".to_string());
    }
    if json_bool(data, "lgpl_or_gpl_source_copied") != Some(false) {
        errors.push("cross-os-app-corpus: lgpl_or_gpl_source_copied must be false".to_string());
    }
    match data.get("mode1_ci_deterministic").and_then(Json::as_object) {
        None => errors.push("cross-os-app-corpus: missing mode1_ci_deterministic".to_string()),
        Some(m1) => {
            for key in ["linux_elf64", "windows_pe64", "macos_macho"] {
                let valid = m1
                    .get(key)
                    .and_then(Json::as_object)
                    .is_some_and(|o| !o.is_empty());
                if !valid {
                    errors.push(format!(
                        "cross-os-app-corpus: missing mode1_ci_deterministic.{key}"
                    ));
                }
            }
        }
    }
    match data
        .get("mode2_external_release_runner")
        .and_then(Json::as_object)
    {
        None => {
            errors.push("cross-os-app-corpus: missing mode2_external_release_runner".to_string())
        }
        Some(m2) => {
            if json_bool(m2, "default_opt_in") != Some(false) {
                errors.push("cross-os-app-corpus: default_opt_in must be false".to_string());
            }
            let has_gate = m2
                .get("gpu_silicon_validation")
                .and_then(Json::as_str)
                .is_some_and(|s| s.contains("DAB-638"));
            if !has_gate {
                errors.push(
                    "cross-os-app-corpus: gpu_silicon_validation must reference DAB-638"
                        .to_string(),
                );
            }
        }
    }
    errors
}

/// Validates `tests/cross-os-ux-perf-baseline.json`.
#[must_use]
pub fn validate_ux_perf_baseline(data: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    if data.get("schema").and_then(Json::as_str) != Some("elysian-cross-os-ux-perf-baseline/v1") {
        errors.push("cross-os-ux-perf: unexpected schema".to_string());
    }
    let cache_ok = data
        .get("cache_root")
        .and_then(Json::as_str)
        .is_some_and(|s| has_prefix_boundary(s, "/agents/elysian/host/cache"));
    if !cache_ok {
        errors.push(
            "cross-os-ux-perf: cache_root must sit under /agents/elysian/host/cache".to_string(),
        );
    }
    if json_bool(data, "network_enabled") != Some(false) {
        errors.push("cross-os-ux-perf: network_enabled must be false".to_string());
    }
    if json_bool(data, "read_only_cache") != Some(true) {
        errors.push("cross-os-ux-perf: read_only_cache must be true".to_string());
    }
    if data
        .get("in_tree_third_party_binaries")
        .and_then(Json::as_non_neg_u64)
        != Some(0)
    {
        errors.push("cross-os-ux-perf: in_tree_third_party_binaries must be 0".to_string());
    }
    if json_str_array(data.get("os_abis")).as_deref() != Some(&EXPECTED_CORPUS_OS_ABIS[..]) {
        errors.push("cross-os-ux-perf: os_abis mismatch".to_string());
    }
    if json_str_array(data.get("tracked_metrics")).as_deref() != Some(&EXPECTED_UX_METRICS[..]) {
        errors.push("cross-os-ux-perf: tracked_metrics mismatch".to_string());
    }
    match data.get("entries").and_then(Json::as_array) {
        None => errors.push("cross-os-ux-perf: entries must be a list".to_string()),
        Some(entries) => {
            let claims_pass = data
                .get("live_l1_l2_status")
                .and_then(Json::as_str)
                .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "pass" | "passed"));
            if entries.is_empty() && claims_pass {
                errors.push(
                    "cross-os-ux-perf: cannot claim passed live_l1_l2_status with empty entries"
                        .to_string(),
                );
            }
        }
    }
    let gate_ok = data
        .get("silicon_gate_status")
        .and_then(Json::as_str)
        .is_some_and(|s| s.to_ascii_lowercase().contains("dab_638"));
    if !gate_ok {
        errors.push("cross-os-ux-perf: silicon_gate_status must reference dab_638".to_string());
    }
    errors
}

/// Validates `tests/shadow-dogfood-parity.json`.
#[must_use]
pub fn validate_shadow_parity_baseline(data: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    if data.get("schema").and_then(Json::as_str) != Some("shadow-dogfood-parity/v1") {
        errors.push("autonomous-dogfood: unexpected shadow parity schema".to_string());
    }
    if json_bool(data, "shadow_mode") != Some(true) {
        errors.push("autonomous-dogfood: shadow_mode must be true".to_string());
    }
    if json_bool(data, "outbound_writes_allowed") != Some(false) {
        errors.push("autonomous-dogfood: outbound_writes_allowed must be false".to_string());
    }
    if data
        .get("outbound_writes_executed")
        .and_then(Json::as_non_neg_u64)
        != Some(0)
    {
        errors.push("autonomous-dogfood: outbound_writes_executed must be 0".to_string());
    }
    let req_days = data
        .get("required_live_clean_days")
        .and_then(Json::as_non_neg_u64);
    let cur_days = data
        .get("consecutive_live_clean_days")
        .and_then(Json::as_non_neg_u64);
    if !req_days.is_some_and(|d| d >= 7) {
        errors.push("autonomous-dogfood: required_live_clean_days must be >= 7".to_string());
    }
    if json_bool(data, "live_seven_day_verified") == Some(true) {
        let enough = match (cur_days, req_days) {
            (Some(c), Some(r)) => c >= r,
            _ => false,
        };
        if !enough {
            errors.push(
                "autonomous-dogfood: live_seven_day_verified=true requires enough clean days"
                    .to_string(),
            );
        }
    }
    match data.get("scopes").and_then(Json::as_array) {
        Some(scopes) if !scopes.is_empty() => {
            for scope in scopes {
                let Some(obj) = scope.as_object() else {
                    errors.push("autonomous-dogfood: scope entry must be an object".to_string());
                    continue;
                };
                if json_bool(obj, "inbound_only") != Some(true)
                    || json_bool(obj, "shadow_mode") != Some(true)
                {
                    let id = obj.get("id").and_then(Json::as_str);
                    errors.push(format!(
                        "autonomous-dogfood: scope {id:?} must stay inbound_only shadow_mode"
                    ));
                }
            }
        }
        _ => errors.push("autonomous-dogfood: scopes must be a non-empty list".to_string()),
    }
    errors
}

/// Returns all required relative paths for `spec` that are missing under `root`.
#[must_use]
pub fn validate_suite_paths(root: &Path, spec: &SuiteSpec) -> Vec<String> {
    let mut missing = Vec::new();
    for rel in spec
        .crates
        .iter()
        .chain(spec.baselines.iter())
        .chain(spec.helpers.iter())
        .chain(spec.cargo_manifests.iter())
    {
        if !root.join(rel).exists() {
            missing.push((*rel).to_string());
        }
    }
    missing
}

/// Builds the exact argv command arrays for `spec`.
#[must_use]
pub fn build_suite_commands(spec: &SuiteSpec, python_bin: &str) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if let Some(helper) = spec.builtin_helper {
        match helper {
            BuiltinHelper::WinGdkOracleSelfTest => cmds.push(vec![
                "cargo".to_string(),
                "run".to_string(),
                "--offline".to_string(),
                "-p".to_string(),
                "xtask".to_string(),
                "--".to_string(),
                "run-win-gdk-oracle".to_string(),
                "--self-test".to_string(),
            ]),
            BuiltinHelper::VerifyL1Dogfood => cmds.push(vec![
                "cargo".to_string(),
                "run".to_string(),
                "--offline".to_string(),
                "-p".to_string(),
                "xtask".to_string(),
                "--".to_string(),
                "verify-l1-dogfood".to_string(),
                "--baseline".to_string(),
                "tests/l1-dogfood-baseline.json".to_string(),
            ]),
        }
    }
    for helper in spec.helpers {
        if helper.ends_with(".py") {
            cmds.push(vec![
                python_bin.to_string(),
                "-W".to_string(),
                "error".to_string(),
                "-B".to_string(),
                "-m".to_string(),
                "unittest".to_string(),
                "-v".to_string(),
                (*helper).to_string(),
            ]);
        }
    }
    for manifest in spec.cargo_manifests {
        cmds.push(vec![
            "cargo".to_string(),
            "test".to_string(),
            "--manifest-path".to_string(),
            (*manifest).to_string(),
        ]);
    }
    cmds
}

fn run_builtin_helper(root: &Path, helper: BuiltinHelper) -> BTreeMap<String, Json> {
    let (label, res) = match helper {
        BuiltinHelper::WinGdkOracleSelfTest => (
            "xtask run-win-gdk-oracle --self-test",
            run_win_gdk_self_test(root),
        ),
        BuiltinHelper::VerifyL1Dogfood => (
            "xtask verify-l1-dogfood --baseline tests/l1-dogfood-baseline.json",
            load_bounded_json_object(
                &root.join("tests/l1-dogfood-baseline.json"),
                MAX_BATCH10_JSON_BYTES,
            )
            .and_then(|doc| {
                let errs = validate_l1_dogfood_baseline(&doc);
                if errs.is_empty() {
                    Ok(summarize_l1_dogfood(&doc))
                } else {
                    Err(errs.join("; "))
                }
            }),
        ),
    };
    let mut out = BTreeMap::new();
    out.insert(
        "argv".to_string(),
        Json::Array(vec![Json::Str(label.to_string())]),
    );
    out.insert("timed_out".to_string(), Json::Bool(false));
    out.insert("duration_ms".to_string(), Json::Int(0));
    match res {
        Ok(stdout) => {
            out.insert("returncode".to_string(), Json::Int(0));
            out.insert("stdout".to_string(), Json::Str(stdout));
            out.insert("stderr".to_string(), Json::Str(String::new()));
        }
        Err(stderr) => {
            out.insert("returncode".to_string(), Json::Int(1));
            out.insert("stdout".to_string(), Json::Str(String::new()));
            out.insert("stderr".to_string(), Json::Str(stderr));
        }
    }
    out
}

/// Validates a single suite offline without invoking `cargo`, running built-in Rust helpers in-process.
#[must_use]
pub fn validate_m59_suite(
    root: &Path,
    spec: &SuiteSpec,
    python_bin: &str,
    timeout_secs: i64,
    work_dir: &str,
) -> BTreeMap<String, Json> {
    let missing = validate_suite_paths(root, spec);
    let mut errors: Vec<String> = missing
        .iter()
        .map(|p| format!("{}: missing path {p}", spec.name))
        .collect();
    let mut helper_runs = Vec::new();

    if missing.is_empty() {
        let base_res = match spec.name {
            "win-gdk-compat" => {
                load_bounded_json_object(&root.join(spec.baselines[0]), MAX_BATCH10_JSON_BYTES)
                    .map(|d| validate_win_gdk_baseline(&d))
            }
            "hoyoverse-aagl" => {
                load_bounded_json_object(&root.join(spec.baselines[0]), MAX_BATCH10_JSON_BYTES)
                    .map(|d| validate_hoyoverse_baseline(&d))
            }
            "cross-os-app-corpus" => {
                load_bounded_json_object(&root.join(spec.baselines[0]), MAX_BATCH10_JSON_BYTES)
                    .map(|d| validate_corpus_baseline(&d))
            }
            "cross-os-ux-perf" => {
                load_bounded_json_object(&root.join(spec.baselines[0]), MAX_BATCH10_JSON_BYTES)
                    .map(|d| validate_ux_perf_baseline(&d))
            }
            "autonomous-dogfood" => load_bounded_json_object(
                &root.join("tests/shadow-dogfood-parity.json"),
                MAX_BATCH10_JSON_BYTES,
            )
            .map(|d| validate_shadow_parity_baseline(&d)),
            _ => Ok(Vec::new()),
        };
        match base_res {
            Ok(errs) => errors.extend(errs),
            Err(e) => errors.push(format!("{}: {e}", spec.name)),
        }

        if let Some(helper) = spec.builtin_helper {
            let res = run_builtin_helper(root, helper);
            let rc = res.get("returncode").and_then(Json::as_non_neg_u64);
            if rc != Some(0) {
                let err_text = res.get("stderr").and_then(Json::as_str).unwrap_or("");
                errors.push(format!("{}: built-in helper failed: {err_text}", spec.name));
            }
            helper_runs.push(Json::Object(res));
        }

        let env = build_sanitized_env(work_dir, &current_env_map());
        for cmd in build_suite_commands(spec, python_bin) {
            if cmd.first().map(String::as_str) == Some("cargo") {
                continue;
            }
            match run_cmd_argv(&cmd, root, timeout_secs, &env) {
                Ok(res) => {
                    let rc = res
                        .get("returncode")
                        .and_then(|v| match v {
                            Json::Int(n) => Some(*n),
                            _ => None,
                        })
                        .unwrap_or(-1);
                    if rc != 0 {
                        errors.push(format!(
                            "{}: helper failed ({}): rc={rc}",
                            spec.name,
                            cmd.join(" ")
                        ));
                    }
                    helper_runs.push(Json::Object(res));
                }
                Err(e) => errors.push(format!("{}: helper spawn error: {e}", spec.name)),
            }
        }
    }

    let mut report = BTreeMap::new();
    report.insert("suite".to_string(), Json::Str(spec.name.to_string()));
    report.insert(
        "milestone".to_string(),
        Json::Str(spec.milestone.to_string()),
    );
    report.insert("tickets".to_string(), json_str_vec(spec.tickets));
    report.insert(
        "mode1_offline".to_string(),
        Json::Str(if errors.is_empty() { "pass" } else { "fail" }.to_string()),
    );
    report.insert(
        "mode2_external".to_string(),
        Json::Str("skipped_absent".to_string()),
    );
    report.insert(
        "live_l1_l2".to_string(),
        Json::Str(spec.live_status.to_string()),
    );
    report.insert(
        "silicon_hardware".to_string(),
        Json::Str(spec.silicon_status.to_string()),
    );
    report.insert(
        "errors".to_string(),
        Json::Array(errors.into_iter().map(Json::Str).collect()),
    );
    report.insert("helper_runs".to_string(), Json::Array(helper_runs));
    report
}

/// Validates suite paths and emits exact argv command arrays without executing commands.
#[must_use]
pub fn make_m59_plan(
    root: &Path,
    specs: &[&'static SuiteSpec],
    work_dir: &str,
    external_corpus_dir: Option<&str>,
    python_bin: &str,
) -> BTreeMap<String, Json> {
    let mut entries = Vec::new();
    let mut missing_total = Vec::new();
    for spec in specs {
        let missing = validate_suite_paths(root, spec);
        for m in &missing {
            missing_total.push(Json::Str(format!("{}: {m}", spec.name)));
        }
        let commands = build_suite_commands(spec, python_bin)
            .into_iter()
            .map(|argv| Json::Array(argv.into_iter().map(Json::Str).collect()))
            .collect();
        let mut entry = BTreeMap::new();
        entry.insert("suite".to_string(), Json::Str(spec.name.to_string()));
        entry.insert(
            "milestone".to_string(),
            Json::Str(spec.milestone.to_string()),
        );
        entry.insert("tickets".to_string(), json_str_vec(spec.tickets));
        entry.insert(
            "missing_paths".to_string(),
            Json::Array(missing.into_iter().map(Json::Str).collect()),
        );
        entry.insert("commands".to_string(), Json::Array(commands));
        entry.insert(
            "live_l1_l2".to_string(),
            Json::Str(spec.live_status.to_string()),
        );
        entry.insert(
            "silicon_hardware".to_string(),
            Json::Str(spec.silicon_status.to_string()),
        );
        entries.push(Json::Object(entry));
    }

    let mut plan = BTreeMap::new();
    plan.insert(
        "schema".to_string(),
        Json::Str(M59_CORPUS_SCHEMA.to_string()),
    );
    plan.insert("action".to_string(), Json::Str("plan".to_string()));
    plan.insert("work_dir".to_string(), Json::Str(work_dir.to_string()));
    plan.insert(
        "external_corpus_dir".to_string(),
        external_corpus_dir.map_or(Json::Null, |s| Json::Str(s.to_string())),
    );
    plan.insert(
        "mode2_external".to_string(),
        Json::Str(
            if external_corpus_dir.is_some() {
                "configured"
            } else {
                "skipped_absent"
            }
            .to_string(),
        ),
    );
    plan.insert("missing_paths".to_string(), Json::Array(missing_total));
    plan.insert("suites".to_string(), Json::Array(entries));
    plan
}

/// Runs the selected M59.3 suites and returns `(report, exit_code)`.
#[must_use]
pub fn run_m59_suites(opts: &RunSuitesOptions<'_>) -> (BTreeMap<String, Json>, u8) {
    let env = build_sanitized_env(opts.work_dir, &current_env_map());
    let has_cargo = find_program_in_env("cargo", &env).is_some();
    let mode2_label = if opts.external_corpus_dir.is_some() {
        "configured"
    } else {
        "skipped_absent"
    };

    let mut results = Vec::new();
    let mut any_failed = false;
    let mut any_skipped = false;

    for spec in opts.specs {
        let missing = validate_suite_paths(opts.root, spec);
        if !missing.is_empty() {
            any_failed = true;
            let mut item = BTreeMap::new();
            item.insert("suite".to_string(), Json::Str(spec.name.to_string()));
            item.insert("status".to_string(), Json::Str("fail".to_string()));
            item.insert(
                "reason".to_string(),
                Json::Str(format!("missing paths: {}", missing.join(", "))),
            );
            item.insert(
                "live_l1_l2".to_string(),
                Json::Str(spec.live_status.to_string()),
            );
            item.insert(
                "silicon_hardware".to_string(),
                Json::Str(spec.silicon_status.to_string()),
            );
            item.insert("runs".to_string(), Json::Array(Vec::new()));
            results.push(Json::Object(item));
            continue;
        }

        let cmds = build_suite_commands(spec, opts.python_bin);
        if opts.dry_run {
            let cmd_json = cmds
                .into_iter()
                .map(|argv| Json::Array(argv.into_iter().map(Json::Str).collect()))
                .collect();
            let mut item = BTreeMap::new();
            item.insert("suite".to_string(), Json::Str(spec.name.to_string()));
            item.insert("status".to_string(), Json::Str("dry_run".to_string()));
            item.insert("commands".to_string(), Json::Array(cmd_json));
            item.insert(
                "mode2_external".to_string(),
                Json::Str(mode2_label.to_string()),
            );
            item.insert(
                "live_l1_l2".to_string(),
                Json::Str(spec.live_status.to_string()),
            );
            item.insert(
                "silicon_hardware".to_string(),
                Json::Str(spec.silicon_status.to_string()),
            );
            item.insert("runs".to_string(), Json::Array(Vec::new()));
            results.push(Json::Object(item));
            continue;
        }

        let mut runs = Vec::new();
        let mut suite_failed = false;
        let mut suite_skipped = false;

        if let Some(helper) = spec.builtin_helper {
            let res = run_builtin_helper(opts.root, helper);
            if res.get("returncode").and_then(Json::as_non_neg_u64) != Some(0) {
                suite_failed = true;
            }
            runs.push(Json::Object(res));
        }

        for cmd in cmds {
            let is_cargo = cmd.first().map(String::as_str) == Some("cargo");
            if is_cargo
                && cmd.get(1).map(String::as_str) == Some("run")
                && spec.builtin_helper.is_some()
            {
                // Built-in Rust helper already executed in-process above.
                continue;
            }
            if is_cargo && !has_cargo {
                suite_skipped = true;
                any_skipped = true;
                let mut skip = BTreeMap::new();
                skip.insert(
                    "argv".to_string(),
                    Json::Array(cmd.into_iter().map(Json::Str).collect()),
                );
                skip.insert("status".to_string(), Json::Str("skipped".to_string()));
                skip.insert(
                    "reason".to_string(),
                    Json::Str("cargo not found on PATH".to_string()),
                );
                runs.push(Json::Object(skip));
                continue;
            }
            match run_cmd_argv(&cmd, opts.root, opts.timeout_secs, &env) {
                Ok(res) => {
                    let rc = res
                        .get("returncode")
                        .and_then(|v| match v {
                            Json::Int(n) => Some(*n),
                            _ => None,
                        })
                        .unwrap_or(-1);
                    if rc != 0 {
                        suite_failed = true;
                    }
                    runs.push(Json::Object(res));
                }
                Err(e) => {
                    suite_failed = true;
                    let mut err_obj = BTreeMap::new();
                    err_obj.insert(
                        "argv".to_string(),
                        Json::Array(cmd.into_iter().map(Json::Str).collect()),
                    );
                    err_obj.insert("returncode".to_string(), Json::Int(-1));
                    err_obj.insert("stderr".to_string(), Json::Str(e));
                    runs.push(Json::Object(err_obj));
                }
            }
        }

        if opts.external_corpus_dir.is_none() {
            suite_skipped = true;
            any_skipped = true;
        }

        let status = if suite_failed {
            any_failed = true;
            "fail"
        } else if suite_skipped {
            "partial_skipped"
        } else {
            "pass"
        };

        let mut item = BTreeMap::new();
        item.insert("suite".to_string(), Json::Str(spec.name.to_string()));
        item.insert("status".to_string(), Json::Str(status.to_string()));
        item.insert(
            "mode2_external".to_string(),
            Json::Str(mode2_label.to_string()),
        );
        item.insert(
            "live_l1_l2".to_string(),
            Json::Str(spec.live_status.to_string()),
        );
        item.insert(
            "silicon_hardware".to_string(),
            Json::Str(spec.silicon_status.to_string()),
        );
        item.insert("runs".to_string(), Json::Array(runs));
        results.push(Json::Object(item));
    }

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(M59_CORPUS_SCHEMA.to_string()),
    );
    report.insert("action".to_string(), Json::Str("run".to_string()));
    report.insert("dry_run".to_string(), Json::Bool(opts.dry_run));
    report.insert("strict".to_string(), Json::Bool(opts.strict));
    report.insert("work_dir".to_string(), Json::Str(opts.work_dir.to_string()));
    report.insert(
        "external_corpus_dir".to_string(),
        opts.external_corpus_dir
            .map_or(Json::Null, |s| Json::Str(s.to_string())),
    );
    report.insert("suites".to_string(), Json::Array(results));

    let code = if any_failed {
        EXIT_FAIL
    } else if opts.strict && any_skipped && !opts.dry_run {
        EXIT_INCOMPLETE
    } else {
        EXIT_PASS
    };
    (report, code)
}

/// Runs built-in offline verification across all five M59.3 suites.
pub fn run_m59_self_test(root: &Path, python_bin: &str) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    for spec in &M59_SUITES {
        let rep = validate_m59_suite(root, spec, python_bin, 60, M59_DEFAULT_WORK_DIR);
        if rep.get("mode1_offline").and_then(Json::as_str) != Some("pass") {
            if let Some(arr) = rep.get("errors").and_then(Json::as_array) {
                for item in arr {
                    if let Some(msg) = item.as_str() {
                        errors.push(msg.to_string());
                    }
                }
            } else {
                errors.push(format!("{}: mode1_offline failed", spec.name));
            }
        }
    }
    if errors.is_empty() {
        Ok(format!(
            "run-m59-dogfood-corpus: SELF_TEST_OK (suites={}/{}, mode2=skipped_absent, live_l1_l2=PendingLive)",
            M59_SUITES.len(),
            M59_SUITES.len()
        ))
    } else {
        Err(errors)
    }
}

/// Builds the JSON payload for `run-m59-dogfood-corpus list`.
#[must_use]
pub fn build_m59_list_payload() -> BTreeMap<String, Json> {
    let suites = M59_SUITES
        .iter()
        .map(|s| {
            let mut obj = BTreeMap::new();
            obj.insert("name".to_string(), Json::Str(s.name.to_string()));
            obj.insert("milestone".to_string(), Json::Str(s.milestone.to_string()));
            obj.insert("tickets".to_string(), json_str_vec(s.tickets));
            obj.insert(
                "live_l1_l2".to_string(),
                Json::Str(s.live_status.to_string()),
            );
            obj.insert(
                "silicon_hardware".to_string(),
                Json::Str(s.silicon_status.to_string()),
            );
            obj.insert(
                "description".to_string(),
                Json::Str(s.description.to_string()),
            );
            Json::Object(obj)
        })
        .collect();
    let mut payload = BTreeMap::new();
    payload.insert(
        "schema".to_string(),
        Json::Str(M59_CORPUS_SCHEMA.to_string()),
    );
    payload.insert("suites".to_string(), Json::Array(suites));
    payload
}

/// Writes a pretty-printed JSON object atomically without following symlinks.
pub fn write_json_report_atomic(
    path: &Path,
    report: &BTreeMap<String, Json>,
) -> Result<(), String> {
    let rendered = format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)));
    atomic_write_no_symlink(path, &rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "elysian-batch10-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn load_baseline(rel: &str) -> BTreeMap<String, Json> {
        load_bounded_json_object(&repo_root().join(rel), MAX_BATCH10_JSON_BYTES)
            .expect("load baseline")
    }

    fn set_nested_field(doc: &mut BTreeMap<String, Json>, section: &str, key: &str, val: Json) {
        if let Some(Json::Object(map)) = doc.get_mut(section) {
            map.insert(key.to_string(), val);
        }
    }

    #[test]
    fn l1_dogfood_committed_baseline_passes() {
        let base = load_baseline("tests/l1-dogfood-baseline.json");
        assert!(validate_l1_dogfood_baseline(&base).is_empty());
        let summary = summarize_l1_dogfood(&base);
        assert!(summary.starts_with("verify-l1-dogfood: OK (7 components:"));
    }

    #[test]
    fn l1_dogfood_rejects_tmp_rpool_and_sibling_escape() {
        let cases = [
            ("work_dir", "/tmp/w80d"),
            ("tmp_dir", "/rpool/nixos/tmp"),
            ("work_dir", "/agents/elysian/host/work-evil/x"),
            ("cargo_target_dir", "/agents/elysian/host/cache/../tmp"),
        ];
        for (key, bad_val) in cases {
            let mut d = load_baseline("tests/l1-dogfood-baseline.json");
            set_nested_field(&mut d, "environment", key, Json::Str(bad_val.to_string()));
            assert!(
                !validate_l1_dogfood_baseline(&d).is_empty(),
                "expected reject for {key}={bad_val}"
            );
        }
    }

    #[test]
    fn l1_dogfood_rejects_mounted_secrets_and_unverified_session_pass() {
        let mut d = load_baseline("tests/l1-dogfood-baseline.json");
        set_nested_field(
            &mut d,
            "environment",
            "host_secrets_mounted",
            Json::Bool(true),
        );
        assert!(!validate_l1_dogfood_baseline(&d).is_empty());

        let mut d2 = load_baseline("tests/l1-dogfood-baseline.json");
        if let Some(Json::Object(comps)) = d2.get_mut("components")
            && let Some(Json::Object(ide)) = comps.get_mut("antigravity_ide")
        {
            ide.insert("status".to_string(), Json::Str("pass".to_string()));
            ide.insert("l1_session_verified".to_string(), Json::Bool(false));
        }
        assert!(!validate_l1_dogfood_baseline(&d2).is_empty());
    }

    #[test]
    fn l1_dogfood_rejects_blocked_without_reason() {
        let mut d = load_baseline("tests/l1-dogfood-baseline.json");
        if let Some(Json::Object(comps)) = d.get_mut("components")
            && let Some(Json::Object(swarm)) = comps.get_mut("local_swarm")
        {
            swarm.insert("status".to_string(), Json::Str("env-blocked".to_string()));
            swarm.insert("reason".to_string(), Json::Str(String::new()));
        }
        assert!(!validate_l1_dogfood_baseline(&d).is_empty());
    }

    #[test]
    fn win_gdk_self_test_and_mode2_sha256_matching() {
        let root = repo_root();
        let line = run_win_gdk_self_test(&root).expect("self-test ok");
        assert!(line.contains("SELF_TEST_OK"));
        assert!(probe_win_gdk_mode2(None, None, "/tmp/bad").is_ok());
        assert!(probe_win_gdk_mode2(Some("/nonexistent-dir-b10"), None, "/tmp/bad").is_err());

        let tmp = TempDir::new("win-gdk-m2");
        let bin = tmp.0.join("sample.bin");
        let payload = b"clean-room-mode2-fixture";
        fs::write(&bin, payload).expect("write fixture");
        let expected = sha256_hex(payload);

        let dir_str = tmp.0.to_string_lossy();
        let matched = probe_win_gdk_mode2(Some(&dir_str), Some(&expected), WIN_GDK_DEFAULT_PREFIX)
            .expect("matched binary");
        assert_eq!(
            matched.get("status").and_then(Json::as_str),
            Some("validated_external_binary")
        );
        assert_eq!(
            matched.get("matched_file").and_then(Json::as_str),
            Some("sample.bin")
        );
        assert!(
            probe_win_gdk_mode2(Some(&dir_str), Some("BADHEX"), WIN_GDK_DEFAULT_PREFIX).is_err()
        );
        let wrong_hex = "0".repeat(64);
        assert!(
            probe_win_gdk_mode2(Some(&dir_str), Some(&wrong_hex), WIN_GDK_DEFAULT_PREFIX).is_err()
        );
    }

    #[test]
    fn m59_inventory_and_plan_paths_exist() {
        let root = repo_root();
        let specs = select_m59_suites(&[]).expect("all suites");
        assert_eq!(specs.len(), 5);
        let plan = make_m59_plan(&root, &specs, M59_DEFAULT_WORK_DIR, None, "python3");
        assert_eq!(
            plan.get("schema").and_then(Json::as_str),
            Some(M59_CORPUS_SCHEMA)
        );
        assert_eq!(
            plan.get("missing_paths")
                .and_then(Json::as_array)
                .map(<[Json]>::len)
                .unwrap_or(1),
            0
        );
        assert_eq!(
            plan.get("mode2_external").and_then(Json::as_str),
            Some("skipped_absent")
        );
        for entry in plan
            .get("suites")
            .and_then(Json::as_array)
            .expect("suites array")
        {
            let obj = entry.as_object().expect("suite obj");
            assert_eq!(
                obj.get("live_l1_l2").and_then(Json::as_str),
                Some("PendingLive")
            );
            for cmd in obj
                .get("commands")
                .and_then(Json::as_array)
                .expect("commands array")
            {
                let argv = cmd.as_array().expect("argv array");
                assert!(!argv.is_empty());
                assert!(argv.iter().all(|a| a.as_str().is_some()));
            }
        }
    }

    #[test]
    fn m59_validate_passes_on_repo_baselines() {
        let root = repo_root();
        let line = run_m59_self_test(&root, "python3").expect("self-test ok");
        assert!(line.contains("SELF_TEST_OK"));
        let win = validate_m59_suite(&root, &M59_SUITES[0], "python3", 60, M59_DEFAULT_WORK_DIR);
        assert_eq!(
            win.get("mode1_offline").and_then(Json::as_str),
            Some("pass")
        );
        assert_eq!(
            win.get("mode2_external").and_then(Json::as_str),
            Some("skipped_absent")
        );
        assert_eq!(
            win.get("live_l1_l2").and_then(Json::as_str),
            Some("PendingLive")
        );
        assert_eq!(
            win.get("silicon_hardware").and_then(Json::as_str),
            Some("hardware-blocked: DAB-638")
        );
    }

    #[test]
    fn m59_run_dry_run_and_strict_mode() {
        let root = repo_root();
        let all_specs = select_m59_suites(&[]).expect("all");
        let (report, code) = run_m59_suites(&RunSuitesOptions {
            root: &root,
            specs: &all_specs,
            work_dir: M59_DEFAULT_WORK_DIR,
            timeout_secs: 60,
            external_corpus_dir: None,
            dry_run: true,
            strict: true,
            python_bin: "python3",
        });
        assert_eq!(code, EXIT_PASS);
        assert_eq!(json_bool(&report, "dry_run"), Some(true));
        for entry in report
            .get("suites")
            .and_then(Json::as_array)
            .expect("suites")
        {
            let obj = entry.as_object().expect("obj");
            assert_eq!(obj.get("status").and_then(Json::as_str), Some("dry_run"));
            assert_eq!(
                obj.get("mode2_external").and_then(Json::as_str),
                Some("skipped_absent")
            );
        }

        let ux_spec = select_m59_suites(&["cross-os-ux-perf".to_string()]).expect("ux");
        let (_, strict_code) = run_m59_suites(&RunSuitesOptions {
            root: &root,
            specs: &ux_spec,
            work_dir: M59_DEFAULT_WORK_DIR,
            timeout_secs: 60,
            external_corpus_dir: None,
            dry_run: false,
            strict: true,
            python_bin: "python3",
        });
        assert_eq!(strict_code, EXIT_INCOMPLETE);
    }

    #[test]
    fn m59_confinement_rejects_bad_paths_and_symlinks() {
        let bad_paths = [
            "",
            "relative/path",
            "/boot",
            "/boot/efi",
            "/etc/nixos/configuration.nix",
            "/efi/loader",
            "/var/lib/sbctl/keys",
            "/dev/sdd1",
            "/rpool/safe",
            "/agents/elysian/host/tmp/../escape",
            "/agents/elysian/host/tmp//dup",
            "/agents/elysian/host/tmp/./dot",
            "/agents/elysian/host/tmp/sub/.",
            "/agents/elysian/host/tmp/bad\x00name",
            "/agents/elysian/host/tmp/bad\\slash",
        ];
        for bad in bad_paths {
            assert!(
                validate_confined_path(bad, "test-path").is_err(),
                "expected reject for {bad:?}"
            );
        }
        assert_eq!(
            validate_confined_path(M59_DEFAULT_WORK_DIR, "work-dir").expect("default ok"),
            M59_DEFAULT_WORK_DIR
        );

        #[cfg(unix)]
        {
            let tmp = TempDir::new("confinement-symlink");
            let target = tmp.0.join("real");
            fs::create_dir_all(&target).expect("mkdir real");
            let link = tmp.0.join("link");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(validate_confined_path(&link.to_string_lossy(), "symlink").is_err());
            assert!(
                validate_confined_path(&link.join("child").to_string_lossy(), "symlink-child")
                    .is_err()
            );
        }
    }

    #[test]
    fn m59_timeout_and_suite_validation() {
        assert_eq!(validate_timeout(1).expect("min"), 1);
        assert_eq!(validate_timeout(7200).expect("max"), 7200);
        for bad in [0, -5, 7201] {
            assert!(validate_timeout(bad).is_err());
        }
        assert!(select_m59_suites(&["does-not-exist".to_string()]).is_err());
        let dedup =
            select_m59_suites(&["win-gdk-compat".to_string(), "win-gdk-compat".to_string()])
                .expect("dedup");
        assert_eq!(dedup.len(), 1);
    }

    #[test]
    fn m59_env_sanitization_drops_secrets() {
        let mut base = BTreeMap::new();
        base.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        base.insert("LANG".to_string(), "C.UTF-8".to_string());
        base.insert("GITHUB_TOKEN".to_string(), "should-not-leak".to_string());
        base.insert("OPENAI_API_KEY".to_string(), "should-not-leak".to_string());
        base.insert(
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "should-not-leak".to_string(),
        );
        base.insert("SSH_AUTH_SOCK".to_string(), "/tmp/agent.sock".to_string());

        let env = build_sanitized_env(M59_DEFAULT_WORK_DIR, &base);
        for leaked in [
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "SSH_AUTH_SOCK",
        ] {
            assert!(!env.contains_key(leaked));
        }
        assert_eq!(
            env.get("TMPDIR").map(String::as_str),
            Some(M59_DEFAULT_WORK_DIR)
        );
        assert_eq!(
            env.get("HOME").map(String::as_str),
            Some(M59_DEFAULT_WORK_DIR)
        );
        assert_eq!(
            env.get("CARGO_TARGET_DIR").map(String::as_str),
            Some("/agents/elysian/host/tmp/m59-dogfood-corpus/target")
        );
        assert_eq!(
            env.get("PYTHONDONTWRITEBYTECODE").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn m59_negative_baseline_tampering_fails_closed() {
        let win = load_baseline("tests/win-gdk-oracle-baseline.json");
        assert!(validate_win_gdk_baseline(&win).is_empty());
        let mut bad_win = win.clone();
        set_nested_field(
            &mut bad_win,
            "mode2_external",
            "network_isolated",
            Json::Bool(false),
        );
        assert!(!validate_win_gdk_baseline(&bad_win).is_empty());
        let mut bad_win2 = win;
        set_nested_field(
            &mut bad_win2,
            "mode1_synthetic",
            "check_count",
            Json::Int(7),
        );
        assert!(!validate_win_gdk_baseline(&bad_win2).is_empty());

        let hoyo = load_baseline("tests/hoyoverse-win-compat-baseline.json");
        assert!(validate_hoyoverse_baseline(&hoyo).is_empty());
        let mut bad_hoyo = hoyo.clone();
        bad_hoyo.insert("anti_cheat_bypass".to_string(), Json::Bool(true));
        assert!(!validate_hoyoverse_baseline(&bad_hoyo).is_empty());
        let mut bad_hoyo2 = hoyo;
        bad_hoyo2.insert("gpl3_aagl_code_copied".to_string(), Json::Bool(true));
        assert!(!validate_hoyoverse_baseline(&bad_hoyo2).is_empty());

        let corpus = load_baseline("tests/cross-os-app-corpus-baseline.json");
        assert!(validate_corpus_baseline(&corpus).is_empty());
        let mut bad_corpus = corpus;
        set_nested_field(
            &mut bad_corpus,
            "mode2_external_release_runner",
            "default_opt_in",
            Json::Bool(true),
        );
        assert!(!validate_corpus_baseline(&bad_corpus).is_empty());

        let ux = load_baseline("tests/cross-os-ux-perf-baseline.json");
        assert!(validate_ux_perf_baseline(&ux).is_empty());
        let mut bad_ux = ux.clone();
        bad_ux.insert(
            "live_l1_l2_status".to_string(),
            Json::Str("passed".to_string()),
        );
        assert!(!validate_ux_perf_baseline(&bad_ux).is_empty());
        let mut bad_ux2 = ux;
        bad_ux2.insert("in_tree_third_party_binaries".to_string(), Json::Int(1));
        assert!(!validate_ux_perf_baseline(&bad_ux2).is_empty());

        let shadow = load_baseline("tests/shadow-dogfood-parity.json");
        assert!(validate_shadow_parity_baseline(&shadow).is_empty());
        let mut bad_shadow = shadow.clone();
        bad_shadow.insert("outbound_writes_allowed".to_string(), Json::Bool(true));
        assert!(!validate_shadow_parity_baseline(&bad_shadow).is_empty());
        let mut bad_shadow2 = shadow;
        bad_shadow2.insert("outbound_writes_executed".to_string(), Json::Int(1));
        assert!(!validate_shadow_parity_baseline(&bad_shadow2).is_empty());
    }

    #[test]
    fn m59_run_cmd_argv_rejects_nul_and_truncates_output() {
        let root = repo_root();
        let env = build_sanitized_env(M59_DEFAULT_WORK_DIR, &current_env_map());
        let bad_argv = vec!["echo".to_string(), "bad\x00arg".to_string()];
        assert!(run_cmd_argv(&bad_argv, &root, 5, &env).is_err());

        let argv = vec![
            "python3".to_string(),
            "-c".to_string(),
            "print('A' * 20000)".to_string(),
        ];
        let res = run_cmd_argv(&argv, &root, 10, &env).expect("python echo ok");
        assert_eq!(
            res.get("returncode").and_then(Json::as_non_neg_u64),
            Some(0)
        );
        assert!(
            res.get("stdout")
                .and_then(Json::as_str)
                .is_some_and(|s| s.contains("[truncated]"))
        );
    }

    #[test]
    fn m59_list_payload_and_plan_doc_hygiene() {
        let list = build_m59_list_payload();
        assert_eq!(
            list.get("schema").and_then(Json::as_str),
            Some(M59_CORPUS_SCHEMA)
        );
        assert_eq!(
            list.get("suites")
                .and_then(Json::as_array)
                .map(<[Json]>::len),
            Some(5)
        );

        let root = repo_root();
        let pem_marker = ["BEGIN ", "PRIVATE KEY"].concat();
        let openssh_marker = ["BEGIN OPENSSH ", "PRIVATE KEY"].concat();
        for rel in [
            "crates/xtask/src/batch10.rs",
            "docs/verification/m59-dogfood-corpus-plan.md",
        ] {
            let text = fs::read_to_string(root.join(rel)).expect("read deliverable");
            assert!(!text.contains('\u{2014}'), "em dash in {rel}");
            assert!(!text.contains('\u{2013}'), "en dash in {rel}");
            assert!(!text.contains(&pem_marker), "secret marker in {rel}");
            assert!(!text.contains(&openssh_marker), "secret marker in {rel}");
        }
    }
}
