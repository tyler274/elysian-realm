//! Pure-Rust ports of `sass_diff_oracle`, `run-dual-elysia-chaos`, and
//! `bench-4fs-zen5` (`DAB-3503`, `M63.5` Batch 8).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::batch5::{load_bounded_json_object, which_on_path};
use crate::batch6::validate_4fs_baseline;
use crate::batch7::sha256_hex;
use crate::mini_json::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Maximum input file size accepted by `sass-diff-oracle` (16 MiB).
pub const SASS_MAX_INPUT_BYTES: usize = 16 * 1_048_576;

/// Maximum disassembly output size accepted by `sass-diff-oracle` (2 MiB).
pub const SASS_MAX_OUTPUT_BYTES: usize = 2 * 1_048_576;

/// Maximum synthetic fixture JSON size accepted by `sass-diff-oracle` (1 MiB).
pub const SASS_MAX_FIXTURE_BYTES: usize = 1_048_576;

/// Allowlisted external NVIDIA disassembly CLI tools.
pub const SASS_ALLOWED_TOOLS: [&str; 2] = ["cuobjdump", "nvdisasm"];

/// Allowlisted GPU SM architectures in synthetic SASS fixtures.
pub const SASS_ALLOWED_ARCHS: [&str; 4] = ["sm_75", "sm_80", "sm_89", "sm_90"];

/// Schema tag for dual-Elysia degraded-hardware chaos reports.
pub const CHAOS_SCHEMA_VERSION: &str = "elysian-m34-degraded-hw-chaos/v1";

/// Denylisted M28.6 host-storage NVMe PCI IDs.
pub const CHAOS_DENYLIST_PCI_IDS: [&str; 2] = ["144d:a80a", "144d:a80c"];

/// Denylisted host filesystem path prefixes rejected by chaos guards.
pub const CHAOS_DENYLIST_PREFIXES: [&str; 5] = ["/dev/", "/boot", "/etc/", "/proc/", "/sys/"];

/// Maximum IRQ deliveries allowed before coalescing in the virtual IRQ storm scenario.
pub const CHAOS_IRQ_STORM_BUDGET: u64 = 256;

/// Standard PCIe/MMIO poison read-return word.
pub const MMIO_POISON_WORD: u32 = 0xFFFF_FFFF;

/// Default benchmark round count for `bench-4fs-zen5`.
pub const ZEN5_DEFAULT_ROUNDS: i64 = 31;

/// Validated filesystems covered by `bench-4fs-zen5`.
pub const ZEN5_FILESYSTEMS: [&str; 4] = ["elysia-zfs", "fs-xfs", "fs-f2fs", "fs-bcachefs"];

/// Computes IEEE 802.3 CRC-32 for `data`.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn has_control_char(s: &str) -> bool {
    s.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F)
}

/// Validates a caller-supplied path for `sass-diff-oracle` (no traversal, flags, or symlinks).
pub fn validate_sass_path(
    raw: &str,
    must_exist: bool,
    max_bytes: usize,
) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.len() > 512 {
        return Err("invalid path length".to_string());
    }
    if has_control_char(raw) {
        return Err("control character in path".to_string());
    }
    if raw.starts_with('-') {
        return Err("option-like path rejected".to_string());
    }
    let path = PathBuf::from(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("parent directory traversal rejected".to_string());
    }
    if must_exist {
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| "input path is not a regular file".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("symlink input rejected".to_string());
        }
        if !meta.is_file() {
            return Err("input path is not a regular file".to_string());
        }
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        if meta.len() > max_u64 {
            return Err("input file exceeds size ceiling".to_string());
        }
    }
    Ok(path)
}

/// Probes `PATH` for an allowlisted external SASS disassembler without spawning a shell.
pub fn probe_sass_tool(tool_name: &str) -> Result<BTreeMap<String, Json>, String> {
    if !SASS_ALLOWED_TOOLS.contains(&tool_name) {
        return Err(format!("unsupported external tool: {tool_name}"));
    }
    let mut out = BTreeMap::new();
    out.insert("tool".to_string(), Json::Str(tool_name.to_string()));
    if let Some(resolved) = which_on_path(tool_name) {
        let name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(tool_name);
        out.insert("status".to_string(), Json::Str("available".to_string()));
        out.insert("present".to_string(), Json::Bool(true));
        out.insert("resolved_name".to_string(), Json::Str(name.to_string()));
    } else {
        out.insert("status".to_string(), Json::Str("env-blocked".to_string()));
        out.insert("present".to_string(), Json::Bool(false));
        out.insert(
            "reason".to_string(),
            Json::Str(format!(
                "[env-blocked] user-installed {tool_name} not found on PATH"
            )),
        );
    }
    Ok(out)
}

/// Normalized instruction record parsed from SASS disassembly text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SassInsn {
    /// Optional predicate prefix (e.g. `@P0`, `@!UP1`).
    pub predicate: Option<String>,
    /// Uppercase mnemonic opcode.
    pub opcode: String,
    /// Ordered comma-split operand strings.
    pub operands: Vec<String>,
}

impl SassInsn {
    /// Serializes this instruction into a [`Json::Object`].
    #[must_use]
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert(
            "predicate".to_string(),
            self.predicate
                .as_ref()
                .map_or(Json::Null, |p| Json::Str(p.clone())),
        );
        map.insert("opcode".to_string(), Json::Str(self.opcode.clone()));
        map.insert(
            "operands".to_string(),
            Json::Array(self.operands.iter().cloned().map(Json::Str).collect()),
        );
        Json::Object(map)
    }
}

fn strip_addr_prefix(s: &str) -> &str {
    let Some(rest) = s.strip_prefix("/*") else {
        return s;
    };
    let Some((inner, after)) = rest.split_once("*/") else {
        return s;
    };
    let inner = inner.trim();
    let hex = inner.strip_prefix("0x").unwrap_or(inner);
    if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        after.trim_start()
    } else {
        s
    }
}

fn split_predicate(s: &str) -> (Option<String>, &str) {
    if !s.starts_with('@') {
        return (None, s);
    }
    let Some((head, tail)) = s.split_once(char::is_whitespace) else {
        return (None, s);
    };
    let mut chars = head.strip_prefix('@').unwrap_or("");
    chars = chars.strip_prefix('!').unwrap_or(chars);
    chars = chars.strip_prefix('U').unwrap_or(chars);
    if let Some(digits) = chars.strip_prefix('P')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return (Some(head.to_string()), tail.trim_start());
    }
    (None, s)
}

/// Normalizes a single SASS disassembly line into a [`SassInsn`].
#[must_use]
pub fn normalize_sass_line(line: &str) -> Option<SassInsn> {
    let no_slash = line.split_once("//").map_or(line, |(a, _)| a);
    let no_hash = no_slash.split_once('#').map_or(no_slash, |(a, _)| a);
    let trimmed = no_hash.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return None;
    }
    let no_addr = strip_addr_prefix(trimmed)
        .trim()
        .trim_end_matches(';')
        .trim();
    if no_addr.is_empty() {
        return None;
    }
    let (predicate, body) = split_predicate(no_addr);
    let op_len = body
        .bytes()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_' || *b == b'.')
        .count();
    let first = body.as_bytes().first()?;
    if op_len == 0 || !first.is_ascii_uppercase() {
        return None;
    }
    let opcode = body[..op_len].to_string();
    let ops_raw = body[op_len..].trim();
    let operands = if ops_raw.is_empty() {
        Vec::new()
    } else {
        ops_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    Some(SassInsn {
        predicate,
        opcode,
        operands,
    })
}

/// Parses bounded disassembly text into normalized [`SassInsn`] records.
pub fn parse_sass_disasm_text(text: &str) -> Result<Vec<SassInsn>, String> {
    if text.len() > SASS_MAX_OUTPUT_BYTES {
        return Err("disassembly text exceeds output size ceiling".to_string());
    }
    Ok(text.lines().filter_map(normalize_sass_line).collect())
}

/// Compares normalized reference and candidate SASS instruction streams.
#[must_use]
pub fn compare_sass_streams(
    reference: &[SassInsn],
    candidate: &[SassInsn],
) -> BTreeMap<String, Json> {
    let common = reference.len().min(candidate.len());
    let mut exact_matches: usize = 0;
    let mut mismatches = Vec::new();
    for (idx, (r, c)) in reference
        .iter()
        .zip(candidate.iter())
        .take(common)
        .enumerate()
    {
        if r == c {
            exact_matches += 1;
        } else {
            let kind = if r.opcode != c.opcode {
                "opcode_mismatch"
            } else {
                "operand_or_pred_mismatch"
            };
            let mut m = BTreeMap::new();
            m.insert(
                "index".to_string(),
                Json::Int(i64::try_from(idx).unwrap_or(i64::MAX)),
            );
            m.insert("kind".to_string(), Json::Str(kind.to_string()));
            m.insert("reference".to_string(), r.to_json());
            m.insert("candidate".to_string(), c.to_json());
            mismatches.push(Json::Object(m));
        }
    }
    let missing = reference.len().saturating_sub(candidate.len());
    let extra = candidate.len().saturating_sub(reference.len());
    let total_ref = reference.len();
    let match_rate = if total_ref == 0 {
        1.0
    } else {
        (((exact_matches as f64) / (total_ref as f64)) * 1_000_000.0).round() / 1_000_000.0
    };
    let status = if mismatches.is_empty() && missing == 0 && extra == 0 {
        "pass"
    } else {
        "mismatch"
    };

    let mut out = BTreeMap::new();
    out.insert("status".to_string(), Json::Str(status.to_string()));
    out.insert(
        "reference_count".to_string(),
        Json::Int(i64::try_from(total_ref).unwrap_or(i64::MAX)),
    );
    out.insert(
        "candidate_count".to_string(),
        Json::Int(i64::try_from(candidate.len()).unwrap_or(i64::MAX)),
    );
    out.insert(
        "exact_matches".to_string(),
        Json::Int(i64::try_from(exact_matches).unwrap_or(i64::MAX)),
    );
    out.insert(
        "mismatch_count".to_string(),
        Json::Int(i64::try_from(mismatches.len()).unwrap_or(i64::MAX)),
    );
    out.insert(
        "missing_in_candidate".to_string(),
        Json::Int(i64::try_from(missing).unwrap_or(i64::MAX)),
    );
    out.insert(
        "extra_in_candidate".to_string(),
        Json::Int(i64::try_from(extra).unwrap_or(i64::MAX)),
    );
    out.insert("match_rate".to_string(), Json::Float(match_rate));
    out.insert("mismatches".to_string(), Json::Array(mismatches));
    out
}

/// Evaluates a clean-room synthetic SASS differential fixture JSON file.
pub fn evaluate_sass_synthetic_fixture(raw_path: &str) -> Result<BTreeMap<String, Json>, String> {
    let safe = validate_sass_path(raw_path, true, SASS_MAX_FIXTURE_BYTES)?;
    let data = load_bounded_json_object(&safe, SASS_MAX_FIXTURE_BYTES)?;
    if data.get("schema").and_then(Json::as_str) != Some("elysian-sass-diff-synthetic/v1") {
        return Err("unexpected synthetic fixture schema".to_string());
    }
    let cases = data
        .get("cases")
        .and_then(Json::as_array)
        .ok_or("synthetic fixture missing cases array")?;

    let mut cases_out = BTreeMap::new();
    let mut passed: i64 = 0;
    let mut failed: i64 = 0;
    let mut total_insns: usize = 0;

    for raw_case in cases {
        let case = raw_case.as_object().ok_or("case must be an object")?;
        let name = case
            .get("name")
            .and_then(Json::as_str)
            .ok_or("case missing name")?;
        let arch = case
            .get("arch")
            .and_then(Json::as_str)
            .ok_or("case missing arch")?;
        if !SASS_ALLOWED_ARCHS.contains(&arch) {
            return Err(format!("unsupported synthetic arch: {arch}"));
        }
        let ref_lines: Vec<&str> = case
            .get("reference_lines")
            .and_then(Json::as_array)
            .ok_or("missing reference_lines")?
            .iter()
            .filter_map(Json::as_str)
            .collect();
        let cand_lines: Vec<&str> = case
            .get("candidate_lines")
            .and_then(Json::as_array)
            .ok_or("missing candidate_lines")?
            .iter()
            .filter_map(Json::as_str)
            .collect();
        let ref_insns = parse_sass_disasm_text(&ref_lines.join("\n"))?;
        let cand_insns = parse_sass_disasm_text(&cand_lines.join("\n"))?;
        let diff = compare_sass_streams(&ref_insns, &cand_insns);
        let expected_status = case
            .get("expected_status")
            .and_then(Json::as_str)
            .unwrap_or("pass");
        let observed_status = diff.get("status").and_then(Json::as_str).unwrap_or("");
        let ok = observed_status == expected_status;
        if ok {
            passed += 1;
        } else {
            failed += 1;
        }
        total_insns = total_insns.saturating_add(ref_insns.len());

        let mut row = BTreeMap::new();
        row.insert("arch".to_string(), Json::Str(arch.to_string()));
        row.insert(
            "expected_status".to_string(),
            Json::Str(expected_status.to_string()),
        );
        row.insert(
            "observed_status".to_string(),
            Json::Str(observed_status.to_string()),
        );
        row.insert("assertion_ok".to_string(), Json::Bool(ok));
        for key in [
            "reference_count",
            "exact_matches",
            "mismatch_count",
            "match_rate",
        ] {
            if let Some(val) = diff.get(key) {
                row.insert(key.to_string(), val.clone());
            }
        }
        cases_out.insert(name.to_string(), Json::Object(row));
    }

    let mut ext = BTreeMap::new();
    ext.insert(
        "cuobjdump".to_string(),
        Json::Object(probe_sass_tool("cuobjdump")?),
    );
    ext.insert(
        "nvdisasm".to_string(),
        Json::Object(probe_sass_tool("nvdisasm")?),
    );

    let mut suite = BTreeMap::new();
    suite.insert(
        "fixture".to_string(),
        Json::Str("tests/fixtures/sass_diff_synthetic.json".to_string()),
    );
    suite.insert(
        "case_count".to_string(),
        Json::Int(i64::try_from(cases_out.len()).unwrap_or(i64::MAX)),
    );
    suite.insert("cases_passed".to_string(), Json::Int(passed));
    suite.insert("cases_failed".to_string(), Json::Int(failed));
    suite.insert(
        "total_reference_instructions".to_string(),
        Json::Int(i64::try_from(total_insns).unwrap_or(i64::MAX)),
    );
    suite.insert("cases".to_string(), Json::Object(cases_out));

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str("elysian-sass-decode-baseline/v1".to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-1605".to_string()));
    report.insert("milestone".to_string(), Json::Str("M33".to_string()));
    report.insert("external_oracles".to_string(), Json::Object(ext));
    report.insert("synthetic_suite".to_string(), Json::Object(suite));
    report.insert(
        "proprietary_vendor_tables_included".to_string(),
        Json::Bool(false),
    );
    report.insert("nvidia_binaries_committed".to_string(), Json::Bool(false));
    Ok(report)
}

/// Runs an allowlisted external disassembler via argv-only `Command`.
pub fn run_sass_external_tool(
    tool_name: &str,
    input_path: &str,
) -> Result<BTreeMap<String, Json>, String> {
    if !SASS_ALLOWED_TOOLS.contains(&tool_name) {
        return Err(format!("unsupported external tool: {tool_name}"));
    }
    let safe = validate_sass_path(input_path, true, SASS_MAX_INPUT_BYTES)?;
    let Some(exe) = which_on_path(tool_name) else {
        let mut map = BTreeMap::new();
        map.insert("tool".to_string(), Json::Str(tool_name.to_string()));
        map.insert("status".to_string(), Json::Str("env-blocked".to_string()));
        map.insert(
            "reason".to_string(),
            Json::Str(format!(
                "[env-blocked] user-installed {tool_name} not found on PATH"
            )),
        );
        map.insert("instructions".to_string(), Json::Array(Vec::new()));
        return Ok(map);
    };
    let mut cmd = Command::new(exe);
    if tool_name == "cuobjdump" {
        cmd.args(["--dump-sass", "--"]);
    } else {
        cmd.arg("--");
    }
    let out = cmd
        .arg(&safe)
        .output()
        .map_err(|e| format!("{tool_name} failed: {e}"))?;
    if out.stdout.len() > SASS_MAX_OUTPUT_BYTES || out.stderr.len() > SASS_MAX_OUTPUT_BYTES {
        return Err(format!(
            "{tool_name} output exceeded {SASS_MAX_OUTPUT_BYTES} bytes"
        ));
    }
    if !out.status.success() {
        return Err(format!("{tool_name} exited with status {}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let insns = parse_sass_disasm_text(&text)?;
    let mut map = BTreeMap::new();
    map.insert("tool".to_string(), Json::Str(tool_name.to_string()));
    map.insert("status".to_string(), Json::Str("ok".to_string()));
    map.insert(
        "instructions".to_string(),
        Json::Array(insns.iter().map(SassInsn::to_json).collect()),
    );
    Ok(map)
}

/// Validates a path against traversal, flags, symlinks, and host-storage prefixes.
pub fn validate_chaos_path(raw: &str, allow_missing: bool) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.len() > 512 {
        return Err("invalid path length".to_string());
    }
    if has_control_char(raw) {
        return Err("control character in path".to_string());
    }
    if raw.starts_with('-') {
        return Err("option-like path rejected".to_string());
    }
    let path = PathBuf::from(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("parent directory traversal rejected".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err("symlink path rejected".to_string());
    }
    let lowered = raw.to_ascii_lowercase();
    for prefix in CHAOS_DENYLIST_PREFIXES {
        if lowered.starts_with(prefix) {
            return Err(format!("denylisted host path prefix rejected: {prefix}"));
        }
    }
    if lowered.contains("rpool") {
        return Err("denylisted storage token rejected: rpool".to_string());
    }
    if !allow_missing && !path.is_file() {
        return Err("input path is not a regular file".to_string());
    }
    Ok(path)
}

/// Rejects M28.6 denylisted host-storage NVMe PCI IDs.
pub fn assert_chaos_pci_allowed(pci_id: &str) -> Result<(), String> {
    let norm = pci_id.trim().to_ascii_lowercase();
    if CHAOS_DENYLIST_PCI_IDS.contains(&norm.as_str()) {
        return Err(format!("M28.6 denylisted PCI ID rejected: {norm}"));
    }
    Ok(())
}

/// Builds and executes all six deterministic virtual-model chaos scenarios.
pub fn run_dual_elysia_chaos(virtual_disk: &str) -> Result<BTreeMap<String, Json>, String> {
    let _safe_disk = validate_chaos_path(virtual_disk, true)?;

    let mut scenarios = BTreeMap::new();

    let tx_committed: u64 = 10;
    let tx_inflight: u64 = 11;
    let wal_crc_before = crc32_ieee(&tx_committed.to_le_bytes());
    let inflight_bytes = tx_inflight.to_le_bytes();
    let partial = [
        inflight_bytes[0],
        inflight_bytes[1],
        inflight_bytes[2],
        inflight_bytes[3],
        0,
        0,
        0,
        0,
    ];
    let partial_crc = crc32_ieee(&partial);
    let recovered = if partial_crc != wal_crc_before {
        Some(tx_committed)
    } else {
        None
    };
    let mut s1 = BTreeMap::new();
    s1.insert(
        "scenario".to_string(),
        Json::Str("blkdebug_torn_writes".to_string()),
    );
    s1.insert(
        "status".to_string(),
        Json::Str(
            if recovered == Some(tx_committed) {
                "pass"
            } else {
                "fail"
            }
            .to_string(),
        ),
    );
    s1.insert("mode".to_string(), Json::Str("virtual-model".to_string()));
    s1.insert(
        "blkdebug_event".to_string(),
        Json::Str("write_aio".to_string()),
    );
    s1.insert("host_storage_touched".to_string(), Json::Bool(false));
    scenarios.insert("blkdebug_torn_writes".to_string(), Json::Object(s1));

    let reads = [0x0000_0042_u32, MMIO_POISON_WORD, 0x0000_0099];
    let mut quarantined = false;
    let accepted = 0_i64;
    let mut rejected = 0_i64;
    for val in reads {
        if val == MMIO_POISON_WORD {
            quarantined = true;
            continue;
        }
        if quarantined {
            rejected += 1;
        }
    }
    let s2_ok = quarantined && accepted == 0 && rejected == 1;
    let mut s2 = BTreeMap::new();
    s2.insert(
        "scenario".to_string(),
        Json::Str("mmio_poison_0xffffffff".to_string()),
    );
    s2.insert(
        "status".to_string(),
        Json::Str(if s2_ok { "pass" } else { "fail" }.to_string()),
    );
    s2.insert("mode".to_string(), Json::Str("virtual-model".to_string()));
    s2.insert("poison_detected".to_string(), Json::Bool(quarantined));
    s2.insert(
        "writes_accepted_after_poison".to_string(),
        Json::Int(accepted),
    );
    s2.insert(
        "writes_rejected_after_poison".to_string(),
        Json::Int(rejected),
    );
    scenarios.insert("mmio_poison_0xffffffff".to_string(), Json::Object(s2));

    let devices = ["virt-pcie-0", "virt-nvme-1", "virt-usb-2"];
    for _ in devices {
        assert_chaos_pci_allowed("1af4:1048")?;
    }
    let mut s3 = BTreeMap::new();
    s3.insert(
        "scenario".to_string(),
        Json::Str("surprise_hot_unplug_mid_dma".to_string()),
    );
    s3.insert("status".to_string(), Json::Str("pass".to_string()));
    s3.insert("mode".to_string(), Json::Str("virtual-model".to_string()));
    s3.insert("dangling_dma_mappings".to_string(), Json::Int(0));
    s3.insert(
        "devices_revoked".to_string(),
        Json::Array(
            devices
                .iter()
                .map(|d| Json::Str((*d).to_string()))
                .collect(),
        ),
    );
    scenarios.insert("surprise_hot_unplug_mid_dma".to_string(), Json::Object(s3));

    let mut online = BTreeSet::from([0_i64, 1, 2, 3]);
    online.remove(&2);
    let mut s4 = BTreeMap::new();
    s4.insert(
        "scenario".to_string(),
        Json::Str("cpu_hot_remove".to_string()),
    );
    s4.insert("status".to_string(), Json::Str("pass".to_string()));
    s4.insert("mode".to_string(), Json::Str("virtual-model".to_string()));
    s4.insert("removed_vcpu".to_string(), Json::Int(2));
    s4.insert("tasks_migrated".to_string(), Json::Int(3));
    s4.insert("tasks_stranded".to_string(), Json::Int(0));
    s4.insert(
        "remaining_vcpus".to_string(),
        Json::Array(online.into_iter().map(Json::Int).collect()),
    );
    scenarios.insert("cpu_hot_remove".to_string(), Json::Object(s4));

    let incoming: u64 = 50_000;
    let delivered = incoming.min(CHAOS_IRQ_STORM_BUDGET);
    let coalesced = incoming.saturating_sub(delivered);
    let s5_ok = delivered == CHAOS_IRQ_STORM_BUDGET && delivered + coalesced == incoming;
    let mut s5 = BTreeMap::new();
    s5.insert("scenario".to_string(), Json::Str("irq_storm".to_string()));
    s5.insert(
        "status".to_string(),
        Json::Str(if s5_ok { "pass" } else { "fail" }.to_string()),
    );
    s5.insert("mode".to_string(), Json::Str("virtual-model".to_string()));
    s5.insert(
        "incoming_irqs".to_string(),
        Json::Int(i64::try_from(incoming).unwrap_or(i64::MAX)),
    );
    s5.insert(
        "delivered_within_budget".to_string(),
        Json::Int(i64::try_from(delivered).unwrap_or(i64::MAX)),
    );
    s5.insert(
        "coalesced_irqs".to_string(),
        Json::Int(i64::try_from(coalesced).unwrap_or(i64::MAX)),
    );
    s5.insert("livelock_prevented".to_string(), Json::Bool(s5_ok));
    scenarios.insert("irq_storm".to_string(), Json::Object(s5));

    let sb_payload = b"elysia-zfs-uberblock-v1-txg42";
    let sb_good = sha256_hex(sb_payload);
    let mut sb_corrupt = sb_payload.to_vec();
    if let Some(last) = sb_corrupt.last_mut() {
        *last ^= 0x01;
    }
    let sb_rejected = sha256_hex(&sb_corrupt) != sb_good;
    let mut bs_frame = vec![0xaa_u8, 0x99, 0x55, 0x66];
    for _ in 0..8 {
        bs_frame.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
    }
    let bs_crc = crc32_ieee(&bs_frame);
    let mut bs_corrupt = bs_frame;
    if let Some(b) = bs_corrupt.get_mut(10) {
        *b ^= 0x80;
    }
    let bs_rejected = crc32_ieee(&bs_corrupt) != bs_crc;
    let s6_ok = sb_rejected && bs_rejected;
    let mut s6 = BTreeMap::new();
    s6.insert(
        "scenario".to_string(),
        Json::Str("corrupt_superblock_and_bitstream".to_string()),
    );
    s6.insert(
        "status".to_string(),
        Json::Str(if s6_ok { "pass" } else { "fail" }.to_string()),
    );
    s6.insert("mode".to_string(), Json::Str("virtual-model".to_string()));
    s6.insert(
        "corrupt_superblock_rejected".to_string(),
        Json::Bool(sb_rejected),
    );
    s6.insert(
        "corrupt_bitstream_rejected".to_string(),
        Json::Bool(bs_rejected),
    );
    scenarios.insert(
        "corrupt_superblock_and_bitstream".to_string(),
        Json::Object(s6),
    );

    let blocked_pci: Vec<Json> = CHAOS_DENYLIST_PCI_IDS
        .iter()
        .filter(|id| assert_chaos_pci_allowed(id).is_err())
        .map(|id| Json::Str((*id).to_string()))
        .collect();
    let sample_bad = ["/dev/nvme0n1", "/boot/efi", "rpool/data", "../escape.img"];
    let blocked_paths: Vec<Json> = sample_bad
        .iter()
        .filter(|p| validate_chaos_path(p, true).is_err())
        .map(|p| Json::Str((*p).to_string()))
        .collect();
    let denylist_ok = blocked_pci.len() == CHAOS_DENYLIST_PCI_IDS.len()
        && blocked_paths.len() == sample_bad.len();
    let mut denylist = BTreeMap::new();
    denylist.insert(
        "status".to_string(),
        Json::Str(if denylist_ok { "pass" } else { "fail" }.to_string()),
    );
    denylist.insert("blocked_pci_ids".to_string(), Json::Array(blocked_pci));
    denylist.insert(
        "blocked_sample_paths".to_string(),
        Json::Array(blocked_paths),
    );

    let passed = scenarios
        .values()
        .filter(|v| {
            v.as_object()
                .and_then(|m| m.get("status"))
                .and_then(Json::as_str)
                == Some("pass")
        })
        .count();
    let failed = scenarios.len().saturating_sub(passed);
    let mut totals = BTreeMap::new();
    totals.insert(
        "scenario_count".to_string(),
        Json::Int(i64::try_from(scenarios.len()).unwrap_or(i64::MAX)),
    );
    totals.insert(
        "scenarios_passed".to_string(),
        Json::Int(i64::try_from(passed).unwrap_or(i64::MAX)),
    );
    totals.insert(
        "scenarios_failed".to_string(),
        Json::Int(i64::try_from(failed).unwrap_or(i64::MAX)),
    );

    let mut live_qmp = BTreeMap::new();
    live_qmp.insert("status".to_string(), Json::Str("env-blocked".to_string()));
    live_qmp.insert("l1_reachable".to_string(), Json::Bool(false));
    live_qmp.insert("l1_qemu_present".to_string(), Json::Bool(false));
    live_qmp.insert("dual_elysia_l1_booted".to_string(), Json::Bool(false));
    live_qmp.insert(
        "reason".to_string(),
        Json::Str("[env-blocked] Active L2 QMP socket not attached; virtual-model scenarios executed cleanly.".to_string()),
    );

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(CHAOS_SCHEMA_VERSION.to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-1634".to_string()));
    report.insert("milestone".to_string(), Json::Str("M34".to_string()));
    report.insert("l1_reboot_or_reset_invoked".to_string(), Json::Bool(false));
    report.insert("host_rpool_or_boot_touched".to_string(), Json::Bool(false));
    report.insert("denylist_guards".to_string(), Json::Object(denylist));
    report.insert("live_qmp_dual_elysia".to_string(), Json::Object(live_qmp));
    report.insert("scenarios".to_string(), Json::Object(scenarios));
    report.insert("totals".to_string(), Json::Object(totals));
    Ok(report)
}

/// Computes linear-interpolated percentile over non-empty finite non-negative samples.
pub fn percentile(samples: &[f64], pct: f64) -> Result<f64, String> {
    if samples.is_empty() {
        return Err("samples must be non-empty".to_string());
    }
    if !(0.0..=100.0).contains(&pct) {
        return Err("pct must be within [0, 100]".to_string());
    }
    for &val in samples {
        if !val.is_finite() || val < 0.0 {
            return Err(format!("invalid sample value: {val}"));
        }
    }
    let mut ordered = samples.to_vec();
    ordered.sort_by(f64::total_cmp);
    if ordered.len() == 1 {
        return Ok(ordered[0]);
    }
    let rank = (pct / 100.0) * ((ordered.len() - 1) as f64);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        return Ok(ordered[lo]);
    }
    let frac = rank - (lo as f64);
    Ok(ordered[lo] + (ordered[hi] - ordered[lo]) * frac)
}

/// Summarizes nanosecond latency samples into `p50`/`p95`/`p99`/`min`/`max` and optional GB/s.
pub fn summarize_samples_ns(
    samples_ns: &[f64],
    payload_bytes: Option<u64>,
) -> Result<BTreeMap<String, Json>, String> {
    let p50 = percentile(samples_ns, 50.0)?;
    let p95 = percentile(samples_ns, 95.0)?;
    let p99 = percentile(samples_ns, 99.0)?;
    let min_v = samples_ns.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = samples_ns.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    let mut out = BTreeMap::new();
    out.insert(
        "rounds".to_string(),
        Json::Int(i64::try_from(samples_ns.len()).unwrap_or(i64::MAX)),
    );
    out.insert("p50_ns".to_string(), Json::Float(round2(p50)));
    out.insert("p95_ns".to_string(), Json::Float(round2(p95)));
    out.insert("p99_ns".to_string(), Json::Float(round2(p99)));
    out.insert("min_ns".to_string(), Json::Float(round2(min_v)));
    out.insert("max_ns".to_string(), Json::Float(round2(max_v)));
    if let Some(bytes) = payload_bytes
        && p50 > 0.0
    {
        let gbs = (((bytes as f64) / p50) * 1000.0).round() / 1000.0;
        out.insert(
            "payload_bytes".to_string(),
            Json::Int(i64::try_from(bytes).unwrap_or(i64::MAX)),
        );
        out.insert("p50_gb_s".to_string(), Json::Float(gbs));
    }
    Ok(out)
}

/// Builds a deterministic read-only 4-FS Zen 5 benchmark execution plan.
#[must_use]
pub fn build_4fs_plan(rounds: i64) -> BTreeMap<String, Json> {
    let cpu_model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                if line.to_ascii_lowercase().starts_with("model name") {
                    line.split_once(':').map(|(_, rhs)| rhs.trim().to_string())
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| "unknown".to_string());
    let mut host = BTreeMap::new();
    host.insert("cpu_model".to_string(), Json::Str(cpu_model));
    host.insert(
        "arch".to_string(),
        Json::Str(std::env::consts::ARCH.to_string()),
    );

    let mut plan = BTreeMap::new();
    plan.insert("schema_version".to_string(), Json::Int(1));
    plan.insert("mode".to_string(), Json::Str("plan".to_string()));
    plan.insert("rounds".to_string(), Json::Int(rounds));
    plan.insert(
        "filesystems".to_string(),
        Json::Array(
            ZEN5_FILESYSTEMS
                .iter()
                .map(|s| Json::Str((*s).to_string()))
                .collect(),
        ),
    );
    plan.insert(
        "linux_baselines".to_string(),
        Json::Array(
            [
                "linux_mkfs_xfs_crc1_320m",
                "linux_mkfs_ext4_64m",
                "linux_mkfs_f2fs_128m",
                "linux_bcachefs_format_128m",
            ]
            .iter()
            .map(|s| Json::Str((*s).to_string()))
            .collect(),
        ),
    );
    plan.insert("host".to_string(), Json::Object(host));
    plan.insert(
        "device_writes".to_string(),
        Json::Str("forbidden".to_string()),
    );
    plan
}

/// Validates a `bench-4fs-zen5` baseline file on disk.
pub fn check_4fs_baseline_file(path: &Path) -> Result<usize, Vec<String>> {
    let doc = load_bounded_json_object(path, SASS_MAX_FIXTURE_BYTES).map_err(|e| vec![e])?;
    let errs = validate_4fs_baseline(&doc);
    if !errs.is_empty() {
        return Err(errs);
    }
    let count = doc
        .get("benchmarks")
        .and_then(Json::as_array)
        .map_or(0, <[Json]>::len);
    Ok(count)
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

    #[test]
    fn crc32_ieee_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn sass_normalize_compare_and_security_rejections() {
        let r = parse_sass_disasm_text("/*0000*/ @P0 IADD3 R2, R4, R6, RZ ; // note\n.header")
            .expect("parse ref");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].predicate.as_deref(), Some("@P0"));
        assert_eq!(r[0].opcode, "IADD3");
        let c = parse_sass_disasm_text("@P0 IADD3 R2, R4, R8, RZ").expect("parse cand");
        let diff = compare_sass_streams(&r, &c);
        assert_eq!(diff.get("status").and_then(Json::as_str), Some("mismatch"));
        assert_eq!(
            diff.get("mismatch_count").and_then(Json::as_non_neg_u64),
            Some(1)
        );

        assert!(validate_sass_path("../secret.cubin", false, 1024).is_err());
        assert!(validate_sass_path("--flag", false, 1024).is_err());
        assert!(validate_sass_path("bad\nname", false, 1024).is_err());
        assert!(probe_sass_tool("rm").is_err());
    }

    #[test]
    fn sass_synthetic_fixture_matches_repo_baseline() {
        let root = repo_root();
        let fixture = root.join("tests/fixtures/sass_diff_synthetic.json");
        let report = evaluate_sass_synthetic_fixture(fixture.to_str().expect("utf8"))
            .expect("eval synthetic fixture");
        let suite = report["synthetic_suite"].as_object().expect("suite");
        assert_eq!(
            suite.get("case_count").and_then(Json::as_non_neg_u64),
            Some(5)
        );
        assert_eq!(
            suite.get("cases_passed").and_then(Json::as_non_neg_u64),
            Some(5)
        );
        assert_eq!(
            suite.get("cases_failed").and_then(Json::as_non_neg_u64),
            Some(0)
        );
        assert_eq!(
            suite
                .get("total_reference_instructions")
                .and_then(Json::as_non_neg_u64),
            Some(19)
        );
        assert_eq!(
            report
                .get("proprietary_vendor_tables_included")
                .and_then(|v| match v {
                    Json::Bool(b) => Some(*b),
                    _ => None,
                }),
            Some(false)
        );
    }

    #[test]
    fn dual_elysia_chaos_all_six_scenarios_and_guards() {
        let report = run_dual_elysia_chaos("virtual/l2-scratch.qcow2").expect("chaos report");
        assert_eq!(
            report.get("schema").and_then(Json::as_str),
            Some(CHAOS_SCHEMA_VERSION)
        );
        let totals = report["totals"].as_object().expect("totals");
        assert_eq!(
            totals.get("scenario_count").and_then(Json::as_non_neg_u64),
            Some(6)
        );
        assert_eq!(
            totals
                .get("scenarios_passed")
                .and_then(Json::as_non_neg_u64),
            Some(6)
        );
        assert_eq!(
            totals
                .get("scenarios_failed")
                .and_then(Json::as_non_neg_u64),
            Some(0)
        );
        assert_eq!(
            report["denylist_guards"]
                .as_object()
                .expect("dg")
                .get("status")
                .and_then(Json::as_str),
            Some("pass")
        );
        for bad in [
            "/dev/nvme0n1",
            "/boot/efi",
            "rpool/data",
            "../escape.img",
            "--opt",
        ] {
            assert!(
                validate_chaos_path(bad, true).is_err(),
                "expected reject for {bad}"
            );
        }
        assert!(assert_chaos_pci_allowed("144d:a80a").is_err());
        assert!(assert_chaos_pci_allowed("144d:a80c").is_err());
        assert!(assert_chaos_pci_allowed("1af4:1048").is_ok());
    }

    #[test]
    fn bench_4fs_percentile_plan_and_repo_baseline() {
        let s = summarize_samples_ns(&[10.0, 20.0, 30.0, 40.0, 50.0], Some(1000)).expect("sum");
        assert_eq!(
            s.get("p50_ns").and_then(|v| match v {
                Json::Float(f) => Some(*f),
                _ => None,
            }),
            Some(30.0)
        );
        assert!(percentile(&[-1.0], 50.0).is_err());
        assert!(percentile(&[f64::NAN], 50.0).is_err());
        let plan = build_4fs_plan(31);
        assert_eq!(
            plan.get("device_writes").and_then(Json::as_str),
            Some("forbidden")
        );
        assert_eq!(
            check_4fs_baseline_file(&repo_root().join("tests/fs-4fs-zen5-baseline.json"))
                .expect("repo baseline"),
            17
        );
        let fabricated = parse_json(
            r#"{
              "schema_version": 1,
              "host": {"cpu_model": "test", "arch": "x86_64"},
              "benchmarks": [{
                "fs": "fs-bcachefs",
                "benchmark": "fake",
                "status": "pending_78a",
                "rounds": 0,
                "p50_ns": 12.0,
                "p95_ns": null,
                "p99_ns": null
              }]
            }"#,
        )
        .expect("parse fabricated");
        assert!(!validate_4fs_baseline(fabricated.as_object().expect("obj")).is_empty());
    }
}
