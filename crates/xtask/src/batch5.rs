//! Pure-Rust ports of `run-zluda-differential-oracle`, `run-degraded-soak`,
//! and `run-cuda-conformance-gate` (`DAB-3503`, `M63.5` Batch 5).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::mini_json::{Json, parse_json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Expected schema tag for `tests/cuda-conformance-baseline.json`.
pub const CUDA_BASELINE_SCHEMA: &str = "cuda-conformance-baseline/v1";

/// Expected schema tag for ZLUDA differential oracle reports.
pub const ZLUDA_REPORT_SCHEMA: &str = "zluda-differential-report/v1";

/// Expected schema tag for `tests/degraded-soak-baseline.json`.
pub const DEGRADED_SOAK_SCHEMA: &str = "elysian-degraded-soak-baseline/v1";

/// Maximum accepted baseline file size (1 MiB).
pub const MAX_CUDA_BASELINE_BYTES: usize = 1_048_576;

/// Expected Vulkan ICD manifest filenames.
pub const EXPECTED_VULKAN_ICDS: [&str; 3] = [
    "nvidia_icd.json",
    "radeon_icd.x86_64.json",
    "lvp_icd.x86_64.json",
];

/// Host Vulkan ICD search directories.
pub const VULKAN_ICD_DIRS: [&str; 3] = [
    "/run/opengl-driver/share/vulkan/icd.d",
    "/usr/share/vulkan/icd.d",
    "/etc/vulkan/icd.d",
];

/// Required host crates inside `tests/cuda-conformance-baseline.json`.
pub const REQUIRED_CUDA_HOST_CRATES: [&str; 8] = [
    "elysian-cuda-ecosystem",
    "elysian-onnx-cuda-conformance",
    "elysian-pytorch-cuda-conformance",
    "elysian-firstparty-gpu-conformance",
    "elysian-zluda-oracle",
    "elysian-cuda-vk-core",
    "elysian-cuda-vk-lavapipe",
    "elysian-cuda-vk-radeon-igpu",
];

/// Required external suites inside `tests/cuda-conformance-baseline.json`.
pub const REQUIRED_CUDA_EXTERNAL_SUITES: [&str; 7] = [
    "cuda_samples",
    "onnx_runtime_cuda_ep",
    "pytorch_cuda_parity",
    "voicebox_llm_inference",
    "rtx4090_live_passthru_89d",
    "zluda_differential_oracle",
    "zluda_real_app_matrix",
];

/// Required ABI modes for every external CUDA conformance suite.
pub const ALLOWED_CUDA_ABI_MODES: [&str; 2] = ["cu130", "legacy_11_12"];

/// Allowed execution statuses for external CUDA conformance suites.
pub const ALLOWED_CUDA_SUITE_STATUSES: [&str; 3] = ["executed", "hardware_blocked", "env_blocked"];

/// Required ordered scenario IDs emitted by `elysian-degraded-soak run`.
pub const DEGRADED_SOAK_SCENARIOS: [&str; 6] = [
    "fs4_crash_replay",
    "surprise_hot_unplug",
    "multihop_vfio_revoke",
    "oom_pressure",
    "nfs_rdma_link_flap",
    "fault_lab_campaign",
];

/// Filesystems covered by degraded-mode soak baselines.
pub const DEGRADED_SOAK_FILESYSTEMS: [&str; 4] = ["elysia-zfs", "fs-xfs", "fs-f2fs", "fs-bcachefs"];

fn as_bool(val: &Json) -> Option<bool> {
    match val {
        Json::Bool(b) => Some(*b),
        _ => None,
    }
}

fn is_non_empty_str(val: Option<&Json>) -> bool {
    val.and_then(Json::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// Loads and parses a JSON file strictly as a [`Json::Object`], enforcing `max_bytes`
/// before buffering the full file in memory.
pub fn load_bounded_json_object(
    path: &Path,
    max_bytes: usize,
) -> Result<BTreeMap<String, Json>, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("missing JSON file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("missing JSON file: {}", path.display()));
    }
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_bytes_u64 {
        return Err(format!(
            "JSON file {} exceeds max byte cap ({} > {max_bytes})",
            path.display(),
            meta.len()
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut raw = Vec::new();
    file.take(max_bytes_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "JSON file {} exceeds max byte cap ({} > {max_bytes})",
            path.display(),
            raw.len()
        ));
    }
    let text = String::from_utf8(raw).map_err(|_| format!("non-UTF-8 JSON: {}", path.display()))?;
    match parse_json(&text)? {
        Json::Object(map) => Ok(map),
        _ => Err("JSON root must be an object".to_string()),
    }
}

/// Locates an executable file on `PATH` without spawning a shell.
#[must_use]
pub fn which_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin_name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Discovers installed Vulkan ICD JSON manifest filenames.
#[must_use]
pub fn discover_vulkan_icds() -> Vec<String> {
    let mut found = BTreeSet::new();
    for dir in VULKAN_ICD_DIRS {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.ends_with(".json")
            {
                found.insert(name.to_string());
            }
        }
    }
    found.into_iter().collect()
}

/// Validates a `cuda-conformance-baseline/v1` JSON object strictly.
///
/// Tightens the legacy ZLUDA audit note (`m31-cuda-vulkan-v2-audit.md`): every
/// host crate and external suite must carry an explicit non-negative integer
/// `failed` count (missing `failed` is rejected instead of defaulting to `0`).
pub fn validate_cuda_conformance_baseline(doc: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errors = Vec::new();
    let schema = doc.get("schema").and_then(Json::as_str);
    if schema != Some(CUDA_BASELINE_SCHEMA) {
        errors.push(format!(
            "invalid schema {:?} (expected {:?})",
            schema, CUDA_BASELINE_SCHEMA
        ));
    }

    match doc.get("hardware_probe").and_then(Json::as_object) {
        None => errors.push("missing hardware_probe object".to_string()),
        Some(probe) => {
            for key in ["nvcc_present", "vulkaninfo_present"] {
                if probe.get(key).and_then(as_bool).is_none() {
                    errors.push(format!("hardware_probe.{key} must be a boolean"));
                }
            }
            match probe.get("vulkan_icds_present").and_then(Json::as_array) {
                Some(items) if items.iter().all(|v| is_non_empty_str(Some(v))) => {}
                _ => errors.push(
                    "hardware_probe.vulkan_icds_present must be a list of strings".to_string(),
                ),
            }
        }
    }

    match doc.get("host_crates").and_then(Json::as_object) {
        None => errors.push("missing host_crates object".to_string()),
        Some(host_crates) => {
            for crate_name in REQUIRED_CUDA_HOST_CRATES {
                let Some(entry) = host_crates.get(crate_name).and_then(Json::as_object) else {
                    errors.push(format!("missing host crate entry: {crate_name}"));
                    continue;
                };
                for field in ["passed", "failed", "ignored"] {
                    if entry.get(field).and_then(Json::as_non_neg_u64).is_none() {
                        errors.push(format!(
                            "host_crates.{crate_name}.{field} must be a non-negative integer"
                        ));
                    }
                }
            }
            for extra in host_crates.keys() {
                if !REQUIRED_CUDA_HOST_CRATES.contains(&extra.as_str()) {
                    errors.push(format!("unknown host crate entry: {extra}"));
                }
            }
        }
    }

    match doc.get("external_suites").and_then(Json::as_object) {
        None => errors.push("missing external_suites object".to_string()),
        Some(ext) => {
            for suite in REQUIRED_CUDA_EXTERNAL_SUITES {
                let Some(entry) = ext.get(suite).and_then(Json::as_object) else {
                    errors.push(format!("missing external suite entry: {suite}"));
                    continue;
                };
                let abi_ok = match entry.get("abi_modes").and_then(Json::as_array) {
                    Some(modes) if modes.len() == ALLOWED_CUDA_ABI_MODES.len() => {
                        let seen: BTreeSet<&str> = modes.iter().filter_map(Json::as_str).collect();
                        seen.len() == ALLOWED_CUDA_ABI_MODES.len()
                            && ALLOWED_CUDA_ABI_MODES.iter().all(|m| seen.contains(m))
                    }
                    _ => false,
                };
                if !abi_ok {
                    errors.push(format!(
                        "external_suites.{suite}.abi_modes must cover {:?}",
                        ALLOWED_CUDA_ABI_MODES
                    ));
                }

                let status = entry.get("status").and_then(Json::as_str);
                if !status.is_some_and(|s| ALLOWED_CUDA_SUITE_STATUSES.contains(&s)) {
                    errors.push(format!(
                        "external_suites.{suite}.status invalid: {:?}",
                        status
                    ));
                }

                let passed = entry.get("passed").and_then(Json::as_non_neg_u64);
                let failed = entry.get("failed").and_then(Json::as_non_neg_u64);
                if passed.is_none() {
                    errors.push(format!(
                        "external_suites.{suite}.passed must be a non-negative integer"
                    ));
                }
                if failed.is_none() {
                    errors.push(format!(
                        "external_suites.{suite}.failed must be a non-negative integer"
                    ));
                }

                if status == Some("executed") {
                    if !is_non_empty_str(entry.get("run_id")) {
                        errors.push(format!("external_suites.{suite} executed without run_id"));
                    }
                    if !is_non_empty_str(entry.get("evidence")) {
                        errors.push(format!("external_suites.{suite} executed without evidence"));
                    }
                } else {
                    if !is_non_empty_str(entry.get("unverified_reason")) {
                        errors.push(format!("external_suites.{suite} missing unverified_reason"));
                    }
                    if passed.is_some_and(|v| v != 0) || failed.is_some_and(|v| v != 0) {
                        errors.push(format!(
                            "external_suites.{suite} cannot claim passed/failed when not executed"
                        ));
                    }
                }
            }
            for extra in ext.keys() {
                if !REQUIRED_CUDA_EXTERNAL_SUITES.contains(&extra.as_str()) {
                    errors.push(format!("unknown external suite entry: {extra}"));
                }
            }
        }
    }

    errors
}

/// Evaluates the non-regressing CUDA-over-Vulkan conformance ratchet.
pub fn evaluate_cuda_conformance_ratchet(
    baseline: &BTreeMap<String, Json>,
    observed: &BTreeMap<String, Json>,
) -> Result<(), Vec<String>> {
    let mut errors: Vec<String> = validate_cuda_conformance_baseline(baseline)
        .into_iter()
        .map(|e| format!("baseline: {e}"))
        .collect();
    errors.extend(
        validate_cuda_conformance_baseline(observed)
            .into_iter()
            .map(|e| format!("observed: {e}")),
    );
    if !errors.is_empty() {
        return Err(errors);
    }

    let (Some(base_crates), Some(obs_crates)) = (
        baseline.get("host_crates").and_then(Json::as_object),
        observed.get("host_crates").and_then(Json::as_object),
    ) else {
        return Err(vec!["missing host_crates object".to_string()]);
    };
    for name in REQUIRED_CUDA_HOST_CRATES {
        let (Some(b), Some(o)) = (
            base_crates.get(name).and_then(Json::as_object),
            obs_crates.get(name).and_then(Json::as_object),
        ) else {
            errors.push(format!("missing host crate entry: {name}"));
            continue;
        };
        if let (Some(bp), Some(op)) = (
            b.get("passed").and_then(Json::as_non_neg_u64),
            o.get("passed").and_then(Json::as_non_neg_u64),
        ) && op < bp
        {
            errors.push(format!("regression host_crates.{name}: passed {op} < {bp}"));
        }
        if let (Some(bf), Some(of)) = (
            b.get("failed").and_then(Json::as_non_neg_u64),
            o.get("failed").and_then(Json::as_non_neg_u64),
        ) && of > bf
        {
            errors.push(format!("regression host_crates.{name}: failed {of} > {bf}"));
        }
    }

    let (Some(base_ext), Some(obs_ext)) = (
        baseline.get("external_suites").and_then(Json::as_object),
        observed.get("external_suites").and_then(Json::as_object),
    ) else {
        return Err(vec!["missing external_suites object".to_string()]);
    };
    for name in REQUIRED_CUDA_EXTERNAL_SUITES {
        let (Some(b), Some(o)) = (
            base_ext.get(name).and_then(Json::as_object),
            obs_ext.get(name).and_then(Json::as_object),
        ) else {
            errors.push(format!("missing external suite entry: {name}"));
            continue;
        };
        if let (Some(bp), Some(op)) = (
            b.get("passed").and_then(Json::as_non_neg_u64),
            o.get("passed").and_then(Json::as_non_neg_u64),
        ) && op < bp
        {
            errors.push(format!(
                "regression external_suites.{name}: passed {op} < {bp}"
            ));
        }
        if let (Some(bf), Some(of)) = (
            b.get("failed").and_then(Json::as_non_neg_u64),
            o.get("failed").and_then(Json::as_non_neg_u64),
        ) && of > bf
        {
            errors.push(format!(
                "regression external_suites.{name}: failed {of} > {bf}"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Probes live GPU tools and Vulkan ICD manifests read-only (zero C link).
#[must_use]
pub fn probe_live_gpu() -> Json {
    let mut map = BTreeMap::new();
    let mut gpu_name = Json::Null;
    let mut compute_cap = Json::Null;
    let mut driver_version = Json::Null;
    let mut vram_mib = Json::Null;

    if let Some(nvidia_smi) = which_on_path("nvidia-smi")
        && let Ok(out) = Command::new(nvidia_smi)
            .args([
                "--query-gpu=name,compute_cap,driver_version,memory.total",
                "--format=csv,noheader,nounits",
            ])
            .output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(first_line) = stdout.lines().find(|l| !l.trim().is_empty()) {
            let parts: Vec<&str> = first_line.split(',').map(str::trim).collect();
            if parts.len() >= 4 {
                gpu_name = Json::Str(parts[0].to_string());
                compute_cap = Json::Str(parts[1].to_string());
                driver_version = Json::Str(parts[2].to_string());
                if let Ok(mib) = parts[3].parse::<i64>() {
                    vram_mib = Json::Int(mib);
                }
            }
        }
    }

    let icds: Vec<Json> = discover_vulkan_icds()
        .into_iter()
        .filter(|name| EXPECTED_VULKAN_ICDS.contains(&name.as_str()))
        .map(Json::Str)
        .collect();

    map.insert("gpu_name".to_string(), gpu_name);
    map.insert("compute_cap".to_string(), compute_cap);
    map.insert("driver_version".to_string(), driver_version);
    map.insert("vram_mib".to_string(), vram_mib);
    map.insert(
        "nvcc_present".to_string(),
        Json::Bool(which_on_path("nvcc").is_some()),
    );
    map.insert(
        "vulkaninfo_present".to_string(),
        Json::Bool(which_on_path("vulkaninfo").is_some()),
    );
    map.insert("vulkan_icds_present".to_string(), Json::Array(icds));
    Json::Object(map)
}

/// Validates baseline integrity for the opt-in userspace ZLUDA differential oracle.
pub fn validate_zluda_baseline(doc: &BTreeMap<String, Json>) -> Result<(usize, usize), String> {
    let schema = doc.get("schema").and_then(Json::as_str);
    if schema != Some(CUDA_BASELINE_SCHEMA) {
        return Err(format!("unexpected schema: {:?}", schema));
    }
    let Some(host_crates) = doc.get("host_crates").and_then(Json::as_object) else {
        return Err("host_crates and external_suites must be objects".to_string());
    };
    let Some(external_suites) = doc.get("external_suites").and_then(Json::as_object) else {
        return Err("host_crates and external_suites must be objects".to_string());
    };
    for (name, entry) in host_crates {
        let failed = entry
            .as_object()
            .and_then(|m| m.get("failed"))
            .and_then(Json::as_non_neg_u64);
        if failed != Some(0) {
            return Err(format!("host_crate regression or invalid entry: {name}"));
        }
    }
    for (name, entry) in external_suites {
        let failed = entry
            .as_object()
            .and_then(|m| m.get("failed"))
            .and_then(Json::as_non_neg_u64);
        if failed != Some(0) {
            return Err(format!(
                "external_suite regression or invalid entry: {name}"
            ));
        }
    }
    Ok((host_crates.len(), external_suites.len()))
}

/// Builds the userspace-only ZLUDA differential oracle JSON report.
pub fn build_zluda_oracle_report(baseline_path: &Path) -> Result<(Json, usize, usize), String> {
    let doc = load_bounded_json_object(baseline_path, MAX_CUDA_BASELINE_BYTES)?;
    let (host_count, ext_count) = validate_zluda_baseline(&doc)?;
    let zluda_trace = which_on_path("zluda_trace").is_some();
    let cuda_check = which_on_path("cuda_check").is_some();
    let status = if zluda_trace && cuda_check {
        "ready"
    } else {
        "env_blocked"
    };
    let icds: Vec<Json> = discover_vulkan_icds().into_iter().map(Json::Str).collect();
    let expected: Vec<Json> = EXPECTED_VULKAN_ICDS
        .iter()
        .map(|s| Json::Str((*s).to_string()))
        .collect();

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(ZLUDA_REPORT_SCHEMA.to_string()),
    );
    report.insert("oracle_status".to_string(), Json::Str(status.to_string()));
    report.insert("zluda_trace_present".to_string(), Json::Bool(zluda_trace));
    report.insert("cuda_check_present".to_string(), Json::Bool(cuda_check));
    report.insert("vulkan_icds_detected".to_string(), Json::Array(icds));
    report.insert("expected_icds".to_string(), Json::Array(expected));
    report.insert(
        "baseline_schema".to_string(),
        Json::Str(CUDA_BASELINE_SCHEMA.to_string()),
    );
    report.insert(
        "host_crates_count".to_string(),
        Json::Int(i64::try_from(host_count).unwrap_or(i64::MAX)),
    );
    report.insert(
        "external_suites_count".to_string(),
        Json::Int(i64::try_from(ext_count).unwrap_or(i64::MAX)),
    );
    report.insert("userspace_only".to_string(), Json::Bool(true));
    report.insert("links_llvm_into_core".to_string(), Json::Bool(false));
    Ok((Json::Object(report), host_count, ext_count))
}

/// Checks a degraded-mode soak report against a baseline JSON object.
pub fn check_degraded_soak_baseline(
    report: &BTreeMap<String, Json>,
    baseline: &BTreeMap<String, Json>,
) -> Vec<String> {
    let mut errs = Vec::new();
    match (
        report.get("passed").and_then(Json::as_non_neg_u64),
        baseline.get("passed").and_then(Json::as_non_neg_u64),
    ) {
        (Some(rp), Some(bp)) if rp < bp => {
            errs.push(format!("passed regressed: {rp} < {bp}"));
        }
        (None, _) | (_, None) => errs.push("missing non-negative integer 'passed'".to_string()),
        _ => {}
    }
    match (
        report.get("pass_bps").and_then(Json::as_non_neg_u64),
        baseline.get("pass_bps").and_then(Json::as_non_neg_u64),
    ) {
        (Some(rb), Some(bb)) if rb < bb => {
            errs.push(format!("pass_bps regressed: {rb} < {bb}"));
        }
        (None, _) | (_, None) => errs.push("missing non-negative integer 'pass_bps'".to_string()),
        _ => {}
    }

    let mut base_pass = BTreeSet::new();
    if let Some(scenarios) = baseline.get("scenarios").and_then(Json::as_array) {
        for item in scenarios {
            if let Some(obj) = item.as_object()
                && obj.get("passed").and_then(as_bool) == Some(true)
                && let Some(id) = obj.get("id").and_then(Json::as_str)
            {
                base_pass.insert(id.to_string());
            }
        }
    }

    let mut curr: BTreeMap<String, Option<bool>> = BTreeMap::new();
    if let Some(scenarios) = report.get("scenarios").and_then(Json::as_array) {
        for item in scenarios {
            if let Some(obj) = item.as_object()
                && let Some(id) = obj.get("id").and_then(Json::as_str)
            {
                curr.insert(id.to_string(), obj.get("passed").and_then(as_bool));
            }
        }
    }

    for sid in base_pass {
        if curr.get(&sid).copied().flatten() != Some(true) {
            errs.push(format!("scenario regressed: {sid} -> {:?}", curr.get(&sid)));
        }
    }
    errs
}

/// Runs `elysian-degraded-soak run` via argv-only `Command` and normalizes its report.
pub fn build_degraded_soak_report(bin_path: &Path) -> Result<BTreeMap<String, Json>, String> {
    let out = Command::new(bin_path)
        .arg("run")
        .output()
        .map_err(|e| format!("failed to exec {}: {e}", bin_path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} exited with status {}",
            bin_path.display(),
            out.status
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| "degraded-soak output was not valid UTF-8".to_string())?;
    let Json::Object(raw) = parse_json(&text)? else {
        return Err("degraded-soak output root must be a JSON object".to_string());
    };
    let scenarios = raw
        .get("scenarios")
        .and_then(Json::as_array)
        .ok_or_else(|| "degraded-soak output missing scenarios array".to_string())?;
    let ids: Vec<&str> = scenarios
        .iter()
        .filter_map(|s| s.as_object()?.get("id")?.as_str())
        .collect();
    if ids.as_slice() != DEGRADED_SOAK_SCENARIOS {
        return Err(format!("unexpected scenario set: {ids:?}"));
    }

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(DEGRADED_SOAK_SCHEMA.to_string()),
    );
    report.insert(
        "filesystems".to_string(),
        Json::Array(
            DEGRADED_SOAK_FILESYSTEMS
                .iter()
                .map(|s| Json::Str((*s).to_string()))
                .collect(),
        ),
    );
    report.insert(
        "live_vm_injection".to_string(),
        Json::Str("vm_or_hardware_gated".to_string()),
    );
    for field in ["total", "passed", "pass_bps", "scenarios"] {
        let val = raw
            .get(field)
            .cloned()
            .ok_or_else(|| format!("degraded-soak output missing field '{field}'"))?;
        report.insert(field.to_string(), val);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repo root")
            .to_path_buf()
    }

    fn load_cuda_baseline() -> BTreeMap<String, Json> {
        let p = repo_root().join("tests/cuda-conformance-baseline.json");
        load_bounded_json_object(&p, MAX_CUDA_BASELINE_BYTES).expect("load cuda baseline")
    }

    fn mut_obj<'a>(
        map: &'a mut BTreeMap<String, Json>,
        key: &str,
    ) -> &'a mut BTreeMap<String, Json> {
        match map.get_mut(key).expect("object field") {
            Json::Object(inner) => inner,
            _ => panic!("expected object at {key}"),
        }
    }

    #[test]
    fn repo_cuda_baseline_and_ratchet_pass() {
        let base = load_cuda_baseline();
        assert_eq!(
            validate_cuda_conformance_baseline(&base),
            Vec::<String>::new()
        );
        assert_eq!(evaluate_cuda_conformance_ratchet(&base, &base), Ok(()));
    }

    #[test]
    fn cuda_ratchet_rejects_regressions_fabrication_and_missing_failed() {
        let base = load_cuda_baseline();

        let mut drop = base.clone();
        let entry = mut_obj(mut_obj(&mut drop, "host_crates"), "elysian-cuda-ecosystem");
        let prev = entry
            .get("passed")
            .and_then(Json::as_non_neg_u64)
            .expect("passed");
        entry.insert(
            "passed".to_string(),
            Json::Int(i64::try_from(prev.saturating_sub(1)).expect("fits i64")),
        );
        let errs = evaluate_cuda_conformance_ratchet(&base, &drop).expect_err("must regress");
        assert!(errs.iter().any(|e| e.contains("elysian-cuda-ecosystem")));

        let mut fail_up = base.clone();
        mut_obj(
            mut_obj(&mut fail_up, "host_crates"),
            "elysian-onnx-cuda-conformance",
        )
        .insert("failed".to_string(), Json::Int(1));
        let errs = evaluate_cuda_conformance_ratchet(&base, &fail_up).expect_err("must fail");
        assert!(errs.iter().any(|e| e.contains("failed")));

        let mut fab = base.clone();
        mut_obj(mut_obj(&mut fab, "external_suites"), "cuda_samples")
            .insert("passed".to_string(), Json::Int(3));
        assert!(!validate_cuda_conformance_baseline(&fab).is_empty());

        let mut no_ev = base.clone();
        let s = mut_obj(
            mut_obj(&mut no_ev, "external_suites"),
            "pytorch_cuda_parity",
        );
        s.insert("status".to_string(), Json::Str("executed".to_string()));
        s.insert("passed".to_string(), Json::Int(1));
        assert!(!validate_cuda_conformance_baseline(&no_ev).is_empty());

        let mut bad_abi = base.clone();
        mut_obj(
            mut_obj(&mut bad_abi, "external_suites"),
            "voicebox_llm_inference",
        )
        .insert(
            "abi_modes".to_string(),
            Json::Array(vec![Json::Str("cu130".to_string())]),
        );
        assert!(!validate_cuda_conformance_baseline(&bad_abi).is_empty());

        let mut missing_failed = base;
        mut_obj(
            mut_obj(&mut missing_failed, "host_crates"),
            "elysian-cuda-ecosystem",
        )
        .remove("failed");
        assert!(validate_zluda_baseline(&missing_failed).is_err());
        assert!(!validate_cuda_conformance_baseline(&missing_failed).is_empty());
    }

    #[test]
    fn zluda_oracle_report_preserves_isolation_invariants() {
        let p = repo_root().join("tests/cuda-conformance-baseline.json");
        let (report, host_count, ext_count) =
            build_zluda_oracle_report(&p).expect("build zluda report");
        assert!(host_count >= 5);
        assert!(ext_count >= 6);
        let obj = report.as_object().expect("report object");
        assert_eq!(obj.get("userspace_only").and_then(as_bool), Some(true));
        assert_eq!(
            obj.get("links_llvm_into_core").and_then(as_bool),
            Some(false)
        );
    }

    #[test]
    fn degraded_soak_baseline_and_regression_guard() {
        let p = repo_root().join("tests/degraded-soak-baseline.json");
        let base = load_bounded_json_object(&p, MAX_CUDA_BASELINE_BYTES).expect("load soak");
        assert!(check_degraded_soak_baseline(&base, &base).is_empty());

        let mut bad = base.clone();
        bad.insert("passed".to_string(), Json::Int(5));
        bad.insert("pass_bps".to_string(), Json::Int(8333));
        if let Some(Json::Array(items)) = bad.get_mut("scenarios")
            && let Some(Json::Object(first)) = items.first_mut()
        {
            first.insert("passed".to_string(), Json::Bool(false));
        }
        let errs = check_degraded_soak_baseline(&bad, &base);
        assert_eq!(errs.len(), 3);
    }
}
