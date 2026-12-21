//! Pure-safe CPU topology, EPP, scheduler profile, and AMD 3D V-Cache inspection
//! and `ElevationBroker`-gated planning (`elysian-realm cpu`).
//!
//! Design invariants:
//! - `#![forbid(unsafe_code)]`, zero external dependencies.
//! - Read-only sysfs inspection accepts an explicit `sysfs_root` (default `/sys`)
//!   so tests exercise realistic synthetic AMD 9950X3D and Intel HFI topologies
//!   without root privileges.
//! - All mutating actions (`set-epp`, `x3d-mode --mode`, `profile --name`) produce
//!   validated, argv-only plans routed through [`ElevationBroker`] with
//!   `Action::CpuTune` (`moe.dabney.elysian.cpu.tune`), rejecting traversal,
//!   control bytes, whitespace, unknown modes, and RT-isolated CPU conflicts.

use crate::json;
use crate::privilege::{
    Action, CommandRequest, ElevatedCommand, ElevationBroker, TargetPath, backend_slug,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Maximum number of logical CPUs returned by [`parse_cpu_list`].
pub const MAX_CPU_LIST_LEN: usize = 4096;

/// Canonical Linux `amd_x3d_mode` sysfs control path.
pub const AMD_X3D_MODE_SYSFS_PATH: &str =
    "/sys/bus/platform/drivers/amd_x3d_vcache/AMDI0101:00/amd_x3d_mode";

/// Energy Performance Preference (EPP) hint values supported by `amd_pstate` / `intel_pstate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EppMode {
    Performance,
    BalancePerformance,
    BalancePower,
    Power,
    Default,
}

impl EppMode {
    /// Parse a canonical EPP string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "performance" => Ok(Self::Performance),
            "balance_performance" => Ok(Self::BalancePerformance),
            "balance_power" => Ok(Self::BalancePower),
            "power" => Ok(Self::Power),
            "default" => Ok(Self::Default),
            other => Err(format!(
                "invalid EPP mode `{other}` (expected performance|balance_performance|balance_power|power|default)"
            )),
        }
    }

    /// Canonical sysfs wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::BalancePerformance => "balance_performance",
            Self::BalancePower => "balance_power",
            Self::Power => "power",
            Self::Default => "default",
        }
    }
}

/// AMD 3D V-Cache optimizer mode (`amd_x3d_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X3dMode {
    Cache,
    Frequency,
    Auto,
}

impl X3dMode {
    /// Parse a canonical `amd_x3d_mode` string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "cache" => Ok(Self::Cache),
            "frequency" => Ok(Self::Frequency),
            "auto" => Ok(Self::Auto),
            other => Err(format!(
                "invalid amd_x3d_mode `{other}` (expected cache|frequency|auto)"
            )),
        }
    }

    /// Canonical sysfs wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Frequency => "frequency",
            Self::Auto => "auto",
        }
    }
}

/// High-level Elysian-Realm / Elysia asymmetric scheduler profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerProfile {
    Balanced,
    Performance,
    Powersave,
    LatencyRt,
    VcacheCache,
    VcacheFreq,
}

impl SchedulerProfile {
    /// Parse a profile name.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "balanced" => Ok(Self::Balanced),
            "performance" => Ok(Self::Performance),
            "powersave" => Ok(Self::Powersave),
            "latency-rt" => Ok(Self::LatencyRt),
            "vcache-cache" => Ok(Self::VcacheCache),
            "vcache-freq" => Ok(Self::VcacheFreq),
            other => Err(format!(
                "invalid scheduler profile `{other}` (expected balanced|performance|powersave|latency-rt|vcache-cache|vcache-freq)"
            )),
        }
    }

    /// Canonical CLI slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Performance => "performance",
            Self::Powersave => "powersave",
            Self::LatencyRt => "latency-rt",
            Self::VcacheCache => "vcache-cache",
            Self::VcacheFreq => "vcache-freq",
        }
    }

    /// Recommended scaling governor for this profile.
    pub const fn governor(self) -> &'static str {
        match self {
            Self::Balanced | Self::VcacheCache | Self::VcacheFreq => "schedutil",
            Self::Performance | Self::LatencyRt => "performance",
            Self::Powersave => "powersave",
        }
    }

    /// Recommended EPP mode for this profile.
    pub const fn epp(self) -> EppMode {
        match self {
            Self::Balanced => EppMode::BalancePerformance,
            Self::Performance | Self::LatencyRt | Self::VcacheFreq => EppMode::Performance,
            Self::Powersave => EppMode::Power,
            Self::VcacheCache => EppMode::BalancePerformance,
        }
    }

    /// Optional AMD 3D V-Cache bias for this profile.
    pub const fn x3d_mode(self) -> Option<X3dMode> {
        match self {
            Self::VcacheCache => Some(X3dMode::Cache),
            Self::VcacheFreq | Self::Performance | Self::LatencyRt => Some(X3dMode::Frequency),
            Self::Balanced | Self::Powersave => Some(X3dMode::Auto),
        }
    }
}

/// Asymmetric core class reported for a logical CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuClass {
    VCache,
    Frequency,
    Performance,
    Efficiency,
    LowPowerEfficiency,
    Unknown,
}

impl CpuClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VCache => "vcache",
            Self::Frequency => "frequency",
            Self::Performance => "performance",
            Self::Efficiency => "efficiency",
            Self::LowPowerEfficiency => "low-power-efficiency",
            Self::Unknown => "unknown",
        }
    }
}

/// Read-only snapshot of one logical CPU under `/sys/devices/system/cpu/cpuN/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    pub cpu_id: u32,
    pub scaling_driver: Option<String>,
    pub governor: Option<String>,
    pub epp: Option<String>,
    pub available_governors: Vec<String>,
    pub available_epp: Vec<String>,
    pub core_type: CpuClass,
    pub cur_freq_khz: Option<u64>,
    pub min_freq_khz: Option<u64>,
    pub max_freq_khz: Option<u64>,
    pub capacity: Option<u32>,
    pub l3_cache_kb: Option<u64>,
}

/// Aggregated host CPU topology and scheduler state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuTopologySummary {
    pub cpus: Vec<CpuInfo>,
    pub amd_x3d_mode: Option<X3dMode>,
    pub amd_pstate_status: Option<String>,
    pub rt_isolated_cpus: Option<String>,
}

impl CpuTopologySummary {
    /// Encode topology summary as a structured JSON value.
    pub fn to_json(&self) -> json::Value {
        let cpu_vals: Vec<json::Value> = self
            .cpus
            .iter()
            .map(|c| {
                json::Value::obj([
                    ("cpu_id", json::Value::Int(i64::from(c.cpu_id))),
                    ("core_type", json::Value::str(c.core_type.as_str())),
                    (
                        "scaling_driver",
                        c.scaling_driver
                            .as_deref()
                            .map_or(json::Value::Null, json::Value::str),
                    ),
                    (
                        "governor",
                        c.governor
                            .as_deref()
                            .map_or(json::Value::Null, json::Value::str),
                    ),
                    (
                        "epp",
                        c.epp.as_deref().map_or(json::Value::Null, json::Value::str),
                    ),
                    (
                        "cur_freq_khz",
                        c.cur_freq_khz
                            .and_then(|v| i64::try_from(v).ok())
                            .map_or(json::Value::Null, json::Value::Int),
                    ),
                    (
                        "max_freq_khz",
                        c.max_freq_khz
                            .and_then(|v| i64::try_from(v).ok())
                            .map_or(json::Value::Null, json::Value::Int),
                    ),
                    (
                        "capacity",
                        c.capacity
                            .map_or(json::Value::Null, |v| json::Value::Int(i64::from(v))),
                    ),
                    (
                        "l3_cache_kb",
                        c.l3_cache_kb
                            .and_then(|v| i64::try_from(v).ok())
                            .map_or(json::Value::Null, json::Value::Int),
                    ),
                ])
            })
            .collect();

        json::Value::obj([
            ("cpu_count", json::Value::Int(self.cpus.len() as i64)),
            (
                "amd_x3d_mode",
                self.amd_x3d_mode
                    .map_or(json::Value::Null, |m| json::Value::str(m.as_str())),
            ),
            (
                "amd_pstate_status",
                self.amd_pstate_status
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
            (
                "rt_isolated_cpus",
                self.rt_isolated_cpus
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
            ("cpus", json::Value::Array(cpu_vals)),
        ])
    }
}

/// One validated sysfs write included in a [`CpuApplyPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuSysfsWrite {
    pub path: String,
    pub value: String,
}

/// Validated, plan-first CPU tuning plan routed through [`ElevationBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuApplyPlan {
    pub description: String,
    pub writes: Vec<CpuSysfsWrite>,
    pub elevated: ElevatedCommand,
    pub dry_run: bool,
}

impl CpuApplyPlan {
    /// Render plan as structured JSON (never leaks secrets or raw environment).
    pub fn to_json(&self) -> json::Value {
        let writes: Vec<json::Value> = self
            .writes
            .iter()
            .map(|w| {
                json::Value::obj([
                    ("path", json::Value::str(&w.path)),
                    ("value", json::Value::str(&w.value)),
                ])
            })
            .collect();
        let argv: Vec<json::Value> = self.elevated.argv.iter().map(json::Value::str).collect();
        json::Value::obj([
            ("description", json::Value::str(&self.description)),
            ("dry_run", json::Value::Bool(self.dry_run)),
            (
                "backend",
                json::Value::str(backend_slug(self.elevated.backend)),
            ),
            (
                "polkit_action",
                self.elevated
                    .polkit_action_id
                    .map_or(json::Value::Null, json::Value::str),
            ),
            ("argv", json::Value::Array(argv)),
            ("writes", json::Value::Array(writes)),
        ])
    }
}

/// Parse a Linux CPU range list such as `"0-3,8,10-11"` with strict bounds.
pub fn parse_cpu_list(spec: &str) -> Result<Vec<u32>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(String::from("CPU list cannot be empty"));
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            return Err(format!("empty segment in CPU list `{spec}`"));
        }
        if let Some((lo_s, hi_s)) = tok.split_once('-') {
            let lo: u32 = lo_s
                .parse()
                .map_err(|_| format!("invalid CPU id `{lo_s}` in `{spec}`"))?;
            let hi: u32 = hi_s
                .parse()
                .map_err(|_| format!("invalid CPU id `{hi_s}` in `{spec}`"))?;
            if lo > hi {
                return Err(format!("reversed CPU range `{lo}-{hi}` in `{spec}`"));
            }
            for id in lo..=hi {
                if out.len() >= MAX_CPU_LIST_LEN {
                    return Err(format!("CPU list exceeds maximum {MAX_CPU_LIST_LEN} CPUs"));
                }
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        } else {
            let id: u32 = tok
                .parse()
                .map_err(|_| format!("invalid CPU id `{tok}` in `{spec}`"))?;
            if out.len() >= MAX_CPU_LIST_LEN {
                return Err(format!("CPU list exceeds maximum {MAX_CPU_LIST_LEN} CPUs"));
            }
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// Parse a whitespace-delimited token list from sysfs.
pub fn parse_token_list(text: &str) -> Vec<String> {
    text.split_whitespace().map(String::from).collect()
}

/// Parse an unsigned integer from a sysfs attribute (e.g. `scaling_cur_freq`).
pub fn parse_cpufreq_u64(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

/// Parse a cache size string like `"98304K"` or `"32768K"` into KiB.
pub fn parse_cache_size_kb(text: &str) -> Option<u64> {
    let s = text.trim();
    if let Some(k) = s.strip_suffix('K').or_else(|| s.strip_suffix('k')) {
        return k.parse::<u64>().ok();
    }
    if let Some(m) = s.strip_suffix('M').or_else(|| s.strip_suffix('m')) {
        return m.parse::<u64>().ok()?.checked_mul(1024);
    }
    s.parse::<u64>().ok()
}

/// Validate that a sysfs CPU control path stays strictly within allowed CPU/X3D roots.
pub fn validate_sysfs_cpu_path(path: &str) -> Result<(), String> {
    let allowed = path.starts_with("/sys/devices/system/cpu/")
        || path.starts_with("/sys/bus/platform/drivers/amd_x3d_vcache/");
    if !allowed {
        return Err(format!(
            "refusing non-CPU sysfs path `{path}` (must start with /sys/devices/system/cpu/ or /sys/bus/platform/drivers/amd_x3d_vcache/)"
        ));
    }
    if path.contains("..") || path.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(format!(
            "invalid characters or traversal in sysfs path `{path}`"
        ));
    }
    Ok(())
}

fn read_trimmed(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn classify_core_type(raw_type: Option<&str>, l3_kb: Option<u64>) -> CpuClass {
    if let Some(t) = raw_type {
        match t.trim().to_ascii_lowercase().as_str() {
            "vcache" | "3d-vcache" => return CpuClass::VCache,
            "freq" | "frequency" => return CpuClass::Frequency,
            "performance" | "p-core" | "core" => return CpuClass::Performance,
            "efficiency" | "e-core" | "atom" => return CpuClass::Efficiency,
            "low-power-efficiency" | "lp-e" | "lpe" => return CpuClass::LowPowerEfficiency,
            _ => {}
        }
    }
    // Heuristic for dual-CCD AMD X3D chips when kernel exposes per-CCD L3 size (e.g. 96 MiB vs 32 MiB).
    if let Some(kb) = l3_kb {
        if kb >= 65_536 {
            return CpuClass::VCache;
        }
        if kb > 0 && kb <= 49_152 {
            return CpuClass::Frequency;
        }
    }
    CpuClass::Unknown
}

fn read_l3_cache_kb(cpu_dir: &Path) -> Option<u64> {
    let cache_dir = cpu_dir.join("cache");
    let entries = fs::read_dir(cache_dir).ok()?;
    for entry in entries.flatten() {
        let idx_dir = entry.path();
        if read_trimmed(&idx_dir.join("level")).as_deref() == Some("3")
            && let Some(size_str) = read_trimmed(&idx_dir.join("size"))
        {
            return parse_cache_size_kb(&size_str);
        }
    }
    None
}

/// Inspect CPU topology, cpufreq/EPP state, and AMD 3D V-Cache mode from `sysfs_root`.
pub fn inspect_cpu_topology(sysfs_root: &Path) -> CpuTopologySummary {
    let cpu_root = sysfs_root.join("devices/system/cpu");
    let mut cpu_ids = Vec::new();
    if let Ok(entries) = fs::read_dir(&cpu_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(rest) = name_str.strip_prefix("cpu")
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
                && let Ok(id) = rest.parse::<u32>()
            {
                cpu_ids.push(id);
            }
        }
    }
    cpu_ids.sort_unstable();

    let mut cpus = Vec::with_capacity(cpu_ids.len());
    for id in cpu_ids {
        let cpu_dir = cpu_root.join(format!("cpu{id}"));
        let cpufreq = cpu_dir.join("cpufreq");
        let l3_cache_kb = read_l3_cache_kb(&cpu_dir);
        let core_type_raw = read_trimmed(&cpu_dir.join("core_type"));
        let core_type = classify_core_type(core_type_raw.as_deref(), l3_cache_kb);
        let available_governors = read_trimmed(&cpufreq.join("scaling_available_governors"))
            .map(|s| parse_token_list(&s))
            .unwrap_or_default();
        let available_epp = read_trimmed(&cpufreq.join("energy_performance_available_preferences"))
            .map(|s| parse_token_list(&s))
            .unwrap_or_default();
        cpus.push(CpuInfo {
            cpu_id: id,
            scaling_driver: read_trimmed(&cpufreq.join("scaling_driver")),
            governor: read_trimmed(&cpufreq.join("scaling_governor")),
            epp: read_trimmed(&cpufreq.join("energy_performance_preference")),
            available_governors,
            available_epp,
            core_type,
            cur_freq_khz: read_trimmed(&cpufreq.join("scaling_cur_freq"))
                .and_then(|s| parse_cpufreq_u64(&s)),
            min_freq_khz: read_trimmed(&cpufreq.join("scaling_min_freq"))
                .and_then(|s| parse_cpufreq_u64(&s)),
            max_freq_khz: read_trimmed(&cpufreq.join("scaling_max_freq"))
                .and_then(|s| parse_cpufreq_u64(&s)),
            capacity: read_trimmed(&cpu_dir.join("cpu_capacity"))
                .and_then(|s| s.parse::<u32>().ok()),
            l3_cache_kb,
        });
    }

    let amd_x3d_mode = read_trimmed(
        &sysfs_root.join("bus/platform/drivers/amd_x3d_vcache/AMDI0101:00/amd_x3d_mode"),
    )
    .and_then(|s| X3dMode::parse(&s).ok());
    let amd_pstate_status = read_trimmed(&cpu_root.join("amd_pstate/status"));
    let rt_isolated_cpus = read_trimmed(&cpu_root.join("isolated"));

    CpuTopologySummary {
        cpus,
        amd_x3d_mode,
        amd_pstate_status,
        rt_isolated_cpus,
    }
}

/// Build an [`ElevationBroker`]-validated plan from validated sysfs writes.
fn finalize_cpu_plan(
    description: String,
    writes: Vec<CpuSysfsWrite>,
    exe: &str,
    cli_args: Vec<String>,
    broker: ElevationBroker,
) -> Result<CpuApplyPlan, String> {
    if writes.is_empty() {
        return Err(String::from("CPU apply plan produced zero sysfs writes"));
    }
    let mut targets = Vec::with_capacity(writes.len());
    for w in &writes {
        validate_sysfs_cpu_path(&w.path)?;
        targets.push(TargetPath::regular_path(&w.path));
    }
    let req = CommandRequest {
        action: Action::CpuTune,
        executable: exe.to_string(),
        args: cli_args,
        targets,
        extra_env: BTreeMap::new(),
    };
    let elevated = broker
        .plan(&req)
        .map_err(|e| format!("elevation broker refused cpu plan: {e}"))?;
    Ok(CpuApplyPlan {
        description,
        writes,
        elevated,
        dry_run: broker.dry_run,
    })
}

/// Build a validated `ElevationBroker` plan for setting `amd_x3d_mode`.
pub fn plan_set_x3d_mode(
    mode: X3dMode,
    exe: &str,
    broker: ElevationBroker,
) -> Result<CpuApplyPlan, String> {
    let writes = vec![CpuSysfsWrite {
        path: AMD_X3D_MODE_SYSFS_PATH.to_string(),
        value: mode.as_str().to_string(),
    }];
    let args = vec![
        "cpu".to_string(),
        "x3d-mode".to_string(),
        "--mode".to_string(),
        mode.as_str().to_string(),
    ];
    finalize_cpu_plan(
        format!("set AMD 3D V-Cache mode to {}", mode.as_str()),
        writes,
        exe,
        args,
        broker,
    )
}

fn format_cpu_list(ids: &[u32]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < ids.len() {
        let start = ids[i];
        let mut end = start;
        while i + 1 < ids.len() && ids[i + 1] == end.saturating_add(1) {
            i += 1;
            end = ids[i];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}-{end}"));
        }
        i += 1;
    }
    out
}

fn normalized_cpu_ids(cpu_ids: &[u32]) -> Vec<u32> {
    let mut sorted = cpu_ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
}

/// Build a validated `ElevationBroker` plan for setting Energy Performance Preference (EPP).
///
/// Fails closed if any target CPU is RT-isolated and `epp != EppMode::Performance`.
pub fn plan_set_epp(
    epp: EppMode,
    cpu_ids: &[u32],
    rt_isolated: &[u32],
    exe: &str,
    broker: ElevationBroker,
) -> Result<CpuApplyPlan, String> {
    if cpu_ids.is_empty() {
        return Err(String::from("at least one CPU id is required for set-epp"));
    }
    let sorted_ids = normalized_cpu_ids(cpu_ids);
    if epp != EppMode::Performance {
        for id in &sorted_ids {
            if rt_isolated.contains(id) {
                return Err(format!(
                    "refusing to set non-performance EPP `{}` on RT-isolated cpu{id}",
                    epp.as_str()
                ));
            }
        }
    }
    let writes: Vec<CpuSysfsWrite> = sorted_ids
        .iter()
        .map(|id| CpuSysfsWrite {
            path: format!("/sys/devices/system/cpu/cpu{id}/cpufreq/energy_performance_preference"),
            value: epp.as_str().to_string(),
        })
        .collect();
    let args = vec![
        "cpu".to_string(),
        "set-epp".to_string(),
        "--value".to_string(),
        epp.as_str().to_string(),
        "--cpus".to_string(),
        format_cpu_list(&sorted_ids),
    ];
    finalize_cpu_plan(
        format!("set EPP={} on {} CPU(s)", epp.as_str(), sorted_ids.len()),
        writes,
        exe,
        args,
        broker,
    )
}

/// Build a validated `ElevationBroker` plan for applying a [`SchedulerProfile`].
pub fn plan_apply_profile(
    profile: SchedulerProfile,
    epp_override: Option<EppMode>,
    cpu_ids: &[u32],
    rt_isolated: &[u32],
    exe: &str,
    broker: ElevationBroker,
) -> Result<CpuApplyPlan, String> {
    if cpu_ids.is_empty() {
        return Err(String::from(
            "at least one CPU id is required for profile apply",
        ));
    }
    let sorted_ids = normalized_cpu_ids(cpu_ids);
    // Fail closed if a non-RT profile targets RT-isolated cores.
    if profile != SchedulerProfile::LatencyRt {
        for id in &sorted_ids {
            if rt_isolated.contains(id) {
                return Err(format!(
                    "refusing to apply profile `{}` to RT-isolated cpu{id}",
                    profile.as_str()
                ));
            }
        }
    }
    let epp = epp_override.unwrap_or_else(|| profile.epp());
    if profile == SchedulerProfile::LatencyRt && epp != EppMode::Performance {
        for id in &sorted_ids {
            if rt_isolated.contains(id) {
                return Err(format!(
                    "refusing non-performance EPP override `{}` for latency-rt on RT-isolated cpu{id}",
                    epp.as_str()
                ));
            }
        }
    }
    let mut writes = Vec::with_capacity(sorted_ids.len() * 2 + 1);
    for id in &sorted_ids {
        writes.push(CpuSysfsWrite {
            path: format!("/sys/devices/system/cpu/cpu{id}/cpufreq/scaling_governor"),
            value: profile.governor().to_string(),
        });
        writes.push(CpuSysfsWrite {
            path: format!("/sys/devices/system/cpu/cpu{id}/cpufreq/energy_performance_preference"),
            value: epp.as_str().to_string(),
        });
    }
    if let Some(x3d) = profile.x3d_mode() {
        writes.push(CpuSysfsWrite {
            path: AMD_X3D_MODE_SYSFS_PATH.to_string(),
            value: x3d.as_str().to_string(),
        });
    }
    let args = vec![
        "cpu".to_string(),
        "profile".to_string(),
        "--name".to_string(),
        profile.as_str().to_string(),
        "--epp".to_string(),
        epp.as_str().to_string(),
        "--cpus".to_string(),
        format_cpu_list(&sorted_ids),
    ];
    finalize_cpu_plan(
        format!(
            "apply scheduler profile `{}` (governor={}, epp={}) to {} CPU(s)",
            profile.as_str(),
            profile.governor(),
            epp.as_str(),
            sorted_ids.len()
        ),
        writes,
        exe,
        args,
        broker,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privilege::EnvProbe;

    fn test_broker(dry_run: bool) -> ElevationBroker {
        ElevationBroker::new(
            EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: true,
                has_run0: false,
                has_sudo: false,
            },
            dry_run,
        )
    }

    #[test]
    fn parses_modes_profiles_and_cpu_lists_fail_closed() {
        assert_eq!(
            parse_cpu_list("0-3,8,10-11"),
            Ok(vec![0, 1, 2, 3, 8, 10, 11])
        );
        assert_eq!(parse_cpu_list("4,2,4"), Ok(vec![2, 4]));
        assert!(parse_cpu_list("").is_err());
        assert!(parse_cpu_list("5-2").is_err());
        assert!(parse_cpu_list("0,,2").is_err());
        assert!(parse_cpu_list("abc").is_err());

        assert_eq!(
            EppMode::parse("balance_performance"),
            Ok(EppMode::BalancePerformance)
        );
        assert!(EppMode::parse("turbo-max").is_err());
        assert_eq!(X3dMode::parse("cache"), Ok(X3dMode::Cache));
        assert_eq!(X3dMode::parse("frequency"), Ok(X3dMode::Frequency));
        assert!(X3dMode::parse("invalid").is_err());
        assert_eq!(
            SchedulerProfile::parse("latency-rt"),
            Ok(SchedulerProfile::LatencyRt)
        );
        assert!(SchedulerProfile::parse("unknown").is_err());

        assert_eq!(parse_cache_size_kb("98304K"), Some(98_304));
        assert_eq!(parse_cache_size_kb("32M"), Some(32_768));
        assert!(validate_sysfs_cpu_path(AMD_X3D_MODE_SYSFS_PATH).is_ok());
        assert!(validate_sysfs_cpu_path("/sys/devices/system/cpu/../../etc/passwd").is_err());
        assert!(validate_sysfs_cpu_path("/etc/shadow").is_err());
    }

    #[test]
    fn inspects_synthetic_9950x3d_sysfs_and_plans_via_elevation_broker() {
        let base = std::env::temp_dir().join(format!(
            "elysian-cpu-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cpu_root = base.join("devices/system/cpu");
        for (id, l3, gov, epp, cap) in [
            (0, "98304K", "schedutil", "balance_performance", "1024"),
            (8, "32768K", "performance", "performance", "1024"),
        ] {
            let dir = cpu_root.join(format!("cpu{id}"));
            fs::create_dir_all(dir.join("cpufreq")).unwrap();
            fs::create_dir_all(dir.join("cache/index3")).unwrap();
            fs::write(dir.join("cpufreq/scaling_driver"), "amd-pstate-epp\n").unwrap();
            fs::write(dir.join("cpufreq/scaling_governor"), format!("{gov}\n")).unwrap();
            fs::write(
                dir.join("cpufreq/energy_performance_preference"),
                format!("{epp}\n"),
            )
            .unwrap();
            fs::write(dir.join("cpufreq/scaling_cur_freq"), "5500000\n").unwrap();
            fs::write(dir.join("cpufreq/scaling_max_freq"), "5750000\n").unwrap();
            fs::write(dir.join("cpu_capacity"), format!("{cap}\n")).unwrap();
            fs::write(dir.join("cache/index3/level"), "3\n").unwrap();
            fs::write(dir.join("cache/index3/size"), format!("{l3}\n")).unwrap();
        }
        fs::create_dir_all(cpu_root.join("amd_pstate")).unwrap();
        fs::write(cpu_root.join("amd_pstate/status"), "active\n").unwrap();
        fs::write(cpu_root.join("isolated"), "8\n").unwrap();
        let x3d_dir = base.join("bus/platform/drivers/amd_x3d_vcache/AMDI0101:00");
        fs::create_dir_all(&x3d_dir).unwrap();
        fs::write(x3d_dir.join("amd_x3d_mode"), "cache\n").unwrap();

        let summary = inspect_cpu_topology(&base);
        assert_eq!(summary.cpus.len(), 2);
        assert_eq!(summary.amd_x3d_mode, Some(X3dMode::Cache));
        assert_eq!(summary.amd_pstate_status.as_deref(), Some("active"));
        assert_eq!(summary.rt_isolated_cpus.as_deref(), Some("8"));
        assert_eq!(summary.cpus[0].core_type, CpuClass::VCache);
        assert_eq!(summary.cpus[1].core_type, CpuClass::Frequency);

        let rendered = summary.to_json().to_pretty_string();
        assert!(rendered.contains("\"vcache\""));
        assert!(rendered.contains("\"frequency\""));
        assert!(rendered.contains("\"amd_x3d_mode\": \"cache\""));

        let broker = test_broker(true);
        let x3d_plan =
            plan_set_x3d_mode(X3dMode::Frequency, "/nix/store/x/bin/elysian-realm", broker)
                .expect("x3d plan must succeed");
        assert_eq!(
            x3d_plan.elevated.polkit_action_id,
            Some("moe.dabney.elysian.cpu.tune")
        );
        assert_eq!(x3d_plan.writes[0].value, "frequency");

        let epp_plan = plan_set_epp(
            EppMode::BalancePower,
            &[3, 1, 0, 2, 1],
            &[8],
            "/nix/store/x/bin/elysian-realm",
            broker,
        )
        .expect("epp plan must succeed");
        assert_eq!(epp_plan.writes.len(), 4);
        assert!(
            epp_plan
                .elevated
                .argv
                .windows(2)
                .any(|w| w == ["--cpus", "0-3"])
        );

        // Non-performance EPP targeting RT-isolated cpu8 must fail closed.
        let epp_rt_conflict = plan_set_epp(
            EppMode::BalancePower,
            &[0, 8],
            &[8],
            "/nix/store/x/bin/elysian-realm",
            broker,
        );
        assert!(epp_rt_conflict.is_err());

        // Performance EPP on RT-isolated cpu8 is allowed.
        let epp_rt_ok = plan_set_epp(
            EppMode::Performance,
            &[8],
            &[8],
            "/nix/store/x/bin/elysian-realm",
            broker,
        );
        assert!(epp_rt_ok.is_ok());

        // Non-RT profile targeting RT-isolated cpu8 must fail closed.
        let rt_conflict = plan_apply_profile(
            SchedulerProfile::Powersave,
            None,
            &[0, 8],
            &[8],
            "/nix/store/x/bin/elysian-realm",
            broker,
        );
        assert!(rt_conflict.is_err());

        // LatencyRt with non-performance EPP override on RT-isolated cpu8 must fail closed.
        let rt_override_conflict = plan_apply_profile(
            SchedulerProfile::LatencyRt,
            Some(EppMode::Power),
            &[8],
            &[8],
            "/nix/store/x/bin/elysian-realm",
            broker,
        );
        assert!(rt_override_conflict.is_err());

        // LatencyRt profile may configure RT-isolated cpu8.
        let rt_ok = plan_apply_profile(
            SchedulerProfile::LatencyRt,
            None,
            &[8],
            &[8],
            "/nix/store/x/bin/elysian-realm",
            broker,
        )
        .expect("latency-rt profile must allow RT-isolated core");
        assert_eq!(rt_ok.writes.len(), 3);
        assert!(rt_ok.elevated.argv.windows(2).any(|w| w == ["--cpus", "8"]));

        // Shell executable must be rejected by ElevationBroker.
        let shell_err = plan_set_x3d_mode(X3dMode::Auto, "/bin/sh", broker);
        assert!(shell_err.is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
