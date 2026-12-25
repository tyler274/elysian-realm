//! Declarative, plan-first ZFS & multi-pool storage provisioner.
//!
//! Pure-Rust port of the reference `provisioner.py` with identical safety
//! invariants:
//! - Dry-run by default; destructive execution requires `--apply --yes-erase-disks`.
//! - Refuses inline secret fields inside JSON specs.
//! - Refuses ZVOL swap unless explicitly overridden with `--allow-unsafe-zvol-swap`.
//! - Native OpenZFS `aes-256-gcm` encryption (`passphrase`/`raw`).
//! - Mirrored FAT32 Stage-1 ESPs for PhiLia093 Boot-on-ZFS.
//! - Deadlock-free Tier-0 `zswap` + Tier-1 encrypted raw/RAID1 swap + optional
//!   encrypted XFS `/nix/var/nix/builds` scratch.

use crate::json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;

pub const SCHEMA_VERSION: i64 = 1;
pub const FLASH_ASHIFT_MIN: i64 = 9;
pub const FLASH_ASHIFT_FLOOR: i64 = 12;
pub const FLASH_ASHIFT_MAX: i64 = 16;
pub const VALID_TOPOLOGIES: &[&str] = &["single", "mirror", "raidz1", "raidz2", "raidz3"];
pub const VALID_CANMOUNT: &[&str] = &["on", "noauto", "off"];
pub const VALID_KEYFORMATS: &[&str] = &["passphrase", "raw"];
pub const VALID_SWAP_BACKENDS: &[&str] = &["partition", "mdadm-raid1", "zvol"];
pub const VALID_SWAP_ENCRYPTIONS: &[&str] = &["dm-crypt", "luks2"];

/// Field names rejected anywhere inside a storage specification.
pub const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "passphrase",
    "password",
    "key",
    "raw_key",
    "key_material",
    "key_bytes",
    "key_hex",
    "key_b64",
    "secret",
    "luks_passphrase",
];

/// PhiLia093 Stage-1 paths replicated on every mirrored FAT32 ESP.
pub const SPROUT_STAGE1_PATHS: &[&str] = &["EFI/sprout/sproutx64.efi", "EFI/BOOT/BOOTX64.EFI"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionError(pub String);

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProvisionError {}

/// NVMe namespace geometry (`lbads` exponent and decoded `NPWG` block count).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeGeometry {
    pub lbads: u8,
    pub npwg_blocks: u32,
}

fn ceil_log2_u64(value: u64) -> u8 {
    if value <= 1 {
        0
    } else {
        (64 - (value - 1).leading_zeros()) as u8
    }
}

/// Compute the flash-aware OpenZFS `ashift` from NVMe `lbads` and `NPWG`,
/// enforcing the `ashift=12` floor and `ashift=16` cap.
pub fn recommended_ashift_from_lbads_npwg(
    lbads: u8,
    npwg_blocks: u32,
) -> Result<i64, ProvisionError> {
    if !(FLASH_ASHIFT_MIN as u8..=FLASH_ASHIFT_MAX as u8).contains(&lbads) {
        return Err(ProvisionError(format!(
            "invalid NVMe lbads {lbads} (expected {FLASH_ASHIFT_MIN}..={FLASH_ASHIFT_MAX})"
        )));
    }
    let lba_bytes = 1u64 << lbads;
    let granularity = if npwg_blocks == 0 {
        1u64
    } else {
        u64::from(npwg_blocks)
    };
    let pref_bytes = lba_bytes
        .checked_mul(granularity)
        .ok_or_else(|| ProvisionError("NVMe NPWG byte size overflow".into()))?;
    let raw = i64::from(ceil_log2_u64(pref_bytes));
    Ok(raw.clamp(FLASH_ASHIFT_FLOOR, FLASH_ASHIFT_MAX))
}

/// Derive `(lbads, npwg_blocks)` from Linux sysfs queue byte values.
pub fn nvme_geometry_from_sysfs_sizes(
    logical_bs: u64,
    physical_bs: u64,
    min_io_bytes: u64,
) -> Result<NvmeGeometry, ProvisionError> {
    if logical_bs == 0 || !logical_bs.is_power_of_two() {
        return Err(ProvisionError(format!(
            "invalid logical_block_size {logical_bs} (must be power of two)"
        )));
    }
    let lbads = logical_bs.trailing_zeros() as u8;
    if !(FLASH_ASHIFT_MIN as u8..=FLASH_ASHIFT_MAX as u8).contains(&lbads) {
        return Err(ProvisionError(format!(
            "logical_block_size {logical_bs} yields out-of-range lbads {lbads}"
        )));
    }
    let pref = physical_bs.max(min_io_bytes);
    let npwg_u64 = if pref <= logical_bs {
        1
    } else {
        pref.div_ceil(logical_bs)
    };
    let npwg_blocks = u32::try_from(npwg_u64)
        .map_err(|_| ProvisionError("sysfs NPWG block count overflow".into()))?;
    Ok(NvmeGeometry { lbads, npwg_blocks })
}

/// Derive the recommended `ashift` (floored at `12`) from sysfs queue byte values.
pub fn derive_disk_ashift_from_sysfs(
    logical_bs: u64,
    physical_bs: u64,
    min_io_bytes: u64,
) -> Result<i64, ProvisionError> {
    let geom = nvme_geometry_from_sysfs_sizes(logical_bs, physical_bs, min_io_bytes)?;
    recommended_ashift_from_lbads_npwg(geom.lbads, geom.npwg_blocks)
}

fn base_block_dev_name(dev_name: &str) -> &str {
    if dev_name.starts_with("nvme") {
        if let Some((prefix, part)) = dev_name.rsplit_once('p')
            && !prefix.is_empty()
            && !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
        {
            return prefix;
        }
        return dev_name;
    }
    dev_name.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// Best-effort read of NVMe `lbads`/`NPWG` equivalent values from `/sys/block/<dev>/queue`.
/// Returns `None` for non-`/dev/` paths, traversal attempts, or missing sysfs nodes.
pub fn probe_nvme_geometry_sysfs(disk: &str) -> Option<NvmeGeometry> {
    if !disk.starts_with("/dev/")
        || disk.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
        || disk.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    let resolved = fs::canonicalize(disk).unwrap_or_else(|_| Path::new(disk).to_path_buf());
    let dev_name = resolved.file_name()?.to_str()?;
    let direct = Path::new("/sys/block").join(dev_name).join("queue");
    let queue_dir = if direct.is_dir() {
        direct
    } else {
        let base = base_block_dev_name(dev_name);
        if base.is_empty() {
            return None;
        }
        let fallback = Path::new("/sys/block").join(base).join("queue");
        if !fallback.is_dir() {
            return None;
        }
        fallback
    };
    let read_u64 = |name: &str| -> Option<u64> {
        fs::read_to_string(queue_dir.join(name))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    let logical_bs = read_u64("logical_block_size")?;
    let physical_bs = read_u64("physical_block_size").unwrap_or(logical_bs);
    let min_io = read_u64("minimum_io_size").unwrap_or(0);
    nvme_geometry_from_sysfs_sizes(logical_bs, physical_bs, min_io).ok()
}

fn parse_nvme_geometry_entry(val: &Value, ctx: &str) -> Result<NvmeGeometry, ProvisionError> {
    let obj = val
        .as_object()
        .ok_or_else(|| ProvisionError(format!("{ctx}: must be an object")))?;
    let lbads_i = obj
        .get("lbads")
        .and_then(Value::as_i64)
        .ok_or_else(|| ProvisionError(format!("{ctx}: missing integer field 'lbads'")))?;
    let lbads = u8::try_from(lbads_i).map_err(|_| {
        ProvisionError(format!(
            "{ctx}: invalid lbads {lbads_i} (expected {FLASH_ASHIFT_MIN}..={FLASH_ASHIFT_MAX})"
        ))
    })?;
    let npwg_i = obj
        .get("npwg_blocks")
        .or_else(|| obj.get("npwg"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let npwg_blocks = u32::try_from(npwg_i)
        .map_err(|_| ProvisionError(format!("{ctx}: npwg_blocks must be in [0, u32::MAX]")))?;
    // Validate lbads eagerly.
    let _ = recommended_ashift_from_lbads_npwg(lbads, npwg_blocks)?;
    Ok(NvmeGeometry { lbads, npwg_blocks })
}

fn parse_pool_nvme_geometry(val: Option<&Value>, ctx: &str) -> Result<Option<i64>, ProvisionError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let mut best = FLASH_ASHIFT_FLOOR;
    if let Some(arr) = v.as_array() {
        if arr.is_empty() {
            return Err(ProvisionError(format!(
                "{ctx}.nvme_geometry: array must not be empty"
            )));
        }
        for (i, item) in arr.iter().enumerate() {
            let g = parse_nvme_geometry_entry(item, &format!("{ctx}.nvme_geometry[{i}]"))?;
            let rec = recommended_ashift_from_lbads_npwg(g.lbads, g.npwg_blocks)?;
            if rec > best {
                best = rec;
            }
        }
    } else {
        let g = parse_nvme_geometry_entry(v, &format!("{ctx}.nvme_geometry"))?;
        best = recommended_ashift_from_lbads_npwg(g.lbads, g.npwg_blocks)?;
    }
    Ok(Some(best))
}

fn min_disks_for(topology: &str) -> Option<usize> {
    match topology {
        "single" => Some(1),
        "mirror" => Some(2),
        "raidz1" => Some(3),
        "raidz2" => Some(4),
        "raidz3" => Some(5),
        _ => None,
    }
}

/// Return the kernel/udev partition path for `disk` and 1-based `part_num`.
pub fn partition_path(disk: &str, part_num: usize) -> Result<String, ProvisionError> {
    partition_path_for(disk, part_num, false)
}

/// Return the partition path for either a `/dev/...` block device or (when
/// `allow_image_files` is true) a file-backed disk image.
pub fn partition_path_for(
    disk: &str,
    part_num: usize,
    allow_image_files: bool,
) -> Result<String, ProvisionError> {
    if part_num < 1 {
        return Err(ProvisionError(format!(
            "partition number must be >= 1, got {part_num}"
        )));
    }
    if disk.is_empty() || disk.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(ProvisionError(format!("invalid disk path: {disk:?}")));
    }
    if disk.split('/').any(|seg| seg == "..") {
        return Err(ProvisionError(format!(
            "disk path must not contain '..': {disk:?}"
        )));
    }
    if !disk.starts_with("/dev/") {
        if !allow_image_files {
            return Err(ProvisionError(format!(
                "disk path must start with /dev/: {disk:?}"
            )));
        }
        return Ok(format!("{disk}#part{part_num}"));
    }
    if disk.starts_with("/dev/disk/") {
        return Ok(format!("{disk}-part{part_num}"));
    }
    let base = disk.rsplit('/').next().unwrap_or(disk);
    if base.as_bytes().last().is_some_and(u8::is_ascii_digit) {
        Ok(format!("{disk}p{part_num}"))
    } else {
        Ok(format!("{disk}{part_num}"))
    }
}

fn is_valid_pool_name(name: &str) -> bool {
    let mut chars = name.bytes();
    matches!(chars.next(), Some(b) if b.is_ascii_alphabetic())
        && chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_dataset_name(pool: &str, name: &str) -> bool {
    let mut chars = name.bytes();
    let ok = matches!(chars.next(), Some(b) if b.is_ascii_alphanumeric())
        && chars
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'));
    ok && !name.contains("..")
        && !name.contains("//")
        && (name == pool || name.starts_with(&format!("{pool}/")))
}

fn is_valid_mapper_name(name: &str) -> bool {
    let mut chars = name.bytes();
    matches!(chars.next(), Some(b) if b.is_ascii_alphabetic())
        && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 16
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn validate_no_inline_secrets(val: &Value, path: &str) -> Result<(), ProvisionError> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let lowered = k.to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEYS.contains(&lowered.as_str()) {
                    return Err(ProvisionError(format!(
                        "forbidden inline secret field {path}.{k}: pass key material only via keylocation (prompt or file:///path)"
                    )));
                }
                validate_no_inline_secrets(v, &format!("{path}.{k}"))?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                validate_no_inline_secrets(item, &format!("{path}[{idx}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_keylocation(loc: &str, ctx: &str) -> Result<(), ProvisionError> {
    if loc.is_empty() {
        return Err(ProvisionError(format!(
            "{ctx}: keylocation must be a non-empty string"
        )));
    }
    if loc.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(ProvisionError(format!(
            "{ctx}: keylocation contains invalid control character"
        )));
    }
    if loc == "prompt" {
        return Ok(());
    }
    if let Some(rest) = loc.strip_prefix("file://") {
        if !rest.starts_with('/') || rest.len() < 2 {
            return Err(ProvisionError(format!(
                "{ctx}: invalid keylocation file path: {loc:?}"
            )));
        }
        if rest.split('/').any(|seg| seg == "..") {
            return Err(ProvisionError(format!(
                "{ctx}: keylocation must not contain '..': {loc:?}"
            )));
        }
        return Ok(());
    }
    Err(ProvisionError(format!(
        "{ctx}: keylocation must be 'prompt' or 'file:///absolute/path', got {loc:?}"
    )))
}

#[derive(Debug, Clone)]
struct EncryptionSpec {
    algorithm: String,
    keyformat: String,
    keylocation: String,
}

fn parse_encryption(
    val: Option<&Value>,
    ctx: &str,
) -> Result<Option<EncryptionSpec>, ProvisionError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let obj = v
        .as_object()
        .ok_or_else(|| ProvisionError(format!("{ctx}: encryption must be an object")))?;
    let algorithm = obj
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or("aes-256-gcm");
    if algorithm != "aes-256-gcm" {
        return Err(ProvisionError(format!(
            "{ctx}: unsupported encryption algorithm {algorithm:?} (expected 'aes-256-gcm')"
        )));
    }
    let keyformat = obj
        .get("keyformat")
        .and_then(Value::as_str)
        .ok_or_else(|| ProvisionError(format!("{ctx}: keyformat is required")))?;
    if !VALID_KEYFORMATS.contains(&keyformat) {
        return Err(ProvisionError(format!(
            "{ctx}: keyformat must be one of {VALID_KEYFORMATS:?}, got {keyformat:?}"
        )));
    }
    let keylocation = obj
        .get("keylocation")
        .and_then(Value::as_str)
        .ok_or_else(|| ProvisionError(format!("{ctx}: keylocation is required")))?;
    if keyformat == "raw" && keylocation == "prompt" {
        return Err(ProvisionError(format!(
            "{ctx}: keyformat='raw' requires keylocation='file:///...'"
        )));
    }
    validate_keylocation(keylocation, ctx)?;
    Ok(Some(EncryptionSpec {
        algorithm: algorithm.to_string(),
        keyformat: keyformat.to_string(),
        keylocation: keylocation.to_string(),
    }))
}

#[derive(Debug, Clone)]
pub struct PlannedCommand {
    pub step: String,
    pub phase: String,
    pub argv: Vec<String>,
    pub note: Option<String>,
}

impl PlannedCommand {
    pub fn to_json(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("step".into(), Value::str(&self.step));
        map.insert("phase".into(), Value::str(&self.phase));
        map.insert(
            "argv".into(),
            Value::Array(self.argv.iter().map(Value::str).collect()),
        );
        if let Some(note) = &self.note {
            map.insert("note".into(), Value::str(note));
        }
        Value::Object(map)
    }
}

#[derive(Debug, Clone)]
pub struct ProvisionPlan {
    pub mode: String,
    pub warnings: Vec<String>,
    pub disks: Vec<String>,
    pub commands: Vec<PlannedCommand>,
}

impl ProvisionPlan {
    pub fn to_json(&self) -> Value {
        Value::obj([
            ("schema_version", Value::Int(SCHEMA_VERSION)),
            ("mode", Value::str(&self.mode)),
            (
                "warnings",
                Value::Array(self.warnings.iter().map(Value::str).collect()),
            ),
            (
                "disks",
                Value::Array(self.disks.iter().map(Value::str).collect()),
            ),
            (
                "commands",
                Value::Array(self.commands.iter().map(PlannedCommand::to_json).collect()),
            ),
        ])
    }

    pub fn format_text(&self) -> String {
        let mut out = format!(
            "Elysian-Realm storage plan (mode={}, disks={}, commands={})\n",
            self.mode,
            self.disks.len(),
            self.commands.len()
        );
        for w in &self.warnings {
            out.push_str(&format!("WARNING: {w}\n"));
        }
        for (idx, cmd) in self.commands.iter().enumerate() {
            out.push_str(&format!(
                "  [{:02}] ({}/{}) {}\n",
                idx + 1,
                cmd.phase,
                cmd.step,
                cmd.argv.join(" ")
            ));
            if let Some(note) = &cmd.note {
                out.push_str(&format!("       # {note}\n"));
            }
        }
        out
    }
}

/// Options controlling plan generation.
#[derive(Debug, Clone)]
pub struct PlanOptions {
    pub allow_unsafe_zvol_swap: bool,
    pub allow_image_files: bool,
    pub bpool_size_mib: i64,
    pub mount_root: String,
    pub mode: String,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            allow_unsafe_zvol_swap: false,
            allow_image_files: false,
            bpool_size_mib: 2048,
            mount_root: "/mnt".into(),
            mode: "dry-run".into(),
        }
    }
}

struct PartEntry {
    number: usize,
    type_code: &'static str,
    label: String,
    size: String,
    role: String,
}

struct DatasetPlan {
    name: String,
    mountpoint: String,
    canmount: String,
    volsize: Option<String>,
    properties: BTreeMap<String, String>,
    encryption: Option<EncryptionSpec>,
}

struct PoolPlan {
    name: String,
    role: Option<String>,
    topology: String,
    disks: Vec<String>,
    boot: bool,
    post_boot_import: bool,
    ashift: i64,
    autotrim: String,
    cachefile: Option<String>,
    properties: BTreeMap<String, String>,
    encryption: Option<EncryptionSpec>,
    datasets: Vec<DatasetPlan>,
}

/// Validate `raw_spec` and construct a deterministic argv-only storage plan.
pub fn build_plan(raw_spec: &Value, opts: &PlanOptions) -> Result<ProvisionPlan, ProvisionError> {
    let root = raw_spec
        .as_object()
        .ok_or_else(|| ProvisionError("spec must be a JSON object".into()))?;
    validate_no_inline_secrets(raw_spec, "$")?;

    let version = root
        .get("schema_version")
        .and_then(Value::as_i64)
        .unwrap_or(SCHEMA_VERSION);
    if version != SCHEMA_VERSION {
        return Err(ProvisionError(format!(
            "unsupported schema_version {version} (expected {SCHEMA_VERSION})"
        )));
    }

    let pools_val = root
        .get("pools")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| ProvisionError("spec.pools must be a non-empty list".into()))?;

    let mut warnings = Vec::new();
    let mut seen_pools = BTreeSet::new();
    let mut pool_disks_seen = BTreeSet::new();
    let mut pools = Vec::new();
    let mut boot_pool_idx = None;

    for (idx, pval) in pools_val.iter().enumerate() {
        let ctx = format!("pools[{idx}]");
        let pobj = pval
            .as_object()
            .ok_or_else(|| ProvisionError(format!("{ctx}: must be an object")))?;
        let name = pobj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ProvisionError(format!("{ctx}: missing pool name")))?;
        if !is_valid_pool_name(name) {
            return Err(ProvisionError(format!("invalid ZFS pool name: {name:?}")));
        }
        if !seen_pools.insert(name.to_string()) {
            return Err(ProvisionError(format!(
                "{ctx}: duplicate pool name {name:?}"
            )));
        }

        let topology = pobj
            .get("topology")
            .and_then(Value::as_str)
            .ok_or_else(|| ProvisionError(format!("{ctx} ({name}): missing topology")))?;
        let min_req = min_disks_for(topology).ok_or_else(|| {
            ProvisionError(format!(
                "{ctx} ({name}): topology must be one of {VALID_TOPOLOGIES:?}, got {topology:?}"
            ))
        })?;

        let role = pobj
            .get("role")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let is_bpool = role.as_deref() == Some("bpool");
        let disks_arr = pobj
            .get("disks")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                ProvisionError(format!(
                    "{ctx} ({name}): disks must be a non-empty list of paths"
                ))
            })?;
        let mut disks = Vec::with_capacity(disks_arr.len());
        let mut local_disks = BTreeSet::new();
        for dv in disks_arr {
            let d = dv.as_str().ok_or_else(|| {
                ProvisionError(format!("{ctx} ({name}): disk path must be a string"))
            })?;
            if d.is_empty() || d.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
                return Err(ProvisionError(format!(
                    "{ctx} ({name}): invalid disk path {d:?}"
                )));
            }
            if d.split('/').any(|seg| seg == "..") {
                return Err(ProvisionError(format!(
                    "{ctx} ({name}): disk path must not contain '..': {d:?}"
                )));
            }
            if !d.starts_with("/dev/") && !opts.allow_image_files {
                return Err(ProvisionError(format!(
                    "{ctx} ({name}): disk path must start with /dev/: {d:?}"
                )));
            }
            if !local_disks.insert(d.to_string()) {
                return Err(ProvisionError(format!(
                    "{ctx} ({name}): duplicate disk in pool"
                )));
            }
            if !is_bpool && !pool_disks_seen.insert(d.to_string()) {
                return Err(ProvisionError(format!(
                    "{ctx} ({name}): disk {d:?} already assigned to another pool"
                )));
            }
            disks.push(d.to_string());
        }
        if topology == "single" && disks.len() != 1 {
            return Err(ProvisionError(format!(
                "{ctx} ({name}): topology 'single' requires exactly 1 disk, got {}",
                disks.len()
            )));
        }
        if disks.len() < min_req {
            return Err(ProvisionError(format!(
                "{ctx} ({name}): topology {topology:?} requires at least {min_req} disks, got {}",
                disks.len()
            )));
        }

        let detected_ashift = parse_pool_nvme_geometry(pobj.get("nvme_geometry"), &ctx)?;
        let ashift = match pobj.get("ashift") {
            None | Some(Value::Null) => detected_ashift.unwrap_or(FLASH_ASHIFT_FLOOR),
            Some(Value::Str(s)) if s.eq_ignore_ascii_case("auto") => {
                detected_ashift.unwrap_or(FLASH_ASHIFT_FLOOR)
            }
            Some(Value::Int(0)) => detected_ashift.unwrap_or(FLASH_ASHIFT_FLOOR),
            Some(Value::Int(n)) if (FLASH_ASHIFT_MIN..=FLASH_ASHIFT_MAX).contains(n) => {
                if let Some(rec) = detected_ashift {
                    if *n < FLASH_ASHIFT_FLOOR {
                        warnings.push(format!(
                            "{ctx} ({name}): explicit ashift={n} is below flash-aware floor {FLASH_ASHIFT_FLOOR} (recommended ashift={rec})"
                        ));
                    } else if *n < rec {
                        warnings.push(format!(
                            "{ctx} ({name}): explicit ashift={n} is below NVMe NPWG optimal ashift={rec}"
                        ));
                    }
                }
                *n
            }
            _ => {
                return Err(ProvisionError(format!(
                    "{ctx} ({name}): ashift must be 'auto', 0, or an int in [{FLASH_ASHIFT_MIN}, {FLASH_ASHIFT_MAX}]"
                )));
            }
        };
        let boot = pobj.get("boot").and_then(Value::as_bool).unwrap_or(false);
        if boot {
            if boot_pool_idx.is_some() {
                return Err(ProvisionError(
                    "exactly one pool must have boot=true, found multiple".into(),
                ));
            }
            boot_pool_idx = Some(idx);
        }
        let post_boot_import = pobj
            .get("post_boot_import")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let autotrim = pobj
            .get("autotrim")
            .and_then(Value::as_str)
            .unwrap_or("on")
            .to_string();
        let cachefile = pobj
            .get("cachefile")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let mut properties = BTreeMap::new();
        if let Some(pmap) = pobj.get("properties").and_then(Value::as_object) {
            for (k, v) in pmap {
                let s = v.as_str().ok_or_else(|| {
                    ProvisionError(format!("{ctx}.properties.{k}: must be a string"))
                })?;
                properties.insert(k.clone(), s.to_string());
            }
        }
        let encryption = parse_encryption(pobj.get("encryption"), &format!("{ctx}.encryption"))?;

        let mut datasets = Vec::new();
        let mut seen_ds = BTreeSet::new();
        if let Some(ds_arr) = pobj.get("datasets").and_then(Value::as_array) {
            for (d_idx, dval) in ds_arr.iter().enumerate() {
                let d_ctx = format!("{ctx}.datasets[{d_idx}]");
                let dobj = dval
                    .as_object()
                    .ok_or_else(|| ProvisionError(format!("{d_ctx}: must be an object")))?;
                let ds_name = dobj
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ProvisionError(format!("{d_ctx}: missing dataset name")))?;
                if !is_valid_dataset_name(name, ds_name) {
                    return Err(ProvisionError(format!(
                        "invalid ZFS dataset name {ds_name:?} for pool {name:?}"
                    )));
                }
                if ds_name == name {
                    return Err(ProvisionError(format!(
                        "{d_ctx}: root dataset {name:?} is created implicitly by zpool create"
                    )));
                }
                if !seen_ds.insert(ds_name.to_string()) {
                    return Err(ProvisionError(format!(
                        "{d_ctx}: duplicate dataset {ds_name:?}"
                    )));
                }
                let canmount = dobj.get("canmount").and_then(Value::as_str).unwrap_or("on");
                if !VALID_CANMOUNT.contains(&canmount) {
                    return Err(ProvisionError(format!(
                        "{d_ctx} ({ds_name}): canmount must be one of {VALID_CANMOUNT:?}, got {canmount:?}"
                    )));
                }
                let volsize = dobj
                    .get("volsize")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let mountpoint = if volsize.is_some() {
                    "none".to_string()
                } else {
                    let mp = dobj
                        .get("mountpoint")
                        .and_then(Value::as_str)
                        .unwrap_or("none");
                    if mp.is_empty() {
                        return Err(ProvisionError(format!(
                            "{d_ctx} ({ds_name}): mountpoint must be non-empty"
                        )));
                    }
                    if mp == "legacy"
                        && dobj
                            .get("legacy_mountpoint")
                            .and_then(Value::as_str)
                            .is_none_or(str::is_empty)
                    {
                        return Err(ProvisionError(format!(
                            "{d_ctx} ({ds_name}): mountpoint='legacy' requires legacy_mountpoint"
                        )));
                    }
                    mp.to_string()
                };
                let is_swap_flag = dobj.get("swap").and_then(Value::as_bool).unwrap_or(false);
                let last_seg = ds_name.rsplit('/').next().unwrap_or(ds_name);
                if volsize.is_some()
                    && (is_swap_flag || last_seg.to_ascii_lowercase().contains("swap"))
                {
                    if !opts.allow_unsafe_zvol_swap {
                        return Err(ProvisionError(format!(
                            "{d_ctx} ({ds_name}): ZVOL swap is refused by default because OpenZFS allocation during reclaim can deadlock (pass --allow-unsafe-zvol-swap to override)"
                        )));
                    }
                    warnings.push(format!(
                        "UNSAFE ZVOL SWAP enabled for dataset {ds_name} via --allow-unsafe-zvol-swap"
                    ));
                }
                let mut dprops = BTreeMap::new();
                if let Some(pmap) = dobj.get("properties").and_then(Value::as_object) {
                    for (k, v) in pmap {
                        let s = v.as_str().ok_or_else(|| {
                            ProvisionError(format!("{d_ctx}.properties.{k}: must be a string"))
                        })?;
                        dprops.insert(k.clone(), s.to_string());
                    }
                }
                let denc =
                    parse_encryption(dobj.get("encryption"), &format!("{d_ctx}.encryption"))?;
                datasets.push(DatasetPlan {
                    name: ds_name.to_string(),
                    mountpoint,
                    canmount: canmount.to_string(),
                    volsize,
                    properties: dprops,
                    encryption: denc,
                });
            }
        }

        pools.push(PoolPlan {
            name: name.to_string(),
            role,
            topology: topology.to_string(),
            disks,
            boot,
            post_boot_import,
            ashift,
            autotrim,
            cachefile,
            properties,
            encryption,
            datasets,
        });
    }

    let boot_idx = boot_pool_idx
        .ok_or_else(|| ProvisionError("exactly one pool must have boot=true, found 0".into()))?;

    // ESP validation.
    let esp_obj = root.get("esp").and_then(Value::as_object);
    let esp_size_mib = esp_obj
        .and_then(|o| o.get("size_mib"))
        .and_then(Value::as_i64)
        .unwrap_or(1024);
    if !(512..=1024).contains(&esp_size_mib) {
        return Err(ProvisionError(format!(
            "esp.size_mib must be between 512 and 1024 MiB, got {esp_size_mib}"
        )));
    }
    let esp_sprout = esp_obj
        .and_then(|o| o.get("sprout_stage1"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let esp_labels: Vec<String> = match esp_obj
        .and_then(|o| o.get("labels"))
        .and_then(Value::as_array)
    {
        Some(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v
                    .as_str()
                    .ok_or_else(|| ProvisionError("esp.labels entries must be strings".into()))?;
                if !is_valid_label(s) {
                    return Err(ProvisionError(format!("invalid FAT32 ESP label: {s:?}")));
                }
                out.push(s.to_string());
            }
            out
        }
        None => (0..pools[boot_idx].disks.len())
            .map(|i| {
                if i == 0 {
                    "EFI".into()
                } else {
                    format!("EFI{}", i + 1)
                }
            })
            .collect(),
    };
    if esp_labels.len() != pools[boot_idx].disks.len() {
        return Err(ProvisionError(format!(
            "esp.labels length ({}) must match boot pool disk count ({})",
            esp_labels.len(),
            pools[boot_idx].disks.len()
        )));
    }

    // Track per-disk GPT partition assignments.
    let mut disk_order = Vec::new();
    let mut disk_parts: BTreeMap<String, Vec<PartEntry>> = BTreeMap::new();
    let mut add_part = |disk: &str,
                        type_code: &'static str,
                        label: String,
                        size: String,
                        role: &str|
     -> Result<String, ProvisionError> {
        if !disk_parts.contains_key(disk) {
            disk_order.push(disk.to_string());
            disk_parts.insert(disk.to_string(), Vec::new());
        }
        let parts = disk_parts.get_mut(disk).unwrap();
        let num = parts.len() + 1;
        let path = partition_path_for(disk, num, opts.allow_image_files)?;
        parts.push(PartEntry {
            number: num,
            type_code,
            label,
            size,
            role: role.to_string(),
        });
        Ok(path)
    };

    // 1. Mirrored FAT32 ESPs on every boot pool disk.
    let mut esp_parts = Vec::new();
    for (idx, disk) in pools[boot_idx].disks.iter().enumerate() {
        let lbl = esp_labels[idx].clone();
        let part = add_part(
            disk,
            "EF00",
            lbl.clone(),
            format!("+{esp_size_mib}M"),
            "esp",
        )?;
        esp_parts.push((idx == 0, lbl, part));
    }

    // 2. Swap validation & partitioning.
    let mut commands = Vec::new();
    let mut seen_mappers = BTreeSet::new();
    let mut swap_cmds = Vec::new();
    if let Some(swap_obj) = root.get("swap").and_then(Value::as_object) {
        if let Some(zswap) = swap_obj.get("zswap").and_then(Value::as_object) {
            let pct = zswap
                .get("maxPoolPercent")
                .and_then(Value::as_i64)
                .unwrap_or(25);
            if !(1..=80).contains(&pct) {
                return Err(ProvisionError(
                    "swap.zswap.maxPoolPercent must be in [1, 80]".into(),
                ));
            }
        }
        if let Some(arc) = swap_obj.get("zfs_arc_max_bytes").and_then(Value::as_i64)
            && arc <= 0
        {
            return Err(ProvisionError(
                "swap.zfs_arc_max_bytes must be a positive integer".into(),
            ));
        }
        if let Some(devs) = swap_obj.get("devices").and_then(Value::as_array) {
            for (s_idx, sval) in devs.iter().enumerate() {
                let s_ctx = format!("swap.devices[{s_idx}]");
                let sobj = sval
                    .as_object()
                    .ok_or_else(|| ProvisionError(format!("{s_ctx}: must be an object")))?;
                let backend = sobj
                    .get("backend")
                    .or_else(|| sobj.get("type"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| ProvisionError(format!("{s_ctx}: missing backend")))?;
                if !VALID_SWAP_BACKENDS.contains(&backend) {
                    return Err(ProvisionError(format!(
                        "{s_ctx}: backend must be one of {VALID_SWAP_BACKENDS:?}, got {backend:?}"
                    )));
                }
                let target_dev = sobj.get("device").and_then(Value::as_str).unwrap_or("");
                let is_zvol = backend == "zvol" || target_dev.starts_with("/dev/zvol/");
                if is_zvol {
                    if !opts.allow_unsafe_zvol_swap {
                        return Err(ProvisionError(format!(
                            "{s_ctx}: ZVOL swap is refused by default because OpenZFS allocation during page reclaim can deadlock (pass --allow-unsafe-zvol-swap to override)"
                        )));
                    }
                    warnings.push(format!(
                        "UNSAFE ZVOL SWAP enabled ({s_ctx}) via --allow-unsafe-zvol-swap"
                    ));
                    continue;
                }
                let mapper_name = sobj.get("name").and_then(Value::as_str).unwrap_or("swap");
                if !is_valid_mapper_name(mapper_name) {
                    return Err(ProvisionError(format!(
                        "{s_ctx}: invalid dm-crypt mapper name {mapper_name:?}"
                    )));
                }
                if !seen_mappers.insert(mapper_name.to_string()) {
                    return Err(ProvisionError(format!(
                        "{s_ctx}: duplicate mapper name {mapper_name:?}"
                    )));
                }
                let enc_mode = sobj
                    .get("encryption")
                    .and_then(Value::as_str)
                    .unwrap_or("dm-crypt");
                if !VALID_SWAP_ENCRYPTIONS.contains(&enc_mode) {
                    return Err(ProvisionError(format!(
                        "{s_ctx}: encryption must be one of {VALID_SWAP_ENCRYPTIONS:?}, got {enc_mode:?}"
                    )));
                }
                let size_gib = sobj.get("size_gib").and_then(Value::as_i64).unwrap_or(32);
                if size_gib < 1 {
                    return Err(ProvisionError(format!("{s_ctx}: size_gib must be >= 1")));
                }
                let sector_size = sobj
                    .get("sector_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(4096);
                if sector_size != 512 && sector_size != 4096 {
                    return Err(ProvisionError(format!(
                        "{s_ctx}: sector_size must be 512 or 4096"
                    )));
                }
                let cipher = sobj
                    .get("cipher")
                    .and_then(Value::as_str)
                    .unwrap_or("aes-xts-plain64");
                let key_size = sobj.get("key_size").and_then(Value::as_i64).unwrap_or(512);
                let discard = sobj.get("discard").and_then(Value::as_bool).unwrap_or(true);
                let backing = match backend {
                    "partition" => {
                        if !target_dev.starts_with("/dev/") && !opts.allow_image_files {
                            return Err(ProvisionError(format!(
                                "{s_ctx}: partition swap requires a /dev/... device"
                            )));
                        }
                        if pool_disks_seen.contains(target_dev) {
                            return Err(ProvisionError(format!(
                                "{s_ctx}: dedicated swap disk {target_dev:?} must not overlap with a ZFS pool disk"
                            )));
                        }
                        add_part(
                            target_dev,
                            "8200",
                            mapper_name.to_string(),
                            format!("+{size_gib}G"),
                            "swap",
                        )?
                    }
                    "mdadm-raid1" => {
                        let md_disks: Vec<String> =
                            match sobj.get("disks").and_then(Value::as_array) {
                                Some(arr) => {
                                    let mut list = Vec::with_capacity(arr.len());
                                    for v in arr {
                                        let d = v.as_str().ok_or_else(|| {
                                            ProvisionError(format!("{s_ctx}: invalid mdadm disk"))
                                        })?;
                                        if !d.starts_with("/dev/") && !opts.allow_image_files {
                                            return Err(ProvisionError(format!(
                                                "{s_ctx}: invalid disk path {d:?}"
                                            )));
                                        }
                                        list.push(d.to_string());
                                    }
                                    list
                                }
                                None => pools[boot_idx].disks.clone(),
                            };
                        if md_disks.len() < 2 {
                            return Err(ProvisionError(format!(
                                "{s_ctx}: mdadm-raid1 swap requires at least 2 disks"
                            )));
                        }
                        let mut uniq = BTreeSet::new();
                        let mut members = Vec::new();
                        for (m_idx, d) in md_disks.iter().enumerate() {
                            if !uniq.insert(d.as_str()) {
                                return Err(ProvisionError(format!(
                                    "{s_ctx}: duplicate disk in mdadm-raid1 swap"
                                )));
                            }
                            let lbl: String = format!("{mapper_name}{}", m_idx + 1)
                                .chars()
                                .take(16)
                                .collect();
                            members.push(add_part(
                                d,
                                "FD00",
                                lbl,
                                format!("+{size_gib}G"),
                                "swap-raid1",
                            )?);
                        }
                        let md_dev = format!("/dev/md/{mapper_name}");
                        let mut argv = vec![
                            "mdadm".into(),
                            "--create".into(),
                            "--verbose".into(),
                            "--level=1".into(),
                            format!("--raid-devices={}", members.len()),
                            "--metadata=1.2".into(),
                            format!("--name={mapper_name}"),
                            md_dev.clone(),
                        ];
                        argv.extend(members);
                        swap_cmds.push(PlannedCommand {
                            step: "create-swap-raid1".into(),
                            phase: "swap".into(),
                            argv,
                            note: None,
                        });
                        md_dev
                    }
                    _ => unreachable!(),
                };
                let mapper = format!("/dev/mapper/{mapper_name}");
                if enc_mode == "dm-crypt" {
                    let mut argv = vec![
                        "cryptsetup".into(),
                        "open".into(),
                        "--type".into(),
                        "plain".into(),
                        "--cipher".into(),
                        cipher.into(),
                        "--key-size".into(),
                        key_size.to_string(),
                        "--sector-size".into(),
                        sector_size.to_string(),
                    ];
                    if discard {
                        argv.push("--allow-discards".into());
                    }
                    argv.extend([
                        "--key-file".into(),
                        "/dev/urandom".into(),
                        backing,
                        mapper_name.into(),
                    ]);
                    swap_cmds.push(PlannedCommand {
                        step: "open-swap-dmcrypt".into(),
                        phase: "swap".into(),
                        argv,
                        note: None,
                    });
                } else {
                    let kl = sobj
                        .get("keylocation")
                        .and_then(Value::as_str)
                        .unwrap_or("prompt");
                    validate_keylocation(kl, &format!("{s_ctx}.keylocation"))?;
                    let mut fmt_argv = vec![
                        "cryptsetup".into(),
                        "luksFormat".into(),
                        "--batch-mode".into(),
                        "--type".into(),
                        "luks2".into(),
                        "--cipher".into(),
                        cipher.into(),
                        "--key-size".into(),
                        key_size.to_string(),
                        "--sector-size".into(),
                        sector_size.to_string(),
                        "--label".into(),
                        mapper_name.into(),
                    ];
                    let mut open_argv = vec![
                        "cryptsetup".into(),
                        "open".into(),
                        "--type".into(),
                        "luks2".into(),
                    ];
                    if discard {
                        open_argv.push("--allow-discards".into());
                    }
                    if let Some(key_path) = kl.strip_prefix("file://") {
                        fmt_argv.extend(["--key-file".into(), key_path.into()]);
                        open_argv.extend(["--key-file".into(), key_path.into()]);
                    }
                    fmt_argv.push(backing.clone());
                    open_argv.extend([backing, mapper_name.into()]);
                    swap_cmds.push(PlannedCommand {
                        step: "luks-format-swap".into(),
                        phase: "swap".into(),
                        argv: fmt_argv,
                        note: Some(if kl == "prompt" {
                            "Passphrase read interactively from stdin/tty".into()
                        } else {
                            format!("Key read from {kl}")
                        }),
                    });
                    swap_cmds.push(PlannedCommand {
                        step: "open-swap-luks2".into(),
                        phase: "swap".into(),
                        argv: open_argv,
                        note: None,
                    });
                }
                swap_cmds.push(PlannedCommand {
                    step: "format-swap".into(),
                    phase: "swap".into(),
                    argv: vec!["mkswap".into(), "-L".into(), mapper_name.into(), mapper],
                    note: None,
                });
            }
        }
    }

    // 3. Optional encrypted XFS scratch partition.
    let mut scratch_cmds = Vec::new();
    if let Some(sc_val) = root.get("scratch")
        && !sc_val.is_null()
    {
        let sc = sc_val
            .as_object()
            .ok_or_else(|| ProvisionError("scratch must be an object or null".into()))?;
        let s_name = sc.get("name").and_then(Value::as_str).unwrap_or("scratch");
        if !is_valid_mapper_name(s_name) {
            return Err(ProvisionError(format!(
                "scratch: invalid dm-crypt mapper name {s_name:?}"
            )));
        }
        if !seen_mappers.insert(s_name.to_string()) {
            return Err(ProvisionError(format!(
                "scratch mapper name {s_name:?} collides with swap mapper"
            )));
        }
        let s_dev = sc
            .get("device")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("/dev/") || opts.allow_image_files)
            .ok_or_else(|| ProvisionError("scratch.device must be a /dev/... path".into()))?;
        if pool_disks_seen.contains(s_dev) {
            return Err(ProvisionError(format!(
                "scratch disk {s_dev:?} must not overlap with a ZFS pool disk"
            )));
        }
        let fs_type = sc.get("fs_type").and_then(Value::as_str).unwrap_or("xfs");
        if fs_type != "xfs" {
            return Err(ProvisionError(format!(
                "scratch.fs_type must be 'xfs', got {fs_type:?}"
            )));
        }
        let sector_size = sc
            .get("sector_size")
            .and_then(Value::as_i64)
            .unwrap_or(4096);
        if sector_size != 512 && sector_size != 4096 {
            return Err(ProvisionError(
                "scratch.sector_size must be 512 or 4096".into(),
            ));
        }
        let cipher = sc
            .get("cipher")
            .and_then(Value::as_str)
            .unwrap_or("aes-xts-plain64");
        let key_size = sc.get("key_size").and_then(Value::as_i64).unwrap_or(512);
        let discard = sc.get("discard").and_then(Value::as_bool).unwrap_or(true);
        let part = add_part(s_dev, "8300", s_name.to_string(), "0".into(), "scratch")?;
        let mut open_argv = vec![
            "cryptsetup".into(),
            "open".into(),
            "--type".into(),
            "plain".into(),
            "--cipher".into(),
            cipher.into(),
            "--key-size".into(),
            key_size.to_string(),
            "--sector-size".into(),
            sector_size.to_string(),
        ];
        if discard {
            open_argv.push("--allow-discards".into());
        }
        open_argv.extend([
            "--key-file".into(),
            "/dev/urandom".into(),
            part,
            s_name.into(),
        ]);
        scratch_cmds.push(PlannedCommand {
            step: "open-scratch-dmcrypt".into(),
            phase: "scratch".into(),
            argv: open_argv,
            note: None,
        });
        scratch_cmds.push(PlannedCommand {
            step: "format-scratch-xfs".into(),
            phase: "scratch".into(),
            argv: vec![
                "mkfs.xfs".into(),
                "-f".into(),
                "-L".into(),
                s_name.into(),
                format!("/dev/mapper/{s_name}"),
            ],
            note: None,
        });
    }

    // 4. ZFS pool partitions (optional Boot-on-ZFS `bpool` receives a fixed-size
    // partition ahead of the main pool so `rpool` fills remaining space).
    let mut pool_parts = Vec::with_capacity(pools.len());
    for pool in &pools {
        let mut parts = Vec::with_capacity(pool.disks.len());
        let part_size = if pool.role.as_deref() == Some("bpool") {
            format!("+{}M", opts.bpool_size_mib.max(256))
        } else {
            String::from("0")
        };
        for (p_idx, disk) in pool.disks.iter().enumerate() {
            let lbl: String = format!("{}-{}", pool.name, p_idx + 1)
                .chars()
                .take(16)
                .collect();
            parts.push(add_part(
                disk,
                "BF00",
                lbl,
                part_size.clone(),
                &format!("zfs:{}", pool.name),
            )?);
        }
        pool_parts.push(parts);
    }

    // 5. Emit deterministic argv-only command sequence.
    for disk in &disk_order {
        commands.push(PlannedCommand {
            step: "zap-disk".into(),
            phase: "partition".into(),
            argv: vec!["sgdisk".into(), "--zap-all".into(), disk.clone()],
            note: None,
        });
        for part in &disk_parts[disk] {
            commands.push(PlannedCommand {
                step: format!("partition-{}", part.role),
                phase: "partition".into(),
                argv: vec![
                    "sgdisk".into(),
                    "--align-end".into(),
                    format!("-n{}:0:{}", part.number, part.size),
                    format!("-t{}:{}", part.number, part.type_code),
                    format!("-c{}:{}", part.number, part.label),
                    disk.clone(),
                ],
                note: None,
            });
        }
        commands.push(PlannedCommand {
            step: "partprobe".into(),
            phase: "partition".into(),
            argv: vec!["partprobe".into(), disk.clone()],
            note: None,
        });
    }
    commands.push(PlannedCommand {
        step: "udevadm-settle".into(),
        phase: "partition".into(),
        argv: vec!["udevadm".into(), "settle".into()],
        note: None,
    });

    for (primary, lbl, part) in &esp_parts {
        let note = if *primary {
            if esp_sprout {
                format!(
                    "Primary ESP mounted at /boot; replicate PhiLia093 Stage-1 ({})",
                    SPROUT_STAGE1_PATHS.join(", ")
                )
            } else {
                "Primary ESP mounted at /boot".into()
            }
        } else {
            "Mirror ESP for Stage-1 UEFI failover".into()
        };
        commands.push(PlannedCommand {
            step: "format-esp".into(),
            phase: "esp".into(),
            argv: vec![
                "mkfs.vfat".into(),
                "-F".into(),
                "32".into(),
                "-n".into(),
                lbl.clone(),
                part.clone(),
            ],
            note: Some(note),
        });
    }

    commands.extend(swap_cmds);
    commands.extend(scratch_cmds);

    let emit_raw_key = |cmds: &mut Vec<PlannedCommand>, enc: &EncryptionSpec, prefix: &str| {
        if enc.keyformat != "raw" {
            return;
        }
        let raw_path = enc.keylocation.trim_start_matches("file://");
        let effective = if prefix.is_empty() {
            raw_path.to_string()
        } else {
            format!(
                "{}/{}",
                prefix.trim_end_matches('/'),
                raw_path.trim_start_matches('/')
            )
        };
        let parent = effective
            .rsplit_once('/')
            .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
        cmds.push(PlannedCommand {
            step: "ensure-key-dir".into(),
            phase: "keys".into(),
            argv: vec![
                "install".into(),
                "-d".into(),
                "-m".into(),
                "0700".into(),
                parent.into(),
            ],
            note: None,
        });
        cmds.push(PlannedCommand {
            step: "ensure-raw-key".into(),
            phase: "keys".into(),
            argv: vec![
                "dd".into(),
                "if=/dev/urandom".into(),
                format!("of={effective}"),
                "bs=32".into(),
                "count=1".into(),
            ],
            note: Some("Skipped if keyfile already exists; key bytes are never printed".into()),
        });
        cmds.push(PlannedCommand {
            step: "chmod-raw-key".into(),
            phase: "keys".into(),
            argv: vec!["chmod".into(), "0400".into(), effective],
            note: None,
        });
    };

    for (pool, parts) in pools.iter().zip(pool_parts.iter()) {
        if let Some(enc) = &pool.encryption {
            emit_raw_key(&mut commands, enc, "");
        }
        let mut argv = vec![
            "zpool".into(),
            "create".into(),
            "-o".into(),
            format!("ashift={}", pool.ashift),
            "-o".into(),
            format!("autotrim={}", pool.autotrim),
        ];
        if let Some(cf) = &pool.cachefile {
            argv.extend(["-o".into(), format!("cachefile={cf}")]);
        }
        if pool.boot {
            argv.extend(["-R".into(), opts.mount_root.clone()]);
        }
        argv.extend([
            "-O".into(),
            "mountpoint=none".into(),
            "-O".into(),
            "canmount=off".into(),
        ]);
        for (k, v) in &pool.properties {
            argv.extend(["-O".into(), format!("{k}={v}")]);
        }
        if let Some(enc) = &pool.encryption {
            argv.extend([
                "-O".into(),
                format!("encryption={}", enc.algorithm),
                "-O".into(),
                format!("keyformat={}", enc.keyformat),
                "-O".into(),
                format!("keylocation={}", enc.keylocation),
            ]);
        }
        argv.push(pool.name.clone());
        if pool.topology != "single" {
            argv.push(pool.topology.clone());
        }
        argv.extend(parts.iter().cloned());
        commands.push(PlannedCommand {
            step: format!("create-pool-{}", pool.name),
            phase: "zpool".into(),
            argv,
            note: None,
        });
    }

    for pool in &pools {
        for ds in &pool.datasets {
            if let Some(enc) = &ds.encryption {
                let prefix = if pool.post_boot_import {
                    opts.mount_root.as_str()
                } else {
                    ""
                };
                emit_raw_key(&mut commands, enc, prefix);
            }
            let mut argv = vec!["zfs".into(), "create".into()];
            if let Some(enc) = &ds.encryption {
                let loc = if pool.post_boot_import && enc.keyformat == "raw" {
                    let raw = enc.keylocation.trim_start_matches("file://");
                    format!(
                        "file://{}/{}",
                        opts.mount_root.trim_end_matches('/'),
                        raw.trim_start_matches('/')
                    )
                } else {
                    enc.keylocation.clone()
                };
                argv.extend([
                    "-o".into(),
                    format!("encryption={}", enc.algorithm),
                    "-o".into(),
                    format!("keyformat={}", enc.keyformat),
                    "-o".into(),
                    format!("keylocation={loc}"),
                ]);
            }
            if let Some(vs) = &ds.volsize {
                argv.extend(["-V".into(), vs.clone()]);
            } else {
                argv.extend([
                    "-o".into(),
                    format!("canmount={}", ds.canmount),
                    "-o".into(),
                    format!("mountpoint={}", ds.mountpoint),
                ]);
            }
            for (k, v) in &ds.properties {
                argv.extend(["-o".into(), format!("{k}={v}")]);
            }
            argv.push(ds.name.clone());
            commands.push(PlannedCommand {
                step: format!("create-dataset-{}", ds.name),
                phase: "zfs-dataset".into(),
                argv,
                note: None,
            });
            if pool.post_boot_import
                && let Some(enc) = &ds.encryption
                && enc.keyformat == "raw"
            {
                commands.push(PlannedCommand {
                    step: format!("set-keylocation-{}", ds.name),
                    phase: "zfs-dataset".into(),
                    argv: vec![
                        "zfs".into(),
                        "set".into(),
                        format!("keylocation={}", enc.keylocation),
                        ds.name.clone(),
                    ],
                    note: Some(
                        "Switch stored keylocation from install root to runtime path".into(),
                    ),
                });
            }
        }
    }

    Ok(ProvisionPlan {
        mode: opts.mode.clone(),
        warnings,
        disks: disk_order,
        commands,
    })
}

/// Execute a validated plan when both `apply` and `yes_erase_disks` are true.
pub fn execute_plan(
    plan: &ProvisionPlan,
    apply: bool,
    yes_erase_disks: bool,
) -> Result<(), ProvisionError> {
    if !apply {
        return Ok(());
    }
    if !yes_erase_disks {
        return Err(ProvisionError(
            "refusing destructive disk provisioning without --yes-erase-disks".into(),
        ));
    }
    for cmd in &plan.commands {
        let Some((prog, args)) = cmd.argv.split_first() else {
            continue;
        };
        let status = Command::new(prog)
            .args(args)
            .status()
            .map_err(|e| ProvisionError(format!("failed to execute {prog}: {e}")))?;
        if !status.success() {
            return Err(ProvisionError(format!(
                "command `{}` exited with status {status}",
                cmd.argv.join(" ")
            )));
        }
    }
    Ok(())
}

/// Status returned by [`verify_pool_with_zdb`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZdbStatus {
    Pass,
    Skipped,
    Fail,
}

impl ZdbStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Skipped => "skipped",
            Self::Fail => "fail",
        }
    }
}

/// Structured result of an OpenZFS `zdb` inspection on a pool or disk image.
#[derive(Debug, Clone)]
pub struct ZdbReport {
    pub status: ZdbStatus,
    pub target: String,
    pub full_check: bool,
    pub exit_code: Option<i32>,
    pub detail: String,
}

impl ZdbReport {
    pub fn to_json(&self) -> Value {
        Value::obj([
            ("status", Value::str(self.status.as_str())),
            ("target", Value::str(&self.target)),
            ("full_check", Value::Bool(self.full_check)),
            (
                "exit_code",
                self.exit_code
                    .map_or(Value::Null, |c| Value::Int(i64::from(c))),
            ),
            ("detail", Value::str(&self.detail)),
        ])
    }
}

/// Create sparse file-backed disk images for loopback provisioning tests.
pub fn create_sparse_images(paths: &[&Path], size_mib: u64) -> Result<(), ProvisionError> {
    if size_mib < 64 {
        return Err(ProvisionError(format!(
            "sparse image size must be >= 64 MiB, got {size_mib}"
        )));
    }
    let bytes = size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| ProvisionError("sparse image size overflow".into()))?;
    for path in paths {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| ProvisionError(format!("mkdir {}: {e}", parent.display())))?;
        }
        let file = File::create(path)
            .map_err(|e| ProvisionError(format!("create image {}: {e}", path.display())))?;
        file.set_len(bytes)
            .map_err(|e| ProvisionError(format!("resize image {}: {e}", path.display())))?;
    }
    Ok(())
}

/// Emit deterministic `losetup --find --show --partscan` commands for disk images.
pub fn build_loopback_setup_commands(images: &[String]) -> Vec<PlannedCommand> {
    images
        .iter()
        .enumerate()
        .map(|(idx, img)| PlannedCommand {
            step: format!("attach-loop-{idx}"),
            phase: "loopback".into(),
            argv: vec![
                "losetup".into(),
                "--find".into(),
                "--show".into(),
                "--partscan".into(),
                img.clone(),
            ],
            note: Some("Requires CAP_SYS_ADMIN/root to expose partition nodes".into()),
        })
        .collect()
}

/// Emit deterministic `zpool export` + `losetup -d` teardown commands.
pub fn build_loopback_teardown_commands(
    pools: &[String],
    loop_devices: &[String],
) -> Vec<PlannedCommand> {
    let mut cmds = Vec::with_capacity(pools.len() + loop_devices.len());
    for pool in pools {
        cmds.push(PlannedCommand {
            step: format!("export-pool-{pool}"),
            phase: "teardown".into(),
            argv: vec!["zpool".into(), "export".into(), pool.clone()],
            note: None,
        });
    }
    for (idx, dev) in loop_devices.iter().enumerate() {
        cmds.push(PlannedCommand {
            step: format!("detach-loop-{idx}"),
            phase: "teardown".into(),
            argv: vec!["losetup".into(), "-d".into(), dev.clone()],
            note: None,
        });
    }
    cmds
}

/// Return `true` when OpenZFS `zdb` output reports real corruption or checksum errors.
///
/// Explicitly ignores negated summaries such as `"no corrupt blocks"` or
/// `"0 corrupt"` so clean pools do not false-positive.
pub fn zdb_output_reports_corruption(output: &str) -> bool {
    output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.contains("bad checksum") || lower.contains("checksum error") {
            return true;
        }
        let negated = lower.contains("no corrupt")
            || lower.contains("0 corrupt")
            || lower.contains("zero corrupt")
            || lower.contains("without corrupt");
        !negated
            && (lower.contains("data corruption")
                || lower.contains("corrupted")
                || lower.contains("is corrupt")
                || lower.contains("corrupt block")
                || lower.contains("corrupt label"))
    })
}

/// Inspect a ZFS pool name or file-backed disk image with OpenZFS `zdb`.
///
/// Honestly reports [`ZdbStatus::Skipped`] when `zdb_bin` is not present on the
/// host, and fails closed on non-zero exit status or reported corruption.
pub fn verify_pool_with_zdb(target: &str, zdb_bin: &str, full_check: bool) -> ZdbReport {
    if target.is_empty() || target.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return ZdbReport {
            status: ZdbStatus::Fail,
            target: target.to_string(),
            full_check,
            exit_code: None,
            detail: "invalid zdb target".into(),
        };
    }
    let mut cmd = Command::new(zdb_bin);
    if full_check {
        cmd.args(["-e", "-bbcc", target]);
    } else {
        cmd.args(["-e", "-C", "-l", target]);
    }
    let output = match cmd.output() {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ZdbReport {
                status: ZdbStatus::Skipped,
                target: target.to_string(),
                full_check,
                exit_code: None,
                detail: format!("`{zdb_bin}` not found on PATH"),
            };
        }
        Err(e) => {
            return ZdbReport {
                status: ZdbStatus::Fail,
                target: target.to_string(),
                full_check,
                exit_code: None,
                detail: format!("failed to run `{zdb_bin}`: {e}"),
            };
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    let code = output.status.code();
    let has_corruption = zdb_output_reports_corruption(&combined);
    if output.status.success() && !has_corruption {
        ZdbReport {
            status: ZdbStatus::Pass,
            target: target.to_string(),
            full_check,
            exit_code: code,
            detail: combined.lines().take(5).collect::<Vec<_>>().join(" | "),
        }
    } else {
        let summary = if combined.trim().is_empty() {
            format!("zdb exited with status {}", output.status)
        } else {
            combined.lines().take(6).collect::<Vec<_>>().join(" | ")
        };
        ZdbReport {
            status: ZdbStatus::Fail,
            target: target.to_string(),
            full_check,
            exit_code: code,
            detail: summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;
    use crate::profiles::{CyreneProfileOptions, build_cyrene_spec};

    #[test]
    fn cyrene_profile_plans_cleanly_and_is_deterministic() {
        let spec = build_cyrene_spec(&CyreneProfileOptions::default());
        let p1 = build_plan(&spec, &PlanOptions::default()).unwrap();
        let p2 = build_plan(&spec, &PlanOptions::default()).unwrap();
        assert_eq!(p1.to_json(), p2.to_json());
        assert!(p1.warnings.is_empty());
        assert!(p1.commands.iter().any(|c| c.step == "create-pool-rpool"));
        assert!(p1.commands.iter().any(|c| c.step == "create-pool-agents"));
        assert!(p1.commands.iter().any(|c| c.step == "format-esp"));
        assert!(p1.commands.iter().any(|c| c.step == "format-scratch-xfs"));
    }

    #[test]
    fn refuses_inline_secrets_and_zvol_swap_by_default() {
        let bad_secret = json::parse(
            r#"{
              "pools": [{
                "name": "rpool",
                "topology": "single",
                "disks": ["/dev/sda"],
                "boot": true,
                "encryption": {
                  "algorithm": "aes-256-gcm",
                  "keyformat": "passphrase",
                  "keylocation": "prompt",
                  "passphrase": "nope"
                }
              }]
            }"#,
        )
        .unwrap();
        assert!(build_plan(&bad_secret, &PlanOptions::default()).is_err());

        let bad_zvol = json::parse(
            r#"{
              "pools": [{"name": "rpool", "topology": "single", "disks": ["/dev/sda"], "boot": true}],
              "swap": {"devices": [{"name": "swap", "backend": "zvol", "device": "/dev/zvol/rpool/swap"}]}
            }"#,
        )
        .unwrap();
        assert!(build_plan(&bad_zvol, &PlanOptions::default()).is_err());
        let overridden = build_plan(
            &bad_zvol,
            &PlanOptions {
                allow_unsafe_zvol_swap: true,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert!(!overridden.warnings.is_empty());
    }

    #[test]
    fn validates_raidz_disk_counts_and_execute_guard() {
        let too_small = json::parse(
            r#"{
              "pools": [{"name": "tank", "topology": "raidz2", "disks": ["/dev/sda","/dev/sdb","/dev/sdc"], "boot": true}]
            }"#,
        )
        .unwrap();
        assert!(build_plan(&too_small, &PlanOptions::default()).is_err());

        let spec = build_cyrene_spec(&CyreneProfileOptions::default());
        let plan = build_plan(&spec, &PlanOptions::default()).unwrap();
        assert!(execute_plan(&plan, true, false).is_err());
    }

    #[test]
    fn partition_path_handles_by_id_nvme_and_sd() {
        assert_eq!(
            partition_path("/dev/disk/by-id/nvme-FOO", 1).unwrap(),
            "/dev/disk/by-id/nvme-FOO-part1"
        );
        assert_eq!(partition_path("/dev/nvme0n1", 2).unwrap(), "/dev/nvme0n1p2");
        assert_eq!(partition_path("/dev/sda", 3).unwrap(), "/dev/sda3");
        assert!(partition_path("sda", 1).is_err());
        assert_eq!(
            partition_path_for("/var/tmp/rpool0.img", 1, true).unwrap(),
            "/var/tmp/rpool0.img#part1"
        );
        assert!(partition_path_for("/var/tmp/rpool0.img", 1, false).is_err());
        assert!(partition_path_for("/var/tmp/../escape.img", 1, true).is_err());
    }

    #[test]
    fn raidz1_with_bpool_and_image_mode_plan_cleanly() {
        let spec = build_cyrene_spec(&CyreneProfileOptions {
            rpool_topology: Some("raidz1".into()),
            include_bpool: true,
            include_agents: Some(false),
            boot_disks: Some(vec![
                "/var/tmp/d0.img".into(),
                "/var/tmp/d1.img".into(),
                "/var/tmp/d2.img".into(),
            ]),
            swap_disk: Some("/var/tmp/swap.img".into()),
            ..CyreneProfileOptions::default()
        });
        assert!(build_plan(&spec, &PlanOptions::default()).is_err());
        let plan = build_plan(
            &spec,
            &PlanOptions {
                allow_image_files: true,
                bpool_size_mib: 1024,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert!(plan.commands.iter().any(|c| c.step == "create-pool-bpool"));
        assert!(
            plan.commands
                .iter()
                .any(|c| { c.step == "create-pool-rpool" && c.argv.iter().any(|a| a == "raidz1") })
        );
        assert!(!plan.commands.iter().any(|c| c.step == "create-pool-agents"));
        let bpool_part = plan
            .commands
            .iter()
            .find(|c| c.step == "partition-zfs:bpool")
            .unwrap();
        assert!(bpool_part.argv.iter().any(|a| a == "-n2:0:+1024M"));
    }

    #[test]
    fn sparse_images_loopback_cmds_and_zdb_missing_binary() {
        let dir = std::env::temp_dir().join(format!("elysian-prov-test-{}", std::process::id()));
        let img0 = dir.join("disk0.img");
        let img1 = dir.join("disk1.img");
        create_sparse_images(&[&img0, &img1], 64).unwrap();
        assert_eq!(fs::metadata(&img0).unwrap().len(), 64 * 1024 * 1024);
        assert!(create_sparse_images(&[&img0], 16).is_err());

        let setup = build_loopback_setup_commands(&[
            img0.to_string_lossy().into_owned(),
            img1.to_string_lossy().into_owned(),
        ]);
        assert_eq!(setup.len(), 2);
        assert_eq!(setup[0].argv[0], "losetup");
        assert!(setup[0].argv.iter().any(|a| a == "--partscan"));

        let teardown = build_loopback_teardown_commands(
            &["rpool".into()],
            &["/dev/loop0".into(), "/dev/loop1".into()],
        );
        assert_eq!(teardown.len(), 3);
        assert_eq!(teardown[0].argv, vec!["zpool", "export", "rpool"]);

        let report = verify_pool_with_zdb(
            &img0.to_string_lossy(),
            "definitely-nonexistent-zdb-binary",
            false,
        );
        assert_eq!(report.status, ZdbStatus::Skipped);
        assert!(verify_pool_with_zdb("bad\0name", "zdb", false).status == ZdbStatus::Fail);
        assert!(!zdb_output_reports_corruption("no corrupt blocks found\n"));
        assert!(!zdb_output_reports_corruption(
            "0 corrupt metadata entries\n"
        ));
        assert!(zdb_output_reports_corruption("bad checksum on vdev\n"));
        assert!(zdb_output_reports_corruption("data corruption detected\n"));
        assert!(zdb_output_reports_corruption("label 0 is corrupt\n"));
        assert!(zdb_output_reports_corruption(
            "no corrupt blocks; bad checksum\n"
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flash_aware_ashift_from_lbads_and_npwg() {
        assert_eq!(recommended_ashift_from_lbads_npwg(9, 0).unwrap(), 12);
        assert_eq!(recommended_ashift_from_lbads_npwg(9, 1).unwrap(), 12);
        assert_eq!(recommended_ashift_from_lbads_npwg(12, 1).unwrap(), 12);
        assert_eq!(recommended_ashift_from_lbads_npwg(12, 3).unwrap(), 14);
        assert_eq!(recommended_ashift_from_lbads_npwg(12, 4).unwrap(), 14);
        assert_eq!(recommended_ashift_from_lbads_npwg(12, 8).unwrap(), 15);
        assert_eq!(recommended_ashift_from_lbads_npwg(12, 64).unwrap(), 16);
        assert!(recommended_ashift_from_lbads_npwg(8, 1).is_err());
        assert!(recommended_ashift_from_lbads_npwg(17, 1).is_err());

        assert_eq!(derive_disk_ashift_from_sysfs(512, 512, 0).unwrap(), 12);
        assert_eq!(
            derive_disk_ashift_from_sysfs(4096, 4096, 16384).unwrap(),
            14
        );
        assert!(derive_disk_ashift_from_sysfs(1500, 4096, 0).is_err());
        assert!(probe_nvme_geometry_sysfs("/tmp/not-a-dev").is_none());
        assert!(probe_nvme_geometry_sysfs("/dev/../etc/passwd").is_none());
        assert_eq!(base_block_dev_name("nvme0n1"), "nvme0n1");
        assert_eq!(base_block_dev_name("nvme0n1p2"), "nvme0n1");
        assert_eq!(base_block_dev_name("sda3"), "sda");

        let auto_spec = json::parse(
            r#"{
              "pools": [{
                "name": "tank",
                "topology": "single",
                "disks": ["/dev/nvme0n1"],
                "boot": true,
                "ashift": "auto",
                "nvme_geometry": [
                  {"lbads": 9, "npwg_blocks": 1},
                  {"lbads": 12, "npwg_blocks": 4}
                ]
              }]
            }"#,
        )
        .unwrap();
        let plan = build_plan(&auto_spec, &PlanOptions::default()).unwrap();
        let create = plan
            .commands
            .iter()
            .find(|c| c.step == "create-pool-tank")
            .unwrap();
        assert!(create.argv.iter().any(|a| a == "ashift=14"));
        assert!(plan.warnings.is_empty());

        let low_spec = json::parse(
            r#"{
              "pools": [{
                "name": "tank",
                "topology": "single",
                "disks": ["/dev/nvme0n1"],
                "boot": true,
                "ashift": 9,
                "nvme_geometry": {"lbads": 12, "npwg_blocks": 4}
              }]
            }"#,
        )
        .unwrap();
        let low_plan = build_plan(&low_spec, &PlanOptions::default()).unwrap();
        assert!(
            low_plan
                .warnings
                .iter()
                .any(|w| w.contains("flash-aware floor"))
        );
    }
}
