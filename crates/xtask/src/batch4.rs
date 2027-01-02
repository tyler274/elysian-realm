//! Pure-Rust ports of `verify-ecosystem-matrix`, `verify-redeploy-playbook`,
//! and `audit-zero-c-elf` (`DAB-3503`, `M63.5` Batch 4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::batch2::{
    is_safe_local_path, is_separator_cell, is_valid_external_path, split_ledger_row,
};
use crate::mini_json::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Allowed status tokens in `docs/architecture/ecosystem-integration-matrix.md`.
pub const MATRIX_ALLOWED_STATUSES: [&str; 4] = ["ACTIVE", "DEFERRED", "HW-BLOCKED", "IN-FLIGHT"];

/// Required components that must appear in the ecosystem integration matrix.
pub const MATRIX_REQUIRED_COMPONENTS: [&str; 14] = [
    "Elysia",
    "PhiLia093",
    "ElyLD",
    "ElyMalloc",
    "irontomb",
    "elygit",
    "calibre-voicebox",
    "hsr_by_brando",
    "ElysianFields",
    "elysian-studio",
    "DabneyMoeWebsite",
    "Skydive",
    "Zed",
    "ungate",
];

/// Expected column header labels for the ecosystem integration matrix table.
pub const MATRIX_HEADER_COLS: [&str; 7] = [
    "Component",
    "Repository / Crate",
    "Verified SHA",
    "Proof Manifest",
    "CI Profile",
    "Self-Host Profile",
    "Status",
];

/// Allowed status tokens in `docs/architecture/selfhost-and-redeploy-playbook.md`.
pub const PLAYBOOK_ALLOWED_STATUSES: [&str; 3] = ["HW-BLOCKED", "IN-FLIGHT", "READY"];

/// Required targets that must appear in the self-host and redeploy playbook.
pub const PLAYBOOK_REQUIRED_TARGETS: [&str; 11] = [
    "Cyrene workstation",
    "ThinkPad P16 Gen 2",
    "Surface Pro 11 X1E80100",
    "PhiLia093 Secure Boot",
    "System allocator",
    "Default linker",
    "agents/elysian/* CoW",
    "irontomb + elygit",
    "calibre-voicebox",
    "hsr_by_brando",
    "DabneyMoeWebsite",
];

/// Expected column header labels for the self-host and redeploy playbook table.
pub const PLAYBOOK_HEADER_COLS: [&str; 7] = [
    "Stage",
    "Target",
    "Gate / Check",
    "Artifact / Module",
    "Version / Ref",
    "Rollback",
    "Status",
];

/// Forbidden C runtime `DT_NEEDED` prefixes rejected by [`audit_elf_binary`].
pub const FORBIDDEN_C_LIB_PREFIXES: [&str; 9] = [
    "libc.so",
    "libm.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libgcc_s.so",
    "libstdc++.so",
    "ld-linux",
    "ld-musl",
];

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;

/// Summary counts produced by [`validate_ecosystem_matrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MatrixStats {
    /// Total data rows parsed from the matrix table.
    pub rows: usize,
    /// Rows with status `ACTIVE`.
    pub active: usize,
    /// Rows with status `DEFERRED`.
    pub deferred: usize,
    /// Rows with status `HW-BLOCKED`.
    pub hw_blocked: usize,
    /// Rows with status `IN-FLIGHT`.
    pub in_flight: usize,
}

impl MatrixStats {
    /// Formats a concise status summary matching the legacy Python CLI output.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        for (label, count) in [
            ("ACTIVE", self.active),
            ("DEFERRED", self.deferred),
            ("HW-BLOCKED", self.hw_blocked),
            ("IN-FLIGHT", self.in_flight),
        ] {
            if count > 0 {
                parts.push(format!("{label}={count}"));
            }
        }
        parts.push(format!("rows={}", self.rows));
        parts.join(", ")
    }
}

/// Summary counts produced by [`validate_redeploy_playbook`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlaybookStats {
    /// Total data rows parsed from the playbook table.
    pub rows: usize,
    /// Rows with status `HW-BLOCKED`.
    pub hw_blocked: usize,
    /// Rows with status `IN-FLIGHT`.
    pub in_flight: usize,
    /// Rows with status `READY`.
    pub ready: usize,
}

impl PlaybookStats {
    /// Formats a concise status summary matching the legacy Python CLI output.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        for (label, count) in [
            ("HW-BLOCKED", self.hw_blocked),
            ("IN-FLIGHT", self.in_flight),
            ("READY", self.ready),
        ] {
            if count > 0 {
                parts.push(format!("{label}={count}"));
            }
        }
        parts.push(format!("rows={}", self.rows));
        parts.join(", ")
    }
}

/// Extracted dynamic-linking fields from a little-endian ELF64 image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Elf64LinkInfo {
    /// Value of `PT_INTERP`, if present.
    pub interp: Option<String>,
    /// Shared library sonames listed in `DT_NEEDED`.
    pub needed: Vec<String>,
}

/// Audit verdict for a single binary checked by [`audit_elf_binary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfAuditResult {
    /// Input binary path string.
    pub path: String,
    /// Value of `PT_INTERP`, if parsed and present.
    pub interp: Option<String>,
    /// Shared library sonames listed in `DT_NEEDED`.
    pub needed: Vec<String>,
    /// `true` when static zero-C invariants passed.
    pub zero_c_static_ok: bool,
    /// Failure reasons when [`Self::zero_c_static_ok`] is `false`.
    pub reasons: Vec<String>,
}

impl ElfAuditResult {
    /// Converts this verdict into a deterministic JSON object.
    #[must_use]
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("path".to_string(), Json::Str(self.path.clone()));
        map.insert(
            "interp".to_string(),
            match self.interp {
                Some(ref s) => Json::Str(s.clone()),
                None => Json::Null,
            },
        );
        map.insert(
            "needed".to_string(),
            Json::Array(self.needed.iter().cloned().map(Json::Str).collect()),
        );
        map.insert(
            "zero_c_static_ok".to_string(),
            Json::Bool(self.zero_c_static_ok),
        );
        map.insert(
            "reasons".to_string(),
            Json::Array(self.reasons.iter().cloned().map(Json::Str).collect()),
        );
        Json::Object(map)
    }
}

fn is_valid_sha(s: &str) -> bool {
    (7..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_profile(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-')
        })
}

fn is_valid_stage(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 4
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2] == b'-'
        && bytes[3..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates `docs/architecture/ecosystem-integration-matrix.md` offline.
pub fn validate_ecosystem_matrix(
    matrix_path: &Path,
    repo_root: &Path,
) -> Result<MatrixStats, Vec<String>> {
    let mut errors = Vec::new();
    let mut stats = MatrixStats::default();

    let text = match fs::read_to_string(matrix_path) {
        Ok(t) => t,
        Err(_) => {
            return Err(vec![format!(
                "missing matrix file: {}",
                matrix_path.display()
            )]);
        }
    };

    let mut saw_header = false;
    let mut seen_components: BTreeSet<String> = BTreeSet::new();

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let stripped = raw.trim();
        if !(stripped.starts_with('|') && stripped.ends_with('|')) {
            if saw_header {
                break;
            }
            continue;
        }
        let cells = split_ledger_row(stripped);
        if cells.as_slice() == MATRIX_HEADER_COLS {
            saw_header = true;
            continue;
        }
        if cells.iter().all(|c| is_separator_cell(c)) {
            continue;
        }
        if !saw_header {
            continue;
        }
        if cells.len() != 7 {
            errors.push(format!(
                "line {lineno}: expected 7 columns, got {}",
                cells.len()
            ));
            continue;
        }

        let comp = cells[0];
        let repo_or_crate = cells[1];
        let sha = cells[2];
        let proof_manifest = cells[3];
        let ci_prof = cells[4];
        let selfhost_prof = cells[5];
        let status = cells[6];
        stats.rows += 1;

        if comp.is_empty() {
            errors.push(format!("line {lineno}: empty component name"));
        } else if !seen_components.insert(comp.to_string()) {
            errors.push(format!("line {lineno}: duplicate component '{comp}'"));
        }

        if repo_or_crate.is_empty() {
            errors.push(format!("line {lineno}: empty repository/crate"));
        } else if repo_or_crate.starts_with("crates/") || repo_or_crate.starts_with("nix/") {
            let (is_safe, exists) = is_safe_local_path(repo_root, repo_or_crate);
            if !is_safe {
                errors.push(format!(
                    "line {lineno}: unsafe local path '{repo_or_crate}'"
                ));
            } else if !exists {
                errors.push(format!(
                    "line {lineno}: missing local repo/crate path '{repo_or_crate}'"
                ));
            }
        } else if !is_valid_external_path(repo_or_crate) {
            errors.push(format!(
                "line {lineno}: unsafe repo/crate specifier '{repo_or_crate}'"
            ));
        }

        if !is_valid_sha(sha) {
            errors.push(format!("line {lineno}: invalid commit SHA '{sha}'"));
        }

        if proof_manifest == "none" {
            // Explicitly no proof manifest.
        } else if let Some(ext) = proof_manifest.strip_prefix("external:") {
            if !is_valid_external_path(ext) {
                errors.push(format!(
                    "line {lineno}: invalid external proof manifest '{proof_manifest}'"
                ));
            }
        } else {
            let (is_safe, exists) = is_safe_local_path(repo_root, proof_manifest);
            if !is_safe {
                errors.push(format!(
                    "line {lineno}: unsafe local proof manifest '{proof_manifest}'"
                ));
            } else if !exists {
                errors.push(format!(
                    "line {lineno}: missing local proof manifest '{proof_manifest}'"
                ));
            }
        }

        if !is_valid_profile(ci_prof) {
            errors.push(format!("line {lineno}: invalid CI profile '{ci_prof}'"));
        }
        if !is_valid_profile(selfhost_prof) {
            errors.push(format!(
                "line {lineno}: invalid self-host profile '{selfhost_prof}'"
            ));
        }

        match status {
            "ACTIVE" => stats.active += 1,
            "DEFERRED" => stats.deferred += 1,
            "HW-BLOCKED" => stats.hw_blocked += 1,
            "IN-FLIGHT" => stats.in_flight += 1,
            _ => errors.push(format!("line {lineno}: invalid status '{status}'")),
        }
    }

    if !saw_header {
        errors.push("missing matrix table header".to_string());
    }
    if stats.rows == 0 {
        errors.push("matrix table contains zero data rows".to_string());
    } else {
        for req in MATRIX_REQUIRED_COMPONENTS {
            if !seen_components.contains(req) {
                errors.push(format!("missing required ecosystem component '{req}'"));
            }
        }
    }

    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

/// Validates `docs/architecture/selfhost-and-redeploy-playbook.md` offline.
pub fn validate_redeploy_playbook(
    playbook_path: &Path,
    repo_root: &Path,
) -> Result<PlaybookStats, Vec<String>> {
    let mut errors = Vec::new();
    let mut stats = PlaybookStats::default();

    let text = match fs::read_to_string(playbook_path) {
        Ok(t) => t,
        Err(_) => {
            return Err(vec![format!(
                "missing playbook file: {}",
                playbook_path.display()
            )]);
        }
    };

    let mut saw_header = false;
    let mut seen_stages: BTreeSet<String> = BTreeSet::new();
    let mut seen_targets: BTreeSet<String> = BTreeSet::new();

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let stripped = raw.trim();
        if !(stripped.starts_with('|') && stripped.ends_with('|')) {
            if saw_header {
                break;
            }
            continue;
        }
        let cells = split_ledger_row(stripped);
        if cells.as_slice() == PLAYBOOK_HEADER_COLS {
            saw_header = true;
            continue;
        }
        if cells.iter().all(|c| is_separator_cell(c)) {
            continue;
        }
        if !saw_header {
            continue;
        }
        if cells.len() != 7 {
            errors.push(format!(
                "line {lineno}: expected 7 columns, got {}",
                cells.len()
            ));
            continue;
        }

        let stage = cells[0];
        let target = cells[1];
        let gate = cells[2];
        let artifact = cells[3];
        let ver_ref = cells[4];
        let rollback = cells[5];
        let status = cells[6];
        stats.rows += 1;

        if !is_valid_stage(stage) {
            errors.push(format!("line {lineno}: invalid stage id '{stage}'"));
        } else if !seen_stages.insert(stage.to_string()) {
            errors.push(format!("line {lineno}: duplicate stage id '{stage}'"));
        }

        if target.is_empty() {
            errors.push(format!("line {lineno}: empty target"));
        }
        seen_targets.insert(target.to_string());

        if gate.is_empty() {
            errors.push(format!("line {lineno}: empty gate/check"));
        }
        if ver_ref.is_empty() {
            errors.push(format!("line {lineno}: empty version/ref"));
        }
        if rollback.is_empty() {
            errors.push(format!("line {lineno}: empty rollback step"));
        }

        if artifact == "none" {
            // Explicitly no local artifact.
        } else if let Some(ext) = artifact.strip_prefix("external:") {
            if !is_valid_external_path(ext) {
                errors.push(format!(
                    "line {lineno}: invalid external artifact '{artifact}'"
                ));
            }
        } else {
            let (is_safe, exists) = is_safe_local_path(repo_root, artifact);
            if !is_safe {
                errors.push(format!("line {lineno}: unsafe local artifact '{artifact}'"));
            } else if !exists {
                errors.push(format!(
                    "line {lineno}: missing local artifact '{artifact}'"
                ));
            }
        }

        match status {
            "HW-BLOCKED" => stats.hw_blocked += 1,
            "IN-FLIGHT" => stats.in_flight += 1,
            "READY" => stats.ready += 1,
            _ => errors.push(format!("line {lineno}: invalid status '{status}'")),
        }
    }

    if !saw_header {
        errors.push("missing playbook table header".to_string());
    }
    if stats.rows == 0 {
        errors.push("playbook table contains zero data rows".to_string());
    } else {
        for req in PLAYBOOK_REQUIRED_TARGETS {
            if !seen_targets.contains(req) {
                errors.push(format!("missing required redeploy target '{req}'"));
            }
        }
    }

    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "offset overflow reading u16".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| "truncated ELF64 field".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "offset overflow reading u32".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| "truncated ELF64 field".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "offset overflow reading u64".to_string())?;
    let slice = data
        .get(off..end)
        .ok_or_else(|| "truncated ELF64 field".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn cstr_lossy(data: &[u8]) -> String {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

/// Parses `PT_INTERP` and `DT_NEEDED` entries from a little-endian ELF64 image.
pub fn parse_elf64_link_info(data: &[u8]) -> Result<Elf64LinkInfo, String> {
    if data.len() < 64 {
        return Err("truncated ELF64 header".to_string());
    }
    if data[0..4] != ELF_MAGIC || data[4] != ELFCLASS64 || data[5] != ELFDATA2LSB {
        return Err("not a little-endian ELF64 binary".to_string());
    }

    let phoff_u64 = read_u64_le(data, 32)?;
    let phentsize = usize::from(read_u16_le(data, 54)?);
    let phnum = usize::from(read_u16_le(data, 56)?);
    if phnum > 0 && phentsize < 56 {
        return Err(format!("invalid phentsize: {phentsize}"));
    }

    let phoff =
        usize::try_from(phoff_u64).map_err(|_| "program header offset overflow".to_string())?;
    let ph_bytes = phentsize
        .checked_mul(phnum)
        .ok_or_else(|| "program header table size overflow".to_string())?;
    let ph_end = phoff
        .checked_add(ph_bytes)
        .ok_or_else(|| "program header table end overflow".to_string())?;
    if ph_end > data.len() {
        return Err("program header table extends past EOF".to_string());
    }

    let mut interp: Option<String> = None;
    let mut dyn_range: Option<(usize, usize)> = None;
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();

    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32_le(data, base)?;
        let p_offset = read_u64_le(data, base + 8)?;
        let p_vaddr = read_u64_le(data, base + 16)?;
        let p_filesz = read_u64_le(data, base + 32)?;

        let seg_end_u64 = p_offset
            .checked_add(p_filesz)
            .ok_or_else(|| "program segment size overflow".to_string())?;
        let seg_start =
            usize::try_from(p_offset).map_err(|_| "segment offset overflow".to_string())?;
        let seg_end =
            usize::try_from(seg_end_u64).map_err(|_| "segment end overflow".to_string())?;
        if seg_end > data.len() {
            return Err("program segment extends past EOF".to_string());
        }

        match p_type {
            PT_INTERP => {
                interp = Some(cstr_lossy(&data[seg_start..seg_end]));
            }
            PT_DYNAMIC => {
                dyn_range = Some((seg_start, seg_end));
            }
            PT_LOAD => {
                loads.push((p_vaddr, p_filesz, p_offset));
            }
            _ => {}
        }
    }

    let mut needed = Vec::new();
    if let Some((dyn_start, dyn_end)) = dyn_range {
        if !(dyn_end - dyn_start).is_multiple_of(16) {
            return Err("PT_DYNAMIC size not a multiple of 16".to_string());
        }
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz: Option<u64> = None;
        let mut needed_offs: Vec<u64> = Vec::new();

        let mut off = dyn_start;
        while off < dyn_end {
            let tag = read_u64_le(data, off)?;
            let val = read_u64_le(data, off + 8)?;
            if tag == DT_NULL {
                break;
            }
            match tag {
                DT_NEEDED => needed_offs.push(val),
                DT_STRTAB => strtab_vaddr = Some(val),
                DT_STRSZ => strsz = Some(val),
                _ => {}
            }
            off += 16;
        }

        if !needed_offs.is_empty() {
            let (Some(vaddr), Some(sz)) = (strtab_vaddr, strsz) else {
                return Err("missing DT_STRTAB/DT_STRSZ".to_string());
            };
            let mut str_off: Option<usize> = None;
            for (seg_vaddr, seg_filesz, seg_offset) in loads {
                let Some(seg_vend) = seg_vaddr.checked_add(seg_filesz) else {
                    continue;
                };
                if vaddr >= seg_vaddr && vaddr < seg_vend {
                    let delta = vaddr - seg_vaddr;
                    let mapped = seg_offset
                        .checked_add(delta)
                        .ok_or_else(|| "DT_STRTAB offset overflow".to_string())?;
                    str_off = Some(
                        usize::try_from(mapped)
                            .map_err(|_| "DT_STRTAB offset overflow".to_string())?,
                    );
                    break;
                }
            }
            let start = str_off.ok_or_else(|| "DT_STRTAB out of bounds".to_string())?;
            let sz_usize = usize::try_from(sz).map_err(|_| "DT_STRSZ overflow".to_string())?;
            let end = start
                .checked_add(sz_usize)
                .ok_or_else(|| "DT_STRTAB end overflow".to_string())?;
            let strtab = data
                .get(start..end)
                .ok_or_else(|| "DT_STRTAB out of bounds".to_string())?;
            for n_off in needed_offs {
                let idx =
                    usize::try_from(n_off).map_err(|_| "DT_NEEDED offset overflow".to_string())?;
                if idx >= strtab.len() {
                    return Err("DT_NEEDED offset out of bounds".to_string());
                }
                let tail = strtab
                    .get(idx..)
                    .ok_or_else(|| "DT_NEEDED offset out of bounds".to_string())?;
                needed.push(cstr_lossy(tail));
            }
        }
    }

    Ok(Elf64LinkInfo { interp, needed })
}

/// Audits a single ELF64 binary file for zero-C static linkage.
#[must_use]
pub fn audit_elf_binary(path: &Path) -> ElfAuditResult {
    let raw_path = path.to_string_lossy().into_owned();
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return ElfAuditResult {
                path: raw_path,
                interp: None,
                needed: Vec::new(),
                zero_c_static_ok: false,
                reasons: vec![format!("read failed: {e}")],
            };
        }
    };
    let info = match parse_elf64_link_info(&bytes) {
        Ok(i) => i,
        Err(e) => {
            return ElfAuditResult {
                path: raw_path,
                interp: None,
                needed: Vec::new(),
                zero_c_static_ok: false,
                reasons: vec![e],
            };
        }
    };
    let mut reasons = Vec::new();
    if let Some(ref interp) = info.interp {
        reasons.push(format!("forbidden PT_INTERP: {interp}"));
    }
    for lib in &info.needed {
        if FORBIDDEN_C_LIB_PREFIXES
            .iter()
            .any(|pfx| lib.starts_with(pfx))
        {
            reasons.push(format!("forbidden C DT_NEEDED: {lib}"));
        }
    }
    ElfAuditResult {
        path: raw_path,
        interp: info.interp,
        needed: info.needed,
        zero_c_static_ok: reasons.is_empty(),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("xtask-b4-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repo root")
            .to_path_buf()
    }

    fn make_elf64(interp: Option<&[u8]>, needed: &[&[u8]]) -> Vec<u8> {
        let ph_count: u16 = u16::from(interp.is_some()) + if needed.is_empty() { 0 } else { 2 };
        let phoff: usize = 64;
        let mut buf = vec![0u8; phoff + usize::from(ph_count) * 56];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&ph_count.to_le_bytes());

        let mut idx = 0usize;
        if let Some(ip) = interp {
            let off = buf.len();
            buf.extend_from_slice(ip);
            buf.push(0);
            let p = phoff + idx * 56;
            buf[p..p + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
            buf[p + 8..p + 16].copy_from_slice(&(off as u64).to_le_bytes());
            buf[p + 32..p + 40].copy_from_slice(&((ip.len() + 1) as u64).to_le_bytes());
            idx += 1;
        }
        if !needed.is_empty() {
            let mut strtab = vec![0u8];
            let mut offs = Vec::new();
            for lib in needed {
                offs.push(strtab.len() as u64);
                strtab.extend_from_slice(lib);
                strtab.push(0);
            }
            let str_off = buf.len();
            let str_vaddr = 0x4000u64 + str_off as u64;
            buf.extend_from_slice(&strtab);
            let dyn_off = buf.len();
            for n_off in offs {
                buf.extend_from_slice(&DT_NEEDED.to_le_bytes());
                buf.extend_from_slice(&n_off.to_le_bytes());
            }
            buf.extend_from_slice(&DT_STRTAB.to_le_bytes());
            buf.extend_from_slice(&str_vaddr.to_le_bytes());
            buf.extend_from_slice(&DT_STRSZ.to_le_bytes());
            buf.extend_from_slice(&(strtab.len() as u64).to_le_bytes());
            buf.extend_from_slice(&DT_NULL.to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            let dyn_sz = buf.len() - dyn_off;

            let p_load = phoff + idx * 56;
            buf[p_load..p_load + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[p_load + 8..p_load + 16].copy_from_slice(&(str_off as u64).to_le_bytes());
            buf[p_load + 16..p_load + 24].copy_from_slice(&str_vaddr.to_le_bytes());
            buf[p_load + 32..p_load + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
            idx += 1;

            let p_dyn = phoff + idx * 56;
            buf[p_dyn..p_dyn + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
            buf[p_dyn + 8..p_dyn + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
            buf[p_dyn + 32..p_dyn + 40].copy_from_slice(&(dyn_sz as u64).to_le_bytes());
        }
        buf
    }

    #[test]
    fn repo_ecosystem_matrix_valid() {
        let root = repo_root();
        let matrix = root.join("docs/architecture/ecosystem-integration-matrix.md");
        let stats = validate_ecosystem_matrix(&matrix, &root).expect("valid matrix");
        assert!(stats.rows >= 14);
    }

    #[test]
    fn matrix_rejects_bad_entries_symlinks_and_stops_at_table_end() {
        let outer = temp_dir("matrix");
        let root = outer.join("repo");
        fs::create_dir_all(root.join("crates")).expect("mkdir crates");
        let secret = outer.join("outside.toml");
        fs::write(&secret, "x = 1\n").expect("write secret");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, root.join("escape.toml")).expect("symlink file");
            std::os::unix::fs::symlink(&outer, root.join("crates/escaped")).expect("symlink dir");
        }
        let matrix = root.join("matrix.md");
        let content = [
            "| Component | Repository / Crate | Verified SHA | Proof Manifest | CI Profile | Self-Host Profile | Status |",
            "| --- | --- | --- | --- | --- | --- | --- |",
            "| Elysia | ../../etc/passwd | BADSHA | escape.toml | BAD PROFILE | ok | UNKNOWN |",
            "| Elysia | crates/escaped | deadbee | external:repo//bad.toml | ok | ok | ACTIVE |",
            "| ElyLD | . | deadbee | . | ok | ok | ACTIVE |",
            "",
            "## Notes Table",
            "| Key | Value |",
            "| --- | --- |",
            "| a | b |",
        ]
        .join("\n");
        fs::write(&matrix, format!("{content}\n")).expect("write matrix");

        let errs = validate_ecosystem_matrix(&matrix, &root).expect_err("must fail");
        let joined = errs.join("\n");
        assert!(joined.contains("unsafe repo/crate specifier '../../etc/passwd'"));
        assert!(joined.contains("invalid commit SHA 'BADSHA'"));
        assert!(joined.contains("invalid CI profile 'BAD PROFILE'"));
        assert!(joined.contains("invalid status 'UNKNOWN'"));
        assert!(joined.contains("duplicate component 'Elysia'"));
        assert!(joined.contains("invalid external proof manifest 'external:repo//bad.toml'"));
        assert!(joined.contains("unsafe repo/crate specifier '.'"));
        assert!(joined.contains("unsafe local proof manifest '.'"));
        assert!(joined.contains("missing required ecosystem component 'PhiLia093'"));
        assert!(!joined.contains("expected 7 columns"));
        #[cfg(unix)]
        {
            assert!(joined.contains("unsafe local proof manifest 'escape.toml'"));
            assert!(joined.contains("unsafe local path 'crates/escaped'"));
        }
        let _ = fs::remove_dir_all(&outer);
    }

    #[test]
    fn repo_redeploy_playbook_valid() {
        let root = repo_root();
        let pb = root.join("docs/architecture/selfhost-and-redeploy-playbook.md");
        let stats = validate_redeploy_playbook(&pb, &root).expect("valid playbook");
        assert_eq!(stats.rows, 16);
    }

    #[test]
    fn playbook_rejects_bad_rows_symlinks_and_missing_targets() {
        let outer = temp_dir("playbook");
        let root = outer.join("repo");
        fs::create_dir_all(&root).expect("mkdir repo");
        let secret = outer.join("outside.nix");
        fs::write(&secret, "{}\n").expect("write secret");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, root.join("escape.nix")).expect("symlink");

        let pb = root.join("pb.md");
        let content = [
            "| Stage | Target | Gate / Check | Artifact / Module | Version / Ref | Rollback | Status |",
            "| --- | --- | --- | --- | --- | --- | --- |",
            "| BAD | Cyrene workstation | ok | ../escape | v1 |  | UNKNOWN |",
            "| 01-preflight | Cyrene workstation | ok | nix/missing.nix | v1 | revert | READY |",
            "| 01-preflight | Cyrene workstation | ok | escape.nix | v1 | revert | READY |",
        ]
        .join("\n");
        fs::write(&pb, format!("{content}\n")).expect("write pb");

        let errs = validate_redeploy_playbook(&pb, &root).expect_err("must fail");
        let joined = errs.join("\n");
        assert!(joined.contains("invalid stage id"));
        assert!(joined.contains("unsafe local artifact '../escape'"));
        assert!(joined.contains("empty rollback step"));
        assert!(joined.contains("invalid status"));
        assert!(joined.contains("missing local artifact"));
        assert!(joined.contains("duplicate stage id"));
        assert!(joined.contains("missing required redeploy target 'calibre-voicebox'"));
        #[cfg(unix)]
        assert!(joined.contains("unsafe local artifact 'escape.nix'"));
        let _ = fs::remove_dir_all(&outer);
    }

    #[test]
    fn elf64_audit_static_dynamic_and_malformed() {
        let dir = temp_dir("elf");
        let static_bin = dir.join("static_bin");
        fs::write(&static_bin, make_elf64(None, &[])).expect("write static");
        let static_res = audit_elf_binary(&static_bin);
        assert!(static_res.zero_c_static_ok);
        assert!(static_res.reasons.is_empty());

        let dyn_bin = dir.join("dyn_bin");
        fs::write(
            &dyn_bin,
            make_elf64(Some(b"/lib64/ld-linux-x86-64.so.2"), &[b"libc.so.6"]),
        )
        .expect("write dyn");
        let dyn_res = audit_elf_binary(&dyn_bin);
        assert!(!dyn_res.zero_c_static_ok);
        assert_eq!(dyn_res.reasons.len(), 2);

        let mut trunc = b"\x7fELF".to_vec();
        trunc.extend_from_slice(&[0u8; 10]);
        assert!(parse_elf64_link_info(&trunc).is_err());

        let mut bad_phent = make_elf64(Some(b"/interp"), &[]);
        bad_phent[54..56].copy_from_slice(&8u16.to_le_bytes());
        assert!(parse_elf64_link_info(&bad_phent).is_err());

        // Exact boundary n_off == strtab.len() must fail closed (not push empty string).
        let mut oob_needed = make_elf64(None, &[b"libc.so.6"]);
        // strtab is b"\0libc.so.6\0" (11 bytes) right after 64B ehdr + 2*56B phdrs (offset 176).
        // First DT_DYNAMIC entry is (DT_NEEDED=1, n_off=1) at offset 176 + 11 = 187.
        let dyn_off = 64 + 2 * 56 + 11;
        oob_needed[dyn_off + 8..dyn_off + 16].copy_from_slice(&11u64.to_le_bytes());
        assert_eq!(
            parse_elf64_link_info(&oob_needed),
            Err("DT_NEEDED offset out of bounds".to_string())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
