//! Pure-Rust dual-mode proof discovery, ratchet verification, README check,
//! and pre-commit hook installer for `tyler274/elysian-realm`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Pure-Rust ports of `verify-l1-dogfood`, `run-win-gdk-oracle`, and `run-m59-dogfood-corpus`.
pub mod batch10;
/// Pure-Rust ports of `check-zero-c-deps` and `verify-ledger`.
pub mod batch2;
/// Pure-Rust ports of `check-semver`, `cuda-ecosystem-ratchet`, and `elygit-tap-ratchet`.
pub mod batch3;
/// Pure-Rust ports of `verify-ecosystem-matrix`, `verify-redeploy-playbook`, and `audit-zero-c-elf`.
pub mod batch4;
/// Pure-Rust ports of `run-zluda-differential-oracle`, `run-degraded-soak`, and `run-cuda-conformance-gate`.
pub mod batch5;
/// Pure-Rust ports of `install-git-hooks`, `compare-4fs-zen5`, and `audit-corelibs-symbols`.
pub mod batch6;
/// Pure-Rust ports of `audit-compression-symbols`, `simpipe_diff_verify`, and `pipewire_abi_oracle`.
pub mod batch7;
/// Pure-Rust ports of `sass_diff_oracle`, `run-dual-elysia-chaos`, and `bench-4fs-zen5`.
pub mod batch8;
/// Pure-Rust ports of `audit-openssl-symbols`, `profile-l1-runtime`, and `smoke-l1-elysia-root`.
pub mod batch9;
/// Pure-Rust guard checks migrated from Python (`subcrate-readmes`, `flake-no-leaks`, `repo-ownership`).
pub mod checks;
/// Minimal strict zero-dependency JSON parser and serializer.
pub mod mini_json;

/// Summary statistics from dual-mode manifest discovery and validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestStats {
    /// Number of manifest TOML files loaded across legacy and colocated layouts.
    pub manifests_loaded: usize,
    /// Number of `[[entry]]` records parsed across all manifests.
    pub manifest_entries: usize,
    /// Number of distinct `.rs` / `.lean` proof files discovered on disk.
    pub proofs_on_disk: usize,
    /// Number of distinct proof files referenced by at least one manifest entry.
    pub bound_proofs: usize,
    /// Number of `target` paths validated on disk.
    pub targets_checked: usize,
}

/// Summary of the workspace proof-hygiene ratchet check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RatchetReport {
    /// Count of `crates/*` directories checked for `README.md`.
    pub subcrates_checked: usize,
    /// Count of Kani assume calls found outside `crates/xtask/`.
    pub kani_assumes: usize,
    /// Count of Verus escape tokens (`assume(` / `admit(`) found in Verus files.
    pub verus_escapes: usize,
    /// Maximum allowed Kani assume calls from `formal/proof-ratchet.json`.
    pub max_kani_assumes: usize,
    /// Maximum allowed Verus escapes from `formal/proof-ratchet.json`.
    pub max_verus_escapes: usize,
}

/// Parsed subset of a manifest `[[entry]]` record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Path to the proof file relative to repository root.
    pub proof: String,
    /// Target source files relative to repository root.
    pub targets: Vec<String>,
}

/// Locates the `elysian-realm` repository root by walking upward from cwd.
pub fn find_repo_root() -> Result<PathBuf, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("current_dir failed: {e}"))?;
    let mut cur = cwd.as_path();
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("formal").is_dir() {
            return Ok(cur.to_path_buf());
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => {
                return Err(
                    "could not locate repository root containing Cargo.toml and formal/"
                        .to_string(),
                );
            }
        }
    }
}

/// Normalizes a path relative to `root` using forward slashes.
#[must_use]
pub fn normalize_rel(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

/// Discovers all proof manifest TOML files across legacy and colocated layouts:
/// 1. `formal/proof-manifest.toml`
/// 2. `formal/proof-manifest.d/*.toml`
/// 3. `crates/**/proofs/manifest.toml`
#[must_use]
pub fn discover_manifests(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let main_manifest = repo_root.join("formal/proof-manifest.toml");
    if main_manifest.is_file() {
        out.push(main_manifest);
    }

    let drop_in_dir = repo_root.join("formal/proof-manifest.d");
    if let Ok(rd) = fs::read_dir(&drop_in_dir) {
        let mut drop_ins: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        drop_ins.sort();
        out.extend(drop_ins);
    }

    let crates_dir = repo_root.join("crates");
    let xtask_dir = crates_dir.join("xtask");
    let mut colocated = Vec::new();
    walk_colocated_manifests(&crates_dir, &xtask_dir, &mut colocated);
    colocated.sort();
    out.extend(colocated);
    out
}

fn walk_colocated_manifests(dir: &Path, xtask_dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "target" || name == ".git" || path == xtask_dir {
                continue;
            }
            if name == "proofs" {
                let candidate = path.join("manifest.toml");
                if candidate.is_file() {
                    out.push(candidate);
                }
            } else {
                walk_colocated_manifests(&path, xtask_dir, out);
            }
        }
    }
}

/// Discovers Verus `.rs` and Lean `.lean` proof files under `formal/{verus,lean}`
/// and colocated `crates/**/proofs/`.
#[must_use]
pub fn discover_proof_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for sub in ["formal/verus", "formal/lean"] {
        walk_proof_dir(&repo_root.join(sub), &mut out);
    }
    let crates_dir = repo_root.join("crates");
    let xtask_dir = crates_dir.join("xtask");
    walk_colocated_proofs(&crates_dir, &xtask_dir, &mut out);
    out.sort();
    out.dedup();
    out
}

fn walk_proof_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk_proof_dir(&path, out);
        } else if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("rs" | "lean")
        ) {
            out.push(path);
        }
    }
}

fn walk_colocated_proofs(dir: &Path, xtask_dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "target" || name == ".git" || path == xtask_dir {
                continue;
            }
            if name == "proofs" {
                walk_proof_dir(&path, out);
            } else {
                walk_colocated_proofs(&path, xtask_dir, out);
            }
        }
    }
}

/// Validates that a manifest-supplied path is strictly relative and cannot escape `repo_root`.
pub fn validate_repo_rel_path(raw: &str) -> Result<PathBuf, String> {
    use std::path::Component;
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') {
        return Err(format!("invalid manifest path: {raw:?}"));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(format!("absolute manifest path disallowed: {raw:?}"));
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("manifest path escapes repo root: {raw:?}"));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(format!("empty normalized manifest path: {raw:?}"));
    }
    Ok(normalized)
}

fn extract_quoted(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let end = rest.find('\'')?;
        return Some(rest[..end].to_string());
    }
    None
}

/// Parses `[[entry]]` blocks from a manifest TOML file using zero external deps.
pub fn parse_manifest_entries(toml_text: &str) -> Result<Vec<ManifestEntry>, String> {
    let mut entries = Vec::new();
    let mut current: Option<ManifestEntry> = None;
    let mut in_targets_array = false;

    for raw in toml_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[entry]]" {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            current = Some(ManifestEntry::default());
            in_targets_array = false;
            continue;
        }
        if line.starts_with('[') && !in_targets_array {
            // Sub-tables such as `[entry.constants]` stop target parsing;
            // unrelated tables end the current `[[entry]]` so keys cannot bleed.
            if !line.starts_with("[entry.")
                && let Some(entry) = current.take()
            {
                entries.push(entry);
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };

        if in_targets_array {
            if let Some(s) = extract_quoted(line) {
                entry.targets.push(s);
            }
            if line.contains(']') {
                in_targets_array = false;
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("proof")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(proof) = extract_quoted(val)
        {
            entry.proof = proof;
        } else if let Some(rest) = line.strip_prefix("targets")
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            let v = val.trim();
            if let Some(after_open) = v.strip_prefix('[') {
                if let Some(end) = after_open.find(']') {
                    for part in after_open[..end].split(',') {
                        if let Some(s) = extract_quoted(part) {
                            entry.targets.push(s);
                        }
                    }
                } else {
                    if let Some(s) = extract_quoted(after_open) {
                        entry.targets.push(s);
                    }
                    in_targets_array = true;
                }
            }
        }
    }

    if let Some(entry) = current {
        entries.push(entry);
    }

    Ok(entries)
}

/// Validates all discovered manifests and verifies every referenced proof/target exists.
pub fn check_all_manifests(repo_root: &Path) -> Result<ManifestStats, Vec<String>> {
    let manifests = discover_manifests(repo_root);
    let proof_files = discover_proof_files(repo_root);
    let mut errors = Vec::new();
    let mut stats = ManifestStats {
        manifests_loaded: manifests.len(),
        proofs_on_disk: proof_files.len(),
        ..ManifestStats::default()
    };
    let mut bound = BTreeSet::new();

    if manifests.is_empty() {
        errors.push("no proof manifests discovered under formal/ or crates/**/proofs/".to_string());
        return Err(errors);
    }

    for manifest in manifests {
        let rel_m = normalize_rel(repo_root, &manifest);
        let text = match fs::read_to_string(&manifest) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{rel_m}: failed to read manifest: {e}"));
                continue;
            }
        };
        let entries = match parse_manifest_entries(&text) {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("{rel_m}: parse error: {e}"));
                continue;
            }
        };
        for entry in entries {
            stats.manifest_entries += 1;
            if entry.proof.is_empty() {
                errors.push(format!("{rel_m}: [[entry]] missing proof path"));
                continue;
            }
            let proof_rel = match validate_repo_rel_path(&entry.proof) {
                Ok(p) => p,
                Err(msg) => {
                    errors.push(format!("{rel_m}: {msg}"));
                    continue;
                }
            };
            let proof_path = repo_root.join(&proof_rel);
            if !proof_path.is_file() {
                errors.push(format!(
                    "{rel_m}: referenced proof file missing: {}",
                    entry.proof
                ));
            } else {
                bound.insert(normalize_rel(repo_root, &proof_path));
            }
            for target in &entry.targets {
                stats.targets_checked += 1;
                let target_rel = match validate_repo_rel_path(target) {
                    Ok(p) => p,
                    Err(msg) => {
                        errors.push(format!("{rel_m}: {msg}"));
                        continue;
                    }
                };
                if !repo_root.join(&target_rel).exists() {
                    errors.push(format!("{rel_m}: target path missing: {target}"));
                }
            }
        }
    }

    stats.bound_proofs = bound.len();
    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

fn extract_json_usize(json: &str, key: &str) -> Result<usize, String> {
    let needle = format!("\"{key}\"");
    let idx = json
        .find(&needle)
        .ok_or_else(|| format!("missing key {needle} in formal/proof-ratchet.json"))?;
    let after_key = &json[idx + needle.len()..];
    let after_colon = after_key
        .trim_start()
        .strip_prefix(':')
        .ok_or_else(|| format!("expected ':' after {needle}"))?
        .trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits
        .parse::<usize>()
        .map_err(|_| format!("invalid integer for {needle}"))
}

fn scan_rs_files_excluding_xtask(dir: &Path, xtask_dir: &Path, kani_assumes: &mut usize) {
    let needle = ["kani", "::", "assume("].concat();
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == ".git" || path == xtask_dir {
                continue;
            }
            scan_rs_files_excluding_xtask(&path, xtask_dir, kani_assumes);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
            && let Ok(text) = fs::read_to_string(&path)
        {
            for line in text.lines() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains(&needle) {
                    *kani_assumes += 1;
                }
            }
        }
    }
}

fn scan_verus_escapes(proof_files: &[PathBuf], verus_escapes: &mut usize) {
    for path in proof_files {
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines() {
            let code = line.split("//").next().unwrap_or("").trim();
            if code.contains("admit(") || code.contains("assume(") {
                *verus_escapes += 1;
            }
        }
    }
}

/// Checks `formal/proof-ratchet.json` limits and verifies every `crates/*` directory has a `README.md`.
pub fn check_proof_ratchet(repo_root: &Path) -> Result<RatchetReport, Vec<String>> {
    let mut errors = Vec::new();
    let ratchet_path = repo_root.join("formal/proof-ratchet.json");
    let text = fs::read_to_string(&ratchet_path)
        .map_err(|e| vec![format!("failed to read formal/proof-ratchet.json: {e}")])?;

    let max_kani_assumes = match extract_json_usize(&text, "max_kani_assumes") {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            0
        }
    };
    let max_verus_escapes = match extract_json_usize(&text, "max_verus_escapes") {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            0
        }
    };

    let crates_dir = repo_root.join("crates");
    let xtask_dir = crates_dir.join("xtask");
    let mut kani_assumes = 0usize;
    scan_rs_files_excluding_xtask(&crates_dir, &xtask_dir, &mut kani_assumes);

    let proof_files = discover_proof_files(repo_root);
    let mut verus_escapes = 0usize;
    scan_verus_escapes(&proof_files, &mut verus_escapes);

    if kani_assumes > max_kani_assumes {
        errors.push(format!(
            "Kani assume count regressed: {kani_assumes} > max_kani_assumes {max_kani_assumes}"
        ));
    }
    if verus_escapes > max_verus_escapes {
        errors.push(format!(
            "verus escape count regressed: {verus_escapes} > max_verus_escapes {max_verus_escapes}"
        ));
    }

    let mut subcrates_checked = 0usize;
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(repo_root.join("crates")) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            if p.join("Cargo.toml").is_file() {
                candidate_dirs.push(p);
            } else if let Ok(sub) = fs::read_dir(&p) {
                for child in sub.flatten() {
                    let cp = child.path();
                    if cp.is_dir() && cp.join("Cargo.toml").is_file() {
                        candidate_dirs.push(cp);
                    }
                }
            }
        }
    }
    candidate_dirs.sort();
    for dir in candidate_dirs {
        let cargo_path = dir.join("Cargo.toml");
        let is_pkg = fs::read_to_string(&cargo_path)
            .map(|s| s.lines().any(|l| l.trim() == "[package]"))
            .unwrap_or(false);
        if !is_pkg {
            continue;
        }
        subcrates_checked += 1;
        if !dir.join("README.md").is_file() {
            errors.push(format!(
                "{}: missing required README.md",
                normalize_rel(repo_root, &dir)
            ));
        }
    }

    let report = RatchetReport {
        subcrates_checked,
        kani_assumes,
        verus_escapes,
        max_kani_assumes,
        max_verus_escapes,
    };

    if errors.is_empty() {
        Ok(report)
    } else {
        Err(errors)
    }
}

/// Content installed into `.git/hooks/pre-commit`.
pub const PRE_COMMIT_HOOK: &str = "\
#!/bin/sh
set -eu
cargo run --offline -p xtask -- check
";

/// Installs or previews the workspace pre-commit hook.
pub fn install_pre_commit_hook(
    repo_root: &Path,
    dry_run: bool,
    force: bool,
) -> Result<String, String> {
    let hooks_dir = repo_root.join(".git/hooks");
    let hook_path = hooks_dir.join("pre-commit");
    if dry_run {
        return Ok(format!(
            "dry-run: would write {} ({} bytes)",
            normalize_rel(repo_root, &hook_path),
            PRE_COMMIT_HOOK.len()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&hooks_dir)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "{} must not be a symlink",
            normalize_rel(repo_root, &hooks_dir)
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&hook_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "{} must not be a symlink",
            normalize_rel(repo_root, &hook_path)
        ));
    }
    if hook_path.exists() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            normalize_rel(repo_root, &hook_path)
        ));
    }
    fs::create_dir_all(&hooks_dir).map_err(|e| format!("create hooks dir failed: {e}"))?;
    fs::write(&hook_path, PRE_COMMIT_HOOK).map_err(|e| format!("write hook failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&hook_path, perms).map_err(|e| format!("chmod hook failed: {e}"))?;
    }
    Ok(format!(
        "installed {}",
        normalize_rel(repo_root, &hook_path)
    ))
}

/// Runs an external command and fails closed on spawn error or non-zero exit.
pub fn run_command(mut cmd: Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("{label}: failed to spawn: {e}"))?;
    if !status.success() {
        return Err(format!("{label}: exited with {status}"));
    }
    Ok(())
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
                "elysian-xtask-test-{tag}-{}-{nanos}",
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

    #[test]
    fn dual_mode_discovery_finds_legacy_drop_in_and_colocated() {
        let tmp = TempDir::new("dual-mode");
        let root = &tmp.0;
        fs::create_dir_all(root.join("formal/proof-manifest.d")).expect("manifest.d");
        fs::create_dir_all(root.join("formal/verus")).expect("verus");
        fs::create_dir_all(root.join("crates/demo/proofs")).expect("colocated");
        fs::create_dir_all(root.join("crates/demo/src")).expect("src");
        fs::create_dir_all(root.join("crates/xtask/src")).expect("xtask");

        fs::write(
            root.join("crates/demo/Cargo.toml"),
            "[package]\nname='demo'\n",
        )
        .expect("cargo");
        fs::write(root.join("crates/demo/README.md"), "# demo\n").expect("readme");
        fs::write(root.join("crates/demo/src/lib.rs"), "pub fn ok() {}\n").expect("lib");
        let self_marker = ["kani", "::", "assume("].concat();
        fs::write(
            root.join("crates/xtask/src/main.rs"),
            format!("fn self_doc() {{ let _ = \"{self_marker}\"; }}\n"),
        )
        .expect("xtask self");
        fs::write(root.join("formal/verus/a.rs"), "fn main() {}\n").expect("a.rs");
        fs::write(
            root.join("crates/demo/proofs/b.lean"),
            "theorem t : True := trivial\n",
        )
        .expect("b.lean");
        fs::write(
            root.join("formal/proof-manifest.toml"),
            "[[entry]]\nproof = \"formal/verus/a.rs\"\ntargets = [\"crates/demo/src/lib.rs\"]\n",
        )
        .expect("root manifest");
        fs::write(
            root.join("formal/proof-manifest.d/drop.toml"),
            "[[entry]]\nproof = \"formal/verus/a.rs\"\ntargets = [\n  \"crates/demo/src/lib.rs\",\n]\n",
        )
        .expect("drop manifest");
        fs::write(
            root.join("crates/demo/proofs/manifest.toml"),
            "[[entry]]\nproof = \"crates/demo/proofs/b.lean\"\ntargets = [\"crates/demo/src/lib.rs\"]\n",
        )
        .expect("colocated manifest");
        fs::write(
            root.join("formal/proof-ratchet.json"),
            "{\"max_kani_assumes\":0,\"max_verus_escapes\":0}\n",
        )
        .expect("ratchet");

        let stats = check_all_manifests(root).expect("manifests ok");
        assert_eq!(stats.manifests_loaded, 3);
        assert_eq!(stats.manifest_entries, 3);
        assert_eq!(stats.proofs_on_disk, 2);
        assert_eq!(stats.bound_proofs, 2);
        assert_eq!(stats.targets_checked, 3);

        let ratchet = check_proof_ratchet(root).expect("ratchet excludes xtask");
        assert_eq!(ratchet.kani_assumes, 0);
        assert_eq!(ratchet.verus_escapes, 0);
        assert_eq!(ratchet.subcrates_checked, 1);
    }

    #[test]
    fn missing_proof_file_fails_closed() {
        let tmp = TempDir::new("missing");
        let root = &tmp.0;
        fs::create_dir_all(root.join("formal")).expect("formal");
        fs::write(
            root.join("formal/proof-manifest.toml"),
            "[[entry]]\nproof = \"formal/verus/ghost.rs\"\ntargets = []\n",
        )
        .expect("manifest");
        let errs = check_all_manifests(root).expect_err("should fail");
        assert!(errs[0].contains("ghost.rs"));
    }

    #[test]
    fn manifest_path_escape_and_trailing_table_rejected() {
        assert!(validate_repo_rel_path("/etc/passwd").is_err());
        assert!(validate_repo_rel_path("../secret.rs").is_err());
        assert!(validate_repo_rel_path("crates/../secret.rs").is_err());
        assert!(validate_repo_rel_path("formal/verus/ok.rs").is_ok());

        let toml = "[[entry]]\nproof = \"formal/verus/a.rs\"\ntargets = []\n[ratchet]\nproof = \"/etc/passwd\"\n";
        let entries = parse_manifest_entries(toml).expect("parsed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].proof, "formal/verus/a.rs");
    }

    #[test]
    fn hook_install_dry_run_and_overwrite_guard() {
        let tmp = TempDir::new("hooks");
        let root = &tmp.0;
        fs::create_dir_all(root.join(".git")).expect(".git");
        let preview = install_pre_commit_hook(root, true, false).expect("dry-run");
        assert!(preview.contains("dry-run:"));
        assert!(!root.join(".git/hooks/pre-commit").exists());

        install_pre_commit_hook(root, false, false).expect("install");
        assert!(root.join(".git/hooks/pre-commit").is_file());
        assert!(install_pre_commit_hook(root, false, false).is_err());
        install_pre_commit_hook(root, false, true).expect("force overwrite");
    }
}
