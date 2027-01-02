//! Pure-Rust workspace guard checks migrated from Python scripts:
//! - `check-subcrate-readmes`: 100% subcrate `README.md` coverage and zero em dashes.
//! - `check-flake-no-leaks`: zero-leak closure guard for `nix/modules` and `nix/overlays`.
//! - `check-repo-ownership`: crate ownership boundary guard for `crates/`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::normalize_rel;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Directory names skipped during recursive `Cargo.toml` discovery.
const README_SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];

/// Shrink-only ceiling on legacy kernel-domain crates awaiting migration.
pub const MAX_LEGACY_KERNEL_CRATES: usize = 0;

/// Explicit allowlist of legacy kernel-domain crates awaiting migration.
pub const LEGACY_KERNEL_CRATES: &[&str] = &[];

/// Two-level domain directories permitted under `crates/`.
pub const DOMAIN_DIRS: &[&str] = &[
    "audio", "build", "compat", "desktop", "eda", "formal", "gpu", "os", "storage", "virt",
];

/// Umbrella, userspace, tooling, GPU, packaging, and documentation crates owned here.
pub const ALLOWED_REALM_CRATES: &[&str] = &[
    "elygit",
    "elygit-core",
    "elygit-merge",
    "elygit-tap-harness",
    "elygit-transport",
    "elynix",
    "elynix-cargo-cas",
    "elysian-aarch64-model",
    "elysian-acp-agent",
    "elysian-agent-guardrails",
    "elysian-agent-sandbox",
    "elysian-ai-copilot",
    "elysian-antt-bridge",
    "elysian-app-corpus",
    "elysian-app-corpus-oracle",
    "elysian-assurance-gate",
    "elysian-audio-session",
    "elysian-bench-suite",
    "elysian-book-audiobook",
    "elysian-book-citations",
    "elysian-book-director",
    "elysian-book-render",
    "elysian-book-web-reader",
    "elysian-bpf-oracle",
    "elysian-browser-compat-oracle",
    "elysian-bt-macho",
    "elysian-companion-oracle",
    "elysian-cri-runtime",
    "elysian-cubin-elf",
    "elysian-cuda-ecosystem",
    "elysian-cuda-ml-abi",
    "elysian-cuda-ml-libs",
    "elysian-cuda-p2p-oracle",
    "elysian-cuda-v2-audit",
    "elysian-cuda-vk",
    "elysian-cuda-vk-core",
    "elysian-cutover-gate",
    "elysian-cutover-preflight",
    "elysian-degraded-soak",
    "elysian-dev-env",
    "elysian-dev-qa",
    "elysian-dm",
    "elysian-dogfood-harness",
    "elysian-dogfood-telemetry",
    "elysian-drm-kms",
    "elysian-dx12-runtime",
    "elysian-e2e-deploy-oracle",
    "elysian-eda-ir",
    "elysian-eda-lsp",
    "elysian-eda-view",
    "elysian-fault-lab",
    "elysian-fc-ext",
    "elysian-firstparty-gpu-conformance",
    "elysian-forge-audit",
    "elysian-forge-ci",
    "elysian-forge-git",
    "elysian-forge-mirror",
    "elysian-forge-schema",
    "elysian-fpga-amd",
    "elysian-fpga-broker",
    "elysian-fpga-db",
    "elysian-fpga-eda-audit",
    "elysian-fpga-eda-bench",
    "elysian-fpga-emerging",
    "elysian-fpga-lattice-intel",
    "elysian-fpga-mcp",
    "elysian-gds-llm-oracle",
    "elysian-gpu-compat-oracle",
    "elysian-gpu-conformance",
    "elysian-greeter",
    "elysian-hotswap-audit",
    "elysian-hotswap-bench",
    "elysian-hoyoverse-oracle",
    "elysian-hsrforge-oracle",
    "elysian-hw-dbg",
    "elysian-hw-formal",
    "elysian-hw-profiles",
    "elysian-init",
    "elysian-install-gui",
    "elysian-jack-shim",
    "elysian-journald",
    "elysian-kwin",
    "elysian-l1-ci-runner",
    "elysian-l1-dogfood",
    "elysian-l1-selfhost",
    "elysian-l1-zfs-provision",
    "elysian-libc-oracle",
    "elysian-libjack-abi",
    "elysian-libnss-systemd-abi",
    "elysian-libpipewire-abi",
    "elysian-libsystemd-abi",
    "elysian-libudev-abi",
    "elysian-llm-router",
    "elysian-logind",
    "elysian-machine-cert",
    "elysian-media-verify",
    "elysian-metal-runtime",
    "elysian-milestone-audits",
    "elysian-multihop-vfio",
    "elysian-nested-overhead-bench",
    "elysian-nested-virt-oracle",
    "elysian-nfs-rdma-harness",
    "elysian-oci-oracle",
    "elysian-onnx-cuda-conformance",
    "elysian-openssl-abi",
    "elysian-oracle",
    "elysian-pam-systemd-abi",
    "elysian-pipewire-daemon",
    "elysian-pipewire-graph",
    "elysian-pipewire-proto",
    "elysian-pnr-dfx",
    "elysian-pnr-place",
    "elysian-pnr-route",
    "elysian-pnr-sta-audit",
    "elysian-pnr-sta-bench",
    "elysian-probe",
    "elysian-proof-referee",
    "elysian-pw-alsa",
    "elysian-pw-cli",
    "elysian-pw-pulse",
    "elysian-pytorch-cuda-conformance",
    "elysian-rattle-target",
    "elysian-recovery-ctl",
    "elysian-release-guard",
    "elysian-relibc",
    "elysian-relibc-verify",
    "elysian-riscv64-model",
    "elysian-rt-audio",
    "elysian-rtm-fuzz",
    "elysian-sandbox-policy",
    "elysian-sass-audit",
    "elysian-sass-decode",
    "elysian-sass-ir",
    "elysian-sass-lift",
    "elysian-sass-lifter",
    "elysian-sass-opt",
    "elysian-sim",
    "elysian-simpipe-oracle",
    "elysian-skydive-a11y",
    "elysian-skydive-overlay",
    "elysian-sovereign-ssh",
    "elysian-sta",
    "elysian-stage4-bench",
    "elysian-storage-bridge-audit",
    "elysian-subhost-audit",
    "elysian-subhost-ctl",
    "elysian-subhost-mcp",
    "elysian-sv",
    "elysian-synth",
    "elysian-sys",
    "elysian-sysdaemons",
    "elysian-systemd-audit",
    "elysian-systemd-cli",
    "elysian-systemd-client",
    "elysian-systemd-core",
    "elysian-systemd-nss-pam",
    "elysian-systemd-oracle",
    "elysian-udevd",
    "elysian-uefi-model",
    "elysian-uname",
    "elysian-unsafe-audit",
    "elysian-upstream-watch",
    "elysian-uutils-conformance",
    "elysian-vgsp-audit",
    "elysian-vgsp-ctl",
    "elysian-vhdl",
    "elysian-vk-compositor",
    "elysian-vk-hw-accel",
    "elysian-vmm",
    "elysian-vmm-faultblk",
    "elysian-vmm-nvme",
    "elysian-vmm-parity",
    "elysian-vmm-seedfat",
    "elysian-vmm-usernet",
    "elysian-vodka-check",
    "elysian-wayland-core",
    "elysian-win-abi",
    "elysian-win-gdk-audit",
    "elysian-win-gdk-oracle",
    "elysian-win-io-haptics",
    "elysian-x86-model-oracle",
    "elysian-xdg-portal",
    "elysian-zed-fpga",
    "elysian-zfs-delegate",
    "elysian-zluda-oracle",
    "elysian-zpool-compat",
    "xtask",
];

/// Consolidated NixOS modules and overlays subject to strict path checks.
pub const CONSOLIDATED_MODULES: &[&str] = &[
    "nix/modules/elysian-agent-sandbox.nix",
    "nix/modules/elyos-github-runners.nix",
    "nix/modules/elysian-scheduler.nix",
    "nix/modules/rustc-elymalloc.nix",
    "nix/modules/agents-pool.nix",
    "nix/modules/world-rebuild.nix",
    "nix/modules/cyrene-live-iso-ai.nix",
    "nix/overlays/rustc-elymalloc.nix",
];

/// Exact reviewed defensive denylist / usage placeholder lines (never real leaks).
const ALLOWLISTED_LINES: &[(&str, &str, &str)] = &[
    (
        "nix/modules/elysian-subhost-vm.nix",
        "pat_token_path",
        "\"pat.token\"",
    ),
    (
        "nix/modules/live-usb.nix",
        "disk_by_id_serial",
        "echo \"usage: elysian-install-nested-dev-env [--target-disk /dev/disk/by-id/...] [--state-dir DIR] [--key-path PATH] [--apply --confirm-erase]\"",
    ),
];

/// Outcome produced by [`check_subcrate_readmes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubcrateReadmeReport {
    /// Total number of `Cargo.toml` packages discovered.
    pub total: usize,
    /// Relative paths (and crate names) missing a non-empty README.
    pub missing: Vec<String>,
    /// Relative paths of README files containing U+2014 em dashes.
    pub em_dashes: Vec<String>,
}

/// Statistics produced by [`check_repo_ownership`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepoOwnershipStats {
    /// Count of crate directories found under `crates/`.
    pub crates_on_disk: usize,
    /// Count of legacy crates still present on disk.
    pub legacy_remaining: usize,
    /// Configured shrink-only ceiling for legacy crates.
    pub max_legacy: usize,
}

fn walk_cargo_tomls(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if path.is_dir() {
            if README_SKIP_DIRS.contains(&name) {
                continue;
            }
            walk_cargo_tomls(&path, out);
        } else if name == "Cargo.toml" {
            out.push(path);
        }
    }
}

fn extract_package_name(cargo_text: &str) -> Option<String> {
    for line in cargo_text.lines() {
        let Some(rest) = line.strip_prefix("name") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let after_eq = after_eq.trim_start();
        let Some(quoted) = after_eq.strip_prefix('"') else {
            continue;
        };
        if let Some(end) = quoted.find('"') {
            return Some(quoted[..end].to_string());
        }
    }
    None
}

/// Verifies every `[package]` `Cargo.toml` under `root` has a non-empty README
/// without U+2014 em dashes.
#[must_use]
pub fn check_subcrate_readmes(root: &Path) -> SubcrateReadmeReport {
    let mut cargos = Vec::new();
    walk_cargo_tomls(root, &mut cargos);
    cargos.sort();

    let mut report = SubcrateReadmeReport::default();
    for cargo in cargos {
        let Ok(raw) = fs::read(&cargo) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        if !text.lines().any(|line| line.trim_end() == "[package]") {
            continue;
        }
        let Some(crate_dir) = cargo.parent() else {
            continue;
        };
        let rel = normalize_rel(root, crate_dir);
        report.total += 1;

        let readme = ["README.md", "readme.md"]
            .into_iter()
            .map(|name| crate_dir.join(name))
            .find(|cand| cand.is_file());
        let Some(readme_path) = readme else {
            let fallback_name = crate_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            let name = extract_package_name(&text).unwrap_or_else(|| fallback_name.to_string());
            report.missing.push(format!("{rel} ({name})"));
            continue;
        };
        let Ok(readme_raw) = fs::read(&readme_path) else {
            let rname = readme_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("README.md");
            report.missing.push(format!("{rel} (empty {rname})"));
            continue;
        };
        let content = String::from_utf8_lossy(&readme_raw);
        if content.trim().is_empty() {
            let rname = readme_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("README.md");
            report.missing.push(format!("{rel} (empty {rname})"));
            continue;
        }
        if content.contains('\u{2014}') {
            report.em_dashes.push(normalize_rel(root, &readme_path));
        }
    }
    report
}

fn walk_nix_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk_nix_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("nix") {
            out.push(path);
        }
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_disk_by_id_serial(line: &str) -> bool {
    let needle = "/dev/disk/by-id/";
    let mut start = 0usize;
    while let Some(pos) = line[start..].find(needle) {
        let after = &line[start + pos + needle.len()..];
        if let Some(ch) = after.chars().next()
            && !ch.is_whitespace()
            && ch != '"'
            && ch != '\''
        {
            return true;
        }
        start += pos + needle.len();
    }
    false
}

fn has_pem_private_key(line: &str) -> bool {
    let begin = "-----BEGIN ";
    let end = "PRIVATE KEY-----";
    let mut start = 0usize;
    while let Some(bpos) = line[start..].find(begin) {
        let rest = &line[start + bpos + begin.len()..];
        if let Some(epos) = rest.find(end) {
            let middle = &rest[..epos];
            if middle.bytes().all(|b| b.is_ascii_uppercase() || b == b' ') {
                return true;
            }
        }
        start += bpos + begin.len();
    }
    false
}

fn has_prefixed_token(
    line: &str,
    prefix: &str,
    min_tail: usize,
    exact_len: bool,
    upper_num_only: bool,
    allow_underscore: bool,
) -> bool {
    let bytes = line.as_bytes();
    let pbytes = prefix.as_bytes();
    if bytes.len() < pbytes.len() + min_tail {
        return false;
    }
    let mut i = 0usize;
    while i + pbytes.len() <= bytes.len() {
        if &bytes[i..i + pbytes.len()] == pbytes {
            let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if left_ok {
                let mut j = i + pbytes.len();
                while j < bytes.len() {
                    let b = bytes[j];
                    let ok = if upper_num_only {
                        b.is_ascii_uppercase() || b.is_ascii_digit()
                    } else {
                        b.is_ascii_alphanumeric() || (allow_underscore && b == b'_')
                    };
                    if !ok {
                        break;
                    }
                    j += 1;
                }
                let tail_len = j - (i + pbytes.len());
                let right_ok = j == bytes.len() || !is_word_byte(bytes[j]);
                let len_ok = if exact_len {
                    tail_len == min_tail
                } else {
                    tail_len >= min_tail
                };
                if len_ok && right_ok {
                    return true;
                }
            }
            i += pbytes.len();
        } else {
            i += 1;
        }
    }
    false
}

fn has_github_token_literal(line: &str) -> bool {
    let classic = ["gh", "p_"].concat();
    let fine_grained = ["github_", "pat_"].concat();
    has_prefixed_token(line, &classic, 20, false, false, false)
        || has_prefixed_token(line, &fine_grained, 20, false, false, true)
}

fn has_aws_key_literal(line: &str) -> bool {
    let aws_prefix = ["AK", "IA"].concat();
    has_prefixed_token(line, &aws_prefix, 16, true, true, false)
}

fn has_expose_daemon_default_true(text: &str) -> bool {
    let key = "exposeHostNixDaemon";
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(key) {
        let after_key = &text[start + pos + key.len()..];
        let trimmed = after_key.trim_start();
        if let Some(after_eq) = trimmed.strip_prefix('=') {
            // Restrict search to this option's own `{ ... }` block (or up to `;` if scalar).
            let mut scope_end = after_eq.len();
            let mut depth = 0usize;
            let mut saw_brace = false;
            for (i, ch) in after_eq.char_indices() {
                match ch {
                    '{' => {
                        saw_brace = true;
                        depth += 1;
                    }
                    '}' if saw_brace => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            scope_end = i;
                            break;
                        }
                    }
                    ';' if !saw_brace => {
                        scope_end = i;
                        break;
                    }
                    _ => {}
                }
            }
            let scoped = &after_eq[..scope_end];
            let mut dstart = 0usize;
            while let Some(dpos) = scoped[dstart..].find("default") {
                let d_abs = dstart + dpos;
                let left_ok = d_abs == 0 || !is_word_byte(scoped.as_bytes()[d_abs - 1]);
                let after_def = &scoped[d_abs + "default".len()..];
                if left_ok
                    && let Some(after_def_eq) = after_def.trim_start().strip_prefix('=')
                    && let Some(after_true) = after_def_eq.trim_start().strip_prefix("true")
                    && after_true.trim_start().starts_with(';')
                {
                    return true;
                }
                dstart = d_abs + "default".len();
            }
        }
        start += pos + key.len();
    }
    false
}

fn is_allowlisted(rel: &str, label: &str, line: &str) -> bool {
    let trimmed = line.trim();
    ALLOWLISTED_LINES
        .iter()
        .any(|&(r, l, exact)| r == rel && l == label && exact == trimmed)
}

fn has_unallowlisted_line_match(
    rel: &str,
    label: &str,
    text: &str,
    pred: impl Fn(&str) -> bool,
) -> bool {
    text.lines()
        .any(|line| pred(line) && !is_allowlisted(rel, label, line))
}

/// Scans `nix/modules` and `nix/overlays` for forbidden serials, key paths,
/// credential literals, and unsafe daemon defaults.
///
/// Returns the number of `.nix` files scanned on success.
pub fn check_flake_no_leaks(root: &Path) -> Result<usize, Vec<String>> {
    let mut targets = Vec::new();
    for subdir in ["nix/modules", "nix/overlays"] {
        let dir = root.join(subdir);
        if dir.is_dir() {
            walk_nix_files(&dir, &mut targets);
        }
    }
    targets.sort();

    let personal_home = ["/home/", "luluco"].concat();
    let mut errors = Vec::new();

    for path in &targets {
        let rel = normalize_rel(root, path);
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{rel}: failed to read file: {e}"));
                continue;
            }
        };

        if has_unallowlisted_line_match(&rel, "disk_by_id_serial", &text, has_disk_by_id_serial) {
            errors.push(format!("{rel}: forbidden pattern 'disk_by_id_serial'"));
        }
        if has_unallowlisted_line_match(&rel, "zfs_key_path", &text, |l| {
            l.contains("/etc/zfs/keys/")
        }) {
            errors.push(format!("{rel}: forbidden pattern 'zfs_key_path'"));
        }
        if has_unallowlisted_line_match(&rel, "pat_token_path", &text, |l| l.contains("pat.token"))
        {
            errors.push(format!("{rel}: forbidden pattern 'pat_token_path'"));
        }
        if has_unallowlisted_line_match(&rel, "pem_private_key", &text, has_pem_private_key) {
            errors.push(format!("{rel}: forbidden pattern 'pem_private_key'"));
        }
        if has_unallowlisted_line_match(
            &rel,
            "github_token_literal",
            &text,
            has_github_token_literal,
        ) {
            errors.push(format!("{rel}: forbidden pattern 'github_token_literal'"));
        }
        if has_unallowlisted_line_match(&rel, "aws_key_literal", &text, has_aws_key_literal) {
            errors.push(format!("{rel}: forbidden pattern 'aws_key_literal'"));
        }
        if has_expose_daemon_default_true(&text) {
            errors.push(format!(
                "{rel}: forbidden pattern 'expose_daemon_default_true'"
            ));
        }

        if CONSOLIDATED_MODULES.contains(&rel.as_str()) {
            if has_unallowlisted_line_match(&rel, "sbctl_path", &text, |l| {
                l.contains("/var/lib/sbctl")
            }) {
                errors.push(format!(
                    "{rel}: forbidden consolidated-module pattern 'sbctl_path'"
                ));
            }
            if has_unallowlisted_line_match(&rel, "hardcoded_personal_home", &text, |l| {
                l.contains(&personal_home)
            }) {
                errors.push(format!(
                    "{rel}: forbidden consolidated-module pattern 'hardcoded_personal_home'"
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(targets.len())
    } else {
        Err(errors)
    }
}

/// Validates `crates/` ownership boundaries against `legacy`, `allowed`, and `max_legacy`.
pub fn check_repo_ownership(
    repo_root: &Path,
    legacy: &[&str],
    allowed: &[&str],
    max_legacy: usize,
) -> Result<RepoOwnershipStats, Vec<String>> {
    let mut errors = Vec::new();
    let legacy_set: BTreeSet<&str> = legacy.iter().copied().collect();
    let allowed_set: BTreeSet<&str> = allowed.iter().copied().collect();

    let overlap: Vec<&str> = legacy_set.intersection(&allowed_set).copied().collect();
    if !overlap.is_empty() {
        errors.push(format!(
            "crates listed in both legacy and allowed sets: {overlap:?}"
        ));
    }

    if legacy_set.len() > max_legacy {
        errors.push(format!(
            "LEGACY_KERNEL_CRATES size {} exceeds shrink-only ceiling {max_legacy}",
            legacy_set.len()
        ));
    }

    let crates_dir = repo_root.join("crates");
    if !crates_dir.is_dir() {
        errors.push(format!(
            "missing crates/ directory under {}",
            repo_root.display()
        ));
        return Err(errors);
    }

    let mut on_disk: BTreeSet<String> = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(&crates_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !p.is_dir() || name.starts_with('.') {
                continue;
            }
            if DOMAIN_DIRS.contains(&name.as_str()) && !p.join("Cargo.toml").is_file() {
                let Ok(children) = fs::read_dir(&p) else {
                    continue;
                };
                for child in children.flatten() {
                    let cp = child.path();
                    let cname = child.file_name().to_string_lossy().into_owned();
                    if cp.is_dir() && !cname.starts_with('.') {
                        on_disk.insert(cname);
                    }
                }
            } else {
                on_disk.insert(name);
            }
        }
    }

    let legacy_remaining = on_disk
        .iter()
        .filter(|name| legacy_set.contains(name.as_str()))
        .count();

    let unknown: Vec<&str> = on_disk
        .iter()
        .map(String::as_str)
        .filter(|name| !legacy_set.contains(name) && !allowed_set.contains(name))
        .collect();
    if !unknown.is_empty() {
        errors.push(format!(
            "unclassified crate(s) in elysian-realm/crates/ (kernel-domain crates belong in \
             their owning repo such as Elysia, PhiLia093, ElyLD, or ElyMalloc): {unknown:?}"
        ));
    }

    let stale_legacy: Vec<&str> = legacy_set
        .iter()
        .copied()
        .filter(|name| !on_disk.contains(*name))
        .collect();
    if !stale_legacy.is_empty() {
        errors.push(format!(
            "migrated legacy crate(s) removed from disk; shrink LEGACY_KERNEL_CRATES and \
             MAX_LEGACY_KERNEL_CRATES accordingly: {stale_legacy:?}"
        ));
    }

    let stats = RepoOwnershipStats {
        crates_on_disk: on_disk.len(),
        legacy_remaining,
        max_legacy,
    };

    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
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
                "elysian-xtask-checks-{tag}-{}-{nanos}",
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
    fn subcrate_readmes_detects_missing_empty_and_em_dash() {
        let tmp = TempDir::new("readmes");
        let root = &tmp.0;
        let ok = root.join("crates/ok-crate");
        fs::create_dir_all(&ok).expect("ok dir");
        fs::write(ok.join("Cargo.toml"), "[package]\nname = \"ok-crate\"\n").expect("ok cargo");
        fs::write(ok.join("README.md"), "# ok-crate\nClean readme.\n").expect("ok readme");

        let clean = check_subcrate_readmes(root);
        assert_eq!(clean.total, 1);
        assert!(clean.missing.is_empty());
        assert!(clean.em_dashes.is_empty());

        let miss = root.join("crates/miss-crate");
        fs::create_dir_all(&miss).expect("miss dir");
        fs::write(
            miss.join("Cargo.toml"),
            "[package]\nname = \"miss-crate\"\n",
        )
        .expect("miss cargo");
        let missing = check_subcrate_readmes(root);
        assert_eq!(missing.total, 2);
        assert_eq!(missing.missing.len(), 1);
        assert!(missing.em_dashes.is_empty());

        fs::write(miss.join("README.md"), "   \n").expect("empty readme");
        let empty = check_subcrate_readmes(root);
        assert_eq!(empty.missing.len(), 1);
        assert!(empty.missing[0].contains("empty README.md"));

        fs::write(miss.join("README.md"), "# miss \u{2014} bad\n").expect("em dash readme");
        let bad = check_subcrate_readmes(root);
        assert_eq!(bad.total, 2);
        assert!(bad.missing.is_empty());
        assert_eq!(bad.em_dashes.len(), 1);
    }

    #[test]
    fn flake_no_leaks_catches_forbidden_patterns_and_respects_allowlist() {
        let tmp = TempDir::new("flake-leaks");
        let root = &tmp.0;
        fs::create_dir_all(root.join("nix/modules")).expect("modules");
        fs::create_dir_all(root.join("nix/overlays")).expect("overlays");

        let clean = root.join("nix/modules/elysian-agent-sandbox.nix");
        fs::write(&clean, "{ options.x = false; }\n").expect("clean");
        assert_eq!(check_flake_no_leaks(root).expect("pass"), 1);

        fs::write(&clean, "disk = \"/dev/disk/by-id/nvme-FAKE_TEST_0001\";\n").expect("disk");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("disk")
                .iter()
                .any(|e| e.contains("disk_by_id_serial"))
        );

        fs::write(&clean, "key = \"/etc/zfs/keys/test.key\";\n").expect("zfs key");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("zfs")
                .iter()
                .any(|e| e.contains("zfs_key_path"))
        );

        fs::write(&clean, "pki = \"/var/lib/sbctl\";\n").expect("sbctl");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("sbctl")
                .iter()
                .any(|e| e.contains("sbctl_path"))
        );

        let fake_gh = format!("tok = \"{}{}\";\n", ["gh", "p_"].concat(), "A".repeat(24));
        fs::write(&clean, fake_gh).expect("gh token");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("gh")
                .iter()
                .any(|e| e.contains("github_token_literal"))
        );

        let fake_aws = format!("k = \"{}{}\";\n", ["AK", "IA"].concat(), "0".repeat(16));
        fs::write(&clean, fake_aws).expect("aws key");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("aws")
                .iter()
                .any(|e| e.contains("aws_key_literal"))
        );

        let fake_home = format!("p = \"{}\";\n", ["/home/", "luluco"].concat());
        fs::write(&clean, fake_home).expect("home");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("home")
                .iter()
                .any(|e| e.contains("hardcoded_personal_home"))
        );

        fs::write(
            &clean,
            "exposeHostNixDaemon = lib.mkOption {\n  default = false;\n};\n\
             otherOption = lib.mkOption {\n  default = true;\n};\n",
        )
        .expect("scoped false");
        assert!(check_flake_no_leaks(root).is_ok());

        fs::write(
            &clean,
            "exposeHostNixDaemon = lib.mkOption {\n  default = true;\n};\n",
        )
        .expect("daemon");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("daemon")
                .iter()
                .any(|e| e.contains("expose_daemon_default_true"))
        );

        fs::write(&clean, "{ options.x = false; }\n").expect("reset");
        let subhost = root.join("nix/modules/elysian-subhost-vm.nix");
        fs::write(&subhost, "        \"pat.token\"\n").expect("allowlisted");
        assert!(check_flake_no_leaks(root).is_ok());
        fs::write(&subhost, "tok = \"/run/secrets/pat.token\";\n").expect("real leak");
        assert!(
            check_flake_no_leaks(root)
                .expect_err("pat")
                .iter()
                .any(|e| e.contains("pat_token_path"))
        );
    }

    #[test]
    fn repo_ownership_fails_closed_at_zero_legacy_cap() {
        assert_eq!(MAX_LEGACY_KERNEL_CRATES, 0);
        assert!(LEGACY_KERNEL_CRATES.is_empty());

        let tmp = TempDir::new("ownership");
        let root = &tmp.0;
        let fake = root.join("crates/new-kernel-driver");
        fs::create_dir_all(&fake).expect("fake dir");
        fs::write(
            fake.join("Cargo.toml"),
            "[package]\nname = \"new-kernel-driver\"\n",
        )
        .expect("fake cargo");
        let errs = check_repo_ownership(root, LEGACY_KERNEL_CRATES, ALLOWED_REALM_CRATES, 0)
            .expect_err("unclassified must fail");
        assert!(errs.iter().any(|e| e.contains("unclassified crate")));

        let rogue = root.join("crates/rogue-legacy");
        fs::create_dir_all(&rogue).expect("rogue dir");
        let errs = check_repo_ownership(root, &["rogue-legacy"], ALLOWED_REALM_CRATES, 0)
            .expect_err("growing legacy must fail");
        assert!(
            errs.iter()
                .any(|e| e.contains("exceeds shrink-only ceiling"))
        );
    }
}
