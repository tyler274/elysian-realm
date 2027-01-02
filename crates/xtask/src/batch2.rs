//! Pure-Rust ports of `check-zero-c-deps` and `verify-ledger` for `xtask` (`DAB-3723`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path};
use std::process::Command;

/// Known C build-time / FFI crates disallowed in zero-C closures.
pub const FORBIDDEN_EXACT: &[&str] = &[
    "autotools",
    "bindgen",
    "cc",
    "clang-sys",
    "cmake",
    "curl-sys",
    "git2",
    "libgit2-sys",
    "libssh2-sys",
    "libz-ng-sys",
    "libz-sys",
    "nasm-rs",
    "openssl",
    "openssl-sys",
    "pkg-config",
    "sqlite3-sys",
    "zstd-sys",
];

/// Host-only formal verification crates permitted strictly inside
/// `[target.'cfg(loom)'.dev-dependencies]`.
pub const TEST_ONLY_LOOM_ALLOWLIST: &[&str] = &["loom"];

/// Allowed statuses in `docs/ledger/waves-1-20-closure.md`.
pub const ALLOWED_STATUSES: &[&str] = &["CLOSED", "DEFERRED", "HW-BLOCKED", "OPEN", "PARTIAL"];

/// Allowed repository names in `docs/ledger/waves-1-20-closure.md`.
pub const ALLOWED_REPOS: &[&str] = &[
    "elysian-realm",
    "Elysia",
    "PhiLia093",
    "ElyLD",
    "ElyMalloc",
    "irontomb",
    "nixos",
];

/// Expected column header labels in `docs/ledger/waves-1-20-closure.md`.
pub const LEDGER_HEADER_COLS: &[&str] = &[
    "Wave",
    "Linear",
    "Repo",
    "PR",
    "Commit",
    "Proof Path",
    "Status",
];

/// Statistics returned by [`check_zero_c_deps_lockfile`] and [`check_zero_c_deps_workspace`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZeroCStats {
    /// Number of root crates matching `--prefix`.
    pub roots: usize,
    /// Number of distinct crates visited in the transitive closure.
    pub closure_packages: usize,
    /// Number of forbidden C / `*-sys` violations detected.
    pub violations: usize,
}

/// Statistics returned by [`validate_ledger`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LedgerStats {
    /// Count of `CLOSED` rows.
    pub closed: usize,
    /// Count of `DEFERRED` rows.
    pub deferred: usize,
    /// Count of `HW-BLOCKED` rows.
    pub hw_blocked: usize,
    /// Count of `OPEN` rows.
    pub open: usize,
    /// Count of `PARTIAL` rows.
    pub partial: usize,
    /// Total data rows validated.
    pub rows: usize,
}

impl LedgerStats {
    /// Formats non-zero status counts plus `rows=<n>` matching the Python summary line.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let mut parts = Vec::new();
        for (label, count) in [
            ("CLOSED", self.closed),
            ("DEFERRED", self.deferred),
            ("HW-BLOCKED", self.hw_blocked),
            ("OPEN", self.open),
            ("PARTIAL", self.partial),
        ] {
            if count > 0 {
                parts.push(format!("{label}={count}"));
            }
        }
        parts.push(format!("rows={}", self.rows));
        parts.join(", ")
    }
}

/// Returns `true` if `name` is a known C toolchain or native `*-sys` crate.
#[must_use]
pub fn is_forbidden_dep(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    FORBIDDEN_EXACT.contains(&lower.as_str()) || lower.ends_with("-sys")
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn extract_quoted_str(value: &str) -> Option<String> {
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

fn dep_name_from_lock_entry(raw: &str) -> String {
    raw.split(' ').next().unwrap_or(raw).trim().to_string()
}

fn parse_string_array_items(slice: &str, out: &mut Vec<String>) {
    let mut rest = slice;
    while let Some(pos) = rest.find(['"', '\'']) {
        let quote = rest.as_bytes()[pos] as char;
        let after = &rest[pos + 1..];
        let Some(end) = after.find(quote) else {
            break;
        };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
}

/// Parses `[[package]]` dependency edges from a `Cargo.lock` document.
pub fn parse_lock_graph(lock_text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_package = false;
    let mut current_name: Option<String> = None;
    let mut in_deps = false;

    for raw_line in lock_text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            in_package = true;
            current_name = None;
            in_deps = false;
            continue;
        }
        if line.starts_with('[') && !in_deps {
            in_package = false;
            current_name = None;
            continue;
        }
        if !in_package {
            continue;
        }

        if in_deps {
            let close_idx = line.find(']');
            let chunk = close_idx.map_or(line, |i| &line[..i]);
            let mut items = Vec::new();
            parse_string_array_items(chunk, &mut items);
            if let Some(ref name) = current_name {
                let entry = graph.entry(name.clone()).or_default();
                for item in items {
                    entry.insert(dep_name_from_lock_entry(&item));
                }
            }
            if close_idx.is_some() {
                in_deps = false;
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("name")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(name) = extract_quoted_str(val)
        {
            graph.entry(name.clone()).or_default();
            current_name = Some(name);
        } else if let Some(rest) = line.strip_prefix("dependencies")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(after_open) = val.trim_start().strip_prefix('[')
        {
            let close_idx = after_open.find(']');
            let chunk = close_idx.map_or(after_open, |i| &after_open[..i]);
            let mut items = Vec::new();
            parse_string_array_items(chunk, &mut items);
            if let Some(ref name) = current_name {
                let entry = graph.entry(name.clone()).or_default();
                for item in items {
                    entry.insert(dep_name_from_lock_entry(&item));
                }
            }
            if close_idx.is_none() {
                in_deps = true;
            }
        }
    }

    graph
}

/// Parses `[workspace].members` from a workspace root `Cargo.toml`.
pub fn parse_workspace_members(ws_toml: &str) -> Result<Vec<String>, String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();

    for raw_line in ws_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && !in_members {
            in_workspace = line == "[workspace]";
            continue;
        }
        if !in_workspace {
            continue;
        }
        if in_members {
            let close_idx = line.find(']');
            let chunk = close_idx.map_or(line, |i| &line[..i]);
            parse_string_array_items(chunk, &mut members);
            if close_idx.is_some() {
                break;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("members")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(after_open) = val.trim_start().strip_prefix('[')
        {
            let close_idx = after_open.find(']');
            let chunk = close_idx.map_or(after_open, |i| &after_open[..i]);
            parse_string_array_items(chunk, &mut members);
            if close_idx.is_none() {
                in_members = true;
            } else {
                break;
            }
        }
    }

    Ok(members)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ManifestSection {
    Other,
    Package,
    Dep,
    TargetDep { cfg: String, is_dev: bool },
}

fn classify_manifest_section(header: &str) -> ManifestSection {
    let inner = header
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
        .unwrap_or("");
    if inner == "package" {
        return ManifestSection::Package;
    }
    if matches!(
        inner,
        "dependencies" | "build-dependencies" | "dev-dependencies"
    ) {
        return ManifestSection::Dep;
    }
    if let Some(after_target) = inner.strip_prefix("target.") {
        for (suffix, is_dev) in [
            (".dependencies", false),
            (".build-dependencies", false),
            (".dev-dependencies", true),
        ] {
            if let Some(raw_cfg) = after_target.strip_suffix(suffix) {
                let cfg = raw_cfg.trim();
                let unquoted = cfg
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
                    .or_else(|| cfg.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                    .unwrap_or(cfg);
                return ManifestSection::TargetDep {
                    cfg: unquoted.to_string(),
                    is_dev,
                };
            }
        }
    }
    ManifestSection::Other
}

fn is_loom_cfg(cfg: &str) -> bool {
    let compact: String = cfg.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "cfg(loom)"
}

fn extract_inline_package_override(rhs: &str) -> Option<String> {
    let inner = rhs.trim().strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        let kv = part.trim();
        if let Some(rest) = kv.strip_prefix("package")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(pkg) = extract_quoted_str(val)
        {
            return Some(pkg);
        }
    }
    None
}

/// Extracts `(package_name, audited_direct_deps, target_dev_errors)` from a crate manifest.
pub fn extract_manifest_deps(
    manifest_text: &str,
) -> (Option<String>, BTreeSet<String>, Vec<String>) {
    let mut section = ManifestSection::Other;
    let mut pkg_name: Option<String> = None;
    let mut audited: BTreeSet<String> = BTreeSet::new();
    let mut errors: Vec<String> = Vec::new();
    let mut renamed_aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_deps: Vec<(String, Option<String>, bool)> = Vec::new();

    for raw_line in manifest_text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = classify_manifest_section(line);
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match &section {
            ManifestSection::Package => {
                if key == "name"
                    && let Some(name) = extract_quoted_str(val)
                {
                    pkg_name = Some(name);
                }
            }
            ManifestSection::Dep => {
                if let Some((alias, field)) = key.split_once('.') {
                    let alias = alias.trim();
                    let field = field.trim();
                    if field == "package"
                        && let Some(real) = extract_quoted_str(val)
                    {
                        renamed_aliases.insert(alias.to_string(), real);
                    } else if !pending_deps.iter().any(|(a, _, _)| a == alias) {
                        pending_deps.push((alias.to_string(), None, false));
                    }
                } else {
                    let dep =
                        extract_inline_package_override(val).unwrap_or_else(|| key.to_string());
                    audited.insert(dep);
                }
            }
            ManifestSection::TargetDep { cfg, is_dev } => {
                if let Some((alias, field)) = key.split_once('.') {
                    let alias = alias.trim();
                    let field = field.trim();
                    if field == "package"
                        && let Some(real) = extract_quoted_str(val)
                    {
                        renamed_aliases.insert(alias.to_string(), real);
                    } else if !pending_deps.iter().any(|(a, _, _)| a == alias) {
                        pending_deps.push((alias.to_string(), Some(cfg.clone()), *is_dev));
                    }
                } else {
                    let dep =
                        extract_inline_package_override(val).unwrap_or_else(|| key.to_string());
                    if *is_dev {
                        if is_forbidden_dep(&dep) {
                            errors.push(format!(
                                "forbidden C/sys dev-dependency '{dep}' under target '{cfg}'"
                            ));
                        } else if is_loom_cfg(cfg)
                            && TEST_ONLY_LOOM_ALLOWLIST.contains(&dep.as_str())
                        {
                            continue;
                        } else {
                            audited.insert(dep);
                        }
                    } else {
                        audited.insert(dep);
                    }
                }
            }
            ManifestSection::Other => {}
        }
    }

    for (alias, maybe_cfg, is_dev) in pending_deps {
        let dep = renamed_aliases.get(&alias).cloned().unwrap_or(alias);
        if is_dev {
            let cfg = maybe_cfg.unwrap_or_default();
            if is_forbidden_dep(&dep) {
                errors.push(format!(
                    "forbidden C/sys dev-dependency '{dep}' under target '{cfg}'"
                ));
            } else if is_loom_cfg(&cfg) && TEST_ONLY_LOOM_ALLOWLIST.contains(&dep.as_str()) {
                continue;
            } else {
                audited.insert(dep);
            }
        } else {
            audited.insert(dep);
        }
    }

    (pkg_name, audited, errors)
}

fn walk_zero_c_closure(
    roots: &[String],
    graph: &BTreeMap<String, BTreeSet<String>>,
    direct_overrides: Option<&BTreeMap<String, BTreeSet<String>>>,
    manifest_errors: Option<&BTreeMap<String, Vec<String>>>,
) -> (Vec<String>, ZeroCStats) {
    let mut errors = Vec::new();
    let mut stats = ZeroCStats {
        roots: roots.len(),
        closure_packages: 0,
        violations: 0,
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, Vec<String>)> =
        roots.iter().map(|r| (r.clone(), vec![r.clone()])).collect();

    while let Some((cur, chain)) = queue.pop_front() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        if let Some(m_errs) = manifest_errors
            && let Some(errs) = m_errs.get(&cur)
        {
            for err in errs {
                stats.violations += 1;
                errors.push(format!("{cur}: {err}"));
            }
        }
        if is_forbidden_dep(&cur) {
            stats.violations += 1;
            errors.push(format!(
                "forbidden C/sys dependency '{cur}' via {}",
                chain.join(" -> ")
            ));
        }
        let neighbors = direct_overrides
            .and_then(|ov| ov.get(&cur))
            .or_else(|| graph.get(&cur));
        if let Some(deps) = neighbors {
            for nxt in deps {
                if !seen.contains(nxt) {
                    let mut next_chain = chain.clone();
                    next_chain.push(nxt.clone());
                    queue.push_back((nxt.clone(), next_chain));
                }
            }
        }
    }

    stats.closure_packages = seen.len();
    (errors, stats)
}

/// Inspects `lock_path` directly for forbidden C / `*-sys` deps reachable from `prefix*`.
pub fn check_zero_c_deps_lockfile(
    lock_path: &Path,
    prefix: &str,
) -> Result<ZeroCStats, Vec<String>> {
    let text = match fs::read_to_string(lock_path) {
        Ok(t) => t,
        Err(e) => {
            return Err(vec![format!(
                "lockfile not found or unreadable: {}: {e}",
                lock_path.display()
            )]);
        }
    };
    let graph = parse_lock_graph(&text);
    let roots: Vec<String> = graph
        .keys()
        .filter(|name| name.starts_with(prefix))
        .cloned()
        .collect();
    if roots.is_empty() {
        return Err(vec![format!(
            "no package matching prefix '{prefix}*' found in {}",
            lock_path.display()
        )]);
    }
    let (errors, stats) = walk_zero_c_closure(&roots, &graph, None, None);
    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

/// Audits `prefix*` workspace members using manifests plus `Cargo.lock`, allowing
/// `loom` strictly inside `[target.'cfg(loom)'.dev-dependencies]`.
pub fn check_zero_c_deps_workspace(
    workspace_root: &Path,
    lock_path: Option<&Path>,
    prefix: &str,
) -> Result<ZeroCStats, Vec<String>> {
    let default_lock = workspace_root.join("Cargo.lock");
    let resolved_lock = lock_path.unwrap_or(&default_lock);
    let lock_text = match fs::read_to_string(resolved_lock) {
        Ok(t) => t,
        Err(e) => {
            return Err(vec![format!(
                "lockfile not found or unreadable: {}: {e}",
                resolved_lock.display()
            )]);
        }
    };
    let graph = parse_lock_graph(&lock_text);

    let root_toml = workspace_root.join("Cargo.toml");
    let ws_text = match fs::read_to_string(&root_toml) {
        Ok(t) => t,
        Err(e) => {
            return Err(vec![format!(
                "workspace manifest not found or unreadable: {}: {e}",
                root_toml.display()
            )]);
        }
    };
    let members = parse_workspace_members(&ws_text).map_err(|e| vec![e])?;

    let mut direct_overrides: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut manifest_errors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut roots: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for member in members {
        let m_path = if member == "." {
            workspace_root.join("Cargo.toml")
        } else {
            workspace_root.join(&member).join("Cargo.toml")
        };
        if !m_path.is_file() {
            continue;
        }
        let m_text = match fs::read_to_string(&m_path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("failed to parse {}: {e}", m_path.display()));
                continue;
            }
        };
        let (maybe_name, audited, dep_errs) = extract_manifest_deps(&m_text);
        let Some(name) = maybe_name else {
            continue;
        };
        let is_root = name.starts_with(prefix);
        if !graph.contains_key(&name) {
            if is_root {
                errors.push(format!(
                    "workspace crate '{name}' missing from {}",
                    resolved_lock.display()
                ));
            }
            continue;
        }
        if !dep_errs.is_empty() {
            manifest_errors.insert(name.clone(), dep_errs);
        }
        direct_overrides.insert(name.clone(), audited);
        if is_root {
            roots.push(name);
        }
    }

    roots.sort();
    if roots.is_empty() && errors.is_empty() {
        return Err(vec![format!(
            "no workspace package matching prefix '{prefix}*' found in {}",
            workspace_root.display()
        )]);
    }

    let (walk_errors, mut stats) = walk_zero_c_closure(
        &roots,
        &graph,
        Some(&direct_overrides),
        Some(&manifest_errors),
    );
    errors.extend(walk_errors);
    stats.violations = errors
        .iter()
        .filter(|e| e.contains("forbidden C/sys"))
        .count();

    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

fn is_valid_wave(wave: &str) -> bool {
    let Some(rest) = wave.strip_prefix('W') else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && matches!(bytes[0], b'1'..=b'9')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn is_valid_linear(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("DAB-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && matches!(bytes[0], b'1'..=b'9')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn is_valid_pr(pr: &str) -> bool {
    let Some(rest) = pr.strip_prefix('#') else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && matches!(bytes[0], b'1'..=b'9')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn is_valid_sha(sha: &str) -> bool {
    (7..=40).contains(&sha.len())
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(crate) fn is_separator_cell(cell: &str) -> bool {
    let s = cell.strip_prefix(':').unwrap_or(cell);
    let s = s.strip_suffix(':').unwrap_or(s);
    !s.is_empty() && s.bytes().all(|b| b == b'-')
}

fn has_bad_path_chars(raw: &str) -> bool {
    raw.is_empty()
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| (c as u32) <= 0x20 || (c as u32) == 0x7F)
}

pub(crate) fn is_valid_external_path(ext_body: &str) -> bool {
    if has_bad_path_chars(ext_body) {
        return false;
    }
    let parts: Vec<&str> = ext_body.split('/').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && *p != "." && *p != "..")
}

pub(crate) fn is_safe_local_path(repo_root: &Path, raw_path: &str) -> (bool, bool) {
    if has_bad_path_chars(raw_path) || raw_path.starts_with('/') {
        return (false, false);
    }
    let segs: Vec<&str> = raw_path.split('/').collect();
    if segs.is_empty()
        || segs
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return (false, false);
    }
    let rel = Path::new(raw_path);
    if rel.is_absolute() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return (false, false);
    }
    let root_resolved = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut cur = repo_root.to_path_buf();
    for seg in &segs {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            // Reject symlinks (including dangling or parent-directory symlinks) fail-closed.
            Ok(meta) if meta.file_type().is_symlink() => return (false, false),
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (true, false),
            Err(_) => return (false, false),
        }
    }
    match fs::canonicalize(&cur) {
        Ok(resolved) if resolved.starts_with(&root_resolved) => (true, true),
        _ => (false, false),
    }
}

pub(crate) fn split_ledger_row(line: &str) -> Vec<&str> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').map(str::trim).collect()
}

/// Validates the Waves 1-20 closure ledger table schema, IDs, uniqueness, and proof paths.
pub fn validate_ledger(
    ledger_path: &Path,
    repo_root: &Path,
    git_check: bool,
) -> Result<LedgerStats, Vec<String>> {
    let mut errors = Vec::new();
    let mut stats = LedgerStats::default();

    let text = match fs::read_to_string(ledger_path) {
        Ok(t) => t,
        Err(_) => {
            return Err(vec![format!(
                "missing ledger file: {}",
                ledger_path.display()
            )]);
        }
    };

    let mut saw_header = false;
    let mut seen_prs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut local_shas: Vec<(usize, String)> = Vec::new();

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
        if cells.as_slice() == LEDGER_HEADER_COLS {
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

        let wave = cells[0];
        let linear = cells[1];
        let repo = cells[2];
        let pr = cells[3];
        let sha = cells[4];
        let proof_path = cells[5];
        let status = cells[6];
        stats.rows += 1;

        if !is_valid_wave(wave) {
            errors.push(format!("line {lineno}: invalid wave '{wave}'"));
        }
        if !is_valid_linear(linear) {
            errors.push(format!("line {lineno}: invalid Linear ID '{linear}'"));
        }
        if !ALLOWED_REPOS.contains(&repo) {
            errors.push(format!("line {lineno}: invalid repo '{repo}'"));
        }
        if !is_valid_pr(pr) {
            errors.push(format!("line {lineno}: invalid PR '{pr}'"));
        }
        if !is_valid_sha(sha) {
            errors.push(format!("line {lineno}: invalid commit SHA '{sha}'"));
        }
        match status {
            "CLOSED" => stats.closed += 1,
            "DEFERRED" => stats.deferred += 1,
            "HW-BLOCKED" => stats.hw_blocked += 1,
            "OPEN" => stats.open += 1,
            "PARTIAL" => stats.partial += 1,
            _ => errors.push(format!("line {lineno}: invalid status '{status}'")),
        }

        let key = (repo.to_string(), pr.to_string());
        if !seen_prs.insert(key) {
            errors.push(format!(
                "line {lineno}: duplicate (repo, pr) entry {repo}{pr}"
            ));
        }

        if proof_path == "none" {
            // Explicitly permitted.
        } else if let Some(ext_body) = proof_path.strip_prefix("external:") {
            if !is_valid_external_path(ext_body) {
                errors.push(format!(
                    "line {lineno}: invalid external proof path '{proof_path}'"
                ));
            }
        } else {
            let (is_safe, exists) = is_safe_local_path(repo_root, proof_path);
            if !is_safe {
                errors.push(format!(
                    "line {lineno}: unsafe local proof path '{proof_path}'"
                ));
            } else if !exists {
                errors.push(format!(
                    "line {lineno}: missing local proof path '{proof_path}'"
                ));
            }
        }

        if repo == "elysian-realm" && is_valid_sha(sha) {
            local_shas.push((lineno, sha.to_string()));
        }
    }

    if !saw_header {
        errors.push("missing ledger table header".to_string());
    }
    if stats.rows == 0 {
        errors.push("ledger table contains zero data rows".to_string());
    }

    if git_check {
        for (lineno, sha) in local_shas {
            let rev = format!("{sha}^{{commit}}");
            let status = Command::new("git")
                .arg("-C")
                .arg(repo_root)
                .args(["cat-file", "-e", &rev])
                .output();
            match status {
                Ok(out) if out.status.success() => {}
                _ => errors.push(format!(
                    "line {lineno}: commit {sha} not found in local git history"
                )),
            }
        }
    }

    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "elysian-xtask-batch2-{tag}-{}-{nanos}",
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
    fn zero_c_deps_allows_cfg_loom_and_rejects_forbidden_c_or_sys() {
        let tmp = TempDir::new("zero-c");
        let root = &tmp.0;
        let crate_dir = root.join("crates/elygit-demo");
        fs::create_dir_all(&crate_dir).expect("crate dir");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/elygit-demo\"]\n",
        )
        .expect("ws toml");
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"elygit-demo\"\n\
             [dependencies]\nsha2 = \"0.11\"\n\
             [target.'cfg(loom)'.dev-dependencies]\nloom = \"0.7\"\n",
        )
        .expect("member toml");
        fs::write(
            root.join("Cargo.lock"),
            "[[package]]\nname = \"elygit-demo\"\ndependencies = [\n \"loom\",\n \"sha2\",\n]\n\
             [[package]]\nname = \"loom\"\n\
             [[package]]\nname = \"sha2\"\n",
        )
        .expect("lock");

        let stats = check_zero_c_deps_workspace(root, None, "elygit").expect("loom ok");
        assert_eq!(stats.roots, 1);
        assert_eq!(stats.closure_packages, 2);
        assert_eq!(stats.violations, 0);

        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"elygit-demo\"\n\
             [target.'cfg(loom)'.dev-dependencies]\ncc = \"1\"\n",
        )
        .expect("bad toml");
        let errs = check_zero_c_deps_workspace(root, None, "elygit").expect_err("cc must fail");
        assert!(errs.iter().any(|e| e.contains("forbidden C/sys")));

        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"elygit-demo\"\n\
             [dependencies]\nfoo-sys = { package = \"openssl-sys\", version = \"0.9\" }\n",
        )
        .expect("renamed sys");
        let errs = check_zero_c_deps_workspace(root, None, "elygit").expect_err("sys must fail");
        assert!(errs.iter().any(|e| e.contains("openssl-sys")));
    }

    #[test]
    fn verify_ledger_validates_schema_duplicates_and_paths() {
        let tmp = TempDir::new("ledger");
        let root = &tmp.0;
        fs::create_dir_all(root.join("docs/proof")).expect("proof dir");
        fs::write(root.join("docs/proof/ok.md"), "ok\n").expect("proof file");
        let ledger = root.join("ledger.md");
        fs::write(
            &ledger,
            "# Ledger\n\n\
             | Wave | Linear | Repo | PR | Commit | Proof Path | Status |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n\
             | W1 | DAB-100 | elysian-realm | #10 | abcdef0 | docs/proof/ok.md | CLOSED |\n\
             | W2 | DAB-101 | Elysia | #11 | 1234567 | external:Elysia/docs/p.md | PARTIAL |\n\
             | W3 | DAB-102 | PhiLia093 | #12 | 89abcdef | none | HW-BLOCKED |\n",
        )
        .expect("ledger");

        let stats = validate_ledger(&ledger, root, false).expect("valid ledger");
        assert_eq!(stats.rows, 3);
        assert_eq!(stats.closed, 1);
        assert_eq!(stats.partial, 1);
        assert_eq!(stats.hw_blocked, 1);

        fs::write(
            &ledger,
            "| Wave | Linear | Repo | PR | Commit | Proof Path | Status |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n\
             | W0 | BAD-1 | unknown | #0 | zzz | ../escape.md | BOGUS |\n\
             | W1 | DAB-100 | elysian-realm | #10 | abcdef0 | external:single | CLOSED |\n\
             | W1 | DAB-100 | elysian-realm | #10 | abcdef0 | missing.md | CLOSED |\n",
        )
        .expect("bad ledger");
        let errs = validate_ledger(&ledger, root, false).expect_err("must fail");
        assert!(errs.iter().any(|e| e.contains("invalid wave")));
        assert!(errs.iter().any(|e| e.contains("unsafe local proof path")));
        assert!(
            errs.iter()
                .any(|e| e.contains("invalid external proof path"))
        );
        assert!(errs.iter().any(|e| e.contains("duplicate (repo, pr)")));
        assert!(errs.iter().any(|e| e.contains("missing local proof path")));
    }

    #[test]
    fn verify_ledger_rejects_symlinks_dangling_dot_bad_external_and_stops_at_table_end() {
        let outer = TempDir::new("ledger-escape");
        let root = outer.0.join("repo");
        fs::create_dir_all(root.join("formal")).expect("formal dir");
        let secret = outer.0.join("secret.rs");
        fs::write(&secret, "fn secret() {}\n").expect("secret");
        fs::write(root.join("formal/ok.rs"), "fn ok() {}\n").expect("ok");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, root.join("escape.rs")).expect("live symlink");
            std::os::unix::fs::symlink(outer.0.join("missing.rs"), root.join("dangling.rs"))
                .expect("dangling symlink");
        }

        let ledger = root.join("ledger.md");
        fs::write(
            &ledger,
            "| Wave | Linear | Repo | PR | Commit | Proof Path | Status |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n\
             | W1 | DAB-100 | elysian-realm | #1 | deadbee | escape.rs | CLOSED |\n\
             | W2 | DAB-101 | elysian-realm | #2 | deadbee | dangling.rs | CLOSED |\n\
             | W3 | DAB-102 | Elysia | #3 | cafebabe | external:/abs/path | CLOSED |\n\
             | W4 | DAB-103 | Elysia | #4 | cafebabe | external:repo/ | CLOSED |\n\
             | W5 | DAB-104 | Elysia | #5 | cafebabe | external:repo//p.rs | CLOSED |\n\
             | W6 | DAB-105 | Elysia | #6 | cafebabe | external:repo/./p.rs | CLOSED |\n\
             | W7 | DAB-106 | Elysia | #7 | cafebabe | external:repo\\p.rs | CLOSED |\n\
             | W8 | DAB-107 | elysian-realm | #8 | deadbee | . | CLOSED |\n\
             | W9 | DAB-108 | elysian-realm | #9 | deadbee | formal/ok.rs | CLOSED |\n\
             \n\
             ## Unrelated Appendix Table\n\
             | Foo | Bar |\n\
             | --- | --- |\n\
             | baz | qux |\n",
        )
        .expect("ledger");

        let errs = validate_ledger(&ledger, &root, false).expect_err("escapes must fail");
        let joined = errs.join("\n");
        #[cfg(unix)]
        {
            assert!(joined.contains("unsafe local proof path 'escape.rs'"));
            assert!(joined.contains("unsafe local proof path 'dangling.rs'"));
        }
        assert!(joined.contains("invalid external proof path 'external:/abs/path'"));
        assert!(joined.contains("invalid external proof path 'external:repo/'"));
        assert!(joined.contains("invalid external proof path 'external:repo//p.rs'"));
        assert!(joined.contains("invalid external proof path 'external:repo/./p.rs'"));
        assert!(joined.contains("invalid external proof path 'external:repo\\p.rs'"));
        assert!(joined.contains("unsafe local proof path '.'"));
        assert!(!joined.contains("expected 7 columns"));
    }
}
