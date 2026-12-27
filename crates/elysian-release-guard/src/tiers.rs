//! Declarative publish-tier manifest parser and workspace partition validator
//! (`M45.15`, `DAB-2091`).
//!
//! Validates `docs/release/<repo>-publish-tiers.toml` using pure Rust `std`
//! with zero external dependencies and `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::manifest::check_no_em_dash;
use crate::topo::{CrateNode, topo_publish_order};

/// Expected schema tag for publish-tier manifests.
pub const PUBLISH_TIERS_SCHEMA: &str = "elysian-publish-tiers/v1";

/// One publishable crate declared in `[[publishable]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishableCrate {
    /// Cargo package name.
    pub name: String,
    /// Relative path from workspace root (for example `"."` or `"crates/foo"`).
    pub path: String,
    /// Topological publish tier (`0` = no internal workspace dependencies).
    pub tier: u32,
    /// Whether the crate is already registered and live on `crates.io`.
    pub crates_io_live: bool,
    /// Whether `readme = "README.md"` is declared and ready.
    pub readme_ready: bool,
    /// Workspace-internal dependencies that must publish in a strictly lower tier.
    pub deps: Vec<String>,
}

/// Parsed declarative publish-tier manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishTierManifest {
    /// Schema identifier (must equal [`PUBLISH_TIERS_SCHEMA`]).
    pub schema: String,
    /// Canonical repository URL.
    pub repository: String,
    /// Root package name.
    pub root_package: String,
    /// Standalone excluded workspace paths.
    pub excluded: Vec<String>,
    /// Publishable crates in bottom-up tier order.
    pub publishable: Vec<PublishableCrate>,
    /// Workspace members explicitly marked `publish = false`.
    pub non_publishable: Vec<String>,
}

/// Summary returned by [`validate_workspace_tiers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierValidationReport {
    /// Total workspace members inspected.
    pub total_members: usize,
    /// Number of publishable crates declared.
    pub publishable_count: usize,
    /// Number of non-publishable (`publish = false`) crates declared.
    pub non_publishable_count: usize,
    /// Number of crates currently live on `crates.io`.
    pub live_count: usize,
    /// Non-fatal metadata warnings (for example non-live crates missing `README.md`).
    pub warnings: Vec<String>,
    /// Blocking validation errors.
    pub errors: Vec<String>,
    /// Deterministic topological publish order for `publishable` crates.
    pub topo_order: Vec<String>,
}

impl PublishTierManifest {
    /// Returns live crates in deterministic `(tier, name)` order.
    #[must_use]
    pub fn live_crates(&self) -> Vec<&PublishableCrate> {
        let mut live: Vec<&PublishableCrate> = self
            .publishable
            .iter()
            .filter(|c| c.crates_io_live)
            .collect();
        live.sort_by(|a, b| (a.tier, a.name.as_str()).cmp(&(b.tier, b.name.as_str())));
        live
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if prev_escape {
                prev_escape = false;
            } else if ch == '\\' {
                prev_escape = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_quoted_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        Ok(trimmed[1..trimmed.len() - 1].to_owned())
    } else {
        Err(format!("expected quoted string, got {trimmed:?}"))
    }
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("expected bool, got {other:?}")),
    }
}

fn parse_string_list_inline(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(format!("expected string array, got {t:?}"));
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in inner.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_quoted_str(trimmed)?);
    }
    Ok(out)
}

#[derive(Default)]
struct PartialPubCrate {
    name: Option<String>,
    path: Option<String>,
    tier: Option<u32>,
    crates_io_live: Option<bool>,
    readme_ready: Option<bool>,
    deps: Option<Vec<String>>,
}

impl PartialPubCrate {
    fn finish(self) -> Result<PublishableCrate, String> {
        Ok(PublishableCrate {
            name: self.name.ok_or("[[publishable]] missing name")?,
            path: self.path.ok_or("[[publishable]] missing path")?,
            tier: self.tier.ok_or("[[publishable]] missing tier")?,
            crates_io_live: self
                .crates_io_live
                .ok_or("[[publishable]] missing crates_io_live")?,
            readme_ready: self
                .readme_ready
                .ok_or("[[publishable]] missing readme_ready")?,
            deps: self.deps.unwrap_or_default(),
        })
    }
}

/// Parses a declarative `elysian-publish-tiers/v1` TOML manifest.
pub fn parse_publish_tiers(text: &str) -> Result<PublishTierManifest, String> {
    let mut schema = None;
    let mut repository = None;
    let mut root_package = None;
    let mut excluded = Vec::new();
    let mut publishable = Vec::new();
    let mut non_publishable = Vec::new();
    let mut current: Option<PartialPubCrate> = None;
    let mut active_list: Option<&str> = None;

    for raw_line in text.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(list_key) = active_list {
            if line == "]" {
                active_list = None;
                continue;
            }
            let item = line.trim_end_matches(',').trim();
            if !item.is_empty() {
                let val = parse_quoted_str(item)?;
                match list_key {
                    "excluded" => excluded.push(val),
                    "non_publishable" => non_publishable.push(val),
                    _ => return Err(format!("unknown active list: {list_key}")),
                }
            }
            continue;
        }
        if line == "[[publishable]]" {
            if let Some(prev) = current.take() {
                publishable.push(prev.finish()?);
            }
            current = Some(PartialPubCrate::default());
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(format!(
                "unexpected line in publish tiers manifest: {line:?}"
            ));
        };
        let key = key_raw.trim();
        let val = val_raw.trim();

        if let Some(item) = current.as_mut() {
            match key {
                "name" => item.name = Some(parse_quoted_str(val)?),
                "path" => item.path = Some(parse_quoted_str(val)?),
                "tier" => {
                    let parsed = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid tier integer: {val:?}"))?;
                    item.tier = Some(parsed);
                }
                "crates_io_live" => item.crates_io_live = Some(parse_bool(val)?),
                "readme_ready" => item.readme_ready = Some(parse_bool(val)?),
                "deps" => item.deps = Some(parse_string_list_inline(val)?),
                other => return Err(format!("unknown [[publishable]] field: {other}")),
            }
        } else {
            match key {
                "schema" => schema = Some(parse_quoted_str(val)?),
                "repository" => repository = Some(parse_quoted_str(val)?),
                "root_package" => root_package = Some(parse_quoted_str(val)?),
                "excluded" => {
                    if val == "[" {
                        active_list = Some("excluded");
                    } else {
                        excluded = parse_string_list_inline(val)?;
                    }
                }
                "non_publishable" => {
                    if val == "[" {
                        active_list = Some("non_publishable");
                    } else {
                        non_publishable = parse_string_list_inline(val)?;
                    }
                }
                other => return Err(format!("unknown top-level manifest field: {other}")),
            }
        }
    }

    if active_list.is_some() {
        return Err("unterminated multiline array in publish tiers manifest".to_owned());
    }
    if let Some(prev) = current.take() {
        publishable.push(prev.finish()?);
    }

    let schema = schema.ok_or("missing schema field")?;
    if schema != PUBLISH_TIERS_SCHEMA {
        return Err(format!(
            "unexpected schema {schema:?} (expected {PUBLISH_TIERS_SCHEMA:?})"
        ));
    }

    Ok(PublishTierManifest {
        schema,
        repository: repository.ok_or("missing repository field")?,
        root_package: root_package.ok_or("missing root_package field")?,
        excluded,
        publishable,
        non_publishable,
    })
}

/// Minimal parsed metadata of one workspace member `Cargo.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceMemberInfo {
    /// Package name.
    pub name: String,
    /// Relative path from workspace root.
    pub path: String,
    /// Whether publishing is enabled (`publish != false`).
    pub publish_enabled: bool,
    /// Whether `readme = "README.md"` is set in `[package]`.
    pub has_readme_field: bool,
    /// Internal path dependency package names from `[dependencies]` / `[build-dependencies]`.
    pub path_deps: Vec<String>,
}

/// Parses `[workspace] members = [...]` from a root `Cargo.toml`.
pub fn parse_workspace_members(root_cargo_text: &str) -> Result<Vec<String>, String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();
    for raw_line in root_cargo_text.lines() {
        let line = strip_comment(raw_line).trim();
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
            if line == "]" {
                break;
            }
            let item = line.trim_end_matches(',').trim();
            if !item.is_empty() {
                members.push(parse_quoted_str(item)?);
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "members"
        {
            let vt = v.trim();
            if vt == "[" {
                in_members = true;
            } else {
                return parse_string_list_inline(vt);
            }
        }
    }
    if in_members && members.is_empty() {
        return Err("empty or unterminated [workspace].members".to_owned());
    }
    Ok(members)
}

/// Parses minimal member metadata needed for tier and partition validation.
pub fn parse_member_info(rel_path: &str, cargo_text: &str) -> Result<WorkspaceMemberInfo, String> {
    let mut section = String::new();
    let mut name: Option<String> = None;
    let mut publish_enabled = true;
    let mut has_readme_field = false;
    let mut deps = BTreeSet::new();

    for raw_line in cargo_text.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        if section == "package" {
            match key {
                "name" => name = Some(parse_quoted_str(val)?),
                "publish" if val == "false" || val == "[]" => publish_enabled = false,
                "readme" if val == "\"README.md\"" => has_readme_field = true,
                _ => {}
            }
        } else if (section == "dependencies"
            || section == "build-dependencies"
            || (section.starts_with("target.")
                && (section.ends_with(".dependencies")
                    || section.ends_with(".build-dependencies"))))
            && val.contains("path")
            && val.contains('=')
        {
            let pkg_name = extract_inline_package_override(val).unwrap_or_else(|| key.to_owned());
            deps.insert(pkg_name);
        }
    }

    Ok(WorkspaceMemberInfo {
        name: name.ok_or_else(|| format!("{rel_path}/Cargo.toml missing [package].name"))?,
        path: rel_path.to_owned(),
        publish_enabled,
        has_readme_field,
        path_deps: deps.into_iter().collect(),
    })
}

fn extract_inline_package_override(val: &str) -> Option<String> {
    let idx = val.find("package")?;
    let rest = val[idx + "package".len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// Validates a parsed [`PublishTierManifest`] against live workspace member
/// metadata and optional README file checks on disk.
pub fn validate_workspace_tiers(
    manifest: &PublishTierManifest,
    members: &[WorkspaceMemberInfo],
    workspace_root: Option<&Path>,
) -> TierValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let member_map: BTreeMap<&str, &WorkspaceMemberInfo> =
        members.iter().map(|m| (m.name.as_str(), m)).collect();

    let mut seen_all = BTreeSet::new();
    let mut pub_tiers: BTreeMap<&str, u32> = BTreeMap::new();
    let mut nodes = Vec::with_capacity(manifest.publishable.len());
    let mut live_count = 0usize;

    for entry in &manifest.publishable {
        if !seen_all.insert(entry.name.as_str()) {
            errors.push(format!("duplicate manifest entry: {}", entry.name));
            continue;
        }
        pub_tiers.insert(entry.name.as_str(), entry.tier);
        if entry.crates_io_live {
            live_count += 1;
        }
        let Some(info) = member_map.get(entry.name.as_str()) else {
            errors.push(format!(
                "stale [[publishable]] entry not in workspace: {}",
                entry.name
            ));
            continue;
        };
        if info.path != entry.path {
            errors.push(format!(
                "path mismatch for {}: manifest has {:?}, workspace has {:?}",
                entry.name, entry.path, info.path
            ));
        }
        if !info.publish_enabled {
            errors.push(format!(
                "crate {} is marked publish = false in Cargo.toml but listed as [[publishable]]",
                entry.name
            ));
        }
        if entry.crates_io_live {
            if !info.has_readme_field {
                errors.push(format!(
                    "live crate {} missing readme = \"README.md\"",
                    entry.name
                ));
            }
            if let Some(root) = workspace_root {
                let readme = root.join(&entry.path).join("README.md");
                match std::fs::read_to_string(&readme) {
                    Ok(content) => {
                        if content.trim().is_empty() {
                            errors.push(format!("live crate {} has empty README.md", entry.name));
                        }
                        if check_no_em_dash(&entry.name, &content).is_err() {
                            errors.push(format!(
                                "live crate {} README.md contains Unicode em dash (U+2014)",
                                entry.name
                            ));
                        }
                    }
                    Err(err) => {
                        errors.push(format!(
                            "live crate {} README.md unreadable: {err}",
                            entry.name
                        ));
                    }
                }
            }
        } else if !info.has_readme_field {
            warnings.push(format!(
                "non-live publishable candidate {} lacks readme = \"README.md\"",
                entry.name
            ));
        }

        let internal_actual: Vec<String> = info
            .path_deps
            .iter()
            .filter(|d| member_map.contains_key(d.as_str()))
            .cloned()
            .collect();
        let actual_set: BTreeSet<&str> = internal_actual.iter().map(String::as_str).collect();
        let declared_set: BTreeSet<&str> = entry.deps.iter().map(String::as_str).collect();
        if actual_set != declared_set {
            errors.push(format!(
                "deps drift for {}: manifest declares {:?}, Cargo.toml has {:?}",
                entry.name, entry.deps, internal_actual
            ));
        }
        nodes.push(CrateNode {
            name: entry.name.clone(),
            deps: internal_actual,
        });
    }

    let mut non_pub_set = BTreeSet::new();
    for name in &manifest.non_publishable {
        if !seen_all.insert(name.as_str()) {
            errors.push(format!("duplicate manifest entry: {name}"));
            continue;
        }
        non_pub_set.insert(name.as_str());
        let Some(info) = member_map.get(name.as_str()) else {
            errors.push(format!(
                "stale non_publishable entry not in workspace: {name}"
            ));
            continue;
        };
        if info.publish_enabled {
            errors.push(format!(
                "crate {name} allows publishing in Cargo.toml but is listed in non_publishable"
            ));
        }
    }

    // Ensure every workspace member is classified.
    for info in members {
        if !seen_all.contains(info.name.as_str()) {
            errors.push(format!(
                "unclassified workspace member missing from publish tiers manifest: {}",
                info.name
            ));
        }
    }

    // Check strict tier ordering and forbid dependencies on non-publishable crates.
    for entry in &manifest.publishable {
        let Some(info) = member_map.get(entry.name.as_str()) else {
            continue;
        };
        for dep in &info.path_deps {
            if !member_map.contains_key(dep.as_str()) {
                continue;
            }
            if non_pub_set.contains(dep.as_str()) {
                errors.push(format!(
                    "publishable crate {} depends on non-publishable crate {dep}",
                    entry.name
                ));
                continue;
            }
            if let Some(&dep_tier) = pub_tiers.get(dep.as_str())
                && dep_tier >= entry.tier
            {
                errors.push(format!(
                    "tier inversion: {} (tier {}) depends on {dep} (tier {dep_tier})",
                    entry.name, entry.tier
                ));
            }
        }
    }

    let topo_order = match topo_publish_order(&nodes) {
        Ok(order) => order,
        Err(err) => {
            errors.push(err.to_string());
            Vec::new()
        }
    };

    TierValidationReport {
        total_members: members.len(),
        publishable_count: manifest.publishable.len(),
        non_publishable_count: manifest.non_publishable.len(),
        live_count,
        warnings,
        errors,
        topo_order,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_member(
        name: &str,
        path: &str,
        publish_enabled: bool,
        deps: &[&str],
    ) -> WorkspaceMemberInfo {
        WorkspaceMemberInfo {
            name: name.to_owned(),
            path: path.to_owned(),
            publish_enabled,
            has_readme_field: true,
            path_deps: deps.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn valid_manifest_passes_and_emits_live_order() {
        let raw = r#"
schema = "elysian-publish-tiers/v1"
repository = "https://github.com/tyler274/elysian-realm"
root_package = "demo-root"
excluded = []
non_publishable = [
    "demo-internal",
]

[[publishable]]
name = "demo-core"
path = "crates/demo-core"
tier = 0
crates_io_live = true
readme_ready = true
deps = []

[[publishable]]
name = "demo-root"
path = "."
tier = 1
crates_io_live = true
readme_ready = true
deps = ["demo-core"]
"#;
        let m = parse_publish_tiers(raw).expect("parse");
        let members = vec![
            sample_member("demo-core", "crates/demo-core", true, &[]),
            sample_member("demo-root", ".", true, &["demo-core"]),
            sample_member("demo-internal", "crates/demo-internal", false, &[]),
        ];
        let report = validate_workspace_tiers(&m, &members, None);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.topo_order, vec!["demo-core", "demo-root"]);
        let live: Vec<&str> = m
            .live_crates()
            .into_iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(live, vec!["demo-core", "demo-root"]);
    }

    #[test]
    fn detects_missing_duplicate_inversion_and_non_pub_dep() {
        let raw = r#"
schema = "elysian-publish-tiers/v1"
repository = "https://github.com/tyler274/elysian-realm"
root_package = "a"
non_publishable = [
    "priv",
    "a",
]

[[publishable]]
name = "a"
path = "a"
tier = 0
crates_io_live = false
readme_ready = true
deps = ["b", "priv"]

[[publishable]]
name = "b"
path = "b"
tier = 0
crates_io_live = false
readme_ready = true
deps = []
"#;
        let m = parse_publish_tiers(raw).expect("parse");
        let members = vec![
            sample_member("a", "a", true, &["b", "priv"]),
            sample_member("b", "b", true, &[]),
            sample_member("priv", "priv", false, &[]),
            sample_member("unclassified", "u", false, &[]),
        ];
        let report = validate_workspace_tiers(&m, &members, None);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("duplicate manifest entry: a"))
        );
        assert!(report.errors.iter().any(|e| e.contains("unclassified")));
        assert!(report.errors.iter().any(|e| e.contains("tier inversion")));
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("non-publishable crate priv"))
        );
    }

    #[test]
    fn detects_publish_false_listed_as_publishable() {
        let raw = r#"
schema = "elysian-publish-tiers/v1"
repository = "https://github.com/tyler274/elysian-realm"
root_package = "priv"
non_publishable = []

[[publishable]]
name = "priv"
path = "priv"
tier = 0
crates_io_live = false
readme_ready = true
deps = []
"#;
        let m = parse_publish_tiers(raw).expect("parse");
        let members = vec![sample_member("priv", "priv", false, &[])];
        let report = validate_workspace_tiers(&m, &members, None);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("marked publish = false"))
        );
    }
}
