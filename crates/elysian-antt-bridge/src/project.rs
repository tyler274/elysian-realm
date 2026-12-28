//! Typed `antt-project.json` model, bounded validator, and DAG cycle checker.

use std::collections::{BTreeMap, BTreeSet};

use crate::AnttError;

/// Maximum serialized `antt-project.json` size accepted in bytes.
pub const MAX_PROJECT_BYTES: usize = 65_536;
/// Maximum modules allowed in one AnTT project manifest.
pub const MAX_MODULES: usize = 256;
/// Maximum direct dependencies allowed on one module.
pub const MAX_MODULE_DEPS: usize = 32;
/// Maximum byte length of a project or module identifier.
pub const MAX_PROJECT_NAME_LEN: usize = 128;

/// One module declaration inside `antt-project.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnttModule {
    /// Canonical module identifier (`[A-Za-z0-9_.-]+`).
    pub name: String,
    /// Relative source path under the project root.
    pub source_path: String,
    /// Direct module dependencies by name.
    pub deps: Vec<String>,
}

/// Typed representation of an `antt-project.json` manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnttProject {
    /// Project name.
    pub name: String,
    /// Required AnTT toolchain schema version (for example `"1"`).
    pub schema_version: u32,
    /// Ordered list of modules comprising the proof project.
    pub modules: Vec<AnttModule>,
    /// Explicitly allowed axiom names for this project.
    pub allowed_axioms: Vec<String>,
    /// Explicitly allowed language extensions for this project.
    pub allowed_extensions: Vec<String>,
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PROJECT_NAME_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && s != "."
        && s != ".."
}

/// Validates a relative module path (no leading `/`, no trailing `/`, no `..`,
/// no `.`, no `//`, no `\`, no control bytes).
pub fn validate_rel_module_path(path: &str) -> Result<(), AnttError> {
    if path.is_empty() || path.len() > 256 {
        return Err(AnttError::UnsafePath("module path length out of bounds"));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(AnttError::UnsafePath(
            "module path must be relative without trailing '/'",
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(AnttError::UnsafePath("module path contains forbidden byte"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(AnttError::UnsafePath(
                "module path contains traversal or empty segment",
            ));
        }
    }
    Ok(())
}

/// Validates project invariants: schema version, identifier hygiene, bounds,
/// unique module names, known dependency references, and acyclic dependency DAG.
pub fn validate_project(project: &AnttProject) -> Result<(), AnttError> {
    if project.schema_version != 1 {
        return Err(AnttError::InvalidProject(
            "unsupported antt-project.json schema_version",
        ));
    }
    if !is_valid_ident(&project.name) {
        return Err(AnttError::InvalidProject("invalid project name"));
    }
    if project.modules.is_empty() {
        return Err(AnttError::InvalidProject(
            "project must declare at least one module",
        ));
    }
    if project.modules.len() > MAX_MODULES {
        return Err(AnttError::LimitExceeded("too many modules in project"));
    }
    if project.allowed_axioms.len() > crate::verifier::MAX_AXIOMS {
        return Err(AnttError::LimitExceeded("too many allowed axioms"));
    }
    if project.allowed_extensions.len() > crate::verifier::MAX_EXTENSIONS {
        return Err(AnttError::LimitExceeded("too many allowed extensions"));
    }
    for ax in &project.allowed_axioms {
        if !is_valid_ident(ax) {
            return Err(AnttError::InvalidProject("invalid axiom identifier"));
        }
    }
    for ext in &project.allowed_extensions {
        if !is_valid_ident(ext) {
            return Err(AnttError::InvalidProject("invalid extension identifier"));
        }
    }

    let mut by_name: BTreeMap<&str, &AnttModule> = BTreeMap::new();
    for m in &project.modules {
        if !is_valid_ident(&m.name) {
            return Err(AnttError::InvalidProject("invalid module name"));
        }
        validate_rel_module_path(&m.source_path)?;
        if m.deps.len() > MAX_MODULE_DEPS {
            return Err(AnttError::LimitExceeded("too many module dependencies"));
        }
        if by_name.insert(m.name.as_str(), m).is_some() {
            return Err(AnttError::InvalidProject("duplicate module name"));
        }
    }

    for m in &project.modules {
        let mut seen_deps = BTreeSet::new();
        for dep in &m.deps {
            if dep == &m.name {
                return Err(AnttError::InvalidProject("module depends on itself"));
            }
            if !by_name.contains_key(dep.as_str()) {
                return Err(AnttError::InvalidProject("unknown module dependency"));
            }
            if !seen_deps.insert(dep.as_str()) {
                return Err(AnttError::InvalidProject("duplicate module dependency"));
            }
        }
    }

    // Kahn topological check to reject dependency cycles cleanly without recursion.
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for m in &project.modules {
        indegree.insert(m.name.as_str(), m.deps.len());
        for d in &m.deps {
            dependents
                .entry(d.as_str())
                .or_default()
                .push(m.name.as_str());
        }
    }
    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(&name, _)| name)
        .collect();
    let mut visited = 0usize;
    while let Some(name) = ready.pop_first() {
        visited += 1;
        if let Some(children) = dependents.get(name) {
            for &child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }
    if visited != project.modules.len() {
        return Err(AnttError::InvalidProject(
            "cycle detected in module dependency graph",
        ));
    }
    Ok(())
}
