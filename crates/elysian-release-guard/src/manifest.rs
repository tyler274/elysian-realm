//! Lightweight Cargo manifest metadata, version-alignment, git-dep, and hygiene validator.

use std::fmt;
use std::path::Path;

use crate::semver::SemVer;

/// Errors returned by manifest and workspace release-readiness checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// Failed to read a manifest, README, or changelog file.
    Io(String),
    /// Missing required `[package]` field.
    MissingField(String),
    /// Invalid SemVer value in a manifest.
    InvalidVersion(String),
    /// Workspace member version does not match the expected release version.
    VersionSkew {
        /// Crate name.
        crate_name: String,
        /// Expected workspace version.
        expected: String,
        /// Found crate version.
        found: String,
    },
    /// Publishable crate depends on an unallowlisted `git = "..."` dependency.
    DisallowedGitDep {
        /// Crate name.
        crate_name: String,
        /// Dependency name.
        dep_name: String,
    },
    /// Missing or empty README / CHANGELOG file.
    MissingDoc(String),
    /// Unicode em dash (`U+2014`) detected in release documentation.
    EmDashFound(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::MissingField(k) => write!(f, "missing required package field: {k}"),
            Self::InvalidVersion(v) => write!(f, "invalid version: {v}"),
            Self::VersionSkew {
                crate_name,
                expected,
                found,
            } => write!(
                f,
                "version skew in {crate_name}: expected {expected}, found {found}"
            ),
            Self::DisallowedGitDep {
                crate_name,
                dep_name,
            } => write!(f, "disallowed git dependency {dep_name} in {crate_name}"),
            Self::MissingDoc(p) => write!(f, "missing or empty release document: {p}"),
            Self::EmDashFound(p) => write!(f, "Unicode em dash (U+2014) found in {p}"),
        }
    }
}

/// Extracted `[package]` metadata and git dependencies from a `Cargo.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrateMeta {
    /// Package name.
    pub name: String,
    /// Package version (resolved against `workspace_version` if `version.workspace = true`).
    pub version: String,
    /// Declared `readme` field value if present.
    pub readme: Option<String>,
    /// Declared `license` field value (or `"workspace"` when inherited).
    pub license: Option<String>,
    /// Declared `description` field value.
    pub description: Option<String>,
    /// Declared `repository` field value (or `"workspace"` when inherited).
    pub repository: Option<String>,
    /// Dependency keys declaring `git = "..."`.
    pub git_deps: Vec<String>,
}

/// Summary report returned by [`check_workspace_report`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceReport {
    /// Expected workspace version string.
    pub expected_version: String,
    /// Total member crates checked.
    pub checked_crates: usize,
    /// All validation errors discovered (empty means release-ready).
    pub errors: Vec<ManifestError>,
}

fn strip_toml_string(val: &str) -> Option<String> {
    let trimmed = val.trim();
    let stripped = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    Some(stripped.to_owned())
}

/// Parses `[package]` metadata and `git =` dependencies from a `Cargo.toml` string.
pub fn parse_crate_meta(toml_text: &str, workspace_version: Option<&str>) -> CrateMeta {
    let mut section = String::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut readme = None;
    let mut license = None;
    let mut description = None;
    let mut repository = None;
    let mut git_deps = Vec::new();

    for raw in toml_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(hdr) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = hdr.trim().to_owned();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if section == "package" {
            match key {
                "name" => name = strip_toml_string(val).unwrap_or_default(),
                "version" => version = strip_toml_string(val).unwrap_or_default(),
                "version.workspace" if val == "true" => {
                    if let Some(wv) = workspace_version {
                        version = wv.to_owned();
                    }
                }
                "readme" => readme = strip_toml_string(val),
                "license" => license = strip_toml_string(val),
                "license.workspace" if val == "true" => license = Some("workspace".to_owned()),
                "description" => description = strip_toml_string(val),
                "repository" => repository = strip_toml_string(val),
                "repository.workspace" if val == "true" => {
                    repository = Some("workspace".to_owned());
                }
                _ => {}
            }
        } else if (section.starts_with("dependencies")
            || section.starts_with("workspace.dependencies"))
            && (val.contains("git =") || val.contains("git="))
        {
            git_deps.push(key.to_owned());
        } else if key == "git"
            && let Some(dep) = section
                .strip_prefix("dependencies.")
                .or_else(|| section.strip_prefix("workspace.dependencies."))
        {
            git_deps.push(dep.to_owned());
        }
    }

    CrateMeta {
        name,
        version,
        readme,
        license,
        description,
        repository,
        git_deps,
    }
}

/// Returns `Err(ManifestError::EmDashFound)` if `text` contains `U+2014`.
pub fn check_no_em_dash(label: &str, text: &str) -> Result<(), ManifestError> {
    if text.contains('\u{2014}') {
        Err(ManifestError::EmDashFound(label.to_owned()))
    } else {
        Ok(())
    }
}

/// Validates a set of parsed crate metadata records against release-readiness rules.
#[must_use]
pub fn check_workspace_report(
    expected_version: &str,
    crates: &[CrateMeta],
    allowlisted_git_deps: &[&str],
) -> WorkspaceReport {
    let mut errors = Vec::new();
    if SemVer::parse(expected_version).is_err() {
        errors.push(ManifestError::InvalidVersion(expected_version.to_owned()));
    }
    for c in crates {
        if c.name.is_empty() {
            errors.push(ManifestError::MissingField("name".to_owned()));
        }
        if c.version != expected_version {
            errors.push(ManifestError::VersionSkew {
                crate_name: c.name.clone(),
                expected: expected_version.to_owned(),
                found: c.version.clone(),
            });
        }
        if c.license.as_deref().unwrap_or("").is_empty() {
            errors.push(ManifestError::MissingField(format!("{}:license", c.name)));
        }
        if c.description.as_deref().unwrap_or("").is_empty() {
            errors.push(ManifestError::MissingField(format!(
                "{}:description",
                c.name
            )));
        }
        if c.repository.as_deref().unwrap_or("").is_empty() {
            errors.push(ManifestError::MissingField(format!(
                "{}:repository",
                c.name
            )));
        }
        if c.readme.as_deref() != Some("README.md") {
            errors.push(ManifestError::MissingField(format!("{}:readme", c.name)));
        }
        for dep in &c.git_deps {
            if !allowlisted_git_deps.contains(&dep.as_str()) {
                errors.push(ManifestError::DisallowedGitDep {
                    crate_name: c.name.clone(),
                    dep_name: dep.clone(),
                });
            }
        }
    }
    WorkspaceReport {
        expected_version: expected_version.to_owned(),
        checked_crates: crates.len(),
        errors,
    }
}

/// Checks that a doc file exists, is non-empty, contains zero em dashes, and (optionally) contains `needle`.
pub fn check_doc_file(path: &Path, needle: Option<&str>) -> Result<(), ManifestError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
    if text.trim().is_empty() {
        return Err(ManifestError::MissingDoc(path.display().to_string()));
    }
    check_no_em_dash(&path.display().to_string(), &text)?;
    if let Some(n) = needle
        && !text.contains(n)
    {
        return Err(ManifestError::MissingField(format!(
            "{}: missing {n}",
            path.display()
        )));
    }
    Ok(())
}
