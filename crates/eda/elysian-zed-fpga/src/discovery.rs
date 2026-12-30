//! Zero-config FPGA project discovery with strict relative-path validation.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum accepted project filelist or manifest size in bytes.
pub const MAX_CONFIG_BYTES: usize = 65_536;
/// Maximum accepted relative path length in bytes.
pub const MAX_PATH_BYTES: usize = 256;
/// Maximum accepted entries in a discovered project.
pub const MAX_PROJECT_FILES: usize = 4_096;

/// Recognized FPGA project manifest format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectKind {
    /// Native `elysian-fpga.toml` project manifest.
    ElysianToml,
    /// FuseSoC `.core` project description.
    FuseSoc,
    /// Edalize `.eda.yml` build manifest.
    Edalize,
    /// Plain `.f` RTL filelist.
    Filelist,
}

/// Errors emitted during project discovery or path sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryError {
    /// Config payload exceeds [`MAX_CONFIG_BYTES`].
    InputTooLarge,
    /// File count exceeds [`MAX_PROJECT_FILES`].
    TooManyFiles,
    /// Path is empty, too long, absolute, contains `..`, or has disallowed bytes.
    InvalidPath,
    /// Unrecognized project manifest filename.
    UnknownProjectKind,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InputTooLarge => "project discovery input exceeds MAX_CONFIG_BYTES",
            Self::TooManyFiles => "project discovery exceeds MAX_PROJECT_FILES",
            Self::InvalidPath => "project path failed traversal and syntax validation",
            Self::UnknownProjectKind => "unrecognized FPGA project manifest format",
        };
        f.write_str(msg)
    }
}

/// Validated project discovery result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredProject {
    /// Detected project manifest kind.
    pub kind: ProjectKind,
    /// Validated workspace-relative source file paths.
    pub files: Vec<String>,
}

/// Classifies a project manifest filename.
#[must_use]
pub fn classify_project_kind(filename: &str) -> Option<ProjectKind> {
    if filename == "elysian-fpga.toml" {
        Some(ProjectKind::ElysianToml)
    } else if filename.ends_with(".core") {
        Some(ProjectKind::FuseSoc)
    } else if filename.ends_with(".eda.yml") || filename.ends_with(".eda.yaml") {
        Some(ProjectKind::Edalize)
    } else if filename.ends_with(".f") {
        Some(ProjectKind::Filelist)
    } else {
        None
    }
}

/// Validates a workspace-relative path against traversal and injection attacks.
#[must_use]
pub fn validate_project_rel_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES {
        return false;
    }
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'$' | b';' | b'`' | b':'))
    {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Discovers validated source paths from a bounded `.f` filelist.
pub fn discover_filelist(
    manifest_name: &str,
    content: &str,
) -> Result<DiscoveredProject, DiscoveryError> {
    let kind = classify_project_kind(manifest_name).ok_or(DiscoveryError::UnknownProjectKind)?;
    if content.len() > MAX_CONFIG_BYTES {
        return Err(DiscoveryError::InputTooLarge);
    }
    let mut files = Vec::new();
    for raw in content.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if !validate_project_rel_path(line) {
            return Err(DiscoveryError::InvalidPath);
        }
        if files.len() >= MAX_PROJECT_FILES {
            return Err(DiscoveryError::TooManyFiles);
        }
        files.push(String::from(line));
    }
    Ok(DiscoveredProject { kind, files })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_clean_filelist_and_blocks_escapes() {
        let proj = discover_filelist("sources.f", "# RTL\nrtl/top.sv\nrtl/alu.v\n")
            .expect("valid filelist");
        assert_eq!(proj.kind, ProjectKind::Filelist);
        assert_eq!(proj.files.len(), 2);

        assert_eq!(
            discover_filelist("sources.f", "../etc/passwd"),
            Err(DiscoveryError::InvalidPath)
        );
        assert_eq!(
            discover_filelist("sources.f", "/etc/nixos/flake.nix"),
            Err(DiscoveryError::InvalidPath)
        );
        assert_eq!(
            discover_filelist("sources.f", "rtl/top.sv;id"),
            Err(DiscoveryError::InvalidPath)
        );
    }
}
