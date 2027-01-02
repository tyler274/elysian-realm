//! `org.freedesktop.portal.FileChooser` backend with strict allowed-root confinement.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::PortalError;

/// Maximum length of a requested filesystem path in bytes.
pub const MAX_FILE_PATH_BYTES: usize = 4_096;

/// Mode of a file chooser request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileChooserMode {
    /// Open an existing regular file.
    OpenFile,
    /// Save to a new or existing regular file path.
    SaveFile,
}

/// Strictly confined file chooser validating paths against configured roots.
#[derive(Clone, Debug, Default)]
pub struct FileChooserBackend {
    allowed_roots: Vec<PathBuf>,
}

impl FileChooserBackend {
    /// Construct a file chooser restricted to `allowed_roots`.
    #[must_use]
    pub fn new(allowed_roots: Vec<PathBuf>) -> Self {
        Self { allowed_roots }
    }

    /// Configured allowed root directories.
    #[must_use]
    pub fn allowed_roots(&self) -> &[PathBuf] {
        &self.allowed_roots
    }

    /// Validate and return a confined path inside an allowed root, rejecting
    /// traversal, control characters, symlinks, and symlink ancestors.
    pub fn validate_path(&self, raw: &str, mode: FileChooserMode) -> Result<PathBuf, PortalError> {
        if self.allowed_roots.is_empty() {
            return Err(PortalError::DeniedFailClosed(
                "FileChooser has no allowed roots",
            ));
        }
        if raw.is_empty() || raw.len() > MAX_FILE_PATH_BYTES {
            return Err(PortalError::PathRejected("path empty or too long".into()));
        }
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) || raw.contains('\\') {
            return Err(PortalError::PathRejected(
                "control character or backslash rejected".into(),
            ));
        }
        let path = Path::new(raw);
        if !path.is_absolute() {
            return Err(PortalError::PathRejected(
                "path must be absolute".to_string(),
            ));
        }
        if raw.ends_with('/')
            || raw.contains("/./")
            || raw.ends_with("/.")
            || path.file_name().is_none()
        {
            return Err(PortalError::PathRejected(
                "target path must name a file without trailing slash or '.' segment".into(),
            ));
        }
        for comp in path.components() {
            if matches!(comp, Component::ParentDir | Component::CurDir) {
                return Err(PortalError::PathRejected(
                    "relative traversal segment rejected".into(),
                ));
            }
        }
        reject_symlink_chain(path)?;

        let mut confined_root = None;
        for root in &self.allowed_roots {
            if is_clean_absolute_root(root)
                && path.starts_with(root)
                && path != root
                && reject_symlink_chain(root).is_ok()
            {
                confined_root = Some(root);
                break;
            }
        }
        if confined_root.is_none() {
            return Err(PortalError::PathRejected(format!(
                "path outside allowed roots: {raw}"
            )));
        }

        if mode == FileChooserMode::OpenFile {
            let meta = fs::symlink_metadata(path)
                .map_err(|err| PortalError::PathRejected(format!("stat failed: {err}")))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PortalError::PathRejected(
                    "target is not a regular file".into(),
                ));
            }
        } else if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || meta.is_dir())
        {
            return Err(PortalError::PathRejected(
                "save target cannot be symlink or directory".into(),
            ));
        }

        Ok(path.to_path_buf())
    }
}

fn is_clean_absolute_root(root: &Path) -> bool {
    let Some(raw) = root.to_str() else {
        return false;
    };
    if raw.is_empty()
        || raw == "/"
        || !raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains("//")
        || raw.contains("/./")
        || raw.ends_with("/.")
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    !root
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn reject_symlink_chain(path: &Path) -> Result<(), PortalError> {
    let mut current = PathBuf::new();
    for comp in path.components() {
        current.push(comp);
        if matches!(comp, Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PortalError::PathRejected(format!(
                        "symlink rejected: {}",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(PortalError::PathRejected(format!(
                    "metadata check failed for {}: {err}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}
