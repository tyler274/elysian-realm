//! Strict workspace-root path confinement rejecting traversal, NUL bytes,
//! symlink escapes, and out-of-root paths.

use std::fs;
use std::path::{Component, Path, PathBuf};

/// Reason a caller-supplied path failed workspace confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementError {
    /// Path was empty.
    EmptyPath,
    /// Path contained an embedded NUL byte.
    NulByte,
    /// Path contained a parent-directory (`..`) component.
    ParentTraversal,
    /// Path was absolute and escaped outside the workspace root.
    AbsoluteEscape,
    /// Canonicalized target (after resolving symlinks) escaped the workspace root.
    SymlinkEscape,
    /// Workspace root could not be canonicalized.
    InvalidRoot,
}

/// Pure syntactic path-component checker suitable for bounded formal verification.
///
/// Rejects empty paths, NUL bytes, parent traversal (`..`), and absolute paths
/// (indicated by `is_absolute`).
pub const fn check_relative_lexical(
    is_empty: bool,
    has_nul: bool,
    has_parent_dir: bool,
    is_absolute: bool,
) -> Result<(), ConfinementError> {
    if is_empty {
        return Err(ConfinementError::EmptyPath);
    }
    if has_nul {
        return Err(ConfinementError::NulByte);
    }
    if is_absolute {
        return Err(ConfinementError::AbsoluteEscape);
    }
    if has_parent_dir {
        return Err(ConfinementError::ParentTraversal);
    }
    Ok(())
}

/// Confines `raw_path` strictly inside `workspace_root`, rejecting `..`,
/// NUL bytes, absolute out-of-root paths, and symlinks pointing outside the root.
///
/// # Errors
/// Returns [`ConfinementError`] if any confinement invariant fails.
pub fn confine_path(workspace_root: &Path, raw_path: &str) -> Result<PathBuf, ConfinementError> {
    let has_nul = raw_path.as_bytes().contains(&0);
    if raw_path.is_empty() {
        return Err(ConfinementError::EmptyPath);
    }
    if has_nul {
        return Err(ConfinementError::NulByte);
    }

    let canon_root = fs::canonicalize(workspace_root).map_err(|_| ConfinementError::InvalidRoot)?;
    let p = Path::new(raw_path);

    let mut has_parent = false;
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            has_parent = true;
            break;
        }
    }
    if has_parent {
        return Err(ConfinementError::ParentTraversal);
    }

    let candidate = if p.is_absolute() {
        if !p.starts_with(&canon_root) && !p.starts_with(workspace_root) {
            return Err(ConfinementError::AbsoluteEscape);
        }
        p.to_path_buf()
    } else {
        canon_root.join(p)
    };

    // Walk up to the deepest existing ancestor to catch symlink escapes even for
    // paths that do not exist yet.
    let mut probe = candidate.as_path();
    let mut suffix = Vec::new();
    let resolved_base = loop {
        if let Ok(c) = fs::canonicalize(probe) {
            break c;
        }
        let Some(name) = probe.file_name() else {
            return Err(ConfinementError::SymlinkEscape);
        };
        suffix.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return Err(ConfinementError::SymlinkEscape);
        };
        probe = parent;
    };

    let mut resolved = resolved_base;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }

    if !resolved.starts_with(&canon_root) {
        return Err(ConfinementError::SymlinkEscape);
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_nul_absolute_and_symlink_escape() {
        let base = std::env::temp_dir().join(format!("elynix-mcp-confine-{}", std::process::id()));
        let ws = base.join("ws");
        let outside = base.join("outside");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(outside.join("secret.txt"), "nope\n").unwrap();

        assert!(confine_path(&ws, "src/lib.rs").is_ok());
        assert_eq!(confine_path(&ws, ""), Err(ConfinementError::EmptyPath));
        assert_eq!(
            confine_path(&ws, "src/\0lib.rs"),
            Err(ConfinementError::NulByte)
        );
        assert_eq!(
            confine_path(&ws, "../outside/secret.txt"),
            Err(ConfinementError::ParentTraversal)
        );
        assert_eq!(
            confine_path(&ws, "/etc/passwd"),
            Err(ConfinementError::AbsoluteEscape)
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("secret.txt"), ws.join("evil.rs")).unwrap();
            assert_eq!(
                confine_path(&ws, "evil.rs"),
                Err(ConfinementError::SymlinkEscape)
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
