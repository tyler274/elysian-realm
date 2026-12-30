//! Sandboxed Zed WASM extension manifest and fail-closed capability gate.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum number of capabilities allowed in one extension manifest.
pub const MAX_MANIFEST_CAPS: usize = 8;

/// Typed capability requested by a Zed extension manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionCapability {
    /// Read project files inside the sandboxed workspace root.
    ReadProjectFiles,
    /// Spawn the declared `elysian-eda-lsp` binary over stdio.
    SpawnDeclaredLsp,
    /// Register Tree-sitter grammar descriptors.
    RegisterGrammars,
    /// Request a bounded viewport panel surface.
    RenderViewport,
    /// Forbidden: read ambient host environment secrets or credentials.
    AmbientEnvSecrets,
    /// Forbidden: unrestricted access outside the workspace root.
    UnrestrictedHostFs,
    /// Forbidden: arbitrary shell command execution.
    ArbitraryShellExec,
}

/// Returns `true` strictly for sandbox-safe allowlisted capabilities.
#[must_use]
pub const fn is_capability_allowed(cap: ExtensionCapability) -> bool {
    matches!(
        cap,
        ExtensionCapability::ReadProjectFiles
            | ExtensionCapability::SpawnDeclaredLsp
            | ExtensionCapability::RegisterGrammars
            | ExtensionCapability::RenderViewport
    )
}

/// Validation errors returned when checking a [`ZedExtensionManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionError {
    /// Identifier or version field is empty, oversized, or contains disallowed bytes.
    InvalidMetadata,
    /// Capability list exceeds [`MAX_MANIFEST_CAPS`].
    TooManyCapabilities,
    /// Manifest requests a forbidden capability outside the sandbox allowlist.
    ForbiddenCapability(ExtensionCapability),
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata => f.write_str("extension manifest metadata is invalid"),
            Self::TooManyCapabilities => f.write_str("extension exceeds MAX_MANIFEST_CAPS"),
            Self::ForbiddenCapability(_) => {
                f.write_str("extension requests a forbidden capability")
            }
        }
    }
}

/// Declarative Zed WASM extension manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZedExtensionManifest {
    /// Extension identifier (e.g. `elysian-fpga`).
    pub id: String,
    /// Semantic version string (e.g. `0.1.0-alpha.1`).
    pub version: String,
    /// Requested sandbox capabilities.
    pub capabilities: Vec<ExtensionCapability>,
}

fn is_safe_meta(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates metadata and enforces the deny-by-default capability allowlist.
pub fn validate_manifest(manifest: &ZedExtensionManifest) -> Result<(), ExtensionError> {
    if !is_safe_meta(&manifest.id) || !is_safe_meta(&manifest.version) {
        return Err(ExtensionError::InvalidMetadata);
    }
    if manifest.capabilities.len() > MAX_MANIFEST_CAPS {
        return Err(ExtensionError::TooManyCapabilities);
    }
    for &cap in &manifest.capabilities {
        if !is_capability_allowed(cap) {
            return Err(ExtensionError::ForbiddenCapability(cap));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn allows_sandbox_caps_and_rejects_forbidden_caps() {
        let ok = ZedExtensionManifest {
            id: String::from("elysian-fpga"),
            version: String::from("0.1.0-alpha.1"),
            capabilities: vec![
                ExtensionCapability::ReadProjectFiles,
                ExtensionCapability::SpawnDeclaredLsp,
                ExtensionCapability::RegisterGrammars,
                ExtensionCapability::RenderViewport,
            ],
        };
        assert_eq!(validate_manifest(&ok), Ok(()));

        let bad = ZedExtensionManifest {
            id: String::from("elysian-fpga"),
            version: String::from("0.1.0-alpha.1"),
            capabilities: vec![ExtensionCapability::AmbientEnvSecrets],
        };
        assert_eq!(
            validate_manifest(&bad),
            Err(ExtensionError::ForbiddenCapability(
                ExtensionCapability::AmbientEnvSecrets
            ))
        );
    }
}
