//! Fail-closed capability lattice, role ceilings, and path containment checks
//! for the L1 Elysian sub-host MCP bridge (`DAB-1477`).

use crate::protocol::{BridgeError, McpTool};

/// Read sub-host status, health, and nested virtualization capabilities.
pub const CAP_STATUS_READ: u64 = 1 << 0;
/// Read bounded serial/UART console output from the L1 sub-host.
pub const CAP_CONSOLE_READ: u64 = 1 << 1;
/// Issue read-only QMP queries (`query-status`, `query-kvm`, etc.).
pub const CAP_QMP_QUERY: u64 = 1 << 2;
/// Create or roll back ZFS CoW VM snapshots under `agents/elysian/vms`.
pub const CAP_SNAPSHOT_MANAGE: u64 = 1 << 3;
/// Read files inside the scoped `/agents/elysian/host` or L1 workspace.
pub const CAP_FILE_READ: u64 = 1 << 4;
/// Write files strictly inside the scoped L1 or `/agents/elysian/host/work` tree.
pub const CAP_FILE_WRITE: u64 = 1 << 5;
/// Execute build, test, Verus, Kani, Loom, or Miri jobs inside the L1 sub-host.
pub const CAP_BUILD_EXEC: u64 = 1 << 6;
/// Start, stop, or reset the L1 sub-host VM.
pub const CAP_VM_LIFECYCLE: u64 = 1 << 7;
/// Inject controlled faults (blkdebug, power-cut, MMIO poison) inside the lab VM.
pub const CAP_FAULT_INJECT: u64 = 1 << 8;
/// Permanently forbidden bit representing host storage/firmware mutation.
pub const CAP_HOST_STORAGE_MUTATE: u64 = 1 << 63;

/// Mask of every defined, grantable bridge capability bit.
pub const ALLOWED_CAP_MASK: u64 = (1 << 9) - 1;

/// Maximum allowed capability bitmask for `HostAntigravity`.
pub const ROLE_MASK_HOST_ANTIGRAVITY: u64 = ALLOWED_CAP_MASK;

/// Maximum allowed capability bitmask for `CyreneCiRunner` (no fault injection
/// and no arbitrary workspace writes).
pub const ROLE_MASK_CI_RUNNER: u64 = CAP_STATUS_READ
    | CAP_CONSOLE_READ
    | CAP_QMP_QUERY
    | CAP_SNAPSHOT_MANAGE
    | CAP_FILE_READ
    | CAP_BUILD_EXEC
    | CAP_VM_LIFECYCLE;

/// Maximum allowed capability bitmask for `LocalSubhostAgent` (cannot manage
/// host-side ZFS snapshots or L1 VM lifecycle).
pub const ROLE_MASK_SUBHOST_AGENT: u64 =
    CAP_STATUS_READ | CAP_CONSOLE_READ | CAP_FILE_READ | CAP_FILE_WRITE | CAP_BUILD_EXEC;

/// Maximum byte length allowed for workspace path parameters.
pub const MAX_PATH_LEN: usize = 256;

/// Authenticated caller identity crossing the host/L1 MCP bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgePrincipal {
    /// Host-side Antigravity operator session.
    HostAntigravity,
    /// Ephemeral Cyrene CI runner job.
    CyreneCiRunner,
    /// Agent process running natively inside the L1 sub-host.
    LocalSubhostAgent,
    /// Unauthenticated or unknown caller (always rejected).
    Anonymous,
}

impl BridgePrincipal {
    /// Returns the strict upper bound of capabilities this principal may ever hold.
    #[must_use]
    pub const fn max_caps(self) -> u64 {
        match self {
            Self::HostAntigravity => ROLE_MASK_HOST_ANTIGRAVITY,
            Self::CyreneCiRunner => ROLE_MASK_CI_RUNNER,
            Self::LocalSubhostAgent => ROLE_MASK_SUBHOST_AGENT,
            Self::Anonymous => 0,
        }
    }
}

/// Authorizes an MCP tool call against authentication state, principal ceiling,
/// forbidden bits, and the tool's required capability.
pub const fn authorize_tool_call(
    principal: BridgePrincipal,
    granted_caps: u64,
    tool: McpTool,
    is_authenticated: bool,
) -> Result<(), BridgeError> {
    if !is_authenticated {
        return Err(BridgeError::Unauthorized);
    }
    if matches!(principal, BridgePrincipal::Anonymous) {
        return Err(BridgeError::Unauthorized);
    }
    if (granted_caps & CAP_HOST_STORAGE_MUTATE) != 0 {
        return Err(BridgeError::ForbiddenCapability);
    }
    if (granted_caps & !ALLOWED_CAP_MASK) != 0 {
        return Err(BridgeError::ForbiddenCapability);
    }
    if (granted_caps & !principal.max_caps()) != 0 {
        return Err(BridgeError::ForbiddenCapability);
    }
    let required = tool.required_cap();
    if (granted_caps & required) == 0 {
        return Err(BridgeError::ForbiddenCapability);
    }
    Ok(())
}

/// Validates a path argument supplied over the MCP bridge.
///
/// Rejects empty strings, oversized paths (`> MAX_PATH_LEN`), ASCII control bytes
/// (`< 0x20` or `0x7F`, including NUL and newlines), backslashes, `.`/`..`
/// segments, and protected host prefixes (`/boot`, `/efi`, `/etc/nixos`,
/// `/var/lib/sbctl`, `/dev/`, `/tmp/`).
/// Absolute paths are permitted only under `/agents/elysian/`. Callers must
/// never join unvalidated relative paths onto `/`.
pub fn validate_guest_path(path: &str) -> Result<(), BridgeError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(BridgeError::InvalidPath);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
        return Err(BridgeError::InvalidPath);
    }

    const FORBIDDEN_PREFIXES: [&str; 6] = [
        "/boot",
        "/efi",
        "/etc/nixos",
        "/var/lib/sbctl",
        "/dev/",
        "/tmp/",
    ];
    for prefix in FORBIDDEN_PREFIXES {
        if path.starts_with(prefix) {
            return Err(BridgeError::ForbiddenPath);
        }
    }
    if path == "/tmp" || path == "/dev" {
        return Err(BridgeError::ForbiddenPath);
    }

    if path.starts_with('/') && !path.starts_with("/agents/elysian/") {
        return Err(BridgeError::ForbiddenPath);
    }

    for seg in path.split('/') {
        if seg == ".." {
            return Err(BridgeError::ForbiddenPath);
        }
        if seg == "." {
            return Err(BridgeError::InvalidPath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_authorization_fails_closed() {
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::HostAntigravity,
                ROLE_MASK_HOST_ANTIGRAVITY,
                McpTool::SubhostStatus,
                false,
            ),
            Err(BridgeError::Unauthorized)
        );
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::Anonymous,
                ROLE_MASK_HOST_ANTIGRAVITY,
                McpTool::SubhostStatus,
                true,
            ),
            Err(BridgeError::Unauthorized)
        );
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::HostAntigravity,
                CAP_STATUS_READ | CAP_HOST_STORAGE_MUTATE,
                McpTool::SubhostStatus,
                true,
            ),
            Err(BridgeError::ForbiddenCapability)
        );
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::CyreneCiRunner,
                ROLE_MASK_CI_RUNNER | CAP_FAULT_INJECT,
                McpTool::FaultInject,
                true,
            ),
            Err(BridgeError::ForbiddenCapability)
        );
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::LocalSubhostAgent,
                ROLE_MASK_SUBHOST_AGENT,
                McpTool::SnapshotRollback,
                true,
            ),
            Err(BridgeError::ForbiddenCapability)
        );
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::HostAntigravity,
                ROLE_MASK_HOST_ANTIGRAVITY,
                McpTool::NestedCapsQuery,
                true,
            ),
            Ok(())
        );
        assert_eq!(
            authorize_tool_call(
                BridgePrincipal::HostAntigravity,
                CAP_STATUS_READ | (1 << 20),
                McpTool::SubhostStatus,
                true,
            ),
            Err(BridgeError::ForbiddenCapability)
        );
    }

    #[test]
    fn path_validation_blocks_host_and_traversal() {
        assert_eq!(
            validate_guest_path("crates/os/elysian-subhost-mcp/src/lib.rs"),
            Ok(())
        );
        assert_eq!(
            validate_guest_path("/agents/elysian/host/work/w80c"),
            Ok(())
        );
        assert_eq!(validate_guest_path(""), Err(BridgeError::InvalidPath));
        assert_eq!(validate_guest_path("a\0b"), Err(BridgeError::InvalidPath));
        assert_eq!(
            validate_guest_path("../etc/shadow"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("/agents/elysian/host/../../etc/nixos"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("/etc/nixos/configuration.nix"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("/boot/efi/EFI"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("/dev/sda"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("/tmp/clone"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("/var/lib/sbctl/keys"),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_guest_path("foo\nbar"),
            Err(BridgeError::InvalidPath)
        );
        assert_eq!(
            validate_guest_path("foo\x7fbar"),
            Err(BridgeError::InvalidPath)
        );
        assert_eq!(
            validate_guest_path("./crates/foo"),
            Err(BridgeError::InvalidPath)
        );
    }
}
