//! Zed ACP / Ungate consent policy bridge, safe path validator, and lock-free
//! absorbing [`AtomicRevocationLatch`].

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum project-relative path length permitted in MCP tool parameters.
pub const MAX_PATH_LEN: usize = 256;
/// Maximum raw byte length of tool argument JSON payloads.
pub const MAX_TOOL_ARGS_BYTES: usize = 4096;
/// Consent bit permitting read-only FPGA inspection tools.
pub const CONSENT_READ_ONLY: u8 = 1 << 0;
/// Consent bit permitting sandboxed compute tools (synth, P&R, STA, sim).
pub const CONSENT_COMPUTE: u8 = 1 << 1;
/// Consent bit permitting hardware-mutating HIL operations.
pub const CONSENT_HW_MUTATE: u8 = 1 << 2;
/// Consent bit permitting non-volatile silicon flash operations.
pub const CONSENT_SILICON_FLASH: u8 = 1 << 3;
/// Low-bit marker in [`AtomicRevocationLatch`] denoting permanent revocation.
pub const REVOKED_BIT: u64 = 1;
/// Bit shift separating the monotonic epoch from [`REVOKED_BIT`].
pub const EPOCH_SHIFT: u32 = 1;
/// Maximum monotonic epoch representable in 63 bits.
pub const MAX_POLICY_EPOCH: u64 = 9_223_372_036_854_775_807;

/// Errors returned by the FPGA MCP policy, RPC, and closure engines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpError {
    /// Frame exceeds protocol size limits.
    FrameTooLarge,
    /// Malformed JSON-RPC 2.0 envelope or syntax.
    InvalidJson,
    /// Duplicate top-level key detected in a JSON-RPC object.
    DuplicateKey,
    /// JSON nesting depth exceeded [`crate::rpc::MAX_JSON_DEPTH`].
    NestingTooDeep,
    /// Unsupported or missing JSON-RPC version string.
    InvalidVersion,
    /// Unknown MCP method name.
    UnknownMethod,
    /// Unknown FPGA tool identifier.
    UnknownTool,
    /// Invalid or unsafe project path or identifier.
    InvalidPath,
    /// Tool argument payload exceeds [`MAX_TOOL_ARGS_BYTES`].
    ArgsTooLarge,
    /// Tool denied by Ungate consent policy.
    ConsentDenied,
    /// Consent grant expired relative to current monotonic tick.
    ConsentExpired,
    /// Consent grant epoch does not match current policy epoch.
    StaleEpoch,
    /// Policy latch has been permanently revoked.
    Revoked,
    /// Closed-loop iteration, runtime, or cell budget exhausted.
    BudgetExhausted,
    /// Invalid closure state transition.
    InvalidTransition,
    /// Physical FPGA hardware/HIL interface is unavailable.
    HardwareBlocked,
    /// Checked arithmetic overflow detected.
    Overflow,
}

/// Risk tier assigned to each MCP FPGA tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolRiskClass {
    /// Pure read-only queries against device metadata or reports.
    ReadOnly,
    /// Sandboxed host computation (synthesis, P&R, STA, simulation).
    Compute,
    /// Temporary volatile hardware-in-the-loop (HIL) operations.
    HardwareMutating,
    /// Persistent non-volatile flash programming operations.
    SiliconFlash,
}

impl ToolRiskClass {
    /// Returns the required consent bit for this risk tier.
    #[must_use]
    pub const fn required_bit(self) -> u8 {
        match self {
            Self::ReadOnly => CONSENT_READ_ONLY,
            Self::Compute => CONSENT_COMPUTE,
            Self::HardwareMutating => CONSENT_HW_MUTATE,
            Self::SiliconFlash => CONSENT_SILICON_FLASH,
        }
    }
}

/// Scoped Zed ACP / Ungate consent grant issued for an MCP session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolConsent {
    /// Bitmask of consented [`ToolRiskClass`] flags.
    pub allowed_mask: u8,
    /// Policy epoch under which this grant was minted.
    pub epoch: u64,
    /// Inclusive monotonic expiry tick (in milliseconds).
    pub expires_at_ms: u64,
}

impl ToolConsent {
    /// Read-only default grant with no compute or hardware mutation authority.
    #[must_use]
    pub const fn read_only(epoch: u64, expires_at_ms: u64) -> Self {
        Self {
            allowed_mask: CONSENT_READ_ONLY,
            epoch,
            expires_at_ms,
        }
    }
}

/// Packs `(revoked, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_revocation_word(revoked: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_POLICY_EPOCH {
        MAX_POLICY_EPOCH
    } else {
        epoch
    };
    (ep << EPOCH_SHIFT) | (revoked as u64)
}

/// Unpacks `(revoked, epoch)` from a single atomic word.
#[inline]
#[must_use]
pub const fn unpack_revocation_word(word: u64) -> (bool, u64) {
    ((word & REVOKED_BIT) != 0, word >> EPOCH_SHIFT)
}

/// Lock-free single-word absorbing revocation and epoch latch.
///
/// Once [`AtomicRevocationLatch::revoke`] executes, the revoked bit stays set
/// permanently across all subsequent calls and epoch advances.
pub struct AtomicRevocationLatch {
    state: AtomicU64,
}

impl Default for AtomicRevocationLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicRevocationLatch {
    /// Creates an active latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an active latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(revoked, epoch)` with acquire ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_revocation_word(self.state.load(Ordering::Acquire))
    }

    /// Advances the policy epoch monotonically while preserving any revocation.
    pub fn bump_epoch(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (revoked, epoch) = unpack_revocation_word(cur);
            let next_epoch = if epoch < MAX_POLICY_EPOCH {
                epoch + 1
            } else {
                MAX_POLICY_EPOCH
            };
            let next = pack_revocation_word(revoked, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches revocation and bumps epoch monotonically.
    pub fn revoke(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_revocation_word(cur);
            let next_epoch = if epoch < MAX_POLICY_EPOCH {
                epoch + 1
            } else {
                MAX_POLICY_EPOCH
            };
            let next = pack_revocation_word(true, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

/// Fail-closed authorization check enforcing revocation, epoch match, expiry,
/// and exact risk-tier bitmask approval.
pub const fn check_consent(
    risk: ToolRiskClass,
    consent: ToolConsent,
    now_ms: u64,
    latch_revoked: bool,
    latch_epoch: u64,
) -> Result<(), McpError> {
    if latch_revoked {
        return Err(McpError::Revoked);
    }
    if consent.epoch != latch_epoch {
        return Err(McpError::StaleEpoch);
    }
    if now_ms > consent.expires_at_ms {
        return Err(McpError::ConsentExpired);
    }
    if (consent.allowed_mask & risk.required_bit()) == 0 {
        return Err(McpError::ConsentDenied);
    }
    Ok(())
}

/// Authorizes `risk` against `consent` and the live `latch`.
pub fn authorize_tool(
    risk: ToolRiskClass,
    consent: ToolConsent,
    now_ms: u64,
    latch: &AtomicRevocationLatch,
) -> Result<(), McpError> {
    let (revoked, epoch) = latch.snapshot();
    check_consent(risk, consent, now_ms, revoked, epoch)
}

/// Validates a project-relative path (rejects absolute paths, `..`, backslashes,
/// control characters, NUL, and shell metacharacters).
#[must_use]
pub fn is_safe_project_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN || bytes[0] == b'/' || bytes[0] == b'\\' {
        return false;
    }
    if path.contains("..") || path.contains("//") {
        return false;
    }
    for &b in bytes {
        let allowed = b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/');
        if !allowed {
            return false;
        }
    }
    true
}

/// Validates an FPGA part or tool identifier (`[A-Za-z0-9_.-]{1..=64}`, no `..`).
#[must_use]
pub fn is_safe_identifier(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || ident.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
