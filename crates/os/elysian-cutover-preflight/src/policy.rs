//! Zero-mutation cutover pre-flight policy, 3-device readiness matrix, and
//! lock-free absorbing [`AtomicCutoverLatch`].

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Low-bit marker in [`AtomicCutoverLatch`] representing an absorbing fault.
pub const CUTOVER_FAULT_BIT: u64 = 1;
/// Bit shift separating the monotonic epoch from [`CUTOVER_FAULT_BIT`].
pub const CUTOVER_EPOCH_SHIFT: u32 = 1;
/// Maximum monotonic epoch representable in 63 bits.
pub const MAX_CUTOVER_EPOCH: u64 = 9_223_372_036_854_775_807;
/// Maximum ZFS `org.elysian:gen` generation accepted by pre-flight.
pub const MAX_ZFS_GEN: u64 = 1_000_000;
/// Maximum EFI boot slot index (`Boot0000..=Boot00FF`).
pub const MAX_BOOT_SLOT: u16 = 255;

/// Target device class within the 3-device Elysian cutover matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceProfile {
    /// Primary AMD Zen 5 desktop workstation.
    CyreneDesktop,
    /// Portable x86_64 laptop target.
    Laptop,
    /// ARM64 tablet target.
    Arm64Tablet,
}

/// Static architecture and hardware-gate summary for a matrix target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceMatrixEntry {
    /// Profile identifier.
    pub profile: DeviceProfile,
    /// Target architecture label.
    pub arch: &'static str,
    /// Whether live physical cutover is currently hardware-blocked.
    pub physical_cutover_blocked: bool,
    /// Whether Secure Boot PK/KEK/db enrollment is required before cutover.
    pub requires_secure_boot: bool,
    /// Whether signed UKI and TPM2 PCR-bound quote are required.
    pub requires_signed_uki_tpm2: bool,
}

/// Canonical 3-device readiness matrix (zero host mutation).
pub const THREE_DEVICE_MATRIX: &[DeviceMatrixEntry] = &[
    DeviceMatrixEntry {
        profile: DeviceProfile::CyreneDesktop,
        arch: "x86_64",
        physical_cutover_blocked: true,
        requires_secure_boot: true,
        requires_signed_uki_tpm2: true,
    },
    DeviceMatrixEntry {
        profile: DeviceProfile::Laptop,
        arch: "x86_64",
        physical_cutover_blocked: true,
        requires_secure_boot: true,
        requires_signed_uki_tpm2: true,
    },
    DeviceMatrixEntry {
        profile: DeviceProfile::Arm64Tablet,
        arch: "aarch64",
        physical_cutover_blocked: true,
        requires_secure_boot: true,
        requires_signed_uki_tpm2: true,
    },
];

/// Fail-closed pre-flight error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreflightError {
    /// Absorbing cutover latch has recorded a fault.
    LatchFaulted,
    /// Caller attempted non-dry-run mode in zero-mutation pre-flight verifier.
    MutationForbidden,
    /// Secure Boot PK/KEK/db enrollment incomplete.
    SecureBootIncomplete,
    /// UKI signature missing or invalid.
    UnsignedUki,
    /// TPM2 PCR-bound quote missing or invalid.
    InvalidTpm2Quote,
    /// `BootNext` target or fallback configuration unsafe.
    UnsafeBootNext,
    /// ZFS pool name is empty, malformed, or hits M28.6 denylist (`rpool`/`/boot`/`/dev`).
    DenylistedPool,
    /// ZFS `org.elysian:gen` invariant violated or rollback snapshot absent.
    UnsafeZfsRollback,
    /// ZFS pool does not meet `ashift=12` requirement.
    InvalidAshift,
}

/// Read-only snapshot of PhiLia093 Secure Boot and TPM2 verification state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBootState {
    /// Platform Key enrolled.
    pub pk_enrolled: bool,
    /// Key Exchange Key enrolled.
    pub kek_enrolled: bool,
    /// Signature database (`db`) enrolled.
    pub db_enrolled: bool,
    /// Unified Kernel Image signature verified.
    pub uki_signed: bool,
    /// TPM2 quote verified cleanly.
    pub tpm2_quote_valid: bool,
    /// Quote is bound to expected PCR policy digest.
    pub pcr_policy_bound: bool,
}

/// Read-only `efibootmgr --bootnext` single-shot cutover plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootNextPlan {
    /// Next-boot slot index (`0..=MAX_BOOT_SLOT`).
    pub target_slot: u16,
    /// Fallback known-good slot index (`0..=MAX_BOOT_SLOT`).
    pub fallback_slot: u16,
    /// Must remain single-shot (never mutates permanent default slot).
    pub single_shot: bool,
    /// Permanent `BootOrder` keeps `fallback_slot` ahead of unknown entries.
    pub boot_order_preserves_fallback: bool,
    /// Must remain `true` in zero-mutation pre-flight mode.
    pub dry_run: bool,
}

/// Read-only ZFS `org.elysian:gen` rollback readiness state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsRollbackState {
    /// Currently active boot generation.
    pub active_gen: u64,
    /// Target boot generation to evaluate.
    pub target_gen: u64,
    /// Whether an immutable rollback snapshot exists for `active_gen`.
    pub rollback_snapshot_present: bool,
    /// Whether the target pool enforces `ashift=12`.
    pub ashift_12: bool,
}

/// Packs `(faulted, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_cutover_word(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_CUTOVER_EPOCH {
        MAX_CUTOVER_EPOCH
    } else {
        epoch
    };
    (ep << CUTOVER_EPOCH_SHIFT) | (faulted as u64)
}

/// Unpacks `(faulted, epoch)` from a single atomic word.
#[inline]
#[must_use]
pub const fn unpack_cutover_word(word: u64) -> (bool, u64) {
    ((word & CUTOVER_FAULT_BIT) != 0, word >> CUTOVER_EPOCH_SHIFT)
}

/// Lock-free single-word absorbing fault and epoch latch for cutover gating.
pub struct AtomicCutoverLatch {
    state: AtomicU64,
}

impl Default for AtomicCutoverLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicCutoverLatch {
    /// Creates an unfaulted latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an unfaulted latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch)` with acquire ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_cutover_word(self.state.load(Ordering::Acquire))
    }

    /// Advances epoch monotonically while preserving any latched fault.
    pub fn bump_epoch(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, epoch) = unpack_cutover_word(cur);
            let next_epoch = if epoch < MAX_CUTOVER_EPOCH {
                epoch + 1
            } else {
                MAX_CUTOVER_EPOCH
            };
            let next = pack_cutover_word(faulted, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and bumps epoch monotonically.
    pub fn latch_fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_cutover_word(cur);
            let next_epoch = if epoch < MAX_CUTOVER_EPOCH {
                epoch + 1
            } else {
                MAX_CUTOVER_EPOCH
            };
            let next = pack_cutover_word(true, next_epoch);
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

/// Validates target ZFS pool identifier against M28.6 host-storage denylist.
#[must_use]
pub fn is_pool_allowed(pool: &str) -> bool {
    if pool.is_empty() || pool.len() > 64 || pool.contains("..") {
        return false;
    }
    if !pool
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    let lowered = pool.to_ascii_lowercase();
    !(lowered.contains("rpool") || lowered.contains("/boot") || lowered.contains("/dev"))
}

/// Checks single-shot `BootNext` safety invariants (pure zero-mutation check).
pub const fn check_bootnext(plan: BootNextPlan) -> Result<(), PreflightError> {
    if !plan.dry_run {
        return Err(PreflightError::MutationForbidden);
    }
    if plan.target_slot > MAX_BOOT_SLOT
        || plan.fallback_slot > MAX_BOOT_SLOT
        || plan.target_slot == plan.fallback_slot
        || !plan.single_shot
        || !plan.boot_order_preserves_fallback
    {
        return Err(PreflightError::UnsafeBootNext);
    }
    Ok(())
}

/// Checks Secure Boot enrollment, UKI signature, and PCR-bound TPM2 quote.
pub const fn check_secure_boot(sb: SecureBootState) -> Result<(), PreflightError> {
    if !sb.pk_enrolled || !sb.kek_enrolled || !sb.db_enrolled {
        return Err(PreflightError::SecureBootIncomplete);
    }
    if !sb.uki_signed {
        return Err(PreflightError::UnsignedUki);
    }
    if !sb.tpm2_quote_valid || !sb.pcr_policy_bound {
        return Err(PreflightError::InvalidTpm2Quote);
    }
    Ok(())
}

/// Checks ZFS `org.elysian:gen` forward upgrade or rollback snapshot safety.
pub const fn check_zfs_rollback(zfs: ZfsRollbackState) -> Result<(), PreflightError> {
    if !zfs.ashift_12 {
        return Err(PreflightError::InvalidAshift);
    }
    if zfs.active_gen == 0
        || zfs.active_gen > MAX_ZFS_GEN
        || zfs.target_gen == 0
        || zfs.target_gen > MAX_ZFS_GEN
    {
        return Err(PreflightError::UnsafeZfsRollback);
    }
    if !zfs.rollback_snapshot_present {
        return Err(PreflightError::UnsafeZfsRollback);
    }
    if zfs.target_gen == zfs.active_gen {
        return Err(PreflightError::UnsafeZfsRollback);
    }
    Ok(())
}

/// Looks up the matrix entry for a given [`DeviceProfile`].
#[must_use]
pub const fn matrix_entry(profile: DeviceProfile) -> DeviceMatrixEntry {
    match profile {
        DeviceProfile::CyreneDesktop => THREE_DEVICE_MATRIX[0],
        DeviceProfile::Laptop => THREE_DEVICE_MATRIX[1],
        DeviceProfile::Arm64Tablet => THREE_DEVICE_MATRIX[2],
    }
}

/// Full zero-mutation pre-flight decision for a matrix device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreflightVerdict {
    /// Target device profile checked.
    pub profile: DeviceProfile,
    /// Verified safe for simulated/dry-run cutover progression.
    pub dry_run_ready: bool,
    /// Always `true` until live hardware cutover is explicitly opted in.
    pub hardware_cutover_blocked: bool,
}

/// Evaluates all zero-mutation cutover pre-flight invariants in fail-closed order.
pub fn evaluate_preflight(
    profile: DeviceProfile,
    pool_name: &str,
    sb: SecureBootState,
    boot_next: BootNextPlan,
    zfs: ZfsRollbackState,
    latch: &AtomicCutoverLatch,
) -> Result<PreflightVerdict, PreflightError> {
    let (faulted, _epoch) = latch.snapshot();
    if faulted {
        return Err(PreflightError::LatchFaulted);
    }
    check_bootnext(boot_next)?;
    if !is_pool_allowed(pool_name) {
        return Err(PreflightError::DenylistedPool);
    }
    check_secure_boot(sb)?;
    check_zfs_rollback(zfs)?;
    let entry = matrix_entry(profile);
    Ok(PreflightVerdict {
        profile,
        dry_run_ready: true,
        hardware_cutover_blocked: entry.physical_cutover_blocked,
    })
}
