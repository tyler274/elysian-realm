//! QMP `blkdebug` NVMe chaos rules and strict `/agents/elysian/vms/` disk-path
//! validation (`DAB-1476`, `DAB-1213`).

use elysian_nested_virt_oracle::OracleError;

/// Required prefix for all nested fault-lab VM disk images (`DAB-1474`).
pub const VM_DISK_PREFIX: &str = "/agents/elysian/vms/";

/// Maximum number of concurrent `blkdebug` fault rules in a campaign.
pub const MAX_BLKDEBUG_RULES: usize = 32;

/// Maximum Linux positive errno value accepted by `blkdebug` rule validation.
pub const MAX_ERRNO: u16 = 4095;

/// Basis-point denominator (`100.00% = 10_000 bps`).
pub const MAX_PROBABILITY_BPS: u16 = 10_000;

/// Block operation intercepted by a QMP `blkdebug` chaos rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlkdebugOp {
    /// Read request interception.
    Read,
    /// Write request interception.
    Write,
    /// Flush / `fsync` request interception.
    Flush,
}

/// Errors produced by `elysian-fault-lab` validators and state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultLabError {
    /// VM disk path escaped `/agents/elysian/vms/`, contained `..`, NUL, or was empty.
    UnsafeDiskPath,
    /// `blkdebug` errno was `0` or exceeded [`MAX_ERRNO`].
    InvalidErrno,
    /// Probability exceeded [`MAX_PROBABILITY_BPS`] (`10_000`).
    InvalidProbability,
    /// Sector offset plus length overflowed `u64` or length was zero.
    InvalidSectorRange,
    /// Power-cut replay violated durable checkpoint monotonicity.
    ReplayBoundsViolation,
    /// Fault injection budget was zero or exceeded `MAX_FAULT_BUDGET`.
    InvalidBudget,
    /// Fault injection budget was exhausted.
    BudgetExhausted,
    /// Campaign state transition or epoch tag did not match.
    InvalidTransition,
    /// Nested campaign epoch reached `MAX_CAMPAIGN_EPOCH`.
    EpochExhausted,
    /// Underlying nested virtualization oracle rejected the configuration.
    Oracle(OracleError),
}

impl From<OracleError> for FaultLabError {
    fn from(err: OracleError) -> Self {
        Self::Oracle(err)
    }
}

/// One validated QMP `blkdebug` NVMe chaos rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlkdebugRule {
    /// Intercepted block operation class.
    pub op: BlkdebugOp,
    /// Positive errno returned on injection (for example `5` for `EIO`).
    pub errno: u16,
    /// Trigger probability in basis points (`0..=10_000`).
    pub probability_bps: u16,
    /// Starting 512-byte sector offset targeted by this rule.
    pub sector_start: u64,
    /// Number of contiguous 512-byte sectors targeted (`> 0`).
    pub sector_len: u64,
    /// If `true`, auto-retire the rule after one injection.
    pub once: bool,
    /// If `true`, fail immediately instead of waiting for I/O completion.
    pub immediately: bool,
}

/// Validates a `blkdebug` rule, rejecting zero/huge errno, probabilities above
/// `10_000 bps`, empty sector lengths, and `u64` range overflow.
pub const fn validate_blkdebug_rule(rule: &BlkdebugRule) -> Result<(), FaultLabError> {
    if rule.errno == 0 || rule.errno > MAX_ERRNO {
        return Err(FaultLabError::InvalidErrno);
    }
    if rule.probability_bps > MAX_PROBABILITY_BPS {
        return Err(FaultLabError::InvalidProbability);
    }
    if rule.sector_len == 0 {
        return Err(FaultLabError::InvalidSectorRange);
    }
    if rule.sector_start.checked_add(rule.sector_len).is_none() {
        return Err(FaultLabError::InvalidSectorRange);
    }
    Ok(())
}

/// Deterministic basis-point fault trigger decision.
#[inline]
#[must_use]
pub const fn should_inject_fault(rule: &BlkdebugRule, roll_bps: u16) -> bool {
    rule.probability_bps > 0
        && rule.probability_bps <= MAX_PROBABILITY_BPS
        && roll_bps < rule.probability_bps
}

/// Enforces that a VM disk image lives strictly under `/agents/elysian/vms/`
/// with no traversal segments, NUL bytes, or empty basename (`DAB-1474`).
pub fn validate_vm_disk_path(path: &str) -> Result<(), FaultLabError> {
    if !path.starts_with(VM_DISK_PREFIX) {
        return Err(FaultLabError::UnsafeDiskPath);
    }
    let rel = &path[VM_DISK_PREFIX.len()..];
    if rel.is_empty() || rel.ends_with('/') || rel.contains('\0') {
        return Err(FaultLabError::UnsafeDiskPath);
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(FaultLabError::UnsafeDiskPath);
        }
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn blkdebug_rule_and_disk_path_validation() {
        let good = BlkdebugRule {
            op: BlkdebugOp::Write,
            errno: 5,
            probability_bps: 2500,
            sector_start: 1024,
            sector_len: 16,
            once: true,
            immediately: false,
        };
        assert_eq!(validate_blkdebug_rule(&good), Ok(()));
        assert!(should_inject_fault(&good, 0));
        assert!(should_inject_fault(&good, 2499));
        assert!(!should_inject_fault(&good, 2500));

        let mut bad = good;
        bad.errno = 0;
        assert_eq!(
            validate_blkdebug_rule(&bad),
            Err(FaultLabError::InvalidErrno)
        );

        bad = good;
        bad.errno = MAX_ERRNO + 1;
        assert_eq!(
            validate_blkdebug_rule(&bad),
            Err(FaultLabError::InvalidErrno)
        );

        bad = good;
        bad.probability_bps = MAX_PROBABILITY_BPS + 1;
        assert_eq!(
            validate_blkdebug_rule(&bad),
            Err(FaultLabError::InvalidProbability)
        );

        bad = good;
        bad.sector_start = u64::MAX - 4;
        bad.sector_len = 8;
        assert_eq!(
            validate_blkdebug_rule(&bad),
            Err(FaultLabError::InvalidSectorRange)
        );

        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/l1/root.qcow2"),
            Ok(())
        );
        assert_eq!(
            validate_vm_disk_path("/tmp/root.qcow2"),
            Err(FaultLabError::UnsafeDiskPath)
        );
        assert_eq!(
            validate_vm_disk_path("/dev/sdd"),
            Err(FaultLabError::UnsafeDiskPath)
        );
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/../secret.img"),
            Err(FaultLabError::UnsafeDiskPath)
        );
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/"),
            Err(FaultLabError::UnsafeDiskPath)
        );
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/bad\0.img"),
            Err(FaultLabError::UnsafeDiskPath)
        );
    }
}
