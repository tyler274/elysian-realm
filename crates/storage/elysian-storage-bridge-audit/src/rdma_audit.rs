//! RDMA Memory Region (`MR`) / `rkey` OOB, PD-mismatch, permission-escalation,
//! and UAF auditor plus lock-free `AtomicAuditLedger` (`82D`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::AuditError;

/// Local read permission bit.
pub const RDMA_PERM_READ: u8 = 0x01;
/// Local write permission bit.
pub const RDMA_PERM_WRITE: u8 = 0x02;
/// Remote RDMA READ permission bit.
pub const RDMA_PERM_REMOTE_READ: u8 = 0x04;
/// Remote RDMA WRITE permission bit.
pub const RDMA_PERM_REMOTE_WRITE: u8 = 0x08;

/// Registered RDMA memory region descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaMr {
    /// Protection domain identifier owning this MR.
    pub pd_id: u32,
    /// Remote access key (`rkey`).
    pub rkey: u32,
    /// Registered base address.
    pub base_addr: u64,
    /// Registered length in bytes.
    pub len: u64,
    /// Granted permission bitmask.
    pub perm_mask: u8,
    /// Monotonic registration generation (prevents UAF after deregister/reuse).
    pub generation: u64,
    /// Whether the MR is currently active (false once deregistered).
    pub active: bool,
}

/// Incoming RDMA operation request checked against a target [`RdmaMr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaRequest {
    /// Protection domain identifier of the requesting Queue Pair (`QP`).
    pub qp_pd: u32,
    /// Remote key presented on the wire.
    pub rkey: u32,
    /// Expected MR registration generation.
    pub generation: u64,
    /// Requested virtual/IOVA start address.
    pub addr: u64,
    /// Requested transfer length in bytes (must be `> 0`).
    pub len: u64,
    /// Requested permission bitmask.
    pub perm_mask: u8,
}

/// Pure scalar RDMA MR/rkey safety kernel mirrored in Verus and Kani.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn is_rdma_access_valid(
    mr_active: bool,
    mr_pd: u32,
    qp_pd: u32,
    mr_gen: u64,
    req_gen: u64,
    mr_rkey: u32,
    req_rkey: u32,
    mr_base: u64,
    mr_len: u64,
    req_addr: u64,
    req_len: u64,
    mr_perm: u8,
    req_perm: u8,
) -> bool {
    if !mr_active
        || mr_pd != qp_pd
        || mr_gen != req_gen
        || mr_rkey != req_rkey
        || req_len == 0
        || req_perm == 0
        || (req_perm & mr_perm) != req_perm
    {
        return false;
    }
    let Some(mr_end) = mr_base.checked_add(mr_len) else {
        return false;
    };
    let Some(req_end) = req_addr.checked_add(req_len) else {
        return false;
    };
    req_addr >= mr_base && req_end <= mr_end
}

/// Validates an [`RdmaRequest`] against an [`RdmaMr`], failing closed on any violation.
pub const fn validate_rdma_access(mr: &RdmaMr, req: &RdmaRequest) -> Result<(), AuditError> {
    if is_rdma_access_valid(
        mr.active,
        mr.pd_id,
        req.qp_pd,
        mr.generation,
        req.generation,
        mr.rkey,
        req.rkey,
        mr.base_addr,
        mr.len,
        req.addr,
        req.len,
        mr.perm_mask,
        req.perm_mask,
    ) {
        Ok(())
    } else {
        Err(AuditError::RdmaAccessDenied)
    }
}

/// Point-in-time snapshot of [`AtomicAuditLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSnapshot {
    /// Total audit checks recorded.
    pub checks_total: u64,
    /// Checks allowed.
    pub allowed_total: u64,
    /// Checks denied.
    pub denied_total: u64,
}

/// Lock-free concurrent security audit ledger.
///
/// Writers bump `allowed_total` or `denied_total` with `Release`, then bump
/// `checks_total` with `AcqRel` so an `Acquire` load observing `checks_total == k`
/// transitively observes all `k` preceding outcome increments.
pub struct AtomicAuditLedger {
    checks_total: AtomicU64,
    allowed_total: AtomicU64,
    denied_total: AtomicU64,
}

impl AtomicAuditLedger {
    /// Creates a zero-initialized audit ledger.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            checks_total: AtomicU64::new(0),
            allowed_total: AtomicU64::new(0),
            denied_total: AtomicU64::new(0),
        }
    }

    /// Creates a zero-initialized audit ledger under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            checks_total: AtomicU64::new(0),
            allowed_total: AtomicU64::new(0),
            denied_total: AtomicU64::new(0),
        }
    }

    /// Records the outcome of a single security audit check.
    pub fn record(&self, allowed: bool) {
        if allowed {
            self.allowed_total.fetch_add(1, Ordering::Release);
        } else {
            self.denied_total.fetch_add(1, Ordering::Release);
        }
        self.checks_total.fetch_add(1, Ordering::AcqRel);
    }

    /// Reads total, allowed, and denied counters.
    #[must_use]
    pub fn snapshot(&self) -> AuditSnapshot {
        let checks_total = self.checks_total.load(Ordering::Acquire);
        let allowed_total = self.allowed_total.load(Ordering::Acquire);
        let denied_total = self.denied_total.load(Ordering::Acquire);
        AuditSnapshot {
            checks_total,
            allowed_total,
            denied_total,
        }
    }
}

impl Default for AtomicAuditLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample_mr() -> RdmaMr {
        RdmaMr {
            pd_id: 7,
            rkey: 0x1234_5678,
            base_addr: 0x10_0000,
            len: 4096,
            perm_mask: RDMA_PERM_READ | RDMA_PERM_REMOTE_READ,
            generation: 3,
            active: true,
        }
    }

    #[test]
    fn allows_in_bounds_matching_rdma_read() {
        let mr = sample_mr();
        let req = RdmaRequest {
            qp_pd: 7,
            rkey: 0x1234_5678,
            generation: 3,
            addr: 0x10_0100,
            len: 256,
            perm_mask: RDMA_PERM_REMOTE_READ,
        };
        assert_eq!(validate_rdma_access(&mr, &req), Ok(()));
    }

    #[test]
    fn blocks_uaf_pd_mismatch_rkey_perm_escalation_and_oob() {
        let mut inactive = sample_mr();
        inactive.active = false;
        let ok_req = RdmaRequest {
            qp_pd: 7,
            rkey: 0x1234_5678,
            generation: 3,
            addr: 0x10_0000,
            len: 64,
            perm_mask: RDMA_PERM_REMOTE_READ,
        };
        assert_eq!(
            validate_rdma_access(&inactive, &ok_req),
            Err(AuditError::RdmaAccessDenied)
        );

        let mr = sample_mr();
        for bad in [
            RdmaRequest { qp_pd: 8, ..ok_req },
            RdmaRequest {
                rkey: 0x99,
                ..ok_req
            },
            RdmaRequest {
                generation: 2,
                ..ok_req
            },
            RdmaRequest {
                perm_mask: RDMA_PERM_REMOTE_WRITE,
                ..ok_req
            },
            RdmaRequest {
                addr: 0x10_0fff,
                len: 2,
                ..ok_req
            },
            RdmaRequest {
                addr: u64::MAX - 4,
                len: 16,
                ..ok_req
            },
            RdmaRequest { len: 0, ..ok_req },
        ] {
            assert_eq!(
                validate_rdma_access(&mr, &bad),
                Err(AuditError::RdmaAccessDenied)
            );
        }
    }

    #[test]
    fn ledger_counts_outcomes() {
        let ledger = AtomicAuditLedger::new();
        ledger.record(true);
        ledger.record(false);
        assert_eq!(
            ledger.snapshot(),
            AuditSnapshot {
                checks_total: 2,
                allowed_total: 1,
                denied_total: 1,
            }
        );
    }
}
