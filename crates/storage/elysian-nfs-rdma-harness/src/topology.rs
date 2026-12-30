//! `Host <-> L1 <-> L2` hop validation and lock-free revoke-before-free
//! [`AtomicTransportFence`] (`DAB-1490`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_nested_virt_oracle::{MAX_NESTED_DEPTH, NestedCaps, OracleError, negotiate_l2_caps};

use crate::rdma_transport::RdmaBackendKind;

/// Absorbing revoke bit packed in the MSB of [`AtomicTransportFence`].
pub const REVOKE_BIT: u64 = 1 << 63;
/// Maximum concurrent in-flight NFSv4.2/RDMA RPCs permitted on one fence.
pub const MAX_ACTIVE_RPCS: u64 = 64;

const ACTIVE_MASK: u64 = !REVOKE_BIT;

/// Layer participating in an NFSv4.2 / `NFSoRDMA` storage hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopLayer {
    /// L0 physical host (Cyrene).
    HostL0,
    /// L1 Elysian nested sub-host VM.
    GuestL1,
    /// L2 nested guest VM running inside L1.
    NestedL2,
}

/// Fail-closed error returned across export, `rpcrdma`, MR, and topology checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// Export path is empty, oversized, or contains invalid/control bytes.
    InvalidExportPath,
    /// Export path escapes `/agents/elysian/` or contains `..` traversal.
    ForbiddenExport,
    /// `.zfs` snapshot exports must be read-only.
    ReadOnlySnapshotRequired,
    /// NFSv4 minor version does not equal `2` (`NFSv4.2`).
    UnsupportedNfsVersion,
    /// Export port is privileged (`< 1024`).
    InvalidPort,
    /// Export omitted mandatory `root_squash` / `all_squash`.
    RootSquashRequired,
    /// Export CIDR is empty, malformed, or a wildcard (`/0`).
    ForbiddenCidr,
    /// Presented NFSv4.2 `stateid.other` did not match the server token.
    ForgedStateId,
    /// Presented NFSv4.2 `stateid.seqid` was `0`, `u32::MAX`, or replayed.
    StaleStateId,
    /// `rpcrdma` header version did not equal `1`.
    UnsupportedRdmaVersion,
    /// `rpcrdma` credit count was `0` or exceeded `MAX_RPCRDMA_CREDITS`.
    InvalidRdmaCredits,
    /// `rpcrdma` read or write chunk count exceeded `MAX_RPCRDMA_CHUNKS`.
    TooManyRdmaChunks,
    /// `rpcrdma` message size was `0` or exceeded `MAX_RPCRDMA_MSG_BYTES`.
    RdmaMessageTooLarge,
    /// Attempted remote access against a revoked/deregistered MR.
    MrRevoked,
    /// Caller protection domain does not own the target MR.
    CrossDomainAccess,
    /// Presented `rkey` was `0`, `u32::MAX`, or mismatched the MR.
    InvalidRkey,
    /// IOVA range was empty, poisoned, oversized, overflowing, or out of bounds.
    IovaOutOfBounds,
    /// Source and destination hop layers were identical.
    SelfHopRejected,
    /// Physical RNIC backend requires bare-metal hardware (`DAB-638`).
    HardwareBlocked,
    /// Transport fence is revoked (no new RPCs admitted).
    FenceRevoked,
    /// Active RPC count reached `MAX_ACTIVE_RPCS`.
    RpcLimitExceeded,
    /// Nested virtualization oracle rejected the caps or MMIO sample.
    OracleRejected(OracleError),
}

/// Validates a storage hop between `src` and `dst`, composing with
/// [`elysian_nested_virt_oracle::negotiate_l2_caps`] whenever `NestedL2` is
/// involved. Rejects physical `HardwareRnic` in virtual-lab mode.
pub fn validate_hop_path(
    src: HopLayer,
    dst: HopLayer,
    backend: RdmaBackendKind,
    l0_caps: NestedCaps,
    l1_caps: NestedCaps,
) -> Result<Option<NestedCaps>, TransportError> {
    if src == dst {
        return Err(TransportError::SelfHopRejected);
    }
    if matches!(backend, RdmaBackendKind::HardwareRnic) {
        return Err(TransportError::HardwareBlocked);
    }
    if matches!(src, HopLayer::NestedL2) || matches!(dst, HopLayer::NestedL2) {
        let negotiated = negotiate_l2_caps(l0_caps, l1_caps, MAX_NESTED_DEPTH)
            .map_err(TransportError::OracleRejected)?;
        return Ok(Some(negotiated));
    }
    Ok(None)
}

/// Lock-free absorbing revoke-before-free fence guarding in-flight NFSv4.2/RDMA
/// RPCs against premature memory-region reclamation.
pub struct AtomicTransportFence {
    state: AtomicU64,
}

impl AtomicTransportFence {
    /// Creates an active fence with zero in-flight RPCs.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Returns `true` once [`Self::revoke`] has permanently set [`REVOKE_BIT`].
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        (self.state.load(Ordering::Acquire) & REVOKE_BIT) != 0
    }

    /// Returns the number of currently active in-flight RPCs.
    #[must_use]
    pub fn active_rpcs(&self) -> u64 {
        self.state.load(Ordering::Acquire) & ACTIVE_MASK
    }

    /// Permanently revokes the fence so no new RPCs may enter.
    pub fn revoke(&self) {
        self.state.fetch_or(REVOKE_BIT, Ordering::AcqRel);
    }

    /// Returns `true` iff the fence is revoked AND zero in-flight RPCs remain,
    /// making backing MR reclamation safe.
    #[must_use]
    pub fn can_reclaim(&self) -> bool {
        let raw = self.state.load(Ordering::Acquire);
        (raw & REVOKE_BIT) != 0 && (raw & ACTIVE_MASK) == 0
    }

    /// Attempts to enter an in-flight RPC slot. Fails closed when revoked or
    /// when `MAX_ACTIVE_RPCS` slots are occupied.
    pub fn try_enter_rpc(&self) -> Result<(), TransportError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & REVOKE_BIT) != 0 {
                return Err(TransportError::FenceRevoked);
            }
            let active = cur & ACTIVE_MASK;
            if active >= MAX_ACTIVE_RPCS {
                return Err(TransportError::RpcLimitExceeded);
            }
            match self.state.compare_exchange_weak(
                cur,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Releases an in-flight RPC slot while preserving [`REVOKE_BIT`].
    pub fn exit_rpc(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let active = cur & ACTIVE_MASK;
            if active == 0 {
                return;
            }
            let next = (cur & REVOKE_BIT) | (active - 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }
}

impl Default for AtomicTransportFence {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_nested_virt_oracle::HypervisorBackend;

    fn svm_caps(max_depth: u8) -> NestedCaps {
        NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: true,
            virtual_irq_accel: true,
            tso_mode: false,
            cet_shadow_stack_virt: true,
            confidential_vm: false,
            max_depth,
        }
    }

    #[test]
    fn hop_validation_and_fence_lifecycle() {
        assert_eq!(
            validate_hop_path(
                HopLayer::HostL0,
                HopLayer::HostL0,
                RdmaBackendKind::SoftRoceRxe,
                svm_caps(2),
                svm_caps(2),
            ),
            Err(TransportError::SelfHopRejected)
        );
        assert_eq!(
            validate_hop_path(
                HopLayer::HostL0,
                HopLayer::GuestL1,
                RdmaBackendKind::HardwareRnic,
                svm_caps(2),
                svm_caps(2),
            ),
            Err(TransportError::HardwareBlocked)
        );
        assert!(matches!(
            validate_hop_path(
                HopLayer::GuestL1,
                HopLayer::NestedL2,
                RdmaBackendKind::VirtualRdmaBridge,
                svm_caps(2),
                svm_caps(2),
            ),
            Ok(Some(c)) if c.max_depth == 2
        ));

        let fence = AtomicTransportFence::new();
        assert!(!fence.can_reclaim());
        assert_eq!(fence.try_enter_rpc(), Ok(()));
        fence.revoke();
        assert!(fence.is_revoked());
        assert!(!fence.can_reclaim());
        assert_eq!(fence.try_enter_rpc(), Err(TransportError::FenceRevoked));
        fence.exit_rpc();
        assert!(fence.can_reclaim());
    }
}
