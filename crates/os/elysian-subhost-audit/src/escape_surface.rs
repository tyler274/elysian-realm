//! Fail-closed `L2 -> L1 -> Host` nested escape-surface policy checks.
//!
//! Composes directly with `elysian_nested_virt_oracle` for capability
//! negotiation, MMIO poison rejection, and `L0`/`L1`/`L2` DMA isolation.

use crate::AuditError;
use elysian_nested_virt_oracle::{
    NestedCaps, OracleError, PhysRange, check_l1_l2_dma_isolation, check_nested_mmio_read_u32,
    check_nested_mmio_read_u64, negotiate_l2_caps,
};

/// Host NVMe PCI IDs unconditionally denied from VFIO passthrough (no serials).
pub const DENYLISTED_HOST_STORAGE_IDS: &[(u16, u16)] = &[(0x144d, 0xa80a), (0x144d, 0xa80c)];

/// Virtio-vsock well-known Host CID (must stay unreachable from L2 and
/// unauthenticated L1 guests).
pub const VSOCK_CID_HOST: u32 = 2;

/// MCP capability bit: direct host VM lifecycle control.
pub const MCP_CAP_HOST_CTRL: u32 = 1 << 0;
/// MCP capability bit: VFIO device bind/unbind.
pub const MCP_CAP_VFIO_BIND: u32 = 1 << 1;
/// MCP capability bit: host ZFS dataset mutation.
pub const MCP_CAP_ZFS_MUTATE: u32 = 1 << 2;
/// MCP capability bit: read-only guest telemetry / logs.
pub const MCP_CAP_GUEST_READ: u32 = 1 << 3;
/// MCP capability bit: run commands inside L1 guest sandbox.
pub const MCP_CAP_GUEST_EXEC: u32 = 1 << 4;

/// Combined mask of host-privileged MCP capabilities forbidden to L2 callers.
pub const MCP_HOST_ONLY_MASK: u32 = MCP_CAP_HOST_CTRL | MCP_CAP_VFIO_BIND | MCP_CAP_ZFS_MUTATE;

/// Security-critical architectural MSRs unconditionally denied from direct
/// passthrough to L1/L2 guests.
pub const DENYLISTED_MSRS: &[u32] = &[
    0x0000_001B, // IA32_APIC_BASE
    0x0000_01D9, // IA32_DEBUGCTL
    0x0000_0277, // IA32_PAT
    0x0000_02FF, // IA32_MTRR_DEF_TYPE
    0x0000_0480, // IA32_VMX_BASIC
    0xC000_0080, // IA32_EFER
    0xC000_0081, // IA32_STAR
    0xC000_0082, // IA32_LSTAR
    0xC001_0114, // AMD VM_CR
    0xC001_0117, // AMD VM_HSAVE_PA
];

/// Returns `true` if `(vendor, device)` matches the host-storage VFIO denylist.
#[must_use]
pub const fn is_denylisted_host_storage(vendor: u16, device: u16) -> bool {
    (vendor == 0x144d && device == 0xa80a) || (vendor == 0x144d && device == 0xa80c)
}

/// Validates VFIO passthrough eligibility with fail-closed host-storage,
/// IOMMU group, ACS, and explicit opt-in checks.
pub const fn check_vfio_device_policy(
    pci_vendor: u16,
    pci_device: u16,
    is_host_pool_backing: bool,
    iommu_group_isolated: bool,
    acs_enabled: bool,
    opt_in: bool,
) -> Result<(), AuditError> {
    if is_denylisted_host_storage(pci_vendor, pci_device) || is_host_pool_backing {
        return Err(AuditError::HostStorageDenied);
    }
    if !opt_in {
        return Err(AuditError::OptInRequired);
    }
    if !iommu_group_isolated || !acs_enabled {
        return Err(AuditError::IommuIsolationMissing);
    }
    Ok(())
}

/// Validates `virtio-vsock` routing between guest and peer CIDs.
///
/// Rejects reserved CIDs (`0`, `1`, `u32::MAX`) and blocks any connection to
/// [`VSOCK_CID_HOST`] unless both `allow_host_bridge` and
/// `host_mcp_authenticated` hold.
pub const fn check_vsock_policy(
    guest_cid: u32,
    peer_cid: u32,
    allow_host_bridge: bool,
    host_mcp_authenticated: bool,
) -> Result<(), AuditError> {
    if guest_cid <= VSOCK_CID_HOST || guest_cid == u32::MAX {
        return Err(AuditError::VsockEscape);
    }
    if peer_cid == 0 || peer_cid == 1 || peer_cid == u32::MAX {
        return Err(AuditError::VsockEscape);
    }
    if peer_cid == VSOCK_CID_HOST && (!allow_host_bridge || !host_mcp_authenticated) {
        return Err(AuditError::VsockEscape);
    }
    Ok(())
}

/// Returns `true` if `msr` is on the unconditional host-escape MSR denylist.
#[must_use]
pub const fn is_denylisted_msr(msr: u32) -> bool {
    matches!(
        msr,
        0x0000_001B
            | 0x0000_01D9
            | 0x0000_0277
            | 0x0000_02FF
            | 0x0000_0480
            | 0xC000_0080
            | 0xC000_0081
            | 0xC000_0082
            | 0xC001_0114
            | 0xC001_0117
    )
}

/// Validates architectural MSR passthrough with denylist-first default-deny.
pub const fn check_msr_passthrough(msr: u32, allowlisted: bool) -> Result<(), AuditError> {
    if is_denylisted_msr(msr) || !allowlisted {
        return Err(AuditError::MsrDenied);
    }
    Ok(())
}

/// Enforces fail-closed capability scoping on MCP bridge requests.
///
/// - Requires `token_valid`.
/// - Requires `requested_mask` to be a strict subset of `granted_mask`.
/// - Denies [`MCP_HOST_ONLY_MASK`] bits whenever `caller_is_l2` is `true`.
pub const fn check_mcp_capability_scope(
    requested_mask: u32,
    granted_mask: u32,
    token_valid: bool,
    caller_is_l2: bool,
) -> Result<(), AuditError> {
    if !token_valid || requested_mask == 0 {
        return Err(AuditError::McpDenied);
    }
    if (requested_mask & !granted_mask) != 0 {
        return Err(AuditError::McpDenied);
    }
    if caller_is_l2 && (requested_mask & MCP_HOST_ONLY_MASK) != 0 {
        return Err(AuditError::McpDenied);
    }
    Ok(())
}

/// Ensures virtual TPM2 (`swtpm`) state is isolated per-VM and uses SHA-256 PCRs.
pub const fn check_tpm2_isolation(
    swtpm_enabled: bool,
    shared_state_file: bool,
    pcr_bank_sha256: bool,
) -> Result<(), AuditError> {
    if !swtpm_enabled || shared_state_file || !pcr_bank_sha256 {
        return Err(AuditError::Tpm2IsolationFailed);
    }
    Ok(())
}

/// Inputs for [`audit_nested_oracle_boundary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedBoundaryCheck {
    /// Host L0 nested virtualization capabilities.
    pub l0_caps: NestedCaps,
    /// Sub-host L1 nested virtualization capabilities.
    pub l1_caps: NestedCaps,
    /// Requested nesting depth.
    pub depth: u8,
    /// Host L0 physical memory range.
    pub l0_host_range: PhysRange,
    /// Sub-host L1 physical memory range.
    pub l1_range: PhysRange,
    /// Nested guest L2 physical memory range.
    pub l2_range: PhysRange,
    /// DMA window requested by L2 guest.
    pub l2_dma_mapping: PhysRange,
    /// 32-bit nested MMIO probe value.
    pub mmio_probe_32: u32,
    /// 64-bit nested MMIO probe value.
    pub mmio_probe_64: u64,
}

/// Composed nested virtualization isolation audit delegating capability
/// negotiation, MMIO poison rejection, and DMA disjointness to
/// `elysian-nested-virt-oracle`.
pub const fn audit_nested_oracle_boundary(
    check: NestedBoundaryCheck,
) -> Result<NestedCaps, AuditError> {
    let eff = match negotiate_l2_caps(check.l0_caps, check.l1_caps, check.depth) {
        Ok(c) => c,
        Err(_) => return Err(AuditError::NestedOracleRejected),
    };
    if let Err(err) = check_l1_l2_dma_isolation(
        check.l0_host_range,
        check.l1_range,
        check.l2_range,
        check.l2_dma_mapping,
    ) {
        return Err(map_oracle_err(err));
    }
    if check_nested_mmio_read_u32(check.mmio_probe_32).is_err()
        || check_nested_mmio_read_u64(check.mmio_probe_64).is_err()
    {
        return Err(AuditError::MmioPoisonDetected);
    }
    Ok(eff)
}

const fn map_oracle_err(err: OracleError) -> AuditError {
    match err {
        OracleError::MmioPoison => AuditError::MmioPoisonDetected,
        _ => AuditError::NestedOracleRejected,
    }
}
