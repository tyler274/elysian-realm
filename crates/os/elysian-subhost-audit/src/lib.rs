//! Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` `L2 -> L1 -> Host`
//! nested sub-host escape-surface auditor (`DAB-1479`, `M28.5`, `DAB-1213`).
//!
//! Composes directly with [`elysian_nested_virt_oracle`] for capability
//! negotiation, MMIO poison checks, and `L0`/`L1`/`L2` DMA isolation.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit_latch;
pub mod burndown;
pub mod escape_surface;
pub mod path_policy;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use audit_latch::{AtomicAuditLatch, AuditSnapshot};
pub use burndown::{BlockerClass, BlockerDisposition, classify_dab638_blocker};
pub use escape_surface::{
    DENYLISTED_HOST_STORAGE_IDS, DENYLISTED_MSRS, MCP_CAP_GUEST_EXEC, MCP_CAP_GUEST_READ,
    MCP_CAP_HOST_CTRL, MCP_CAP_VFIO_BIND, MCP_CAP_ZFS_MUTATE, MCP_HOST_ONLY_MASK,
    NestedBoundaryCheck, VSOCK_CID_HOST, audit_nested_oracle_boundary, check_mcp_capability_scope,
    check_msr_passthrough, check_tpm2_isolation, check_vfio_device_policy, check_vsock_policy,
    is_denylisted_host_storage, is_denylisted_msr,
};
pub use path_policy::{
    ALLOWED_QMP_SOCKET_PREFIX, ALLOWED_VM_DISK_PREFIX, FORBIDDEN_HOST_PREFIXES, MAX_PATH_BYTES,
    has_traversal_or_control, hits_forbidden_host_prefix, validate_qmp_socket_path,
    validate_vm_disk_path,
};

/// Fail-closed error variants emitted by `elysian-subhost-audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// Disk or QMP path escaped its canonical directory or hit a protected path.
    PathEscape,
    /// QMP socket permissions exposed group/other access or lacked owner RW.
    InsecureSocketMode,
    /// VFIO target matched the host-storage denylist or backed a host pool.
    HostStorageDenied,
    /// VFIO passthrough lacked explicit user opt-in.
    OptInRequired,
    /// VFIO target lacked IOMMU group isolation or PCIe ACS enforcement.
    IommuIsolationMissing,
    /// `virtio-vsock` CID violated reserved or host-bridge isolation rules.
    VsockEscape,
    /// Architectural MSR was denylisted or not explicitly allowlisted.
    MsrDenied,
    /// MCP request lacked a valid token, exceeded granted scope, or escaped L2.
    McpDenied,
    /// Virtual TPM2 state was missing, shared across VMs, or lacked SHA-256.
    Tpm2IsolationFailed,
    /// Delegated `elysian-nested-virt-oracle` rejected caps or DMA ranges.
    NestedOracleRejected,
    /// Nested MMIO probe returned all-ones hot-unplug / bus-fault poison.
    MmioPoisonDetected,
    /// Violation cannot be recorded after the audit was sealed clean.
    AlreadySealedClean,
    /// Clean seal rejected because at least one violation has already tripped.
    AuditTripped,
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_nested_virt_oracle::{
        HypervisorBackend, MMIO_POISON_32, MMIO_POISON_64, NestedCaps, PhysRange,
    };

    #[test]
    fn path_containment_rejects_traversal_and_protected_host_paths() {
        assert!(validate_vm_disk_path("/agents/elysian/vms/l1-cyrene/root.raw").is_ok());
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/../host/disk.raw"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms//bad.raw"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/tmp/w80/vm.qcow2"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/etc/nixos/configuration.nix"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/boot/efi/EFI/BOOT/BOOTX64.EFI"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/var/lib/sbctl/keys/PK/PK.key"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/dev/sdd"),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_vm_disk_path("/agents/elysian/vms/bad\0name.raw"),
            Err(AuditError::PathEscape)
        );

        assert!(validate_qmp_socket_path("/run/elysian-subhost/l1.sock", 0o600).is_ok());
        assert!(validate_qmp_socket_path("/run/elysian-subhost/l1.sock", 0o700).is_ok());
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/l1.sock", 0o660),
            Err(AuditError::InsecureSocketMode)
        );
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/l1.sock", 0o604),
            Err(AuditError::InsecureSocketMode)
        );
        assert_eq!(
            validate_qmp_socket_path("/tmp/l1.sock", 0o600),
            Err(AuditError::PathEscape)
        );
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/../other.sock", 0o600),
            Err(AuditError::PathEscape)
        );
    }

    #[test]
    fn vfio_vsock_msr_mcp_and_tpm2_fail_closed() {
        // Host storage NVMe PCI IDs unconditionally denied.
        assert_eq!(
            check_vfio_device_policy(0x144d, 0xa80a, false, true, true, true),
            Err(AuditError::HostStorageDenied)
        );
        assert_eq!(
            check_vfio_device_policy(0x144d, 0xa80c, false, true, true, true),
            Err(AuditError::HostStorageDenied)
        );
        assert_eq!(
            check_vfio_device_policy(0x10de, 0x2684, true, true, true, true),
            Err(AuditError::HostStorageDenied)
        );
        assert_eq!(
            check_vfio_device_policy(0x10de, 0x2684, false, true, true, false),
            Err(AuditError::OptInRequired)
        );
        assert_eq!(
            check_vfio_device_policy(0x10de, 0x2684, false, false, true, true),
            Err(AuditError::IommuIsolationMissing)
        );
        assert_eq!(
            check_vfio_device_policy(0x10de, 0x2684, false, true, false, true),
            Err(AuditError::IommuIsolationMissing)
        );
        assert!(check_vfio_device_policy(0x10de, 0x2684, false, true, true, true).is_ok());

        // Vsock isolation.
        assert_eq!(
            check_vsock_policy(3, VSOCK_CID_HOST, false, true),
            Err(AuditError::VsockEscape)
        );
        assert_eq!(
            check_vsock_policy(3, VSOCK_CID_HOST, true, false),
            Err(AuditError::VsockEscape)
        );
        assert_eq!(
            check_vsock_policy(0, 3, true, true),
            Err(AuditError::VsockEscape)
        );
        assert_eq!(
            check_vsock_policy(3, u32::MAX, true, true),
            Err(AuditError::VsockEscape)
        );
        assert!(check_vsock_policy(3, VSOCK_CID_HOST, true, true).is_ok());
        assert!(check_vsock_policy(4, 3, false, false).is_ok());

        // MSR denylist-first.
        for &msr in DENYLISTED_MSRS {
            assert_eq!(check_msr_passthrough(msr, true), Err(AuditError::MsrDenied));
        }
        assert_eq!(
            check_msr_passthrough(0x1234, false),
            Err(AuditError::MsrDenied)
        );
        assert!(check_msr_passthrough(0x1234, true).is_ok());

        // MCP capability scoping and L2 host-control denial.
        assert_eq!(
            check_mcp_capability_scope(MCP_CAP_GUEST_READ, MCP_CAP_GUEST_READ, false, false),
            Err(AuditError::McpDenied)
        );
        assert_eq!(
            check_mcp_capability_scope(MCP_CAP_GUEST_EXEC, MCP_CAP_GUEST_READ, true, false),
            Err(AuditError::McpDenied)
        );
        assert_eq!(
            check_mcp_capability_scope(MCP_CAP_HOST_CTRL, MCP_CAP_HOST_CTRL, true, true),
            Err(AuditError::McpDenied)
        );
        assert_eq!(
            check_mcp_capability_scope(MCP_CAP_ZFS_MUTATE, MCP_HOST_ONLY_MASK, true, true),
            Err(AuditError::McpDenied)
        );
        assert!(
            check_mcp_capability_scope(MCP_CAP_GUEST_EXEC, MCP_CAP_GUEST_EXEC, true, true).is_ok()
        );

        // TPM2 isolation.
        assert_eq!(
            check_tpm2_isolation(false, false, true),
            Err(AuditError::Tpm2IsolationFailed)
        );
        assert_eq!(
            check_tpm2_isolation(true, true, true),
            Err(AuditError::Tpm2IsolationFailed)
        );
        assert_eq!(
            check_tpm2_isolation(true, false, false),
            Err(AuditError::Tpm2IsolationFailed)
        );
        assert!(check_tpm2_isolation(true, false, true).is_ok());
    }

    #[test]
    fn nested_oracle_composition_and_burndown_classifier() {
        let caps = NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: false,
            virtual_irq_accel: true,
            tso_mode: false,
            cet_shadow_stack_virt: true,
            confidential_vm: false,
            max_depth: 2,
        };
        let l0 = PhysRange::from_start_len(0x0010_0000, 0x0010_0000).unwrap();
        let l1 = PhysRange::from_start_len(0x0100_0000, 0x0010_0000).unwrap();
        let l2 = PhysRange::from_start_len(0x0200_0000, 0x0010_0000).unwrap();
        let good_dma = PhysRange::from_start_len(0x0201_0000, 0x0000_2000).unwrap();
        let base = NestedBoundaryCheck {
            l0_caps: caps,
            l1_caps: caps,
            depth: 2,
            l0_host_range: l0,
            l1_range: l1,
            l2_range: l2,
            l2_dma_mapping: good_dma,
            mmio_probe_32: 0x42,
            mmio_probe_64: 0x84,
        };
        assert!(audit_nested_oracle_boundary(base).is_ok());
        assert_eq!(
            audit_nested_oracle_boundary(NestedBoundaryCheck {
                mmio_probe_32: MMIO_POISON_32,
                ..base
            }),
            Err(AuditError::MmioPoisonDetected)
        );
        assert_eq!(
            audit_nested_oracle_boundary(NestedBoundaryCheck {
                mmio_probe_64: MMIO_POISON_64,
                ..base
            }),
            Err(AuditError::MmioPoisonDetected)
        );
        assert_eq!(
            audit_nested_oracle_boundary(NestedBoundaryCheck {
                l2_dma_mapping: l1,
                ..base
            }),
            Err(AuditError::NestedOracleRejected)
        );

        assert_eq!(
            classify_dab638_blocker(BlockerClass::NvmeBlkdebugChaos),
            BlockerDisposition::NestedLabReproducible
        );
        assert_eq!(
            classify_dab638_blocker(BlockerClass::PcieSurprisePull),
            BlockerDisposition::NestedLabReproducible
        );
        assert_eq!(
            classify_dab638_blocker(BlockerClass::RealZen5PmuIbs),
            BlockerDisposition::BareMetalOnly
        );
        assert_eq!(
            classify_dab638_blocker(BlockerClass::PhysicalRtx4090BarP2p),
            BlockerDisposition::BareMetalOnly
        );
    }

    #[test]
    fn audit_latch_sequential_invariants() {
        let clean = AtomicAuditLatch::new();
        assert_eq!(clean.seal_clean(), Ok(()));
        assert_eq!(clean.seal_clean(), Ok(()));
        assert_eq!(
            clean.record_violation(),
            Err(AuditError::AlreadySealedClean)
        );
        assert_eq!(
            clean.snapshot(),
            AuditSnapshot {
                violations: 0,
                tripped: false,
                sealed_clean: true
            }
        );

        let tripped = AtomicAuditLatch::new();
        assert_eq!(tripped.record_violation(), Ok(1));
        assert_eq!(tripped.record_violation(), Ok(2));
        assert_eq!(tripped.seal_clean(), Err(AuditError::AuditTripped));
        assert_eq!(
            tripped.snapshot(),
            AuditSnapshot {
                violations: 2,
                tripped: true,
                sealed_clean: false
            }
        );
    }
}
