//! Zero-`kani::assume` CBMC harnesses for `elysian-subhost-audit`.

use crate::escape_surface::{
    MCP_HOST_ONLY_MASK, NestedBoundaryCheck, VSOCK_CID_HOST, audit_nested_oracle_boundary,
    check_mcp_capability_scope, check_msr_passthrough, check_tpm2_isolation,
    check_vfio_device_policy, check_vsock_policy, is_denylisted_host_storage, is_denylisted_msr,
};
use elysian_nested_virt_oracle::{
    HypervisorBackend, MMIO_POISON_32, MMIO_POISON_64, NestedCaps, PhysRange,
};

#[kani::proof]
fn kani_vfio_policy_always_blocks_host_storage_and_unisolated() {
    let vendor: u16 = kani::any();
    let device: u16 = kani::any();
    let backing: bool = kani::any();
    let isolated: bool = kani::any();
    let acs: bool = kani::any();
    let opt_in: bool = kani::any();
    if check_vfio_device_policy(vendor, device, backing, isolated, acs, opt_in).is_ok() {
        assert!(!is_denylisted_host_storage(vendor, device));
        assert!(!backing);
        assert!(opt_in);
        assert!(isolated && acs);
    }
}

#[kani::proof]
fn kani_vsock_policy_blocks_reserved_and_unauth_host_cid() {
    let guest_cid: u32 = kani::any();
    let peer_cid: u32 = kani::any();
    let allow_host: bool = kani::any();
    let auth: bool = kani::any();
    if check_vsock_policy(guest_cid, peer_cid, allow_host, auth).is_ok() {
        assert!(guest_cid > VSOCK_CID_HOST && guest_cid != u32::MAX);
        assert!(peer_cid >= VSOCK_CID_HOST && peer_cid != u32::MAX);
        if peer_cid == VSOCK_CID_HOST {
            assert!(allow_host && auth);
        }
    }
}

#[kani::proof]
fn kani_msr_passthrough_denylist_first() {
    let msr: u32 = kani::any();
    let allowlisted: bool = kani::any();
    if check_msr_passthrough(msr, allowlisted).is_ok() {
        assert!(!is_denylisted_msr(msr));
        assert!(allowlisted);
    }
}

#[kani::proof]
fn kani_mcp_scope_subset_and_l2_host_denial() {
    let req: u32 = kani::any();
    let granted: u32 = kani::any();
    let token_valid: bool = kani::any();
    let is_l2: bool = kani::any();
    if check_mcp_capability_scope(req, granted, token_valid, is_l2).is_ok() {
        assert!(token_valid);
        assert!(req != 0);
        assert!((req & !granted) == 0);
        if is_l2 {
            assert!((req & MCP_HOST_ONLY_MASK) == 0);
        }
    }
}

#[kani::proof]
fn kani_tpm2_and_nested_oracle_boundary_fail_closed() {
    let en: bool = kani::any();
    let shared: bool = kani::any();
    let sha256: bool = kani::any();
    if check_tpm2_isolation(en, shared, sha256).is_ok() {
        assert!(en && !shared && sha256);
    }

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
    let m32: u32 = kani::any();
    let m64: u64 = kani::any();
    if let (Ok(l0), Ok(l1), Ok(l2), Ok(dma)) = (
        PhysRange::from_start_len(kani::any(), kani::any()),
        PhysRange::from_start_len(kani::any(), kani::any()),
        PhysRange::from_start_len(kani::any(), kani::any()),
        PhysRange::from_start_len(kani::any(), kani::any()),
    ) {
        if audit_nested_oracle_boundary(NestedBoundaryCheck {
            l0_caps: caps,
            l1_caps: caps,
            depth: 2,
            l0_host_range: l0,
            l1_range: l1,
            l2_range: l2,
            l2_dma_mapping: dma,
            mmio_probe_32: m32,
            mmio_probe_64: m64,
        })
        .is_ok()
        {
            assert!(m32 != MMIO_POISON_32);
            assert!(m64 != MMIO_POISON_64);
            assert!(!dma.overlaps(l0));
            assert!(!dma.overlaps(l1));
            assert!(dma.contained_in(l2));
        }
    }
}
