//! Zero-`kani::assume` CBMC proofs for `elysian-nested-virt-oracle` (`DAB-608`).

use crate::guest_os::{GuestOsKind, GuestProfile, validate_guest_profile};
use crate::hw_isolation::{
    MMIO_POISON_32, MMIO_POISON_64, PhysRange, check_l1_l2_dma_isolation,
    check_nested_mmio_read_u32, check_nested_mmio_read_u64,
};
use crate::matrix::{
    HypervisorBackend, MAX_NESTED_DEPTH, NestedCaps, OracleError, negotiate_l2_caps,
};

fn sym_backend(raw: u8) -> HypervisorBackend {
    match raw % 3 {
        0 => HypervisorBackend::AmdSvm,
        1 => HypervisorBackend::IntelVmx,
        _ => HypervisorBackend::Arm64Nv2,
    }
}

fn sym_caps() -> NestedCaps {
    NestedCaps {
        backend: sym_backend(kani::any()),
        nested_paging: kani::any(),
        iommu_passthrough: kani::any(),
        virtual_irq_accel: kani::any(),
        tso_mode: kani::any(),
        cet_shadow_stack_virt: kani::any(),
        confidential_vm: kani::any(),
        max_depth: kani::any(),
    }
}

#[kani::proof]
fn kani_negotiate_l2_caps_is_strict_subset() {
    let l0 = sym_caps();
    let l1 = sym_caps();
    let depth: u8 = kani::any();
    if let Ok(eff) = negotiate_l2_caps(l0, l1, depth) {
        assert!(eff.is_subset_of(l0));
        assert!(eff.is_subset_of(l1));
        assert!(eff.nested_paging);
        assert!(depth >= 1 && depth <= eff.max_depth && eff.max_depth <= MAX_NESTED_DEPTH);
    }
}

#[kani::proof]
fn kani_vbs_guest_profile_requires_secure_boot_and_tpm2() {
    let caps = sym_caps();
    let p = GuestProfile {
        os: GuestOsKind::WindowsVbs,
        backend: caps.backend,
        vcpus: kani::any(),
        ram_mib: kani::any(),
        require_nested_paging: kani::any(),
        require_confidential_vm: kani::any(),
        require_cet_shadow_stack: kani::any(),
        secure_boot_enforcing: kani::any(),
        tpm2_attached: kani::any(),
        target_depth: kani::any(),
    };
    if validate_guest_profile(p, caps, 64, 65536).is_ok() {
        assert!(p.vcpus >= 1 && p.vcpus <= 64);
        assert!(p.ram_mib >= 1 && p.ram_mib <= 65536);
        assert!(caps.nested_paging);
        assert!(p.secure_boot_enforcing && p.tpm2_attached);
        assert!(caps.confidential_vm || caps.cet_shadow_stack_virt);
    }
}

#[kani::proof]
fn kani_nested_mmio_poison_rejected_and_dma_isolated() {
    assert_eq!(
        check_nested_mmio_read_u32(MMIO_POISON_32),
        Err(OracleError::MmioPoison)
    );
    assert_eq!(
        check_nested_mmio_read_u64(MMIO_POISON_64),
        Err(OracleError::MmioPoison)
    );

    if let (Ok(l0), Ok(l1), Ok(l2), Ok(dma)) = (
        PhysRange::from_start_len(kani::any(), kani::any()),
        PhysRange::from_start_len(kani::any(), kani::any()),
        PhysRange::from_start_len(kani::any(), kani::any()),
        PhysRange::from_start_len(kani::any(), kani::any()),
    ) {
        if check_l1_l2_dma_isolation(l0, l1, l2, dma).is_ok() {
            assert!(!dma.overlaps(l0));
            assert!(!dma.overlaps(l1));
            assert!(dma.contained_in(l2));
        }
    }
}
