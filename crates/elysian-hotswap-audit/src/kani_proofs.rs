//! Zero-`kani::assume` CBMC verification harnesses for `elysian-hotswap-audit`.

use crate::latch::{
    LATCH_DMA_ACTIVE, LATCH_IOMMU_REVOKED, LATCH_POISONED, LATCH_QUIESCING, state_allows_dma_reuse,
};
use crate::policy::{
    audit_cpu_offline_gate, audit_dma_reuse_gate, audit_irq_storm, audit_mmio_poison_u32,
    audit_mmio_poison_u64, audit_uutils_fallback_path,
};
use elysian_fault_lab::{MMIO_POISON_32, MMIO_POISON_64};

#[kani::proof]
fn kani_dma_reuse_gate_requires_revoke() {
    let device_present: bool = kani::any();
    let dma_inflight: bool = kani::any();
    let iommu_unmapped: bool = kani::any();
    let iotlb_flushed: bool = kani::any();
    let res = audit_dma_reuse_gate(device_present, dma_inflight, iommu_unmapped, iotlb_flushed);
    if dma_inflight || (!device_present && (!iommu_unmapped || !iotlb_flushed)) {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn kani_mmio_poison_32_and_64_fail_closed() {
    let v32: u32 = kani::any();
    let v64: u64 = kani::any();
    assert_eq!(audit_mmio_poison_u32(v32).is_err(), v32 == MMIO_POISON_32);
    assert_eq!(audit_mmio_poison_u64(v64).is_err(), v64 == MMIO_POISON_64);
}

#[kani::proof]
fn kani_irq_storm_requires_mask() {
    let rate: u32 = kani::any();
    let max_irqs: u32 = kani::any();
    let masked: bool = kani::any();
    let res = audit_irq_storm(rate, max_irqs, masked);
    if masked {
        assert!(res.is_ok());
    }
    if rate > 10_000 && !masked {
        assert!(res.is_err());
    }
}

#[kani::proof]
fn kani_cpu_offline_protects_last_cpu_and_quiesce() {
    let online: u32 = kani::any();
    let ipi: bool = kani::any();
    let rcu: bool = kani::any();
    let drained: bool = kani::any();
    let res = audit_cpu_offline_gate(online, ipi, rcu, drained);
    if online <= 1 || ipi || rcu || !drained {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn kani_hotswap_latch_state_table_exact() {
    let bits: u8 = kani::any();
    let allow = state_allows_dma_reuse(bits);
    if (bits & LATCH_DMA_ACTIVE) != 0 {
        assert!(!allow);
    } else if (bits & (LATCH_QUIESCING | LATCH_POISONED)) != 0 {
        assert_eq!(allow, (bits & LATCH_IOMMU_REVOKED) != 0);
    } else {
        assert!(allow);
    }
}

#[kani::proof]
fn kani_uutils_fallback_denies_when_disabled_or_symlink() {
    let is_symlink: bool = kani::any();
    let allow_fallback: bool = kani::any();
    let res = audit_uutils_fallback_path("/nix/store/abc/bin/cp", is_symlink, allow_fallback);
    if !allow_fallback || is_symlink {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
}
