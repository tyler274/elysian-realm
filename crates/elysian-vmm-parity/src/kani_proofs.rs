//! Assume-free Kani harnesses for `elysian-vmm-parity` (`M46.6`, `DAB-1948`).

use crate::gfx::{MAX_GFX_RESOURCE_BYTES, checked_resource_bytes, is_capset_allowed};
use crate::latch::VmmParitySnapshot;
use crate::pflash::{FlashLockMode, pflash_write_permitted};
use crate::xhci::{advance_trb_index, dma_range_valid};

#[kani::proof]
fn kani_gfx_capset_and_resource_bounds() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let bpp: u32 = kani::any();
    if let Some(total) = checked_resource_bytes(w, h, bpp) {
        assert!(total > 0);
        assert!(total <= MAX_GFX_RESOURCE_BYTES);
    }
    assert!(!is_capset_allowed(99));
    assert!(is_capset_allowed(1));
}

#[kani::proof]
fn kani_xhci_ring_wrap_and_dma_overflow_free() {
    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    let mem: u64 = kani::any();
    if dma_range_valid(addr, len, mem) {
        assert!(addr > 0);
        assert!(len > 0);
        assert!(addr.checked_add(len).unwrap() <= mem);
    }
    let idx: usize = kani::any();
    let cycle: bool = kani::any();
    let (next_idx, next_cycle) = advance_trb_index(idx, 256, cycle);
    assert!(next_idx < 256);
    if idx >= 255 {
        assert_eq!(next_idx, 0);
        assert_eq!(next_cycle, !cycle);
    }
}

#[kani::proof]
fn kani_pflash_lockdown_and_smm_gate() {
    let in_smm: bool = kani::any();
    let ro: bool = kani::any();
    assert!(!pflash_write_permitted(
        FlashLockMode::LockedDown,
        in_smm,
        ro
    ));
    if !in_smm {
        assert!(!pflash_write_permitted(FlashLockMode::SmmOnly, in_smm, ro));
    }
    if ro {
        assert!(!pflash_write_permitted(FlashLockMode::Unlocked, in_smm, ro));
    }
}

#[kani::proof]
fn kani_parity_latch_round_trip() {
    let gfx: bool = kani::any();
    let xhci: bool = kani::any();
    let pf: bool = kani::any();
    let af: bool = kani::any();
    let epoch: u32 = kani::any();
    let snap = VmmParitySnapshot {
        gfx_detached: gfx,
        xhci_detached: xhci,
        pflash_locked: pf,
        audit_failed: af,
        epoch,
    };
    let decoded = VmmParitySnapshot::from_word(snap.to_word());
    assert_eq!(decoded, snap);
}
