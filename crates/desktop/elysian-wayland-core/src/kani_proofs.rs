//! Unconstrained (zero `kani::assume`) Kani harnesses for `elysian-wayland-core`.

use crate::MAX_WL_MSG_BYTES;
use crate::registry::{ObjectRegistry, WlInterface};
use crate::wire::{FdBudget, WlFixed, WlHeader, align_up_4};
use crate::xkb::ModifierState;

#[kani::proof]
fn kani_align_up_4_aligned_and_monotonic() {
    let n: usize = kani::any();
    if let Some(aligned) = align_up_4(n) {
        assert!(aligned >= n);
        assert!((aligned & 3) == 0);
        assert!(aligned - n < 4);
    }
}

#[kani::proof]
fn kani_header_roundtrip_exact() {
    let object_id: u32 = kani::any();
    let opcode: u16 = kani::any();
    let size: u16 = kani::any();
    let hdr = WlHeader {
        object_id,
        opcode,
        size,
    };
    if let Ok(encoded) = hdr.encode() {
        let decoded = WlHeader::decode(&encoded);
        assert!(decoded.is_ok());
        if let Ok(decoded) = decoded {
            assert_eq!(decoded, hdr);
            assert!(usize::from(decoded.size) <= MAX_WL_MSG_BYTES);
            assert!(decoded.object_id != 0);
            assert!((decoded.size & 3) == 0);
        }
    }
}

#[kani::proof]
fn kani_fd_budget_never_exceeds_limit() {
    let max_per: usize = kani::any();
    let max_total: usize = kani::any();
    let req: usize = kani::any();
    let mut budget = FdBudget::new(max_per, max_total);
    if budget.reserve(req).is_ok() {
        assert!(req <= max_per);
        assert!(budget.in_flight() <= max_total);
        assert!(budget.release(req).is_ok());
        assert_eq!(budget.in_flight(), 0);
    }
}

#[kani::proof]
fn kani_wl_fixed_int_roundtrip() {
    let raw: i32 = kani::any();
    let fx = WlFixed::from_raw(raw);
    assert_eq!(fx.raw(), raw);
    let i = fx.to_int_trunc();
    assert!(i >= (i32::MIN >> 8));
    assert!(i <= (i32::MAX >> 8));
}

#[kani::proof]
fn kani_modifier_effective_bitmask_union() {
    let depressed: u32 = kani::any();
    let latched: u32 = kani::any();
    let locked: u32 = kani::any();
    let group: u32 = kani::any();
    let m = ModifierState {
        depressed,
        latched,
        locked,
        group,
    };
    let eff = m.effective();
    assert_eq!(eff & depressed, depressed);
    assert_eq!(eff & latched, latched);
    assert_eq!(eff & locked, locked);
}

#[kani::proof]
fn kani_object_registry_rejects_zero_id() {
    let mut reg = ObjectRegistry::new();
    let ver: u32 = kani::any();
    assert!(reg.insert_object(0, WlInterface::WlSurface, ver).is_err());
    assert!(reg.destroy(0).is_err());
}
