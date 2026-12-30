//! Zero-`kani::assume` bounded model-checking proofs for `elysian-eda-ir`.

use crate::ir::{AtomicIrSessionGate, IR_GATE_POISON_BIT};
use crate::limits::{
    MAX_BITVECTOR_WIDTH, MAX_MODULES, check_bitvector_width, check_slice_bounds,
    vector_width_from_bounds,
};

#[kani::proof]
fn kani_bitvector_width_bounded() {
    let w: u32 = kani::any();
    if check_bitvector_width(w) {
        assert!(w >= 1 && w <= MAX_BITVECTOR_WIDTH);
    }
}

#[kani::proof]
fn kani_slice_bounds_valid() {
    let msb: u32 = kani::any();
    let lsb: u32 = kani::any();
    if check_slice_bounds(msb, lsb) {
        assert!(msb >= lsb);
        assert!(msb < MAX_BITVECTOR_WIDTH);
    }
}

#[kani::proof]
fn kani_vector_width_symmetric_and_bounded() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    assert_eq!(
        vector_width_from_bounds(a, b),
        vector_width_from_bounds(b, a)
    );
    if let Some(w) = vector_width_from_bounds(a, b) {
        assert!(w >= 1 && w <= MAX_BITVECTOR_WIDTH);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_atomic_ir_gate_respects_max_modules() {
    let raw_cap: u32 = kani::any();
    let g = AtomicIrSessionGate::new(raw_cap);
    let eff_cap = if (raw_cap as usize) > MAX_MODULES {
        MAX_MODULES as u32
    } else {
        raw_cap
    };
    if let Ok(id) = g.try_alloc_module_id() {
        assert!(id < eff_cap);
    } else {
        assert!(eff_cap == 0);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_atomic_ir_gate_poison_absorbing() {
    let g = AtomicIrSessionGate::new(8);
    g.poison();
    assert_ne!(g.load() & IR_GATE_POISON_BIT, 0);
    assert!(g.try_alloc_module_id().is_err());
}
