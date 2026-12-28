//! Zero-assume Kani bounded model-checking harnesses for `elysian-libudev-abi`.

use crate::core::{ABI_FAULT_BIT, ABI_INIT_BIT, MAX_CSTR_BYTES, MAX_HANDLES};

#[kani::proof]
fn kani_abi_latch_bits_disjoint() {
    kani::assert((ABI_INIT_BIT & ABI_FAULT_BIT) == 0, "init overlaps fault");
    let mask = !(ABI_INIT_BIT | ABI_FAULT_BIT);
    kani::assert((mask & ABI_INIT_BIT) == 0, "mask overlaps init");
    kani::assert((mask & ABI_FAULT_BIT) == 0, "mask overlaps fault");
}

#[kani::proof]
fn kani_abi_refcount_overflow_guard() {
    let rc: u32 = kani::any();
    if let Some(next) = rc.checked_add(1) {
        kani::assert(next > rc, "checked_add did not increase refcount");
    } else {
        kani::assert(rc == u32::MAX, "checked_add failed before u32::MAX");
    }
}

#[kani::proof]
fn kani_abi_bounds_nonzero_and_sane() {
    kani::assert(
        MAX_HANDLES > 0 && MAX_HANDLES <= 65_536,
        "invalid MAX_HANDLES",
    );
    kani::assert(
        MAX_CSTR_BYTES > 0 && MAX_CSTR_BYTES <= 65_536,
        "invalid MAX_CSTR_BYTES",
    );
}
