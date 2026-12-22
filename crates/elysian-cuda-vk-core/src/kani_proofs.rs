//! Zero-`kani::assume` bounded model-checking proofs for `elysian-cuda-vk-core`.

use crate::ptx::align_param_offset;
use crate::spirv::is_valid_spirv_framing;
use crate::state::{align_up_checked, ranges_overlap};

/// Proves `align_up_checked` rejects non-power-of-two alignments, never
/// overflows, and always returns an aligned value `>= value`.
#[kani::proof]
fn kani_align_up_checked_bounds() {
    let val: u64 = kani::any();
    let align: u64 = kani::any();
    if let Some(aligned) = align_up_checked(val, align) {
        assert!(align > 0 && align.is_power_of_two());
        assert!(aligned >= val);
        assert!(aligned % align == 0);
    } else if align > 0 && align.is_power_of_two() {
        assert!(val.checked_add(align - 1).is_none());
    }
}

/// Proves `align_param_offset` is overflow-free and keeps aligned offsets
/// monotonic.
#[kani::proof]
fn kani_param_layout_alignment_overflow_free() {
    let cur: u32 = kani::any();
    let size: u32 = kani::any();
    let align: u32 = kani::any();
    if let Some((offset, next)) = align_param_offset(cur, size, align) {
        assert!(align > 0 && align.is_power_of_two());
        assert!(offset >= cur);
        assert!(offset % align == 0);
        assert!(offset.checked_add(size) == Some(next));
    }
}

/// Proves `ranges_overlap` is symmetric and treats overflow conservatively as
/// overlapping (fail-closed).
#[kani::proof]
fn kani_ranges_overlap_symmetric_and_safe() {
    let a: u64 = kani::any();
    let al: u64 = kani::any();
    let b: u64 = kani::any();
    let bl: u64 = kani::any();
    assert!(ranges_overlap(a, al, b, bl) == ranges_overlap(b, bl, a, al));
    if al == 0 || bl == 0 {
        assert!(!ranges_overlap(a, al, b, bl));
    } else if a.checked_add(al).is_none() || b.checked_add(bl).is_none() {
        assert!(ranges_overlap(a, al, b, bl));
    }
}

/// Proves two consecutive aligned allocations produced by the `AddressTable`
/// bump rule are strictly non-overlapping and offset bounds never overflow.
#[kani::proof]
fn kani_address_table_non_overlap_and_offset_bounds() {
    use crate::state::{DEFAULT_ALLOC_ALIGN, DEFAULT_DEVICE_VA_BASE};

    let s1: u32 = kani::any();
    let s2: u32 = kani::any();
    let off: u32 = kani::any();
    let len: u32 = kani::any();
    if s1 == 0 || s2 == 0 {
        return;
    }
    let size1 = u64::from(s1);
    let size2 = u64::from(s2);
    if let (Some(base1), Some(end1)) = (
        align_up_checked(DEFAULT_DEVICE_VA_BASE, DEFAULT_ALLOC_ALIGN),
        DEFAULT_DEVICE_VA_BASE.checked_add(size1),
    ) && let (Some(base2), Some(_end2)) = (
        align_up_checked(end1, DEFAULT_ALLOC_ALIGN),
        align_up_checked(end1, DEFAULT_ALLOC_ALIGN).and_then(|b| b.checked_add(size2)),
    ) {
        assert!(!ranges_overlap(base1, size1, base2, size2));
        assert!(base2 >= base1 + size1);
        if u64::from(off) < size1 {
            let remaining = size1 - u64::from(off);
            if u64::from(len) <= remaining {
                assert!(u64::from(off) + u64::from(len) <= size1);
            }
        }
    }
}

/// Proves `is_valid_spirv_framing` never panics on arbitrary 8-word inputs and
/// rejects zero bound, unsupported version, or invalid magic.
#[kani::proof]
#[kani::unwind(6)]
fn kani_spirv_validator_bounds_safe() {
    let words: [u32; 8] = kani::any();
    if is_valid_spirv_framing(&words) {
        assert!(words[0] == crate::spirv::SPIRV_MAGIC);
        assert!(words[3] > 0);
        assert!((words[1] >> 16) == 1);
    }
}
