//! Zero-assumption Kani/CBMC harnesses for `elysian-cuda-v2-audit`.

use crate::bda_audit::{is_bda_range_safe, is_compile_caps_safe};
use crate::dark_api_audit::is_export_lookup_fail_closed;
use crate::latch::{pack_m31_latch, unpack_m31_latch};
use crate::shader_cache_audit::is_cache_entry_acceptable;
use crate::zluda_isolation::is_core_isolation_preserved;

#[kani::proof]
fn kani_bda_range_no_overflow() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let ptr: u64 = kani::any();
    let access: u64 = kani::any();
    if is_bda_range_safe(base, size, ptr, access) {
        assert!(base > 0 && size > 0 && ptr > 0 && access > 0);
        assert!(ptr >= base);
        assert!(base.checked_add(size).is_some());
        assert!(ptr.checked_add(access).is_some());
        assert!(ptr + access <= base + size);
    }
}

#[kani::proof]
fn kani_compile_caps_and_export_fail_closed() {
    let vk13: bool = kani::any();
    let req_bda: bool = kani::any();
    let eff_bda: bool = kani::any();
    if is_compile_caps_safe(vk13, req_bda, eff_bda) && eff_bda {
        assert!(vk13 && req_bda);
    }

    let reg_ok: bool = kani::any();
    let known: bool = kani::any();
    let is_null: bool = kani::any();
    let ok: bool = kani::any();
    if is_export_lookup_fail_closed(reg_ok, known, is_null, ok) && (!reg_ok || !known) {
        assert!(is_null && !ok);
    }
}

#[kani::proof]
fn kani_cache_and_isolation_invariants() {
    let is_sym: bool = kani::any();
    let bytes: usize = kani::any();
    let m_ok: bool = kani::any();
    let v_ok: bool = kani::any();
    let d_ok: bool = kani::any();
    if is_cache_entry_acceptable(is_sym, bytes, m_ok, v_ok, d_ok) {
        assert!(!is_sym && m_ok && v_ok && d_ok && bytes > 0);
    }

    let user_only: bool = kani::any();
    let llvm: bool = kani::any();
    let rocm: bool = kani::any();
    let cpp: bool = kani::any();
    if is_core_isolation_preserved(user_only, llvm, rocm, cpp) {
        assert!(user_only && !llvm && !rocm && !cpp);
    }
}

#[kani::proof]
fn kani_latch_pack_never_seals_with_violation() {
    let violations: u32 = kani::any();
    let tripped: bool = kani::any();
    let sealed: bool = kani::any();
    let (v, t, s) = unpack_m31_latch(pack_m31_latch(violations, tripped, sealed));
    assert_eq!(v, violations);
    assert_eq!(t, tripped);
    if t || v > 0 {
        assert!(!s);
    }
}
