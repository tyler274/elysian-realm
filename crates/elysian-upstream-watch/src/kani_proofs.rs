//! Zero-`kani::assume` bounded model-checking proofs for `elysian-upstream-watch`.

use crate::classify::{
    CLASS_LOGIC_OR_CONCURRENCY, CLASS_MEMORY_SAFETY_PREVENTED, CLASS_NOT_APPLICABLE,
    CLASS_PERF_CANDIDATE, classify_code,
};
use crate::model::{AdvisoryKind, MAX_COPIED_SOURCE_LINES};
use crate::ratchet::is_ratchet_step_valid;
use crate::scaffold::compute_fingerprint_parts;

#[kani::proof]
fn kani_classify_code_total_and_bounded() {
    let kind_code: u8 = kani::any();
    let present: bool = kani::any();
    let forbid_unsafe: bool = kani::any();
    let out = classify_code(kind_code, present, forbid_unsafe);
    assert!(out <= CLASS_NOT_APPLICABLE);
}

#[kani::proof]
fn kani_classify_code_absent_or_out_of_scope_is_na() {
    let kind_code: u8 = kani::any();
    let forbid_unsafe: bool = kani::any();
    assert_eq!(
        classify_code(kind_code, false, forbid_unsafe),
        CLASS_NOT_APPLICABLE
    );
    assert_eq!(
        classify_code(AdvisoryKind::OutOfScope as u8, true, forbid_unsafe),
        CLASS_NOT_APPLICABLE
    );
}

#[kani::proof]
fn kani_classify_code_memory_safety_and_perf_branches() {
    assert_eq!(
        classify_code(AdvisoryKind::MemorySafety as u8, true, true),
        CLASS_MEMORY_SAFETY_PREVENTED
    );
    assert_eq!(
        classify_code(AdvisoryKind::MemorySafety as u8, true, false),
        CLASS_LOGIC_OR_CONCURRENCY
    );
    assert_eq!(
        classify_code(AdvisoryKind::PerfImprovement as u8, true, true),
        CLASS_PERF_CANDIDATE
    );
    assert_eq!(
        classify_code(AdvisoryKind::PerfImprovement as u8, true, false),
        CLASS_PERF_CANDIDATE
    );
    assert_eq!(
        classify_code(AdvisoryKind::LogicDefect as u8, true, true),
        CLASS_LOGIC_OR_CONCURRENCY
    );
    assert_eq!(
        classify_code(AdvisoryKind::ConcurrencyRace as u8, true, true),
        CLASS_LOGIC_OR_CONCURRENCY
    );
}

#[kani::proof]
fn kani_ratchet_step_reflexive_and_transitive() {
    let a_open: u64 = kani::any();
    let b_open: u64 = kani::any();
    let c_open: u64 = kani::any();
    let a_ver: u64 = kani::any();
    let b_ver: u64 = kani::any();
    let c_ver: u64 = kani::any();
    let a_prev: u64 = kani::any();
    let b_prev: u64 = kani::any();
    let c_prev: u64 = kani::any();

    assert!(is_ratchet_step_valid(
        a_open, a_open, a_ver, a_ver, a_prev, a_prev, 0
    ));
    if is_ratchet_step_valid(a_open, b_open, a_ver, b_ver, a_prev, b_prev, 0)
        && is_ratchet_step_valid(b_open, c_open, b_ver, c_ver, b_prev, c_prev, 0)
    {
        assert!(is_ratchet_step_valid(
            a_open, c_open, a_ver, c_ver, a_prev, c_prev, 0
        ));
    }
}

#[kani::proof]
fn kani_ratchet_step_rejects_unclassified_and_regressions() {
    let open: u64 = kani::any();
    let ver: u64 = kani::any();
    let prev: u64 = kani::any();
    let unclass: u64 = kani::any();

    if unclass > 0 {
        assert!(!is_ratchet_step_valid(
            open, open, ver, ver, prev, prev, unclass
        ));
    }
    if open < u64::MAX {
        assert!(!is_ratchet_step_valid(
            open,
            open + 1,
            ver,
            ver,
            prev,
            prev,
            0
        ));
    }
    if ver > 0 {
        assert!(!is_ratchet_step_valid(
            open,
            open,
            ver,
            ver - 1,
            prev,
            prev,
            0
        ));
    }
    if prev > 0 {
        assert!(!is_ratchet_step_valid(
            open,
            open,
            ver,
            ver,
            prev,
            prev - 1,
            0
        ));
    }
}

#[kani::proof]
fn kani_license_boundary_is_strictly_zero() {
    assert_eq!(MAX_COPIED_SOURCE_LINES, 0);
}

#[kani::proof]
fn kani_fingerprint_deterministic_across_flags() {
    let present: bool = kani::any();
    let forbid: bool = kani::any();
    let a = compute_fingerprint_parts(
        "linux",
        "CVE-2026-1",
        "mm",
        "memory_safety",
        "s",
        present,
        forbid,
    );
    let b = compute_fingerprint_parts(
        "linux",
        "CVE-2026-1",
        "mm",
        "memory_safety",
        "s",
        present,
        forbid,
    );
    assert_eq!(a, b);
}
