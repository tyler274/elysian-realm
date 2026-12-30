// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani/CBMC harnesses for `elysian-m35-audit`.

use crate::m35::checks::{
    MAX_BOOT_SLOT, MAX_BURST_SIZE, MAX_LINK_FLAPS, MAX_RETRY_AFTER_SECS, MAX_ZFS_GEN,
    check_bootnext_dry_run_safe, check_burst_and_retry_safe, check_link_flap_fenced,
    check_oom_quota_fail_closed, check_zfs_gen_both_bounded,
};
use crate::m35::latch::{pack_m35_latch, unpack_m35_latch};

#[kani::proof]
fn kani_oom_and_link_flap_fail_closed() {
    let used: u64 = kani::any();
    let quota: u64 = kani::any();
    if check_oom_quota_fail_closed(used, quota) {
        assert!(quota > 0 && used <= quota);
    }
    let flaps: u32 = kani::any();
    assert_eq!(check_link_flap_fenced(flaps), flaps <= MAX_LINK_FLAPS);
}

#[kani::proof]
fn kani_burst_and_retry_bounded() {
    let burst: usize = kani::any();
    let retry: u64 = kani::any();
    if check_burst_and_retry_safe(burst, retry) {
        assert!(burst >= 1 && burst <= MAX_BURST_SIZE);
        assert!(retry >= 1 && retry <= MAX_RETRY_AFTER_SECS);
    }
}

#[kani::proof]
fn kani_bootnext_and_zfs_rollback_fail_closed() {
    let dry: bool = kani::any();
    let single: bool = kani::any();
    let fb: bool = kani::any();
    let t: u16 = kani::any();
    let f: u16 = kani::any();
    if check_bootnext_dry_run_safe(dry, single, fb, t, f) {
        assert!(dry && single && fb && t <= MAX_BOOT_SLOT && f <= MAX_BOOT_SLOT && t != f);
    }

    let a: bool = kani::any();
    let s: bool = kani::any();
    let ag: u64 = kani::any();
    let tg: u64 = kani::any();
    if check_zfs_gen_both_bounded(a, s, ag, tg) {
        assert!(a && s && ag >= 1 && ag <= MAX_ZFS_GEN && tg >= 1 && tg <= MAX_ZFS_GEN && ag != tg);
    }
}

#[kani::proof]
fn kani_latch_pack_never_seals_with_finding() {
    let findings: u32 = kani::any();
    let tripped: bool = kani::any();
    let sealed: bool = kani::any();
    let (f, t, s) = unpack_m35_latch(pack_m35_latch(findings, tripped, sealed));
    assert_eq!(f, findings);
    assert_eq!(t, tripped);
    if t || f > 0 {
        assert!(!s);
    }
}
