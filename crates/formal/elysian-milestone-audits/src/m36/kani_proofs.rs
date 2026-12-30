// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assume Kani bounded model-checking harnesses for `elysian-m36-audit`.

use crate::m36::drm_audit::{
    MAX_ATOMIC_PLANES, MAX_SYNCOBJ_POINT, is_atomic_commit_safe, is_syncobj_timeline_monotonic,
    is_vrr_range_safe,
};
use crate::m36::gaming_kvm_audit::{
    FUTEX_WAITV_MAX, NTSYNC_MAX_BATCH, is_futex_waitv_safe, is_mmio_ioeventfd_safe,
    is_ntsync_batch_safe,
};
use crate::m36::hardening_closure::{MAX_ZFS_GEN, is_zfs_gens_bounded};
use crate::m36::latch::{M36_SEALED_CLEAN_BIT, M36_VIOLATION_TRIPPED_BIT};
use crate::m36::rt_audio_audit::is_spsc_ring_safe;

#[kani::proof]
fn kani_drm_atomic_and_syncobj_bounds() {
    let crtc: u32 = kani::any();
    let planes: u32 = kani::any();
    let fb_ok: bool = kani::any();
    let hdr_ok: bool = kani::any();
    let vrr_en: bool = kani::any();
    let min_hz: u16 = kani::any();
    let max_hz: u16 = kani::any();
    let vrr_ok = is_vrr_range_safe(vrr_en, min_hz, max_hz);
    if is_atomic_commit_safe(crtc, planes, fb_ok, hdr_ok, vrr_ok) {
        assert!(crtc > 0 && planes <= MAX_ATOMIC_PLANES && fb_ok && hdr_ok);
    }
    let cur: u64 = kani::any();
    let next: u64 = kani::any();
    if is_syncobj_timeline_monotonic(cur, next) {
        assert!(cur <= next && next <= MAX_SYNCOBJ_POINT);
    }
}

#[kani::proof]
fn kani_gaming_kvm_bounds() {
    let nr: u32 = kani::any();
    let flags: u32 = kani::any();
    let aligned: bool = kani::any();
    if is_futex_waitv_safe(nr, flags, aligned) {
        assert!(nr > 0 && nr <= FUTEX_WAITV_MAX && flags == 0 && aligned);
    }
    let count: u32 = kani::any();
    let ordered: bool = kani::any();
    if is_ntsync_batch_safe(count, ordered) {
        assert!(count > 0 && count <= NTSYNC_MAX_BATCH && ordered);
    }
    let rip: u64 = kani::any();
    let next_rip: u64 = kani::any();
    let dm: bool = kani::any();
    let dec: bool = kani::any();
    if is_mmio_ioeventfd_safe(rip, next_rip, dm, dec) {
        assert!(next_rip > rip && (!dm || dec));
    }
}

#[kani::proof]
fn kani_audio_ring_and_zfs_closure() {
    let cap: usize = kani::any();
    let head: usize = kani::any();
    let tail: usize = kani::any();
    if is_spsc_ring_safe(cap, head, tail) {
        assert!(cap >= 2 && cap.is_power_of_two() && head.wrapping_sub(tail) <= cap);
    }
    let a: u64 = kani::any();
    let t: u64 = kani::any();
    if is_zfs_gens_bounded(a, t) {
        assert!(a > 0 && a <= MAX_ZFS_GEN && t > 0 && t <= MAX_ZFS_GEN && a != t);
    }
    assert_eq!(M36_SEALED_CLEAN_BIT & M36_VIOLATION_TRIPPED_BIT, 0);
}
