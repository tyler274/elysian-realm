// Standalone Verus unbounded proof for Wave 95 Track 95E (DAB-1678, DAB-1213).
// Models M36 DRM atomic/VRR/HDR/syncobj timelines, Wine/Proton futex_waitv,
// NTSync, KVM MMIO decode, RT-Audio sub-2ms quantum, and M33-M35 closure invariants.

use vstd::prelude::*;

verus! {

pub spec const MAX_ATOMIC_PLANES: u32 = 32;
pub spec const MAX_SYNCOBJ_POINT: u64 = 18446744073709551614;
pub spec const FUTEX_WAITV_MAX: u32 = 128;
pub spec const NTSYNC_MAX_BATCH: u32 = 64;
pub spec const MAX_QUANTUM_MICROS: u64 = 2000;
pub spec const MAX_ZFS_GEN: u64 = 1000000;

pub open spec fn atomic_commit_safe(
    crtc: u32,
    planes: u32,
    fb_ok: bool,
    hdr_ok: bool,
    vrr_ok: bool,
) -> bool {
    crtc > 0 && planes <= MAX_ATOMIC_PLANES && fb_ok && hdr_ok && vrr_ok
}

pub open spec fn syncobj_monotonic(cur: u64, next: u64) -> bool {
    cur <= MAX_SYNCOBJ_POINT && next <= MAX_SYNCOBJ_POINT && next >= cur
}

pub open spec fn futex_waitv_safe(nr: u32, flags: u32, aligned: bool) -> bool {
    nr > 0 && nr <= FUTEX_WAITV_MAX && flags == 0 && aligned
}

pub open spec fn ntsync_batch_safe(count: u32, ordered: bool) -> bool {
    count > 0 && count <= NTSYNC_MAX_BATCH && ordered
}

pub open spec fn mmio_ioeventfd_safe(rip: u64, next_rip: u64, dm: bool, dec: bool) -> bool {
    next_rip > rip && (!dm || dec)
}

pub open spec fn zfs_gens_bounded(a: u64, t: u64) -> bool {
    a > 0 && a <= MAX_ZFS_GEN && t > 0 && t <= MAX_ZFS_GEN && a != t
}

pub open spec fn latch_valid(violations: nat, tripped: bool, sealed: bool) -> bool {
    (!tripped && violations == 0) || !sealed
}

pub proof fn lemma_drm_rejects_zero_crtc_or_plane_overflow(
    crtc: u32,
    planes: u32,
    fb_ok: bool,
    hdr_ok: bool,
    vrr_ok: bool,
)
    ensures
        !atomic_commit_safe(0, planes, fb_ok, hdr_ok, vrr_ok),
        !atomic_commit_safe(crtc, (MAX_ATOMIC_PLANES + 1) as u32, fb_ok, hdr_ok, vrr_ok),
{
}

pub proof fn lemma_syncobj_no_regression_or_wrap(cur: u64, next: u64)
    requires next < cur || next > MAX_SYNCOBJ_POINT,
    ensures !syncobj_monotonic(cur, next),
{
}

pub proof fn lemma_futex_and_ntsync_bounded(nr: u32, flags: u32, aligned: bool, ordered: bool)
    ensures
        !futex_waitv_safe(0, flags, aligned),
        !futex_waitv_safe((FUTEX_WAITV_MAX + 1) as u32, flags, aligned),
        !futex_waitv_safe(nr, 1, aligned),
        !ntsync_batch_safe(0, ordered),
        !ntsync_batch_safe((NTSYNC_MAX_BATCH + 1) as u32, ordered),
        !ntsync_batch_safe(nr, false),
{
}

pub proof fn lemma_mmio_requires_forward_rip_and_decode(rip: u64)
    ensures
        !mmio_ioeventfd_safe(rip, rip, false, false),
        !mmio_ioeventfd_safe(rip, (rip + 1) as u64, true, false) || rip == u64::MAX,
{
}

pub proof fn lemma_quantum_bound(micros: u64)
    requires micros > MAX_QUANTUM_MICROS,
    ensures !(micros <= MAX_QUANTUM_MICROS),
{
}

pub proof fn lemma_zfs_gens_reject_oob_or_equal(a: u64)
    ensures
        !zfs_gens_bounded(a, a),
        !zfs_gens_bounded((MAX_ZFS_GEN + 1) as u64, 1),
        !zfs_gens_bounded(1, (MAX_ZFS_GEN + 1) as u64),
{
}

pub proof fn lemma_latch_absorbing(violations: nat)
    requires violations > 0,
    ensures
        !latch_valid(violations, true, true),
        latch_valid(violations, true, false),
        latch_valid(0, false, true),
{
}

pub proof fn lemma_non_vacuity()
    ensures
        atomic_commit_safe(1, 8, true, true, true),
        syncobj_monotonic(10, 11),
        futex_waitv_safe(8, 0, true),
        ntsync_batch_safe(4, true),
        mmio_ioeventfd_safe(4096, 4100, true, true),
        zfs_gens_bounded(1, 2),
        latch_valid(0, false, true),
{
}

} // verus!

fn main() {}
