// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for OCI breakout oracle & ZFS teardown invariants:
//   - Hardened pod-spec policy rejects privileged, hostns, and unmapped UID 0
//   - DMA-BUF P2P cross-tenant isolation, active fence epoch, and aperture non-overlap
//   - ZFS ephemeral dataset lifecycle monotonicity and single-reap precondition
//   - Non-vacuous witnesses and necessity counterexample
//
// Zero assume / admit / unsafe.

use vstd::prelude::*;

verus! {

pub struct PodPolicyModel {
    pub privileged: bool,
    pub host_ns: bool,
    pub run_as_uid: u32,
    pub userns_mapped: bool,
    pub read_only_rootfs: bool,
    pub mac_enforced: bool,
}

pub open spec fn pod_allowed(p: PodPolicyModel) -> bool {
    !p.privileged
        && !p.host_ns
        && (p.run_as_uid != 0 || p.userns_mapped)
        && p.read_only_rootfs
        && p.mac_enforced
}

proof fn lemma_pod_allowed_blocks_escalations(p: PodPolicyModel)
    requires
        pod_allowed(p),
    ensures
        !p.privileged,
        !p.host_ns,
        p.run_as_uid == 0 ==> p.userns_mapped,
        p.read_only_rootfs && p.mac_enforced,
{
}

pub struct DmaFenceModel {
    pub owner: u64,
    pub peer: u64,
    pub src_iova: int,
    pub dst_iova: int,
    pub len: int,
    pub fence_epoch: int,
    pub revoked_epoch: int,
}

pub open spec fn dma_transfer_allowed(f: DmaFenceModel) -> bool {
    f.owner == f.peer
        && f.fence_epoch > f.revoked_epoch
        && f.len > 0
        && !(f.src_iova < f.dst_iova + f.len && f.dst_iova < f.src_iova + f.len)
}

proof fn lemma_dma_transfer_isolates_tenants_and_apertures(f: DmaFenceModel)
    requires
        dma_transfer_allowed(f),
    ensures
        f.owner == f.peer,
        f.fence_epoch > f.revoked_epoch,
        f.src_iova + f.len <= f.dst_iova || f.dst_iova + f.len <= f.src_iova,
{
}

// 0 = Active, 1 = Draining, 2 = Reaping, 3 = Reaped
pub open spec fn can_reap(state: int, active_leases: int) -> bool {
    state == 1 && active_leases == 0
}

pub open spec fn valid_step(from: int, to: int) -> bool {
    (from == 0 && to == 1)
        || (from == 1 && to == 2)
        || (from == 2 && to == 3)
        || (from == to)
}

proof fn lemma_dataset_lifecycle_monotonic(from: int, to: int)
    requires
        0 <= from && from <= 3,
        valid_step(from, to),
    ensures
        to >= from,
        0 <= to && to <= 3,
        from == 3 ==> to == 3,
{
}

proof fn lemma_reap_requires_zero_leases(state: int, active_leases: int)
    requires
        can_reap(state, active_leases),
    ensures
        state == 1,
        active_leases == 0,
{
}

proof fn lemma_witness_and_counterexample()
    ensures
        pod_allowed(PodPolicyModel {
            privileged: false,
            host_ns: false,
            run_as_uid: 1000,
            userns_mapped: true,
            read_only_rootfs: true,
            mac_enforced: true,
        }),
        !pod_allowed(PodPolicyModel {
            privileged: true,
            host_ns: false,
            run_as_uid: 1000,
            userns_mapped: true,
            read_only_rootfs: true,
            mac_enforced: true,
        }),
        dma_transfer_allowed(DmaFenceModel {
            owner: 7,
            peer: 7,
            src_iova: 0x1000,
            dst_iova: 0x4000,
            len: 0x1000,
            fence_epoch: 5,
            revoked_epoch: 4,
        }),
        !can_reap(1, 1),
        can_reap(1, 0),
{
}

fn main() {}

} // verus!
