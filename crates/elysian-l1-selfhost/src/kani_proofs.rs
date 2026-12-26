// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Kani model-checking proofs (zero `kani::assume`) for
//! `elysian-l1-selfhost` (`DAB-1631`).

use crate::config::{
    CacheMountPolicy, MIN_SSH_PORT, SelfhostError, is_cache_policy_secure,
    is_ssh_policy_base_secure,
};
use crate::state::{
    AtomicL1SelfhostLatch, LATCH_CONTROL_MASK, LATCH_EPOCH_MASK, LATCH_FAULT_BIT, LATCH_PHILIA_BIT,
    LATCH_READY_BIT, LATCH_SSH_BIT, LATCH_ZFS_BIT, pack_selfhost_latch, unpack_selfhost_latch,
};

#[kani::proof]
fn kani_cache_policy_requires_all_four_flags() {
    let ro: bool = kani::any();
    let nosuid: bool = kani::any();
    let nodev: bool = kani::any();
    let noexec: bool = kani::any();
    let ok = is_cache_policy_secure(CacheMountPolicy {
        read_only: ro,
        no_suid: nosuid,
        no_dev: nodev,
        no_exec: noexec,
    });
    assert_eq!(ok, ro && nosuid && nodev && noexec);
}

#[kani::proof]
fn kani_ssh_policy_base_blocks_insecure_modes() {
    let loopback: bool = kani::any();
    let pw: bool = kani::any();
    let port: u16 = kani::any();
    let ok = is_ssh_policy_base_secure(loopback, pw, port);
    assert_eq!(ok, loopback && !pw && port >= MIN_SSH_PORT);
}

#[kani::proof]
fn kani_latch_pack_unpack_disjoint() {
    assert_eq!(LATCH_CONTROL_MASK & LATCH_EPOCH_MASK, 0);
    assert_eq!(LATCH_CONTROL_MASK | LATCH_EPOCH_MASK, u64::MAX);
    assert_eq!(LATCH_FAULT_BIT & LATCH_READY_BIT, 0);
    assert_eq!(LATCH_READY_BIT & LATCH_SSH_BIT, 0);
    assert_eq!(LATCH_SSH_BIT & LATCH_ZFS_BIT, 0);
    assert_eq!(LATCH_ZFS_BIT & LATCH_PHILIA_BIT, 0);

    let flags: u64 = kani::any();
    let epoch: u64 = kani::any();
    let word = pack_selfhost_latch(flags, epoch);
    let (f2, e2) = unpack_selfhost_latch(word);
    assert_eq!(f2, flags & LATCH_CONTROL_MASK);
    assert_eq!(e2, epoch & LATCH_EPOCH_MASK);
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_latch_fault_absorbing() {
    let latch = AtomicL1SelfhostLatch::new();
    latch.trip_fault();
    assert!(latch.snapshot().faulted);
    assert_eq!(
        latch.mark_philia_verified(),
        Err(SelfhostError::LatchFaulted)
    );
    assert_eq!(latch.mark_zfs_mounted(), Err(SelfhostError::LatchFaulted));
    assert_eq!(latch.mark_ssh_verified(), Err(SelfhostError::LatchFaulted));
    assert_eq!(latch.mark_ready(), Err(SelfhostError::LatchFaulted));
}
