//! Verus invariants for `crates/elysian-l1-selfhost` (`DAB-1631`, `M34`):
//! `elysia-zfs` `ashift=12` policy, `ro,nosuid,nodev,noexec` cache hardening,
//! loopback key-only SSH port bounds, and `AtomicL1SelfhostLatch` disjoint
//! bit-vector layout and absorbing fault transitions.

use vstd::prelude::*;

verus! {

pub const REQUIRED_ASHIFT: u8 = 12;
pub const MIN_SSH_PORT: u16 = 1024;
pub const MAX_PATH_LEN: usize = 256;
pub const MAX_ED25519_KEY_LEN: usize = 512;
pub const LATCH_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const LATCH_READY_BIT: u64 = 0x4000_0000_0000_0000u64;
pub const LATCH_SSH_BIT: u64 = 0x2000_0000_0000_0000u64;
pub const LATCH_ZFS_BIT: u64 = 0x1000_0000_0000_0000u64;
pub const LATCH_PHILIA_BIT: u64 = 0x0800_0000_0000_0000u64;
pub const LATCH_EPOCH_MASK: u64 = 0x07FF_FFFF_FFFF_FFFFu64;
pub const LATCH_CONTROL_MASK: u64 = 0xF800_0000_0000_0000u64;

pub open spec fn spec_cache_secure(ro: bool, nosuid: bool, nodev: bool, noexec: bool) -> bool {
    ro && nosuid && nodev && noexec
}

pub open spec fn spec_ssh_base_secure(loopback: bool, password_auth: bool, port: u16) -> bool {
    loopback && !password_auth && port >= MIN_SSH_PORT
}

pub open spec fn spec_can_transition(flags: u64, required: u64, epoch: u64) -> bool {
    (flags & LATCH_FAULT_BIT) == 0u64
        && (flags & required) == required
        && epoch < LATCH_EPOCH_MASK
}

pub open spec fn spec_pack(flags: u64, epoch: u64) -> u64 {
    (flags & LATCH_CONTROL_MASK) | (epoch & LATCH_EPOCH_MASK)
}

proof fn proof_latch_masks_partition_u64()
    ensures
        (LATCH_CONTROL_MASK & LATCH_EPOCH_MASK) == 0u64,
        (LATCH_CONTROL_MASK | LATCH_EPOCH_MASK) == u64::MAX,
        (LATCH_FAULT_BIT | LATCH_READY_BIT | LATCH_SSH_BIT | LATCH_ZFS_BIT | LATCH_PHILIA_BIT) == LATCH_CONTROL_MASK,
{
    assert((0xF800_0000_0000_0000u64 & 0x07FF_FFFF_FFFF_FFFFu64) == 0u64) by (bit_vector);
    assert((0xF800_0000_0000_0000u64 | 0x07FF_FFFF_FFFF_FFFFu64) == u64::MAX) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 | 0x4000_0000_0000_0000u64 | 0x2000_0000_0000_0000u64 | 0x1000_0000_0000_0000u64 | 0x0800_0000_0000_0000u64) == 0xF800_0000_0000_0000u64) by (bit_vector);
}

proof fn proof_latch_bits_pairwise_disjoint()
    ensures
        (LATCH_FAULT_BIT & LATCH_READY_BIT) == 0u64,
        (LATCH_READY_BIT & LATCH_SSH_BIT) == 0u64,
        (LATCH_SSH_BIT & LATCH_ZFS_BIT) == 0u64,
        (LATCH_ZFS_BIT & LATCH_PHILIA_BIT) == 0u64,
{
    assert((0x8000_0000_0000_0000u64 & 0x4000_0000_0000_0000u64) == 0u64) by (bit_vector);
    assert((0x4000_0000_0000_0000u64 & 0x2000_0000_0000_0000u64) == 0u64) by (bit_vector);
    assert((0x2000_0000_0000_0000u64 & 0x1000_0000_0000_0000u64) == 0u64) by (bit_vector);
    assert((0x1000_0000_0000_0000u64 & 0x0800_0000_0000_0000u64) == 0u64) by (bit_vector);
}

proof fn proof_latch_pack_unpack_roundtrip(flags: u64, epoch: u64)
    ensures
        (spec_pack(flags, epoch) & LATCH_CONTROL_MASK) == (flags & LATCH_CONTROL_MASK),
        (spec_pack(flags, epoch) & LATCH_EPOCH_MASK) == (epoch & LATCH_EPOCH_MASK),
{
    assert((((flags & 0xF800_0000_0000_0000u64) | (epoch & 0x07FF_FFFF_FFFF_FFFFu64)) & 0xF800_0000_0000_0000u64) == (flags & 0xF800_0000_0000_0000u64)) by (bit_vector);
    assert((((flags & 0xF800_0000_0000_0000u64) | (epoch & 0x07FF_FFFF_FFFF_FFFFu64)) & 0x07FF_FFFF_FFFF_FFFFu64) == (epoch & 0x07FF_FFFF_FFFF_FFFFu64)) by (bit_vector);
}

proof fn proof_fault_bit_is_absorbing(flags: u64, required: u64, epoch: u64)
    requires
        (flags & LATCH_FAULT_BIT) != 0u64,
    ensures
        !spec_can_transition(flags, required, epoch),
{
}

proof fn proof_transition_epoch_strictly_increases(flags: u64, required: u64, epoch: u64)
    requires
        spec_can_transition(flags, required, epoch),
    ensures
        epoch + 1 <= LATCH_EPOCH_MASK,
{
}

proof fn proof_cache_requires_ro(nosuid: bool, nodev: bool, noexec: bool)
    ensures
        !spec_cache_secure(false, nosuid, nodev, noexec),
{
}

proof fn proof_cache_requires_noexec(ro: bool, nosuid: bool, nodev: bool)
    ensures
        !spec_cache_secure(ro, nosuid, nodev, false),
{
}

proof fn proof_cache_requires_nosuid_nodev(ro: bool, noexec: bool)
    ensures
        !spec_cache_secure(ro, false, true, noexec),
        !spec_cache_secure(ro, true, false, noexec),
{
}

proof fn proof_ssh_blocks_non_loopback(pw: bool, port: u16)
    ensures
        !spec_ssh_base_secure(false, pw, port),
{
}

proof fn proof_ssh_blocks_password_auth(loopback: bool, port: u16)
    ensures
        !spec_ssh_base_secure(loopback, true, port),
{
}

proof fn proof_ssh_blocks_privileged_port(loopback: bool, pw: bool, port: u16)
    requires
        port < MIN_SSH_PORT,
    ensures
        !spec_ssh_base_secure(loopback, pw, port),
{
}

proof fn proof_ashift_4k()
    ensures
        REQUIRED_ASHIFT == 12,
{
}

proof fn proof_key_len_exceeds_path_len()
    ensures
        MAX_ED25519_KEY_LEN > MAX_PATH_LEN,
{
}

} // verus!

fn main() {}
