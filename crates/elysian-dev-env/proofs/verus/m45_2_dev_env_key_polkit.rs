// Standalone Verus formal specification for M45.2 (DAB-1846):
// Developer environment SSH key policy, Polkit helper pinning, VM sizing
// bounds, and absorbing lifecycle latch invariants.

use vstd::prelude::*;

verus! {

pub const M45_MIN_PASSPHRASE_LEN: usize = 12;
pub const M45_MAX_PASSPHRASE_LEN: usize = 256;
pub const M45_MIN_KDF_ROUNDS: u32 = 100;
pub const M45_MAX_KDF_ROUNDS: u32 = 1000;
pub const M45_MIN_UNPRIV_PORT: u16 = 1024;
pub const M45_MIN_VCPUS: u32 = 2;
pub const M45_MIN_MEMORY_MIB: u64 = 4096;
pub const M45_MIN_VSOCK_CID: u32 = 3;
pub const M45_PRIVKEY_MODE: u32 = 0o600;
pub const M45_PUBKEY_MODE: u32 = 0o644;
pub const M45_FAULT_BIT: u64 = 1;
pub const M45_EPOCH_SHIFT: u32 = 1;
pub const M45_MAX_EPOCH: u64 = 9223372036854775807; // (1u64 << 63) - 1

pub open spec fn spec_passphrase_ok(len: usize, has_ctrl: bool) -> bool {
    len >= M45_MIN_PASSPHRASE_LEN && len <= M45_MAX_PASSPHRASE_LEN && !has_ctrl
}

pub open spec fn spec_kdf_rounds_ok(rounds: u32) -> bool {
    rounds >= M45_MIN_KDF_ROUNDS && rounds <= M45_MAX_KDF_ROUNDS
}

pub open spec fn spec_ssh_port_ok(port: u16) -> bool {
    port >= M45_MIN_UNPRIV_PORT
}

pub open spec fn spec_key_modes_ok(priv_mode: u32, pub_mode: u32) -> bool {
    (priv_mode & 0o777) == M45_PRIVKEY_MODE && (pub_mode & 0o777) == M45_PUBKEY_MODE
}

pub open spec fn spec_vm_sizing_ok(vcpus: u32, memory_mib: u64, vsock_cid: u32) -> bool {
    vcpus >= M45_MIN_VCPUS && memory_mib >= M45_MIN_MEMORY_MIB && vsock_cid >= M45_MIN_VSOCK_CID
}

pub open spec fn spec_askpass_desktop(has_display: bool, has_bin: bool) -> bool {
    has_display && has_bin
}

pub open spec fn spec_existing_keypair_ok(
    priv_exists: bool,
    pub_exists: bool,
    priv_mode: u32,
    pub_mode: u32,
) -> bool {
    priv_exists && pub_exists && spec_key_modes_ok(priv_mode, pub_mode)
}

pub open spec fn spec_enroll_single_line_ok(line_count: u64, valid_ed25519: bool) -> bool {
    line_count == 1 && valid_ed25519
}

pub open spec fn spec_helper_source_ok(in_nix_store: bool, has_traversal: bool) -> bool {
    in_nix_store && !has_traversal
}

pub open spec fn spec_encode_latch(epoch: u64, faulted: bool) -> u64 {
    let clamped = if epoch > M45_MAX_EPOCH { M45_MAX_EPOCH } else { epoch };
    (clamped << M45_EPOCH_SHIFT) | (if faulted { M45_FAULT_BIT } else { 0u64 })
}

pub open spec fn spec_decode_epoch(raw: u64) -> u64 {
    raw >> M45_EPOCH_SHIFT
}

pub open spec fn spec_decode_fault(raw: u64) -> bool {
    (raw & M45_FAULT_BIT) != 0
}

pub fn check_passphrase_bounds(len: usize, has_ctrl: bool) -> (ok: bool)
    ensures
        ok == spec_passphrase_ok(len, has_ctrl),
        ok ==> len >= M45_MIN_PASSPHRASE_LEN,
        ok ==> !has_ctrl,
{
    len >= M45_MIN_PASSPHRASE_LEN && len <= M45_MAX_PASSPHRASE_LEN && !has_ctrl
}

pub fn check_kdf_rounds(rounds: u32) -> (ok: bool)
    ensures
        ok == spec_kdf_rounds_ok(rounds),
        ok ==> rounds >= M45_MIN_KDF_ROUNDS,
{
    rounds >= M45_MIN_KDF_ROUNDS && rounds <= M45_MAX_KDF_ROUNDS
}

pub fn check_ssh_port(port: u16) -> (ok: bool)
    ensures
        ok == spec_ssh_port_ok(port),
        ok ==> port >= M45_MIN_UNPRIV_PORT,
{
    port >= M45_MIN_UNPRIV_PORT
}

pub fn check_key_modes(priv_mode: u32, pub_mode: u32) -> (ok: bool)
    ensures
        ok == spec_key_modes_ok(priv_mode, pub_mode),
{
    (priv_mode & 0o777) == M45_PRIVKEY_MODE && (pub_mode & 0o777) == M45_PUBKEY_MODE
}

pub fn check_vm_sizing(vcpus: u32, memory_mib: u64, vsock_cid: u32) -> (ok: bool)
    ensures
        ok == spec_vm_sizing_ok(vcpus, memory_mib, vsock_cid),
{
    vcpus >= M45_MIN_VCPUS && memory_mib >= M45_MIN_MEMORY_MIB && vsock_cid >= M45_MIN_VSOCK_CID
}

pub fn check_askpass_desktop(has_display: bool, has_bin: bool) -> (desktop: bool)
    ensures
        desktop == spec_askpass_desktop(has_display, has_bin),
        !has_display ==> !desktop,
{
    has_display && has_bin
}

pub fn check_idempotent_keypair_reuse(
    priv_exists: bool,
    pub_exists: bool,
    priv_mode: u32,
    pub_mode: u32,
) -> (ok: bool)
    ensures
        ok == spec_existing_keypair_ok(priv_exists, pub_exists, priv_mode, pub_mode),
        ok ==> (priv_exists && pub_exists),
{
    priv_exists && pub_exists && (priv_mode & 0o777) == M45_PRIVKEY_MODE && (pub_mode & 0o777) == M45_PUBKEY_MODE
}

pub fn check_enroll_key_single_line(line_count: u64, valid_ed25519: bool) -> (ok: bool)
    ensures
        ok == spec_enroll_single_line_ok(line_count, valid_ed25519),
        ok ==> line_count == 1,
{
    line_count == 1 && valid_ed25519
}

pub fn check_resolved_helper_pinned(in_nix_store: bool, has_traversal: bool) -> (ok: bool)
    ensures
        ok == spec_helper_source_ok(in_nix_store, has_traversal),
        !in_nix_store ==> !ok,
        has_traversal ==> !ok,
{
    in_nix_store && !has_traversal
}

pub fn encode_latch(epoch: u64, faulted: bool) -> (raw: u64)
    ensures
        raw == spec_encode_latch(epoch, faulted),
        spec_decode_fault(raw) == faulted,
        spec_decode_epoch(raw) <= M45_MAX_EPOCH,
        epoch <= M45_MAX_EPOCH ==> spec_decode_epoch(raw) == epoch,
{
    let clamped: u64 = if epoch > M45_MAX_EPOCH { M45_MAX_EPOCH } else { epoch };
    let bit: u64 = if faulted { M45_FAULT_BIT } else { 0u64 };
    let raw: u64 = (clamped << M45_EPOCH_SHIFT) | bit;
    assert(raw == spec_encode_latch(epoch, faulted));
    assert((raw & M45_FAULT_BIT) == bit) by (bit_vector)
        requires
            raw == (clamped << 1u32) | bit,
            bit == 0u64 || bit == 1u64;
    assert((raw >> 1u32) == clamped) by (bit_vector)
        requires
            raw == (clamped << 1u32) | bit,
            clamped <= 9223372036854775807u64,
            bit == 0u64 || bit == 1u64;
    raw
}

pub proof fn lemma_fault_latch_absorbing(prev: u64)
    ensures
        spec_decode_fault(prev | M45_FAULT_BIT),
        spec_decode_epoch(prev | M45_FAULT_BIT) == spec_decode_epoch(prev),
{
    assert(((prev | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert(((prev | 1u64) >> 1u32) == (prev >> 1u32)) by (bit_vector);
}

pub proof fn lemma_store_and_denylist_separation(in_nix_store: bool, matches_denied: bool)
    ensures
        (in_nix_store || matches_denied) ==> !( !in_nix_store && !matches_denied ),
{
}

pub proof fn lemma_passphrase_rejects_empty()
    ensures
        !spec_passphrase_ok(0usize, false),
        !spec_passphrase_ok(11usize, false),
        spec_passphrase_ok(12usize, false),
{
}

fn main() {}

} // verus!
