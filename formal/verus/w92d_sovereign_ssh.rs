// Standalone Verus formal model for `elysian-sovereign-ssh` (`DAB-522`).
// Models RFC 4253 packet framing bounds, padding minimum, block alignment,
// Ed25519 key-only authentication policy, sequence overflow guard, auth
// attempt lockout, channel cap enforcement, and absorbing latch revocation.

use vstd::prelude::*;

verus! {

pub const SSH_MAX_PACKET_LEN: u64 = 35000;
pub const SSH_MIN_PADDING_LEN: u64 = 4;
pub const MAX_AUTH_ATTEMPTS: u8 = 4;
pub const SSH_MAX_CHANNELS: u64 = 16;
pub const REVOKED_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const AUTHENTICATED_BIT: u64 = 0x4000_0000_0000_0000u64;
pub const ACTIVE_MASK: u64 = 0x0000_0000_FFFF_FFFFu64;

pub const METHOD_PUBLICKEY: u8 = 1;
pub const METHOD_PASSWORD: u8 = 2;
pub const METHOD_KEYBOARD_INTERACTIVE: u8 = 3;
pub const METHOD_NONE: u8 = 4;

pub const ALG_ED25519: u8 = 1;
pub const ALG_RSA: u8 = 2;
pub const ALG_DSA: u8 = 3;

pub open spec fn packet_bounds_spec(
    packet_len: u64,
    pad_len: u64,
    block_size: u64,
    max_packet: u64,
) -> bool {
    block_size >= 8
        && max_packet <= SSH_MAX_PACKET_LEN
        && pad_len >= SSH_MIN_PADDING_LEN
        && packet_len <= max_packet
        && packet_len + 4 <= max_packet
        && (packet_len + 4) % (block_size as int) == 0
        && packet_len >= 1 + pad_len
}

pub open spec fn auth_method_allowed_spec(method: u8) -> bool {
    method == METHOD_PUBLICKEY
}

pub open spec fn host_or_user_key_allowed_spec(alg: u8) -> bool {
    alg == ALG_ED25519
}

pub open spec fn auth_locked_out_spec(attempts: u8) -> bool {
    attempts >= MAX_AUTH_ATTEMPTS
}

pub open spec fn can_advance_seq_spec(seq: u32) -> bool {
    seq < u32::MAX
}

pub open spec fn can_open_channel_spec(state: u64) -> bool {
    (state & REVOKED_BIT) == 0u64
        && (state & AUTHENTICATED_BIT) != 0u64
        && (state & ACTIVE_MASK) < SSH_MAX_CHANNELS
}

pub open spec fn can_reclaim_spec(state: u64) -> bool {
    (state & REVOKED_BIT) != 0u64 && (state & ACTIVE_MASK) == 0u64
}

pub proof fn proof_packet_bounds_no_overflow(
    packet_len: u64,
    pad_len: u64,
    block_size: u64,
    max_packet: u64,
)
    requires
        packet_bounds_spec(packet_len, pad_len, block_size, max_packet),
    ensures
        packet_len + 4 <= SSH_MAX_PACKET_LEN,
        pad_len >= SSH_MIN_PADDING_LEN,
        packet_len >= 5,
        (packet_len + 4) % (block_size as int) == 0,
{
}

pub proof fn proof_payload_len_non_negative(
    packet_len: u64,
    pad_len: u64,
    block_size: u64,
    max_packet: u64,
)
    requires
        packet_bounds_spec(packet_len, pad_len, block_size, max_packet),
    ensures
        (packet_len as int) - 1 - (pad_len as int) >= 0,
        (packet_len as int) - 1 - (pad_len as int) < (SSH_MAX_PACKET_LEN as int),
{
}

pub proof fn proof_password_auth_always_rejected()
    ensures
        !auth_method_allowed_spec(METHOD_PASSWORD),
        !auth_method_allowed_spec(METHOD_KEYBOARD_INTERACTIVE),
        !auth_method_allowed_spec(METHOD_NONE),
        auth_method_allowed_spec(METHOD_PUBLICKEY),
{
}

pub proof fn proof_only_ed25519_key_alg_allowed(alg: u8)
    requires
        alg != ALG_ED25519,
    ensures
        !host_or_user_key_allowed_spec(alg),
{
}

pub proof fn proof_weak_keys_rejected()
    ensures
        !host_or_user_key_allowed_spec(ALG_RSA),
        !host_or_user_key_allowed_spec(ALG_DSA),
        host_or_user_key_allowed_spec(ALG_ED25519),
{
}

pub proof fn proof_auth_lockout_monotonic(attempts: u8)
    requires
        auth_locked_out_spec(attempts),
        attempts < u8::MAX,
    ensures
        auth_locked_out_spec((attempts + 1) as u8),
{
}

pub proof fn proof_auth_lockout_at_four()
    ensures
        !auth_locked_out_spec(3),
        auth_locked_out_spec(4),
{
}

pub proof fn proof_seq_max_blocks_advance()
    ensures
        !can_advance_seq_spec(u32::MAX),
{
}

pub proof fn proof_seq_strictly_increases(seq: u32)
    requires
        can_advance_seq_spec(seq),
    ensures
        (seq as int) + 1 <= (u32::MAX as int),
        (seq as int) + 1 > (seq as int),
{
}

pub proof fn proof_revoke_is_absorbing(state: u64)
    ensures
        ((state | REVOKED_BIT) & REVOKED_BIT) != 0u64,
        !can_open_channel_spec(state | REVOKED_BIT),
{
    assert(((state | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn proof_unauth_cannot_open_channel(state: u64)
    requires
        (state & AUTHENTICATED_BIT) == 0u64,
    ensures
        !can_open_channel_spec(state),
{
}

pub proof fn proof_active_channel_blocks_reclaim(state: u64)
    requires
        (state & ACTIVE_MASK) != 0u64,
    ensures
        !can_reclaim_spec(state),
{
}

pub proof fn proof_revoked_quiescent_allows_reclaim()
    ensures
        can_reclaim_spec(REVOKED_BIT),
{
    assert((0x8000_0000_0000_0000u64 & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & 0x0000_0000_FFFF_FFFFu64) == 0u64) by (bit_vector);
}

pub proof fn proof_channel_cap_blocks_open(state: u64)
    requires
        (state & ACTIVE_MASK) == SSH_MAX_CHANNELS,
    ensures
        !can_open_channel_spec(state),
{
}

} // verus!

fn main() {}
