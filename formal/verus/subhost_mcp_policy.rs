// Wave 80 Track 80C (DAB-1477, M28.3):
// Verus unbounded formal invariants for elysian-subhost-mcp capability lattice,
// transport addressing bounds, frame length safety, monotonic anti-replay
// nonces, and absorbing kill-switch bit-packing.
//
// Verify standalone:
//   verus formal/verus/subhost_mcp_policy.rs
// Zero escapes (no admit, assume, assume_specification, external_body, exec_funs_unverified).

use vstd::prelude::*;

verus! {

pub const CAP_HOST_STORAGE_MUTATE: u64 = 0x8000_0000_0000_0000;
pub const ALLOWED_CAP_MASK: u64 = 0x1FF;
pub const ROLE_MASK_HOST_ANTIGRAVITY: u64 = 0x1FF;
pub const ROLE_MASK_CI_RUNNER: u64 = 0xDF;
pub const ROLE_MASK_SUBHOST_AGENT: u64 = 0x73;
pub const MAX_FRAME_BYTES: u64 = 65_536;
pub const FRAME_HEADER_BYTES: u64 = 4;
pub const VSOCK_MIN_GUEST_CID: u32 = 3;
pub const VSOCK_CID_ANY: u32 = 0xFFFF_FFFF;
pub const VSOCK_PORT_MIN: u32 = 1024;
pub const VSOCK_PORT_MAX: u32 = 65_535;
pub const KILL_BIT: u64 = 0x8000_0000_0000_0000;
pub const MAX_CONCURRENT_SESSIONS: u64 = 16;

pub open spec fn authorized_spec(
    is_auth: bool,
    role_max: u64,
    granted: u64,
    required: u64,
) -> bool {
    is_auth
        && role_max != 0
        && (granted & CAP_HOST_STORAGE_MUTATE) == 0
        && (granted & !ALLOWED_CAP_MASK) == 0
        && (granted & !role_max) == 0
        && (granted & required) != 0
}

pub open spec fn valid_vsock_spec(cid: u32, port: u32) -> bool {
    cid >= VSOCK_MIN_GUEST_CID
        && cid != VSOCK_CID_ANY
        && port >= VSOCK_PORT_MIN
        && port <= VSOCK_PORT_MAX
}

pub open spec fn valid_frame_len_spec(payload_len: u64) -> bool {
    payload_len > 0 && payload_len <= MAX_FRAME_BYTES
}

pub open spec fn valid_nonce_step_spec(last_nonce: u64, next_nonce: u64) -> bool {
    next_nonce != 0 && next_nonce != 0xFFFF_FFFF_FFFF_FFFFu64 && next_nonce > last_nonce
}

/// 1. CAP_HOST_STORAGE_MUTATE is strictly outside ALLOWED_CAP_MASK.
proof fn proof_host_storage_mutate_outside_allowed()
    ensures
        (CAP_HOST_STORAGE_MUTATE & ALLOWED_CAP_MASK) == 0u64,
{
    assert((0x8000_0000_0000_0000u64 & 0x1FFu64) == 0u64) by (bit_vector);
}

/// 2. Every authorized call excludes CAP_HOST_STORAGE_MUTATE and unknown bits.
proof fn proof_authorized_excludes_forbidden_bits(
    is_auth: bool,
    role_max: u64,
    granted: u64,
    required: u64,
)
    requires
        authorized_spec(is_auth, role_max, granted, required),
    ensures
        is_auth,
        (granted & CAP_HOST_STORAGE_MUTATE) == 0u64,
        (granted & !ALLOWED_CAP_MASK) == 0u64,
        (granted & required) != 0u64,
{
}

/// 3. Anonymous principal (role_max == 0) is never authorized.
proof fn proof_anonymous_never_authorized(is_auth: bool, granted: u64, required: u64)
    ensures
        !authorized_spec(is_auth, 0u64, granted, required),
{
}

/// 4. Unauthenticated callers are never authorized regardless of role or caps.
proof fn proof_unauthenticated_never_authorized(role_max: u64, granted: u64, required: u64)
    ensures
        !authorized_spec(false, role_max, granted, required),
{
}

/// 5. CI runner role ceiling strictly forbids CAP_FAULT_INJECT (bit 8) and CAP_FILE_WRITE (bit 5).
proof fn proof_ci_runner_ceiling_forbids_fault_and_write()
    ensures
        (ROLE_MASK_CI_RUNNER & (1u64 << 8)) == 0u64,
        (ROLE_MASK_CI_RUNNER & (1u64 << 5)) == 0u64,
        (ROLE_MASK_CI_RUNNER & !ALLOWED_CAP_MASK) == 0u64,
{
    assert((0xDFu64 & (1u64 << 8)) == 0u64) by (bit_vector);
    assert((0xDFu64 & (1u64 << 5)) == 0u64) by (bit_vector);
    assert((0xDFu64 & !0x1FFu64) == 0u64) by (bit_vector);
}

/// 6. Subhost agent role ceiling strictly forbids snapshot manage (bit 3), VM lifecycle (bit 7), and fault inject (bit 8).
proof fn proof_subhost_agent_ceiling_restricted()
    ensures
        (ROLE_MASK_SUBHOST_AGENT & (1u64 << 3)) == 0u64,
        (ROLE_MASK_SUBHOST_AGENT & (1u64 << 7)) == 0u64,
        (ROLE_MASK_SUBHOST_AGENT & (1u64 << 8)) == 0u64,
        (ROLE_MASK_SUBHOST_AGENT & !ALLOWED_CAP_MASK) == 0u64,
{
    assert((0x73u64 & (1u64 << 3)) == 0u64) by (bit_vector);
    assert((0x73u64 & (1u64 << 7)) == 0u64) by (bit_vector);
    assert((0x73u64 & (1u64 << 8)) == 0u64) by (bit_vector);
    assert((0x73u64 & !0x1FFu64) == 0u64) by (bit_vector);
}

/// 7. Valid vsock peers exclude hypervisor (0), local (1), host (2), and wildcard (u32::MAX).
proof fn proof_vsock_excludes_reserved_cids(cid: u32, port: u32)
    requires
        valid_vsock_spec(cid, port),
    ensures
        cid != 0u32,
        cid != 1u32,
        cid != 2u32,
        cid != VSOCK_CID_ANY,
{
}

/// 8. Valid vsock ports lie strictly inside non-privileged 16-bit range.
proof fn proof_vsock_port_non_privileged(cid: u32, port: u32)
    requires
        valid_vsock_spec(cid, port),
    ensures
        port >= 1024u32,
        port <= 65_535u32,
{
}

/// 9. Frame total byte length never overflows u64 when payload length is valid.
proof fn proof_frame_total_no_overflow(payload_len: u64)
    requires
        valid_frame_len_spec(payload_len),
    ensures
        payload_len + FRAME_HEADER_BYTES <= 65_540u64,
        payload_len + FRAME_HEADER_BYTES > FRAME_HEADER_BYTES,
{
}

/// 10. Zero-length and oversized frames are strictly rejected.
proof fn proof_invalid_frame_lengths_rejected(payload_len: u64)
    requires
        payload_len == 0u64 || payload_len > MAX_FRAME_BYTES,
    ensures
        !valid_frame_len_spec(payload_len),
{
}

/// 11. Anti-replay nonce progression is strictly increasing and transitive.
proof fn proof_nonce_progression_strictly_monotonic(n0: u64, n1: u64, n2: u64)
    requires
        valid_nonce_step_spec(n0, n1),
        valid_nonce_step_spec(n1, n2),
    ensures
        n2 > n0,
        n1 != n0,
        n2 != n1,
{
}

/// 12. Kill-switch MSB is disjoint from all valid session counts (0..=MAX_CONCURRENT_SESSIONS).
proof fn proof_kill_bit_disjoint_from_session_count(active: u64)
    requires
        active <= MAX_CONCURRENT_SESSIONS,
    ensures
        (active & KILL_BIT) == 0u64,
        ((active | KILL_BIT) & !KILL_BIT) == active,
        ((active | KILL_BIT) & KILL_BIT) == KILL_BIT,
{
    assert((active & 0x8000_0000_0000_0000u64) == 0u64) by (bit_vector)
        requires
            active <= 16u64;
    assert(((active | 0x8000_0000_0000_0000u64) & !0x8000_0000_0000_0000u64) == active) by (bit_vector)
        requires
            active <= 16u64;
    assert(((active | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) == 0x8000_0000_0000_0000u64) by (bit_vector)
        requires
            active <= 16u64;
}

/// 13. Decrementing active sessions never clears an already-set kill bit.
proof fn proof_kill_bit_absorbing_on_end_session(active: u64)
    requires
        active >= 1u64,
        active <= MAX_CONCURRENT_SESSIONS,
    ensures
        (((active | KILL_BIT) & KILL_BIT) | (active - 1) as u64) & KILL_BIT == KILL_BIT,
{
    assert(((((active | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) | sub(active, 1u64)) & 0x8000_0000_0000_0000u64) == 0x8000_0000_0000_0000u64) by (bit_vector)
        requires
            active >= 1u64,
            active <= 16u64;
}

/// 14. Authorized requests cannot grant more privileges than the caller's role ceiling.
proof fn proof_no_privilege_escalation(
    is_auth: bool,
    role_max: u64,
    granted: u64,
    required: u64,
)
    requires
        authorized_spec(is_auth, role_max, granted, required),
    ensures
        (granted | role_max) == role_max,
{
    assert(((granted & !role_max) == 0u64) ==> ((granted | role_max) == role_max)) by (bit_vector);
}

/// 15. Trip is idempotent on kill-switch state.
proof fn proof_kill_trip_idempotent(state: u64)
    ensures
        ((state | KILL_BIT) | KILL_BIT) == (state | KILL_BIT),
{
    assert(((state | 0x8000_0000_0000_0000u64) | 0x8000_0000_0000_0000u64) == (state | 0x8000_0000_0000_0000u64)) by (bit_vector);
}

fn main() {}

} // verus!
