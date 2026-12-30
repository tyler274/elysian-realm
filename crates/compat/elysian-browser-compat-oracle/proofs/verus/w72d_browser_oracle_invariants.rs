//! Verus invariants for Wave 72D browser & Electron sandbox, JIT W^X,
//! Wayland/DMABUF, CDP, and `zswap` pressure oracle (`DAB-273`, `DAB-268`, `DAB-253`).

use vstd::prelude::*;

verus! {

pub const MAX_JIT_EPOCH: u64 = 0x3FFF_FFFF_FFFF_FFFF;
pub const MAX_FRAME_WIDTH: u32 = 16_384;
pub const MAX_FRAME_HEIGHT: u32 = 16_384;
pub const MAX_DMABUF_SIZE_BYTES: u64 = 268_435_456;
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_ZSWAP_RATIO_BPS: u32 = 10_000;
pub const HIGH_PRESSURE_BPS: u32 = 7_500;
pub const CRITICAL_PRESSURE_BPS: u32 = 9_000;

pub open spec fn spec_wx_ok(strict_wx: bool, rw_active: bool, rx_active: bool) -> bool {
    strict_wx && !(rw_active && rx_active)
}

pub proof fn lemma_rwx_always_rejected(strict_wx: bool)
    ensures
        !spec_wx_ok(strict_wx, true, true),
{
}

pub open spec fn spec_pack_jit(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_JIT_EPOCH) << 2u64) | ((state as u64) & 3u64)
}

pub proof fn lemma_jit_pack_roundtrip(state: u8, epoch: u64)
    requires
        state <= 3u8,
        epoch <= MAX_JIT_EPOCH,
    ensures
        (spec_pack_jit(state, epoch) & 3u64) == (state as u64),
        (spec_pack_jit(state, epoch) >> 2u64) == epoch,
{
    assert(
        ((((epoch & 0x3FFF_FFFF_FFFF_FFFFu64) << 2u64) | ((state as u64) & 3u64)) & 3u64)
            == (state as u64)
    ) by (bit_vector)
        requires state <= 3u8, epoch <= 0x3FFF_FFFF_FFFF_FFFFu64;
    assert(
        ((((epoch & 0x3FFF_FFFF_FFFF_FFFFu64) << 2u64) | ((state as u64) & 3u64)) >> 2u64)
            == epoch
    ) by (bit_vector)
        requires state <= 3u8, epoch <= 0x3FFF_FFFF_FFFF_FFFFu64;
}

pub open spec fn spec_cdp_allowed(
    loopback_only: bool,
    auth_token: bool,
    wildcard_origin: bool,
    input_req: bool,
    hitl_ok: bool,
    origin_verified: bool,
) -> bool {
    loopback_only
        && auth_token
        && !wildcard_origin
        && (!input_req || (hitl_ok && origin_verified))
}

pub proof fn lemma_cdp_input_requires_hitl_and_origin(
    loopback_only: bool,
    auth_token: bool,
    wildcard_origin: bool,
    hitl_ok: bool,
    origin_verified: bool,
)
    ensures
        spec_cdp_allowed(loopback_only, auth_token, wildcard_origin, true, hitl_ok, origin_verified)
            ==> (loopback_only && auth_token && !wildcard_origin && hitl_ok && origin_verified),
{
}

pub open spec fn spec_dmabuf_fence_ok(fence: u64) -> bool {
    fence != 0u64 && fence != MMIO_POISON_64
}

pub proof fn lemma_poison_fence_rejected()
    ensures
        !spec_dmabuf_fence_ok(0u64),
        !spec_dmabuf_fence_ok(MMIO_POISON_64),
{
}

pub open spec fn spec_used_bps(used: u64, total: u64) -> int {
    if total == 0u64 {
        MAX_ZSWAP_RATIO_BPS as int
    } else {
        let raw = ((used as int) * (MAX_ZSWAP_RATIO_BPS as int)) / (total as int);
        if raw > (MAX_ZSWAP_RATIO_BPS as int) {
            MAX_ZSWAP_RATIO_BPS as int
        } else {
            raw
        }
    }
}

pub proof fn lemma_used_bps_bounded(used: u64, total: u64)
    ensures
        0 <= spec_used_bps(used, total) <= (MAX_ZSWAP_RATIO_BPS as int),
{
    if total > 0u64 {
        assert((used as int) * (MAX_ZSWAP_RATIO_BPS as int) >= 0) by (nonlinear_arith)
            requires used >= 0u64;
        assert(((used as int) * (MAX_ZSWAP_RATIO_BPS as int)) / (total as int) >= 0)
            by (nonlinear_arith)
            requires used >= 0u64, total > 0u64;
    }
}

} // verus!

fn main() {}
