//! Verus formal invariants for Wave 73 Track 73I (`DAB-1284`, `DAB-1033`, `DAB-1025`):
//! - Whispersync cues are strictly ordered and non-overlapping.
//! - Unnormalized stem mixer gains never exceed unity (`10_000` bps).
//! - Studio non-headless GPU backends require explicit opt-in and forbid host display sockets.
//! - Proof telemetry feeds fail closed unless `verus_errors == 0`, `kani_assumes == 0`, `miri_leaks == 0`.

use vstd::prelude::*;

verus! {

pub const MAX_STEMS: usize = 8;
pub const MAX_GAIN_BPS: u16 = 10_000;
pub const STUDIO_SCHEMA_VERSION: u32 = 1;
pub const MAX_STUDIO_FPS: u32 = 240;

pub open spec fn spec_two_cues_valid(s0: u64, e0: u64, s1: u64, e1: u64, total: u64) -> bool {
    total > 0 && e0 > s0 && s1 >= e0 && e1 > s1 && e1 <= total
}

pub proof fn lemma_two_cues_strictly_ordered(s0: u64, e0: u64, s1: u64, e1: u64, total: u64)
    requires
        spec_two_cues_valid(s0, e0, s1, e1, total),
    ensures
        s0 < e0,
        e0 <= s1,
        s1 < e1,
        s0 < e1,
        e1 <= total,
{
}

pub open spec fn spec_two_stems_ok(g0: u16, g1: u16, normalized: bool) -> bool {
    g0 <= MAX_GAIN_BPS && g1 <= MAX_GAIN_BPS && (normalized || ((g0 as u32) + (g1 as u32) <= MAX_GAIN_BPS as u32))
}

pub proof fn lemma_unnormalized_stems_no_clip(g0: u16, g1: u16)
    requires
        spec_two_stems_ok(g0, g1, false),
    ensures
        (g0 as u32) + (g1 as u32) <= MAX_GAIN_BPS as u32,
{
}

pub open spec fn spec_studio_ok(
    schema_version: u32,
    is_headless: bool,
    gpu_opt_in: bool,
    allow_host_display_socket: bool,
    fps: u32,
) -> bool {
    schema_version == STUDIO_SCHEMA_VERSION
        && !allow_host_display_socket
        && (is_headless || gpu_opt_in)
        && fps >= 1
        && fps <= MAX_STUDIO_FPS
}

pub proof fn lemma_non_headless_requires_opt_in(
    schema_version: u32,
    gpu_opt_in: bool,
    allow_host_display_socket: bool,
    fps: u32,
)
    requires
        spec_studio_ok(schema_version, false, gpu_opt_in, allow_host_display_socket, fps),
    ensures
        gpu_opt_in,
        !allow_host_display_socket,
{
}

pub open spec fn spec_telemetry_ok(
    verus_verified: u32,
    verus_errors: u32,
    kani_verified: u32,
    kani_assumes: u32,
    miri_leaks: u32,
) -> bool {
    verus_verified > 0
        && verus_errors == 0
        && kani_verified > 0
        && kani_assumes == 0
        && miri_leaks == 0
}

pub proof fn lemma_telemetry_rejects_any_defect(
    verus_verified: u32,
    verus_errors: u32,
    kani_verified: u32,
    kani_assumes: u32,
    miri_leaks: u32,
)
    ensures
        (verus_errors > 0 || kani_assumes > 0 || miri_leaks > 0)
            ==> !spec_telemetry_ok(verus_verified, verus_errors, kani_verified, kani_assumes, miri_leaks),
{
}

fn main() {}

} // verus!
