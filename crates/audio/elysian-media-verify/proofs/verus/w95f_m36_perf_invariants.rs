use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w95f-m36-perf.toml (binding = "model-bound").
pub const MAX_SAMPLE_RATE_HZ: u32 = 384_000;

pub const MAX_CONCURRENT_JOBS: u16 = 8;
pub const MAX_JOB_TIMEOUT_SECS: u32 = 7_200;
pub const MAX_LINK_FLAPS: u32 = 8;
pub const FULL_PASS_BPS: u32 = 10_000;
pub const MAX_BURST_SIZE: usize = 5;
pub const MAX_RETRY_AFTER_SECS: u64 = 3_600;
pub const MIN_TOKEN_LEN: usize = 8;
pub const MAX_TOKEN_LEN: usize = 256;
pub const MAX_BOOT_SLOT: u16 = 255;
pub const MAX_ZFS_GEN: u64 = 1_000_000;

pub const MCP_HOST_ONLY_CAPS: u32 = 0b0111;
pub const NOBODY_UID: u32 = 65_534;
pub const RDMA_PERM_READ: u8 = 1 << 0;
pub const RDMA_PERM_WRITE: u8 = 1 << 1;

pub open spec fn spec_speedup_bps(base_us: nat, cand_us: nat) -> nat
    recommends cand_us > 0,
{
    (base_us * (FULL_PASS_BPS as nat)) / cand_us
}

pub open spec fn spec_quantum_frames_2ms(rate_hz: nat) -> nat {
    (rate_hz * 2nat) / 1000nat
}

pub open spec fn spec_token_len_ok(len: usize) -> bool {
    MIN_TOKEN_LEN <= len && len <= MAX_TOKEN_LEN
}

pub proof fn lemma_rt_audio_rates_and_2ms_quanta()
    ensures
        48_000u32 <= MAX_SAMPLE_RATE_HZ,
        96_000u32 <= MAX_SAMPLE_RATE_HZ,
        192_000u32 <= MAX_SAMPLE_RATE_HZ,
        spec_quantum_frames_2ms(48_000nat) == 96nat,
        spec_quantum_frames_2ms(96_000nat) == 192nat,
        spec_quantum_frames_2ms(192_000nat) == 384nat,
{
}

pub proof fn lemma_speedup_parity_and_monotonic(base: nat, cand_a: nat, cand_b: nat)
    requires
        0 < cand_a,
        cand_a <= cand_b,
    ensures
        spec_speedup_bps(cand_a, cand_a) == (FULL_PASS_BPS as nat),
        spec_speedup_bps(base, cand_a) >= spec_speedup_bps(base, cand_b),
{
    assert(((cand_a * 10_000nat) / cand_a) == 10_000nat) by (nonlinear_arith)
        requires cand_a > 0;
    assert(((base * 10_000nat) / cand_a) >= ((base * 10_000nat) / cand_b)) by (nonlinear_arith)
        requires 0 < cand_a, cand_a <= cand_b;
}

pub proof fn lemma_m36_measured_icd_speedups()
    ensures
        spec_speedup_bps(80_880nat, 45_550nat) == 17_756nat,
        spec_speedup_bps(189_280nat, 119_760nat) == 15_804nat,
        spec_speedup_bps(80_880nat, 45_550nat) > (FULL_PASS_BPS as nat),
        spec_speedup_bps(189_280nat, 119_760nat) > (FULL_PASS_BPS as nat),
{
}

pub proof fn lemma_m32_perm_bits_and_caps_disjoint()
    ensures
        (RDMA_PERM_READ & RDMA_PERM_WRITE) == 0u8,
        (RDMA_PERM_READ | RDMA_PERM_WRITE) == 3u8,
        (MCP_HOST_ONLY_CAPS & 0b1000u32) == 0u32,
        NOBODY_UID == 65_534u32,
{
    assert(((1u8 << 0u8) & (1u8 << 1u8)) == 0u8) by (bit_vector);
    assert(((1u8 << 0u8) | (1u8 << 1u8)) == 3u8) by (bit_vector);
    assert((0b0111u32 & 0b1000u32) == 0u32) by (bit_vector);
}

pub proof fn lemma_m35_hardening_bounds(
    jobs: u16,
    timeout: u32,
    flaps: u32,
    burst: usize,
    retry_secs: u64,
    tok_len: usize,
    slot: u16,
    zfs_gen: u64,
)
    requires
        jobs <= MAX_CONCURRENT_JOBS,
        timeout <= MAX_JOB_TIMEOUT_SECS,
        flaps <= MAX_LINK_FLAPS,
        burst <= MAX_BURST_SIZE,
        retry_secs <= MAX_RETRY_AFTER_SECS,
        spec_token_len_ok(tok_len),
        slot <= MAX_BOOT_SLOT,
        zfs_gen <= MAX_ZFS_GEN,
    ensures
        jobs <= 8u16,
        timeout <= 7_200u32,
        flaps <= 8u32,
        burst <= 5usize,
        retry_secs <= 3_600u64,
        8usize <= tok_len && tok_len <= 256usize,
        slot <= 255u16,
        zfs_gen <= 1_000_000u64,
{
}

fn main() {}

} // verus!
