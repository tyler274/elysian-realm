use vstd::prelude::*;

verus! {

pub const FPGA_PAGE_SIZE: u64 = 4096;
pub const FPGA_POISON_32: u64 = 0xFFFF_FFFF;
pub const FPGA_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const FPGA_MAX_PCR_INDEX: u32 = 23;
pub const MAX_EDA_AST_DEPTH: u32 = 128;
pub const MAX_EDA_NODES: u32 = 100_000;
pub const MAX_EDA_BITVECTOR_WIDTH: u32 = 4096;
pub const MAX_EDA_INPUT_BYTES: u32 = 16 * 1024 * 1024;
pub const WATCHDOG_ARMED: u8 = 0x01;
pub const WATCHDOG_DECOUPLER_OPEN: u8 = 0x02;
pub const WATCHDOG_ROLLBACK_PENDING: u8 = 0x04;
pub const WATCHDOG_FAULT_LATCHED: u8 = 0x80;

pub open spec fn spec_dma_window_ok(
    domain_id: u32,
    base: u64,
    size: u64,
    host_base: u64,
    host_size: u64,
) -> bool {
    domain_id != 0
        && base != 0
        && size != 0
        && base != FPGA_POISON_32
        && base != FPGA_POISON_64
        && (base % FPGA_PAGE_SIZE) == 0
        && (size % FPGA_PAGE_SIZE) == 0
        && (base as int) + (size as int) <= (u64::MAX as int)
        && (host_base as int) + (host_size as int) <= (u64::MAX as int)
        && !((base as int) < (host_base as int) + (host_size as int)
            && (host_base as int) < (base as int) + (size as int))
}

pub open spec fn spec_pr_decoupler_ok(
    bridge_decoupled: bool,
    dma_quiesced: bool,
    iotlb_invalidated: bool,
    glitch_detected: bool,
) -> bool {
    bridge_decoupled && dma_quiesced && iotlb_invalidated && !glitch_detected
}

pub open spec fn spec_bitstream_trust_ok(
    magic_ok: bool,
    digest_ok: bool,
    sig_ok: bool,
    cand_epoch: u64,
    floor_epoch: u64,
    pcr_index: u32,
) -> bool {
    magic_ok && digest_ok && sig_ok && cand_epoch >= floor_epoch && pcr_index <= FPGA_MAX_PCR_INDEX
}

pub open spec fn spec_watchdog_rollback_ok(
    expired: bool,
    healthy: bool,
    rolled_back: bool,
) -> bool {
    (!expired && healthy) || rolled_back
}

pub open spec fn spec_eda_limits_ok(
    depth: u32,
    nodes: u32,
    bitwidth: u32,
    input_bytes: u32,
) -> bool {
    input_bytes <= MAX_EDA_INPUT_BYTES
        && depth <= MAX_EDA_AST_DEPTH
        && nodes <= MAX_EDA_NODES
        && bitwidth > 0
        && bitwidth <= MAX_EDA_BITVECTOR_WIDTH
}

pub open spec fn spec_state_permits_pr_arm(bits: u8) -> bool {
    (bits & (WATCHDOG_FAULT_LATCHED | WATCHDOG_ROLLBACK_PENDING | WATCHDOG_ARMED)) == 0
        && (bits & WATCHDOG_DECOUPLER_OPEN) != 0
}

pub proof fn dma_zero_domain_rejected(base: u64, size: u64, hb: u64, hs: u64)
    ensures
        !spec_dma_window_ok(0, base, size, hb, hs),
{
}

pub proof fn dma_poison_rejected(domain: u32, size: u64, hb: u64, hs: u64)
    ensures
        !spec_dma_window_ok(domain, FPGA_POISON_32, size, hb, hs),
        !spec_dma_window_ok(domain, FPGA_POISON_64, size, hb, hs),
{
}

pub proof fn dma_overflow_rejected(domain: u32, base: u64, size: u64, hb: u64, hs: u64)
    requires
        (base as int) + (size as int) > (u64::MAX as int),
    ensures
        !spec_dma_window_ok(domain, base, size, hb, hs),
{
}

pub proof fn pr_glitch_always_rejected(d: bool, q: bool, i: bool)
    ensures
        !spec_pr_decoupler_ok(d, q, i, true),
{
}

pub proof fn pr_requires_all_isolation_flags(d: bool, q: bool, i: bool, g: bool)
    requires
        !d || !q || !i || g,
    ensures
        !spec_pr_decoupler_ok(d, q, i, g),
{
}

pub proof fn bitstream_downgrade_rejected(
    magic: bool,
    digest: bool,
    sig: bool,
    cand: u64,
    floor: u64,
    pcr: u32,
)
    requires
        cand < floor,
    ensures
        !spec_bitstream_trust_ok(magic, digest, sig, cand, floor, pcr),
{
}

pub proof fn bitstream_bad_pcr_rejected(
    magic: bool,
    digest: bool,
    sig: bool,
    cand: u64,
    floor: u64,
    pcr: u32,
)
    requires
        pcr > FPGA_MAX_PCR_INDEX,
    ensures
        !spec_bitstream_trust_ok(magic, digest, sig, cand, floor, pcr),
{
}

pub proof fn watchdog_expired_requires_rollback(healthy: bool)
    ensures
        !spec_watchdog_rollback_ok(true, healthy, false),
{
}

pub proof fn eda_depth_overflow_rejected(depth: u32, nodes: u32, bw: u32, bytes: u32)
    requires
        depth > MAX_EDA_AST_DEPTH,
    ensures
        !spec_eda_limits_ok(depth, nodes, bw, bytes),
{
}

pub proof fn eda_zero_bitwidth_rejected(depth: u32, nodes: u32, bytes: u32)
    ensures
        !spec_eda_limits_ok(depth, nodes, 0, bytes),
{
}

pub proof fn latch_fault_blocks_pr_arm(bits: u8)
    requires
        (bits & WATCHDOG_FAULT_LATCHED) != 0,
    ensures
        !spec_state_permits_pr_arm(bits),
{
    assert((bits & (WATCHDOG_FAULT_LATCHED | WATCHDOG_ROLLBACK_PENDING | WATCHDOG_ARMED)) != 0) by (bit_vector)
        requires
            (bits & WATCHDOG_FAULT_LATCHED) != 0;
}

pub proof fn latch_fault_absorbing_under_or(bits: u8)
    requires
        (bits & WATCHDOG_FAULT_LATCHED) != 0,
    ensures
        ((bits | WATCHDOG_DECOUPLER_OPEN) & WATCHDOG_FAULT_LATCHED) != 0,
        ((bits | WATCHDOG_ROLLBACK_PENDING) & WATCHDOG_FAULT_LATCHED) != 0,
{
    assert(((bits | WATCHDOG_DECOUPLER_OPEN) & WATCHDOG_FAULT_LATCHED) != 0) by (bit_vector)
        requires
            (bits & WATCHDOG_FAULT_LATCHED) != 0;
    assert(((bits | WATCHDOG_ROLLBACK_PENDING) & WATCHDOG_FAULT_LATCHED) != 0) by (bit_vector)
        requires
            (bits & WATCHDOG_FAULT_LATCHED) != 0;
}

} // verus!

fn main() {}
