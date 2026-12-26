//! Zero-`kani::assume` CBMC verification harnesses for `elysian-fpga-eda-audit`.

use crate::latch::{
    WATCHDOG_ARMED, WATCHDOG_DECOUPLER_OPEN, WATCHDOG_FAULT_LATCHED, WATCHDOG_ROLLBACK_PENDING,
    state_permits_pr_arm,
};
use crate::policy::{
    FPGA_MAX_PCR_INDEX, MAX_EDA_AST_DEPTH, MAX_EDA_BITVECTOR_WIDTH, MAX_EDA_INPUT_BYTES,
    MAX_EDA_NODES, audit_bitstream_trust, audit_eda_parse_limits, audit_fpga_dma_window,
    audit_pr_decoupler_gate, audit_watchdog_rollback,
};

#[kani::proof]
fn kani_fpga_dma_window_blocks_zero_domain_and_poison() {
    let domain: u32 = kani::any();
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let host_base: u64 = kani::any();
    let host_size: u64 = kani::any();
    let res = audit_fpga_dma_window(domain, base, size, host_base, host_size);
    if domain == 0 || base == 0 || size == 0 {
        assert!(res.is_err());
    }
    if base.checked_add(size).is_none() {
        assert!(res.is_err());
    }
}

#[kani::proof]
fn kani_pr_decoupler_gate_exact() {
    let decoupled: bool = kani::any();
    let quiesced: bool = kani::any();
    let invalidated: bool = kani::any();
    let glitch: bool = kani::any();
    let res = audit_pr_decoupler_gate(decoupled, quiesced, invalidated, glitch);
    assert_eq!(res.is_ok(), decoupled && quiesced && invalidated && !glitch);
}

#[kani::proof]
fn kani_bitstream_trust_exact() {
    let magic: bool = kani::any();
    let digest: bool = kani::any();
    let sig: bool = kani::any();
    let cand: u64 = kani::any();
    let floor: u64 = kani::any();
    let pcr: u32 = kani::any();
    let res = audit_bitstream_trust(magic, digest, sig, cand, floor, pcr);
    assert_eq!(
        res.is_ok(),
        magic && digest && sig && cand >= floor && pcr <= FPGA_MAX_PCR_INDEX
    );
}

#[kani::proof]
fn kani_watchdog_rollback_exact() {
    let expired: bool = kani::any();
    let healthy: bool = kani::any();
    let rolled_back: bool = kani::any();
    let res = audit_watchdog_rollback(expired, healthy, rolled_back);
    assert_eq!(res.is_ok(), (!expired && healthy) || rolled_back);
}

#[kani::proof]
fn kani_eda_parse_limits_exact() {
    let depth: u32 = kani::any();
    let nodes: u32 = kani::any();
    let bw: u32 = kani::any();
    let bytes: u32 = kani::any();
    let res = audit_eda_parse_limits(depth, nodes, bw, bytes);
    let expected = depth <= MAX_EDA_AST_DEPTH
        && nodes <= MAX_EDA_NODES
        && bw > 0
        && bw <= MAX_EDA_BITVECTOR_WIDTH
        && bytes <= MAX_EDA_INPUT_BYTES;
    assert_eq!(res.is_ok(), expected);
}

#[kani::proof]
fn kani_watchdog_latch_arm_table_exact() {
    let bits: u8 = kani::any();
    let allow = state_permits_pr_arm(bits);
    let blocked =
        (bits & (WATCHDOG_FAULT_LATCHED | WATCHDOG_ROLLBACK_PENDING | WATCHDOG_ARMED)) != 0;
    let open = (bits & WATCHDOG_DECOUPLER_OPEN) != 0;
    assert_eq!(allow, !blocked && open);
}
