//! Pure-safe `#![no_std]` (`+ alloc`) adversarial FPGA fabric and EDA frontend
//! security auditor (`DAB-1436`, `M24.5`, `DAB-1213`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use latch::{
    AtomicFpgaWatchdogLatch, WATCHDOG_ARMED, WATCHDOG_DECOUPLER_OPEN, WATCHDOG_FAULT_LATCHED,
    WATCHDOG_ROLLBACK_PENDING, state_permits_pr_arm,
};
pub use policy::{
    FPGA_MAX_PCR_INDEX, FPGA_PAGE_SIZE, FPGA_POISON_32, FPGA_POISON_64, FpgaEdaAuditDeny,
    MAX_EDA_AST_DEPTH, MAX_EDA_BITVECTOR_WIDTH, MAX_EDA_INPUT_BYTES, MAX_EDA_NODES,
    audit_adversarial_eda_payload, audit_bitstream_trust, audit_eda_parse_limits,
    audit_fpga_dma_window, audit_pr_decoupler_gate, audit_watchdog_rollback,
};
