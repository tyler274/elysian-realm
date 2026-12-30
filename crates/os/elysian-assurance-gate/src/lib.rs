//! Pure-safe unified assurance gate aggregator and Stage-2 headless Cyrene
//! workstation readiness oracle (`DAB-414`, `DAB-659`).
//!
//! - [`domains`]: Fail-closed aggregation across all 11 required assurance
//!   domains, distinguishing `Pass`, `Fail`, and `HardwareBlocked(ticket)`
//!   without ever conflating `HardwareBlocked` with `Pass`.
//! - [`cyrene`]: Stage-2 headless Cyrene workstation readiness contract with
//!   PCI/MMIO all-ones poison rejection (`DAB-1213`).
//! - [`latch`]: Lock-free single-word absorbing release-gate seal latch
//!   verified under Loom DPOR.
//! - [`report`]: Deterministic canonical `elyos-assurance-gate/v1` JSON report
//!   emitter with strict RFC 8259 string escaping.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cyrene;
pub mod domains;
pub mod latch;
pub mod report;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use cyrene::{
    CyreneFailure, CyreneReadiness, CyreneWorkstationProfile, MIN_CYRENE_MEM_GIB,
    MIN_CYRENE_POOL_GIB, MMIO_POISON_32, PCI_VENDOR_POISON_16, evaluate_cyrene_stage2,
};
pub use domains::{
    ALL_DOMAINS_MASK, AssuranceDomain, DomainEntry, DomainVerdict, GateAggregation, GateError,
    REQUIRED_DOMAIN_COUNT, ReleaseGateDecision, aggregate_release_gate, classify_gate_decision,
    is_valid_ticket_id,
};
pub use latch::{
    AtomicGateLatch, GateLatchSnapshot, MAX_EPOCH, pack_gate_latch, unpack_gate_latch,
};
pub use report::{
    REPORT_SCHEMA, REPORT_SCHEMA_VERSION, escape_json_str, render_assurance_gate_json,
};
