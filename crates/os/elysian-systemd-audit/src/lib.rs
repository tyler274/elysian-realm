//! Independent Purple-Team audit harness and provenance verifier for the
//! Milestone M47 pure-Rust systemd stack (`DAB-2007`, `DAB-1213`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod latch;
pub mod ram_gate;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use audit::{
    AuditFinding, AuditReport, M47_CRATE_NAMES, Severity, audit_dbus_and_varlink,
    audit_ffi_contracts, audit_init_pid1, audit_journal_and_logind,
    audit_provenance_and_source_hygiene, audit_sysdaemons_tmpfiles, audit_udevd,
    audit_unit_and_specifier, run_full_audit,
};
pub use latch::{
    AUDIT_COUNT_MASK, AUDIT_EPOCH_MASK, AUDIT_EPOCH_SHIFT, AUDIT_FAULT_BIT, AtomicAuditLatch,
    MAX_AUDIT_PROBES, MAX_M47_CRATES, pack_audit_latch, unpack_audit_latch, validate_audit_batch,
};
pub use ram_gate::{
    CONSTRAINED_RAM_TIERS, DEFAULT_RESERVE_PCT, EvidenceSource, M47_ZEN5_RUST_VM_HWM_KIB,
    M47_ZEN5_RUST_VM_HWM_SOURCE, RamBudgetTier, RamGateDecision, RamTierSpec,
    effective_ceiling_kib, evaluate_ram_budget,
};
