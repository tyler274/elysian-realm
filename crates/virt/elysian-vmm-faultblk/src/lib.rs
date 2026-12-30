//! Pure-safe `#![no_std]` (`+ alloc`) deterministic block fault injector
//! replacing QEMU `blkdebug` (`M46.1`, `DAB-1943`).
//!
//! Composes directly with [`elysian_fault_lab`] for rule validation,
//! basis-point trigger checks, and power-cut replay verification.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod injector;
pub mod state;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use elysian_fault_lab::{
    BlkdebugOp, BlkdebugRule, FaultLabError, MAX_BLKDEBUG_RULES, MAX_ERRNO, MAX_FAULT_BUDGET,
    MAX_PROBABILITY_BPS, PowerCutPoint, should_inject_fault, validate_blkdebug_rule,
    validate_power_cut_replay,
};
pub use injector::{
    BlockDevice, FaultBlkDevice, FaultBlkError, FaultBlkRule, FaultMode, MAX_INJECTOR_RULES,
    MAX_TORN_PREFIX_BYTES, MemBlockDisk, SECTOR_SIZE, validate_fault_rule, validate_torn_prefix,
};
pub use state::{AtomicFaultBlkState, FaultBlkPhase, MAX_FAULTBLK_EPOCH};
