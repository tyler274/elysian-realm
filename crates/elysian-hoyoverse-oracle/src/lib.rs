//! Clean-room pure-safe `#![no_std]` HoYoverse / AAGL Windows compatibility
//! oracle covering Cyrene's 6 launcher profiles, Mode 1 synthetic checks,
//! Mode 2 confined black-box sandbox policy, and authentic `M7.15` integrity
//! enforcement (`DAB-1861`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod external;
pub mod latch;
pub mod profiles;
pub mod synthetic;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use external::{ExternalPrefixConfig, Mode2Status, evaluate_mode2_prefix};
pub use latch::{
    AtomicOracleLatch, ORACLE_FAULT_BIT, ORACLE_INTEGRITY_OK_BIT, ORACLE_MODE1_DONE_BIT,
    ORACLE_MODE2_ARMED_BIT, ORACLE_PROFILES_MASK,
};
pub use profiles::{
    ALL_PROFILES, CACHE_ROOT_PREFIX, IntegrityCheck, LAUNCHER_PROFILE_COUNT, LauncherProfile,
    LauncherSpec, OracleError, ZFS_PREFIX_ROOT, launcher_spec, parse_launcher_slug,
    validate_cache_path, validate_integrity_policy, validate_zfs_prefix_policy,
};
pub use synthetic::{
    MAX_DUALSENSE_QUEUE, MAX_DUALSENSE_REPORT_BYTES, MAX_HDR10_NITS, MAX_QUANTUM_US, MAX_VEH_DEPTH,
    MAX_VRR_HZ, MAX_WAIT_OBJECTS, MIN_VRR_HZ, Mode1CheckResult, Mode1Report, USER_VA_LIMIT_48,
    run_mode1_synthetic_suite,
};
