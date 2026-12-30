//! Pure-safe policy validation, parity accounting, and atomic fallback latch
//! for tiered Rust `uutils` coreutils replacement (`DAB-1502`).
//!
//! Zero runtime dependencies, zero `unsafe` code, and zero `stdenv` overrides.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod latch;
pub mod manifest;
pub mod policy;

pub use latch::AtomicFallbackLatch;
pub use manifest::{BaselineSummary, CaseParity, CompatDomain, check_case_parity};
pub use policy::{
    FULL_PARITY_BPS, MAX_COMPAT_CASES, MAX_FALLBACK_ENTRIES, MAX_PATH_BYTES,
    MAX_UTILITY_NAME_BYTES, MIN_PARITY_BPS, PolicyConfig, PolicyError, RolloutMode, UtilityTier,
    check_baseline_non_regression, classify_syscall_surface_safe, compute_parity_bps,
    is_nix_store_binary_path, is_safe_path_env, is_safe_utility_name, validate_fallback_list,
    validate_policy_config,
};
