//! Clean-room `#![no_std]` autonomous pure-Elysia L1/L2 dogfooding loop,
//! desktop UX invariants, shadow workflow authority rules, and regression
//! triage (`DAB-1844`, Milestone `M45.1`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod loop_policy;
pub mod ux_triage;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use latch::{AtomicDogfoodLatch, DOGFOOD_EPOCH_SHIFT, DOGFOOD_FAULT_BIT, DOGFOOD_MAX_EPOCH};
pub use loop_policy::{
    DOGFOOD_MAX_BOOT_TIMEOUT_SECS, DOGFOOD_MAX_BUILD_TIMEOUT_SECS, DOGFOOD_MAX_TRIALS,
    DOGFOOD_MAX_VCPUS, DOGFOOD_MIN_MEMORY_MIB, DogfoodError, DogfoodStage, DogfoodTrialConfig,
    is_transition_allowed, validate_trial_config,
};
pub use ux_triage::{
    DOGFOOD_HDR10_MAX_NITS, DOGFOOD_HIDPI_MAX_SCALE_PCT, DOGFOOD_HIDPI_MIN_SCALE_PCT,
    DOGFOOD_UX_REQUIRED_COUNT, DOGFOOD_VRR_MAX_PERIOD_NS, DOGFOOD_VRR_MIN_PERIOD_NS,
    DesktopUxSnapshot, RegressionBucket, ShadowWorkflow, ShadowWorkflowState,
    check_desktop_ux_invariants, check_shadow_authority, triage_failure_bucket,
};
