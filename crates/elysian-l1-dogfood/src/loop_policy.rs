//! Autonomous pure-Elysia L1/L2 dogfood loop policy and ZFS CoW rollback FSM.

/// Minimum guest RAM in MiB for an L1/L2 native build dogfood trial.
pub const DOGFOOD_MIN_MEMORY_MIB: u32 = 4_096;
/// Maximum vCPUs allocated to a single dogfood trial.
pub const DOGFOOD_MAX_VCPUS: u32 = 16;
/// Maximum boot-to-telemetry wait timeout in seconds.
pub const DOGFOOD_MAX_BOOT_TIMEOUT_SECS: u32 = 300;
/// Maximum native build step timeout in seconds.
pub const DOGFOOD_MAX_BUILD_TIMEOUT_SECS: u32 = 3_600;
/// Maximum consecutive dogfood trials permitted in one batch.
pub const DOGFOOD_MAX_TRIALS: u32 = 64;

/// Stages of one deterministic pure-Elysia L1/L2 dogfooding trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DogfoodStage {
    /// Initial unstarted trial on a fresh ZFS CoW clone.
    Ready,
    /// Booting `PhiLia093 -> Elysia` directly (zero Linux fallback).
    Booting,
    /// Gathering SSH/vsock boot and kernel health telemetry.
    Telemetry,
    /// Running native `Elysia`/`elysian-realm` build inside L1/L2.
    NativeBuild,
    /// Evaluating Wayland desktop UX and shadow workflow assertions.
    UxAssert,
    /// Rolling back the trial ZFS dataset to its immutable base snapshot.
    Rollback,
    /// Clean completion after rollback verified.
    Complete,
    /// Permanently faulted (requires rollback before any new trial).
    Faulted,
}

/// Errors returned by dogfood loop and UX invariant checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DogfoodError {
    /// Requested trial resources or timeouts violated bounds.
    InvalidConfig,
    /// Attempted to run a Linux fallback or skip ZFS CoW rollback.
    PolicyViolation,
    /// Illegal FSM stage transition.
    InvalidTransition,
    /// One or more required Wayland desktop UX invariants failed.
    UxAssertionFailed,
    /// Shadow workflow tried to supersede authoritative Linear/GitHub/C `git`.
    ShadowAuthorityViolation,
}

/// Configuration for one autonomous L1/L2 dogfooding trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DogfoodTrialConfig {
    /// Guest memory in MiB (`>= DOGFOOD_MIN_MEMORY_MIB`).
    pub memory_mib: u32,
    /// Guest vCPU count (`1..=DOGFOOD_MAX_VCPUS`).
    pub vcpus: u32,
    /// Boot timeout in seconds (`1..=DOGFOOD_MAX_BOOT_TIMEOUT_SECS`).
    pub boot_timeout_secs: u32,
    /// Native build timeout in seconds (`1..=DOGFOOD_MAX_BUILD_TIMEOUT_SECS`).
    pub build_timeout_secs: u32,
    /// Trial sequence index (`1..=DOGFOOD_MAX_TRIALS`).
    pub trial_index: u32,
    /// Must be `true` (zero Linux fallback in L1/L2 dogfood).
    pub pure_elysia_boot: bool,
    /// Must be `true` (deterministic ZFS CoW rollback between trials).
    pub zfs_cow_rollback: bool,
    /// Must be `false` (no network exposure outside local SSH/vsock).
    pub allow_host_storage_rw: bool,
}

/// Validates trial configuration fail-closed.
pub const fn validate_trial_config(cfg: &DogfoodTrialConfig) -> Result<(), DogfoodError> {
    if cfg.memory_mib < DOGFOOD_MIN_MEMORY_MIB
        || cfg.vcpus == 0
        || cfg.vcpus > DOGFOOD_MAX_VCPUS
        || cfg.boot_timeout_secs == 0
        || cfg.boot_timeout_secs > DOGFOOD_MAX_BOOT_TIMEOUT_SECS
        || cfg.build_timeout_secs == 0
        || cfg.build_timeout_secs > DOGFOOD_MAX_BUILD_TIMEOUT_SECS
        || cfg.trial_index == 0
        || cfg.trial_index > DOGFOOD_MAX_TRIALS
    {
        return Err(DogfoodError::InvalidConfig);
    }
    if !cfg.pure_elysia_boot || !cfg.zfs_cow_rollback || cfg.allow_host_storage_rw {
        return Err(DogfoodError::PolicyViolation);
    }
    Ok(())
}

/// Enforces strict sequential trial progression with mandatory rollback before `Complete`.
#[must_use]
pub const fn is_transition_allowed(from: DogfoodStage, to: DogfoodStage) -> bool {
    if matches!(to, DogfoodStage::Faulted) {
        return true;
    }
    matches!(
        (from, to),
        (DogfoodStage::Ready, DogfoodStage::Booting)
            | (DogfoodStage::Booting, DogfoodStage::Telemetry)
            | (DogfoodStage::Telemetry, DogfoodStage::NativeBuild)
            | (DogfoodStage::NativeBuild, DogfoodStage::UxAssert)
            | (DogfoodStage::UxAssert, DogfoodStage::Rollback)
            | (DogfoodStage::Faulted, DogfoodStage::Rollback)
            | (DogfoodStage::Rollback, DogfoodStage::Complete)
    )
}
