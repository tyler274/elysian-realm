//! Wayland desktop UX assertions, shadow workflow authority rules, and
//! deterministic `M41`-`M44` regression triage.

use crate::loop_policy::DogfoodError;

/// Number of required Wayland desktop UX invariant checks.
pub const DOGFOOD_UX_REQUIRED_COUNT: u32 = 7;
/// Minimum HiDPI integer/fractional scale in percent (100%).
pub const DOGFOOD_HIDPI_MIN_SCALE_PCT: u32 = 100;
/// Maximum HiDPI scale in percent (400%).
pub const DOGFOOD_HIDPI_MAX_SCALE_PCT: u32 = 400;
/// Minimum supported VRR refresh period in nanoseconds (~1000 Hz ceiling).
pub const DOGFOOD_VRR_MIN_PERIOD_NS: u64 = 1_000_000;
/// Maximum supported VRR refresh period in nanoseconds (~24 Hz floor).
pub const DOGFOOD_VRR_MAX_PERIOD_NS: u64 = 41_666_667;
/// Maximum HDR10 mastering peak luminance in nits.
pub const DOGFOOD_HDR10_MAX_NITS: u32 = 10_000;

/// Observed desktop UX assertion state for one dogfood trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesktopUxSnapshot {
    /// Clipboard copy/paste round-trip passed.
    pub clipboard_ok: bool,
    /// Drag-and-drop transfer passed.
    pub dnd_ok: bool,
    /// XDG Desktop Portal file picker passed.
    pub portal_file_picker_ok: bool,
    /// Consent-gated XDG Desktop Portal ScreenCast passed.
    pub portal_screencast_ok: bool,
    /// Input Method Editor (IME) composition round-trip passed.
    pub ime_ok: bool,
    /// HiDPI display scaling factor in percent (`100..=400`).
    pub hidpi_scale_pct: u32,
    /// Active VRR frame period in nanoseconds.
    pub vrr_period_ns: u64,
    /// HDR10 mastering peak luminance in nits (`0` = SDR).
    pub hdr10_peak_nits: u32,
}

/// Shadow workflow integrations checked inside L1/L2 dogfood trials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowWorkflow {
    /// Antigravity editor/agent session shadow check.
    Antigravity,
    /// Zed editor shadow check.
    Zed,
    /// IronTomb issue tracker shadow check (Linear remains authoritative).
    IronTomb,
    /// ElyGit shadow check (GitHub and C `git` remain authoritative).
    ElyGit,
}

/// Authority-boundary state for one shadow workflow integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowWorkflowState {
    /// Workflow under evaluation.
    pub workflow: ShadowWorkflow,
    /// Linear remains authoritative for tickets and status.
    pub linear_authoritative: bool,
    /// GitHub and C `git` remain authoritative for refs, signing, and merges.
    pub github_and_c_git_authoritative: bool,
    /// True when shadow tool completed its non-authoritative smoke check.
    pub smoke_ok: bool,
}

/// Milestone triage bucket linking a dogfood failure to `M41`-`M44` owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegressionBucket {
    /// Boot/kernel/runtime regression (`M41`).
    M41KernelRuntime,
    /// PipeWire/audio/portal media regression (`M42`).
    M42PipeWireMedia,
    /// Cross-OS macOS/Linux/Windows compat regression (`M43`).
    M43CrossOsCompat,
    /// External corpus/UX/perf scorecard regression (`M44`).
    M44CorpusUxPerf,
}

/// Verifies all required Wayland desktop UX invariants fail-closed.
pub const fn check_desktop_ux_invariants(s: &DesktopUxSnapshot) -> Result<u32, DogfoodError> {
    if !s.clipboard_ok
        || !s.dnd_ok
        || !s.portal_file_picker_ok
        || !s.portal_screencast_ok
        || !s.ime_ok
    {
        return Err(DogfoodError::UxAssertionFailed);
    }
    if s.hidpi_scale_pct < DOGFOOD_HIDPI_MIN_SCALE_PCT
        || s.hidpi_scale_pct > DOGFOOD_HIDPI_MAX_SCALE_PCT
    {
        return Err(DogfoodError::UxAssertionFailed);
    }
    if s.vrr_period_ns < DOGFOOD_VRR_MIN_PERIOD_NS
        || s.vrr_period_ns > DOGFOOD_VRR_MAX_PERIOD_NS
        || s.hdr10_peak_nits > DOGFOOD_HDR10_MAX_NITS
    {
        return Err(DogfoodError::UxAssertionFailed);
    }
    Ok(DOGFOOD_UX_REQUIRED_COUNT)
}

/// Ensures shadow workflows never override Linear, GitHub, or C `git` authority.
pub const fn check_shadow_authority(state: &ShadowWorkflowState) -> Result<(), DogfoodError> {
    if !state.linear_authoritative || !state.github_and_c_git_authoritative || !state.smoke_ok {
        return Err(DogfoodError::ShadowAuthorityViolation);
    }
    Ok(())
}

/// Deterministically classifies a failure tag code into an `M41`-`M44` triage bucket.
#[must_use]
pub const fn triage_failure_bucket(code: u16) -> RegressionBucket {
    match code {
        0..=99 => RegressionBucket::M41KernelRuntime,
        100..=199 => RegressionBucket::M42PipeWireMedia,
        200..=299 => RegressionBucket::M43CrossOsCompat,
        _ => RegressionBucket::M44CorpusUxPerf,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::loop_policy::{
        DogfoodStage, DogfoodTrialConfig, is_transition_allowed, validate_trial_config,
    };

    #[test]
    fn trial_config_and_rollback_fsm_fail_closed() {
        let ok = DogfoodTrialConfig {
            memory_mib: 8_192,
            vcpus: 4,
            boot_timeout_secs: 90,
            build_timeout_secs: 600,
            trial_index: 1,
            pure_elysia_boot: true,
            zfs_cow_rollback: true,
            allow_host_storage_rw: false,
        };
        assert_eq!(validate_trial_config(&ok), Ok(()));
        assert_eq!(
            validate_trial_config(&DogfoodTrialConfig {
                pure_elysia_boot: false,
                ..ok
            }),
            Err(DogfoodError::PolicyViolation)
        );
        assert_eq!(
            validate_trial_config(&DogfoodTrialConfig {
                zfs_cow_rollback: false,
                ..ok
            }),
            Err(DogfoodError::PolicyViolation)
        );
        assert_eq!(
            validate_trial_config(&DogfoodTrialConfig {
                allow_host_storage_rw: true,
                ..ok
            }),
            Err(DogfoodError::PolicyViolation)
        );
        assert!(is_transition_allowed(
            DogfoodStage::UxAssert,
            DogfoodStage::Rollback
        ));
        assert!(is_transition_allowed(
            DogfoodStage::Faulted,
            DogfoodStage::Rollback
        ));
        assert!(!is_transition_allowed(
            DogfoodStage::UxAssert,
            DogfoodStage::Complete
        ));
        assert!(!is_transition_allowed(
            DogfoodStage::Faulted,
            DogfoodStage::Complete
        ));
    }

    #[test]
    fn ux_shadow_and_triage_invariants() {
        let ux = DesktopUxSnapshot {
            clipboard_ok: true,
            dnd_ok: true,
            portal_file_picker_ok: true,
            portal_screencast_ok: true,
            ime_ok: true,
            hidpi_scale_pct: 150,
            vrr_period_ns: 8_333_333,
            hdr10_peak_nits: 1_000,
        };
        assert_eq!(
            check_desktop_ux_invariants(&ux),
            Ok(DOGFOOD_UX_REQUIRED_COUNT)
        );
        assert_eq!(
            check_desktop_ux_invariants(&DesktopUxSnapshot {
                portal_screencast_ok: false,
                ..ux
            }),
            Err(DogfoodError::UxAssertionFailed)
        );
        let sw = ShadowWorkflowState {
            workflow: ShadowWorkflow::ElyGit,
            linear_authoritative: true,
            github_and_c_git_authoritative: true,
            smoke_ok: true,
        };
        assert_eq!(check_shadow_authority(&sw), Ok(()));
        assert_eq!(
            check_shadow_authority(&ShadowWorkflowState {
                github_and_c_git_authoritative: false,
                ..sw
            }),
            Err(DogfoodError::ShadowAuthorityViolation)
        );
        assert_eq!(
            triage_failure_bucket(10),
            RegressionBucket::M41KernelRuntime
        );
        assert_eq!(
            triage_failure_bucket(120),
            RegressionBucket::M42PipeWireMedia
        );
        assert_eq!(
            triage_failure_bucket(220),
            RegressionBucket::M43CrossOsCompat
        );
        assert_eq!(
            triage_failure_bucket(320),
            RegressionBucket::M44CorpusUxPerf
        );
    }
}
