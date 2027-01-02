//! Variable Refresh Rate (VRR / Adaptive Sync) and LFC deadline pacer.

use crate::KmsError;

/// Maximum integer frame multiplier allowed for Low Framerate Compensation.
pub const MAX_LFC_MULTIPLIER: u32 = 4;

/// Configuration describing a CRTC's VRR and LFC pacing envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrrConfig {
    /// Whether Adaptive Sync / VRR is currently active on the CRTC.
    pub enabled: bool,
    /// Minimum supported refresh rate in millihertz (for example `48_000`).
    pub min_refresh_mhz: u32,
    /// Maximum supported refresh rate in millihertz (for example `240_000`).
    pub max_refresh_mhz: u32,
    /// Whether Low Framerate Compensation frame doubling/tripling is supported.
    pub lfc_supported: bool,
    /// Safety margin subtracted from the vblank deadline in nanoseconds.
    pub safety_margin_ns: u64,
}

impl VrrConfig {
    /// Validates VRR frequency bounds.
    pub fn validate(&self) -> Result<(), KmsError> {
        if self.min_refresh_mhz == 0
            || self.max_refresh_mhz == 0
            || self.min_refresh_mhz > self.max_refresh_mhz
            || self.max_refresh_mhz > 1_000_000
        {
            return Err(KmsError::InvalidMode);
        }
        Ok(())
    }
}

/// Paced frame timing decision emitted by [`plan_vrr_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrrPlan {
    /// Effective scanout duration per physical refresh in nanoseconds.
    pub target_frame_ns: u64,
    /// Number of physical refreshes per presented frame (`1` without LFC).
    pub multiplier: u32,
    /// Nominal absolute vblank deadline timestamp in nanoseconds.
    pub vblank_deadline_ns: u64,
    /// Latest timestamp at which the atomic flip should be submitted.
    pub flip_before_ns: u64,
    /// Whether LFC multiplication was applied.
    pub used_lfc: bool,
    /// Whether asynchronous tearing flip is allowed for this commit.
    pub tearing_allowed: bool,
}

/// Plans the next frame deadline using VRR envelope clamping and optional LFC.
pub fn plan_vrr_frame(
    cfg: &VrrConfig,
    base_refresh_mhz: u32,
    now_ns: u64,
    desired_frame_ns: u64,
    allow_tearing: bool,
) -> Result<VrrPlan, KmsError> {
    cfg.validate()?;
    if base_refresh_mhz == 0 || base_refresh_mhz > 1_000_000 {
        return Err(KmsError::InvalidMode);
    }

    let base_frame_ns = 1_000_000_000_000u64 / u64::from(base_refresh_mhz);
    let min_frame_ns = 1_000_000_000_000u64 / u64::from(cfg.max_refresh_mhz);
    let max_frame_ns = 1_000_000_000_000u64 / u64::from(cfg.min_refresh_mhz);

    let (target_frame_ns, multiplier, used_lfc) = if !cfg.enabled {
        (base_frame_ns, 1, false)
    } else if desired_frame_ns <= min_frame_ns {
        (min_frame_ns, 1, false)
    } else if desired_frame_ns <= max_frame_ns {
        (desired_frame_ns, 1, false)
    } else if cfg.lfc_supported {
        let mut chosen_mult = MAX_LFC_MULTIPLIER;
        for m in 2..=MAX_LFC_MULTIPLIER {
            if desired_frame_ns / u64::from(m) <= max_frame_ns {
                chosen_mult = m;
                break;
            }
        }
        let divided = (desired_frame_ns / u64::from(chosen_mult)).clamp(min_frame_ns, max_frame_ns);
        (divided, chosen_mult, true)
    } else {
        (max_frame_ns, 1, false)
    };

    let vblank_deadline_ns = now_ns.saturating_add(target_frame_ns);
    let flip_before_ns = vblank_deadline_ns.saturating_sub(cfg.safety_margin_ns);

    Ok(VrrPlan {
        target_frame_ns,
        multiplier,
        vblank_deadline_ns,
        flip_before_ns,
        used_lfc,
        tearing_allowed: allow_tearing && cfg.enabled,
    })
}
