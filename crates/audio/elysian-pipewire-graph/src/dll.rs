//! Bounded fixed-point Q16.16 adaptive Delay-Locked Loop (DLL) clock-drift
//! compensator for asynchronous audio domains.

/// Unity playback rate ratio in Q16.16 fixed-point (`1.0`).
pub const RATIO_ONE_Q16: i64 = 65_536;
/// Maximum allowed fractional drift magnitude in Q16.16 (`+/- 5%`).
pub const MAX_DLL_DRIFT_Q16: i64 = 3_276;
/// Minimum clamped Q16.16 ratio (`0.95` = `RATIO_ONE_Q16 - MAX_DLL_DRIFT_Q16`).
pub const RATIO_MIN_Q16: i64 = 62_260;
/// Maximum clamped Q16.16 ratio (`1.05` = `RATIO_ONE_Q16 + MAX_DLL_DRIFT_Q16`).
pub const RATIO_MAX_Q16: i64 = 68_812;

/// Clamps a Q16.16 resampling ratio strictly inside `[RATIO_MIN_Q16, RATIO_MAX_Q16]`.
#[inline]
#[must_use]
pub const fn clamp_ratio_q16(raw: i64) -> i64 {
    if raw < RATIO_MIN_Q16 {
        RATIO_MIN_Q16
    } else if raw > RATIO_MAX_Q16 {
        RATIO_MAX_Q16
    } else {
        raw
    }
}

/// Adaptive DLL clock-drift state using pure saturating integer math.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DllClockState {
    /// Current clamped Q16.16 resampling ratio.
    pub ratio_q16: i64,
    /// Proportional loop gain in Q16.16.
    pub kp_q16: i32,
}

impl DllClockState {
    /// Initializes a unity-ratio DLL compensator.
    #[must_use]
    pub const fn new(kp_q16: i32) -> Self {
        Self {
            ratio_q16: RATIO_ONE_Q16,
            kp_q16,
        }
    }

    /// Updates the clamped ratio from a signed frame-error measurement.
    pub fn update(&mut self, error_frames: i32) -> i64 {
        let delta = ((error_frames as i64).saturating_mul(self.kp_q16 as i64)) >> 16;
        let next = self.ratio_q16.saturating_add(delta);
        self.ratio_q16 = clamp_ratio_q16(next);
        self.ratio_q16
    }
}
