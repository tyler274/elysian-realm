//! M7.9/M8.6 browser memory-pressure and `zswap` resilience oracle (`DAB-253`).

/// Basis-points denominator (`100.00%`).
pub const MAX_ZSWAP_RATIO_BPS: u32 = 10_000;

/// High memory-pressure threshold (`75.00%`).
pub const HIGH_PRESSURE_BPS: u32 = 7_500;

/// Critical memory-pressure threshold (`90.00%`).
pub const CRITICAL_PRESSURE_BPS: u32 = 9_000;

/// Maximum concurrent renderer processes tolerated under critical pressure.
pub const MAX_PRESSURE_RENDERERS: u32 = 64;

/// Memory-pressure snapshot evaluated against `zswap` headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZswapPressureInput {
    /// Total usable system RAM in MiB (`> 0`).
    pub total_ram_mib: u64,
    /// Currently allocated system RAM in MiB (`<= total_ram_mib`).
    pub used_ram_mib: u64,
    /// Compressed bytes currently stored in `zswap` pool (MiB).
    pub zswap_stored_mib: u64,
    /// Configured `zswap` pool limit (MiB).
    pub zswap_pool_limit_mib: u64,
    /// `true` when `zswap` compression is enabled.
    pub zswap_enabled: bool,
    /// Number of active renderer processes.
    pub active_renderer_count: u32,
    /// `true` when pinned/active tabs are protected ahead of background tabs.
    pub pinned_tab_protected: bool,
    /// `true` when `oom_score_adj` ordering keeps broker/GPU safer than background tabs.
    pub oom_score_adj_monotonic: bool,
}

/// Deterministic action emitted by [`evaluate_zswap_pressure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureAction {
    /// Headroom is healthy; keep normal scheduling.
    Normal,
    /// Reclaim cold anonymous renderer pages into `zswap`.
    CompressToZswap,
    /// Evict/discard background renderer tabs while preserving pinned tabs.
    DiscardBackgroundTabs,
    /// Fail-closed throttle (pause new renderer spawns and force shed).
    FailClosedThrottle,
}

/// Fail-closed error returned by [`evaluate_zswap_pressure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureError {
    /// Total RAM capacity is zero.
    InvalidCapacity,
    /// Reported used RAM exceeds total RAM.
    UsedExceedsTotal,
    /// Enabled `zswap` pool has zero limit or stored bytes exceed its limit.
    ZswapPoolOverflow,
    /// `oom_score_adj` monotonicity invariant violated.
    OomOrderViolation,
}

/// Computes exact used-RAM basis points (`0..=10_000`) without overflow.
#[inline]
#[must_use]
pub const fn used_ratio_bps(used_ram_mib: u64, total_ram_mib: u64) -> u32 {
    if total_ram_mib == 0 {
        return MAX_ZSWAP_RATIO_BPS;
    }
    let num = (used_ram_mib as u128) * (MAX_ZSWAP_RATIO_BPS as u128);
    let bps = num / (total_ram_mib as u128);
    if bps > MAX_ZSWAP_RATIO_BPS as u128 {
        MAX_ZSWAP_RATIO_BPS
    } else {
        bps as u32
    }
}

/// Evaluates browser memory-pressure and `zswap` resilience deterministically.
pub const fn evaluate_zswap_pressure(
    input: ZswapPressureInput,
) -> Result<PressureAction, PressureError> {
    if input.total_ram_mib == 0 {
        return Err(PressureError::InvalidCapacity);
    }
    if input.used_ram_mib > input.total_ram_mib {
        return Err(PressureError::UsedExceedsTotal);
    }
    if input.zswap_enabled
        && (input.zswap_pool_limit_mib == 0 || input.zswap_stored_mib > input.zswap_pool_limit_mib)
    {
        return Err(PressureError::ZswapPoolOverflow);
    }
    if !input.oom_score_adj_monotonic {
        return Err(PressureError::OomOrderViolation);
    }

    let bps = used_ratio_bps(input.used_ram_mib, input.total_ram_mib);
    if bps >= CRITICAL_PRESSURE_BPS {
        if !input.pinned_tab_protected || input.active_renderer_count > MAX_PRESSURE_RENDERERS {
            Ok(PressureAction::FailClosedThrottle)
        } else {
            Ok(PressureAction::DiscardBackgroundTabs)
        }
    } else if bps >= HIGH_PRESSURE_BPS {
        if input.zswap_enabled && input.zswap_stored_mib < input.zswap_pool_limit_mib {
            Ok(PressureAction::CompressToZswap)
        } else {
            Ok(PressureAction::DiscardBackgroundTabs)
        }
    } else {
        Ok(PressureAction::Normal)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn zswap_pressure_thresholds_and_bounds() {
        let base = ZswapPressureInput {
            total_ram_mib: 16_384,
            used_ram_mib: 8_192,
            zswap_stored_mib: 512,
            zswap_pool_limit_mib: 4_096,
            zswap_enabled: true,
            active_renderer_count: 16,
            pinned_tab_protected: true,
            oom_score_adj_monotonic: true,
        };
        assert_eq!(evaluate_zswap_pressure(base), Ok(PressureAction::Normal));

        let high = ZswapPressureInput {
            used_ram_mib: 13_000,
            ..base
        };
        assert_eq!(
            evaluate_zswap_pressure(high),
            Ok(PressureAction::CompressToZswap)
        );

        let zswap_full = ZswapPressureInput {
            zswap_stored_mib: 4_096,
            ..high
        };
        assert_eq!(
            evaluate_zswap_pressure(zswap_full),
            Ok(PressureAction::DiscardBackgroundTabs)
        );

        let critical_many = ZswapPressureInput {
            used_ram_mib: 15_000,
            active_renderer_count: 80,
            ..base
        };
        assert_eq!(
            evaluate_zswap_pressure(critical_many),
            Ok(PressureAction::FailClosedThrottle)
        );

        let bad_oom = ZswapPressureInput {
            oom_score_adj_monotonic: false,
            ..base
        };
        assert_eq!(
            evaluate_zswap_pressure(bad_oom),
            Err(PressureError::OomOrderViolation)
        );
    }
}
