//! Checked-arithmetic static, dynamic, and internal power estimation.
//!
//! All calculations use checked `u128` integer math returning nanowatts (`nW`)
//! so power totals are deterministic, non-negative, and never wrap silently.

use crate::graph::{Corner, Mode, StaError, TimingGraph};

/// Input parameters for power estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerParams {
    /// Maximum allowed activity factor in permille (`1000` = 100%).
    pub activity_permille: u32,
}

/// Power breakdown for a single `(corner, mode)` operating point in nanowatts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CornerPowerReport {
    /// Corner identifier.
    pub corner_id: u16,
    /// Mode identifier.
    pub mode_id: u16,
    /// Dynamic capacitive switching power (`alpha * C * V^2 * f`) in nanowatts.
    pub dynamic_nw: u64,
    /// Static leakage power scaled by corner derate in nanowatts.
    pub static_nw: u64,
    /// Internal short-circuit switching power in nanowatts.
    pub internal_nw: u64,
    /// Total power (`dynamic_nw + static_nw + internal_nw`) in nanowatts.
    pub total_nw: u64,
}

/// Computes checked total power from its three non-negative components.
pub fn sum_power_nw(dynamic_nw: u64, static_nw: u64, internal_nw: u64) -> Result<u64, StaError> {
    dynamic_nw
        .checked_add(static_nw)
        .and_then(|v| v.checked_add(internal_nw))
        .ok_or(StaError::ArithmeticOverflow)
}

/// Computes static, dynamic, and internal power for one `(corner, mode)` point.
///
/// Unit conversion:
/// - `f_khz = 1_000_000_000 / clock_period_ps` (`1 GHz` = `1_000 ps` -> `1_000_000 kHz`).
/// - `alpha_permille * C_ff * V_mv^2 * f_khz` is in `1e-21 W`; dividing by `1e12` yields `nW`.
/// - `alpha_permille * internal_aj * f_khz` is in `1e-18 W`; dividing by `1e9` yields `nW`.
pub fn compute_power(
    graph: &TimingGraph,
    corner: &Corner,
    mode: &Mode,
) -> Result<CornerPowerReport, StaError> {
    if mode.clock_period_ps <= 0 {
        return Err(StaError::InvalidModeTiming);
    }
    let period_u128 = mode.clock_period_ps as u128;
    let freq_khz = 1_000_000_000u128 / period_u128;
    let alpha = u128::from(mode.activity_permille.min(1_000));
    let v_mv = u128::from(corner.voltage_mv);
    let v_sq = v_mv.checked_mul(v_mv).ok_or(StaError::ArithmeticOverflow)?;
    let leak_derate = u128::from(corner.leakage_derate_permille);

    let mut total_cap_ff: u128 = 0;
    let mut total_leak_nw: u128 = 0;
    let mut total_internal_aj: u128 = 0;

    for node in &graph.nodes {
        total_cap_ff = total_cap_ff
            .checked_add(u128::from(node.cap_ff))
            .ok_or(StaError::ArithmeticOverflow)?;
        total_leak_nw = total_leak_nw
            .checked_add(u128::from(node.leakage_nw))
            .ok_or(StaError::ArithmeticOverflow)?;
        total_internal_aj = total_internal_aj
            .checked_add(u128::from(node.internal_aj))
            .ok_or(StaError::ArithmeticOverflow)?;
    }

    let dyn_num = alpha
        .checked_mul(total_cap_ff)
        .and_then(|x| x.checked_mul(v_sq))
        .and_then(|x| x.checked_mul(freq_khz))
        .ok_or(StaError::ArithmeticOverflow)?;
    let dynamic_nw =
        u64::try_from(dyn_num / 1_000_000_000_000u128).map_err(|_| StaError::ArithmeticOverflow)?;

    let stat_num = total_leak_nw
        .checked_mul(leak_derate)
        .ok_or(StaError::ArithmeticOverflow)?;
    let static_nw =
        u64::try_from(stat_num / 1_000u128).map_err(|_| StaError::ArithmeticOverflow)?;

    let int_num = alpha
        .checked_mul(total_internal_aj)
        .and_then(|x| x.checked_mul(freq_khz))
        .ok_or(StaError::ArithmeticOverflow)?;
    let internal_nw =
        u64::try_from(int_num / 1_000_000_000u128).map_err(|_| StaError::ArithmeticOverflow)?;

    let total_nw = sum_power_nw(dynamic_nw, static_nw, internal_nw)?;
    Ok(CornerPowerReport {
        corner_id: corner.id,
        mode_id: mode.id,
        dynamic_nw,
        static_nw,
        internal_nw,
        total_nw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{TimingNode, TimingNodeKind};
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn computes_exact_dynamic_static_and_internal_power() {
        let g = TimingGraph {
            nodes: vec![TimingNode {
                id: 0,
                name: String::from("cell0"),
                kind: TimingNodeKind::CombCell,
                cap_ff: 100,
                leakage_nw: 1_000,
                internal_aj: 2_000,
                input_delay_max_ps: 0,
                input_delay_min_ps: 0,
                output_delay_max_ps: 0,
                output_delay_min_ps: 0,
            }],
            edges: vec![],
        };
        let corner = Corner {
            id: 0,
            name: String::from("tt"),
            voltage_mv: 1_000,
            temp_c: 25,
            early_derate_permille: 1_000,
            late_derate_permille: 1_000,
            leakage_derate_permille: 1_500,
        };
        let mode = Mode {
            id: 0,
            name: String::from("func"),
            clock_period_ps: 1_000, // 1 GHz
            setup_uncertainty_ps: 0,
            hold_uncertainty_ps: 0,
            activity_permille: 500,
        };
        let report = compute_power(&g, &corner, &mode).expect("power must succeed");
        assert_eq!(report.dynamic_nw, 50_000);
        assert_eq!(report.static_nw, 1_500);
        assert_eq!(report.internal_nw, 1_000);
        assert_eq!(report.total_nw, 52_500);
    }
}
