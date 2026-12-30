//! Pure-safe differential `PcieP2p` vs `UsbUaspStaged` vs `CpuStaged` LLM
//! weight-streaming, MoE expert fault latency, TTFT, and decode throughput
//! oracle verifier (`DAB-1094`, `DAB-1081`).
//!
//! Aligned with merged `Elysia#115` (`1c510739`,
//! `crates/drivers/dmabuf-nvme/src/gds_llm.rs`). Zero `unsafe` code.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

pub mod qwen_prefetch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Maximum permitted cold-load speedup ratio scaling factor (`100` = `1.00x`).
pub const RATIO_SCALE_X100: u64 = 100;

/// Maximum number of samples tracked in one oracle batch latch.
pub const MAX_ORACLE_BATCH_SAMPLES: usize = 64;

/// Transport class aligned with `dmabuf_nvme::gds_llm::TransportClass`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportClass {
    /// Zero-copy PCIe NVMe <-> GPU peer-to-peer DMA.
    PcieP2p = 0,
    /// Pinned host-staged DMA fallback over USB 3.x xHCI/UASP.
    UsbUaspStaged = 1,
    /// Fail-safe CPU-staged bounce path.
    CpuStaged = 2,
    /// Denied by ACS / `AMD-Vi` quarantine or policy failure.
    Denied = 3,
}

/// Measured LLM streaming metrics for one transport class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlmWorkloadMetrics {
    /// Transport class measured.
    pub transport: TransportClass,
    /// Full model cold-load duration (ns).
    pub cold_load_ns: u64,
    /// Worst-case MoE expert fault-load latency (ns).
    pub moe_expert_fault_ns: u64,
    /// Time to first token (ns).
    pub ttft_ns: u64,
    /// Steady-state decode throughput in `tokens/sec * 100`.
    pub decode_tps_x100: u64,
    /// Total model bytes loaded.
    pub bytes_loaded: u64,
    /// Host RAM bounce copies executed (`0` required for true `PcieP2p`).
    pub host_copies: u32,
}

impl LlmWorkloadMetrics {
    /// Computes integer cold-load bandwidth in decimal MB/s (`bytes * 1000 / cold_load_ns`).
    #[must_use]
    pub const fn cold_load_mbps(self) -> Option<u64> {
        if self.cold_load_ns == 0 {
            return None;
        }
        let q = (self.bytes_loaded as u128) * 1000u128 / (self.cold_load_ns as u128);
        if q > u64::MAX as u128 {
            None
        } else {
            Some(q as u64)
        }
    }
}

/// Acceptance thresholds enforced by [`evaluate_differential_oracle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleThresholds {
    /// Maximum tolerated TTFT on `PcieP2p` (ns).
    pub max_p2p_ttft_ns: u64,
    /// Maximum tolerated MoE expert fault latency on `PcieP2p` (ns).
    pub max_p2p_moe_fault_ns: u64,
    /// Minimum cold-load speedup ratio `UsbUaspStaged / PcieP2p * 100`.
    pub min_p2p_vs_uasp_x100: u64,
    /// Minimum cold-load speedup ratio `CpuStaged / PcieP2p * 100`.
    pub min_p2p_vs_cpu_x100: u64,
    /// Require `pcie_p2p.host_copies == 0` and staged paths `> 0`.
    pub require_zero_copy_p2p: bool,
}

/// Failure category emitted when differential oracle verification rejects a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleRejection {
    /// Zero duration, mismatched transport slot, or arithmetic overflow.
    InvalidSample,
    /// One or more samples used [`TransportClass::Denied`].
    DeniedTransport,
    /// `PcieP2p` performed host RAM copies or staged paths reported zero copies.
    ZeroCopyViolated,
    /// `PcieP2p` TTFT exceeded threshold.
    TtftExceeded,
    /// `PcieP2p` MoE expert fault latency exceeded threshold.
    MoeFaultExceeded,
    /// Measured cold-load speedup did not meet the required ratio floor.
    SpeedupBelowFloor,
}

/// Verified differential report comparing `PcieP2p`, `UsbUaspStaged`, and `CpuStaged`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DifferentialOracleReport {
    /// Cold-load bandwidth of `PcieP2p` (MB/s).
    pub p2p_cold_mbps: u64,
    /// Cold-load bandwidth of `UsbUaspStaged` (MB/s).
    pub uasp_cold_mbps: u64,
    /// Cold-load bandwidth of `CpuStaged` (MB/s).
    pub cpu_cold_mbps: u64,
    /// Cold-load speedup ratio `uasp_cold_ns / p2p_cold_ns * 100`.
    pub p2p_vs_uasp_cold_x100: u64,
    /// Cold-load speedup ratio `cpu_cold_ns / p2p_cold_ns * 100`.
    pub p2p_vs_cpu_cold_x100: u64,
    /// Signed TTFT improvement `uasp.ttft_ns - p2p.ttft_ns` (ns).
    pub ttft_delta_uasp_minus_p2p_ns: i128,
    /// Signed TTFT improvement `cpu.ttft_ns - p2p.ttft_ns` (ns).
    pub ttft_delta_cpu_minus_p2p_ns: i128,
    /// Signed MoE fault delta `uasp.moe_expert_fault_ns - p2p.moe_expert_fault_ns` (ns).
    pub moe_delta_uasp_minus_p2p_ns: i128,
    /// Ratio `p2p.decode_tps_x100 / uasp.decode_tps_x100 * 100` (if `uasp > 0`).
    pub decode_p2p_vs_uasp_x100: u64,
    /// `true` iff `PcieP2p` used zero host copies while both staged paths copied.
    pub zero_copy_p2p_verified: bool,
}

/// Evaluates three transport metrics against `thresholds`, failing closed on
/// denied transports, zero-copy regressions, overflow, or latency/speedup misses.
pub fn evaluate_differential_oracle(
    pcie_p2p: LlmWorkloadMetrics,
    usb_uasp_staged: LlmWorkloadMetrics,
    cpu_staged: LlmWorkloadMetrics,
    thresholds: OracleThresholds,
) -> Result<DifferentialOracleReport, OracleRejection> {
    if matches!(pcie_p2p.transport, TransportClass::Denied)
        || matches!(usb_uasp_staged.transport, TransportClass::Denied)
        || matches!(cpu_staged.transport, TransportClass::Denied)
    {
        return Err(OracleRejection::DeniedTransport);
    }
    if pcie_p2p.transport != TransportClass::PcieP2p
        || usb_uasp_staged.transport != TransportClass::UsbUaspStaged
        || cpu_staged.transport != TransportClass::CpuStaged
    {
        return Err(OracleRejection::InvalidSample);
    }

    let p2p_cold_mbps = pcie_p2p
        .cold_load_mbps()
        .ok_or(OracleRejection::InvalidSample)?;
    let uasp_cold_mbps = usb_uasp_staged
        .cold_load_mbps()
        .ok_or(OracleRejection::InvalidSample)?;
    let cpu_cold_mbps = cpu_staged
        .cold_load_mbps()
        .ok_or(OracleRejection::InvalidSample)?;

    let zero_copy_p2p_verified =
        pcie_p2p.host_copies == 0 && usb_uasp_staged.host_copies > 0 && cpu_staged.host_copies > 0;
    if thresholds.require_zero_copy_p2p && !zero_copy_p2p_verified {
        return Err(OracleRejection::ZeroCopyViolated);
    }
    if pcie_p2p.ttft_ns > thresholds.max_p2p_ttft_ns {
        return Err(OracleRejection::TtftExceeded);
    }
    if pcie_p2p.moe_expert_fault_ns > thresholds.max_p2p_moe_fault_ns {
        return Err(OracleRejection::MoeFaultExceeded);
    }

    let scale = u128::from(RATIO_SCALE_X100);
    let p2p_vs_uasp_cold_x100 = ((u128::from(usb_uasp_staged.cold_load_ns) * scale)
        / u128::from(pcie_p2p.cold_load_ns))
    .min(u128::from(u64::MAX)) as u64;
    let p2p_vs_cpu_cold_x100 = ((u128::from(cpu_staged.cold_load_ns) * scale)
        / u128::from(pcie_p2p.cold_load_ns))
    .min(u128::from(u64::MAX)) as u64;

    if p2p_vs_uasp_cold_x100 < thresholds.min_p2p_vs_uasp_x100
        || p2p_vs_cpu_cold_x100 < thresholds.min_p2p_vs_cpu_x100
    {
        return Err(OracleRejection::SpeedupBelowFloor);
    }

    let decode_p2p_vs_uasp_x100 = if usb_uasp_staged.decode_tps_x100 == 0 {
        0
    } else {
        ((u128::from(pcie_p2p.decode_tps_x100) * scale)
            / u128::from(usb_uasp_staged.decode_tps_x100))
        .min(u128::from(u64::MAX)) as u64
    };

    Ok(DifferentialOracleReport {
        p2p_cold_mbps,
        uasp_cold_mbps,
        cpu_cold_mbps,
        p2p_vs_uasp_cold_x100,
        p2p_vs_cpu_cold_x100,
        ttft_delta_uasp_minus_p2p_ns: i128::from(usb_uasp_staged.ttft_ns)
            - i128::from(pcie_p2p.ttft_ns),
        ttft_delta_cpu_minus_p2p_ns: i128::from(cpu_staged.ttft_ns) - i128::from(pcie_p2p.ttft_ns),
        moe_delta_uasp_minus_p2p_ns: i128::from(usb_uasp_staged.moe_expert_fault_ns)
            - i128::from(pcie_p2p.moe_expert_fault_ns),
        decode_p2p_vs_uasp_x100,
        zero_copy_p2p_verified,
    })
}

/// Monotonic batch verdict state (`Pending -> Verified -> FailedLatched`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchOracleState {
    /// Batch still running.
    Pending = 0,
    /// At least one oracle check passed and none have failed.
    Verified = 1,
    /// At least one oracle check failed; permanently latched fail-closed.
    FailedLatched = 2,
}

impl BatchOracleState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Pending,
            1 => Self::Verified,
            _ => Self::FailedLatched,
        }
    }
}

/// Lock-free monotonic batch latch ensuring any failure permanently dominates
/// concurrent passing checks.
pub struct AtomicOracleBatchLatch {
    state: AtomicU8,
}

impl AtomicOracleBatchLatch {
    /// Creates a latch in [`BatchOracleState::Pending`].
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(BatchOracleState::Pending as u8),
        }
    }

    /// Reads the current batch state.
    pub fn state(&self) -> BatchOracleState {
        BatchOracleState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Records a passing sample; cannot clear [`BatchOracleState::FailedLatched`].
    pub fn record_pass(&self) -> BatchOracleState {
        let prev = self
            .state
            .fetch_max(BatchOracleState::Verified as u8, Ordering::AcqRel);
        BatchOracleState::from_u8(prev.max(BatchOracleState::Verified as u8))
    }

    /// Records a failing sample; permanently latches [`BatchOracleState::FailedLatched`].
    pub fn record_fail(&self) -> BatchOracleState {
        let prev = self
            .state
            .fetch_max(BatchOracleState::FailedLatched as u8, Ordering::AcqRel);
        BatchOracleState::from_u8(prev.max(BatchOracleState::FailedLatched as u8))
    }

    /// Returns `true` when permanently failed.
    pub fn is_failed(&self) -> bool {
        self.state() == BatchOracleState::FailedLatched
    }
}

impl Default for AtomicOracleBatchLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample(
        transport: TransportClass,
        cold_load_ns: u64,
        moe_ns: u64,
        ttft_ns: u64,
        tps: u64,
        copies: u32,
    ) -> LlmWorkloadMetrics {
        LlmWorkloadMetrics {
            transport,
            cold_load_ns,
            moe_expert_fault_ns: moe_ns,
            ttft_ns,
            decode_tps_x100: tps,
            bytes_loaded: 1_000_000_000,
            host_copies: copies,
        }
    }

    fn strict_thresholds() -> OracleThresholds {
        OracleThresholds {
            max_p2p_ttft_ns: 20_000_000,
            max_p2p_moe_fault_ns: 5_000_000,
            min_p2p_vs_uasp_x100: 200,
            min_p2p_vs_cpu_x100: 150,
            require_zero_copy_p2p: true,
        }
    }

    #[test]
    fn differential_oracle_passes_valid_p2p_advantage() {
        let rep = evaluate_differential_oracle(
            sample(
                TransportClass::PcieP2p,
                200_000_000,
                2_000_000,
                15_000_000,
                4500,
                0,
            ),
            sample(
                TransportClass::UsbUaspStaged,
                1_000_000_000,
                12_000_000,
                80_000_000,
                3000,
                1,
            ),
            sample(
                TransportClass::CpuStaged,
                500_000_000,
                6_000_000,
                45_000_000,
                3600,
                2,
            ),
            strict_thresholds(),
        )
        .unwrap();
        assert_eq!(rep.p2p_cold_mbps, 5000);
        assert_eq!(rep.uasp_cold_mbps, 1000);
        assert_eq!(rep.p2p_vs_uasp_cold_x100, 500);
        assert_eq!(rep.p2p_vs_cpu_cold_x100, 250);
        assert_eq!(rep.ttft_delta_uasp_minus_p2p_ns, 65_000_000);
        assert_eq!(rep.decode_p2p_vs_uasp_x100, 150);
        assert!(rep.zero_copy_p2p_verified);
    }

    #[test]
    fn differential_oracle_rejects_denied_zero_copy_ttft_and_speedup() {
        let ok_uasp = sample(
            TransportClass::UsbUaspStaged,
            1_000_000_000,
            12_000_000,
            80_000_000,
            3000,
            1,
        );
        let ok_cpu = sample(
            TransportClass::CpuStaged,
            500_000_000,
            6_000_000,
            45_000_000,
            3600,
            2,
        );

        assert_eq!(
            evaluate_differential_oracle(
                sample(
                    TransportClass::Denied,
                    200_000_000,
                    2_000_000,
                    15_000_000,
                    4500,
                    0
                ),
                ok_uasp,
                ok_cpu,
                strict_thresholds(),
            ),
            Err(OracleRejection::DeniedTransport)
        );
        assert_eq!(
            evaluate_differential_oracle(
                sample(
                    TransportClass::PcieP2p,
                    200_000_000,
                    2_000_000,
                    15_000_000,
                    4500,
                    1
                ),
                ok_uasp,
                ok_cpu,
                strict_thresholds(),
            ),
            Err(OracleRejection::ZeroCopyViolated)
        );
        assert_eq!(
            evaluate_differential_oracle(
                sample(
                    TransportClass::PcieP2p,
                    200_000_000,
                    2_000_000,
                    30_000_000,
                    4500,
                    0
                ),
                ok_uasp,
                ok_cpu,
                strict_thresholds(),
            ),
            Err(OracleRejection::TtftExceeded)
        );
    }

    #[test]
    fn batch_latch_failure_dominates_pass() {
        let latch = AtomicOracleBatchLatch::new();
        assert_eq!(latch.state(), BatchOracleState::Pending);
        assert_eq!(latch.record_pass(), BatchOracleState::Verified);
        assert_eq!(latch.record_fail(), BatchOracleState::FailedLatched);
        assert!(latch.is_failed());
        assert_eq!(latch.record_pass(), BatchOracleState::FailedLatched);
    }
}
