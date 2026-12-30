//! Linux 7.4 DMA-BUF / NVMe differential benchmark schema and regression gate.

/// One differential benchmark sample comparing P2P DMA-BUF vs host-bounce copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmabufNvmeSample {
    /// Payload size in bytes (`> 0`).
    pub bytes: u64,
    /// P2P direct transfer latency in nanoseconds (`> 0`).
    pub p2p_latency_ns: u64,
    /// Host-bounce transfer latency in nanoseconds (`> 0`).
    pub bounce_latency_ns: u64,
    /// Minimum required speedup in permille (`1000` = 1.0x, `1100` = 1.1x).
    pub min_speedup_permille: u64,
}

/// Regression gate verdict for [`evaluate_bench_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchVerdict {
    /// P2P met or exceeded the required speedup ratio.
    Pass {
        /// Observed speedup (`bounce / p2p`) in permille.
        speedup_permille: u64,
    },
    /// P2P was slower than the required threshold.
    Regressed {
        /// Observed speedup (`bounce / p2p`) in permille.
        speedup_permille: u64,
    },
    /// Sample contained zero duration/bytes or overflowed arithmetic.
    InvalidSample,
}

/// Evaluates whether P2P DMA-BUF meets `min_speedup_permille` over host bounce.
#[must_use]
pub const fn evaluate_bench_gate(s: &DmabufNvmeSample) -> BenchVerdict {
    if s.bytes == 0 || s.p2p_latency_ns == 0 || s.bounce_latency_ns == 0 {
        return BenchVerdict::InvalidSample;
    }
    let Some(scaled) = s.bounce_latency_ns.checked_mul(1000) else {
        return BenchVerdict::InvalidSample;
    };
    let speedup_permille = scaled / s.p2p_latency_ns;
    if speedup_permille >= s.min_speedup_permille {
        BenchVerdict::Pass { speedup_permille }
    } else {
        BenchVerdict::Regressed { speedup_permille }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_gate_detects_pass_regression_and_invalid_sample() {
        let pass = DmabufNvmeSample {
            bytes: 1 << 20,
            p2p_latency_ns: 500,
            bounce_latency_ns: 1000,
            min_speedup_permille: 1500,
        };
        assert_eq!(
            evaluate_bench_gate(&pass),
            BenchVerdict::Pass {
                speedup_permille: 2000
            }
        );
        let reg = DmabufNvmeSample {
            p2p_latency_ns: 900,
            ..pass
        };
        assert_eq!(
            evaluate_bench_gate(&reg),
            BenchVerdict::Regressed {
                speedup_permille: 1111
            }
        );
        let bad = DmabufNvmeSample {
            p2p_latency_ns: 0,
            ..pass
        };
        assert_eq!(evaluate_bench_gate(&bad), BenchVerdict::InvalidSample);
    }
}
