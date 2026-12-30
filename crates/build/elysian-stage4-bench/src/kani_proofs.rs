//! Zero-`kani::assume` bounded model-checking proofs for `elysian-stage4-bench`.

use crate::compare::{MitigationId, MitigationRow, delta_bps, overhead_bps, ratio_milli};
use crate::emit::escape_json_byte;
use crate::histogram::{LatencyHistogram, RtLatencySummary};
use crate::pmu::{PMU_48BIT_MASK, pmu_counter_delta_48bit};
use crate::schema::PaperId;

#[kani::proof]
fn proof_histogram_quantiles_monotone_and_bounded() {
    let mut h = LatencyHistogram::new();
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    // Prove bucket mapping monotonicity across full u64 domain.
    let ba = LatencyHistogram::bucket_index(a);
    let bb = LatencyHistogram::bucket_index(b);
    assert!(ba < crate::histogram::BUCKET_COUNT);
    assert!(bb < crate::histogram::BUCKET_COUNT);
    if a <= b {
        assert!(ba <= bb);
    }
    assert!(a <= LatencyHistogram::bucket_upper_bound_ns(ba));
    // Prove quantile monotonicity and bounds on a concrete multi-bucket insert
    // with symbolic payload.
    let x: u16 = kani::any();
    let y: u16 = kani::any();
    h.record(x as u64);
    h.record(y as u64);
    let p50 = h.percentile_upper_ns(5_000);
    let p99 = h.percentile_upper_ns(9_900);
    let p999 = h.percentile_upper_ns(9_990);
    let p9999 = h.percentile_upper_ns(9_999);
    let max = h.max_ns();
    let min = h.min_ns();
    assert_eq!(h.total_count(), 2);
    assert!(min <= max);
    assert!(p50 <= p99);
    assert!(p99 <= p999);
    assert!(p999 <= p9999);
    assert!(p9999 <= max);
}

#[kani::proof]
fn proof_pmu_delta_overflow_free_and_48bit_safe() {
    let start: u64 = kani::any();
    let end: u64 = kani::any();
    let delta = pmu_counter_delta_48bit(start, end);
    assert!(delta <= PMU_48BIT_MASK);
    let masked_start = start & PMU_48BIT_MASK;
    let masked_end = end & PMU_48BIT_MASK;
    assert_eq!(
        masked_start.wrapping_add(delta) & PMU_48BIT_MASK,
        masked_end
    );
}

#[kani::proof]
fn proof_delta_and_overhead_bps_total_no_div_zero() {
    let baseline: u64 = kani::any();
    let candidate: u64 = kani::any();
    let d = delta_bps(baseline, candidate);
    let r = ratio_milli(baseline, candidate);
    let o = overhead_bps(baseline, candidate);
    if baseline == 0 {
        assert!(d.is_none());
        assert!(r.is_none());
        assert!(o.is_none());
    } else {
        assert!(d.is_some());
        assert!(r.is_some());
        assert!(o.is_some());
        if candidate <= baseline {
            assert_eq!(o, Some(0));
        }
    }
}

#[kani::proof]
fn proof_mitigation_budget_fail_closed() {
    let off_ns: u16 = kani::any();
    let on_ns: u16 = kani::any();
    let budget_bps: u64 = kani::any();
    let row = MitigationRow::new(
        MitigationId::Srso,
        PaperId::P2,
        off_ns as u64,
        on_ns as u64,
        budget_bps,
    );
    if off_ns == 0 {
        assert!(!row.within_budget());
        assert!(row.overhead_bps.is_none());
    } else {
        assert!(row.overhead_bps.is_some());
        if on_ns <= off_ns {
            assert_eq!(row.overhead_bps, Some(0));
            assert!(row.within_budget());
        } else if budget_bps == 0 {
            let scaled = (on_ns as u64 - off_ns as u64) * 10_000;
            if scaled >= off_ns as u64 {
                assert!(!row.within_budget());
            }
        }
    }
}

struct EscapeChecker {
    len: usize,
    buf: [u8; 6],
}

impl core::fmt::Write for EscapeChecker {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        if self.len.saturating_add(bytes.len()) > self.buf.len() {
            return Err(core::fmt::Error);
        }
        let mut i = 0;
        while i < bytes.len() {
            self.buf[self.len + i] = bytes[i];
            i += 1;
        }
        self.len += bytes.len();
        Ok(())
    }

    fn write_char(&mut self, c: char) -> core::fmt::Result {
        if !c.is_ascii() || self.len >= self.buf.len() {
            return Err(core::fmt::Error);
        }
        self.buf[self.len] = c as u8;
        self.len += 1;
        Ok(())
    }
}

#[kani::proof]
fn proof_json_escape_never_emits_raw_control_or_quote() {
    let b: u8 = kani::any();
    let mut chk = EscapeChecker {
        len: 0,
        buf: [0; 6],
    };
    let res = escape_json_byte(b, &mut chk);
    assert!(res.is_ok());
    assert!(chk.len >= 1 && chk.len <= 6);
    if b == b'"' || b == b'\\' || b < 0x20 || b >= 0x80 {
        assert_eq!(chk.buf[0], b'\\');
        assert!(chk.len >= 2);
    } else {
        assert_eq!(chk.len, 1);
        assert_eq!(chk.buf[0], b);
    }
}

#[kani::proof]
fn proof_rt_deadline_miss_implies_fail() {
    let mut h = LatencyHistogram::new();
    let sample: u64 = kani::any();
    let deadline: u64 = kani::any();
    h.record(sample);
    let summary = RtLatencySummary::from_histogram(&h, deadline);
    if summary.deadline_misses > 0 || summary.p9999_ns > deadline {
        assert!(!summary.determinism_pass);
    }
}
