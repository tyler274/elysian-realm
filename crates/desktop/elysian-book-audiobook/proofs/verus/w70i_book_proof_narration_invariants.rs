// Unbounded Verus SMT proofs for Whispersync proof-narration timestamp alignment
// and citation coverage invariants (DAB-1252, DAB-586).

use vstd::prelude::*;

verus! {

pub const MAX_PROOF_CUES: usize = 512;
pub const MAX_TIMESTAMP_MS: u64 = 86_400_000;
pub const MAX_COVERAGE_BPS: u32 = 10_000;

pub open spec fn spec_cue_span_valid(start_ms: int, end_ms: int, total_ms: int) -> bool {
    total_ms <= MAX_TIMESTAMP_MS as int && 0 <= start_ms && start_ms < end_ms && end_ms <= total_ms
}

pub open spec fn spec_cue_pair_non_overlapping(
    s1: int,
    e1: int,
    s2: int,
    e2: int,
    total_ms: int,
) -> bool {
    spec_cue_span_valid(s1, e1, total_ms)
        && spec_cue_span_valid(s2, e2, total_ms)
        && e1 <= s2
}

pub open spec fn spec_coverage_bps(covered: int, total: int) -> int {
    if total <= 0 {
        0
    } else {
        let clamped = if covered > total { total } else if covered < 0 { 0 } else { covered };
        (clamped * (MAX_COVERAGE_BPS as int)) / total
    }
}

proof fn lemma_cue_triple_transitive_disjoint(
    s1: int,
    e1: int,
    s2: int,
    e2: int,
    s3: int,
    e3: int,
    total_ms: int,
)
    requires
        spec_cue_pair_non_overlapping(s1, e1, s2, e2, total_ms),
        spec_cue_pair_non_overlapping(s2, e2, s3, e3, total_ms),
    ensures
        e1 < s3,
        s1 < s2 && s2 < s3,
        e1 < e2 && e2 < e3,
        e3 <= MAX_TIMESTAMP_MS as int,
{
}

proof fn lemma_cue_duration_strictly_positive(start_ms: int, end_ms: int, total_ms: int)
    requires
        spec_cue_span_valid(start_ms, end_ms, total_ms),
    ensures
        end_ms - start_ms >= 1,
        total_ms >= 1,
{
}

proof fn lemma_coverage_bps_bounded(covered: int, total: int)
    ensures
        0 <= spec_coverage_bps(covered, total),
        spec_coverage_bps(covered, total) <= MAX_COVERAGE_BPS as int,
{
    if total > 0 {
        let clamped: int = if covered > total { total } else if covered < 0 { 0 } else { covered };
        assert(0 <= clamped && clamped <= total);
        assert(clamped * (MAX_COVERAGE_BPS as int) <= total * (MAX_COVERAGE_BPS as int)) by (nonlinear_arith)
            requires
                clamped <= total,
                MAX_COVERAGE_BPS as int > 0;
        assert((clamped * (MAX_COVERAGE_BPS as int)) / total <= MAX_COVERAGE_BPS as int) by (nonlinear_arith)
            requires
                total > 0,
                clamped * (MAX_COVERAGE_BPS as int) <= total * (MAX_COVERAGE_BPS as int);
        assert((clamped * (MAX_COVERAGE_BPS as int)) / total >= 0) by (nonlinear_arith)
            requires
                total > 0,
                clamped >= 0,
                MAX_COVERAGE_BPS as int > 0;
    }
}

proof fn lemma_coverage_bps_monotone(a: int, b: int, total: int)
    requires
        total > 0,
        a <= b,
    ensures
        spec_coverage_bps(a, total) <= spec_coverage_bps(b, total),
{
    let ca: int = if a > total { total } else if a < 0 { 0 } else { a };
    let cb: int = if b > total { total } else if b < 0 { 0 } else { b };
    assert(ca <= cb);
    assert(ca * (MAX_COVERAGE_BPS as int) <= cb * (MAX_COVERAGE_BPS as int)) by (nonlinear_arith)
        requires
            ca <= cb,
            MAX_COVERAGE_BPS as int > 0;
    assert((ca * (MAX_COVERAGE_BPS as int)) / total <= (cb * (MAX_COVERAGE_BPS as int)) / total)
        by (nonlinear_arith)
        requires
            total > 0,
            ca * (MAX_COVERAGE_BPS as int) <= cb * (MAX_COVERAGE_BPS as int);
}

proof fn lemma_witness_constants_non_vacuous()
    ensures
        MAX_PROOF_CUES == 512,
        MAX_TIMESTAMP_MS == 86_400_000,
        MAX_COVERAGE_BPS == 10_000,
        spec_coverage_bps(3, 6) == 5_000,
        spec_cue_pair_non_overlapping(0, 12_500, 12_500, 25_000, 60_000),
{
}

fn main() {}

} // verus!
