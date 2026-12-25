//! Deterministic monotonic JSON conformance report emitter and basis-point
//! ratchet check (`0..=10000` bps).

use core::fmt::Write as _;

use crate::ConformanceError;
use crate::allocator::{ALLOC_ALIGN_BYTES, AllocatorStats, CachingAllocator};
use crate::numerics::{
    CaseOutcome, SuiteCategory, run_test_linalg_suite, run_test_nn_suite, run_test_ops_suite,
};
use crate::streams::{CaptureGraph, GraphNodeKind, StreamEventModel};
use crate::triton_cutile::{TritonCutileCheck, run_triton_cutile_suite};

/// Schema version emitted by [`ConformanceReport::to_json`].
pub const CONFORMANCE_SCHEMA_VERSION: u32 = 1;
/// Maximum pass-rate value expressed in basis points (`100.00%`).
pub const MAX_PASS_RATE_BPS: u64 = 10_000;

/// Computes exact floored pass rate in basis points (`0..=10000`), returning `0`
/// when `total == 0` and clamping `passed > total` safely.
#[must_use]
pub const fn compute_pass_rate_bps(passed: u64, total: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    let clamped = if passed > total { total } else { passed };
    if clamped == total {
        return MAX_PASS_RATE_BPS;
    }
    if clamped <= u64::MAX / MAX_PASS_RATE_BPS {
        (clamped * MAX_PASS_RATE_BPS) / total
    } else {
        ((clamped as u128) * (MAX_PASS_RATE_BPS as u128) / (total as u128)) as u64
    }
}

/// Checks monotonic conformance improvement without floating-point rounding.
///
/// Requires `cur_total >= prev_total` and exact cross-multiplication
/// `cur_passed * prev_total >= prev_passed * cur_total` (or `prev_total == 0`).
#[must_use]
pub const fn check_monotonic_improvement(
    prev_passed: u64,
    prev_total: u64,
    cur_passed: u64,
    cur_total: u64,
) -> bool {
    if prev_passed > prev_total || cur_passed > cur_total {
        return false;
    }
    if cur_total < prev_total {
        return false;
    }
    if prev_total == 0 {
        return true;
    }
    if prev_total <= u32::MAX as u64 && cur_total <= u32::MAX as u64 {
        cur_passed * prev_total >= prev_passed * cur_total
    } else {
        (cur_passed as u128) * (prev_total as u128) >= (prev_passed as u128) * (cur_total as u128)
    }
}

/// Aggregated deterministic conformance report covering `test_cuda`, `test_nn`,
/// `test_linalg`, `test_ops`, and Triton/cuTile PTX lowering checks.
#[derive(Clone, Debug, PartialEq)]
pub struct ConformanceReport {
    /// Emitted schema version.
    pub schema_version: u32,
    /// Total passing cases across all suites.
    pub passed_count: u64,
    /// Total failing cases across all suites.
    pub failed_count: u64,
    /// Total executed cases (`passed_count + failed_count`).
    pub total_count: u64,
    /// Floored pass rate in basis points (`0..=10000`).
    pub pass_rate_bps: u64,
    /// Final metrics snapshot from the `test_cuda` caching-allocator run.
    pub allocator_stats: AllocatorStats,
    /// Individual test outcomes in deterministic execution order.
    pub cases: Vec<CaseOutcome>,
    /// Detailed Triton/cuTile PTX lowering records.
    pub triton_checks: Vec<TritonCutileCheck>,
}

impl ConformanceReport {
    /// Returns `true` iff every executed case passed and at least one case ran.
    #[must_use]
    pub const fn all_passed(&self) -> bool {
        self.total_count > 0 && self.failed_count == 0
    }

    /// Serializes this report as deterministic canonical JSON with zero external
    /// serialization dependencies and finite-safe numeric fields.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(2048);
        s.push_str("{\n");
        let _ = writeln!(s, "  \"schema_version\": {},", self.schema_version);
        let _ = writeln!(s, "  \"passed_count\": {},", self.passed_count);
        let _ = writeln!(s, "  \"failed_count\": {},", self.failed_count);
        let _ = writeln!(s, "  \"total_count\": {},", self.total_count);
        let _ = writeln!(s, "  \"pass_rate_bps\": {},", self.pass_rate_bps);
        let _ = writeln!(s, "  \"all_passed\": {},", self.all_passed());
        s.push_str("  \"allocator_stats\": {\n");
        let _ = writeln!(
            s,
            "    \"live_bytes\": {},",
            self.allocator_stats.live_bytes
        );
        let _ = writeln!(
            s,
            "    \"reserved_bytes\": {},",
            self.allocator_stats.reserved_bytes
        );
        let _ = writeln!(
            s,
            "    \"peak_live_bytes\": {},",
            self.allocator_stats.peak_live_bytes
        );
        let _ = writeln!(
            s,
            "    \"active_segments\": {},",
            self.allocator_stats.active_segments
        );
        let _ = writeln!(
            s,
            "    \"reuse_count\": {},",
            self.allocator_stats.reuse_count
        );
        let _ = writeln!(
            s,
            "    \"split_count\": {},",
            self.allocator_stats.split_count
        );
        let _ = writeln!(
            s,
            "    \"coalesce_count\": {},",
            self.allocator_stats.coalesce_count
        );
        let _ = writeln!(
            s,
            "    \"reclaimed_segments\": {}",
            self.allocator_stats.reclaimed_segments
        );
        s.push_str("  },\n");

        s.push_str("  \"cases\": [\n");
        for (i, case) in self.cases.iter().enumerate() {
            let comma = if i + 1 < self.cases.len() { "," } else { "" };
            s.push_str("    {\n");
            s.push_str("      \"name\": ");
            push_json_str(&mut s, case.name);
            s.push_str(",\n");
            s.push_str("      \"category\": ");
            push_json_str(&mut s, case.category.as_str());
            s.push_str(",\n");
            let _ = writeln!(s, "      \"passed\": {},", case.passed);
            let _ = writeln!(
                s,
                "      \"max_abs_err\": {:.12},",
                finite_or_zero(case.max_abs_err)
            );
            let _ = writeln!(
                s,
                "      \"max_rel_err\": {:.12},",
                finite_or_zero(case.max_rel_err)
            );
            s.push_str("      \"detail\": ");
            push_json_str(&mut s, case.detail);
            s.push('\n');
            let _ = writeln!(s, "    }}{comma}");
        }
        s.push_str("  ],\n");

        s.push_str("  \"triton_checks\": [\n");
        for (i, chk) in self.triton_checks.iter().enumerate() {
            let comma = if i + 1 < self.triton_checks.len() {
                ","
            } else {
                ""
            };
            s.push_str("    {\n");
            s.push_str("      \"name\": ");
            push_json_str(&mut s, chk.name);
            s.push_str(",\n");
            s.push_str("      \"target\": ");
            push_json_str(&mut s, chk.target.as_str());
            s.push_str(",\n");
            let _ = writeln!(s, "      \"passed\": {},", chk.passed);
            let _ = writeln!(
                s,
                "      \"ptx_version\": [{}, {}],",
                chk.ptx_version.0, chk.ptx_version.1
            );
            let _ = writeln!(s, "      \"spirv_word_count\": {},", chk.spirv_word_count);
            let _ = writeln!(s, "      \"uses_coop_matrix\": {},", chk.uses_coop_matrix);
            let _ = writeln!(
                s,
                "      \"uses_subgroup_shuffle\": {},",
                chk.uses_subgroup_shuffle
            );
            let _ = writeln!(s, "      \"uses_atomics\": {},", chk.uses_atomics);
            let _ = writeln!(s, "      \"uniform_barriers\": {},", chk.uniform_barriers);
            s.push_str("      \"detail\": ");
            push_json_str(&mut s, chk.detail);
            s.push('\n');
            let _ = writeln!(s, "    }}{comma}");
        }
        s.push_str("  ]\n");
        s.push('}');
        s
    }
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn push_json_str(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn run_test_cuda_suite() -> Result<(Vec<CaseOutcome>, AllocatorStats), ConformanceError> {
    let mut alloc = CachingAllocator::default();
    let p1 = alloc.alloc_bytes(700, 1)?;
    let p2 = alloc.alloc_bytes(2048, 1)?;
    alloc.free_block(p1)?;
    let p1_reused = alloc.alloc_bytes(512, 1)?;
    let reuse_ok = p1_reused == p1 && p1 % ALLOC_ALIGN_BYTES == 0 && p2 % ALLOC_ALIGN_BYTES == 0;
    alloc.free_block(p1_reused)?;
    alloc.free_block(p2)?;
    let reclaimed = alloc.empty_cache()?;
    let stats = alloc.stats();
    let alloc_ok = reuse_ok
        && stats.split_count >= 2
        && stats.coalesce_count >= 2
        && stats.reuse_count >= 1
        && reclaimed == 1
        && stats.live_bytes == 0
        && alloc.invariants_hold();

    let mut model = StreamEventModel::new();
    model.create_stream(0)?;
    model.create_stream(1)?;
    model.create_event(0)?;
    let unrecorded_rejected = model.stream_wait_event(1, 0).is_err();
    let s0 = model.enqueue_kernel(0)?;
    let e0 = model.record_event(0, 0)?;
    let waited = model.stream_wait_event(1, 0)?;
    let stream_ok = unrecorded_rejected && s0 == 0 && e0 == 1 && waited == (0, 1);

    let mut dag = CaptureGraph::begin_capture(0);
    let n0 = dag.add_node(GraphNodeKind::Memcpy, "h2d")?;
    let n1 = dag.add_node(GraphNodeKind::Kernel, "k1")?;
    let n2 = dag.add_node(GraphNodeKind::Memcpy, "d2h")?;
    let self_loop_rejected = dag.add_edge(n0, n0).is_err();
    dag.add_edge(n0, n1)?;
    dag.add_edge(n1, n2)?;
    let order = dag.end_capture()?;
    let mut cyc = CaptureGraph::begin_capture(1);
    let a = cyc.add_node(GraphNodeKind::Kernel, "a")?;
    let b = cyc.add_node(GraphNodeKind::Kernel, "b")?;
    cyc.add_edge(a, b)?;
    cyc.add_edge(b, a)?;
    let cycle_rejected = matches!(
        cyc.end_capture(),
        Err(ConformanceError::GraphCycleDetected { .. })
    );
    let graph_ok = self_loop_rejected && cycle_rejected && order == vec![0, 1, 2];

    let cases = vec![
        CaseOutcome {
            name: "cuda_caching_allocator_reuse_split_coalesce",
            category: SuiteCategory::TestCuda,
            passed: alloc_ok,
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            tolerance_atol: 0.0,
            tolerance_rtol: 0.0,
            detail: "arena reuse, splitting, coalescing, and empty_cache verified",
        },
        CaseOutcome {
            name: "cuda_stream_event_happens_before",
            category: SuiteCategory::TestCuda,
            passed: stream_ok,
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            tolerance_atol: 0.0,
            tolerance_rtol: 0.0,
            detail: "stream/event record and wait ordering verified",
        },
        CaseOutcome {
            name: "cuda_graph_dag_cycle_rejection",
            category: SuiteCategory::TestCuda,
            passed: graph_ok,
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            tolerance_atol: 0.0,
            tolerance_rtol: 0.0,
            detail: "DAG topological replay and cycle/self-loop rejection verified",
        },
    ];
    Ok((cases, stats))
}

/// Executes the full PyTorch CUDA + Triton/cuTile conformance suite and returns
/// a deterministic [`ConformanceReport`].
pub fn run_full_conformance_suite() -> Result<ConformanceReport, ConformanceError> {
    let (mut cases, allocator_stats) = run_test_cuda_suite()?;
    cases.extend(run_test_nn_suite()?);
    cases.extend(run_test_linalg_suite()?);
    cases.extend(run_test_ops_suite()?);

    let triton_checks = run_triton_cutile_suite()?;
    for chk in &triton_checks {
        cases.push(CaseOutcome {
            name: chk.name,
            category: SuiteCategory::TritonCutile,
            passed: chk.passed,
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            tolerance_atol: 0.0,
            tolerance_rtol: 0.0,
            detail: chk.detail,
        });
    }

    let passed_count = cases.iter().filter(|c| c.passed).count() as u64;
    let total_count = cases.len() as u64;
    let failed_count = total_count.saturating_sub(passed_count);
    let pass_rate_bps = compute_pass_rate_bps(passed_count, total_count);

    Ok(ConformanceReport {
        schema_version: CONFORMANCE_SCHEMA_VERSION,
        passed_count,
        failed_count,
        total_count,
        pass_rate_bps,
        allocator_stats,
        cases,
        triton_checks,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn full_suite_passes_and_emits_deterministic_json() {
        let report = run_full_conformance_suite().expect("full conformance suite should succeed");
        assert!(report.all_passed(), "report had failures: {report:#?}");
        assert_eq!(report.pass_rate_bps, MAX_PASS_RATE_BPS);
        assert!(report.total_count >= 25);

        let j1 = report.to_json();
        let j2 = report.to_json();
        assert_eq!(j1, j2);
        assert!(j1.contains("\"schema_version\": 1"));
        assert!(j1.contains("\"pass_rate_bps\": 10000"));
        assert!(j1.contains("\"all_passed\": true"));
        assert!(j1.contains("\"triton_vec_add_spirv15\""));
        assert!(j1.contains("\"cutile_shared_barrier_spirv15\""));
    }

    #[test]
    fn monotonic_improvement_rejects_regressions() {
        assert!(check_monotonic_improvement(0, 0, 10, 10));
        assert!(check_monotonic_improvement(10, 10, 10, 10));
        assert!(check_monotonic_improvement(8, 10, 17, 20));
        assert!(!check_monotonic_improvement(8, 10, 15, 20));
        assert!(!check_monotonic_improvement(10, 10, 9, 9));
        assert!(!check_monotonic_improvement(11, 10, 12, 12));
    }
}
