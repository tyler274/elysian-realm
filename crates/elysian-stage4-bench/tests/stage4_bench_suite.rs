//! Integration tests for `elysian-stage4-bench`.

use elysian_stage4_bench::compare::{MitigationId, MitigationRow};
use elysian_stage4_bench::pmu::{IbsOpSample, Zen5PmuSample, ibs_tag_rate_ppm};
use elysian_stage4_bench::{
    LatencyHistogram, PMU_48BIT_MASK, PaperId, RtLatencySummary, SCHEMA_VERSION,
    compute_pmu_metrics, delta_bps, overhead_bps, pmu_counter_delta_48bit, ratio_milli,
    synthetic_offline_report, write_json, write_markdown_tables,
};

#[test]
fn pmu_wraparound_and_derived_metrics() {
    assert_eq!(pmu_counter_delta_48bit(PMU_48BIT_MASK - 9, 5), 15);
    assert_eq!(pmu_counter_delta_48bit(100, 100), 0);

    let s = Zen5PmuSample {
        cycles: 1_000,
        instructions: 2_500,
        l1d_accesses: 1_000,
        l1d_misses: 25,
        llc_accesses: 500,
        llc_misses: 10,
        branch_misses: 5,
    };
    let m = compute_pmu_metrics(&s).expect("non-zero denominators");
    assert_eq!(m.ipc_milli, 2_500);
    assert_eq!(m.l1d_miss_ppm, 25_000);
    assert_eq!(m.llc_miss_ppm, 20_000);
    assert_eq!(m.branch_mpki_milli, 2_000);

    let zero = Zen5PmuSample { cycles: 0, ..s };
    assert!(compute_pmu_metrics(&zero).is_none());

    let ibs = IbsOpSample {
        total_ops: 200,
        tagged_ops: 190,
        remote_dram_ops: 1,
        tlb_miss_ops: 2,
        max_latency_cycles: 300,
    };
    assert_eq!(ibs_tag_rate_ppm(&ibs), Some(950_000));
    let invalid_ibs = IbsOpSample {
        tagged_ops: 201,
        ..ibs
    };
    assert!(ibs_tag_rate_ppm(&invalid_ibs).is_none());
}

#[test]
fn histogram_merge_quantiles_and_deadline_fail_closed() {
    let mut a = LatencyHistogram::new();
    let mut b = LatencyHistogram::new();
    for v in [100u64, 200, 300, 400, 500] {
        a.record(v);
    }
    for v in [600u64, 700, 800, 900, 10_000] {
        b.record(v);
    }
    a.merge(&b);
    assert_eq!(a.total_count(), 10);
    assert_eq!(a.min_ns(), 100);
    assert_eq!(a.max_ns(), 10_000);
    let ok = RtLatencySummary::from_histogram(&a, 20_000);
    assert!(ok.determinism_pass);
    assert!(
        ok.p50_ns <= ok.p99_ns
            && ok.p99_ns <= ok.p999_ns
            && ok.p999_ns <= ok.p9999_ns
            && ok.p9999_ns <= ok.max_ns
    );

    let fail = RtLatencySummary::from_histogram(&a, 2_000);
    assert!(!fail.determinism_pass);
    assert!(fail.deadline_misses >= 1);

    let empty = LatencyHistogram::new();
    assert!(!RtLatencySummary::from_histogram(&empty, 100_000).determinism_pass);
}

#[test]
fn comparison_and_mitigation_budgets_fail_closed() {
    assert_eq!(delta_bps(0, 10), None);
    assert_eq!(delta_bps(1_000, 950), Some(-500));
    assert_eq!(delta_bps(1_000, 1_120), Some(1_200));
    assert_eq!(ratio_milli(0, 5), None);
    assert_eq!(ratio_milli(1_000, 1_050), Some(1_050));
    assert_eq!(overhead_bps(0, 100), None);
    assert_eq!(overhead_bps(1_000, 900), Some(0));
    assert_eq!(overhead_bps(1_000, 1_035), Some(350));

    let good = MitigationRow::new(MitigationId::Ibpb, PaperId::P1, 1_000, 1_030, 300);
    assert!(good.within_budget());
    let over = MitigationRow::new(MitigationId::Srso, PaperId::P2, 1_000, 1_031, 300);
    assert!(!over.within_budget());
    let zero_off = MitigationRow::new(MitigationId::SmapSmep, PaperId::P1, 0, 10, 500);
    assert!(!zero_off.within_budget());
}

#[test]
fn json_and_markdown_emitters_are_deterministic_and_honest() {
    let report = synthetic_offline_report(28_666);
    assert!(report.all_budgets_ok());

    let mut json_a = String::new();
    let mut json_b = String::new();
    write_json(&report, &mut json_a).expect("write json a");
    write_json(&synthetic_offline_report(28_666), &mut json_b).expect("write json b");
    assert_eq!(json_a, json_b);
    assert!(json_a.contains(SCHEMA_VERSION));
    assert!(json_a.contains("\"evidence_kind\": \"synthetic-offline\""));
    assert!(json_a.contains("\"hardware_blocked\": true"));
    assert!(json_a.contains("\"DAB-638\""));
    assert!(json_a.contains("\"p999_ns\""));
    assert!(json_a.contains("\"max_wcet_ns\""));
    assert!(json_a.contains("\"rt-deterministic\""));

    let mut md = String::new();
    write_markdown_tables(&report, &mut md).expect("write markdown");
    assert!(md.contains("NOTICE: Evidence classification is `synthetic-offline`"));
    assert!(md.contains("`strict`, `balanced`, `performance`, `rt-deterministic`"));
    assert!(md.contains("Max WCET"));
    for p in PaperId::ALL {
        assert!(md.contains(p.as_str()), "missing paper {}", p.as_str());
    }
    assert!(!md.contains('\u{2014}'), "unexpected em dash in markdown");
}

#[test]
fn json_escape_escapes_control_quote_and_backslash() {
    use elysian_stage4_bench::escape_json_byte;
    let mut out = String::new();
    for b in [b'"', b'\\', b'\n', b'\t', 0x07, b'A', 0x80, 0xff] {
        escape_json_byte(b, &mut out).expect("escape");
    }
    assert_eq!(out, r#"\"\\\n\t\u0007A\u0080\u00ff"#);
}
