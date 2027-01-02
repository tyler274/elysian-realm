//! Integration tests for the deterministic `elysian-vk-compositor` benchmark corpus.

use elysian_vk_compositor::FRAME_BUDGET_US;
use elysian_vk_compositor::bench::{
    BENCH_SCHEMA_VERSION, compute_damage_reduction_bps, json_escape, run_default_bench_corpus,
};
use elysian_vk_compositor::scene::LoadOp;

#[test]
fn damage_reduction_bps_handles_edge_cases() {
    assert_eq!(compute_damage_reduction_bps(0, 0), 0);
    assert_eq!(compute_damage_reduction_bps(0, 100), 0);
    assert_eq!(compute_damage_reduction_bps(1000, 0), 10_000);
    assert_eq!(compute_damage_reduction_bps(1000, 250), 7_500);
    assert_eq!(compute_damage_reduction_bps(1000, 1000), 0);
    assert_eq!(compute_damage_reduction_bps(1000, 5000), 0);
    assert_eq!(compute_damage_reduction_bps(u64::MAX, 0), 10_000);
    assert_eq!(compute_damage_reduction_bps(u64::MAX, u64::MAX), 0);
}

#[test]
fn bench_corpus_exercises_damage_blur_shadow_hdr10_and_scanout() {
    let report = run_default_bench_corpus();
    assert_eq!(report.schema_version, BENCH_SCHEMA_VERSION);
    assert_eq!(report.provenance, "cpu_plan_corpus");
    assert_eq!(report.gpu_metrics_status, "PendingLive");
    assert_eq!(report.cpu_submit_p95_target_us, FRAME_BUDGET_US);
    assert_eq!(report.cases.len(), 4);

    let dmg = &report.cases[0];
    assert_eq!(dmg.scenario_id, "occlusion_damage_rects");
    assert_eq!(dmg.load_op, LoadOp::Load);
    assert_eq!(dmg.culled_nodes, 1);
    assert!(dmg.damage_reduction_bps > 9_000);
    assert_eq!(dmg.gpu_timing_status, "PendingLive");

    let blur = &report.cases[1];
    assert_eq!(blur.scenario_id, "wl_surface_commit");
    assert_eq!(blur.kawase_blur_passes, 1);
    assert_eq!(blur.drop_shadow_passes, 1);
    assert_eq!(blur.rounded_sdf_passes, 1);

    let hdr = &report.cases[2];
    assert_eq!(hdr.scenario_id, "wp_fractional_scale_v1");
    assert_eq!(hdr.hdr10_tonemap_passes, 1);
    assert_eq!(hdr.fractional_scale_passes, 1);

    let fs = &report.cases[3];
    assert_eq!(fs.scenario_id, "xdg_toplevel_fullscreen");
    assert_eq!(fs.culled_nodes, 0);
    assert_eq!(fs.opaque_passes, 1);
    assert_eq!(fs.pass_count, 1);
}

#[test]
fn bench_report_json_matches_runner_schema_and_escapes_strings() {
    let report = run_default_bench_corpus();
    let json_a = report.to_json();
    let json_b = report.to_json();
    assert_eq!(json_a, json_b);

    for needle in [
        "\"schema_version\": \"1.0\"",
        "\"provenance\": \"cpu_plan_corpus\"",
        "\"overall_status\": \"PendingLive\"",
        "\"target_compositor\": \"elysian-vk-compositor\"",
        "\"reference_compositor\": \"kwin_wayland\"",
        "\"elymalloc_provenance_ok\": null",
        "\"cpu_submit_p95_target_us\": 500.0",
        "\"cpu_plan_summary\":",
        "\"scenarios\": [",
        "\"occlusion_damage_rects\"",
        "\"wl_surface_commit\"",
        "\"wp_fractional_scale_v1\"",
        "\"xdg_toplevel_fullscreen\"",
        "\"metrics\": [",
        "\"cpu_submit_p95_us\"",
        "\"damage_reduction_ratio\"",
        "\"direct_scanout_bypass_rate\"",
        "\"elymalloc_rss_mib\"",
        "\"value\": null",
        "\"status\": \"PendingLive\"",
    ] {
        assert!(json_a.contains(needle), "missing JSON fragment: {needle}");
    }

    assert_eq!(
        json_escape("a\"b\\c\nd\re\tf\x01"),
        "a\\\"b\\\\c\\nd\\re\\tf\\u0001"
    );
}
