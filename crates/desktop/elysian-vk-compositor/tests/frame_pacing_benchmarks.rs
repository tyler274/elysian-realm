//! Pure-safe Wayland/Vulkan compositor frame-pacing and surface-commit
//! differential microbenchmarks (`DAB-3674`, Milestone M66).
//!
//! Computes nearest-rank `p50`/`p95`/`p99`/`max` latency percentiles in
//! nanoseconds using `std::time::Instant` and `std::hint::black_box`, with
//! `cfg!(miri)`-gated iteration counts so every benchmark executes quickly
//! under both native CI and Miri Tree Borrows. No wall-clock thresholds are
//! asserted (shared CI runners vary in timing); structural invariants,
//! differential plan outcomes, and percentile ordering are enforced instead.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use elysian_vk_compositor::FRAME_BUDGET_US;
use elysian_vk_compositor::bench::{
    default_bench_corpus, run_bench_case, run_default_bench_corpus,
};
use elysian_vk_compositor::budget::FrameRingBudgeter;
use elysian_vk_compositor::damage::{DamageRegion, SwapchainAgeRing};
use elysian_vk_compositor::geometry::Rect;
use elysian_vk_compositor::scene::{
    BlendMode, ColorSpace, LoadOp, SceneGraph, SceneNode, SurfaceEffect, plan_frame_graph,
};

/// Nearest-rank latency percentile summary measured in nanoseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct LatencySummary {
    sample_count: usize,
    min_ns: u64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
}

fn nearest_rank(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_mul(pct))
        .div_ceil(100)
        .saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn compute_percentiles(samples: &mut [u64]) -> LatencySummary {
    if samples.is_empty() {
        return LatencySummary::default();
    }
    samples.sort_unstable();
    LatencySummary {
        sample_count: samples.len(),
        min_ns: samples[0],
        p50_ns: nearest_rank(samples, 50),
        p95_ns: nearest_rank(samples, 95),
        p99_ns: nearest_rank(samples, 99),
        max_ns: samples[samples.len() - 1],
    }
}

fn bench_counts() -> (usize, usize) {
    if cfg!(miri) { (1, 4) } else { (16, 200) }
}

fn measure_ns(
    name: &str,
    warmup: usize,
    iters: usize,
    mut op: impl FnMut(usize),
) -> LatencySummary {
    for i in 0..warmup {
        op(i);
    }
    let mut samples = Vec::with_capacity(iters);
    for i in 0..iters {
        let start = Instant::now();
        op(warmup + i);
        let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples.push(elapsed_ns);
    }
    let summary = compute_percentiles(&mut samples);
    assert_eq!(summary.sample_count, iters);
    assert!(summary.min_ns <= summary.p50_ns);
    assert!(summary.p50_ns <= summary.p95_ns);
    assert!(summary.p95_ns <= summary.p99_ns);
    assert!(summary.p99_ns <= summary.max_ns);
    eprintln!(
        "[bench] {name} n={} min={}ns p50={}ns p95={}ns p99={}ns max={}ns",
        summary.sample_count,
        summary.min_ns,
        summary.p50_ns,
        summary.p95_ns,
        summary.p99_ns,
        summary.max_ns
    );
    summary
}

#[test]
fn percentile_summary_handles_empty_single_and_exact_ranks() {
    assert_eq!(compute_percentiles(&mut []), LatencySummary::default());
    assert_eq!(
        compute_percentiles(&mut [42]),
        LatencySummary {
            sample_count: 1,
            min_ns: 42,
            p50_ns: 42,
            p95_ns: 42,
            p99_ns: 42,
            max_ns: 42,
        }
    );

    let mut samples: Vec<u64> = (1..=100).rev().collect();
    assert_eq!(
        compute_percentiles(&mut samples),
        LatencySummary {
            sample_count: 100,
            min_ns: 1,
            p50_ns: 50,
            p95_ns: 95,
            p99_ns: 99,
            max_ns: 100,
        }
    );
}

#[test]
fn bench_frame_pacing_ring_cycle() {
    let (warmup, iters) = bench_counts();
    let mut budgeter = FrameRingBudgeter::new(3);
    let mut last_timeline = 0u64;

    let _summary = measure_ns("frame_pacing_ring_cycle", warmup, iters, |i| {
        let (slot, timeline) = budgeter.acquire_frame();
        assert!(slot < 3);
        assert!(timeline > last_timeline);
        last_timeline = timeline;
        let sched_us = u32::try_from(120 + (i % 180)).unwrap_or(FRAME_BUDGET_US);
        let entry = budgeter
            .record_completion(slot, timeline, sched_us)
            .unwrap();
        assert!(entry.within_budget);
        let snap = black_box(budgeter.summary());
        assert_eq!(snap.last_timeline_value, timeline);
    });

    let final_snap = budgeter.summary();
    assert_eq!(final_snap.total_frames, (warmup + iters) as u64);
    assert_eq!(final_snap.over_budget_frames, 0);
    assert!(final_snap.p95_schedule_us <= FRAME_BUDGET_US);
}

#[test]
fn bench_surface_commit_partial_vs_full_damage_differential() {
    let (warmup, iters) = bench_counts();
    let corpus = default_bench_corpus();
    let partial_case = &corpus[0];
    let mut full_case = partial_case.clone();
    full_case.damage = DamageRegion::full(full_case.output);

    let partial_summary = measure_ns("surface_commit_partial_damage", warmup, iters, |_| {
        let metrics = black_box(run_bench_case(black_box(partial_case)));
        assert_eq!(metrics.load_op, LoadOp::Load);
        assert_eq!(metrics.culled_nodes, 1);
        assert!(metrics.damage_reduction_bps > 9_000);
    });
    let full_summary = measure_ns("surface_commit_full_damage", warmup, iters, |_| {
        let metrics = black_box(run_bench_case(black_box(&full_case)));
        assert_eq!(metrics.load_op, LoadOp::Clear);
        assert_eq!(metrics.culled_nodes, 1);
        assert_eq!(metrics.damage_reduction_bps, 0);
    });

    assert_eq!(partial_summary.sample_count, full_summary.sample_count);
    let p = run_bench_case(partial_case);
    let f = run_bench_case(&full_case);
    assert!(p.damage_area < f.damage_area);
    assert!(p.damage_reduction_bps > f.damage_reduction_bps);
}

#[test]
fn bench_surface_commit_multi_layer_effects_and_buffer_age() {
    let (warmup, iters) = bench_counts();
    let uhd = Rect::new(0, 0, 3840, 2160);
    let mut scene = SceneGraph::new();
    scene.push(SceneNode {
        id: 1,
        bounds: uhd,
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    scene.push(SceneNode {
        id: 2,
        bounds: Rect::new(200, 120, 1280, 720),
        z_order: 1,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    scene.push(SceneNode {
        id: 3,
        bounds: Rect::new(160, 80, 1600, 900),
        z_order: 2,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Hdr10Pq,
        effect: SurfaceEffect {
            rounded_radius_px: 12,
            blur_passes: 4,
            shadow_radius_px: 20,
            shadow_offset_x: 0,
            shadow_offset_y: 8,
            scale_permille: 1500,
        },
        damaged: true,
    });
    let mut damage = DamageRegion::new();
    damage.add(Rect::new(160, 80, 1600, 900));

    let _effects = measure_ns("surface_commit_multi_layer_effects", warmup, iters, |_| {
        let graph = black_box(plan_frame_graph(
            black_box(&scene),
            uhd,
            black_box(&damage),
            false,
            true,
        ));
        assert_eq!(graph.load_op, LoadOp::Load);
        assert!(graph.passes.len() >= 5);
    });

    let mut ring = SwapchainAgeRing::new(uhd, 3);
    let f1 = DamageRegion::full(Rect::new(100, 100, 64, 64));
    let f2 = DamageRegion::full(Rect::new(400, 300, 128, 96));
    let f3 = DamageRegion::full(Rect::new(900, 500, 48, 48));
    let cur = DamageRegion::full(Rect::new(200, 200, 32, 32));
    assert_eq!(ring.damage_for_age(&cur, 0).rects(), &[uhd]);
    ring.record_frame(&f1);
    ring.record_frame(&f2);
    ring.record_frame(&f3);
    assert_eq!(ring.recorded_frames(), 3);
    assert_eq!(ring.damage_for_age(&cur, 4).rects(), &[uhd]);

    let _age = measure_ns("swapchain_buffer_age_damage", warmup, iters, |i| {
        let step_rect = Rect::new(i32::try_from((i * 17) % 1000).unwrap_or(0), 120, 40, 40);
        let step_dmg = DamageRegion::full(step_rect);
        let age1 = black_box(ring.damage_for_age(&step_dmg, 1));
        let age2 = black_box(ring.damage_for_age(&step_dmg, 2));
        assert!(age1.rects().len() >= 2);
        assert!(age2.rects().len() >= age1.rects().len());
        assert!(!age2.was_coalesced());
        ring.record_frame(&step_dmg);
    });
}

#[test]
fn bench_default_corpus_json_pipeline_is_deterministic() {
    let (warmup, iters) = bench_counts();
    let baseline = run_default_bench_corpus();
    let baseline_json = baseline.to_json();
    assert_eq!(baseline.cases.len(), 4);
    assert_eq!(baseline.gpu_metrics_status, "PendingLive");
    assert!(baseline.mean_damage_reduction_bps > 0);

    let _json = measure_ns("default_corpus_report_json", warmup, iters, |_| {
        let report = run_default_bench_corpus();
        let json = black_box(report.to_json());
        assert_eq!(json, baseline_json);
    });
}
