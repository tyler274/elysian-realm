//! Deterministic multi-layer benchmark corpus and JSON telemetry serializer
//! aligned with `scripts/run-compositor-diff-perf.py`.
//!
//! Only deterministic CPU scene-graph planning metrics are computed here; all
//! live GPU/hardware timing slots are emitted explicitly as `null` /
//! `"PendingLive"`.

use std::fmt::Write as _;

use crate::FRAME_BUDGET_US;
use crate::damage::DamageRegion;
use crate::geometry::Rect;
use crate::scene::{
    BlendMode, ColorSpace, LoadOp, PipelineKind, SceneGraph, SceneNode, SurfaceEffect,
    plan_frame_graph,
};

/// Schema version matching `scripts/run-compositor-diff-perf.py`.
pub const BENCH_SCHEMA_VERSION: &str = "1.0";

/// Classification for one deterministic scene-graph benchmark case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchCaseKind {
    /// Occluded multi-window stack with small partial cursor/editor damage.
    MultiLayerDamage,
    /// Frosted translucent surface exercising Kawase blur, SDF rounding, and drop shadow.
    KawaseBlurAndShadow,
    /// HDR10 PQ video window under fractional scaling on an SDR output.
    Hdr10ToneMapAndFractionalScale,
    /// Unoccluded opaque fullscreen surface eligible for direct scanout.
    FullscreenDirectScanout,
}

/// Deterministic input case for the CPU scene-graph benchmark corpus.
#[derive(Clone, Debug)]
pub struct BenchCase {
    /// Scenario identifier aligned with `DIFF_SCENARIOS` in `scripts/run-compositor-diff-perf.py`.
    pub scenario_id: &'static str,
    /// Workload family covered by this case.
    pub kind: BenchCaseKind,
    /// Target output dimensions in pixels.
    pub output: Rect,
    /// Whether the target output accepts native HDR10 PQ content.
    pub output_is_hdr: bool,
    /// Whether `VK_EXT_descriptor_buffer` is advertised on the planned passes.
    pub use_descriptor_buffer: bool,
    /// Deterministic scene graph evaluated for this case.
    pub scene: SceneGraph,
    /// Damage region applied for this frame.
    pub damage: DamageRegion,
}

/// Deterministic CPU scene-graph planning metrics for a single [`BenchCase`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchPlanMetrics {
    /// Scenario identifier matching [`BenchCase::scenario_id`].
    pub scenario_id: &'static str,
    /// Number of input scene nodes before culling.
    pub total_nodes: usize,
    /// Nodes eliminated by front-to-back opaque occlusion culling.
    pub culled_nodes: usize,
    /// Visible nodes skipped because they do not intersect frame damage.
    pub undamaged_skipped: usize,
    /// Total emitted draw passes in the planned frame graph.
    pub pass_count: usize,
    /// Count of `KawaseBlur` passes.
    pub kawase_blur_passes: usize,
    /// Count of `DropShadow` passes.
    pub drop_shadow_passes: usize,
    /// Count of `RoundedRectSdf` passes.
    pub rounded_sdf_passes: usize,
    /// Count of `Hdr10ToneMap` passes.
    pub hdr10_tonemap_passes: usize,
    /// Count of `FractionalScaleBlit` passes.
    pub fractional_scale_passes: usize,
    /// Count of `OpaqueSurface` passes.
    pub opaque_passes: usize,
    /// Count of `BlendedSurface` passes.
    pub blended_passes: usize,
    /// Attachment load operation selected for the frame graph.
    pub load_op: LoadOp,
    /// Total output pixel area (`width * height`).
    pub output_area: u64,
    /// Saturated sum of clipped damage rectangle areas.
    pub damage_area: u64,
    /// Fraction of output pixels skipped by damage tracking, in basis points (`0..=10_000`).
    pub damage_reduction_bps: u32,
    /// Scissor rectangles emitted across all draw passes.
    pub planned_rects: Vec<Rect>,
    /// Status tag for unmeasured GPU execution timings (always `"PendingLive"`).
    pub gpu_timing_status: &'static str,
}

/// Aggregate benchmark corpus report matching `scripts/run-compositor-diff-perf.py`'s schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchCorpusReport {
    /// Schema version string (`"1.0"`).
    pub schema_version: &'static str,
    /// Provenance marker distinguishing CPU plan output from live hardware runs.
    pub provenance: &'static str,
    /// Target compositor crate name.
    pub target_compositor: &'static str,
    /// Reference compositor name expected by the differential runner.
    pub reference_compositor: &'static str,
    /// Target CPU submit p95 budget in microseconds ([`FRAME_BUDGET_US`]).
    pub cpu_submit_p95_target_us: u32,
    /// Per-case deterministic CPU planning metrics.
    pub cases: Vec<BenchPlanMetrics>,
    /// Mean damage reduction across all cases in basis points (`0..=10_000`).
    pub mean_damage_reduction_bps: u32,
    /// Overall status of hardware GPU timings (always `"PendingLive"`).
    pub gpu_metrics_status: &'static str,
}

/// Computes the fraction of `output_area` skipped by `damage_area` in basis
/// points (`0..=10_000`) using overflow-free `u128` arithmetic.
#[must_use]
pub const fn compute_damage_reduction_bps(output_area: u64, damage_area: u64) -> u32 {
    if output_area == 0 {
        return 0;
    }
    let clamped = if damage_area > output_area {
        output_area
    } else {
        damage_area
    };
    let saved = output_area - clamped;
    let bps = (saved as u128).saturating_mul(10_000) / (output_area as u128);
    bps as u32
}

/// Evaluates one deterministic [`BenchCase`] via [`plan_frame_graph`].
#[must_use]
pub fn run_bench_case(case: &BenchCase) -> BenchPlanMetrics {
    let graph = plan_frame_graph(
        &case.scene,
        case.output,
        &case.damage,
        case.output_is_hdr,
        case.use_descriptor_buffer,
    );

    let mut kawase_blur_passes = 0usize;
    let mut drop_shadow_passes = 0usize;
    let mut rounded_sdf_passes = 0usize;
    let mut hdr10_tonemap_passes = 0usize;
    let mut fractional_scale_passes = 0usize;
    let mut opaque_passes = 0usize;
    let mut blended_passes = 0usize;
    let mut planned_rects = Vec::new();

    for pass in &graph.passes {
        match pass.pipeline {
            PipelineKind::KawaseBlur { .. } => kawase_blur_passes += 1,
            PipelineKind::DropShadow { .. } => drop_shadow_passes += 1,
            PipelineKind::RoundedRectSdf { .. } => rounded_sdf_passes += 1,
            PipelineKind::Hdr10ToneMap => hdr10_tonemap_passes += 1,
            PipelineKind::FractionalScaleBlit { .. } => fractional_scale_passes += 1,
            PipelineKind::OpaqueSurface => opaque_passes += 1,
            PipelineKind::BlendedSurface => blended_passes += 1,
        }
        planned_rects.extend_from_slice(&pass.rects);
    }

    let output_area = case.output.area();
    let damage_area = case
        .damage
        .rects()
        .iter()
        .filter_map(|r| r.intersect(case.output))
        .fold(0u64, |acc, r| acc.saturating_add(r.area()));
    let damage_reduction_bps = compute_damage_reduction_bps(output_area, damage_area);

    BenchPlanMetrics {
        scenario_id: case.scenario_id,
        total_nodes: case.scene.nodes().len(),
        culled_nodes: graph.culled_nodes,
        undamaged_skipped: graph.undamaged_skipped,
        pass_count: graph.passes.len(),
        kawase_blur_passes,
        drop_shadow_passes,
        rounded_sdf_passes,
        hdr10_tonemap_passes,
        fractional_scale_passes,
        opaque_passes,
        blended_passes,
        load_op: graph.load_op,
        output_area,
        damage_area,
        damage_reduction_bps,
        planned_rects,
        gpu_timing_status: "PendingLive",
    }
}

/// Builds the default 4-case deterministic multi-layer benchmark corpus covering
/// partial damage/occlusion, Kawase blur + drop shadow + rounded corners,
/// HDR10 PQ tone-mapping + fractional scaling, and fullscreen direct scanout.
#[must_use]
pub fn default_bench_corpus() -> Vec<BenchCase> {
    let fhd = Rect::new(0, 0, 1920, 1080);
    let uhd = Rect::new(0, 0, 3840, 2160);

    // 1. Multi-layer occlusion and partial damage.
    let mut s1 = SceneGraph::new();
    s1.push(SceneNode {
        id: 1,
        bounds: fhd,
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    s1.push(SceneNode {
        id: 2,
        bounds: Rect::new(160, 120, 800, 600),
        z_order: 1,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    // Fully occludes node 2 and leaves background partially visible.
    s1.push(SceneNode {
        id: 3,
        bounds: Rect::new(120, 80, 960, 720),
        z_order: 2,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: true,
    });
    let mut d1 = DamageRegion::new();
    d1.add(Rect::new(200, 160, 320, 48));

    // 2. Kawase blur, rounded SDF corners, and drop shadow.
    let mut s2 = SceneGraph::new();
    s2.push(SceneNode {
        id: 10,
        bounds: fhd,
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    s2.push(SceneNode {
        id: 11,
        bounds: Rect::new(400, 200, 1120, 680),
        z_order: 1,
        blend: BlendMode::PremultipliedAlpha,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect {
            rounded_radius_px: 12,
            blur_passes: 4,
            shadow_radius_px: 24,
            shadow_offset_x: 0,
            shadow_offset_y: 8,
            scale_permille: 1000,
        },
        damaged: true,
    });
    let d2 = DamageRegion::full(fhd);

    // 3. HDR10 PQ video window with fractional scaling on an SDR output.
    let mut s3 = SceneGraph::new();
    s3.push(SceneNode {
        id: 20,
        bounds: uhd,
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    s3.push(SceneNode {
        id: 21,
        bounds: Rect::new(320, 180, 2560, 1440),
        z_order: 1,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Hdr10Pq,
        effect: SurfaceEffect {
            rounded_radius_px: 0,
            blur_passes: 0,
            shadow_radius_px: 0,
            shadow_offset_x: 0,
            shadow_offset_y: 0,
            scale_permille: 1500,
        },
        damaged: true,
    });
    let mut d3 = DamageRegion::new();
    d3.add(Rect::new(320, 180, 2560, 1440));

    // 4. Fullscreen direct-scanout candidate.
    let mut s4 = SceneGraph::new();
    s4.push(SceneNode {
        id: 30,
        bounds: fhd,
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: true,
    });
    let d4 = DamageRegion::full(fhd);

    vec![
        BenchCase {
            scenario_id: "occlusion_damage_rects",
            kind: BenchCaseKind::MultiLayerDamage,
            output: fhd,
            output_is_hdr: false,
            use_descriptor_buffer: true,
            scene: s1,
            damage: d1,
        },
        BenchCase {
            scenario_id: "wl_surface_commit",
            kind: BenchCaseKind::KawaseBlurAndShadow,
            output: fhd,
            output_is_hdr: false,
            use_descriptor_buffer: true,
            scene: s2,
            damage: d2,
        },
        BenchCase {
            scenario_id: "wp_fractional_scale_v1",
            kind: BenchCaseKind::Hdr10ToneMapAndFractionalScale,
            output: uhd,
            output_is_hdr: false,
            use_descriptor_buffer: true,
            scene: s3,
            damage: d3,
        },
        BenchCase {
            scenario_id: "xdg_toplevel_fullscreen",
            kind: BenchCaseKind::FullscreenDirectScanout,
            output: fhd,
            output_is_hdr: false,
            use_descriptor_buffer: true,
            scene: s4,
            damage: d4,
        },
    ]
}

/// Runs all cases from [`default_bench_corpus`] and builds a [`BenchCorpusReport`].
#[must_use]
pub fn run_default_bench_corpus() -> BenchCorpusReport {
    let corpus = default_bench_corpus();
    let cases: Vec<BenchPlanMetrics> = corpus.iter().map(run_bench_case).collect();
    let mean_damage_reduction_bps = if cases.is_empty() {
        0
    } else {
        let sum: u64 = cases
            .iter()
            .map(|c| u64::from(c.damage_reduction_bps))
            .sum();
        (sum / (cases.len() as u64)) as u32
    };
    BenchCorpusReport {
        schema_version: BENCH_SCHEMA_VERSION,
        provenance: "cpu_plan_corpus",
        target_compositor: "elysian-vk-compositor",
        reference_compositor: "kwin_wayland",
        cpu_submit_p95_target_us: FRAME_BUDGET_US,
        cases,
        mean_damage_reduction_bps,
        gpu_metrics_status: "PendingLive",
    }
}

/// Escapes a string for safe inclusion inside a JSON string literal.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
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
    out
}

impl BenchCorpusReport {
    /// Serializes this report to deterministic JSON matching the schema of
    /// `scripts/run-compositor-diff-perf.py`.
    ///
    /// Hardware timing metrics are always emitted as `null` / `"PendingLive"`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        let _ = writeln!(
            s,
            "  \"schema_version\": \"{}\",",
            json_escape(self.schema_version)
        );
        let _ = writeln!(s, "  \"provenance\": \"{}\",", json_escape(self.provenance));
        let _ = writeln!(
            s,
            "  \"overall_status\": \"{}\",",
            json_escape(self.gpu_metrics_status)
        );
        let _ = writeln!(
            s,
            "  \"target_compositor\": \"{}\",",
            json_escape(self.target_compositor)
        );
        let _ = writeln!(
            s,
            "  \"reference_compositor\": \"{}\",",
            json_escape(self.reference_compositor)
        );
        s.push_str("  \"elymalloc_provenance_ok\": null,\n");
        s.push_str("  \"thresholds\": {\n");
        let _ = writeln!(
            s,
            "    \"cpu_submit_p95_target_us\": {}.0",
            self.cpu_submit_p95_target_us
        );
        s.push_str("  },\n");
        s.push_str("  \"cpu_plan_summary\": {\n");
        let _ = writeln!(s, "    \"case_count\": {},", self.cases.len());
        let _ = writeln!(
            s,
            "    \"mean_damage_reduction_bps\": {}",
            self.mean_damage_reduction_bps
        );
        s.push_str("  },\n");

        s.push_str("  \"scenarios\": [\n");
        for (idx, c) in self.cases.iter().enumerate() {
            let load_op = match c.load_op {
                LoadOp::Clear => "Clear",
                LoadOp::Load => "Load",
            };
            s.push_str("    {\n");
            let _ = writeln!(s, "      \"id\": \"{}\",", json_escape(c.scenario_id));
            let _ = writeln!(
                s,
                "      \"status\": \"{}\",",
                json_escape(c.gpu_timing_status)
            );
            s.push_str("      \"cpu_plan_metrics\": {\n");
            let _ = writeln!(s, "        \"total_nodes\": {},", c.total_nodes);
            let _ = writeln!(s, "        \"culled_nodes\": {},", c.culled_nodes);
            let _ = writeln!(s, "        \"undamaged_skipped\": {},", c.undamaged_skipped);
            let _ = writeln!(s, "        \"pass_count\": {},", c.pass_count);
            let _ = writeln!(
                s,
                "        \"kawase_blur_passes\": {},",
                c.kawase_blur_passes
            );
            let _ = writeln!(
                s,
                "        \"drop_shadow_passes\": {},",
                c.drop_shadow_passes
            );
            let _ = writeln!(
                s,
                "        \"rounded_sdf_passes\": {},",
                c.rounded_sdf_passes
            );
            let _ = writeln!(
                s,
                "        \"hdr10_tonemap_passes\": {},",
                c.hdr10_tonemap_passes
            );
            let _ = writeln!(
                s,
                "        \"fractional_scale_passes\": {},",
                c.fractional_scale_passes
            );
            let _ = writeln!(s, "        \"opaque_passes\": {},", c.opaque_passes);
            let _ = writeln!(s, "        \"blended_passes\": {},", c.blended_passes);
            let _ = writeln!(s, "        \"load_op\": \"{load_op}\",");
            let _ = writeln!(s, "        \"output_area\": {},", c.output_area);
            let _ = writeln!(s, "        \"damage_area\": {},", c.damage_area);
            let _ = writeln!(
                s,
                "        \"damage_reduction_bps\": {}",
                c.damage_reduction_bps
            );
            s.push_str("      },\n");
            s.push_str("      \"planned_rects\": [");
            for (r_idx, r) in c.planned_rects.iter().enumerate() {
                if r_idx > 0 {
                    s.push_str(", ");
                }
                let _ = write!(
                    s,
                    "{{\"x\": {}, \"y\": {}, \"width\": {}, \"height\": {}}}",
                    r.x, r.y, r.width, r.height
                );
            }
            s.push_str("]\n");
            if idx + 1 < self.cases.len() {
                s.push_str("    },\n");
            } else {
                s.push_str("    }\n");
            }
        }
        s.push_str("  ],\n");

        let pending_metrics: [(&str, &str, &str, bool); 8] = [
            ("cpu_submit_p50_us", "us", "le", false),
            ("cpu_submit_p95_us", "us", "lt", true),
            ("cpu_submit_p99_us", "us", "le", false),
            ("input_to_photon_p95_ms", "ms", "le", false),
            ("vrr_cadence_jitter_p95_us", "us", "le", false),
            ("damage_reduction_ratio", "ratio", "ge", false),
            ("direct_scanout_bypass_rate", "ratio", "ge", false),
            ("elymalloc_rss_mib", "MiB", "info", false),
        ];
        s.push_str("  \"metrics\": [\n");
        for (idx, &(id, unit, comp, gating)) in pending_metrics.iter().enumerate() {
            s.push_str("    {\n");
            let _ = writeln!(s, "      \"id\": \"{id}\",");
            s.push_str("      \"value\": null,\n");
            let _ = writeln!(s, "      \"unit\": \"{unit}\",");
            let _ = writeln!(s, "      \"comparator\": \"{comp}\",");
            let _ = writeln!(s, "      \"gating\": {gating},");
            s.push_str("      \"status\": \"PendingLive\"\n");
            if idx + 1 < pending_metrics.len() {
                s.push_str("    },\n");
            } else {
                s.push_str("    }\n");
            }
        }
        s.push_str("  ]\n");
        s.push_str("}\n");
        s
    }
}
