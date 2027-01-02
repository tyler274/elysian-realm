//! Headless golden frame-graph, occlusion, damage-ring, extension, and budget tests.

use elysian_vk_compositor::budget::{BudgetError, FrameRingBudgeter};
use elysian_vk_compositor::damage::{DamageRegion, SwapchainAgeRing};
use elysian_vk_compositor::extensions::{
    EXT_DESCRIPTOR_BUFFER, EXT_EXTERNAL_MEMORY_DMA_BUF, EXT_IMAGE_DRM_FORMAT_MODIFIER,
    EXT_PRESENT_WAIT, VkApiVersion, VkCapabilityError, VkExtensionSet, check_device_capabilities,
};
use elysian_vk_compositor::geometry::Rect;
use elysian_vk_compositor::scene::{
    BlendMode, ColorSpace, LoadOp, PipelineKind, SceneGraph, SceneNode, SurfaceEffect,
    cull_front_to_back, plan_frame_graph,
};
use elysian_vk_compositor::{FRAME_BUDGET_US, MAX_DAMAGE_RECTS};

#[test]
fn vulkan_extension_negotiation_handles_1_3_and_1_4() {
    assert_eq!(
        check_device_capabilities(VkApiVersion::new(1, 2, 0), VkExtensionSet::empty()),
        Err(VkCapabilityError::ApiVersionTooOld(VkApiVersion::new(
            1, 2, 0
        )))
    );
    let partial = VkExtensionSet::from_names(&[EXT_EXTERNAL_MEMORY_DMA_BUF]);
    assert_eq!(
        check_device_capabilities(VkApiVersion::V1_3, partial),
        Err(VkCapabilityError::MissingRequiredExtensions(
            VkExtensionSet::IMAGE_DRM_FORMAT_MODIFIER
        ))
    );
    let full = VkExtensionSet::from_names(&[
        EXT_DESCRIPTOR_BUFFER,
        EXT_EXTERNAL_MEMORY_DMA_BUF,
        EXT_IMAGE_DRM_FORMAT_MODIFIER,
        EXT_PRESENT_WAIT,
    ]);
    let neg = check_device_capabilities(VkApiVersion::V1_4, full).unwrap();
    assert!(neg.use_descriptor_buffer);
    assert!(neg.use_present_wait);
    assert!(neg.vulkan_1_4_ready);
}

#[test]
fn front_to_back_occlusion_culls_covered_and_splits_partial() {
    let output = Rect::new(0, 0, 1920, 1080);
    let mut scene = SceneGraph::new();
    // Completely covered wallpaper.
    scene.push(SceneNode {
        id: 1,
        bounds: output,
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    // Fullscreen opaque backdrop.
    scene.push(SceneNode {
        id: 2,
        bounds: output,
        z_order: 10,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: true,
    });
    // Translucent overlay does NOT occlude node 2.
    scene.push(SceneNode {
        id: 3,
        bounds: Rect::new(100, 100, 400, 300),
        z_order: 20,
        blend: BlendMode::PremultipliedAlpha,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: true,
    });

    let (visible, culled) = cull_front_to_back(&scene, output);
    assert_eq!(culled, 1);
    assert_eq!(visible.len(), 2);
    assert_eq!(visible[0].node.id, 3);
    assert_eq!(visible[1].node.id, 2);
    assert_eq!(visible[1].visible_rects, vec![output]);

    let (parts, count) = Rect::new(0, 0, 100, 100).subtract(Rect::new(25, 25, 50, 50));
    assert_eq!(count, 4);
    let area: u64 = parts
        .into_iter()
        .take(count)
        .flatten()
        .map(Rect::area)
        .sum();
    assert_eq!(area, 100 * 100 - 50 * 50);
}

#[test]
fn damage_ring_age_and_coalescing_are_conservative() {
    let output = Rect::new(0, 0, 1000, 1000);
    let mut ring = SwapchainAgeRing::new(output, 3);
    let cur = DamageRegion::full(Rect::new(0, 0, 10, 10));

    // Age 0 or stale age triggers full repaint.
    assert_eq!(ring.damage_for_age(&cur, 0).rects(), &[output]);
    assert_eq!(ring.damage_for_age(&cur, 1).rects(), &[output]);

    let f1 = DamageRegion::full(Rect::new(100, 100, 50, 50));
    let f2 = DamageRegion::full(Rect::new(300, 300, 40, 40));
    ring.record_frame(&f1);
    ring.record_frame(&f2);

    let age1 = ring.damage_for_age(&cur, 1);
    assert_eq!(age1.rects().len(), 2);
    assert!(age1.intersects(Rect::new(300, 300, 1, 1)));
    assert!(!age1.intersects(Rect::new(100, 100, 1, 1)));

    let age2 = ring.damage_for_age(&cur, 2);
    assert_eq!(age2.rects().len(), 3);
    assert!(age2.intersects(Rect::new(100, 100, 1, 1)));

    // Overflow beyond MAX_DAMAGE_RECTS coalesces without losing coverage.
    let mut overflow = DamageRegion::new();
    for i in 0..(MAX_DAMAGE_RECTS + 5) {
        let pos = (i as i32) * 10;
        overflow.add(Rect::new(pos, pos, 4, 4));
    }
    assert!(overflow.was_coalesced());
    assert_eq!(overflow.rects().len(), 1);
    assert!(overflow.rects()[0].contains_rect(Rect::new(0, 0, 4, 4)));
}

#[test]
fn golden_frame_graph_orders_effect_passes_and_skips_undamaged() {
    let output = Rect::new(0, 0, 1920, 1080);
    let mut scene = SceneGraph::new();
    scene.push(SceneNode {
        id: 10,
        bounds: Rect::new(1200, 600, 300, 200),
        z_order: 1,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: false,
    });
    scene.push(SceneNode {
        id: 20,
        bounds: Rect::new(100, 100, 640, 480),
        z_order: 2,
        blend: BlendMode::PremultipliedAlpha,
        color_space: ColorSpace::Hdr10Pq,
        effect: SurfaceEffect {
            rounded_radius_px: 12,
            blur_passes: 3,
            shadow_radius_px: 16,
            shadow_offset_x: 0,
            shadow_offset_y: 8,
            scale_permille: 1500,
        },
        damaged: true,
    });
    let mut damage = DamageRegion::new();
    damage.add(Rect::new(100, 100, 640, 480));

    let graph = plan_frame_graph(&scene, output, &damage, false, true);
    assert_eq!(graph.load_op, LoadOp::Load);
    assert_eq!(graph.undamaged_skipped, 1);
    let kinds: Vec<PipelineKind> = graph.passes.iter().map(|p| p.pipeline).collect();
    assert_eq!(
        kinds,
        vec![
            PipelineKind::KawaseBlur { passes: 3 },
            PipelineKind::DropShadow { radius_px: 16 },
            PipelineKind::RoundedRectSdf { radius_px: 12 },
            PipelineKind::Hdr10ToneMap,
            PipelineKind::FractionalScaleBlit {
                scale_permille: 1500
            },
        ]
    );
    assert!(graph.passes.iter().all(|p| p.descriptor_buffer));
}

#[test]
fn zero_alloc_frame_ring_budgeter_enforces_timeline_and_budget() {
    let mut budgeter = FrameRingBudgeter::new(3);
    let (s1, t1) = budgeter.acquire_frame();
    let (s2, t2) = budgeter.acquire_frame();
    let (s3, t3) = budgeter.acquire_frame();
    let (s4, t4) = budgeter.acquire_frame();
    assert_eq!((s1, s2, s3, s4), (0, 1, 2, 0));
    assert_eq!((t1, t2, t3, t4), (1, 2, 3, 4));

    assert!(
        budgeter
            .record_completion(s1, t1, 240)
            .unwrap()
            .within_budget
    );
    assert!(
        budgeter
            .record_completion(s2, t2, FRAME_BUDGET_US)
            .unwrap()
            .within_budget
    );
    assert!(
        !budgeter
            .record_completion(s3, t3, FRAME_BUDGET_US + 120)
            .unwrap()
            .within_budget
    );
    assert_eq!(
        budgeter.record_completion(s4, t2, 100),
        Err(BudgetError::NonMonotonicTimeline)
    );
    assert_eq!(
        budgeter.record_completion(9, t4, 100),
        Err(BudgetError::InvalidSlotIndex)
    );

    let sum = budgeter.summary();
    assert_eq!(sum.total_frames, 3);
    assert_eq!(sum.over_budget_frames, 1);
    assert_eq!(sum.max_schedule_us, FRAME_BUDGET_US + 120);
    assert_eq!(sum.p95_schedule_us, FRAME_BUDGET_US + 120);
    assert_eq!(sum.last_timeline_value, 3);
}

#[test]
fn shadow_only_damage_and_offscreen_shadow_still_emit_drop_shadow() {
    let output = Rect::new(0, 0, 1920, 1080);
    let mut scene = SceneGraph::new();
    // Node body ends at y=200; shadow reaches y=236.
    let node = SceneNode {
        id: 7,
        bounds: Rect::new(100, 100, 200, 100),
        z_order: 5,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect {
            shadow_radius_px: 16,
            shadow_offset_x: 0,
            shadow_offset_y: 20,
            ..SurfaceEffect::default()
        },
        damaged: false,
    };
    scene.push(node);
    // Node body is off-screen (right edge -10), but offset+blur shadow spills to x=30.
    let offscreen_with_shadow = SceneNode {
        id: 8,
        bounds: Rect::new(-210, 100, 200, 100),
        z_order: 6,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect {
            shadow_radius_px: 10,
            shadow_offset_x: 30,
            shadow_offset_y: 0,
            ..SurfaceEffect::default()
        },
        damaged: false,
    };
    scene.push(offscreen_with_shadow);

    let mut damage = DamageRegion::new();
    let shadow_slice = Rect::new(120, 210, 100, 20);
    let offscreen_shadow_slice = Rect::new(0, 100, 30, 100);
    damage.add(shadow_slice);
    damage.add(offscreen_shadow_slice);
    assert!(node.bounds.intersect(shadow_slice).is_none());

    let graph = plan_frame_graph(&scene, output, &damage, false, true);
    assert_eq!(graph.culled_nodes, 0);
    assert_eq!(graph.undamaged_skipped, 0);
    assert_eq!(graph.passes.len(), 2);
    assert_eq!(graph.passes[0].surface_id, 7);
    assert_eq!(
        graph.passes[0].pipeline,
        PipelineKind::DropShadow { radius_px: 16 }
    );
    assert_eq!(graph.passes[0].rects, vec![shadow_slice]);
    assert_eq!(graph.passes[1].surface_id, 8);
    assert_eq!(
        graph.passes[1].pipeline,
        PipelineKind::DropShadow { radius_px: 10 }
    );
    assert_eq!(graph.passes[1].rects, vec![offscreen_shadow_slice]);

    // Shadow must never occlude an opaque node behind it.
    let mut behind_scene = SceneGraph::new();
    behind_scene.push(SceneNode {
        id: 1,
        bounds: Rect::new(120, 210, 40, 20),
        z_order: 1,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect::default(),
        damaged: true,
    });
    behind_scene.push(node);
    let (visible, culled) = cull_front_to_back(&behind_scene, output);
    assert_eq!(culled, 0);
    assert_eq!(visible.len(), 2);
}
