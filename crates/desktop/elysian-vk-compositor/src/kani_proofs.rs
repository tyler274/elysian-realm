//! Isolated O(1) assume-free Kani proofs for `elysian-vk-compositor`.

use crate::FRAME_BUDGET_US;
use crate::bench::compute_damage_reduction_bps;
use crate::budget::is_within_frame_budget;
use crate::damage::needs_full_repaint;
use crate::extensions::{VkApiVersion, VkExtensionSet, check_device_capabilities};
use crate::geometry::Rect;
use crate::scene::{BlendMode, ColorSpace, SceneNode, SurfaceEffect};

#[kani::proof]
fn kani_rect_intersect_contained_in_both() {
    let a = Rect::new(kani::any(), kani::any(), kani::any(), kani::any());
    let b = Rect::new(kani::any(), kani::any(), kani::any(), kani::any());
    if let Some(hit) = a.intersect(b) {
        assert!(!hit.is_empty());
        assert!(a.contains_rect(hit));
        assert!(b.contains_rect(hit));
    }
}

#[kani::proof]
fn kani_rect_subtract_empty_when_covered() {
    let x: i32 = kani::any();
    let y: i32 = kani::any();
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let r = Rect::new(x, y, w, h);
    let (_parts, count) = r.subtract(r);
    assert_eq!(count, 0);
}

#[kani::proof]
fn kani_extension_requirements_exact() {
    let bits: u32 = kani::any();
    let minor: u16 = kani::any();
    let ver = VkApiVersion::new(1, minor, 0);
    let res = check_device_capabilities(ver, VkExtensionSet::from_bits(bits));
    if minor < 3 {
        assert!(res.is_err());
    } else {
        let promoted =
            bits | VkExtensionSet::DYNAMIC_RENDERING | VkExtensionSet::TIMELINE_SEMAPHORE;
        let has_req = (promoted & VkExtensionSet::REQUIRED_MASK) == VkExtensionSet::REQUIRED_MASK;
        assert_eq!(res.is_ok(), has_req);
    }
}

#[kani::proof]
fn kani_frame_budget_threshold_exact() {
    let us: u32 = kani::any();
    assert_eq!(is_within_frame_budget(us), us <= FRAME_BUDGET_US);
}

#[kani::proof]
fn kani_damage_ring_full_repaint_on_stale_age() {
    let age: usize = kani::any();
    let recorded: usize = kani::any();
    let full = needs_full_repaint(age, recorded);
    assert_eq!(full, age == 0 || age > recorded);
}

#[kani::proof]
fn kani_effective_visual_bounds_contains_node_and_shadow() {
    let node = SceneNode {
        id: 1,
        bounds: Rect::new(kani::any(), kani::any(), kani::any(), kani::any()),
        z_order: 0,
        blend: BlendMode::Opaque,
        color_space: ColorSpace::Srgb,
        effect: SurfaceEffect {
            rounded_radius_px: 0,
            blur_passes: 0,
            shadow_radius_px: kani::any(),
            shadow_offset_x: kani::any(),
            shadow_offset_y: kani::any(),
            scale_permille: 1000,
        },
        damaged: true,
    };
    let eff = node.effective_visual_bounds();
    match node.shadow_rect() {
        None => assert_eq!(eff, node.bounds),
        Some(shadow) => {
            let x0 = (node.bounds.x as i64).min(shadow.x as i64);
            let y0 = (node.bounds.y as i64).min(shadow.y as i64);
            let x1 = node.bounds.right().max(shadow.right());
            let y1 = node.bounds.bottom().max(shadow.bottom());
            if x1 - x0 <= u32::MAX as i64 && y1 - y0 <= u32::MAX as i64 {
                assert!(eff.contains_rect(node.bounds));
                assert!(eff.contains_rect(shadow));
            } else {
                assert!(eff.width == u32::MAX || eff.height == u32::MAX);
            }
        }
    }
}

#[kani::proof]
fn kani_damage_reduction_bps_bounded() {
    let output_area: u64 = kani::any();
    let damage_area: u64 = kani::any();
    let bps = compute_damage_reduction_bps(output_area, damage_area);
    assert!(bps <= 10_000);
    if output_area == 0 || damage_area >= output_area {
        assert_eq!(bps, 0);
    } else if damage_area == 0 {
        assert_eq!(bps, 10_000);
    }
}
