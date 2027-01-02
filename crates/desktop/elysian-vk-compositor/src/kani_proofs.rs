//! Isolated O(1) assume-free Kani proofs for `elysian-vk-compositor`.

use crate::FRAME_BUDGET_US;
use crate::budget::is_within_frame_budget;
use crate::damage::needs_full_repaint;
use crate::extensions::{VkApiVersion, VkExtensionSet, check_device_capabilities};
use crate::geometry::Rect;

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
