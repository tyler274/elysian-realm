//! Clean-room Vulkan 1.3/1.4 dynamic-rendering scene-graph, occlusion culler, damage tracker, and zero-alloc frame-ring budgeter (`DAB-3668`, Milestone M66.3).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bench;
pub mod budget;
pub mod damage;
pub mod extensions;
pub mod geometry;
pub mod scene;

#[cfg(kani)]
mod kani_proofs;

/// Maximum tracked damage rectangles per swapchain frame.
pub const MAX_DAMAGE_RECTS: usize = 64;
/// Maximum swapchain images tracked by the damage age ring.
pub const MAX_SWAPCHAIN_IMAGES: usize = 8;
/// Target compositor CPU frame scheduling budget in microseconds.
pub const FRAME_BUDGET_US: u32 = 500;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(MAX_DAMAGE_RECTS > 0);
        assert!(MAX_SWAPCHAIN_IMAGES > 0);
        assert!(FRAME_BUDGET_US > 0);
    }
}
