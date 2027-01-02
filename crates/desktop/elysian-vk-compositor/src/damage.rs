//! Bounded tile/region damage tracker and swapchain buffer-age history ring.

use crate::MAX_DAMAGE_RECTS;
use crate::MAX_SWAPCHAIN_IMAGES;
use crate::geometry::Rect;

/// Bounded list of dirty screen rectangles that never silently drops damage.
///
/// When adding a rectangle would exceed [`MAX_DAMAGE_RECTS`], entries are
/// coalesced into their bounding union so the dirty area remains conservatively
/// covered.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DamageRegion {
    rects: Vec<Rect>,
    coalesced: bool,
}

impl Default for DamageRegion {
    fn default() -> Self {
        Self::new()
    }
}

impl DamageRegion {
    /// Create an empty damage region.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rects: Vec::new(),
            coalesced: false,
        }
    }

    /// Create a damage region covering a single full-output rectangle.
    #[must_use]
    pub fn full(output: Rect) -> Self {
        let mut r = Self::new();
        r.add(output);
        r
    }

    /// Clear all recorded damage rectangles.
    pub fn clear(&mut self) {
        self.rects.clear();
        self.coalesced = false;
    }

    /// Return `true` when there are no dirty rectangles.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    /// Return `true` when bounding-union coalescing occurred due to capacity limits.
    #[must_use]
    pub fn was_coalesced(&self) -> bool {
        self.coalesced
    }

    /// Borrow the active damage rectangles.
    #[must_use]
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    /// Return the tight bounding rectangle covering all damage, if any.
    #[must_use]
    pub fn bounds(&self) -> Option<Rect> {
        let mut iter = self.rects.iter().copied();
        let mut acc = iter.next()?;
        for r in iter {
            acc = acc.bounding_union(r);
        }
        Some(acc)
    }

    /// Return `true` if `rect` intersects any dirty rectangle in this region.
    #[must_use]
    pub fn intersects(&self, rect: Rect) -> bool {
        if rect.is_empty() {
            return false;
        }
        self.rects.iter().any(|d| d.intersect(rect).is_some())
    }

    /// Add `rect` to this damage region, skipping empty rects and merging
    /// fully contained duplicates.
    pub fn add(&mut self, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        if self
            .rects
            .iter()
            .any(|existing| existing.contains_rect(rect))
        {
            return;
        }
        self.rects.retain(|existing| !rect.contains_rect(*existing));
        if self.rects.len() < MAX_DAMAGE_RECTS {
            self.rects.push(rect);
            return;
        }
        let mut union = rect;
        for existing in self.rects.drain(..) {
            union = union.bounding_union(existing);
        }
        self.rects.push(union);
        self.coalesced = true;
    }

    /// Merge every rectangle from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        for &rect in &other.rects {
            self.add(rect);
        }
        if other.coalesced {
            self.coalesced = true;
        }
    }

    /// Clip all damage rectangles against `bounds`.
    pub fn clip(&mut self, bounds: Rect) {
        let mut clipped = Vec::with_capacity(self.rects.len());
        for &r in &self.rects {
            if let Some(hit) = r.intersect(bounds) {
                clipped.push(hit);
            }
        }
        self.rects = clipped;
    }
}

/// Swapchain buffer-age damage ring tracking up to [`MAX_SWAPCHAIN_IMAGES`] past frames.
#[derive(Clone, Debug)]
pub struct SwapchainAgeRing {
    output: Rect,
    history: [DamageRegion; MAX_SWAPCHAIN_IMAGES],
    cursor: usize,
    recorded_frames: usize,
    image_count: usize,
}

impl SwapchainAgeRing {
    /// Create a new damage age ring for an output of `output` with `image_count` buffers.
    #[must_use]
    pub fn new(output: Rect, image_count: usize) -> Self {
        let bounded = image_count.clamp(1, MAX_SWAPCHAIN_IMAGES);
        Self {
            output,
            history: std::array::from_fn(|_| DamageRegion::new()),
            cursor: 0,
            recorded_frames: 0,
            image_count: bounded,
        }
    }

    /// Configured swapchain image count (`1..=MAX_SWAPCHAIN_IMAGES`).
    #[must_use]
    pub const fn image_count(&self) -> usize {
        self.image_count
    }

    /// Number of historical frames recorded so far (capped at `image_count`).
    #[must_use]
    pub const fn recorded_frames(&self) -> usize {
        self.recorded_frames
    }

    /// Record the current frame's damage after compositing and advance the ring.
    pub fn record_frame(&mut self, damage: &DamageRegion) {
        let mut clipped = damage.clone();
        clipped.clip(self.output);
        self.history[self.cursor] = clipped;
        self.cursor = (self.cursor + 1) % self.image_count;
        if self.recorded_frames < self.image_count {
            self.recorded_frames += 1;
        }
    }

    /// Reset all recorded history (e.g. after resize or modeset).
    pub fn reset(&mut self, output: Rect) {
        self.output = output;
        for slot in &mut self.history {
            slot.clear();
        }
        self.cursor = 0;
        self.recorded_frames = 0;
    }

    /// Compute the conservative damage region to repaint for a swapchain image
    /// whose `buffer_age` is reported by Vulkan/EGL (`0` or stale age triggers
    /// full-output repaint).
    #[must_use]
    pub fn damage_for_age(&self, current_damage: &DamageRegion, buffer_age: usize) -> DamageRegion {
        if buffer_age == 0 || buffer_age > self.recorded_frames {
            return DamageRegion::full(self.output);
        }
        let mut out = current_damage.clone();
        out.clip(self.output);
        for step in 1..=buffer_age {
            let idx = (self.cursor + self.image_count - step) % self.image_count;
            out.merge(&self.history[idx]);
        }
        out.clip(self.output);
        out
    }
}

/// Pure helper returning `true` when `buffer_age` requires a full-output repaint.
#[must_use]
pub const fn needs_full_repaint(buffer_age: usize, recorded_frames: usize) -> bool {
    buffer_age == 0 || buffer_age > recorded_frames
}
