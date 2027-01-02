//! Overflow-safe integer rectangle geometry for occlusion culling and damage tracking.

/// Axis-aligned screen-space rectangle using half-open `[x, x + width)` x `[y, y + height)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rect {
    /// Left coordinate in logical/physical pixels.
    pub x: i32,
    /// Top coordinate in logical/physical pixels.
    pub y: i32,
    /// Width in pixels (`0` means empty).
    pub width: u32,
    /// Height in pixels (`0` means empty).
    pub height: u32,
}

impl Rect {
    /// Create a new rectangle.
    #[must_use]
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Return `true` when either dimension is zero.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Exclusive right edge computed in `i64` to avoid overflow.
    #[must_use]
    pub const fn right(self) -> i64 {
        (self.x as i64) + (self.width as i64)
    }

    /// Exclusive bottom edge computed in `i64` to avoid overflow.
    #[must_use]
    pub const fn bottom(self) -> i64 {
        (self.y as i64) + (self.height as i64)
    }

    /// Area in square pixels computed in `u64`.
    #[must_use]
    pub const fn area(self) -> u64 {
        (self.width as u64) * (self.height as u64)
    }

    /// Return the intersection of `self` and `other`, or `None` if disjoint.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Option<Self> {
        if self.is_empty() || other.is_empty() {
            return None;
        }
        let x0 = max_i64(self.x as i64, other.x as i64);
        let y0 = max_i64(self.y as i64, other.y as i64);
        let x1 = min_i64(self.right(), other.right());
        let y1 = min_i64(self.bottom(), other.bottom());
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        let w = x1 - x0;
        let h = y1 - y0;
        if x0 < i32::MIN as i64
            || x0 > i32::MAX as i64
            || y0 < i32::MIN as i64
            || y0 > i32::MAX as i64
            || w > u32::MAX as i64
            || h > u32::MAX as i64
        {
            return None;
        }
        Some(Self {
            x: x0 as i32,
            y: y0 as i32,
            width: w as u32,
            height: h as u32,
        })
    }

    /// Return `true` when `other` lies completely inside `self`.
    #[must_use]
    pub const fn contains_rect(self, other: Self) -> bool {
        if other.is_empty() {
            return true;
        }
        if self.is_empty() {
            return false;
        }
        (self.x as i64) <= (other.x as i64)
            && (self.y as i64) <= (other.y as i64)
            && self.right() >= other.right()
            && self.bottom() >= other.bottom()
    }

    /// Return the smallest bounding rectangle covering both `self` and `other`.
    #[must_use]
    pub const fn bounding_union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = min_i64(self.x as i64, other.x as i64);
        let y0 = min_i64(self.y as i64, other.y as i64);
        let x1 = max_i64(self.right(), other.right());
        let y1 = max_i64(self.bottom(), other.bottom());
        let clamped_x = clamp_i64(x0, i32::MIN as i64, i32::MAX as i64) as i32;
        let clamped_y = clamp_i64(y0, i32::MIN as i64, i32::MAX as i64) as i32;
        let w = clamp_i64(x1 - x0, 0, u32::MAX as i64) as u32;
        let h = clamp_i64(y1 - y0, 0, u32::MAX as i64) as u32;
        Self {
            x: clamped_x,
            y: clamped_y,
            width: w,
            height: h,
        }
    }

    /// Subtract `occluder` from `self`, returning up to 4 disjoint residual rects.
    #[must_use]
    pub const fn subtract(self, occluder: Self) -> ([Option<Self>; 4], usize) {
        let mut out = [None; 4];
        if self.is_empty() {
            return (out, 0);
        }
        let Some(hit) = self.intersect(occluder) else {
            out[0] = Some(self);
            return (out, 1);
        };
        if hit.contains_rect(self) {
            return (out, 0);
        }
        let mut n = 0usize;
        let s_x0 = self.x as i64;
        let s_y0 = self.y as i64;
        let s_x1 = self.right();
        let s_y1 = self.bottom();
        let h_x0 = hit.x as i64;
        let h_y0 = hit.y as i64;
        let h_x1 = hit.right();
        let h_y1 = hit.bottom();

        // Top band (full width of self).
        if h_y0 > s_y0 {
            out[n] = rect_from_edges(s_x0, s_y0, s_x1, h_y0);
            if out[n].is_some() {
                n += 1;
            }
        }
        // Bottom band (full width of self).
        if s_y1 > h_y1 {
            out[n] = rect_from_edges(s_x0, h_y1, s_x1, s_y1);
            if out[n].is_some() {
                n += 1;
            }
        }
        // Left band (clamped vertically to hit).
        if h_x0 > s_x0 {
            out[n] = rect_from_edges(s_x0, h_y0, h_x0, h_y1);
            if out[n].is_some() {
                n += 1;
            }
        }
        // Right band (clamped vertically to hit).
        if s_x1 > h_x1 {
            out[n] = rect_from_edges(h_x1, h_y0, s_x1, h_y1);
            if out[n].is_some() {
                n += 1;
            }
        }
        (out, n)
    }
}

const fn rect_from_edges(x0: i64, y0: i64, x1: i64, y1: i64) -> Option<Rect> {
    if x1 <= x0
        || y1 <= y0
        || x0 < i32::MIN as i64
        || x0 > i32::MAX as i64
        || y0 < i32::MIN as i64
        || y0 > i32::MAX as i64
    {
        return None;
    }
    let w = x1 - x0;
    let h = y1 - y0;
    if w > u32::MAX as i64 || h > u32::MAX as i64 {
        return None;
    }
    Some(Rect {
        x: x0 as i32,
        y: y0 as i32,
        width: w as u32,
        height: h as u32,
    })
}

const fn min_i64(a: i64, b: i64) -> i64 {
    if a < b { a } else { b }
}

const fn max_i64(a: i64, b: i64) -> i64 {
    if a > b { a } else { b }
}

const fn clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}
