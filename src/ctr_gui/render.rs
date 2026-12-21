//! Pure-safe software `ARGB8888` (`wl_shm`) framebuffer rasterizer.

use crate::ctr_gui::scene::{GuiFrame, Rect};
use crate::ctr_gui::theme::{Argb, Theme};

/// Linear `ARGB8888` pixel buffer suitable for Wayland `wl_shm_pool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Framebuffer {
    /// Allocates a solid-filled framebuffer of `width * height` pixels.
    pub fn new(width: u32, height: u32, bg: Argb) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![bg.0; len],
        }
    }

    /// Fills a logical rectangle scaled by `scale`, strictly clipped to buffer bounds.
    pub fn fill_rect_scaled(&mut self, rect: Rect, scale: u32, color: Argb) {
        let s = scale.max(1);
        let x0 = rect.x.saturating_mul(s).min(self.width);
        let y0 = rect.y.saturating_mul(s).min(self.height);
        let x1 = rect
            .x
            .saturating_add(rect.w)
            .saturating_mul(s)
            .min(self.width);
        let y1 = rect
            .y
            .saturating_add(rect.h)
            .saturating_mul(s)
            .min(self.height);
        fill_rect_raw(
            &mut self.pixels,
            self.width,
            self.height,
            Rect {
                x: x0,
                y: y0,
                w: x1.saturating_sub(x0),
                h: y1.saturating_sub(y0),
            },
            color.0,
        );
    }

    /// Draws a 1-logical-pixel border around `rect` scaled by `scale`.
    pub fn stroke_rect_scaled(&mut self, rect: Rect, scale: u32, color: Argb) {
        if rect.w == 0 || rect.h == 0 {
            return;
        }
        let top = Rect {
            x: rect.x,
            y: rect.y,
            w: rect.w,
            h: 1,
        };
        let bot = Rect {
            x: rect.x,
            y: rect.y.saturating_add(rect.h.saturating_sub(1)),
            w: rect.w,
            h: 1,
        };
        let left = Rect {
            x: rect.x,
            y: rect.y,
            w: 1,
            h: rect.h,
        };
        let right = Rect {
            x: rect.x.saturating_add(rect.w.saturating_sub(1)),
            w: 1,
            y: rect.y,
            h: rect.h,
        };
        self.fill_rect_scaled(top, scale, color);
        self.fill_rect_scaled(bot, scale, color);
        self.fill_rect_scaled(left, scale, color);
        self.fill_rect_scaled(right, scale, color);
    }

    /// Deterministic 64-bit FNV-1a digest over all packed `ARGB8888` pixels.
    pub fn fnv1a_digest(&self) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &px in &self.pixels {
            for b in px.to_le_bytes() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        hash
    }
}

/// Pure checked row-slice range calculator for `fill_rect_raw` (shared with Kani).
#[inline]
pub const fn clipped_row_slice_range(
    fb_w: u32,
    fb_h: u32,
    rect: Rect,
    y: u32,
) -> Option<(usize, usize)> {
    if y >= fb_h || y < rect.y {
        return None;
    }
    let y_end = rect.y.saturating_add(rect.h);
    let cy1 = if y_end < fb_h { y_end } else { fb_h };
    if y >= cy1 {
        return None;
    }
    let cx0 = if rect.x < fb_w { rect.x } else { fb_w } as usize;
    let x_end = rect.x.saturating_add(rect.w);
    let cx1 = if x_end < fb_w { x_end } else { fb_w } as usize;
    let Some(row_start) = (y as usize).checked_mul(fb_w as usize) else {
        return None;
    };
    let Some(start) = row_start.checked_add(cx0) else {
        return None;
    };
    let Some(end) = row_start.checked_add(cx1) else {
        return None;
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

/// Pure, strictly bounds-checked raw pixel rectangle fill helper.
pub fn fill_rect_raw(pixels: &mut [u32], fb_w: u32, fb_h: u32, rect: Rect, color: u32) {
    let cy0 = rect.y.min(fb_h);
    let cy1 = rect.y.saturating_add(rect.h).min(fb_h);
    for y in cy0..cy1 {
        let Some((start, end)) = clipped_row_slice_range(fb_w, fb_h, rect, y) else {
            break;
        };
        if let Some(slice) = pixels.get_mut(start..end) {
            slice.fill(color);
        }
    }
}

/// Renders a [`GuiFrame`] scene graph into a scaled `ARGB8888` [`Framebuffer`].
pub fn rasterize_scene(frame: &GuiFrame, scale: u32, theme: &Theme) -> Framebuffer {
    let s = scale.clamp(1, 3);
    let mut fb = Framebuffer::new(
        frame.width.saturating_mul(s),
        frame.height.saturating_mul(s),
        theme.window_bg,
    );
    for node in &frame.nodes {
        fb.fill_rect_scaled(node.rect, s, node.fill);
        if let Some(border) = node.border {
            fb.stroke_rect_scaled(node.rect, s, border);
        }
        // Lightweight deterministic glyph-bar indicator per character (zero external font deps).
        if let Some(text) = &node.text
            && node.rect.w > 16
            && node.rect.h > 10
        {
            let max_chars = ((node.rect.w - 16) / 6).min(text.len() as u32);
            let ty = node
                .rect
                .y
                .saturating_add(node.rect.h / 2)
                .saturating_sub(3);
            for (i, ch) in text.bytes().take(max_chars as usize).enumerate() {
                if ch == b' ' {
                    continue;
                }
                let tx = node.rect.x.saturating_add(8).saturating_add((i as u32) * 6);
                let gh = if ch.is_ascii_uppercase() { 7 } else { 5 };
                fb.fill_rect_scaled(
                    Rect {
                        x: tx,
                        y: ty,
                        w: 4,
                        h: gh,
                    },
                    s,
                    node.text_color,
                );
            }
        }
    }
    fb
}
