//! Overflow-safe HiDPI layout engine (`1280x800`, `1920x1080`, `2560x1600`,
//! `1x`/`2x`/`3x`) with pairwise non-overlap and viewport-containment helpers.

use crate::state::InstallStep;

/// Maximum interactive controls emitted on a single installer screen.
pub const MAX_CONTROLS: usize = 12;

#[inline]
const fn max_u32(a: u32, b: u32) -> u32 {
    if a >= b { a } else { b }
}

#[inline]
const fn min_u32(a: u32, b: u32) -> u32 {
    if a <= b { a } else { b }
}

/// Axis-aligned rectangle in physical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Left X coordinate (inclusive).
    pub x: u32,
    /// Top Y coordinate (inclusive).
    pub y: u32,
    /// Width in pixels.
    pub w: u32,
    /// Height in pixels.
    pub h: u32,
}

impl Rect {
    /// Construct a rectangle.
    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns exclusive right edge `x + w` without overflow.
    #[inline]
    pub const fn right(self) -> Option<u32> {
        self.x.checked_add(self.w)
    }

    /// Returns exclusive bottom edge `y + h` without overflow.
    #[inline]
    pub const fn bottom(self) -> Option<u32> {
        self.y.checked_add(self.h)
    }

    /// Returns `true` when point `(px, py)` lies inside `[x, x + w) × [y, y + h)`.
    #[inline]
    pub const fn contains(self, px: u32, py: u32) -> bool {
        let Some(r) = self.right() else {
            return false;
        };
        let Some(b) = self.bottom() else {
            return false;
        };
        px >= self.x && px < r && py >= self.y && py < b
    }

    /// Returns `true` when `self` has non-zero area and fits completely within `outer`.
    #[inline]
    pub const fn fits_within(self, outer: Rect) -> bool {
        if self.w == 0 || self.h == 0 {
            return false;
        }
        let (Some(sr), Some(sb), Some(or), Some(ob)) =
            (self.right(), self.bottom(), outer.right(), outer.bottom())
        else {
            return false;
        };
        self.x >= outer.x && self.y >= outer.y && sr <= or && sb <= ob
    }

    /// Returns `true` when `self` and `other` share any interior pixel.
    #[inline]
    pub const fn overlaps(self, other: Rect) -> bool {
        let (Some(sr), Some(sb), Some(or), Some(ob)) =
            (self.right(), self.bottom(), other.right(), other.bottom())
        else {
            return true;
        };
        self.x < or && other.x < sr && self.y < ob && other.y < sb
    }
}

/// Logical display viewport with integer HiDPI scale factor (`1`, `2`, or `3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Viewport {
    /// Physical framebuffer width in pixels.
    pub width: u32,
    /// Physical framebuffer height in pixels.
    pub height: u32,
    /// Integer HiDPI scale factor (`1..=3`).
    pub scale: u8,
}

impl Viewport {
    /// Standard laptop / VM reference viewport (`1280x800 @ 1x`).
    pub const WXGA_1X: Self = Self {
        width: 1280,
        height: 800,
        scale: 1,
    };

    /// Full HD viewport (`1920x1080 @ 2x`).
    pub const FHD_2X: Self = Self {
        width: 1920,
        height: 1080,
        scale: 2,
    };

    /// WQXGA HiDPI viewport (`2560x1600 @ 2x`).
    pub const WQXGA_2X: Self = Self {
        width: 2560,
        height: 1600,
        scale: 2,
    };

    /// WQXGA ultra-scaled viewport (`2560x1600 @ 3x`).
    pub const WQXGA_3X: Self = Self {
        width: 2560,
        height: 1600,
        scale: 3,
    };

    /// All canonical viewports exercised by UX verification.
    pub const ALL_CANONICAL: [Self; 3] = [Self::WXGA_1X, Self::FHD_2X, Self::WQXGA_2X];

    /// Construct a validated viewport, clamping `scale` into `1..=3`.
    #[inline]
    pub const fn new(width: u32, height: u32, scale: u8) -> Self {
        let clamped_scale = if scale == 0 {
            1
        } else if scale > 3 {
            3
        } else {
            scale
        };
        Self {
            width,
            height,
            scale: clamped_scale,
        }
    }

    /// Full viewport bounds rectangle.
    #[inline]
    pub const fn bounds(self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    /// Minimum effective font pixel multiplier matching this viewport's scale.
    #[inline]
    pub const fn font_scale(self) -> u32 {
        let base = self.scale as u32;
        if self.width >= 2400 && base < 2 {
            2
        } else {
            base
        }
    }
}

/// Interactive control identifiers bound to screen rectangles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlId {
    /// Navigate to the previous step.
    Back,
    /// Navigate to the next step (gated per-step).
    Next,
    /// Toggle WCAG AAA high-contrast palette.
    ToggleContrast,
    /// Toggle Qwen3-TTS offline voice narration.
    ToggleTts,
    /// Toggle offline Qwen4/Qwen3-TTS assistant drawer.
    ToggleAssistant,
    /// Select disk slot `0..3` on `DiskSafety` step.
    DiskSlot(usize),
    /// Cycle encryption mode on `Encryption` step.
    CycleEncryption,
    /// Final non-destructive dry-run confirmation button.
    ConfirmInstall,
}

impl ControlId {
    /// Stable short identifier for SVG `data-control` and UX audit reports.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Back => "back",
            Self::Next => "next",
            Self::ToggleContrast => "toggle-contrast",
            Self::ToggleTts => "toggle-tts",
            Self::ToggleAssistant => "toggle-assistant",
            Self::DiskSlot(0) => "disk-0",
            Self::DiskSlot(1) => "disk-1",
            Self::DiskSlot(2) => "disk-2",
            Self::DiskSlot(_) => "disk-other",
            Self::CycleEncryption => "cycle-encryption",
            Self::ConfirmInstall => "confirm-install",
        }
    }
}

/// Positioned interactive control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlRect {
    /// Semantic control ID.
    pub id: ControlId,
    /// Bounding rectangle in viewport coordinates.
    pub rect: Rect,
}

/// Complete non-overlapping layout geometry for one installer step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Source viewport.
    pub viewport: Viewport,
    /// Top header bar.
    pub header: Rect,
    /// Left 6-step navigation rail.
    pub sidebar: Rect,
    /// Main content card (excludes assistant drawer when open).
    pub body: Rect,
    /// Optional right-hand offline assistant drawer (`Some` when open).
    pub drawer: Option<Rect>,
    /// Bottom navigation footer bar.
    pub footer: Rect,
    /// Active interactive control slots (`0..control_count`).
    pub controls: [Option<ControlRect>; MAX_CONTROLS],
    /// Number of populated entries in `controls`.
    pub control_count: usize,
}

impl Layout {
    /// Compute a guaranteed non-overlapping, viewport-contained layout for `step`.
    pub const fn compute(viewport: Viewport, step: InstallStep, drawer_open: bool) -> Self {
        let w = viewport.width;
        let h = viewport.height;
        let header_h = h / 10; // 80 @ 800, 108 @ 1080, 160 @ 1600
        let footer_h = h / 10;
        let mid_h = h.saturating_sub(header_h + footer_h);
        let sidebar_w = w / 5; // 256 @ 1280, 384 @ 1920, 512 @ 2560
        let main_x = sidebar_w;
        let main_w = w.saturating_sub(sidebar_w);
        let pad = max_u32(w / 64, 8);

        let header = Rect::new(0, 0, w, header_h);
        let sidebar = Rect::new(0, header_h, sidebar_w, mid_h);
        let footer = Rect::new(0, header_h + mid_h, w, footer_h);

        let (body, drawer) = if drawer_open && !matches!(step, InstallStep::Assistant) {
            let drawer_w = main_w / 3;
            let body_w = main_w.saturating_sub(drawer_w);
            (
                Rect::new(main_x, header_h, body_w, mid_h),
                Some(Rect::new(main_x + body_w, header_h, drawer_w, mid_h)),
            )
        } else {
            (Rect::new(main_x, header_h, main_w, mid_h), None)
        };

        let mut controls: [Option<ControlRect>; MAX_CONTROLS] = [None; MAX_CONTROLS];
        let mut count = 0usize;

        // Footer controls: Back, ToggleAssistant, Next/Confirm (strictly disjoint horizontal slots).
        let btn_h = max_u32(footer_h.saturating_sub(min_u32(pad, footer_h / 2)), 1);
        let btn_y = footer.y + (footer_h - btn_h) / 2;
        let btn_w = max_u32(w / 6, 40);
        let gap = pad;

        if w >= btn_w * 3 + gap * 4 {
            controls[count] = Some(ControlRect {
                id: ControlId::Back,
                rect: Rect::new(gap, btn_y, btn_w, btn_h),
            });
            count += 1;

            controls[count] = Some(ControlRect {
                id: ControlId::ToggleAssistant,
                rect: Rect::new(w / 2 - btn_w / 2, btn_y, btn_w, btn_h),
            });
            count += 1;

            let right_id = if matches!(step, InstallStep::ConfirmSummary) {
                ControlId::ConfirmInstall
            } else {
                ControlId::Next
            };
            controls[count] = Some(ControlRect {
                id: right_id,
                rect: Rect::new(w - gap - btn_w, btn_y, btn_w, btn_h),
            });
            count += 1;
        }

        // Body-scoped interactive controls.
        let inner_x = body.x + pad;
        let inner_w = body.w.saturating_sub(pad * 2);
        let inner_y = body.y + pad + (body.h / 8);

        match step {
            InstallStep::Welcome => {
                let row_h = max_u32(body.h / 7, 20);
                if inner_w > 0 && inner_y + row_h * 2 + gap <= header_h + mid_h {
                    controls[count] = Some(ControlRect {
                        id: ControlId::ToggleContrast,
                        rect: Rect::new(inner_x, inner_y, inner_w, row_h),
                    });
                    count += 1;
                    controls[count] = Some(ControlRect {
                        id: ControlId::ToggleTts,
                        rect: Rect::new(inner_x, inner_y + row_h + gap, inner_w, row_h),
                    });
                    count += 1;
                }
            }
            InstallStep::DiskSafety => {
                let row_h = max_u32(body.h / 5, 24);
                let row_gap = max_u32(gap / 2, 4);
                let mut idx = 0usize;
                while idx < 3 {
                    let y = inner_y + (idx as u32) * (row_h + row_gap);
                    if inner_w > 0 && y + row_h <= body.y + body.h {
                        controls[count] = Some(ControlRect {
                            id: ControlId::DiskSlot(idx),
                            rect: Rect::new(inner_x, y, inner_w, row_h),
                        });
                        count += 1;
                    }
                    idx += 1;
                }
            }
            InstallStep::Encryption => {
                let row_h = max_u32(body.h / 6, 24);
                if inner_w > 0 && inner_y + row_h <= body.y + body.h {
                    controls[count] = Some(ControlRect {
                        id: ControlId::CycleEncryption,
                        rect: Rect::new(inner_x, inner_y, inner_w, row_h),
                    });
                    count += 1;
                }
            }
            InstallStep::LayoutPlan | InstallStep::Assistant | InstallStep::ConfirmSummary => {}
        }

        Self {
            viewport,
            header,
            sidebar,
            body,
            drawer,
            footer,
            controls,
            control_count: count,
        }
    }

    /// Returns a slice view of active positioned controls.
    pub fn active_controls(&self) -> impl Iterator<Item = ControlRect> + '_ {
        self.controls
            .iter()
            .take(self.control_count)
            .flatten()
            .copied()
    }

    /// Hit-tests a physical pixel coordinate against active controls.
    pub const fn hit_test(&self, px: u32, py: u32) -> Option<ControlId> {
        let mut i = 0usize;
        while i < self.control_count {
            if let Some(ctrl) = self.controls[i]
                && ctrl.rect.contains(px, py)
            {
                return Some(ctrl.id);
            }
            i += 1;
        }
        None
    }

    /// Verifies that all major regions and controls fit strictly within the
    /// viewport and have zero pairwise overlaps.
    pub const fn is_valid(&self) -> bool {
        let bounds = self.viewport.bounds();
        if !self.header.fits_within(bounds)
            || !self.sidebar.fits_within(bounds)
            || !self.body.fits_within(bounds)
            || !self.footer.fits_within(bounds)
        {
            return false;
        }
        if self.header.overlaps(self.sidebar)
            || self.header.overlaps(self.body)
            || self.header.overlaps(self.footer)
            || self.sidebar.overlaps(self.body)
            || self.sidebar.overlaps(self.footer)
            || self.body.overlaps(self.footer)
        {
            return false;
        }
        if let Some(dr) = self.drawer
            && (!dr.fits_within(bounds)
                || dr.overlaps(self.header)
                || dr.overlaps(self.sidebar)
                || dr.overlaps(self.body)
                || dr.overlaps(self.footer))
        {
            return false;
        }
        let mut i = 0usize;
        while i < self.control_count {
            let Some(ci) = self.controls[i] else {
                return false;
            };
            if !ci.rect.fits_within(bounds) {
                return false;
            }
            let mut j = i + 1;
            while j < self.control_count {
                let Some(cj) = self.controls[j] else {
                    return false;
                };
                if ci.rect.overlaps(cj.rect) {
                    return false;
                }
                j += 1;
            }
            i += 1;
        }
        true
    }
}
