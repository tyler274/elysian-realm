//! Non-destructive `Guide` mode Wayland layer-shell visual overlays.
//!
//! Input regions on `Guide` surfaces are statically empty (click-through) and
//! [`authorize_guide_input`] unconditionally denies any input injection attempt.

use crate::OverlayError;
use crate::panel::OverlayMode;

/// Maximum concurrent annotations retained on a `Guide` layer-shell surface.
pub const MAX_GUIDE_ANNOTATIONS: usize = 16;

/// Wayland `zwlr_layer_shell_v1` anchor preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerShellAnchor {
    /// Full-output transparent overlay layer.
    Overlay,
    /// Anchored to the top edge (panel bar).
    Top,
    /// Anchored to the bottom edge (captions / step bar).
    Bottom,
    /// Anchored to the left edge.
    Left,
    /// Anchored to the right edge.
    Right,
}

/// Checked screen-space rectangle for layer-shell annotations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayRect {
    /// Left coordinate in logical pixels.
    pub x: u32,
    /// Top coordinate in logical pixels.
    pub y: u32,
    /// Width in logical pixels (`> 0`).
    pub width: u32,
    /// Height in logical pixels (`> 0`).
    pub height: u32,
}

impl OverlayRect {
    /// Validates non-zero extent and non-overflowing right/bottom edges.
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Result<Self, OverlayError> {
        if width == 0 || height == 0 {
            return Err(OverlayError::InvalidRect);
        }
        if x.checked_add(width).is_none() || y.checked_add(height).is_none() {
            return Err(OverlayError::InvalidRect);
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }
}

/// Non-destructive visual guidance element rendered in `Guide` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuideAnnotation {
    /// Highlight ring drawn around a target widget.
    HighlightRing {
        /// Bounding rectangle of the target widget.
        rect: OverlayRect,
    },
    /// Directional arrow pointing at a target coordinate.
    PointerArrow {
        /// Tip X coordinate.
        tip_x: u32,
        /// Tip Y coordinate.
        tip_y: u32,
    },
    /// Short callout bubble identified by a localized string ID.
    TextCallout {
        /// Bounding rectangle of the callout.
        rect: OverlayRect,
        /// Message catalog identifier.
        message_id: u32,
    },
    /// Numbered step indicator (`step_index` of `total_steps`).
    StepGuide {
        /// Anchor region for the step card.
        rect: OverlayRect,
        /// Current 1-based step index.
        step_index: u16,
        /// Total number of steps.
        total_steps: u16,
    },
}

/// Statically enforces zero input injection in [`OverlayMode::Guide`].
///
/// Always returns `Err(OverlayError::GuideModeForbidsInput)` when `mode` is
/// [`OverlayMode::Guide`], regardless of capability bits or HITL tokens.
pub const fn authorize_guide_input(mode: OverlayMode) -> Result<(), OverlayError> {
    match mode {
        OverlayMode::Guide => Err(OverlayError::GuideModeForbidsInput),
        OverlayMode::Execute => Ok(()),
    }
}

/// Bounded Wayland layer-shell visual overlay surface (always click-through).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuideSurface {
    /// Layer-shell anchor placement.
    pub anchor: LayerShellAnchor,
    /// Click-through flag (statically `true` for `Guide` mode).
    input_region_empty: bool,
    annotations: [Option<GuideAnnotation>; MAX_GUIDE_ANNOTATIONS],
    count: usize,
}

impl GuideSurface {
    /// Creates an empty click-through `Guide` overlay surface.
    #[must_use]
    pub const fn new(anchor: LayerShellAnchor) -> Self {
        Self {
            anchor,
            input_region_empty: true,
            annotations: [None; MAX_GUIDE_ANNOTATIONS],
            count: 0,
        }
    }

    /// Always returns `true`: `Guide` surfaces never capture or inject input.
    #[must_use]
    pub const fn is_click_through(&self) -> bool {
        self.input_region_empty
    }

    /// Returns the number of active annotations.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no annotations are active.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Adds a visual annotation without modifying desktop input state.
    pub fn push(&mut self, annotation: GuideAnnotation) -> Result<(), OverlayError> {
        if self.count >= MAX_GUIDE_ANNOTATIONS {
            return Err(OverlayError::AnnotationTableFull);
        }
        self.annotations[self.count] = Some(annotation);
        self.count += 1;
        Ok(())
    }

    /// Clears all annotations from the surface.
    pub fn clear(&mut self) {
        let mut i = 0usize;
        while i < MAX_GUIDE_ANNOTATIONS {
            self.annotations[i] = None;
            i += 1;
        }
        self.count = 0;
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn guide_surface_bounded_click_through_and_zero_input() {
        assert_eq!(
            authorize_guide_input(OverlayMode::Guide),
            Err(OverlayError::GuideModeForbidsInput)
        );
        assert_eq!(authorize_guide_input(OverlayMode::Execute), Ok(()));
        assert_eq!(
            OverlayRect::new(0, 0, 0, 10),
            Err(OverlayError::InvalidRect)
        );
        assert_eq!(
            OverlayRect::new(u32::MAX, 0, 1, 1),
            Err(OverlayError::InvalidRect)
        );

        let rect = OverlayRect::new(10, 20, 100, 40).unwrap();
        let mut surf = GuideSurface::new(LayerShellAnchor::Overlay);
        assert!(surf.is_click_through());
        for i in 0..MAX_GUIDE_ANNOTATIONS {
            surf.push(GuideAnnotation::TextCallout {
                rect,
                message_id: i as u32,
            })
            .unwrap();
        }
        assert_eq!(
            surf.push(GuideAnnotation::PointerArrow { tip_x: 5, tip_y: 5 }),
            Err(OverlayError::AnnotationTableFull)
        );
        surf.clear();
        assert!(surf.is_empty());
        assert!(surf.is_click_through());
    }
}
