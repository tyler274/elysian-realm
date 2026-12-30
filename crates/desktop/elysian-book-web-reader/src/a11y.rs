//! WCAG 2.2 AA keyboard navigation, ARIA live-region, contrast, and
//! reduced-motion accessibility contract validators.

use crate::WebReaderError;

/// Minimum WCAG 2.2 AA contrast ratio for normal text (`4.5:1` scaled by 100).
pub const MIN_CONTRAST_RATIO_X100: u32 = 450;

/// Accessibility configuration required when generating a web reader bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessibilityConfig {
    /// Keyboard shortcuts (`Space`, `ArrowLeft`, `ArrowRight`, `Escape`).
    pub keyboard_nav_enabled: bool,
    /// `aria-live="polite"` announcement region for active cue/seek updates.
    pub aria_live_region: bool,
    /// `@media (prefers-reduced-motion: reduce)` CSS suppression rule.
    pub prefers_reduced_motion_respected: bool,
    /// Explicit visible `:focus-visible` ring styling.
    pub focus_ring_visible: bool,
    /// Foreground/background contrast ratio scaled by 100 (`450` = `4.5:1`).
    pub contrast_ratio_x100: u32,
}

impl Default for AccessibilityConfig {
    fn default() -> Self {
        Self {
            keyboard_nav_enabled: true,
            aria_live_region: true,
            prefers_reduced_motion_respected: true,
            focus_ring_visible: true,
            contrast_ratio_x100: 720,
        }
    }
}

/// Pure predicate checking WCAG 2.2 AA reader contract requirements.
#[must_use]
pub const fn is_a11y_config_compliant(cfg: AccessibilityConfig) -> bool {
    cfg.keyboard_nav_enabled
        && cfg.aria_live_region
        && cfg.prefers_reduced_motion_respected
        && cfg.focus_ring_visible
        && cfg.contrast_ratio_x100 >= MIN_CONTRAST_RATIO_X100
}

/// Validates an [`AccessibilityConfig`], failing closed on any missing flag or
/// contrast ratio below `4.5:1`.
pub const fn validate_a11y_config(cfg: &AccessibilityConfig) -> Result<(), WebReaderError> {
    if is_a11y_config_compliant(*cfg) {
        Ok(())
    } else {
        Err(WebReaderError::AccessibilityViolation)
    }
}

/// Verifies that rendered reader HTML includes required WCAG landmarks, ARIA
/// attributes, keyboard hint controls, and reduced-motion CSS support.
pub fn validate_rendered_html_a11y(html: &str) -> Result<(), WebReaderError> {
    const REQUIRED: [&str; 7] = [
        "role=\"main\"",
        "aria-label=",
        "aria-live=\"polite\"",
        "aria-describedby=",
        "tabindex=\"0\"",
        "prefers-reduced-motion: reduce",
        "focus-visible",
    ];
    for needle in REQUIRED {
        if !html.contains(needle) {
            return Err(WebReaderError::AccessibilityViolation);
        }
    }
    Ok(())
}
