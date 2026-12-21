//! WCAG AAA contrast palette tokens, speech cues, and BRLTTY Braille hooks.

/// Visual contrast mode for the LiveUSB TUI and installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContrastTheme {
    /// Default Elysia crystalline theme.
    Standard,
    /// High-contrast dark theme (pure white text on near-black background, >= 19:1).
    HighContrastDark,
    /// High-contrast light theme (pure black text on pure white background, 21:1).
    HighContrastLight,
}

/// RGB triple for theme tokens and WCAG luminance calculations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

/// Foreground/background pair for primary text rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    /// Primary foreground color.
    pub fg: Rgb,
    /// Primary background color.
    pub bg: Rgb,
    /// Accent/focus color.
    pub accent: Rgb,
}

impl ContrastTheme {
    /// Return the palette tokens for this theme.
    #[inline]
    #[must_use]
    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::Standard => ThemePalette {
                fg: Rgb {
                    r: 245,
                    g: 240,
                    b: 248,
                },
                bg: Rgb {
                    r: 26,
                    g: 22,
                    b: 34,
                },
                accent: Rgb {
                    r: 244,
                    g: 168,
                    b: 196,
                },
            },
            Self::HighContrastDark => ThemePalette {
                fg: Rgb {
                    r: 255,
                    g: 255,
                    b: 255,
                },
                bg: Rgb { r: 0, g: 0, b: 0 },
                accent: Rgb {
                    r: 255,
                    g: 230,
                    b: 0,
                },
            },
            Self::HighContrastLight => ThemePalette {
                fg: Rgb { r: 0, g: 0, b: 0 },
                bg: Rgb {
                    r: 255,
                    g: 255,
                    b: 255,
                },
                accent: Rgb {
                    r: 0,
                    g: 42,
                    b: 130,
                },
            },
        }
    }
}

/// Integer relative-luminance approximation scaled by `10_000` (BT.709 weights, no FP).
#[inline]
#[must_use]
pub const fn approx_luminance_x10000(rgb: Rgb) -> u32 {
    // sRGB-linearized integer approximation for monotone WCAG AAA checks on dark/light pairs:
    // weights: R=2126, G=7152, B=722 (sum = 10_000).
    let r = ((rgb.r as u32) * (rgb.r as u32)) / 255;
    let g = ((rgb.g as u32) * (rgb.g as u32)) / 255;
    let b = ((rgb.b as u32) * (rgb.b as u32)) / 255;
    (r * 2126 + g * 7152 + b * 722) / 255
}

/// Integer WCAG contrast ratio scaled by `100` (`700` = `7.00:1`, WCAG AAA normal text).
#[inline]
#[must_use]
pub const fn contrast_ratio_x100(fg: Rgb, bg: Rgb) -> u32 {
    let l1 = approx_luminance_x10000(fg);
    let l2 = approx_luminance_x10000(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    ((hi + 500) * 100) / (lo + 500)
}

/// Returns `true` when `fg` over `bg` satisfies WCAG AAA normal-text contrast (`>= 7:1`).
#[inline]
#[must_use]
pub const fn meets_wcag_aaa(fg: Rgb, bg: Rgb) -> bool {
    contrast_ratio_x100(fg, bg) >= 700
}

/// Accessibility preferences for the LiveUSB AI assistant and installer TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessibilityConfig {
    /// Active contrast theme.
    pub theme: ContrastTheme,
    /// Emit concise screen-reader / speech-dispatcher cues.
    pub speech_enabled: bool,
    /// Emit single-line BRLTTY Braille status updates.
    pub brltty_enabled: bool,
    /// Preferred Braille display width in cells (`20..=80`).
    pub brltty_cols: usize,
}

impl Default for AccessibilityConfig {
    fn default() -> Self {
        Self {
            theme: ContrastTheme::Standard,
            speech_enabled: false,
            brltty_enabled: false,
            brltty_cols: 40,
        }
    }
}

/// Structured UI update emitted to speech and BRLTTY hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessibilityEvent {
    /// Zero-based wizard step number.
    pub step: u8,
    /// Short heading text.
    pub heading: String,
    /// Concise status summary.
    pub summary: String,
    /// True for errors or destructive confirmation prompts.
    pub is_alert: bool,
}

/// Format a screen-reader speech cue (strips ASCII control characters).
#[must_use]
pub fn format_speech_cue(ev: &AccessibilityEvent) -> String {
    let prefix = if ev.is_alert { "Alert. " } else { "" };
    let heading: String = ev.heading.chars().filter(|c| !c.is_control()).collect();
    let summary: String = ev.summary.chars().filter(|c| !c.is_control()).collect();
    format!("{prefix}Step {}: {heading}. {summary}", ev.step + 1)
}

/// Clamp BRLTTY display cell width to the supported `[16, 80]` range.
#[inline]
#[must_use]
pub const fn clamp_brltty_cols(cols: usize) -> usize {
    if cols < 16 {
        16
    } else if cols > 80 {
        80
    } else {
        cols
    }
}

/// Format a single-line BRLTTY Braille message truncated to `cols.clamp(16, 80)` chars.
#[must_use]
pub fn format_brltty_line(ev: &AccessibilityEvent, cols: usize) -> String {
    let cap = clamp_brltty_cols(cols);
    let prefix = if ev.is_alert { "! " } else { "" };
    let raw = format!("{prefix}S{} {} - {}", ev.step + 1, ev.heading, ev.summary);
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(cap)
        .collect()
}
